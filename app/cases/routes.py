"""Case pages: list, create, view, assign, move through the workflow."""
import uuid

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from .. import audit
from ..audit.models import AuditEvent
from ..auth.models import User
from ..auth.permissions import require_permission
from ..extensions import db
from ..navigation import BY_KEY
from ..timeutil import utcnow
from . import workflow
from .access import get_case_or_404, visible_cases
from .forms import AssignForm, CaseForm, TransitionForm
from .models import Case, CaseAssignment

bp = Blueprint("cases", __name__, url_prefix="/cases")


def _render(template: str, **ctx):
    return render_template(template, module=BY_KEY["cases"], states=workflow.STATES, **ctx)


# ---------- list ----------

@bp.get("/")
@require_permission("cases:view")
def list_cases():
    q = visible_cases(g.user)
    status = request.args.get("status")
    scope = request.args.get("scope")
    if status in workflow.STATES:
        q = q.filter(Case.status == status)
    if scope == "mine":
        mine = (db.session.query(CaseAssignment.case_id)
                .filter(CaseAssignment.user_id == g.user.id, CaseAssignment.ended_at.is_(None)))
        q = q.filter(db.or_(Case.id.in_(mine), Case.requested_by_id == g.user.id))
    search = (request.args.get("q") or "").strip()[:100]
    if search:
        like = f"%{search}%"          # bound parameter, not string-built SQL
        q = q.filter(db.or_(Case.case_number.ilike(like), Case.title.ilike(like)))
    cases = q.order_by(Case.updated_at.desc()).limit(500).all()
    return _render("cases/list.html", cases=cases, status=status, scope=scope, search=search)


# ---------- create ----------

@bp.route("/new", methods=["GET", "POST"])
@require_permission("evidence:submit", "cases:manage")
def new_case():
    form = CaseForm()
    if form.validate_on_submit():
        case = Case(case_number=f"TMP-{uuid.uuid4().hex[:20]}", title=form.title.data.strip(),
                    category=form.category.data, priority=form.priority.data,
                    external_ref=(form.external_ref.data or "").strip() or None,
                    description=(form.description.data or "").strip() or None,
                    requested_by_id=g.user.id, status="submitted")
        db.session.add(case)
        db.session.flush()
        case.case_number = f"EVT-{case.created_at.year}-{case.id:05d}"
        db.session.commit()
        audit.record("case.created", f"case:{case.id}", case_number=case.case_number,
                     category=case.category, priority=case.priority)
        flash(f"Case {case.case_number} created.", "success")
        return redirect(url_for("cases.detail", case_id=case.id))
    return _render("cases/new.html", form=form)


# ---------- view ----------

def _assign_form(case: Case) -> AssignForm | None:
    if not (g.user.can("cases:manage") and case.status in workflow.ASSIGNABLE_STATES):
        return None
    form = AssignForm()
    def options(role):
        users = (User.query.filter_by(role=role, is_active=True)
                 .filter(User.totp_secret_enc.isnot(None)).order_by(User.name).all())
        return [(0, "— Select —")] + [(u.id, f"{u.name} ({u.email})") for u in users]
    form.examiner.choices = options("examiner")
    form.reviewer.choices = options("reviewer")
    if request.method == "GET":
        ex, rv = case.assignee("examiner"), case.assignee("reviewer")
        form.examiner.data = ex.id if ex else 0
        form.reviewer.data = rv.id if rv else 0
    return form


@bp.get("/<int:case_id>")
@require_permission("cases:view")
def detail(case_id: int):
    case = get_case_or_404(g.user, case_id)
    audit.record("case.viewed", f"case:{case.id}")        # chain of custody: views are logged too
    timeline = (AuditEvent.query.filter(AuditEvent.target == f"case:{case.id}")
                .order_by(AuditEvent.id.desc()).limit(100).all())
    from ..evidence.routes import can_download, can_submit
    return _render("cases/detail.html", case=case, timeline=timeline,
                   can_submit=can_submit(g.user, case), can_download=lambda ev: can_download(g.user, ev),
                   actions=workflow.available(g.user, case), transition_form=TransitionForm(),
                   assign_form=_assign_form(case), state_index=workflow.state_index(case.status))


# ---------- assign ----------

@bp.post("/<int:case_id>/assign")
@require_permission("cases:manage")
def assign(case_id: int):
    case = get_case_or_404(g.user, case_id)
    form = _assign_form(case)
    if form is None:
        flash("Assignments can't be changed once the report is in review.", "error")
        return redirect(url_for("cases.detail", case_id=case.id))
    if not form.validate_on_submit() or 0 in (form.examiner.data, form.reviewer.data):
        flash("Choose both an examiner and a reviewer.", "error")
        return redirect(url_for("cases.detail", case_id=case.id))
    if form.examiner.data == form.reviewer.data:
        flash("The reviewer must be a different person from the examiner.", "error")
        return redirect(url_for("cases.detail", case_id=case.id))

    wanted = {"examiner": form.examiner.data, "reviewer": form.reviewer.data}
    perms = {"examiner": "evidence:analyse", "reviewer": "reports:review"}
    for role_on_case, user_id in wanted.items():
        user = db.session.get(User, user_id)
        if user is None or not user.can(perms[role_on_case]):
            abort(400)
        current = case.current(role_on_case)
        if current and current.user_id == user_id:
            continue
        if current:
            current.ended_at = utcnow()
        db.session.add(CaseAssignment(case_id=case.id, user_id=user_id, role_on_case=role_on_case,
                                      assigned_by_id=g.user.id))
        db.session.commit()
        audit.record("case.assigned", f"case:{case.id}", role_on_case=role_on_case, user=f"user:{user_id}",
                     replaced=f"user:{current.user_id}" if current else "")
    db.session.refresh(case)
    flash("Assignments saved.", "success")
    return redirect(url_for("cases.detail", case_id=case.id))


# ---------- workflow ----------

@bp.post("/<int:case_id>/transition/<name>")
@require_permission("cases:view")
def transition(case_id: int, name: str):
    case = get_case_or_404(g.user, case_id)
    form = TransitionForm()
    if not form.validate_on_submit():
        abort(400)
    before = case.status
    reason = (form.reason.data or "").strip()
    try:
        t = workflow.apply(g.user, case, name, reason)
    except workflow.WorkflowError as err:
        db.session.rollback()
        audit.record("case.transition_denied", f"case:{case.id}", step=name[:40], reason=str(err))
        flash(str(err), "error")
        return redirect(url_for("cases.detail", case_id=case.id))
    db.session.commit()
    audit.record("case.transition", f"case:{case.id}", step=t.name, **{"from": before, "to": t.target},
                 reason=reason)
    flash(f"{case.case_number}: {workflow.STATES[t.target]}.", "success")
    return redirect(url_for("cases.detail", case_id=case.id))
