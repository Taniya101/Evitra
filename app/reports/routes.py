"""Examination reports, peer review queue and Section 63 certificate data."""
import hashlib
import json

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from .. import audit
from ..analysis.models import AnalysisRun
from ..analysis.tools import TOOLS
from ..auth.forms import ConfirmForm
from ..auth.permissions import require_permission
from ..cases.access import get_case_or_404, visible_cases
from ..cases.models import Case
from ..extensions import db
from ..navigation import BY_KEY
from ..timeutil import utcnow
from .models import Report, ReportRevision

bp = Blueprint("reports", __name__, url_prefix="/reports")

SECTIONS = (
    ("summary", "Summary", "What was asked, and the answer in two or three sentences."),
    ("scope", "Scope and method", "Which items were examined and how. Tool runs are listed automatically below."),
    ("findings", "Findings", "What you found, with the evidence item and tool run each finding comes from."),
    ("conclusion", "Conclusion", "Your opinion and its limits. Say what the findings do not show."),
)
APPROVED_STATES = {"report_approved", "disposed", "closed"}


# ---------- who may do what ----------

def _assigned(user, case, role_on_case, permission):
    person = case.assignee(role_on_case)
    return person is not None and person.id == user.id and user.can(permission)


def can_edit(user, case) -> bool:
    return case.status == "under_examination" and _assigned(user, case, "examiner", "reports:draft")


def can_view(user, case) -> bool:
    if (_assigned(user, case, "examiner", "reports:draft") or _assigned(user, case, "reviewer", "reports:review")
            or user.can("reports:read") or user.can("cases:manage")):
        return True
    # the requesting officer receives the report once it is approved
    return user.can("evidence:submit") and case.requested_by_id == user.id and case.status in APPROVED_STATES


def _load(case_id: int) -> Case:
    case = get_case_or_404(g.user, case_id)
    if not can_view(g.user, case):
        abort(403)
    return case


# ---------- snapshot ----------

def build_snapshot(case: Case, text: dict) -> dict:
    """Everything the report stands on, frozen at the moment it is saved."""
    evidence, runs = [], []
    for ev in case.evidence:
        evidence.append({"item": ev.label, "description": ev.description, "filename": ev.original_filename,
                         "size": ev.size_bytes, "md5": ev.md5, "sha1": ev.sha1, "sha256": ev.sha256,
                         "acquisition": f"{ev.acquisition_label} matched", "imaging_tool": ev.imaging_tool,
                         "acquired_at": ev.acquired_at.strftime("%Y-%m-%d %H:%M:%S"),
                         "signature": ev.file_signature})
        for run in ev.runs.filter(AnalysisRun.status == "ok").order_by(AnalysisRun.id):
            runs.append({"run": run.id, "item": ev.label, "tool": TOOLS[run.tool].label if run.tool in TOOLS else run.tool,
                         "version": run.tool_version, "settings": run.parameters, "by": run.run_by.name,
                         "role": run.run_by_role, "time": run.started_at.strftime("%Y-%m-%d %H:%M:%S"),
                         "input_sha256": run.input_sha256, "output_sha256": run.output_sha256})
    examiner, reviewer = case.assignee("examiner"), case.assignee("reviewer")
    return {
        "case": {"number": case.case_number, "title": case.title, "category": case.category_label,
                 "reference": case.external_ref or "", "requested_by": case.requested_by.name},
        "examiner": examiner.name if examiner else "", "reviewer": reviewer.name if reviewer else "",
        "text": {key: text.get(key, "") for key, _, _ in SECTIONS},
        "evidence": evidence, "runs": runs,
    }


def _canonical(data: dict) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


# ---------- pages ----------

@bp.get("/")
@require_permission("reports:draft", "reports:review", "reports:read")
def queue():
    cases = (visible_cases(g.user).filter(Case.status.in_(["under_examination", "peer_review"] + sorted(APPROVED_STATES)))
             .order_by(Case.updated_at.desc()).all())
    groups = {"draft": [], "review": [], "approved": []}
    for c in cases:
        if not can_view(g.user, c):
            continue
        key = "draft" if c.status == "under_examination" else "review" if c.status == "peer_review" else "approved"
        groups[key].append(c)
    return render_template("reports/queue.html", module=BY_KEY["review"], groups=groups)


@bp.get("/case/<int:case_id>")
@require_permission("reports:draft", "reports:review", "reports:read", "cases:manage", "evidence:submit")
def view(case_id: int):
    case = _load(case_id)
    report = case.report
    rev = None
    if report:
        wanted = request.args.get("v", type=int)
        rev = next((r for r in report.revisions if r.version == wanted), None) or report.latest
    snapshot = json.loads(rev.snapshot) if rev else None
    return render_template("reports/view.html", module=BY_KEY["review"], case=case, report=report, rev=rev,
                           snap=snapshot, sections=SECTIONS, can_edit=can_edit(g.user, case))


@bp.route("/case/<int:case_id>/edit", methods=["GET", "POST"])
@require_permission("reports:draft")
def edit(case_id: int):
    case = _load(case_id)
    if not can_edit(g.user, case):
        flash("Only the assigned examiner can write the report, while the case is under examination.", "error")
        return redirect(url_for("reports.view", case_id=case.id))
    report = case.report
    current = json.loads(report.latest.snapshot)["text"] if report and report.latest else {}
    form = ConfirmForm()
    if request.method == "POST" and form.validate_on_submit():
        text = {key: (request.form.get(key) or "").strip()[:20000] for key, _, _ in SECTIONS}
        if not text["summary"] or not text["findings"] or not text["conclusion"]:
            flash("Fill in the summary, findings and conclusion before saving.", "error")
            current = text
        elif report and report.latest and json.loads(report.latest.snapshot)["text"] == text:
            flash("No changes to save.", "warning")
            return redirect(url_for("reports.view", case_id=case.id))
        else:
            if report is None:
                report = Report(case_id=case.id)
                db.session.add(report)
                db.session.flush()
            snapshot = _canonical(build_snapshot(case, text))
            rev = ReportRevision(report_id=report.id, version=len(report.revisions) + 1, author_id=g.user.id,
                                 snapshot=snapshot, sha256=hashlib.sha256(snapshot.encode()).hexdigest())
            db.session.add(rev)
            db.session.commit()
            audit.record("report.revised", f"case:{case.id}", version=rev.version, sha256=rev.sha256)
            flash(f"Report version {rev.version} saved. Earlier versions are kept and can't be changed.", "success")
            return redirect(url_for("reports.view", case_id=case.id))
    return render_template("reports/edit.html", module=BY_KEY["review"], case=case, form=form, text=current,
                           sections=SECTIONS)


@bp.get("/case/<int:case_id>/print")
@require_permission("reports:draft", "reports:review", "reports:read", "cases:manage", "evidence:submit")
def printable(case_id: int):
    case = _load(case_id)
    report = case.report
    if not report or not report.latest:
        abort(404)
    rev = report.approved_revision or report.latest
    approved = report.approved_revision_id == rev.id
    audit.record("report.printed", f"case:{case.id}", version=rev.version, sha256=rev.sha256)
    return render_template("reports/print.html", case=case, report=report, rev=rev, snap=json.loads(rev.snapshot),
                           sections=SECTIONS, approved=approved,
                           approval=_approval(case, rev) if approved else None,
                           printed_at=utcnow().strftime("%Y-%m-%d %H:%M:%S"))


def _approval(case: Case, rev: ReportRevision) -> dict | None:
    """Who approved this version and when, read from the audit log (the record of the act itself)."""
    from ..audit.models import AuditEvent
    events = (AuditEvent.query.filter_by(action="report.approved", target=f"case:{case.id}")
              .order_by(AuditEvent.id.desc()).all())
    for ev in events:
        details = json.loads(ev.details or "{}")
        if details.get("sha256") == rev.sha256:
            name = ev.actor_label.split(" <", 1)[0]
            return {"by": name, "role": ev.actor_role or "", "at": ev.created_at.strftime("%Y-%m-%d %H:%M:%S"),
                    "event": ev.id}
    return None


@bp.get("/case/<int:case_id>/section63")
@require_permission("reports:draft", "reports:review", "reports:read", "cases:manage", "evidence:submit")
def section63(case_id: int):
    case = _load(case_id)
    from ..audit.models import AuditEvent
    custody = (AuditEvent.query.filter(AuditEvent.target == f"case:{case.id}",
                                       AuditEvent.action.in_(["evidence.received", "case.transition", "case.assigned",
                                                              "evidence.downloaded", "evidence.crypto_shredded"]))
               .order_by(AuditEvent.id).all())
    audit.record("report.section63_viewed", f"case:{case.id}")
    return render_template("reports/section63.html", case=case, custody=custody,
                           examiner=case.assignee("examiner"), printed_at=utcnow().strftime("%Y-%m-%d %H:%M:%S"))
