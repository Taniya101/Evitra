from datetime import datetime, timezone

from flask import Blueprint, current_app, g, jsonify, render_template

from ..audit.models import AuditEvent, AuditHead
from ..auth.forms import ConfirmForm
from ..auth.permissions import require_permission
from ..cases import workflow
from ..cases.access import visible_cases
from ..cases.models import Case
from ..extensions import db, limiter
from ..navigation import BY_KEY, visible_modules

bp = Blueprint("main", __name__)


@bp.app_context_processor
def inject_shell():
    """Values every page's shell (top bar, status bar) needs."""
    user = getattr(g, "user", None)
    sess = getattr(g, "user_session", None)
    signed_in = user is not None and sess is not None and sess.mfa_passed
    return {
        "modules": visible_modules(user if signed_in else None),
        "current_user": user if signed_in else None,
        "logout_form": ConfirmForm() if user is not None else None,
        "states": workflow.STATES,
        "utc_now": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "env_name": current_app.config.get("EVITRA_ENV", "production"),
    }


def _page(key: str, template: str, **ctx):
    return render_template(template, module=BY_KEY[key], **ctx)


@bp.get("/")
def dashboard():
    user = g.user
    cases_q = visible_cases(user)
    counts = dict(cases_q.with_entities(Case.status, db.func.count(Case.id)).group_by(Case.status).all())

    # "My queue": open cases where this user has a workflow step to take.
    open_cases = cases_q.filter(Case.status != "closed").order_by(Case.updated_at).limit(200).all()
    queue = [(c, steps) for c in open_cases
             if (steps := [t for t in workflow.available(user, c) if not (t.precondition and t.precondition(c))])][:15]

    events = AuditEvent.query
    if not user.can("audit:read"):
        events = events.filter(AuditEvent.actor_id == user.id)
    recent = events.order_by(AuditEvent.id.desc()).limit(10).all()

    from ..cases.models import CATEGORIES
    by_category = dict(cases_q.with_entities(Case.category, db.func.count(Case.id)).group_by(Case.category).all())
    head = db.session.get(AuditHead, 1)
    return _page("dashboard", "main/dashboard.html", counts=counts, queue=queue, recent=recent, head=head,
                 open_total=sum(v for k, v in counts.items() if k != "closed"),
                 categories=[(CATEGORIES[k], v) for k, v in sorted(by_category.items(), key=lambda x: -x[1])],
                 peak=max(counts.values(), default=0))


@bp.get("/review")
@require_permission("reports:draft", "reports:review", "reports:read")
def review():
    return _page("review", "main/review.html")


@bp.get("/verify")
def verify():
    return _page("verify", "main/verify.html")


@bp.get("/health")
@limiter.exempt
def health():
    # Deliberately reveals nothing about versions or configuration.
    return jsonify(status="ok")
