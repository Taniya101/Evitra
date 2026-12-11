from datetime import datetime, timezone

from flask import Blueprint, current_app, g, jsonify, render_template

from ..auth.forms import ConfirmForm
from ..auth.permissions import require_permission
from ..extensions import limiter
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
        "utc_now": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "env_name": current_app.config.get("EVITRA_ENV", "production"),
    }


def _page(key: str, template: str, **ctx):
    return render_template(template, module=BY_KEY[key], **ctx)


@bp.get("/")
def dashboard():
    return _page("dashboard", "main/dashboard.html")


@bp.get("/cases")
@require_permission("cases:view")
def cases():
    return _page("cases", "main/cases.html")


@bp.get("/intake")
@require_permission("evidence:submit", "evidence:intake")
def intake():
    return _page("intake", "main/intake.html")


@bp.get("/examine")
@require_permission("evidence:analyse")
def examine():
    return _page("examine", "main/examine.html")


@bp.get("/review")
@require_permission("reports:draft", "reports:review", "reports:read")
def review():
    return _page("review", "main/review.html")


@bp.get("/audit")
@require_permission("audit:read")
def audit():
    return _page("audit", "main/audit.html")


@bp.get("/verify")
def verify():
    return _page("verify", "main/verify.html")


@bp.get("/health")
@limiter.exempt
def health():
    # Deliberately reveals nothing about versions or configuration.
    return jsonify(status="ok")
