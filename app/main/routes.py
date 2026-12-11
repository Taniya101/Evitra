from datetime import datetime, timezone

from flask import Blueprint, current_app, jsonify, render_template

from ..extensions import limiter
from ..navigation import BY_KEY, MODULES

bp = Blueprint("main", __name__)


@bp.app_context_processor
def inject_shell():
    """Values every page's shell (top bar, status bar) needs."""
    return {
        "modules": MODULES,
        "utc_now": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
        "env_name": current_app.config.get("EVITRA_ENV", "production"),
    }


def _page(key: str, template: str, **ctx):
    return render_template(template, module=BY_KEY[key], **ctx)


@bp.get("/")
def dashboard():
    return _page("dashboard", "main/dashboard.html")


@bp.get("/cases")
def cases():
    return _page("cases", "main/cases.html")


@bp.get("/intake")
def intake():
    return _page("intake", "main/intake.html")


@bp.get("/examine")
def examine():
    return _page("examine", "main/examine.html")


@bp.get("/review")
def review():
    return _page("review", "main/review.html")


@bp.get("/audit")
def audit():
    return _page("audit", "main/audit.html")


@bp.get("/verify")
def verify():
    return _page("verify", "main/verify.html")


@bp.get("/admin")
def admin():
    return _page("admin", "main/admin.html")


@bp.get("/health")
@limiter.exempt
def health():
    # Deliberately reveals nothing about versions or configuration.
    return jsonify(status="ok")
