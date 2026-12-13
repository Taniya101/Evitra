"""Authentication wiring: deny-by-default access control for every request."""
from flask import Flask, g, redirect, request, session, url_for

from . import sessions

# Endpoints anyone may open. EVERYTHING else requires a signed-in user who has
# passed 2FA. New pages are therefore protected automatically — forgetting a
# decorator can't accidentally make a page public.
PUBLIC_ENDPOINTS = {
    "static",
    "main.health",
    "main.verify",
    "auth.login",
    "auth.accept_invite",
    "auth.recover",
}

# Reachable after the password step but before 2FA is complete.
PRE_MFA_ENDPOINTS = {"auth.two_factor", "auth.setup_two_factor", "auth.logout"}


def init_auth(app: Flask) -> None:
    from .cli import register_cli
    from .routes import bp

    app.register_blueprint(bp)
    register_cli(app)

    @app.before_request
    def guard():
        sessions.load()
        endpoint = request.endpoint
        if endpoint is None or endpoint in PUBLIC_ENDPOINTS:
            return None
        if g.user is None:
            if request.method == "GET":
                session["next"] = request.full_path.rstrip("?")
            return redirect(url_for("auth.login"))
        if not g.user_session.mfa_passed and endpoint not in PRE_MFA_ENDPOINTS:
            return redirect(url_for("auth.two_factor" if g.user.mfa_enrolled else "auth.setup_two_factor"))
        return None

    app.after_request(sessions.apply_cookie)
