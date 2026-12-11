"""Server-side sign-in sessions (design doc §10.5).

The browser gets one random token in an HttpOnly cookie. The database keeps
only its SHA-256, plus who it belongs to, when it expires and whether 2FA was
passed. Because the session lives on the server, disabling a user or signing
out ends it immediately — unlike a self-contained signed cookie or JWT.
"""
import hashlib
import secrets
from datetime import timedelta

from flask import current_app, g, request

from ..extensions import db
from ..timeutil import utcnow
from .models import User, UserSession

TOKEN_BYTES = 32
TOUCH_SECONDS = 60          # how often last_seen_at is written


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def cookie_name() -> str:
    # The __Host- prefix makes the browser refuse the cookie unless it is Secure,
    # set by this exact host, and path=/ — blocking subdomain cookie injection.
    return "__Host-evitra_sid" if current_app.config["SESSION_COOKIE_SECURE"] else "evitra_sid"


def start(user: User, mfa_passed: bool = False) -> UserSession:
    token = secrets.token_urlsafe(TOKEN_BYTES)
    now = utcnow()
    sess = UserSession(
        token_hash=_hash(token),
        user_id=user.id,
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(hours=current_app.config["SESSION_ABSOLUTE_HOURS"]),
        mfa_passed=mfa_passed,
        ip=(request.remote_addr or "")[:45],
        user_agent=(request.user_agent.string or "")[:255],
    )
    db.session.add(sess)
    g.user_session = sess
    g.user = user
    g.set_session_token = token
    return sess


def load() -> None:
    """Attach g.user and g.user_session for a valid, unexpired session cookie."""
    g.user = None
    g.user_session = None
    token = request.cookies.get(cookie_name())
    if not token or len(token) > 100:
        return
    sess = UserSession.query.filter_by(token_hash=_hash(token)).first()
    if sess is None or sess.revoked_at is not None:
        g.clear_session_cookie = True
        return
    now = utcnow()
    idle = timedelta(minutes=current_app.config["SESSION_IDLE_MINUTES"])
    if now >= sess.expires_at or now - sess.last_seen_at > idle or not sess.user.is_active:
        sess.revoked_at = now
        db.session.commit()
        g.clear_session_cookie = True
        return
    if (now - sess.last_seen_at).total_seconds() > TOUCH_SECONDS:
        sess.last_seen_at = now
        db.session.commit()
    g.user_session = sess
    g.user = sess.user


def upgrade_after_mfa() -> None:
    """2FA passed: replace the session with a fresh one (new token).

    Changing the token whenever privilege goes up defeats session fixation.
    """
    old = g.user_session
    old.revoked_at = utcnow()
    start(old.user, mfa_passed=True)


def end() -> None:
    if getattr(g, "user_session", None) is not None:
        g.user_session.revoked_at = utcnow()
    g.clear_session_cookie = True
    g.user = None
    g.user_session = None


def revoke_all(user: User, keep: UserSession | None = None) -> int:
    now = utcnow()
    count = 0
    for sess in UserSession.query.filter_by(user_id=user.id, revoked_at=None):
        if keep is not None and sess.id == keep.id:
            continue
        sess.revoked_at = now
        count += 1
    return count


def apply_cookie(response):
    token = g.pop("set_session_token", None)
    clear = g.pop("clear_session_cookie", False)
    if token:
        response.set_cookie(
            cookie_name(), token,
            max_age=current_app.config["SESSION_ABSOLUTE_HOURS"] * 3600,
            httponly=True,
            secure=current_app.config["SESSION_COOKIE_SECURE"],
            samesite="Lax",
            path="/",
        )
    elif clear:
        response.delete_cookie(cookie_name(), path="/",
                               secure=current_app.config["SESSION_COOKIE_SECURE"],
                               httponly=True, samesite="Lax")
    return response
