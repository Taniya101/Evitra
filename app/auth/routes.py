"""Sign-in, 2FA, invite acceptance, sign-out and the user's own account page."""
import hashlib
from datetime import timedelta

from flask import (Blueprint, current_app, flash, g, redirect, render_template, request,
                   session, url_for)

from .. import audit, crypto
from ..extensions import db, limiter
from ..timeutil import utcnow
from . import sessions, totp
from .forms import ChangePasswordForm, CodeForm, ConfirmForm, LoginForm, NewPasswordForm, SetPasswordForm
from .models import AccountRecovery, Invite, User, UserSession
from .passwords import hash_password, needs_rehash, password_problems, verify_password

bp = Blueprint("auth", __name__, url_prefix="/auth")

GENERIC_LOGIN_ERROR = "Incorrect email or password, or the account is temporarily locked."


# ---------- helpers ----------

def _safe_next(target: str | None) -> str | None:
    """Only allow redirects to paths on this site (prevents open redirects)."""
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return None


def _after_signin_url() -> str:
    return _safe_next(session.pop("next", None)) or url_for("main.dashboard")


def _totp_label(user: User) -> str:
    return f"totp:{user.id}"


def _register_failure(user: User) -> None:
    user.failed_logins += 1
    if user.failed_logins >= current_app.config["LOGIN_MAX_FAILURES"]:
        user.locked_until = utcnow() + timedelta(minutes=current_app.config["LOCKOUT_MINUTES"])
        user.failed_logins = 0
        audit.record("auth.lockout", f"user:{user.id}")


# ---------- sign in ----------

@bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def login():
    if g.user and g.user_session.mfa_passed:
        return redirect(url_for("main.dashboard"))

    form = LoginForm()
    if request.method == "GET":
        nxt = _safe_next(request.args.get("next"))
        if nxt:
            session["next"] = nxt

    if form.validate_on_submit():
        email = form.email.data.strip().lower()
        user = User.query.filter_by(email=email).first()
        locked = user is not None and user.is_locked()
        password_ok = verify_password(user.password_hash if user else None, form.password.data)

        if user and password_ok and user.is_active and not locked:
            user.failed_logins = 0
            user.locked_until = None
            if needs_rehash(user.password_hash):
                user.password_hash = hash_password(form.password.data)
            if g.user_session is not None:          # never reuse a pre-login session
                sessions.end()
            sessions.start(user, mfa_passed=False)
            db.session.commit()
            audit.record("auth.password_ok", f"user:{user.id}")
            endpoint = "auth.two_factor" if user.mfa_enrolled else "auth.setup_two_factor"
            return redirect(url_for(endpoint))

        if user and not locked:
            _register_failure(user)
        db.session.commit()
        audit.record("auth.login_failed", "", email=email)
        flash(GENERIC_LOGIN_ERROR, "error")

    return render_template("auth/login.html", form=form)


@bp.route("/2fa", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def two_factor():
    if g.user is None:
        return redirect(url_for("auth.login"))
    if g.user_session.mfa_passed:
        return redirect(url_for("main.dashboard"))
    user = g.user
    if not user.mfa_enrolled:
        return redirect(url_for("auth.setup_two_factor"))

    form = CodeForm()
    if form.validate_on_submit():
        secret = crypto.decrypt(user.totp_secret_enc, _totp_label(user))
        step = totp.match(secret, form.code.data, user.totp_last_step)
        if step is not None and not user.is_locked():
            user.totp_last_step = step
            user.last_login_at = utcnow()
            sessions.upgrade_after_mfa()
            db.session.commit()
            audit.record("auth.login", f"user:{user.id}")
            return redirect(_after_signin_url())

        _register_failure(user)
        audit.record("auth.2fa_failed", f"user:{user.id}")
        if user.is_locked():
            sessions.end()
            db.session.commit()
            flash(GENERIC_LOGIN_ERROR, "error")
            return redirect(url_for("auth.login"))
        db.session.commit()
        flash("That code is not valid. Codes can only be used once.", "error")

    return render_template("auth/two_factor.html", form=form)


@bp.route("/2fa/setup", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def setup_two_factor():
    if g.user is None:
        return redirect(url_for("auth.login"))
    user = g.user
    if user.mfa_enrolled:
        return redirect(url_for("auth.two_factor" if not g.user_session.mfa_passed else "main.dashboard"))

    label = _totp_label(user)
    if user.totp_pending_enc is None:
        user.totp_pending_enc = crypto.encrypt(totp.new_secret(), label)
        db.session.commit()
    secret = crypto.decrypt(user.totp_pending_enc, label)

    form = CodeForm()
    if form.validate_on_submit():
        step = totp.match(secret, form.code.data, None)
        if step is not None:
            user.totp_secret_enc = user.totp_pending_enc
            user.totp_pending_enc = None
            user.totp_last_step = step
            user.last_login_at = utcnow()
            sessions.upgrade_after_mfa()
            db.session.commit()
            audit.record("auth.2fa_enrolled", f"user:{user.id}")
            flash("Two-factor authentication is on.", "success")
            return redirect(_after_signin_url())
        flash("That code didn't match. Check your phone's time is set automatically and try again.", "error")

    uri = totp.provisioning_uri(secret, user.email, current_app.config["TOTP_ISSUER"])
    return render_template("auth/setup_two_factor.html", form=form, qr=totp.qr_data_uri(uri),
                           secret=" ".join(secret[i:i + 4] for i in range(0, len(secret), 4)))


@bp.post("/logout")
def logout():
    if g.user is not None:
        audit.record("auth.logout", f"user:{g.user.id}")
    sessions.end()
    db.session.commit()
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("auth.login"))


# ---------- invites ----------

@bp.route("/invite/<token>", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def accept_invite(token: str):
    invite = None
    if len(token) <= 100:
        invite = Invite.query.filter_by(token_hash=hashlib.sha256(token.encode()).hexdigest()).first()
    if invite is None or not invite.is_usable:
        return render_template("auth/invite_invalid.html"), 404
    if g.user is not None:
        flash("Sign out before accepting an invite for another account.", "warning")
        return redirect(url_for("main.dashboard"))

    form = SetPasswordForm()
    if form.validate_on_submit():
        problems = password_problems(form.password.data, invite.email, form.name.data)
        if User.query.filter_by(email=invite.email).first():
            problems.append("An account with this email already exists.")
        if problems:
            for p in problems:
                flash(p, "error")
        else:
            user = User(email=invite.email, name=form.name.data.strip(), role=invite.role,
                        password_hash=hash_password(form.password.data))
            db.session.add(user)
            invite.used_at = utcnow()
            db.session.commit()
            audit.record("user.created_from_invite", f"user:{user.id}", invite=invite.id, role=user.role)
            flash("Account created. Sign in to set up two-factor authentication.", "success")
            return redirect(url_for("auth.login"))

    return render_template("auth/accept_invite.html", form=form, invite=invite)


# ---------- account recovery (admin-issued link) ----------

@bp.route("/recover/<token>", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def recover(token: str):
    rec = None
    if len(token) <= 100:
        rec = AccountRecovery.query.filter_by(token_hash=hashlib.sha256(token.encode()).hexdigest()).first()
    if rec is None or not rec.is_usable or not rec.user.is_active:
        return render_template("auth/invite_invalid.html", what="recovery link"), 404
    if g.user is not None:
        sessions.end()
        db.session.commit()

    user = rec.user
    form = NewPasswordForm()
    if form.validate_on_submit():
        problems = password_problems(form.password.data, user.email, user.name)
        if verify_password(user.password_hash, form.password.data):
            problems.append("Choose a password you haven't used for this account.")
        for p in problems:
            flash(p, "error")
        if not problems:
            user.password_hash = hash_password(form.password.data)
            user.totp_secret_enc = None          # old second factor is no longer trusted
            user.totp_pending_enc = None
            user.totp_last_step = None
            user.failed_logins = 0
            user.locked_until = None
            rec.used_at = utcnow()
            sessions.revoke_all(user)
            db.session.commit()
            audit.record("auth.recovery_completed", f"user:{user.id}", actor=user, recovery=rec.id)
            flash("Password set. Sign in and set up two-factor authentication again.", "success")
            return redirect(url_for("auth.login"))

    return render_template("auth/recover.html", form=form, user=user)


# ---------- own account ----------

@bp.route("/account", methods=["GET", "POST"])
@limiter.limit("10 per minute", methods=["POST"])
def account():
    user = g.user
    form = ChangePasswordForm()
    if form.validate_on_submit():
        if not verify_password(user.password_hash, form.current.data):
            flash("Current password is incorrect.", "error")
        else:
            problems = password_problems(form.password.data, user.email, user.name)
            for p in problems:
                flash(p, "error")
            if not problems:
                user.password_hash = hash_password(form.password.data)
                n = sessions.revoke_all(user, keep=g.user_session)
                db.session.commit()
                audit.record("auth.password_changed", f"user:{user.id}", other_sessions_ended=n)
                flash("Password changed. Your other sessions were signed out.", "success")
                return redirect(url_for("auth.account"))

    active = (UserSession.query
              .filter(UserSession.user_id == user.id, UserSession.revoked_at.is_(None),
                      UserSession.mfa_passed.is_(True), UserSession.expires_at > utcnow())
              .order_by(UserSession.last_seen_at.desc()).all())
    return render_template("auth/account.html", form=form, confirm=ConfirmForm(), active_sessions=active)


@bp.post("/account/sign-out-others")
def sign_out_others():
    form = ConfirmForm()
    if form.validate_on_submit():
        n = sessions.revoke_all(g.user, keep=g.user_session)
        db.session.commit()
        audit.record("auth.sessions_revoked", f"user:{g.user.id}", count=n)
        flash(f"Signed out {n} other session(s).", "success")
    return redirect(url_for("auth.account"))
