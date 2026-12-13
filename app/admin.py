"""Lab admin: invite users, disable/enable accounts, revoke invites.

The admin manages people only — no route here touches evidence or findings.
"""
import hashlib
import secrets
from datetime import timedelta

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, url_for

from . import audit
from .auth import sessions
from .auth.forms import ConfirmForm, InviteForm
from .auth.models import AccountRecovery, Invite, User
from .auth.permissions import require_permission
from .extensions import db
from .navigation import BY_KEY
from .timeutil import utcnow

bp = Blueprint("admin", __name__, url_prefix="/admin")


def _render(form: InviteForm, new_link: str | None = None, link_kind: str = "invite", link_user=None):
    users = User.query.order_by(User.created_at).all()
    invites = Invite.query.filter(Invite.used_at.is_(None), Invite.revoked_at.is_(None),
                                  Invite.expires_at > utcnow()).order_by(Invite.created_at.desc()).all()
    return render_template("admin/users.html", module=BY_KEY["admin"], form=form, confirm=ConfirmForm(),
                           users=users, invites=invites, new_link=new_link, link_kind=link_kind,
                           link_user=link_user)


@bp.get("/")
@require_permission("users:manage")
def users():
    return _render(InviteForm())


@bp.post("/invites")
@require_permission("users:manage")
def create_invite():
    form = InviteForm()
    if not form.validate_on_submit():
        return _render(form), 400
    email = form.email.data.strip().lower()
    if User.query.filter_by(email=email).first():
        flash("A user with this email already exists.", "error")
        return _render(form), 400

    token = secrets.token_urlsafe(32)
    invite = Invite(token_hash=hashlib.sha256(token.encode()).hexdigest(), email=email, role=form.role.data,
                    created_by_id=g.user.id,
                    expires_at=utcnow() + timedelta(hours=current_app.config["INVITE_HOURS"]))
    db.session.add(invite)
    db.session.commit()
    audit.record("invite.created", f"invite:{invite.id}", role=invite.role)
    # The link is shown once and never stored — only its hash is in the database.
    link = url_for("auth.accept_invite", token=token, _external=True)
    return _render(InviteForm(formdata=None), new_link=link)


@bp.post("/invites/<int:invite_id>/revoke")
@require_permission("users:manage")
def revoke_invite(invite_id: int):
    if ConfirmForm().validate_on_submit():
        invite = db.session.get(Invite, invite_id) or abort(404)
        invite.revoked_at = utcnow()
        db.session.commit()
        audit.record("invite.revoked", f"invite:{invite.id}")
        flash("Invite revoked.", "success")
    return redirect(url_for("admin.users"))


@bp.post("/users/<int:user_id>/<any(disable, enable):action>")
@require_permission("users:manage")
def set_active(user_id: int, action: str):
    if not ConfirmForm().validate_on_submit():
        abort(400)
    user = db.session.get(User, user_id) or abort(404)
    if user.id == g.user.id:
        flash("You can't disable your own account.", "error")
        return redirect(url_for("admin.users"))
    user.is_active = action == "enable"
    if action == "disable":
        sessions.revoke_all(user)          # takes effect immediately — server-side sessions
    else:
        user.failed_logins = 0
        user.locked_until = None
    db.session.commit()
    audit.record(f"user.{action}d", f"user:{user.id}")
    flash(f"{user.name} {'enabled' if user.is_active else 'disabled and signed out'}.", "success")
    return redirect(url_for("admin.users"))


@bp.post("/users/<int:user_id>/recovery")
@require_permission("users:manage")
def create_recovery(user_id: int):
    """Issue a single-use recovery link (forgotten password or lost 2FA device).

    The user's sessions end immediately and older unused links are revoked.
    Completing the link sets a new password and forces 2FA enrolment again.
    """
    if not ConfirmForm().validate_on_submit():
        abort(400)
    user = db.session.get(User, user_id) or abort(404)
    if user.id == g.user.id:
        flash("Ask another admin to recover your own account.", "error")
        return redirect(url_for("admin.users"))
    if not user.is_active:
        flash("Enable the account before issuing a recovery link.", "error")
        return redirect(url_for("admin.users"))

    now = utcnow()
    for old in AccountRecovery.query.filter_by(user_id=user.id, used_at=None, revoked_at=None):
        old.revoked_at = now
    token = secrets.token_urlsafe(32)
    rec = AccountRecovery(token_hash=hashlib.sha256(token.encode()).hexdigest(), user_id=user.id,
                          created_by_id=g.user.id,
                          expires_at=now + timedelta(minutes=current_app.config["RECOVERY_MINUTES"]))
    db.session.add(rec)
    sessions.revoke_all(user)
    db.session.commit()
    audit.record("auth.recovery_issued", f"user:{user.id}", recovery=rec.id)
    link = url_for("auth.recover", token=token, _external=True)
    return _render(InviteForm(formdata=None), new_link=link, link_kind="recovery", link_user=user)
