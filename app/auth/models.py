from ..extensions import db
from ..timeutil import utcnow
from .permissions import ROLES, has_permission


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(254), unique=True, nullable=False, index=True)   # stored lowercase
    name = db.Column(db.String(120), nullable=False)
    role = db.Column(db.String(20), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)                    # Argon2id

    # 2FA: secrets are AES-GCM encrypted (app/crypto.py), never stored in plain text.
    totp_secret_enc = db.Column(db.Text)
    totp_pending_enc = db.Column(db.Text)            # during enrolment, before it is confirmed
    totp_last_step = db.Column(db.BigInteger)        # last accepted code's time step — blocks replay

    is_active = db.Column(db.Boolean, nullable=False, default=True)
    failed_logins = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    last_login_at = db.Column(db.DateTime)

    @property
    def mfa_enrolled(self) -> bool:
        return self.totp_secret_enc is not None

    @property
    def role_label(self) -> str:
        return ROLES.get(self.role, self.role)

    def can(self, permission: str) -> bool:
        return self.is_active and has_permission(self.role, permission)

    def is_locked(self) -> bool:
        return self.locked_until is not None and self.locked_until > utcnow()


class Invite(db.Model):
    __tablename__ = "invites"

    id = db.Column(db.Integer, primary_key=True)
    token_hash = db.Column(db.String(64), unique=True, nullable=False)   # SHA-256; the raw token is never stored
    email = db.Column(db.String(254), nullable=False)
    role = db.Column(db.String(20), nullable=False)
    created_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)
    used_at = db.Column(db.DateTime)
    revoked_at = db.Column(db.DateTime)

    created_by = db.relationship("User")

    @property
    def is_usable(self) -> bool:
        return self.used_at is None and self.revoked_at is None and self.expires_at > utcnow()

    @property
    def role_label(self) -> str:
        return ROLES.get(self.role, self.role)


class UserSession(db.Model):
    """Server-side sign-in session. The browser only holds a random token;
    we store its SHA-256 so a database leak doesn't leak usable sessions."""
    __tablename__ = "user_sessions"

    id = db.Column(db.Integer, primary_key=True)
    token_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    last_seen_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)          # absolute limit
    mfa_passed = db.Column(db.Boolean, nullable=False, default=False)
    ip = db.Column(db.String(45))
    user_agent = db.Column(db.String(255))
    revoked_at = db.Column(db.DateTime)

    user = db.relationship("User")


class AccountRecovery(db.Model):
    """Admin-issued, single-use link for a user who forgot their password or
    lost their 2FA device. Using it sets a new password AND forces 2FA to be
    set up again, so a recovery never silently keeps an old second factor."""
    __tablename__ = "account_recoveries"

    id = db.Column(db.Integer, primary_key=True)
    token_hash = db.Column(db.String(64), unique=True, nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    created_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)
    used_at = db.Column(db.DateTime)
    revoked_at = db.Column(db.DateTime)

    user = db.relationship("User", foreign_keys=[user_id])

    @property
    def is_usable(self) -> bool:
        return self.used_at is None and self.revoked_at is None and self.expires_at > utcnow()
