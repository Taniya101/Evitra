import sys
from pathlib import Path

import pyotp
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app, crypto  # noqa: E402
from app.auth.models import User  # noqa: E402
from app.auth.passwords import hash_password  # noqa: E402
from app.extensions import db  # noqa: E402

PASSWORD = "correct horse battery staple"


@pytest.fixture
def app():
    app = create_app("testing")
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def make_user(app):
    def _make(role="examiner", email=None, enrolled=True, active=True):
        email = email or f"{role}@lab.test"
        user = User(email=email, name=f"Test {role.title()}", role=role,
                    password_hash=hash_password(PASSWORD), is_active=active)
        db.session.add(user)
        db.session.flush()
        if enrolled:
            user.totp_secret_enc = crypto.encrypt(pyotp.random_base32(), f"totp:{user.id}")
        db.session.commit()
        return user
    return _make


def totp_secret(user) -> str:
    db.session.refresh(user)
    enc = user.totp_secret_enc or user.totp_pending_enc
    return crypto.decrypt(enc, f"totp:{user.id}")


@pytest.fixture
def login(client):
    """Full sign-in: password, then a valid 2FA code."""
    def _login(user, password=PASSWORD):
        r = client.post("/auth/login", data={"email": user.email, "password": password})
        if r.status_code != 302 or "/auth/" not in r.headers["Location"]:
            return r
        db.session.refresh(user)
        if not user.mfa_enrolled:
            client.get("/auth/2fa/setup")
            return client.post("/auth/2fa/setup", data={"code": pyotp.TOTP(totp_secret(user)).now()})
        return client.post("/auth/2fa", data={"code": pyotp.TOTP(totp_secret(user)).now()})
    return _login
