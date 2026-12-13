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

# Cheap Argon2 parameters for the test suite only, so it runs fast.
# Production uses the library's recommended (RFC 9106) parameters.
import app.auth.passwords as _pw  # noqa: E402
from argon2 import PasswordHasher  # noqa: E402

_pw._hasher = PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1)
_pw._DUMMY_HASH = _pw._hasher.hash("timing-equaliser-not-a-real-password")


@pytest.fixture
def app(tmp_path):
    app = create_app("testing")
    app.config["EVIDENCE_DIR"] = str(tmp_path / "evidence")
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


@pytest.fixture
def as_user(app):
    """Return a separate signed-in test client for each user (several people at once)."""
    def _as(user):
        c = app.test_client()
        c.post("/auth/login", data={"email": user.email, "password": PASSWORD})
        r = c.post("/auth/2fa", data={"code": pyotp.TOTP(totp_secret(user)).now()})
        assert r.status_code == 302 and "/auth/" not in r.headers["Location"], "sign-in failed"
        return c
    return _as


EVIDENCE_BYTES = b"\x89PNG\r\n\x1a\n" + b"screenshot of UPI payment page " * 200


def upload_evidence(client, case_id, content=EVIDENCE_BYTES, algorithm="sha256", acquisition=None,
                    browser_hash=None, filename="payment.png"):
    import hashlib
    import io
    data = {
        "description": "Screenshot extracted from victim's phone",
        "imaging_tool": "FTK Imager 4.7.1",
        "acquisition_algorithm": algorithm,
        "acquisition_hash": acquisition or hashlib.new(algorithm, content).hexdigest(),
        "acquired_at": "2026-12-01 10:00:00",
        "client_sha256": browser_hash or hashlib.sha256(content).hexdigest(),
        "file": (io.BytesIO(content), filename),
    }
    return client.post(f"/intake/{case_id}", data=data, content_type="multipart/form-data")


REPORT_TEXT = {"summary": "The screenshot was edited after capture.",
               "scope": "Item 01 examined with metadata, ELA and strings in the sandbox.",
               "findings": "ELA shows a sharply bounded block over the amount field (run #2).",
               "conclusion": "Consistent with editing; the bank statement should be compared."}


def write_report(client, case_id, **overrides):
    return client.post(f"/reports/case/{case_id}/edit", data={**REPORT_TEXT, **overrides})
