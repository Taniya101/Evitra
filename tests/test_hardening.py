"""Hardening release: no plaintext temp files, account recovery, key rotation."""
import io
import os
import random

import pytest

from app import EviTraRequest
from app.evidence.ephemeral import EphemeralFile
from app.evidence.models import Evidence
from conftest import upload_evidence

SECRET = b"VICTIM-CHAT: meet me at the usual place " * 2000


# ---------- plaintext never on disk ----------

def test_ephemeral_file_encrypts_what_it_writes():
    f = EphemeralFile()
    f.write(SECRET)
    f._file.seek(0)
    on_disk = f._file.read()
    assert len(on_disk) == len(SECRET)
    assert b"VICTIM-CHAT" not in on_disk
    f.seek(0)
    assert f.read() == SECRET
    f.close()


def test_ephemeral_file_random_access():
    f = EphemeralFile()
    f.write(SECRET)
    rnd = random.Random(7)
    for _ in range(50):
        start = rnd.randrange(len(SECRET))
        size = rnd.randrange(1, 300)
        f.seek(start)
        assert f.read(size) == SECRET[start:start + size]
    f.close()


def test_ephemeral_keys_differ_per_file():
    a, b = EphemeralFile(), EphemeralFile()
    a.write(SECRET[:1000])
    b.write(SECRET[:1000])
    a._file.seek(0)
    b._file.seek(0)
    assert a._file.read() != b._file.read()


def test_app_uses_encrypted_upload_buffers(app):
    assert app.request_class is EviTraRequest
    stream = app.request_class({})._get_file_stream(10_000_000, "application/octet-stream", "x.bin")
    assert isinstance(stream, EphemeralFile)


def test_large_upload_still_verified(make_user, as_user):
    import re

    from app.cases.models import Case
    from app.extensions import db
    officer = as_user(make_user("officer"))
    r = officer.post("/cases/new", data={"title": "Large image", "category": "other", "priority": "routine"})
    case_id = int(re.search(r"/cases/(\d+)", r.headers["Location"]).group(1))
    big = os.urandom(3 * 1024 * 1024)                     # well above Werkzeug's 500 KB spool limit
    assert upload_evidence(officer, case_id, content=big, filename="disk.raw").status_code == 302
    assert Evidence.query.one().size_bytes == len(big)


# ---------- account recovery ----------

def _recovery_link(admin_client, user):
    import re
    r = admin_client.post(f"/admin/users/{user.id}/recovery")
    assert r.status_code == 200
    return re.search(r"(/auth/recover/[A-Za-z0-9_\-]+)", r.data.decode()).group(1)


def test_recovery_resets_password_and_2fa(app, make_user, as_user):
    from app.audit.models import AuditEvent
    from app.extensions import db
    from conftest import PASSWORD
    admin = as_user(make_user("admin"))
    examiner = make_user("examiner")
    ex_client = as_user(examiner)
    link = _recovery_link(admin, examiner)
    assert ex_client.get("/").status_code == 302            # sessions ended immediately

    new = "a brand new long passphrase"
    r = app.test_client().post(link, data={"password": new, "confirm": new})
    assert r.status_code == 302
    db.session.refresh(examiner)
    assert not examiner.mfa_enrolled                         # must enrol 2FA again
    c = app.test_client()
    assert c.post("/auth/login", data={"email": examiner.email, "password": PASSWORD}).status_code == 200
    r = c.post("/auth/login", data={"email": examiner.email, "password": new})
    assert r.headers["Location"].endswith("/auth/2fa/setup")
    assert app.test_client().get(link).status_code == 404     # single use
    assert AuditEvent.query.filter_by(action="auth.recovery_completed").count() == 1


def test_recovery_link_expires(app, make_user, as_user):
    from datetime import timedelta

    from app.auth.models import AccountRecovery
    from app.extensions import db
    admin = as_user(make_user("admin"))
    link = _recovery_link(admin, make_user("reviewer"))
    rec = AccountRecovery.query.one()
    rec.expires_at -= timedelta(hours=2)
    db.session.commit()
    assert app.test_client().get(link).status_code == 404


def test_new_recovery_revokes_previous(app, make_user, as_user):
    admin = as_user(make_user("admin"))
    user = make_user("reviewer")
    first = _recovery_link(admin, user)
    _recovery_link(admin, user)
    assert app.test_client().get(first).status_code == 404


def test_admin_cannot_recover_self(make_user, as_user):
    from app.auth.models import AccountRecovery
    admin_user = make_user("admin")
    admin = as_user(admin_user)
    admin.post(f"/admin/users/{admin_user.id}/recovery")
    assert AccountRecovery.query.count() == 0


def test_non_admin_cannot_issue_recovery(make_user, as_user):
    custodian = as_user(make_user("custodian"))
    target = make_user("examiner")
    assert custodian.post(f"/admin/users/{target.id}/recovery").status_code == 403


# ---------- master key rotation ----------

def test_key_rotation(app, make_user):
    import pyotp

    from app import crypto
    from app.auth.models import User
    from app.extensions import db
    from conftest import totp_secret
    user = make_user()
    secret = totp_secret(user)
    old_key = app.config["DATA_ENCRYPTION_KEY"]
    old_token = user.totp_secret_enc
    assert old_token.startswith("v1:" + crypto.key_id(bytes.fromhex(old_key)))

    new_key = "11" * 32
    app.config["DATA_ENCRYPTION_KEY"] = new_key
    app.config["DATA_ENCRYPTION_KEYS_OLD"] = old_key
    assert crypto.decrypt(old_token, f"totp:{user.id}") == secret       # old values still readable
    assert crypto.needs_rewrap(old_token)

    result = app.test_cli_runner().invoke(args=["rotate-keys"])
    assert "Re-encrypted 1 values" in result.output
    db.session.refresh(user)
    assert not crypto.needs_rewrap(user.totp_secret_enc)

    app.config["DATA_ENCRYPTION_KEYS_OLD"] = ""                         # old key retired
    assert totp_secret(user) == secret
    with pytest.raises(ValueError):
        crypto.decrypt(old_token, f"totp:{user.id}")                     # old ciphertext now useless


def test_ciphertext_bound_to_its_record(app):
    from app import crypto
    token = crypto.encrypt("JBSWY3DPEHPK3PXP", "totp:1")
    with pytest.raises(ValueError):
        crypto.decrypt(token, "totp:2")


def test_verify_audit_cli(app):
    from app.audit import record
    record("test.event")
    result = app.test_cli_runner().invoke(args=["verify-audit"])
    assert result.exit_code == 0 and "OK" in result.output


def test_seal_rejects_non_hex_input():
    from app.seal import seal
    assert str(seal('"><script>alert(1)</script>' + "a" * 40)) == ""
    assert str(seal("not-a-hash")) == ""
    assert "<svg" in str(seal("ab" * 32))
