"""Step 2 security tests: authentication, 2FA, sessions, roles, invites."""
import re

import pyotp
import pytest

from app import create_app
from app.auth.models import Invite, User, UserSession
from app.extensions import db
from conftest import PASSWORD, totp_secret

PROTECTED = ["/", "/cases/", "/intake/", "/examine/", "/reports/", "/audit/", "/admin/", "/auth/account"]


# ---------- deny by default ----------

@pytest.mark.parametrize("path", PROTECTED)
def test_anonymous_is_sent_to_login(client, path):
    r = client.get(path)
    assert r.status_code == 302
    assert "/auth/login" in r.headers["Location"]


@pytest.mark.parametrize("path", ["/verify", "/health", "/auth/login"])
def test_public_pages_stay_public(client, path):
    assert client.get(path).status_code == 200


# ---------- passwords ----------

def test_passwords_stored_as_argon2id(make_user):
    user = make_user()
    assert user.password_hash.startswith("$argon2id$")
    assert PASSWORD not in user.password_hash


def test_wrong_password_gives_generic_error(client, make_user):
    user = make_user()
    r = client.post("/auth/login", data={"email": user.email, "password": "wrong password!!"},
                    follow_redirects=True)
    assert b"Incorrect email or password" in r.data


def test_unknown_email_gives_same_error(client):
    r = client.post("/auth/login", data={"email": "nobody@lab.test", "password": "whatever123456"},
                    follow_redirects=True)
    assert b"Incorrect email or password" in r.data


def test_lockout_after_repeated_failures(client, make_user, login):
    user = make_user()
    for _ in range(5):
        client.post("/auth/login", data={"email": user.email, "password": "wrong password!!"})
    db.session.refresh(user)
    assert user.is_locked()
    r = login(user)          # even the correct password is refused while locked
    assert b"Incorrect email or password" in client.get("/auth/login").data or r.status_code == 200
    assert client.get("/").status_code == 302


def test_disabled_user_cannot_sign_in(client, make_user, login):
    user = make_user(active=False)
    login(user)
    assert client.get("/").status_code == 302


# ---------- 2FA ----------

def test_password_alone_does_not_grant_access(client, make_user):
    user = make_user()
    r = client.post("/auth/login", data={"email": user.email, "password": PASSWORD})
    assert r.headers["Location"].endswith("/auth/2fa")
    r = client.get("/")
    assert r.status_code == 302 and r.headers["Location"].endswith("/auth/2fa")


def test_full_login_reaches_dashboard(client, make_user, login):
    user = make_user()
    login(user)
    r = client.get("/")
    assert r.status_code == 200
    assert user.name.encode() in r.data


def test_wrong_2fa_code_rejected(client, make_user):
    user = make_user()
    client.post("/auth/login", data={"email": user.email, "password": PASSWORD})
    client.post("/auth/2fa", data={"code": "000000"})
    assert client.get("/").status_code == 302


def test_2fa_code_cannot_be_replayed(app, make_user):
    user = make_user()
    code = pyotp.TOTP(totp_secret(user)).now()

    first = app.test_client()
    first.post("/auth/login", data={"email": user.email, "password": PASSWORD})
    first.post("/auth/2fa", data={"code": code})
    assert first.get("/").status_code == 200

    attacker = app.test_client()          # same code, a moment later
    attacker.post("/auth/login", data={"email": user.email, "password": PASSWORD})
    attacker.post("/auth/2fa", data={"code": code})
    assert attacker.get("/").status_code == 302


def test_new_user_must_enrol_2fa(client, make_user, login):
    user = make_user(enrolled=False)
    r = client.post("/auth/login", data={"email": user.email, "password": PASSWORD})
    assert r.headers["Location"].endswith("/auth/2fa/setup")
    login(user)
    db.session.refresh(user)
    assert user.mfa_enrolled
    assert client.get("/").status_code == 200


def test_totp_secret_encrypted_at_rest(make_user):
    user = make_user()
    secret = totp_secret(user)
    assert secret not in user.totp_secret_enc


# ---------- sessions ----------

def test_session_cookie_flags(client, make_user, login):
    user = make_user()
    client.post("/auth/login", data={"email": user.email, "password": PASSWORD})
    r = client.post("/auth/2fa", data={"code": pyotp.TOTP(totp_secret(user)).now()})
    cookie = r.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie


def test_session_token_changes_after_2fa(client, make_user):
    user = make_user()
    r1 = client.post("/auth/login", data={"email": user.email, "password": PASSWORD})
    r2 = client.post("/auth/2fa", data={"code": pyotp.TOTP(totp_secret(user)).now()})
    t1 = re.search(r"evitra_sid=([^;]+)", r1.headers["Set-Cookie"]).group(1)
    t2 = re.search(r"evitra_sid=([^;]+)", r2.headers["Set-Cookie"]).group(1)
    assert t1 != t2


def test_only_token_hash_is_stored(client, make_user, login):
    user = make_user()
    r = login(user)
    token = re.search(r"evitra_sid=([^;]+)", r.headers["Set-Cookie"]).group(1)
    assert UserSession.query.filter_by(token_hash=token).first() is None


def test_logout_kills_session_server_side(client, make_user, login):
    user = make_user()
    login(user)
    cookie = client.get_cookie("evitra_sid").value
    client.post("/auth/logout")
    client.set_cookie("evitra_sid", cookie)           # replay the old cookie
    assert client.get("/").status_code == 302


def test_disabling_user_ends_their_sessions(app, make_user, login, client):
    admin = make_user("admin")
    examiner = make_user("examiner")
    ex_client = app.test_client()
    ex_client.post("/auth/login", data={"email": examiner.email, "password": PASSWORD})
    ex_client.post("/auth/2fa", data={"code": pyotp.TOTP(totp_secret(examiner)).now()})
    assert ex_client.get("/examine/").status_code == 200

    login(admin)
    client.post(f"/admin/users/{examiner.id}/disable")
    assert ex_client.get("/examine/").status_code == 302


def test_idle_timeout(app, client, make_user, login):
    user = make_user()
    login(user)
    from datetime import timedelta
    sess = UserSession.query.filter_by(user_id=user.id, revoked_at=None, mfa_passed=True).one()
    sess.last_seen_at -= timedelta(minutes=app.config["SESSION_IDLE_MINUTES"] + 1)
    db.session.commit()
    assert client.get("/").status_code == 302


def test_open_redirect_blocked(client, make_user, login):
    user = make_user()
    client.get("/auth/login?next=//evil.example/phish")
    r = login(user)
    assert "evil.example" not in r.headers["Location"]


# ---------- roles (separation of duties) ----------

@pytest.mark.parametrize("role,path,expected", [
    ("examiner", "/examine/", 200),
    ("examiner", "/admin/", 403),
    ("examiner", "/audit/", 403),
    ("admin", "/admin/", 200),
    ("admin", "/examine/", 403),        # admin manages people, never evidence
    ("admin", "/reports/", 403),
    ("auditor", "/audit/", 200),
    ("auditor", "/examine/", 200),
    ("officer", "/intake/", 200),
    ("officer", "/reports/", 403),
    ("custodian", "/intake/", 200),
    ("custodian", "/examine/", 403),
    ("reviewer", "/reports/", 200),
    ("reviewer", "/intake/", 403),
])
def test_role_permissions(client, make_user, login, role, path, expected):
    login(make_user(role))
    assert client.get(path).status_code == expected


def test_nav_hides_modules_without_permission(client, make_user, login):
    login(make_user("examiner"))
    html = client.get("/").data
    assert b">Examine<" in html
    assert b">Admin<" not in html


def test_admin_cannot_disable_self(client, make_user, login):
    admin = make_user("admin")
    login(admin)
    client.post(f"/admin/users/{admin.id}/disable")
    db.session.refresh(admin)
    assert admin.is_active


# ---------- invites ----------

def _create_invite(client, email="new@forensiclab.in", role="reviewer"):
    r = client.post("/admin/invites", data={"email": email, "role": role})
    return re.search(r"(/auth/invite/[A-Za-z0-9_\-]+)", r.data.decode()).group(1)


def test_invite_flow(app, client, make_user, login):
    login(make_user("admin"))
    link = _create_invite(client)
    invite = Invite.query.one()
    assert link.rsplit("/", 1)[1] != invite.token_hash       # raw token never stored

    newbie = app.test_client()
    r = newbie.post(link, data={"name": "New Reviewer", "password": PASSWORD, "confirm": PASSWORD})
    assert r.status_code == 302
    user = User.query.filter_by(email="new@forensiclab.in").one()
    assert user.role == "reviewer" and not user.mfa_enrolled

    again = app.test_client().get(link)                       # single use
    assert again.status_code == 404


def test_invite_rejects_weak_password(app, client, make_user, login):
    login(make_user("admin"))
    link = _create_invite(client)
    app.test_client().post(link, data={"name": "Weak", "password": "short", "confirm": "short"})
    assert User.query.filter_by(email="new@forensiclab.in").first() is None


def test_expired_invite_rejected(app, client, make_user, login):
    from datetime import timedelta
    login(make_user("admin"))
    link = _create_invite(client)
    invite = Invite.query.one()
    invite.expires_at -= timedelta(days=2)
    db.session.commit()
    assert app.test_client().get(link).status_code == 404


def test_non_admin_cannot_create_invites(client, make_user, login):
    login(make_user("custodian"))
    r = client.post("/admin/invites", data={"email": "x@forensiclab.in", "role": "admin"})
    assert r.status_code == 403
    assert Invite.query.count() == 0


# ---------- CSRF ----------

def test_csrf_required_on_login():
    app = create_app("testing")
    app.config["WTF_CSRF_ENABLED"] = True
    with app.app_context():
        db.create_all()
        r = app.test_client().post("/auth/login", data={"email": "a@b.c", "password": "x"})
        assert r.status_code == 400
        db.drop_all()
