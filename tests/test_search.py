"""Cross-case search: finds indicators across cases, never outside the user's scope."""
from app.audit.models import AuditEvent


def _seed(app):
    result = app.test_cli_runner().invoke(args=["seed-demo", "--password", "demo passphrase for evitra"])
    assert result.exit_code == 0, result.output


def _client(app, role):
    import pyotp

    from app.auth.models import User
    from conftest import totp_secret
    user = User.query.filter_by(email=f"{role}@demo.evitra.example").one()
    c = app.test_client()
    c.post("/auth/login", data={"email": user.email, "password": "demo passphrase for evitra"})
    c.post("/auth/2fa", data={"code": pyotp.TOTP(totp_secret(user)).now()})
    return c


def test_phone_number_links_two_cases(app):
    _seed(app)
    html = _client(app, "auditor").get("/search?q=7032119876").data.decode()
    assert "appears in 2 cases" in html
    assert "Sextortion" in html and "phishing" in html
    assert AuditEvent.query.filter_by(action="search.performed").count() == 1


def test_hash_prefix_finds_evidence(app):
    from app.evidence.models import Evidence
    _seed(app)
    ev = Evidence.query.first()
    html = _client(app, "auditor").get(f"/search?q={ev.sha256[:12]}").data.decode()
    assert ev.label in html


def test_search_respects_case_scope(app):
    _seed(app)
    # the second examiner is assigned to nothing, so must find nothing
    html = _client(app, "examiner2").get("/search?q=7032119876").data.decode()
    assert "EVT-" not in html


def test_like_wildcards_are_literal(app):
    _seed(app)
    html = _client(app, "auditor").get("/search?q=%25%25%25%25").data.decode()
    assert "appears in" not in html


def test_admin_cannot_search(app):
    _seed(app)
    assert _client(app, "admin").get("/search?q=7032119876").status_code == 403
