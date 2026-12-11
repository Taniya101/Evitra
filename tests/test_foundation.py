"""Step 1 tests: app boots, headers are set, errors leak nothing, config is safe."""
import pytest

from app import create_app


@pytest.fixture
def client():
    app = create_app("testing")
    return app.test_client()


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.get_json() == {"status": "ok"}


def test_dashboard_page(client):
    r = client.get("/")
    assert r.status_code == 200
    assert b"EviTra" in r.data


@pytest.mark.parametrize("header,value", [
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
])
def test_security_headers(client, header, value):
    assert client.get("/").headers[header] == value


def test_csp_blocks_inline_scripts(client):
    csp = client.get("/").headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp
    assert "unsafe-inline" not in csp
    assert "frame-ancestors 'none'" in csp


def test_pages_not_cached(client):
    assert client.get("/").headers["Cache-Control"] == "no-store"


def test_404_is_generic(client):
    r = client.get("/does-not-exist")
    assert r.status_code == 404
    assert b"Traceback" not in r.data


def test_500_leaks_nothing():
    app = create_app("testing")
    app.config["PROPAGATE_EXCEPTIONS"] = False

    @app.get("/boom")
    def boom():
        raise RuntimeError("secret table name: evidence_keys")

    r = app.test_client().get("/boom")
    assert r.status_code == 500
    assert b"evidence_keys" not in r.data
    assert b"Traceback" not in r.data


def test_production_requires_secret_key(monkeypatch):
    monkeypatch.delenv("SECRET_KEY", raising=False)
    monkeypatch.setattr("app.config.Config.SECRET_KEY", None)
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app("production")


def test_production_rejects_short_secret_key(monkeypatch):
    monkeypatch.setattr("app.config.Config.SECRET_KEY", "short")
    with pytest.raises(RuntimeError, match="at least 32"):
        create_app("production")


def test_production_rejects_sqlite(monkeypatch):
    monkeypatch.setattr("app.config.Config.SECRET_KEY", "x" * 64)
    monkeypatch.setattr("app.config.Config.SQLALCHEMY_DATABASE_URI", "sqlite:///x.db")
    with pytest.raises(RuntimeError, match="PostgreSQL"):
        create_app("production")


def test_production_redirects_to_https(monkeypatch):
    monkeypatch.setattr("app.config.Config.SECRET_KEY", "x" * 64)
    monkeypatch.setattr("app.config.Config.SQLALCHEMY_DATABASE_URI", "postgresql+psycopg://u:p@localhost/db")
    app = create_app("production")
    r = app.test_client().get("/")
    assert r.status_code == 301
    assert r.headers["Location"].startswith("https://")


@pytest.mark.parametrize("path", ["/", "/cases", "/intake", "/examine", "/review", "/audit", "/verify", "/admin"])
def test_every_module_page_renders(client, path):
    r = client.get(path)
    assert r.status_code == 200
    assert b'class="module-tab active"' in r.data
