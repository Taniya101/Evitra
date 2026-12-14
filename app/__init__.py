"""EviTra application factory."""
import json
import logging
import os

from flask import Flask, Request
from werkzeug.middleware.proxy_fix import ProxyFix

from .config import CONFIGS, get_config, validate
from .errors import init_errors
from .extensions import csrf, db, limiter, migrate
from .security import init_security


class EviTraRequest(Request):
    """Uploads are buffered in EphemeralFiles, so plaintext evidence is never
    written to a temporary file on disk (see app/evidence/ephemeral.py)."""

    def _get_file_stream(self, total_content_length, content_type, filename=None, content_length=None):
        from .evidence.ephemeral import EphemeralFile
        return EphemeralFile()


def create_app(env: str | None = None) -> Flask:
    app = Flask(__name__)
    app.request_class = EviTraRequest
    cfg = get_config(env)
    app.config.from_object(cfg)
    app.config["EVITRA_ENV"] = next(k for k, v in CONFIGS.items() if v is cfg)
    validate(app)
    if not app.config.get("EVIDENCE_DIR"):
        app.config["EVIDENCE_DIR"] = os.path.join(app.instance_path, "evidence")

    # Free hosts run the app behind a proxy; trust exactly one hop so
    # request.is_secure and client IPs (for rate limits and audit) are correct.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    logging.basicConfig(level=logging.DEBUG if app.debug else logging.INFO)
    logging.getLogger("PIL").setLevel(logging.INFO)          # image library debug output is noise

    db.init_app(app)
    migrate.init_app(app, db)
    csrf.init_app(app)
    limiter.init_app(app)

    init_security(app)

    # Order matters: the auth guard must run before any page is served.
    from .auth import init_auth
    init_auth(app)
    init_errors(app)

    from .admin import bp as admin_bp
    from .analysis.routes import bp as examine_bp
    from .audit.routes import bp as audit_bp
    from .cases.routes import bp as cases_bp
    from .evidence.routes import bp as evidence_bp
    from .main import bp as main_bp
    from .reports.routes import bp as reports_bp
    from .search import bp as search_bp
    for blueprint in (main_bp, admin_bp, cases_bp, audit_bp, evidence_bp, examine_bp, search_bp, reports_bp):
        app.register_blueprint(blueprint)

    from .audit import details_items
    from .audit.cli import register_cli as register_audit_cli
    app.add_template_filter(details_items, "details_items")
    app.add_template_filter(json.loads, "fromjson")
    from .seal import seal
    app.add_template_filter(seal, "seal")
    from .formatting import bytesize, hexwrap
    app.add_template_filter(hexwrap, "hexwrap")
    app.add_template_filter(bytesize, "bytesize")
    register_audit_cli(app)
    from .demo import register_cli as register_demo_cli
    register_demo_cli(app)

    # Register every table with SQLAlchemy / migrations.
    from .analysis import models as _analysis_models  # noqa: F401
    from .audit import models as _audit_models  # noqa: F401
    from .auth import models as _auth_models  # noqa: F401
    from .cases import models as _case_models  # noqa: F401
    from .evidence import models as _evidence_models  # noqa: F401
    from .reports import models as _report_models  # noqa: F401

    return app
