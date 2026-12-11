"""EviTra application factory."""
import logging
import os

from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix

from .config import CONFIGS, get_config, validate
from .errors import init_errors
from .extensions import csrf, db, limiter, migrate
from .security import init_security


def create_app(env: str | None = None) -> Flask:
    app = Flask(__name__)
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
    from .audit.routes import bp as audit_bp
    from .cases.routes import bp as cases_bp
    from .evidence.routes import bp as evidence_bp
    from .main import bp as main_bp
    for blueprint in (main_bp, admin_bp, cases_bp, audit_bp, evidence_bp):
        app.register_blueprint(blueprint)

    from .audit import details_items
    app.add_template_filter(details_items, "details_items")

    # Register every table with SQLAlchemy / migrations.
    from .audit import models as _audit_models  # noqa: F401
    from .auth import models as _auth_models  # noqa: F401
    from .cases import models as _case_models  # noqa: F401
    from .evidence import models as _evidence_models  # noqa: F401

    return app
