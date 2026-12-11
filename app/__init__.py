"""EviTra application factory."""
import logging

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
    from .main import bp as main_bp
    app.register_blueprint(main_bp)
    app.register_blueprint(admin_bp)

    from .auth import models  # noqa: F401  (register tables with SQLAlchemy / migrations)

    return app
