"""Configuration — every value comes from the environment.

Nothing secret is ever written in this file. See `.env.example` for the
full list of variables. In production the app refuses to start if a
required secret is missing, rather than silently using a weak default.
"""
import os
from datetime import timedelta


def _bool(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


class Config:
    # --- Core ---
    SECRET_KEY = os.environ.get("SECRET_KEY")
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "sqlite:///evitra-dev.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # --- Uploads ---
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_UPLOAD_MB", "200")) * 1024 * 1024

    # --- Session cookie (design doc §10.5) ---
    SESSION_COOKIE_HTTPONLY = True          # JavaScript cannot read the cookie
    SESSION_COOKIE_SECURE = True            # only sent over HTTPS
    SESSION_COOKIE_SAMESITE = "Lax"         # blocks most cross-site request forgery
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=int(os.environ.get("SESSION_MINUTES", "30")))

    # --- CSRF ---
    WTF_CSRF_TIME_LIMIT = 3600

    # --- Rate limiting ---
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
    RATELIMIT_DEFAULT = "200 per hour"
    RATELIMIT_HEADERS_ENABLED = True

    # --- Security headers ---
    FORCE_HTTPS = _bool("FORCE_HTTPS", True)


class DevelopmentConfig(Config):
    DEBUG = True
    SESSION_COOKIE_SECURE = False           # local http://127.0.0.1
    FORCE_HTTPS = False


class TestingConfig(Config):
    TESTING = True
    # Fixed key used only by the automated tests, never in a real deployment.
    SECRET_KEY = "test-only-not-secret"  # nosec B105
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    WTF_CSRF_ENABLED = False
    SESSION_COOKIE_SECURE = False
    FORCE_HTTPS = False
    RATELIMIT_ENABLED = False


class ProductionConfig(Config):
    DEBUG = False


CONFIGS = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
}


def get_config(name: str | None = None) -> type[Config]:
    name = name or os.environ.get("EVITRA_ENV", "production")
    if name not in CONFIGS:
        raise RuntimeError(f"Unknown EVITRA_ENV '{name}'. Use one of: {', '.join(CONFIGS)}")
    return CONFIGS[name]


def validate(app) -> None:
    """Fail fast on unsafe configuration instead of running insecurely."""
    key = app.config.get("SECRET_KEY")
    if not key:
        if app.config.get("DEBUG"):
            # Dev convenience: random key per run (sessions reset on restart).
            app.config["SECRET_KEY"] = os.urandom(32).hex()
            app.logger.warning("SECRET_KEY not set — using a random development key.")
        else:
            raise RuntimeError("SECRET_KEY must be set in the environment.")
    elif not app.config.get("TESTING") and len(key) < 32:
        raise RuntimeError("SECRET_KEY must be at least 32 characters.")

    if not app.config.get("DEBUG") and not app.config.get("TESTING"):
        if app.config["SQLALCHEMY_DATABASE_URI"].startswith("sqlite"):
            raise RuntimeError("Production requires PostgreSQL (set DATABASE_URL).")
