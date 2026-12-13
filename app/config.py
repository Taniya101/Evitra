"""Configuration — every value comes from the environment.

Nothing secret is ever written in this file. See `.env.example` for the
full list of variables. In production the app refuses to start if a
required secret is missing, rather than silently using a weak default.
"""
import os


def _bool(name: str, default: bool = False) -> bool:
    return os.environ.get(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


class Config:
    # --- Core ---
    SECRET_KEY = os.environ.get("SECRET_KEY")
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", "sqlite:///evitra-dev.db")
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # --- Evidence storage ---
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_UPLOAD_MB", "200")) * 1024 * 1024
    # Encrypted working copies live here — never inside the web root. Default: instance/evidence
    EVIDENCE_DIR = os.environ.get("EVIDENCE_DIR")

    # --- Session cookie (design doc §10.5) ---
    SESSION_COOKIE_HTTPONLY = True          # JavaScript cannot read the cookie
    SESSION_COOKIE_SECURE = True            # only sent over HTTPS
    SESSION_COOKIE_SAMESITE = "Lax"         # blocks most cross-site request forgery

    # --- Sign-in sessions (server-side, design doc §10.5) ---
    SESSION_IDLE_MINUTES = int(os.environ.get("SESSION_IDLE_MINUTES", "30"))
    SESSION_ABSOLUTE_HOURS = int(os.environ.get("SESSION_ABSOLUTE_HOURS", "12"))

    # --- Analysis sandbox (design doc §8, §10.3) ---
    ANALYSIS_WALL_SECONDS = int(os.environ.get("ANALYSIS_WALL_SECONDS", "60"))
    ANALYSIS_CPU_SECONDS = int(os.environ.get("ANALYSIS_CPU_SECONDS", "45"))
    ANALYSIS_MEMORY_MB = int(os.environ.get("ANALYSIS_MEMORY_MB", "1024"))

    # --- Authentication ---
    # 32-byte key (64 hex chars) that encrypts sensitive fields such as 2FA secrets.
    DATA_ENCRYPTION_KEY = os.environ.get("DATA_ENCRYPTION_KEY")
    # Previous keys, comma-separated — only needed while rotating (see app/crypto.py).
    DATA_ENCRYPTION_KEYS_OLD = os.environ.get("DATA_ENCRYPTION_KEYS_OLD", "")
    LOGIN_MAX_FAILURES = int(os.environ.get("LOGIN_MAX_FAILURES", "5"))
    LOCKOUT_MINUTES = int(os.environ.get("LOCKOUT_MINUTES", "15"))
    INVITE_HOURS = int(os.environ.get("INVITE_HOURS", "24"))
    RECOVERY_MINUTES = int(os.environ.get("RECOVERY_MINUTES", "60"))
    TOTP_ISSUER = os.environ.get("TOTP_ISSUER", "EviTra")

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
    DATA_ENCRYPTION_KEY = "00" * 32
    # CI also runs the suite against PostgreSQL by setting TEST_DATABASE_URL.
    SQLALCHEMY_DATABASE_URI = os.environ.get("TEST_DATABASE_URL", "sqlite:///:memory:")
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

    dek = app.config.get("DATA_ENCRYPTION_KEY") or ""
    try:
        valid_dek = len(bytes.fromhex(dek)) == 32
    except ValueError:
        valid_dek = False
    for old in filter(None, (k.strip() for k in (app.config.get("DATA_ENCRYPTION_KEYS_OLD") or "").split(","))):
        try:
            valid_dek = valid_dek and len(bytes.fromhex(old)) == 32
        except ValueError:
            valid_dek = False
    if not valid_dek:
        raise RuntimeError(
            "DATA_ENCRYPTION_KEY (and any DATA_ENCRYPTION_KEYS_OLD) must be 64 hex characters. Generate one with: "
            'python -c "import secrets; print(secrets.token_hex(32))"'
        )

    if not app.config.get("DEBUG") and not app.config.get("TESTING"):
        if app.config["SQLALCHEMY_DATABASE_URI"].startswith("sqlite"):
            raise RuntimeError("Production requires PostgreSQL (set DATABASE_URL).")
        if app.config.get("RATELIMIT_STORAGE_URI", "").startswith("memory://"):
            # Account lockouts live in the database and survive restarts; only the
            # per-IP request limits would reset. Shared storage keeps those too.
            app.logger.warning("RATELIMIT_STORAGE_URI is memory:// — per-IP rate limits reset on restart "
                               "and aren't shared between workers. Use redis:// in production.")
