import os

BASE_DIR = os.path.abspath(os.path.dirname(os.path.dirname(__file__)))


def _is_vercel() -> bool:
    return bool(os.environ.get("VERCEL") or os.environ.get("VERCEL_ENV"))


def _required_secret(name: str, development_default: str) -> str:
    value = os.environ.get(name)
    if value:
        return value
    if _is_vercel():
        raise RuntimeError(
            f"{name} must be configured in the Vercel project environment."
        )
    return development_default


def _normalize_db_url(url: str | None) -> str:
    if not url:
        if _is_vercel():
            raise RuntimeError(
                "DATABASE_URL must point to a managed, persistent database on Vercel. "
                "Serverless function filesystems are not durable database storage."
            )
        return f"sqlite:///{os.path.join(BASE_DIR, 'instance', 'dev_auth.db')}"
    if url.startswith("postgres://"):
        return url.replace("postgres://", "postgresql://", 1)
    return url


def _env_bool(name: str, default: bool = False) -> bool:
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


class Config:
    SECRET_KEY = _required_secret("SECRET_KEY", "local-development-secret-change-me")
    SECURITY_PASSWORD_SALT = _required_secret(
        "SECURITY_PASSWORD_SALT", "local-development-email-salt-change-me"
    )

    # Email links must use a configured trusted origin, never the incoming Host header.
    PUBLIC_APP_URL = os.environ.get(
        "PUBLIC_APP_URL",
        "https://project16thsem.vercel.app" if _is_vercel() else "http://localhost:5000",
    ).rstrip("/")

    SQLALCHEMY_DATABASE_URI = _normalize_db_url(os.environ.get("DATABASE_URL"))
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "pool_pre_ping": True,
        "pool_recycle": 300,
    }

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = _env_bool("SESSION_COOKIE_SECURE", default=_is_vercel())
    PERMANENT_SESSION_LIFETIME = 60 * 60 * 24 * 7  # 7 days
