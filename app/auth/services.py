from datetime import datetime, timezone
from flask import current_app, url_for
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from ..extensions import db
from ..models import LoginLog, User


def _serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"])


def generate_email_token(email: str) -> str:
    salt = current_app.config.get("SECURITY_PASSWORD_SALT", "email-verify-salt")
    return _serializer().dumps({"email": email, "purpose": "verify_email"}, salt=salt)


def verify_email_token(token: str, max_age: int = 86400) -> str | None:
    salt = current_app.config.get("SECURITY_PASSWORD_SALT", "email-verify-salt")
    try:
        data = _serializer().loads(token, salt=salt, max_age=max_age)
    except (SignatureExpired, BadSignature):
        return None
    if data.get("purpose") != "verify_email":
        return None
    return data.get("email")


def generate_reset_token(user: User) -> str:
    salt = f"{current_app.config.get('SECURITY_PASSWORD_SALT', 'email-verify-salt')}:reset"
    payload = {
        "uid": user.id,
        "ver": user.password_reset_version,
        "purpose": "reset_password",
    }
    return _serializer().dumps(payload, salt=salt)


def verify_reset_token(token: str, max_age: int = 3600) -> User | None:
    salt = f"{current_app.config.get('SECURITY_PASSWORD_SALT', 'email-verify-salt')}:reset"
    try:
        data = _serializer().loads(token, salt=salt, max_age=max_age)
    except (SignatureExpired, BadSignature):
        return None
    if data.get("purpose") != "reset_password":
        return None

    user = db.session.get(User, data.get("uid"))
    if not user or user.password_reset_version != data.get("ver"):
        return None
    return user


def send_verification_email(user: User) -> str:
    token = generate_email_token(user.email)
    link = url_for("auth.verify_email", token=token, _external=True)
    print(f"\n[VERIFY EMAIL] {user.email} -> {link}\n", flush=True)
    current_app.logger.info("Verification link for %s: %s", user.email, link)
    return link


def send_reset_email(user: User) -> str:
    token = generate_reset_token(user)
    link = url_for("auth.reset_password", token=token, _external=True)
    print(f"\n[RESET PASSWORD] {user.email} -> {link}\n", flush=True)
    current_app.logger.info("Password reset link for %s: %s", user.email, link)
    return link


def record_login_attempt(user: User, status: str) -> None:
    log = LoginLog(user_id=user.id, status=status)
    if status == "SUCCESS":
        user.last_login_at = datetime.now(timezone.utc)
    db.session.add(log)
    db.session.commit()