import json
import os
import re
from datetime import datetime, timezone
from html import escape
from urllib.parse import urljoin
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from flask import current_app, url_for
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from ..extensions import db
from ..models import LoginLog, User


def _serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"])


def generate_email_token(email: str) -> str:
    salt = current_app.config["SECURITY_PASSWORD_SALT"]
    return _serializer().dumps({"email": email, "purpose": "verify_email"}, salt=salt)


def verify_email_token(token: str, max_age: int = 86400) -> str | None:
    salt = current_app.config["SECURITY_PASSWORD_SALT"]
    try:
        data = _serializer().loads(token, salt=salt, max_age=max_age)
    except (SignatureExpired, BadSignature):
        return None
    if data.get("purpose") != "verify_email":
        return None
    return data.get("email")


def generate_reset_token(user: User) -> str:
    salt = f"{current_app.config['SECURITY_PASSWORD_SALT']}:reset"
    payload = {
        "uid": user.id,
        "ver": user.password_reset_version,
        "purpose": "reset_password",
    }
    return _serializer().dumps(payload, salt=salt)


def verify_reset_token(token: str, max_age: int = 3600) -> User | None:
    salt = f"{current_app.config['SECURITY_PASSWORD_SALT']}:reset"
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


def _log_resend_rejection(exc: HTTPError) -> None:
    """Log useful Resend error metadata without exposing credentials or message links."""
    try:
        body = exc.read()
    except OSError:
        body = b""

    try:
        details = json.loads(body.decode("utf-8", errors="replace")) if body else {}
    except (TypeError, ValueError):
        details = {}

    if not isinstance(details, dict):
        details = {}
    error_details = details.get("error")
    if isinstance(error_details, dict):
        details = {**details, **error_details}

    error_name = details.get("name") or details.get("type") or "unknown_error"
    message = details.get("message") or details.get("error_description")
    if not message:
        # A non-JSON or empty response is still useful to distinguish in the logs.
        message = body.decode("utf-8", errors="replace").strip() or "Response body was empty."

    # Avoid putting personal addresses, URLs, or long token-like values in logs.
    message = re.sub(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", "[email]", str(message), flags=re.I)
    message = re.sub(r"https?://\S+", "[url]", message)
    message = re.sub(r"\b[A-Za-z0-9_-]{40,}\b", "[redacted]", message)

    content_type = exc.headers.get("Content-Type", "unknown") if exc.headers else "unknown"
    request_id = "not provided"
    if exc.headers:
        request_id = (
            exc.headers.get("x-resend-id")
            or exc.headers.get("x-request-id")
            or exc.headers.get("cf-ray")
            or "not provided"
        )
    current_app.logger.error(
        "Resend rejected email (HTTP %s; %s; content-type=%s; body-bytes=%s; request-id=%s): %s",
        exc.code,
        str(error_name)[:80],
        str(content_type)[:100],
        len(body),
        str(request_id)[:100],
        message[:500],
    )


def _send_email(to_email: str, subject: str, html: str) -> bool:
    """Send an email through Resend. Never log API credentials or message links."""
    api_key = os.environ.get("RESEND_API_KEY")
    from_email = os.environ.get("MAIL_FROM", "onboarding@resend.dev")
    if not api_key:
        current_app.logger.error("Email delivery unavailable: RESEND_API_KEY is not configured.")
        return False

    payload = {
        "from": from_email,
        "to": [to_email],
        "subject": subject,
        "html": html,
    }
    request = Request(
        "https://api.resend.com/emails",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "project16thsem/1.0 (transactional email)",
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=10) as response:
            if 200 <= response.status < 300:
                current_app.logger.info("Email accepted by Resend.")
                return True
            current_app.logger.error("Resend returned HTTP status %s.", response.status)
    except HTTPError as exc:
        _log_resend_rejection(exc)
    except (URLError, TimeoutError, OSError) as exc:
        current_app.logger.error("Email delivery request failed: %s", type(exc).__name__)
    return False


def _absolute_email_url(endpoint: str, **values: str) -> str:
    """Build email links from the configured trusted app URL, never the request Host."""
    path = url_for(endpoint, _external=False, **values)
    base_url = current_app.config["PUBLIC_APP_URL"].rstrip("/") + "/"
    return urljoin(base_url, path.lstrip("/"))


def send_verification_email(user: User) -> bool:
    token = generate_email_token(user.email)
    link = escape(_absolute_email_url("auth.verify_email", token=token), quote=True)
    html = (
        "<p>Thanks for registering.</p>"
        "<p>Please verify your email address by clicking the link below:</p>"
        f'<p><a href="{link}">Verify my email address</a></p>'
        "<p>This link expires in 24 hours. If you did not create this account, "
        "you can ignore this email.</p>"
    )
    return _send_email(user.email, "Verify your email address", html)


def send_reset_email(user: User) -> bool:
    token = generate_reset_token(user)
    link = escape(_absolute_email_url("auth.reset_password", token=token), quote=True)
    html = (
        "<p>A password reset was requested for your account.</p>"
        f'<p><a href="{link}">Reset my password</a></p>'
        "<p>This link expires in one hour. If you did not request this, "
        "you can ignore this email.</p>"
    )
    return _send_email(user.email, "Reset your password", html)


def record_login_attempt(user: User, status: str) -> None:
    log = LoginLog(user_id=user.id, status=status)
    if status == "SUCCESS":
        user.last_login_at = datetime.now(timezone.utc)
    db.session.add(log)
    db.session.commit()
