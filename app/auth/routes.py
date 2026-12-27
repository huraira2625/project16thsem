from datetime import datetime, timezone
from functools import wraps
from urllib.parse import urlsplit
from flask import flash, redirect, render_template, request, session, url_for
from sqlalchemy import or_
from ..extensions import db
from ..models import User
from . import auth_bp
from .services import (
    record_login_attempt,
    send_reset_email,
    send_verification_email,
    verify_email_token,
    verify_reset_token,
)


def _safe_next_url(target: str | None) -> str:
    """Allow only relative, same-origin paths; reject protocol-relative URLs."""
    fallback = url_for("main.dashboard")
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return fallback
    parsed = urlsplit(target)
    if parsed.scheme or parsed.netloc:
        return fallback
    return target


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please sign in to access that page.", "info")
            return redirect(url_for("auth.login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if len(username) < 3 or "@" not in email or len(password) < 8:
            flash(
                "Enter a valid username (3+ chars), email, and password (8+ chars).",
                "danger",
            )
            return render_template("auth/register.html")

        existing = User.query.filter(
            or_(User.email == email, User.username == username)
        ).first()
        if existing:
            flash("An account with that email or username already exists.", "danger")
            return render_template("auth/register.html")

        user = User(username=username, email=email)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        if send_verification_email(user):
            flash("Account created. Check your email for the verification link.", "success")
        else:
            flash(
                "Account created, but the verification email could not be sent. "
                "Please try resending it later.",
                "warning",
            )
        return redirect(url_for("auth.login"))

    return render_template("auth/register.html")


@auth_bp.route("/verify/<token>")
def verify_email(token: str):
    email = verify_email_token(token)
    if not email:
        flash("Verification link is invalid or has expired.", "danger")
        return redirect(url_for("auth.resend_verification"))

    user = User.query.filter_by(email=email).first()
    if user and not user.is_verified:
        user.is_verified = True
        user.verified_at = datetime.now(timezone.utc)
        db.session.commit()
        flash("Email verified. You can now sign in.", "success")
    elif user and user.is_verified:
        flash("Your email is already verified.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/resend-verification", methods=["GET", "POST"])
def resend_verification():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        user = User.query.filter_by(email=email).first()
        if user and not user.is_verified:
            send_verification_email(user)
        flash(
            "If an unverified account exists for that email, a verification email "
            "has been requested.",
            "info",
        )
        return redirect(url_for("auth.login"))
    return render_template("auth/resend_verification.html")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        identifier = request.form.get("identifier", "").strip().lower()
        password = request.form.get("password", "")
        remember = request.form.get("remember") == "on"

        user = User.query.filter(
            or_(User.email == identifier, User.username == identifier)
        ).first()

        if not user or not user.check_password(password):
            if user:
                record_login_attempt(user, "FAILED_WRONG_PASSWORD")
            flash("Invalid credentials.", "danger")
            return render_template("auth/login.html")

        if not user.is_verified:
            record_login_attempt(user, "FAILED_UNVERIFIED")
            flash("Please verify your email address before signing in.", "danger")
            return render_template("auth/login.html")

        session.clear()
        session["user_id"] = user.id
        session.permanent = remember
        record_login_attempt(user, "SUCCESS")

        next_url = _safe_next_url(request.args.get("next"))
        return redirect(next_url)

    return render_template("auth/login.html")


@auth_bp.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    flash("You have been signed out.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        user = User.query.filter_by(email=email).first()
        if user:
            send_reset_email(user)
        flash("If an account matches that email, a password reset link was requested.", "info")
        return redirect(url_for("auth.login"))
    return render_template("auth/forgot_password.html")


@auth_bp.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token: str):
    user = verify_reset_token(token)
    if not user:
        flash("Reset link is invalid or has expired.", "danger")
        return redirect(url_for("auth.forgot_password"))

    if request.method == "POST":
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        if len(password) < 8 or password != confirm:
            flash("Passwords must match and be at least 8 characters.", "danger")
            return render_template("auth/reset_password.html", token=token)

        user.set_password(password)
        user.password_reset_version += 1
        db.session.commit()
        flash("Password updated. Please sign in with your new password.", "success")
        return redirect(url_for("auth.login"))

    return render_template("auth/reset_password.html", token=token)
