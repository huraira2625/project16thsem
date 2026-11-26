from flask import render_template, session
from ..auth.routes import login_required
from ..extensions import db
from ..models import LoginLog, User
from . import main_bp


@main_bp.route("/")
@main_bp.route("/dashboard")
@login_required
def dashboard():
    user = db.session.get(User, session["user_id"])
    recent_logs = (
        LoginLog.query.filter_by(user_id=user.id)
        .order_by(LoginLog.attempt_time.desc())
        .limit(10)
        .all()
    )
    return render_template("dashboard.html", user=user, logs=recent_logs)
