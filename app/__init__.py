import click
from flask import Flask
from sqlalchemy import text
from .config import Config
from .extensions import db, migrate, csrf


def create_app(config_class: type[Config] = Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_class)

    db.init_app(app)
    migrate.init_app(app, db)
    csrf.init_app(app)

    # Import models so SQLAlchemy and Alembic see them
    from . import models  # noqa: F401

    with app.app_context():
        db.create_all()

    from .auth import auth_bp
    from .main import main_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(main_bp)

    @app.cli.command("db-ping")
    def db_ping() -> None:
        """Check database connectivity."""
        db.session.execute(text("SELECT 1"))
        click.echo("Database connection OK.")

    return app