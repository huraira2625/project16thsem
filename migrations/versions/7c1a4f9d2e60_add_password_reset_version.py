"""Add password reset token version to users.

Revision ID: 7c1a4f9d2e60
Revises: 38eb04855b2a
Create Date: 2026-12-26
"""
from alembic import op
import sqlalchemy as sa


revision = "7c1a4f9d2e60"
down_revision = "38eb04855b2a"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column(
        "users",
        sa.Column(
            "password_reset_version",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
    )


def downgrade():
    op.drop_column("users", "password_reset_version")
