"""initial schema

Revision ID: 001
Revises: 
Create Date: 2026-09-20
"""
from alembic import op
import sqlalchemy as sa

revision = "001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Core tables are created by create_schema() in database.py.
    # This migration documents the enterprise SaaS columns added to users.
    op.add_column("users", sa.Column("email_verified", sa.Boolean(), server_default="0"))
    op.add_column("users", sa.Column("email_verification_token", sa.String(255), server_default=""))
    op.add_column("users", sa.Column("mfa_enabled", sa.Boolean(), server_default="0"))
    op.add_column("users", sa.Column("mfa_secret_encrypted", sa.String(256), server_default=""))
    op.add_column("users", sa.Column("deletion_token", sa.String(255), server_default=""))
    op.add_column("users", sa.Column("deletion_requested_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    op.drop_column("users", "deletion_requested_at")
    op.drop_column("users", "deletion_token")
    op.drop_column("users", "mfa_secret_encrypted")
    op.drop_column("users", "mfa_enabled")
    op.drop_column("users", "email_verification_token")
    op.drop_column("users", "email_verified")
