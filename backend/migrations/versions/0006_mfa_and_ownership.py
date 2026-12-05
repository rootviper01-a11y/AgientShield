"""MFA (TOTP) fields, recovery codes, and admin account ownership.

Adds:
* ``users.mfa_secret`` / ``users.mfa_enabled`` — TOTP secret (base32) and state.
* ``users.mfa_last_timestep`` — last accepted TOTP counter for replay protection.
* ``mfa_recovery_codes`` — one-time-use recovery codes, stored hashed only.
* ``users.created_by_id`` — explicit ownership context for organization-less
  administrator accounts. NULL means platform-bootstrapped (super admin only).

All columns are nullable/additive: existing rows keep working, and existing
organization-less accounts become manageable only by super admins until an
owner is recorded (fail-closed default).
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0006_mfa_and_ownership"
down_revision = "d8fc72023ac6"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("mfa_secret", sa.String(64), nullable=True))
    op.add_column(
        "users",
        sa.Column("mfa_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.add_column("users", sa.Column("mfa_last_timestep", sa.BigInteger(), nullable=True))
    op.add_column(
        "users",
        sa.Column("created_by_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.create_foreign_key(
        "fk_users_created_by_id", "users", "users", ["created_by_id"], ["id"], ondelete="SET NULL"
    )
    op.create_index("ix_users_created_by_id", "users", ["created_by_id"])

    op.create_table(
        "mfa_recovery_codes",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "user_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("code_hash", sa.String(512), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_mfa_recovery_codes_user_id", "mfa_recovery_codes", ["user_id"])


def downgrade() -> None:
    op.drop_index("ix_mfa_recovery_codes_user_id", table_name="mfa_recovery_codes")
    op.drop_table("mfa_recovery_codes")
    op.drop_index("ix_users_created_by_id", table_name="users")
    op.drop_constraint("fk_users_created_by_id", "users", type_="foreignkey")
    op.drop_column("users", "created_by_id")
    op.drop_column("users", "mfa_last_timestep")
    op.drop_column("users", "mfa_enabled")
    op.drop_column("users", "mfa_secret")
