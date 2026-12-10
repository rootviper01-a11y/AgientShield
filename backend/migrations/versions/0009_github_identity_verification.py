"""Add GitHub installation ownership-verification columns.

STEP 7.2: an installation must be bound only after the initiating GitHub user is
independently verified (user-to-server OAuth) and shown to own the personal
account or actively administer the organization that owns the installation.

Adds three nullable, additive columns to ``github_installations``:
- ``github_user_id``: the verified GitHub actor's numeric id.
- ``ownership_verified_at``: when ownership was verified. NULL marks a legacy
  installation that has NOT been verified; the gateway refuses to execute
  through it until re-verification completes (no silent trust, no deletion).
- ``verification_method``: how ownership was proven (e.g. org admin membership).

Existing rows are left NULL (identifiably unverified) — never back-filled as
verified and never deleted. The migration is fully reversible.

Revision ID: 0009_github_identity
Revises: 0008_tenant_lifecycle
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

# Shortened from "0009_github_identity_verification" (33 chars): alembic stores the
# revision in alembic_version.version_num, a varchar(32), so the id must fit in 32.
revision = "0009_github_identity"
down_revision = "0008_tenant_lifecycle"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "github_installations",
        sa.Column("github_user_id", sa.BigInteger(), nullable=True),
    )
    op.add_column(
        "github_installations",
        sa.Column("ownership_verified_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "github_installations",
        sa.Column("verification_method", sa.String(length=50), nullable=True),
    )
    op.create_index(
        "ix_github_installations_ownership_verified_at",
        "github_installations",
        ["ownership_verified_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_github_installations_ownership_verified_at", table_name="github_installations"
    )
    op.drop_column("github_installations", "verification_method")
    op.drop_column("github_installations", "ownership_verified_at")
    op.drop_column("github_installations", "github_user_id")
