"""Add indexed fingerprints for bounded agent API-key lookup.

Revision ID: 0003_agent_key_fingerprint
Revises: 0002_security_data_model
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0003_agent_key_fingerprint"
down_revision = "0002_security_data_model"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Legacy raw keys cannot be recovered from Argon2 hashes. Such agents must
    # rotate keys once after migration before using the gateway.
    op.add_column(
        "agents",
        sa.Column("api_key_fingerprint", sa.String(length=64), nullable=True),
    )
    op.create_index(
        "ix_agents_api_key_fingerprint",
        "agents",
        ["api_key_fingerprint"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index("ix_agents_api_key_fingerprint", table_name="agents")
    op.drop_column("agents", "api_key_fingerprint")
