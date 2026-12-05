"""Add tenant lifecycle status to organizations.

Introduces ``organizations.status`` (ACTIVE/SUSPENDED) so a tenant can be
suspended and reactivated. Existing tenants are backfilled to ACTIVE, preserving
all current behavior. The column is a constrained VARCHAR rather than a native
PostgreSQL enum so the migration is fully reversible without managing a type.

Revision ID: 0008_tenant_lifecycle
Revises: 0007_github_integration
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0008_tenant_lifecycle"
down_revision = "0007_github_integration"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "organizations",
        sa.Column("status", sa.String(length=20), nullable=False, server_default="ACTIVE"),
    )
    op.create_check_constraint(
        "ck_organizations_status",
        "organizations",
        "status IN ('ACTIVE', 'SUSPENDED')",
    )


def downgrade() -> None:
    op.drop_constraint("ck_organizations_status", "organizations", type_="check")
    op.drop_column("organizations", "status")
