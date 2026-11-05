"""Add organization tenant boundaries to registry records."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0004_organizations"
down_revision = "0003_agent_registry"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "organizations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )
    op.add_column(
        "users", sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True)
    )
    op.execute("UPDATE users SET organization_id = gen_random_uuid() WHERE organization_id IS NULL")
    op.execute(
        "INSERT INTO organizations (id, name) "
        "SELECT organization_id, 'Workspace ' || left(id::text, 8) FROM users"
    )
    op.create_foreign_key(
        "fk_users_organization_id",
        "users",
        "organizations",
        ["organization_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_index("ix_users_organization_id", "users", ["organization_id"])

    op.add_column(
        "agents", sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True)
    )
    op.execute(
        "UPDATE agents SET organization_id = users.organization_id "
        "FROM users WHERE agents.owner_id = users.id"
    )
    op.create_foreign_key(
        "fk_agents_organization_id",
        "agents",
        "organizations",
        ["organization_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_index("ix_agents_organization_id", "agents", ["organization_id"])

    op.add_column(
        "tools", sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True)
    )
    op.execute(
        "UPDATE tools SET organization_id = users.organization_id "
        "FROM users WHERE tools.owner_id = users.id"
    )
    op.create_foreign_key(
        "fk_tools_organization_id",
        "tools",
        "organizations",
        ["organization_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_index("ix_tools_organization_id", "tools", ["organization_id"])


def downgrade() -> None:
    op.drop_index("ix_tools_organization_id", table_name="tools")
    op.drop_constraint("fk_tools_organization_id", "tools", type_="foreignkey")
    op.drop_column("tools", "organization_id")
    op.drop_index("ix_agents_organization_id", table_name="agents")
    op.drop_constraint("fk_agents_organization_id", "agents", type_="foreignkey")
    op.drop_column("agents", "organization_id")
    op.drop_index("ix_users_organization_id", table_name="users")
    op.drop_constraint("fk_users_organization_id", "users", type_="foreignkey")
    op.drop_column("users", "organization_id")
    op.drop_table("organizations")
