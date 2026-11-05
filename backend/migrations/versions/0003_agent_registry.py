"""Add owner-scoped registry metadata and duplicate protection."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0003_agent_registry"
down_revision = "0002_security_data_model"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_unique_constraint("uq_agents_owner_name", "agents", ["owner_id", "name"])
    op.add_column("tools", sa.Column("owner_id", postgresql.UUID(as_uuid=True), nullable=True))
    op.create_foreign_key(
        "fk_tools_owner_id_users", "tools", "users", ["owner_id"], ["id"], ondelete="RESTRICT"
    )
    op.create_index("ix_tools_owner_id", "tools", ["owner_id"])


def downgrade() -> None:
    op.drop_index("ix_tools_owner_id", table_name="tools")
    op.drop_constraint("fk_tools_owner_id_users", "tools", type_="foreignkey")
    op.drop_column("tools", "owner_id")
    op.drop_constraint("uq_agents_owner_name", "agents", type_="unique")
