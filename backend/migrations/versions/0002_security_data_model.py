"""Add permissions, policy history, execution records, and security events.

Revision ID: 0002_security_data_model
Revises: 0001_initial_schema
Create Date: 2026-11-02
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0002_security_data_model"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


tool_execution_status = postgresql.ENUM(
    "QUEUED",
    "RUNNING",
    "SUCCEEDED",
    "FAILED",
    "CANCELLED",
    name="tool_execution_status",
    create_type=False,
)


def upgrade() -> None:
    bind = op.get_bind()
    tool_execution_status.create(bind, checkfirst=True)

    # Fix the missing FK declarations in the original ORM association table.
    op.create_foreign_key(
        "fk_user_roles_user_id_users",
        "user_roles",
        "users",
        ["user_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.create_foreign_key(
        "fk_user_roles_role_id_roles",
        "user_roles",
        "roles",
        ["role_id"],
        ["id"],
        ondelete="CASCADE",
    )

    op.create_check_constraint(
        "ck_agents_suspension_state",
        "agents",
        "(is_suspended = false AND suspended_at IS NULL AND suspension_reason IS NULL) "
        "OR (is_suspended = true AND suspended_at IS NOT NULL "
        "AND suspension_reason IS NOT NULL)",
    )

    # Audit rows are immutable; prevent FK actions from nulling their references.
    op.drop_constraint("tool_call_events_tool_id_fkey", "tool_call_events", type_="foreignkey")
    op.create_foreign_key(
        "fk_tool_call_events_tool_restrict",
        "tool_call_events",
        "tools",
        ["tool_id"],
        ["id"],
        ondelete="RESTRICT",
    )

    for table_name, column_name in (
        ("roles", "created_at"),
        ("roles", "updated_at"),
        ("user_roles", "created_at"),
        ("agent_tool_permissions", "created_at"),
    ):
        op.add_column(
            table_name,
            sa.Column(
                column_name,
                sa.DateTime(timezone=True),
                server_default=sa.text("now()"),
                nullable=False,
            ),
        )
    op.create_index("ix_user_roles_role_id", "user_roles", ["role_id"])
    op.create_index("ix_agent_tool_permissions_tool_id", "agent_tool_permissions", ["tool_id"])
    op.drop_constraint(
        "tool_call_events_matched_policy_id_fkey", "tool_call_events", type_="foreignkey"
    )
    op.create_foreign_key(
        "fk_tool_call_events_policy_restrict",
        "tool_call_events",
        "policies",
        ["matched_policy_id"],
        ["id"],
        ondelete="RESTRICT",
    )

    op.create_table(
        "role_permissions",
        sa.Column("role_id", sa.Integer(), nullable=False),
        sa.Column("resource", sa.String(length=100), nullable=False),
        sa.Column("permission", sa.String(length=100), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["role_id"], ["roles.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("role_id", "resource", "permission"),
    )

    op.create_table(
        "policy_versions",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("policy_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("version_number", sa.Integer(), nullable=False),
        sa.Column("snapshot_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("created_by_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("version_number > 0", name="ck_policy_versions_positive_version"),
        sa.ForeignKeyConstraint(["created_by_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["policy_id"], ["policies.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "policy_id", "version_number", name="uq_policy_versions_policy_version"
        ),
        sa.UniqueConstraint("id", "policy_id", name="uq_policy_versions_id_policy_id"),
    )
    op.create_index("ix_policy_versions_id", "policy_versions", ["id"])
    op.create_index("ix_policy_versions_policy_id", "policy_versions", ["policy_id"])
    op.create_index("ix_policy_versions_created_by_id", "policy_versions", ["created_by_id"])

    op.add_column(
        "tool_call_events",
        sa.Column("matched_policy_version_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.create_foreign_key(
        "fk_tool_call_events_policy_version_pair",
        "tool_call_events",
        "policy_versions",
        ["matched_policy_version_id", "matched_policy_id"],
        ["id", "policy_id"],
        ondelete="RESTRICT",
    )
    op.create_check_constraint(
        "ck_tool_call_events_policy_version_has_policy",
        "tool_call_events",
        "matched_policy_version_id IS NULL OR matched_policy_id IS NOT NULL",
    )
    op.create_index(
        "ix_tool_call_events_matched_policy_version_id",
        "tool_call_events",
        ["matched_policy_version_id"],
    )

    # The composite key lets ToolExecution reference only an ALLOW decision.
    op.create_unique_constraint(
        "uq_tool_call_events_id_decision", "tool_call_events", ["id", "decision"]
    )
    op.create_table(
        "tool_executions",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("tool_call_event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "authorized_decision",
            postgresql.ENUM(name="gatewaydecision", create_type=False),
            nullable=False,
            server_default=sa.text("'ALLOW'"),
        ),
        sa.Column(
            "status", tool_execution_status, nullable=False, server_default=sa.text("'QUEUED'")
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("result_hash", sa.String(length=64), nullable=True),
        sa.Column("error_code", sa.String(length=100), nullable=True),
        sa.CheckConstraint("authorized_decision = 'ALLOW'", name="ck_tool_executions_allow_only"),
        sa.CheckConstraint(
            "completed_at IS NULL OR started_at IS NOT NULL",
            name="ck_tool_executions_completion_requires_start",
        ),
        sa.ForeignKeyConstraint(
            ["tool_call_event_id", "authorized_decision"],
            ["tool_call_events.id", "tool_call_events.decision"],
            name="fk_tool_executions_authorized_call",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tool_call_event_id", name="uq_tool_executions_tool_call_event"),
    )
    op.create_index("ix_tool_executions_id", "tool_executions", ["id"])
    op.create_index("ix_tool_executions_status", "tool_executions", ["status"])

    op.create_table(
        "security_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("event_type", sa.String(length=100), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("actor_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("agent_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=True),
        sa.Column("source_ip", postgresql.INET(), nullable=True),
        sa.Column("metadata_json", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.CheckConstraint(
            "severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name="ck_security_events_severity",
        ),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["agent_id"], ["agents.id"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_security_events_id", "security_events", ["id"])
    op.create_index("ix_security_events_occurred_at", "security_events", ["occurred_at"])
    op.create_index("ix_security_events_event_type", "security_events", ["event_type"])
    op.create_index("ix_security_events_severity", "security_events", ["severity"])
    op.create_index("ix_security_events_actor_user_id", "security_events", ["actor_user_id"])
    op.create_index("ix_security_events_agent_id", "security_events", ["agent_id"])
    op.create_index("ix_security_events_request_id", "security_events", ["request_id"])

    # Protect append-only records even if an app grant is accidentally widened.
    op.execute(
        """
        CREATE FUNCTION reject_audit_mutation() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'table % is append-only', TG_TABLE_NAME
                USING ERRCODE = '55000';
        END;
        $$ LANGUAGE plpgsql
        """
    )
    for table_name in ("tool_call_events", "security_events", "policy_versions"):
        op.execute(
            f"CREATE TRIGGER {table_name}_append_only "
            f"BEFORE UPDATE OR DELETE ON {table_name} "
            "FOR EACH ROW EXECUTE FUNCTION reject_audit_mutation()"
        )

    op.execute(
        "REVOKE UPDATE, DELETE ON tool_call_events, security_events, policy_versions "
        "FROM agentshield"
    )


def downgrade() -> None:
    for table_name in ("tool_call_events", "security_events", "policy_versions"):
        op.execute(f"DROP TRIGGER {table_name}_append_only ON {table_name}")
    op.execute("DROP FUNCTION reject_audit_mutation()")

    op.drop_table("security_events")
    op.drop_index("ix_tool_executions_status", table_name="tool_executions")
    op.drop_index("ix_tool_executions_id", table_name="tool_executions")
    op.drop_table("tool_executions")
    op.drop_index("ix_tool_call_events_matched_policy_version_id", table_name="tool_call_events")
    op.drop_constraint(
        "fk_tool_call_events_policy_version_pair", "tool_call_events", type_="foreignkey"
    )
    op.drop_constraint(
        "ck_tool_call_events_policy_version_has_policy", "tool_call_events", type_="check"
    )
    op.drop_column("tool_call_events", "matched_policy_version_id")
    op.drop_constraint("uq_tool_call_events_id_decision", "tool_call_events", type_="unique")
    op.drop_index("ix_policy_versions_created_by_id", table_name="policy_versions")
    op.drop_index("ix_policy_versions_policy_id", table_name="policy_versions")
    op.drop_index("ix_policy_versions_id", table_name="policy_versions")
    op.drop_constraint("uq_policy_versions_id_policy_id", "policy_versions", type_="unique")
    op.drop_table("policy_versions")
    op.drop_table("role_permissions")
    op.drop_index("ix_agent_tool_permissions_tool_id", table_name="agent_tool_permissions")
    op.drop_index("ix_user_roles_role_id", table_name="user_roles")
    op.drop_column("agent_tool_permissions", "created_at")
    op.drop_column("user_roles", "created_at")
    op.drop_column("roles", "updated_at")
    op.drop_column("roles", "created_at")
    op.drop_constraint("ck_agents_suspension_state", "agents", type_="check")
    op.drop_constraint(
        "fk_tool_call_events_policy_restrict", "tool_call_events", type_="foreignkey"
    )
    op.create_foreign_key(
        "tool_call_events_matched_policy_id_fkey",
        "tool_call_events",
        "policies",
        ["matched_policy_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.drop_constraint("fk_tool_call_events_tool_restrict", "tool_call_events", type_="foreignkey")
    op.create_foreign_key(
        "tool_call_events_tool_id_fkey",
        "tool_call_events",
        "tools",
        ["tool_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.drop_constraint("fk_user_roles_role_id_roles", "user_roles", type_="foreignkey")
    op.drop_constraint("fk_user_roles_user_id_users", "user_roles", type_="foreignkey")
    tool_execution_status.drop(op.get_bind(), checkfirst=True)
