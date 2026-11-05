"""Add policy tenancy, immutable policy baselines, and approval binding.

Revision ID: 0005_gateway_enforcement
Revises: 0004_organizations
Create Date: 2026-11-02

This migration is additive. It preserves every existing table/column and
backfills the policy version rows required by the gateway evaluator.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0005_gateway_enforcement"
down_revision = "0004_organizations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # ---------------------------------------------------------------
    # Policies become tenant-scoped. NULL means a global policy, which is
    # only evaluated for agents whose organization is also NULL.
    # ---------------------------------------------------------------
    op.add_column(
        "policies", sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=True)
    )
    op.execute(
        "UPDATE policies SET organization_id = users.organization_id "
        "FROM users WHERE policies.created_by_id = users.id"
    )
    op.create_foreign_key(
        "fk_policies_organization_id",
        "policies",
        "organizations",
        ["organization_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_index("ix_policies_organization_id", "policies", ["organization_id"])

    # ---------------------------------------------------------------
    # Explicit execution adapter mapping. NULL falls back to the tool name.
    # ---------------------------------------------------------------
    op.add_column("tools", sa.Column("adapter", sa.String(length=100), nullable=True))

    # ---------------------------------------------------------------
    # Approval binding. Every approval must be tied to the exact agent,
    # tool, argument fingerprint, correlation id, and policy version that
    # produced it. consumed_at/execution_tool_call_event_id enforce
    # at-most-once execution.
    # ---------------------------------------------------------------
    op.add_column(
        "approval_requests", sa.Column("agent_id", postgresql.UUID(as_uuid=True), nullable=True)
    )
    op.add_column(
        "approval_requests", sa.Column("tool_id", postgresql.UUID(as_uuid=True), nullable=True)
    )
    op.add_column(
        "approval_requests", sa.Column("arguments_hash", sa.String(length=64), nullable=True)
    )
    op.add_column("approval_requests", sa.Column("request_id", sa.String(length=64), nullable=True))
    op.add_column(
        "approval_requests",
        sa.Column("policy_version_id", postgresql.UUID(as_uuid=True), nullable=True),
    )
    op.add_column(
        "approval_requests", sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        "approval_requests",
        sa.Column("execution_tool_call_event_id", postgresql.UUID(as_uuid=True), nullable=True),
    )

    op.execute(
        "UPDATE approval_requests AS a "
        "SET agent_id = e.agent_id, tool_id = e.tool_id, "
        "arguments_hash = e.arguments_hash, request_id = e.request_id, "
        "policy_version_id = e.matched_policy_version_id "
        "FROM tool_call_events AS e WHERE a.tool_call_event_id = e.id"
    )
    op.execute(
        "UPDATE approval_requests SET arguments_hash = repeat('0', 64) "
        "WHERE arguments_hash IS NULL"
    )
    op.alter_column("approval_requests", "agent_id", nullable=False)
    op.alter_column("approval_requests", "arguments_hash", nullable=False)

    op.create_foreign_key(
        "fk_approval_requests_agent_id",
        "approval_requests",
        "agents",
        ["agent_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_approval_requests_tool_id",
        "approval_requests",
        "tools",
        ["tool_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_approval_requests_policy_version_id",
        "approval_requests",
        "policy_versions",
        ["policy_version_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_approval_requests_execution_event_id",
        "approval_requests",
        "tool_call_events",
        ["execution_tool_call_event_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_index("ix_approval_requests_agent_id", "approval_requests", ["agent_id"])
    op.create_index(
        "ix_approval_requests_policy_version_id", "approval_requests", ["policy_version_id"]
    )
    op.create_unique_constraint(
        "uq_approval_requests_execution_event",
        "approval_requests",
        ["execution_tool_call_event_id"],
    )
    op.create_check_constraint(
        "ck_approval_requests_consumed_has_execution",
        "approval_requests",
        "consumed_at IS NULL OR execution_tool_call_event_id IS NOT NULL",
    )

    # ---------------------------------------------------------------
    # Establish immutable version baselines for policies created before the
    # authoring API existed. The append-only trigger permits INSERT.
    # ---------------------------------------------------------------
    op.execute(
        """
        INSERT INTO policy_versions
            (id, policy_id, version_number, snapshot_json, created_by_id, created_at)
        SELECT
            gen_random_uuid(),
            p.id,
            1,
            jsonb_build_object(
                'name', p.name,
                'description', p.description,
                'type', p.type::text,
                'effect', p.effect::text,
                'priority', p.priority,
                'conditions_json', p.conditions_json,
                'role_id', p.role_id,
                'tool_id', p.tool_id,
                'agent_id', p.agent_id,
                'organization_id', p.organization_id,
                'is_active', p.is_active
            ),
            p.created_by_id,
            now()
        FROM policies AS p
        WHERE NOT EXISTS (
            SELECT 1 FROM policy_versions AS v WHERE v.policy_id = p.id
        )
        """
    )


def downgrade() -> None:
    op.drop_constraint(
        "ck_approval_requests_consumed_has_execution",
        "approval_requests",
        type_="check",
    )
    op.drop_constraint("uq_approval_requests_execution_event", "approval_requests", type_="unique")
    op.drop_index("ix_approval_requests_policy_version_id", table_name="approval_requests")
    op.drop_index("ix_approval_requests_agent_id", table_name="approval_requests")
    op.drop_constraint(
        "fk_approval_requests_execution_event_id", "approval_requests", type_="foreignkey"
    )
    op.drop_constraint(
        "fk_approval_requests_policy_version_id", "approval_requests", type_="foreignkey"
    )
    op.drop_constraint("fk_approval_requests_tool_id", "approval_requests", type_="foreignkey")
    op.drop_constraint("fk_approval_requests_agent_id", "approval_requests", type_="foreignkey")
    op.drop_column("approval_requests", "execution_tool_call_event_id")
    op.drop_column("approval_requests", "consumed_at")
    op.drop_column("approval_requests", "policy_version_id")
    op.drop_column("approval_requests", "request_id")
    op.drop_column("approval_requests", "arguments_hash")
    op.drop_column("approval_requests", "tool_id")
    op.drop_column("approval_requests", "agent_id")

    op.drop_column("tools", "adapter")

    op.drop_index("ix_policies_organization_id", table_name="policies")
    op.drop_constraint("fk_policies_organization_id", "policies", type_="foreignkey")
    op.drop_column("policies", "organization_id")
