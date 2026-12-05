"""Idempotent seeding of the GitHub tool catalog and default risk-tier policies.

Registration never grants execution: a seeded Tool is a global capability that an
administrator must still explicitly grant to an agent (AgentToolPermission), and
the gateway still evaluates policy, risk, approval, and resource binding.

Default tier policies (PART E), scoped per tool and configurable through the
existing policy architecture:
- LOW    -> ALLOW            (read-only repository/PR/issue metadata)
- MEDIUM -> PENDING_APPROVAL (create issues/comments/branches/PRs, file writes)
- HIGH   -> PENDING_APPROVAL (merge PRs, delete branches/files)

An operator can override any tier per tenant with a higher-priority policy via the
existing policy API. Nothing here is hardwired into the gateway. Seeding is additive
and idempotent: existing tools/policies are never mutated or duplicated.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.integrations.github.tools import GITHUB_TOOLS
from app.models.policy import Policy, PolicyEffect, PolicyType
from app.models.tool import Tool
from app.models.user import User
from app.policies.service import write_version
from app.repositories.security_events import append_security_event

__all__ = ["seed_github_catalog"]

_TIER_EFFECT = {
    "LOW": PolicyEffect.ALLOW,
    "MEDIUM": PolicyEffect.PENDING_APPROVAL,
    "HIGH": PolicyEffect.PENDING_APPROVAL,
}


def _policy_name(tool_name: str) -> str:
    return f"github-tier:{tool_name}"


async def seed_github_catalog(session: AsyncSession, actor: User) -> dict[str, Any]:
    """Create missing GitHub tools and their default tier policies (global scope)."""
    tools_created = 0
    policies_created = 0
    for name, spec in GITHUB_TOOLS.items():
        tool = await session.scalar(select(Tool).where(Tool.name == name))
        if tool is None:
            tool = Tool(
                name=name,
                description=spec.description,
                schema_json=spec.schema,
                adapter=name,
                owner_id=None,
                organization_id=None,
                is_active=True,
            )
            session.add(tool)
            await session.flush()
            tools_created += 1

        policy_name = _policy_name(name)
        existing = await session.scalar(
            select(Policy).where(Policy.name == policy_name, Policy.tool_id == tool.id)
        )
        if existing is not None:
            continue
        effect = _TIER_EFFECT[spec.tier]
        policy = Policy(
            name=policy_name,
            description=(
                f"Default {spec.tier}-risk tier for {name} ({effect.value}). "
                "Operator-configurable via the policy API."
            ),
            type=PolicyType.RBAC,
            effect=effect,
            priority=100,
            conditions_json=None,
            organization_id=None,
            tool_id=tool.id,
            agent_id=None,
            role_id=None,
            is_active=True,
            created_by_id=actor.id,
        )
        session.add(policy)
        await session.flush()
        await write_version(session, policy, actor)
        policies_created += 1

    await append_security_event(
        session,
        event_type="GITHUB_CATALOG_SEEDED",
        severity="MEDIUM",
        metadata_json={
            "tools_created": tools_created,
            "policies_created": policies_created,
            "catalog_size": len(GITHUB_TOOLS),
        },
        actor_user_id=actor.id,
    )
    await session.commit()
    return {
        "tools_created": tools_created,
        "policies_created": policies_created,
        "catalog_size": len(GITHUB_TOOLS),
    }
