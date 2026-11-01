"""Shared read-only policy evaluation context builder."""

from __future__ import annotations

import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import NotFoundError, OwnershipError
from app.models.agent import Agent
from app.models.policy import Policy
from app.models.tool import Tool
from app.models.user import User
from app.policies.engine import DecisionResult, EvaluationContext, evaluate_policies
from app.repositories.policies import policies_for_gateway
from app.repositories.tools import get_agent_tool_permission
from app.repositories.users import get_user_by_id


async def evaluate_tool_request(
    session: AsyncSession,
    agent: Agent,
    tool: Tool,
    arguments: dict[str, object],
) -> tuple[DecisionResult, Policy | None]:
    owner = await get_user_by_id(session, agent.owner_id)
    if owner is None:
        raise RuntimeError("agent owner is missing")
    role_ids = frozenset(assignment.role_id for assignment in owner.user_roles)
    policies = await policies_for_gateway(session, agent.id, tool.id)
    if len(policies) > 1000:
        raise RuntimeError("policy evaluation set exceeds the configured bound")
    context = EvaluationContext(
        agent_id=str(agent.id),
        agent_name=agent.name,
        agent_metadata=agent.metadata_json,
        tool_id=str(tool.id),
        tool_name=tool.name,
        owner_id=str(owner.id),
        owner_roles=role_ids,
        arguments=arguments,
    )
    decision = evaluate_policies(policies, context)
    selected = next((policy for policy in policies if str(policy.id) == decision.policy_id), None)
    if decision.decision.value == "ALLOW":
        permission = await get_agent_tool_permission(session, agent.id, tool.id)
        if permission is None or not permission.is_allowed:
            from app.models.enums import GatewayDecision
            from app.policies.engine import DecisionResult

            return DecisionResult(GatewayDecision.DENY, None, "AGENT_TOOL_NOT_ALLOWLISTED"), None
    return decision, selected


async def simulate_policy_evaluation(
    session: AsyncSession,
    actor: User,
    agent_id: uuid.UUID,
    tool_id: uuid.UUID,
    arguments: dict[str, object],
) -> DecisionResult:
    from sqlalchemy import select

    agent = await session.scalar(
        select(Agent).where(Agent.id == agent_id, Agent.is_active.is_(True))
    )
    tool = await session.scalar(select(Tool).where(Tool.id == tool_id, Tool.is_active.is_(True)))
    if agent is None or tool is None:
        raise NotFoundError()
    roles = {assignment.role.name for assignment in actor.user_roles}
    if "super_admin" not in roles and agent.owner_id != actor.id:
        raise OwnershipError()
    decision, _ = await evaluate_tool_request(session, agent, tool, arguments)
    return decision
