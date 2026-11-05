"""Policy authoring, immutable versioning, and gateway policy loading."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import ColumnElement, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import InvalidRequestError, NotFoundError
from app.models.agent import Agent
from app.models.policy import Policy, PolicyEffect, PolicyType, PolicyVersion
from app.models.tool import Tool
from app.models.user import Role, User
from app.policies.conditions import ConditionError, validate_conditions
from app.policies.evaluator import EvaluationResult, PolicyEvaluator, PolicySnapshot
from app.repositories.security_events import append_security_event


class PolicyLoadError(RuntimeError):
    """Raised when the active policy set cannot be evaluated safely."""


def _parse_effect(value: Any) -> PolicyEffect:
    if isinstance(value, PolicyEffect):
        return value
    normalized = str(value or "").upper()
    if normalized == "REQUIRE_APPROVAL":
        normalized = "PENDING_APPROVAL"
    try:
        return PolicyEffect(normalized)
    except ValueError as exc:
        raise InvalidRequestError("Unsupported policy effect.") from exc


def snapshot_payload(policy: Policy) -> dict[str, Any]:
    """Return the immutable JSON document stored for a policy revision."""

    def _id(value: uuid.UUID | None) -> str | None:
        return str(value) if value is not None else None

    return {
        "name": policy.name,
        "description": policy.description,
        "type": policy.type.value if isinstance(policy.type, PolicyType) else str(policy.type),
        "effect": policy.effect.value
        if isinstance(policy.effect, PolicyEffect)
        else str(policy.effect),
        "priority": policy.priority,
        "conditions_json": policy.conditions_json,
        "role_id": policy.role_id,
        "tool_id": _id(policy.tool_id),
        "agent_id": _id(policy.agent_id),
        "organization_id": _id(policy.organization_id),
        "is_active": policy.is_active,
    }


def snapshot_from_version(policy: Policy, version: PolicyVersion) -> PolicySnapshot:
    """Build the evaluation snapshot from the immutable version document."""
    data = version.snapshot_json or {}
    return PolicySnapshot(
        id=policy.id,
        version_id=version.id,
        name=str(data.get("name", policy.name)),
        effect=_parse_effect(data.get("effect", policy.effect)),
        priority=int(data.get("priority", policy.priority)),
        conditions_json=data.get("conditions_json", policy.conditions_json),
        is_active=bool(data.get("is_active", policy.is_active)),
        created_at=policy.created_at,
        organization_id=_as_uuid(data.get("organization_id", policy.organization_id)),
        agent_id=_as_uuid(data.get("agent_id", policy.agent_id)),
        tool_id=_as_uuid(data.get("tool_id", policy.tool_id)),
        role_id=data.get("role_id", policy.role_id),
    )


def _as_uuid(value: Any) -> uuid.UUID | None:
    if value is None or isinstance(value, uuid.UUID):
        return value
    try:
        return uuid.UUID(str(value))
    except (TypeError, ValueError):
        return None


async def _next_version_number(session: AsyncSession, policy_id: uuid.UUID) -> int:
    current = await session.scalar(
        select(func.max(PolicyVersion.version_number)).where(PolicyVersion.policy_id == policy_id)
    )
    return int(current or 0) + 1


async def write_version(session: AsyncSession, policy: Policy, actor: User) -> PolicyVersion:
    """Append a new immutable revision. Never mutates earlier versions."""
    version = PolicyVersion(
        policy_id=policy.id,
        version_number=await _next_version_number(session, policy.id),
        snapshot_json=snapshot_payload(policy),
        created_by_id=actor.id,
    )
    session.add(version)
    await session.flush()
    return version


def _policy_scope(user: User) -> ColumnElement[bool]:
    if user.organization_id is not None:
        return Policy.organization_id == user.organization_id
    return Policy.created_by_id == user.id


async def _validate_scope(
    session: AsyncSession,
    user: User,
    *,
    role_id: int | None,
    tool_id: uuid.UUID | None,
    agent_id: uuid.UUID | None,
) -> None:
    """Reject references to resources outside the actor's tenant."""
    if role_id is not None:
        role = await session.scalar(select(Role).where(Role.id == role_id))
        if role is None:
            raise NotFoundError("The referenced role does not exist.")
    if tool_id is not None:
        tool_scope = (
            or_(Tool.organization_id == user.organization_id, Tool.organization_id.is_(None))
            if user.organization_id is not None
            else Tool.owner_id == user.id
        )
        tool = await session.scalar(select(Tool).where(Tool.id == tool_id, tool_scope))
        if tool is None:
            raise NotFoundError("The referenced tool does not exist in your workspace.")
    if agent_id is not None:
        agent_scope = (
            or_(Agent.organization_id == user.organization_id, Agent.organization_id.is_(None))
            if user.organization_id is not None
            else Agent.owner_id == user.id
        )
        agent = await session.scalar(select(Agent).where(Agent.id == agent_id, agent_scope))
        if agent is None:
            raise NotFoundError("The referenced agent does not exist in your workspace.")


async def create_policy(
    session: AsyncSession,
    user: User,
    *,
    name: str,
    description: str | None,
    policy_type: PolicyType,
    effect: PolicyEffect,
    priority: int,
    conditions_json: dict[str, Any] | None,
    role_id: int | None,
    tool_id: uuid.UUID | None,
    agent_id: uuid.UUID | None,
    is_active: bool,
) -> Policy:
    try:
        validate_conditions(conditions_json)
    except ConditionError as exc:
        raise InvalidRequestError(f"Invalid policy conditions: {exc}") from exc
    await _validate_scope(session, user, role_id=role_id, tool_id=tool_id, agent_id=agent_id)
    if effect == PolicyEffect.PENDING_APPROVAL and conditions_json is not None:
        # Approval policies may carry conditions; nothing to enforce here.
        pass
    policy = Policy(
        name=name,
        description=description,
        type=policy_type,
        effect=effect,
        priority=priority,
        conditions_json=conditions_json,
        role_id=role_id,
        tool_id=tool_id,
        agent_id=agent_id,
        organization_id=user.organization_id,
        is_active=is_active,
        created_by_id=user.id,
    )
    session.add(policy)
    await session.flush()
    await write_version(session, policy, user)
    await append_security_event(
        session,
        event_type="POLICY_CREATED",
        severity="MEDIUM",
        metadata_json={
            "policy_id": str(policy.id),
            "effect": effect.value,
            "priority": priority,
            "scope": {
                "agent_id": str(agent_id) if agent_id else None,
                "tool_id": str(tool_id) if tool_id else None,
                "role_id": role_id,
            },
        },
        actor_user_id=user.id,
    )
    await session.commit()
    return policy


async def update_policy(
    session: AsyncSession,
    user: User,
    policy_id: uuid.UUID,
    changes: dict[str, Any],
) -> Policy:
    policy = await session.scalar(select(Policy).where(Policy.id == policy_id, _policy_scope(user)))
    if policy is None:
        raise NotFoundError()
    if "conditions_json" in changes and changes["conditions_json"] is not None:
        try:
            validate_conditions(changes["conditions_json"])
        except ConditionError as exc:
            raise InvalidRequestError(f"Invalid policy conditions: {exc}") from exc
    if "effect" in changes:
        changes["effect"] = _parse_effect(changes["effect"])
    await _validate_scope(
        session,
        user,
        role_id=changes.get("role_id", policy.role_id),
        tool_id=changes.get("tool_id", policy.tool_id),
        agent_id=changes.get("agent_id", policy.agent_id),
    )
    for field, value in changes.items():
        if hasattr(policy, field):
            setattr(policy, field, value)
    policy.updated_at = datetime.now(UTC)
    await write_version(session, policy, user)
    await append_security_event(
        session,
        event_type="POLICY_UPDATED",
        severity="MEDIUM",
        metadata_json={
            "policy_id": str(policy.id),
            "changed_fields": sorted(changes),
        },
        actor_user_id=user.id,
    )
    await session.commit()
    return policy


async def set_policy_active(
    session: AsyncSession, user: User, policy_id: uuid.UUID, active: bool
) -> Policy:
    policy = await session.scalar(select(Policy).where(Policy.id == policy_id, _policy_scope(user)))
    if policy is None:
        raise NotFoundError()
    if policy.conditions_json is not None:
        try:
            validate_conditions(policy.conditions_json)
        except ConditionError as exc:
            raise InvalidRequestError(f"Invalid policy conditions: {exc}") from exc
    policy.is_active = active
    policy.updated_at = datetime.now(UTC)
    await write_version(session, policy, user)
    await append_security_event(
        session,
        event_type="POLICY_ACTIVATED" if active else "POLICY_DEACTIVATED",
        severity="MEDIUM",
        metadata_json={"policy_id": str(policy.id)},
        actor_user_id=user.id,
    )
    await session.commit()
    return policy


async def list_policy_versions(
    session: AsyncSession, user: User, policy_id: uuid.UUID
) -> list[PolicyVersion]:
    policy = await session.scalar(select(Policy).where(Policy.id == policy_id, _policy_scope(user)))
    if policy is None:
        raise NotFoundError()
    return list(
        (
            await session.scalars(
                select(PolicyVersion)
                .where(PolicyVersion.policy_id == policy_id)
                .order_by(PolicyVersion.version_number.desc())
            )
        ).all()
    )


async def latest_version_map(
    session: AsyncSession, policy_ids: list[uuid.UUID]
) -> dict[uuid.UUID, PolicyVersion]:
    if not policy_ids:
        return {}
    versions = (
        await session.scalars(
            select(PolicyVersion)
            .where(PolicyVersion.policy_id.in_(policy_ids))
            .order_by(PolicyVersion.policy_id, PolicyVersion.version_number.desc())
        )
    ).all()
    result: dict[uuid.UUID, PolicyVersion] = {}
    for version in versions:
        result.setdefault(version.policy_id, version)
    return result


async def load_active_snapshots(
    session: AsyncSession,
    *,
    agent: Agent,
    tool: Tool,
    role_ids: list[int],
) -> list[PolicySnapshot]:
    """Load the active, applicable policy set for one gateway request.

    Any active applicable policy lacking an immutable revision raises
    ``PolicyLoadError`` so the gateway can fail closed.
    """
    organization_filter: ColumnElement[bool]
    if agent.organization_id is None:
        organization_filter = Policy.organization_id.is_(None)
    else:
        organization_filter = or_(
            Policy.organization_id.is_(None),
            Policy.organization_id == agent.organization_id,
        )
    role_filter = (
        Policy.role_id.is_(None)
        if not role_ids
        else or_(Policy.role_id.is_(None), Policy.role_id.in_(role_ids))
    )
    policies = list(
        (
            await session.scalars(
                select(Policy).where(
                    Policy.is_active.is_(True),
                    organization_filter,
                    or_(Policy.agent_id.is_(None), Policy.agent_id == agent.id),
                    or_(Policy.tool_id.is_(None), Policy.tool_id == tool.id),
                    role_filter,
                )
            )
        ).all()
    )
    versions = await latest_version_map(session, [policy.id for policy in policies])
    missing = [policy.id for policy in policies if policy.id not in versions]
    if missing:
        raise PolicyLoadError("Active policy is missing an immutable revision.")
    return [snapshot_from_version(policy, versions[policy.id]) for policy in policies]


def evaluate_snapshots(
    snapshots: list[PolicySnapshot], facts: dict[str, Any], request_id: str | None
) -> EvaluationResult:
    return PolicyEvaluator().evaluate(list(snapshots), facts, request_id=request_id)
