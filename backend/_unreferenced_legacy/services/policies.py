"""Policy administration and immutable version snapshots."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import ConflictError, InvalidRequestError, NotFoundError
from app.models.policy import Policy, PolicyVersion
from app.models.user import Role, User
from app.repositories.policies import (
    get_policy,
    get_policy_by_name,
    list_policies,
    list_policy_versions,
    next_version_number,
)
from app.repositories.security_events import append_security_event
from app.schemas.policies import PolicyCreate, PolicyFields, PolicyUpdate


def _snapshot(policy: Policy) -> dict[str, Any]:
    return {
        "name": policy.name,
        "description": policy.description,
        "type": policy.type.value,
        "effect": policy.effect.value,
        "priority": policy.priority,
        "role_id": policy.role_id,
        "tool_id": str(policy.tool_id) if policy.tool_id else None,
        "agent_id": str(policy.agent_id) if policy.agent_id else None,
        "conditions": policy.conditions_json,
        "is_active": policy.is_active,
    }


async def _ensure_references(session: AsyncSession, fields: PolicyFields) -> None:
    if fields.role_id is not None and await session.get(Role, fields.role_id) is None:
        raise InvalidRequestError("The selected role does not exist.")
    if fields.tool_id is not None:
        from app.models.tool import Tool

        tool = await session.get(Tool, fields.tool_id)
        if tool is None or not tool.is_active:
            raise InvalidRequestError("The selected tool is unavailable.")
    if fields.agent_id is not None:
        from app.models.agent import Agent

        agent = await session.get(Agent, fields.agent_id)
        if agent is None or not agent.is_active:
            raise InvalidRequestError("The selected agent is unavailable.")


async def _append_version(session: AsyncSession, policy: Policy, actor: User) -> None:
    await session.flush()
    session.add(
        PolicyVersion(
            policy_id=policy.id,
            version_number=await next_version_number(session, policy.id),
            snapshot_json=_snapshot(policy),
            created_by_id=actor.id,
        )
    )
    await session.flush()


async def create_policy(
    session: AsyncSession, actor: User, body: PolicyCreate, request: Request
) -> Policy:
    if await get_policy_by_name(session, body.name):
        raise ConflictError()
    await _ensure_references(session, body)
    policy = Policy(**body.model_dump())
    policy.created_by_id = actor.id
    session.add(policy)
    await session.flush()
    await _append_version(session, policy, actor)
    await append_security_event(
        session,
        event_type="POLICY_CREATED",
        severity="HIGH",
        metadata_json={"policy_id": str(policy.id), "policy_name": policy.name},
        actor_user_id=actor.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=request.client.host if request.client else None,
    )
    return policy


async def list_policy_page(
    session: AsyncSession,
    page: int,
    page_size: int,
    policy_type: Any,
    agent_id: uuid.UUID | None,
    tool_id: uuid.UUID | None,
    include_inactive: bool,
) -> tuple[list[Policy], int]:
    return await list_policies(
        session,
        (page - 1) * page_size,
        page_size,
        policy_type,
        agent_id,
        tool_id,
        include_inactive,
    )


async def get_policy_or_404(session: AsyncSession, policy_id: uuid.UUID) -> Policy:
    policy = await get_policy(session, policy_id)
    if policy is None:
        raise NotFoundError()
    return policy


async def get_policy_version_page(
    session: AsyncSession, policy_id: uuid.UUID, page: int, page_size: int
) -> tuple[list[PolicyVersion], int]:
    await get_policy_or_404(session, policy_id)
    return await list_policy_versions(session, policy_id, (page - 1) * page_size, page_size)


async def update_policy(
    session: AsyncSession,
    actor: User,
    policy_id: uuid.UUID,
    body: PolicyUpdate,
    request: Request,
) -> Policy:
    policy = await get_policy(session, policy_id, lock=True)
    if policy is None:
        raise NotFoundError()
    changes = body.model_dump(exclude_unset=True)
    merged = {
        "name": policy.name,
        "description": policy.description,
        "type": policy.type,
        "effect": policy.effect,
        "priority": policy.priority,
        "role_id": policy.role_id,
        "tool_id": policy.tool_id,
        "agent_id": policy.agent_id,
        "conditions_json": policy.conditions_json,
    }
    merged.update({key: value for key, value in changes.items() if key != "is_active"})
    try:
        validated = PolicyFields.model_validate(merged)
    except Exception as exc:
        raise InvalidRequestError("The resulting policy configuration is invalid.") from exc
    await _ensure_references(session, validated)
    for name, value in changes.items():
        setattr(policy, name, value)
    await _append_version(session, policy, actor)
    await append_security_event(
        session,
        event_type="POLICY_UPDATED",
        severity="HIGH",
        metadata_json={
            "policy_id": str(policy.id),
            "policy_name": policy.name,
            "changed_fields": sorted(changes),
        },
        actor_user_id=actor.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=request.client.host if request.client else None,
    )
    return policy


async def deactivate_policy(
    session: AsyncSession, actor: User, policy_id: uuid.UUID, request: Request
) -> Policy:
    policy = await get_policy(session, policy_id, lock=True)
    if policy is None:
        raise NotFoundError()
    if policy.is_active:
        policy.is_active = False
        await _append_version(session, policy, actor)
        await append_security_event(
            session,
            event_type="POLICY_DEACTIVATED",
            severity="HIGH",
            metadata_json={"policy_id": str(policy.id), "policy_name": policy.name},
            actor_user_id=actor.id,
            request_id=getattr(request.state, "request_id", None),
            source_ip=request.client.host if request.client else None,
        )
    return policy
