"""Agent management business operations."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import anyio
from fastapi import Request
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import ConflictError, NotFoundError
from app.core.security import fingerprint_api_key, generate_api_key
from app.models.agent import Agent
from app.models.user import User
from app.repositories.agents import get_agent, list_agents
from app.repositories.security_events import append_security_event
from app.schemas.agents import AgentCreate, AgentUpdate, SuspensionRequest


async def create_agent(
    session: AsyncSession, user: User, body: AgentCreate, request: Request | None = None
) -> tuple[Agent, str]:
    raw_key, key_hash = await anyio.to_thread.run_sync(generate_api_key)
    key_fingerprint = fingerprint_api_key(raw_key)

    agent = Agent(
        name=body.name,
        description=body.description,
        owner_id=user.id,
        organization_id=user.organization_id,
        api_key_hash=key_hash,
        api_key_fingerprint=key_fingerprint,
        metadata_json=body.metadata,
    )
    session.add(agent)
    try:
        await session.flush()
    except IntegrityError as exc:
        await session.rollback()
        raise ConflictError(
            "An agent with this name is already registered to your account."
        ) from exc
    await append_security_event(
        session,
        event_type="AGENT_REGISTERED",
        severity="MEDIUM",
        metadata_json={"agent_name": agent.name},
        actor_user_id=user.id,
        agent_id=agent.id,
        request_id=getattr(getattr(request, "state", None), "request_id", None),
        source_ip=request.client.host if request and request.client else None,
    )
    return agent, raw_key


async def list_owned_agents(
    session: AsyncSession, user: User, page: int, page_size: int, search: str | None = None
) -> tuple[list[Agent], int]:
    return await list_agents(
        session, user.id, (page - 1) * page_size, page_size, search, user.organization_id
    )


async def update_agent(
    session: AsyncSession,
    user: User,
    agent_id: uuid.UUID,
    body: AgentUpdate,
    request: Request | None = None,
) -> Agent:
    agent = await get_agent(session, user.id, agent_id, user.organization_id)
    if agent is None:
        raise NotFoundError()
    for name, value in body.model_dump(exclude_unset=True).items():
        if name in {"name", "metadata"} and value is None:
            continue
        setattr(agent, "metadata_json" if name == "metadata" else name, value)
    try:
        await session.flush()
    except IntegrityError as exc:
        await session.rollback()
        raise ConflictError(
            "An agent with this name is already registered to your account."
        ) from exc
    await append_security_event(
        session,
        event_type="AGENT_METADATA_UPDATED",
        severity="LOW",
        metadata_json={"changed_fields": sorted(body.model_dump(exclude_unset=True))},
        actor_user_id=user.id,
        agent_id=agent.id,
        request_id=getattr(getattr(request, "state", None), "request_id", None),
        source_ip=request.client.host if request and request.client else None,
    )
    return agent


async def set_suspension(
    session: AsyncSession,
    user: User,
    agent_id: uuid.UUID,
    body: SuspensionRequest,
    request: Request,
    suspended: bool,
) -> Agent:
    agent = await get_agent(session, user.id, agent_id, user.organization_id)
    if agent is None:
        raise NotFoundError()
    agent.is_suspended = suspended
    agent.suspension_reason = body.reason if suspended else None
    agent.suspended_at = datetime.now(UTC) if suspended else None
    agent.suspended_by_id = user.id if suspended else None
    await append_security_event(
        session,
        event_type="AGENT_SUSPENDED" if suspended else "AGENT_RESUMED",
        severity="HIGH" if suspended else "MEDIUM",
        metadata_json={"agent_name": agent.name},
        actor_user_id=user.id,
        agent_id=agent.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=request.client.host if request.client else None,
    )
    await session.flush()
    return agent


async def deactivate_agent(
    session: AsyncSession, user: User, agent_id: uuid.UUID, request: Request
) -> None:
    agent = await get_agent(session, user.id, agent_id, user.organization_id)
    if agent is None:
        raise NotFoundError()
    agent.is_active = False
    await append_security_event(
        session,
        event_type="AGENT_DEACTIVATED",
        severity="HIGH",
        metadata_json={"agent_name": agent.name},
        actor_user_id=user.id,
        agent_id=agent.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=request.client.host if request.client else None,
    )
