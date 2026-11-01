"""Agent management business operations."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import anyio
from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import NotFoundError
from app.core.security import fingerprint_api_key, generate_api_key
from app.models.agent import Agent
from app.models.user import User
from app.repositories.agents import get_agent, list_agents
from app.repositories.security_events import append_security_event
from app.schemas.agents import AgentCreate, AgentUpdate, SuspensionRequest


async def create_agent(session: AsyncSession, user: User, body: AgentCreate) -> tuple[Agent, str]:
    raw_key, key_hash = await anyio.to_thread.run_sync(generate_api_key)
    agent = Agent(
        name=body.name,
        description=body.description,
        owner_id=user.id,
        api_key_hash=key_hash,
        api_key_fingerprint=fingerprint_api_key(raw_key),
        metadata_json=body.metadata,
    )
    session.add(agent)
    await session.flush()
    return agent, raw_key


async def list_owned_agents(
    session: AsyncSession, user: User, page: int, page_size: int
) -> tuple[list[Agent], int]:
    return await list_agents(session, user.id, (page - 1) * page_size, page_size)


async def update_agent(
    session: AsyncSession, user: User, agent_id: uuid.UUID, body: AgentUpdate
) -> Agent:
    agent = await get_agent(session, user.id, agent_id)
    if agent is None:
        raise NotFoundError()
    for name, value in body.model_dump(exclude_unset=True).items():
        if name in {"name", "metadata"} and value is None:
            continue
        setattr(agent, "metadata_json" if name == "metadata" else name, value)
    await session.flush()
    return agent


async def set_suspension(
    session: AsyncSession,
    user: User,
    agent_id: uuid.UUID,
    body: SuspensionRequest,
    request: Request,
    suspended: bool,
) -> Agent:
    agent = await get_agent(session, user.id, agent_id)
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
    agent = await get_agent(session, user.id, agent_id)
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
