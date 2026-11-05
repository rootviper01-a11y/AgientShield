"""Agent persistence operations, always scoped to the authenticated owner."""

from __future__ import annotations

import uuid

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent import Agent


async def list_agents(
    session: AsyncSession,
    owner_id: uuid.UUID,
    offset: int,
    limit: int,
    search: str | None = None,
    organization_id: uuid.UUID | None = None,
) -> tuple[list[Agent], int]:
    filters = [
        (Agent.organization_id == organization_id)
        if organization_id is not None
        else (Agent.owner_id == owner_id)
    ]
    if search:
        filters.append(or_(Agent.name.ilike(f"%{search}%"), Agent.description.ilike(f"%{search}%")))
    count = await session.scalar(select(func.count()).select_from(Agent).where(*filters))
    result = await session.execute(
        select(Agent)
        .where(*filters)
        .order_by(Agent.created_at.desc(), Agent.id)
        .offset(offset)
        .limit(limit)
    )
    return list(result.scalars()), int(count or 0)


async def get_agent(
    session: AsyncSession,
    owner_id: uuid.UUID,
    agent_id: uuid.UUID,
    organization_id: uuid.UUID | None = None,
) -> Agent | None:
    scope = (
        Agent.organization_id == organization_id
        if organization_id is not None
        else Agent.owner_id == owner_id
    )
    result = await session.execute(select(Agent).where(Agent.id == agent_id, scope))
    return result.scalar_one_or_none()


async def get_agent_by_key_fingerprint(
    session: AsyncSession,
    fingerprint: str,
) -> Agent | None:
    result = await session.execute(select(Agent).where(Agent.api_key_fingerprint == fingerprint))
    return result.scalar_one_or_none()
