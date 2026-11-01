"""Agent persistence operations, always scoped to the authenticated owner."""

from __future__ import annotations

import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent import Agent


async def list_agents(
    session: AsyncSession, owner_id: uuid.UUID, offset: int, limit: int
) -> tuple[list[Agent], int]:
    count = await session.scalar(
        select(func.count())
        .select_from(Agent)
        .where(Agent.owner_id == owner_id, Agent.is_active.is_(True))
    )
    result = await session.execute(
        select(Agent)
        .where(Agent.owner_id == owner_id, Agent.is_active.is_(True))
        .order_by(Agent.created_at.desc(), Agent.id)
        .offset(offset)
        .limit(limit)
    )
    return list(result.scalars()), int(count or 0)


async def get_agent(
    session: AsyncSession, owner_id: uuid.UUID, agent_id: uuid.UUID
) -> Agent | None:
    result = await session.execute(
        select(Agent).where(
            Agent.id == agent_id, Agent.owner_id == owner_id, Agent.is_active.is_(True)
        )
    )
    return result.scalar_one_or_none()


async def get_agent_by_key_fingerprint(session: AsyncSession, fingerprint: str) -> Agent | None:
    result = await session.execute(
        select(Agent).where(
            Agent.api_key_fingerprint == fingerprint,
        )
    )
    return result.scalar_one_or_none()
