"""Persistence operations for registered tools and agent allowlists."""

from __future__ import annotations

import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.agent import Agent, AgentToolPermission
from app.models.tool import Tool


async def get_tool(session: AsyncSession, tool_id: uuid.UUID) -> Tool | None:
    return await session.get(Tool, tool_id)


async def get_tool_by_name(session: AsyncSession, name: str) -> Tool | None:
    result = await session.execute(select(Tool).where(Tool.name == name))
    return result.scalar_one_or_none()


async def list_tools(
    session: AsyncSession, offset: int, limit: int, active_only: bool = True
) -> tuple[list[Tool], int]:
    filters = [Tool.is_active.is_(True)] if active_only else []
    total = await session.scalar(select(func.count()).select_from(Tool).where(*filters))
    result = await session.execute(
        select(Tool).where(*filters).order_by(Tool.name, Tool.id).offset(offset).limit(limit)
    )
    return list(result.scalars()), int(total or 0)


async def get_owned_agent(
    session: AsyncSession, owner_id: uuid.UUID, agent_id: uuid.UUID
) -> Agent | None:
    result = await session.execute(
        select(Agent).where(
            Agent.id == agent_id,
            Agent.owner_id == owner_id,
            Agent.is_active.is_(True),
        )
    )
    return result.scalar_one_or_none()


async def get_agent_tool_permission(
    session: AsyncSession, agent_id: uuid.UUID, tool_id: uuid.UUID
) -> AgentToolPermission | None:
    return await session.get(AgentToolPermission, (agent_id, tool_id))
