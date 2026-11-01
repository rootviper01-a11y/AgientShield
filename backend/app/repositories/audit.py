"""Bounded read queries for immutable decision and security logs."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enums import GatewayDecision
from app.models.security_event import SecurityEvent
from app.models.tool_call_event import ToolCallEvent


async def list_tool_call_events(
    session: AsyncSession,
    offset: int,
    limit: int,
    agent_id: uuid.UUID | None,
    tool_id: uuid.UUID | None,
    decision: GatewayDecision | None,
    date_from: datetime | None,
    date_to: datetime | None,
) -> tuple[list[ToolCallEvent], int]:
    filters = []
    if agent_id is not None:
        filters.append(ToolCallEvent.agent_id == agent_id)
    if tool_id is not None:
        filters.append(ToolCallEvent.tool_id == tool_id)
    if decision is not None:
        filters.append(ToolCallEvent.decision == decision)
    if date_from is not None:
        filters.append(ToolCallEvent.created_at >= date_from)
    if date_to is not None:
        filters.append(ToolCallEvent.created_at < date_to)
    total = await session.scalar(select(func.count()).select_from(ToolCallEvent).where(*filters))
    result = await session.execute(
        select(ToolCallEvent)
        .where(*filters)
        .order_by(ToolCallEvent.created_at.desc(), ToolCallEvent.id)
        .offset(offset)
        .limit(limit)
    )
    return list(result.scalars()), int(total or 0)


async def get_tool_call_event(session: AsyncSession, event_id: uuid.UUID) -> ToolCallEvent | None:
    return await session.get(ToolCallEvent, event_id)


async def list_security_events(
    session: AsyncSession,
    offset: int,
    limit: int,
    event_type: str | None,
    severity: str | None,
    actor_user_id: uuid.UUID | None,
    agent_id: uuid.UUID | None,
    date_from: datetime | None,
    date_to: datetime | None,
) -> tuple[list[SecurityEvent], int]:
    filters = []
    if event_type is not None:
        filters.append(SecurityEvent.event_type == event_type)
    if severity is not None:
        filters.append(SecurityEvent.severity == severity)
    if actor_user_id is not None:
        filters.append(SecurityEvent.actor_user_id == actor_user_id)
    if agent_id is not None:
        filters.append(SecurityEvent.agent_id == agent_id)
    if date_from is not None:
        filters.append(SecurityEvent.occurred_at >= date_from)
    if date_to is not None:
        filters.append(SecurityEvent.occurred_at < date_to)
    total = await session.scalar(select(func.count()).select_from(SecurityEvent).where(*filters))
    result = await session.execute(
        select(SecurityEvent)
        .where(*filters)
        .order_by(SecurityEvent.occurred_at.desc(), SecurityEvent.id)
        .offset(offset)
        .limit(limit)
    )
    return list(result.scalars()), int(total or 0)


async def get_security_event(session: AsyncSession, event_id: uuid.UUID) -> SecurityEvent | None:
    return await session.get(SecurityEvent, event_id)
