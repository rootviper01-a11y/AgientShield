"""Validated audit query helpers."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import InvalidRequestError, NotFoundError
from app.models.enums import GatewayDecision
from app.models.security_event import SecurityEvent
from app.models.tool_call_event import ToolCallEvent
from app.repositories.audit import (
    get_security_event,
    get_tool_call_event,
    list_security_events,
    list_tool_call_events,
)


def _validate_time_range(
    date_from: datetime | None, date_to: datetime | None
) -> tuple[datetime | None, datetime | None]:
    if date_from is not None and date_from.tzinfo is None:
        date_from = date_from.replace(tzinfo=UTC)
    if date_to is not None and date_to.tzinfo is None:
        date_to = date_to.replace(tzinfo=UTC)
    if date_from and date_to:
        if date_from >= date_to:
            raise InvalidRequestError("date_from must be earlier than date_to.")
        if date_to - date_from > timedelta(days=366):
            raise InvalidRequestError("Audit queries may span at most 366 days.")
    return date_from, date_to


async def list_audit_page(
    session: AsyncSession,
    page: int,
    page_size: int,
    agent_id: uuid.UUID | None,
    tool_id: uuid.UUID | None,
    decision: GatewayDecision | None,
    date_from: datetime | None,
    date_to: datetime | None,
) -> tuple[list[ToolCallEvent], int]:
    start, end = _validate_time_range(date_from, date_to)
    return await list_tool_call_events(
        session,
        (page - 1) * page_size,
        page_size,
        agent_id,
        tool_id,
        decision,
        start,
        end,
    )


async def export_audit_events(
    session: AsyncSession,
    agent_id: uuid.UUID | None,
    tool_id: uuid.UUID | None,
    decision: GatewayDecision | None,
    date_from: datetime | None,
    date_to: datetime | None,
    limit: int = 5000,
) -> list[ToolCallEvent]:
    start, end = _validate_time_range(date_from, date_to)
    events, _ = await list_tool_call_events(
        session, 0, limit, agent_id, tool_id, decision, start, end
    )
    return events


async def get_audit_event(session: AsyncSession, event_id: uuid.UUID) -> ToolCallEvent:
    event = await get_tool_call_event(session, event_id)
    if event is None:
        raise NotFoundError()
    return event


async def list_security_event_page(
    session: AsyncSession,
    page: int,
    page_size: int,
    event_type: str | None,
    severity: str | None,
    actor_user_id: uuid.UUID | None,
    agent_id: uuid.UUID | None,
    date_from: datetime | None,
    date_to: datetime | None,
) -> tuple[list[SecurityEvent], int]:
    start, end = _validate_time_range(date_from, date_to)
    return await list_security_events(
        session,
        (page - 1) * page_size,
        page_size,
        event_type,
        severity,
        actor_user_id,
        agent_id,
        start,
        end,
    )


async def get_security_event_or_404(session: AsyncSession, event_id: uuid.UUID) -> SecurityEvent:
    event = await get_security_event(session, event_id)
    if event is None:
        raise NotFoundError()
    return event
