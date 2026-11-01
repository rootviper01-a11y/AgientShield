"""Approval queue reads with bounded result sets."""

from __future__ import annotations

import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.approval_request import ApprovalRequest, ApprovalStatus
from app.models.tool_call_event import ToolCallEvent


async def get_approval(
    session: AsyncSession, approval_id: uuid.UUID, lock: bool = False
) -> ApprovalRequest | None:
    statement = (
        select(ApprovalRequest)
        .options(selectinload(ApprovalRequest.tool_call_event))
        .where(ApprovalRequest.id == approval_id)
    )
    if lock:
        statement = statement.with_for_update()
    result = await session.execute(statement)
    return result.scalar_one_or_none()


async def get_agent_approval(
    session: AsyncSession, approval_id: uuid.UUID, agent_id: uuid.UUID
) -> ApprovalRequest | None:
    result = await session.execute(
        select(ApprovalRequest)
        .join(ToolCallEvent, ToolCallEvent.id == ApprovalRequest.tool_call_event_id)
        .options(selectinload(ApprovalRequest.tool_call_event))
        .where(ApprovalRequest.id == approval_id, ToolCallEvent.agent_id == agent_id)
    )
    return result.scalar_one_or_none()


async def list_approvals(
    session: AsyncSession,
    offset: int,
    limit: int,
    status: ApprovalStatus | None,
) -> tuple[list[ApprovalRequest], int]:
    filters = [ApprovalRequest.status == status] if status is not None else []
    total = await session.scalar(select(func.count()).select_from(ApprovalRequest).where(*filters))
    result = await session.execute(
        select(ApprovalRequest)
        .options(selectinload(ApprovalRequest.tool_call_event))
        .where(*filters)
        .order_by(ApprovalRequest.requested_at.desc(), ApprovalRequest.id)
        .offset(offset)
        .limit(limit)
    )
    return list(result.scalars()), int(total or 0)
