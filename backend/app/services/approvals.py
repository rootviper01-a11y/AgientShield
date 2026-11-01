"""Approval review, expiry, and agent-scoped polling services."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import ConflictError, NotFoundError
from app.models.approval_request import ApprovalRequest, ApprovalStatus
from app.models.user import User
from app.repositories.approvals import (
    get_agent_approval,
    get_approval,
    list_approvals,
)
from app.repositories.security_events import append_security_event


async def list_approval_page(
    session: AsyncSession,
    page: int,
    page_size: int,
    status: ApprovalStatus | None,
    request: Request,
) -> tuple[list[ApprovalRequest], int]:
    approvals, total = await list_approvals(session, (page - 1) * page_size, page_size, status)
    changed = False
    for approval in approvals:
        changed = await expire_if_needed(session, approval, request) or changed
    if changed:
        await session.commit()
    return approvals, total


async def expire_if_needed(
    session: AsyncSession, approval: ApprovalRequest, request: Request | None = None
) -> bool:
    if approval.status != ApprovalStatus.PENDING:
        return False
    now = datetime.now(UTC)
    expires_at = approval.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    if now < expires_at:
        return False
    approval.status = ApprovalStatus.EXPIRED
    event = approval.tool_call_event
    await append_security_event(
        session,
        event_type="APPROVAL_EXPIRED",
        severity="MEDIUM",
        metadata_json={"approval_id": str(approval.id)},
        agent_id=event.agent_id,
        request_id=getattr(request.state, "request_id", None) if request else None,
        source_ip=request.client.host if request and request.client else None,
    )
    return True


async def get_approval_or_404(session: AsyncSession, approval_id: uuid.UUID) -> ApprovalRequest:
    approval = await get_approval(session, approval_id)
    if approval is None:
        raise NotFoundError()
    return approval


async def review_approval(
    session: AsyncSession,
    actor: User,
    approval_id: uuid.UUID,
    approved: bool,
    note: str | None,
    request: Request,
) -> ApprovalRequest:
    approval = await get_approval(session, approval_id, lock=True)
    if approval is None:
        raise NotFoundError()
    if await expire_if_needed(session, approval, request):
        await session.commit()
        raise ConflictError("The approval request has expired.")
    if approval.status != ApprovalStatus.PENDING:
        raise ConflictError("The approval request has already been reviewed.")
    approval.status = ApprovalStatus.APPROVED if approved else ApprovalStatus.REJECTED
    approval.reviewed_by_id = actor.id
    approval.reviewed_at = datetime.now(UTC)
    approval.review_note = note
    await append_security_event(
        session,
        event_type="APPROVAL_APPROVED" if approved else "APPROVAL_REJECTED",
        severity="HIGH",
        metadata_json={"approval_id": str(approval.id)},
        actor_user_id=actor.id,
        agent_id=approval.tool_call_event.agent_id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=request.client.host if request.client else None,
    )
    await session.flush()
    return approval


async def agent_approval_status(
    session: AsyncSession,
    approval_id: uuid.UUID,
    agent_id: uuid.UUID,
    request: Request,
) -> ApprovalRequest:
    approval = await get_agent_approval(session, approval_id, agent_id)
    if approval is None:
        raise NotFoundError()
    if await expire_if_needed(session, approval, request):
        await session.commit()
    return approval
