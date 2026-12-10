"""Read models and review actions for the authenticated operations console."""

from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Select, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.client_ip import client_ip
from app.core.dependencies import authenticated_user, require_permission
from app.core.errors import NotFoundError
from app.db.session import DbSession
from app.models.agent import Agent
from app.models.approval_request import ApprovalRequest, ApprovalStatus
from app.models.policy import Policy
from app.models.security_event import SecurityEvent
from app.models.tool import Tool
from app.models.tool_call_event import ToolCallEvent
from app.models.user import User
from app.repositories.permissions import permissions_for_user
from app.repositories.security_events import append_security_event
from app.schemas.roles import PERMISSIONS

router = APIRouter()


class PageMeta(BaseModel):
    page: int
    page_size: int
    total: int


class PolicyRecord(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    description: str | None
    type: str
    effect: str
    priority: int
    conditions_json: dict[str, object] | None
    role_id: int | None
    tool_id: uuid.UUID | None
    agent_id: uuid.UUID | None
    organization_id: uuid.UUID | None = None
    is_active: bool
    created_at: datetime
    updated_at: datetime


class ToolEventRecord(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    agent_id: uuid.UUID
    tool_name_snapshot: str
    decision: str
    decision_reason: str | None
    risk_score: float
    created_at: datetime
    request_id: str | None


class SecurityEventRecord(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    occurred_at: datetime
    event_type: str
    severity: str
    agent_id: uuid.UUID | None
    actor_user_id: uuid.UUID | None
    request_id: str | None
    metadata_json: dict[str, object]


class ApprovalRecord(BaseModel):
    id: uuid.UUID
    status: str
    requested_at: datetime
    expires_at: datetime
    tool_call_event_id: uuid.UUID
    reviewed_by_id: uuid.UUID | None
    reviewed_at: datetime | None
    review_note: str | None
    agent_id: uuid.UUID
    agent_name: str
    tool_name: str
    decision_reason: str | None
    risk_score: float


class ReviewBody(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    note: str | None = Field(default=None, max_length=1000)


class AuditRecord(BaseModel):
    id: uuid.UUID
    occurred_at: datetime
    kind: str
    event_type: str
    severity: str
    decision: str | None = None
    agent_id: uuid.UUID | None = None
    actor_user_id: uuid.UUID | None = None
    tool_name: str | None = None
    reason: str | None = None
    risk_score: float | None = None
    request_id: str | None = None


def _page_meta(page: int, page_size: int, total: int) -> PageMeta:
    return PageMeta(page=page, page_size=page_size, total=total)


# A spreadsheet evaluates a cell beginning with one of these as a formula. Audit
# rows contain caller-influenced text (tool names, request ids, reasons), so an
# export opened in Excel would otherwise be an injection sink.
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _csv_cell(value: object) -> object:
    if isinstance(value, str) and value and value[0] in _FORMULA_PREFIXES:
        return f"'{value}"
    return value


@router.get("/me/permissions", response_model=list[tuple[str, str]])
async def my_permissions(
    session: DbSession, user: Annotated[User, Depends(authenticated_user)]
) -> list[tuple[str, str]]:
    # Keep the result server-derived; clients only use it to hide unavailable controls.
    if any(assignment.role.name == "super_admin" for assignment in user.user_roles):
        return sorted(
            (resource, permission)
            for resource, values in PERMISSIONS.items()
            for permission in values
        )
    return await permissions_for_user(session, user.id)


@router.get("/tools")
async def list_tools(
    session: DbSession,
    *,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
    search: Annotated[str | None, Query()] = None,
    _user: Annotated[User, Depends(require_permission("tools", "read"))],
) -> dict[str, object]:
    if _user.organization_id is not None:
        tool_scope = or_(
            Tool.organization_id == _user.organization_id,
            (Tool.organization_id.is_(None) & Tool.owner_id.is_(None)),
        )
    else:
        tool_scope = or_(
            Tool.owner_id == _user.id,
            (Tool.owner_id.is_(None) & Tool.organization_id.is_(None)),
        )
    stmt = select(Tool).where(tool_scope)
    count = select(func.count(Tool.id)).where(tool_scope)
    if search:
        match = Tool.name.ilike(f"%{search}%")
        stmt, count = stmt.where(match), count.where(match)
    total = int(await session.scalar(count) or 0)
    records = (
        await session.scalars(
            stmt.order_by(Tool.name).offset((page - 1) * page_size).limit(page_size)
        )
    ).all()
    data = [
        {
            "id": row.id,
            "name": row.name,
            "description": row.description,
            "schema_json": row.schema_json,
            "is_active": row.is_active,
            "owner_id": row.owner_id,
            "can_update": (
                row.owner_id == _user.id
                or (
                    _user.organization_id is not None
                    and row.organization_id == _user.organization_id
                )
            ),
        }
        for row in records
    ]
    return {"data": data, "meta": _page_meta(page, page_size, total).model_dump()}


@router.get("/policies")
async def list_policies(
    session: DbSession,
    *,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
    search: Annotated[str | None, Query()] = None,
    _user: Annotated[User, Depends(require_permission("policies", "read"))],
) -> dict[str, object]:
    stmt = select(Policy)
    count = select(func.count(Policy.id))
    if _user.organization_id is not None:
        scope = or_(
            Policy.organization_id == _user.organization_id,
            Policy.organization_id.is_(None),
        )
    else:
        scope = Policy.created_by_id == _user.id
    stmt, count = stmt.where(scope), count.where(scope)
    if search:
        match = Policy.name.ilike(f"%{search}%")
        stmt, count = stmt.where(match), count.where(match)
    total = int(await session.scalar(count) or 0)
    records = (
        await session.scalars(
            stmt.order_by(Policy.priority, Policy.name)
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    ).all()
    return {
        "data": [PolicyRecord.model_validate(row).model_dump(mode="json") for row in records],
        "meta": _page_meta(page, page_size, total).model_dump(),
    }


def _owned_events(user: User) -> Select[tuple[uuid.UUID]]:
    scope = (
        Agent.organization_id == user.organization_id
        if user.organization_id
        else Agent.owner_id == user.id
    )
    return select(Agent.id).where(scope)


@router.get("/authorization-events")
async def list_authorization_events(
    session: DbSession,
    *,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
    search: Annotated[str | None, Query()] = None,
    decision: Annotated[str | None, Query()] = None,
    agent_id: Annotated[uuid.UUID | None, Query()] = None,
    request_id: Annotated[str | None, Query(max_length=64)] = None,
    date_from: Annotated[datetime | None, Query()] = None,
    date_to: Annotated[datetime | None, Query()] = None,
    user: Annotated[User, Depends(require_permission("audit_log", "read"))],
) -> dict[str, object]:
    stmt = select(ToolCallEvent).where(ToolCallEvent.agent_id.in_(_owned_events(user)))
    count = select(func.count(ToolCallEvent.id)).where(
        ToolCallEvent.agent_id.in_(_owned_events(user))
    )
    if search:
        match = ToolCallEvent.tool_name_snapshot.ilike(f"%{search}%")
        stmt, count = stmt.where(match), count.where(match)
    if decision:
        stmt, count = (
            stmt.where(ToolCallEvent.decision == decision.upper()),
            count.where(ToolCallEvent.decision == decision.upper()),
        )
    if agent_id:
        stmt, count = (
            stmt.where(ToolCallEvent.agent_id == agent_id),
            count.where(ToolCallEvent.agent_id == agent_id),
        )
    if request_id:
        stmt, count = (
            stmt.where(ToolCallEvent.request_id == request_id),
            count.where(ToolCallEvent.request_id == request_id),
        )
    if date_from:
        stmt, count = (
            stmt.where(ToolCallEvent.created_at >= date_from),
            count.where(ToolCallEvent.created_at >= date_from),
        )
    if date_to:
        stmt, count = (
            stmt.where(ToolCallEvent.created_at <= date_to),
            count.where(ToolCallEvent.created_at <= date_to),
        )
    total = int(await session.scalar(count) or 0)
    records = (
        await session.scalars(
            stmt.order_by(ToolCallEvent.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    ).all()
    data = [
        {
            "id": row.id,
            "agent_id": row.agent_id,
            "tool_name_snapshot": row.tool_name_snapshot,
            "decision": row.decision.value,
            "decision_reason": row.decision_reason,
            "risk_score": row.risk_score,
            "created_at": row.created_at,
            "request_id": row.request_id,
        }
        for row in records
    ]
    return {"data": data, "meta": _page_meta(page, page_size, total).model_dump()}


@router.get("/approvals")
async def list_approvals(
    session: DbSession,
    *,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
    search: Annotated[str | None, Query()] = None,
    user: Annotated[User, Depends(require_permission("approvals", "read"))],
) -> dict[str, object]:
    base = (
        select(ApprovalRequest)
        .join(ApprovalRequest.tool_call_event)
        .join(ToolCallEvent.agent)
        .where(
            Agent.organization_id == user.organization_id
            if user.organization_id is not None
            else Agent.owner_id == user.id
        )
    )
    count = (
        select(func.count(ApprovalRequest.id))
        .join(ApprovalRequest.tool_call_event)
        .join(ToolCallEvent.agent)
        .where(
            Agent.organization_id == user.organization_id
            if user.organization_id is not None
            else Agent.owner_id == user.id
        )
    )
    if search:
        match = ToolCallEvent.tool_name_snapshot.ilike(f"%{search}%") | Agent.name.ilike(
            f"%{search}%"
        )
        base, count = base.where(match), count.where(match)
    total = int(await session.scalar(count) or 0)
    records = (
        await session.scalars(
            base.options(
                selectinload(ApprovalRequest.tool_call_event).selectinload(ToolCallEvent.agent)
            )
            .order_by(ApprovalRequest.requested_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    ).all()
    data = [
        ApprovalRecord(
            id=r.id,
            status=r.status.value,
            requested_at=r.requested_at,
            expires_at=r.expires_at,
            tool_call_event_id=r.tool_call_event_id,
            reviewed_by_id=r.reviewed_by_id,
            reviewed_at=r.reviewed_at,
            review_note=r.review_note,
            agent_id=r.tool_call_event.agent_id,
            agent_name=r.tool_call_event.agent.name,
            tool_name=r.tool_call_event.tool_name_snapshot,
            decision_reason=r.tool_call_event.decision_reason,
            risk_score=r.tool_call_event.risk_score,
        ).model_dump(mode="json")
        for r in records
    ]
    return {"data": data, "meta": _page_meta(page, page_size, total).model_dump()}


async def _review_approval(
    approval_id: uuid.UUID,
    body: ReviewBody,
    request: Request,
    session: AsyncSession,
    actor: User,
    status: ApprovalStatus,
) -> ApprovalRecord:
    stmt = (
        select(ApprovalRequest)
        .join(ApprovalRequest.tool_call_event)
        .join(ToolCallEvent.agent)
        .where(
            ApprovalRequest.id == approval_id,
            Agent.organization_id == actor.organization_id
            if actor.organization_id is not None
            else Agent.owner_id == actor.id,
        )
        .options(selectinload(ApprovalRequest.tool_call_event).selectinload(ToolCallEvent.agent))
        # Two reviewers must not both see PENDING and both write a terminal
        # status: the row lock makes the read-check-write sequence atomic, so
        # the second review loses against `approval.status != PENDING`.
        .with_for_update(of=ApprovalRequest)
    )
    approval = await session.scalar(stmt)
    if approval is None:
        raise NotFoundError()
    if approval.status != ApprovalStatus.PENDING or approval.expires_at <= datetime.now(UTC):
        raise HTTPException(status_code=409, detail="This approval is no longer pending.")
    if status == ApprovalStatus.REJECTED and not body.note:
        raise HTTPException(status_code=422, detail="A rejection note is required.")
    approval.status = status
    approval.reviewed_by_id = actor.id
    approval.reviewed_at = datetime.now(UTC)
    approval.review_note = body.note
    await append_security_event(
        session,
        event_type=f"APPROVAL_{status.value}",
        severity="HIGH" if status == ApprovalStatus.REJECTED else "MEDIUM",
        metadata_json={
            "approval_id": str(approval.id),
            "tool_call_event_id": str(approval.tool_call_event_id),
        },
        actor_user_id=actor.id,
        agent_id=approval.tool_call_event.agent_id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=client_ip(request),
    )
    await session.commit()
    event = approval.tool_call_event
    return ApprovalRecord(
        id=approval.id,
        status=approval.status.value,
        requested_at=approval.requested_at,
        expires_at=approval.expires_at,
        tool_call_event_id=approval.tool_call_event_id,
        reviewed_by_id=approval.reviewed_by_id,
        reviewed_at=approval.reviewed_at,
        review_note=approval.review_note,
        agent_id=event.agent_id,
        agent_name=event.agent.name,
        tool_name=event.tool_name_snapshot,
        decision_reason=event.decision_reason,
        risk_score=event.risk_score,
    )


@router.post("/approvals/{approval_id}/approve")
async def approve_approval(
    approval_id: uuid.UUID,
    body: ReviewBody,
    request: Request,
    session: DbSession,
    actor: Annotated[User, Depends(require_permission("approvals", "approve"))],
) -> dict[str, object]:
    return (
        await _review_approval(approval_id, body, request, session, actor, ApprovalStatus.APPROVED)
    ).model_dump(mode="json")


@router.post("/approvals/{approval_id}/reject")
async def reject_approval(
    approval_id: uuid.UUID,
    body: ReviewBody,
    request: Request,
    session: DbSession,
    actor: Annotated[User, Depends(require_permission("approvals", "reject"))],
) -> dict[str, object]:
    return (
        await _review_approval(approval_id, body, request, session, actor, ApprovalStatus.REJECTED)
    ).model_dump(mode="json")


@router.get("/threat-signals")
async def list_threat_signals(
    session: DbSession,
    *,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
    search: Annotated[str | None, Query()] = None,
    user: Annotated[User, Depends(require_permission("audit_log", "read"))],
) -> dict[str, object]:
    owned = _owned_events(user)
    stmt = select(SecurityEvent).where(
        SecurityEvent.severity.in_(("HIGH", "CRITICAL")),
        or_(SecurityEvent.actor_user_id == user.id, SecurityEvent.agent_id.in_(owned)),
    )
    count = select(func.count(SecurityEvent.id)).where(
        SecurityEvent.severity.in_(("HIGH", "CRITICAL")),
        or_(SecurityEvent.actor_user_id == user.id, SecurityEvent.agent_id.in_(owned)),
    )
    if search:
        match = SecurityEvent.event_type.ilike(f"%{search}%")
        stmt, count = stmt.where(match), count.where(match)
    total = int(await session.scalar(count) or 0)
    records = (
        await session.scalars(
            stmt.order_by(SecurityEvent.occurred_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    ).all()
    data = [SecurityEventRecord.model_validate(row).model_dump(mode="json") for row in records]
    return {"data": data, "meta": _page_meta(page, page_size, total).model_dump()}


@router.get("/audit-log")
async def list_audit_log(
    session: DbSession,
    *,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
    search: Annotated[str | None, Query()] = None,
    decision: Annotated[str | None, Query()] = None,
    severity: Annotated[str | None, Query()] = None,
    agent_id: Annotated[uuid.UUID | None, Query()] = None,
    request_id: Annotated[str | None, Query(max_length=64)] = None,
    date_from: Annotated[datetime | None, Query()] = None,
    date_to: Annotated[datetime | None, Query()] = None,
    user: Annotated[User, Depends(require_permission("audit_log", "read"))],
) -> dict[str, object]:
    owned = _owned_events(user)
    security = select(SecurityEvent).where(
        or_(SecurityEvent.actor_user_id == user.id, SecurityEvent.agent_id.in_(owned))
    )
    auth = select(ToolCallEvent).where(ToolCallEvent.agent_id.in_(owned))
    if search:
        security = security.where(SecurityEvent.event_type.ilike(f"%{search}%"))
        auth = auth.where(ToolCallEvent.tool_name_snapshot.ilike(f"%{search}%"))
    if severity:
        security = security.where(SecurityEvent.severity == severity.upper())
    if decision:
        auth = auth.where(ToolCallEvent.decision == decision.upper())
    if agent_id:
        security = security.where(SecurityEvent.agent_id == agent_id)
        auth = auth.where(ToolCallEvent.agent_id == agent_id)
    if request_id:
        security = security.where(SecurityEvent.request_id == request_id)
        auth = auth.where(ToolCallEvent.request_id == request_id)
    if date_from:
        security = security.where(SecurityEvent.occurred_at >= date_from)
        auth = auth.where(ToolCallEvent.created_at >= date_from)
    if date_to:
        security = security.where(SecurityEvent.occurred_at <= date_to)
        auth = auth.where(ToolCallEvent.created_at <= date_to)
    security_count = int(
        await session.scalar(select(func.count()).select_from(security.subquery())) or 0
    )
    auth_count = int(await session.scalar(select(func.count()).select_from(auth.subquery())) or 0)
    total = security_count + auth_count
    # The merged stream is sorted in Python, so each table must contribute its
    # top ``page * page_size`` rows. Bound that window to the same 10,000-row cap
    # the export uses; otherwise a huge ``page`` would materialize the entire
    # audit history in memory (privileged DoS).
    take = min(page * page_size, 10_000)
    security_rows = (
        await session.scalars(security.order_by(SecurityEvent.occurred_at.desc()).limit(take))
    ).all()
    auth_rows = (
        await session.scalars(auth.order_by(ToolCallEvent.created_at.desc()).limit(take))
    ).all()
    entries = [
        AuditRecord(
            id=e.id,
            occurred_at=e.occurred_at,
            kind="SECURITY",
            event_type=e.event_type,
            severity=e.severity,
            agent_id=e.agent_id,
            actor_user_id=e.actor_user_id,
            request_id=e.request_id,
        )
        for e in security_rows
    ]
    entries.extend(
        AuditRecord(
            id=e.id,
            occurred_at=e.created_at,
            kind="AUTHORIZATION",
            event_type="TOOL_CALL",
            severity="HIGH" if e.decision.value == "DENY" else "LOW",
            decision=e.decision.value,
            agent_id=e.agent_id,
            tool_name=e.tool_name_snapshot,
            reason=e.decision_reason,
            risk_score=e.risk_score,
            request_id=e.request_id,
        )
        for e in auth_rows
    )
    entries.sort(key=lambda event: event.occurred_at, reverse=True)
    data = [
        event.model_dump(mode="json")
        for event in entries[(page - 1) * page_size : page * page_size]
    ]
    return {"data": data, "meta": _page_meta(page, page_size, total).model_dump()}


@router.get("/audit-log/export")
async def export_audit_log(
    session: DbSession,
    *,
    export_format: Annotated[str, Query(alias="format", pattern=r"^(csv|json)$")] = "csv",
    search: Annotated[str | None, Query()] = None,
    decision: Annotated[str | None, Query()] = None,
    severity: Annotated[str | None, Query()] = None,
    agent_id: Annotated[uuid.UUID | None, Query()] = None,
    request_id: Annotated[str | None, Query(max_length=64)] = None,
    date_from: Annotated[datetime | None, Query()] = None,
    date_to: Annotated[datetime | None, Query()] = None,
    user: Annotated[User, Depends(require_permission("audit_log", "export"))],
) -> StreamingResponse:
    """Export the caller's tenant-scoped audit stream (bounded to 10,000 rows)."""
    owned = _owned_events(user)
    security = select(SecurityEvent).where(
        or_(SecurityEvent.actor_user_id == user.id, SecurityEvent.agent_id.in_(owned))
    )
    auth = select(ToolCallEvent).where(ToolCallEvent.agent_id.in_(owned))
    if search:
        security = security.where(SecurityEvent.event_type.ilike(f"%{search}%"))
        auth = auth.where(ToolCallEvent.tool_name_snapshot.ilike(f"%{search}%"))
    if severity:
        security = security.where(SecurityEvent.severity == severity.upper())
    if decision:
        auth = auth.where(ToolCallEvent.decision == decision.upper())
    if agent_id:
        security = security.where(SecurityEvent.agent_id == agent_id)
        auth = auth.where(ToolCallEvent.agent_id == agent_id)
    if request_id:
        security = security.where(SecurityEvent.request_id == request_id)
        auth = auth.where(ToolCallEvent.request_id == request_id)
    if date_from:
        security = security.where(SecurityEvent.occurred_at >= date_from)
        auth = auth.where(ToolCallEvent.created_at >= date_from)
    if date_to:
        security = security.where(SecurityEvent.occurred_at <= date_to)
        auth = auth.where(ToolCallEvent.created_at <= date_to)

    security_rows = (
        await session.scalars(security.order_by(SecurityEvent.occurred_at.desc()).limit(10_000))
    ).all()
    auth_rows = (
        await session.scalars(auth.order_by(ToolCallEvent.created_at.desc()).limit(10_000))
    ).all()
    entries = [
        AuditRecord(
            id=row.id,
            occurred_at=row.occurred_at,
            kind="SECURITY",
            event_type=row.event_type,
            severity=row.severity,
            agent_id=row.agent_id,
            actor_user_id=row.actor_user_id,
            request_id=row.request_id,
        ).model_dump(mode="json")
        for row in security_rows
    ]
    entries.extend(
        AuditRecord(
            id=row.id,
            occurred_at=row.created_at,
            kind="AUTHORIZATION",
            event_type="TOOL_CALL",
            severity="HIGH" if row.decision.value == "DENY" else "LOW",
            decision=row.decision.value,
            agent_id=row.agent_id,
            tool_name=row.tool_name_snapshot,
            reason=row.decision_reason,
            risk_score=row.risk_score,
            request_id=row.request_id,
        ).model_dump(mode="json")
        for row in auth_rows
    )
    entries.sort(key=lambda item: item["occurred_at"], reverse=True)

    if export_format == "json":
        body = json.dumps({"data": entries}, default=str)
        return StreamingResponse(
            io.BytesIO(body.encode("utf-8")),
            media_type="application/json",
            headers={"Content-Disposition": "attachment; filename=agentshield-audit.json"},
        )

    output = io.StringIO()
    writer = csv.DictWriter(
        output,
        fieldnames=[
            "id",
            "occurred_at",
            "kind",
            "event_type",
            "severity",
            "decision",
            "agent_id",
            "actor_user_id",
            "tool_name",
            "reason",
            "risk_score",
            "request_id",
        ],
        extrasaction="ignore",
    )
    writer.writeheader()
    for entry in entries:
        writer.writerow({key: _csv_cell(value) for key, value in entry.items()})
    return StreamingResponse(
        io.BytesIO(output.getvalue().encode("utf-8")),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=agentshield-audit.csv"},
    )
