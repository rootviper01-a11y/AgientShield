"""Read-only, permission-gated audit and security event queries."""

from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime
from typing import Literal

from fastapi import APIRouter, Depends, Query, Response

from app.core.dependencies import require_permission
from app.core.errors import RateLimitError
from app.core.redis_client import RedisClient, get_redis
from app.db.session import DbSession
from app.models.enums import GatewayDecision
from app.models.user import User
from app.schemas.audit import (
    SecurityEventPage,
    SecurityEventResponse,
    ToolCallAuditPage,
    ToolCallAuditResponse,
)
from app.services.audit import (
    export_audit_events,
    get_audit_event,
    get_security_event_or_404,
    list_audit_page,
    list_security_event_page,
)

router = APIRouter()


@router.get("/audit-log/export")
async def export_audit_route(
    session: DbSession,
    agent_id: uuid.UUID | None = None,
    tool_id: uuid.UUID | None = None,
    decision: GatewayDecision | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    export_format: Literal["json", "csv"] = Query(default="json", alias="format"),
    actor: User = Depends(require_permission("audit_log", "export")),
    redis: RedisClient = Depends(get_redis),
) -> Response:
    rate_key = f"rate:audit-export:{actor.id}"
    count = await redis.incr(rate_key)
    if count == 1:
        await redis.expire(rate_key, 60)
    if count > 10:
        raise RateLimitError()
    events = await export_audit_events(session, agent_id, tool_id, decision, date_from, date_to)
    rows = [ToolCallAuditResponse.model_validate(event).model_dump(mode="json") for event in events]
    headers = {"Cache-Control": "no-store"}
    if export_format == "json":
        return Response(
            content=json.dumps(rows, separators=(",", ":")),
            media_type="application/json",
            headers={
                **headers,
                "Content-Disposition": 'attachment; filename="agentshield-audit.json"',
            },
        )
    output = io.StringIO(newline="")
    columns = list(ToolCallAuditResponse.model_fields)
    writer = csv.DictWriter(output, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        row["risk_signals_json"] = json.dumps(row["risk_signals_json"], separators=(",", ":"))
        writer.writerow(row)
    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={**headers, "Content-Disposition": 'attachment; filename="agentshield-audit.csv"'},
    )


@router.get("/audit-log", response_model=ToolCallAuditPage)
async def list_audit_route(
    session: DbSession,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    agent_id: uuid.UUID | None = None,
    tool_id: uuid.UUID | None = None,
    decision: GatewayDecision | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    _actor: User = Depends(require_permission("audit_log", "read")),
) -> ToolCallAuditPage:
    events, total = await list_audit_page(
        session, page, page_size, agent_id, tool_id, decision, date_from, date_to
    )
    return ToolCallAuditPage(
        data=[ToolCallAuditResponse.model_validate(event) for event in events],
        meta={"page": page, "page_size": page_size, "total": total},
    )


@router.get("/audit-log/{event_id}", response_model=ToolCallAuditResponse)
async def get_audit_route(
    event_id: uuid.UUID,
    session: DbSession,
    _actor: User = Depends(require_permission("audit_log", "read")),
) -> ToolCallAuditResponse:
    event = await get_audit_event(session, event_id)
    return ToolCallAuditResponse.model_validate(event)


@router.get("/security-events", response_model=SecurityEventPage)
async def list_security_events_route(
    session: DbSession,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    event_type: str | None = Query(default=None, max_length=100),
    severity: str | None = Query(default=None, pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$"),
    actor_user_id: uuid.UUID | None = None,
    agent_id: uuid.UUID | None = None,
    date_from: datetime | None = None,
    date_to: datetime | None = None,
    _actor: User = Depends(require_permission("audit_log", "read")),
) -> SecurityEventPage:
    events, total = await list_security_event_page(
        session,
        page,
        page_size,
        event_type,
        severity,
        actor_user_id,
        agent_id,
        date_from,
        date_to,
    )
    return SecurityEventPage(
        data=[SecurityEventResponse.model_validate(event) for event in events],
        meta={"page": page, "page_size": page_size, "total": total},
    )


@router.get("/security-events/{event_id}", response_model=SecurityEventResponse)
async def get_security_event_route(
    event_id: uuid.UUID,
    session: DbSession,
    _actor: User = Depends(require_permission("audit_log", "read")),
) -> SecurityEventResponse:
    event = await get_security_event_or_404(session, event_id)
    return SecurityEventResponse.model_validate(event)
