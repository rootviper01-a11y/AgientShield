"""Append-only audit and security-event read schemas."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict

from app.models.enums import GatewayDecision


class ToolCallAuditResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    created_at: datetime
    agent_id: uuid.UUID
    tool_id: uuid.UUID | None
    tool_name_snapshot: str
    decision: GatewayDecision
    decision_reason: str | None
    matched_policy_id: uuid.UUID | None
    matched_policy_version_id: uuid.UUID | None
    risk_score: float
    risk_signals_json: dict[str, object]
    arguments_hash: str
    request_id: str | None
    caller_ip: str | None


class ToolCallAuditPage(BaseModel):
    data: list[ToolCallAuditResponse]
    meta: dict[str, int]


class SecurityEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    occurred_at: datetime
    event_type: str
    severity: str
    actor_user_id: uuid.UUID | None
    agent_id: uuid.UUID | None
    request_id: str | None
    source_ip: str | None
    metadata_json: dict[str, object]


class SecurityEventPage(BaseModel):
    data: list[SecurityEventResponse]
    meta: dict[str, int]
