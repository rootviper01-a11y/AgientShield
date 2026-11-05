"""Agent-facing gateway request and decision schemas."""

from __future__ import annotations

import uuid

from pydantic import BaseModel, ConfigDict, Field

from app.models.approval_request import ApprovalStatus
from app.models.enums import GatewayDecision


class ToolCallRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: uuid.UUID
    tool_name: str = Field(min_length=1, max_length=200)
    arguments: dict[str, object] = Field(max_length=1000)
    request_id: str | None = Field(default=None, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")


class ToolCallDecisionResponse(BaseModel):
    decision: GatewayDecision
    event_id: uuid.UUID
    reason: str
    approval_id: uuid.UUID | None = None
    poll_url: str | None = None
    execution_id: uuid.UUID | None = None


class AgentApprovalStatusResponse(BaseModel):
    approval_id: uuid.UUID
    status: ApprovalStatus
