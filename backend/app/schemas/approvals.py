"""Approval workflow request and response schemas."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.models.approval_request import ApprovalStatus


class ApprovalReviewRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    note: str | None = Field(default=None, max_length=2000)


class ApprovalResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    tool_call_event_id: uuid.UUID
    status: ApprovalStatus
    requested_at: datetime
    expires_at: datetime
    reviewed_by_id: uuid.UUID | None
    reviewed_at: datetime | None
    review_note: str | None


class ApprovalPage(BaseModel):
    data: list[ApprovalResponse]
    meta: dict[str, int]


class AgentApprovalStatusResponse(BaseModel):
    approval_id: uuid.UUID
    status: ApprovalStatus
