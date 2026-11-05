"""
ORM Model: ApprovalRequest

Lifecycle:
  PENDING → APPROVED or REJECTED (by a reviewer)
  PENDING → EXPIRED (if expires_at passes before review)

The gateway checks approval status when an agent polls
GET /gateway/v1/approval/{id}/status.
Expired approvals always resolve as DENY at the gateway level.
"""

from __future__ import annotations

import enum
import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, UUIDPrimaryKeyMixin


class ApprovalStatus(str, enum.Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"


class ApprovalRequest(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "approval_requests"
    __table_args__ = (
        UniqueConstraint(
            "execution_tool_call_event_id",
            name="uq_approval_requests_execution_event",
        ),
        CheckConstraint(
            "consumed_at IS NULL OR execution_tool_call_event_id IS NOT NULL",
            name="ck_approval_requests_consumed_has_execution",
        ),
    )

    tool_call_event_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("tool_call_events.id", ondelete="RESTRICT"),
        nullable=False,
        unique=True,  # One approval request per tool call event
        index=True,
    )

    # Immutable binding captured when the approval was created. The gateway
    # refuses to execute unless the resubmitted call matches every field.
    agent_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("agents.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    tool_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("tools.id", ondelete="RESTRICT"),
        nullable=True,
    )
    arguments_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    policy_version_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("policy_versions.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )

    status: Mapped[ApprovalStatus] = mapped_column(
        Enum(ApprovalStatus),
        nullable=False,
        default=ApprovalStatus.PENDING,
        index=True,
    )

    requested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
    )

    # TTL — gateway denies if now() > expires_at regardless of status
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
    )

    # Review outcome
    reviewed_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    review_note: Mapped[str | None] = mapped_column(Text, nullable=True)

    # At-most-once execution marker. Set in the same transaction that creates
    # the ALLOW event and execution row.
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    execution_tool_call_event_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("tool_call_events.id", ondelete="RESTRICT"),
        nullable=True,
    )

    # Relationships
    tool_call_event: Mapped[ToolCallEvent] = relationship(
        foreign_keys=[tool_call_event_id], lazy="select"
    )
    execution_tool_call_event: Mapped[ToolCallEvent | None] = relationship(
        foreign_keys=[execution_tool_call_event_id], lazy="select"
    )
    reviewed_by: Mapped[User | None] = relationship(lazy="select")

    def __repr__(self) -> str:
        return f"<ApprovalRequest id={self.id} status={self.status}>"


from app.models.tool_call_event import ToolCallEvent  # noqa: E402, F401
from app.models.user import User  # noqa: E402, F401
