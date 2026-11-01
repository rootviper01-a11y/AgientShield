"""Mutable lifecycle record for a tool adapter execution.

Authorization decisions remain immutable in ``tool_call_events``. An execution
can only reference a call whose recorded decision is ALLOW. Result bodies and
exception messages are deliberately not stored; only a result hash/error code
may be persisted.
"""

from __future__ import annotations

import enum
import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKeyConstraint,
    String,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin
from app.models.enums import GatewayDecision


class ToolExecutionStatus(str, enum.Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


class ToolExecution(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "tool_executions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["tool_call_event_id", "authorized_decision"],
            ["tool_call_events.id", "tool_call_events.decision"],
            name="fk_tool_executions_authorized_call",
            ondelete="RESTRICT",
        ),
        UniqueConstraint("tool_call_event_id", name="uq_tool_executions_tool_call_event"),
        CheckConstraint(
            "authorized_decision = 'ALLOW'",
            name="ck_tool_executions_allow_only",
        ),
        CheckConstraint(
            "completed_at IS NULL OR started_at IS NOT NULL",
            name="ck_tool_executions_completion_requires_start",
        ),
    )

    tool_call_event_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), nullable=False)
    authorized_decision: Mapped[GatewayDecision] = mapped_column(
        Enum(GatewayDecision),
        nullable=False,
        default=GatewayDecision.ALLOW,
        server_default=text("'ALLOW'"),
    )
    status: Mapped[ToolExecutionStatus] = mapped_column(
        Enum(ToolExecutionStatus, name="tool_execution_status"),
        nullable=False,
        default=ToolExecutionStatus.QUEUED,
        server_default=text("'QUEUED'"),
        index=True,
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    result_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(100), nullable=True)

    tool_call_event: Mapped[ToolCallEvent] = relationship(back_populates="execution", lazy="select")


from app.models.tool_call_event import ToolCallEvent  # noqa: E402, F401
