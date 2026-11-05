"""
ORM Model: ToolCallEvent (Audit Log)

CRITICAL SECURITY CONSTRAINT:
This table is APPEND-ONLY.
- The application DB user has no UPDATE or DELETE privileges on this table.
- Never add endpoints that modify or delete audit records.
- This is enforced at the DB level (see docker/postgres/init.sql) and
  must be verified in security tests.

Sensitive data rules:
- arguments_hash: SHA-256 of sanitized arguments (for correlation, not reproduction)
- risk_signals_json: contains signal metadata only — never raw argument values
- caller_ip: stored for forensic investigation
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, UUIDPrimaryKeyMixin
from app.models.enums import GatewayDecision


class ToolCallEvent(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "tool_call_events"
    __table_args__ = (
        UniqueConstraint("id", "decision", name="uq_tool_call_events_id_decision"),
        ForeignKeyConstraint(
            ["matched_policy_version_id", "matched_policy_id"],
            ["policy_versions.id", "policy_versions.policy_id"],
            name="fk_tool_call_events_policy_version_pair",
            ondelete="RESTRICT",
        ),
        CheckConstraint(
            "matched_policy_version_id IS NULL OR matched_policy_id IS NOT NULL",
            name="ck_tool_call_events_policy_version_has_policy",
        ),
    )

    # When this event was recorded (server time, indexed for log queries)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        index=True,
    )

    # Who called what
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
        index=True,
    )
    tool_name_snapshot: Mapped[str] = mapped_column(String(200), nullable=False)

    # The enforcement outcome
    decision: Mapped[GatewayDecision] = mapped_column(
        Enum(GatewayDecision), nullable=False, index=True
    )
    decision_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    matched_policy_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("policies.id", ondelete="RESTRICT"),
        nullable=True,
    )
    matched_policy_version_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        nullable=True,
        index=True,
    )

    # Risk scoring
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    risk_signals_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    # Argument fingerprint — never raw args
    arguments_hash: Mapped[str] = mapped_column(String(64), nullable=False)

    # Correlation
    request_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    caller_ip: Mapped[str | None] = mapped_column(String(45), nullable=True)  # IPv4/IPv6

    # Relationships (read-only; never used to write)
    agent: Mapped[Agent] = relationship(back_populates="tool_call_events", lazy="select")
    execution: Mapped[ToolExecution | None] = relationship(
        back_populates="tool_call_event", lazy="select", uselist=False
    )

    def __repr__(self) -> str:
        return f"<ToolCallEvent id={self.id} decision={self.decision} agent={self.agent_id}>"


from app.models.agent import Agent  # noqa: E402, F401
from app.models.tool_execution import ToolExecution  # noqa: E402, F401
