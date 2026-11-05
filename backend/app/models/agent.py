"""
ORM Model: Agent

Security notes:
- api_key_hash stores only the argon2id hash — raw key is never persisted
- is_suspended blocks the agent at the gateway level (checked Step 2)
- suspension_reason is required when suspending (audit accountability)
- metadata_json allows flexible agent attributes for ABAC evaluation
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class Agent(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "agents"
    __table_args__ = (
        CheckConstraint(
            "(is_suspended = false AND suspended_at IS NULL AND suspension_reason IS NULL) "
            "OR (is_suspended = true AND suspended_at IS NOT NULL "
            "AND suspension_reason IS NOT NULL)",
            name="ck_agents_suspension_state",
        ),
        UniqueConstraint("owner_id", "name", name="uq_agents_owner_name"),
    )

    name: Mapped[str] = mapped_column(String(200), nullable=False, index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Ownership
    owner_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    organization_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )

    # Authentication — raw key is NEVER stored
    api_key_hash: Mapped[str] = mapped_column(String(512), nullable=False, unique=True)
    api_key_fingerprint: Mapped[str | None] = mapped_column(
        String(64), nullable=True, unique=True, index=True
    )

    # Status
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    is_suspended: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    suspension_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    suspended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    suspended_by_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )

    # ABAC metadata — flexible key-value attributes evaluated by policy engine
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    # Relationships
    owner: Mapped[User] = relationship(foreign_keys=[owner_id], back_populates="owned_agents")
    organization: Mapped[Organization | None] = relationship(
        back_populates="agents", lazy="selectin"
    )
    tool_permissions: Mapped[list[AgentToolPermission]] = relationship(
        back_populates="agent", lazy="select"
    )
    tool_call_events: Mapped[list[ToolCallEvent]] = relationship(
        back_populates="agent", lazy="select"
    )

    def __repr__(self) -> str:
        return f"<Agent id={self.id} name={self.name!r} suspended={self.is_suspended}>"


class AgentToolPermission(Base):
    """Explicit allowlist: which tools can a given agent call?"""

    __tablename__ = "agent_tool_permissions"
    __table_args__ = (Index("ix_agent_tool_permissions_tool_id", "tool_id"),)

    agent_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("agents.id", ondelete="CASCADE"),
        primary_key=True,
    )
    tool_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("tools.id", ondelete="CASCADE"),
        primary_key=True,
    )
    is_allowed: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    agent: Mapped[Agent] = relationship(back_populates="tool_permissions")
    tool: Mapped[Tool] = relationship(back_populates="agent_permissions")


from app.models.organization import Organization  # noqa: E402, F401
from app.models.tool import Tool  # noqa: E402, F401
from app.models.tool_call_event import ToolCallEvent  # noqa: E402, F401
from app.models.user import User  # noqa: E402, F401
