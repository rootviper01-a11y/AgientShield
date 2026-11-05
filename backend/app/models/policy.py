"""
ORM Model: Policy

Security design:
- priority: lower number = higher priority (evaluated first)
- effect: ALLOW or DENY — a DENY match short-circuits evaluation
- conditions_json: ABAC conditions evaluated by the pure policy engine
- Policies can be scoped to a specific agent, tool, and/or role
- Null scope = applies universally within matching criteria
"""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class PolicyType(str, enum.Enum):
    RBAC = "RBAC"
    ABAC = "ABAC"


class PolicyEffect(str, enum.Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    PENDING_APPROVAL = "PENDING_APPROVAL"


class Policy(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "policies"

    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    type: Mapped[PolicyType] = mapped_column(Enum(PolicyType), nullable=False)
    effect: Mapped[PolicyEffect] = mapped_column(Enum(PolicyEffect), nullable=False)

    # Lower priority number = evaluated first. Ties broken by DENY-wins rule.
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=100)

    # ABAC conditions (null for pure RBAC policies)
    conditions_json: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)

    # Tenant boundary. NULL policies are global and only evaluate for agents
    # whose organization is also NULL.
    organization_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )

    # Scope: null = apply to all
    role_id: Mapped[int | None] = mapped_column(
        ForeignKey("roles.id", ondelete="CASCADE"), nullable=True, index=True
    )
    tool_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("tools.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    agent_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("agents.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )

    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    created_by_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
    )

    # Relationships
    tool: Mapped[Tool | None] = relationship(back_populates="policies", lazy="select")
    versions: Mapped[list[PolicyVersion]] = relationship(back_populates="policy", lazy="select")

    def __repr__(self) -> str:
        return f"<Policy id={self.id} name={self.name!r} effect={self.effect}>"


class PolicyVersion(UUIDPrimaryKeyMixin, Base):
    """Immutable policy snapshot, retained when the current policy changes."""

    __tablename__ = "policy_versions"
    __table_args__ = (
        CheckConstraint("version_number > 0", name="ck_policy_versions_positive_version"),
        UniqueConstraint("policy_id", "version_number", name="uq_policy_versions_policy_version"),
        UniqueConstraint("id", "policy_id", name="uq_policy_versions_id_policy_id"),
    )

    policy_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("policies.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    snapshot_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_by_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    policy: Mapped[Policy] = relationship(back_populates="versions")


from app.models.tool import Tool  # noqa: E402, F401
