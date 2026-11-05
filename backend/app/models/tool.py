"""
ORM Model: Tool

A Tool is a registered action that AI agents can request to execute.
The schema_json field defines the JSON Schema that all incoming
tool-call arguments must validate against (Step 3 in the gateway lifecycle).
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import Boolean, ForeignKey, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class Tool(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "tools"

    name: Mapped[str] = mapped_column(String(200), unique=True, nullable=False, index=True)
    owner_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"), nullable=True, index=True
    )
    organization_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    # JSON Schema (Draft 7) — arguments to this tool must validate against this
    schema_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    # Optional server-side adapter name. NULL falls back to ``name``.
    adapter: Mapped[str | None] = mapped_column(String(100), nullable=True)

    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    organization: Mapped[Organization | None] = relationship(
        back_populates="tools", lazy="selectin"
    )

    # Relationships
    agent_permissions: Mapped[list[AgentToolPermission]] = relationship(
        back_populates="tool", lazy="select"
    )
    policies: Mapped[list[Policy]] = relationship(back_populates="tool", lazy="select")

    def __repr__(self) -> str:
        return f"<Tool id={self.id} name={self.name!r}>"


from app.models.agent import AgentToolPermission  # noqa: E402, F401
from app.models.organization import Organization  # noqa: E402, F401
from app.models.policy import Policy  # noqa: E402, F401
