"""
ORM Model: Tool

A Tool is a registered action that AI agents can request to execute.
The schema_json field defines the JSON Schema that all incoming
tool-call arguments must validate against (Step 3 in the gateway lifecycle).
"""

from __future__ import annotations

from sqlalchemy import Boolean, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class Tool(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "tools"

    name: Mapped[str] = mapped_column(String(200), unique=True, nullable=False, index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    # JSON Schema (Draft 7) — arguments to this tool must validate against this
    schema_json: Mapped[dict[str, object]] = mapped_column(JSONB, nullable=False, default=dict)

    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # Relationships
    agent_permissions: Mapped[list[AgentToolPermission]] = relationship(
        back_populates="tool", lazy="select"
    )
    policies: Mapped[list[Policy]] = relationship(back_populates="tool", lazy="select")

    def __repr__(self) -> str:
        return f"<Tool id={self.id} name={self.name!r}>"


from app.models.agent import AgentToolPermission  # noqa: E402, F401
from app.models.policy import Policy  # noqa: E402, F401
