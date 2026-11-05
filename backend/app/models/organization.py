"""Tenant boundary for users and registered security resources."""

from __future__ import annotations

from sqlalchemy import String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class Organization(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "organizations"

    name: Mapped[str] = mapped_column(String(200), nullable=False)
    users: Mapped[list[User]] = relationship(back_populates="organization", lazy="select")
    agents: Mapped[list[Agent]] = relationship(back_populates="organization", lazy="select")
    tools: Mapped[list[Tool]] = relationship(back_populates="organization", lazy="select")


from app.models.agent import Agent  # noqa: E402, F401
from app.models.tool import Tool  # noqa: E402, F401
from app.models.user import User  # noqa: E402, F401
