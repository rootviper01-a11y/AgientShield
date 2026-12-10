"""Tenant boundary for users and registered security resources."""

from __future__ import annotations

import enum

from sqlalchemy import Enum, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class OrganizationStatus(str, enum.Enum):
    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"


class Organization(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "organizations"

    name: Mapped[str] = mapped_column(String(200), nullable=False)
    # Tenant lifecycle state. A SUSPENDED tenant fails closed: its agents cannot
    # execute tools and its members cannot perform resource operations. Stored as
    # a constrained VARCHAR (not a native PG enum) so the migration is reversible
    # without creating/dropping a database type.
    status: Mapped[OrganizationStatus] = mapped_column(
        Enum(
            OrganizationStatus,
            native_enum=False,
            length=20,
            create_constraint=True,
            name="ck_organizations_status",
        ),
        nullable=False,
        default=OrganizationStatus.ACTIVE,
        server_default=OrganizationStatus.ACTIVE.value,
    )
    users: Mapped[list[User]] = relationship(back_populates="organization", lazy="select")
    agents: Mapped[list[Agent]] = relationship(back_populates="organization", lazy="select")
    tools: Mapped[list[Tool]] = relationship(back_populates="organization", lazy="select")


from app.models.agent import Agent  # noqa: E402, F401
from app.models.tool import Tool  # noqa: E402, F401
from app.models.user import User  # noqa: E402, F401
