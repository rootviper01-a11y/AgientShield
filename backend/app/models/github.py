"""ORM models for the GitHub integration.

Security design
---------------
- A GitHub App *installation* is bound to exactly one tenant (``organization_id``).
  ``installation_id`` is globally unique so the same GitHub installation can never
  be claimed by two tenants. NULL organization means a platform-global installation
  usable only by organization-less agents (mirrors Tool/Policy tenant scoping).
- No credential material is stored here. The App private key lives in deployment
  config; short-lived installation tokens are minted on demand and cached
  encrypted. ``credential_ref`` is a non-secret pointer, never a token.
- ``github_repositories`` is the discovered, tenant-scoped allowlist. The gateway
  adapter authorizes a repository operation only against an active row here, so an
  agent cannot reach a repository the installation was never granted.
"""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    String,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class GithubInstallationStatus(str, enum.Enum):
    ACTIVE = "ACTIVE"
    SUSPENDED = "SUSPENDED"
    REVOKED = "REVOKED"


class GithubInstallation(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "github_installations"
    __table_args__ = (
        UniqueConstraint("installation_id", name="uq_github_installations_installation_id"),
        CheckConstraint(
            "repository_selection IN ('all', 'selected')",
            name="ck_github_installations_repository_selection",
        ),
        CheckConstraint(
            "(status = 'REVOKED' AND revoked_at IS NOT NULL) "
            "OR (status <> 'REVOKED' AND revoked_at IS NULL)",
            name="ck_github_installations_revoked_state",
        ),
    )

    # GitHub's numeric installation identifier — the authoritative binding key.
    installation_id: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)

    # Tenant boundary. NULL = platform-global (organization-less agents only).
    organization_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )

    account_login: Mapped[str] = mapped_column(String(200), nullable=False)
    account_type: Mapped[str] = mapped_column(String(50), nullable=False, default="Organization")
    account_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)

    repository_selection: Mapped[str] = mapped_column(
        String(20), nullable=False, default="selected"
    )
    # Installation-level permissions granted by the GitHub App (data, not a secret).
    permissions_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict)

    status: Mapped[GithubInstallationStatus] = mapped_column(
        Enum(GithubInstallationStatus, name="github_installation_status"),
        nullable=False,
        default=GithubInstallationStatus.ACTIVE,
        index=True,
    )

    # Non-secret reference describing where the credential is derived from.
    credential_ref: Mapped[str | None] = mapped_column(String(200), nullable=True)
    app_id: Mapped[str | None] = mapped_column(String(50), nullable=True)

    # Ownership verification (STEP 7.2). A NULL ``ownership_verified_at`` marks a
    # legacy installation that has NOT been independently verified against an
    # authenticated GitHub user; the gateway refuses to execute through it until
    # re-verification completes. ``github_user_id`` is the verified GitHub actor.
    github_user_id: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    ownership_verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    verification_method: Mapped[str | None] = mapped_column(String(50), nullable=True)

    created_by_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    suspended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    organization: Mapped[Organization | None] = relationship(lazy="selectin")
    repositories: Mapped[list[GithubRepository]] = relationship(
        back_populates="installation", lazy="select", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return (
            f"<GithubInstallation id={self.id} installation_id={self.installation_id} "
            f"status={self.status}>"
        )


class GithubRepository(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "github_repositories"
    __table_args__ = (
        UniqueConstraint(
            "installation_id", "github_repo_id", name="uq_github_repositories_installation_repo"
        ),
        UniqueConstraint(
            "installation_id", "full_name", name="uq_github_repositories_installation_full_name"
        ),
    )

    installation_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("github_installations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    # Denormalized tenant for fast scoped queries; always equals the installation's
    # organization (enforced by the service layer).
    organization_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )

    github_repo_id: Mapped[int] = mapped_column(BigInteger, nullable=False)
    full_name: Mapped[str] = mapped_column(String(400), nullable=False)
    owner: Mapped[str] = mapped_column(String(200), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    private: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    default_branch: Mapped[str | None] = mapped_column(String(200), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    installation: Mapped[GithubInstallation] = relationship(back_populates="repositories")

    def __repr__(self) -> str:
        return f"<GithubRepository id={self.id} full_name={self.full_name!r}>"


from app.models.organization import Organization  # noqa: E402, F401
