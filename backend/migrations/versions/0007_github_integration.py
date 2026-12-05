"""GitHub integration: installations and discovered repository allowlist.

Adds two new tables only; no existing table is altered.

* ``github_installations`` — a GitHub App installation bound to exactly one tenant
  (``organization_id``). ``installation_id`` is globally unique so one GitHub
  installation cannot be claimed by two tenants. No credential material is stored:
  ``credential_ref`` is a non-secret pointer and the App private key lives in
  deployment config.
* ``github_repositories`` — the tenant-scoped, discovered repository allowlist the
  gateway adapter authorizes repository operations against.

Reversible: downgrade drops both tables and the installation-status enum type.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0007_github_integration"
down_revision = "0006_mfa_and_ownership"
branch_labels = None
depends_on = None


_INSTALLATION_STATUS = sa.Enum("ACTIVE", "SUSPENDED", "REVOKED", name="github_installation_status")


def upgrade() -> None:
    op.create_table(
        "github_installations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("installation_id", sa.BigInteger(), nullable=False),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="RESTRICT"),
            nullable=True,
        ),
        sa.Column("account_login", sa.String(200), nullable=False),
        sa.Column("account_type", sa.String(50), nullable=False, server_default="Organization"),
        sa.Column("account_id", sa.BigInteger(), nullable=True),
        sa.Column("repository_selection", sa.String(20), nullable=False, server_default="selected"),
        sa.Column(
            "permissions_json",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'{}'::jsonb"),
        ),
        sa.Column("status", _INSTALLATION_STATUS, nullable=False, server_default="ACTIVE"),
        sa.Column("credential_ref", sa.String(200), nullable=True),
        sa.Column("app_id", sa.String(50), nullable=True),
        sa.Column(
            "created_by_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("suspended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.UniqueConstraint("installation_id", name="uq_github_installations_installation_id"),
        sa.CheckConstraint(
            "repository_selection IN ('all', 'selected')",
            name="ck_github_installations_repository_selection",
        ),
        sa.CheckConstraint(
            "(status = 'REVOKED' AND revoked_at IS NOT NULL) "
            "OR (status <> 'REVOKED' AND revoked_at IS NULL)",
            name="ck_github_installations_revoked_state",
        ),
    )
    op.create_index(
        "ix_github_installations_installation_id", "github_installations", ["installation_id"]
    )
    op.create_index(
        "ix_github_installations_organization_id", "github_installations", ["organization_id"]
    )
    op.create_index("ix_github_installations_status", "github_installations", ["status"])
    op.create_index(
        "ix_github_installations_created_by_id", "github_installations", ["created_by_id"]
    )

    op.create_table(
        "github_repositories",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column(
            "installation_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("github_installations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "organization_id",
            postgresql.UUID(as_uuid=True),
            sa.ForeignKey("organizations.id", ondelete="RESTRICT"),
            nullable=True,
        ),
        sa.Column("github_repo_id", sa.BigInteger(), nullable=False),
        sa.Column("full_name", sa.String(400), nullable=False),
        sa.Column("owner", sa.String(200), nullable=False),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("private", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("default_branch", sa.String(200), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.UniqueConstraint(
            "installation_id", "github_repo_id", name="uq_github_repositories_installation_repo"
        ),
        sa.UniqueConstraint(
            "installation_id", "full_name", name="uq_github_repositories_installation_full_name"
        ),
    )
    op.create_index(
        "ix_github_repositories_installation_id", "github_repositories", ["installation_id"]
    )
    op.create_index(
        "ix_github_repositories_organization_id", "github_repositories", ["organization_id"]
    )


def downgrade() -> None:
    op.drop_index("ix_github_repositories_organization_id", table_name="github_repositories")
    op.drop_index("ix_github_repositories_installation_id", table_name="github_repositories")
    op.drop_table("github_repositories")
    op.drop_index("ix_github_installations_created_by_id", table_name="github_installations")
    op.drop_index("ix_github_installations_status", table_name="github_installations")
    op.drop_index("ix_github_installations_organization_id", table_name="github_installations")
    op.drop_index("ix_github_installations_installation_id", table_name="github_installations")
    op.drop_table("github_installations")
    _INSTALLATION_STATUS.drop(op.get_bind(), checkfirst=True)
