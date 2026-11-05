"""Generic single-database configuration with an async dbapi."""
# merge api key fingerprint and gateway enforcement

# revision identifiers, used by Alembic.
revision: str = "d8fc72023ac6"
down_revision: str | None = ("0003_agent_key_fingerprint", "0005_gateway_enforcement")
branch_labels: str | tuple[str, ...] | None = None
depends_on: str | tuple[str, ...] | None = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
