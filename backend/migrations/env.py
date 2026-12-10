"""
Alembic env.py — migration environment configuration.

- Reads DATABASE_URL_SYNC from environment (never hardcoded)
- Imports all models so Alembic can detect schema changes via autogenerate
- Uses synchronous psycopg2 driver (Alembic does not support asyncpg)
"""

from __future__ import annotations

import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

# ---------------------------------------------------------------------------
# Import all models so their metadata is registered on Base
# Order matters for dependency resolution
# ---------------------------------------------------------------------------
from app.db.base import Base  # noqa: F401 — registers DeclarativeBase
from app.models.agent import Agent, AgentToolPermission  # noqa: F401
from app.models.approval_request import ApprovalRequest  # noqa: F401
from app.models.github import GithubInstallation, GithubRepository  # noqa: F401
from app.models.organization import Organization  # noqa: F401
from app.models.policy import (
    Policy,  # noqa: F401
    PolicyVersion,  # noqa: F401
)
from app.models.security_event import SecurityEvent  # noqa: F401
from app.models.tool import Tool  # noqa: F401
from app.models.tool_call_event import ToolCallEvent  # noqa: F401
from app.models.tool_execution import ToolExecution  # noqa: F401
from app.models.user import (  # noqa: F401
    Role,
    RolePermission,  # noqa: F401
    User,
    UserRole,
)

# Alembic config object
config = context.config

# Prefer the DDL-scoped migrator account; fall back for existing CI setups.
db_url = os.environ.get("DATABASE_URL_MIGRATOR") or os.environ.get("DATABASE_URL_SYNC")
if db_url:
    config.set_main_option("sqlalchemy.url", db_url)

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    """Run migrations without a live DB connection (generates SQL script)."""
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations against a live database connection."""
    connectable = engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
