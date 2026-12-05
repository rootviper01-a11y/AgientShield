"""
SQLAlchemy async engine and session factory.

Design:
- Uses asyncpg for async PostgreSQL access
- Session is provided per-request via FastAPI dependency injection
- Engine is created once at startup (lifespan event in main.py)
- Never create sessions outside of the dependency or explicit context managers
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated

import structlog
from fastapi import Depends
from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.config import get_settings

log = structlog.get_logger(__name__)

# Module-level engine and session factory — initialised in lifespan
_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


async def init_db() -> None:
    """Create the async engine and session factory. Called at app startup."""
    global _engine, _session_factory

    settings = get_settings()
    database_url = str(settings.database_url)

    _engine = create_async_engine(
        database_url,
        # SQL echo can expose bound credentials and agent arguments in logs.
        echo=False,
        pool_size=10,
        max_overflow=20,
        pool_timeout=10,
        pool_recycle=1800,  # Recycle connections every 30 min
        pool_pre_ping=True,
        connect_args={"timeout": 10, "command_timeout": 15},
    )

    _session_factory = async_sessionmaker(
        _engine,
        expire_on_commit=False,  # Avoid lazy-load after commit
        class_=AsyncSession,
    )

    log.info("db.initialized")


async def close_db() -> None:
    """Dispose the engine. Called at app shutdown."""
    global _engine
    if _engine is not None:
        await _engine.dispose()
        log.info("db.closed")


async def check_db() -> None:
    """Run a bounded connectivity probe for readiness checks."""
    if _engine is None:
        raise RuntimeError("Database not initialised")
    async with _engine.connect() as connection:
        await connection.execute(text("SELECT 1"))


async def get_session() -> AsyncIterator[AsyncSession]:
    """
    FastAPI dependency: yields a database session per request.
    Rolls back automatically on exception; commits are explicit in service layer.
    """
    if _session_factory is None:
        raise RuntimeError("Database not initialised. Was init_db() called?")

    async with _session_factory() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise


# Type alias for cleaner dependency injection in endpoint signatures
DbSession = Annotated[AsyncSession, Depends(get_session)]


@asynccontextmanager
async def session_scope() -> AsyncIterator[AsyncSession]:
    """Standalone unit-of-work session for code outside request DI (tool adapters).

    Commits on success and rolls back on exception. Adapters use this to resolve
    installation/credential rows and append audit events on their own connection,
    independent of the gateway's request-scoped session.
    """
    if _session_factory is None:
        raise RuntimeError("Database not initialised. Was init_db() called?")
    async with _session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
