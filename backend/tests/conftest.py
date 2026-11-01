"""
Pytest configuration and shared fixtures for AgentShield backend tests.

Design principles:
- Each test gets a clean database (transaction rolled back after each test)
- No test shares state with another
- Real PostgreSQL used (via test DATABASE_URL) — no SQLite mocks
- FastAPI test client uses the ASGI lifespan (DB + Redis connections are real)
- Fixtures are clearly labelled: use `_dev_fixture` suffix for any test data
  that should never appear in production
"""

from __future__ import annotations

import os
import uuid
from collections.abc import AsyncIterator

import pytest
import pytest_asyncio
from asgi_lifespan import LifespanManager
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

# Point tests at the test database — never the production database
TEST_DATABASE_URL = os.environ.get(
    "TEST_DATABASE_URL",
    "postgresql+asyncpg://agentshield:agentshield_test_only@localhost:5433/agentshield_test",
)
_test_url = make_url(TEST_DATABASE_URL)
if _test_url.database != "agentshield_test" or _test_url.host not in {
    "localhost",
    "127.0.0.1",
    "::1",
    # Docker Desktop host bridge; still restricted to the explicit test DB name.
    "host.docker.internal",
    # Fixed name of the disposable PostgreSQL service in docker-compose.test.yml.
    "agentshield_test_db",
}:
    raise RuntimeError(
        "Tests only connect to a local PostgreSQL database named agentshield_test. "
        "Use docker/docker-compose.test.yml; refusing the configured URL."
    )

# Override DATABASE_URL before importing app so config picks it up
os.environ["DATABASE_URL"] = TEST_DATABASE_URL
os.environ["DATABASE_URL_SYNC"] = TEST_DATABASE_URL.replace("+asyncpg", "")
os.environ.setdefault("REDIS_URL", "redis://localhost:6380/1")  # Isolated test Redis service
os.environ.setdefault("SECRET_KEY", "test-secret-key-that-is-long-enough-for-validation")
os.environ.setdefault("ENVIRONMENT", "development")

from app.core.security import hash_password  # noqa: E402
from app.models.agent import Agent, AgentToolPermission  # noqa: E402, F401
from app.models.approval_request import ApprovalRequest  # noqa: E402, F401
from app.models.policy import Policy  # noqa: E402, F401
from app.models.security_event import SecurityEvent  # noqa: E402, F401
from app.models.tool import Tool  # noqa: E402, F401
from app.models.tool_call_event import ToolCallEvent  # noqa: E402, F401
from app.models.tool_execution import ToolExecution  # noqa: E402, F401
from app.models.user import Role, RolePermission, User, UserRole  # noqa: E402, F401

# ---------------------------------------------------------------
# Test engine — separate from the application engine
# ---------------------------------------------------------------
_test_engine = create_async_engine(TEST_DATABASE_URL, echo=False, poolclass=NullPool)
_test_session_factory = async_sessionmaker(_test_engine, expire_on_commit=False)


@pytest.fixture()
def test_session_factory():
    """Test-only session factory targeting the isolated agentshield_test DB."""
    return _test_session_factory


@pytest_asyncio.fixture()
async def require_migrated_test_database() -> AsyncIterator[None]:
    """Verify the disposable local database is migrated; never create/drop schema here."""
    async with _test_engine.connect() as conn:
        result = await conn.execute(text("SELECT version_num FROM alembic_version"))
        revision = result.scalar_one_or_none()
    if revision != "0003_agent_key_fingerprint":
        raise RuntimeError(
            "Disposable test database is not at the expected migration revision; "
            "run `uv run alembic upgrade head` before integration tests."
        )
    yield None


@pytest_asyncio.fixture()
async def db_session(require_migrated_test_database: None) -> AsyncIterator[AsyncSession]:
    """
    Provide a clean database session per test.
    All writes are rolled back after the test completes.

    Requesting the migration guard keeps database access out of unit tests.
    """
    async with _test_session_factory() as session, session.begin():
        yield session
        await session.rollback()


@pytest_asyncio.fixture()
async def client(require_migrated_test_database: None) -> AsyncIterator[AsyncClient]:
    """
    Provide an async HTTP test client wired to the FastAPI app.
    The full lifespan (DB + Redis init) runs for each test.
    """
    from app.core.redis_client import get_redis
    from app.main import app  # Import here so env vars are set first

    async with (
        LifespanManager(app),
        AsyncClient(
            transport=ASGITransport(app=app, client=("127.0.0.1", 12345)),
            base_url="http://test",
        ) as ac,
    ):
        await get_redis().delete("rate:login:127.0.0.1")
        yield ac


@pytest_asyncio.fixture()
async def registered_test_user(require_migrated_test_database: None) -> dict[str, object]:
    """Persist a clearly test-only, least-privilege identity in agentshield_test."""
    suffix = uuid.uuid4().hex
    email = f"security-test-{suffix}@example.com"
    password = "Test-Only-Password-987!"
    role_name = f"test_read_agents_{suffix}"
    user_id = uuid.uuid4()
    async with _test_session_factory() as session:
        role = Role(name=role_name, description="TEST FIXTURE: read-only agent access")
        user = User(
            id=user_id, email=email, pw_hash=hash_password(password), full_name="Test Fixture"
        )
        session.add_all([role, user])
        await session.flush()
        session.add_all(
            [
                UserRole(user_id=user.id, role_id=role.id),
                RolePermission(role_id=role.id, resource="agents", permission="read"),
            ]
        )
        await session.commit()
    return {"id": user_id, "email": email, "password": password}


@pytest_asyncio.fixture()
async def role_assign_test_user(require_migrated_test_database: None) -> dict[str, object]:
    """TEST-ONLY principal allowed to assign roles, for self-escalation checks."""
    suffix = uuid.uuid4().hex
    email = f"role-assign-test-{suffix}@example.com"
    password = "Test-Only-Role-Password-987!"
    actor_id = uuid.uuid4()
    async with _test_session_factory() as session:
        actor_role = Role(name=f"test_assign_role_{suffix}", description="TEST FIXTURE")
        target_role = Role(name=f"test_target_role_{suffix}", description="TEST FIXTURE")
        actor = User(
            id=actor_id, email=email, pw_hash=hash_password(password), full_name="Test Fixture"
        )
        session.add_all([actor_role, target_role, actor])
        await session.flush()
        session.add_all(
            [
                UserRole(user_id=actor.id, role_id=actor_role.id),
                RolePermission(role_id=actor_role.id, resource="users", permission="assign_role"),
            ]
        )
        await session.commit()
    return {"id": actor_id, "email": email, "password": password, "role_id": target_role.id}


@pytest_asyncio.fixture()
async def registered_test_admin(require_migrated_test_database: None) -> dict[str, object]:
    """TEST-ONLY super administrator in the disposable database."""
    suffix = uuid.uuid4().hex
    email = f"super-admin-test-{suffix}@example.com"
    password = "Test-Only-Admin-Password-987!"
    user_id = uuid.uuid4()
    async with _test_session_factory() as session:
        role = await session.scalar(select(Role).where(Role.name == "super_admin"))
        if role is None:
            role = Role(name="super_admin", description="TEST FIXTURE: reserved administrator")
            session.add(role)
            await session.flush()
        user = User(
            id=user_id, email=email, pw_hash=hash_password(password), full_name="Test Fixture Admin"
        )
        session.add(user)
        await session.flush()
        session.add(UserRole(user_id=user.id, role_id=role.id))
        await session.commit()
    return {"id": user_id, "email": email, "password": password, "role_id": role.id}
