"""
Pytest configuration and shared fixtures for AgentShield backend tests.

Design principles:
- Each test gets a clean database (transaction rolled back after each test)
- No test shares state with another
- Real PostgreSQL used (via test DATABASE_URL) â€” no SQLite mocks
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
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

# Point tests at the test database â€” never the production database
TEST_DATABASE_URL = os.environ.get(
    "TEST_DATABASE_URL",
    "postgresql+asyncpg://agentshield:agentshield_test_only@localhost:5433/agentshield_test",
)
_test_url = make_url(TEST_DATABASE_URL)
if _test_url.database != "agentshield_test" or _test_url.host not in {
    "localhost",
    "127.0.0.1",
    "::1",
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
from app.models.github import GithubInstallation, GithubRepository  # noqa: E402, F401
from app.models.policy import Policy  # noqa: E402, F401
from app.models.security_event import SecurityEvent  # noqa: E402, F401
from app.models.tool import Tool  # noqa: E402, F401
from app.models.tool_call_event import ToolCallEvent  # noqa: E402, F401
from app.models.tool_execution import ToolExecution  # noqa: E402, F401
from app.models.user import Role, RolePermission, User, UserRole  # noqa: E402, F401

# ---------------------------------------------------------------
# Test engine â€” separate from the application engine
# ---------------------------------------------------------------
_test_engine = create_async_engine(TEST_DATABASE_URL, echo=False, poolclass=NullPool)
_test_session_factory = async_sessionmaker(_test_engine, expire_on_commit=False)

# Every table a test can write to, in dependency order for the read-back
# assertions below. `alembic_version` is excluded: schema state belongs to Alembic.
_TRUNCATABLE_TABLES = (
    "approval_requests",
    "tool_executions",
    "tool_call_events",
    "security_events",
    "github_repositories",
    "github_installations",
    "policy_versions",
    "policies",
    "agent_tool_permissions",
    "agents",
    "tools",
    "role_permissions",
    "user_roles",
    "organizations",
    "roles",
    "mfa_recovery_codes",
    "users",
)


@pytest.fixture()
def test_session_factory():
    """Test-only session factory targeting the isolated agentshield_test DB."""
    return _test_session_factory


@pytest_asyncio.fixture(scope="session")
async def require_migrated_test_database() -> AsyncIterator[None]:
    """Verify the disposable local database is migrated; never create/drop schema here."""
    async with _test_engine.connect() as conn:
        result = await conn.execute(text("SELECT version_num FROM alembic_version"))
        revision = result.scalar_one_or_none()
    if revision not in {
        "0004_organizations",
        "0005_gateway_enforcement",
        "d8fc72023ac6",
        "0006_mfa_and_ownership",
        "0007_github_integration",
        "0008_tenant_lifecycle",
        "0009_github_identity",
    }:
        raise RuntimeError(
            "Disposable test database is not at the expected migration revision; "
            "run `uv run alembic upgrade head` before integration tests."
        )
    yield None


@pytest_asyncio.fixture(scope="session")
async def test_database_available() -> bool:
    """False when this test run has no reachable database (the CI unit-test job)."""
    try:
        async with _test_engine.connect():
            return True
    except (SQLAlchemyError, OSError):
        return False


@pytest_asyncio.fixture(scope="function", autouse=True)
async def isolate_test_data(test_database_available: bool) -> AsyncIterator[None]:
    """
    Reset every application table around each database-backed test.

    Why: the credential/registry fixtures ``commit`` real rows (a transaction
    rollback cannot undo them) and the endpoints under test commit through the
    app's own session. Without this, fixtures and API writes accumulate in
    ``agentshield_test`` across the run, so an endpoint that should return an
    empty page returns another test's records.

    The CI unit-test job runs without a database; there the reset is a no-op.
    ``alembic_version`` is deliberately untouched - schema state is managed by
    Alembic, never by tests.
    """
    if not test_database_available:
        yield
        return

    async with _test_engine.begin() as conn:
        joined = ", ".join(f'"{name}"' for name in _TRUNCATABLE_TABLES)
        await conn.execute(text(f"TRUNCATE {joined} RESTART IDENTITY CASCADE"))

    yield


@pytest.fixture(scope="function", autouse=True)
def isolate_adapter_calls() -> None:
    """Reset the shared recording adapter's invocation log before every test.

    ``tests.recording_adapter`` keeps one process-global log and most gateway tests
    assert it is empty. Without a reset those assertions depend on which test ran
    last, so a file that legitimately executes an adapter fails an unrelated later
    test purely through collection order.
    """
    from tests.recording_adapter import clear_calls

    clear_calls()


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
        redis = get_redis()
        await redis.delete("rate:login:127.0.0.1")
        # Gateway counters are keyed by agent and source IP and would
        # otherwise leak between tests (and between local runs) for the
        # remainder of their 60 second window.
        async for key in redis.scan_iter(match="rate:gateway:*"):
            await redis.delete(key)
        # Concurrency slots are released in a finally block, but clear any
        # residue so a prior test's interrupted execution cannot hold a slot.
        async for key in redis.scan_iter(match="gateway:concurrent:*"):
            await redis.delete(key)
        # Lockout counters live for their full window; clear them so one
        # test's failed logins cannot lock another test's principal.
        async for key in redis.scan_iter(match="authfail:*"):
            await redis.delete(key)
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
                RolePermission(role_id=actor_role.id, resource="roles", permission="update"),
            ]
        )
        await session.commit()
    return {
        "id": actor_id,
        "email": email,
        "password": password,
        "role_id": target_role.id,
        "actor_role_id": actor_role.id,
    }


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
