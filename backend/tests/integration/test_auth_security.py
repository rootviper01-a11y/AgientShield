"""Authentication and authorization security regressions.

Fixtures write only uniquely named TEST users to the disposable
``agentshield_test`` database; no production or development database is used.
"""

from __future__ import annotations

import json
import time
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.config import Environment, get_settings
from app.core.redis_client import get_redis
from app.core.security import generate_api_key, hash_password, hash_session_token
from app.models.agent import Agent
from app.models.security_event import SecurityEvent
from app.models.user import User


@pytest.mark.asyncio
async def test_invalid_credentials_are_generic_and_audited(
    client: AsyncClient,
    registered_test_user: dict[str, object],
    test_session_factory,
) -> None:
    response = await client.post(
        "/auth/login",
        json={"email": registered_test_user["email"], "password": "incorrect-password"},
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "INVALID_CREDENTIALS"
    assert response.json()["error"]["message"] == "Invalid email or password."
    assert "incorrect-password" not in response.text
    assert client.cookies.get("agentshield_session") is None
    async with test_session_factory() as session:
        event = await session.scalar(
            select(SecurityEvent).where(
                SecurityEvent.request_id == response.json()["request_id"],
                SecurityEvent.event_type == "AUTH_LOGIN_FAILED",
            )
        )
    assert event is not None


@pytest.mark.asyncio
async def test_login_rate_limit_is_audited(
    client: AsyncClient,
    test_session_factory,
) -> None:
    redis = get_redis()
    rate_key = "rate:login:127.0.0.1"
    await redis.set(rate_key, get_settings().rate_limit_login_per_minute, ex=60)
    response = await client.post(
        "/auth/login",
        json={"email": "rate-limited@example.com", "password": "irrelevant"},
    )
    assert response.status_code == 429, response.text
    async with test_session_factory() as session:
        event = await session.scalar(
            select(SecurityEvent).where(
                SecurityEvent.request_id == response.json()["request_id"],
                SecurityEvent.event_type == "AUTH_LOGIN_RATE_LIMITED",
            )
        )
    assert event is not None


@pytest.mark.asyncio
async def test_expired_session_is_revoked_and_audited(
    client: AsyncClient,
    registered_test_user: dict[str, object],
    test_session_factory,
) -> None:
    login = await client.post(
        "/auth/login",
        json={"email": registered_test_user["email"], "password": registered_test_user["password"]},
    )
    assert login.status_code == 200
    cookie = client.cookies.get("agentshield_session")
    assert cookie
    session_key = f"session:{hash_session_token(cookie)}"
    redis = get_redis()
    payload = json.loads(await redis.get(session_key))
    payload["expires_at"] = int(time.time()) - 1
    await redis.set(session_key, json.dumps(payload), ex=60)

    response = await client.get("/auth/me")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "SESSION_EXPIRED"
    assert await redis.get(session_key) is None
    async with test_session_factory() as session:
        event = await session.scalar(
            select(SecurityEvent).where(
                SecurityEvent.request_id == response.json()["request_id"],
                SecurityEvent.event_type == "AUTH_SESSION_EXPIRED",
            )
        )
    assert event is not None


@pytest.mark.asyncio
async def test_logout_revokes_session_and_records_audit_event(
    client: AsyncClient,
    registered_test_user: dict[str, object],
    test_session_factory,
) -> None:
    login = await client.post(
        "/auth/login",
        json={"email": registered_test_user["email"], "password": registered_test_user["password"]},
    )
    cookie = client.cookies.get("agentshield_session")
    assert login.status_code == 200 and cookie
    set_cookie = login.headers["set-cookie"].lower()
    assert "httponly" in set_cookie and "samesite=strict" in set_cookie
    assert login.headers["cache-control"] == "no-store"
    response = await client.post(
        "/auth/logout", headers={"X-CSRF-Token": login.json()["csrf_token"]}
    )
    assert response.status_code == 204
    after_logout = await client.get("/auth/me")
    assert after_logout.status_code == 401
    async with test_session_factory() as session:
        event = await session.scalar(
            select(SecurityEvent).where(
                SecurityEvent.request_id == response.headers["X-Request-ID"],
                SecurityEvent.event_type == "AUTH_LOGOUT",
            )
        )
    assert event is not None


@pytest.mark.asyncio
async def test_refresh_rotates_and_revokes_the_old_session(
    client: AsyncClient,
    registered_test_user: dict[str, object],
) -> None:
    login = await client.post(
        "/auth/login",
        json={"email": registered_test_user["email"], "password": registered_test_user["password"]},
    )
    old_token = client.cookies.get("agentshield_session")
    assert login.status_code == 200 and old_token

    redis = get_redis()
    old_key = f"session:{hash_session_token(old_token)}"
    refresh = await client.post(
        "/auth/refresh",
        headers={"X-CSRF-Token": login.json()["csrf_token"]},
    )
    new_token = client.cookies.get("agentshield_session")

    assert refresh.status_code == 200
    assert new_token and new_token != old_token
    assert await redis.get(old_key) is None
    assert await redis.get(f"session:{hash_session_token(new_token)}") is not None
    assert refresh.json()["csrf_token"] != login.json()["csrf_token"]


@pytest.mark.asyncio
async def test_production_login_cookie_sets_secure_attribute(
    client: AsyncClient,
    registered_test_user: dict[str, object],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import app.services.auth as auth_service

    production_settings = get_settings().model_copy(update={"environment": Environment.PRODUCTION})
    monkeypatch.setattr(auth_service, "get_settings", lambda: production_settings)

    response = await client.post(
        "/auth/login",
        json={"email": registered_test_user["email"], "password": registered_test_user["password"]},
    )

    assert response.status_code == 200
    set_cookie = response.headers["set-cookie"].lower()
    assert "secure" in set_cookie
    assert "httponly" in set_cookie
    assert "samesite=strict" in set_cookie


@pytest.mark.asyncio
async def test_read_only_role_cannot_create_agent_or_escalate_privileges(
    client: AsyncClient,
    registered_test_user: dict[str, object],
    test_session_factory,
) -> None:
    login = await client.post(
        "/auth/login",
        json={"email": registered_test_user["email"], "password": registered_test_user["password"]},
    )
    assert login.status_code == 200
    headers = {"X-CSRF-Token": login.json()["csrf_token"]}
    csrf_denied = await client.post("/api/v1/agents", json={"name": "missing-csrf"})
    assert csrf_denied.status_code == 403
    assert csrf_denied.json()["error"]["code"] == "CSRF_VALIDATION_FAILED"
    denied = await client.post(
        "/api/v1/agents", json={"name": "unauthorized-agent"}, headers=headers
    )
    assert denied.status_code == 403
    assert denied.json()["error"]["code"] == "FORBIDDEN"
    async with test_session_factory() as session:
        audit = await session.scalar(
            select(SecurityEvent).where(
                SecurityEvent.request_id == denied.json()["request_id"],
                SecurityEvent.event_type == "AUTHORIZATION_DENIED",
            )
        )
    assert audit is not None

    # Ordinary users cannot create accounts or promote themselves.
    escalation = await client.post(
        "/api/v1/users",
        json={
            "email": f"unprivileged-create-{uuid.uuid4().hex}@example.com",
            "full_name": "Attempted User",
            "password": "Test-Only-Password-123!",
        },
        headers=headers,
    )
    assert escalation.status_code == 403


@pytest.mark.asyncio
async def test_even_role_assigner_cannot_change_own_roles(
    client: AsyncClient,
    role_assign_test_user: dict[str, object],
    test_session_factory,
) -> None:
    login = await client.post(
        "/auth/login",
        json={
            "email": role_assign_test_user["email"],
            "password": role_assign_test_user["password"],
        },
    )
    assert login.status_code == 200
    actor_id = role_assign_test_user["id"]
    response = await client.post(
        f"/api/v1/users/{actor_id}/assign-role",
        json={"role_id": role_assign_test_user["role_id"]},
        headers={"X-CSRF-Token": login.json()["csrf_token"]},
    )
    assert response.status_code == 403
    async with test_session_factory() as session:
        event = await session.scalar(
            select(SecurityEvent).where(
                SecurityEvent.request_id == response.json()["request_id"],
                SecurityEvent.event_type == "PRIVILEGE_CHANGE_BLOCKED",
            )
        )
    assert event is not None


@pytest.mark.asyncio
async def test_role_admin_cannot_escalate_by_editing_own_role_permissions(
    client: AsyncClient,
    role_assign_test_user: dict[str, object],
    test_session_factory,
) -> None:
    login = await client.post(
        "/auth/login",
        json={
            "email": role_assign_test_user["email"],
            "password": role_assign_test_user["password"],
        },
    )
    assert login.status_code == 200
    response = await client.patch(
        f"/api/v1/roles/{role_assign_test_user['actor_role_id']}",
        json={"permissions": [{"resource": "users", "permission": "create"}]},
        headers={"X-CSRF-Token": login.json()["csrf_token"]},
    )
    assert response.status_code == 403
    async with test_session_factory() as session:
        event = await session.scalar(
            select(SecurityEvent).where(
                SecurityEvent.request_id == response.json()["request_id"],
                SecurityEvent.event_type == "PRIVILEGE_CHANGE_BLOCKED",
            )
        )
    assert event is not None


@pytest.mark.asyncio
async def test_admin_can_manage_least_privilege_roles_and_users(
    client: AsyncClient,
    registered_test_admin: dict[str, object],
) -> None:
    login = await client.post(
        "/auth/login",
        json={
            "email": registered_test_admin["email"],
            "password": registered_test_admin["password"],
        },
    )
    assert login.status_code == 200
    headers = {"X-CSRF-Token": login.json()["csrf_token"]}
    role = await client.post(
        "/api/v1/roles",
        json={
            "name": f"test_agent_reader_{uuid.uuid4().hex[:8]}",
            "description": "TEST fixture role",
            "permissions": [{"resource": "agents", "permission": "read"}],
        },
        headers=headers,
    )
    assert role.status_code == 201
    assert role.json()["permissions"] == [{"resource": "agents", "permission": "read"}]

    created = await client.post(
        "/api/v1/users",
        json={
            "email": f"created-test-user-{uuid.uuid4().hex}@example.com",
            "full_name": "TEST fixture user",
            "password": "Test-Only-Created-Password-987!",
        },
        headers=headers,
    )
    assert created.status_code == 201
    assert created.json()["roles"] == []
    assert "pw_hash" not in created.text

    assigned = await client.post(
        f"/api/v1/users/{created.json()['id']}/assign-role",
        json={"role_id": role.json()["id"]},
        headers=headers,
    )
    assert assigned.status_code == 200
    assert role.json()["name"] in assigned.json()["roles"]

    reserved_assignment = await client.post(
        f"/api/v1/users/{created.json()['id']}/assign-role",
        json={"role_id": registered_test_admin["role_id"]},
        headers=headers,
    )
    assert reserved_assignment.status_code == 403


@pytest.mark.asyncio
async def test_authenticated_user_cannot_read_another_users_agent(
    client: AsyncClient,
    registered_test_user: dict[str, object],
    test_session_factory,
) -> None:
    login = await client.post(
        "/auth/login",
        json={"email": registered_test_user["email"], "password": registered_test_user["password"]},
    )
    assert login.status_code == 200
    foreign_user_id = uuid.uuid4()
    async with test_session_factory() as session:
        foreign_owner = User(
            id=foreign_user_id,
            email=f"foreign-owner-{foreign_user_id.hex}@example.com",
            pw_hash=hash_password("TEST-ONLY-FOREIGN-OWNER-PASSWORD"),
            full_name="Test Fixture Owner",
        )
        _raw_key, key_hash = generate_api_key()
        agent = Agent(
            name=f"test-foreign-agent-{foreign_user_id.hex}",
            owner_id=foreign_user_id,
            api_key_hash=key_hash,
        )
        session.add_all([foreign_owner, agent])
        await session.commit()

    response = await client.get(f"/api/v1/agents/{agent.id}")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "NOT_FOUND"


@pytest.mark.asyncio
async def test_unauthenticated_admin_api_access_is_denied(client: AsyncClient) -> None:
    response = await client.get("/api/v1/agents")
    assert response.status_code == 401
