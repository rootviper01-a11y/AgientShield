"""Session lifecycle: login, refresh, revoke, expiry, CSRF, logout, password change.

The session store is Redis and the single authority for "who is this request" is
``app.services.auth.current_user``. These tests drive the real ``/auth`` routes so
every fail-closed branch in that dependency is exercised with a real cookie jar.
"""

from __future__ import annotations

import json
import secrets
import time
import uuid
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, update

from app.core.redis_client import get_redis
from app.core.security import generate_session_token, hash_session_token
from app.models.security_event import SecurityEvent
from app.models.user import User
from app.services.auth import SESSION_COOKIE, csrf_digest

_NEW_PASSWORD = "Rotated-Safe-Password-2026!"


async def _login(client: AsyncClient, user: dict[str, Any]) -> dict[str, str]:
    response = await client.post(
        "/auth/login", json={"email": user["email"], "password": user["password"]}
    )
    assert response.status_code == 200, response.text
    return {"X-CSRF-Token": response.json()["csrf_token"]}


async def _csrf(client: AsyncClient) -> dict[str, str]:
    issued = await client.get("/auth/csrf")
    assert issued.status_code == 200, issued.text
    return {"X-CSRF-Token": issued.json()["csrf_token"]}


async def _craft_session(
    client: AsyncClient,
    user_id: uuid.UUID | str,
    *,
    auth_version: str = "0",
    expires_at: int | None = None,
    payload: Any = None,
    use_cookie: bool = True,
) -> str:
    """Install a session directly in Redis; optionally point the cookie jar at it."""
    token = generate_session_token()
    csrf = secrets.token_urlsafe(32)
    stored = (
        payload
        if payload is not None
        else json.dumps(
            {
                "user_id": str(user_id),
                "csrf_hash": csrf_digest(csrf),
                "auth_version": auth_version,
                "expires_at": (expires_at if expires_at is not None else int(time.time()) + 300),
            }
        )
    )
    await get_redis().set(f"session:{hash_session_token(token)}", stored, ex=600)
    if use_cookie:
        client.cookies.set(SESSION_COOKIE, token)
    return token


async def _event_types(test_session_factory: Any) -> set[str]:
    async with test_session_factory() as session:
        result = await session.execute(select(SecurityEvent.event_type))
        return set(result.scalars())


@pytest.mark.asyncio
async def test_me_returns_the_authenticated_principal(
    client: AsyncClient, registered_test_admin: dict[str, Any]
) -> None:
    await _login(client, registered_test_admin)
    response = await client.get("/auth/me")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["email"] == registered_test_admin["email"]
    assert body["roles"] == ["super_admin"]
    assert body["is_active"] is True
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.asyncio
async def test_unauthenticated_request_is_rejected(client: AsyncClient) -> None:
    response = await client.get("/auth/me")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "AUTHENTICATION_FAILED"


@pytest.mark.asyncio
async def test_login_email_is_case_insensitive(
    client: AsyncClient, registered_test_admin: dict[str, Any]
) -> None:
    response = await client.post(
        "/auth/login",
        json={
            "email": str(registered_test_admin["email"]).upper(),
            "password": registered_test_admin["password"],
        },
    )
    assert response.status_code == 200, response.text
    assert (await client.get("/auth/me")).status_code == 200


@pytest.mark.asyncio
async def test_failed_login_is_audited(
    client: AsyncClient,
    registered_test_admin: dict[str, Any],
    test_session_factory: Any,
) -> None:
    response = await client.post(
        "/auth/login",
        json={"email": registered_test_admin["email"], "password": "wrong-password-here"},
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "INVALID_CREDENTIALS"
    assert "wrong-password" not in response.text
    assert "AUTH_LOGIN_FAILED" in await _event_types(test_session_factory)


@pytest.mark.asyncio
async def test_unknown_email_and_deactivated_account_are_indistinguishable(
    client: AsyncClient,
    registered_test_admin: dict[str, Any],
    test_session_factory: Any,
) -> None:
    unknown = await client.post(
        "/auth/login", json={"email": "nobody@example.com", "password": "whatever-123456"}
    )
    async with test_session_factory() as session:
        await session.execute(
            update(User).where(User.id == registered_test_admin["id"]).values(is_active=False)
        )
        await session.commit()
    deactivated = await client.post(
        "/auth/login",
        json={
            "email": registered_test_admin["email"],
            "password": registered_test_admin["password"],
        },
    )
    assert unknown.status_code == deactivated.status_code == 401
    assert unknown.json()["error"] == deactivated.json()["error"]


@pytest.mark.asyncio
async def test_login_rate_limit_is_audited_once(
    client: AsyncClient,
    registered_test_admin: dict[str, Any],
    test_session_factory: Any,
) -> None:
    await get_redis().set("rate:login:127.0.0.1", 10, ex=60)
    denied = await client.post(
        "/auth/login",
        json={
            "email": registered_test_admin["email"],
            "password": registered_test_admin["password"],
        },
    )
    assert denied.status_code == 429
    assert denied.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
    again = await client.post(
        "/auth/login",
        json={
            "email": registered_test_admin["email"],
            "password": registered_test_admin["password"],
        },
    )
    assert again.status_code == 429
    assert await _event_types(test_session_factory) == {"AUTH_LOGIN_RATE_LIMITED"}


@pytest.mark.asyncio
async def test_logout_destroys_the_session(
    client: AsyncClient,
    registered_test_admin: dict[str, Any],
    test_session_factory: Any,
) -> None:
    csrf = await _login(client, registered_test_admin)
    token = client.cookies.get(SESSION_COOKIE)
    assert token is not None
    response = await client.post("/auth/logout", headers=csrf)
    assert response.status_code == 204
    assert await get_redis().get(f"session:{hash_session_token(token)}") is None
    assert (await client.get("/auth/me")).status_code == 401
    assert "AUTH_LOGOUT" in await _event_types(test_session_factory)


@pytest.mark.asyncio
async def test_csrf_route_rotates_the_token_and_invalidates_the_previous_one(
    client: AsyncClient,
    registered_test_admin: dict[str, Any],
    test_session_factory: Any,
) -> None:
    original = await _login(client, registered_test_admin)
    issued = await client.get("/auth/csrf")
    assert issued.status_code == 200, issued.text
    assert issued.headers["cache-control"] == "no-store"
    rotated = issued.json()["csrf_token"]
    assert rotated != original["X-CSRF-Token"]

    stale = await client.post("/api/v1/agents", json={"name": "stale-csrf"}, headers=original)
    assert stale.status_code == 403
    assert stale.json()["error"]["code"] == "CSRF_VALIDATION_FAILED"

    fresh = await client.post(
        "/api/v1/agents", json={"name": "fresh-csrf"}, headers={"X-CSRF-Token": rotated}
    )
    assert fresh.status_code == 201, fresh.text
    assert "AUTH_CSRF_REJECTED" in await _event_types(test_session_factory)


@pytest.mark.asyncio
async def test_second_login_replaces_the_first_session(
    client: AsyncClient, registered_test_admin: dict[str, Any]
) -> None:
    await _login(client, registered_test_admin)
    first_token = client.cookies.get(SESSION_COOKIE)
    assert first_token is not None
    await _login(client, registered_test_admin)
    assert client.cookies.get(SESSION_COOKIE) != first_token
    assert await get_redis().get(f"session:{hash_session_token(first_token)}") is None


@pytest.mark.asyncio
async def test_refresh_issues_a_new_token_and_forgets_the_old_one(
    client: AsyncClient,
    registered_test_admin: dict[str, Any],
    test_session_factory: Any,
) -> None:
    await _login(client, registered_test_admin)
    old_token = client.cookies.get(SESSION_COOKIE)
    assert old_token is not None

    unguarded = await client.post("/auth/refresh", headers={"X-CSRF-Token": "wrong-token"})
    assert unguarded.status_code == 403
    assert (await client.get("/auth/me")).status_code == 200

    refreshed = await client.post("/auth/refresh", headers=await _csrf(client))
    assert refreshed.status_code == 200, refreshed.text
    new_token = client.cookies.get(SESSION_COOKIE)
    assert new_token not in {None, old_token}
    assert await get_redis().get(f"session:{hash_session_token(old_token)}") is None
    assert await get_redis().get(f"session:{hash_session_token(new_token)}") is not None
    assert refreshed.json()["csrf_token"]
    assert "AUTH_SESSION_REFRESHED" in await _event_types(test_session_factory)

    from app.main import app

    async with AsyncClient(
        transport=ASGITransport(app=app, client=("127.0.0.1", 12345)),
        base_url="http://test",
        cookies={SESSION_COOKIE: old_token},
    ) as stale:
        assert (await stale.get("/auth/me")).status_code == 401


@pytest.mark.asyncio
async def test_corrupt_session_payload_fails_closed(client: AsyncClient) -> None:
    token = await _craft_session(client, uuid.uuid4(), payload=json.dumps({"not": "a session"}))
    response = await client.get("/auth/me")
    assert response.status_code == 401
    assert await get_redis().get(f"session:{hash_session_token(token)}") is None


@pytest.mark.asyncio
async def test_unparseable_user_id_in_session_is_rejected(client: AsyncClient) -> None:
    await _craft_session(client, uuid.uuid4(), payload=json.dumps({"user_id": "not-a-uuid"}))
    assert (await client.get("/auth/me")).status_code == 401


@pytest.mark.asyncio
async def test_session_without_an_expiry_is_rejected(
    client: AsyncClient, registered_test_admin: dict[str, Any]
) -> None:
    await _craft_session(
        client,
        registered_test_admin["id"],
        payload=json.dumps({"user_id": str(registered_test_admin["id"])}),
    )
    response = await client.get("/auth/me")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "AUTHENTICATION_FAILED"


@pytest.mark.asyncio
async def test_expired_session_is_audited_and_cleared(
    client: AsyncClient,
    registered_test_admin: dict[str, Any],
    test_session_factory: Any,
) -> None:
    token = await _craft_session(
        client, registered_test_admin["id"], expires_at=int(time.time()) - 1
    )
    response = await client.get("/auth/me")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "SESSION_EXPIRED"
    assert await get_redis().get(f"session:{hash_session_token(token)}") is None
    assert "AUTH_SESSION_EXPIRED" in await _event_types(test_session_factory)


@pytest.mark.asyncio
async def test_bumped_credential_version_revokes_live_sessions(
    client: AsyncClient,
    registered_test_admin: dict[str, Any],
    test_session_factory: Any,
) -> None:
    user_id = uuid.UUID(str(registered_test_admin["id"]))
    token = await _craft_session(client, user_id, auth_version="0")
    await get_redis().set(f"auth-version:{user_id}", "1")
    response = await client.get("/auth/me")
    assert response.status_code == 401
    assert await get_redis().get(f"session:{hash_session_token(token)}") is None
    assert "AUTH_SESSION_REVOKED" in await _event_types(test_session_factory)


@pytest.mark.asyncio
async def test_deactivated_account_loses_its_live_session(
    client: AsyncClient,
    registered_test_admin: dict[str, Any],
    test_session_factory: Any,
) -> None:
    token = await _craft_session(client, uuid.UUID(str(registered_test_admin["id"])))
    async with test_session_factory() as session:
        await session.execute(
            update(User).where(User.id == registered_test_admin["id"]).values(is_active=False)
        )
        await session.commit()
    assert (await client.get("/auth/me")).status_code == 401
    assert await get_redis().get(f"session:{hash_session_token(token)}") is None


@pytest.mark.asyncio
async def test_change_password_validates_the_current_one_and_revokes_everything(
    client: AsyncClient,
    registered_test_admin: dict[str, Any],
    test_session_factory: Any,
) -> None:
    csrf = await _login(client, registered_test_admin)
    user_id = uuid.UUID(str(registered_test_admin["id"]))
    other_token = await _craft_session(client, user_id, use_cookie=False)
    live_token = client.cookies.get(SESSION_COOKIE)
    assert live_token is not None

    wrong = await client.post(
        "/auth/change-password",
        json={"current_password": "not-the-password-123", "new_password": _NEW_PASSWORD},
        headers=csrf,
    )
    assert wrong.status_code == 401
    assert wrong.json()["error"]["code"] == "INVALID_CREDENTIALS"

    unchanged = await client.post(
        "/auth/change-password",
        json={
            "current_password": registered_test_admin["password"],
            "new_password": registered_test_admin["password"],
        },
        headers=csrf,
    )
    assert unchanged.status_code == 422
    assert unchanged.json()["error"]["code"] == "INVALID_REQUEST"

    changed = await client.post(
        "/auth/change-password",
        json={
            "current_password": registered_test_admin["password"],
            "new_password": _NEW_PASSWORD,
        },
        headers=csrf,
    )
    assert changed.status_code == 204, changed.text
    assert await get_redis().get(f"session:{hash_session_token(live_token)}") is None
    assert int(await get_redis().get(f"auth-version:{user_id}")) >= 1
    events = await _event_types(test_session_factory)
    assert {"AUTH_PASSWORD_CHANGE_FAILED", "USER_PASSWORD_CHANGED"} <= events

    old_password = await client.post(
        "/auth/login",
        json={
            "email": registered_test_admin["email"],
            "password": registered_test_admin["password"],
        },
    )
    assert old_password.status_code == 401
    rotated = await client.post(
        "/auth/login",
        json={"email": registered_test_admin["email"], "password": _NEW_PASSWORD},
    )
    assert rotated.status_code == 200, rotated.text
    client.cookies.set(SESSION_COOKIE, other_token)
    revoked = await client.get("/auth/me")
    assert revoked.status_code == 401
    assert "AUTH_SESSION_REVOKED" in await _event_types(test_session_factory)


@pytest.mark.asyncio
async def test_change_password_requires_a_session(client: AsyncClient) -> None:
    response = await client.post(
        "/auth/change-password",
        json={"current_password": "whatever-123456", "new_password": _NEW_PASSWORD},
    )
    assert response.status_code == 401
