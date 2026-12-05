"""Absolute session lifetime: activity cannot extend a session past its hard cap.

The idle timeout still slides on every request, but ``issued_at`` anchors a
maximum age that renewal, refresh and CSRF rotation all respect.
"""

from __future__ import annotations

import json
import secrets
import time
import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.config import get_settings
from app.core.redis_client import get_redis
from app.core.security import generate_session_token, hash_session_token
from app.models.security_event import SecurityEvent
from app.services.auth import SESSION_COOKIE, csrf_digest


async def _login(client: AsyncClient, user: dict[str, Any]) -> dict[str, str]:
    response = await client.post(
        "/auth/login", json={"email": user["email"], "password": user["password"]}
    )
    assert response.status_code == 200, response.text
    return {"X-CSRF-Token": response.json()["csrf_token"]}


def _session_token(client: AsyncClient) -> str:
    # The jar can hold the crafted cookie and the app's re-issued cookie under
    # the same name (different domains); both carry the same token value.
    for cookie in client.cookies.jar:
        if cookie.name == SESSION_COOKIE:
            return cookie.value
    raise AssertionError("no session cookie present")


async def _read_session(client: AsyncClient) -> dict[str, Any]:
    token = _session_token(client)
    stored = await get_redis().get(f"session:{hash_session_token(token)}")
    assert stored is not None
    return json.loads(stored)


async def _rewrite_session(client: AsyncClient, **updates: Any) -> None:
    token = _session_token(client)
    key = f"session:{hash_session_token(token)}"
    data = json.loads(await get_redis().get(key))
    data.update(updates)
    await get_redis().set(key, json.dumps(data), ex=600)


async def _craft_session(
    client: AsyncClient,
    user_id: uuid.UUID | str,
    *,
    issued_at: int | None,
    expires_at: int,
) -> str:
    token = generate_session_token()
    csrf = secrets.token_urlsafe(32)
    payload: dict[str, Any] = {
        "user_id": str(user_id),
        "csrf_hash": csrf_digest(csrf),
        "auth_version": "0",
        "expires_at": expires_at,
    }
    if issued_at is not None:
        payload["issued_at"] = issued_at
    await get_redis().set(f"session:{hash_session_token(token)}", json.dumps(payload), ex=600)
    client.cookies.set(SESSION_COOKIE, token)
    return token


async def _event_types(test_session_factory: Any) -> set[str]:
    async with test_session_factory() as session:
        result = await session.execute(select(SecurityEvent.event_type))
        return set(result.scalars())


@pytest.mark.asyncio
async def test_absolute_expiry_kills_a_continuously_active_session(
    client: AsyncClient,
    registered_test_admin: dict[str, Any],
    test_session_factory: Any,
) -> None:
    absolute = get_settings().session_absolute_ttl_seconds
    now = int(time.time())
    # Idle expiry is far in the future: only the absolute cap can end this one.
    token = await _craft_session(
        client,
        registered_test_admin["id"],
        issued_at=now - absolute - 10,
        expires_at=now + 300,
    )
    response = await client.get("/auth/me")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "SESSION_EXPIRED"
    assert await get_redis().get(f"session:{hash_session_token(token)}") is None
    events = await _event_types(test_session_factory)
    assert "AUTH_SESSION_ABSOLUTE_EXPIRED" in events
    assert "AUTH_SESSION_EXPIRED" not in events


@pytest.mark.asyncio
async def test_sliding_renewal_is_capped_at_the_absolute_deadline(
    client: AsyncClient,
    registered_test_admin: dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    absolute = get_settings().session_absolute_ttl_seconds
    # Freeze the auth clock so the exact 30s cap assertion is deterministic under load.
    frozen = 1_800_000_000.0
    monkeypatch.setattr("app.services.auth.time", SimpleNamespace(time=lambda: frozen))
    now = int(frozen)
    issued_at = now - absolute + 30
    await _craft_session(
        client, registered_test_admin["id"], issued_at=issued_at, expires_at=now + 300
    )
    response = await client.get("/auth/me")
    assert response.status_code == 200, response.text
    data = await _read_session(client)
    assert data["issued_at"] == issued_at
    assert data["expires_at"] == issued_at + absolute
    cookie = response.headers.get("set-cookie", "")
    assert "Max-Age=30" in cookie or "max-age=30" in cookie.lower()


@pytest.mark.asyncio
async def test_refresh_preserves_issued_at(
    client: AsyncClient, registered_test_admin: dict[str, Any]
) -> None:
    csrf = await _login(client, registered_test_admin)
    original = await _read_session(client)
    refreshed = await client.post("/auth/refresh", headers=csrf)
    assert refreshed.status_code == 200, refreshed.text
    rotated = await _read_session(client)
    assert rotated["issued_at"] == original["issued_at"]
    absolute = get_settings().session_absolute_ttl_seconds
    assert rotated["expires_at"] <= rotated["issued_at"] + absolute


@pytest.mark.asyncio
async def test_refresh_cannot_resurrect_an_absolutely_expired_session(
    client: AsyncClient,
    registered_test_admin: dict[str, Any],
    test_session_factory: Any,
) -> None:
    csrf = await _login(client, registered_test_admin)
    absolute = get_settings().session_absolute_ttl_seconds
    await _rewrite_session(client, issued_at=int(time.time()) - absolute - 5)
    response = await client.post("/auth/refresh", headers=csrf)
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "SESSION_EXPIRED"
    assert "AUTH_SESSION_ABSOLUTE_EXPIRED" in await _event_types(test_session_factory)


@pytest.mark.asyncio
async def test_csrf_rotation_respects_the_absolute_deadline(
    client: AsyncClient, registered_test_admin: dict[str, Any]
) -> None:
    await _login(client, registered_test_admin)
    absolute = get_settings().session_absolute_ttl_seconds
    now = int(time.time())
    issued_at = now - absolute + 20
    await _rewrite_session(client, issued_at=issued_at, expires_at=now + 300)
    issued = await client.get("/auth/csrf")
    assert issued.status_code == 200, issued.text
    data = await _read_session(client)
    assert data["issued_at"] == issued_at
    assert data["expires_at"] == issued_at + absolute


@pytest.mark.asyncio
async def test_legacy_session_without_issued_at_gets_one_full_window(
    client: AsyncClient, registered_test_admin: dict[str, Any]
) -> None:
    now = int(time.time())
    await _craft_session(client, registered_test_admin["id"], issued_at=None, expires_at=now + 300)
    before = int(time.time())
    response = await client.get("/auth/me")
    assert response.status_code == 200, response.text
    data = await _read_session(client)
    assert before <= data["issued_at"] <= int(time.time())


@pytest.mark.asyncio
async def test_idle_expiry_still_works_inside_the_absolute_window(
    client: AsyncClient,
    registered_test_admin: dict[str, Any],
    test_session_factory: Any,
) -> None:
    now = int(time.time())
    token = await _craft_session(
        client, registered_test_admin["id"], issued_at=now - 60, expires_at=now - 1
    )
    response = await client.get("/auth/me")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "SESSION_EXPIRED"
    assert await get_redis().get(f"session:{hash_session_token(token)}") is None
    events = await _event_types(test_session_factory)
    assert "AUTH_SESSION_EXPIRED" in events
    assert "AUTH_SESSION_ABSOLUTE_EXPIRED" not in events
