"""Account lockout: bounded failed-attempt windows without user enumeration.

Drives the real ``/auth/login`` route so the Redis counter, the audit trail and
the generic error surface are exercised exactly as an attacker would meet them.
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.config import get_settings
from app.core.redis_client import get_redis
from app.models.security_event import SecurityEvent
from app.services.auth import SESSION_COOKIE


async def _login(client: AsyncClient, email: str, password: str) -> Any:
    return await client.post("/auth/login", json={"email": email, "password": password})


async def _event_counts(test_session_factory: Any) -> dict[str, int]:
    async with test_session_factory() as session:
        result = await session.execute(select(SecurityEvent.event_type))
        counts: dict[str, int] = {}
        for event_type in result.scalars():
            counts[event_type] = counts.get(event_type, 0) + 1
        return counts


@pytest.mark.asyncio
async def test_repeated_failures_lock_the_account(
    client: AsyncClient,
    registered_test_admin: dict[str, Any],
    test_session_factory: Any,
) -> None:
    settings = get_settings()
    for _ in range(settings.account_lockout_max_failures):
        denied = await _login(client, registered_test_admin["email"], "wrong-password-here")
        assert denied.status_code == 401

    # The correct password is now refused while the lockout window is open.
    locked = await _login(client, registered_test_admin["email"], registered_test_admin["password"])
    assert locked.status_code == 401
    assert locked.json()["error"]["code"] == "INVALID_CREDENTIALS"

    counts = await _event_counts(test_session_factory)
    assert counts.get("AUTH_ACCOUNT_LOCKED") == 1
    assert counts.get("AUTH_LOGIN_FAILED", 0) >= settings.account_lockout_max_failures

    key = f"authfail:{registered_test_admin['id']}"
    assert int(await get_redis().get(key)) >= settings.account_lockout_max_failures
    assert 0 < await get_redis().ttl(key) <= settings.account_lockout_seconds


@pytest.mark.asyncio
async def test_locked_account_is_indistinguishable_from_a_wrong_password(
    client: AsyncClient, registered_test_admin: dict[str, Any]
) -> None:
    settings = get_settings()
    for _ in range(settings.account_lockout_max_failures):
        await _login(client, registered_test_admin["email"], "wrong-password-here")
    locked = await _login(client, registered_test_admin["email"], registered_test_admin["password"])
    wrong = await _login(client, "nobody@example.com", "wrong-password-here")
    assert locked.status_code == wrong.status_code == 401
    assert locked.json()["error"] == wrong.json()["error"]


@pytest.mark.asyncio
async def test_lockout_window_expires_and_access_is_restored(
    client: AsyncClient, registered_test_admin: dict[str, Any]
) -> None:
    settings = get_settings()
    key = f"authfail:{registered_test_admin['id']}"
    # Simulate an accumulated lock whose bounded window is about to close.
    await get_redis().set(key, settings.account_lockout_max_failures, ex=1)
    denied = await _login(client, registered_test_admin["email"], registered_test_admin["password"])
    assert denied.status_code == 401

    await asyncio.sleep(1.1)
    restored = await _login(
        client, registered_test_admin["email"], registered_test_admin["password"]
    )
    assert restored.status_code == 200, restored.text


@pytest.mark.asyncio
async def test_successful_login_clears_the_failure_counter(
    client: AsyncClient, registered_test_admin: dict[str, Any]
) -> None:
    settings = get_settings()
    for _ in range(settings.account_lockout_max_failures - 1):
        await _login(client, registered_test_admin["email"], "wrong-password-here")
    ok = await _login(client, registered_test_admin["email"], registered_test_admin["password"])
    assert ok.status_code == 200, ok.text
    assert await get_redis().get(f"authfail:{registered_test_admin['id']}") is None


@pytest.mark.asyncio
async def test_unknown_email_never_creates_lockout_state(
    client: AsyncClient,
) -> None:
    for _ in range(get_settings().account_lockout_max_failures + 1):
        denied = await _login(client, "ghost@example.com", "wrong-password-here")
        assert denied.status_code == 401
    keys = [key async for key in get_redis().scan_iter(match="authfail:*")]
    assert keys == []


@pytest.mark.asyncio
async def test_concurrent_failures_cannot_race_past_the_threshold(
    client: AsyncClient,
    registered_test_admin: dict[str, Any],
    test_session_factory: Any,
) -> None:
    settings = get_settings()
    attempts = settings.account_lockout_max_failures + 3
    responses = await asyncio.gather(
        *(
            _login(client, registered_test_admin["email"], "wrong-password-here")
            for _ in range(attempts)
        )
    )
    assert all(response.status_code == 401 for response in responses)
    key = f"authfail:{registered_test_admin['id']}"
    assert int(await get_redis().get(key)) == attempts
    counts = await _event_counts(test_session_factory)
    # INCR is atomic: the threshold is crossed exactly once, so exactly one
    # lock event is recorded no matter how the attempts interleave.
    assert counts.get("AUTH_ACCOUNT_LOCKED") == 1


@pytest.mark.asyncio
async def test_locked_account_still_rejects_after_password_rotation(
    client: AsyncClient,
    registered_test_admin: dict[str, Any],
    test_session_factory: Any,
) -> None:
    """A lockout is account-scoped, not password-scoped."""
    from sqlalchemy import update

    from app.models.user import User

    settings = get_settings()
    for _ in range(settings.account_lockout_max_failures):
        await _login(client, registered_test_admin["email"], "wrong-password-here")
    async with test_session_factory() as session:
        from app.core.security import hash_password

        await session.execute(
            update(User)
            .where(User.id == registered_test_admin["id"])
            .values(pw_hash=hash_password("Brand-New-Password-2026!"))
        )
        await session.commit()
    denied = await _login(client, registered_test_admin["email"], "Brand-New-Password-2026!")
    assert denied.status_code == 401


@pytest.mark.asyncio
async def test_login_session_payload_carries_issued_at(
    client: AsyncClient, registered_test_admin: dict[str, Any]
) -> None:
    from app.core.security import hash_session_token

    before = int(time.time())
    response = await _login(
        client, registered_test_admin["email"], registered_test_admin["password"]
    )
    assert response.status_code == 200, response.text
    token = client.cookies.get(SESSION_COOKIE)
    assert token is not None
    stored = await get_redis().get(f"session:{hash_session_token(token)}")
    data = json.loads(stored)
    assert before <= data["issued_at"] <= int(time.time())
    assert data["expires_at"] == data["issued_at"] + get_settings().admin_session_ttl_seconds
    assert uuid.UUID(data["user_id"]) == registered_test_admin["id"]
