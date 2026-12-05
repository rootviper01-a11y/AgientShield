"""TOTP MFA: enrollment, gated sign-in, replay protection, recovery codes, disable.

Drives the real ``/auth`` routes. TOTP codes are produced with the same RFC 6238
primitive the service uses, so the tests exercise the genuine verification path
rather than a mock.
"""

from __future__ import annotations

import time
import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.core.redis_client import get_redis
from app.core.security import hash_session_token
from app.core.totp import provisioning_uri, totp_at
from app.models.security_event import SecurityEvent
from app.models.user import MfaRecoveryCode, User
from app.services.auth import SESSION_COOKIE


async def _login(client: AsyncClient, user: dict[str, Any]) -> dict[str, Any]:
    response = await client.post(
        "/auth/login", json={"email": user["email"], "password": user["password"]}
    )
    assert response.status_code == 200, response.text
    return response.json()


def _csrf(body: dict[str, Any]) -> dict[str, str]:
    return {"X-CSRF-Token": body["csrf_token"]}


async def _enroll_and_enable(client: AsyncClient, user: dict[str, Any]) -> tuple[str, list[str]]:
    body = await _login(client, user)
    enrolled = await client.post("/auth/mfa/enroll", headers=_csrf(body))
    assert enrolled.status_code == 200, enrolled.text
    secret = enrolled.json()["secret"]
    assert enrolled.json()["provisioning_uri"] == provisioning_uri(secret, user["email"])
    # Enable at the previous timestep so the consumed-step marker leaves the
    # current step free for the sign-in codes the tests generate below.
    code = totp_at(secret, int(time.time()) - 30)
    enabled = await client.post("/auth/mfa/enable", json={"code": code}, headers=_csrf(body))
    assert enabled.status_code == 200, enabled.text
    return secret, enabled.json()["recovery_codes"]


async def _event_types(factory: Any) -> set[str]:
    async with factory() as session:
        result = await session.execute(select(SecurityEvent.event_type))
        return set(result.scalars())


@pytest.mark.asyncio
async def test_enroll_enable_provisions_secret_and_recovery_codes(
    client: AsyncClient, registered_test_user: dict[str, Any], test_session_factory: Any
) -> None:
    secret, codes = await _enroll_and_enable(client, registered_test_user)
    assert secret
    assert len(codes) == 10
    assert len(set(codes)) == 10

    async with test_session_factory() as session:
        user = await session.scalar(select(User).where(User.id == registered_test_user["id"]))
        assert user is not None
        assert user.mfa_enabled is True
        assert user.mfa_secret == secret
        stored = (
            await session.execute(select(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id))
        ).scalars()
        hashes = [row.code_hash for row in stored]
    # Only hashes are persisted; no plaintext recovery code is stored.
    assert len(hashes) == 10
    for code in codes:
        assert code not in hashes
    assert "MFA_ENABLED" in await _event_types(test_session_factory)


@pytest.mark.asyncio
async def test_enable_rejects_a_wrong_code(
    client: AsyncClient, registered_test_user: dict[str, Any]
) -> None:
    body = await _login(client, registered_test_user)
    enrolled = await client.post("/auth/mfa/enroll", headers=_csrf(body))
    secret = enrolled.json()["secret"]
    wrong = totp_at(secret, int(time.time()) - 3600)
    denied = await client.post("/auth/mfa/enable", json={"code": wrong}, headers=_csrf(body))
    assert denied.status_code == 401
    assert denied.json()["error"]["code"] == "MFA_VERIFICATION_FAILED"


@pytest.mark.asyncio
async def test_mfa_login_is_gated_until_verified(
    client: AsyncClient, registered_test_user: dict[str, Any]
) -> None:
    secret, _ = await _enroll_and_enable(client, registered_test_user)
    body = await _login(client, registered_test_user)
    assert body["mfa_required"] is True

    # The pending session must not open any authenticated API.
    blocked = await client.get("/auth/me")
    assert blocked.status_code == 401
    assert blocked.json()["error"]["code"] == "MFA_REQUIRED"
    agents = await client.get("/api/v1/agents")
    assert agents.status_code == 401

    code = totp_at(secret, int(time.time()))
    verified = await client.post("/auth/mfa/verify", json={"code": code}, headers=_csrf(body))
    assert verified.status_code == 200, verified.text
    assert verified.json()["mfa_required"] is False
    assert (await client.get("/auth/me")).status_code == 200


@pytest.mark.asyncio
async def test_totp_code_cannot_be_replayed(
    client: AsyncClient, registered_test_user: dict[str, Any]
) -> None:
    secret, _ = await _enroll_and_enable(client, registered_test_user)
    code = totp_at(secret, int(time.time()))

    first = await _login(client, registered_test_user)
    ok = await client.post("/auth/mfa/verify", json={"code": code}, headers=_csrf(first))
    assert ok.status_code == 200, ok.text

    # A fresh pending session, but the same timestep has already been consumed.
    second = await _login(client, registered_test_user)
    replayed = await client.post("/auth/mfa/verify", json={"code": code}, headers=_csrf(second))
    assert replayed.status_code == 401
    assert replayed.json()["error"]["code"] == "MFA_VERIFICATION_FAILED"


@pytest.mark.asyncio
async def test_recovery_code_signs_in_once_and_is_then_spent(
    client: AsyncClient, registered_test_user: dict[str, Any], test_session_factory: Any
) -> None:
    _, codes = await _enroll_and_enable(client, registered_test_user)
    recovery = codes[0]

    first = await _login(client, registered_test_user)
    ok = await client.post("/auth/mfa/verify", json={"code": recovery}, headers=_csrf(first))
    assert ok.status_code == 200, ok.text
    assert (await client.get("/auth/me")).status_code == 200

    second = await _login(client, registered_test_user)
    spent = await client.post("/auth/mfa/verify", json={"code": recovery}, headers=_csrf(second))
    assert spent.status_code == 401

    async with test_session_factory() as session:
        used = (
            await session.execute(
                select(MfaRecoveryCode).where(
                    MfaRecoveryCode.user_id == registered_test_user["id"],
                    MfaRecoveryCode.used_at.is_not(None),
                )
            )
        ).scalars()
        assert len(list(used)) == 1
    events = await _event_types(test_session_factory)
    assert "MFA_LOGIN_SUCCEEDED" in events


@pytest.mark.asyncio
async def test_verify_requires_csrf_and_a_pending_session(
    client: AsyncClient, registered_test_user: dict[str, Any]
) -> None:
    secret, _ = await _enroll_and_enable(client, registered_test_user)
    body = await _login(client, registered_test_user)
    code = totp_at(secret, int(time.time()))
    no_csrf = await client.post("/auth/mfa/verify", json={"code": code})
    assert no_csrf.status_code == 403
    assert no_csrf.json()["error"]["code"] == "CSRF_VALIDATION_FAILED"

    # After a full login (no pending session) the verify route refuses. The
    # successful verify rotated the CSRF token, so reuse the fresh one.
    ok = await client.post("/auth/mfa/verify", json={"code": code}, headers=_csrf(body))
    assert ok.status_code == 200, ok.text
    again = await client.post("/auth/mfa/verify", json={"code": code}, headers=_csrf(ok.json()))
    assert again.status_code == 401


@pytest.mark.asyncio
async def test_disable_requires_password_and_code_then_revokes_sessions(
    client: AsyncClient, registered_test_user: dict[str, Any], test_session_factory: Any
) -> None:
    secret, _ = await _enroll_and_enable(client, registered_test_user)
    # Re-authenticate through MFA to obtain a full session.
    body = await _login(client, registered_test_user)
    code = totp_at(secret, int(time.time()))
    verified = await client.post("/auth/mfa/verify", json={"code": code}, headers=_csrf(body))
    full_csrf = _csrf(verified.json())

    wrong_password = await client.post(
        "/auth/mfa/disable",
        json={"password": "not-the-password", "code": totp_at(secret, int(time.time()))},
        headers=full_csrf,
    )
    assert wrong_password.status_code == 401

    fresh_code = totp_at(secret, int(time.time()) + 30)
    disabled = await client.post(
        "/auth/mfa/disable",
        json={"password": registered_test_user["password"], "code": fresh_code},
        headers=full_csrf,
    )
    assert disabled.status_code == 204, disabled.text

    async with test_session_factory() as session:
        user = await session.scalar(select(User).where(User.id == registered_test_user["id"]))
        assert user is not None
        assert user.mfa_enabled is False
        assert user.mfa_secret is None
        remaining = (
            await session.execute(select(MfaRecoveryCode).where(MfaRecoveryCode.user_id == user.id))
        ).scalars()
        assert list(remaining) == []
    assert "MFA_DISABLED" in await _event_types(test_session_factory)

    # The next sign-in no longer asks for a second factor.
    plain = await _login(client, registered_test_user)
    assert plain["mfa_required"] is False


@pytest.mark.asyncio
async def test_recovery_codes_can_be_regenerated_with_password(
    client: AsyncClient, registered_test_user: dict[str, Any]
) -> None:
    secret, original = await _enroll_and_enable(client, registered_test_user)
    body = await _login(client, registered_test_user)
    code = totp_at(secret, int(time.time()))
    verified = await client.post("/auth/mfa/verify", json={"code": code}, headers=_csrf(body))
    full_csrf = _csrf(verified.json())

    denied = await client.post(
        "/auth/mfa/recovery-codes", json={"password": "wrong"}, headers=full_csrf
    )
    assert denied.status_code == 401

    regenerated = await client.post(
        "/auth/mfa/recovery-codes",
        json={"password": registered_test_user["password"]},
        headers=full_csrf,
    )
    assert regenerated.status_code == 200, regenerated.text
    new_codes = regenerated.json()["recovery_codes"]
    assert len(new_codes) == 10
    assert set(new_codes).isdisjoint(original)


@pytest.mark.asyncio
async def test_status_reports_enabled_and_remaining_codes(
    client: AsyncClient, registered_test_user: dict[str, Any]
) -> None:
    secret, codes = await _enroll_and_enable(client, registered_test_user)
    body = await _login(client, registered_test_user)
    ok = await client.post("/auth/mfa/verify", json={"code": codes[0]}, headers=_csrf(body))
    assert ok.status_code == 200, ok.text
    status = await client.get("/auth/mfa/status")
    assert status.status_code == 200, status.text
    assert status.json() == {"mfa_enabled": True, "recovery_codes_remaining": 9}


@pytest.mark.asyncio
async def test_verify_is_rate_limited(
    client: AsyncClient, registered_test_user: dict[str, Any], test_session_factory: Any
) -> None:
    secret, _ = await _enroll_and_enable(client, registered_test_user)
    body = await _login(client, registered_test_user)
    await get_redis().set(f"rate:mfa:{registered_test_user['id']}", 10, ex=60)
    denied = await client.post(
        "/auth/mfa/verify", json={"code": totp_at(secret, int(time.time()))}, headers=_csrf(body)
    )
    assert denied.status_code == 429
    assert denied.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
    assert "MFA_RATE_LIMITED" in await _event_types(test_session_factory)


@pytest.mark.asyncio
async def test_mfa_secrets_and_codes_never_reach_the_audit_log(
    client: AsyncClient, registered_test_user: dict[str, Any], test_session_factory: Any
) -> None:
    secret, codes = await _enroll_and_enable(client, registered_test_user)
    body = await _login(client, registered_test_user)
    await client.post("/auth/mfa/verify", json={"code": codes[1]}, headers=_csrf(body))
    async with test_session_factory() as session:
        events = (await session.execute(select(SecurityEvent))).scalars().all()
        blob = " ".join(str(event.metadata_json) for event in events)
    assert secret not in blob
    for code in codes:
        assert code not in blob


@pytest.mark.asyncio
async def test_pending_session_expires(
    client: AsyncClient, registered_test_user: dict[str, Any]
) -> None:
    secret, _ = await _enroll_and_enable(client, registered_test_user)
    body = await _login(client, registered_test_user)
    token = client.cookies.get(SESSION_COOKIE)
    assert token is not None
    key = f"session:{hash_session_token(token)}"
    import json

    data = json.loads(await get_redis().get(key))
    data["expires_at"] = int(time.time()) - 1
    await get_redis().set(key, json.dumps(data), ex=600)
    denied = await client.post(
        "/auth/mfa/verify", json={"code": totp_at(secret, int(time.time()))}, headers=_csrf(body)
    )
    assert denied.status_code == 401
    assert denied.json()["error"]["code"] == "SESSION_EXPIRED"


@pytest.mark.asyncio
async def test_enroll_conflicts_when_already_enabled(
    client: AsyncClient, registered_test_user: dict[str, Any]
) -> None:
    secret, _ = await _enroll_and_enable(client, registered_test_user)
    body = await _login(client, registered_test_user)
    ok = await client.post(
        "/auth/mfa/verify", json={"code": totp_at(secret, int(time.time()))}, headers=_csrf(body)
    )
    full_csrf = _csrf(ok.json())
    conflict = await client.post("/auth/mfa/enroll", headers=full_csrf)
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "CONFLICT"


@pytest.mark.asyncio
async def test_user_response_exposes_mfa_flag_not_secret(
    client: AsyncClient, registered_test_user: dict[str, Any]
) -> None:
    await _enroll_and_enable(client, registered_test_user)
    body = await _login(client, registered_test_user)
    assert body["data"]["mfa_enabled"] is True
    assert "mfa_secret" not in body["data"]
    assert "secret" not in body["data"]
    assert uuid.UUID(body["data"]["id"]) == registered_test_user["id"]
