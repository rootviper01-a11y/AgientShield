"""STEP 7 regressions for authentication hardening.

Covers two confirmed findings:
- constant-work failed sign-in: an unknown email must still perform exactly one
  argon2 verification (against a cached dummy hash) so response time cannot be
  used to enumerate valid accounts. The work is asserted structurally (one call,
  a real argon2 hash) rather than by wall-clock, which would be flaky.
- single-use second factors under concurrency: two simultaneous sign-ins racing
  the same recovery code or TOTP code must yield exactly one success. The atomic
  claim (``UPDATE ... WHERE used_at IS NULL`` / ``timestep < new``) rejects the
  loser even when both transactions first read the factor as unused.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.core.security import verify_password as real_verify_password
from app.core.totp import totp_at
from app.models.user import MfaRecoveryCode
from tests.integration.test_mfa import _csrf, _enroll_and_enable, _login

pytestmark = pytest.mark.asyncio


async def test_unknown_email_still_performs_one_password_verification(
    client: AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    import app.services.auth as auth_service

    seen: list[str] = []

    def spy(password: str, pw_hash: str) -> bool:
        seen.append(pw_hash)
        return real_verify_password(password, pw_hash)

    monkeypatch.setattr(auth_service, "verify_password", spy)
    response = await client.post(
        "/auth/login",
        json={"email": "ghost-no-such-account@example.com", "password": "Test-Only-Password-987!"},
    )
    assert response.status_code == 401, response.text
    assert len(seen) == 1, "an unknown account must still do one constant-work verification"
    assert seen[0].startswith("$argon2")


async def test_known_email_wrong_password_also_performs_one_verification(
    client: AsyncClient, registered_test_user: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    import app.services.auth as auth_service

    seen: list[str] = []

    def spy(password: str, pw_hash: str) -> bool:
        seen.append(pw_hash)
        return real_verify_password(password, pw_hash)

    monkeypatch.setattr(auth_service, "verify_password", spy)
    response = await client.post(
        "/auth/login",
        json={"email": registered_test_user["email"], "password": "Wrong-Password-000!"},
    )
    assert response.status_code == 401, response.text
    assert len(seen) == 1
    assert seen[0].startswith("$argon2")


async def _race_second_factor(user: dict[str, Any], code: str) -> tuple[int, int]:
    """Open two independent pending sessions and verify the same factor at once."""
    from app.main import app

    async with (
        AsyncClient(
            transport=ASGITransport(app=app, client=("127.0.0.1", 12345)), base_url="http://test"
        ) as a,
        AsyncClient(
            transport=ASGITransport(app=app, client=("127.0.0.1", 12345)), base_url="http://test"
        ) as b,
    ):
        body_a = await _login(a, user)
        body_b = await _login(b, user)
        assert body_a["mfa_required"] is True
        assert body_b["mfa_required"] is True
        resp_a, resp_b = await asyncio.gather(
            a.post("/auth/mfa/verify", json={"code": code}, headers=_csrf(body_a)),
            b.post("/auth/mfa/verify", json={"code": code}, headers=_csrf(body_b)),
        )
        return resp_a.status_code, resp_b.status_code


async def test_recovery_code_cannot_be_double_spent_concurrently(
    client: AsyncClient, registered_test_user: dict[str, Any], test_session_factory: Any
) -> None:
    _, codes = await _enroll_and_enable(client, registered_test_user)
    statuses = await _race_second_factor(registered_test_user, codes[0])
    assert sorted(statuses) == [200, 401], statuses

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


async def test_totp_code_cannot_be_replayed_concurrently(
    client: AsyncClient, registered_test_user: dict[str, Any]
) -> None:
    secret, _ = await _enroll_and_enable(client, registered_test_user)
    code = totp_at(secret, int(time.time()))
    statuses = await _race_second_factor(registered_test_user, code)
    assert sorted(statuses) == [200, 401], statuses
