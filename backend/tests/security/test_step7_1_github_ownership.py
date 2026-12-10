"""STEP 7.1 regressions for C-V2: GitHub installation ownership proof.

The tenant-bound, single-use OAuth-state callback is the ONLY installation-binding
path. The former id-only ``POST /installations`` attach endpoint was removed, so an
installation id supplied by the client is never ownership proof. Binding also
requires trusted GitHub-side evidence (the App-JWT metadata must belong to this App)
and resolves concurrent claims to exactly one tenant via the global unique constraint.

Every scenario drives the real router/service against the disposable test DB with a
mocked GitHub client (no network, no real credentials, no real repository touched).
Rejected requests must create no ownership change and expose no credential material.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from typing import Any, cast

import pytest
from httpx import AsyncClient
from sqlalchemy import select, update

from app.config import get_settings
from app.core.redis_client import get_redis
from app.integrations.github.service import _state_key, build_connect_state
from app.models.github import GithubInstallation, GithubInstallationStatus
from app.models.user import User
from tests.github_mock import FAKE_TOKEN, install_mock_github_client
from tests.integration.test_github_installations import (
    _WEBHOOK_SECRET,
    _bound_installation,
    _load_user,
    _login,
    _org_user,
)

pytestmark = pytest.mark.asyncio

_CALLBACK = "/api/v1/github/installations/callback"
_ATTACH = "/api/v1/github/installations"
_CONNECT = "/api/v1/github/installations/connect"


@pytest.fixture(autouse=True)
def _github_env(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = get_settings()
    monkeypatch.setattr(settings, "github_app_id", "999001")
    monkeypatch.setattr(settings, "github_app_slug", "agentshield-test")
    monkeypatch.setattr(settings, "github_app_private_key", "test-private-key-material")
    monkeypatch.setattr(settings, "github_webhook_secret", _WEBHOOK_SECRET)
    monkeypatch.setattr(settings, "github_client_id", "test-client-id")
    monkeypatch.setattr(settings, "github_client_secret", "test-client-secret")
    monkeypatch.setattr(
        settings, "github_callback_url", "http://test/api/v1/github/installations/callback"
    )
    install_mock_github_client(monkeypatch)


async def _mint_state(factory: Any, user_id: uuid.UUID) -> str:
    user = await _load_user(factory, user_id)
    result = await build_connect_state(get_redis(), user)
    return str(result["state"])


async def _row(factory: Any, installation_id: int) -> GithubInstallation | None:
    async with factory() as session:
        return cast(
            GithubInstallation | None,
            await session.scalar(
                select(GithubInstallation).where(
                    GithubInstallation.installation_id == installation_id
                )
            ),
        )


async def _callback(
    client: AsyncClient,
    installation_id: int,
    state: str,
    *,
    code: str = "test-only-oauth-code",
) -> Any:
    return await client.get(
        _CALLBACK,
        params={"installation_id": installation_id, "state": state, "code": code},
    )


def _assert_no_credentials(response: Any) -> None:
    assert FAKE_TOKEN not in response.text
    assert "test-private-key-material" not in response.text


# 1. Legitimate OAuth installation binding.
async def test_legitimate_callback_binds_to_initiating_tenant(
    client: AsyncClient, test_session_factory: Any
) -> None:
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    response = await _callback(client, 777001, state)
    assert response.status_code == 303, response.text
    row = await _row(test_session_factory, 777001)
    assert row is not None
    assert row.organization_id == info["org_id"]
    assert row.created_by_id == info["id"]
    assert row.status == GithubInstallationStatus.ACTIVE


# 2. Direct attachment using only an installation ID is rejected (endpoint removed).
async def test_direct_attach_by_installation_id_alone_is_rejected(
    client: AsyncClient, test_session_factory: Any
) -> None:
    info = await _org_user(test_session_factory)
    csrf = await _login(client, info)
    response = await client.post(
        _ATTACH, json={"installation_id": 777002}, headers={"X-CSRF-Token": csrf}
    )
    assert response.status_code in {404, 405}, response.text
    assert await _row(test_session_factory, 777002) is None
    _assert_no_credentials(response)


# 3. Cross-tenant installation claiming is rejected; ownership never changes.
async def test_cross_tenant_cannot_claim_another_tenants_installation(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alpha = await _org_user(test_session_factory)
    beta = await _org_user(test_session_factory)
    state_a = await _mint_state(test_session_factory, alpha["id"])
    first = await _callback(client, 777003, state_a)
    assert first.status_code == 303, first.text

    state_b = await _mint_state(test_session_factory, beta["id"])
    second = await _callback(client, 777003, state_b)
    assert second.status_code == 409, second.text
    _assert_no_credentials(second)

    row = await _row(test_session_factory, 777003)
    assert row is not None
    assert row.organization_id == alpha["org_id"]
    async with test_session_factory() as session:
        beta_rows = (
            await session.scalars(
                select(GithubInstallation).where(
                    GithubInstallation.organization_id == beta["org_id"]
                )
            )
        ).all()
        assert len(beta_rows) == 0


# 4. An already-bound installation cannot be rebound or transferred by another tenant.
async def test_already_bound_installation_cannot_be_taken_over(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alpha = await _org_user(test_session_factory)
    beta = await _org_user(test_session_factory)
    pk = await _bound_installation(
        test_session_factory,
        alpha["org_id"],
        alpha["id"],
        installation_id=777004,
        status=GithubInstallationStatus.SUSPENDED,
    )
    state_b = await _mint_state(test_session_factory, beta["id"])
    response = await _callback(client, 777004, state_b)
    assert response.status_code == 409, response.text
    row = await _row(test_session_factory, 777004)
    assert row is not None
    assert row.id == pk
    assert row.organization_id == alpha["org_id"]
    assert row.status == GithubInstallationStatus.SUSPENDED


# 5. Expired OAuth state is rejected.
async def test_expired_oauth_state_is_rejected(
    client: AsyncClient, test_session_factory: Any
) -> None:
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    # Simulate the TTL having elapsed: the state key no longer exists.
    await get_redis().delete(_state_key(state))
    response = await _callback(client, 777005, state)
    assert response.status_code == 403, response.text
    assert await _row(test_session_factory, 777005) is None


# 6. Replayed OAuth state is rejected (single-use).
async def test_replayed_oauth_state_is_rejected(
    client: AsyncClient, test_session_factory: Any
) -> None:
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    first = await _callback(client, 777006, state)
    assert first.status_code == 303, first.text
    second = await _callback(client, 777006, state)
    assert second.status_code == 403, second.text
    async with test_session_factory() as session:
        rows = (
            await session.scalars(
                select(GithubInstallation).where(GithubInstallation.installation_id == 777006)
            )
        ).all()
        assert len(rows) == 1
        assert rows[0].organization_id == info["org_id"]


# 7. Tenant mismatch in OAuth state is rejected.
async def test_tenant_mismatch_in_oauth_state_is_rejected(
    client: AsyncClient, test_session_factory: Any
) -> None:
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    other = await _org_user(test_session_factory)
    async with test_session_factory() as session:
        await session.execute(
            update(User).where(User.id == info["id"]).values(organization_id=other["org_id"])
        )
        await session.commit()
    response = await _callback(client, 777007, state)
    assert response.status_code == 403, response.text
    assert await _row(test_session_factory, 777007) is None


# 8. User mismatch in OAuth state is rejected (inactive initiating user).
async def test_inactive_initiating_user_is_rejected(
    client: AsyncClient, test_session_factory: Any
) -> None:
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    async with test_session_factory() as session:
        await session.execute(update(User).where(User.id == info["id"]).values(is_active=False))
        await session.commit()
    response = await _callback(client, 777008, state)
    assert response.status_code == 403, response.text
    assert await _row(test_session_factory, 777008) is None


async def test_state_referencing_unknown_user_is_rejected(
    client: AsyncClient, test_session_factory: Any
) -> None:
    info = await _org_user(test_session_factory)
    forged = "forged-user-state-" + uuid.uuid4().hex
    payload = json.dumps(
        {
            "user_id": str(uuid.uuid4()),
            "organization_id": str(info["org_id"]),
            "issued_at": 0,
        }
    )
    await get_redis().set(_state_key(forged), payload, ex=600)
    response = await _callback(client, 777009, forged)
    assert response.status_code == 403, response.text
    assert await _row(test_session_factory, 777009) is None


# 9. Missing or invalid ownership proof is rejected.
async def test_callback_without_state_is_rejected(
    client: AsyncClient, test_session_factory: Any
) -> None:
    response = await client.get(_CALLBACK, params={"installation_id": 777010})
    assert response.status_code == 422, response.text
    assert await _row(test_session_factory, 777010) is None


async def test_callback_with_forged_state_is_rejected(
    client: AsyncClient, test_session_factory: Any
) -> None:
    response = await _callback(client, 777011, "never-minted-state")
    assert response.status_code == 403, response.text
    assert await _row(test_session_factory, 777011) is None


async def test_installation_not_belonging_to_our_app_is_rejected(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    # Trusted GitHub-side evidence fails: the metadata reports a different App.
    install_mock_github_client(
        monkeypatch,
        metadata={
            "id": 777012,
            "app_id": 111111,
            "account": {"login": "evil-org", "type": "Organization", "id": 1},
            "repository_selection": "selected",
            "permissions": {},
        },
    )
    response = await _callback(client, 777012, state)
    assert response.status_code == 403, response.text
    assert await _row(test_session_factory, 777012) is None
    _assert_no_credentials(response)


# 10. Unauthorized users cannot bind installations even if they know the id.
async def test_unauthorized_user_cannot_bind_installation(
    client: AsyncClient, test_session_factory: Any
) -> None:
    info = await _org_user(test_session_factory, permissions=("agents:read",))
    csrf = await _login(client, info)
    connect = await client.post(_CONNECT, headers={"X-CSRF-Token": csrf})
    assert connect.status_code == 403, connect.text
    attach = await client.post(
        _ATTACH, json={"installation_id": 777013}, headers={"X-CSRF-Token": csrf}
    )
    assert attach.status_code in {403, 404, 405}, attach.text
    assert await _row(test_session_factory, 777013) is None


# 11. Concurrent attempts to claim the same installation bind exactly one tenant.
async def test_concurrent_claims_bind_exactly_one_tenant(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alpha = await _org_user(test_session_factory)
    beta = await _org_user(test_session_factory)
    state_a = await _mint_state(test_session_factory, alpha["id"])
    state_b = await _mint_state(test_session_factory, beta["id"])
    resp_a, resp_b = await asyncio.gather(
        _callback(client, 777014, state_a),
        _callback(client, 777014, state_b),
    )
    assert sorted([resp_a.status_code, resp_b.status_code]) == [303, 409]
    async with test_session_factory() as session:
        rows = (
            await session.scalars(
                select(GithubInstallation).where(GithubInstallation.installation_id == 777014)
            )
        ).all()
        assert len(rows) == 1
        winner_org = rows[0].organization_id
        assert winner_org in {alpha["org_id"], beta["org_id"]}
        loser_org = beta["org_id"] if winner_org == alpha["org_id"] else alpha["org_id"]
        loser_rows = (
            await session.scalars(
                select(GithubInstallation).where(
                    GithubInstallation.organization_id == loser_org,
                    GithubInstallation.installation_id == 777014,
                )
            )
        ).all()
        assert len(loser_rows) == 0
