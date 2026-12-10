"""STEP 7.2 regressions: GitHub account identity & installation ownership verification.

Binding an installation now requires independently verifying, against GitHub's own
APIs, that the initiating GitHub user owns the personal account or actively
administers the organization that owns the installation. Appearing in
``GET /user/installations`` proves *access*, not organization *authority*. Every
check fails CLOSED: a rejected verification never binds an installation, never emits
a CONNECTED audit event, and never leaks the ephemeral user token, the client secret,
or the App private key.

All GitHub network IO is mocked (no real credentials, no real repository touched).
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
from app.integrations.github.errors import (
    GithubApiError,
    GithubCredentialError,
    GithubOAuthExchangeError,
)
from app.integrations.github.service import build_connect_state
from app.models.github import GithubInstallation, GithubInstallationStatus
from app.models.security_event import SecurityEvent
from app.models.user import User
from tests.github_mock import (
    FAKE_TOKEN,
    FAKE_USER_TOKEN,
    github_calls,
    install_mock_github_client,
)
from tests.integration.test_github_installations import (
    _WEBHOOK_SECRET,
    _bound_installation,
    _load_user,
    _org_user,
)

pytestmark = pytest.mark.asyncio

_CALLBACK = "/api/v1/github/installations/callback"
_CLIENT_SECRET = "test-client-secret"
_PRIVATE_KEY = "test-private-key-material"

# Personal-account installation metadata (``account.type == "User"``, id 8888).
_PERSONAL_METADATA: dict[str, Any] = {
    "id": 555001,
    "app_id": 999001,
    "account": {"login": "test-admin", "type": "User", "id": 8888},
    "repository_selection": "selected",
    "permissions": {"contents": "read"},
}


@pytest.fixture(autouse=True)
def _github_env(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = get_settings()
    monkeypatch.setattr(settings, "github_app_id", "999001")
    monkeypatch.setattr(settings, "github_app_slug", "agentshield-test")
    monkeypatch.setattr(settings, "github_app_private_key", _PRIVATE_KEY)
    monkeypatch.setattr(settings, "github_webhook_secret", _WEBHOOK_SECRET)
    monkeypatch.setattr(settings, "github_client_id", "test-client-id")
    monkeypatch.setattr(settings, "github_client_secret", _CLIENT_SECRET)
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
    code: str | None = "test-only-oauth-code",
) -> Any:
    params: dict[str, Any] = {"installation_id": installation_id, "state": state}
    if code is not None:
        params["code"] = code
    return await client.get(_CALLBACK, params=params)


async def _connected_events(factory: Any, installation_id: int) -> list[SecurityEvent]:
    async with factory() as session:
        rows = (
            await session.scalars(
                select(SecurityEvent).where(
                    SecurityEvent.event_type == "GITHUB_INSTALLATION_CONNECTED"
                )
            )
        ).all()
    return [row for row in rows if row.metadata_json.get("installation_id") == installation_id]


def _assert_no_secret_leak(response: Any) -> None:
    text = response.text
    assert FAKE_TOKEN not in text
    assert FAKE_USER_TOKEN not in text
    assert _CLIENT_SECRET not in text
    assert _PRIVATE_KEY not in text


# ---------------------------------------------------------------
# Personal accounts (account.type == "User")
# ---------------------------------------------------------------
async def test_personal_account_owner_binds_and_records_verification(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_mock_github_client(monkeypatch, metadata=_PERSONAL_METADATA)
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    response = await _callback(client, 781001, state)
    assert response.status_code == 303, response.text
    row = await _row(test_session_factory, 781001)
    assert row is not None
    assert row.organization_id == info["org_id"]
    assert row.ownership_verified_at is not None
    assert row.github_user_id == 8888
    assert row.verification_method == "personal_account_owner"
    _assert_no_secret_leak(response)


async def test_personal_account_different_github_user_is_rejected(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_mock_github_client(
        monkeypatch,
        metadata=_PERSONAL_METADATA,
        user={"id": 9999, "login": "imposter", "type": "User"},
    )
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    response = await _callback(client, 781002, state)
    assert response.status_code == 403, response.text
    assert await _row(test_session_factory, 781002) is None
    assert await _connected_events(test_session_factory, 781002) == []
    _assert_no_secret_leak(response)


async def test_personal_account_id_mismatch_between_sources_is_rejected(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # ``GET /user/installations`` reports a different account id than the App-JWT
    # metadata: the two trusted sources disagree, so ownership cannot be established.
    install_mock_github_client(
        monkeypatch,
        metadata=_PERSONAL_METADATA,
        user_installations=[
            {
                "id": 781003,
                "app_id": 999001,
                "account": {"login": "test-admin", "type": "User", "id": 7777},
            }
        ],
    )
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    response = await _callback(client, 781003, state)
    assert response.status_code == 403, response.text
    assert await _row(test_session_factory, 781003) is None


# ---------------------------------------------------------------
# Organization accounts (account.type == "Organization")
# ---------------------------------------------------------------
async def test_organization_active_admin_binds_and_records_verification(
    client: AsyncClient, test_session_factory: Any
) -> None:
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    response = await _callback(client, 782001, state)
    assert response.status_code == 303, response.text
    row = await _row(test_session_factory, 782001)
    assert row is not None
    assert row.ownership_verified_at is not None
    assert row.github_user_id == 8888
    assert row.verification_method == "organization_admin"
    _assert_no_secret_leak(response)


async def test_organization_regular_member_is_rejected(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_mock_github_client(
        monkeypatch,
        org_membership={
            "role": "member",
            "state": "active",
            "organization": {"id": 4242, "login": "test-org"},
        },
    )
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    response = await _callback(client, 782002, state)
    assert response.status_code == 403, response.text
    assert await _row(test_session_factory, 782002) is None


async def test_organization_pending_admin_is_rejected(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_mock_github_client(
        monkeypatch,
        org_membership={
            "role": "admin",
            "state": "pending",
            "organization": {"id": 4242, "login": "test-org"},
        },
    )
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    response = await _callback(client, 782003, state)
    assert response.status_code == 403, response.text
    assert await _row(test_session_factory, 782003) is None


async def test_organization_non_member_is_rejected(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_mock_github_client(monkeypatch, deny_org_membership=True)
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    response = await _callback(client, 782004, state)
    assert response.status_code == 403, response.text
    assert await _row(test_session_factory, 782004) is None


async def test_organization_id_mismatch_is_rejected(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_mock_github_client(
        monkeypatch,
        org_membership={
            "role": "admin",
            "state": "active",
            "organization": {"id": 9999, "login": "other-org"},
        },
    )
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    response = await _callback(client, 782005, state)
    assert response.status_code == 403, response.text
    assert await _row(test_session_factory, 782005) is None


async def test_organization_missing_members_read_permission_is_rejected(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A missing ``Members: read`` App permission surfaces as a 403/404 from the
    # membership endpoint (GithubApiError). Verification must fail closed and must
    # never weaken to an unverified fallback.
    install_mock_github_client(monkeypatch, deny_org_membership=True)
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    response = await _callback(client, 782006, state)
    assert response.status_code == 403, response.text
    assert await _row(test_session_factory, 782006) is None
    assert await _connected_events(test_session_factory, 782006) == []


# ---------------------------------------------------------------
# OAuth code exchange + state validation
# ---------------------------------------------------------------
async def test_callback_without_code_is_rejected(
    client: AsyncClient, test_session_factory: Any
) -> None:
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    response = await _callback(client, 783001, state, code=None)
    assert response.status_code == 422, response.text
    assert await _row(test_session_factory, 783001) is None


async def test_invalid_or_expired_code_exchange_failure_is_rejected(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # GitHub answers an error for a missing/invalid/expired/used code. The client
    # exchanges EXACTLY once and never retries, surfacing a fail-closed 403.
    install_mock_github_client(monkeypatch, oauth_error=GithubOAuthExchangeError())
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    response = await _callback(client, 783002, state)
    assert response.status_code == 403, response.text
    assert await _row(test_session_factory, 783002) is None
    exchanges = [call for call in github_calls() if call["kind"] == "exchange_oauth_code"]
    assert len(exchanges) == 1, "the authorization code must be exchanged exactly once"
    _assert_no_secret_leak(response)


async def test_missing_client_credentials_disables_binding(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(get_settings(), "github_client_secret", None)
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    response = await _callback(client, 783003, state)
    assert response.status_code == 503, response.text
    assert await _row(test_session_factory, 783003) is None


async def test_invalid_state_is_rejected(client: AsyncClient, test_session_factory: Any) -> None:
    response = await _callback(client, 783004, "never-minted-state")
    assert response.status_code == 403, response.text
    assert await _row(test_session_factory, 783004) is None


async def test_replayed_state_is_rejected(client: AsyncClient, test_session_factory: Any) -> None:
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    first = await _callback(client, 783005, state)
    assert first.status_code == 303, first.text
    second = await _callback(client, 783005, state)
    assert second.status_code == 403, second.text
    async with test_session_factory() as session:
        rows = (
            await session.scalars(
                select(GithubInstallation).where(GithubInstallation.installation_id == 783005)
            )
        ).all()
    assert len(rows) == 1


async def test_tenant_mismatch_in_state_is_rejected(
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
    response = await _callback(client, 783006, state)
    assert response.status_code == 403, response.text
    assert await _row(test_session_factory, 783006) is None


async def test_inactive_initiating_user_is_rejected(
    client: AsyncClient, test_session_factory: Any
) -> None:
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    async with test_session_factory() as session:
        await session.execute(update(User).where(User.id == info["id"]).values(is_active=False))
        await session.commit()
    response = await _callback(client, 783007, state)
    assert response.status_code == 403, response.text
    assert await _row(test_session_factory, 783007) is None


# ---------------------------------------------------------------
# Installation access / binding integrity
# ---------------------------------------------------------------
async def test_installation_absent_from_user_installations_is_rejected(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_mock_github_client(monkeypatch, user_installations=[])
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    response = await _callback(client, 784001, state)
    assert response.status_code == 403, response.text
    assert await _row(test_session_factory, 784001) is None


async def test_installation_with_wrong_app_id_is_rejected(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The user-accessible entry reports a different App than ours (access without
    # our App identity is not authority).
    install_mock_github_client(
        monkeypatch,
        user_installations=[
            {
                "id": 784002,
                "app_id": 111111,
                "account": {"login": "test-org", "type": "Organization", "id": 4242},
            }
        ],
    )
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    response = await _callback(client, 784002, state)
    assert response.status_code == 403, response.text
    assert await _row(test_session_factory, 784002) is None


async def test_cross_tenant_claim_is_rejected(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alpha = await _org_user(test_session_factory)
    beta = await _org_user(test_session_factory)
    state_a = await _mint_state(test_session_factory, alpha["id"])
    first = await _callback(client, 784003, state_a)
    assert first.status_code == 303, first.text
    state_b = await _mint_state(test_session_factory, beta["id"])
    second = await _callback(client, 784003, state_b)
    assert second.status_code == 409, second.text
    row = await _row(test_session_factory, 784003)
    assert row is not None and row.organization_id == alpha["org_id"]


async def test_already_bound_installation_cannot_be_taken_over(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alpha = await _org_user(test_session_factory)
    beta = await _org_user(test_session_factory)
    pk = await _bound_installation(
        test_session_factory,
        alpha["org_id"],
        alpha["id"],
        installation_id=784004,
        status=GithubInstallationStatus.SUSPENDED,
    )
    state_b = await _mint_state(test_session_factory, beta["id"])
    response = await _callback(client, 784004, state_b)
    assert response.status_code == 409, response.text
    row = await _row(test_session_factory, 784004)
    assert row is not None and row.id == pk and row.organization_id == alpha["org_id"]


async def test_concurrent_claims_bind_exactly_one_tenant(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alpha = await _org_user(test_session_factory)
    beta = await _org_user(test_session_factory)
    state_a = await _mint_state(test_session_factory, alpha["id"])
    state_b = await _mint_state(test_session_factory, beta["id"])
    resp_a, resp_b = await asyncio.gather(
        _callback(client, 784005, state_a),
        _callback(client, 784005, state_b),
    )
    assert sorted([resp_a.status_code, resp_b.status_code]) == [303, 409]
    async with test_session_factory() as session:
        rows = (
            await session.scalars(
                select(GithubInstallation).where(GithubInstallation.installation_id == 784005)
            )
        ).all()
    assert len(rows) == 1
    assert rows[0].organization_id in {alpha["org_id"], beta["org_id"]}


async def test_identity_api_failure_during_verification_is_rejected(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # ``GET /user`` times out / errors: identity cannot be confirmed -> fail closed.
    install_mock_github_client(monkeypatch, user_error=GithubApiError())
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    response = await _callback(client, 784006, state)
    assert response.status_code == 502, response.text
    assert await _row(test_session_factory, 784006) is None


async def test_revoked_user_authorization_is_rejected(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A revoked user token yields 401 on ``GET /user`` -> GithubCredentialError (503).
    install_mock_github_client(monkeypatch, user_error=GithubCredentialError())
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    response = await _callback(client, 784007, state)
    assert response.status_code == 503, response.text
    assert await _row(test_session_factory, 784007) is None


# ---------------------------------------------------------------
# Security invariants
# ---------------------------------------------------------------
async def test_no_token_leakage_on_success(client: AsyncClient, test_session_factory: Any) -> None:
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    response = await _callback(client, 785001, state)
    assert response.status_code == 303, response.text
    _assert_no_secret_leak(response)
    # The ephemeral user token must never be persisted in audit metadata.
    events = await _connected_events(test_session_factory, 785001)
    assert len(events) == 1
    blob = json.dumps(events[0].metadata_json)
    assert FAKE_USER_TOKEN not in blob
    assert FAKE_TOKEN not in blob


async def test_no_binding_after_failed_verification(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_mock_github_client(
        monkeypatch,
        org_membership={
            "role": "member",
            "state": "active",
            "organization": {"id": 4242, "login": "test-org"},
        },
    )
    info = await _org_user(test_session_factory)
    state = await _mint_state(test_session_factory, info["id"])
    response = await _callback(client, 785002, state)
    assert response.status_code == 403, response.text
    assert await _row(test_session_factory, 785002) is None
    assert await _connected_events(test_session_factory, 785002) == []
    _assert_no_secret_leak(response)


# ---------------------------------------------------------------
# Legacy installation re-verification (documented reconnect path)
# ---------------------------------------------------------------
async def _ownership_verified_events(factory: Any, installation_id: int) -> list[SecurityEvent]:
    async with factory() as session:
        rows = (
            await session.scalars(
                select(SecurityEvent).where(
                    SecurityEvent.event_type == "GITHUB_INSTALLATION_OWNERSHIP_VERIFIED"
                )
            )
        ).all()
    return [row for row in rows if row.metadata_json.get("installation_id") == installation_id]


async def test_legacy_unverified_installation_is_reverified_in_place(
    client: AsyncClient, test_session_factory: Any
) -> None:
    info = await _org_user(test_session_factory)
    pk = await _bound_installation(
        test_session_factory,
        info["org_id"],
        info["id"],
        installation_id=786001,
        ownership_verified=False,
    )
    state = await _mint_state(test_session_factory, info["id"])
    response = await _callback(client, 786001, state)
    assert response.status_code == 303, response.text
    row = await _row(test_session_factory, 786001)
    assert row is not None
    assert row.id == pk, "re-verification must stamp the existing row, never re-bind"
    assert row.organization_id == info["org_id"]
    assert row.ownership_verified_at is not None
    assert row.github_user_id == 8888
    assert row.verification_method == "organization_admin"
    assert len(await _ownership_verified_events(test_session_factory, 786001)) == 1
    _assert_no_secret_leak(response)


async def test_failed_reverification_leaves_legacy_row_unverified(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_mock_github_client(
        monkeypatch,
        org_membership={
            "role": "member",
            "state": "active",
            "organization": {"id": 4242, "login": "test-org"},
        },
    )
    info = await _org_user(test_session_factory)
    pk = await _bound_installation(
        test_session_factory,
        info["org_id"],
        info["id"],
        installation_id=786002,
        ownership_verified=False,
    )
    state = await _mint_state(test_session_factory, info["id"])
    response = await _callback(client, 786002, state)
    assert response.status_code == 403, response.text
    row = await _row(test_session_factory, 786002)
    assert row is not None and row.id == pk
    assert row.ownership_verified_at is None
    assert row.github_user_id is None
    assert await _ownership_verified_events(test_session_factory, 786002) == []


async def test_reverification_does_not_overwrite_verified_identity(
    client: AsyncClient, test_session_factory: Any
) -> None:
    info = await _org_user(test_session_factory)
    pk = await _bound_installation(
        test_session_factory, info["org_id"], info["id"], installation_id=786003
    )
    original = await _row(test_session_factory, 786003)
    assert original is not None and original.ownership_verified_at is not None
    state = await _mint_state(test_session_factory, info["id"])
    response = await _callback(client, 786003, state)
    assert response.status_code == 303, response.text
    row = await _row(test_session_factory, 786003)
    assert row is not None and row.id == pk
    assert row.ownership_verified_at == original.ownership_verified_at
    assert await _ownership_verified_events(test_session_factory, 786003) == []


async def test_cross_tenant_reverification_is_rejected(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alpha = await _org_user(test_session_factory)
    beta = await _org_user(test_session_factory)
    pk = await _bound_installation(
        test_session_factory,
        alpha["org_id"],
        alpha["id"],
        installation_id=786004,
        ownership_verified=False,
    )
    state = await _mint_state(test_session_factory, beta["id"])
    response = await _callback(client, 786004, state)
    assert response.status_code == 409, response.text
    row = await _row(test_session_factory, 786004)
    assert row is not None and row.id == pk
    assert row.organization_id == alpha["org_id"]
    assert row.ownership_verified_at is None
    assert await _ownership_verified_events(test_session_factory, 786004) == []
