"""GitHub installation management, tenant isolation, and webhook processing (PART B/F/G).

Database-backed tests against the disposable test DB with a mocked GitHub client
(no network, no real credentials). They prove the connect state is single-use and
forgery-proof, installations bind to exactly one tenant, lifecycle changes purge
cached tokens, and webhooks only mutate already-bound installations — never
creating a binding or authorizing an operation. Router-level tests cover RBAC,
CSRF, and end-to-end HMAC verification.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.config import get_settings
from app.core.errors import AuthorizationError, ConflictError
from app.core.security import hash_password
from app.integrations.github.errors import GithubNotConfiguredError
from app.integrations.github.service import (
    attach_installation,
    build_connect_state,
    consume_connect_state,
    set_installation_status,
    sync_repositories,
)
from app.integrations.github.webhooks import process_webhook
from app.models.github import GithubInstallation, GithubInstallationStatus, GithubRepository
from app.models.organization import Organization
from app.models.user import Role, RolePermission, User, UserRole
from tests.github_mock import install_mock_github_client

_PASSWORD = "Test-Only-Github-Integration-Password-123!"
_HASH = hash_password(_PASSWORD)
_WEBHOOK_SECRET = "test-webhook-secret-that-is-long-enough"


@pytest.fixture(autouse=True)
def _github_env(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = get_settings()
    monkeypatch.setattr(settings, "github_app_id", "999001")
    monkeypatch.setattr(settings, "github_app_slug", "agentshield-test")
    monkeypatch.setattr(settings, "github_app_private_key", "test-private-key-material")
    monkeypatch.setattr(settings, "github_webhook_secret", _WEBHOOK_SECRET)
    monkeypatch.setattr(
        settings, "github_callback_url", "http://test/api/v1/github/installations/callback"
    )
    install_mock_github_client(monkeypatch)


async def _org_user(
    factory: Any, *, permissions: tuple[str, ...] = ("integrations:manage", "integrations:read")
) -> dict[str, Any]:
    suffix = uuid.uuid4().hex
    async with factory() as session:
        org = Organization(name=f"TEST gh org {suffix}")
        role = Role(name=f"test_gh_role_{suffix}")
        user = User(
            id=uuid.uuid4(),
            email=f"gh-int-{suffix}@example.com",
            pw_hash=_HASH,
            full_name="TEST GitHub Integrator",
        )
        session.add_all([org, role, user])
        await session.flush()
        user.organization_id = org.id
        session.add(UserRole(user_id=user.id, role_id=role.id))
        for perm in permissions:
            resource, _, action = perm.partition(":")
            session.add(RolePermission(role_id=role.id, resource=resource, permission=action))
        await session.commit()
        return {
            "id": user.id,
            "org_id": org.id,
            "email": user.email,
            "password": _PASSWORD,
        }


async def _load_user(factory: Any, user_id: uuid.UUID) -> User:
    async with factory() as session:
        user = await session.get(User, user_id)
        assert user is not None
        return user


async def _bound_installation(
    factory: Any,
    org_id: uuid.UUID,
    user_id: uuid.UUID,
    *,
    installation_id: int = 555001,
    status: GithubInstallationStatus = GithubInstallationStatus.ACTIVE,
    ownership_verified: bool = True,
) -> uuid.UUID:
    from datetime import UTC, datetime

    async with factory() as session:
        installation = GithubInstallation(
            installation_id=installation_id,
            organization_id=org_id,
            account_login="test-org",
            account_type="Organization",
            repository_selection="selected",
            permissions_json={"contents": "read"},
            status=status,
            credential_ref="github-app:test",
            created_by_id=user_id,
            github_user_id=8888 if ownership_verified else None,
            ownership_verified_at=datetime.now(UTC) if ownership_verified else None,
            verification_method="organization_admin" if ownership_verified else None,
        )
        if status == GithubInstallationStatus.REVOKED:
            installation.revoked_at = datetime.now(UTC)
        session.add(installation)
        await session.flush()
        session.add(
            GithubRepository(
                installation_id=installation.id,
                organization_id=org_id,
                github_repo_id=1001,
                full_name="test-org/test-repo",
                owner="test-org",
                name="test-repo",
                private=False,
                default_branch="main",
                is_active=True,
            )
        )
        await session.commit()
        return installation.id


# ---------------------------------------------------------------
# Connect state: single-use, tenant-bound, forgery-proof (PART F)
# ---------------------------------------------------------------
@pytest.mark.asyncio
async def test_connect_state_round_trip_binds_user_and_tenant(
    client: AsyncClient, test_session_factory: Any
) -> None:
    from app.core.redis_client import get_redis

    info = await _org_user(test_session_factory)
    user = await _load_user(test_session_factory, info["id"])
    redis = get_redis()
    state = await build_connect_state(redis, user)
    assert state["install_url"].startswith("https://github.com/apps/agentshield-test/")
    consumed = await consume_connect_state(redis, state["state"])
    assert consumed["user_id"] == info["id"]
    assert consumed["organization_id"] == info["org_id"]


@pytest.mark.asyncio
async def test_connect_state_is_single_use(client: AsyncClient, test_session_factory: Any) -> None:
    from app.core.redis_client import get_redis

    info = await _org_user(test_session_factory)
    user = await _load_user(test_session_factory, info["id"])
    redis = get_redis()
    state = await build_connect_state(redis, user)
    await consume_connect_state(redis, state["state"])
    with pytest.raises(AuthorizationError):
        await consume_connect_state(redis, state["state"])


@pytest.mark.asyncio
async def test_forged_connect_state_is_rejected(
    client: AsyncClient, test_session_factory: Any
) -> None:
    from app.core.redis_client import get_redis

    redis = get_redis()
    with pytest.raises(AuthorizationError):
        await consume_connect_state(redis, "forged-state-that-was-never-minted")
    with pytest.raises(AuthorizationError):
        await consume_connect_state(redis, "")


@pytest.mark.asyncio
async def test_connect_state_requires_github_configured(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.core.redis_client import get_redis

    monkeypatch.setattr(get_settings(), "github_app_id", None)
    info = await _org_user(test_session_factory)
    user = await _load_user(test_session_factory, info["id"])
    with pytest.raises(GithubNotConfiguredError):
        await build_connect_state(get_redis(), user)


# ---------------------------------------------------------------
# Installation binding and tenant isolation (PART B/F)
# ---------------------------------------------------------------
@pytest.mark.asyncio
async def test_attach_binds_installation_to_tenant_and_discovers_repos(
    client: AsyncClient, test_session_factory: Any
) -> None:
    info = await _org_user(test_session_factory)
    user = await _load_user(test_session_factory, info["id"])
    async with test_session_factory() as session:
        installation = await attach_installation(session, user, 555001, request_id="r1")
        assert installation.organization_id == info["org_id"]
        assert installation.status == GithubInstallationStatus.ACTIVE
        repos = list(
            await session.scalars(
                select(GithubRepository).where(GithubRepository.installation_id == installation.id)
            )
        )
        assert len(repos) == 1
        assert repos[0].full_name == "test-org/test-repo"


@pytest.mark.asyncio
async def test_attach_is_idempotent_for_same_tenant(
    client: AsyncClient, test_session_factory: Any
) -> None:
    info = await _org_user(test_session_factory)
    user = await _load_user(test_session_factory, info["id"])
    async with test_session_factory() as session:
        first = await attach_installation(session, user, 555002)
        second = await attach_installation(session, user, 555002)
        assert first.id == second.id
        count = await session.scalar(
            select(GithubInstallation.installation_id).where(
                GithubInstallation.installation_id == 555002
            )
        )
        assert count == 555002


@pytest.mark.asyncio
async def test_attach_cross_tenant_takeover_is_rejected(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alpha = await _org_user(test_session_factory)
    beta = await _org_user(test_session_factory)
    user_a = await _load_user(test_session_factory, alpha["id"])
    user_b = await _load_user(test_session_factory, beta["id"])
    async with test_session_factory() as session:
        await attach_installation(session, user_a, 555003)
    async with test_session_factory() as session:
        with pytest.raises(ConflictError):
            await attach_installation(session, user_b, 555003)


@pytest.mark.asyncio
async def test_attach_requires_github_configured(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(get_settings(), "github_app_private_key", None)
    info = await _org_user(test_session_factory)
    user = await _load_user(test_session_factory, info["id"])
    async with test_session_factory() as session:
        with pytest.raises(GithubNotConfiguredError):
            await attach_installation(session, user, 555004)


# ---------------------------------------------------------------
# Lifecycle: token purge and repository reconciliation (PART B/F)
# ---------------------------------------------------------------
@pytest.mark.asyncio
async def test_suspend_purges_cached_token(client: AsyncClient, test_session_factory: Any) -> None:
    from datetime import UTC, datetime, timedelta

    from app.core.redis_client import get_redis
    from app.integrations.github.credentials import read_cached_token, write_cached_token

    info = await _org_user(test_session_factory)
    pk = await _bound_installation(test_session_factory, info["org_id"], info["id"])
    redis = get_redis()
    await write_cached_token(redis, 555001, "ghs_cached", datetime.now(UTC) + timedelta(hours=1))
    assert await read_cached_token(redis, 555001) is not None

    user = await _load_user(test_session_factory, info["id"])
    async with test_session_factory() as session:
        installation = await set_installation_status(
            session, user, pk, GithubInstallationStatus.SUSPENDED
        )
        assert installation.status == GithubInstallationStatus.SUSPENDED
    assert await read_cached_token(redis, 555001) is None


@pytest.mark.asyncio
async def test_revoke_deactivates_repositories_and_purges_token(
    client: AsyncClient, test_session_factory: Any
) -> None:
    from datetime import UTC, datetime, timedelta

    from app.core.redis_client import get_redis
    from app.integrations.github.credentials import read_cached_token, write_cached_token

    info = await _org_user(test_session_factory)
    pk = await _bound_installation(test_session_factory, info["org_id"], info["id"])
    redis = get_redis()
    await write_cached_token(redis, 555001, "ghs_cached", datetime.now(UTC) + timedelta(hours=1))

    user = await _load_user(test_session_factory, info["id"])
    async with test_session_factory() as session:
        installation = await set_installation_status(
            session, user, pk, GithubInstallationStatus.REVOKED
        )
        assert installation.status == GithubInstallationStatus.REVOKED
        assert installation.revoked_at is not None
        active = await session.scalar(
            select(GithubRepository.is_active).where(GithubRepository.installation_id == pk)
        )
        assert active is False
    assert await read_cached_token(redis, 555001) is None


@pytest.mark.asyncio
async def test_sync_reconciles_vanished_repositories(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    info = await _org_user(test_session_factory)
    pk = await _bound_installation(test_session_factory, info["org_id"], info["id"])
    # GitHub now reports no repositories: the previously discovered one is deactivated.
    install_mock_github_client(monkeypatch, repositories=[])
    user = await _load_user(test_session_factory, info["id"])
    async with test_session_factory() as session:
        result = await sync_repositories(session, user, pk)
        assert result["deactivated"] == 1
        assert result["total_active"] == 0


# ---------------------------------------------------------------
# Webhook processing: dedupe, binding, inert effects (PART G)
# ---------------------------------------------------------------
@pytest.mark.asyncio
async def test_webhook_replay_is_acknowledged_once(
    client: AsyncClient, test_session_factory: Any
) -> None:
    from app.core.redis_client import get_redis

    info = await _org_user(test_session_factory)
    await _bound_installation(test_session_factory, info["org_id"], info["id"])
    redis = get_redis()
    delivery = uuid.uuid4().hex
    payload = {"installation": {"id": 555001}, "action": "suspend"}
    async with test_session_factory() as session:
        first = await process_webhook(
            session, redis, event="installation", delivery_id=delivery, payload=payload
        )
        assert first["status"] == "accepted"
    async with test_session_factory() as session:
        second = await process_webhook(
            session, redis, event="installation", delivery_id=delivery, payload=payload
        )
        assert second["status"] == "duplicate"


@pytest.mark.asyncio
async def test_webhook_unknown_event_is_ignored(
    client: AsyncClient, test_session_factory: Any
) -> None:
    from app.core.redis_client import get_redis

    async with test_session_factory() as session:
        result = await process_webhook(
            session,
            get_redis(),
            event="deployment",
            delivery_id=uuid.uuid4().hex,
            payload={},
        )
        assert result["status"] == "ignored"


@pytest.mark.asyncio
async def test_webhook_never_creates_a_tenant_binding(
    client: AsyncClient, test_session_factory: Any
) -> None:
    from app.core.redis_client import get_redis

    async with test_session_factory() as session:
        result = await process_webhook(
            session,
            get_redis(),
            event="installation",
            delivery_id=uuid.uuid4().hex,
            payload={"installation": {"id": 999999}, "action": "created"},
        )
        assert result["status"] == "unbound"
        created = await session.scalar(
            select(GithubInstallation).where(GithubInstallation.installation_id == 999999)
        )
        assert created is None  # a webhook must never bind a tenant


@pytest.mark.asyncio
async def test_webhook_installation_deleted_revokes_binding(
    client: AsyncClient, test_session_factory: Any
) -> None:
    from app.core.redis_client import get_redis

    info = await _org_user(test_session_factory)
    pk = await _bound_installation(test_session_factory, info["org_id"], info["id"])
    async with test_session_factory() as session:
        result = await process_webhook(
            session,
            get_redis(),
            event="installation",
            delivery_id=uuid.uuid4().hex,
            payload={"installation": {"id": 555001}, "action": "deleted"},
        )
        assert result["effect"] == "revoked"
    async with test_session_factory() as session:
        installation = await session.get(GithubInstallation, pk)
        assert installation is not None
        assert installation.status == GithubInstallationStatus.REVOKED


@pytest.mark.asyncio
async def test_webhook_repository_removed_deactivates_allowlist(
    client: AsyncClient, test_session_factory: Any
) -> None:
    from app.core.redis_client import get_redis

    info = await _org_user(test_session_factory)
    pk = await _bound_installation(test_session_factory, info["org_id"], info["id"])
    async with test_session_factory() as session:
        result = await process_webhook(
            session,
            get_redis(),
            event="installation_repositories",
            delivery_id=uuid.uuid4().hex,
            payload={
                "installation": {"id": 555001},
                "action": "removed",
                "repositories_removed": [{"id": 1001, "full_name": "test-org/test-repo"}],
            },
        )
        assert result["effect"] == "repositories_removed"
    async with test_session_factory() as session:
        active = await session.scalar(
            select(GithubRepository.is_active).where(GithubRepository.installation_id == pk)
        )
        assert active is False


# ---------------------------------------------------------------
# Router-level: RBAC, CSRF, and end-to-end webhook HMAC (PART F/G/K)
# ---------------------------------------------------------------
async def _login(client: AsyncClient, info: dict[str, Any]) -> str:
    response = await client.post(
        "/auth/login", json={"email": info["email"], "password": info["password"]}
    )
    assert response.status_code == 200, response.text
    return response.json()["csrf_token"]


@pytest.mark.asyncio
async def test_connect_route_requires_integrations_permission(
    client: AsyncClient, test_session_factory: Any
) -> None:
    info = await _org_user(test_session_factory, permissions=("agents:read",))
    csrf = await _login(client, info)
    response = await client.post(
        "/api/v1/github/installations/connect", headers={"X-CSRF-Token": csrf}
    )
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_connect_route_requires_csrf(client: AsyncClient, test_session_factory: Any) -> None:
    info = await _org_user(test_session_factory)
    await _login(client, info)
    response = await client.post("/api/v1/github/installations/connect")
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "CSRF_VALIDATION_FAILED"


@pytest.mark.asyncio
async def test_authorized_admin_can_initiate_connect(
    client: AsyncClient, test_session_factory: Any
) -> None:
    info = await _org_user(test_session_factory)
    csrf = await _login(client, info)
    response = await client.post(
        "/api/v1/github/installations/connect", headers={"X-CSRF-Token": csrf}
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["state"]
    assert "install_url" in body


def _signature(payload: bytes) -> str:
    return (
        "sha256=" + hmac.new(_WEBHOOK_SECRET.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    )


@pytest.mark.asyncio
async def test_webhook_endpoint_rejects_invalid_signature(
    client: AsyncClient, test_session_factory: Any
) -> None:
    payload = json.dumps({"zen": "test"}).encode("utf-8")
    response = await client.post(
        "/webhooks/github",
        content=payload,
        headers={
            "X-Hub-Signature-256": "sha256=invalid",
            "X-GitHub-Event": "ping",
            "X-GitHub-Delivery": uuid.uuid4().hex,
        },
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "GITHUB_WEBHOOK_VERIFICATION_FAILED"


@pytest.mark.asyncio
async def test_webhook_endpoint_accepts_valid_ping(
    client: AsyncClient, test_session_factory: Any
) -> None:
    payload = json.dumps({"zen": "test", "hook_id": 1}).encode("utf-8")
    response = await client.post(
        "/webhooks/github",
        content=payload,
        headers={
            "X-Hub-Signature-256": _signature(payload),
            "X-GitHub-Event": "ping",
            "X-GitHub-Delivery": uuid.uuid4().hex,
        },
    )
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "accepted"


@pytest.mark.asyncio
async def test_webhook_endpoint_requires_delivery_headers(
    client: AsyncClient, test_session_factory: Any
) -> None:
    payload = json.dumps({"zen": "test"}).encode("utf-8")
    response = await client.post(
        "/webhooks/github",
        content=payload,
        headers={"X-Hub-Signature-256": _signature(payload), "X-GitHub-Event": "ping"},
    )
    assert response.status_code in {400, 422}


# ---------------------------------------------------------------
# Webhook event reconciliation: allowlist add, repository lifecycle, installation
# suspend/unsuspend/permissions. A webhook only mutates an ALREADY-bound
# installation and must deactivate access when GitHub reports a repo/installation
# is gone, transferred, archived, or suspended (PART G).
# ---------------------------------------------------------------
@pytest.mark.asyncio
async def test_webhook_repositories_added_extends_allowlist(
    client: AsyncClient, test_session_factory: Any
) -> None:
    from app.core.redis_client import get_redis

    info = await _org_user(test_session_factory)
    pk = await _bound_installation(test_session_factory, info["org_id"], info["id"])
    async with test_session_factory() as session:
        result = await process_webhook(
            session,
            get_redis(),
            event="installation_repositories",
            delivery_id=uuid.uuid4().hex,
            payload={
                "installation": {"id": 555001},
                "action": "added",
                "repositories_added": [
                    {
                        "id": 1002,
                        "full_name": "test-org/another-repo",
                        "name": "another-repo",
                        "owner": {"login": "test-org"},
                        "private": True,
                        "default_branch": "main",
                    }
                ],
            },
        )
        assert result["effect"] == "repositories_added"
    async with test_session_factory() as session:
        added = await session.scalar(
            select(GithubRepository).where(
                GithubRepository.installation_id == pk,
                GithubRepository.github_repo_id == 1002,
            )
        )
        assert added is not None
        assert added.is_active is True
        assert added.full_name == "test-org/another-repo"


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["deleted", "renamed", "transferred", "archived"])
async def test_webhook_repository_lifecycle_deactivates_allowlist(
    client: AsyncClient, test_session_factory: Any, action: str
) -> None:
    from app.core.redis_client import get_redis

    info = await _org_user(test_session_factory)
    pk = await _bound_installation(test_session_factory, info["org_id"], info["id"])
    async with test_session_factory() as session:
        result = await process_webhook(
            session,
            get_redis(),
            event="repository",
            delivery_id=uuid.uuid4().hex,
            payload={
                "installation": {"id": 555001},
                "action": action,
                "repository": {"full_name": "test-org/test-repo"},
            },
        )
        assert result["effect"] == "repository_deactivated"
    async with test_session_factory() as session:
        active = await session.scalar(
            select(GithubRepository.is_active).where(GithubRepository.installation_id == pk)
        )
        assert active is False


@pytest.mark.asyncio
async def test_webhook_installation_suspend_purges_cached_token(
    client: AsyncClient, test_session_factory: Any
) -> None:
    from datetime import UTC, datetime, timedelta

    from app.core.redis_client import get_redis
    from app.integrations.github.credentials import read_cached_token, write_cached_token

    info = await _org_user(test_session_factory)
    pk = await _bound_installation(test_session_factory, info["org_id"], info["id"])
    redis = get_redis()
    await write_cached_token(redis, 555001, "ghs_cached", datetime.now(UTC) + timedelta(hours=1))
    async with test_session_factory() as session:
        result = await process_webhook(
            session,
            redis,
            event="installation",
            delivery_id=uuid.uuid4().hex,
            payload={"installation": {"id": 555001}, "action": "suspend"},
        )
        assert result["effect"] == "suspended"
    async with test_session_factory() as session:
        installation = await session.get(GithubInstallation, pk)
        assert installation is not None
        assert installation.status == GithubInstallationStatus.SUSPENDED
    assert await read_cached_token(redis, 555001) is None


@pytest.mark.asyncio
async def test_webhook_installation_unsuspend_resumes(
    client: AsyncClient, test_session_factory: Any
) -> None:
    from app.core.redis_client import get_redis

    info = await _org_user(test_session_factory)
    pk = await _bound_installation(
        test_session_factory,
        info["org_id"],
        info["id"],
        status=GithubInstallationStatus.SUSPENDED,
    )
    async with test_session_factory() as session:
        result = await process_webhook(
            session,
            get_redis(),
            event="installation",
            delivery_id=uuid.uuid4().hex,
            payload={"installation": {"id": 555001}, "action": "unsuspend"},
        )
        assert result["effect"] == "resumed"
    async with test_session_factory() as session:
        installation = await session.get(GithubInstallation, pk)
        assert installation is not None
        assert installation.status == GithubInstallationStatus.ACTIVE
        assert installation.suspended_at is None


@pytest.mark.asyncio
async def test_webhook_new_permissions_accepted_updates_permissions(
    client: AsyncClient, test_session_factory: Any
) -> None:
    from app.core.redis_client import get_redis

    info = await _org_user(test_session_factory)
    pk = await _bound_installation(test_session_factory, info["org_id"], info["id"])
    async with test_session_factory() as session:
        result = await process_webhook(
            session,
            get_redis(),
            event="installation",
            delivery_id=uuid.uuid4().hex,
            payload={
                "installation": {
                    "id": 555001,
                    "permissions": {"contents": "write", "issues": "write"},
                },
                "action": "new_permissions_accepted",
            },
        )
        assert result["effect"] == "permissions_updated"
    async with test_session_factory() as session:
        installation = await session.get(GithubInstallation, pk)
        assert installation is not None
        assert installation.permissions_json == {"contents": "write", "issues": "write"}


@pytest.mark.asyncio
async def test_webhook_non_integer_installation_id_is_unbound(
    client: AsyncClient, test_session_factory: Any
) -> None:
    from app.core.redis_client import get_redis

    async with test_session_factory() as session:
        result = await process_webhook(
            session,
            get_redis(),
            event="installation",
            delivery_id=uuid.uuid4().hex,
            payload={"installation": {"id": "not-an-integer"}, "action": "created"},
        )
        assert result["status"] == "unbound"
