"""Controlled in-process mock of the GitHub REST client for gateway/service tests.

Records every GitHub API operation so tests can prove that only authorized calls
reach the GitHub API (exactly one for ALLOW, zero for DENY/approval). It performs
no network IO and uses no real credentials. Test-only code, mirroring the design
of ``tests/recording_adapter.py``.
"""

from __future__ import annotations

from typing import Any

import pytest

from app.integrations.github.errors import GithubApiError

FAKE_TOKEN = "ghs_test_only_token"  # noqa: S105 (test fixture, not a real secret)
FAKE_USER_TOKEN = "ghu_test_only_user_token"  # noqa: S105 (test fixture, not a real secret)

_CALLS: list[dict[str, Any]] = []

_DEFAULT_REPOSITORIES: list[dict[str, Any]] = [
    {
        "id": 1001,
        "full_name": "test-org/test-repo",
        "name": "test-repo",
        "owner": {"login": "test-org"},
        "private": False,
        "default_branch": "main",
    }
]

_DEFAULT_METADATA: dict[str, Any] = {
    "id": 555001,
    "app_id": 999001,
    "account": {"login": "test-org", "type": "Organization", "id": 4242},
    "repository_selection": "selected",
    "permissions": {"contents": "read", "pull_requests": "write"},
}

# Authenticated GitHub user returned by GET /user (trusted identity evidence).
_DEFAULT_USER: dict[str, Any] = {"id": 8888, "login": "test-admin", "type": "User"}

# Active ADMIN membership of the default org account (id 4242) — the success path.
_DEFAULT_ORG_MEMBERSHIP: dict[str, Any] = {
    "role": "admin",
    "state": "active",
    "organization": {"id": 4242, "login": "test-org"},
}


def github_calls() -> list[dict[str, Any]]:
    """Return a snapshot of every recorded mock GitHub client call."""
    return list(_CALLS)


def github_operations() -> list[dict[str, Any]]:
    """Recorded GitHub API operations (request/paginate), excluding token minting."""
    return [call for call in _CALLS if call["kind"] in {"request", "paginate"}]


def clear_github_calls() -> None:
    _CALLS.clear()


def _record(kind: str, **fields: Any) -> None:
    _CALLS.append({"kind": kind, **fields})


class MockGithubClient:
    """Async-context-manager stand-in for ``GithubClient`` with a recording log."""

    def __init__(
        self,
        *,
        repositories: list[dict[str, Any]] | None = None,
        metadata: dict[str, Any] | None = None,
        fail: Exception | None = None,
        user: dict[str, Any] | None = None,
        user_installations: list[dict[str, Any]] | None = None,
        org_membership: dict[str, Any] | None = None,
        deny_org_membership: bool = False,
        oauth_error: Exception | None = None,
        user_error: Exception | None = None,
    ) -> None:
        self._repositories = _DEFAULT_REPOSITORIES if repositories is None else repositories
        self._metadata = _DEFAULT_METADATA if metadata is None else metadata
        self._fail = fail
        self._user = _DEFAULT_USER if user is None else user
        # None => derive the accessible-installation entry from the last metadata
        # read; an explicit list (including []) overrides derivation.
        self._user_installations = user_installations
        self._org_membership = _DEFAULT_ORG_MEMBERSHIP if org_membership is None else org_membership
        self._deny_org_membership = deny_org_membership
        self._oauth_error = oauth_error
        self._user_error = user_error
        self._last_installation_id: int | None = None

    async def __aenter__(self) -> MockGithubClient:
        return self

    async def __aexit__(self, *exc: Any) -> None:
        return None

    async def aclose(self) -> None:
        return None

    async def installation_token(self, redis: Any, installation_id: int) -> str:
        return FAKE_TOKEN

    async def get_installation(self, installation_id: int) -> dict[str, Any]:
        _record("get_installation", installation_id=installation_id)
        self._last_installation_id = installation_id
        return self._metadata

    async def list_installation_repositories(self, token: str) -> list[dict[str, Any]]:
        _record("list_installation_repositories")
        return self._repositories

    # ---------------------------------------------------------------
    # User-to-server OAuth (STEP 7.2): identity + ownership verification
    # ---------------------------------------------------------------
    async def exchange_oauth_code(self, code: str) -> str:
        _record("exchange_oauth_code")
        if self._oauth_error is not None:
            raise self._oauth_error
        return FAKE_USER_TOKEN

    async def get_user(self, user_token: str) -> dict[str, Any]:
        _record("get_user")
        if self._user_error is not None:
            raise self._user_error
        return self._user

    async def list_user_installations(self, user_token: str) -> list[dict[str, Any]]:
        _record("list_user_installations")
        if self._user_installations is not None:
            return self._user_installations
        if self._last_installation_id is None:
            return []
        return [
            {
                "id": self._last_installation_id,
                "app_id": self._metadata.get("app_id"),
                "account": self._metadata.get("account"),
            }
        ]

    async def get_org_membership(self, user_token: str, org: str) -> dict[str, Any]:
        _record("get_org_membership", org=org)
        if self._deny_org_membership:
            # Simulate a non-member (404) or a missing ``Members: read`` permission
            # (403); the real client surfaces both as GithubApiError.
            raise GithubApiError()
        return self._org_membership

    async def request(
        self,
        method: str,
        path: str,
        *,
        token: str,
        params: dict[str, Any] | None = None,
        json_body: Any | None = None,
        idempotent: bool | None = None,
    ) -> Any:
        _record("request", method=method, path=path, params=params, json_body=json_body)
        if self._fail is not None:
            raise self._fail
        return {
            "ok": True,
            "method": method,
            "path": path,
            "id": 1,
            "number": 1,
            "default_branch": "main",
            "sha": "a" * 40,
        }

    async def paginate(
        self,
        path: str,
        *,
        token: str,
        params: dict[str, Any] | None = None,
        max_pages: int | None = None,
    ) -> list[Any]:
        _record("paginate", path=path, params=params)
        if self._fail is not None:
            raise self._fail
        return [{"ok": True, "path": path}]


def install_mock_github_client(
    monkeypatch: pytest.MonkeyPatch,
    *,
    repositories: list[dict[str, Any]] | None = None,
    metadata: dict[str, Any] | None = None,
    fail: Exception | None = None,
    user: dict[str, Any] | None = None,
    user_installations: list[dict[str, Any]] | None = None,
    org_membership: dict[str, Any] | None = None,
    deny_org_membership: bool = False,
    oauth_error: Exception | None = None,
    user_error: Exception | None = None,
) -> None:
    """Patch the client factory used by adapters and the service; reset the log."""
    clear_github_calls()

    def _factory() -> MockGithubClient:
        return MockGithubClient(
            repositories=repositories,
            metadata=metadata,
            fail=fail,
            user=user,
            user_installations=user_installations,
            org_membership=org_membership,
            deny_org_membership=deny_org_membership,
            oauth_error=oauth_error,
            user_error=user_error,
        )

    monkeypatch.setattr("app.integrations.github.adapters.get_github_client", _factory)
    monkeypatch.setattr("app.integrations.github.service.get_github_client", _factory)
