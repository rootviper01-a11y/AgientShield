"""GitHub REST client reliability and safety contract (PART I/B).

All GitHub responses are mocked with an in-process httpx transport: no network and
no real credentials. These tests prove retries are idempotent-only (a write can
never be duplicated), primary/secondary rate limits are surfaced, pagination is
bounded, a 401 fails closed, and error messages never leak tokens or repo detail.
The encrypted installation-token cache is exercised with a fake Redis.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.integrations.github.client import (
    GithubClient,
    _retry_after_seconds,
    get_github_client,
)
from app.integrations.github.credentials import (
    clear_cached_token,
    read_cached_token,
    write_cached_token,
)
from app.integrations.github.errors import (
    GithubApiError,
    GithubCredentialError,
    GithubInstallationNotFoundError,
    GithubNotConfiguredError,
    GithubRateLimitedError,
)

# A throwaway RSA key so the real App-JWT minting path can run without secrets.
_TEST_RSA_PEM: str = (
    rsa.generate_private_key(public_exponent=65537, key_size=2048)
    .private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    .decode("ascii")
)


def _fake_settings(
    monkeypatch: pytest.MonkeyPatch,
    *,
    app_id: str | None = "123456",
    pem: str | None = _TEST_RSA_PEM,
    max_pages: int = 20,
) -> SimpleNamespace:
    """Control only the settings the client reads; never touch the global singleton."""
    ns = SimpleNamespace(
        github_app_id=app_id,
        github_app_private_key_pem=pem,
        github_max_repository_pages=max_pages,
        github_api_base_url="https://api.github.com",
        github_http_timeout_seconds=5,
        github_max_retries=2,
    )
    monkeypatch.setattr("app.integrations.github.client.get_settings", lambda: ns)
    return ns


async def _no_sleep(*args: Any, **kwargs: Any) -> None:
    return None


def _client(handler: Any, *, max_retries: int = 2) -> GithubClient:
    return GithubClient(
        base_url="https://api.github.com",
        timeout_seconds=5,
        max_retries=max_retries,
        transport=httpx.MockTransport(handler),
    )


@pytest.mark.asyncio
async def test_get_retries_transient_5xx_then_succeeds(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("asyncio.sleep", _no_sleep)
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if len(seen) == 1:
            return httpx.Response(500, json={"message": "boom"})
        return httpx.Response(200, json={"ok": True})

    async with _client(handler) as client:
        result = await client.request("GET", "/repos/acme/widgets", token="t")
    assert result == {"ok": True}
    assert len(seen) == 2


@pytest.mark.asyncio
async def test_write_is_never_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("asyncio.sleep", _no_sleep)
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(500, json={"message": "boom"})

    async with _client(handler) as client:
        with pytest.raises(GithubApiError):
            await client.request("POST", "/repos/acme/widgets/issues", token="t", json_body={})
    assert len(seen) == 1  # a write must never be retried/duplicated


@pytest.mark.asyncio
async def test_get_exhausts_retries_on_persistent_5xx(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("asyncio.sleep", _no_sleep)
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(503, json={"message": "down"})

    async with _client(handler, max_retries=1) as client:
        with pytest.raises(GithubApiError):
            await client.request("GET", "/repos/acme/widgets", token="t")
    assert len(seen) == 2


@pytest.mark.asyncio
async def test_timeout_retries_idempotent_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("asyncio.sleep", _no_sleep)
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        raise httpx.ConnectTimeout("simulated", request=request)

    async with _client(handler, max_retries=1) as client:
        with pytest.raises(GithubApiError):
            await client.request("GET", "/repos/acme/widgets", token="t")
    assert len(seen) == 2

    seen.clear()
    async with _client(handler, max_retries=2) as client:
        with pytest.raises(GithubApiError):
            await client.request("DELETE", "/repos/acme/widgets/git/refs/heads/x", token="t")
    assert len(seen) == 1


@pytest.mark.asyncio
async def test_primary_rate_limit_429_is_surfaced() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, json={"message": "rate limited"})

    async with _client(handler) as client:
        with pytest.raises(GithubRateLimitedError):
            await client.request("GET", "/repos/acme/widgets", token="t")


@pytest.mark.asyncio
async def test_secondary_rate_limit_403_remaining_zero() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, headers={"x-ratelimit-remaining": "0"}, json={})

    async with _client(handler) as client:
        with pytest.raises(GithubRateLimitedError):
            await client.request("GET", "/repos/acme/widgets", token="t")


@pytest.mark.asyncio
async def test_secondary_rate_limit_retry_after_honored_for_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("asyncio.sleep", _no_sleep)
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if len(seen) == 1:
            return httpx.Response(403, headers={"retry-after": "1"}, json={})
        return httpx.Response(200, json={"ok": True})

    async with _client(handler) as client:
        result = await client.request("GET", "/repos/acme/widgets", token="t")
    assert result == {"ok": True}
    assert len(seen) == 2


@pytest.mark.asyncio
async def test_rate_limited_write_is_not_retried() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(403, headers={"retry-after": "1"}, json={})

    async with _client(handler) as client:
        with pytest.raises(GithubRateLimitedError):
            await client.request("POST", "/repos/acme/widgets/issues", token="t", json_body={})
    assert len(seen) == 1


@pytest.mark.asyncio
async def test_401_fails_closed_without_retry() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(401, json={"message": "Bad credentials"})

    async with _client(handler) as client:
        with pytest.raises(GithubCredentialError):
            await client.request("GET", "/repos/acme/widgets", token="t")
    assert len(seen) == 1


@pytest.mark.asyncio
async def test_404_is_deterministic_and_not_retried() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(404, json={"message": "Not Found"})

    async with _client(handler) as client:
        with pytest.raises(GithubApiError):
            await client.request("GET", "/repos/acme/missing", token="t")
    assert len(seen) == 1


@pytest.mark.asyncio
async def test_pagination_follows_link_and_is_bounded() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        page = len(seen)
        if page == 1:
            return httpx.Response(
                200,
                json=[{"id": 1}],
                headers={"link": '<https://api.github.com/p?page=2>; rel="next"'},
            )
        return httpx.Response(200, json=[{"id": 2}])

    async with _client(handler) as client:
        items = await client.paginate("/p", token="t", max_pages=5)
    assert items == [{"id": 1}, {"id": 2}]
    assert len(seen) == 2

    seen.clear()

    def endless(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json=[{"id": len(seen)}],
            headers={"link": '<https://api.github.com/p?n>; rel="next"'},
        )

    async with _client(endless) as client:
        items = await client.paginate("/p", token="t", max_pages=3)
    assert len(seen) == 3
    assert len(items) == 3


@pytest.mark.asyncio
async def test_204_returns_none() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(204)

    async with _client(handler) as client:
        assert await client.request("DELETE", "/x", token="t") is None


@pytest.mark.asyncio
async def test_request_sends_bearer_and_api_version() -> None:
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["headers"] = dict(request.headers)
        return httpx.Response(200, json={"ok": True})

    async with _client(handler) as client:
        await client.request("GET", "/repos/acme/widgets", token="ghs_token")
    headers = captured["headers"]
    assert headers["authorization"] == "Bearer ghs_token"
    assert headers["x-github-api-version"] == "2022-11-28"
    assert headers["accept"] == "application/vnd.github+json"


@pytest.mark.asyncio
async def test_error_message_is_secret_free() -> None:
    secret = "ghs_super_secret_token_value"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            403, json={"message": secret, "documentation_url": "/repos/acme/private"}
        )

    async with _client(handler) as client:
        with pytest.raises(GithubApiError) as excinfo:
            await client.request("GET", "/repos/acme/private", token=secret)
    message = str(excinfo.value) + excinfo.value.message
    assert secret not in message
    assert "private" not in message
    assert "403" not in message


# ---------------------------------------------------------------
# Encrypted installation-token cache (fake Redis, no plaintext at rest)
# ---------------------------------------------------------------
class _FakeRedis:
    def __init__(self) -> None:
        self.store: dict[str, str] = {}

    async def get(self, key: str) -> str | None:
        return self.store.get(key)

    async def set(self, key: str, value: str, ex: int | None = None, nx: bool = False) -> bool:
        if nx and key in self.store:
            return False
        self.store[key] = value
        return True

    async def delete(self, key: str) -> int:
        return 1 if self.store.pop(key, None) is not None else 0


@pytest.mark.asyncio
async def test_cached_token_is_encrypted_at_rest_and_round_trips() -> None:
    redis = _FakeRedis()
    token = "ghs_installation_token_plaintext"
    expires = datetime.now(UTC) + timedelta(hours=1)
    await write_cached_token(redis, 42, token, expires)  # type: ignore[arg-type]

    raw = redis.store["github:installation-token:42"]
    assert token not in raw  # never stored in plaintext
    blob = json.loads(raw)
    assert blob["token"] != token

    cached = await read_cached_token(redis, 42)  # type: ignore[arg-type]
    assert cached is not None
    assert cached[0] == token

    await clear_cached_token(redis, 42)  # type: ignore[arg-type]
    assert await read_cached_token(redis, 42) is None  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_expired_cached_token_is_a_miss() -> None:
    redis = _FakeRedis()
    expires = datetime.now(UTC) - timedelta(seconds=1)
    # TTL would be negative, so nothing is written; force a stale entry instead.
    await write_cached_token(redis, 7, "ghs_x", datetime.now(UTC) + timedelta(hours=1))  # type: ignore[arg-type]
    key = "github:installation-token:7"
    blob = json.loads(redis.store[key])
    blob["expires_at"] = expires.isoformat()
    redis.store[key] = json.dumps(blob)
    assert await read_cached_token(redis, 7) is None  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_tampered_cached_token_is_a_miss() -> None:
    redis = _FakeRedis()
    await write_cached_token(redis, 9, "ghs_x", datetime.now(UTC) + timedelta(hours=1))  # type: ignore[arg-type]
    key = "github:installation-token:9"
    blob = json.loads(redis.store[key])
    blob["token"] = blob["token"][:-4] + "AAAA"
    redis.store[key] = json.dumps(blob)
    assert await read_cached_token(redis, 9) is None  # type: ignore[arg-type]


# ---------------------------------------------------------------
# Real client: App-JWT token minting, discovery, and cache orchestration.
# The gateway/service mock replaces GithubClient entirely, so these production
# paths (credential minting trust boundary, fail-closed error mapping, encrypted
# cache reuse, bounded discovery) are otherwise never exercised.
# ---------------------------------------------------------------
@pytest.mark.asyncio
async def test_mint_installation_token_returns_token_and_utc_expiry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_settings(monkeypatch)
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["path"] = request.url.path
        captured["auth"] = request.headers.get("authorization")
        return httpx.Response(
            201, json={"token": "ghs_minted", "expires_at": "2030-01-01T00:00:00Z"}
        )

    async with _client(handler) as client:
        token, expires_at = await client._mint_installation_token(42)
    assert token == "ghs_minted"
    assert expires_at.tzinfo is not None  # Z normalized to an aware UTC datetime
    assert captured["path"] == "/app/installations/42/access_tokens"
    assert str(captured["auth"]).startswith("Bearer ey")  # RS256 App JWT, not a token


@pytest.mark.asyncio
async def test_mint_normalizes_naive_expiry_to_utc(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_settings(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            201, json={"token": "ghs_minted", "expires_at": "2030-01-01T00:00:00"}
        )

    async with _client(handler) as client:
        _, expires_at = await client._mint_installation_token(42)
    assert expires_at.tzinfo is UTC


@pytest.mark.asyncio
async def test_mint_without_app_credentials_is_not_configured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_settings(monkeypatch, app_id=None, pem=None)

    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover - never reached
        raise AssertionError("must not call GitHub when unconfigured")

    async with _client(handler) as client:
        with pytest.raises(GithubNotConfiguredError):
            await client._mint_installation_token(42)


@pytest.mark.asyncio
async def test_mint_401_fails_closed_as_credential_error(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_settings(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"message": "Bad credentials"})

    async with _client(handler) as client:
        with pytest.raises(GithubCredentialError):
            await client._mint_installation_token(42)


@pytest.mark.asyncio
async def test_mint_404_is_installation_not_found(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_settings(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"message": "Not Found"})

    async with _client(handler) as client:
        with pytest.raises(GithubInstallationNotFoundError):
            await client._mint_installation_token(42)


@pytest.mark.asyncio
async def test_mint_server_error_is_not_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_settings(monkeypatch)
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(500, json={"message": "boom"})

    async with _client(handler) as client:
        with pytest.raises(GithubApiError):
            await client._mint_installation_token(42)
    assert len(seen) == 1  # minting is a write; it must never be retried/duplicated


@pytest.mark.asyncio
async def test_mint_timeout_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_settings(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("simulated", request=request)

    async with _client(handler) as client:
        with pytest.raises(GithubApiError):
            await client._mint_installation_token(42)


@pytest.mark.asyncio
async def test_installation_token_cache_hit_does_not_mint(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_settings(monkeypatch)
    redis = _FakeRedis()
    await write_cached_token(redis, 42, "ghs_cached", datetime.now(UTC) + timedelta(hours=1))  # type: ignore[arg-type]
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(201, json={"token": "ghs_new", "expires_at": "2030-01-01T00:00:00Z"})

    async with _client(handler) as client:
        token = await client.installation_token(redis, 42)  # type: ignore[arg-type]
    assert token == "ghs_cached"
    assert seen == []  # a valid cached credential must be reused, never re-minted


@pytest.mark.asyncio
async def test_installation_token_miss_mints_and_caches_encrypted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_settings(monkeypatch)
    redis = _FakeRedis()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            201, json={"token": "ghs_minted", "expires_at": "2030-01-01T00:00:00Z"}
        )

    async with _client(handler) as client:
        token = await client.installation_token(redis, 42)  # type: ignore[arg-type]
    assert token == "ghs_minted"
    raw = redis.store["github:installation-token:42"]
    assert "ghs_minted" not in raw  # cached encrypted, never plaintext
    cached = await read_cached_token(redis, 42)  # type: ignore[arg-type]
    assert cached is not None and cached[0] == "ghs_minted"


@pytest.mark.asyncio
async def test_get_installation_rejects_unexpected_response_shape(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_settings(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=[1, 2, 3])  # a list, not installation metadata

    async with _client(handler) as client:
        with pytest.raises(GithubApiError):
            await client.get_installation(42)


@pytest.mark.asyncio
async def test_get_installation_uses_app_jwt_and_returns_metadata(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_settings(monkeypatch)
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["path"] = request.url.path
        captured["auth"] = request.headers.get("authorization")
        return httpx.Response(200, json={"id": 42, "account": {"login": "test-org"}})

    async with _client(handler) as client:
        data = await client.get_installation(42)
    assert data["id"] == 42
    assert captured["path"] == "/app/installations/42"
    assert str(captured["auth"]).startswith("Bearer ey")  # App JWT, no installation token


@pytest.mark.asyncio
async def test_list_repositories_filters_non_objects_and_is_bounded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_settings(monkeypatch, max_pages=2)
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        page = len(seen)
        return httpx.Response(
            200,
            json={"repositories": [{"id": page, "full_name": f"o/r{page}"}, "junk", 7]},
            headers={
                "link": '<https://api.github.com/installation/repositories?page=9>; rel="next"'
            },
        )

    async with _client(handler) as client:
        repos = await client.list_installation_repositories("ghs_token")
    assert len(seen) == 2  # bounded by github_max_repository_pages despite endless Link
    assert all(isinstance(item, dict) for item in repos)  # non-object entries dropped
    assert len(repos) == 2


@pytest.mark.asyncio
async def test_invalidate_token_purges_cached_credential() -> None:
    redis = _FakeRedis()
    await write_cached_token(redis, 42, "ghs_cached", datetime.now(UTC) + timedelta(hours=1))  # type: ignore[arg-type]

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={})

    async with _client(handler) as client:
        await client.invalidate_token(redis, 42)  # type: ignore[arg-type]
    assert await read_cached_token(redis, 42) is None  # type: ignore[arg-type]


def test_retry_after_seconds_handles_missing_invalid_and_valid() -> None:
    assert _retry_after_seconds(httpx.Response(403)) is None
    assert _retry_after_seconds(httpx.Response(403, headers={"retry-after": "abc"})) is None
    assert _retry_after_seconds(httpx.Response(403, headers={"retry-after": "2"})) == 2.0


@pytest.mark.asyncio
async def test_client_factory_builds_from_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_settings(monkeypatch)
    client = get_github_client()
    assert isinstance(client, GithubClient)
    await client.aclose()
