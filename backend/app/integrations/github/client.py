"""Async GitHub REST API client.

Reliability and safety contract (PART I):
- Bounded connect/read timeouts on every request.
- Retries ONLY idempotent reads (GET/HEAD/OPTIONS) on transient failures. Writes
  (POST/PATCH/PUT/DELETE) are never retried, so a retry cannot duplicate a write.
- Primary and secondary GitHub rate limits are detected and surfaced as a
  structured 429; a short ``Retry-After`` is honored only for idempotent reads.
- Pagination follows the ``Link`` header up to a configured page ceiling.
- Errors are structured and secret-free: no token, private key, response body, or
  repository path is logged or returned in a message.
- A 401 purges the cached installation token (expired/revoked credential) and
  fails closed.

The client is used as an async context manager so its connection pool is always
closed. A transport may be injected for mocked tests; production uses real TLS.
"""

from __future__ import annotations

import asyncio
import random
from datetime import UTC, datetime
from types import TracebackType
from typing import Any

import httpx
import structlog
from redis.asyncio import Redis

from app.config import get_settings
from app.integrations.github.auth import create_app_jwt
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
    GithubOAuthExchangeError,
    GithubRateLimitedError,
)

logger = structlog.get_logger(__name__)

__all__ = ["GithubClient", "get_github_client"]

_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_MAX_RETRY_WAIT_SECONDS = 5.0
_API_VERSION = "2022-11-28"


def _is_rate_limited(response: httpx.Response) -> bool:
    if response.status_code == 429:
        return True
    if response.status_code == 403:
        remaining = response.headers.get("x-ratelimit-remaining")
        if remaining == "0":
            return True
        # Secondary rate limits also arrive as 403 with a Retry-After header.
        if "retry-after" in response.headers:
            return True
    return False


def _retry_after_seconds(response: httpx.Response) -> float | None:
    value = response.headers.get("retry-after")
    if value is None:
        return None
    try:
        return float(value)
    except ValueError:
        return None


def _next_link(response: httpx.Response) -> str | None:
    link: str | None = response.headers.get("link")
    if not link:
        return None
    for part in link.split(","):
        sections = part.split(";")
        if len(sections) < 2:
            continue
        url = sections[0].strip().lstrip("<").rstrip(">")
        if 'rel="next"' in sections[1]:
            return url
    return None


class GithubClient:
    """Bounded, retry-safe GitHub REST client scoped to one installation token."""

    def __init__(
        self,
        *,
        base_url: str,
        timeout_seconds: int,
        max_retries: int,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._max_retries = max_retries
        self._client = httpx.AsyncClient(
            base_url=base_url,
            timeout=httpx.Timeout(timeout_seconds, connect=min(10, timeout_seconds)),
            transport=transport,
            headers={
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": _API_VERSION,
                "User-Agent": "AgentShield-Gateway",
            },
        )

    async def __aenter__(self) -> GithubClient:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    # ---------------------------------------------------------------
    # Installation tokens
    # ---------------------------------------------------------------
    async def installation_token(self, redis: Redis, installation_id: int) -> str:
        cached = await read_cached_token(redis, installation_id)
        if cached is not None:
            return cached[0]
        token, expires_at = await self._mint_installation_token(installation_id)
        await write_cached_token(redis, installation_id, token, expires_at)
        return token

    async def _mint_installation_token(self, installation_id: int) -> tuple[str, datetime]:
        settings = get_settings()
        app_id = settings.github_app_id
        pem = settings.github_app_private_key_pem
        if not app_id or not pem:
            raise GithubNotConfiguredError()
        app_jwt = create_app_jwt(app_id, pem)
        try:
            response = await self._client.post(
                f"/app/installations/{installation_id}/access_tokens",
                headers={"Authorization": f"Bearer {app_jwt}"},
                json={},
            )
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            logger.warning("github.token_mint_unavailable", error_type=type(exc).__name__)
            raise GithubApiError() from exc
        if response.status_code == 401:
            raise GithubCredentialError()
        if response.status_code == 404:
            raise GithubInstallationNotFoundError()
        if response.status_code >= 400:
            logger.warning("github.token_mint_failed", status_code=response.status_code)
            raise GithubApiError()
        data = response.json()
        token = data["token"]
        expires_at = datetime.fromisoformat(str(data["expires_at"]).replace("Z", "+00:00"))
        if expires_at.tzinfo is None:
            expires_at = expires_at.replace(tzinfo=UTC)
        return token, expires_at

    # ---------------------------------------------------------------
    # App-level calls (installation management / discovery)
    # ---------------------------------------------------------------
    def _app_jwt(self) -> str:
        settings = get_settings()
        app_id = settings.github_app_id
        pem = settings.github_app_private_key_pem
        if not app_id or not pem:
            raise GithubNotConfiguredError()
        return create_app_jwt(app_id, pem)

    async def get_installation(self, installation_id: int) -> dict[str, Any]:
        """Read installation metadata with the App JWT (no installation token)."""
        response = await self._send(
            "GET",
            f"/app/installations/{installation_id}",
            token=self._app_jwt(),
            idempotent=True,
        )
        data = response.json()
        if not isinstance(data, dict):
            raise GithubApiError()
        return data

    async def list_installation_repositories(self, token: str) -> list[dict[str, Any]]:
        """Discover the repositories an installation token can access (bounded)."""
        limit = get_settings().github_max_repository_pages
        repositories: list[dict[str, Any]] = []
        url = "/installation/repositories"
        params: dict[str, Any] | None = {"per_page": 100}
        for _ in range(limit):
            response = await self._send("GET", url, token=token, params=params, idempotent=True)
            data = response.json()
            page = data.get("repositories", []) if isinstance(data, dict) else []
            if isinstance(page, list):
                repositories.extend(item for item in page if isinstance(item, dict))
            next_url = _next_link(response)
            if not next_url:
                break
            url = next_url
            params = None
        return repositories

    # ---------------------------------------------------------------
    # User-to-server OAuth (STEP 7.2): independently verify the GitHub user
    # and their authority over the installation account before binding.
    # ---------------------------------------------------------------
    async def exchange_oauth_code(self, code: str) -> str:
        """Exchange a single-use OAuth authorization code for an ephemeral user token.

        Exactly one attempt is made: the code is single-use and short-lived, so an
        automatic retry could never succeed and is never performed. The code and the
        returned token are secrets — neither is logged, persisted, nor returned to a
        caller. The exchange host (``github.com``) is distinct from the REST base.
        """
        settings = get_settings()
        client_id = settings.github_client_id
        client_secret = settings.github_client_secret
        if not client_id or not client_secret:
            raise GithubNotConfiguredError()
        url = f"{settings.github_oauth_base_url}/login/oauth/access_token"
        try:
            response = await self._client.post(
                url,
                data={"client_id": client_id, "client_secret": client_secret, "code": code},
                headers={"Accept": "application/json"},
            )
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            logger.warning("github.oauth_exchange_unavailable", error_type=type(exc).__name__)
            raise GithubOAuthExchangeError() from exc
        if response.status_code >= 400:
            logger.warning("github.oauth_exchange_failed", status_code=response.status_code)
            raise GithubOAuthExchangeError()
        try:
            data = response.json()
        except ValueError as exc:
            raise GithubOAuthExchangeError() from exc
        token = data.get("access_token") if isinstance(data, dict) else None
        if not isinstance(token, str) or not token:
            # GitHub answers {"error": "..."} for a missing/invalid/expired/used code.
            raise GithubOAuthExchangeError()
        return token

    async def get_user(self, user_token: str) -> dict[str, Any]:
        """Authenticated GitHub user identity (``GET /user``) via a user token."""
        response = await self._send("GET", "/user", token=user_token, idempotent=True)
        data = response.json()
        if not isinstance(data, dict):
            raise GithubApiError()
        return data

    async def list_user_installations(self, user_token: str) -> list[dict[str, Any]]:
        """Installations the authenticated user can access (``GET /user/installations``).

        GitHub returns ``{"total_count": N, "installations": [...]}``; a bare list is
        also tolerated so the caller always receives a normalized list of entries.
        Bounded by the configured page ceiling.
        """
        installations: list[dict[str, Any]] = []
        limit = get_settings().github_max_repository_pages
        url = "/user/installations"
        params: dict[str, Any] | None = {"per_page": 100}
        for _ in range(limit):
            response = await self._send(
                "GET", url, token=user_token, params=params, idempotent=True
            )
            data = response.json()
            if isinstance(data, dict):
                page = data.get("installations")
                if isinstance(page, list):
                    installations.extend(item for item in page if isinstance(item, dict))
            elif isinstance(data, list):
                installations.extend(item for item in data if isinstance(item, dict))
            next_url = _next_link(response)
            if not next_url:
                break
            url = next_url
            params = None
        return installations

    async def get_org_membership(self, user_token: str, org: str) -> dict[str, Any]:
        """The authenticated user's org membership (``GET /user/memberships/orgs/{org}``).

        Returns ``role`` and ``state``; a non-member yields a 404 surfaced as
        ``GithubApiError`` by ``_send`` (the caller treats it as no authority).
        """
        response = await self._send(
            "GET", f"/user/memberships/orgs/{org}", token=user_token, idempotent=True
        )
        data = response.json()
        if not isinstance(data, dict):
            raise GithubApiError()
        return data

    # ---------------------------------------------------------------
    # Requests
    # ---------------------------------------------------------------
    async def _send(
        self,
        method: str,
        url: str,
        *,
        token: str,
        params: dict[str, Any] | None = None,
        json_body: Any | None = None,
        idempotent: bool,
    ) -> httpx.Response:
        attempts = self._max_retries + 1 if idempotent else 1
        headers = {"Authorization": f"Bearer {token}"}
        for attempt in range(attempts):
            try:
                response = await self._client.request(
                    method, url, params=params, json=json_body, headers=headers
                )
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                if attempt < attempts - 1:
                    await asyncio.sleep(self._backoff(attempt))
                    continue
                logger.warning(
                    "github.request_unavailable",
                    method=method,
                    error_type=type(exc).__name__,
                )
                raise GithubApiError() from exc

            if _is_rate_limited(response):
                wait = _retry_after_seconds(response)
                if (
                    idempotent
                    and wait is not None
                    and 0 < wait <= _MAX_RETRY_WAIT_SECONDS
                    and attempt < attempts - 1
                ):
                    await asyncio.sleep(wait)
                    continue
                logger.warning(
                    "github.rate_limited", method=method, status_code=response.status_code
                )
                raise GithubRateLimitedError()

            if response.status_code == 401:
                # Expired/revoked installation credential: purge and fail closed.
                raise GithubCredentialError()

            if response.status_code >= 500:
                if attempt < attempts - 1:
                    await asyncio.sleep(self._backoff(attempt))
                    continue
                logger.warning(
                    "github.server_error", method=method, status_code=response.status_code
                )
                raise GithubApiError()

            if response.status_code >= 400:
                # 4xx (404/422/403 non-rate-limit): deterministic, never retried.
                logger.warning(
                    "github.client_error", method=method, status_code=response.status_code
                )
                raise GithubApiError()

            return response
        raise GithubApiError()

    @staticmethod
    def _backoff(attempt: int) -> float:
        delay: float = min(2.0, 0.2 * (2**attempt)) + random.uniform(0, 0.1)  # noqa: S311
        return delay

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
        is_idempotent = method.upper() in _IDEMPOTENT_METHODS if idempotent is None else idempotent
        response = await self._send(
            method, path, token=token, params=params, json_body=json_body, idempotent=is_idempotent
        )
        if response.status_code == 204 or not response.content:
            return None
        return response.json()

    async def paginate(
        self,
        path: str,
        *,
        token: str,
        params: dict[str, Any] | None = None,
        max_pages: int | None = None,
    ) -> list[Any]:
        limit = max_pages if max_pages is not None else get_settings().github_max_repository_pages
        items: list[Any] = []
        url: str = path
        page_params = params
        for _ in range(limit):
            response = await self._send(
                "GET", url, token=token, params=page_params, idempotent=True
            )
            data = response.json()
            if isinstance(data, list):
                items.extend(data)
            else:
                items.append(data)
            next_url = _next_link(response)
            if not next_url:
                break
            url = next_url
            page_params = None
        return items

    async def invalidate_token(self, redis: Redis, installation_id: int) -> None:
        await clear_cached_token(redis, installation_id)


def get_github_client() -> GithubClient:
    """Factory for the production client. Tests monkeypatch this to inject a mock."""
    settings = get_settings()
    return GithubClient(
        base_url=settings.github_api_base_url,
        timeout_seconds=settings.github_http_timeout_seconds,
        max_retries=settings.github_max_retries,
    )
