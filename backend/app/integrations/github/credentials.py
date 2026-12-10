"""GitHub credential encryption and encrypted installation-token caching.

The App private key is a deployment secret (config/env) and is never persisted.
Installation access tokens are short-lived (GitHub: ~1 hour); they are minted on
demand and cached *encrypted* in Redis so a cache dump never yields a usable
token. The cache is an optimization, not a security control: a Redis outage simply
forces a fresh mint, and a decryption failure discards the entry. Authorization is
always enforced by the gateway and the adapter binding, never by the cache.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from functools import lru_cache

from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.config import get_settings
from app.core.crypto import (
    CredentialCipher,
    CredentialDecryptionError,
    derive_fernet_key,
)
from app.integrations.github.errors import GithubNotConfiguredError

__all__ = [
    "clear_cached_token",
    "get_github_cipher",
    "read_cached_token",
    "write_cached_token",
]

_KEY_INFO = b"agentshield.github.credential.v1"
_TOKEN_KEY_PREFIX = "github:installation-token:"  # noqa: S105 (Redis key prefix, not a secret)


@lru_cache(maxsize=1)
def get_github_cipher() -> CredentialCipher:
    """Resolve the credential cipher: dedicated key, else HKDF from SECRET_KEY."""
    settings = get_settings()
    explicit = settings.github_token_encryption_key
    if explicit:
        key = explicit.encode("ascii")
    else:
        key = derive_fernet_key(settings.secret_key, info=_KEY_INFO)
    try:
        return CredentialCipher(key)
    except ValueError as exc:
        raise GithubNotConfiguredError("GitHub credential encryption key is invalid.") from exc


def _token_key(installation_id: int) -> str:
    return f"{_TOKEN_KEY_PREFIX}{installation_id}"


async def read_cached_token(redis: Redis, installation_id: int) -> tuple[str, datetime] | None:
    """Return a decrypted, unexpired cached token, or None (miss/outage/tamper)."""
    try:
        raw = await redis.get(_token_key(installation_id))
    except RedisError:
        return None
    if not raw:
        return None
    try:
        blob = json.loads(raw)
        token = get_github_cipher().decrypt(blob["token"])
        expires_at = datetime.fromisoformat(blob["expires_at"])
    except (CredentialDecryptionError, KeyError, ValueError, TypeError):
        return None
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    if expires_at <= datetime.now(UTC):
        return None
    return token, expires_at


async def write_cached_token(
    redis: Redis, installation_id: int, token: str, expires_at: datetime
) -> None:
    """Encrypt and cache a token, expiring it before GitHub does (safety margin)."""
    settings = get_settings()
    remaining = int((expires_at - datetime.now(UTC)).total_seconds())
    ttl = remaining - settings.github_token_expiry_margin_seconds
    if ttl <= 0:
        return
    blob = json.dumps(
        {"token": get_github_cipher().encrypt(token), "expires_at": expires_at.isoformat()}
    )
    try:
        await redis.set(_token_key(installation_id), blob, ex=ttl)
    except RedisError:
        # Caching is best-effort; never block or bypass authorization on a cache write.
        return


async def clear_cached_token(redis: Redis, installation_id: int) -> None:
    """Purge a cached token on suspension/revocation so it cannot be reused."""
    try:
        await redis.delete(_token_key(installation_id))
    except RedisError:
        return
