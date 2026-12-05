"""GitHub credential cipher resolution and encrypted-cache fail-safety (PART B/F).

Pure unit tests: no database, no network, no real credentials. They prove the
Fernet key is resolved from a dedicated key or derived from SECRET_KEY, that an
invalid key fails closed, and that a Redis outage degrades to a cache miss / no-op
rather than raising or bypassing authorization. The cache is an optimization, never
a security control: a write of an already-expired token is skipped, and a naive
expiry is normalized to UTC before the freshness check.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from redis.exceptions import RedisError

from app.core.crypto import generate_fernet_key
from app.integrations.github.credentials import (
    clear_cached_token,
    get_github_cipher,
    read_cached_token,
    write_cached_token,
)
from app.integrations.github.errors import GithubNotConfiguredError

_SECRET = "test-secret-key-that-is-long-enough-for-validation"


@pytest.fixture(autouse=True)
def _clear_cipher_cache() -> None:
    # get_github_cipher is lru_cached(maxsize=1); isolate each test's key resolution.
    get_github_cipher.cache_clear()


def _settings(monkeypatch: pytest.MonkeyPatch, *, explicit: str | None) -> None:
    ns = SimpleNamespace(github_token_encryption_key=explicit, secret_key=_SECRET)
    monkeypatch.setattr("app.integrations.github.credentials.get_settings", lambda: ns)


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


class _BrokenRedis:
    """Every operation raises, simulating a total Redis outage."""

    async def get(self, key: str) -> str | None:
        raise RedisError("down")

    async def set(self, key: str, value: str, ex: int | None = None, nx: bool = False) -> bool:
        raise RedisError("down")

    async def delete(self, key: str) -> int:
        raise RedisError("down")


# ---------------------------------------------------------------
# Cipher key resolution
# ---------------------------------------------------------------
def test_explicit_encryption_key_is_used(monkeypatch: pytest.MonkeyPatch) -> None:
    _settings(monkeypatch, explicit=generate_fernet_key())
    cipher = get_github_cipher()
    assert cipher.decrypt(cipher.encrypt("ghs_token")) == "ghs_token"


def test_invalid_explicit_key_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    _settings(monkeypatch, explicit="too-short-to-be-a-fernet-key")
    with pytest.raises(GithubNotConfiguredError):
        get_github_cipher()


def test_key_is_derived_from_secret_when_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    _settings(monkeypatch, explicit=None)
    cipher = get_github_cipher()
    assert cipher.decrypt(cipher.encrypt("value")) == "value"


# ---------------------------------------------------------------
# Redis outage: fail-safe, never a bypass
# ---------------------------------------------------------------
@pytest.mark.asyncio
async def test_read_cached_token_outage_is_a_miss() -> None:
    assert await read_cached_token(_BrokenRedis(), 1) is None  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_write_cached_token_outage_does_not_raise() -> None:
    await write_cached_token(  # type: ignore[arg-type]
        _BrokenRedis(), 1, "ghs_x", datetime.now(UTC) + timedelta(hours=1)
    )


@pytest.mark.asyncio
async def test_clear_cached_token_outage_does_not_raise() -> None:
    await clear_cached_token(_BrokenRedis(), 1)  # type: ignore[arg-type]


# ---------------------------------------------------------------
# Freshness / TTL edge cases
# ---------------------------------------------------------------
@pytest.mark.asyncio
async def test_write_skips_already_expired_token() -> None:
    redis = _FakeRedis()
    await write_cached_token(  # type: ignore[arg-type]
        redis, 1, "ghs_x", datetime.now(UTC) - timedelta(seconds=1)
    )
    assert redis.store == {}  # an expired credential is never cached


@pytest.mark.asyncio
async def test_read_normalizes_naive_expiry_to_utc() -> None:
    redis = _FakeRedis()
    cipher = get_github_cipher()  # real conftest SECRET_KEY-derived key
    naive = (datetime.now(UTC) + timedelta(hours=1)).replace(tzinfo=None)
    redis.store["github:installation-token:1"] = json.dumps(
        {"token": cipher.encrypt("ghs_x"), "expires_at": naive.isoformat()}
    )
    cached = await read_cached_token(redis, 1)  # type: ignore[arg-type]
    assert cached is not None
    assert cached[0] == "ghs_x"
    assert cached[1].tzinfo is not None
