"""
Redis client — session store and rate-limit counters.

Design:
- Single async Redis connection pool, initialised at startup
- Used for:
    1. Server-side session storage (key: session:{token_hash})
    2. Rate-limit counters (key: rate:{scope}:{identifier})
- Never used for persistent data — all important state lives in PostgreSQL
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import structlog
from redis.asyncio import Redis, from_url

from app.config import get_settings

if TYPE_CHECKING:
    # redis-py's runtime class is not subscriptable, but its stubs are generic.
    type RedisClient = Redis[str]
else:
    RedisClient = Redis

log = structlog.get_logger(__name__)

_redis: RedisClient | None = None


async def init_redis() -> None:
    """Create the Redis connection pool. Called at app startup."""
    global _redis
    settings = get_settings()
    _redis = from_url(
        str(settings.redis_url),
        encoding="utf-8",
        decode_responses=True,
        max_connections=20,
        socket_connect_timeout=3,
        socket_timeout=3,
        health_check_interval=30,
    )
    # Verify connectivity
    await _redis.ping()
    log.info("redis.initialized")


async def close_redis() -> None:
    """Close the Redis connection pool. Called at app shutdown."""
    global _redis
    if _redis is not None:
        await _redis.aclose()  # type: ignore[attr-defined]
        log.info("redis.closed")


def get_redis() -> RedisClient:
    """
    Return the Redis client.
    Raises if called before init_redis() (i.e., before app startup).
    """
    if _redis is None:
        raise RuntimeError("Redis not initialised. Was init_redis() called?")
    return _redis
