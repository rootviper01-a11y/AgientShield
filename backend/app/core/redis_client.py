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

import structlog
from redis.asyncio import Redis, from_url

from app.config import get_settings

log = structlog.get_logger(__name__)

# Stable name for the connection type used across dependency annotations. redis-py
# 5.2 `Redis` is not generic, so it is safe to reference directly at runtime.
RedisClient = Redis

_redis: RedisClient | None = None


async def init_redis() -> None:
    """Create the Redis connection pool. Called at app startup."""
    global _redis
    settings = get_settings()
    client: RedisClient = from_url(  # type: ignore[no-untyped-call]
        str(settings.redis_url),
        encoding="utf-8",
        decode_responses=True,
        max_connections=20,
        socket_connect_timeout=3,
        socket_timeout=3,
        health_check_interval=30,
    )
    # Verify connectivity before publishing the shared client.
    await client.ping()
    _redis = client
    log.info("redis.initialized")


async def close_redis() -> None:
    """Close the Redis connection pool. Called at app shutdown."""
    global _redis
    if _redis is not None:
        await _redis.aclose()
        log.info("redis.closed")


def get_redis() -> RedisClient:
    """
    Return the Redis client.
    Raises if called before init_redis() (i.e., before app startup).
    """
    if _redis is None:
        raise RuntimeError("Redis not initialised. Was init_redis() called?")
    return _redis
