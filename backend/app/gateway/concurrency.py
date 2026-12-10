"""Atomic concurrent-execution caps for the gateway.

A slot is a Redis counter acquired with a single Lua script, so simultaneous
requests cannot race past the per-agent or per-tenant ceiling. The counter is
released in a ``finally`` block on every outcome (success, failure, timeout,
cancellation) and carries a TTL so a crashed worker cannot occupy a slot
forever. A Redis outage fails closed. Enforcement happens immediately before
the tool adapter runs, inside the single gateway execution path.
"""

from __future__ import annotations

import contextlib
from collections.abc import AsyncIterator, Awaitable
from contextlib import asynccontextmanager
from typing import Any, cast

import structlog
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.core.errors import AgentShieldError, ConcurrencyLimitError
from app.models.agent import Agent
from app.repositories.security_events import append_security_event

logger = structlog.get_logger(__name__)


class ConcurrencyUnavailableError(AgentShieldError):
    code = "DEPENDENCY_UNAVAILABLE"
    status_code = 503
    message = "Authorization dependencies are unavailable; the request was denied."


# Acquire both counters atomically; roll both back if either ceiling is exceeded.
_ACQUIRE = """
local a = redis.call('INCR', KEYS[1])
redis.call('EXPIRE', KEYS[1], ARGV[3])
local t = 0
if KEYS[2] ~= '' then
  t = redis.call('INCR', KEYS[2])
  redis.call('EXPIRE', KEYS[2], ARGV[3])
end
if a > tonumber(ARGV[1]) or (KEYS[2] ~= '' and t > tonumber(ARGV[2])) then
  redis.call('DECR', KEYS[1])
  if KEYS[2] ~= '' then redis.call('DECR', KEYS[2]) end
  return 0
end
return 1
"""

# Release both counters, clamping at zero so a double release cannot go negative.
_RELEASE = """
local a = redis.call('DECR', KEYS[1])
if a < 0 then redis.call('SET', KEYS[1], '0') end
if KEYS[2] ~= '' then
  local t = redis.call('DECR', KEYS[2])
  if t < 0 then redis.call('SET', KEYS[2], '0') end
end
return 1
"""


def _keys(agent: Agent) -> tuple[str, str]:
    agent_key = f"gateway:concurrent:agent:{agent.id}"
    tenant_key = f"gateway:concurrent:org:{agent.organization_id}" if agent.organization_id else ""
    return agent_key, tenant_key


async def _audit_unavailable(
    session: AsyncSession, agent: Agent, request_id: str | None, source_ip: str | None
) -> None:
    agent_id = agent.id
    try:
        await session.rollback()
        await append_security_event(
            session,
            event_type="GATEWAY_DEPENDENCY_UNAVAILABLE",
            severity="HIGH",
            metadata_json={"stage": "concurrency"},
            agent_id=agent_id,
            request_id=request_id,
            source_ip=source_ip,
        )
        await session.commit()
    except Exception:
        logger.exception("gateway.concurrency_audit_failed")
        with contextlib.suppress(Exception):
            await session.rollback()


@asynccontextmanager
async def execution_slot(
    redis: Redis,
    *,
    agent: Agent,
    session: AsyncSession,
    request_id: str | None,
    source_ip: str | None,
) -> AsyncIterator[None]:
    """Hold one execution slot for the wrapped block; deny when the cap is full."""
    settings = get_settings()
    agent_key, tenant_key = _keys(agent)
    # Outlive the longest possible execution so a leaked slot is reclaimed even
    # if the worker dies before the finally block runs.
    ttl = settings.gateway_execution_timeout_seconds + 60
    try:
        acquired = await cast(
            Awaitable[Any],
            redis.eval(
                _ACQUIRE,
                2,
                agent_key,
                tenant_key,
                str(settings.gateway_max_concurrent_executions_per_agent),
                str(settings.gateway_max_concurrent_executions_per_tenant),
                str(ttl),
            ),
        )
    except RedisError:
        logger.exception("gateway.concurrency_store_unavailable")
        await _audit_unavailable(session, agent, request_id, source_ip)
        raise ConcurrencyUnavailableError() from None

    if not int(acquired):
        await append_security_event(
            session,
            event_type="GATEWAY_CONCURRENCY_LIMITED",
            severity="HIGH",
            metadata_json={
                "agent_cap": settings.gateway_max_concurrent_executions_per_agent,
                "tenant_cap": settings.gateway_max_concurrent_executions_per_tenant,
            },
            agent_id=agent.id,
            request_id=request_id,
            source_ip=source_ip,
        )
        await session.commit()
        raise ConcurrencyLimitError()

    try:
        yield
    finally:
        with contextlib.suppress(RedisError):
            await cast(Awaitable[Any], redis.eval(_RELEASE, 2, agent_key, tenant_key))
