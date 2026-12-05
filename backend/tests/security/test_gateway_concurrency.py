"""TASK 8 — concurrent-execution cap enforcement for the runtime gateway.

The cap must be enforced *before* the tool adapter runs, atomically across
simultaneous requests, per agent and per tenant. A slot must be released on
every outcome (success, failure, timeout) and carry a TTL so a crashed worker
cannot occupy it forever. A Redis outage during acquisition fails closed.

These tests use controlled in-process adapters with no operating-system,
network, or filesystem access. A blocking adapter holds slots open so race
conditions can be observed deterministically.
"""

from __future__ import annotations

import asyncio
import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from httpx import AsyncClient
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import select

from app.core import redis_client
from app.gateway.execution import AdapterContext, register_adapter
from app.models.organization import Organization
from app.models.policy import PolicyEffect
from app.models.security_event import SecurityEvent
from tests.recording_adapter import calls, clear_calls
from tests.security.test_gateway_adapter_enforcement import _dependency_events
from tests.security.test_gateway_flow import _call, _create_fixture, _mcp_call


def _caps(
    monkeypatch: pytest.MonkeyPatch, *, agent: int = 5, tenant: int = 20, timeout: int = 30
) -> SimpleNamespace:
    """Override the concurrency ceilings the gateway reads at acquisition time."""
    namespace = SimpleNamespace(
        gateway_max_concurrent_executions_per_agent=agent,
        gateway_max_concurrent_executions_per_tenant=tenant,
        gateway_execution_timeout_seconds=timeout,
    )
    monkeypatch.setattr("app.gateway.concurrency.get_settings", lambda: namespace)
    return namespace


def _agent_key(fixture: dict[str, Any]) -> str:
    return f"gateway:concurrent:agent:{fixture['agent_id']}"


async def _counter(redis: Any, key: str) -> int:
    value = await redis.get(key)
    return int(value) if value is not None else 0


async def _events(factory: Any, request_id: str, event_type: str) -> list[SecurityEvent]:
    async with factory() as session:
        result = await session.scalars(
            select(SecurityEvent).where(
                SecurityEvent.request_id == request_id,
                SecurityEvent.event_type == event_type,
            )
        )
        return list(result)


def _blocking_adapter(
    expected: int,
) -> tuple[str, dict[str, Any], asyncio.Event, asyncio.Event]:
    """Register an adapter that holds its slot until ``release`` is set.

    ``ready`` fires once ``expected`` invocations have entered the adapter, so a
    test can saturate the cap before issuing the request that must be denied.
    """
    name = f"test.conc.block.{uuid.uuid4().hex[:8]}"
    state: dict[str, Any] = {"invoked": []}
    release = asyncio.Event()
    ready = asyncio.Event()

    async def adapter(arguments: dict[str, Any], context: AdapterContext) -> dict[str, Any]:
        state["invoked"].append(context.request_id)
        if len(state["invoked"]) >= expected:
            ready.set()
        await release.wait()
        return {"held": True}

    register_adapter(name, adapter)
    return name, state, release, ready


# --------------------------------------------------------------------------
# The cap is enforced before the adapter executes
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_full_agent_cap_denies_before_adapter_executes(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    _caps(monkeypatch, agent=2)
    redis = redis_client.get_redis()
    clear_calls()

    # Saturate the counter so the next acquisition would exceed the ceiling.
    await redis.set(_agent_key(fixture), "2")
    response, request_id = await _call(client, fixture)
    assert response.status_code == 429, response.text
    assert response.json()["error"]["code"] == "CONCURRENCY_LIMIT_EXCEEDED"
    assert calls() == []

    limited = await _events(test_session_factory, request_id, "GATEWAY_CONCURRENCY_LIMITED")
    assert limited, "a concurrency denial must leave an audit trail"


@pytest.mark.asyncio
async def test_concurrent_requests_admit_at_most_agent_cap(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    name, state, release, ready = _blocking_adapter(expected=2)
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,), adapter=name
    )
    _caps(monkeypatch, agent=2, tenant=20)
    redis = redis_client.get_redis()

    first = asyncio.create_task(_call(client, fixture))
    second = asyncio.create_task(_call(client, fixture))
    try:
        await asyncio.wait_for(ready.wait(), timeout=10)
        # Both slots are held inside the adapter; a third request must be denied.
        denied, denied_id = await _call(client, fixture)
        assert denied.status_code == 429, denied.text
        assert denied.json()["error"]["code"] == "CONCURRENCY_LIMIT_EXCEEDED"
        assert len(state["invoked"]) == 2, state["invoked"]
        assert await _events(test_session_factory, denied_id, "GATEWAY_CONCURRENCY_LIMITED")
    finally:
        release.set()
        results = await asyncio.gather(first, second)

    for response, _ in results:
        assert response.status_code == 200, response.text
        assert response.json()["execution"]["status"] == "SUCCEEDED"
    assert len(state["invoked"]) == 2
    assert await _counter(redis, _agent_key(fixture)) == 0

    # A freed slot is immediately reusable.
    again, _ = await _call(client, fixture)
    assert again.status_code == 200, again.text
    assert again.json()["execution"]["status"] == "SUCCEEDED"


@pytest.mark.asyncio
async def test_tenant_cap_is_shared_across_agents(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with test_session_factory() as session:
        organization = Organization(name=f"TEST conc tenant {uuid.uuid4().hex[:8]}")
        session.add(organization)
        await session.commit()
        org_id = organization.id

    name, state, release, ready = _blocking_adapter(expected=2)
    fixture_a = await _create_fixture(
        test_session_factory,
        policy_effects=(PolicyEffect.ALLOW,),
        adapter=name,
        organization_id=org_id,
    )
    fixture_b = await _create_fixture(
        test_session_factory,
        policy_effects=(PolicyEffect.ALLOW,),
        adapter=name,
        organization_id=org_id,
    )
    # Per-agent ceiling is generous; the tenant ceiling is the binding one.
    _caps(monkeypatch, agent=5, tenant=2)
    redis = redis_client.get_redis()

    task_a = asyncio.create_task(_call(client, fixture_a))
    task_b = asyncio.create_task(_call(client, fixture_b))
    try:
        await asyncio.wait_for(ready.wait(), timeout=10)
        denied, _ = await _call(client, fixture_a)
        assert denied.status_code == 429, denied.text
        assert denied.json()["error"]["code"] == "CONCURRENCY_LIMIT_EXCEEDED"
        assert len(state["invoked"]) == 2, state["invoked"]
        assert await _counter(redis, f"gateway:concurrent:org:{org_id}") == 2
    finally:
        release.set()
        results = await asyncio.gather(task_a, task_b)

    for response, _ in results:
        assert response.status_code == 200, response.text
    assert await _counter(redis, f"gateway:concurrent:org:{org_id}") == 0


# --------------------------------------------------------------------------
# Slots are released on every outcome and never permanently occupied
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_slot_released_after_success(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    _caps(monkeypatch, agent=1)
    redis = redis_client.get_redis()
    clear_calls()

    for _ in range(3):
        response, _ = await _call(client, fixture)
        assert response.status_code == 200, response.text
        assert response.json()["execution"]["status"] == "SUCCEEDED"
        assert await _counter(redis, _agent_key(fixture)) == 0
    assert len(calls()) == 3


@pytest.mark.asyncio
async def test_slot_released_after_adapter_failure(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = f"test.conc.fail.{uuid.uuid4().hex[:8]}"

    async def failing(arguments: dict[str, Any], context: AdapterContext) -> dict[str, Any]:
        raise RuntimeError("simulated adapter fault")

    register_adapter(name, failing)
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,), adapter=name
    )
    _caps(monkeypatch, agent=1)
    redis = redis_client.get_redis()

    response, _ = await _call(client, fixture)
    assert response.status_code == 200, response.text
    assert response.json()["execution"]["status"] == "FAILED"
    assert response.json()["execution"]["error_code"] == "ADAPTER_ERROR"
    assert await _counter(redis, _agent_key(fixture)) == 0


@pytest.mark.asyncio
async def test_slot_released_after_timeout(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = f"test.conc.slow.{uuid.uuid4().hex[:8]}"

    async def slow(arguments: dict[str, Any], context: AdapterContext) -> dict[str, Any]:
        await asyncio.sleep(30)
        return {"never": True}

    register_adapter(name, slow)
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,), adapter=name
    )
    _caps(monkeypatch, agent=1, timeout=1)
    monkeypatch.setattr(
        "app.gateway.execution.get_settings",
        lambda: SimpleNamespace(gateway_execution_timeout_seconds=1),
    )
    redis = redis_client.get_redis()

    response, _ = await _call(client, fixture)
    assert response.status_code == 200, response.text
    assert response.json()["execution"]["status"] == "FAILED"
    assert response.json()["execution"]["error_code"] == "ADAPTER_TIMEOUT"
    assert await _counter(redis, _agent_key(fixture)) == 0


@pytest.mark.asyncio
async def test_held_slot_carries_a_ttl(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    name, state, release, ready = _blocking_adapter(expected=1)
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,), adapter=name
    )
    _caps(monkeypatch, agent=1, timeout=30)
    redis = redis_client.get_redis()

    task = asyncio.create_task(_call(client, fixture))
    try:
        await asyncio.wait_for(ready.wait(), timeout=10)
        ttl = await redis.ttl(_agent_key(fixture))
        # A leaked slot must expire on its own; TTL outlives the execution timeout.
        assert 0 < ttl <= 30 + 60, ttl
    finally:
        release.set()
        response, _ = await task
    assert response.status_code == 200, response.text
    assert await _counter(redis, _agent_key(fixture)) == 0


# --------------------------------------------------------------------------
# A Redis outage during acquisition fails closed
# --------------------------------------------------------------------------


class _EvalOutageRedis:
    """Rate-limit counters still work, but slot acquisition cannot reach Redis."""

    def __init__(self, real: Any) -> None:
        self._real = real

    async def incr(self, *args: Any, **kwargs: Any) -> int:
        return int(await self._real.incr(*args, **kwargs))

    async def expire(self, *args: Any, **kwargs: Any) -> None:
        await self._real.expire(*args, **kwargs)

    async def eval(self, *args: Any, **kwargs: Any) -> int:
        raise RedisConnectionError("redis eval unavailable")


@pytest.mark.asyncio
async def test_redis_outage_during_acquire_fails_closed(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    real = redis_client.get_redis()
    monkeypatch.setattr(redis_client, "_redis", _EvalOutageRedis(real))

    response, request_id = await _call(client, fixture)
    assert response.status_code == 503, response.text
    assert response.json()["error"]["code"] == "DEPENDENCY_UNAVAILABLE"
    assert calls() == []

    events = await _dependency_events(test_session_factory, request_id)
    assert events, "a concurrency outage must leave an audit trail"
    assert events[0].metadata_json["stage"] == "concurrency"


# --------------------------------------------------------------------------
# MCP parity: the bridge must not bypass the cap
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_mcp_respects_concurrency_cap(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    _caps(monkeypatch, agent=1)
    redis = redis_client.get_redis()
    clear_calls()

    await redis.set(_agent_key(fixture), "1")
    response, _ = await _mcp_call(client, fixture)
    assert response.status_code == 429, response.text
    body = response.json()
    assert body["error"]["code"] == -32000
    assert body["error"]["data"]["error"]["code"] == "CONCURRENCY_LIMIT_EXCEEDED"
    assert calls() == []
