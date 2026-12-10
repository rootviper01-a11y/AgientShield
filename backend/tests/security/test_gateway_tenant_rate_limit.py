"""STEP 4 TASK 13 — tenant-scoped gateway rate limiting.

The per-agent bucket alone lets a tenant evade its ceiling by minting more agents.
These tests drive the real ``/gateway/v1/tool-call``, ``/gateway/v1/mcp`` and
``/gateway/v1/approval/{id}`` routes and assert both the HTTP outcome and the actual
adapter invocation count, so a throttled request is proven never to execute.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient

from app.config import get_settings
from app.core.redis_client import get_redis
from app.models.policy import PolicyEffect
from tests.mcp_stack import make_organization, security_events, session_for
from tests.recording_adapter import calls, clear_calls
from tests.security.test_gateway_flow import _call, _create_fixture

pytestmark = pytest.mark.asyncio

ARGUMENTS = {"text": "tenant-limit"}


async def _agent_in(factory: Any, organization_id: uuid.UUID | None) -> dict[str, Any]:
    return await _create_fixture(
        factory,
        policy_effects=(PolicyEffect.ALLOW,),
        organization_id=organization_id,
    )


async def test_tenant_ceiling_throttles_across_agents_in_one_organization(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    organization_id = await make_organization(test_session_factory, "tenant-shared")
    first = await _agent_in(test_session_factory, organization_id)
    second = await _agent_in(test_session_factory, organization_id)
    # Each agent is far below its own ceiling; only the shared tenant bucket can trip.
    monkeypatch.setattr(get_settings(), "rate_limit_gateway_per_minute", 100)
    monkeypatch.setattr(get_settings(), "rate_limit_gateway_tenant_per_minute", 3)
    clear_calls()

    statuses = []
    for stack in (first, second, first, second):
        response = await session_for(client, stack).call_tool(stack["tool_name"], ARGUMENTS)
        statuses.append(response.http_status)

    assert statuses == [200, 200, 200, 429], statuses
    assert len(calls()) == 3, calls()


async def test_separate_organizations_do_not_share_the_ceiling(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    left = await _agent_in(
        test_session_factory, await make_organization(test_session_factory, "tenant-left")
    )
    right = await _agent_in(
        test_session_factory, await make_organization(test_session_factory, "tenant-right")
    )
    monkeypatch.setattr(get_settings(), "rate_limit_gateway_per_minute", 100)
    monkeypatch.setattr(get_settings(), "rate_limit_gateway_tenant_per_minute", 2)
    clear_calls()

    statuses = []
    for stack in (left, right, left, right):
        response = await session_for(client, stack).call_tool(stack["tool_name"], ARGUMENTS)
        statuses.append(response.http_status)

    assert statuses == [200, 200, 200, 200], statuses
    assert len(calls()) == 4, calls()


async def test_org_less_agents_are_not_bucketed_together(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A NULL organization must not become one global bucket: that would let any
    org-less agent throttle every other org-less agent."""
    first = await _agent_in(test_session_factory, None)
    second = await _agent_in(test_session_factory, None)
    monkeypatch.setattr(get_settings(), "rate_limit_gateway_per_minute", 100)
    monkeypatch.setattr(get_settings(), "rate_limit_gateway_tenant_per_minute", 1)
    clear_calls()

    statuses = []
    for stack in (first, second, first, second):
        response = await session_for(client, stack).call_tool(stack["tool_name"], ARGUMENTS)
        statuses.append(response.http_status)

    assert statuses == [200, 200, 200, 200], statuses
    assert len(calls()) == 4, calls()


async def test_mcp_and_direct_gateway_share_one_tenant_bucket(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    organization_id = await make_organization(test_session_factory, "tenant-parity")
    stack = await _agent_in(test_session_factory, organization_id)
    monkeypatch.setattr(get_settings(), "rate_limit_gateway_per_minute", 100)
    monkeypatch.setattr(get_settings(), "rate_limit_gateway_tenant_per_minute", 2)
    clear_calls()
    session = session_for(client, stack)

    direct, _request_id = await _call(client, stack, ARGUMENTS)
    assert direct.status_code == 200, direct.text
    via_mcp = await session.call_tool(stack["tool_name"], ARGUMENTS)
    assert via_mcp.http_status == 200, via_mcp.raw_text
    exhausted = await session.call_tool(stack["tool_name"], ARGUMENTS)
    assert exhausted.http_status == 429, exhausted.raw_text
    assert len(calls()) == 2, calls()


async def test_tenant_throttle_is_audited_and_executes_nothing(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    organization_id = await make_organization(test_session_factory, "tenant-audit")
    stack = await _agent_in(test_session_factory, organization_id)
    monkeypatch.setattr(get_settings(), "rate_limit_gateway_per_minute", 100)
    monkeypatch.setattr(get_settings(), "rate_limit_gateway_tenant_per_minute", 1)
    clear_calls()
    request_id = f"mcp-tenant-{uuid.uuid4().hex[:12]}"
    session = session_for(client, stack, **{"X-Request-ID": request_id})

    allowed = await session.call_tool(stack["tool_name"], ARGUMENTS)
    assert allowed.http_status == 200, allowed.raw_text
    throttled = await session.call_tool(stack["tool_name"], ARGUMENTS, request_id=request_id)
    assert throttled.http_status == 429, throttled.raw_text
    assert throttled.payload is not None
    assert throttled.payload["error"]["data"]["error"]["code"] == "RATE_LIMIT_EXCEEDED"
    assert len(calls()) == 1, calls()

    events = await security_events(test_session_factory, request_id)
    assert [event.event_type for event in events] == ["GATEWAY_RATE_LIMITED"], events
    assert events[0].metadata_json["channel"] == "mcp"


async def test_approval_polling_shares_the_tenant_bucket(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    organization_id = await make_organization(test_session_factory, "tenant-poll")
    stack = await _agent_in(test_session_factory, organization_id)
    monkeypatch.setattr(get_settings(), "rate_limit_gateway_per_minute", 100)
    monkeypatch.setattr(get_settings(), "rate_limit_gateway_tenant_per_minute", 1)
    clear_calls()

    allowed = await session_for(client, stack).call_tool(stack["tool_name"], ARGUMENTS)
    assert allowed.http_status == 200, allowed.raw_text

    # The limit is checked before the approval lookup, so an unknown id still throttles.
    polled = await client.get(
        f"/gateway/v1/approval/{uuid.uuid4()}",
        headers={"X-Agent-ID": stack["agent_id"], "X-Agent-API-Key": stack["raw_key"]},
    )
    assert polled.status_code == 429, polled.text
    assert len(calls()) == 1, calls()


async def test_tenant_bucket_uses_a_bounded_one_minute_window(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    organization_id = await make_organization(test_session_factory, "tenant-window")
    stack = await _agent_in(test_session_factory, organization_id)
    monkeypatch.setattr(get_settings(), "rate_limit_gateway_per_minute", 100)
    clear_calls()

    response = await session_for(client, stack).call_tool(stack["tool_name"], ARGUMENTS)
    assert response.http_status == 200, response.raw_text

    ttl = await get_redis().ttl(f"rate:gateway:org:{organization_id}")
    assert 0 < ttl <= 60, ttl
