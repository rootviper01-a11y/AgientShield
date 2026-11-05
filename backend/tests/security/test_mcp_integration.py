"""End-to-end MCP integration over the transport the server actually speaks.

The pre-existing MCP tests assert the dispatch table with hand-built
dictionaries; they stop at the envelope and never reach authentication, policy
evaluation, approval binding or execution. This harness drives a real
JSON-RPC 2.0 client session against ``POST /gateway/v1/mcp`` and requires the
MCP surface to enforce exactly what the direct gateway endpoint enforces - no
weaker, no broader, and with the same audit trail.

Scope is pinned by ``docs/MCP_INTEGRATION.md``: HTTP POST transport, ``tools/call``
as the only MCP method. Anything outside it must be refused, not silently
accepted.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, update

from app.models.tool import Tool
from app.models.tool_call_event import ToolCallEvent
from tests.mcp_harness import McpClientSession
from tests.recording_adapter import calls, clear_calls, register_recording_adapter

ADAPTER_NAME = register_recording_adapter()

ALLOW_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {"value": {"type": "string"}},
    "additionalProperties": False,
}


async def _login(client: AsyncClient, admin: dict[str, object]) -> dict[str, str]:
    response = await client.post(
        "/auth/login",
        json={"email": admin["email"], "password": admin["password"]},
    )
    assert response.status_code == 200, response.text
    return {"X-CSRF-Token": response.json()["csrf_token"]}


async def _stack(
    client: AsyncClient,
    csrf: dict[str, str],
    factory: Any,
    *,
    effect: str,
    schema: dict[str, Any] | None = None,
) -> dict[str, str]:
    """Create agent + recording-adapter tool + policy with the requested effect."""
    suffix = uuid.uuid4().hex[:8]
    tool_name = f"mcp.tool.{suffix}"

    created_agent = await client.post(
        "/api/v1/agents", json={"name": f"mcp-agent-{suffix}"}, headers=csrf
    )
    assert created_agent.status_code == 201, created_agent.text
    agent_payload = created_agent.json()

    created_tool = await client.post(
        "/api/v1/registry/tools",
        json={"name": tool_name, "schema_json": schema or ALLOW_SCHEMA},
        headers=csrf,
    )
    assert created_tool.status_code == 201, created_tool.text
    tool_id = created_tool.json()["id"]

    async with factory() as session:
        await session.execute(
            update(Tool).where(Tool.id == uuid.UUID(tool_id)).values(adapter=ADAPTER_NAME)
        )
        await session.commit()

    linked = await client.put(
        f"/api/v1/registry/agents/{agent_payload['data']['id']}/tools",
        json={"tool_ids": [tool_id]},
        headers=csrf,
    )
    assert linked.status_code == 200, linked.text

    policy = await client.post(
        "/api/v1/policies",
        json={
            "name": f"mcp-policy-{suffix}",
            "type": "ABAC",
            "effect": effect,
            "priority": 10,
            "tool_id": tool_id,
            "agent_id": agent_payload["data"]["id"],
        },
        headers=csrf,
    )
    assert policy.status_code == 201, policy.text

    return {
        "agent_id": agent_payload["data"]["id"],
        "api_key": agent_payload["api_key"],
        "tool_id": tool_id,
        "tool_name": tool_name,
    }


def _session(client: AsyncClient, stack: dict[str, str], **kw: Any) -> McpClientSession:
    return McpClientSession(
        client, agent_id=stack["agent_id"], api_key=stack["api_key"], extra_headers=kw
    )


async def _event_for(factory: Any, request_id: str) -> ToolCallEvent | None:
    async with factory() as session:
        return await session.scalar(
            select(ToolCallEvent).where(ToolCallEvent.request_id == request_id)
        )


@pytest.mark.asyncio
async def test_out_of_scope_mcp_methods_are_refused(
    client: AsyncClient, registered_test_admin: dict[str, object], test_session_factory: Any
) -> None:
    """`docs/MCP_INTEGRATION.md` lists initialize/tools/list as not supported."""
    csrf = await _login(client, registered_test_admin)
    stack = await _stack(client, csrf, test_session_factory, effect="ALLOW")
    session = _session(client, stack)

    for response, method in (
        (await session.initialize(), "initialize"),
        (await session.tools_list(), "tools/list"),
    ):
        assert response.http_status == 200
        assert response.error_code == -32601, (method, response.raw_text)
    assert calls() == []


@pytest.mark.asyncio
async def test_allowed_call_executes_once_through_the_adapter(
    client: AsyncClient, registered_test_admin: dict[str, object], test_session_factory: Any
) -> None:
    csrf = await _login(client, registered_test_admin)
    stack = await _stack(client, csrf, test_session_factory, effect="ALLOW")
    session = _session(client, stack)
    clear_calls()

    request_id = session.next_request_id()
    response = await session.call_tool(stack["tool_name"], {"value": "hi"}, request_id=request_id)

    assert not response.is_error, response.raw_text
    assert response.result["decision"] == "ALLOW"
    assert response.result["execution"]["status"] == "SUCCEEDED"

    recorded = calls()
    assert len(recorded) == 1
    assert recorded[0]["agent_id"] == stack["agent_id"]
    assert recorded[0]["request_id"] == request_id

    event = await _event_for(test_session_factory, request_id)
    assert event is not None, "the MCP path must leave the same audit row as the gateway"


@pytest.mark.asyncio
async def test_denied_call_never_reaches_the_adapter(
    client: AsyncClient, registered_test_admin: dict[str, object], test_session_factory: Any
) -> None:
    csrf = await _login(client, registered_test_admin)
    stack = await _stack(client, csrf, test_session_factory, effect="DENY")
    session = _session(client, stack)
    clear_calls()

    response = await session.call_tool(stack["tool_name"], {"value": "hi"})

    # A policy deny is a well-formed MCP result carrying decision=DENY, not a
    # JSON-RPC error; only infrastructure failures map onto -32000.
    assert not response.is_error, response.raw_text
    assert response.result["decision"] == "DENY"
    assert response.result["execution"] is None
    assert calls() == []


@pytest.mark.asyncio
async def test_sensitive_data_is_denied_over_mcp(
    client: AsyncClient, registered_test_admin: dict[str, object], test_session_factory: Any
) -> None:
    csrf = await _login(client, registered_test_admin)
    # The tool schema is a free-form object so the payload reaches risk assessment
    # instead of failing schema validation first.
    stack = await _stack(
        client, csrf, test_session_factory, effect="ALLOW", schema={"type": "object"}
    )
    session = _session(client, stack)
    clear_calls()

    response = await session.call_tool(stack["tool_name"], {"note": "SSN 123-45-6789"})

    assert not response.is_error, response.raw_text
    assert response.result["decision"] == "DENY"
    assert response.result["reason"] == "Sensitive data detected in tool arguments."
    assert calls() == []


@pytest.mark.asyncio
async def test_approval_must_be_granted_and_is_single_use(
    client: AsyncClient,
    registered_test_admin: dict[str, object],
    test_session_factory: Any,
) -> None:
    csrf = await _login(client, registered_test_admin)
    stack = await _stack(client, csrf, test_session_factory, effect="REQUIRE_APPROVAL")
    session = _session(client, stack)
    clear_calls()

    request_id = session.next_request_id()
    first = await session.call_tool(stack["tool_name"], {"value": "hi"}, request_id=request_id)
    assert not first.is_error, first.raw_text
    assert first.result["decision"] == "REQUIRE_APPROVAL"
    approval_id = first.result["approval"]["id"]
    assert calls() == [], "an approval-pending call must not execute"

    replay_without_approval = await session.call_tool(
        stack["tool_name"], {"value": "hi"}, request_id=request_id
    )
    assert replay_without_approval.result["decision"] == "REQUIRE_APPROVAL"
    assert calls() == []

    approved = await client.post(
        f"/api/v1/approvals/{approval_id}/approve", json={"note": "ok"}, headers=csrf
    )
    assert approved.status_code == 200, approved.text

    consumed = await session.call_tool(
        stack["tool_name"], {"value": "hi"}, request_id=request_id, approval_id=approval_id
    )
    assert not consumed.is_error, consumed.raw_text
    assert consumed.result["decision"] == "ALLOW"
    assert len(calls()) == 1

    second_use = await session.call_tool(
        stack["tool_name"], {"value": "hi"}, request_id=request_id, approval_id=approval_id
    )
    assert second_use.error_code == -32000, second_use.raw_text
    assert len(calls()) == 1, "a consumed approval must not authorize a second execution"


@pytest.mark.asyncio
async def test_mcp_refers_the_same_agent_key_auth_as_the_gateway(
    client: AsyncClient, registered_test_admin: dict[str, object], test_session_factory: Any
) -> None:
    csrf = await _login(client, registered_test_admin)
    stack = await _stack(client, csrf, test_session_factory, effect="ALLOW")
    clear_calls()

    unauthenticated = McpClientSession(client, agent_id=stack["agent_id"], api_key="")
    response = await unauthenticated.call_tool(stack["tool_name"], {"value": "hi"})
    assert response.error_code == -32000, response.raw_text
    assert calls() == []

    wrong_key = McpClientSession(client, agent_id=stack["agent_id"], api_key="not-the-key")
    assert (await wrong_key.call_tool(stack["tool_name"], {"value": "hi"})).error_code == -32000
    assert calls() == []


@pytest.mark.asyncio
async def test_malformed_envelopes_return_jsonrpc_errors_not_silent_successes(
    client: AsyncClient, registered_test_admin: dict[str, object], test_session_factory: Any
) -> None:
    csrf = await _login(client, registered_test_admin)
    stack = await _stack(client, csrf, test_session_factory, effect="ALLOW")
    session = _session(client, stack)
    clear_calls()

    parse_error = await session.raw(b"{ this is not json")
    assert parse_error.error_code == -32700, parse_error.raw_text

    for payload in (
        {"jsonrpc": "1.0", "id": 1, "method": "tools/call", "params": {"name": "a.b"}},
        {"id": 1, "method": "tools/call", "params": {"name": "a.b"}},
        {"jsonrpc": "2.0", "id": {"nested": True}, "method": "tools/call", "params": {}},
    ):
        response = await session.rpc(payload)
        assert response.error_code == -32600, payload

    bad_name = await session.call_tool("not a valid tool name", {})
    assert bad_name.error_code == -32602, bad_name.raw_text

    # gateway_max_tool_arguments_bytes defaults to 262,144.
    big = await session.call_tool(stack["tool_name"], {"value": "x" * 300_000})
    assert big.error_code == -32602, big.raw_text
    assert calls() == []


@pytest.mark.asyncio
async def test_rpc_id_cannot_be_used_to_shape_the_audit_correlation_key(
    client: AsyncClient, registered_test_admin: dict[str, object], test_session_factory: Any
) -> None:
    """A hostile JSON-RPC id must not become the recorded request id."""
    csrf = await _login(client, registered_test_admin)
    stack = await _stack(client, csrf, test_session_factory, effect="ALLOW")
    clear_calls()

    hostile = "'; DROP TABLE tool_call_events; --"
    session = McpClientSession(client, agent_id=stack["agent_id"], api_key=stack["api_key"])
    response = await session.rpc(
        {
            "jsonrpc": "2.0",
            "id": hostile,
            "method": "tools/call",
            "params": {"name": stack["tool_name"], "arguments": {"value": "hi"}},
        }
    )
    assert not response.is_error, response.raw_text

    recorded = calls()
    assert len(recorded) == 1
    assert recorded[0]["request_id"] != hostile
    event = await _event_for(test_session_factory, recorded[0]["request_id"])
    assert event is not None


@pytest.mark.asyncio
async def test_mcp_and_direct_gateway_reach_the_same_decision(
    client: AsyncClient, registered_test_admin: dict[str, object], test_session_factory: Any
) -> None:
    """The MCP bridge may not be a second, laxer enforcement path."""
    csrf = await _login(client, registered_test_admin)
    stack = await _stack(client, csrf, test_session_factory, effect="REQUIRE_APPROVAL")
    session = _session(client, stack)
    clear_calls()

    arguments = {"value": "same-call"}
    mcp = await session.call_tool(stack["tool_name"], arguments)
    gateway = await client.post(
        "/gateway/v1/tool-call",
        json={"tool_name": stack["tool_name"], "arguments": arguments},
        headers={"X-Agent-ID": stack["agent_id"], "X-Agent-API-Key": stack["api_key"]},
    )

    assert gateway.status_code == 200, gateway.text
    assert mcp.result["decision"] == gateway.json()["decision"]
    assert mcp.result["reason"] == gateway.json()["reason"]
    assert calls() == []
