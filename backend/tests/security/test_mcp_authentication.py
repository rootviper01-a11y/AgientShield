"""STEP 4 TASK 15 — MCP authentication and identity-binding group.

Every test drives ``POST /gateway/v1/mcp`` and asserts both the JSON-RPC outcome and
whether the adapter ran. Agent API keys have no expiry column, so credential
rotation and agent revocation are tested as the supported equivalents of an expired
credential; the consolidated report records "expired token" as NOT APPLICABLE rather
than claiming a pass.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, update

from app.core.security import generate_api_key
from app.models.agent import Agent
from app.models.policy import PolicyEffect
from app.models.tool_call_event import ToolCallEvent
from tests.mcp_harness import McpClientSession
from tests.mcp_stack import make_organization, security_events, session_for
from tests.recording_adapter import calls, clear_calls
from tests.security.test_gateway_adapter_enforcement import _add_policy
from tests.security.test_gateway_flow import _create_fixture

pytestmark = pytest.mark.asyncio


def _session_as(
    client: AsyncClient, stack: dict[str, Any], *, agent_id: str, api_key: str, **headers: str
) -> McpClientSession:
    return McpClientSession(
        client,
        agent_id=agent_id,
        api_key=api_key,
        extra_headers={"X-Forwarded-For": stack["source_ip"], **headers},
    )


async def _auth_failures(factory: Any, request_id: str) -> list[Any]:
    return [
        event
        for event in await security_events(factory, request_id)
        if event.event_type == "GATEWAY_AUTH_FAILED"
    ]


# --------------------------------------------------------------------------
# Missing, invalid and rotated credentials
# --------------------------------------------------------------------------


@pytest.mark.parametrize("omit", ["both", "agent_id", "api_key"])
async def test_missing_credentials_are_rejected_and_audited(
    client: AsyncClient, test_session_factory: Any, omit: str
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    request_id = f"mcp-auth-{uuid.uuid4().hex[:12]}"
    headers = {"X-Agent-ID": stack["agent_id"], "X-Agent-API-Key": stack["raw_key"]}
    if omit in {"both", "agent_id"}:
        del headers["X-Agent-ID"]
    if omit in {"both", "api_key"}:
        del headers["X-Agent-API-Key"]

    response = await client.post(
        "/gateway/v1/mcp",
        json={
            "jsonrpc": "2.0",
            "id": request_id,
            "method": "tools/call",
            "params": {
                "name": stack["tool_name"],
                "arguments": {"text": "hi"},
                "request_id": request_id,
            },
        },
        headers={"X-Request-ID": request_id, **headers},
    )
    assert response.status_code == 401, response.text
    assert response.json()["error"]["code"] == -32000
    assert calls() == []

    failures = await _auth_failures(test_session_factory, request_id)
    assert failures, "an MCP authentication failure must be audited"
    assert failures[0].metadata_json["channel"] == "mcp"


@pytest.mark.parametrize("bad_key", ["ask_" + "0" * 40, "not-the-key", "", "ask_short"])
async def test_invalid_api_key_is_rejected(
    client: AsyncClient, test_session_factory: Any, bad_key: str
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    session = _session_as(client, stack, agent_id=stack["agent_id"], api_key=bad_key)

    response = await session.call_tool(stack["tool_name"], {"text": "hi"})
    assert response.http_status == 401, response.raw_text
    assert response.error_code == -32000
    assert calls() == []


async def test_unknown_agent_is_rejected_and_not_attributed(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    request_id = f"mcp-unknown-{uuid.uuid4().hex[:12]}"
    # Authentication fails before the gateway body is read, so the audit trail is
    # correlated by the transport request id rather than params.request_id.
    session = _session_as(
        client,
        stack,
        agent_id=str(uuid.uuid4()),
        api_key=stack["raw_key"],
        **{"X-Request-ID": request_id},
    )

    response = await session.call_tool(stack["tool_name"], {"text": "hi"}, request_id=request_id)
    assert response.http_status == 401, response.raw_text
    assert calls() == []

    failures = await _auth_failures(test_session_factory, request_id)
    assert failures
    # An unverified caller-supplied agent id must not be dereferenced in the audit trail.
    assert failures[0].agent_id is None


async def test_rotated_api_key_stops_authorizing_the_old_credential(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """Agent keys carry no expiry; rotation is the supported credential invalidation."""
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    session = session_for(client, stack)

    first = await session.call_tool(stack["tool_name"], {"text": "hi"})
    assert not first.is_error, first.raw_text
    assert len(calls()) == 1

    _, new_hash = generate_api_key()
    async with test_session_factory() as db:
        await db.execute(
            update(Agent)
            .where(Agent.id == uuid.UUID(stack["agent_id"]))
            .values(api_key_hash=new_hash)
        )
        await db.commit()

    second = await session.call_tool(stack["tool_name"], {"text": "hi"})
    assert second.http_status == 401, second.raw_text
    assert len(calls()) == 1, "a rotated credential must not authorize another execution"


@pytest.mark.parametrize(
    ("kwargs", "expected_code"),
    [
        ({"agent_active": False}, "AGENT_INACTIVE"),
        ({"agent_suspended": True}, "AGENT_SUSPENDED"),
    ],
)
async def test_revoked_agent_cannot_execute(
    client: AsyncClient, test_session_factory: Any, kwargs: dict[str, Any], expected_code: str
) -> None:
    stack = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,), **kwargs
    )
    clear_calls()

    response = await session_for(client, stack).call_tool(stack["tool_name"], {"text": "hi"})
    assert response.is_error, response.raw_text
    assert response.payload is not None
    assert response.payload["error"]["data"]["error"]["code"] == expected_code
    assert calls() == []


async def test_valid_credentials_execute_once_as_the_authenticated_agent(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    response = await session_for(client, stack).call_tool(stack["tool_name"], {"text": "hi"})
    assert not response.is_error, response.raw_text
    assert len(calls()) == 1
    assert calls()[0]["agent_id"] == stack["agent_id"]
    assert calls()[0]["tool_id"] == stack["tool_id"]


# --------------------------------------------------------------------------
# Forged identity and tenant binding
# --------------------------------------------------------------------------


async def test_forged_identity_headers_cannot_switch_agent(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    other = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    session = _session_as(
        client,
        stack,
        agent_id=other["agent_id"],
        api_key=stack["raw_key"],
        **{
            "X-User-ID": other["owner_id"],
            "X-Organization-ID": str(uuid.uuid4()),
            "X-Tenant-ID": str(uuid.uuid4()),
            "X-Role": "super_admin",
        },
    )

    response = await session.call_tool(stack["tool_name"], {"text": "hi"})
    assert response.http_status == 401, response.raw_text
    assert calls() == []


async def test_forged_identity_params_cannot_switch_agent_or_tenant(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    other = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    session = session_for(client, stack)

    response = await session.rpc(
        {
            "jsonrpc": "2.0",
            "id": f"mcp-forge-{uuid.uuid4().hex[:10]}",
            "method": "tools/call",
            "params": {
                "name": stack["tool_name"],
                "arguments": {"text": "hi"},
                "agent_id": other["agent_id"],
                "user_id": other["owner_id"],
                "organization_id": str(uuid.uuid4()),
                "tenant_id": str(uuid.uuid4()),
                "role": "super_admin",
                "role_ids": [1],
            },
        }
    )
    assert not response.is_error, response.raw_text
    assert len(calls()) == 1
    assert calls()[0]["agent_id"] == stack["agent_id"]
    assert calls()[0]["tool_id"] == stack["tool_id"]


async def test_forged_context_cannot_override_server_identity_facts(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """The DENY matches a server-owned fact; a caller-supplied shadow must not flip it."""
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    await _add_policy(
        test_session_factory,
        stack,
        effect=PolicyEffect.DENY,
        priority=1,
        conditions={"agent.is_suspended": False},
    )
    clear_calls()

    response = await session_for(client, stack).call_tool(
        stack["tool_name"],
        {"text": "hi"},
        context={
            "agent": {"is_suspended": True, "id": str(uuid.uuid4())},
            "request": {"source_ip": "10.0.0.1"},
            "tool": {"id": str(uuid.uuid4())},
        },
    )
    assert response.result["decision"] == "DENY", response.raw_text
    assert calls() == []


async def test_cross_tenant_tool_execution_is_denied(
    client: AsyncClient, test_session_factory: Any
) -> None:
    org_a = await make_organization(test_session_factory, "a")
    org_b = await make_organization(test_session_factory, "b")
    stack_a = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,), organization_id=org_a
    )
    stack_b = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,), organization_id=org_b
    )
    clear_calls()

    response = await session_for(client, stack_a).call_tool(stack_b["tool_name"], {"text": "hi"})
    assert response.is_error, response.raw_text
    assert response.payload is not None
    assert response.payload["error"]["data"]["error"]["code"] == "POLICY_DENIED"
    assert calls() == []


async def test_org_less_agent_cannot_use_an_org_scoped_tool(
    client: AsyncClient, test_session_factory: Any
) -> None:
    org = await make_organization(test_session_factory, "scoped")
    scoped = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,), organization_id=org
    )
    outsider = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    response = await session_for(client, outsider).call_tool(scoped["tool_name"], {"text": "hi"})
    assert response.is_error, response.raw_text
    assert calls() == []


async def test_agent_without_a_tool_permission_is_denied(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,), tool_allowed=False
    )
    clear_calls()

    response = await session_for(client, stack).call_tool(stack["tool_name"], {"text": "hi"})
    assert response.is_error, response.raw_text
    assert calls() == []


async def test_mcp_and_direct_gateway_reject_the_same_bad_credential(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    bad_key = "ask_" + "1" * 40

    direct = await client.post(
        "/gateway/v1/tool-call",
        json={"tool_name": stack["tool_name"], "arguments": {"text": "hi"}},
        headers={"X-Agent-ID": stack["agent_id"], "X-Agent-API-Key": bad_key},
    )
    session = _session_as(client, stack, agent_id=stack["agent_id"], api_key=bad_key)
    mcp = await session.call_tool(stack["tool_name"], {"text": "hi"})

    assert direct.status_code == 401, direct.text
    assert mcp.http_status == direct.status_code
    assert calls() == []


async def test_authenticated_mcp_call_records_the_real_caller_ip(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.DENY,))
    clear_calls()
    request_id = f"mcp-ip-{uuid.uuid4().hex[:12]}"

    response = await session_for(client, stack).call_tool(
        stack["tool_name"], {"text": "hi"}, request_id=request_id
    )
    assert response.result["decision"] == "DENY", response.raw_text

    async with test_session_factory() as db:
        event = await db.scalar(select(ToolCallEvent).where(ToolCallEvent.request_id == request_id))
    assert event is not None
    # No trusted proxy is configured, so the forwarded header must be ignored.
    assert event.caller_ip == "127.0.0.1"
    assert calls() == []
