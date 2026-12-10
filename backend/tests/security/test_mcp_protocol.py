"""STEP 4 TASK 15 — MCP protocol group.

Drives the real ``POST /gateway/v1/mcp`` route with a real JSON-RPC client session
and pins the envelope contract: version, method, id, params, tool name, argument
and context types, approval identifier type, unexpected fields, and body size.

Scenarios already pinned elsewhere are not repeated here; the consolidated report
maps every required protocol scenario to the test that proves it.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from typing import Any

import pytest
from httpx import AsyncClient

from app.models.policy import PolicyEffect
from tests.mcp_harness import McpClientSession
from tests.mcp_stack import session_for
from tests.recording_adapter import calls, clear_calls
from tests.security.test_gateway_flow import _create_fixture, _event

pytestmark = pytest.mark.asyncio


def _envelope(params: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "jsonrpc": "2.0",
        "id": f"proto-{uuid.uuid4().hex[:10]}",
        "method": "tools/call",
        "params": params,
    }
    payload.update(overrides)
    return payload


# --------------------------------------------------------------------------
# Valid request and response framing
# --------------------------------------------------------------------------


async def test_valid_jsonrpc_request_returns_a_result_and_executes_once(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    session = session_for(client, stack)

    response = await session.call_tool(stack["tool_name"], {"text": "hello"})
    assert response.http_status == 200, response.raw_text
    assert not response.is_error, response.raw_text
    assert response.payload is not None
    assert response.payload["jsonrpc"] == "2.0"
    assert response.payload["id"] == session.sent[-1]["id"]
    assert response.result["decision"] == "ALLOW"
    assert response.result["execution"]["status"] == "SUCCEEDED"
    assert len(calls()) == 1


async def test_notification_without_an_id_still_gets_a_server_correlation_id(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    session = session_for(client, stack)

    response = await session.rpc(
        {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": stack["tool_name"], "arguments": {"text": "hello"}},
        }
    )
    assert response.http_status == 200, response.raw_text
    assert response.payload is not None
    assert response.payload["id"] is None
    assert len(calls()) == 1
    recorded = calls()[0]["request_id"]
    assert recorded and recorded != "None"
    assert await _event(test_session_factory, recorded) is not None


# --------------------------------------------------------------------------
# Envelope field validation
# --------------------------------------------------------------------------


@pytest.mark.parametrize("version", ["1.0", "2.0 ", 2.0, None, "", ["2.0"]])
async def test_jsonrpc_version_must_be_exactly_the_string_2_0(
    client: AsyncClient, test_session_factory: Any, version: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    session = session_for(client, stack)
    payload = _envelope({"name": stack["tool_name"], "arguments": {"text": "hi"}})
    payload["jsonrpc"] = version

    response = await session.rpc(payload)
    assert response.error_code == -32600, response.raw_text
    assert calls() == []


async def test_missing_jsonrpc_version_is_refused(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    payload = _envelope({"name": stack["tool_name"], "arguments": {"text": "hi"}})
    del payload["jsonrpc"]

    response = await session_for(client, stack).rpc(payload)
    assert response.error_code == -32600, response.raw_text
    assert calls() == []


@pytest.mark.parametrize(
    "method",
    [
        None,
        "",
        "tools/list",
        "initialize",
        "notifications/initialized",
        "resources/read",
        "tools/call ",
    ],
)
async def test_only_tools_call_is_a_supported_method(
    client: AsyncClient, test_session_factory: Any, method: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    payload = _envelope({"name": stack["tool_name"], "arguments": {"text": "hi"}})
    if method is None:
        del payload["method"]
    else:
        payload["method"] = method

    response = await session_for(client, stack).rpc(payload)
    assert response.error_code == -32601, (method, response.raw_text)
    assert calls() == []


@pytest.mark.parametrize("rpc_id", [{"nested": True}, [1], 1.5, True])
async def test_non_string_non_integer_rpc_id_is_refused(
    client: AsyncClient, test_session_factory: Any, rpc_id: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    payload = _envelope({"name": stack["tool_name"], "arguments": {"text": "hi"}}, id=rpc_id)

    response = await session_for(client, stack).rpc(payload)
    assert response.error_code == -32600, response.raw_text
    assert calls() == []


@pytest.mark.parametrize("rpc_id", [7, "abc-123", None])
async def test_string_integer_and_null_rpc_ids_are_accepted(
    client: AsyncClient, test_session_factory: Any, rpc_id: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    payload = _envelope({"name": stack["tool_name"], "arguments": {"text": "hi"}}, id=rpc_id)

    response = await session_for(client, stack).rpc(payload)
    assert not response.is_error, response.raw_text
    assert len(calls()) == 1


@pytest.mark.parametrize("params", [[], "name", 7, True])
async def test_non_object_params_are_rejected_not_coerced(
    client: AsyncClient, test_session_factory: Any, params: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    payload = _envelope({"name": stack["tool_name"]})
    payload["params"] = params

    response = await session_for(client, stack).rpc(payload)
    assert response.error_code == -32602, (params, response.raw_text)
    assert calls() == []


async def test_absent_params_still_requires_a_tool_name(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    payload = _envelope({})
    del payload["params"]

    response = await session_for(client, stack).rpc(payload)
    assert response.error_code == -32602, response.raw_text
    assert calls() == []


@pytest.mark.parametrize(
    "tool_name",
    [
        "../etc/passwd",
        "..\\..\\windows\\system32",
        "/app/gateway/execution.py",
        "__import__",
        "shell; rm -rf /",
        "tool name",
        "",
        "1-leading-digit",
        "a" * 201,
        None,
        7,
        ["tool"],
    ],
)
async def test_tool_name_cannot_be_a_path_callable_or_injection(
    client: AsyncClient, test_session_factory: Any, tool_name: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    payload = _envelope({"name": tool_name, "arguments": {"text": "hi"}})

    response = await session_for(client, stack).rpc(payload)
    assert response.error_code == -32602, (tool_name, response.raw_text)
    assert calls() == []


@pytest.mark.parametrize("approval_id", ["not-a-uuid", "", 7, True, {"id": "x"}, ["x"], "12345"])
async def test_malformed_approval_id_is_an_invalid_params_error(
    client: AsyncClient, test_session_factory: Any, approval_id: Any
) -> None:
    """A bad identifier is a client error (-32602), not a server error (-32000)."""
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    payload = _envelope(
        {
            "name": stack["tool_name"],
            "arguments": {"text": "hi"},
            "approval_id": approval_id,
        }
    )

    response = await session_for(client, stack).rpc(payload)
    assert response.error_code == -32602, (approval_id, response.raw_text)
    assert calls() == []


async def test_unknown_approval_id_is_rejected_without_executing(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    session = session_for(client, stack)

    response = await session.call_tool(
        stack["tool_name"], {"text": "hi"}, approval_id=str(uuid.uuid4())
    )
    assert response.is_error, response.raw_text
    assert calls() == []


async def test_unexpected_fields_are_ignored_and_never_forwarded(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """Extra envelope/params keys must not reach the gateway body or change identity."""
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    payload = _envelope(
        {
            "name": stack["tool_name"],
            "arguments": {"text": "hi"},
            "agent_id": str(uuid.uuid4()),
            "user_id": str(uuid.uuid4()),
            "organization_id": str(uuid.uuid4()),
            "role": "super_admin",
            "decision": "ALLOW",
            "_meta": {"progressToken": 1},
        },
        method_extra="ignored",
    )
    payload["extra_top_level"] = {"decision": "ALLOW"}

    response = await session_for(client, stack).rpc(payload)
    assert not response.is_error, response.raw_text
    assert len(calls()) == 1
    assert calls()[0]["agent_id"] == stack["agent_id"]
    assert calls()[0]["arguments"] == {"text": "hi"}


# --------------------------------------------------------------------------
# Malformed JSON and request size
# --------------------------------------------------------------------------


async def test_malformed_json_is_a_parse_error(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    response = await session_for(client, stack).raw(b'{"jsonrpc": "2.0", "method": ')
    assert response.error_code == -32700, response.raw_text
    assert calls() == []


@pytest.mark.parametrize("body", [b"[]", b'"a string"', b"7", b"null", b"true"])
async def test_non_object_json_payload_is_an_invalid_request(
    client: AsyncClient, test_session_factory: Any, body: bytes
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    response = await session_for(client, stack).raw(body)
    assert response.error_code == -32600, (body, response.raw_text)
    assert calls() == []


async def test_declared_oversized_body_is_rejected_before_parsing(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    session = McpClientSession(client, agent_id=stack["agent_id"], api_key=stack["raw_key"])

    response = await session.raw(b'{"padding":"' + b"x" * 1_200_000 + b'"}')
    assert response.http_status == 413, response.raw_text[:200]
    assert response.payload is not None
    assert response.payload["error"]["code"] == "PAYLOAD_TOO_LARGE"
    assert calls() == []


async def test_streamed_oversized_body_without_content_length_is_rejected(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """The body-limit middleware must cap a chunked body, not just a declared one."""
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    async def chunks() -> AsyncIterator[bytes]:
        for _ in range(3):
            yield b"x" * 600_000

    response = await client.post(
        "/gateway/v1/mcp",
        content=chunks(),
        headers={
            "Content-Type": "application/json",
            "X-Agent-ID": stack["agent_id"],
            "X-Agent-API-Key": stack["raw_key"],
        },
    )
    assert response.status_code == 413, response.text[:200]
    assert response.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"
    assert calls() == []
