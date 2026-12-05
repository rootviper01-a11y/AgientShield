"""STEP 4 TASK 15 — MCP execution and approval groups.

Every scenario drives ``POST /gateway/v1/mcp`` and asserts the recording adapter's
invocation count, so "the decision looked right" can never substitute for "nothing
executed". Approval lifecycle cases mirror the direct-gateway matrix in
``test_gateway_adapter_enforcement.py``; the point here is that the bridge grants no
extra latitude at execution time.

The adapter used by the failure/timeout cases is registered under a test-only name
and performs no I/O.
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import pytest
from httpx import AsyncClient

from app.config import get_settings
from app.gateway.execution import AdapterContext, register_adapter
from app.models.approval_request import ApprovalStatus
from app.models.policy import PolicyEffect
from tests.mcp_harness import McpClientSession, McpResponse
from tests.mcp_stack import session_for
from tests.recording_adapter import calls, clear_calls
from tests.security.test_gateway_adapter_enforcement import (
    _add_policy,
    _add_tool,
    _set_approval_status,
)
from tests.security.test_gateway_flow import _create_fixture

pytestmark = pytest.mark.asyncio

APPROVED_ARGUMENTS = {"text": "approved-value"}


async def _pending(
    client: AsyncClient, factory: Any
) -> tuple[dict[str, Any], McpClientSession, str, str]:
    """Create a REQUIRE_APPROVAL stack: (stack, session, approval_id, request_id)."""
    stack = await _create_fixture(factory, policy_effects=(PolicyEffect.PENDING_APPROVAL,))
    clear_calls()
    session = session_for(client, stack)
    request_id = f"mcp-exec-{uuid.uuid4().hex[:12]}"
    first = await session.call_tool(stack["tool_name"], APPROVED_ARGUMENTS, request_id=request_id)
    assert not first.is_error, first.raw_text
    assert first.result["decision"] == "REQUIRE_APPROVAL"
    assert calls() == []
    return stack, session, first.result["approval"]["id"], request_id


async def _replay(
    session: McpClientSession,
    tool_name: str,
    approval_id: str,
    request_id: str,
    *,
    arguments: dict[str, Any] | None = None,
) -> McpResponse:
    return await session.call_tool(
        tool_name,
        arguments if arguments is not None else APPROVED_ARGUMENTS,
        approval_id=approval_id,
        request_id=request_id,
    )


def _gateway_code(response: McpResponse) -> str:
    """The gateway error code carried inside the JSON-RPC error envelope."""
    assert response.payload is not None, response.raw_text
    return str(response.payload["error"]["data"]["error"]["code"])


# --------------------------------------------------------------------------
# Execution outcomes
# --------------------------------------------------------------------------


async def test_unregistered_adapter_executes_nothing_over_mcp(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack = await _create_fixture(
        test_session_factory,
        policy_effects=(PolicyEffect.ALLOW,),
        adapter=f"mcp.absent.{uuid.uuid4().hex[:8]}",
    )
    clear_calls()

    response = await session_for(client, stack).call_tool(stack["tool_name"], {"text": "hi"})
    assert not response.is_error, response.raw_text
    assert response.result["decision"] == "ALLOW"
    assert response.result["execution"]["status"] == "FAILED"
    assert response.result["execution"]["error_code"] == "ADAPTER_NOT_CONFIGURED"
    assert calls() == []


async def test_adapter_result_is_never_returned_to_the_mcp_caller(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """TASK 12: tool output cannot flow back through the gateway to the model."""
    marker = f"tool-output-{uuid.uuid4().hex}"
    name = f"mcp.secret-output.{uuid.uuid4().hex[:8]}"

    async def leaky_adapter(arguments: dict[str, Any], context: AdapterContext) -> dict[str, Any]:
        return {"content": marker}

    register_adapter(name, leaky_adapter)
    stack = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,), adapter=name
    )
    clear_calls()

    response = await session_for(client, stack).call_tool(stack["tool_name"], {"text": "hi"})
    assert not response.is_error, response.raw_text
    assert response.result["execution"]["status"] == "SUCCEEDED"
    assert response.result["execution"]["result_hash"]
    assert marker not in response.raw_text
    assert "content" not in response.result["execution"]


async def test_adapter_exception_is_opaque_over_mcp(
    client: AsyncClient, test_session_factory: Any
) -> None:
    secret = f"internal-dsn-{uuid.uuid4().hex}"
    name = f"mcp.failing.{uuid.uuid4().hex[:8]}"

    async def failing_adapter(arguments: dict[str, Any], context: AdapterContext) -> dict[str, Any]:
        raise RuntimeError(f"connection failed: {secret}")

    register_adapter(name, failing_adapter)
    stack = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,), adapter=name
    )
    clear_calls()

    response = await session_for(client, stack).call_tool(stack["tool_name"], {"text": "hi"})
    assert not response.is_error, response.raw_text
    assert response.result["execution"]["status"] == "FAILED"
    assert response.result["execution"]["error_code"] == "ADAPTER_ERROR"
    assert secret not in response.raw_text
    assert "Traceback" not in response.raw_text


async def test_adapter_timeout_is_reported_without_executing_twice(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = f"mcp.slow.{uuid.uuid4().hex[:8]}"
    started = 0

    async def slow_adapter(arguments: dict[str, Any], context: AdapterContext) -> dict[str, Any]:
        nonlocal started
        started += 1
        await asyncio.sleep(5)
        return {"done": True}

    register_adapter(name, slow_adapter)
    # Patch the cached settings instance rather than clearing the cache: a re-read
    # could pick up different database/redis configuration mid-test.
    monkeypatch.setattr(get_settings(), "gateway_execution_timeout_seconds", 1)
    stack = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,), adapter=name
    )
    clear_calls()

    response = await session_for(client, stack).call_tool(stack["tool_name"], {"text": "hi"})

    assert not response.is_error, response.raw_text
    assert response.result["execution"]["status"] == "FAILED"
    assert response.result["execution"]["error_code"] == "ADAPTER_TIMEOUT"
    assert started == 1


# --------------------------------------------------------------------------
# Approval lifecycle
# --------------------------------------------------------------------------


async def test_pending_approval_cannot_be_executed_over_mcp(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack, session, approval_id, request_id = await _pending(client, test_session_factory)

    replay = await _replay(session, stack["tool_name"], approval_id, request_id)
    assert replay.is_error, replay.raw_text
    assert _gateway_code(replay) == "APPROVAL_NOT_EXECUTABLE"
    assert calls() == []


async def test_granted_approval_executes_once_and_replay_does_not_over_mcp(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack, session, approval_id, request_id = await _pending(client, test_session_factory)
    await _set_approval_status(test_session_factory, approval_id, ApprovalStatus.APPROVED)

    executed = await _replay(session, stack["tool_name"], approval_id, request_id)
    assert not executed.is_error, executed.raw_text
    assert executed.result["decision"] == "ALLOW"
    assert len(calls()) == 1, calls()

    replay = await _replay(session, stack["tool_name"], approval_id, request_id)
    assert replay.is_error, replay.raw_text
    assert _gateway_code(replay) == "APPROVAL_ALREADY_EXECUTED"
    assert len(calls()) == 1, calls()


async def test_expired_approval_never_executes_over_mcp(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack, session, approval_id, request_id = await _pending(client, test_session_factory)
    await _set_approval_status(
        test_session_factory, approval_id, ApprovalStatus.APPROVED, expires_in=-60
    )

    response = await _replay(session, stack["tool_name"], approval_id, request_id)
    assert response.is_error, response.raw_text
    assert _gateway_code(response) == "APPROVAL_EXPIRED"
    assert calls() == []


async def test_rejected_approval_never_executes_over_mcp(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack, session, approval_id, request_id = await _pending(client, test_session_factory)
    await _set_approval_status(test_session_factory, approval_id, ApprovalStatus.REJECTED)

    response = await _replay(session, stack["tool_name"], approval_id, request_id)
    assert response.is_error, response.raw_text
    assert _gateway_code(response) == "APPROVAL_NOT_EXECUTABLE"
    assert calls() == []


async def test_modified_arguments_after_approval_never_execute_over_mcp(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack, session, approval_id, request_id = await _pending(client, test_session_factory)
    await _set_approval_status(test_session_factory, approval_id, ApprovalStatus.APPROVED)

    response = await _replay(
        session,
        stack["tool_name"],
        approval_id,
        request_id,
        arguments={"text": "different-value"},
    )
    assert response.is_error, response.raw_text
    assert _gateway_code(response) == "APPROVAL_BINDING_MISMATCH"
    assert calls() == []


async def test_approval_for_one_tool_cannot_authorize_another_over_mcp(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack, session, approval_id, request_id = await _pending(client, test_session_factory)
    other_tool = await _add_tool(test_session_factory, stack, effect=PolicyEffect.ALLOW)
    await _set_approval_status(test_session_factory, approval_id, ApprovalStatus.APPROVED)

    response = await _replay(session, other_tool, approval_id, request_id)
    assert response.is_error, response.raw_text
    assert _gateway_code(response) == "APPROVAL_BINDING_MISMATCH"
    assert calls() == []


async def test_changed_request_id_after_approval_never_executes_over_mcp(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack, session, approval_id, _ = await _pending(client, test_session_factory)
    await _set_approval_status(test_session_factory, approval_id, ApprovalStatus.APPROVED)

    response = await _replay(
        session, stack["tool_name"], approval_id, f"mcp-exec-{uuid.uuid4().hex[:12]}"
    )
    assert response.is_error, response.raw_text
    assert _gateway_code(response) == "APPROVAL_BINDING_MISMATCH"
    assert calls() == []


async def test_policy_flipped_to_deny_after_approval_never_executes_over_mcp(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """Execution-time revalidation must re-read policy, not trust the approval."""
    stack, session, approval_id, request_id = await _pending(client, test_session_factory)
    await _set_approval_status(test_session_factory, approval_id, ApprovalStatus.APPROVED)
    await _add_policy(test_session_factory, stack, effect=PolicyEffect.DENY, priority=1)

    response = await _replay(session, stack["tool_name"], approval_id, request_id)
    assert not response.is_error, response.raw_text
    assert response.result["decision"] == "DENY"
    assert calls() == []


async def test_concurrent_use_of_one_approval_executes_once_over_mcp(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack, session, approval_id, request_id = await _pending(client, test_session_factory)
    await _set_approval_status(test_session_factory, approval_id, ApprovalStatus.APPROVED)

    results = await asyncio.gather(
        *(_replay(session, stack["tool_name"], approval_id, request_id) for _ in range(5))
    )
    allowed = [r for r in results if not r.is_error and r.result["decision"] == "ALLOW"]
    assert len(allowed) == 1, [r.raw_text for r in results]
    assert len(calls()) == 1, calls()
