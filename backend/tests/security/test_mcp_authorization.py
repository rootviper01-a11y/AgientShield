"""STEP 4 TASK 15 — MCP authorization group.

The direct gateway's RBAC/ABAC matrix is pinned in
``test_gateway_adapter_enforcement.py``. This module proves the MCP bridge reaches
the *same* decisions rather than a laxer parallel path: every scenario asserts the
adapter invocation count, not just a decision label.

Scenarios already proven over MCP elsewhere (cross-tenant tools, ungranted tools,
forged identity, org-less agents) live in ``test_mcp_authentication.py`` and are
mapped in the consolidated report instead of being duplicated here.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import update

from app.models.policy import PolicyEffect
from app.models.tool import Tool
from tests.mcp_stack import session_for
from tests.recording_adapter import calls, clear_calls
from tests.security.test_gateway_adapter_enforcement import _add_policy
from tests.security.test_gateway_flow import _create_fixture

pytestmark = pytest.mark.asyncio


async def test_deny_overrides_allow_over_mcp(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    await _add_policy(
        test_session_factory, stack, effect=PolicyEffect.DENY, priority=1, conditions=None
    )
    clear_calls()

    response = await session_for(client, stack).call_tool(stack["tool_name"], {"text": "hi"})
    assert not response.is_error, response.raw_text
    assert response.result["decision"] == "DENY"
    assert calls() == []


async def test_no_matching_policy_defaults_to_deny_over_mcp(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=())
    clear_calls()

    response = await session_for(client, stack).call_tool(stack["tool_name"], {"text": "hi"})
    assert not response.is_error, response.raw_text
    assert response.result["decision"] == "DENY"
    assert calls() == []


async def test_abac_condition_mismatch_denies_over_mcp(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """An ALLOW guarded by an unmet condition must not execute."""
    stack = await _create_fixture(test_session_factory, policy_effects=())
    await _add_policy(
        test_session_factory,
        stack,
        effect=PolicyEffect.ALLOW,
        priority=10,
        conditions={"context.department": "finance"},
    )
    clear_calls()

    response = await session_for(client, stack).call_tool(
        stack["tool_name"], {"text": "hi"}, context={"department": "engineering"}
    )
    assert not response.is_error, response.raw_text
    assert response.result["decision"] == "DENY"
    assert calls() == []


async def test_abac_condition_match_allows_over_mcp(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """The positive control for the test above: the same policy does allow when met."""
    stack = await _create_fixture(test_session_factory, policy_effects=())
    await _add_policy(
        test_session_factory,
        stack,
        effect=PolicyEffect.ALLOW,
        priority=10,
        conditions={"context.department": "finance"},
    )
    clear_calls()

    response = await session_for(client, stack).call_tool(
        stack["tool_name"], {"text": "hi"}, context={"department": "finance"}
    )
    assert not response.is_error, response.raw_text
    assert response.result["decision"] == "ALLOW"
    assert len(calls()) == 1, calls()


async def test_unknown_tool_never_invokes_adapter_over_mcp(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    response = await session_for(client, stack).call_tool(
        f"absent.tool.{uuid.uuid4().hex[:8]}", {"text": "hi"}
    )
    assert response.is_error, response.raw_text
    assert calls() == []


async def test_inactive_tool_never_invokes_adapter_over_mcp(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    async with test_session_factory() as db:
        await db.execute(
            update(Tool).where(Tool.id == uuid.UUID(stack["tool_id"])).values(is_active=False)
        )
        await db.commit()
    clear_calls()

    response = await session_for(client, stack).call_tool(stack["tool_name"], {"text": "hi"})
    assert response.is_error, response.raw_text
    assert calls() == []


async def test_policy_without_immutable_revision_fails_closed_over_mcp(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack = await _create_fixture(
        test_session_factory,
        policy_effects=(PolicyEffect.ALLOW,),
        with_policy_versions=False,
    )
    clear_calls()

    response = await session_for(client, stack).call_tool(stack["tool_name"], {"text": "hi"})
    # A dependency outage keeps its HTTP meaning so monitoring can react.
    assert response.http_status == 503, response.raw_text
    assert response.error_code == -32000
    assert calls() == []


async def test_policy_engine_exception_fails_closed_over_mcp(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    def _explode(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("simulated policy engine fault")

    monkeypatch.setattr("app.gateway.router.evaluate_snapshots", _explode)
    response = await session_for(client, stack).call_tool(stack["tool_name"], {"text": "hi"})
    assert response.http_status == 503, response.raw_text
    assert calls() == []
    assert "simulated policy engine fault" not in response.raw_text


async def test_schema_violation_never_invokes_adapter_over_mcp(
    client: AsyncClient, test_session_factory: Any
) -> None:
    stack = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    response = await session_for(client, stack).call_tool(
        stack["tool_name"], {"text": "hi", "unexpected": True}
    )
    # The gateway rejects a schema violation with 422; the bridge reports it as a
    # JSON-RPC error rather than inventing an ALLOW or a DENY decision.
    assert response.is_error, response.raw_text
    assert calls() == []


async def test_mcp_and_direct_gateway_agree_on_every_authorization_outcome(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """Parity check across ALLOW, DENY and default-deny in one pass."""
    for effects, expected in (
        ((PolicyEffect.ALLOW,), "ALLOW"),
        ((PolicyEffect.DENY,), "DENY"),
        ((), "DENY"),
    ):
        stack = await _create_fixture(test_session_factory, policy_effects=effects)
        clear_calls()
        arguments = {"text": "parity"}

        mcp = await session_for(client, stack).call_tool(stack["tool_name"], arguments)
        assert not mcp.is_error, mcp.raw_text
        direct = await client.post(
            "/gateway/v1/tool-call",
            json={"tool_name": stack["tool_name"], "arguments": arguments},
            headers={
                "X-Agent-ID": stack["agent_id"],
                "X-Agent-API-Key": stack["raw_key"],
            },
        )
        assert direct.status_code == 200, direct.text
        assert mcp.result["decision"] == direct.json()["decision"] == expected
        assert len(calls()) == (2 if expected == "ALLOW" else 0), calls()
