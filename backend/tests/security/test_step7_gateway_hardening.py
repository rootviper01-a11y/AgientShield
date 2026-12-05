"""STEP 7 regressions for gateway/MCP and audit-log hardening.

Covers the confirmed findings:
- dotted-key context injection: ``resolve_path`` prefers the longest literal key,
  so a caller-supplied ``context={"risk.score": 0.0}`` could shadow the
  server-injected ``context.risk`` subtree and flip a DENY policy to ALLOW. The
  request validator now rejects dotted context keys on both the direct API and
  the MCP bridge (which reuses the same ``ToolCallRequest``).
- unbounded audit-log pagination: the merged stream fetched ``page*page_size``
  rows per table, so a huge ``page`` materialized the whole history. The window
  is now capped to the same 10,000 rows the export uses.

The recording adapter proves denied/rejected calls never reach execution.
"""

from __future__ import annotations

import re
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import event

from app.db import session as db_session_module
from app.models.policy import PolicyEffect
from tests.mcp_stack import session_for
from tests.recording_adapter import calls, clear_calls
from tests.security.test_gateway_adapter_enforcement import _add_policy
from tests.security.test_gateway_flow import _audit_events, _call, _create_fixture

pytestmark = pytest.mark.asyncio

_LIMIT_RE = re.compile(r"LIMIT \$(\d+)")


async def test_dotted_context_key_is_rejected_and_adapter_never_runs(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    response, request_id = await _call(client, fixture, body_extra={"context": {"risk.score": 0.0}})
    assert response.status_code == 422, response.text
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"
    assert calls() == []
    assert await _audit_events(test_session_factory, request_id, "GATEWAY_INVALID_REQUEST")


async def test_nested_dotted_context_key_is_also_rejected(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    response, _ = await _call(
        client, fixture, body_extra={"context": {"outer": {"risk.score": 0.0}}}
    )
    assert response.status_code == 422, response.text
    assert calls() == []


async def test_flat_and_nested_context_without_dots_is_still_accepted(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    response, _ = await _call(
        client,
        fixture,
        body_extra={"context": {"amount": 100, "meta": {"env": "production"}}},
    )
    assert response.status_code == 200, response.text
    assert response.json()["decision"] == "ALLOW"
    assert len(calls()) == 1


async def test_context_risk_deny_policy_cannot_be_shadowed(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    await _add_policy(
        test_session_factory,
        fixture,
        effect=PolicyEffect.DENY,
        priority=1,
        conditions={"context.risk.score": {"gte": 0.5}},
    )
    clear_calls()
    # An AWS-style credential in the arguments drives server risk.score to 0.5.
    high_risk = {"text": "AKIAIOSFODNN7EXAMPLE"}

    denied, _ = await _call(client, fixture, arguments=high_risk)
    assert denied.status_code == 200, denied.text
    assert denied.json()["decision"] == "DENY"
    assert calls() == []

    # The shadow attempt is rejected at the boundary; the DENY can never be flipped.
    shadow, _ = await _call(
        client, fixture, arguments=high_risk, body_extra={"context": {"risk.score": 0.0}}
    )
    assert shadow.status_code == 422, shadow.text
    assert calls() == []


async def test_mcp_dotted_context_key_is_rejected(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    response = await session_for(client, fixture).call_tool(
        fixture["tool_name"], {"text": "hi"}, context={"risk.score": 0.0}
    )
    assert response.is_error, response.raw_text
    assert response.error_code == -32000
    assert calls() == []


async def test_mcp_flat_context_is_still_accepted(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()
    response = await session_for(client, fixture).call_tool(
        fixture["tool_name"], {"text": "hi"}, context={"amount": 5}
    )
    assert not response.is_error, response.raw_text
    assert response.result["decision"] == "ALLOW"
    assert len(calls()) == 1


async def test_audit_log_pagination_window_is_bounded(
    client: AsyncClient, registered_test_admin: dict[str, Any]
) -> None:
    login = await client.post(
        "/auth/login",
        json={
            "email": registered_test_admin["email"],
            "password": registered_test_admin["password"],
        },
    )
    assert login.status_code == 200, login.text

    limits: list[int] = []

    def capture(
        conn: Any, cursor: Any, statement: str, parameters: Any, context: Any, executemany: bool
    ) -> None:
        for match in _LIMIT_RE.finditer(statement):
            index = int(match.group(1)) - 1
            if isinstance(parameters, list | tuple) and index < len(parameters):
                value = parameters[index]
                if isinstance(value, int):
                    limits.append(value)
        for match in re.finditer(r"LIMIT (\d+)", statement):
            limits.append(int(match.group(1)))

    engine = db_session_module._engine
    assert engine is not None
    event.listen(engine.sync_engine, "before_cursor_execute", capture)
    try:
        response = await client.get("/api/v1/audit-log?page=100000000&page_size=100")
    finally:
        event.remove(engine.sync_engine, "before_cursor_execute", capture)

    assert response.status_code == 200, response.text
    assert limits, "expected bounded LIMIT clauses to be captured"
    assert max(limits) <= 10_000
    assert response.json()["data"] == []
