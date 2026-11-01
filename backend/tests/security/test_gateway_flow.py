"""End-to-end gateway decision security regressions.

Every test writes uniquely named, clearly test-only fixtures to the disposable
``agentshield_test`` database. Policies are always scoped to the agent and tool
created by the same test so no global policy can leak between tests.

Invariants under test:
- missing / invalid / suspended credentials are denied and audited
- DENY decisions never create an execution adapter record
- PENDING_APPROVAL never creates an execution adapter record, even after review
- approving a past request does not authorize a future call
- agents cannot poll another agent's approval
- fail-closed behaviour when policy configuration is invalid
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.core.security import fingerprint_api_key, generate_api_key, hash_password
from app.models.agent import Agent, AgentToolPermission
from app.models.approval_request import ApprovalRequest, ApprovalStatus
from app.models.enums import GatewayDecision
from app.models.policy import Policy, PolicyEffect, PolicyType
from app.models.security_event import SecurityEvent
from app.models.tool import Tool
from app.models.tool_call_event import ToolCallEvent
from app.models.tool_execution import ToolExecution, ToolExecutionStatus
from app.models.user import User

TEST_TOOL_SCHEMA = {
    "type": "object",
    "properties": {"text": {"type": "string"}},
    "required": ["text"],
    "additionalProperties": False,
}


async def _create_gateway_fixture(
    factory: Any,
    *,
    policy_effects: tuple[PolicyEffect, ...] = (),
    tool_allowed: bool = True,
    tool_active: bool = True,
    agent_active: bool = True,
    agent_suspended: bool = False,
    tool_schema: dict[str, object] | None = None,
    policy_type: PolicyType = PolicyType.RBAC,
    policy_conditions: dict[str, object] | None = None,
) -> dict[str, object]:
    suffix = uuid.uuid4().hex
    raw_key, key_hash = generate_api_key()
    async with factory() as session:
        owner = User(
            id=uuid.uuid4(),
            email=f"gateway-owner-{suffix}@example.com",
            pw_hash=hash_password("Test-Only-Gateway-Owner-Password-123!"),
            full_name="TEST Gateway Owner",
        )
        agent = Agent(
            name=f"gateway-agent-{suffix}",
            owner_id=owner.id,
            api_key_hash=key_hash,
            api_key_fingerprint=fingerprint_api_key(raw_key),
            is_active=agent_active,
        )
        if agent_suspended:
            agent.is_suspended = True
            agent.suspended_at = datetime.now(UTC)
            agent.suspension_reason = "TEST fixture suspension"
        tool = Tool(
            name=f"gateway-tool-{suffix}",
            schema_json=tool_schema if tool_schema is not None else TEST_TOOL_SCHEMA,
            is_active=tool_active,
        )
        session.add_all([owner, agent, tool])
        await session.flush()
        if tool_allowed:
            session.add(AgentToolPermission(agent_id=agent.id, tool_id=tool.id, is_allowed=True))
        for index, effect in enumerate(policy_effects):
            session.add(
                Policy(
                    name=f"gateway-policy-{suffix}-{index}",
                    type=policy_type,
                    effect=effect,
                    priority=10 + index,
                    conditions_json=policy_conditions,
                    agent_id=agent.id,
                    tool_id=tool.id,
                    created_by_id=owner.id,
                )
            )
        await session.commit()
        return {
            "agent_id": agent.id,
            "tool_name": tool.name,
            "raw_key": raw_key,
            "owner_id": owner.id,
        }


def _call(
    client: AsyncClient,
    fixture: dict[str, object],
    arguments: dict[str, object] | None = None,
) -> Any:
    return client.post(
        "/gateway/v1/tool-call",
        json={
            "agent_id": str(fixture["agent_id"]),
            "tool_name": fixture["tool_name"],
            "arguments": arguments if arguments is not None else {"text": "hello"},
        },
        headers={"Authorization": f"Bearer {fixture['raw_key']}"},
    )


async def _audit_events(factory: Any, request_id: str, event_type: str) -> list[SecurityEvent]:
    async with factory() as session:
        result = await session.scalars(
            select(SecurityEvent).where(
                SecurityEvent.request_id == request_id,
                SecurityEvent.event_type == event_type,
            )
        )
        return list(result)


async def _execution_for_event(factory: Any, event_id: Any) -> ToolExecution | None:
    async with factory() as session:
        return await session.scalar(
            select(ToolExecution).where(ToolExecution.tool_call_event_id == event_id)
        )


async def _approval_for_event(factory: Any, event_id: Any) -> ApprovalRequest | None:
    async with factory() as session:
        return await session.scalar(
            select(ApprovalRequest).where(ApprovalRequest.tool_call_event_id == event_id)
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("authorization", [None, "Bearer ask_not-a-real-key"])
async def test_missing_or_invalid_api_key_is_denied_and_audited(
    client: AsyncClient,
    test_session_factory: Any,
    authorization: str | None,
) -> None:
    headers = {"Authorization": authorization} if authorization else {}
    response = await client.post(
        "/gateway/v1/tool-call",
        json={
            "agent_id": str(uuid.uuid4()),
            "tool_name": "any-tool",
            "arguments": {"text": "hello"},
        },
        headers=headers,
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "INVALID_API_KEY"
    request_id = response.headers["X-Request-ID"]
    assert await _audit_events(test_session_factory, request_id, "GATEWAY_AUTH_FAILED")
    async with test_session_factory() as session:
        event = await session.scalar(
            select(ToolCallEvent).where(ToolCallEvent.request_id == request_id)
        )
    assert event is None


@pytest.mark.asyncio
async def test_suspended_agent_is_denied_and_audited(
    client: AsyncClient,
    test_session_factory: Any,
) -> None:
    fixture = await _create_gateway_fixture(
        test_session_factory,
        policy_effects=(PolicyEffect.ALLOW,),
        agent_suspended=True,
    )
    response = await _call(client, fixture)
    assert response.status_code == 401
    request_id = response.headers["X-Request-ID"]
    assert await _audit_events(test_session_factory, request_id, "GATEWAY_SUSPENDED_AGENT_BLOCKED")
    async with test_session_factory() as session:
        event = await session.scalar(
            select(ToolCallEvent).where(ToolCallEvent.request_id == request_id)
        )
    assert event is None


@pytest.mark.asyncio
async def test_allow_decision_creates_a_queued_execution(
    client: AsyncClient,
    test_session_factory: Any,
) -> None:
    fixture = await _create_gateway_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,)
    )
    response = await _call(client, fixture)
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == GatewayDecision.ALLOW.value
    assert body["execution_id"]
    execution = await _execution_for_event(test_session_factory, body["event_id"])
    assert execution is not None
    assert execution.status == ToolExecutionStatus.QUEUED
    assert execution.authorized_decision == GatewayDecision.ALLOW
    assert await _audit_events(
        test_session_factory, response.headers["X-Request-ID"], "GATEWAY_DECISION"
    )


@pytest.mark.asyncio
async def test_deny_policy_never_creates_an_execution(
    client: AsyncClient,
    test_session_factory: Any,
) -> None:
    fixture = await _create_gateway_fixture(
        test_session_factory,
        policy_effects=(PolicyEffect.ALLOW, PolicyEffect.DENY),
    )
    response = await _call(client, fixture)
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == GatewayDecision.DENY.value
    assert body["reason"] == "POLICY_DENY"
    assert body.get("execution_id") is None
    assert await _execution_for_event(test_session_factory, body["event_id"]) is None


@pytest.mark.asyncio
async def test_no_matching_allow_policy_fails_closed(
    client: AsyncClient,
    test_session_factory: Any,
) -> None:
    fixture = await _create_gateway_fixture(test_session_factory)
    response = await _call(client, fixture)
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == GatewayDecision.DENY.value
    assert body["reason"] == "NO_MATCHING_ALLOW_POLICY"
    assert await _execution_for_event(test_session_factory, body["event_id"]) is None


@pytest.mark.asyncio
async def test_allow_policy_without_agent_allowlist_is_denied(
    client: AsyncClient,
    test_session_factory: Any,
) -> None:
    fixture = await _create_gateway_fixture(
        test_session_factory,
        policy_effects=(PolicyEffect.ALLOW,),
        tool_allowed=False,
    )
    response = await _call(client, fixture)
    assert response.status_code == 403
    body = response.json()
    assert body["decision"] == GatewayDecision.DENY.value
    assert body["reason"] == "AGENT_TOOL_NOT_ALLOWLISTED"
    assert await _execution_for_event(test_session_factory, body["event_id"]) is None


@pytest.mark.asyncio
async def test_unregistered_or_inactive_tool_is_denied(
    client: AsyncClient,
    test_session_factory: Any,
) -> None:
    fixture = await _create_gateway_fixture(
        test_session_factory,
        policy_effects=(PolicyEffect.ALLOW,),
        tool_active=False,
    )
    response = await _call(client, fixture)
    assert response.status_code == 403
    body = response.json()
    assert body["decision"] == GatewayDecision.DENY.value
    assert body["reason"] == "TOOL_NOT_REGISTERED"
    assert await _execution_for_event(test_session_factory, body["event_id"]) is None


@pytest.mark.asyncio
async def test_invalid_arguments_are_denied_before_execution(
    client: AsyncClient,
    test_session_factory: Any,
) -> None:
    fixture = await _create_gateway_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,)
    )
    response = await _call(client, fixture, arguments={"unexpected": "value"})
    assert response.status_code == 403
    body = response.json()
    assert body["decision"] == GatewayDecision.DENY.value
    assert body["reason"] == "ARGUMENT_SCHEMA_INVALID"
    assert await _execution_for_event(test_session_factory, body["event_id"]) is None


@pytest.mark.asyncio
async def test_sensitive_arguments_override_allow_policy(
    client: AsyncClient,
    test_session_factory: Any,
) -> None:
    fixture = await _create_gateway_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,)
    )
    secret = "AKIAIOSFODNN7EXAMPLE"
    response = await _call(client, fixture, arguments={"text": secret})
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == GatewayDecision.DENY.value
    assert body["reason"] == "SENSITIVE_DATA_DETECTED"
    assert secret not in response.text
    assert await _execution_for_event(test_session_factory, body["event_id"]) is None
    async with test_session_factory() as session:
        event = await session.get(ToolCallEvent, body["event_id"])
        assert event is not None
        assert secret not in str(event.risk_signals_json)


@pytest.mark.asyncio
async def test_invalid_policy_configuration_fails_closed(
    client: AsyncClient,
    test_session_factory: Any,
) -> None:
    fixture = await _create_gateway_fixture(
        test_session_factory,
        policy_effects=(PolicyEffect.ALLOW,),
        policy_type=PolicyType.ABAC,
        policy_conditions={"unexpected": "shape"},
    )
    response = await _call(client, fixture)
    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == GatewayDecision.DENY.value
    assert body["reason"] == "POLICY_CONFIGURATION_INVALID"
    assert await _execution_for_event(test_session_factory, body["event_id"]) is None


@pytest.mark.asyncio
async def test_pending_approval_is_never_executed_even_after_approval(
    client: AsyncClient,
    test_session_factory: Any,
    registered_test_admin: dict[str, object],
) -> None:
    fixture = await _create_gateway_fixture(
        test_session_factory, policy_effects=(PolicyEffect.PENDING_APPROVAL,)
    )
    first = await _call(client, fixture)
    assert first.status_code == 202
    first_body = first.json()
    assert first_body["decision"] == GatewayDecision.PENDING_APPROVAL.value
    assert first_body["approval_id"]
    assert first_body.get("execution_id") is None
    assert await _execution_for_event(test_session_factory, first_body["event_id"]) is None
    approval = await _approval_for_event(test_session_factory, first_body["event_id"])
    assert approval is not None
    assert approval.status == ApprovalStatus.PENDING

    login = await client.post(
        "/auth/login",
        json={
            "email": registered_test_admin["email"],
            "password": registered_test_admin["password"],
        },
    )
    assert login.status_code == 200
    reviewed = await client.post(
        f"/api/v1/approvals/{first_body['approval_id']}/approve",
        json={"note": "TEST approval"},
        headers={"X-CSRF-Token": login.json()["csrf_token"]},
    )
    assert reviewed.status_code == 200
    assert reviewed.json()["status"] == ApprovalStatus.APPROVED.value

    # Reviewing the past request must not queue any execution.
    assert await _execution_for_event(test_session_factory, first_body["event_id"]) is None

    # The approval cannot be replayed: a new call is evaluated from scratch and
    # remains PENDING_APPROVAL with a distinct approval request.
    second = await _call(client, fixture)
    assert second.status_code == 202
    second_body = second.json()
    assert second_body["decision"] == GatewayDecision.PENDING_APPROVAL.value
    assert second_body["approval_id"] != first_body["approval_id"]
    assert await _execution_for_event(test_session_factory, second_body["event_id"]) is None


@pytest.mark.asyncio
async def test_agent_cannot_poll_another_agents_approval(
    client: AsyncClient,
    test_session_factory: Any,
) -> None:
    owner_fixture = await _create_gateway_fixture(
        test_session_factory, policy_effects=(PolicyEffect.PENDING_APPROVAL,)
    )
    other_fixture = await _create_gateway_fixture(
        test_session_factory, policy_effects=(PolicyEffect.PENDING_APPROVAL,)
    )
    call = await _call(client, owner_fixture)
    assert call.status_code == 202
    approval_id = call.json()["approval_id"]

    own = await client.get(
        f"/gateway/v1/approval/{approval_id}/status",
        headers={"Authorization": f"Bearer {owner_fixture['raw_key']}"},
    )
    assert own.status_code == 200
    assert own.json()["status"] == ApprovalStatus.PENDING.value

    foreign = await client.get(
        f"/gateway/v1/approval/{approval_id}/status",
        headers={"Authorization": f"Bearer {other_fixture['raw_key']}"},
    )
    assert foreign.status_code == 404
    assert foreign.json()["error"]["code"] == "NOT_FOUND"


@pytest.mark.asyncio
async def test_expired_approval_resolves_as_expired_for_the_agent(
    client: AsyncClient,
    test_session_factory: Any,
) -> None:
    fixture = await _create_gateway_fixture(
        test_session_factory, policy_effects=(PolicyEffect.PENDING_APPROVAL,)
    )
    call = await _call(client, fixture)
    assert call.status_code == 202
    approval_id = call.json()["approval_id"]

    async with test_session_factory() as session:
        approval = await session.get(ApprovalRequest, uuid.UUID(approval_id))
        assert approval is not None
        approval.expires_at = datetime.now(UTC) - timedelta(seconds=1)
        await session.commit()

    status_response = await client.get(
        f"/gateway/v1/approval/{approval_id}/status",
        headers={"Authorization": f"Bearer {fixture['raw_key']}"},
    )
    assert status_response.status_code == 200
    assert status_response.json()["status"] == ApprovalStatus.EXPIRED.value
    assert await _execution_for_event(test_session_factory, call.json()["event_id"]) is None
