"""STEP 3 — adapter-invocation enforcement matrix for the runtime gateway.

Every other gateway test asserts an HTTP status or a decision label. This module
asserts the only thing that actually matters for an execution firewall: **whether
the adapter function ran**, and how many times.

Each denied scenario asserts ``calls() == []``. The authorized scenario asserts
exactly one invocation carrying the authenticated identity. The recording adapter
has no operating-system, network, or filesystem access.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import select, update
from sqlalchemy.exc import OperationalError

from app.core import redis_client
from app.models.agent import AgentToolPermission
from app.models.approval_request import ApprovalRequest, ApprovalStatus
from app.models.organization import Organization
from app.models.policy import Policy, PolicyEffect, PolicyType, PolicyVersion
from app.models.security_event import SecurityEvent
from app.models.tool import Tool
from tests.recording_adapter import calls, clear_calls
from tests.security.test_gateway_flow import (
    ADAPTER_NAME,
    TEST_TOOL_SCHEMA,
    _call,
    _create_fixture,
    _event,
    _mcp_call,
    _snapshot,
)

PERMISSIVE_SCHEMA: dict[str, object] = {"type": "object"}


def _headers(fixture: dict[str, Any]) -> dict[str, str]:
    return {
        "X-Agent-ID": fixture["agent_id"],
        "X-Agent-API-Key": fixture["raw_key"],
        "X-Forwarded-For": fixture["source_ip"],
    }


async def _set_approval_status(
    factory: Any, approval_id: str, status: ApprovalStatus, *, expires_in: int | None = None
) -> None:
    async with factory() as session:
        approval = await session.get(ApprovalRequest, uuid.UUID(approval_id))
        assert approval is not None
        approval.status = status
        if expires_in is not None:
            approval.expires_at = datetime.now(UTC) + timedelta(seconds=expires_in)
        await session.commit()


async def _add_policy(
    factory: Any,
    fixture: dict[str, Any],
    *,
    effect: PolicyEffect,
    priority: int,
    tool_id: str | None = None,
    conditions: dict[str, Any] | None = None,
) -> uuid.UUID:
    """Append an active policy plus its immutable revision for one fixture."""
    suffix = uuid.uuid4().hex
    agent_id = uuid.UUID(fixture["agent_id"])
    owner_id = uuid.UUID(fixture["owner_id"])
    async with factory() as session:
        policy = Policy(
            name=f"matrix-{effect.value.lower()}-{suffix}-{priority}",
            type=PolicyType.ABAC,
            effect=effect,
            priority=priority,
            conditions_json=conditions,
            agent_id=agent_id,
            tool_id=uuid.UUID(tool_id) if tool_id else uuid.UUID(fixture["tool_id"]),
            created_by_id=owner_id,
            is_active=True,
        )
        session.add(policy)
        await session.flush()
        session.add(
            PolicyVersion(
                policy_id=policy.id,
                version_number=1,
                snapshot_json=_snapshot(policy),
                created_by_id=owner_id,
            )
        )
        await session.commit()
        return policy.id


async def _add_tool(factory: Any, fixture: dict[str, Any], *, effect: PolicyEffect) -> str:
    """A second tool granted to the same agent, for resource-binding tests."""
    suffix = uuid.uuid4().hex
    agent_id = uuid.UUID(fixture["agent_id"])
    owner_id = uuid.UUID(fixture["owner_id"])
    async with factory() as session:
        tool = Tool(
            name=f"matrix-alt-{suffix}",
            schema_json=TEST_TOOL_SCHEMA,
            adapter=ADAPTER_NAME,
            is_active=True,
        )
        session.add(tool)
        await session.flush()
        session.add(AgentToolPermission(agent_id=agent_id, tool_id=tool.id, is_allowed=True))
        policy = Policy(
            name=f"matrix-alt-policy-{suffix}",
            type=PolicyType.RBAC,
            effect=effect,
            priority=10,
            agent_id=agent_id,
            tool_id=tool.id,
            created_by_id=owner_id,
            is_active=True,
        )
        session.add(policy)
        await session.flush()
        session.add(
            PolicyVersion(
                policy_id=policy.id,
                version_number=1,
                snapshot_json=_snapshot(policy),
                created_by_id=owner_id,
            )
        )
        await session.commit()
        return tool.name


async def _grant_existing_tool(
    factory: Any, agent_fixture: dict[str, Any], *, tool_id: str, effect: PolicyEffect
) -> None:
    """Grant a tool that belongs to a different fixture to this agent.

    Needed so a cross-agent approval test actually reaches the approval check
    instead of failing earlier at tool resolution.
    """
    suffix = uuid.uuid4().hex
    agent_id = uuid.UUID(agent_fixture["agent_id"])
    owner_id = uuid.UUID(agent_fixture["owner_id"])
    async with factory() as session:
        session.add(
            AgentToolPermission(agent_id=agent_id, tool_id=uuid.UUID(tool_id), is_allowed=True)
        )
        policy = Policy(
            name=f"matrix-grant-{suffix}",
            type=PolicyType.RBAC,
            effect=effect,
            priority=10,
            agent_id=agent_id,
            tool_id=uuid.UUID(tool_id),
            created_by_id=owner_id,
            is_active=True,
        )
        session.add(policy)
        await session.flush()
        session.add(
            PolicyVersion(
                policy_id=policy.id,
                version_number=1,
                snapshot_json=_snapshot(policy),
                created_by_id=owner_id,
            )
        )
        await session.commit()


async def _dependency_events(factory: Any, request_id: str) -> list[SecurityEvent]:
    async with factory() as session:
        result = await session.scalars(
            select(SecurityEvent).where(
                SecurityEvent.request_id == request_id,
                SecurityEvent.event_type == "GATEWAY_DEPENDENCY_UNAVAILABLE",
            )
        )
        return list(result)


async def _mcp_rpc(client: AsyncClient, fixture: dict[str, Any], params: dict[str, Any]) -> Any:
    payload = {
        "jsonrpc": "2.0",
        "id": f"mcp-{uuid.uuid4().hex[:12]}",
        "method": "tools/call",
        "params": params,
    }
    return await client.post("/gateway/v1/mcp", json=payload, headers=_headers(fixture))


# --------------------------------------------------------------------------
# Baseline: a valid authorized call must execute exactly once
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_authorized_call_invokes_adapter_exactly_once(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    response, request_id = await _call(client, fixture)
    assert response.status_code == 200, response.text
    assert response.json()["decision"] == "ALLOW"

    recorded = calls()
    assert len(recorded) == 1, recorded
    invocation = recorded[0]
    assert invocation["tool_id"] == fixture["tool_id"]
    assert invocation["agent_id"] == fixture["agent_id"]
    assert invocation["request_id"] == request_id
    assert invocation["arguments"] == {"text": "hello"}

    event = await _event(test_session_factory, request_id)
    assert event is not None


# --------------------------------------------------------------------------
# Identity and tool resolution
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_missing_identity_headers_never_invoke_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    response, _ = await _call(client, fixture, authenticated=False)
    assert response.status_code == 401, response.text
    assert calls() == []


@pytest.mark.asyncio
async def test_mismatched_agent_id_and_api_key_never_invoke_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """Agent A's id with agent B's key must not execute under either identity."""
    owner = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    other = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    response, _ = await _call(
        client,
        owner,
        headers_extra={"X-Agent-API-Key": other["raw_key"]},
    )
    assert response.status_code == 401, response.text
    assert calls() == []


@pytest.mark.asyncio
async def test_forged_identity_headers_never_invoke_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.DENY,))
    clear_calls()

    response, _ = await _call(
        client,
        fixture,
        headers_extra={
            "X-Organization-ID": str(uuid.uuid4()),
            "X-User-ID": str(uuid.uuid4()),
            "X-Agent-Owner-ID": str(uuid.uuid4()),
            "X-Role": "super_admin",
            "X-Permissions": "tools:execute",
            "X-Decision": "ALLOW",
        },
    )
    assert response.status_code == 200, response.text
    assert response.json()["decision"] == "DENY"
    assert calls() == []


@pytest.mark.asyncio
async def test_unknown_tool_never_invokes_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    response, _ = await _call(client, fixture, tool_name="matrix.not.registered")
    assert response.status_code == 403, response.text
    assert calls() == []


@pytest.mark.asyncio
async def test_ungranted_tool_never_invokes_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,), tool_allowed=False
    )
    clear_calls()

    response, _ = await _call(client, fixture)
    assert response.status_code == 403, response.text
    assert calls() == []


@pytest.mark.asyncio
async def test_inactive_tool_never_invokes_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,), tool_active=False
    )
    clear_calls()

    response, _ = await _call(client, fixture)
    assert response.status_code == 403, response.text
    assert calls() == []


@pytest.mark.asyncio
async def test_other_tenants_tool_never_invokes_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """A tool owned by a foreign organization must not resolve for this agent."""
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    async with test_session_factory() as session:
        organization = Organization(name=f"TEST foreign {uuid.uuid4().hex[:8]}")
        session.add(organization)
        await session.flush()
        tool = await session.get(Tool, uuid.UUID(fixture["tool_id"]))
        assert tool is not None
        tool.organization_id = organization.id
        await session.commit()
    clear_calls()

    response, _ = await _call(client, fixture)
    assert response.status_code == 403, response.text
    assert calls() == []


@pytest.mark.asyncio
async def test_suspended_agent_never_invokes_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,), agent_suspended=True
    )
    clear_calls()

    response, _ = await _call(client, fixture)
    assert response.status_code == 403, response.text
    assert calls() == []


@pytest.mark.asyncio
async def test_inactive_agent_never_invokes_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,), agent_active=False
    )
    clear_calls()

    response, _ = await _call(client, fixture)
    assert response.status_code == 403, response.text
    assert calls() == []


# --------------------------------------------------------------------------
# Policy evaluation and fail-closed behaviour
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_missing_policy_defaults_to_deny_and_never_invokes_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(test_session_factory)
    clear_calls()

    response, _ = await _call(client, fixture)
    assert response.status_code == 200, response.text
    assert response.json()["decision"] == "DENY"
    assert calls() == []


@pytest.mark.asyncio
async def test_deny_wins_over_allow_and_never_invokes_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """The ALLOW has the lower priority number, so ordering must not save it."""
    fixture = await _create_fixture(test_session_factory)
    await _add_policy(test_session_factory, fixture, effect=PolicyEffect.ALLOW, priority=1)
    await _add_policy(test_session_factory, fixture, effect=PolicyEffect.DENY, priority=99)
    clear_calls()

    response, _ = await _call(client, fixture)
    assert response.status_code == 200, response.text
    assert response.json()["decision"] == "DENY"
    assert calls() == []


@pytest.mark.asyncio
async def test_schema_violation_never_invokes_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    response, _ = await _call(client, fixture, arguments={"unexpected": "value"})
    assert response.status_code == 422, response.text
    assert calls() == []


@pytest.mark.asyncio
async def test_policy_without_immutable_revision_never_invokes_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,), with_policy_versions=False
    )
    clear_calls()

    response, _ = await _call(client, fixture)
    assert response.status_code == 503, response.text
    assert calls() == []


@pytest.mark.asyncio
async def test_policy_engine_exception_never_invokes_adapter(
    client: AsyncClient,
    test_session_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    def _explode(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("simulated policy engine fault")

    monkeypatch.setattr("app.gateway.router.evaluate_snapshots", _explode)
    response, _ = await _call(client, fixture)
    assert response.status_code == 503, response.text
    # A 503 deny is returned as an error body, not a decision body.
    assert response.json()["error"]["code"] == "POLICY_DENIED"
    assert calls() == []


@pytest.mark.asyncio
async def test_unregistered_adapter_executes_nothing(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """An authorized call to a tool with no server-side adapter must not run anything."""
    fixture = await _create_fixture(
        test_session_factory,
        policy_effects=(PolicyEffect.ALLOW,),
        adapter=f"matrix.absent.{uuid.uuid4().hex[:8]}",
    )
    clear_calls()

    response, _ = await _call(client, fixture)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["decision"] == "ALLOW"
    assert body["execution"]["status"] == "FAILED"
    assert body["execution"]["error_code"] == "ADAPTER_NOT_CONFIGURED"
    assert calls() == []


# --------------------------------------------------------------------------
# Approval binding and execution-time revalidation
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_pending_approval_never_invokes_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.PENDING_APPROVAL,)
    )
    clear_calls()

    response, _ = await _call(client, fixture)
    assert response.status_code == 200, response.text
    assert response.json()["decision"] == "REQUIRE_APPROVAL"
    assert response.json()["execution"] is None
    assert calls() == []

    approval_id = response.json()["approval"]["id"]
    replay, _ = await _call(client, fixture, approval_id=approval_id)
    assert replay.status_code == 409, replay.text
    assert replay.json()["error"]["code"] == "APPROVAL_NOT_EXECUTABLE"
    assert calls() == []


@pytest.mark.asyncio
async def test_approved_call_executes_once_and_replay_never_executes_again(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.PENDING_APPROVAL,)
    )
    clear_calls()

    first, request_id = await _call(client, fixture)
    approval_id = first.json()["approval"]["id"]
    assert calls() == []

    await _set_approval_status(test_session_factory, approval_id, ApprovalStatus.APPROVED)
    executed, _ = await _call(client, fixture, approval_id=approval_id, request_id=request_id)
    assert executed.status_code == 200, executed.text
    assert executed.json()["decision"] == "ALLOW"
    assert len(calls()) == 1, calls()

    replay, _ = await _call(client, fixture, approval_id=approval_id, request_id=request_id)
    assert replay.status_code == 409, replay.text
    assert replay.json()["error"]["code"] == "APPROVAL_ALREADY_EXECUTED"
    assert len(calls()) == 1, calls()


@pytest.mark.asyncio
async def test_modified_arguments_after_approval_never_invoke_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.PENDING_APPROVAL,)
    )
    clear_calls()

    first, request_id = await _call(client, fixture, arguments={"text": "approved-value"})
    approval_id = first.json()["approval"]["id"]
    await _set_approval_status(test_session_factory, approval_id, ApprovalStatus.APPROVED)

    tampered, _ = await _call(
        client,
        fixture,
        arguments={"text": "different-value"},
        approval_id=approval_id,
        request_id=request_id,
    )
    assert tampered.status_code == 409, tampered.text
    assert tampered.json()["error"]["code"] == "APPROVAL_BINDING_MISMATCH"
    assert calls() == []


@pytest.mark.asyncio
async def test_changed_resource_after_approval_never_invokes_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """An approval for tool A must not authorize tool B, even for the same agent."""
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.PENDING_APPROVAL,)
    )
    other_tool = await _add_tool(test_session_factory, fixture, effect=PolicyEffect.ALLOW)
    clear_calls()

    first, request_id = await _call(client, fixture)
    approval_id = first.json()["approval"]["id"]
    await _set_approval_status(test_session_factory, approval_id, ApprovalStatus.APPROVED)

    redirected, _ = await _call(
        client,
        fixture,
        tool_name=other_tool,
        approval_id=approval_id,
        request_id=request_id,
    )
    assert redirected.status_code == 409, redirected.text
    assert redirected.json()["error"]["code"] == "APPROVAL_BINDING_MISMATCH"
    assert calls() == []


@pytest.mark.asyncio
async def test_changed_request_id_after_approval_never_invokes_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.PENDING_APPROVAL,)
    )
    clear_calls()

    first, _ = await _call(client, fixture)
    approval_id = first.json()["approval"]["id"]
    await _set_approval_status(test_session_factory, approval_id, ApprovalStatus.APPROVED)

    replayed, _ = await _call(client, fixture, approval_id=approval_id)
    assert replayed.status_code == 409, replayed.text
    assert replayed.json()["error"]["code"] == "APPROVAL_BINDING_MISMATCH"
    assert calls() == []


@pytest.mark.asyncio
async def test_expired_approval_never_invokes_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.PENDING_APPROVAL,)
    )
    clear_calls()

    first, request_id = await _call(client, fixture)
    approval_id = first.json()["approval"]["id"]
    await _set_approval_status(
        test_session_factory, approval_id, ApprovalStatus.APPROVED, expires_in=-1
    )

    response, _ = await _call(client, fixture, approval_id=approval_id, request_id=request_id)
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "APPROVAL_EXPIRED"
    assert calls() == []


@pytest.mark.asyncio
async def test_rejected_approval_never_invokes_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.PENDING_APPROVAL,)
    )
    clear_calls()

    first, request_id = await _call(client, fixture)
    approval_id = first.json()["approval"]["id"]
    await _set_approval_status(test_session_factory, approval_id, ApprovalStatus.REJECTED)

    response, _ = await _call(client, fixture, approval_id=approval_id, request_id=request_id)
    assert response.status_code == 409, response.text
    assert response.json()["error"]["code"] == "APPROVAL_NOT_EXECUTABLE"
    assert calls() == []


@pytest.mark.asyncio
async def test_another_agents_approval_never_invokes_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """A second agent cannot spend an approval that belongs to the first."""
    owner = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.PENDING_APPROVAL,)
    )
    thief = await _create_fixture(test_session_factory)
    await _grant_existing_tool(
        test_session_factory, thief, tool_id=owner["tool_id"], effect=PolicyEffect.ALLOW
    )
    clear_calls()

    first, request_id = await _call(client, owner)
    approval_id = first.json()["approval"]["id"]
    await _set_approval_status(test_session_factory, approval_id, ApprovalStatus.APPROVED)

    stolen, _ = await _call(
        client,
        thief,
        tool_name=owner["tool_name"],
        approval_id=approval_id,
        request_id=request_id,
    )
    assert stolen.status_code == 404, stolen.text
    assert stolen.json()["error"]["code"] == "NOT_FOUND"
    assert calls() == []


@pytest.mark.asyncio
async def test_policy_flipped_to_deny_after_approval_never_invokes_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.PENDING_APPROVAL,)
    )
    clear_calls()

    first, request_id = await _call(client, fixture)
    approval_id = first.json()["approval"]["id"]
    await _set_approval_status(test_session_factory, approval_id, ApprovalStatus.APPROVED)

    await _add_policy(test_session_factory, fixture, effect=PolicyEffect.DENY, priority=1)

    response, _ = await _call(client, fixture, approval_id=approval_id, request_id=request_id)
    assert response.status_code == 200, response.text
    assert response.json()["decision"] == "DENY"
    assert calls() == []


@pytest.mark.asyncio
async def test_policy_revision_change_after_approval_never_invokes_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """A new immutable revision invalidates the approval bound to the old one."""
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.PENDING_APPROVAL,)
    )
    clear_calls()

    first, request_id = await _call(client, fixture)
    approval_id = first.json()["approval"]["id"]
    await _set_approval_status(test_session_factory, approval_id, ApprovalStatus.APPROVED)

    async with test_session_factory() as session:
        policy = await session.scalar(
            select(Policy).where(Policy.agent_id == uuid.UUID(fixture["agent_id"]))
        )
        assert policy is not None
        session.add(
            PolicyVersion(
                policy_id=policy.id,
                version_number=2,
                snapshot_json={**_snapshot(policy), "priority": 11},
                created_by_id=uuid.UUID(fixture["owner_id"]),
            )
        )
        await session.commit()

    response, _ = await _call(client, fixture, approval_id=approval_id, request_id=request_id)
    assert response.status_code == 409, response.text
    assert calls() == []


@pytest.mark.asyncio
async def test_concurrent_execution_of_one_approval_invokes_adapter_once(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.PENDING_APPROVAL,)
    )
    clear_calls()

    first, request_id = await _call(client, fixture)
    approval_id = first.json()["approval"]["id"]
    await _set_approval_status(test_session_factory, approval_id, ApprovalStatus.APPROVED)

    async def execute() -> int:
        response, _ = await _call(client, fixture, approval_id=approval_id, request_id=request_id)
        return int(response.status_code)

    statuses = sorted(await asyncio.gather(execute(), execute()))
    assert statuses == [200, 409], statuses
    assert len(calls()) == 1, calls()


# --------------------------------------------------------------------------
# Infrastructure failure must fail closed and stay auditable
# --------------------------------------------------------------------------


class _UnavailableRedis:
    """Stand-in for a Redis outage during the authorization phase."""

    async def incr(self, *args: Any, **kwargs: Any) -> int:
        raise RedisConnectionError("redis unavailable")

    async def expire(self, *args: Any, **kwargs: Any) -> None:
        raise RedisConnectionError("redis unavailable")


@pytest.mark.asyncio
async def test_redis_outage_during_authorization_denies_and_audits(
    client: AsyncClient,
    test_session_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    monkeypatch.setattr(redis_client, "_redis", _UnavailableRedis())
    response, request_id = await _call(client, fixture)
    assert response.status_code == 503, response.text
    assert response.json()["error"]["code"] == "DEPENDENCY_UNAVAILABLE"
    assert calls() == []

    events = await _dependency_events(test_session_factory, request_id)
    assert events, "a dependency outage must leave an audit trail"
    assert events[0].metadata_json["stage"] == "rate_limit"


@pytest.mark.asyncio
async def test_database_outage_during_tool_resolution_denies_and_audits(
    client: AsyncClient,
    test_session_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    async def _outage(*args: Any, **kwargs: Any) -> Tool:
        raise OperationalError("SELECT tools.id", {}, Exception("database unavailable"))

    monkeypatch.setattr("app.gateway.router.resolve_tool_for_agent", _outage)
    response, request_id = await _call(client, fixture)
    assert response.status_code == 503, response.text
    assert response.json()["error"]["code"] == "DEPENDENCY_UNAVAILABLE"
    assert calls() == []

    events = await _dependency_events(test_session_factory, request_id)
    assert events, "a dependency outage must leave an audit trail"
    assert events[0].metadata_json["stage"] == "tool_resolution"


# --------------------------------------------------------------------------
# MCP parity: the bridge must not be a laxer enforcement path
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_mcp_authorized_call_invokes_adapter_exactly_once(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    response, request_id = await _mcp_call(client, fixture)
    assert response.status_code == 200, response.text
    result = response.json()["result"]
    assert result["decision"] == "ALLOW"
    assert len(calls()) == 1, calls()
    assert calls()[0]["request_id"] == request_id


@pytest.mark.asyncio
async def test_mcp_denied_call_never_invokes_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.DENY,))
    clear_calls()

    response, _ = await _mcp_call(client, fixture)
    assert response.status_code == 200, response.text
    assert response.json()["result"]["decision"] == "DENY"
    assert calls() == []


@pytest.mark.asyncio
async def test_mcp_non_dict_arguments_are_rejected_not_silently_emptied(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """A permissive schema would otherwise execute with the caller's arguments discarded."""
    fixture = await _create_fixture(
        test_session_factory,
        policy_effects=(PolicyEffect.ALLOW,),
        tool_schema=PERMISSIVE_SCHEMA,
    )
    clear_calls()

    for malformed in ("not-an-object", ["text"], 7, True, None):
        response = await _mcp_rpc(
            client,
            fixture,
            {"name": fixture["tool_name"], "arguments": malformed},
        )
        assert response.status_code == 200, response.text
        assert response.json()["error"]["code"] == -32602, (malformed, response.text)

    assert calls() == []


@pytest.mark.asyncio
async def test_mcp_non_dict_context_cannot_strip_a_conditional_deny(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """The direct gateway rejects a non-object context; MCP must not quietly drop it.

    The DENY below only matches when ``context.env == 'production'``. Coercing a
    malformed context to ``{}`` removes the fact the DENY depends on, so the
    unconditional ALLOW would win and the adapter would run.
    """
    fixture = await _create_fixture(test_session_factory, tool_schema=PERMISSIVE_SCHEMA)
    await _add_policy(test_session_factory, fixture, effect=PolicyEffect.ALLOW, priority=20)
    await _add_policy(
        test_session_factory,
        fixture,
        effect=PolicyEffect.DENY,
        priority=10,
        conditions={"context.env": "production"},
    )
    clear_calls()

    well_formed, _ = await _call(client, fixture, body_extra={"context": {"env": "production"}})
    assert well_formed.json()["decision"] == "DENY", well_formed.text
    assert calls() == []

    for malformed in ("production", ["production"], 7, True):
        response = await _mcp_rpc(
            client,
            fixture,
            {
                "name": fixture["tool_name"],
                "arguments": {"text": "hello"},
                "context": malformed,
            },
        )
        assert response.status_code == 200, response.text
        assert response.json()["error"]["code"] == -32602, (malformed, response.text)

    assert calls() == []


@pytest.mark.asyncio
async def test_mcp_absent_arguments_and_context_still_default_to_empty(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """Omitting the keys is legitimate; sending the wrong type is not."""
    fixture = await _create_fixture(
        test_session_factory,
        policy_effects=(PolicyEffect.ALLOW,),
        tool_schema=PERMISSIVE_SCHEMA,
    )
    clear_calls()

    response = await _mcp_rpc(client, fixture, {"name": fixture["tool_name"]})
    assert response.status_code == 200, response.text
    assert response.json()["result"]["decision"] == "ALLOW"
    assert len(calls()) == 1, calls()
    assert calls()[0]["arguments"] == {}


@pytest.mark.asyncio
async def test_mcp_cannot_execute_with_a_foreign_agents_approval(
    client: AsyncClient, test_session_factory: Any
) -> None:
    owner = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.PENDING_APPROVAL,)
    )
    thief = await _create_fixture(test_session_factory)
    await _grant_existing_tool(
        test_session_factory, thief, tool_id=owner["tool_id"], effect=PolicyEffect.ALLOW
    )
    clear_calls()

    first, request_id = await _call(client, owner)
    approval_id = first.json()["approval"]["id"]
    await _set_approval_status(test_session_factory, approval_id, ApprovalStatus.APPROVED)

    response = await _mcp_rpc(
        client,
        thief,
        {
            "name": owner["tool_name"],
            "arguments": {"text": "hello"},
            "request_id": request_id,
            "approval_id": approval_id,
        },
    )
    assert response.status_code == 200, response.text
    assert response.json()["error"]["code"] == -32000, response.text
    assert calls() == []


@pytest.mark.asyncio
async def test_policy_simulation_never_invokes_an_adapter(
    client: AsyncClient,
    test_session_factory: Any,
    registered_test_admin: dict[str, object],
) -> None:
    """The dry-run endpoint must not be an alternate execution path."""
    login = await client.post(
        "/auth/login",
        json={
            "email": registered_test_admin["email"],
            "password": registered_test_admin["password"],
        },
    )
    assert login.status_code == 200, login.text
    csrf = {"X-CSRF-Token": login.json()["csrf_token"]}

    created = await client.post(
        "/api/v1/agents", json={"name": f"sim-{uuid.uuid4().hex[:8]}"}, headers=csrf
    )
    assert created.status_code == 201, created.text
    agent_id = created.json()["data"]["id"]

    tool = await client.post(
        "/api/v1/registry/tools",
        json={"name": f"sim.tool.{uuid.uuid4().hex[:8]}", "schema_json": PERMISSIVE_SCHEMA},
        headers=csrf,
    )
    assert tool.status_code == 201, tool.text
    tool_id = tool.json()["id"]
    await client.put(
        f"/api/v1/registry/agents/{agent_id}/tools", json={"tool_ids": [tool_id]}, headers=csrf
    )
    async with test_session_factory() as session:
        await session.execute(
            update(Tool).where(Tool.id == uuid.UUID(tool_id)).values(adapter=ADAPTER_NAME)
        )
        await session.commit()
    clear_calls()

    simulated = await client.post(
        "/api/v1/policies/simulate",
        json={"agent_id": agent_id, "tool_id": tool_id, "arguments": {"text": "hello"}},
        headers=csrf,
    )
    assert simulated.status_code == 200, simulated.text
    body = simulated.json()
    assert body["simulated"] is True
    assert body["executed"] is False
    assert calls() == []
