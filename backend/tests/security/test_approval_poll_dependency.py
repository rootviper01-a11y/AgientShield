"""Approval-poll dependency handling (STEP 3 TASK 2).

``GET /gateway/v1/approval/{id}`` is read-only, but it shares the gateway's Redis
rate limiter. Before this fix a Redis outage surfaced as an unstructured 500 with no
audit row. These tests drive the real route and assert the response, the persisted
audit event, and that the route can never execute an adapter.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import select

from app.core import redis_client
from app.models.approval_request import ApprovalRequest, ApprovalStatus
from app.models.policy import PolicyEffect
from app.models.security_event import SecurityEvent
from tests.recording_adapter import calls, clear_calls
from tests.security.test_gateway_flow import _call, _create_fixture


class _UnavailableRedis:
    async def incr(self, *args: Any, **kwargs: Any) -> int:
        raise RedisConnectionError("redis unavailable")

    async def expire(self, *args: Any, **kwargs: Any) -> None:
        raise RedisConnectionError("redis unavailable")


def _headers(fixture: dict[str, Any]) -> dict[str, str]:
    return {
        "X-Agent-ID": fixture["agent_id"],
        "X-Agent-API-Key": fixture["raw_key"],
    }


async def _pending_approval(client: AsyncClient, fixture: dict[str, Any]) -> str:
    response, _ = await _call(client, fixture)
    assert response.status_code == 200, response.text
    return str(response.json()["approval"]["id"])


async def _dependency_events(factory: Any, stage: str) -> list[SecurityEvent]:
    async with factory() as session:
        events = (
            await session.scalars(
                select(SecurityEvent).where(
                    SecurityEvent.event_type == "GATEWAY_DEPENDENCY_UNAVAILABLE"
                )
            )
        ).all()
    return [event for event in events if event.metadata_json.get("stage") == stage]


@pytest.mark.asyncio
async def test_approval_poll_succeeds_when_redis_is_available(
    client: AsyncClient, test_session_factory: Any
) -> None:
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.PENDING_APPROVAL,)
    )
    approval_id = await _pending_approval(client, fixture)
    clear_calls()

    response = await client.get(f"/gateway/v1/approval/{approval_id}", headers=_headers(fixture))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["approval"]["status"] == ApprovalStatus.PENDING.value
    assert body["can_execute"] is False
    assert calls() == []


@pytest.mark.asyncio
async def test_approval_poll_redis_outage_denies_and_audits(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.PENDING_APPROVAL,)
    )
    approval_id = await _pending_approval(client, fixture)
    clear_calls()

    monkeypatch.setattr(redis_client, "_redis", _UnavailableRedis())
    response = await client.get(f"/gateway/v1/approval/{approval_id}", headers=_headers(fixture))
    assert response.status_code == 503, response.text
    assert response.json()["error"]["code"] == "DEPENDENCY_UNAVAILABLE"
    assert calls() == []

    events = await _dependency_events(test_session_factory, "approval_poll")
    assert events, "a dependency outage must leave an audit trail"
    assert events[0].severity == "HIGH"


@pytest.mark.asyncio
async def test_approval_poll_outage_does_not_leak_internal_redis_details(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.PENDING_APPROVAL,)
    )
    approval_id = await _pending_approval(client, fixture)

    monkeypatch.setattr(redis_client, "_redis", _UnavailableRedis())
    response = await client.get(f"/gateway/v1/approval/{approval_id}", headers=_headers(fixture))
    text = response.text.lower()
    for leak in ("redis", "traceback", "connectionerror", "localhost", "6380", "password"):
        assert leak not in text, f"internal detail leaked: {leak}"


@pytest.mark.asyncio
async def test_approved_poll_never_executes_the_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """Even a fully approved, executable approval cannot run a tool from this route."""
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.PENDING_APPROVAL,)
    )
    approval_id = await _pending_approval(client, fixture)
    async with test_session_factory() as session:
        approval = await session.get(ApprovalRequest, uuid.UUID(approval_id))
        assert approval is not None
        approval.status = ApprovalStatus.APPROVED
        await session.commit()
    clear_calls()

    response = await client.get(f"/gateway/v1/approval/{approval_id}", headers=_headers(fixture))
    assert response.status_code == 200, response.text
    assert response.json()["can_execute"] is True
    assert calls() == [], "the read-only poll route must never invoke an adapter"


@pytest.mark.asyncio
async def test_approval_poll_outage_still_requires_authentication(
    client: AsyncClient, test_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.PENDING_APPROVAL,)
    )
    approval_id = await _pending_approval(client, fixture)
    clear_calls()

    monkeypatch.setattr(redis_client, "_redis", _UnavailableRedis())
    response = await client.get(f"/gateway/v1/approval/{approval_id}")
    assert response.status_code == 401
    assert calls() == []
