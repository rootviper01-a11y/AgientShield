"""Approval workflow authorization and concurrency regressions."""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select, update

from app.core.security import hash_password
from app.models.approval_request import ApprovalRequest
from app.models.organization import Organization
from app.models.security_event import SecurityEvent
from app.models.tool import Tool
from app.models.user import Role, RolePermission, User, UserRole


async def _login(client: AsyncClient, admin: dict[str, object]) -> dict[str, str]:
    response = await client.post(
        "/auth/login",
        json={"email": admin["email"], "password": admin["password"]},
    )
    assert response.status_code == 200, response.text
    return {"X-CSRF-Token": response.json()["csrf_token"]}


async def _setup(client: AsyncClient, csrf: dict[str, str]) -> dict[str, str]:
    suffix = uuid.uuid4().hex[:8]
    agent_name = f"appr-agent-{suffix}"
    tool_name = f"appr.tool.{suffix}"

    created_agent = await client.post("/api/v1/agents", json={"name": agent_name}, headers=csrf)
    assert created_agent.status_code == 201, created_agent.text
    agent_id = created_agent.json()["data"]["id"]
    api_key = created_agent.json()["api_key"]

    created_tool = await client.post(
        "/api/v1/registry/tools",
        json={
            "name": tool_name,
            "schema_json": {
                "type": "object",
                "properties": {"value": {"type": "string"}},
                "additionalProperties": False,
            },
        },
        headers=csrf,
    )
    assert created_tool.status_code == 201, created_tool.text
    tool_id = created_tool.json()["id"]

    associated = await client.put(
        f"/api/v1/registry/agents/{agent_id}/tools",
        json={"tool_ids": [tool_id]},
        headers=csrf,
    )
    assert associated.status_code == 200, associated.text

    policy = await client.post(
        "/api/v1/policies",
        json={
            "name": f"appr-policy-{suffix}",
            "type": "ABAC",
            "effect": "REQUIRE_APPROVAL",
            "priority": 10,
            "conditions_json": None,
            "tool_id": tool_id,
            "agent_id": agent_id,
        },
        headers=csrf,
    )
    assert policy.status_code == 201, policy.text

    return {
        "agent_id": agent_id,
        "api_key": api_key,
        "tool_id": tool_id,
        "tool_name": tool_name,
    }


@pytest.mark.asyncio
async def test_approval_rejection_prevents_execution(
    client: AsyncClient, registered_test_admin: dict[str, object]
) -> None:
    csrf = await _login(client, registered_test_admin)
    setup = await _setup(client, csrf)
    headers = {"X-Agent-ID": setup["agent_id"], "X-Agent-API-Key": setup["api_key"]}

    rid = f"req-{uuid.uuid4().hex[:12]}"
    first = await client.post(
        "/gateway/v1/tool-call",
        json={"tool_name": setup["tool_name"], "arguments": {"value": "x"}, "request_id": rid},
        headers=headers,
    )
    assert first.status_code == 200
    assert first.json()["decision"] == "REQUIRE_APPROVAL"
    approval_id = first.json()["approval"]["id"]

    reject = await client.post(
        f"/api/v1/approvals/{approval_id}/reject",
        json={"note": "not allowed"},
        headers=csrf,
    )
    assert reject.status_code == 200, reject.text
    assert reject.json()["status"] == "REJECTED"

    executed = await client.post(
        "/gateway/v1/tool-call",
        json={
            "tool_name": setup["tool_name"],
            "arguments": {"value": "x"},
            "request_id": rid,
            "approval_id": approval_id,
        },
        headers=headers,
    )
    assert executed.status_code == 409
    assert executed.json()["error"]["code"] == "APPROVAL_NOT_EXECUTABLE"


@pytest.mark.asyncio
async def test_approval_requires_authorized_reviewer(
    client: AsyncClient,
    registered_test_user: dict[str, object],
    registered_test_admin: dict[str, object],
) -> None:
    admin_csrf = await _login(client, registered_test_admin)
    setup = await _setup(client, admin_csrf)
    headers = {"X-Agent-ID": setup["agent_id"], "X-Agent-API-Key": setup["api_key"]}
    rid = f"req-{uuid.uuid4().hex[:12]}"
    first = await client.post(
        "/gateway/v1/tool-call",
        json={"tool_name": setup["tool_name"], "arguments": {"value": "x"}, "request_id": rid},
        headers=headers,
    )
    assert first.status_code == 200
    approval_id = first.json()["approval"]["id"]

    await _login(client, registered_test_user)
    response = await client.post(
        f"/api/v1/approvals/{approval_id}/approve",
        json={"note": "self-approve"},
        headers={"X-CSRF-Token": "invalid"},
    )
    assert response.status_code in (401, 403)


@pytest.mark.asyncio
async def test_concurrent_approval_execution_is_serialized(
    client: AsyncClient,
    registered_test_admin: dict[str, object],
    test_session_factory,
) -> None:
    csrf = await _login(client, registered_test_admin)
    setup = await _setup(client, csrf)

    # Configure the controlled echo adapter directly in the test DB.
    async with test_session_factory() as session:
        tool_id = __import__("uuid").UUID(setup["tool_id"])
        await session.execute(update(Tool).where(Tool.id == tool_id).values(adapter="echo"))
        await session.commit()

    headers = {"X-Agent-ID": setup["agent_id"], "X-Agent-API-Key": setup["api_key"]}
    rid = f"req-{uuid.uuid4().hex[:12]}"
    first = await client.post(
        "/gateway/v1/tool-call",
        json={"tool_name": setup["tool_name"], "arguments": {"value": "x"}, "request_id": rid},
        headers=headers,
    )
    assert first.status_code == 200
    approval_id = first.json()["approval"]["id"]

    approve = await client.post(
        f"/api/v1/approvals/{approval_id}/approve",
        json={"note": "ok"},
        headers=csrf,
    )
    assert approve.status_code == 200, approve.text

    async def execute() -> int:
        r = await client.post(
            "/gateway/v1/tool-call",
            json={
                "tool_name": setup["tool_name"],
                "arguments": {"value": "x"},
                "request_id": rid,
                "approval_id": approval_id,
            },
            headers=headers,
        )
        return r.status_code

    a, b = await asyncio.gather(execute(), execute())
    assert sorted([a, b]) == [200, 409]


async def _shared_organization(factory: Any, admin_id: uuid.UUID) -> uuid.UUID:
    """
    Move the fixture administrator into a tenant.

    Why: approval visibility is scoped by organization when the reviewer has one
    and by direct ownership when they do not, so two *different* humans can only
    race for the same request if they share a tenant. Without this the second
    reviewer gets HTTP 404 and the test proves nothing about concurrency.
    """
    async with factory() as session:
        organization = Organization(name=f"TEST reviewers {uuid.uuid4().hex[:8]}")
        session.add(organization)
        await session.flush()
        await session.execute(
            update(User).where(User.id == admin_id).values(organization_id=organization.id)
        )
        organization_id = organization.id
        await session.commit()
    return organization_id


async def _reviewer(factory: Any, *, label: str, organization_id: uuid.UUID) -> dict[str, str]:
    """A second, distinct approver in the same tenant so two humans can race."""
    suffix = uuid.uuid4().hex[:8]
    email = f"reviewer-{label}-{uuid.uuid4().hex}@example.com"
    password = "Reviewer-Test-Password-987!"
    async with factory() as session:
        role = Role(name=f"rev_{label}_{suffix}", description="TEST fixture")
        user = User(
            email=email,
            pw_hash=hash_password(password),
            full_name=f"TEST {label} reviewer",
            organization_id=organization_id,
        )
        session.add_all([role, user])
        await session.flush()
        user_id = user.id
        session.add(UserRole(user_id=user_id, role_id=role.id))
        for resource, permission in (
            ("approvals", "read"),
            ("approvals", "approve"),
            ("approvals", "reject"),
        ):
            session.add(RolePermission(role_id=role.id, resource=resource, permission=permission))
        await session.commit()
    return {"user_id": str(user_id), "email": email, "password": password}


@asynccontextmanager
async def second_client() -> AsyncIterator[AsyncClient]:
    """A separate HTTP session; cookies (and DB connections) are per-client."""
    from app.main import app

    async with AsyncClient(
        transport=ASGITransport(app=app, client=("127.0.0.1", 54321)),
        base_url="http://test",
    ) as ac:
        yield ac


async def _pending_approval(client: AsyncClient, csrf: dict[str, str]) -> dict[str, Any]:
    setup = await _setup(client, csrf)
    headers = {"X-Agent-ID": setup["agent_id"], "X-Agent-API-Key": setup["api_key"]}
    rid = f"req-{uuid.uuid4().hex[:12]}"
    first = await client.post(
        "/gateway/v1/tool-call",
        json={"tool_name": setup["tool_name"], "arguments": {"value": "x"}, "request_id": rid},
        headers=headers,
    )
    assert first.status_code == 200, first.text
    assert first.json()["decision"] == "REQUIRE_APPROVAL"
    return {**setup, "approval_id": first.json()["approval"]["id"], "request_id": rid}


async def _wait_until(flag: dict[str, bool], key: str, *, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while not flag[key]:
        if time.monotonic() > deadline:
            raise AssertionError(f"review request never reached {key!r}")
        await asyncio.sleep(0.01)


@asynccontextmanager
async def _one_slow_review(monkeypatch: pytest.MonkeyPatch) -> AsyncIterator[dict[str, bool]]:
    """
    Widen exactly one review request's read-check-write window.

    Why: two ASGI requests fired with ``gather`` serialise on the test event loop,
    so the loser sees the committed status even with no locking at all - a
    concurrency test written that way passes against broken code. Parking the
    first request after it mutates the row but before it commits puts the second
    reviewer's read inside the race window, which only a real lock can close.
    """
    from app.api import console

    original = console.append_security_event
    state = {"armed": False, "parked": False}

    async def instrumented(*args: Any, **kwargs: Any) -> Any:
        if state["armed"]:
            state["armed"] = False
            state["parked"] = True
            await asyncio.sleep(0.4)
        return await original(*args, **kwargs)

    monkeypatch.setattr(console, "append_security_event", instrumented)
    yield state


@pytest.mark.asyncio
async def test_two_reviewers_cannot_both_decide_the_same_approval(
    client: AsyncClient,
    registered_test_admin: dict[str, object],
    test_session_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exactly one terminal transition may win; the row lock makes it so."""
    csrf = await _login(client, registered_test_admin)
    organization_id = await _shared_organization(
        test_session_factory, uuid.UUID(str(registered_test_admin["id"]))
    )
    pending = await _pending_approval(client, csrf)
    other = await _reviewer(test_session_factory, label="second", organization_id=organization_id)

    async with second_client() as reviewer_client, _one_slow_review(monkeypatch) as gate:
        csrf_b = await _login(reviewer_client, other)  # type: ignore[arg-type]
        gate["armed"] = True
        winner_task = asyncio.create_task(
            client.post(
                f"/api/v1/approvals/{pending['approval_id']}/approve",
                json={"note": "first reviewer"},
                headers=csrf,
            )
        )
        await _wait_until(gate, "parked")
        loser = await reviewer_client.post(
            f"/api/v1/approvals/{pending['approval_id']}/reject",
            json={"note": "second reviewer"},
            headers=csrf_b,
        )
        winner = await winner_task

    assert (winner.status_code, loser.status_code) == (200, 409), (winner.text, loser.text)
    # The global handler answers with the redacted error envelope, so the status
    # code is the whole contract: 409 = "this request is already decided".
    assert loser.json()["error"]["code"] == "HTTP_ERROR"

    async with test_session_factory() as session:
        stored = await session.scalar(
            select(ApprovalRequest).where(ApprovalRequest.id == uuid.UUID(pending["approval_id"]))
        )
        assert stored is not None
        assert stored.status.value == winner.json()["status"]
        assert stored.reviewed_by_id == uuid.UUID(winner.json()["reviewed_by_id"])
        assert stored.review_note == winner.json()["review_note"]

        decisions = (
            await session.scalars(
                select(SecurityEvent).where(
                    SecurityEvent.metadata_json["approval_id"].astext == pending["approval_id"],
                    SecurityEvent.event_type.in_(["APPROVAL_APPROVED", "APPROVAL_REJECTED"]),
                )
            )
        ).all()
        assert len(decisions) == 1, [event.event_type for event in decisions]


@pytest.mark.asyncio
async def test_concurrent_duplicate_approvals_record_one_decision(
    client: AsyncClient,
    registered_test_admin: dict[str, object],
    test_session_factory: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two identical approve calls must not double-write the audit trail."""
    csrf = await _login(client, registered_test_admin)
    organization_id = await _shared_organization(
        test_session_factory, uuid.UUID(str(registered_test_admin["id"]))
    )
    pending = await _pending_approval(client, csrf)
    other = await _reviewer(test_session_factory, label="twin", organization_id=organization_id)

    async with second_client() as reviewer_client, _one_slow_review(monkeypatch) as gate:
        csrf_b = await _login(reviewer_client, other)  # type: ignore[arg-type]
        gate["armed"] = True
        first_task = asyncio.create_task(
            client.post(
                f"/api/v1/approvals/{pending['approval_id']}/approve",
                json={"note": "alpha"},
                headers=csrf,
            )
        )
        await _wait_until(gate, "parked")
        second = await reviewer_client.post(
            f"/api/v1/approvals/{pending['approval_id']}/approve",
            json={"note": "beta"},
            headers=csrf_b,
        )
        first = await first_task

    assert (first.status_code, second.status_code) == (200, 409), (first.text, second.text)
    async with test_session_factory() as session:
        approved = (
            await session.scalars(
                select(SecurityEvent).where(SecurityEvent.event_type == "APPROVAL_APPROVED")
            )
        ).all()
        mine = [
            event
            for event in approved
            if event.metadata_json.get("approval_id") == pending["approval_id"]
        ]
        assert len(mine) == 1


@pytest.mark.asyncio
async def test_expired_approval_is_closed_without_review(
    client: AsyncClient,
    registered_test_admin: dict[str, object],
    test_session_factory: Any,
) -> None:
    """
    Documented closure paths.

    There is no agent-facing ``cancel`` verb: a pending request ends by reviewer
    decision or by ``expires_at`` elapsing, after which the gateway refuses it
    (``APPROVAL_NOT_EXECUTABLE``) and reviewers get HTTP 409. Reject-with-note is
    the operator's withdrawal path.
    """
    csrf = await _login(client, registered_test_admin)
    pending = await _pending_approval(client, csrf)

    async with test_session_factory() as session:
        await session.execute(
            update(ApprovalRequest)
            .where(ApprovalRequest.id == uuid.UUID(pending["approval_id"]))
            .values(expires_at=datetime(2000, 1, 1, tzinfo=UTC))
        )
        await session.commit()

    refused = await client.post(
        f"/api/v1/approvals/{pending['approval_id']}/approve",
        json={"note": "too late"},
        headers=csrf,
    )
    assert refused.status_code == 409, refused.text
    # The global handler answers with the redacted error envelope, not `detail`.
    assert refused.json()["error"]["code"] == "HTTP_ERROR"

    replay = await client.post(
        "/gateway/v1/tool-call",
        json={
            "tool_name": pending["tool_name"],
            "arguments": {"value": "x"},
            "request_id": pending["request_id"],
            "approval_id": pending["approval_id"],
        },
        headers={"X-Agent-ID": pending["agent_id"], "X-Agent-API-Key": pending["api_key"]},
    )
    assert replay.status_code in (401, 403, 409), replay.text
