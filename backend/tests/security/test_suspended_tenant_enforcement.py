"""Suspended-tenant enforcement across every entry point.

A suspended organization must fail closed everywhere its identity is trusted:
the console (``require_permission``), the direct gateway and the MCP bridge
(``authenticate_agent``). The security invariant from the STEP 6 brief is pinned
here with adapter call counts - a denied call reaches the controlled adapter
ZERO times, an authorized call reaches it exactly ONCE - and activation restores
service without re-provisioning anything.

These tests reuse the gateway fixture/call helpers and the real MCP client
session so the suspended path is exercised over the same transport the server
actually speaks, not a hand-built dispatch dictionary.
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select, update

from app.core.security import hash_password
from app.models.agent import Agent
from app.models.organization import Organization, OrganizationStatus
from app.models.policy import PolicyEffect
from app.models.user import Role, RolePermission, User, UserRole
from tests.mcp_harness import McpClientSession
from tests.recording_adapter import calls, clear_calls
from tests.security.test_gateway_flow import _audit_events, _call, _create_fixture

_PASSWORD = "Tenant-Enforcement-Test-654!"

_CONSOLE_PERMISSIONS = (
    ("agents", "read"),
    ("agents", "create"),
    ("users", "read"),
    ("organizations", "read"),
)


async def _new_org(
    factory: Any, status: OrganizationStatus = OrganizationStatus.ACTIVE
) -> uuid.UUID:
    async with factory() as session:
        organization = Organization(name=f"TEST enforcement {uuid.uuid4().hex}", status=status)
        session.add(organization)
        await session.commit()
        return organization.id


async def _set_status(factory: Any, org_id: uuid.UUID, status: OrganizationStatus) -> None:
    async with factory() as session:
        await session.execute(
            update(Organization).where(Organization.id == org_id).values(status=status)
        )
        await session.commit()


async def _tenant_admin(
    factory: Any,
    org_id: uuid.UUID,
    *,
    permissions: tuple[tuple[str, str], ...] = _CONSOLE_PERMISSIONS,
) -> dict[str, str]:
    suffix = uuid.uuid4().hex
    email = f"enf-{suffix}@example.com"
    async with factory() as session:
        role = Role(name=f"enf_{suffix[:12]}", description="TEST FIXTURE")
        user = User(
            email=email,
            pw_hash=hash_password(_PASSWORD),
            full_name="TEST enforcement admin",
            organization_id=org_id,
        )
        session.add_all([role, user])
        await session.flush()
        session.add(UserRole(user_id=user.id, role_id=role.id))
        for resource, permission in permissions:
            session.add(RolePermission(role_id=role.id, resource=resource, permission=permission))
        await session.commit()
        return {"user_id": str(user.id), "email": email}


async def _login(client: AsyncClient, email: str, password: str = _PASSWORD) -> dict[str, str]:
    response = await client.post("/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200, response.text
    return {"X-CSRF-Token": response.json()["csrf_token"]}


async def _super_login(client: AsyncClient, admin: dict[str, Any]) -> dict[str, str]:
    return await _login(client, str(admin["email"]), str(admin["password"]))


@pytest.mark.asyncio
async def test_suspended_tenant_gateway_call_never_reaches_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    org = await _new_org(test_session_factory)
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,), organization_id=org
    )

    # ACTIVE baseline: an authorized call reaches the adapter exactly once.
    clear_calls()
    allowed, _ = await _call(client, fixture)
    assert allowed.status_code == 200, allowed.text
    assert allowed.json()["decision"] == "ALLOW"
    assert len(calls()) == 1

    # Suspended: the same call is refused before execution and the adapter is never invoked.
    clear_calls()
    await _set_status(test_session_factory, org, OrganizationStatus.SUSPENDED)
    denied, request_id = await _call(client, fixture)
    assert denied.status_code == 403, denied.text
    assert denied.json()["error"]["code"] == "TENANT_SUSPENDED"
    assert calls() == [], "a suspended tenant must not reach the adapter"

    # The refusal is audited fail-closed and attributed to the verified agent.
    events = await _audit_events(test_session_factory, request_id, "GATEWAY_AUTH_FAILED")
    assert any(
        event.metadata_json.get("reason") == "TENANT_SUSPENDED"
        and event.agent_id == uuid.UUID(fixture["agent_id"])
        for event in events
    ), "suspended-tenant gateway denial must be audited"

    # Activation restores service: the authorized call reaches the adapter exactly once again.
    clear_calls()
    await _set_status(test_session_factory, org, OrganizationStatus.ACTIVE)
    restored, _ = await _call(client, fixture)
    assert restored.status_code == 200, restored.text
    assert restored.json()["decision"] == "ALLOW"
    assert len(calls()) == 1


@pytest.mark.asyncio
async def test_suspended_tenant_mcp_call_never_reaches_adapter(
    client: AsyncClient, test_session_factory: Any
) -> None:
    org = await _new_org(test_session_factory)
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,), organization_id=org
    )
    session = McpClientSession(
        client,
        agent_id=fixture["agent_id"],
        api_key=fixture["raw_key"],
        extra_headers={"X-Forwarded-For": fixture["source_ip"]},
    )

    clear_calls()
    allowed = await session.call_tool(fixture["tool_name"], {"text": "hello"})
    assert not allowed.is_error, allowed.raw_text
    assert allowed.result["decision"] == "ALLOW"
    assert len(calls()) == 1

    clear_calls()
    await _set_status(test_session_factory, org, OrganizationStatus.SUSPENDED)
    denied = await session.call_tool(fixture["tool_name"], {"text": "hello"})
    # The bridge keeps authorization failures inside the JSON-RPC envelope at HTTP 200.
    assert denied.is_error, denied.raw_text
    assert denied.error_code == -32000, denied.raw_text
    assert "TENANT_SUSPENDED" in denied.raw_text
    assert calls() == [], "a suspended tenant must not reach the adapter over MCP"

    clear_calls()
    await _set_status(test_session_factory, org, OrganizationStatus.ACTIVE)
    restored = await session.call_tool(fixture["tool_name"], {"text": "hello"})
    assert not restored.is_error, restored.raw_text
    assert restored.result["decision"] == "ALLOW"
    assert len(calls()) == 1


@pytest.mark.asyncio
async def test_suspended_tenant_console_operations_are_denied(
    client: AsyncClient, registered_test_admin: dict[str, Any], test_session_factory: Any
) -> None:
    # The platform operator gets its own client/cookie jar so logging in as
    # super_admin cannot overwrite the tenant member's session cookie - otherwise
    # the "tenant" requests below would silently authenticate as super_admin and
    # bypass the suspension check.
    from app.main import app as fastapi_app

    org = await _new_org(test_session_factory)
    admin = await _tenant_admin(test_session_factory, org)
    csrf = await _login(client, admin["email"])

    baseline = await client.get("/api/v1/agents", headers=csrf)
    assert baseline.status_code == 200, baseline.text

    async with AsyncClient(
        transport=ASGITransport(app=fastapi_app, client=("127.0.0.1", 12345)),
        base_url="http://test",
    ) as operator:
        super_csrf = await _super_login(operator, registered_test_admin)
        suspended = await operator.post(
            f"/api/v1/organizations/{org}/suspend",
            json={"reason": "TEST enforcement"},
            headers=super_csrf,
        )
        assert suspended.status_code == 200, suspended.text
        assert suspended.json()["status"] == "SUSPENDED", suspended.text

        async with test_session_factory() as session:
            persisted = await session.scalar(
                select(Organization.status).where(Organization.id == org)
            )
            bound = await session.scalar(
                select(User.organization_id).where(User.id == uuid.UUID(admin["user_id"]))
            )
        assert persisted == OrganizationStatus.SUSPENDED, persisted
        assert bound == org, (bound, org)

        # super_admin is a platform operator, not a tenant member: suspension does not gate it.
        super_agents = await operator.get("/api/v1/agents", headers=super_csrf)
        assert super_agents.status_code == 200, super_agents.text

        # The tenant member's own session is refused on every resource operation.
        blocked_name = f"TEST blocked agent {uuid.uuid4().hex[:8]}"
        attempts = (
            ("GET", "/api/v1/agents", None),
            ("POST", "/api/v1/agents", {"name": blocked_name}),
            ("GET", "/api/v1/users", None),
            ("GET", f"/api/v1/organizations/{org}", None),
        )
        for method, path, body in attempts:
            response = (
                await client.request(method, path, json=body, headers=csrf)
                if body is not None
                else await client.request(method, path, headers=csrf)
            )
            assert response.status_code == 403, (path, response.text)
            assert response.json()["error"]["code"] == "TENANT_SUSPENDED", (path, response.text)

        async with test_session_factory() as session:
            created = int(
                await session.scalar(
                    select(func.count()).select_from(Agent).where(Agent.name == blocked_name)
                )
                or 0
            )
        assert created == 0, "a suspended tenant must not create resources"

        activated = await operator.post(f"/api/v1/organizations/{org}/activate", headers=super_csrf)
        assert activated.status_code == 200, activated.text

    # Activation restores the tenant member's access without re-provisioning.
    restored = await client.get("/api/v1/agents", headers=csrf)
    assert restored.status_code == 200, restored.text


@pytest.mark.asyncio
async def test_concurrent_multi_tenant_requests_isolate_suspension(
    client: AsyncClient, test_session_factory: Any
) -> None:
    suspended_org = await _new_org(test_session_factory, OrganizationStatus.SUSPENDED)
    active_org = await _new_org(test_session_factory, OrganizationStatus.ACTIVE)
    blocked = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,), organization_id=suspended_org
    )
    permitted = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,), organization_id=active_org
    )

    clear_calls()
    denied_result, allowed_result = await asyncio.gather(
        _call(client, blocked), _call(client, permitted)
    )
    denied_response, _ = denied_result
    allowed_response, _ = allowed_result

    assert denied_response.status_code == 403, denied_response.text
    assert denied_response.json()["error"]["code"] == "TENANT_SUSPENDED"
    assert allowed_response.status_code == 200, allowed_response.text
    assert allowed_response.json()["decision"] == "ALLOW"

    recorded = calls()
    assert [c for c in recorded if c["agent_id"] == blocked["agent_id"]] == []
    assert len([c for c in recorded if c["agent_id"] == permitted["agent_id"]]) == 1


@pytest.mark.asyncio
async def test_organizationless_agent_is_unaffected_by_tenant_suspension(
    client: AsyncClient, test_session_factory: Any
) -> None:
    # A suspended tenant exists, but this agent belongs to no organization.
    await _new_org(test_session_factory, OrganizationStatus.SUSPENDED)
    fixture = await _create_fixture(
        test_session_factory, policy_effects=(PolicyEffect.ALLOW,), organization_id=None
    )

    clear_calls()
    response, _ = await _call(client, fixture)
    assert response.status_code == 200, response.text
    assert response.json()["decision"] == "ALLOW"
    assert len(calls()) == 1
