"""Cross-tenant (organization) isolation for policies and approvals.

Every administrative read/write path scopes by ``organization_id``. These tests
assert that scope with two real tenants: tenant B must not be able to see,
read, change, simulate against, or review tenant A's records - and a failed
lookup must look exactly like a missing record so the API cannot be used to
enumerate other tenants' identifiers.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.core.security import hash_password
from app.models.organization import Organization
from app.models.user import Role, RolePermission, User, UserRole

_PASSWORD = "Tenant-Isolation-Test-987!"


async def _tenant(
    factory: Any,
    *,
    label: str,
    permissions: tuple[tuple[str, str], ...],
) -> dict[str, str]:
    """Create an organization plus one admin who belongs only to it."""
    suffix = uuid.uuid4().hex
    email = f"{label}-{suffix}@example.com"
    async with factory() as session:
        organization = Organization(name=f"TEST org {label} {suffix}")
        role = Role(name=f"test_{label}_role_{suffix}", description=f"TEST fixture: {label}")
        user = User(
            email=email,
            pw_hash=hash_password(_PASSWORD),
            full_name=f"TEST {label} admin",
        )
        session.add_all([organization, role, user])
        await session.flush()
        organization_id = organization.id
        user_id = user.id
        session.add(UserRole(user_id=user_id, role_id=role.id))
        for resource, permission in permissions:
            session.add(RolePermission(role_id=role.id, resource=resource, permission=permission))
        await session.commit()
    return {
        "organization_id": str(organization_id),
        "user_id": str(user_id),
        "email": email,
        "password": _PASSWORD,
    }


async def _login(client: AsyncClient, tenant: dict[str, str]) -> dict[str, str]:
    response = await client.post(
        "/auth/login",
        json={"email": tenant["email"], "password": tenant["password"]},
    )
    assert response.status_code == 200, response.text
    return {"X-CSRF-Token": response.json()["csrf_token"]}


_ADMIN_PERMISSIONS = (
    ("agents", "create"),
    ("agents", "read"),
    ("agents", "update"),
    ("tools", "create"),
    ("tools", "read"),
    ("tools", "update"),
    ("policies", "create"),
    ("policies", "read"),
    ("policies", "update"),
    ("policies", "simulate"),
    ("approvals", "read"),
    ("approvals", "approve"),
    ("approvals", "reject"),
)


async def _owned_resources(client: AsyncClient, csrf: dict[str, str]) -> dict[str, str]:
    """Create an agent + tool + approval-required policy belonging to the caller."""
    suffix = uuid.uuid4().hex[:8]
    agent_res = await client.post(
        "/api/v1/agents", json={"name": f"iso-agent-{suffix}"}, headers=csrf
    )
    assert agent_res.status_code == 201, agent_res.text
    payload = agent_res.json()

    tool_res = await client.post(
        "/api/v1/registry/tools",
        json={
            "name": f"iso.tool.{suffix}",
            "schema_json": {
                "type": "object",
                "properties": {"value": {"type": "string"}},
                "additionalProperties": False,
            },
        },
        headers=csrf,
    )
    assert tool_res.status_code == 201, tool_res.text
    tool_id = tool_res.json()["id"]

    link = await client.put(
        f"/api/v1/registry/agents/{payload['data']['id']}/tools",
        json={"tool_ids": [tool_id]},
        headers=csrf,
    )
    assert link.status_code == 200, link.text

    policy_res = await client.post(
        "/api/v1/policies",
        json={
            "name": f"iso-policy-{suffix}",
            "type": "ABAC",
            "effect": "REQUIRE_APPROVAL",
            "priority": 10,
            "tool_id": tool_id,
            "agent_id": payload["data"]["id"],
        },
        headers=csrf,
    )
    assert policy_res.status_code == 201, policy_res.text
    return {
        "agent_id": payload["data"]["id"],
        "api_key": payload["api_key"],
        "tool_id": tool_id,
        "tool_name": f"iso.tool.{suffix}",
        "policy_id": policy_res.json()["id"],
    }


@pytest.mark.asyncio
async def test_policy_records_are_not_visible_to_another_organization(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alpha = await _tenant(test_session_factory, label="alpha", permissions=_ADMIN_PERMISSIONS)
    beta = await _tenant(test_session_factory, label="beta", permissions=_ADMIN_PERMISSIONS)

    alpha_csrf = await _login(client, alpha)
    owned = await _owned_resources(client, alpha_csrf)
    await client.post("/auth/logout", headers=alpha_csrf)

    beta_csrf = await _login(client, beta)
    for method, path in (
        ("get", f"/api/v1/policies/{owned['policy_id']}"),
        ("post", f"/api/v1/policies/{owned['policy_id']}/deactivate"),
        ("get", f"/api/v1/policies/{owned['policy_id']}/versions"),
    ):
        response = await getattr(client, method)(path, headers=beta_csrf)
        assert response.status_code == 404, (path, response.text)

    patched = await client.patch(
        f"/api/v1/policies/{owned['policy_id']}",
        json={"priority": 1},
        headers=beta_csrf,
    )
    assert patched.status_code == 404

    listed = await client.get("/api/v1/policies?page=1&page_size=100", headers=beta_csrf)
    assert listed.status_code == 200
    assert owned["policy_id"] not in [item["id"] for item in listed.json()["data"]]

    # The owning tenant is unaffected: the record still exists and is still active.
    await client.post("/auth/logout", headers=beta_csrf)
    alpha_csrf = await _login(client, alpha)
    mine = await client.get(f"/api/v1/policies/{owned['policy_id']}", headers=alpha_csrf)
    assert mine.status_code == 200
    assert mine.json()["is_active"] is True


@pytest.mark.asyncio
async def test_simulation_cannot_reference_another_tenants_agent_or_tool(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alpha = await _tenant(test_session_factory, label="alpha", permissions=_ADMIN_PERMISSIONS)
    beta = await _tenant(test_session_factory, label="beta", permissions=_ADMIN_PERMISSIONS)

    alpha_csrf = await _login(client, alpha)
    owned = await _owned_resources(client, alpha_csrf)
    await client.post("/auth/logout", headers=alpha_csrf)

    beta_csrf = await _login(client, beta)
    cross_agent = await client.post(
        "/api/v1/policies/simulate",
        json={
            "agent_id": owned["agent_id"],
            "tool_id": owned["tool_id"],
            "arguments": {"value": "x"},
        },
        headers=beta_csrf,
    )
    assert cross_agent.status_code == 404, cross_agent.text

    # A tenant may still simulate against its own resources.
    own_agent = await client.post(
        "/api/v1/agents", json={"name": "beta-own-agent"}, headers=beta_csrf
    )
    assert own_agent.status_code == 201, own_agent.text
    own_tool = await client.post(
        "/api/v1/registry/tools",
        json={"name": "beta.own.tool", "schema_json": {"type": "object"}},
        headers=beta_csrf,
    )
    assert own_tool.status_code == 201, own_tool.text
    own_simulation = await client.post(
        "/api/v1/policies/simulate",
        json={
            "agent_id": own_agent.json()["data"]["id"],
            "tool_id": own_tool.json()["id"],
            "arguments": {},
        },
        headers=beta_csrf,
    )
    assert own_simulation.status_code == 200, own_simulation.text


@pytest.mark.asyncio
async def test_pending_approval_cannot_be_reviewed_by_another_organization(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alpha = await _tenant(test_session_factory, label="alpha", permissions=_ADMIN_PERMISSIONS)
    beta = await _tenant(test_session_factory, label="beta", permissions=_ADMIN_PERMISSIONS)

    alpha_csrf = await _login(client, alpha)
    owned = await _owned_resources(client, alpha_csrf)
    await client.post("/auth/logout", headers=alpha_csrf)

    agent_headers = {"X-Agent-ID": owned["agent_id"], "X-Agent-API-Key": owned["api_key"]}
    request_id = f"req-{uuid.uuid4().hex[:12]}"
    gate = await client.post(
        "/gateway/v1/tool-call",
        json={
            "tool_name": owned["tool_name"],
            "arguments": {"value": "x"},
            "request_id": request_id,
        },
        headers=agent_headers,
    )
    assert gate.status_code == 200, gate.text
    assert gate.json()["decision"] == "REQUIRE_APPROVAL"
    approval_id = gate.json()["approval"]["id"]

    beta_csrf = await _login(client, beta)

    listed = await client.get("/api/v1/approvals?page=1&page_size=100", headers=beta_csrf)
    assert listed.status_code == 200
    assert approval_id not in [item["id"] for item in listed.json()["data"]]

    for action in ("approve", "reject"):
        response = await client.post(
            f"/api/v1/approvals/{approval_id}/{action}",
            json={"note": "cross-tenant attempt"},
            headers=beta_csrf,
        )
        assert response.status_code == 404, (action, response.text)

    await client.post("/auth/logout", headers=beta_csrf)
    alpha_csrf = await _login(client, alpha)

    # Still pending, and the owning tenant can act on it.
    mine = await client.get("/api/v1/approvals?page=1&page_size=100", headers=alpha_csrf)
    assert approval_id in [item["id"] for item in mine.json()["data"]]
    reviewed = await client.post(
        f"/api/v1/approvals/{approval_id}/approve",
        json={"note": "owner approves"},
        headers=alpha_csrf,
    )
    assert reviewed.status_code == 200, reviewed.text
    assert reviewed.json()["reviewed_by_id"] == alpha["user_id"]


@pytest.mark.asyncio
async def test_tenants_do_not_share_agents_and_tools(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alpha = await _tenant(test_session_factory, label="alpha", permissions=_ADMIN_PERMISSIONS)
    beta = await _tenant(test_session_factory, label="beta", permissions=_ADMIN_PERMISSIONS)

    alpha_csrf = await _login(client, alpha)
    owned = await _owned_resources(client, alpha_csrf)

    agents = await client.get("/api/v1/agents?page=1&page_size=100", headers=alpha_csrf)
    assert agents.status_code == 200
    assert owned["agent_id"] in [item["id"] for item in agents.json()["data"]]
    await client.post("/auth/logout", headers=alpha_csrf)

    beta_csrf = await _login(client, beta)
    beta_agents = await client.get("/api/v1/agents?page=1&page_size=100", headers=beta_csrf)
    assert owned["agent_id"] not in [item["id"] for item in beta_agents.json()["data"]]

    beta_tools = await client.get("/api/v1/tools?page=1&page_size=100", headers=beta_csrf)
    assert owned["tool_id"] not in [item["id"] for item in beta_tools.json()["data"]]

    leaked_agent = await client.get(f"/api/v1/agents/{owned['agent_id']}", headers=beta_csrf)
    assert leaked_agent.status_code == 404

    leaked_tool = await client.patch(
        f"/api/v1/registry/tools/{owned['tool_id']}",
        json={"description": "cross-tenant write"},
        headers=beta_csrf,
    )
    assert leaked_tool.status_code == 404, leaked_tool.text


@pytest.mark.asyncio
async def test_organization_membership_is_authoritative(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """A user re-parented into another tenant immediately loses the old scope."""
    alpha = await _tenant(test_session_factory, label="alpha", permissions=_ADMIN_PERMISSIONS)
    beta = await _tenant(test_session_factory, label="beta", permissions=_ADMIN_PERMISSIONS)

    alpha_csrf = await _login(client, alpha)
    owned = await _owned_resources(client, alpha_csrf)

    async with test_session_factory() as session:
        user = await session.scalar(select(User).where(User.id == uuid.UUID(alpha["user_id"])))
        assert user is not None
        user.organization_id = uuid.UUID(beta["organization_id"])
        await session.commit()

    # Same session, same permissions, but the tenant claim now resolves elsewhere.
    moved = await client.get(f"/api/v1/policies/{owned['policy_id']}", headers=alpha_csrf)
    assert moved.status_code == 404
