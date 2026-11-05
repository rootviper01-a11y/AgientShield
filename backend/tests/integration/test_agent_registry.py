"""Persistent registry validation, authorization and lifecycle regressions."""

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.core.security import generate_api_key
from app.models.agent import Agent
from app.models.organization import Organization
from app.models.user import RolePermission, User


@pytest.mark.asyncio
async def test_agent_registry_duplicate_and_suspension_are_persisted_and_audited(
    client: AsyncClient,
    registered_test_admin: dict[str, object],
) -> None:
    login = await client.post(
        "/auth/login",
        json={
            "email": registered_test_admin["email"],
            "password": registered_test_admin["password"],
        },
    )
    csrf = {"X-CSRF-Token": login.json()["csrf_token"]}
    suffix = uuid.uuid4().hex[:12]
    agent_name = f"registry-check-{suffix}"
    tool_name = f"registry_tool_{suffix}"
    created = await client.post("/api/v1/agents", json={"name": agent_name}, headers=csrf)
    assert created.status_code == 201, created.text
    agent_id = created.json()["data"]["id"]
    assert created.json()["data"]["is_active"] is True
    assert "api_key_hash" not in created.text

    duplicate = await client.post("/api/v1/agents", json={"name": agent_name}, headers=csrf)
    assert duplicate.status_code == 409

    # Merely registering a tool does not create an agent execution grant.
    registered_tool = await client.post(
        "/api/v1/registry/tools",
        json={"name": tool_name, "schema_json": {"type": "object", "properties": {}}},
        headers=csrf,
    )
    assert registered_tool.status_code == 201, registered_tool.text
    duplicate_tool = await client.post(
        "/api/v1/registry/tools",
        json={"name": tool_name, "schema_json": {"type": "object", "properties": {}}},
        headers=csrf,
    )
    assert duplicate_tool.status_code == 409
    assert (await client.get(f"/api/v1/registry/agents/{agent_id}/tools")).json()["data"] == []

    associated = await client.put(
        f"/api/v1/registry/agents/{agent_id}/tools",
        json={"tool_ids": [registered_tool.json()["id"]]},
        headers=csrf,
    )
    assert associated.status_code == 200
    grants = (await client.get(f"/api/v1/registry/agents/{agent_id}/tools")).json()["data"]
    assert len(grants) == 1 and grants[0]["is_allowed"] is True

    suspended = await client.post(
        f"/api/v1/agents/{agent_id}/suspend",
        json={"reason": "TEST-ONLY suspension check"},
        headers=csrf,
    )
    assert suspended.status_code == 200
    assert suspended.json()["is_suspended"] is True
    assert suspended.json()["suspension_reason"] == "TEST-ONLY suspension check"
    listed = await client.get(f"/api/v1/agents?search={agent_name}")
    assert listed.json()["data"][0]["is_suspended"] is True


@pytest.mark.asyncio
async def test_registry_rejects_invalid_tool_schema_and_unauthorized_agent_mutation(
    client: AsyncClient,
    registered_test_user: dict[str, object],
    registered_test_admin: dict[str, object],
    test_session_factory,
) -> None:
    admin_login = await client.post(
        "/auth/login",
        json={
            "email": registered_test_admin["email"],
            "password": registered_test_admin["password"],
        },
    )
    admin_csrf = {"X-CSRF-Token": admin_login.json()["csrf_token"]}
    invalid = await client.post(
        "/api/v1/registry/tools",
        json={"name": "invalid tool name", "schema_json": {"type": "object"}},
        headers=admin_csrf,
    )
    assert invalid.status_code == 422
    await client.post("/auth/logout", headers=admin_csrf)

    login = await client.post(
        "/auth/login",
        json={"email": registered_test_user["email"], "password": registered_test_user["password"]},
    )
    csrf = {"X-CSRF-Token": login.json()["csrf_token"]}

    # Give this test identity update permission, then verify owner scope returns 404.
    async with test_session_factory() as session:
        user = await session.scalar(select(User).where(User.id == registered_test_user["id"]))
        admin = await session.scalar(select(User).where(User.id == registered_test_admin["id"]))
        role_id = user.user_roles[0].role_id
        session.add(RolePermission(role_id=role_id, resource="agents", permission="update"))
        actor_org = Organization(name=f"TEST actor org {uuid.uuid4().hex[:8]}")
        foreign_org = Organization(name=f"TEST foreign org {uuid.uuid4().hex[:8]}")
        session.add_all([actor_org, foreign_org])
        await session.flush()
        user.organization_id = actor_org.id
        admin.organization_id = foreign_org.id
        _raw_key, key_hash = generate_api_key()
        foreign_agent = Agent(
            name=f"foreign-registry-{uuid.uuid4().hex[:12]}",
            owner_id=admin.id,
            organization_id=foreign_org.id,
            api_key_hash=key_hash,
        )
        session.add(foreign_agent)
        await session.commit()

    denied = await client.patch(
        f"/api/v1/agents/{foreign_agent.id}",
        json={"name": "privilege-escalation"},
        headers=csrf,
    )
    assert denied.status_code == 404
