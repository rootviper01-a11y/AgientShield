"""Administrative CRUD surface: users, roles, and the agent lifecycle.

These paths carry the privilege-boundary rules - nobody deactivates themselves,
nobody grants or revokes the reserved ``super_admin`` role, an actor cannot edit
the permissions of a role they hold. Each rule is asserted through the real API,
with a real session, against the security event the service writes when it
refuses.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.core.redis_client import get_redis
from app.core.security import hash_password
from app.models.organization import Organization
from app.models.security_event import SecurityEvent
from app.models.user import Role, RolePermission, User, UserRole
from app.repositories.users import get_user_by_id
from app.schemas.agents import AgentCreate
from app.services.agents import create_agent

_PASSWORD = "Admin-Crud-Test-987!"


async def _login(client: AsyncClient, principal: dict[str, Any]) -> dict[str, str]:
    response = await client.post(
        "/auth/login", json={"email": principal["email"], "password": principal["password"]}
    )
    assert response.status_code == 200, response.text
    return {"X-CSRF-Token": response.json()["csrf_token"]}


async def _actor(
    test_session_factory: Any,
    *,
    label: str,
    permissions: tuple[tuple[str, str], ...],
    organization: bool = False,
    organization_id: uuid.UUID | None = None,
) -> dict[str, Any]:
    """A real, least-privilege administrator, optionally inside its own tenant."""
    suffix = uuid.uuid4().hex
    role_name = f"crud_{label}_{suffix[:10]}"[:50]
    async with test_session_factory() as session:
        role = Role(name=role_name, description="TEST FIXTURE")
        user = User(
            email=f"crud-{label}-{suffix}@example.com",
            pw_hash=hash_password(_PASSWORD),
            full_name=f"TEST {label}",
        )
        session.add_all([role, user])
        await session.flush()
        tenant_id: uuid.UUID | None = organization_id
        if organization_id is not None:
            user.organization_id = organization_id
        elif organization:
            tenant = Organization(name=f"TEST crud {label} {suffix}")
            session.add(tenant)
            await session.flush()
            user.organization_id = tenant.id
            tenant_id = tenant.id
        session.add(UserRole(user_id=user.id, role_id=role.id))
        for resource, permission in permissions:
            session.add(RolePermission(role_id=role.id, resource=resource, permission=permission))
        await session.commit()
        return {
            "id": user.id,
            "role_id": role.id,
            "role_name": role_name,
            "organization_id": tenant_id,
            "email": user.email,
            "password": _PASSWORD,
        }


async def _peer(
    test_session_factory: Any,
    *,
    label: str = "peer",
    super_admin: bool = False,
    organization_id: uuid.UUID | None = None,
) -> dict[str, Any]:
    """Another account in the directory, with no permissions of its own."""
    suffix = uuid.uuid4().hex
    async with test_session_factory() as session:
        user = User(
            email=f"{label}-{suffix}@example.com",
            pw_hash=hash_password(_PASSWORD),
            full_name=f"TEST {label}",
            organization_id=organization_id,
        )
        session.add(user)
        if super_admin:
            role = await session.scalar(select(Role).where(Role.name == "super_admin"))
            if role is None:
                role = Role(name="super_admin", description="TEST FIXTURE: reserved")
                session.add(role)
                await session.flush()
            session.add(UserRole(user_id=user.id, role_id=role.id))
        await session.commit()
        return {"id": user.id, "email": user.email}


async def _shared_tenant(test_session_factory: Any) -> uuid.UUID:
    """A tenant shared by an actor and its targets.

    User administration requires a verifiable relationship: a shared organization
    or an explicit creator link. These privilege-boundary tests place the actor and
    targets in one tenant so the administration is in scope and the privilege rules
    (not the ownership boundary) are what the assertions exercise. The ownership
    boundary itself is covered by ``test_orgless_admin_ownership.py``.
    """
    async with test_session_factory() as session:
        tenant = Organization(name=f"TEST crud shared {uuid.uuid4().hex}")
        session.add(tenant)
        await session.commit()
        return tenant.id


async def _events(test_session_factory: Any) -> list[dict[str, Any]]:
    async with test_session_factory() as session:
        result = await session.execute(
            select(SecurityEvent.event_type, SecurityEvent.severity, SecurityEvent.metadata_json)
        )
        return [
            {"event_type": row[0], "severity": row[1], "metadata": row[2]} for row in result.all()
        ]


async def _last_event(test_session_factory: Any, event_type: str) -> dict[str, Any]:
    matches = [
        event for event in await _events(test_session_factory) if event["event_type"] == event_type
    ]
    assert matches, f"no {event_type} event recorded"
    return matches[-1]


async def _blocked_reasons(test_session_factory: Any) -> set[str]:
    return {
        str(event["metadata"].get("reason"))
        for event in await _events(test_session_factory)
        if event["event_type"] == "PRIVILEGE_CHANGE_BLOCKED"
    }


async def _role_id(test_session_factory: Any, name: str) -> int:
    async with test_session_factory() as session:
        role = await session.scalar(select(Role).where(Role.name == name))
        assert role is not None
        return int(role.id)


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_created_user_can_log_in_and_is_audited(
    client: AsyncClient, registered_test_admin: dict[str, Any], test_session_factory: Any
) -> None:
    csrf = await _login(client, registered_test_admin)
    email = f"Created.User-{uuid.uuid4().hex[:8]}@example.com"
    created = await client.post(
        "/api/v1/users",
        json={"email": email, "full_name": "Created User", "password": _PASSWORD},
        headers=csrf,
    )
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["email"] == email.lower()
    assert body["is_active"] is True
    assert body["roles"] == []
    assert "password" not in created.text.lower()

    assert (await _last_event(test_session_factory, "USER_CREATED"))["metadata"][
        "target_user_id"
    ] == body["id"]

    as_new_user = await client.post(
        "/auth/login", json={"email": email.lower(), "password": _PASSWORD}
    )
    assert as_new_user.status_code == 200, as_new_user.text


@pytest.mark.asyncio
async def test_duplicate_email_is_a_conflict_whatever_the_case(
    client: AsyncClient, registered_test_admin: dict[str, Any], test_session_factory: Any
) -> None:
    csrf = await _login(client, registered_test_admin)
    peer = await _peer(test_session_factory)
    response = await client.post(
        "/api/v1/users",
        json={"email": str(peer["email"]).upper(), "full_name": "Duplicate", "password": _PASSWORD},
        headers=csrf,
    )
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "CONFLICT"


@pytest.mark.asyncio
async def test_created_user_inherits_the_actor_tenant(
    client: AsyncClient, test_session_factory: Any
) -> None:
    actor = await _actor(
        test_session_factory,
        label="tenant_admin",
        permissions=(("users", "create"),),
        organization=True,
    )
    csrf = await _login(client, actor)
    created = await client.post(
        "/api/v1/users",
        json={
            "email": f"tenant-member-{uuid.uuid4().hex[:8]}@example.com",
            "full_name": "Tenant Member",
            "password": _PASSWORD,
        },
        headers=csrf,
    )
    assert created.status_code == 201, created.text
    async with test_session_factory() as session:
        stored = await get_user_by_id(session, uuid.UUID(created.json()["id"]))
        assert stored is not None
        assert stored.organization_id == actor["organization_id"]


@pytest.mark.asyncio
async def test_user_listing_is_paginated_and_enveloped(
    client: AsyncClient, registered_test_admin: dict[str, Any], test_session_factory: Any
) -> None:
    csrf = await _login(client, registered_test_admin)
    for index in range(3):
        response = await client.post(
            "/api/v1/users",
            json={
                "email": f"page{index}-{uuid.uuid4().hex[:8]}@example.com",
                "full_name": f"Page {index}",
                "password": _PASSWORD,
            },
            headers=csrf,
        )
        assert response.status_code == 201, response.text

    first = await client.get("/api/v1/users?page=1&page_size=2")
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["meta"] == {"page": 1, "page_size": 2, "total": 4}
    assert len(body["data"]) == 2

    second = await client.get("/api/v1/users?page=2&page_size=2")
    assert len(second.json()["data"]) == 2
    emails = [item["email"] for item in body["data"] + second.json()["data"]]
    assert len(set(emails)) == 4

    beyond = await client.get("/api/v1/users?page=99&page_size=2")
    assert beyond.json()["data"] == []
    assert beyond.json()["meta"]["total"] == 4


@pytest.mark.asyncio
async def test_rename_user_records_the_field_change(
    client: AsyncClient, registered_test_admin: dict[str, Any], test_session_factory: Any
) -> None:
    csrf = await _login(client, registered_test_admin)
    peer = await _peer(test_session_factory)
    response = await client.patch(
        f"/api/v1/users/{peer['id']}", json={"full_name": "Renamed Peer"}, headers=csrf
    )
    assert response.status_code == 200, response.text
    assert response.json()["full_name"] == "Renamed Peer"
    event = await _last_event(test_session_factory, "USER_UPDATED")
    assert event["severity"] == "LOW"
    assert event["metadata"]["changed_fields"] == ["full_name"]


@pytest.mark.asyncio
async def test_deactivating_a_user_bumps_their_credential_version(
    client: AsyncClient, registered_test_admin: dict[str, Any], test_session_factory: Any
) -> None:
    csrf = await _login(client, registered_test_admin)
    peer = await _peer(test_session_factory, label="retire")
    off = await client.patch(f"/api/v1/users/{peer['id']}", json={"is_active": False}, headers=csrf)
    assert off.status_code == 200, off.text
    assert off.json()["is_active"] is False
    assert int(await get_redis().get(f"auth-version:{peer['id']}")) == 1
    event = await _last_event(test_session_factory, "USER_UPDATED")
    assert event["severity"] == "HIGH"
    assert "is_active" in event["metadata"]["changed_fields"]

    blocked = await client.post("/auth/login", json={"email": peer["email"], "password": _PASSWORD})
    assert blocked.status_code == 401

    on = await client.patch(f"/api/v1/users/{peer['id']}", json={"is_active": True}, headers=csrf)
    assert on.json()["is_active"] is True
    allowed = await client.post("/auth/login", json={"email": peer["email"], "password": _PASSWORD})
    assert allowed.status_code == 200, allowed.text


@pytest.mark.asyncio
async def test_no_one_may_deactivate_themselves(
    client: AsyncClient, registered_test_admin: dict[str, Any], test_session_factory: Any
) -> None:
    csrf = await _login(client, registered_test_admin)
    response = await client.patch(
        f"/api/v1/users/{registered_test_admin['id']}", json={"is_active": False}, headers=csrf
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "FORBIDDEN"
    event = await _last_event(test_session_factory, "PRIVILEGE_CHANGE_BLOCKED")
    assert event["severity"] == "HIGH"
    assert event["metadata"]["reason"] == "self_deactivation"


@pytest.mark.asyncio
async def test_reserved_administrator_cannot_be_deactivated(
    client: AsyncClient, test_session_factory: Any
) -> None:
    tenant = await _shared_tenant(test_session_factory)
    admin = await _peer(
        test_session_factory, label="boss", super_admin=True, organization_id=tenant
    )
    actor = await _actor(
        test_session_factory,
        label="deactivator",
        permissions=(("users", "update"),),
        organization_id=tenant,
    )
    csrf = await _login(client, actor)
    response = await client.patch(
        f"/api/v1/users/{admin['id']}", json={"is_active": False}, headers=csrf
    )
    assert response.status_code == 403
    assert await _blocked_reasons(test_session_factory) == {"super_admin_deactivation"}


@pytest.mark.asyncio
async def test_update_unknown_user_is_not_found(
    client: AsyncClient, registered_test_admin: dict[str, Any]
) -> None:
    csrf = await _login(client, registered_test_admin)
    response = await client.patch(
        f"/api/v1/users/{uuid.uuid4()}", json={"full_name": "Ghost"}, headers=csrf
    )
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "NOT_FOUND"


@pytest.mark.asyncio
async def test_role_assignment_and_removal_round_trip(
    client: AsyncClient, test_session_factory: Any
) -> None:
    tenant = await _shared_tenant(test_session_factory)
    actor = await _actor(
        test_session_factory,
        label="assigner",
        permissions=(("users", "read"), ("users", "assign_role")),
        organization_id=tenant,
    )
    grantable = await _actor(test_session_factory, label="grantable", permissions=())
    target = await _peer(test_session_factory, label="assignee", organization_id=tenant)
    csrf = await _login(client, actor)

    assigned = await client.post(
        f"/api/v1/users/{target['id']}/assign-role",
        json={"role_id": grantable["role_id"]},
        headers=csrf,
    )
    assert assigned.status_code == 200, assigned.text
    assert assigned.json()["roles"] == [grantable["role_name"]]

    duplicate = await client.post(
        f"/api/v1/users/{target['id']}/assign-role",
        json={"role_id": grantable["role_id"]},
        headers=csrf,
    )
    assert duplicate.status_code == 409

    removed = await client.delete(
        f"/api/v1/users/{target['id']}/roles/{grantable['role_id']}", headers=csrf
    )
    assert removed.status_code == 200, removed.text
    assert removed.json()["roles"] == []
    event = await _last_event(test_session_factory, "USER_ROLE_REMOVED")
    assert event["metadata"]["role_id"] == grantable["role_id"]
    assert "USER_ROLE_ASSIGNED" in [
        item["event_type"] for item in await _events(test_session_factory)
    ]

    again = await client.delete(
        f"/api/v1/users/{target['id']}/roles/{grantable['role_id']}", headers=csrf
    )
    assert again.status_code == 404


@pytest.mark.asyncio
async def test_privilege_boundaries_on_role_membership(
    client: AsyncClient, test_session_factory: Any
) -> None:
    tenant = await _shared_tenant(test_session_factory)
    actor = await _actor(
        test_session_factory,
        label="gatekeeper",
        permissions=(("users", "assign_role"),),
        organization_id=tenant,
    )
    admin = await _peer(
        test_session_factory, label="the-admin", super_admin=True, organization_id=tenant
    )
    other = await _peer(test_session_factory, label="unaffiliated", organization_id=tenant)
    csrf = await _login(client, actor)
    super_role = await _role_id(test_session_factory, "super_admin")

    self_grant = await client.post(
        f"/api/v1/users/{actor['id']}/assign-role",
        json={"role_id": actor["role_id"]},
        headers=csrf,
    )
    assert self_grant.status_code == 403
    unknown = await client.post(
        f"/api/v1/users/{other['id']}/assign-role", json={"role_id": 999_999}, headers=csrf
    )
    assert unknown.status_code == 404
    reserved = await client.post(
        f"/api/v1/users/{other['id']}/assign-role", json={"role_id": super_role}, headers=csrf
    )
    assert reserved.status_code == 403

    self_removal = await client.delete(
        f"/api/v1/users/{actor['id']}/roles/{actor['role_id']}", headers=csrf
    )
    assert self_removal.status_code == 403
    reserved_removal = await client.delete(
        f"/api/v1/users/{admin['id']}/roles/{super_role}", headers=csrf
    )
    assert reserved_removal.status_code == 403
    unassigned = await client.delete(
        f"/api/v1/users/{other['id']}/roles/{actor['role_id']}", headers=csrf
    )
    assert unassigned.status_code == 404

    assert await _blocked_reasons(test_session_factory) == {
        "self_role_assignment",
        "reserved_super_admin_assignment",
        "self_role_removal",
        "reserved_super_admin_removal",
    }


@pytest.mark.asyncio
async def test_administration_requires_the_matching_permission(
    client: AsyncClient, test_session_factory: Any
) -> None:
    outsider = await _actor(test_session_factory, label="powerless", permissions=())
    csrf = await _login(client, outsider)

    created = await client.post(
        "/api/v1/users",
        json={"email": "nope@example.com", "full_name": "Nope", "password": _PASSWORD},
        headers=csrf,
    )
    assert created.status_code == 403
    listed = await client.get("/api/v1/users", headers=csrf)
    assert listed.status_code == 403
    roles = await client.get("/api/v1/roles", headers=csrf)
    assert roles.status_code == 403
    created_role = await client.post("/api/v1/roles", json={"name": "sneaky_role"}, headers=csrf)
    assert created_role.status_code == 403
    patched_role = await client.patch("/api/v1/roles/1", json={"description": "x"}, headers=csrf)
    assert patched_role.status_code == 403
    assert created.json()["error"]["code"] == "FORBIDDEN"

    denials = [
        event["metadata"]
        for event in await _events(test_session_factory)
        if event["event_type"] == "AUTHORIZATION_DENIED"
    ]
    assert {"resource": "users", "permission": "create"} in denials
    assert {"resource": "roles", "permission": "read"} in denials
    assert {"resource": "users", "permission": "read"} in denials


# ---------------------------------------------------------------------------
# Roles
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_role_creation_rename_and_permission_diff(
    client: AsyncClient, registered_test_admin: dict[str, Any], test_session_factory: Any
) -> None:
    csrf = await _login(client, registered_test_admin)
    name = f"ops_reader_{uuid.uuid4().hex[:8]}"
    created = await client.post(
        "/api/v1/roles",
        json={
            "name": name,
            "description": "Read agents and tools",
            "permissions": [
                {"resource": "agents", "permission": "read"},
                {"resource": "tools", "permission": "read"},
            ],
        },
        headers=csrf,
    )
    assert created.status_code == 201, created.text
    role = created.json()
    assert {item["resource"] for item in role["permissions"]} == {"agents", "tools"}
    assert (await _last_event(test_session_factory, "ROLE_CREATED"))["metadata"]["role_id"] == (
        role["id"]
    )

    duplicate = await client.post(
        "/api/v1/roles", json={"name": name, "permissions": []}, headers=csrf
    )
    assert duplicate.status_code == 409

    reserved = await client.post(
        "/api/v1/roles", json={"name": "super_admin", "permissions": []}, headers=csrf
    )
    assert reserved.status_code == 422
    assert reserved.json()["error"]["code"] == "VALIDATION_ERROR"

    updated = await client.patch(
        f"/api/v1/roles/{role['id']}",
        json={
            "description": "Read agents and policies",
            "permissions": [
                {"resource": "agents", "permission": "read"},
                {"resource": "policies", "permission": "read"},
            ],
        },
        headers=csrf,
    )
    assert updated.status_code == 200, updated.text
    pairs = {(item["resource"], item["permission"]) for item in updated.json()["permissions"]}
    assert pairs == {("agents", "read"), ("policies", "read")}
    assert (await _last_event(test_session_factory, "ROLE_UPDATED"))["metadata"][
        "changed_fields"
    ] == ["description", "permissions"]

    sibling = await client.post(
        "/api/v1/roles", json={"name": f"ops_sibling_{uuid.uuid4().hex[:6]}"}, headers=csrf
    )
    assert sibling.status_code == 201, sibling.text
    clash = await client.patch(
        f"/api/v1/roles/{role['id']}", json={"name": sibling.json()["name"]}, headers=csrf
    )
    assert clash.status_code == 409

    renamed = await client.patch(
        f"/api/v1/roles/{role['id']}",
        json={"name": f"ops_alt_{uuid.uuid4().hex[:6]}"},
        headers=csrf,
    )
    assert renamed.status_code == 200, renamed.text
    assert renamed.json()["name"] != role["name"]


@pytest.mark.asyncio
async def test_role_edit_boundaries(client: AsyncClient, test_session_factory: Any) -> None:
    await _peer(test_session_factory, label="bootstrap_admin", super_admin=True)
    actor = await _actor(
        test_session_factory,
        label="role_editor",
        permissions=(("roles", "read"), ("roles", "update")),
    )
    csrf = await _login(client, actor)
    super_role = await _role_id(test_session_factory, "super_admin")

    reserved = await client.patch(
        f"/api/v1/roles/{super_role}", json={"description": "nope"}, headers=csrf
    )
    assert reserved.status_code == 403

    self_edit = await client.patch(
        f"/api/v1/roles/{actor['role_id']}",
        json={"permissions": [{"resource": "users", "permission": "create"}]},
        headers=csrf,
    )
    assert self_edit.status_code == 403

    missing = await client.patch("/api/v1/roles/999999", json={"description": "x"}, headers=csrf)
    assert missing.status_code == 404

    description_only = await client.patch(
        f"/api/v1/roles/{actor['role_id']}", json={"description": "still mine"}, headers=csrf
    )
    assert description_only.status_code == 200, description_only.text

    assert await _blocked_reasons(test_session_factory) == {
        "reserved_super_admin_role",
        "self_role_permissions_change",
    }


@pytest.mark.asyncio
async def test_role_name_validations(client: AsyncClient, test_session_factory: Any) -> None:
    actor = await _actor(
        test_session_factory, label="validator", permissions=(("roles", "create"),)
    )
    csrf = await _login(client, actor)
    for payload in (
        {"name": "A"},
        {"name": "Uppercase"},
        {"name": "has space"},
        {"name": "role", "permissions": [{"resource": "users", "permission": "fly"}]},
        {"name": "role", "permissions": [{"resource": "nope", "permission": "read"}]},
        {
            "name": "role",
            "permissions": [
                {"resource": "agents", "permission": "read"},
                {"resource": "agents", "permission": "read"},
            ],
        },
        {"name": "role", "unexpected": True},
    ):
        response = await client.post("/api/v1/roles", json=payload, headers=csrf)
        assert response.status_code == 422, (payload, response.text)


# ---------------------------------------------------------------------------
# Agents
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_agent_lifecycle(client: AsyncClient, test_session_factory: Any) -> None:
    actor = await _actor(
        test_session_factory,
        label="agent_manager",
        permissions=(
            ("agents", "read"),
            ("agents", "create"),
            ("agents", "update"),
            ("agents", "suspend"),
            ("agents", "delete"),
        ),
    )
    csrf = await _login(client, actor)
    name = f"lifecycle-agent-{uuid.uuid4().hex[:8]}"

    created = await client.post(
        "/api/v1/agents",
        json={"name": name, "description": "ops", "metadata": {"tier": "gold"}},
        headers=csrf,
    )
    assert created.status_code == 201, created.text
    assert created.headers["cache-control"] == "no-store"
    agent_id = created.json()["data"]["id"]
    api_key = created.json()["api_key"]
    assert api_key
    assert created.json()["data"]["metadata"] == {"tier": "gold"}
    assert "api_key_hash" not in created.text

    fetched = await client.get(f"/api/v1/agents/{agent_id}")
    assert fetched.status_code == 200
    assert fetched.json()["name"] == name

    patched = await client.patch(
        f"/api/v1/agents/{agent_id}",
        json={"description": "renamed ops", "metadata": {"tier": "silver"}, "name": None},
        headers=csrf,
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["name"] == name
    assert patched.json()["metadata"] == {"tier": "silver"}

    renamed = await client.patch(
        f"/api/v1/agents/{agent_id}", json={"name": f"{name}-sibling"}, headers=csrf
    )
    assert renamed.status_code == 200, renamed.text
    duplicate = await client.post("/api/v1/agents", json={"name": f"{name}-sibling"}, headers=csrf)
    assert duplicate.status_code == 409

    suspended = await client.post(
        f"/api/v1/agents/{agent_id}/suspend", json={"reason": "incident"}, headers=csrf
    )
    assert suspended.status_code == 200, suspended.text
    assert suspended.json()["is_suspended"] is True
    assert suspended.json()["suspension_reason"] == "incident"

    resumed = await client.post(
        f"/api/v1/agents/{agent_id}/resume", json={"reason": "incident closed"}, headers=csrf
    )
    assert resumed.status_code == 200, resumed.text
    assert resumed.json()["is_suspended"] is False
    assert resumed.json()["suspension_reason"] is None

    rotated = await client.post(f"/api/v1/agents/{agent_id}/rotate-key", headers=csrf)
    assert rotated.status_code == 200, rotated.text
    assert rotated.headers["cache-control"] == "no-store"
    assert rotated.json()["api_key"] != api_key

    deleted = await client.delete(f"/api/v1/agents/{agent_id}", headers=csrf)
    assert deleted.status_code == 204
    remaining = await client.get(f"/api/v1/agents/{agent_id}")
    assert remaining.json()["is_active"] is False

    types = {event["event_type"] for event in await _events(test_session_factory)}
    assert {
        "AGENT_REGISTERED",
        "AGENT_METADATA_UPDATED",
        "AGENT_SUSPENDED",
        "AGENT_RESUMED",
        "AGENT_API_KEY_ROTATED",
        "AGENT_DEACTIVATED",
    } <= types


@pytest.mark.asyncio
async def test_agent_listing_searches_and_paginates(
    client: AsyncClient, registered_test_admin: dict[str, Any]
) -> None:
    csrf = await _login(client, registered_test_admin)
    suffix = uuid.uuid4().hex[:8]
    for index in range(3):
        created = await client.post(
            "/api/v1/agents",
            json={"name": f"listed-{suffix}-{index}", "description": f"item {index}"},
            headers=csrf,
        )
        assert created.status_code == 201, created.text
    await client.post("/api/v1/agents", json={"name": f"other-{suffix}"}, headers=csrf)

    page = await client.get("/api/v1/agents?page=1&page_size=2")
    assert page.status_code == 200
    assert len(page.json()["data"]) == 2
    assert page.json()["meta"]["total"] == 4

    searched = await client.get(f"/api/v1/agents?search=listed-{suffix}")
    assert searched.json()["meta"]["total"] == 3
    assert len(searched.json()["data"]) == 3


@pytest.mark.asyncio
async def test_agent_endpoints_hide_foreign_and_missing_ids(
    client: AsyncClient, test_session_factory: Any
) -> None:
    actor = await _actor(
        test_session_factory,
        label="agent_owner",
        permissions=(
            ("agents", "read"),
            ("agents", "update"),
            ("agents", "suspend"),
            ("agents", "delete"),
        ),
    )
    stranger = await _actor(test_session_factory, label="other_owner", permissions=())
    csrf = await _login(client, actor)

    async with test_session_factory() as session:
        peer_user = await session.get(User, stranger["id"])
        assert peer_user is not None
        peer_agent, _ = await create_agent(session, peer_user, AgentCreate(name="not-yours"))
        await session.commit()
        theirs = str(peer_agent.id)

    unknown = str(uuid.uuid4())
    calls = [
        ("get", f"/api/v1/agents/{unknown}", None),
        ("patch", f"/api/v1/agents/{unknown}", {"description": "x"}),
        ("post", f"/api/v1/agents/{unknown}/suspend", {"reason": "x"}),
        ("post", f"/api/v1/agents/{unknown}/resume", {"reason": "x"}),
        ("post", f"/api/v1/agents/{unknown}/rotate-key", None),
        ("delete", f"/api/v1/agents/{unknown}", None),
        ("get", f"/api/v1/agents/{theirs}", None),
        ("patch", f"/api/v1/agents/{theirs}", {"description": "x"}),
        ("post", f"/api/v1/agents/{theirs}/suspend", {"reason": "x"}),
        ("delete", f"/api/v1/agents/{theirs}", None),
    ]
    for method, path, payload in calls:
        response = await client.request(method.upper(), path, json=payload, headers=csrf)
        assert response.status_code == 404, (path, response.text)
        assert response.json()["error"]["code"] == "NOT_FOUND"


@pytest.mark.asyncio
async def test_agent_listing_scopes_to_the_tenant(
    client: AsyncClient, test_session_factory: Any
) -> None:
    tenant = await _actor(
        test_session_factory,
        label="scoped_owner",
        permissions=(("agents", "read"), ("agents", "create")),
        organization=True,
    )
    outsider = await _actor(
        test_session_factory, label="outside_owner", permissions=(("agents", "read"),)
    )
    csrf = await _login(client, tenant)
    created = await client.post("/api/v1/agents", json={"name": "tenant-agent"}, headers=csrf)
    assert created.status_code == 201, created.text

    as_outsider = await _login(client, outsider)
    listing = await client.get("/api/v1/agents", headers=as_outsider)
    assert listing.json()["meta"]["total"] == 0

    detail = await client.get(f"/api/v1/agents/{created.json()['data']['id']}", headers=as_outsider)
    assert detail.status_code == 404
