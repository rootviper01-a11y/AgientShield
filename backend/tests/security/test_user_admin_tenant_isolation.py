"""Tenant isolation for user administration.

``users`` previously resolved targets by primary key alone, so any administrator
holding ``users:update`` / ``users:assign_role`` could read, deactivate or change
the membership of accounts in another organization, and ``GET /users`` enumerated
every account in the deployment. These tests pin the organization boundary at the
API, and verify through the database that a refused request changed nothing.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select

from app.core.security import hash_password
from app.models.organization import Organization
from app.models.security_event import SecurityEvent
from app.models.user import Role, RolePermission, User, UserRole

_PASSWORD = "User-Admin-Isolation-987!"

_USER_PERMISSIONS = (
    ("users", "create"),
    ("users", "read"),
    ("users", "update"),
    ("users", "assign_role"),
)


async def _organization_admin(factory: Any, label: str) -> dict[str, str]:
    """One organization, one administrator, and one plain member of that org."""
    suffix = uuid.uuid4().hex
    admin_email = f"ua-admin-{label}-{suffix}@example.com"
    member_email = f"ua-member-{label}-{suffix}@example.com"
    async with factory() as session:
        organization = Organization(name=f"TEST useradmin {label} {suffix}")
        admin_role = Role(name=f"ua_{label}_admin_{suffix[:12]}", description="TEST FIXTURE")
        member_role = Role(name=f"ua_{label}_member_{suffix[:11]}", description="TEST FIXTURE")
        admin = User(
            email=admin_email,
            pw_hash=hash_password(_PASSWORD),
            full_name=f"TEST {label} admin",
        )
        member = User(
            email=member_email,
            pw_hash=hash_password(_PASSWORD),
            full_name=f"TEST {label} member",
        )
        session.add_all([organization, admin_role, member_role, admin, member])
        await session.flush()
        organization_id, admin_id, member_id = organization.id, admin.id, member.id
        admin_role_id, member_role_id = admin_role.id, member_role.id
        admin.organization_id = organization_id
        member.organization_id = organization_id
        session.add_all(
            [
                UserRole(user_id=admin_id, role_id=admin_role_id),
                UserRole(user_id=member_id, role_id=member_role_id),
            ]
        )
        for resource, permission in _USER_PERMISSIONS:
            session.add(
                RolePermission(role_id=admin_role_id, resource=resource, permission=permission)
            )
        session.add(RolePermission(role_id=member_role_id, resource="agents", permission="read"))
        await session.commit()
    return {
        "organization_id": str(organization_id),
        "admin_id": str(admin_id),
        "admin_email": admin_email,
        "admin_role_id": str(admin_role_id),
        "member_id": str(member_id),
        "member_email": member_email,
        "member_role_id": str(member_role_id),
    }


async def _login(client: AsyncClient, email: str, password: str = _PASSWORD) -> dict[str, str]:
    response = await client.post("/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200, response.text
    return {"X-CSRF-Token": response.json()["csrf_token"]}


async def _member_state(factory: Any, member_id: str) -> dict[str, Any]:
    async with factory() as session:
        user = await session.scalar(select(User).where(User.id == uuid.UUID(member_id)))
        assert user is not None
        assignments = int(
            await session.scalar(
                select(func.count())
                .select_from(UserRole)
                .where(UserRole.user_id == uuid.UUID(member_id))
            )
            or 0
        )
        return {
            "full_name": user.full_name,
            "is_active": user.is_active,
            "organization_id": str(user.organization_id),
            "role_count": assignments,
        }


@pytest.mark.asyncio
async def test_tenant_admin_cannot_enumerate_foreign_users(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alpha = await _organization_admin(test_session_factory, "alpha")
    beta = await _organization_admin(test_session_factory, "beta")
    csrf = await _login(client, alpha["admin_email"])

    response = await client.get("/api/v1/users", params={"page": 1, "page_size": 100}, headers=csrf)
    assert response.status_code == 200, response.text
    body = response.json()
    visible = {item["id"] for item in body["data"]}
    assert visible == {alpha["admin_id"], alpha["member_id"]}
    assert beta["admin_id"] not in visible and beta["member_id"] not in visible
    assert body["meta"] == {"page": 1, "page_size": 100, "total": 2}


@pytest.mark.asyncio
async def test_tenant_admin_cannot_update_foreign_user(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alpha = await _organization_admin(test_session_factory, "alpha")
    beta = await _organization_admin(test_session_factory, "beta")
    before = await _member_state(test_session_factory, beta["member_id"])
    csrf = await _login(client, alpha["admin_email"])

    response = await client.patch(
        f"/api/v1/users/{beta['member_id']}", json={"full_name": "attacker rewrite"}, headers=csrf
    )
    assert response.status_code == 404, response.text
    assert await _member_state(test_session_factory, beta["member_id"]) == before

    async with test_session_factory() as session:
        events = int(
            await session.scalar(
                select(func.count())
                .select_from(SecurityEvent)
                .where(
                    SecurityEvent.event_type == "USER_UPDATED",
                    SecurityEvent.actor_user_id == uuid.UUID(alpha["admin_id"]),
                )
            )
            or 0
        )
    assert events == 0


@pytest.mark.asyncio
async def test_tenant_admin_cannot_deactivate_foreign_user(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alpha = await _organization_admin(test_session_factory, "alpha")
    beta = await _organization_admin(test_session_factory, "beta")
    csrf = await _login(client, alpha["admin_email"])

    response = await client.patch(
        f"/api/v1/users/{beta['member_id']}", json={"is_active": False}, headers=csrf
    )
    assert response.status_code == 404, response.text

    state = await _member_state(test_session_factory, beta["member_id"])
    assert state["is_active"] is True
    still_active = await client.post(
        "/auth/login", json={"email": beta["member_email"], "password": _PASSWORD}
    )
    assert still_active.status_code == 200, still_active.text


@pytest.mark.asyncio
async def test_tenant_admin_cannot_assign_role_to_foreign_user(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alpha = await _organization_admin(test_session_factory, "alpha")
    beta = await _organization_admin(test_session_factory, "beta")
    before = await _member_state(test_session_factory, beta["member_id"])
    csrf = await _login(client, alpha["admin_email"])

    response = await client.post(
        f"/api/v1/users/{beta['member_id']}/assign-role",
        json={"role_id": int(alpha["admin_role_id"])},
        headers=csrf,
    )
    assert response.status_code == 404, response.text
    assert await _member_state(test_session_factory, beta["member_id"]) == before


@pytest.mark.asyncio
async def test_tenant_admin_cannot_remove_role_from_foreign_user(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alpha = await _organization_admin(test_session_factory, "alpha")
    beta = await _organization_admin(test_session_factory, "beta")
    before = await _member_state(test_session_factory, beta["member_id"])
    csrf = await _login(client, alpha["admin_email"])

    response = await client.delete(
        f"/api/v1/users/{beta['member_id']}/roles/{beta['member_role_id']}", headers=csrf
    )
    assert response.status_code == 404, response.text
    assert await _member_state(test_session_factory, beta["member_id"]) == before


@pytest.mark.asyncio
async def test_foreign_user_is_indistinguishable_from_missing_user(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alpha = await _organization_admin(test_session_factory, "alpha")
    beta = await _organization_admin(test_session_factory, "beta")
    csrf = await _login(client, alpha["admin_email"])

    foreign = await client.patch(
        f"/api/v1/users/{beta['member_id']}", json={"full_name": "x"}, headers=csrf
    )
    absent = await client.patch(
        f"/api/v1/users/{uuid.uuid4()}", json={"full_name": "x"}, headers=csrf
    )
    assert foreign.status_code == absent.status_code == 404
    assert foreign.json()["error"] == absent.json()["error"]


@pytest.mark.asyncio
async def test_client_cannot_supply_organization_id(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alpha = await _organization_admin(test_session_factory, "alpha")
    beta = await _organization_admin(test_session_factory, "beta")
    csrf = await _login(client, alpha["admin_email"])

    patched = await client.patch(
        f"/api/v1/users/{alpha['member_id']}",
        json={"organization_id": beta["organization_id"]},
        headers=csrf,
    )
    assert patched.status_code == 422, patched.text

    created = await client.post(
        "/api/v1/users",
        json={
            "email": f"ua-smuggle-{uuid.uuid4().hex[:8]}@example.com",
            "full_name": "TEST smuggle",
            "password": _PASSWORD,
            "organization_id": beta["organization_id"],
        },
        headers=csrf,
    )
    assert created.status_code == 422, created.text

    plain = await client.post(
        "/api/v1/users",
        json={
            "email": f"ua-plain-{uuid.uuid4().hex[:8]}@example.com",
            "full_name": "TEST plain",
            "password": _PASSWORD,
        },
        headers=csrf,
    )
    assert plain.status_code == 201, plain.text
    state = await _member_state(test_session_factory, plain.json()["id"])
    assert state["organization_id"] == alpha["organization_id"]


@pytest.mark.asyncio
async def test_same_tenant_administration_still_works(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alpha = await _organization_admin(test_session_factory, "alpha")
    csrf = await _login(client, alpha["admin_email"])

    renamed = await client.patch(
        f"/api/v1/users/{alpha['member_id']}", json={"full_name": "renamed member"}, headers=csrf
    )
    assert renamed.status_code == 200, renamed.text
    assert renamed.json()["full_name"] == "renamed member"

    async with test_session_factory() as session:
        extra = Role(name=f"ua_extra_{uuid.uuid4().hex[:12]}", description="TEST FIXTURE")
        session.add(extra)
        await session.flush()
        role_id = extra.id
        await session.commit()

    assigned = await client.post(
        f"/api/v1/users/{alpha['member_id']}/assign-role",
        json={"role_id": role_id},
        headers=csrf,
    )
    assert assigned.status_code == 200, assigned.text
    assert "roles" in assigned.json()

    removed = await client.delete(
        f"/api/v1/users/{alpha['member_id']}/roles/{role_id}", headers=csrf
    )
    assert removed.status_code == 200, removed.text
    state = await _member_state(test_session_factory, alpha["member_id"])
    assert state["role_count"] == 1


@pytest.mark.asyncio
async def test_super_admin_retains_cross_tenant_user_administration(
    client: AsyncClient, registered_test_admin: dict[str, Any], test_session_factory: Any
) -> None:
    alpha = await _organization_admin(test_session_factory, "alpha")
    beta = await _organization_admin(test_session_factory, "beta")
    csrf = await _login(
        client, str(registered_test_admin["email"]), str(registered_test_admin["password"])
    )

    listed = await client.get("/api/v1/users", params={"page": 1, "page_size": 100})
    assert listed.status_code == 200, listed.text
    visible = {item["id"] for item in listed.json()["data"]}
    assert {alpha["member_id"], beta["member_id"]} <= visible

    renamed = await client.patch(
        f"/api/v1/users/{beta['member_id']}", json={"full_name": "super admin edit"}, headers=csrf
    )
    assert renamed.status_code == 200, renamed.text
    assert (await _member_state(test_session_factory, beta["member_id"]))["full_name"] == (
        "super admin edit"
    )

    assigned = await client.post(
        f"/api/v1/users/{beta['member_id']}/assign-role",
        json={"role_id": int(alpha["admin_role_id"])},
        headers=csrf,
    )
    assert assigned.status_code == 200, assigned.text
    removed = await client.delete(
        f"/api/v1/users/{beta['member_id']}/roles/{alpha['admin_role_id']}", headers=csrf
    )
    assert removed.status_code == 200, removed.text


@pytest.mark.asyncio
async def test_organizationless_admin_cannot_reach_organization_users(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alpha = await _organization_admin(test_session_factory, "alpha")
    suffix = uuid.uuid4().hex
    async with test_session_factory() as session:
        role = Role(name=f"ua_loose_{suffix[:12]}", description="TEST FIXTURE")
        loose = User(
            email=f"ua-loose-{suffix}@example.com",
            pw_hash=hash_password(_PASSWORD),
            full_name="TEST organizationless admin",
        )
        session.add_all([role, loose])
        await session.flush()
        loose_id = loose.id
        session.add(UserRole(user_id=loose_id, role_id=role.id))
        for resource, permission in _USER_PERMISSIONS:
            session.add(RolePermission(role_id=role.id, resource=resource, permission=permission))
        await session.commit()

    csrf = await _login(client, f"ua-loose-{suffix}@example.com")
    listed = await client.get("/api/v1/users", params={"page": 1, "page_size": 100})
    assert listed.status_code == 200, listed.text
    visible = {item["id"] for item in listed.json()["data"]}
    assert visible == {str(loose_id)}

    for method, path, payload in (
        ("patch", f"/api/v1/users/{alpha['member_id']}", {"full_name": "nope"}),
        (
            "post",
            f"/api/v1/users/{alpha['member_id']}/assign-role",
            {"role_id": int(alpha["member_role_id"])},
        ),
    ):
        response = await client.request(method.upper(), path, json=payload, headers=csrf)
        assert response.status_code == 404, (path, response.text)
    deleted = await client.delete(
        f"/api/v1/users/{alpha['member_id']}/roles/{alpha['member_role_id']}", headers=csrf
    )
    assert deleted.status_code == 404, deleted.text
