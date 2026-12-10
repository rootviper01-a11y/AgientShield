"""Ownership model for organization-less administrators.

An admin without an organization has no tenant boundary of its own, so its
administrative reach is limited to itself plus the organization-less accounts it
explicitly created. Legacy orphans (no recorded creator) are reachable only by
the platform ``super_admin`` — never pooled into a shared org-less workspace.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select, update

from app.core.security import hash_password
from app.models.organization import Organization
from app.models.user import Role, RolePermission, User, UserRole

_PASSWORD = "Orgless-Ownership-987!"

_USER_PERMISSIONS = (
    ("users", "create"),
    ("users", "read"),
    ("users", "update"),
    ("users", "assign_role"),
)


async def _orgless_admin(factory: Any, label: str) -> dict[str, str]:
    suffix = uuid.uuid4().hex
    email = f"own-{label}-{suffix}@example.com"
    async with factory() as session:
        role = Role(name=f"own_{label}_{suffix[:12]}", description="TEST FIXTURE")
        user = User(
            email=email, pw_hash=hash_password(_PASSWORD), full_name=f"TEST {label} orgless"
        )
        session.add_all([role, user])
        await session.flush()
        user_id, role_id = user.id, role.id
        session.add(UserRole(user_id=user_id, role_id=role_id))
        for resource, permission in _USER_PERMISSIONS:
            session.add(RolePermission(role_id=role_id, resource=resource, permission=permission))
        await session.commit()
    return {"id": str(user_id), "email": email, "role_id": str(role_id)}


async def _login(client: AsyncClient, email: str, password: str = _PASSWORD) -> dict[str, str]:
    response = await client.post("/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200, response.text
    return {"X-CSRF-Token": response.json()["csrf_token"]}


async def _create_user(client: AsyncClient, csrf: dict[str, str], label: str) -> dict[str, Any]:
    response = await client.post(
        "/api/v1/users",
        json={
            "email": f"own-created-{label}-{uuid.uuid4().hex[:8]}@example.com",
            "full_name": f"TEST created {label}",
            "password": _PASSWORD,
        },
        headers=csrf,
    )
    assert response.status_code == 201, response.text
    return response.json()


@pytest.mark.asyncio
async def test_orgless_admin_sees_itself_and_only_accounts_it_created(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alice = await _orgless_admin(test_session_factory, "alice")
    bob = await _orgless_admin(test_session_factory, "bob")
    csrf = await _login(client, alice["email"])
    created = await _create_user(client, csrf, "alice")

    listed = await client.get("/api/v1/users", params={"page": 1, "page_size": 100})
    assert listed.status_code == 200, listed.text
    visible = {item["id"] for item in listed.json()["data"]}
    assert visible == {alice["id"], created["id"]}
    assert bob["id"] not in visible

    async with test_session_factory() as session:
        creator = await session.scalar(
            select(User.created_by_id).where(User.id == uuid.UUID(created["id"]))
        )
    assert str(creator) == alice["id"]


@pytest.mark.asyncio
async def test_orgless_admin_cannot_administer_another_admins_account(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alice = await _orgless_admin(test_session_factory, "alice")
    bob = await _orgless_admin(test_session_factory, "bob")
    alice_csrf = await _login(client, alice["email"])
    created = await _create_user(client, alice_csrf, "alice")

    bob_csrf = await _login(client, bob["email"])
    patched = await client.patch(
        f"/api/v1/users/{created['id']}", json={"full_name": "hijacked"}, headers=bob_csrf
    )
    assert patched.status_code == 404, patched.text
    assigned = await client.post(
        f"/api/v1/users/{created['id']}/assign-role",
        json={"role_id": int(bob["role_id"])},
        headers=bob_csrf,
    )
    assert assigned.status_code == 404, assigned.text

    async with test_session_factory() as session:
        target = await session.scalar(select(User).where(User.id == uuid.UUID(created["id"])))
        assert target is not None
        assert target.full_name == "TEST created alice"
        assert target.is_active is True


@pytest.mark.asyncio
async def test_legacy_orphan_accounts_are_only_manageable_by_super_admin(
    client: AsyncClient, registered_test_admin: dict[str, Any], test_session_factory: Any
) -> None:
    alice = await _orgless_admin(test_session_factory, "alice")
    suffix = uuid.uuid4().hex
    async with test_session_factory() as session:
        orphan = User(
            email=f"own-orphan-{suffix}@example.com",
            pw_hash=hash_password(_PASSWORD),
            full_name="TEST legacy orphan",
        )
        session.add(orphan)
        await session.commit()
        orphan_id = str(orphan.id)

    alice_csrf = await _login(client, alice["email"])
    listed = await client.get("/api/v1/users", params={"page": 1, "page_size": 100})
    assert orphan_id not in {item["id"] for item in listed.json()["data"]}
    denied = await client.patch(
        f"/api/v1/users/{orphan_id}", json={"full_name": "nope"}, headers=alice_csrf
    )
    assert denied.status_code == 404, denied.text

    super_csrf = await _login(
        client,
        str(registered_test_admin["email"]),
        str(registered_test_admin["password"]),
    )
    allowed = await client.patch(
        f"/api/v1/users/{orphan_id}", json={"full_name": "platform repair"}, headers=super_csrf
    )
    assert allowed.status_code == 200, allowed.text


@pytest.mark.asyncio
async def test_created_account_leaves_orgless_scope_once_it_joins_an_organization(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alice = await _orgless_admin(test_session_factory, "alice")
    csrf = await _login(client, alice["email"])
    created = await _create_user(client, csrf, "alice")

    async with test_session_factory() as session:
        organization = Organization(name=f"TEST own org {uuid.uuid4().hex}")
        session.add(organization)
        await session.flush()
        await session.execute(
            update(User)
            .where(User.id == uuid.UUID(created["id"]))
            .values(organization_id=organization.id)
        )
        await session.commit()

    listed = await client.get("/api/v1/users", params={"page": 1, "page_size": 100})
    assert created["id"] not in {item["id"] for item in listed.json()["data"]}
    denied = await client.patch(
        f"/api/v1/users/{created['id']}", json={"full_name": "nope"}, headers=csrf
    )
    assert denied.status_code == 404, denied.text


@pytest.mark.asyncio
async def test_orgless_admin_can_still_manage_accounts_it_created(
    client: AsyncClient, test_session_factory: Any
) -> None:
    alice = await _orgless_admin(test_session_factory, "alice")
    csrf = await _login(client, alice["email"])
    created = await _create_user(client, csrf, "alice")

    renamed = await client.patch(
        f"/api/v1/users/{created['id']}", json={"full_name": "renamed by creator"}, headers=csrf
    )
    assert renamed.status_code == 200, renamed.text
    deactivated = await client.patch(
        f"/api/v1/users/{created['id']}", json={"is_active": False}, headers=csrf
    )
    assert deactivated.status_code == 200, deactivated.text

    async with test_session_factory() as session:
        target = await session.scalar(select(User).where(User.id == uuid.UUID(created["id"])))
        assert target is not None
        assert target.is_active is False
