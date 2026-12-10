"""Tenant (organization) provisioning and lifecycle authorization.

Tenant creation, suspension and activation are platform operator actions: only
``super_admin`` may perform them, and they are deliberately NOT grantable tenant
permissions. Reads are tenant-scoped. These tests pin that boundary, prove a
refused lifecycle call changed nothing, and verify the client cannot smuggle a
status or tenant identifier through the request body.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select

from app.core.security import hash_password
from app.models.organization import Organization, OrganizationStatus
from app.models.security_event import SecurityEvent
from app.models.user import Role, RolePermission, User, UserRole

_PASSWORD = "Tenant-Lifecycle-Test-987!"

_READ_PERMISSIONS = (
    ("organizations", "read"),
    ("agents", "read"),
    ("users", "read"),
)


async def _org_admin(
    factory: Any, label: str, *, permissions: tuple[tuple[str, str], ...] = _READ_PERMISSIONS
) -> dict[str, str]:
    suffix = uuid.uuid4().hex
    email = f"lc-{label}-{suffix}@example.com"
    async with factory() as session:
        organization = Organization(name=f"TEST lifecycle {label} {suffix}")
        role = Role(name=f"lc_{label}_{suffix[:12]}", description="TEST FIXTURE")
        user = User(email=email, pw_hash=hash_password(_PASSWORD), full_name=f"TEST {label} admin")
        session.add_all([organization, role, user])
        await session.flush()
        organization_id, user_id, role_id = organization.id, user.id, role.id
        user.organization_id = organization_id
        session.add(UserRole(user_id=user_id, role_id=role_id))
        for resource, permission in permissions:
            session.add(RolePermission(role_id=role_id, resource=resource, permission=permission))
        await session.commit()
    return {
        "organization_id": str(organization_id),
        "user_id": str(user_id),
        "email": email,
    }


async def _orgless_user(factory: Any, label: str) -> dict[str, str]:
    suffix = uuid.uuid4().hex
    email = f"lc-loose-{label}-{suffix}@example.com"
    async with factory() as session:
        user = User(
            email=email, pw_hash=hash_password(_PASSWORD), full_name=f"TEST orgless {label}"
        )
        session.add(user)
        await session.commit()
        return {"user_id": str(user.id), "email": email}


async def _login(client: AsyncClient, email: str, password: str = _PASSWORD) -> dict[str, str]:
    response = await client.post("/auth/login", json={"email": email, "password": password})
    assert response.status_code == 200, response.text
    return {"X-CSRF-Token": response.json()["csrf_token"]}


async def _org_count(factory: Any) -> int:
    async with factory() as session:
        return int(await session.scalar(select(func.count()).select_from(Organization)) or 0)


async def _org_status(factory: Any, organization_id: str) -> str:
    async with factory() as session:
        status = await session.scalar(
            select(Organization.status).where(Organization.id == uuid.UUID(organization_id))
        )
        assert status is not None
        return str(status.value)


@pytest.mark.asyncio
async def test_provisioning_is_reserved_to_super_admin(
    client: AsyncClient, registered_test_admin: dict[str, Any], test_session_factory: Any
) -> None:
    admin = await _org_admin(test_session_factory, "alpha")
    before = await _org_count(test_session_factory)

    # An organization administrator is not a platform operator.
    csrf = await _login(client, admin["email"])
    denied = await client.post(
        "/api/v1/organizations", json={"name": "TEST smuggled tenant"}, headers=csrf
    )
    assert denied.status_code == 403, denied.text
    await client.post("/auth/logout", headers=csrf)

    # An organization-less least-privilege user is also refused.
    loose = await _orgless_user(test_session_factory, "alpha")
    loose_csrf = await _login(client, loose["email"])
    denied_loose = await client.post(
        "/api/v1/organizations", json={"name": "TEST smuggled tenant 2"}, headers=loose_csrf
    )
    assert denied_loose.status_code == 403, denied_loose.text
    await client.post("/auth/logout", headers=loose_csrf)

    assert await _org_count(test_session_factory) == before

    async with test_session_factory() as session:
        denials = int(
            await session.scalar(
                select(func.count())
                .select_from(SecurityEvent)
                .where(SecurityEvent.event_type == "AUTHORIZATION_DENIED")
            )
            or 0
        )
    assert denials >= 2


@pytest.mark.asyncio
async def test_super_admin_provisions_an_active_tenant(
    client: AsyncClient, registered_test_admin: dict[str, Any], test_session_factory: Any
) -> None:
    csrf = await _login(
        client, str(registered_test_admin["email"]), str(registered_test_admin["password"])
    )
    name = f"TEST provisioned {uuid.uuid4().hex[:8]}"
    created = await client.post("/api/v1/organizations", json={"name": name}, headers=csrf)
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["name"] == name
    assert body["status"] == "ACTIVE"

    assert await _org_status(test_session_factory, body["id"]) == "ACTIVE"
    async with test_session_factory() as session:
        event = await session.scalar(
            select(SecurityEvent).where(
                SecurityEvent.event_type == "TENANT_PROVISIONED",
                SecurityEvent.actor_user_id == uuid.UUID(str(registered_test_admin["id"])),
            )
        )
    assert event is not None


@pytest.mark.asyncio
async def test_provisioning_binds_only_an_organizationless_initial_admin(
    client: AsyncClient, registered_test_admin: dict[str, Any], test_session_factory: Any
) -> None:
    csrf = await _login(
        client, str(registered_test_admin["email"]), str(registered_test_admin["password"])
    )
    loose = await _orgless_user(test_session_factory, "bind")
    created = await client.post(
        "/api/v1/organizations",
        json={"name": "TEST bound tenant", "admin_user_id": loose["user_id"]},
        headers=csrf,
    )
    assert created.status_code == 201, created.text
    organization_id = created.json()["id"]

    async with test_session_factory() as session:
        bound_org = await session.scalar(
            select(User.organization_id).where(User.id == uuid.UUID(loose["user_id"]))
        )
    assert str(bound_org) == organization_id

    # A user who already belongs to a tenant cannot be re-parented by provisioning.
    existing = await _org_admin(test_session_factory, "beta")
    before = await _org_count(test_session_factory)
    conflict = await client.post(
        "/api/v1/organizations",
        json={"name": "TEST hijack", "admin_user_id": existing["user_id"]},
        headers=csrf,
    )
    assert conflict.status_code == 409, conflict.text
    assert await _org_count(test_session_factory) == before
    async with test_session_factory() as session:
        unchanged = await session.scalar(
            select(User.organization_id).where(User.id == uuid.UUID(existing["user_id"]))
        )
    assert str(unchanged) == existing["organization_id"]

    missing = await client.post(
        "/api/v1/organizations",
        json={"name": "TEST ghost admin", "admin_user_id": str(uuid.uuid4())},
        headers=csrf,
    )
    assert missing.status_code == 404, missing.text
    assert await _org_count(test_session_factory) == before


@pytest.mark.asyncio
async def test_provisioning_rejects_client_supplied_lifecycle_fields(
    client: AsyncClient, registered_test_admin: dict[str, Any]
) -> None:
    csrf = await _login(
        client, str(registered_test_admin["email"]), str(registered_test_admin["password"])
    )
    for extra in (
        {"status": "SUSPENDED"},
        {"organization_id": str(uuid.uuid4())},
        {"id": str(uuid.uuid4())},
    ):
        response = await client.post(
            "/api/v1/organizations", json={"name": "TEST strict", **extra}, headers=csrf
        )
        assert response.status_code == 422, (extra, response.text)


@pytest.mark.asyncio
async def test_suspend_and_activate_are_reserved_to_super_admin(
    client: AsyncClient, registered_test_admin: dict[str, Any], test_session_factory: Any
) -> None:
    alpha = await _org_admin(test_session_factory, "alpha")
    beta = await _org_admin(test_session_factory, "beta")

    # A tenant admin cannot suspend its own tenant or another tenant.
    csrf = await _login(client, alpha["email"])
    own = await client.post(
        f"/api/v1/organizations/{alpha['organization_id']}/suspend", headers=csrf
    )
    assert own.status_code == 403, own.text
    cross = await client.post(
        f"/api/v1/organizations/{beta['organization_id']}/suspend", headers=csrf
    )
    assert cross.status_code == 403, cross.text
    assert await _org_status(test_session_factory, alpha["organization_id"]) == "ACTIVE"
    assert await _org_status(test_session_factory, beta["organization_id"]) == "ACTIVE"
    await client.post("/auth/logout", headers=csrf)

    super_csrf = await _login(
        client, str(registered_test_admin["email"]), str(registered_test_admin["password"])
    )
    suspended = await client.post(
        f"/api/v1/organizations/{beta['organization_id']}/suspend",
        json={"reason": "TEST platform suspension"},
        headers=super_csrf,
    )
    assert suspended.status_code == 200, suspended.text
    assert suspended.json()["status"] == "SUSPENDED"
    assert await _org_status(test_session_factory, beta["organization_id"]) == "SUSPENDED"

    # Suspending an already-suspended tenant is a conflict, not a duplicate event.
    again = await client.post(
        f"/api/v1/organizations/{beta['organization_id']}/suspend", headers=super_csrf
    )
    assert again.status_code == 409, again.text

    activated = await client.post(
        f"/api/v1/organizations/{beta['organization_id']}/activate", headers=super_csrf
    )
    assert activated.status_code == 200, activated.text
    assert activated.json()["status"] == "ACTIVE"
    assert await _org_status(test_session_factory, beta["organization_id"]) == "ACTIVE"

    unknown = await client.post(f"/api/v1/organizations/{uuid.uuid4()}/suspend", headers=super_csrf)
    assert unknown.status_code == 404, unknown.text


@pytest.mark.asyncio
async def test_tenant_reads_are_scoped_to_the_callers_organization(
    client: AsyncClient, registered_test_admin: dict[str, Any], test_session_factory: Any
) -> None:
    alpha = await _org_admin(test_session_factory, "alpha")
    beta = await _org_admin(test_session_factory, "beta")

    csrf = await _login(client, alpha["email"])
    listed = await client.get(
        "/api/v1/organizations", params={"page": 1, "page_size": 100}, headers=csrf
    )
    assert listed.status_code == 200, listed.text
    body = listed.json()
    assert {item["id"] for item in body["data"]} == {alpha["organization_id"]}
    assert body["meta"]["total"] == 1

    mine = await client.get(f"/api/v1/organizations/{alpha['organization_id']}", headers=csrf)
    assert mine.status_code == 200, mine.text
    foreign = await client.get(f"/api/v1/organizations/{beta['organization_id']}", headers=csrf)
    assert foreign.status_code == 404, foreign.text
    await client.post("/auth/logout", headers=csrf)

    # An organization-less reader has no tenant to inspect.
    loose = await _orgless_user(test_session_factory, "reader")
    async with test_session_factory() as session:
        role = Role(name=f"lc_read_{uuid.uuid4().hex[:12]}", description="TEST FIXTURE")
        session.add(role)
        await session.flush()
        session.add_all(
            [
                UserRole(user_id=uuid.UUID(loose["user_id"]), role_id=role.id),
                RolePermission(role_id=role.id, resource="organizations", permission="read"),
            ]
        )
        await session.commit()
    loose_csrf = await _login(client, loose["email"])
    empty = await client.get(
        "/api/v1/organizations", params={"page": 1, "page_size": 100}, headers=loose_csrf
    )
    assert empty.status_code == 200, empty.text
    assert empty.json()["data"] == []
    assert empty.json()["meta"]["total"] == 0
    await client.post("/auth/logout", headers=loose_csrf)

    super_csrf = await _login(
        client, str(registered_test_admin["email"]), str(registered_test_admin["password"])
    )
    every = await client.get(
        "/api/v1/organizations", params={"page": 1, "page_size": 100}, headers=super_csrf
    )
    assert every.status_code == 200, every.text
    visible = {item["id"] for item in every.json()["data"]}
    assert {alpha["organization_id"], beta["organization_id"]} <= visible


@pytest.mark.asyncio
async def test_lifecycle_transitions_are_audited(
    client: AsyncClient, registered_test_admin: dict[str, Any], test_session_factory: Any
) -> None:
    csrf = await _login(
        client, str(registered_test_admin["email"]), str(registered_test_admin["password"])
    )
    created = await client.post(
        "/api/v1/organizations", json={"name": "TEST audited tenant"}, headers=csrf
    )
    organization_id = created.json()["id"]
    await client.post(
        f"/api/v1/organizations/{organization_id}/suspend",
        json={"reason": "TEST audit"},
        headers=csrf,
    )
    await client.post(f"/api/v1/organizations/{organization_id}/activate", headers=csrf)

    async with test_session_factory() as session:
        types = set(
            (
                await session.scalars(
                    select(SecurityEvent.event_type).where(
                        SecurityEvent.actor_user_id == uuid.UUID(str(registered_test_admin["id"]))
                    )
                )
            ).all()
        )
    assert {"TENANT_PROVISIONED", "TENANT_SUSPENDED", "TENANT_ACTIVATED"} <= types
    assert OrganizationStatus.ACTIVE.value == "ACTIVE"
