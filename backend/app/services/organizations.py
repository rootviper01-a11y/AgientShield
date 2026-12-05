"""Tenant provisioning and lifecycle operations (platform super_admin only)."""

from __future__ import annotations

import uuid

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.client_ip import client_ip
from app.core.errors import ConflictError, NotFoundError
from app.models.organization import Organization, OrganizationStatus
from app.models.user import User
from app.repositories.organizations import (
    get_organization,
    get_scoped_organization,
    list_scoped_organizations,
)
from app.repositories.security_events import append_security_event
from app.schemas.organizations import OrganizationCreate


async def provision_organization(
    session: AsyncSession, actor: User, body: OrganizationCreate, request: Request
) -> Organization:
    initial_admin: User | None = None
    if body.admin_user_id is not None:
        initial_admin = await session.scalar(select(User).where(User.id == body.admin_user_id))
        if initial_admin is None:
            raise NotFoundError("The requested initial administrator does not exist.")
        if initial_admin.organization_id is not None:
            raise ConflictError("That user already belongs to an organization.")
    organization = Organization(name=body.name, status=OrganizationStatus.ACTIVE)
    session.add(organization)
    await session.flush()
    if initial_admin is not None:
        initial_admin.organization_id = organization.id
    await append_security_event(
        session,
        event_type="TENANT_PROVISIONED",
        severity="HIGH",
        metadata_json={
            "organization_id": str(organization.id),
            "name": organization.name,
            "initial_admin_user_id": str(body.admin_user_id) if body.admin_user_id else None,
        },
        actor_user_id=actor.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=client_ip(request),
    )
    await session.commit()
    return organization


async def set_organization_status(
    session: AsyncSession,
    actor: User,
    organization_id: uuid.UUID,
    status: OrganizationStatus,
    reason: str | None,
    request: Request,
) -> Organization:
    # Unscoped lookup is deliberate: only a platform super_admin reaches this
    # service (enforced by require_super_admin), and lifecycle is a platform
    # operation across every tenant.
    organization = await get_organization(session, organization_id)
    if organization is None:
        raise NotFoundError()
    if organization.status == status:
        raise ConflictError("The organization is already in the requested state.")
    organization.status = status
    suspended = status == OrganizationStatus.SUSPENDED
    await append_security_event(
        session,
        event_type="TENANT_SUSPENDED" if suspended else "TENANT_ACTIVATED",
        severity="HIGH" if suspended else "MEDIUM",
        metadata_json={"organization_id": str(organization.id), "reason": reason},
        actor_user_id=actor.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=client_ip(request),
    )
    await session.commit()
    return organization


async def list_organization_page(
    session: AsyncSession, actor: User, page: int, page_size: int
) -> tuple[list[Organization], int]:
    return await list_scoped_organizations(session, actor, (page - 1) * page_size, page_size)


async def get_visible_organization(
    session: AsyncSession, actor: User, organization_id: uuid.UUID
) -> Organization:
    organization = await get_scoped_organization(session, actor, organization_id)
    if organization is None:
        raise NotFoundError()
    return organization
