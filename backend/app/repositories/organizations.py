"""Tenant (organization) persistence queries with actor-scoped visibility."""

from __future__ import annotations

import uuid

from sqlalchemy import ColumnElement, false, func, select, true
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.organization import Organization
from app.models.user import User


async def get_organization(
    session: AsyncSession, organization_id: uuid.UUID
) -> Organization | None:
    """Unscoped lookup for platform lifecycle operations (super_admin only)."""
    result = await session.execute(select(Organization).where(Organization.id == organization_id))
    return result.scalar_one_or_none()


def organization_scope(actor: User) -> ColumnElement[bool]:
    """Tenant visibility boundary.

    A platform ``super_admin`` sees every tenant. An organization member sees
    only its own tenant. An organization-less actor has no tenant to inspect, so
    it sees none (fail-closed) rather than a pooled list of every workspace.
    """
    if any(assignment.role.name == "super_admin" for assignment in actor.user_roles):
        return true()
    if actor.organization_id is not None:
        return Organization.id == actor.organization_id
    return false()


async def get_scoped_organization(
    session: AsyncSession, actor: User, organization_id: uuid.UUID
) -> Organization | None:
    result = await session.execute(
        select(Organization).where(Organization.id == organization_id, organization_scope(actor))
    )
    return result.scalar_one_or_none()


async def list_scoped_organizations(
    session: AsyncSession, actor: User, offset: int, limit: int
) -> tuple[list[Organization], int]:
    scope = organization_scope(actor)
    count = await session.scalar(select(func.count()).select_from(Organization).where(scope))
    result = await session.execute(
        select(Organization)
        .where(scope)
        .order_by(Organization.name, Organization.id)
        .offset(offset)
        .limit(limit)
    )
    return list(result.scalars()), int(count or 0)
