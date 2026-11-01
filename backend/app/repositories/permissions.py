"""Role permission reads used by server-side authorization dependencies."""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.user import RolePermission, UserRole


async def permissions_for_user(
    session: AsyncSession,
    user_id: uuid.UUID,
) -> list[tuple[str, str]]:
    """Return (resource, permission) pairs granted through the user's roles."""
    statement = (
        select(RolePermission.resource, RolePermission.permission)
        .select_from(UserRole)
        .join(RolePermission, RolePermission.role_id == UserRole.role_id)
        .where(UserRole.user_id == user_id)
        .order_by(RolePermission.resource, RolePermission.permission)
    )
    result = await session.execute(statement)
    return [(row.resource, row.permission) for row in result]
