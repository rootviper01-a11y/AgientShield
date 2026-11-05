"""Role and permission persistence operations."""

from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.user import Role


async def get_role(session: AsyncSession, role_id: int) -> Role | None:
    result = await session.execute(
        select(Role).options(selectinload(Role.permissions)).where(Role.id == role_id)
    )
    return result.scalar_one_or_none()


async def get_role_by_name(session: AsyncSession, name: str) -> Role | None:
    result = await session.execute(select(Role).where(Role.name == name))
    return result.scalar_one_or_none()


async def list_roles_page(session: AsyncSession, offset: int, limit: int) -> tuple[list[Role], int]:
    total = await session.scalar(select(func.count()).select_from(Role))
    result = await session.execute(
        select(Role)
        .options(selectinload(Role.permissions))
        .order_by(Role.name, Role.id)
        .offset(offset)
        .limit(limit)
    )
    return list(result.scalars()), int(total or 0)
