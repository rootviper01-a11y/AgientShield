"""User persistence queries used by authentication services."""

from __future__ import annotations

import uuid

from sqlalchemy import ColumnElement, and_, func, or_, select, true
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.models.user import User, UserRole


async def get_user_by_email(session: AsyncSession, email: str) -> User | None:
    result = await session.execute(
        select(User)
        .options(selectinload(User.user_roles).selectinload(UserRole.role))
        .where(User.email == email)
    )
    return result.scalar_one_or_none()


async def get_user_by_id(session: AsyncSession, user_id: uuid.UUID) -> User | None:
    """Identity lookup for session resolution; never use it to authorize administration."""
    result = await session.execute(
        select(User)
        .options(selectinload(User.user_roles).selectinload(UserRole.role))
        .where(User.id == user_id)
    )
    return result.scalar_one_or_none()


def user_scope(actor: User) -> ColumnElement[bool]:
    """Tenant boundary for user administration.

    Organization members are scoped to their organization. An actor without an
    organization has no tenant to administer, so it may only manage itself and
    the organization-less accounts it explicitly created (``created_by_id``).
    Legacy organization-less accounts with no recorded creator are deliberately
    unreachable here: only a platform ``super_admin`` can administer them, which
    keeps orphaned accounts fail-closed instead of pooled into a shared workspace.
    """
    if any(assignment.role.name == "super_admin" for assignment in actor.user_roles):
        return true()
    if actor.organization_id is not None:
        return User.organization_id == actor.organization_id
    return or_(
        User.id == actor.id,
        and_(User.created_by_id == actor.id, User.organization_id.is_(None)),
    )


async def get_scoped_user(session: AsyncSession, actor: User, user_id: uuid.UUID) -> User | None:
    result = await session.execute(
        select(User)
        .options(selectinload(User.user_roles).selectinload(UserRole.role))
        .where(User.id == user_id, user_scope(actor))
    )
    return result.scalar_one_or_none()


async def list_scoped_users(
    session: AsyncSession, actor: User, offset: int, limit: int
) -> tuple[list[User], int]:
    scope = user_scope(actor)
    count = await session.scalar(select(func.count()).select_from(User).where(scope))
    result = await session.execute(
        select(User)
        .options(selectinload(User.user_roles).selectinload(UserRole.role))
        .where(scope)
        .order_by(User.email, User.id)
        .offset(offset)
        .limit(limit)
    )
    return list(result.scalars()), int(count or 0)
