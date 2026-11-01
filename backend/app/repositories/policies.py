"""Persistence operations for policies and immutable policy versions."""

from __future__ import annotations

import uuid
from typing import cast

from sqlalchemy import ColumnElement, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.policy import Policy, PolicyType, PolicyVersion


async def get_policy(
    session: AsyncSession, policy_id: uuid.UUID, lock: bool = False
) -> Policy | None:
    statement = select(Policy).where(Policy.id == policy_id)
    if lock:
        statement = statement.with_for_update()
    result = await session.execute(statement)
    return result.scalar_one_or_none()


async def get_policy_by_name(session: AsyncSession, name: str) -> Policy | None:
    result = await session.execute(select(Policy).where(Policy.name == name))
    return result.scalar_one_or_none()


async def list_policies(
    session: AsyncSession,
    offset: int,
    limit: int,
    policy_type: PolicyType | None = None,
    agent_id: uuid.UUID | None = None,
    tool_id: uuid.UUID | None = None,
    include_inactive: bool = False,
) -> tuple[list[Policy], int]:
    filters: list[ColumnElement[bool]] = []
    if not include_inactive:
        filters.append(Policy.is_active.is_(True))
    if policy_type is not None:
        filters.append(Policy.type == policy_type)
    if agent_id is not None:
        filters.append(Policy.agent_id == agent_id)
    if tool_id is not None:
        filters.append(Policy.tool_id == tool_id)
    total = await session.scalar(select(func.count()).select_from(Policy).where(*filters))
    result = await session.execute(
        select(Policy)
        .where(*filters)
        .order_by(Policy.priority, Policy.name, Policy.id)
        .offset(offset)
        .limit(limit)
    )
    return list(result.scalars()), int(total or 0)


async def list_policy_versions(
    session: AsyncSession, policy_id: uuid.UUID, offset: int, limit: int
) -> tuple[list[PolicyVersion], int]:
    filters = [PolicyVersion.policy_id == policy_id]
    total = await session.scalar(select(func.count()).select_from(PolicyVersion).where(*filters))
    result = await session.execute(
        select(PolicyVersion)
        .where(*filters)
        .order_by(PolicyVersion.version_number.desc())
        .offset(offset)
        .limit(limit)
    )
    return list(result.scalars()), int(total or 0)


async def next_version_number(session: AsyncSession, policy_id: uuid.UUID) -> int:
    current = await session.scalar(
        select(func.max(PolicyVersion.version_number)).where(PolicyVersion.policy_id == policy_id)
    )
    return int(current or 0) + 1


async def latest_policy_version_id(session: AsyncSession, policy_id: uuid.UUID) -> uuid.UUID | None:
    return cast(
        uuid.UUID | None,
        await session.scalar(
            select(PolicyVersion.id)
            .where(PolicyVersion.policy_id == policy_id)
            .order_by(PolicyVersion.version_number.desc())
            .limit(1)
        ),
    )


async def policies_for_gateway(
    session: AsyncSession, agent_id: uuid.UUID, tool_id: uuid.UUID, limit: int = 1001
) -> list[Policy]:
    result = await session.scalars(
        select(Policy)
        .where(
            Policy.is_active.is_(True),
            or_(Policy.agent_id.is_(None), Policy.agent_id == agent_id),
            or_(Policy.tool_id.is_(None), Policy.tool_id == tool_id),
        )
        .order_by(Policy.priority, Policy.id)
        .limit(limit)
    )
    return list(result)
