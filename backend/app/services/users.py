"""User administration services with deny-by-default role assignment."""

from __future__ import annotations

import uuid

import anyio
from fastapi import Request
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.client_ip import client_ip
from app.core.errors import AuthorizationError, ConflictError, NotFoundError
from app.core.security import hash_password
from app.models.user import User, UserRole
from app.repositories.roles import get_role
from app.repositories.security_events import append_security_event
from app.repositories.users import get_scoped_user, get_user_by_email, list_scoped_users
from app.schemas.users import UserCreate, UserUpdate


def _source_ip(request: Request) -> str | None:
    return client_ip(request)


async def _audit_privilege_denial(
    session: AsyncSession, actor: User, request: Request, reason: str, target_id: uuid.UUID
) -> None:
    await append_security_event(
        session,
        event_type="PRIVILEGE_CHANGE_BLOCKED",
        severity="HIGH",
        metadata_json={"reason": reason, "target_user_id": str(target_id)},
        actor_user_id=actor.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=_source_ip(request),
    )
    await session.commit()


async def create_user(
    session: AsyncSession, actor: User, body: UserCreate, request: Request
) -> User:
    email = str(body.email).lower()
    if await get_user_by_email(session, email):
        raise ConflictError()
    user = User(
        email=email,
        full_name=body.full_name,
        pw_hash=await anyio.to_thread.run_sync(hash_password, body.password.get_secret_value()),
        is_active=True,
        organization_id=actor.organization_id,
        created_by_id=actor.id,
        user_roles=[],
    )
    session.add(user)
    await session.flush()
    await append_security_event(
        session,
        event_type="USER_CREATED",
        severity="MEDIUM",
        metadata_json={"target_user_id": str(user.id)},
        actor_user_id=actor.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=_source_ip(request),
    )
    return user


async def list_user_page(
    session: AsyncSession, actor: User, page: int, page_size: int
) -> tuple[list[User], int]:
    return await list_scoped_users(session, actor, (page - 1) * page_size, page_size)


async def update_user(
    session: AsyncSession,
    redis: Redis,
    actor: User,
    target_id: uuid.UUID,
    body: UserUpdate,
    request: Request,
) -> User:
    target = await get_scoped_user(session, actor, target_id)
    if target is None:
        raise NotFoundError()
    if target.id == actor.id and body.is_active is False:
        await _audit_privilege_denial(session, actor, request, "self_deactivation", target.id)
        raise AuthorizationError()
    if body.is_active is False and any(
        item.role.name == "super_admin" for item in target.user_roles
    ):
        await _audit_privilege_denial(
            session, actor, request, "super_admin_deactivation", target.id
        )
        raise AuthorizationError()
    changed: list[str] = []
    if "full_name" in body.model_fields_set:
        target.full_name = body.full_name
        changed.append("full_name")
    if body.is_active is not None and target.is_active != body.is_active:
        target.is_active = body.is_active
        changed.append("is_active")
        if not body.is_active:
            await redis.incr(f"auth-version:{target.id}")
    await append_security_event(
        session,
        event_type="USER_UPDATED",
        severity="HIGH" if "is_active" in changed else "LOW",
        metadata_json={"target_user_id": str(target.id), "changed_fields": changed},
        actor_user_id=actor.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=_source_ip(request),
    )
    await session.flush()
    return target


async def assign_role(
    session: AsyncSession,
    actor: User,
    target_id: uuid.UUID,
    role_id: int,
    request: Request,
) -> User:
    if actor.id == target_id:
        await _audit_privilege_denial(session, actor, request, "self_role_assignment", target_id)
        raise AuthorizationError()
    target = await get_scoped_user(session, actor, target_id)
    role = await get_role(session, role_id)
    if target is None or role is None:
        raise NotFoundError()
    if role.name == "super_admin":
        await _audit_privilege_denial(
            session, actor, request, "reserved_super_admin_assignment", target_id
        )
        raise AuthorizationError()
    if any(assignment.role_id == role_id for assignment in target.user_roles):
        raise ConflictError()
    target.user_roles.append(UserRole(role=role))
    await append_security_event(
        session,
        event_type="USER_ROLE_ASSIGNED",
        severity="HIGH",
        metadata_json={
            "target_user_id": str(target.id),
            "role_id": role.id,
            "role_name": role.name,
        },
        actor_user_id=actor.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=_source_ip(request),
    )
    await session.flush()
    return target


async def remove_role(
    session: AsyncSession,
    actor: User,
    target_id: uuid.UUID,
    role_id: int,
    request: Request,
) -> User:
    if actor.id == target_id:
        await _audit_privilege_denial(session, actor, request, "self_role_removal", target_id)
        raise AuthorizationError()
    target = await get_scoped_user(session, actor, target_id)
    role = await get_role(session, role_id)
    if target is None or role is None:
        raise NotFoundError()
    if role.name == "super_admin":
        await _audit_privilege_denial(
            session, actor, request, "reserved_super_admin_removal", target_id
        )
        raise AuthorizationError()
    assignment = next((item for item in target.user_roles if item.role_id == role_id), None)
    if assignment is None:
        raise NotFoundError()
    target.user_roles.remove(assignment)
    await append_security_event(
        session,
        event_type="USER_ROLE_REMOVED",
        severity="HIGH",
        metadata_json={
            "target_user_id": str(target.id),
            "role_id": role.id,
            "role_name": role.name,
        },
        actor_user_id=actor.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=_source_ip(request),
    )
    await session.flush()
    return target
