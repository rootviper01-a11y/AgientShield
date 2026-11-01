"""Role management services. The bootstrap super_admin role is immutable here."""

from __future__ import annotations

from collections.abc import Sequence

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import AuthorizationError, ConflictError, NotFoundError
from app.models.user import Role, RolePermission, User
from app.repositories.roles import get_role, get_role_by_name, list_roles
from app.repositories.security_events import append_security_event
from app.schemas.roles import PermissionGrant, RoleCreate, RoleUpdate


async def list_role_records(
    session: AsyncSession, page: int, page_size: int
) -> tuple[list[Role], int]:
    return await list_roles(session, (page - 1) * page_size, page_size)


def _role_permissions(values: Sequence[PermissionGrant]) -> list[RolePermission]:
    return [RolePermission(resource=item.resource, permission=item.permission) for item in values]


async def create_role(
    session: AsyncSession, actor: User, body: RoleCreate, request: Request
) -> Role:
    if await get_role_by_name(session, body.name):
        raise ConflictError()
    role = Role(
        name=body.name,
        description=body.description,
        permissions=_role_permissions(body.permissions),
    )
    session.add(role)
    await session.flush()
    await append_security_event(
        session,
        event_type="ROLE_CREATED",
        severity="HIGH",
        metadata_json={"role_id": role.id, "role_name": role.name},
        actor_user_id=actor.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=request.client.host if request.client else None,
    )
    return role


async def update_role(
    session: AsyncSession, actor: User, role_id: int, body: RoleUpdate, request: Request
) -> Role:
    role = await get_role(session, role_id)
    if role is None:
        raise NotFoundError()
    if role.name == "super_admin":
        raise AuthorizationError()
    changes = body.model_dump(exclude_unset=True)
    if "permissions" in changes and any(
        assignment.role_id == role.id for assignment in actor.user_roles
    ):
        await append_security_event(
            session,
            event_type="PRIVILEGE_CHANGE_BLOCKED",
            severity="HIGH",
            metadata_json={"reason": "self_role_permission_edit", "role_id": role.id},
            actor_user_id=actor.id,
            request_id=getattr(request.state, "request_id", None),
            source_ip=request.client.host if request.client else None,
        )
        await session.commit()
        raise AuthorizationError()
    if (
        changes.get("name")
        and changes["name"] != role.name
        and await get_role_by_name(session, changes["name"])
    ):
        raise ConflictError()
    if "name" in changes and changes["name"] is not None:
        role.name = changes["name"]
    if "description" in changes:
        role.description = changes["description"]
    if "permissions" in changes and changes["permissions"] is not None:
        desired = {(item.resource, item.permission) for item in body.permissions or []}
        existing = {(item.resource, item.permission): item for item in role.permissions}
        for pair, permission in existing.items():
            if pair not in desired:
                role.permissions.remove(permission)
        for pair in desired - existing.keys():
            resource_name, permission_name = pair
            role.permissions.append(
                RolePermission(resource=resource_name, permission=permission_name)
            )
    await append_security_event(
        session,
        event_type="ROLE_UPDATED",
        severity="HIGH",
        metadata_json={
            "role_id": role.id,
            "role_name": role.name,
            "changed_fields": sorted(changes),
        },
        actor_user_id=actor.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=request.client.host if request.client else None,
    )
    await session.flush()
    return role
