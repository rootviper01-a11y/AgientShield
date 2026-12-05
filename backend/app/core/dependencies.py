"""Authentication and database-backed authorization dependencies."""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from typing import Annotated, Any

from fastapi import Depends, Request, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.client_ip import client_ip
from app.core.errors import AuthorizationError, TenantSuspendedError
from app.core.redis_client import get_redis
from app.db.session import get_session
from app.models.organization import Organization, OrganizationStatus
from app.models.user import User
from app.repositories.permissions import permissions_for_user
from app.repositories.security_events import append_security_event
from app.services.auth import current_user


async def authenticated_user(
    request: Request,
    response: Response,
    session: Annotated[AsyncSession, Depends(get_session)],
) -> User:
    return await current_user(session, get_redis(), request, response)


async def require_super_admin(
    request: Request,
    user: Annotated[User, Depends(authenticated_user)],
    session: Annotated[AsyncSession, Depends(get_session)],
) -> User:
    """Gate platform-only operations (tenant provisioning and lifecycle).

    Tenant creation/suspension/activation is a platform operator action, not a
    grantable tenant permission, so it is restricted to ``super_admin`` rather
    than added to the role permission registry. This keeps tenant admins from
    acquiring global lifecycle privileges.
    """
    if not any(assignment.role.name == "super_admin" for assignment in user.user_roles):
        await append_security_event(
            session,
            event_type="AUTHORIZATION_DENIED",
            severity="MEDIUM",
            metadata_json={"resource": "organizations", "permission": "super_admin"},
            actor_user_id=user.id,
            request_id=getattr(request.state, "request_id", None),
            source_ip=client_ip(request),
        )
        await session.commit()
        raise AuthorizationError()
    return user


def require_permission(resource: str, permission: str) -> Callable[..., Coroutine[Any, Any, User]]:
    async def dependency(
        request: Request,
        user: Annotated[User, Depends(authenticated_user)],
        session: Annotated[AsyncSession, Depends(get_session)],
    ) -> User:
        roles = {assignment.role.name for assignment in user.user_roles}
        if "super_admin" in roles:
            return user
        # Tenant lifecycle is enforced before permissions: a suspended tenant
        # fails closed for every resource operation regardless of granted roles.
        # The status is read from the database, never from client-supplied data.
        if user.organization_id is not None:
            status = await session.scalar(
                select(Organization.status).where(Organization.id == user.organization_id)
            )
            if status == OrganizationStatus.SUSPENDED:
                await append_security_event(
                    session,
                    event_type="TENANT_SUSPENDED_ACCESS",
                    severity="MEDIUM",
                    metadata_json={
                        "resource": resource,
                        "permission": permission,
                        "organization_id": str(user.organization_id),
                    },
                    actor_user_id=user.id,
                    request_id=getattr(request.state, "request_id", None),
                    source_ip=client_ip(request),
                )
                await session.commit()
                raise TenantSuspendedError()
        grants = await permissions_for_user(session, user.id)
        if (resource, permission) not in grants:
            await append_security_event(
                session,
                event_type="AUTHORIZATION_DENIED",
                severity="MEDIUM",
                metadata_json={"resource": resource, "permission": permission},
                actor_user_id=user.id,
                request_id=getattr(request.state, "request_id", None),
                source_ip=client_ip(request),
            )
            await session.commit()
            raise AuthorizationError()
        return user

    return dependency
