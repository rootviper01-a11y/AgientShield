"""Authentication and database-backed authorization dependencies."""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from typing import Annotated, Any

from fastapi import Depends, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import AuthorizationError
from app.core.redis_client import get_redis
from app.db.session import get_session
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


def require_permission(resource: str, permission: str) -> Callable[..., Coroutine[Any, Any, User]]:
    async def dependency(
        request: Request,
        user: Annotated[User, Depends(authenticated_user)],
        session: Annotated[AsyncSession, Depends(get_session)],
    ) -> User:
        roles = {assignment.role.name for assignment in user.user_roles}
        if "super_admin" in roles:
            return user
        grants = await permissions_for_user(session, user.id)
        if (resource, permission) not in grants:
            await append_security_event(
                session,
                event_type="AUTHORIZATION_DENIED",
                severity="MEDIUM",
                metadata_json={"resource": resource, "permission": permission},
                actor_user_id=user.id,
                request_id=getattr(request.state, "request_id", None),
                source_ip=request.client.host if request.client else None,
            )
            await session.commit()
            raise AuthorizationError()
        return user

    return dependency
