"""Authorized user administration endpoints."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel
from redis.asyncio import Redis

from app.core.dependencies import require_permission
from app.core.redis_client import get_redis
from app.db.session import DbSession
from app.models.user import User
from app.schemas.users import RoleAssignmentRequest, UserCreate, UserResponse, UserUpdate
from app.services.users import assign_role, create_user, list_user_page, remove_role, update_user

router = APIRouter(prefix="/users")


class UserListResponse(BaseModel):
    data: list[UserResponse]
    meta: dict[str, int]


def serialize_user(user: User) -> UserResponse:
    return UserResponse.model_validate(
        {
            "id": user.id,
            "email": user.email,
            "full_name": user.full_name,
            "is_active": user.is_active,
            "last_login": user.last_login,
            "roles": sorted({assignment.role.name for assignment in user.user_roles}),
        }
    )


@router.post("", status_code=201, response_model=UserResponse)
async def create_user_route(
    body: UserCreate,
    request: Request,
    session: DbSession,
    actor: Annotated[User, Depends(require_permission("users", "create"))],
) -> UserResponse:
    user = await create_user(session, actor, body, request)
    await session.commit()
    return serialize_user(user)


@router.get("", response_model=UserListResponse)
async def list_users_route(
    session: DbSession,
    *,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
    actor: Annotated[User, Depends(require_permission("users", "read"))],
) -> UserListResponse:
    users, total = await list_user_page(session, actor, page, page_size)
    return UserListResponse(
        data=[serialize_user(user) for user in users],
        meta={"page": page, "page_size": page_size, "total": total},
    )


@router.patch("/{user_id}", response_model=UserResponse)
async def update_user_route(
    user_id: uuid.UUID,
    body: UserUpdate,
    request: Request,
    session: DbSession,
    actor: Annotated[User, Depends(require_permission("users", "update"))],
    redis: Annotated[Redis, Depends(get_redis)],
) -> UserResponse:
    user = await update_user(session, redis, actor, user_id, body, request)
    await session.commit()
    return serialize_user(user)


@router.post("/{user_id}/assign-role", response_model=UserResponse)
async def assign_role_route(
    user_id: uuid.UUID,
    body: RoleAssignmentRequest,
    request: Request,
    session: DbSession,
    actor: Annotated[User, Depends(require_permission("users", "assign_role"))],
) -> UserResponse:
    user = await assign_role(session, actor, user_id, body.role_id, request)
    await session.commit()
    return serialize_user(user)


@router.delete("/{user_id}/roles/{role_id}", response_model=UserResponse)
async def remove_role_route(
    user_id: uuid.UUID,
    role_id: int,
    request: Request,
    session: DbSession,
    actor: Annotated[User, Depends(require_permission("users", "assign_role"))],
) -> UserResponse:
    user = await remove_role(session, actor, user_id, role_id, request)
    await session.commit()
    return serialize_user(user)
