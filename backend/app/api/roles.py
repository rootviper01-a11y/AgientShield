"""Authorized role and permission administration endpoints."""

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request

from app.core.dependencies import require_permission
from app.db.session import DbSession
from app.models.user import User
from app.schemas.roles import RoleCreate, RolePage, RoleResponse, RoleUpdate
from app.services.roles import create_role, list_role_page, update_role

router = APIRouter(prefix="/roles")


@router.get("", response_model=RolePage)
async def list_roles_route(
    session: DbSession,
    *,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
    _actor: Annotated[User, Depends(require_permission("roles", "read"))],
) -> RolePage:
    roles, total = await list_role_page(session, page, page_size)
    return RolePage(
        data=[RoleResponse.model_validate(role) for role in roles],
        meta={"page": page, "page_size": page_size, "total": total},
    )


@router.post("", status_code=201, response_model=RoleResponse)
async def create_role_route(
    body: RoleCreate,
    request: Request,
    session: DbSession,
    actor: Annotated[User, Depends(require_permission("roles", "create"))],
) -> RoleResponse:
    role = await create_role(session, actor, body, request)
    await session.commit()
    return RoleResponse.model_validate(role)


@router.patch("/{role_id}", response_model=RoleResponse)
async def update_role_route(
    role_id: int,
    body: RoleUpdate,
    request: Request,
    session: DbSession,
    actor: Annotated[User, Depends(require_permission("roles", "update"))],
) -> RoleResponse:
    role = await update_role(session, actor, role_id, body, request)
    await session.commit()
    return RoleResponse.model_validate(role)
