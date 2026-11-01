"""Authorized role and permission administration endpoints."""

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel

from app.core.dependencies import require_permission
from app.db.session import DbSession
from app.models.user import User
from app.schemas.roles import RoleCreate, RoleResponse, RoleUpdate
from app.services.roles import create_role, list_role_records, update_role

router = APIRouter(prefix="/roles")


class RoleListResponse(BaseModel):
    data: list[RoleResponse]
    meta: dict[str, int]


@router.get("", response_model=RoleListResponse)
async def list_roles_route(
    session: DbSession,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    _actor: User = Depends(require_permission("roles", "read")),
) -> RoleListResponse:
    roles, total = await list_role_records(session, page, page_size)
    return RoleListResponse(
        data=[RoleResponse.model_validate(role) for role in roles],
        meta={"page": page, "page_size": page_size, "total": total},
    )


@router.post("", status_code=201, response_model=RoleResponse)
async def create_role_route(
    body: RoleCreate,
    request: Request,
    session: DbSession,
    actor: User = Depends(require_permission("roles", "create")),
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
    actor: User = Depends(require_permission("roles", "update")),
) -> RoleResponse:
    role = await update_role(session, actor, role_id, body, request)
    await session.commit()
    return RoleResponse.model_validate(role)
