"""Authorized tool registry routes."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request, Response

from app.core.dependencies import require_permission
from app.db.session import DbSession
from app.models.user import User
from app.repositories.tools import get_tool
from app.schemas.tools import (
    AgentToolPermissionRequest,
    AgentToolPermissionResponse,
    ToolCreate,
    ToolPage,
    ToolResponse,
    ToolUpdate,
)
from app.services.tools import (
    create_tool,
    deactivate_tool,
    list_tool_page,
    set_agent_tool_permission,
    update_tool,
)

router = APIRouter(prefix="/tools")


@router.get("", response_model=ToolPage)
async def list_tools_route(
    session: DbSession,
    *,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
    include_inactive: Annotated[bool, Query()] = False,
    _actor: Annotated[User, Depends(require_permission("tools", "read"))],
) -> ToolPage:
    tools, total = await list_tool_page(session, page, page_size, not include_inactive)
    return ToolPage(
        data=[ToolResponse.model_validate(tool) for tool in tools],
        meta={"page": page, "page_size": page_size, "total": total},
    )


@router.post("", status_code=201, response_model=ToolResponse)
async def create_tool_route(
    body: ToolCreate,
    request: Request,
    session: DbSession,
    actor: Annotated[User, Depends(require_permission("tools", "create"))],
) -> ToolResponse:
    tool = await create_tool(session, actor, body, request)
    await session.commit()
    return ToolResponse.model_validate(tool)


@router.get("/{tool_id}", response_model=ToolResponse)
async def get_tool_route(
    tool_id: uuid.UUID,
    session: DbSession,
    _actor: Annotated[User, Depends(require_permission("tools", "read"))],
) -> ToolResponse:
    tool = await get_tool(session, tool_id)
    if tool is None:
        from app.core.errors import NotFoundError

        raise NotFoundError()
    return ToolResponse.model_validate(tool)


@router.patch("/{tool_id}", response_model=ToolResponse)
async def update_tool_route(
    tool_id: uuid.UUID,
    body: ToolUpdate,
    request: Request,
    session: DbSession,
    actor: Annotated[User, Depends(require_permission("tools", "update"))],
) -> ToolResponse:
    tool = await update_tool(session, actor, tool_id, body, request)
    await session.commit()
    return ToolResponse.model_validate(tool)


@router.delete("/{tool_id}", status_code=204)
async def deactivate_tool_route(
    tool_id: uuid.UUID,
    request: Request,
    session: DbSession,
    actor: Annotated[User, Depends(require_permission("tools", "delete"))],
) -> Response:
    await deactivate_tool(session, actor, tool_id, request)
    await session.commit()
    return Response(status_code=204)


@router.put("/{tool_id}/agents/{agent_id}", response_model=AgentToolPermissionResponse)
async def set_agent_tool_permission_route(
    tool_id: uuid.UUID,
    agent_id: uuid.UUID,
    body: AgentToolPermissionRequest,
    request: Request,
    session: DbSession,
    actor: Annotated[User, Depends(require_permission("agents", "update"))],
) -> AgentToolPermissionResponse:
    permission = await set_agent_tool_permission(
        session, actor, agent_id, tool_id, body.is_allowed, request
    )
    await session.commit()
    return AgentToolPermissionResponse.model_validate(permission)
