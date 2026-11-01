"""Tool registry operations and JSON Schema safety checks."""

from __future__ import annotations

import uuid

from fastapi import Request
from jsonschema import Draft7Validator
from jsonschema.exceptions import SchemaError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.errors import ConflictError, InvalidRequestError, NotFoundError
from app.models.agent import AgentToolPermission
from app.models.tool import Tool
from app.models.user import User
from app.repositories.security_events import append_security_event
from app.repositories.tools import (
    get_agent_tool_permission,
    get_owned_agent,
    get_tool,
    get_tool_by_name,
    list_tools,
)
from app.schemas.tools import ToolCreate, ToolUpdate


def _validate_schema(schema: dict[str, object]) -> None:
    def inspect_refs(node: object) -> None:
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str) and not ref.startswith("#"):
                raise InvalidRequestError("Tool schemas may only use local references.")
            for value in node.values():
                inspect_refs(value)
        elif isinstance(node, list):
            for value in node:
                inspect_refs(value)

    try:
        inspect_refs(schema)
        Draft7Validator.check_schema(schema)
    except SchemaError as exc:
        raise InvalidRequestError("The supplied tool schema is invalid.") from exc


async def create_tool(
    session: AsyncSession, actor: User, body: ToolCreate, request: Request
) -> Tool:
    if await get_tool_by_name(session, body.name):
        raise ConflictError()
    _validate_schema(body.schema_definition)
    tool = Tool(name=body.name, description=body.description, schema_json=body.schema_definition)
    session.add(tool)
    await session.flush()
    await append_security_event(
        session,
        event_type="TOOL_REGISTERED",
        severity="MEDIUM",
        metadata_json={"tool_id": str(tool.id), "tool_name": tool.name},
        actor_user_id=actor.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=request.client.host if request.client else None,
    )
    return tool


async def list_tool_page(
    session: AsyncSession, page: int, page_size: int, active_only: bool
) -> tuple[list[Tool], int]:
    return await list_tools(session, (page - 1) * page_size, page_size, active_only)


async def update_tool(
    session: AsyncSession,
    actor: User,
    tool_id: uuid.UUID,
    body: ToolUpdate,
    request: Request,
) -> Tool:
    tool = await get_tool(session, tool_id)
    if tool is None:
        raise NotFoundError()
    changes = body.model_dump(exclude_unset=True)
    if changes.get("schema_definition") is not None:
        _validate_schema(changes["schema_definition"])
    for name, value in changes.items():
        if value is not None or name == "description":
            setattr(tool, "schema_json" if name == "schema_definition" else name, value)
    await append_security_event(
        session,
        event_type="TOOL_UPDATED" if tool.is_active else "TOOL_DEACTIVATED",
        severity="MEDIUM",
        metadata_json={"tool_id": str(tool.id), "changed_fields": sorted(changes)},
        actor_user_id=actor.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=request.client.host if request.client else None,
    )
    await session.flush()
    return tool


async def deactivate_tool(
    session: AsyncSession, actor: User, tool_id: uuid.UUID, request: Request
) -> None:
    tool = await get_tool(session, tool_id)
    if tool is None:
        raise NotFoundError()
    if not tool.is_active:
        return
    tool.is_active = False
    await append_security_event(
        session,
        event_type="TOOL_DEACTIVATED",
        severity="HIGH",
        metadata_json={"tool_id": str(tool.id), "tool_name": tool.name},
        actor_user_id=actor.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=request.client.host if request.client else None,
    )
    await session.flush()


async def set_agent_tool_permission(
    session: AsyncSession,
    actor: User,
    agent_id: uuid.UUID,
    tool_id: uuid.UUID,
    is_allowed: bool,
    request: Request,
) -> AgentToolPermission:
    agent = await get_owned_agent(session, actor.id, agent_id)
    tool = await get_tool(session, tool_id)
    if agent is None or tool is None or not tool.is_active:
        raise NotFoundError()
    permission = await get_agent_tool_permission(session, agent_id, tool_id)
    if permission is None:
        permission = AgentToolPermission(agent_id=agent_id, tool_id=tool_id, is_allowed=is_allowed)
        session.add(permission)
    else:
        permission.is_allowed = is_allowed
    await append_security_event(
        session,
        event_type="AGENT_TOOL_PERMISSION_CHANGED",
        severity="HIGH",
        metadata_json={
            "agent_id": str(agent_id),
            "tool_id": str(tool_id),
            "is_allowed": is_allowed,
        },
        actor_user_id=actor.id,
        agent_id=agent.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=request.client.host if request.client else None,
    )
    await session.flush()
    return permission
