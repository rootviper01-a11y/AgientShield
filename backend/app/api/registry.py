"""Owner-scoped agent tool registry. Registration never grants execution."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from jsonschema import Draft7Validator
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import delete, or_, select
from sqlalchemy.exc import IntegrityError

from app.core.client_ip import client_ip
from app.core.dependencies import require_permission
from app.core.errors import ConflictError, NotFoundError
from app.db.session import DbSession
from app.models.agent import Agent, AgentToolPermission
from app.models.tool import Tool
from app.models.user import User
from app.repositories.security_events import append_security_event

router = APIRouter()


class ToolCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=1, max_length=200, pattern=r"^[A-Za-z][A-Za-z0-9_.-]*$")
    description: str | None = Field(default=None, max_length=4000)
    tool_schema: dict[str, object] = Field(
        default_factory=lambda: {"type": "object", "additionalProperties": False},
        alias="schema_json",
    )

    @field_validator("tool_schema")
    @classmethod
    def valid_schema(cls, value: dict[str, object]) -> dict[str, object]:
        if not value:
            return {"type": "object", "additionalProperties": False}
        try:
            Draft7Validator.check_schema(value)
        except Exception as exc:
            raise ValueError("schema_json must be a valid JSON Schema Draft 7 schema.") from exc
        if value.get("type") != "object":
            raise ValueError("Tool argument schema must describe an object.")
        return value


class ToolUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    description: str | None = Field(default=None, max_length=4000)
    tool_schema: dict[str, object] | None = Field(default=None, alias="schema_json")


class AssociateTools(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool_ids: list[uuid.UUID] = Field(max_length=100)

    @field_validator("tool_ids")
    @classmethod
    def distinct_ids(cls, value: list[uuid.UUID]) -> list[uuid.UUID]:
        if len(value) != len(set(value)):
            raise ValueError("Tool identifiers must be unique.")
        return value


def _tool_data(tool: Tool, *, can_update: bool = False) -> dict[str, object]:
    return {
        "id": tool.id,
        "name": tool.name,
        "description": tool.description,
        "schema_json": tool.schema_json,
        "is_active": tool.is_active,
        "owner_id": tool.owner_id,
        "can_update": can_update,
    }


@router.post("/tools", status_code=201)
async def register_tool(
    body: ToolCreate,
    request: Request,
    session: DbSession,
    user: Annotated[User, Depends(require_permission("tools", "create"))],
) -> dict[str, object]:
    tool = Tool(
        name=body.name,
        description=body.description,
        schema_json=body.tool_schema,
        owner_id=user.id,
        organization_id=user.organization_id,
        is_active=True,
    )
    session.add(tool)
    try:
        await session.flush()
    except IntegrityError as exc:
        await session.rollback()
        raise ConflictError("A tool with this identifier is already registered.") from exc
    await append_security_event(
        session,
        event_type="TOOL_REGISTERED",
        severity="MEDIUM",
        metadata_json={"tool_name": tool.name, "initially_available": True, "execution_grants": 0},
        actor_user_id=user.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=client_ip(request),
    )
    await session.commit()
    return _tool_data(tool, can_update=True)


@router.patch("/tools/{tool_id}")
async def update_tool(
    tool_id: uuid.UUID,
    body: ToolUpdate,
    request: Request,
    session: DbSession,
    user: Annotated[User, Depends(require_permission("tools", "update"))],
) -> dict[str, object]:
    tool_scope = (
        Tool.organization_id == user.organization_id
        if user.organization_id is not None
        else Tool.owner_id == user.id
    )
    tool = await session.scalar(select(Tool).where(Tool.id == tool_id, tool_scope))
    if tool is None:
        raise NotFoundError()
    values = body.model_dump(exclude_unset=True, by_alias=True)
    if "schema_json" in values and values["schema_json"] is None:
        raise HTTPException(422, "schema_json cannot be null.")
    if "schema_json" in values and values["schema_json"] is not None:
        try:
            Draft7Validator.check_schema(values["schema_json"])
        except Exception as exc:
            raise HTTPException(422, "Invalid JSON Schema Draft 7 schema.") from exc
        if values["schema_json"].get("type") != "object":
            raise HTTPException(422, "Tool argument schema must describe an object.")
    for key, value in values.items():
        setattr(tool, key, value)
    await append_security_event(
        session,
        event_type="TOOL_METADATA_UPDATED",
        severity="LOW",
        metadata_json={"tool_name": tool.name, "changed_fields": sorted(values)},
        actor_user_id=user.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=client_ip(request),
    )
    await session.commit()
    return _tool_data(tool, can_update=True)


@router.get("/agents/{agent_id}/tools")
async def list_agent_tools(
    agent_id: uuid.UUID,
    session: DbSession,
    user: Annotated[User, Depends(require_permission("agents", "read"))],
    _tools: Annotated[User, Depends(require_permission("tools", "read"))],
) -> dict[str, object]:
    agent_scope = (
        Agent.organization_id == user.organization_id
        if user.organization_id
        else Agent.owner_id == user.id
    )
    agent = await session.scalar(select(Agent).where(Agent.id == agent_id, agent_scope))
    if agent is None:
        raise NotFoundError()
    rows = (
        await session.execute(
            select(Tool, AgentToolPermission.is_allowed)
            .join(AgentToolPermission, AgentToolPermission.tool_id == Tool.id)
            .where(AgentToolPermission.agent_id == agent.id)
        )
    ).all()
    return {"data": [{**_tool_data(tool), "is_allowed": allowed} for tool, allowed in rows]}


@router.put("/agents/{agent_id}/tools")
async def set_agent_tools(
    agent_id: uuid.UUID,
    body: AssociateTools,
    request: Request,
    session: DbSession,
    user: Annotated[User, Depends(require_permission("agents", "update"))],
    _tools: Annotated[User, Depends(require_permission("tools", "read"))],
) -> dict[str, object]:
    agent_scope = (
        Agent.organization_id == user.organization_id
        if user.organization_id
        else Agent.owner_id == user.id
    )
    agent = await session.scalar(select(Agent).where(Agent.id == agent_id, agent_scope))
    if agent is None:
        raise NotFoundError()
    allowed_tool_scope = (
        Tool.organization_id == user.organization_id
        if user.organization_id is not None
        else Tool.owner_id == user.id
    )
    legacy_scope = Tool.owner_id.is_(None) & Tool.organization_id.is_(None)
    owned = (
        list(
            (
                await session.scalars(
                    select(Tool.id).where(
                        Tool.id.in_(body.tool_ids),
                        or_(allowed_tool_scope, legacy_scope),
                        Tool.is_active.is_(True),
                    )
                )
            ).all()
        )
        if body.tool_ids
        else []
    )
    if set(owned) != set(body.tool_ids):
        raise NotFoundError()
    await session.execute(
        delete(AgentToolPermission).where(AgentToolPermission.agent_id == agent.id)
    )
    # Explicit association is the only operation that grants tool access.
    session.add_all(
        [
            AgentToolPermission(agent_id=agent.id, tool_id=tool_id, is_allowed=True)
            for tool_id in body.tool_ids
        ]
    )
    await append_security_event(
        session,
        event_type="AGENT_TOOLS_CONFIGURED",
        severity="MEDIUM",
        metadata_json={"tool_ids": [str(value) for value in body.tool_ids]},
        actor_user_id=user.id,
        agent_id=agent.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=client_ip(request),
    )
    await session.commit()
    return {"data": body.tool_ids}
