"""Service-backed agent registration and lifecycle endpoints."""

from __future__ import annotations

import uuid
from typing import Annotated

import anyio
from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel

from app.core.client_ip import client_ip
from app.core.dependencies import require_permission
from app.core.errors import NotFoundError
from app.core.security import fingerprint_api_key, generate_api_key
from app.db.session import DbSession
from app.models.agent import Agent
from app.models.user import User
from app.repositories.agents import get_agent
from app.repositories.security_events import append_security_event
from app.schemas.agents import (
    AgentCreate,
    AgentCreatedResponse,
    AgentResponse,
    AgentUpdate,
    SuspensionRequest,
)
from app.services.agents import (
    create_agent,
    deactivate_agent,
    list_owned_agents,
    set_suspension,
    update_agent,
)

router = APIRouter(prefix="/agents")


class AgentListResponse(BaseModel):
    data: list[AgentResponse]
    meta: dict[str, int]


class ApiKeyResponse(BaseModel):
    data: AgentResponse
    api_key: str


def serialize(agent: Agent) -> AgentResponse:
    return AgentResponse.model_validate(agent, from_attributes=True)


@router.post("", status_code=201, response_model=AgentCreatedResponse)
async def create_agent_route(
    body: AgentCreate,
    session: DbSession,
    response: Response,
    request: Request,
    user: Annotated[User, Depends(require_permission("agents", "create"))],
) -> AgentCreatedResponse:
    response.headers["Cache-Control"] = "no-store"
    agent, raw_key = await create_agent(session, user, body, request)
    await session.commit()
    return AgentCreatedResponse(data=serialize(agent), api_key=raw_key)


@router.get("", response_model=AgentListResponse)
async def list_agents_route(
    session: DbSession,
    *,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
    search: Annotated[str | None, Query(max_length=200)] = None,
    user: Annotated[User, Depends(require_permission("agents", "read"))],
) -> AgentListResponse:
    agents, total = await list_owned_agents(session, user, page, page_size, search)
    return AgentListResponse(
        data=[serialize(agent) for agent in agents],
        meta={"page": page, "page_size": page_size, "total": total},
    )


@router.get("/{agent_id}", response_model=AgentResponse)
async def get_agent_route(
    agent_id: uuid.UUID,
    session: DbSession,
    user: Annotated[User, Depends(require_permission("agents", "read"))],
) -> AgentResponse:
    agent = await get_agent(session, user.id, agent_id, user.organization_id)
    if agent is None:
        raise NotFoundError()
    return serialize(agent)


@router.patch("/{agent_id}", response_model=AgentResponse)
async def update_agent_route(
    agent_id: uuid.UUID,
    body: AgentUpdate,
    request: Request,
    session: DbSession,
    user: Annotated[User, Depends(require_permission("agents", "update"))],
) -> AgentResponse:
    agent = await update_agent(session, user, agent_id, body, request)
    await session.commit()
    return serialize(agent)


@router.post("/{agent_id}/suspend", response_model=AgentResponse)
async def suspend_agent_route(
    agent_id: uuid.UUID,
    body: SuspensionRequest,
    request: Request,
    session: DbSession,
    user: Annotated[User, Depends(require_permission("agents", "suspend"))],
) -> AgentResponse:
    agent = await set_suspension(session, user, agent_id, body, request, True)
    await session.commit()
    return serialize(agent)


@router.post("/{agent_id}/resume", response_model=AgentResponse)
async def resume_agent_route(
    agent_id: uuid.UUID,
    body: SuspensionRequest,
    request: Request,
    session: DbSession,
    user: Annotated[User, Depends(require_permission("agents", "suspend"))],
) -> AgentResponse:
    agent = await set_suspension(session, user, agent_id, body, request, False)
    await session.commit()
    return serialize(agent)


@router.post("/{agent_id}/rotate-key", response_model=ApiKeyResponse)
async def rotate_key_route(
    agent_id: uuid.UUID,
    request: Request,
    response: Response,
    session: DbSession,
    user: Annotated[User, Depends(require_permission("agents", "update"))],
) -> ApiKeyResponse:
    response.headers["Cache-Control"] = "no-store"
    agent = await get_agent(session, user.id, agent_id, user.organization_id)
    if agent is None:
        raise NotFoundError()

    new_key, key_hash = await anyio.to_thread.run_sync(generate_api_key)
    agent.api_key_hash = key_hash
    agent.api_key_fingerprint = fingerprint_api_key(new_key)
    await append_security_event(
        session,
        event_type="AGENT_API_KEY_ROTATED",
        severity="HIGH",
        metadata_json={},
        actor_user_id=user.id,
        agent_id=agent.id,
        request_id=getattr(request.state, "request_id", None),
        source_ip=client_ip(request),
    )
    await session.commit()
    return ApiKeyResponse(data=serialize(agent), api_key=new_key)


@router.delete("/{agent_id}", status_code=204)
async def delete_agent_route(
    agent_id: uuid.UUID,
    request: Request,
    session: DbSession,
    user: Annotated[User, Depends(require_permission("agents", "delete"))],
) -> Response:
    await deactivate_agent(session, user, agent_id, request)
    await session.commit()
    return Response(status_code=204)
