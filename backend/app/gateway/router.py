"""Agent authenticated, fail-closed gateway API."""

import uuid

from fastapi import APIRouter, Depends, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.redis_client import RedisClient, get_redis
from app.db.session import DbSession
from app.schemas.approvals import AgentApprovalStatusResponse
from app.schemas.gateway import ToolCallDecisionResponse, ToolCallRequest
from app.services.gateway import (
    authenticate_agent,
    decide_tool_call,
    get_agent_approval_status,
)

router = APIRouter()
bearer_scheme = HTTPBearer(auto_error=False)


@router.get("/health", tags=["Health"])
async def gateway_health() -> dict[str, str]:
    """Unauthenticated liveness probe; it does not expose a gateway operation."""
    return {"status": "ok", "service": "agentshield-gateway"}


@router.post("/tool-call", response_model=ToolCallDecisionResponse)
async def tool_call_route(
    body: ToolCallRequest,
    request: Request,
    response: Response,
    session: DbSession,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    redis: RedisClient = Depends(get_redis),
) -> ToolCallDecisionResponse:
    agent = await authenticate_agent(
        session,
        redis,
        request,
        credentials.credentials if credentials is not None else None,
    )
    outcome = await decide_tool_call(session, request, agent, body)
    response.status_code = outcome.http_status
    response.headers["Cache-Control"] = "no-store"
    return ToolCallDecisionResponse.model_validate(outcome.response)


@router.get("/approval/{approval_id}/status", response_model=AgentApprovalStatusResponse)
async def agent_approval_status_route(
    approval_id: uuid.UUID,
    request: Request,
    session: DbSession,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    redis: RedisClient = Depends(get_redis),
) -> AgentApprovalStatusResponse:
    agent = await authenticate_agent(
        session,
        redis,
        request,
        credentials.credentials if credentials is not None else None,
    )
    approval = await get_agent_approval_status(session, approval_id, agent, request)
    return AgentApprovalStatusResponse(approval_id=approval.id, status=approval.status)
