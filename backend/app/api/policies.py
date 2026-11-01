"""Authorized policy management and dry-run endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request, Response

from app.core.dependencies import require_permission
from app.core.errors import NotFoundError
from app.db.session import DbSession
from app.models.policy import PolicyType
from app.models.user import User
from app.repositories.policies import get_policy
from app.schemas.policies import (
    PolicyCreate,
    PolicyPage,
    PolicyResponse,
    PolicySimulationRequest,
    PolicySimulationResponse,
    PolicyUpdate,
    PolicyVersionPage,
    PolicyVersionResponse,
)
from app.services.policies import (
    create_policy,
    deactivate_policy,
    get_policy_version_page,
    list_policy_page,
    update_policy,
)
from app.services.policy_evaluation import simulate_policy_evaluation

router = APIRouter(prefix="/policies")


@router.post("/simulate", response_model=PolicySimulationResponse)
async def simulate_policy_route(
    body: PolicySimulationRequest,
    session: DbSession,
    actor: User = Depends(require_permission("policies", "simulate")),
) -> PolicySimulationResponse:
    result = await simulate_policy_evaluation(
        session, actor, body.agent_id, body.tool_id, body.arguments
    )
    return PolicySimulationResponse(
        decision=result.decision.value,
        reason=result.reason,
        matched_policy_id=uuid.UUID(result.policy_id) if result.policy_id else None,
    )


@router.get("", response_model=PolicyPage)
async def list_policies_route(
    session: DbSession,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    policy_type: PolicyType | None = Query(default=None, alias="type"),
    agent_id: uuid.UUID | None = None,
    tool_id: uuid.UUID | None = None,
    include_inactive: bool = False,
    _actor: User = Depends(require_permission("policies", "read")),
) -> PolicyPage:
    policies, total = await list_policy_page(
        session, page, page_size, policy_type, agent_id, tool_id, include_inactive
    )
    return PolicyPage(
        data=[PolicyResponse.model_validate(policy) for policy in policies],
        meta={"page": page, "page_size": page_size, "total": total},
    )


@router.post("", status_code=201, response_model=PolicyResponse)
async def create_policy_route(
    body: PolicyCreate,
    request: Request,
    session: DbSession,
    actor: User = Depends(require_permission("policies", "create")),
) -> PolicyResponse:
    policy = await create_policy(session, actor, body, request)
    await session.commit()
    return PolicyResponse.model_validate(policy)


@router.get("/{policy_id}/versions", response_model=PolicyVersionPage)
async def policy_versions_route(
    policy_id: uuid.UUID,
    session: DbSession,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    _actor: User = Depends(require_permission("policies", "read")),
) -> PolicyVersionPage:
    versions, total = await get_policy_version_page(session, policy_id, page, page_size)
    return PolicyVersionPage(
        data=[PolicyVersionResponse.model_validate(version) for version in versions],
        meta={"page": page, "page_size": page_size, "total": total},
    )


@router.get("/{policy_id}", response_model=PolicyResponse)
async def get_policy_route(
    policy_id: uuid.UUID,
    session: DbSession,
    _actor: User = Depends(require_permission("policies", "read")),
) -> PolicyResponse:
    policy = await get_policy(session, policy_id)
    if policy is None:
        raise NotFoundError()
    return PolicyResponse.model_validate(policy)


@router.patch("/{policy_id}", response_model=PolicyResponse)
async def update_policy_route(
    policy_id: uuid.UUID,
    body: PolicyUpdate,
    request: Request,
    session: DbSession,
    actor: User = Depends(require_permission("policies", "update")),
) -> PolicyResponse:
    policy = await update_policy(session, actor, policy_id, body, request)
    await session.commit()
    return PolicyResponse.model_validate(policy)


@router.delete("/{policy_id}", status_code=204)
async def deactivate_policy_route(
    policy_id: uuid.UUID,
    request: Request,
    session: DbSession,
    actor: User = Depends(require_permission("policies", "delete")),
) -> Response:
    await deactivate_policy(session, actor, policy_id, request)
    await session.commit()
    return Response(status_code=204)
