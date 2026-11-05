"""Human approval queue endpoints."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request

from app.core.dependencies import require_permission
from app.core.errors import NotFoundError
from app.db.session import DbSession
from app.models.approval_request import ApprovalStatus
from app.models.user import User
from app.repositories.approvals import get_approval
from app.schemas.approvals import ApprovalPage, ApprovalResponse, ApprovalReviewRequest
from app.services.approvals import (
    expire_if_needed,
    list_approval_page,
    review_approval,
)

router = APIRouter(prefix="/approvals")


@router.get("", response_model=ApprovalPage)
async def list_approvals_route(
    request: Request,
    session: DbSession,
    *,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
    status: Annotated[ApprovalStatus | None, Query()] = None,
    _actor: Annotated[User, Depends(require_permission("approvals", "read"))],
) -> ApprovalPage:
    approvals, total = await list_approval_page(session, page, page_size, status, request)
    return ApprovalPage(
        data=[ApprovalResponse.model_validate(approval) for approval in approvals],
        meta={"page": page, "page_size": page_size, "total": total},
    )


@router.get("/{approval_id}", response_model=ApprovalResponse)
async def get_approval_route(
    approval_id: uuid.UUID,
    request: Request,
    session: DbSession,
    _actor: Annotated[User, Depends(require_permission("approvals", "read"))],
) -> ApprovalResponse:
    approval = await get_approval(session, approval_id)
    if approval is None:
        raise NotFoundError()
    if await expire_if_needed(session, approval, request):
        await session.commit()
    return ApprovalResponse.model_validate(approval)


@router.post("/{approval_id}/approve", response_model=ApprovalResponse)
async def approve_route(
    approval_id: uuid.UUID,
    body: ApprovalReviewRequest,
    request: Request,
    session: DbSession,
    actor: Annotated[User, Depends(require_permission("approvals", "approve"))],
) -> ApprovalResponse:
    approval = await review_approval(session, actor, approval_id, True, body.note, request)
    await session.commit()
    return ApprovalResponse.model_validate(approval)


@router.post("/{approval_id}/reject", response_model=ApprovalResponse)
async def reject_route(
    approval_id: uuid.UUID,
    body: ApprovalReviewRequest,
    request: Request,
    session: DbSession,
    actor: Annotated[User, Depends(require_permission("approvals", "reject"))],
) -> ApprovalResponse:
    approval = await review_approval(session, actor, approval_id, False, body.note, request)
    await session.commit()
    return ApprovalResponse.model_validate(approval)
