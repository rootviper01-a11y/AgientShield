"""Authorized tenant (organization) provisioning and lifecycle endpoints."""

from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request

from app.core.dependencies import require_permission, require_super_admin
from app.db.session import DbSession
from app.models.organization import Organization, OrganizationStatus
from app.models.user import User
from app.schemas.organizations import (
    OrganizationCreate,
    OrganizationPage,
    OrganizationResponse,
    OrganizationSuspensionRequest,
)
from app.services.organizations import (
    get_visible_organization,
    list_organization_page,
    provision_organization,
    set_organization_status,
)

router = APIRouter(prefix="/organizations")


def serialize_organization(organization: Organization) -> OrganizationResponse:
    return OrganizationResponse.model_validate(
        {
            "id": organization.id,
            "name": organization.name,
            "status": organization.status.value,
            "created_at": organization.created_at,
            "updated_at": organization.updated_at,
        }
    )


@router.post("", status_code=201, response_model=OrganizationResponse)
async def provision_organization_route(
    body: OrganizationCreate,
    request: Request,
    session: DbSession,
    actor: Annotated[User, Depends(require_super_admin)],
) -> OrganizationResponse:
    organization = await provision_organization(session, actor, body, request)
    return serialize_organization(organization)


@router.get("", response_model=OrganizationPage)
async def list_organizations_route(
    session: DbSession,
    *,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 25,
    actor: Annotated[User, Depends(require_permission("organizations", "read"))],
) -> OrganizationPage:
    organizations, total = await list_organization_page(session, actor, page, page_size)
    return OrganizationPage(
        data=[serialize_organization(item) for item in organizations],
        meta={"page": page, "page_size": page_size, "total": total},
    )


@router.get("/{organization_id}", response_model=OrganizationResponse)
async def get_organization_route(
    organization_id: uuid.UUID,
    session: DbSession,
    actor: Annotated[User, Depends(require_permission("organizations", "read"))],
) -> OrganizationResponse:
    organization = await get_visible_organization(session, actor, organization_id)
    return serialize_organization(organization)


@router.post("/{organization_id}/suspend", response_model=OrganizationResponse)
async def suspend_organization_route(
    organization_id: uuid.UUID,
    request: Request,
    session: DbSession,
    actor: Annotated[User, Depends(require_super_admin)],
    body: OrganizationSuspensionRequest | None = None,
) -> OrganizationResponse:
    organization = await set_organization_status(
        session,
        actor,
        organization_id,
        OrganizationStatus.SUSPENDED,
        body.reason if body else None,
        request,
    )
    return serialize_organization(organization)


@router.post("/{organization_id}/activate", response_model=OrganizationResponse)
async def activate_organization_route(
    organization_id: uuid.UUID,
    request: Request,
    session: DbSession,
    actor: Annotated[User, Depends(require_super_admin)],
) -> OrganizationResponse:
    organization = await set_organization_status(
        session, actor, organization_id, OrganizationStatus.ACTIVE, None, request
    )
    return serialize_organization(organization)
