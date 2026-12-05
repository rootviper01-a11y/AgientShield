"""Constrained tenant (organization) provisioning and lifecycle schemas."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class OrganizationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=200)
    # Optional existing organization-less user to bind as the tenant's first
    # member. Only a platform super_admin may provision, and only an org-less
    # user may be bound, so this cannot hijack another tenant's membership.
    admin_user_id: uuid.UUID | None = None


class OrganizationSuspensionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    reason: str | None = Field(default=None, max_length=500)


class OrganizationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    status: str
    created_at: datetime
    updated_at: datetime


class OrganizationPage(BaseModel):
    data: list[OrganizationResponse]
    meta: dict[str, int]
