"""Validated policy authoring and read schemas."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.models.policy import PolicyEffect, PolicyType
from app.policies.conditions import ConditionError
from app.policies.conditions import validate_conditions as _validate_condition_document


def _conditions_are_valid(conditions: dict[str, object] | None) -> bool:
    try:
        _validate_condition_document(conditions)
        return True
    except ConditionError:
        return False


class PolicyFields(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid", populate_by_name=True)

    name: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    type: PolicyType
    effect: PolicyEffect
    priority: int = Field(default=100, ge=0, le=1_000_000)
    role_id: int | None = Field(default=None, gt=0)
    tool_id: uuid.UUID | None = None
    agent_id: uuid.UUID | None = None
    conditions_json: dict[str, object] | None = Field(default=None, alias="conditions")

    @model_validator(mode="after")
    def validate_policy_kind(self) -> PolicyFields:
        if self.type == PolicyType.RBAC and self.role_id is None:
            raise ValueError("RBAC policies require a role_id.")
        if self.type == PolicyType.ABAC:
            if self.conditions_json is None or not _conditions_are_valid(self.conditions_json):
                raise ValueError("ABAC policies require supported conditions.")
        elif self.conditions_json is not None:
            raise ValueError("RBAC policies cannot include ABAC conditions.")
        return self


class PolicyCreate(PolicyFields):
    pass


class PolicyUpdate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid", populate_by_name=True)

    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    type: PolicyType | None = None
    effect: PolicyEffect | None = None
    priority: int | None = Field(default=None, ge=0, le=1_000_000)
    role_id: int | None = Field(default=None, gt=0)
    tool_id: uuid.UUID | None = None
    agent_id: uuid.UUID | None = None
    conditions_json: dict[str, object] | None = Field(default=None, alias="conditions")
    is_active: bool | None = None


class PolicyResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: uuid.UUID
    name: str
    description: str | None
    type: PolicyType
    effect: PolicyEffect
    priority: int
    role_id: int | None
    tool_id: uuid.UUID | None
    agent_id: uuid.UUID | None
    conditions_json: dict[str, object] | None = Field(
        validation_alias="conditions_json", serialization_alias="conditions"
    )
    is_active: bool
    created_by_id: uuid.UUID
    created_at: datetime
    updated_at: datetime


class PolicyPage(BaseModel):
    data: list[PolicyResponse]
    meta: dict[str, int]


class PolicyVersionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    policy_id: uuid.UUID
    version_number: int
    snapshot_json: dict[str, object]
    created_by_id: uuid.UUID
    created_at: datetime


class PolicyVersionPage(BaseModel):
    data: list[PolicyVersionResponse]
    meta: dict[str, int]


class PolicySimulationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: uuid.UUID
    tool_id: uuid.UUID
    arguments: dict[str, object] = Field(max_length=1000)


class PolicySimulationResponse(BaseModel):
    decision: str
    reason: str
    matched_policy_id: uuid.UUID | None
