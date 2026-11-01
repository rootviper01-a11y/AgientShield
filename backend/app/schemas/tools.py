"""Tool registration and management schemas."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class ToolCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    name: str = Field(min_length=1, max_length=200, pattern=r"^[a-zA-Z0-9_.:-]+$")
    description: str | None = Field(default=None, max_length=4000)
    schema_definition: dict[str, object] = Field(alias="schema", max_length=1000)


class ToolUpdate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    description: str | None = Field(default=None, max_length=4000)
    schema_definition: dict[str, object] | None = Field(
        default=None, alias="schema", max_length=1000
    )
    is_active: bool | None = None


class ToolResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    id: uuid.UUID
    name: str
    description: str | None
    schema_definition: dict[str, object] = Field(
        validation_alias="schema_json", serialization_alias="schema"
    )
    is_active: bool
    created_at: datetime
    updated_at: datetime


class ToolPage(BaseModel):
    data: list[ToolResponse]
    meta: dict[str, int]


class AgentToolPermissionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    is_allowed: bool = True


class AgentToolPermissionResponse(BaseModel):
    agent_id: uuid.UUID
    tool_id: uuid.UUID
    is_allowed: bool
