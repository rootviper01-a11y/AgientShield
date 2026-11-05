"""Agent API input/output schemas. Secret hashes are never serialized."""

from __future__ import annotations

import re
import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator


class AgentCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    name: str = Field(min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    metadata: dict[str, object] = Field(default_factory=dict, alias="metadata")

    @field_validator("name")
    @classmethod
    def valid_agent_name(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,199}", value):
            raise ValueError("Agent name contains unsupported characters.")
        return value


class AgentUpdate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, max_length=4000)
    metadata: dict[str, object] | None = Field(default=None, alias="metadata")

    @field_validator("name")
    @classmethod
    def valid_agent_name(cls, value: str | None) -> str | None:
        if value is not None and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,199}", value):
            raise ValueError("Agent name contains unsupported characters.")
        return value


class AgentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True, populate_by_name=True)
    id: uuid.UUID
    name: str
    description: str | None
    is_active: bool
    is_suspended: bool
    suspension_reason: str | None
    metadata: dict[str, object] = Field(
        validation_alias="metadata_json", serialization_alias="metadata"
    )
    created_at: datetime
    updated_at: datetime


class AgentCreatedResponse(BaseModel):
    data: AgentResponse
    api_key: str


class SuspensionRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    reason: str = Field(min_length=1, max_length=2000)
