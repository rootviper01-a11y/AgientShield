"""Pure schema tests that do not require PostgreSQL or Redis."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from app.api.registry import ToolCreate
from app.schemas.agents import AgentCreate, AgentResponse, AgentUpdate
from app.schemas.auth import ChangePasswordRequest, LoginRequest
from app.schemas.roles import RoleCreate
from app.schemas.users import UserCreate, UserUpdate


def test_agent_create_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        AgentCreate.model_validate({"name": "valid", "api_key_hash": "do-not-accept"})


def test_agent_registry_names_and_tool_schema_are_validated() -> None:
    with pytest.raises(ValidationError):
        AgentCreate.model_validate({"name": "../external-agent"})
    with pytest.raises(ValidationError):
        ToolCreate.model_validate({"name": "tool name", "schema_json": {"type": "object"}})
    with pytest.raises(ValidationError):
        ToolCreate.model_validate({"name": "valid_tool", "schema_json": {"type": "unknown"}})
    tool = ToolCreate.model_validate({"name": "valid_tool", "schema_json": {"type": "object"}})
    assert tool.name == "valid_tool"


def test_agent_update_accepts_only_mutable_fields() -> None:
    with pytest.raises(ValidationError):
        AgentUpdate.model_validate({"is_suspended": True})


def test_agent_response_never_exposes_api_key_hash() -> None:
    now = datetime.now(UTC)
    response = AgentResponse.model_validate(
        {
            "id": uuid.uuid4(),
            "name": "test-agent",
            "description": None,
            "is_active": True,
            "is_suspended": False,
            "suspension_reason": None,
            "metadata_json": {},
            "created_at": now,
            "updated_at": now,
            "api_key_hash": "sensitive-hash",
        }
    )
    assert "sensitive-hash" not in str(response.model_dump())


def test_auth_schemas_bound_secret_inputs() -> None:
    with pytest.raises(ValidationError):
        LoginRequest.model_validate({"email": "bad", "password": "p" * 1025})
    with pytest.raises(ValidationError):
        ChangePasswordRequest.model_validate({"current_password": "old", "new_password": "short"})


def test_user_schemas_reject_privilege_mass_assignment() -> None:
    with pytest.raises(ValidationError):
        UserCreate.model_validate(
            {
                "email": "user@example.com",
                "full_name": "User",
                "password": "Strong-Test-Password-123!",
                "role": "super_admin",
            }
        )
    with pytest.raises(ValidationError):
        UserUpdate.model_validate({"is_active": False, "roles": ["super_admin"]})


def test_role_schema_cannot_create_reserved_super_admin() -> None:
    with pytest.raises(ValidationError):
        RoleCreate.model_validate({"name": "super_admin", "permissions": []})
