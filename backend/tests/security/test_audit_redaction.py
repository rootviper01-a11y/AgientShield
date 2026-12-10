"""Centralized audit redaction (STEP 3 TASK 3).

Unit tests cover the redactor's structure handling. Persistence tests write through
the real ``append_security_event`` choke-point and read the row back out of the
database, because the requirement is that secrets never reach storage — not merely
that a helper returns a tidy dict. A final test drives a real gateway call carrying
credentials in its arguments and inspects every audit row it produced.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.core.audit_redaction import REDACTED, redact_metadata
from app.models.policy import PolicyEffect
from app.models.security_event import SecurityEvent
from app.repositories.security_events import append_security_event
from tests.recording_adapter import calls, clear_calls
from tests.security.test_gateway_flow import _create_fixture, _mcp_call

SECRET = "sup3r-s3cret-value-do-not-log"


# --------------------------------------------------------------------------
# Required sensitive keys
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    "key",
    [
        "password",
        "api_key",
        "token",
        "secret",
        "authorization",
        "access_token",
        "refresh_token",
        "client_secret",
        "credentials",
    ],
)
def test_required_sensitive_keys_are_redacted(key: str) -> None:
    result = redact_metadata({key: SECRET})
    assert result[key] == REDACTED
    assert SECRET not in str(result)


@pytest.mark.parametrize(
    "key",
    ["Password", "API_KEY", "apiKey", "AccessToken", "X-API-Key", "user_password", "clientSecret"],
)
def test_key_spelling_variants_are_redacted(key: str) -> None:
    assert redact_metadata({key: SECRET})[key] == REDACTED


# --------------------------------------------------------------------------
# Nesting and lists
# --------------------------------------------------------------------------


def test_password_in_arguments_is_redacted() -> None:
    result = redact_metadata({"arguments": {"username": "alice", "password": SECRET}})
    assert result["arguments"]["password"] == REDACTED
    assert result["arguments"]["username"] == "alice"
    assert SECRET not in str(result)


def test_api_key_in_nested_arguments_is_redacted() -> None:
    result = redact_metadata(
        {"arguments": {"config": {"upstream": {"api_key": SECRET, "host": "api.internal"}}}}
    )
    assert result["arguments"]["config"]["upstream"]["api_key"] == REDACTED
    assert result["arguments"]["config"]["upstream"]["host"] == "api.internal"
    assert SECRET not in str(result)


def test_nested_json_objects_are_walked() -> None:
    result = redact_metadata({"a": {"b": {"c": {"token": SECRET, "keep": 1}}}})
    assert result["a"]["b"]["c"]["token"] == REDACTED
    assert result["a"]["b"]["c"]["keep"] == 1


def test_lists_containing_sensitive_objects_are_redacted() -> None:
    result = redact_metadata(
        {
            "headers": [
                {"name": "Authorization", "value": SECRET},
                {"name": "Accept", "value": "*/*"},
            ]
        }
    )
    assert result["headers"][0]["value"] == REDACTED
    assert result["headers"][1]["value"] == "*/*"
    assert SECRET not in str(result)


def test_list_of_nested_credentials_is_redacted() -> None:
    result = redact_metadata({"accounts": [{"credentials": {"password": SECRET}}]})
    assert result["accounts"][0]["credentials"] == REDACTED
    assert SECRET not in str(result)


def test_sensitive_key_with_a_container_value_is_fully_redacted() -> None:
    result = redact_metadata({"credentials": {"password": SECRET, "token": SECRET}})
    assert result["credentials"] == REDACTED
    assert SECRET not in str(result)


def test_depth_is_bounded() -> None:
    payload: dict[str, Any] = {"leaf": SECRET}
    for _ in range(20):
        payload = {"nested": payload}
    result = redact_metadata(payload)
    assert SECRET not in str(result)


# --------------------------------------------------------------------------
# Sensitive values inside strings
# --------------------------------------------------------------------------


def test_authorization_header_value_is_redacted() -> None:
    result = redact_metadata({"raw": f"Authorization: Bearer {SECRET}"})
    assert SECRET not in str(result)
    assert REDACTED in result["raw"]


def test_bearer_token_is_redacted() -> None:
    result = redact_metadata({"note": f"call failed with Bearer {SECRET} attached"})
    assert SECRET not in str(result)


def test_refresh_token_inside_a_string_is_redacted() -> None:
    result = redact_metadata({"note": f"refresh_token={SECRET}"})
    assert SECRET not in str(result)


def test_agent_api_key_inside_a_string_is_redacted() -> None:
    key = "ask_" + "a1b2c3d4e5" * 4
    result = redact_metadata({"note": f"rejected key {key}"})
    assert key not in str(result)


@pytest.mark.parametrize(
    "value",
    [
        "AKIAIOSFODNN7EXAMPLE",
        "ghp_" + "a" * 36,
        "sk-" + "b" * 30,
        "-----BEGIN RSA PRIVATE KEY-----",
    ],
)
def test_known_credential_shapes_are_redacted(value: str) -> None:
    result = redact_metadata({"note": f"found {value} in payload"})
    assert value not in str(result)


def test_long_strings_are_bounded() -> None:
    result = redact_metadata({"note": "x" * 20_000})
    assert len(result["note"]) < 5_000


# --------------------------------------------------------------------------
# Non-sensitive metadata is preserved
# --------------------------------------------------------------------------


def test_normal_non_sensitive_metadata_is_preserved() -> None:
    correlation = str(uuid.uuid4())
    metadata = {
        "tool_call_event_id": correlation,
        "tool_name": "refund.create",
        "decision": "DENY",
        "reason": "POLICY_DENIED",
        "risk_score": 0.82,
        "risk_signals": {"sensitive_data_patterns": ["ssn"]},
        "request_id": "req-abc123",
        "stage": "rate_limit",
        "approval_id": correlation,
        "count": 7,
        "flag": True,
        "nothing": None,
    }
    assert redact_metadata(metadata) == metadata


def test_uuid_correlation_ids_survive_redaction() -> None:
    """An all-numeric UUID must not be mistaken for a credit-card number."""
    numeric_uuid = "12345678-1234-1234-1234-123456789012"
    result = redact_metadata({"request_id": numeric_uuid, "tool_call_event_id": numeric_uuid})
    assert result["request_id"] == numeric_uuid
    assert result["tool_call_event_id"] == numeric_uuid


def test_redaction_does_not_mutate_the_callers_dict() -> None:
    original = {"password": SECRET, "keep": "value"}
    redact_metadata(original)
    assert original == {"password": SECRET, "keep": "value"}


# --------------------------------------------------------------------------
# Persistence through the real choke-point
# --------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_audit_event_is_persisted_redacted(test_session_factory: Any) -> None:
    request_id = f"redact-{uuid.uuid4().hex[:12]}"
    async with test_session_factory() as session:
        await append_security_event(
            session,
            event_type="GATEWAY_TOOL_CALL_DENIED",
            severity="HIGH",
            metadata_json={
                "decision": "DENY",
                "request_id": request_id,
                "arguments": {"password": SECRET, "api_key": SECRET},
                "headers": [{"Authorization": f"Bearer {SECRET}"}],
            },
            request_id=request_id,
        )
        await session.commit()

    async with test_session_factory() as session:
        event = await session.scalar(
            select(SecurityEvent).where(SecurityEvent.request_id == request_id)
        )
        assert event is not None
        persisted = str(event.metadata_json)
        assert SECRET not in persisted
        assert event.metadata_json["arguments"]["password"] == REDACTED
        assert event.metadata_json["arguments"]["api_key"] == REDACTED
        assert event.metadata_json["headers"][0]["Authorization"] == REDACTED
        # Essential investigation metadata survives.
        assert event.metadata_json["decision"] == "DENY"
        assert event.metadata_json["request_id"] == request_id
        assert event.event_type == "GATEWAY_TOOL_CALL_DENIED"
        assert event.severity == "HIGH"


@pytest.mark.asyncio
async def test_structural_identity_columns_are_not_redacted(test_session_factory: Any) -> None:
    request_id = f"redact-id-{uuid.uuid4().hex[:12]}"
    async with test_session_factory() as session:
        await append_security_event(
            session,
            event_type="GATEWAY_AUTH_FAILED",
            severity="HIGH",
            metadata_json={"reason": "GATEWAY_AUTHENTICATION_FAILED"},
            request_id=request_id,
            source_ip="203.0.113.9",
        )
        await session.commit()

    async with test_session_factory() as session:
        event = await session.scalar(
            select(SecurityEvent).where(SecurityEvent.request_id == request_id)
        )
        assert event is not None
        assert event.request_id == request_id
        assert str(event.source_ip) == "203.0.113.9"
        assert event.event_type == "GATEWAY_AUTH_FAILED"


@pytest.mark.asyncio
async def test_gateway_call_with_credentials_in_arguments_leaks_nothing(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """End-to-end: a real denied MCP call carrying secrets must not persist them."""
    fixture = await _create_fixture(
        test_session_factory,
        policy_effects=(PolicyEffect.ALLOW, PolicyEffect.DENY),
        tool_schema={"type": "object"},
    )
    clear_calls()

    response, request_id = await _mcp_call(
        client,
        fixture,
        arguments={"text": "hello", "password": SECRET, "api_key": SECRET},
    )
    assert response.status_code == 200
    assert response.json()["result"]["decision"] == "DENY"
    assert calls() == []

    async with test_session_factory() as session:
        statement = select(SecurityEvent).where(SecurityEvent.request_id == request_id)
        events = (await session.scalars(statement)).all()
        assert events, "a denied call must leave an audit trail"
        for event in events:
            assert SECRET not in str(event.metadata_json)


@pytest.mark.asyncio
async def test_threat_detection_audit_leaks_no_raw_credential(
    client: AsyncClient, test_session_factory: Any
) -> None:
    """A credential-shaped argument raises THREAT_DETECTED; only signal names persist."""
    fixture = await _create_fixture(test_session_factory, policy_effects=(PolicyEffect.ALLOW,))
    clear_calls()

    response, request_id = await _mcp_call(
        client,
        fixture,
        arguments={"text": "AKIAIOSFODNN7EXAMPLE"},
    )
    assert response.status_code == 200

    async with test_session_factory() as session:
        statement = select(SecurityEvent).where(SecurityEvent.request_id == request_id)
        events = (await session.scalars(statement)).all()
        for event in events:
            assert "AKIAIOSFODNN7EXAMPLE" not in str(event.metadata_json)
