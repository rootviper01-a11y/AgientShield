"""Audit-log listing and export must redact, not merely re-serialize.

`SecurityEvent.metadata_json`, `ToolCallEvent.risk_signals_json` and
`ToolCallEvent.arguments_hash` are the columns that can carry argument-adjacent
data. Neither `/api/v1/audit-log` nor `/api/v1/audit-log/export` may surface
them, and the CSV sink must not let caller-influenced text become a spreadsheet
formula.
"""

from __future__ import annotations

import csv
import io
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from httpx import AsyncClient

from app.core.security import fingerprint_api_key, generate_api_key
from app.models.agent import Agent
from app.models.enums import GatewayDecision
from app.models.security_event import SecurityEvent
from app.models.tool_call_event import ToolCallEvent

CANARY_KEY = "sk-" + "AuditExportCanaryValue0"  # 24+ chars: looks like a live secret
CANARY_SSN = "123-45-6789"
CANARY_ARGUMENT = "drop table customers -- executed with full arguments"

EXPORT_FIELDS = [
    "id",
    "occurred_at",
    "kind",
    "event_type",
    "severity",
    "decision",
    "agent_id",
    "actor_user_id",
    "tool_name",
    "reason",
    "risk_score",
    "request_id",
]


async def _login(client: AsyncClient, admin: dict[str, object]) -> dict[str, str]:
    response = await client.post(
        "/auth/login",
        json={"email": admin["email"], "password": admin["password"]},
    )
    assert response.status_code == 200, response.text
    return {"X-CSRF-Token": response.json()["csrf_token"]}


async def _seed(
    factory: Any, *, admin_id: str, tool_name: str = "audit.tool"
) -> tuple[str, str, str]:
    """Write one agent with two audit rows whose sensitive columns hold canaries."""
    request_id = f"req-{uuid.uuid4().hex[:12]}"
    agent_id = uuid.uuid4()
    event_id = uuid.uuid4()
    raw_key, key_hash = generate_api_key()
    async with factory() as session:
        agent = Agent(
            id=agent_id,
            name=f"audit-agent-{uuid.uuid4().hex[:8]}",
            owner_id=uuid.UUID(admin_id),
            api_key_hash=key_hash,
            api_key_fingerprint=fingerprint_api_key(raw_key),
        )
        session.add(agent)
        await session.flush()
        session.add_all(
            [
                SecurityEvent(
                    occurred_at=datetime.now(UTC),
                    event_type="TEST_SENSITIVE_METADATA",
                    severity="HIGH",
                    agent_id=agent.id,
                    request_id=request_id,
                    metadata_json={
                        "api_key": CANARY_KEY,
                        "national_id": CANARY_SSN,
                        "arguments": {"sql": CANARY_ARGUMENT},
                    },
                ),
                ToolCallEvent(
                    id=event_id,
                    agent_id=agent.id,
                    tool_name_snapshot=tool_name,
                    decision=GatewayDecision.DENY,
                    decision_reason="Matched DENY policy.",
                    risk_score=0.95,
                    risk_signals_json={
                        "sensitive_data_patterns": [CANARY_KEY, CANARY_SSN],
                        "raw": CANARY_ARGUMENT,
                    },
                    arguments_hash="0" * 64,
                    request_id=request_id,
                    created_at=datetime.now(UTC),
                ),
            ]
        )
        await session.commit()
    return str(agent.id), request_id, raw_key


@pytest.mark.asyncio
async def test_json_export_omits_sensitive_columns(
    client: AsyncClient, registered_test_admin: dict[str, object], test_session_factory: Any
) -> None:
    csrf = await _login(client, registered_test_admin)
    agent_id, request_id, raw_key = await _seed(
        test_session_factory, admin_id=str(registered_test_admin["id"])
    )

    response = await client.get(
        f"/api/v1/audit-log/export?format=json&request_id={request_id}", headers=csrf
    )
    assert response.status_code == 200, response.text
    text = response.text

    for canary in (CANARY_KEY, CANARY_SSN, CANARY_ARGUMENT, raw_key):
        assert canary not in text, canary

    payload = response.json()["data"]
    matched = [row for row in payload if row["request_id"] == request_id]
    assert matched, payload
    assert {row["kind"] for row in matched} == {"SECURITY", "AUTHORIZATION"}
    for row in matched:
        assert set(row) == set(EXPORT_FIELDS)
        assert "metadata_json" not in row
        assert "risk_signals_json" not in row
        assert "arguments_hash" not in row
    assert agent_id in {row["agent_id"] for row in matched}


@pytest.mark.asyncio
async def test_csv_export_omits_sensitive_columns(
    client: AsyncClient, registered_test_admin: dict[str, object], test_session_factory: Any
) -> None:
    await _login(client, registered_test_admin)
    _agent_id, request_id, raw_key = await _seed(
        test_session_factory, admin_id=str(registered_test_admin["id"])
    )

    response = await client.get(f"/api/v1/audit-log/export?format=csv&request_id={request_id}")
    assert response.status_code == 200, response.text
    rows = list(csv.DictReader(io.StringIO(response.text)))
    assert rows, "expected at least one exported row"
    assert list(rows[0]) == EXPORT_FIELDS

    for canary in (CANARY_KEY, CANARY_SSN, CANARY_ARGUMENT, raw_key):
        assert canary not in response.text, canary


@pytest.mark.asyncio
async def test_audit_log_listing_omits_sensitive_columns(
    client: AsyncClient, registered_test_admin: dict[str, object], test_session_factory: Any
) -> None:
    await _login(client, registered_test_admin)
    _agent_id, request_id, raw_key = await _seed(
        test_session_factory, admin_id=str(registered_test_admin["id"])
    )

    response = await client.get(f"/api/v1/audit-log?page=1&page_size=100&request_id={request_id}")
    assert response.status_code == 200, response.text
    body = response.json()
    matched = [row for row in body["data"] if row["request_id"] == request_id]
    assert matched
    for canary in (CANARY_KEY, CANARY_SSN, CANARY_ARGUMENT, raw_key):
        assert canary not in response.text, canary


@pytest.mark.asyncio
async def test_csv_export_neutralises_spreadsheet_formulas(
    client: AsyncClient, registered_test_admin: dict[str, object], test_session_factory: Any
) -> None:
    """A caller-controlled tool name must not become a formula when the CSV opens."""
    await _login(client, registered_test_admin)
    payload = f'=HYPERLINK("http://evil.example","x")_{uuid.uuid4().hex[:6]}'
    _agent_id, request_id, _raw = await _seed(
        test_session_factory, admin_id=str(registered_test_admin["id"]), tool_name=payload[:200]
    )

    response = await client.get(
        f"/api/v1/audit-log/export?format=csv&request_id={request_id}",
        headers={"X-CSRF-Token": ""},
    )
    assert response.status_code == 200, response.text
    rows = list(csv.DictReader(io.StringIO(response.text)))
    tool_cells = [
        row["tool_name"] for row in rows if row["request_id"] == request_id and row["tool_name"]
    ]
    assert tool_cells, "expected the AUTHORIZATION row to carry the hostile tool name"
    for cell in tool_cells:
        assert not cell.startswith(("=", "+", "-", "@"))
        assert cell == f"'{payload[:200]}"


@pytest.mark.asyncio
async def test_agent_api_key_never_reaches_the_audit_stream(
    client: AsyncClient, registered_test_admin: dict[str, object]
) -> None:
    """The one-time key disclosure is the only place the plaintext may appear."""
    csrf = await _login(client, registered_test_admin)
    created = await client.post(
        "/api/v1/agents", json={"name": f"keyaudit-{uuid.uuid4().hex[:8]}"}, headers=csrf
    )
    assert created.status_code == 201, created.text
    plaintext = created.json()["api_key"]
    agent_id = created.json()["data"]["id"]
    assert plaintext

    rotated = await client.post(f"/api/v1/agents/{agent_id}/rotate-key", headers=csrf)
    assert rotated.status_code == 200, rotated.text
    new_plaintext = rotated.json()["api_key"]

    for export_format in ("json", "csv"):
        response = await client.get(
            f"/api/v1/audit-log/export?format={export_format}", headers=csrf
        )
        assert response.status_code == 200, response.text
        assert plaintext not in response.text
        assert new_plaintext not in response.text

    listed = await client.get("/api/v1/audit-log?page=1&page_size=100", headers=csrf)
    assert listed.status_code == 200
    assert plaintext not in listed.text
    assert new_plaintext not in listed.text
    assert "AGENT_API_KEY_ROTATED" in [row["event_type"] for row in listed.json()["data"]]
