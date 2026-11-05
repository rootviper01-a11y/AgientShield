"""Operations console endpoints use live records and server-side permissions."""

from __future__ import annotations

import pytest
from httpx import AsyncClient


async def _sign_in(client: AsyncClient, user: dict[str, object]) -> None:
    response = await client.post(
        "/auth/login",
        json={"email": user["email"], "password": user["password"]},
    )
    assert response.status_code == 200


@pytest.mark.asyncio
async def test_console_permissions_and_owned_record_endpoints(
    client: AsyncClient,
    registered_test_user: dict[str, object],
) -> None:
    permissions = await client.get("/api/v1/me/permissions")
    assert permissions.status_code == 401

    await _sign_in(client, registered_test_user)

    permissions = await client.get("/api/v1/me/permissions")
    assert permissions.status_code == 200
    assert permissions.json() == [["agents", "read"]]

    agents = await client.get("/api/v1/agents?page=1&page_size=10")
    assert agents.status_code == 200
    assert agents.json()["data"] == []
    assert agents.json()["meta"] == {"page": 1, "page_size": 10, "total": 0}

    events = await client.get("/api/v1/authorization-events")
    assert events.status_code == 403

    signals = await client.get("/api/v1/threat-signals")
    assert signals.status_code == 403  # the fixture deliberately lacks audit_log:read


@pytest.mark.asyncio
async def test_console_audit_and_signal_endpoints_require_permissions(
    client: AsyncClient,
    registered_test_admin: dict[str, object],
) -> None:
    await _sign_in(client, registered_test_admin)

    for path in (
        "/api/v1/tools?page=1&page_size=5",
        "/api/v1/policies?page=1&page_size=5",
        "/api/v1/authorization-events?page=1&page_size=5",
        "/api/v1/approvals?page=1&page_size=5",
        "/api/v1/threat-signals?page=1&page_size=5",
        "/api/v1/audit-log?page=1&page_size=5",
    ):
        response = await client.get(path)
        assert response.status_code == 200, (path, response.text)
        if path.startswith("/api/v1/audit-log"):
            assert any(
                item["event_type"] == "AUTH_LOGIN_SUCCEEDED" for item in response.json()["data"]
            )
            assert response.json()["meta"]["total"] >= 1
        else:
            assert response.json()["data"] == []
            assert response.json()["meta"]["total"] == 0
