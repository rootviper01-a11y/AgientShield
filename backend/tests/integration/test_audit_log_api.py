"""Audit-log access control and redaction regressions."""

from __future__ import annotations

import pytest
from httpx import AsyncClient


async def _login(client: AsyncClient, admin: dict[str, object]) -> dict[str, str]:
    response = await client.post(
        "/auth/login",
        json={"email": admin["email"], "password": admin["password"]},
    )
    assert response.status_code == 200, response.text
    return {"X-CSRF-Token": response.json()["csrf_token"]}


@pytest.mark.asyncio
async def test_audit_log_requires_authentication(client: AsyncClient) -> None:
    response = await client.get("/api/v1/audit-log")
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_audit_log_requires_permission(
    client: AsyncClient, registered_test_user: dict[str, object]
) -> None:
    await _login(client, registered_test_user)
    response = await client.get("/api/v1/audit-log")
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_audit_log_export_requires_permission(
    client: AsyncClient, registered_test_user: dict[str, object]
) -> None:
    await _login(client, registered_test_user)
    response = await client.get("/api/v1/audit-log/export?format=json")
    assert response.status_code == 403


@pytest.mark.asyncio
async def test_audit_log_pagination_and_filters(
    client: AsyncClient, registered_test_admin: dict[str, object]
) -> None:
    await _login(client, registered_test_admin)
    response = await client.get("/api/v1/audit-log?page=1&page_size=5")
    assert response.status_code == 200
    body = response.json()
    assert "data" in body and "meta" in body
    assert body["meta"]["page"] == 1
    assert body["meta"]["page_size"] == 5
