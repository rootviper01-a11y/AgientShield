"""Role listing API pagination and authorization regressions.

These tests use the disposable ``agentshield_test`` database only. They assert
that pagination is server-side validated and bounded so a caller cannot request
unbounded result sets.
"""

from __future__ import annotations

import pytest
from httpx import AsyncClient


async def _login(client: AsyncClient, admin: dict[str, object]) -> dict[str, str]:
    response = await client.post(
        "/auth/login",
        json={"email": admin["email"], "password": admin["password"]},
    )
    assert response.status_code == 200
    return {"X-CSRF-Token": response.json()["csrf_token"]}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "query",
    [
        "page=0",
        "page=-1",
        "page=not-a-number",
        "page_size=0",
        "page_size=-5",
        "page_size=101",
        "page_size=not-a-number",
    ],
)
async def test_role_list_rejects_invalid_pagination(
    client: AsyncClient,
    registered_test_admin: dict[str, object],
    query: str,
) -> None:
    await _login(client, registered_test_admin)
    response = await client.get(f"/api/v1/roles?{query}")
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "VALIDATION_ERROR"


@pytest.mark.asyncio
async def test_role_list_accepts_pagination_boundaries(
    client: AsyncClient,
    registered_test_admin: dict[str, object],
) -> None:
    await _login(client, registered_test_admin)
    response = await client.get("/api/v1/roles?page=1&page_size=100")
    assert response.status_code == 200
    body = response.json()
    assert isinstance(body["data"], list)
    assert body["meta"]["page"] == 1
    assert body["meta"]["page_size"] == 100
    assert isinstance(body["meta"]["total"], int)
    assert body["meta"]["total"] >= len(body["data"])


@pytest.mark.asyncio
async def test_role_list_applies_page_size(
    client: AsyncClient,
    registered_test_admin: dict[str, object],
) -> None:
    await _login(client, registered_test_admin)
    response = await client.get("/api/v1/roles?page=1&page_size=1")
    assert response.status_code == 200
    body = response.json()
    assert body["meta"]["page_size"] == 1
    assert len(body["data"]) <= 1


@pytest.mark.asyncio
async def test_role_list_requires_authentication(client: AsyncClient) -> None:
    response = await client.get("/api/v1/roles")
    assert response.status_code == 401
