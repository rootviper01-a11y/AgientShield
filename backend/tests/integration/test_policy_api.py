"""Policy authoring, validation, and authorization regressions."""

from __future__ import annotations

import uuid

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
async def test_policy_creation_requires_authentication(client: AsyncClient) -> None:
    response = await client.post(
        "/api/v1/policies",
        json={
            "name": "unauth-policy",
            "type": "ABAC",
            "effect": "ALLOW",
            "conditions": {"context.amount": {"lte": 10}},
        },
    )
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_policy_creation_rejects_invalid_conditions(
    client: AsyncClient, registered_test_admin: dict[str, object]
) -> None:
    csrf = await _login(client, registered_test_admin)
    response = await client.post(
        "/api/v1/policies",
        json={
            "name": "invalid-policy",
            "type": "ABAC",
            "effect": "ALLOW",
            "conditions": {"context.amount": {"gt": 1, "bogus": 1}},
        },
        headers=csrf,
    )
    assert response.status_code == 422


@pytest.mark.asyncio
async def test_policy_simulation_does_not_execute(
    client: AsyncClient, registered_test_admin: dict[str, object]
) -> None:
    csrf = await _login(client, registered_test_admin)
    response = await client.post(
        "/api/v1/policies/simulate",
        json={
            "agent_id": str(uuid.uuid4()),
            "tool_id": str(uuid.uuid4()),
            "arguments": {"value": "hello"},
        },
        headers=csrf,
    )
    assert response.status_code in (404, 422)
