"""API behavior checks against the isolated disposable test services."""

from __future__ import annotations

import pytest
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_liveness_and_readiness(client: AsyncClient) -> None:
    liveness = await client.get("/health")
    readiness = await client.get("/health/ready")
    assert liveness.status_code == 200
    assert liveness.json()["status"] == "ok"
    assert readiness.status_code == 200
    assert readiness.json()["status"] == "ready"


@pytest.mark.asyncio
async def test_auth_validation_does_not_echo_submitted_secret(client: AsyncClient) -> None:
    secret = "submitted-password-must-not-be-echoed"
    response = await client.post("/auth/login", json={"email": "not-an-email", "password": secret})
    assert response.status_code == 422
    assert secret not in response.text
    assert "input" not in response.text


@pytest.mark.asyncio
async def test_agent_list_requires_authenticated_session(client: AsyncClient) -> None:
    response = await client.get("/api/v1/agents")
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "AUTHENTICATION_FAILED"
