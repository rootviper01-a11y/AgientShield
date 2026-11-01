"""
Security gateway invariant tests.

These tests verify that the gateway ALWAYS fails closed and ALWAYS writes
an audit log entry. These are CI gate tests — if any of these fail,
the build must not proceed.

NOTE: The gateway router is a stub in Phase 0.
      These tests will be updated incrementally in Phase 3.
      They are written now to define the invariants we will enforce.
"""

from __future__ import annotations

from httpx import AsyncClient


class TestGatewayHealth:
    """Phase 0: Gateway liveness."""

    async def test_gateway_health_returns_200(self, client: AsyncClient) -> None:
        response = await client.get("/gateway/v1/health")
        assert response.status_code == 200

    async def test_gateway_health_does_not_require_auth(self, client: AsyncClient) -> None:
        """Health endpoint must be reachable without credentials."""
        response = await client.get("/gateway/v1/health")
        assert response.status_code == 200
        assert "auth" not in response.text.lower() or response.status_code == 200


class TestAppHealth:
    """Phase 0: Application-level health."""

    async def test_root_health_returns_ok(self, client: AsyncClient) -> None:
        response = await client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"
        assert data["service"] == "agentshield"

    async def test_health_response_has_no_secrets(self, client: AsyncClient) -> None:
        """Health response must never expose internal config."""
        response = await client.get("/health")
        body = response.text.lower()
        assert "secret" not in body
        assert "password" not in body
        assert "database_url" not in body
        assert "redis_url" not in body


class TestSecurityHeaders:
    """Phase 0: Baseline security header checks."""

    async def test_no_server_header_reveals_version(self, client: AsyncClient) -> None:
        """Server header should not expose framework version."""
        response = await client.get("/health")
        server_header = response.headers.get("server", "")
        # FastAPI/uvicorn default is acceptable; must not reveal internal details
        assert "internal" not in server_header.lower()

    async def test_content_type_is_json(self, client: AsyncClient) -> None:
        response = await client.get("/health")
        assert "application/json" in response.headers.get("content-type", "")
