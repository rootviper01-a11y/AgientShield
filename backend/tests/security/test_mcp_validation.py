"""MCP JSON-RPC envelope validation regressions."""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient


def _rpc(request_id: str, tool_name: str = "gw.tool", arguments: dict | None = None) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": {"value": "hello"} if arguments is None else arguments,
            "request_id": request_id,
        },
    }


@pytest.mark.asyncio
async def test_mcp_requires_jsonrpc_2_0(client: AsyncClient) -> None:
    rpc = _rpc("req-1")
    rpc["jsonrpc"] = "1.0"
    response = await client.post("/gateway/v1/mcp", json=rpc)
    assert response.status_code == 200
    body = response.json()
    assert body["error"]["code"] == -32600


@pytest.mark.asyncio
async def test_mcp_rejects_invalid_tool_name(client: AsyncClient) -> None:
    rpc = _rpc("req-1")
    rpc["params"]["name"] = "shell; rm -rf /"
    response = await client.post("/gateway/v1/mcp", json=rpc)
    assert response.status_code == 200
    assert response.json()["error"]["code"] == -32602


@pytest.mark.asyncio
async def test_mcp_rejects_oversized_arguments(client: AsyncClient) -> None:
    rpc = _rpc("req-1", arguments={"value": "x" * 300_000})
    response = await client.post("/gateway/v1/mcp", json=rpc)
    assert response.status_code == 200
    assert response.json()["error"]["code"] == -32602


@pytest.mark.asyncio
async def test_mcp_rejects_invalid_request_id(client: AsyncClient) -> None:
    rpc = _rpc("req-1")
    rpc["params"]["request_id"] = "bad request id!"
    response = await client.post("/gateway/v1/mcp", json=rpc)
    assert response.status_code == 200
    assert response.json()["error"]["code"] == -32602


@pytest.mark.asyncio
async def test_mcp_requires_authentication_and_does_not_execute(
    client: AsyncClient,
) -> None:
    rpc = _rpc(f"req-{uuid.uuid4().hex[:8]}")
    response = await client.post("/gateway/v1/mcp", json=rpc)
    assert response.status_code == 401
    body = response.json()
    # Without X-Agent-ID / X-Agent-API-Key the call cannot reach any adapter.
    assert body["error"]["code"] in (-32000, -32602)
