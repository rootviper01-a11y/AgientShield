"""A real MCP client session for the integration harness.

`docs/MCP_INTEGRATION.md` fixes the supported surface: JSON-RPC 2.0 over
``POST /gateway/v1/mcp``, ``tools/call`` only, and no client SDK vendored or
required. This helper is therefore a hand-written MCP client - but it is a
*client*, not a set of hand-built dictionaries: it allocates request ids, emits
well-formed 2.0 envelopes, reads the response envelope back, and fails loudly
when the server breaks framing. That is what makes it an integration harness
rather than a unit test of the dispatch table.

It deliberately has no stdio or SSE mode because the approved spec excludes
both; adding one would be a spec amendment, not a test.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from typing import Any

from httpx import AsyncClient

MCP_PATH = "/gateway/v1/mcp"


@dataclass(frozen=True, slots=True)
class McpResponse:
    """One decoded JSON-RPC response, with the raw text kept for leak assertions."""

    http_status: int
    payload: dict[str, Any] | None
    raw_text: str

    @property
    def is_error(self) -> bool:
        return self.payload is not None and "error" in self.payload

    @property
    def error_code(self) -> int | None:
        if self.payload is None:
            return None
        error = self.payload.get("error")
        return error.get("code") if isinstance(error, dict) else None

    @property
    def error_message(self) -> str:
        if self.payload is None:
            return ""
        error = self.payload.get("error")
        return error.get("message", "") if isinstance(error, dict) else ""

    @property
    def result(self) -> dict[str, Any]:
        assert self.payload is not None, f"not a JSON-RPC result: {self.raw_text[:400]}"
        assert "result" in self.payload, f"JSON-RPC error {self.payload.get('error')}"
        return self.payload["result"]


class McpClientSession:
    """Stateful MCP client bound to one agent identity."""

    def __init__(
        self,
        client: AsyncClient,
        *,
        agent_id: str,
        api_key: str,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self._client = client
        self._agent_id = agent_id
        self._api_key = api_key
        self._extra_headers = extra_headers or {}
        self._next_id = 1
        self.sent: list[dict[str, Any]] = []

    def next_request_id(self) -> str:
        return f"mcp-{uuid.uuid4().hex[:12]}"

    async def rpc(self, payload: dict[str, Any], *, authenticated: bool = True) -> McpResponse:
        """Send a fully-formed envelope and check the response framing."""
        self.sent.append(payload)
        headers = {"Content-Type": "application/json", **self._extra_headers}
        if authenticated:
            headers["X-Agent-ID"] = self._agent_id
            headers["X-Agent-API-Key"] = self._api_key
        response = await self._client.post(MCP_PATH, json=payload, headers=headers)
        text = response.text
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            raise AssertionError(f"MCP server returned non-JSON: {text[:400]}") from None
        if response.status_code == 200:
            assert isinstance(parsed, dict), f"expected a single JSON-RPC object: {text[:200]}"
            assert parsed.get("jsonrpc") == "2.0", f"missing 2.0 envelope: {text[:200]}"
            if "id" in payload:
                # JSON-RPC 2.0 permits a null id when the offending request could not
                # be identified (-32600); otherwise the response must echo the id.
                undeterminable = (
                    parsed.get("id") is None and parsed.get("error", {}).get("code") == -32600
                )
                assert parsed.get("id") == payload["id"] or undeterminable, (
                    f"response id {parsed.get('id')!r} did not echo request id "
                    f"{payload.get('id')!r}"
                )
            assert ("result" in parsed) != (
                "error" in parsed
            ), f"exactly one of result/error is required: {text[:200]}"
        return McpResponse(http_status=response.status_code, payload=parsed, raw_text=text)

    async def raw(self, body: bytes, *, content_type: str = "application/json") -> McpResponse:
        """Send bytes the client could not have produced, to pin framing errors."""
        response = await self._client.post(
            MCP_PATH,
            content=body,
            headers={
                "Content-Type": content_type,
                "X-Agent-ID": self._agent_id,
                "X-Agent-API-Key": self._api_key,
                **self._extra_headers,
            },
        )
        try:
            parsed: dict[str, Any] | None = json.loads(response.text)
        except json.JSONDecodeError:
            parsed = None
        return McpResponse(http_status=response.status_code, payload=parsed, raw_text=response.text)

    def _take_id(self) -> int:
        request_id = self._next_id
        self._next_id += 1
        return request_id

    async def initialize(self) -> McpResponse:
        """The handshake the approved spec does not implement; must be -32601."""
        return await self.rpc(
            {
                "jsonrpc": "2.0",
                "id": self._take_id(),
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "agentshield-test-harness", "version": "1"},
                },
            }
        )

    async def tools_list(self) -> McpResponse:
        return await self.rpc({"jsonrpc": "2.0", "id": self._take_id(), "method": "tools/list"})

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        request_id: str | None = None,
        approval_id: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> McpResponse:
        params: dict[str, Any] = {"name": tool_name, "arguments": arguments}
        if request_id is not None:
            params["request_id"] = request_id
        if approval_id is not None:
            params["approval_id"] = approval_id
        if context is not None:
            params["context"] = context
        return await self.rpc(
            {"jsonrpc": "2.0", "id": self._take_id(), "method": "tools/call", "params": params}
        )
