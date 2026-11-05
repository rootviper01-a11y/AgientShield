# MCP Integration

AgentShield exposes a secure MCP JSON-RPC entry point at:

`POST /gateway/v1/mcp`

Supported method:
- `tools/call` with params `{ "name": "<tool>", "arguments": { ... }, "request_id": "...", "approval_id": "..." }`

Security properties:
- The endpoint requires the same `X-Agent-ID` and `X-Agent-API-Key` headers as the gateway.
- Every MCP tool call is translated into the standard gateway request body.
- The request is routed through the existing `POST /gateway/v1/tool-call` enforcement path.
- There is no separate execution route; DENY and REQUIRE_APPROVAL are enforced identically.
- Authentication, rate limiting, schema validation, policy evaluation, approval binding, and audit logging remain active.
- Errors and timeouts fail closed and return JSON-RPC error objects.

Example request:

```json
{
  "jsonrpc": "2.0",
  "id": "mcp-1",
  "method": "tools/call",
  "params": {
    "name": "echo",
    "arguments": {"value": "hello"}
  }
}
```

Verification scope:
- Implemented and tested: POST /gateway/v1/mcp with tools/call, including unauthenticated rejection, denied calls, and approval-required calls that do not execute before review. These paths do not reach the controlled adapter.
- Not claimed: protection of every MCP client, transport, or external agent framework. Only the HTTP JSON-RPC bridge above is implemented and covered by tests. Other integrations require their own adapter and test coverage before being described as protected.
- Controlled adapter used by tests: tests/recording_adapter.py (test.recording) performs no operating-system, network, or filesystem work.

## Supported transport and protocol version

- Transport: HTTP POST to POST /gateway/v1/mcp (JSON-RPC 2.0 over JSON).
- MCP JSON-RPC method supported: tools/call only.
- MCP specification baseline: the tools/call request/response shape from the 2025-06-18 revision of the Model Context Protocol specification is used. The newer 2026-07-28 specification (stateless-first, header-based routing) is documented but not required by this bridge; no SDK-specific transport features are used.
- No MCP client SDK is vendored or required. Any HTTP client that can send a JSON-RPC 2.0 POST with X-Agent-ID and X-Agent-API-Key can call this endpoint.
- Authentication: X-Agent-ID and X-Agent-API-Key, identical to /gateway/v1/tool-call.
- Timeouts and limits: bounded by gateway_max_tool_arguments_bytes and the gateway execution timeout (plus a small margin). The endpoint validates the JSON-RPC envelope (jsonrpc='2.0', id string or integer, valid tool name and request_id patterns, bounded argument size).
- Error mapping: MCP errors are returned as JSON-RPC error objects (-32700 parse, -32600 invalid request, -32601 method not found, -32602 invalid params, -32000 internal enforcement failure). Raw server-side exception details are redacted from logs.

## Supported execution paths (explicit scope)

- Implemented and tested: a single HTTP JSON-RPC tools/call bridge that routes to the AgentShield gateway. No MCP tool is executed unless the gateway returns ALLOW (or an approval-bound execution is consumed).
- Not supported: stdio MCP transport, SSE transport, tools/list, resources/read, prompts, other MCP methods, MCP-over-WebSocket, official MCP SDKs, and automatic protection of third-party MCP servers or AI frameworks.
- Production MCP tool servers must be reachable only through the gateway; this integration must not be pointed at destructive production tools during development.
