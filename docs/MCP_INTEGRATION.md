# MCP Integration

AgentShield exposes one MCP entry point:

`POST /gateway/v1/mcp`

Supported method: `tools/call` only, with params
`{ "name": "<tool>", "arguments": { ... }, "context": { ... }, "request_id": "...", "approval_id": "..." }`.

The bridge is **not a second enforcement path**. It validates the JSON-RPC envelope,
then awaits the same `tool_call` coroutine that serves `POST /gateway/v1/tool-call`,
in-process, with the same database session and Redis client. There is exactly one
adapter invocation site in the codebase (`app/gateway/execution.py`, inside
`execute_tool`), and `execute_tool` has exactly one production caller
(`_execute_allowed` in `app/gateway/router.py`).

## Request flow

```mermaid
flowchart TD
    A[MCP client: JSON-RPC 2.0 POST /gateway/v1/mcp] --> B[RequestBodyLimitMiddleware<br/>max_request_body_bytes]
    B -->|over cap| B1[HTTP 413 PAYLOAD_TOO_LARGE]
    B --> C{Envelope validation}
    C -->|malformed JSON| C1[-32700]
    C -->|bad version / id / non-object| C2[-32600]
    C -->|method != tools/call| C3[-32601]
    C -->|bad params / name / approval_id / request_id| C4[-32602]
    C -->|valid| D[Build in-process ASGI request<br/>for /gateway/v1/tool-call<br/>forward auth headers + real socket peer]
    D --> E[audit_channel mcp]
    E --> F[authenticate_agent<br/>X-Agent-ID + X-Agent-API-Key]
    F -->|failure| F1[GATEWAY_AUTH_FAILED audit<br/>HTTP 401]
    F --> G[check_gateway_rate_limit<br/>per-agent + per-IP + per-tenant]
    G -->|exceeded| G1[HTTP 429]
    G -->|Redis down| G2[DEPENDENCY_UNAVAILABLE audit<br/>HTTP 503]
    G --> H[assess_risk on arguments + tool name]
    H --> I[resolve_tool_for_agent<br/>active + tenant + grant]
    I --> J[JSON Schema argument validation]
    J --> K[load_active_snapshots<br/>immutable policy revisions]
    K --> L[build_facts from server ORM objects<br/>caller context cannot shadow them]
    L --> M[evaluate_snapshots<br/>deterministic RBAC/ABAC, DENY wins]
    M --> N{approval_id supplied?}
    N -->|yes| O[_load_approval FOR UPDATE<br/>binding + expiry + single consumption<br/>policy already re-evaluated above]
    O -->|invalid| O1[HTTP 409, adapter not called]
    O -->|valid| P[execute_tool -> adapter<br/>exactly once]
    N -->|no| Q[escalate: risk can only make it stricter]
    Q -->|DENY| Q1[ToolCallEvent + security event<br/>decision DENY, adapter not called]
    Q -->|REQUIRE_APPROVAL| Q2[ApprovalRequest created<br/>adapter not called]
    Q -->|ALLOW| P
    P --> R[ToolExecution: status + result_hash only]
    R --> S[JSON-RPC result envelope]
    Q1 --> S
    Q2 --> S
```

Order matters: risk is assessed from the raw arguments before tool resolution, and
`escalate` runs **after** policy evaluation so it can only tighten a decision, never
relax one. On the approval path, policy has already been re-evaluated from current
active revisions before the approval row is even loaded — an approval cannot revive a
decision that policy now denies.

## Authentication and identity

- Required headers: `X-Agent-ID` and `X-Agent-API-Key` — identical to the direct gateway.
- Identity is resolved **only** from those headers. Values placed in `params`,
  `arguments`, or `context` cannot select an agent, user, tenant, or role.
- `build_facts` (`app/policies/evaluator.py`) takes `agent`, `tool`, and `organization`
  facts from server-side ORM rows. Caller-supplied `context` is merged under the
  `context` namespace only, so it cannot shadow a server namespace. Server-computed
  `risk` overwrites any caller-supplied `context.risk`.
- Tool resolution requires the tool to exist, be active, be tenant-compatible, and be
  explicitly granted to the agent via `AgentToolPermission`.
- Agent API keys have **no expiry column**. Rotation (replacing `api_key_hash`) and
  agent deactivation/suspension are the supported credential-invalidation controls.

## Protocol contract

| Aspect | Behaviour |
|---|---|
| Transport | HTTP POST, JSON-RPC 2.0 over JSON. No stdio, SSE, streaming, or WebSocket. |
| `jsonrpc` | Must be exactly the string `"2.0"`. |
| `id` | String or integer, or absent/null. `bool` is rejected even though it subclasses `int`. Floats, objects, and arrays are rejected. |
| `method` | `tools/call` only. Everything else returns `-32601`, including `initialize` and `tools/list`. |
| `params` | Must be a JSON object when present. Absent params are treated as `{}` and then fail the required-name check. |
| `name` | Must match `^[A-Za-z][A-Za-z0-9_.-]{0,199}$`. Paths, traversal, shell metacharacters, and spaces are rejected with `-32602`. |
| `arguments` / `context` | Must be JSON objects when present. **Malformed values are rejected, never coerced to `{}`** — silently emptying a context could turn a context-dependent DENY into ALLOW. |
| `approval_id` | Must be a UUID string; validated in the bridge so a malformed value is `-32602`, not a server error. |
| `request_id` | Must match `^[A-Za-z0-9_-]{1,64}$`. A hostile JSON-RPC `id` never becomes the audit correlation key. |
| Unexpected fields | Ignored, and never forwarded to the gateway body. |
| Body size | Capped by `max_request_body_bytes` (default 1 MiB) by the outermost middleware, including chunked bodies with no `Content-Length`. Argument size is separately capped by `gateway_max_tool_arguments_bytes` (default 256 KiB). |
| Timeout | `gateway_execution_timeout_seconds` for the adapter, plus a 5 s margin for the whole translated call. |
| Rate limits | The same three 60 s Redis buckets as the direct gateway: per agent, per resolved caller IP (2×), per organization (`rate_limit_gateway_tenant_per_minute`, skipped when the agent has no organization). Exceeding any of them returns HTTP 429 and executes nothing. |

### Error and status mapping

Protocol faults use JSON-RPC error codes at HTTP 200: `-32700` parse, `-32600` invalid
request, `-32601` method not found, `-32602` invalid params.

Gateway outcomes are split deliberately:

- **Authorization decisions** (DENY, REQUIRE_APPROVAL, unknown tool, schema violation,
  approval conflicts) stay inside the JSON-RPC envelope at **HTTP 200**. They are
  normal policy answers, not transport failures.
- **Transport-level failures** keep their HTTP meaning so clients and monitoring can
  react: **401** authentication, **429** rate limit, **503** dependency unavailable.
  The JSON-RPC error envelope is still returned, with the gateway error body under
  `error.data`.

Gateway exceptions raised inside the in-process call are rendered by the
application's own registered exception handler
(`_translated_gateway_error` in `app/gateway/router.py`), so MCP and direct-gateway
failures cannot drift apart. Anything unexpected fails closed with `-32000` and a
generic message; the traceback stays in server logs only.

No database DSN, Redis credential, stack trace, or policy internals are returned to
the caller. Adapter exception text is never persisted (`ADAPTER_ERROR` only).

## Approvals

`REQUIRE_APPROVAL` creates an `ApprovalRequest` and executes nothing. A later call
carrying `approval_id` is bound to the agent, tool, arguments hash, and request id;
the row is locked `FOR UPDATE`, checked for expiry and prior consumption, and policy
is re-evaluated at execution time. A consumed, expired, rejected, re-bound, or
policy-invalidated approval never reaches the adapter. Concurrent use of one approval
executes exactly once.

There is no `REVOKED` approval status; rejection and expiry are the available
terminal states.

## Tool mapping

A tool name is a **registry key**, never code. Names that happen to look like Python
callables (`os.system`, `app.gateway.execution.execute_tool`) pass the syntax filter
but fail registry resolution and execute nothing. Adapter selection is server-side
(`Tool.adapter`); a caller cannot name or register an adapter. There is no dynamic
tool registration surface.

## Audit and observability

Every MCP call produces the same records as a direct gateway call: a `ToolCallEvent`
decision row (request id, agent, tool, decision, reason, risk, arguments hash,
`caller_ip`, timestamp), a `ToolExecution` row when execution was attempted, and
`security_events` rows for auth failures, rate limiting, dependency outages, and
threat signals.

Security events written during an MCP request carry `metadata_json.channel == "mcp"`
(`app/core/audit_context.py`), so the transport is distinguishable without a schema
change. **This marker is on `security_events` only** — a plain ALLOW produces no
security event, so distinguishing an uneventful ALLOW by transport would require a
`channel` column and a migration.

All audit metadata passes through the centralized `redact_metadata` before
persistence. `caller_ip` uses the trusted-proxy-aware extractor, so a spoofed
`X-Forwarded-For` cannot misattribute an MCP call.

## Prompt injection — shared responsibility

**Enforced at the gateway boundary (tested):**

- Untrusted text in `arguments` or `context` cannot change a policy decision, forge
  an approval, switch identity, or select an adapter.
- An LLM never authorizes anything. Authorization is deterministic policy evaluation
  plus human approval; no model output is consulted.
- **Adapter output is never returned to the caller.** `execute_tool` returns only
  status, `result_hash`, and an error code, so tool results cannot be fed back through
  this gateway into a model's context.

**Not enforced — the connected agent's responsibility:**

- AgentShield does **not** claim to prevent prompt injection. It cannot stop an agent
  from being manipulated into requesting an action that policy genuinely permits.
- If a policy allows a tool, a manipulated agent can still call it. Least-privilege
  grants, ABAC conditions, and approval requirements are the mitigations.
- Content returned by a tool through any *other* channel is outside this boundary.

## Verification status

| Capability | Status |
|---|---|
| `POST /gateway/v1/mcp`, `tools/call` | Implemented and verified by integration tests |
| Envelope/params/name/id validation | Implemented and verified |
| Auth, tenant, grant, RBAC/ABAC parity with the direct gateway | Implemented and verified |
| Approval binding, expiry, single consumption, revalidation | Implemented and verified |
| Adapter invocation counts (0 for every denial, 1 for allow) | Implemented and verified |
| Body-size cap incl. chunked bodies | Implemented and verified |
| Per-agent, per-IP and per-tenant rate limiting | Implemented and verified (one shared bucket set for MCP, direct gateway and approval polling) |
| Audit redaction, caller IP, channel marker | Implemented and verified |
| Per-user rate limits | **Not applicable** — the gateway authenticates agents, not human users; there is no user identity on this path |
| Concurrent-execution cap | **Not implemented** (no setting exists) |
| Agent API-key expiry | **Not implemented** (rotation/revocation instead) |
| `channel` on plain ALLOW records | **Not implemented** (needs a migration) |
| stdio / SSE / streaming transports, `tools/list`, `initialize`, other MCP methods | **Not implemented — out of approved scope** |
| Tamper-evident audit anchoring | Partially implemented: recomputable hash chain + verification (`app/audit/chain.py`); **external write-once anchoring is still required** |
| Protection of third-party MCP servers or agent frameworks | **Not implemented and not claimed** |

Test-only adapter: `tests/recording_adapter.py` (`test.recording`) performs no
operating-system, network, or filesystem work. MCP tool servers must be reachable only
through the gateway; do not point this integration at destructive production tools
during development.

See `docs/deployment.md` §11 for the trusted-proxy configuration this endpoint depends
on for accurate `caller_ip` and per-IP limits.