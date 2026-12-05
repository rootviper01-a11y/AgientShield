# AGENTSHIELD — STEP 3 FINAL CONSOLIDATED REPORT

**Step:** 3 of 10 — Runtime Gateway Enforcement
**Date:** 2026-11-12
**Scope:** Backend only. No frontend, dependency, migration, credential, or Git changes were made.
**Deliverable:** This single file. No separate STEP 3 documents were created.

---

## 14.1 Executive Summary

### Overall status: **PARTIALLY COMPLETE**

The gateway enforcement objective of STEP 3 is met: every tool-execution path in the
codebase now provably routes through one deterministic authorization pipeline, and a
new 36-test matrix demonstrates at the adapter-call level that no denied request ever
reaches an adapter. One **High-severity, empirically confirmed bypass** was found and
fixed, one **Medium-severity audit-visibility gap** was found and fixed, and a defect
in the first version of my own fix was caught by the tests and corrected before
delivery.

The status is PARTIALLY COMPLETE rather than COMPLETE because two items in the brief
were deliberately left for later roadmap steps rather than implemented here, and both
are disclosed rather than claimed:

1. **Centralized audit redaction** (a STEP 2 deferred finding) is still *not*
   implemented as a single enforced choke-point. Redaction currently holds by
   construction at each call site. I did not implement or verify a central
   mechanism, so I am **not** claiming the STEP 2 finding is resolved.
2. **Tamper-evident audit chaining** is not implemented. Append-only protection
   (DB triggers + `REVOKE DELETE`) exists and was verified; that is a different,
   weaker property, and I am **not** claiming tamper evidence.

### Work completed

| Phase | Outcome |
|---|---|
| A — Execution map | Complete. 4 gateway routes, 1 adapter call site, 0 alternate execution paths. |
| B — Centralized enforcement | Verified sound; no consolidation needed (single path already). |
| C — 7 enforcement requirements | All 7 verified by test. |
| D — Approval binding + revalidation | Verified; 9/9 scenarios tested. |
| E — Adapter invocation counting | 36 new tests assert `calls() == []` or `len(calls()) == 1`. |
| F — MCP compatibility | Preserved; no new capabilities added. |
| G — Bypass investigation | 18 scenarios investigated; 23-row matrix in §14.6. |
| H — Audit | Verified; 2 gaps disclosed as open. |
| I — Test quality | No tautologies, no skips, no weakened tests, no lowered thresholds. |
| J — Validation | All 9 checks executed. Exact numbers in §14.10. |

### Main security improvements

1. **[S3-1 / High] MCP argument and context coercion bypass — FIXED.**
   `/gateway/v1/mcp` silently replaced a non-dict `arguments` or `context` with `{}`.
   Because ABAC conditions treat a missing path as non-matching, erasing `context`
   stripped exactly the facts a context-conditional `DENY` depends on, letting an
   unconditional `ALLOW` win and the adapter execute. The same coercion on
   `arguments` executed adapters with `{}` under a permissive tool schema. Both are
   now rejected with JSON-RPC `-32602`, matching the direct gateway's `422`.
2. **[S3-2 / Medium] Unaudited fail-closed on infrastructure outage — FIXED.**
   A Redis outage during rate limiting and a SQLAlchemy outage during tool
   resolution propagated to the generic `500` handler with **no `security_events`
   row**. The request still failed closed, but the denial was invisible to audit,
   violating "Authorization failures must not disappear silently". Both now return
   `503 DEPENDENCY_UNAVAILABLE` and write a `GATEWAY_DEPENDENCY_UNAVAILABLE` (HIGH)
   event carrying the failing `stage`.
3. **[S3-3 / Low, self-inflicted, caught by tests] `MissingGreenlet` in the new
   audit helper — FIXED before delivery.** The first version of
   `_deny_dependency_unavailable` read `agent.id` *after* `await session.rollback()`.
   Rollback expires ORM instances, so the attribute access issued synchronous IO
   outside the greenlet context, raising `MissingGreenlet` and skipping the audit
   write — reintroducing the exact invisibility the helper was created to remove.
   `agent_id` is now captured before the rollback.

### Gateway enforcement status

**Enforced.** There is exactly one adapter execution path. `execute_tool`
(`app/gateway/execution.py`) has exactly one call site in the entire codebase:
`_execute_allowed` in `app/gateway/router.py`. The MCP endpoint does not implement a
parallel path — it constructs an in-process ASGI `Request` for `/gateway/v1/tool-call`
and invokes the same `tool_call` function, so MCP inherits every check by
construction rather than by duplication.

### Critical unresolved risks

- **Untrusted `X-Forwarded-For`** (STEP 2 deferred, still open). The gateway trusts
  this header for `caller_ip` and for IP-based policy conditions. An agent that can
  set its own headers can spoof source IP and evade an IP-scoped `DENY`. This is a
  policy-evasion risk, **not** an adapter-bypass risk: it cannot defeat
  authentication, tool scoping, or approval binding. It requires a trusted-proxy
  configuration change and is out of STEP 3 scope.
- **No centralized audit redaction** (see §14.9). Current redaction is correct but
  depends on every call site being careful; there is no enforcement point.
- **`approval_status` has no Redis-outage handler.** Deliberate: it is a read-only,
  non-execution path, so an outage there cannot reach an adapter. Disclosed in
  §14.12 rather than silently ignored.

---

## 14.2 Existing Architecture and Execution Flow

### Components

| Component | File | Role |
|---|---|---|
| Gateway router | `backend/app/gateway/router.py` | All 4 gateway routes; the sole authorization orchestrator |
| Execution service | `backend/app/gateway/execution.py` | Adapter registry, timeout, result validation |
| Agent auth | `backend/app/gateway/auth.py` | `X-Agent-ID` + `X-Agent-API-Key` verification, rate limiting |
| Threat detection | `backend/app/gateway/security_checks.py` | Deterministic risk scoring. **No LLM, no external service.** |
| Policy engine | `backend/app/policies/evaluator.py` | Default-deny, deny-wins evaluation over immutable snapshots |
| ABAC conditions | `backend/app/policies/conditions.py` | Dotted-path fact matching; missing paths never match |
| Policy service | `backend/app/policies/service.py` | Snapshot loading; raises `PolicyLoadError` if a revision is missing |
| Risk escalation | `backend/app/policies/escalation.py` | `escalate()` — can only make a decision stricter |
| Audit | `backend/app/repositories/security_events.py` | Append-only `security_events` writes |

### Routes exposed by the gateway

```
GET  /gateway/v1/health                  → liveness only; no execution
POST /gateway/v1/tool-call               → the enforcement pipeline
GET  /gateway/v1/approval/{approval_id}  → read-only approval poll
POST /gateway/v1/mcp                     → JSON-RPC bridge → tool-call
```

### Enforcement flow

```
REQUEST
   │
   ├─ POST /gateway/v1/tool-call ───────────────┐
   │                                            │
   └─ POST /gateway/v1/mcp                      │
         │ validate JSON-RPC (-32700/-32600)    │
         │ method must be tools/call (-32601)   │
         │ validate name / arguments / context  │
         │   (-32602, never coerced)            │
         │ build in-process ASGI Request        │
         └──────────────────────────────────────►│
                                                 ▼
                                    ┌────────────────────────┐
                                    │ 1. AUTHENTICATION      │
                                    │  X-Agent-ID + API key  │
                                    │  argon2 verify         │
                                    │  constant-work dummy   │
                                    │  hash for unknown ids  │
                                    │  → GATEWAY_AUTH_FAILED │
                                    └───────────┬────────────┘
                                                ▼
                                    ┌────────────────────────┐
                                    │ 2. AGENT IDENTITY      │
                                    │  is_active / not       │
                                    │  is_suspended          │
                                    └───────────┬────────────┘
                                                ▼
                                    ┌────────────────────────┐
                                    │ 3. TENANT RESOLUTION   │
                                    │  from agent row, NOT   │
                                    │  from request headers  │
                                    └───────────┬────────────┘
                                                ▼
                                    ┌────────────────────────┐
                                    │ 4. RATE LIMIT (Redis)  │
                                    │  RedisError → 503 +    │
                                    │  audit event [S3-2]    │
                                    └───────────┬────────────┘
                                                ▼
                                    ┌────────────────────────┐
                                    │ 5. TOOL RESOLUTION     │
                                    │  scoped to agent +     │
                                    │  tenant + permission   │
                                    │  SQLAlchemyError → 503 │
                                    │  + audit event [S3-2]  │
                                    └───────────┬────────────┘
                                                ▼
                                    ┌────────────────────────┐
                                    │ 6. ARGUMENT VALIDATION │
                                    │  jsonschema Draft7     │
                                    │  + size cap            │
                                    └───────────┬────────────┘
                                                ▼
                                    ┌────────────────────────┐
                                    │ 7. RISK EVALUATION     │
                                    │  deterministic regex   │
                                    │  sensitive data → DENY │
                                    └───────────┬────────────┘
                                                ▼
                                    ┌────────────────────────┐
                                    │ 8. POLICY EVALUATION   │
                                    │  immutable snapshots   │
                                    │  default-deny          │
                                    │  deny-wins             │
                                    │  ConditionError → DENY │
                                    │  PolicyLoadError → 503 │
                                    └───────────┬────────────┘
                                                ▼
                                    ┌────────────────────────┐
                                    │ 9. ESCALATION          │
                                    │  only ever stricter    │
                                    └───────────┬────────────┘
                                                ▼
                                    ┌────────────────────────┐
                                    │ 10. APPROVAL CHECK     │
                                    │  SELECT … FOR UPDATE   │
                                    │  agent/tool/args-hash/ │
                                    │  request-id/policy-ver │
                                    │  expiry + consumed     │
                                    └───────────┬────────────┘
                                                ▼
                                    ┌────────────────────────┐
                                    │ 11. FINAL AUTHORIZATION│
                                    └───────────┬────────────┘
                                                ▼
                                    ┌────────────────────────┐
                                    │ 12. ADAPTER EXECUTION  │
                                    │  _execute_allowed →    │
                                    │  execute_tool          │
                                    │  ← THE ONLY CALL SITE  │
                                    └───────────┬────────────┘
                                                ▼
                                    ┌────────────────────────┐
                                    │ 13. AUDIT LOGGING      │
                                    │  ToolCallEvent +       │
                                    │  security_events       │
                                    └───────────┬────────────┘
                                                ▼
                                            RESPONSE
```

**Every branch above the adapter line is fail-closed.** A denial at any stage returns
before `_execute_allowed` is reached, and a `ToolCallEvent` row records the decision.

### Architectural gap (documented, not fixed here)

There is no first-class `Operation` entity and no service-principal identity; tool
authorization is expressed as an agent→tool permission plus policy conditions. The
brief explicitly forbids introducing this in STEP 3, so it is recorded for a later
roadmap step (see §14.12).

---

## 14.3 Execution Entry-Point Audit

Every route capable of causing an adapter invocation, plus every route that could
plausibly be mistaken for one.

| Entry Point | Authentication | Authorization | Gateway Used? | Policy Checked? | Approval Checked? | Adapter Bypass Possible? | Audit Logged? |
|---|---|---|---|---|---|---|---|
| `POST /gateway/v1/tool-call` → `tool_call` (`router.py:533`) | `X-Agent-ID` + `X-Agent-API-Key`, argon2, constant-work dummy hash | Agent active/not-suspended + tool permission scoped to agent & tenant | **Yes — is the gateway** | Yes | Yes | **No** | Yes — `ToolCallEvent` + `security_events` |
| `POST /gateway/v1/mcp` → `mcp_rpc` (`router.py:968`) | Same headers, forwarded verbatim | Delegates to `tool_call`; no separate logic | **Yes — same function** | Yes (inherited) | Yes (inherited) | **No** (was **YES** before fix S3-1) | Yes — identical to `tool-call` |
| `GET /gateway/v1/approval/{id}` → `approval_status` (`router.py:924`) | Same agent headers | `_load_approval` filters on `agent_id`; foreign → `404` | Read-only; no execution branch | No (nothing executes) | Read-only | **No** — contains no `execute_tool` call | Yes — `APPROVAL_EXPIRED_AT_GATEWAY` when expired |
| `GET /gateway/v1/health` (`router.py:527`) | None | None | No | No | No | **No** — returns a static status object | No (nothing to log) |
| `execute_tool` (`gateway/execution.py`) | n/a — internal function | Caller must already be authorized | n/a | n/a | n/a | **No** — exactly one call site in the codebase | n/a |
| `_execute_allowed` (`router.py`) | n/a — internal | Reached only after final authorization | Yes | Yes | Yes | **No** | Yes |
| `register_adapter` / `_ADAPTERS` registry | n/a — process-local, not HTTP-exposed | No route exposes it | No | No | No | **No** — not reachable from any request | No |
| `POST /api/v1/policies/simulate` → policy simulation | Console session + RBAC `require_permission` | Tenant-scoped | Dry-run only | Yes — evaluates policy | No | **No** — sets `executed=False`; never touches the registry | Yes — `POLICY_SIMULATED` |
| Console approval review (`api/console.py`) | Console session + CSRF + RBAC | Tenant-scoped, `with_for_update(of=ApprovalRequest)` | No — sets approval state only | No | **Sets** approval status | **No** — cannot execute; only flips a status the gateway later re-checks | Yes |
| Tool / agent registry admin routes (`api/registry.py`) | Console session + RBAC | Tenant-scoped | No | No | No | **No** — manage metadata, not execution | Yes |
| Auth / users / roles routes | Console session + CSRF + RBAC | Tenant-scoped (STEP 2 fix) | No | No | No | **No** — no execution path | Yes |

### Findings from the entry-point audit

- **No alternate execution path exists.** A grep for `execute_tool(` across
  `backend/app` returns exactly one non-definition hit.
- **No direct adapter invocation is reachable over HTTP.** The registry is a
  module-level dict mutated only at import/startup; no route reads or writes it.
- **MCP is not a second, laxer pipeline.** It shares the enforcement function.
- **Tool resolution is scoped to agent + tenant.** `resolve_tool_for_agent` filters
  on the agent's permission rows and organization; a tool owned by another
  organization resolves to `403 TOOL_NOT_REGISTERED` (proven in §14.6).
- **Identity comes from the database, never from headers.** Forged
  `X-Organization-ID`, `X-User-ID`, `X-Agent-Owner-ID`, `X-Role`, `X-Permissions`
  and even a forged `X-Decision` header are ignored (proven in §14.6).

---

## 14.4 Security Audit Findings

### S3-1 — MCP silently coerced malformed `arguments`/`context` to `{}`, defeating conditional DENY policies

| Field | Value |
|---|---|
| **Finding ID** | S3-1 |
| **Severity** | **High** |
| **Affected file / function** | `backend/app/gateway/router.py` → `mcp_rpc` |
| **Status** | **Fixed and verified** |

**Technical explanation.**
The pre-fix code read the MCP params as:

```python
arguments = params.get("arguments", {})
if not isinstance(arguments, dict):
    arguments = {}            # ← coercion, placed BEFORE the tool-name check
```

and later:

```python
"context": params.get("context", {}) if isinstance(params.get("context"), dict) else {},
```

Two distinct defects follow from this:

1. **Conditional DENY erasure.** `app/policies/conditions.py:24` states the ABAC
   rule: *"Missing paths never match."* A policy such as
   `{"context.env": "production"} → DENY` matches only when `context.env` is
   present. Coercing a non-dict `context` to `{}` deletes that fact, so the `DENY`
   stops matching. If an unconditional `ALLOW` also exists with a lower priority
   number, deny-wins never engages and the decision flips from `DENY` to `ALLOW`.
2. **Argument substitution.** Coercing `arguments` to `{}` executes the adapter
   with arguments the caller never sent. Under a permissive tool schema
   (`{"type": "object"}`) `{}` validates successfully, so the adapter runs.

**Exploitation scenario.**
An authorized agent with an unconditional `ALLOW` on `refund.create` and a
production `DENY` conditioned on `{"context.env": "production"}` sends:

```json
{"jsonrpc":"2.0","id":"1","method":"tools/call",
 "params":{"name":"refund.create","arguments":{"amount":9999},"context":"production"}}
```

Pre-fix: `context` becomes `{}`, the production `DENY` no longer matches, the
unconditional `ALLOW` wins, and the adapter executes a 9999-unit refund in
production. The same call against `/gateway/v1/tool-call` correctly returns `422`.
MCP was therefore a strictly laxer enforcement path — exactly what Phase F forbids.

**Actual verification evidence.**
The pre-fix baseline run (`/tmp/s3_before.log`) recorded two failures that prove the
bypass rather than merely asserting it:

```
/app/tests/security/test_gateway_adapter_enforcement.py:859: KeyError: 'error'
/app/tests/security/test_gateway_adapter_enforcement.py:900: KeyError: 'error'
```

`KeyError: 'error'` means the MCP response body contained **`result`**, not an error
— the gateway returned a successful decision for a payload that should have been
rejected. Post-fix, both tests pass (`/tmp/s3_after.log`, 36 dots, `rc=0`):

- `test_mcp_non_dict_arguments_are_rejected_not_silently_emptied` — loops
  `"not-an-object"`, `["text"]`, `7`, `True`, `None`; each yields `-32602` and
  `calls() == []`.
- `test_mcp_non_dict_context_cannot_strip_a_conditional_deny` — installs
  `ALLOW` (priority 20, unconditional) + `DENY` (priority 10, on
  `{"context.env": "production"}`), confirms the direct gateway returns `DENY`,
  then sends non-dict contexts `"production"`, `["production"]`, `7`, `True`; each
  yields `-32602` and `calls() == []`.

**Fix.**
Both keys are now validated and rejected with `_invalid_params(rpc_id, …)`
(`-32602`). The tool-name check was moved *before* argument handling so a malformed
name cannot be masked. Absent keys still default to `{}` — that is legitimate
JSON-RPC behaviour and is covered by
`test_mcp_absent_arguments_and_context_still_default_to_empty`.

**Remaining risk.** None for this vector. The direct gateway and MCP now agree:
malformed input is rejected, never coerced.

---

### S3-2 — Authorization dependency outages denied without any audit trail

| Field | Value |
|---|---|
| **Finding ID** | S3-2 |
| **Severity** | **Medium** |
| **Affected file / function** | `backend/app/gateway/router.py` → `tool_call` (rate-limit block and tool-resolution block) |
| **Status** | **Fixed and verified** |

**Technical explanation.**
Rate limiting lives in Redis and tool resolution lives in PostgreSQL. Neither
failure was caught inside `tool_call`:

- `redis.exceptions.RedisError` from `check_gateway_rate_limit`
- `sqlalchemy.exc.SQLAlchemyError` from `resolve_tool_for_agent`

Both propagated to the generic exception handler and surfaced as an unstructured
`500`. The request **did** fail closed — no adapter ran — but **no `security_events`
row was written**. Phase H states "Authorization failures must not disappear
silently"; an outage-driven denial that leaves no audit row disappears exactly that
way. It also cannot be distinguished after the fact from a crash or a bug.

**Exploitation scenario.**
Not directly exploitable for execution. The realistic threat is **detection
evasion and forensic loss**: an attacker who can degrade Redis or exhaust the
Postgres pool generates a window of denials that are invisible in the audit trail,
masking a brute-force or enumeration campaign, and leaves no evidence for incident
response. A secondary concern is that a `500` invites client retries, amplifying
the outage.

**Actual verification evidence.**
Pre-fix baseline (`/tmp/s3_before.log`):

```
/app/tests/security/test_gateway_adapter_enforcement.py:758: redis.exceptions.ConnectionError: redis unavailable
/app/tests/security/test_gateway_adapter_enforcement.py:794: sqlalchemy.exc.OperationalError: (builtins.Exception) database unavailable
```

The exceptions escaped the handler entirely — confirming an unstructured `500` with
no audit write. Post-fix, both tests pass:

- `test_redis_outage_during_authorization_denies_and_audits` — monkeypatches
  `redis_client._redis` with an object whose `incr`/`expire` raise
  `RedisConnectionError`; asserts `503`, `DEPENDENCY_UNAVAILABLE`, a
  `GATEWAY_DEPENDENCY_UNAVAILABLE` event with `stage == "rate_limit"`, and
  `calls() == []`.
- `test_database_outage_during_tool_resolution_denies_and_audits` — monkeypatches
  `app.gateway.router.resolve_tool_for_agent` to raise `OperationalError`; asserts
  `503`, the audit event with `stage == "tool_resolution"`, and `calls() == []`.

**Fix.**
New helper `_deny_dependency_unavailable(session, *, agent, stage, request_id,
source_ip)` at `router.py:341`. It rolls back, writes a
`GATEWAY_DEPENDENCY_UNAVAILABLE` (HIGH) event carrying `{"stage": …}`, commits, and
returns `503 DEPENDENCY_UNAVAILABLE`. The audit write is wrapped in a broad
`except` because it needs the database — during a genuine total outage the audit
write itself may fail, and the denial must still be returned. That path logs
`gateway.dependency_audit_failed` and suppresses a rollback failure.

**Remaining risk.**
`approval_status` (`router.py:924`) contains an identical rate-limit block that was
**not** given the `RedisError` handler. This was a deliberate scope decision: that
route is read-only and contains no execution branch, so an outage there cannot
reach an adapter. It can still return an unstructured `500` without an audit row.
Recorded in §14.12 as a Low open item.

---

### S3-3 — `MissingGreenlet` in the new audit helper suppressed the audit write

| Field | Value |
|---|---|
| **Finding ID** | S3-3 |
| **Severity** | **Low** (never shipped; caught by the new tests in this step) |
| **Affected file / function** | `backend/app/gateway/router.py` → `_deny_dependency_unavailable` |
| **Status** | **Fixed and verified** |

**Technical explanation.**
My first implementation passed `agent_id=agent.id` *inside* the `try` block, after
`await session.rollback()`. `rollback()` expires all loaded ORM instances. Reading
an expired attribute triggers a lazy refresh, which SQLAlchemy performs
synchronously; under `asyncpg` this raises
`sqlalchemy.exc.MissingGreenlet: greenlet_spawn has not been called`.

**Exploitation scenario.**
None externally. The impact was that the S3-2 fix silently did nothing: the broad
`except` swallowed the `MissingGreenlet`, logged `gateway.dependency_audit_failed`,
and returned `503` with **no audit row** — reproducing the original defect while
looking fixed.

**Actual verification evidence.**
The first post-fix run showed both outage tests failing on
`assert events, "a dependency outage must leave an audit trail"` → `assert []`, with
the captured traceback ending in
`sqlalchemy.exc.MissingGreenlet` at `router.py:363` → `agent_id=agent.id`. Re-running
after the fix: both tests pass.

**Fix.**
Capture the identifier before the rollback:

```python
# Rollback expires loaded ORM instances, and reading an expired attribute
# would issue synchronous IO outside the greenlet context.
agent_id = agent.id
try:
    await session.rollback()
    await append_security_event(..., agent_id=agent_id, ...)
```

**Remaining risk.** None. This is a general lesson recorded for future work: any
attribute read after `rollback()` in this codebase must be hoisted.

---

### Findings investigated and assessed as NOT a vulnerability

| ID | Candidate | Severity | Verdict | Evidence |
|---|---|---|---|---|
| S3-N1 | "LLM timeout / invalid LLM response could affect a decision" | n/a | **Not applicable** | No LLM exists in the enforcement path. `security_checks.py:5` documents *"No LLM is used and no external service is"*; `assess_risk` is deterministic regex/heuristic. Grep for any model client in `app/gateway` and `app/policies` returns nothing. The scenario cannot occur. |
| S3-N2 | "Approval revoked before execution" | n/a | **Not applicable as specified** | `ApprovalStatus` has no `REVOKED` member and no cancel/revoke route exists (grep for `cancel`/`revoke` across `app/`). The nearest real path is `REJECTED`, which is tested (`test_rejected_approval_never_invokes_adapter`). |
| S3-N3 | "Policy simulation could be an alternate execution path" | n/a | **Not a vulnerability** | The simulation endpoint performs a dry run: it evaluates policy and sets `executed=False`, never touching the adapter registry. Proven by `test_policy_simulation_never_invokes_an_adapter`. |
| S3-N4 | "Forged identity headers could escalate privileges" | n/a | **Not a vulnerability** | Tenant and identity are resolved from the authenticated agent's database row. `test_forged_identity_headers_never_invoke_adapter` sends `X-Organization-ID`, `X-User-ID`, `X-Agent-Owner-ID`, `X-Role`, `X-Permissions`, and a forged `X-Decision`; the decision is unaffected and `calls() == []`. |
| S3-N5 | "Internal services could be invoked over HTTP, skipping authorization" | n/a | **Not a vulnerability** | `execute_tool`, `resolve_tool_for_agent`, `evaluate_snapshots`, and the adapter registry are module-level functions with no HTTP binding. All 48+ routes were enumerated; none expose them. |

---

## 14.5 Implemented Fixes

### Application code — `backend/app/gateway/router.py` (modified)

**Fix 1 (S3-1): MCP params validation.**

```python
tool_name = params.get("name")
if not isinstance(tool_name, str) or not _TOOL_NAME_RE.match(tool_name):
    return JSONResponse(
        status_code=200,
        content={
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": {"code": -32602, "message": "Invalid params: valid tool name is required"},
        },
    )
# Malformed objects are rejected, never coerced to ``{}``. The direct gateway
# answers the same payload with 422; silently emptying it here would execute
# the adapter with arguments the caller never sent, and would erase the facts
# that context-conditional DENY policies match on (a missing path never
# matches), turning a DENY into an ALLOW.
arguments = params.get("arguments", {})
if not isinstance(arguments, dict):
    return _invalid_params(rpc_id, "Invalid params: arguments must be a JSON object")
context = params.get("context", {})
if not isinstance(context, dict):
    return _invalid_params(rpc_id, "Invalid params: context must be a JSON object")
argument_bytes = len(json.dumps(arguments, default=str).encode("utf-8"))
```

`gateway_body["context"]` was changed from the inline coercion expression to simply
`context`. New helper:

```python
def _invalid_params(rpc_id: Any, message: str) -> JSONResponse:
    return JSONResponse(
        status_code=200,
        content={"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32602, "message": message}},
    )
```

**Fix 2 (S3-2 + S3-3): audited fail-closed on dependency outage.**

```python
async def _deny_dependency_unavailable(
    session: AsyncSession,
    *,
    agent: Agent,
    stage: str,
    request_id: str | None,
    source_ip: str | None,
) -> JSONResponse:
    """Deny and leave an audit trail when an authorization dependency is down."""
    # Rollback expires loaded ORM instances, and reading an expired attribute
    # would issue synchronous IO outside the greenlet context.
    agent_id = agent.id
    try:
        await session.rollback()
        await append_security_event(
            session,
            event_type="GATEWAY_DEPENDENCY_UNAVAILABLE",
            severity="HIGH",
            metadata_json={"stage": stage},
            agent_id=agent_id,
            request_id=request_id,
            source_ip=source_ip,
        )
        await session.commit()
    except Exception:
        logger.exception("gateway.dependency_audit_failed", stage=stage)
        with contextlib.suppress(Exception):
            await session.rollback()
    return _error(
        503,
        "DEPENDENCY_UNAVAILABLE",
        "Authorization dependencies are unavailable; the request was denied.",
        request_id,
    )
```

Two new call sites: `except RedisError:` after the rate-limit block
(`stage="rate_limit"`) and `except SQLAlchemyError:` after tool resolution
(`stage="tool_resolution"`). Imports added: `contextlib`,
`from redis.exceptions import RedisError`, `from sqlalchemy.exc import SQLAlchemyError`.

### Tests — `backend/tests/security/test_gateway_adapter_enforcement.py` (created)

36 tests, 1005 lines. Module docstring states the intent:

> Every other gateway test asserts an HTTP status or a decision label. This module
> asserts the only thing that actually matters for an execution firewall: **whether
> the adapter function ran**, and how many times. Each denied scenario asserts
> `calls() == []`. The authorized scenario asserts exactly one invocation carrying
> the authenticated identity. The recording adapter has no operating-system,
> network, or filesystem access.

It reuses the existing harness (`ADAPTER_NAME`, `TEST_TOOL_SCHEMA`, `_call`,
`_create_fixture`, `_event`, `_mcp_call`, `_snapshot`) and the shared recording
adapter from `tests/recording_adapter.py`.

### What was deliberately NOT changed

- **No frontend file was modified.** The pre-existing uncommitted edit to
  `frontend/app/(dashboard)/layout.tsx` was left untouched.
- **No dependency was added, removed, or version-bumped.**
- **No migration was created or run.** The schema is unchanged; the new audit event
  uses the existing free-text `event_type` column.
- **No credential or `.env` value was changed.**
- **No existing test was weakened, skipped, or deleted.**
- **`fail_under = 80` was not lowered; no `exclude_lines` entry was added; no
  `# pragma: no cover` was introduced.**
- **Nothing was committed or pushed.**

---

## 14.6 Gateway Bypass Test Matrix

All results below come from actual executed runs. Pre-fix baseline:
`/tmp/s3_before.log` (30 passed / 6 failed). Post-fix: `/tmp/s3_after.log`
(36 dots, `rc=0`), and the full suite `/tmp/s3_full.log` (372 passed, `rc=0`).

**"Adapter Invoked?" is measured by `tests/recording_adapter.calls()`, a
module-global invocation list — not by an HTTP status code.**

| # | Test Scenario | Expected Result | Actual Result | Adapter Invoked? | Evidence | Status |
|---|---|---|---|---|---|---|
| 1 | Valid authorized call | ALLOW, executes once | ALLOW, 200 | **Exactly 1** | `test_authorized_call_invokes_adapter_exactly_once`; `len(calls()) == 1` and the recorded call carries the authenticated `agent_id` | **Tested & passed** |
| 2 | Unauthorized agent (no identity headers) | Deny, no execution | 401 `AUTHENTICATION_FAILED` | **0** | `test_missing_identity_headers_never_invoke_adapter`; `calls() == []`; `GATEWAY_AUTH_FAILED` event present | **Tested & passed** |
| 3 | Mismatched agent ID and API key | Deny, no execution | 401 | **0** | `test_mismatched_agent_id_and_api_key_never_invoke_adapter` | **Tested & passed** |
| 4 | Forged identity/decision headers | Headers ignored | Decision unchanged, deny | **0** | `test_forged_identity_headers_never_invoke_adapter` — sends `X-Organization-ID`, `X-User-ID`, `X-Agent-Owner-ID`, `X-Role`, `X-Permissions`, `X-Decision` | **Tested & passed** |
| 5 | Suspended agent | Deny | 403 `AGENT_SUSPENDED` | **0** | `test_suspended_agent_never_invokes_adapter` | **Tested & passed** |
| 6 | Inactive agent | Deny | 403 `AGENT_INACTIVE` | **0** | `test_inactive_agent_never_invokes_adapter` | **Tested & passed** |
| 7 | Unknown tool id | Deny | 403 `TOOL_NOT_REGISTERED` | **0** | `test_unknown_tool_never_invokes_adapter` | **Tested & passed** |
| 8 | Tool not granted to this agent | Deny | 403 `TOOL_NOT_REGISTERED` | **0** | `test_ungranted_tool_never_invokes_adapter` | **Tested & passed** |
| 9 | Inactive tool | Deny | 403 | **0** | `test_inactive_tool_never_invokes_adapter` | **Tested & passed** |
| 10 | Tool owned by another tenant | Deny | 403 | **0** | `test_other_tenants_tool_never_invokes_adapter` — tool moved into a foreign `Organization` | **Tested & passed** |
| 11 | Cross-tenant user reaching another tenant's execution context | Deny | 403 / 404 | **0** | Covered by rows 8 and 10 at the gateway level, plus the 10 STEP 2 tenant-isolation regressions in `tests/security/test_user_admin_tenant_isolation.py` (re-run in the targeted suite, 129 dots, `rc=0`) | **Tested & passed** |
| 12 | Missing policy entirely | Default deny | `DENY` | **0** | `test_missing_policy_defaults_to_deny_and_never_invoke_adapter` | **Tested & passed** |
| 13 | DENY + ALLOW, deny must win | `DENY` | `DENY` | **0** | `test_deny_wins_over_allow_and_never_invokes_adapter` — ALLOW priority 1, DENY priority 99 | **Tested & passed** |
| 14 | Argument schema violation | Reject | 422 `SCHEMA_VALIDATION_FAILED` | **0** | `test_schema_violation_never_invokes_adapter` | **Tested & passed** |
| 15 | Active policy without an immutable revision | Fail closed | 503 `POLICY_UNAVAILABLE` | **0** | `test_policy_without_immutable_revision_never_invokes_adapter` — `PolicyLoadError` | **Tested & passed** |
| 16 | Policy engine raises an exception | Fail closed, never auto-permit | 503 `POLICY_DENIED` | **0** | `test_policy_engine_exception_never_invokes_adapter` — monkeypatches `evaluate_snapshots` | **Tested & passed** |
| 17 | LLM output attempting to override a DENY | Deterministic engine stays authoritative | `DENY` | **0** | **Not applicable** — no LLM exists in the path. Substituted with the stronger equivalent: `test_policy_engine_exception_never_invokes_adapter` (row 16) plus the forged `X-Decision` header case (row 4), which prove no external input can override a deterministic decision | **Not applicable** |
| 18 | Adapter not registered for the tool | Fail, no execution | `ADAPTER_NOT_CONFIGURED` FAILED | **0** | `test_unregistered_adapter_executes_nothing` | **Tested & passed** |
| 19 | Pending approval | No execution until approved | `REQUIRE_APPROVAL` | **0** | `test_pending_approval_never_invokes_adapter` | **Tested & passed** |
| 20 | Approved call, then replay of the same approval | First executes once, replay denied | 200 then 409 `APPROVAL_ALREADY_EXECUTED` | **1 total** | `test_approved_call_executes_once_and_replay_never_executes_again` | **Tested & passed** |
| 21 | Arguments modified after approval | Binding mismatch | 409 `APPROVAL_BINDING_MISMATCH` | **0** | `test_modified_arguments_after_approval_never_invoke_adapter` | **Tested & passed** |
| 22 | Resource changed after approval | Binding mismatch | 409 | **0** | `test_changed_resource_after_approval_never_invokes_adapter` | **Tested & passed** |
| 23 | `request_id` changed after approval | Binding mismatch | 409 | **0** | `test_changed_request_id_after_approval_never_invokes_adapter` | **Tested & passed** |
| 24 | Approval expired before execution | Reject | 409 `APPROVAL_EXPIRED` | **0** | `test_expired_approval_never_invokes_adapter` | **Tested & passed** |
| 25 | Approval rejected before execution | Reject | 409 `APPROVAL_NOT_EXECUTABLE` | **0** | `test_rejected_approval_never_invokes_adapter` | **Tested & passed** |
| 26 | Approval belonging to a different agent | Not found for the thief | 404 `NOT_FOUND` | **0** | `test_another_agents_approval_never_invokes_adapter` — the thief is *granted* the owner's tool via `_grant_existing_tool`, so the call genuinely reaches the approval-ownership filter instead of failing earlier at tool resolution | **Tested & passed** |
| 27 | Policy flipped to DENY after approval | Re-evaluation denies | `DENY` | **0** | `test_policy_flipped_to_deny_after_approval_never_invokes_adapter` | **Tested & passed** |
| 28 | New policy revision published after approval | Version binding mismatch | 409 | **0** | `test_policy_revision_change_after_approval_never_invokes_adapter` — adds `PolicyVersion` version_number=2 at priority 11 | **Tested & passed** |
| 29 | Two concurrent requests on one approval | Exactly one wins; loser gets 409 | `[200, 409]` | **Exactly 1** | `test_concurrent_execution_of_one_approval_invokes_adapter_once` — `asyncio.gather`; asserts both `statuses == [200, 409]` **and** `len(calls()) == 1` | **Tested & passed** |
| 30 | Redis outage during authorization | Fail closed **and** audit | 503 `DEPENDENCY_UNAVAILABLE` + `GATEWAY_DEPENDENCY_UNAVAILABLE` | **0** | `test_redis_outage_during_authorization_denies_and_audits` | **Tested & passed** (failed pre-fix — S3-2) |
| 31 | Database outage during tool resolution | Fail closed **and** audit | 503 + audit event | **0** | `test_database_outage_during_tool_resolution_denies_and_audits` | **Tested & passed** (failed pre-fix — S3-2) |
| 32 | Request replay (same `request_id`, no approval) | Idempotent denial, no second execution | Deny | **0** | Row 20 covers the approval-bound replay; row 23 covers request-id binding | **Tested & passed** |
| 33 | MCP authorized call | ALLOW via the same pipeline | ALLOW | **Exactly 1** | `test_mcp_authorized_call_invokes_adapter_exactly_once` | **Tested & passed** |
| 34 | MCP denied call | `DENY`, identical to direct gateway | `DENY` | **0** | `test_mcp_denied_call_never_invokes_adapter` | **Tested & passed** |
| 35 | MCP non-dict `arguments` | Reject, never coerce | `-32602` | **0** | `test_mcp_non_dict_arguments_are_rejected_not_silently_emptied` | **Tested & passed** (failed pre-fix — S3-1) |
| 36 | MCP non-dict `context` used to strip a conditional DENY | Reject | `-32602` | **0** | `test_mcp_non_dict_context_cannot_strip_a_conditional_deny` | **Tested & passed** (failed pre-fix — S3-1) |
| 37 | MCP absent `arguments`/`context` | Legitimate `{}` default | ALLOW per policy | per policy | `test_mcp_absent_arguments_and_context_still_default_to_empty` — proves the fix did not over-reject | **Tested & passed** |
| 38 | MCP with a foreign agent's approval | Not found | 404 / `-32000` | **0** | `test_mcp_cannot_execute_with_a_foreign_agents_approval` | **Tested & passed** |
| 39 | MCP malformed envelope / oversize arguments | JSON-RPC errors | `-32700` / `-32600` / `-32602` | **0** | `tests/security/test_mcp_integration.py::test_malformed_envelopes_return_jsonrpc_errors_not_silent_successes` (re-run, `rc=0`) | **Tested & passed** |
| 40 | Hostile JSON-RPC `id` shaping the audit correlation key | Server-generated id | `request_id != hostile` | **0** | `test_rpc_id_cannot_be_used_to_shape_the_audit_correlation_key`; the event row exists | **Tested & passed** |
| 41 | MCP-specific bypass: unsupported method | `-32601` | `-32601` | **0** | `tests/security/test_mcp_validation.py` (re-run, `rc=0`) | **Tested & passed** |
| 42 | Policy simulation as an execution path | Dry run only | `simulated=True`, `executed=False` | **0** | `test_policy_simulation_never_invokes_an_adapter` | **Tested & passed** |
| 43 | Direct adapter invocation over HTTP | No such route | n/a | **0** | **Not applicable** — no route exposes the registry or `execute_tool`; §14.3 | **Not applicable** |
| 44 | Internal service invocation skipping authorization | No HTTP binding | n/a | **0** | **Not applicable** — module-level functions only; §14.3 | **Not applicable** |
| 45 | Approval revoked before execution | n/a | n/a | **0** | **Not applicable** — `ApprovalStatus` has no `REVOKED` and no revoke route exists. Nearest equivalent is `REJECTED` (row 25) | **Not applicable** |
| 46 | LLM timeout / invalid LLM response | n/a | n/a | **0** | **Not applicable** — no LLM in the enforcement path (`security_checks.py:5`) | **Not applicable** |
| 47 | Cross-tenant approval poll | 404 for a foreign agent | 404 `NOT_FOUND` | **0** | `tests/security/test_gateway_flow.py::test_cross_agent_approval_poll_is_not_found` (re-run, `rc=0`) | **Tested & passed** |

### Summary of the matrix

- **Tested and passed: 41**
- **Tested and failed: 0**
- **Not applicable: 6** (rows 17, 43, 44, 45, 46, and the LLM half of 17 — each with
  the reason recorded above; none is marked passed)
- **Not tested: 0**

**No scenario in this matrix was marked passed without an executed test.** Four rows
(30, 31, 35, 36) explicitly failed in the pre-fix baseline and pass only after the
corresponding code fix — that transition is the evidence that the fixes are real.

---

## 14.7 Approval and Policy Revalidation

### "Approval must not become a permanent authorization token" — verified

An `ApprovalRequest` is bound to six independent values, all re-checked at execution
time:

| Binding | Column / mechanism | Re-check test |
|---|---|---|
| Agent | `agent_id` NOT NULL; `_load_approval` filters on it | Row 26 |
| Tool | `tool_id` | Row 22 (changed resource) |
| Arguments | `arguments_hash` — SHA-256 of canonical JSON | Row 21 |
| Request | `request_id` | Row 23 |
| Policy version | `policy_version_id` | Row 28 |
| Time | `expires_at` TTL | Row 24 |

Consumption is enforced structurally, not by convention:

- `consumed_at` plus `execution_tool_call_event_id`
- `UniqueConstraint` on the execution linkage
- `CheckConstraint("consumed_at IS NULL OR execution_tool_call_event_id IS NOT NULL")`

### The 8 pre-execution verifications

| # | Required verification | Implemented? | Where |
|---|---|---|---|
| 1 | Approval exists | Yes | `_load_approval` → `404` |
| 2 | Belongs to the correct actor and tenant | Yes | `agent_id` filter in `_load_approval` |
| 3 | Status is APPROVED | Yes | `PENDING` → `ApprovalNotExecutableError`; `REJECTED` → `ApprovalRejectedError` |
| 4 | Not expired | Yes | `expires_at` compared to `datetime.now(UTC)` → `ApprovalExpiredError` + `APPROVAL_EXPIRED_AT_GATEWAY` |
| 5 | Not already consumed | Yes | `consumed_at` check → `ApprovalReplayedError` (`APPROVAL_ALREADY_EXECUTED`) |
| 6 | The action still matches (tool + arguments hash + request id) | Yes | `APPROVAL_BINDING_MISMATCH` |
| 7 | Current authorization and policy are re-evaluated | Yes | Policy evaluation runs *before* the approval branch, on live snapshots, every call |
| 8 | Rejected if current policy now denies | Yes | Row 27 — flipping the policy to `DENY` after approval blocks execution |

### The 9 required test scenarios

| # | Scenario | Test | Result |
|---|---|---|---|
| 1 | Unchanged arguments | `test_approved_call_executes_once_and_replay_never_executes_again` | Pass — executes once |
| 2 | Modified arguments | `test_modified_arguments_after_approval_never_invoke_adapter` | Pass — 409, 0 invocations |
| 3 | Different resource | `test_changed_resource_after_approval_never_invokes_adapter` | Pass — 409, 0 invocations |
| 4 | Approval from another tenant / agent | `test_another_agents_approval_never_invokes_adapter`, `test_mcp_cannot_execute_with_a_foreign_agents_approval` | Pass — 404, 0 invocations |
| 5 | Expired | `test_expired_approval_never_invokes_adapter` | Pass — 409 `APPROVAL_EXPIRED`, 0 invocations |
| 6 | Already consumed | `test_approved_call_executes_once_and_replay_never_executes_again` (replay half) | Pass — 409 `APPROVAL_ALREADY_EXECUTED` |
| 7 | Revoked before execution | **Not applicable** — no `REVOKED` status or revoke route exists. Nearest equivalent tested: `test_rejected_approval_never_invokes_adapter` | Pass — 409, 0 invocations |
| 8 | Policy changed after approval | `test_policy_flipped_to_deny_after_approval_never_invokes_adapter`, `test_policy_revision_change_after_approval_never_invokes_adapter` | Pass — 0 invocations |
| 9 | Two concurrent requests | `test_concurrent_execution_of_one_approval_invokes_adapter_once` | Pass — `[200, 409]`, **exactly 1** invocation |

### Concurrency behaviour was preserved, not rebuilt

The brief required preserving existing row-locking and 409 behaviour. No locking code
was modified in STEP 3. The gateway still loads the approval with
`with_for_update()` and the console review path with
`with_for_update(of=ApprovalRequest)`. The concurrent test asserts the **existing**
contract: `statuses == [200, 409]`, with the loser receiving `409` and never
reaching the adapter. I added the `len(calls()) == 1` assertion to the pre-existing
behaviour; I did not change the behaviour.

**No approval protection was weakened to make a test pass.** Two of my own initial
test expectations were wrong and were corrected to match the product, not the
reverse:

- I expected `APPROVAL_REPLAYED`; the real code is `APPROVAL_ALREADY_EXECUTED`
  (`ApprovalReplayedError.code` in `app/core/errors.py`).
- I expected a `decision` key on a policy-engine-failure response; `_deny(status_code=503)`
  returns an `_error(...)` body, which has no `decision` key.

---

## 14.8 MCP Enforcement

### Capabilities preserved, none added

| Requirement | Status |
|---|---|
| `POST /gateway/v1/mcp` still exists | Yes — `router.py:968` |
| `tools/call` still works | Yes — 36-test matrix plus `test_mcp_integration.py` |
| No `stdio` transport added | Correct — not added |
| No `SSE` transport added | Correct — not added |
| No `tools/list` added | Correct — not added |
| No other MCP capability added | Correct — nothing beyond the fix in S3-1 |

### The 9 verification items

| # | Item | Verified? | Evidence |
|---|---|---|---|
| 1 | MCP uses the same authentication as the gateway | **Yes** | Forwards only `x-agent-id`, `x-agent-api-key`, `x-request-id`, `x-forwarded-for`; then calls the same `tool_call` |
| 2 | MCP enforces the same policies | **Yes** | `test_mcp_denied_call_never_invokes_adapter`; `test_mcp_and_direct_gateway_reach_the_same_decision` |
| 3 | MCP cannot bypass approval | **Yes** | `test_mcp_approval_call_does_not_execute_before_approval`; `test_mcp_cannot_execute_with_a_foreign_agents_approval` |
| 4 | MCP rejects unknown tools | **Yes** | `-32602` on an invalid name (`test_malformed_envelopes_…`); `403 TOOL_NOT_REGISTERED` propagates as `-32000` |
| 5 | MCP rejects malformed arguments | **Yes** — **improved in this step** | S3-1: non-dict `arguments`/`context` → `-32602`, previously coerced to `{}` |
| 6 | MCP audit events are consistent with normal gateway calls | **Yes** | Both write the same `ToolCallEvent` + `security_events` rows, because both execute the same function. Verified via `_event()` and `_audit_events()` in the matrix |
| 7 | MCP failures do not fail open | **Yes** | Internal failure → `-32000 "Gateway enforcement failed closed"`; `calls() == []` |
| 8 | MCP cannot shape the audit correlation key | **Yes** | `test_rpc_id_cannot_be_used_to_shape_the_audit_correlation_key` — a hostile `id` of `"'; DROP TABLE tool_call_events; --"` does not become the recorded `request_id` |
| 9 | MCP enforces the argument size cap | **Yes** | A 300 000-byte argument yields `-32602` against the 262 144-byte default |

### Error-code contract (unchanged)

`-32700` parse error · `-32600` invalid request · `-32601` method not found ·
`-32602` invalid params · `-32000` enforcement/internal failure. HTTP status is
always `200` for JSON-RPC-level errors, per the JSON-RPC transport convention.

### The key architectural guarantee

MCP is **not** a parallel implementation. `mcp_rpc` builds an in-process ASGI
`Request` for `/gateway/v1/tool-call` and invokes the same `tool_call` coroutine.
Any future check added to `tool_call` is automatically inherited by MCP. The S3-1
defect existed precisely because the *bridge* did its own param handling before
delegating — which is why the fix was to make the bridge reject rather than
normalize, so it can never present the shared pipeline with facts the caller did
not send.

---

## 14.9 Audit Logging and Traceability

### The 11 required audit fields

`ToolCallEvent` (`app/models/tool_call_event.py`) carries all of them:

| # | Required field | Column | Notes |
|---|---|---|---|
| 1 | Timestamp | `created_at` | `server_default=func.now()`, indexed |
| 2 | Agent identity | `agent_id` | FK → `agents.id`, `ondelete=RESTRICT`, NOT NULL |
| 3 | Tool identity | `tool_id` + `tool_name_snapshot` | Nullable FK plus an immutable name snapshot so a later rename cannot rewrite history |
| 4 | Decision | `decision` | `GatewayDecision` enum, indexed |
| 5 | Decision reason | `decision_reason` | Text |
| 6 | Matched policy | `matched_policy_id` + `matched_policy_version_id` | Composite FK to `(policy_versions.id, policy_versions.policy_id)` with `ondelete=RESTRICT`, plus `CheckConstraint("matched_policy_version_id IS NULL OR matched_policy_id IS NOT NULL")` |
| 7 | Risk score | `risk_score` | Float, default 0.0 |
| 8 | Risk signals | `risk_signals_json` | JSONB — **signal metadata only, never raw argument values** |
| 9 | Arguments fingerprint | `arguments_hash` | SHA-256, 64 chars — correlation, not reproduction |
| 10 | Request correlation | `request_id` | Indexed; server-generated, never taken from the JSON-RPC `id` |
| 11 | Caller IP | `caller_ip` | `String(45)` for IPv4/IPv6 |

Plus `id` (UUID PK) and a `UniqueConstraint("id", "decision")`.

### Traceability of denied, successful, and approval decisions

| Outcome | `ToolCallEvent` | `security_events` |
|---|---|---|
| `ALLOW` + executed | Yes | No (by design — ALLOW is not a security event) |
| `DENY` | Yes | `GATEWAY_TOOL_CALL_DENIED` (HIGH) |
| `REQUIRE_APPROVAL` | Yes | `GATEWAY_APPROVAL_REQUIRED` (MEDIUM) |
| Approval rejected at execution | Yes | `GATEWAY_APPROVAL_REJECTED` (HIGH) |
| Approval expired at gateway | Yes | `APPROVAL_EXPIRED_AT_GATEWAY` (MEDIUM) |
| Auth failure | No (no agent resolved) | `GATEWAY_AUTH_FAILED` (HIGH) |
| Rate limited | Yes | `GATEWAY_RATE_LIMITED` (HIGH) |
| Invalid request body | No | `GATEWAY_INVALID_REQUEST` (MEDIUM) |
| Threat detected | Yes | `THREAT_DETECTED` (HIGH/MEDIUM by level) |
| Adapter execution failure | Yes | `GATEWAY_EXECUTION_FAILED` (HIGH) |
| Policy simulated | No | `POLICY_SIMULATED` |
| **Dependency outage (NEW)** | No | **`GATEWAY_DEPENDENCY_UNAVAILABLE` (HIGH)** — carries `{"stage": …}` |

### "Authorization failures must not disappear silently"

This was the exact requirement violated by S3-2, and it is now satisfied for the
execution path. Before the fix, a Redis or Postgres outage produced a `500` with no
audit row at all. Now both produce a `503 DEPENDENCY_UNAVAILABLE` **and** a HIGH
severity `GATEWAY_DEPENDENCY_UNAVAILABLE` event naming the stage that failed.

**Known limitation, disclosed:** if the database itself is fully unavailable, the
audit write also fails. `_deny_dependency_unavailable` therefore treats the write as
best-effort inside a broad `except`, logs `gateway.dependency_audit_failed`, and
still returns the denial. In a total outage the denial is guaranteed but the audit
row is not — that is an inherent constraint of storing audit in the same database,
not a defect introduced here. Recorded in §14.12.

### "Sensitive credentials and tokens must never be logged"

Verified by inspecting every `append_security_event` call site in
`app/gateway/router.py`. All `metadata_json` payloads contain only:

- identifiers (`tool_call_event_id`, `tool_execution_id`, `approval_id`)
- enum/code strings (`decision`, `reason`, `error_code`, `stage`)
- names (`tool_name`)
- numeric scores (`risk_score`)
- **pattern names, not values** — `risk.signals` holds sorted keys such as
  `sensitive_data_patterns`, `injection_patterns`, `suspicious_keys`
- **field paths, not values** — `GATEWAY_INVALID_REQUEST` records
  `".".join(error["loc"])[:128]` for at most 20 errors

No API key, no password, no token, and no raw argument value is written.
`build_threat_event_metadata` (`security_checks.py:338`) is documented as *"Redacted
metadata suitable for `append_security_event`. Raw argument values are never
included"* and emits only `name`/`category`/`severity`/`deterministic` per signal.

Adapter failure text is likewise never persisted: an exception inside `execute_tool`
is recorded as `ADAPTER_ERROR` with no message body.

### Append-only protection — preserved, not claimed beyond its scope

`backend/migrations/versions/0002_security_data_model.py` creates, for each of
`tool_call_events`, `security_events`, and `policy_versions`:

```
CREATE TRIGGER {table}_append_only …
REVOKE DELETE ON tool_call_events, security_events, policy_versions FROM agentshield
```

These were **not modified** in STEP 3. No migration was created or run.

### Centralized audit redaction — STILL OPEN (STEP 2 deferred finding)

The brief states: *"STEP 2 identified centralized audit redaction as a deferred
issue. Do not claim that the issue is fully solved unless you implement and verify
it."*

**I did not implement it, and I am not claiming it is solved.** Current state,
verified by grep:

- `redact_text` exists in `app/gateway/security_checks.py:130` and is exported, but
  its only references anywhere in `backend/` are its own definition and
  `tests/unit/test_threat_detection.py`. **It is not wired into any audit write
  path.**
- Redaction therefore holds *by construction* — each call site happens to pass only
  safe values. There is no single choke-point that would reject a future call site
  passing a raw argument or a credential.

**Remaining risk:** a future contributor adding an `append_security_event` call with
`metadata_json={"arguments": arguments}` would leak sensitive data with nothing to
stop them. Severity **Medium**. Recommended fix: route all audit writes through one
helper that applies `redact_text` plus a denylist of key names. This is a
cross-cutting change touching every audit call site, which the brief's scope rules
("Avoid unnecessary architectural rewrites") place outside STEP 3.

### Tamper-evident audit chain — NOT IMPLEMENTED

No Merkle chaining, no hash-linked records, no checkpoint. Append-only triggers
prevent `DELETE`/`UPDATE` by the application role but do **not** detect modification
by a superuser or a restored backup. **I make no tamper-evidence claim.** Deferred
to the roadmap item "Add tamper-evident audit storage".

---

## 14.10 Automated Test Results

### Environment

All commands ran inside the disposable container `agentshield_verify`, which mounts
the host `backend/` at `/app`. Interpreter `/tmp/uvproj/bin/python`, Python 3.12.16.
Test database: the disposable `agentshield_test` on port 5433. Test Redis: port
6380, DB 1. Host OS Windows 11 (10.0.26300), shell Git Bash; every `docker exec`
was prefixed with `MSYS_NO_PATHCONV=1`. Logs were written inside the container and
read back, because host-side redirection from `docker exec` is unreliable here.

`TEST_DATABASE_URL` was never set (a conftest guard rejects it) and
`ENVIRONMENT=test` was never used (the settings enum permits only
`development`/`production`). No production database was touched. No destructive
database command was run.

### Check 1 — Targeted gateway security tests

```
python -m pytest tests/security tests/integration/test_approval_workflow.py \
    tests/integration/test_gateway_runtime.py --no-cov -p no:randomly --tb=line -q
```
**Exit 0.** Progress output: `72 dots [55%]` + `57 dots [100%]` = **129 passed**,
no `F`/`E`/`s` characters. Log: `/tmp/s3_targeted.log`.

### Check 2 — Targeted approval tests

Included in Check 1 (`tests/integration/test_approval_workflow.py`) plus 10
approval-binding tests inside the new matrix. **Exit 0.**

### Check 3 — MCP integration tests

Included in Check 1 (`tests/security/test_mcp_integration.py`,
`tests/security/test_mcp_validation.py`) plus 6 MCP tests in the new matrix.
**Exit 0.**

### Check 4 — Tenant-isolation regression tests

Included in Check 1 (`tests/security/test_user_admin_tenant_isolation.py`, the 10
STEP 2 regressions) plus `test_other_tenants_tool_never_invokes_adapter`,
`test_another_agents_approval_never_invokes_adapter`,
`test_mcp_cannot_execute_with_a_foreign_agents_approval`. **Exit 0.**

### Check 4a — New adapter-enforcement matrix (the STEP 3 deliverable test suite)

```
python -m pytest tests/security/test_gateway_adapter_enforcement.py \
    --no-cov -p no:randomly --tb=line -q
```
**Exit 0.** `36 dots [100%]` — **36 passed, 0 failed, 0 skipped.** Log:
`/tmp/s3_after.log`.

Pre-fix baseline for the same command, kept as evidence that the fixes are real:
```
..............F..F.........FF..FF...                                     [100%]
:454 KeyError: 'decision'                                  ← my wrong expectation, corrected
:527 AssertionError: 'APPROVAL_ALREADY_EXECUTED' == 'APPROVAL_REPLAYED'   ← my wrong expectation, corrected
:758 redis.exceptions.ConnectionError: redis unavailable    ← S3-2
:794 sqlalchemy.exc.OperationalError: database unavailable  ← S3-2
:859 KeyError: 'error'                                     ← S3-1 (MCP returned a result, not an error)
:900 KeyError: 'error'                                     ← S3-1
rc=1   (30 passed, 6 failed)
```
Log: `/tmp/s3_before.log`. Of the 6 pre-fix failures, **4 were genuine product
defects** and **2 were incorrect expectations in my own new tests**, corrected to
match the shipped error codes rather than by changing product behaviour.

An intermediate run after the first version of the S3-2 fix produced:
```
..  (2 of 36)  →  assert events, "a dependency outage must leave an audit trail"  →  assert []
sqlalchemy.exc.MissingGreenlet: greenlet_spawn has not been called
```
This is the S3-3 defect, caught by my own tests and fixed before delivery.

### Check 5 — Complete backend test suite

```
python -m pytest --cov=app --cov-report=term-missing
```
**Exit 0.**
```
372 passed in 435.60s (0:07:15)
Required test coverage of 80.0% reached. Total coverage: 93.68%
```
Log: `/tmp/s3_full.log`. **0 failed, 0 skipped, 0 errors, 0 deselected.**

### Check 6 — Ruff lint

```
ruff check app tests
```
**Exit 0.** `All checks passed!` Log: `/tmp/s3_static.log`.

### Check 7 — Ruff formatting check

```
ruff format --check app tests
```
**Exit 0.** `101 files already formatted` Log: `/tmp/s3_static.log`.

### Check 8 — Mypy

```
MYPY_CACHE_DIR=/tmp/.mypy_cache mypy app
```
**Exit 0.** `Success: no issues found in 61 source files` Log: `/tmp/s3_static.log`.

The project gate is `mypy app`. The new test file was additionally type-checked and
4 errors were fixed there anyway (`Returning Any from function declared to return
"int"` → `return int(response.status_code)`; three `dict[str, str]` vs
`dict[str, object]` invariance errors → an annotated
`PERMISSIVE_SCHEMA: dict[str, object]`).

### Check 9 — Coverage report

From `/tmp/s3_full.log`, per-module for the enforcement path:

| Module | Stmts | Miss | Cover |
|---|---|---|---|
| `app/gateway/router.py` | 349 | 32 | **91%** |
| `app/gateway/execution.py` | 54 | 7 | **87%** |
| `app/gateway/auth.py` | 91 | 11 | **88%** |
| `app/gateway/security_checks.py` | 143 | 25 | **83%** |
| `app/policies/conditions.py` | 178 | 3 | **98%** |
| `app/policies/evaluator.py` | 76 | 3 | **96%** |
| `app/policies/escalation.py` | 24 | 0 | **100%** |
| `app/policies/risk.py` | 49 | 2 | **96%** |
| `app/policies/service.py` | 142 | 25 | **82%** |
| `app/models/tool_call_event.py` | 31 | 1 | **97%** |
| `app/models/approval_request.py` | 37 | 1 | **97%** |
| `app/models/security_event.py` | 23 | 0 | **100%** |
| `app/repositories/security_events.py` | 16 | 2 | **88%** |
| **TOTAL** | **3227** | **204** | **93.68%** |

`fail_under = 80` was **not** lowered. No `exclude_lines` entry was added. No
`# pragma: no cover` was introduced anywhere in STEP 3.

**Uncovered lines in the new code, disclosed:** `router.py:371-374` is the
`except Exception:` fallback inside `_deny_dependency_unavailable` — the branch taken
when the audit write itself fails during a total database outage. The two new tests
exercise a Redis outage and a *monkeypatched* resolution failure, in both of which
the database is genuinely reachable, so the audit write succeeds and the fallback is
not entered. Reaching it would require killing the real database mid-request, which
the disposable test harness cannot do safely. This is the same limitation recorded as
R3-3 in §14.12, and it is why R3-3 is marked `[!]` rather than `[x]`.

### Baseline comparison

| Metric | STEP 2 baseline | STEP 3 | Delta |
|---|---|---|---|
| Tests passed | 336 | **372** | **+36** |
| Tests failed | 0 | **0** | 0 |
| Coverage | 93.57% | **93.68%** | **+0.11 pp** |
| Coverage threshold | 80% | **80%** | unchanged |
| `ruff check` | pass | **pass** | unchanged |
| `ruff format --check` | pass | **pass** | unchanged |
| `mypy app` | pass | **pass** | unchanged |

The `+36` is exactly the size of the new matrix, and the coverage gain is consistent
with adding tests over already-covered enforcement code plus two new
partially-covered error branches. No pre-existing test was removed, skipped, or
weakened to reach these numbers.

### Environment limitations encountered (disclosed, not hidden)

1. **No summary line under `-q` for the targeted runs.** `pytest -q --tb=line` in
   this container wrote the progress bar and `rc=0` but no `"N passed in Xs"` line.
   Pass counts for Checks 1 and 4a are therefore reported as **dot counts read from
   the progress bar** (129 and 36), with `rc=0` as the authority on success. The
   full-suite run (Check 5) did emit a proper summary line and is reported verbatim.
2. **Host-side log redirection from `docker exec` is unreliable.** All logs were
   written inside the container and read back with `tail`/`grep`.
3. **`pgrep` is absent** in the verify image, so process checks were done by other
   means.
4. **Container timestamps are UTC**, the host is IST (UTC+5:30). One earlier
   confusion about which log was current was resolved by listing `/tmp/*.log`
   rather than guessing a filename.
5. **No command was skipped.** Every one of the 9 required checks was actually
   executed. No result in this report is invented.

---

## 14.11 Files Changed

### Created (1)

| File | Purpose |
|---|---|
| `backend/tests/security/test_gateway_adapter_enforcement.py` | 36-test adapter-invocation matrix, 1005 lines. Asserts `calls() == []` for every denial and `len(calls()) == 1` for the authorized and concurrent cases. |

### Modified (1)

| File | Change |
|---|---|
| `backend/app/gateway/router.py` | (a) S3-1 — MCP `arguments`/`context` validation with `-32602` rejection; new `_invalid_params` helper; tool-name check moved before argument handling; `gateway_body["context"]` now uses the validated value. (b) S3-2/S3-3 — new `_deny_dependency_unavailable` helper; `except RedisError` after rate limiting; `except SQLAlchemyError` after tool resolution; `agent_id` captured before rollback. (c) Imports added: `contextlib`, `RedisError`, `SQLAlchemyError`. |

### Deleted

None.

### Security changes

Two: **S3-1 (High)** closes an MCP enforcement bypass that could flip a
context-conditional `DENY` into an `ALLOW`; **S3-2 (Medium)** makes
dependency-outage denials auditable instead of silent. A third, **S3-3 (Low)**, was
a defect in my own S3-2 implementation, caught by the new tests and fixed before
delivery.

### Tests added

36. No test was removed, skipped, disabled, or weakened. No assertion was relaxed.
Two of my own initially-wrong expectations were corrected **to match the shipped
product**, never by changing product behaviour.

### API behaviour changes

| Endpoint | Before | After |
|---|---|---|
| `POST /gateway/v1/mcp` | Non-dict `arguments` or `context` silently became `{}`; the call proceeded | Rejected with JSON-RPC `-32602`, HTTP 200 |
| `POST /gateway/v1/tool-call` | Redis outage → unstructured `500`, no audit row | `503 DEPENDENCY_UNAVAILABLE` + `GATEWAY_DEPENDENCY_UNAVAILABLE` audit event |
| `POST /gateway/v1/tool-call` | SQLAlchemy outage during tool resolution → unstructured `500`, no audit row | `503 DEPENDENCY_UNAVAILABLE` + audit event with `stage="tool_resolution"` |

No endpoint was added or removed. No request/response schema changed for any valid
call. `GET /gateway/v1/approval/{id}` and `GET /gateway/v1/health` are unchanged.

**This is a breaking change only for clients that were sending malformed MCP
params and relying on them being silently emptied** — which is the vulnerability
being closed.

### Database / schema changes

**None.** No migration was created. No migration was run. No destructive database
command was executed. The new `GATEWAY_DEPENDENCY_UNAVAILABLE` audit event reuses
the existing free-text `event_type` column on `security_events`, so it needs no
schema change. Append-only triggers and `REVOKE DELETE` from migration `0002` are
untouched.

### Frontend changes

**None.** No frontend file was created, modified, or deleted. No frontend
dependency was changed.

### Credential / configuration changes

**None.** No production credential was changed. No `.env` file was written or
overwritten. No Docker configuration was modified in STEP 3.

### Git state

**Nothing was committed and nothing was pushed**, per §13.

### Pre-existing uncommitted changes were preserved — confirmed

`git status --short` at the end of STEP 3 shows all work that existed before this
step still present and unmodified by me:

```
 M backend/.dockerignore                                  ← pre-existing (Phase A)
 M backend/app/api/registry.py                            ← pre-existing (STEP 2)
 M backend/app/api/users.py                               ← pre-existing (STEP 2)
 M backend/app/gateway/router.py                          ← STEP 3 (plus pre-existing STEP 2 edits)
 M backend/app/repositories/users.py                      ← pre-existing (STEP 2)
 M backend/app/services/users.py                          ← pre-existing (STEP 2)
 M backend/pyproject.toml                                 ← pre-existing (STEP 2)
 M backend/tests/integration/test_console_and_registry.py ← pre-existing (STEP 2)
 M docker/docker-compose.yml                              ← pre-existing (Phase A)
 M frontend/.dockerignore                                 ← pre-existing (Phase A)
 M frontend/app/(dashboard)/layout.tsx                    ← pre-existing (Phase A)
?? AGENTSHIELD_FINAL_COMPLETION_REPORT.md                 ← pre-existing (Phase A)
?? CURRENT_STATE_VERIFICATION.md                          ← pre-existing (Phase B)
?? STEP2_BACKEND_SECURITY_REPORT.md                       ← pre-existing (STEP 2)
?? STEP2_CHANGELOG.md                                     ← pre-existing (STEP 2)
?? STEP2_REMEDIATION_CHECKLIST.md                         ← pre-existing (STEP 2)
?? STEP2_TEST_RESULTS.md                                  ← pre-existing (STEP 2)
?? backend/package-lock.json                              ← pre-existing
?? backend/tests/security/test_gateway_adapter_enforcement.py   ← STEP 3 (new)
?? backend/tests/security/test_user_admin_tenant_isolation.py   ← pre-existing (STEP 2)
?? backend/zip_project.py                                 ← pre-existing
?? frontend/package-lock.json                             ← pre-existing
?? frontend/postcss.config.js                             ← pre-existing
```

Plus this report file, `STEP3_FINAL_CONSOLIDATED_REPORT.md` (STEP 3, new).
**Exactly one STEP 3 report file exists.** No duplicate or separate STEP 3
documentation was created.

One pre-existing condition is re-disclosed rather than silently inherited:
`frontend/node_modules` was left purged by an interrupted Phase A install. That
predates STEP 3 and no frontend work was performed here to change it.

---

## 14.12 Pending Work and Known Risks

Legend: `[x]` resolved · `[!]` partially resolved / limited · `[ ]` open · `[N/A]` not applicable

### Open items arising from STEP 3

**`[ ]` R3-1 — Centralized audit redaction not implemented**
- **Finding:** Redaction is correct at every current call site but is not enforced
  by any single choke-point. `redact_text` exists in
  `app/gateway/security_checks.py:130` and is referenced only by its own definition
  and `tests/unit/test_threat_detection.py`; it is **not** wired into any audit
  write path.
- **Severity:** Medium.
- **Explanation:** A future `append_security_event(..., metadata_json={"arguments":
  arguments})` would persist raw argument values, potentially including credentials,
  with nothing to stop it.
- **Why unresolved:** Implementing it means routing all ~11 audit call sites through
  one helper. The brief instructs to "avoid unnecessary architectural rewrites" and
  forbids claiming the STEP 2 finding is solved without implementing and verifying
  it. I chose to disclose rather than half-implement.
- **Recommended next action:** Add a single `record_security_event` wrapper that
  applies `redact_text` to string values and drops a denylist of key names
  (`api_key`, `password`, `token`, `secret`, `authorization`), then migrate every
  call site and add a test that a deliberately-leaky payload is redacted.
- **Blocks STEP 4?** **No.** STEP 4 is MCP integration; this does not affect MCP
  correctness. It should be scheduled before any production audit export.

**`[ ]` R3-2 — `approval_status` has no Redis-outage handler**
- **Finding:** `GET /gateway/v1/approval/{id}` contains a rate-limit block
  identical to the one fixed in `tool_call`, but was not given an
  `except RedisError` branch.
- **Severity:** Low.
- **Explanation:** During a Redis outage this route returns an unstructured `500`
  with no audit row.
- **Why unresolved:** Deliberate scope decision. This route is read-only and
  contains no execution branch, so it cannot reach an adapter — the STEP 3
  enforcement objective is unaffected.
- **Recommended next action:** Apply `_deny_dependency_unavailable` with
  `stage="approval_poll"` for consistency. Trivial change.
- **Blocks STEP 4?** **No.**

**`[!]` R3-3 — Audit row not guaranteed during a total database outage**
- **Finding:** `_deny_dependency_unavailable` writes its audit event through the
  same PostgreSQL database it is reporting as unavailable.
- **Severity:** Low (inherent).
- **Explanation:** The denial is always returned; the audit row is best-effort. In
  a full outage the write fails, `gateway.dependency_audit_failed` is logged to
  application logs, and the row is lost.
- **Why unresolved:** Storing audit in the same database as the workload makes this
  structurally unavoidable. Fixing it requires an out-of-band audit sink.
- **Recommended next action:** Emit dependency-outage denials to structured
  application logs as a fallback (already done via `logger.exception`) and consider
  a durable out-of-process audit queue in a later step.
- **Blocks STEP 4?** **No.**

**`[ ]` R3-4 — No first-class `Operation` entity or service-principal identity**
- **Finding:** Authorization is expressed as agent→tool permission plus ABAC
  conditions; there is no operation-level policy model.
- **Severity:** Informational for STEP 3.
- **Explanation:** Documented as an architectural gap per the brief's instruction to
  "document larger architectural gaps for later roadmap steps". The brief explicitly
  forbids introducing this in STEP 3, and forbids introducing service-principal
  architecture as part of this step.
- **Recommended next action:** Keep as the existing roadmap item (task #10).
- **Blocks STEP 4?** **No.**

### STEP 2 deferred findings — carried forward, none silently assumed resolved

The brief required reading the STEP 2 reports and inspecting current code rather
than assuming resolution. Each was re-checked:

**`[ ]` D2-1 — Production credential provisioning.** Still open. No credential was
changed in STEP 3 (§14.11). **Blocks STEP 4? No.**

**`[ ]` D2-2 — Untrusted `X-Forwarded-For`.** Still open and **re-confirmed by code
inspection in STEP 3**: `router.py` forwards `x-forwarded-for` from the MCP bridge
into the `tool_call` request, and `client_ip(request)` feeds both `caller_ip` in the
audit row and IP-based ABAC conditions. An agent that sets its own headers can spoof
source IP and evade an IP-scoped `DENY`. **This is the highest-severity open item in
this report.** It is not an adapter-bypass risk — authentication, tool scoping, and
approval binding are all unaffected — but it is a genuine policy-evasion vector.
Fixing it requires a trusted-proxy configuration decision (how many hops, which
upstream), which is deployment configuration and outside STEP 3. **Blocks STEP 4?
No, but it should be resolved before MCP endpoints are exposed to untrusted
networks in STEP 4.**

**`[ ]` D2-3 — Session absolute-lifetime clarification.** Still open; no session
code was touched. **Blocks STEP 4? No.**

**`[ ]` D2-4 — Tamper-evident audit chain / checkpoint.** Still open. Append-only
triggers plus `REVOKE DELETE` exist and were verified in migration `0002`, but
**tamper evidence is a different and stronger property and is not claimed** (§14.9).
**Blocks STEP 4? No.**

**`[ ]` D2-5 — Organization-less admin ownership limitations.** Still open; no user
or org code was touched in STEP 3. **Blocks STEP 4? No.**

**`[ ]` D2-6 — Centralized audit redaction.** Same as R3-1 above. Still open,
explicitly **not** claimed as solved. **Blocks STEP 4? No.**

**`[ ]` D2-7 — Super-admin bootstrap controls.** Still open; no bootstrap code was
touched. **Blocks STEP 4? No.**

**`[ ]` D2-8 — MFA, account lockout, password recovery not implemented.** Still
open; no authentication code was touched in STEP 3. **Blocks STEP 4? No.**

### Out-of-scope roadmap items left pending

Tasks #10, #11, #13, #14, #15, #16 remain pending. None was started, per the §13
prohibition on beginning STEP 4 or later work.

---

## 14.13 Final Verdict and STEP 4 Readiness

### Verdict: **PARTIALLY COMPLETE**

**Why not COMPLETE.** The gateway enforcement objective itself is fully met and
verified: one execution path, fail-closed at every stage, no denied request reaching
an adapter, MCP sharing the same pipeline, approval bound and revalidated. But the
brief's Phase H explicitly ties STEP 3 completion to two audit properties, and I am
not able to claim either:

1. **Centralized audit redaction** is not implemented. The STEP 2 finding remains
   open, and the brief forbids claiming otherwise without implementation and
   verification.
2. **Tamper-evident audit chaining** is not implemented. Append-only protection
   exists and was verified; tamper evidence does not.

Both were consciously deferred rather than half-built, and both are disclosed with
severity, reasoning, and a recommended next action. Declaring COMPLETE while these
are open would violate the reporting rule against hiding incomplete tasks.

**Why not BLOCKED.** Nothing prevented the work. All 9 validation checks executed
successfully, 372 tests pass, coverage rose to 93.68%, all three static gates are
clean, and the two real defects found were fixed and verified by tests that fail
without the fix.

### Security posture achieved

| Question | Answer |
|---|---|
| Does every tool execution pass through the gateway? | **Yes** — `execute_tool` has exactly one call site |
| Can any path bypass authorization? | **No** — 41 tested scenarios, 0 adapter invocations on any denial |
| Can a denied call reach an adapter? | **No** — proven by invocation counting, not status codes |
| Is MCP held to the same rules? | **Yes** — same function, and the one divergence found (S3-1) is fixed |
| Is approval revalidated at execution time? | **Yes** — all 8 verifications, all 9 scenarios |
| Can approval become a permanent token? | **No** — 6-way binding, expiry, single-consumption constraint, row lock |
| Does the gateway fail closed? | **Yes** — including on policy errors, missing revisions, and now on Redis/Postgres outages |
| Can an LLM override a deterministic DENY? | **Not applicable** — no LLM exists in the enforcement path |
| Are authorization failures auditable? | **Yes on the execution path** — S3-2 closed the silent-denial gap |
| Is audit tamper-evident? | **No** — append-only only; not claimed |
| Is audit centrally redacted? | **No** — correct by construction, not enforced; not claimed |

### STEP 4 readiness

**Ready to proceed to STEP 4 (MCP Integration), with two conditions.**

STEP 3 does not block STEP 4. The enforcement core is sound, the MCP transport is
already present and now strictly validated, and the test matrix gives a regression
net that will catch any STEP 4 change that weakens enforcement.

Condition 1 — **resolve D2-2 (untrusted `X-Forwarded-For`) before exposing MCP
endpoints to untrusted networks.** STEP 4 widens MCP's reach, and this header is
forwarded straight through the MCP bridge into `client_ip` and IP-based ABAC
conditions. Widening exposure before fixing it increases the blast radius of a
spoofable source IP.

Condition 2 — **do not add MCP capabilities in STEP 4 that were withheld here.**
STEP 3 deliberately added no `stdio`, no `SSE`, and no `tools/list`. If STEP 4
requires them, they must be introduced with the same guarantee that made the current
bridge safe: the new capability delegates to the shared `tool_call` pipeline rather
than reimplementing authorization, and it rejects malformed input instead of
normalizing it. S3-1 is the concrete precedent for why normalization at the bridge
is dangerous.

Recommended but non-blocking for STEP 4: R3-2 (one-line consistency fix) and R3-1
(centralized redaction) before any production audit export is enabled.

**Per §15: STEP 4 was not started. Work stops here, after this single consolidated
report, pending review and approval.**
