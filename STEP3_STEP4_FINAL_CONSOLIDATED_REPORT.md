# AgentShield — STEP 3 Completion + STEP 4 MCP Integration
## Final Consolidated Report

**Report date:** 2026-11-13
**Scope:** PART A (STEP 3 pending remediation, TASKS 1–5) + PART B (STEP 4 MCP integration, TASKS 6–15) + PART C (verification and documentation, TASKS 16–17)
**Verdict:** PARTIALLY COMPLETE — see §15
**STEP 5:** Not started, as instructed.

---

## 1. Executive Summary

### Overall completion status

All code-level work assigned by the brief is implemented and verified by executed tests. Every STEP 3 pending security finding that could be safely remediated without an authentication or deployment redesign has been fixed. STEP 4 MCP integration is complete against the approved protocol surface, and the MCP transport is proven — by adapter invocation counts, not by inspection alone — to be a translation layer over the single existing gateway enforcement path rather than a second execution route.

Items that remain open are those the brief explicitly permits to be documented rather than invented: external tamper-evidence anchoring, and the carried-forward STEP 2 authentication/deployment findings that cannot be safely changed without touching the frontend or production configuration.

### STEP 3 status

| Task | Status |
|---|---|
| TASK 1 — Trusted proxy / X-Forwarded-For | **Complete and verified** (51 tests) |
| TASK 2 — Approval-status Redis outage | **Complete and verified** (5 tests) |
| TASK 3 — Centralized audit redaction | **Complete and verified** (39 tests) |
| TASK 4 — Tamper-evident audit architecture | **Partially complete** — recomputable hash chain + verification implemented and verified (27 tests); external write-once anchoring is an infrastructure requirement, documented not invented |
| TASK 5 — Carried-forward STEP 2 findings | **Verified and triaged** — 1 resolved, 2 partially resolved, 4 still open; each documented with severity and reason in §3.5 and §12 |

### STEP 4 status

TASKS 6–15 complete. 131 test cases in 7 dedicated MCP files plus 15 MCP-specific cases in shared gateway/proxy files, all executed and passing. No new transport, no new MCP method, no dynamic tool registration, and no MCP-to-adapter shortcut was added.

### Important security improvements

1. **Forwarding headers are no longer trusted by default.** The previous `client_ip` returned the leftmost `X-Forwarded-For` entry for *any* caller, which let an unauthenticated client choose its own audit `caller_ip`, its own per-IP rate-limit bucket, and the value matched by IP-scoped ABAC conditions. Resolution is now socket-peer-only unless the peer is an explicitly configured trusted proxy, and only the rightmost untrusted chain entry is used.
2. **Audit metadata is redacted at the single persistence choke point.** A call site can no longer leak a credential by passing it to `append_security_event`; redaction is applied inside the repository, not at each caller.
3. **MCP authentication failures now return HTTP 401**, rendered by the application's own registered exception handler, so MCP and direct-gateway failures cannot drift apart.
4. **Request bodies are bounded before any route buffers them**, including chunked bodies with no `Content-Length` — closing a memory-exhaustion path that reached the MCP JSON-RPC parser.
5. **A per-organization rate-limit bucket** prevents a tenant from evading its ceiling by minting more agents.
6. **Audit exports cannot inject spreadsheet formulas**, and the export projection is an explicit allowlist that structurally cannot emit `metadata_json`, `risk_signals_json`, or `arguments_hash`.

### Final verification status

Full backend suite, ruff lint, ruff format, mypy and coverage all executed in the project's Docker verification container against the disposable `agentshield_test` database.

**Final result: 619 passed, 0 failed, 0 skipped, 94.47% coverage (threshold 80%, unchanged), rc=0** — up from the re-verified 372-test / 93.68% baseline. Ruff check, ruff format (117 files) and mypy (66 source files) are all clean. Evidence and per-run logs are in §10. No test was skipped, removed, or weakened; the coverage threshold was not lowered.

### Project readiness

Ready to begin STEP 5 for MCP-scoped work. **Not ready for production deployment** until the deployment-configuration and authentication findings in §12 are closed — in particular `ENVIRONMENT=production` must be set explicitly, and the hardcoded development database passwords in `docker/postgres/init.sql` must be replaced.

---

## 2. Initial Project State

### Git branch and working-tree status

- Branch: `main`
- HEAD at start and at report time: `0d386df Update AgentShield project`
- **No commit was created and nothing was pushed.**
- The working tree was already dirty when this effort began, carrying uncommitted work from earlier phases (production-standalone frontend configuration, cross-tenant user administration, and the earlier phase reports). That work was preserved; see §13.

### Previous STEP 3 baseline — re-verified, not assumed

The brief supplied a baseline of 372 passed / 0 failed / 93.68% coverage / clean ruff, format and mypy. This was re-verified against the retained run log rather than accepted:

```
/tmp/s3_full.log (verification container)
Required test coverage of 80.0% reached. Total coverage: 93.68%
372 passed in 435.60s (0:07:15)
rc=0
```

The baseline collection inventory (`/tmp/s4_collect.log`) sums to exactly 372 across 33 test files, confirming the count independently of the summary line.

### Existing architecture and MCP functionality

FastAPI + Starlette + Pydantic 2, SQLAlchemy 2 async (asyncpg), Alembic, redis-py async, structlog, argon2-cffi, jsonschema Draft7, Python 3.12.

The single-execution-path invariant was re-verified fresh from the code at the start of this effort and again before writing this report:

| Invariant | Evidence |
|---|---|
| `execute_tool` has exactly one production call site | `app/gateway/router.py:426`, inside `_execute_allowed` |
| The only adapter invocation in the codebase | `app/gateway/execution.py:90` — `adapter(arguments, context)` |
| `_ADAPTERS` is written in exactly one place | `app/gateway/execution.py:57`, inside `register_adapter` |
| `register_adapter` is called once in application code | `app/gateway/execution.py:69` (built-in `echo`) |
| `_execute_allowed` is called twice, both inside `tool_call` | `app/gateway/router.py:839` (approval path), `:932` (allow path) |
| Adapter results never reach the caller | `execute_tool` returns `ExecutionOutcome(status, result_hash, error_code)` only |

MCP functionality already present: `POST /gateway/v1/mcp`, `tools/call` only, bridged in-process to `tool_call`.

### Previously identified pending issues

TASK 1 (CRITICAL) trusted proxy/XFF; TASK 2 (LOW) approval-status Redis outage; TASK 3 (MEDIUM) centralized audit redaction; TASK 4 (MEDIUM) tamper-evident audit; TASK 5 carried-forward STEP 2 findings (production credentials, session absolute lifetime, org-less admin ownership, super-admin bootstrap, MFA, account lockout, password recovery).

---

## 3. STEP 3 Pending Work — Findings and Remediation

### 3.1 S3-01 — Trusted proxy and X-Forwarded-For (CRITICAL) — FIXED

**Original problem and root cause.** `app/gateway/auth.py` defined `client_ip` as:

```python
forwarded = request.headers.get("x-forwarded-for")
if forwarded:
    first = forwarded.split(",")[0].strip()
    try:
        return ipaddress.ip_address(first).compressed
    except ValueError:
        return first[:45]
```

Three defects compounded:
1. The header was honoured for **every** caller, with no trusted-proxy concept at all.
2. The **leftmost** entry was used — the one entry a client fully controls.
3. On a parse failure the **raw header fragment** was returned, so arbitrary attacker text became the audit `caller_ip` and a Redis rate-limit key.

Because the same value fed IP-scoped ABAC facts (`request.source_ip`), the per-IP rate-limit bucket, and the audit trail, a caller could simultaneously evade an IP-based DENY policy, mint unlimited rate-limit buckets, and misattribute its own actions.

**Actual code location.** Removed from `backend/app/gateway/auth.py` (old lines 41–55); replaced by `backend/app/core/client_ip.py`.

**Fix implemented.**
- New `backend/app/core/client_ip.py::client_ip` — the socket peer is the only address used unless that peer is inside an explicitly configured trusted network. When trusted, the chain is walked **right to left** and the first non-trusted entry wins. `Forwarded` is deliberately never parsed.
- Repeated `X-Forwarded-For` headers are concatenated per RFC 9110 rather than letting the first silently win.
- Bounds on attacker-influenced input: 20 chain entries, 2048 header characters, 45 characters per address. A malformed entry breaks the chain of custody and resolution falls back to the peer — it never guesses past it.
- The return value is always a normalized IPv4/IPv6 address or `None`, never a header fragment.
- New setting `trusted_proxies: list[str] = []` (`backend/app/config.py:97`) with validator `trusted_proxies_are_explicit` (`backend/app/config.py:161-183`) that rejects `*`, `all`, `any`, any `/0` network, and any entry that does not parse as an IP or CIDR. **No proxy address or range is preconfigured anywhere in the repository.**
- All 27 audit `source_ip`/`caller_ip` call sites across `app/api/*`, `app/services/*`, `app/core/dependencies.py` and `app/gateway/router.py` were migrated to the single extractor.
- The MCP bridge forwards `X-Forwarded-For` **and the real socket peer** unchanged (`app/gateway/router.py:1154`, `:1175`), so it cannot upgrade an untrusted header into a trusted identity.

**ASGI-level consistency (explicitly required by the brief).** Both shipped uvicorn invocations run **without** `--proxy-headers`: `docker/docker-compose.yml:65` and `backend/Dockerfile:33`. Uvicorn therefore does not rewrite `scope["client"]`, and application-level and ASGI-level trust agree: nothing is trusted. Enabling `--proxy-headers` with a different `--forwarded-allow-ips` would create a second, contradictory trust decision; `docs/deployment.md` §11 instructs operators to leave it disabled.

**Files changed.** `backend/app/core/client_ip.py` (new), `backend/app/config.py`, `backend/app/gateway/auth.py`, `backend/app/gateway/router.py`, `backend/app/core/dependencies.py`, `backend/app/api/{agents,console,policies,registry}.py`, `backend/app/services/{agents,auth,roles,users}.py`, `docs/deployment.md`.

**Tests added and results.** `backend/tests/security/test_trusted_proxy_ip.py` — **51 cases, all PASS** (`/tmp/s4_proxy.log`, rc=0). Covers: forged header ignored with no trusted proxy; untrusted peer cannot introduce a forwarded address; missing header uses peer; absent peer resolves to `None`; trusted proxy honoured; rightmost-untrusted selection; multi-proxy chains; all-trusted chain falls back to peer; CIDR entries; invalid values never become `caller_ip`; empty/whitespace headers; malformed entry stops resolution; repeated headers concatenated; oversized chain and oversized header; IPv6 normalization (address, peer, and trusted network); IPv4 peer not trusted by an IPv6 network; `Forwarded` cannot override `X-Forwarded-For`; default trusts nothing; wildcard/invalid entries rejected at startup; valid entries normalized; gateway audit records peer not forged header; gateway audit records forwarded client behind a trusted proxy; forged header cannot escape an IP-scoped DENY; IP-scoped ABAC still works through a trusted proxy; MCP uses the same resolution; MCP cannot escape an IP-scoped DENY; MCP bridge does not fabricate a trusted peer; invalid forwarded value cannot mint a rate-limit key.

**Remaining limitations.** With the safe default and a reverse proxy in front, every request appears to come from the proxy address, so per-IP limits bucket all clients together. This is documented with the exact enablement procedure in `docs/deployment.md` §11 rather than guessed at. The real proxy addresses must be read from the operator's infrastructure.

### 3.2 S3-02 — Approval-status Redis outage (LOW) — FIXED

**Original problem and root cause.** `GET /gateway/v1/approval/{id}` called `check_gateway_rate_limit` without a `RedisError` handler, unlike `POST /gateway/v1/tool-call`. A Redis outage surfaced as an unhandled 500 with no audit trail, instead of the established dependency-unavailable response.

**Actual code location.** `backend/app/gateway/router.py:951-1003`.

**Fix implemented.** The route now mirrors the tool-call handler exactly: `RateLimitError` re-raised, `RedisError` logged server-side and converted through the existing `_deny_dependency_unavailable` helper with `stage="approval_poll"`. No new error shape was introduced and no existing handler was duplicated. The route remains read-only — it cannot execute a tool.

**Files changed.** `backend/app/gateway/router.py`.

**Tests added and results.** `backend/tests/security/test_approval_poll_dependency.py` — **5 cases, all PASS** (`/tmp/s4_poll.log`, rc=0): poll succeeds when Redis is available; outage denies and audits; outage does not leak internal Redis details; an approved poll never executes the adapter; outage still requires authentication.

**Remaining limitations.** None. The dependency-unavailable response intentionally reveals only a generic code, not the Redis DSN.

### 3.3 S3-03 — Centralized audit redaction (MEDIUM) — FIXED

**Original problem and root cause.** Redaction was a docstring instruction to callers ("Callers must omit passwords, API keys, raw arguments…") rather than an enforced control. Any call site that passed a credential persisted it in `security_events.metadata_json`, which is reachable through the audit-log API and export.

**Actual code location.** `backend/app/repositories/security_events.py::append_security_event` — the single funnel for every security-event write.

**Fix implemented.**
- New `backend/app/core/audit_redaction.py::redact_metadata`, applied **inside** `append_security_event` before persistence. A call site cannot opt out.
- All nine required key families are covered (`password`, `api_key`, `token`, `secret`, `authorization`, `access_token`, `refresh_token`, `client_secret`, `credentials`) via compacted-key substring matching, so snake_case, camelCase and header-style spellings all match.
- Nested dicts and lists are walked (depth bound 8, item bound 200).
- Seven credential regexes redact sensitive values **inside strings**: `Bearer …`, `ask_…`, `AKIA…`, `gh[pousr]_…`, `sk-`/`rk-…`, PEM private-key headers, and `key=value` / `key: value` credential assignments.
- Header-style records (`{"name": "Authorization", "value": "Bearer …"}`) are detected by name and their value redacted.
- Strings are bounded at 4096 characters; the caller's dict is never mutated.
- **Investigation data is preserved**: event type, severity, actor identity, agent identity, policy decision, request/correlation ID and source IP are structural columns and pass through untouched.

**Deliberate scope decision.** `security_checks.redact_text` is *not* chained here. Its personal-data patterns include a credit-card regex that also matches an all-numeric UUID, so applying it to audit metadata would destroy the correlation IDs and actor identifiers investigations depend on. This is recorded in the module docstring.

**Files changed.** `backend/app/core/audit_redaction.py` (new), `backend/app/repositories/security_events.py`.

**Tests added and results.** `backend/tests/security/test_audit_redaction.py` — **39 cases, all PASS** (`/tmp/s4_redact.log`, rc=0). Includes the required end-to-end proof: `test_audit_event_is_persisted_redacted` reads the row back from PostgreSQL and asserts the original secret is absent; `test_gateway_call_with_credentials_in_arguments_leaks_nothing` and `test_threat_detection_audit_leaks_no_raw_credential` drive real routes; `test_structural_identity_columns_are_not_redacted` and `test_uuid_correlation_ids_survive_redaction` pin the preservation requirement.

The pre-existing `backend/tests/security/test_audit_export_redaction.py` (5 cases) was re-verified passing; it proves the listing and both export formats omit the sensitive columns and that a caller-controlled tool name cannot become a spreadsheet formula.

**Remaining limitations.** Redaction is pattern-based, so a credential in an unrecognized shape inside a free-text string could survive. Structural columns are intentionally not redacted. Only `metadata_json` is redacted — `ToolCallEvent.risk_signals_json` is protected at the export boundary by the `AuditRecord` allowlist rather than at write time.

### 3.4 S3-04 — Tamper-evident audit architecture (MEDIUM) — PARTIALLY IMPLEMENTED

**Evaluation performed.** Event hash, previous hash, chain integrity, ordering, checkpoints, verification, database-level limits and external checkpoint requirements were all assessed against the existing schema.

**What was implemented.** `backend/app/audit/chain.py` (170 lines):
- Canonical serialization: an explicit fixed field set (`_CHAIN_FIELDS`), `json.dumps(sort_keys=True, separators=(",",":"), ensure_ascii=False)`, and deterministic normalization of non-JSON values. Adding a column later cannot silently change existing digests.
- Deterministic ordering by `(occurred_at, id)` — the id tiebreak matters because rows written in one transaction share `occurred_at`.
- SHA-256 links with an explicit `GENESIS_HASH`, `previous_hash` chaining, and a `chain_root` digest.
- `verify_chain(records, expected_root, checkpoint=None)` recomputes and compares. With a checkpoint it localizes the first divergent position and classifies the tampering (modified / deleted / inserted / reordered / backdated / whole-chain removal).

**What was deliberately NOT implemented, and why.** Persisted `event_hash` / `previous_hash` columns would require a migration **and a serialization point on every audit write** (each writer must read the previous head). That is an architecture change with a concurrency cost, not a safe incremental fix. The chain is therefore recomputed from the rows against an independently held root.

**Database-level limits verified.** Append-only is enforced by `BEFORE UPDATE OR DELETE` row triggers plus `REVOKE DELETE` (`migrations/versions/0002_security_data_model.py:258-267`). **`TRUNCATE` bypasses row triggers** — this is pinned by `test_append_only_trigger_does_not_cover_truncate`, which asserts the `pg_trigger.tgtype` statement-level bit rather than assuming coverage.

**Trust limitations, stated plainly (as the brief requires).** A hash chain alone does **not** protect against a privileged database administrator rewriting every row and the root together. A root digest stored in the same database provides no protection. A superuser can disable triggers or restore a backup. **External write-once anchoring is a requirement, not an optional extra** — it is documented in §12 as an external infrastructure requirement, not invented.

**Files changed.** `backend/app/audit/__init__.py`, `backend/app/audit/chain.py` (both new).

**Tests added and results.** `backend/tests/security/test_audit_chain.py` — **27 cases, all PASS** (`/tmp/chain.log`, rc=0). Includes an independently computed hash vector, key-order and input-order invariance, timestamp tiebreak, per-field participation, real-table backdated-insert detection, real-row rewrite detection, and proof that ordinary application UPDATE and DELETE of an audit row are rejected by the database.

**Remaining limitations.** No persisted per-event hash; no external anchor; no operator-facing verification endpoint or scheduled job. The module is a library an operator or a future export job can call.

### 3.5 S3-05 — Carried-forward STEP 2 findings (TASK 5)

Each was re-verified against the current code. Per the brief, an item was fixed only if it could be safely addressed without a major architecture redesign; otherwise it is documented as pending with severity and reason.

| ID | Finding | Status | Affects STEP 4 MCP? |
|---|---|---|---|
| S2-01 | Production credential provisioning | **Partially resolved — still open** | Indirectly (deployment) |
| S2-02 | Session absolute lifetime inconsistency | **Still open** | No |
| S2-03 | Org-less admin creator ownership | **Partially resolved** | **Yes** |
| S2-04 | Super-admin bootstrap | **Resolved** | No |
| S2-05 | MFA | **Still open (absent)** | No |
| S2-06 | Account lockout | **Still open (absent)** | No |
| S2-07 | Password recovery | **Still open (absent)** | No |

**S2-01 — Production credential provisioning (HIGH, deployment configuration).**
The production guard exists and is correct (`backend/app/config.py:185-198`): it rejects the placeholder `SECRET_KEY` and non-HTTPS origins — **but only when `environment == PRODUCTION`**. The chain that defeats it:
- `.env.example:8` ships `ENVIRONMENT=development`; `.env.example:23` ships `SECRET_KEY=REPLACE_WITH_GENERATED_SECRET_KEY` (33 characters, so it passes the length check).
- `docs/deployment.md:68` instructs "Copy `.env.example` to `.env.production` and set all values."
- `docker/docker-compose.prod.yml:51-57` never sets `ENVIRONMENT`; it inherits whatever `.env.production` contains.
- `docker/postgres/init.sql:12,23` hardcodes `changeme` / `changeme2` and is mounted by both compose files.

Following the documented steps literally therefore produces a production deployment running with development defaults, in which the placeholder-secret and HTTPS-origin guards are silently skipped.
**Not fixed, because:** changing `.env.example`, the production compose file, or `init.sql` alters deployment and credential behaviour that cannot be validated without deploying to real infrastructure, which the brief forbids. **Exact next action** is recorded in §12 and now documented in `docs/deployment.md` §2.

**S2-02 — Session absolute lifetime (MEDIUM, authentication design).**
`backend/app/services/auth.py:241` re-bases `data["expires_at"] = now + ttl_limit` on every authenticated request, and there is no `issued_at` claim. The result is a sliding idle timeout with no absolute cap: an actively used session never expires. `docs/authentication.md:9-12,26-27` documents this as intended sliding-idle behaviour, so the code and the documentation agree — the inconsistency is between that design and the expectation of an absolute lifetime.
**Not fixed, because:** adding an absolute cap changes human-authentication semantics and would invalidate active sessions; it cannot be validated without the frontend, which must not be modified. Falls under "Do not perform unrelated large authentication redesigns."

**S2-03 — Org-less admin creator ownership (MEDIUM, authorization scoping) — touches MCP.**
`backend/app/repositories/users.py:33-43` (`user_scope`) pools **all** organization-less users together, because `users` carries no owner column. An org-less admin can therefore administer every other org-less account, not just accounts it created. Super-admins are intentionally unrestricted (`true()`).
The MCP-relevant consequence is in `backend/app/gateway/auth.py:99-105`: a tool with `organization_id IS NULL` is resolvable by an organization-scoped agent (`None` is in the allowed set), and NULL-organization policies are global. This is deliberate global-tool sharing and still requires an explicit `AgentToolPermission` grant, so it is not an authorization bypass — but it does mean a global tool is reachable from every tenant that is granted it.
**Partially resolved:** cross-tenant user administration was fixed in an earlier phase (actor-scoped repository, service and API, with `backend/tests/security/test_user_admin_tenant_isolation.py`, 10 cases passing). The creator-ownership dimension remains open because it needs an owner column and a migration.

**S2-04 — Super-admin bootstrap (RESOLVED).** `scripts/create_admin.py` exists and creates the first super-admin interactively. `docs/architecture.md` referenced the wrong filename (`create-admin.py`); corrected at lines 818 and 847 as part of this effort.

**S2-05 / S2-06 / S2-07 — MFA, account lockout, password recovery (all absent).**
Verified by exhaustive search: no `mfa`, `totp`, `two_factor`, `otp`, `lockout`, `locked_until`, `failed_login`, `login_attempts`, `password_reset`, `reset_token` or `forgot` identifier exists anywhere in `backend/app/`. The only brute-force control is the per-IP login bucket `rate:login:{ip}` (`backend/app/services/auth.py:77`).
**Not fixed, because:** each is a substantial authentication feature requiring new schema, new routes and frontend work. All three are explicitly out of scope under "Do not perform unrelated large authentication redesigns" and "Do not modify the frontend."

---

## 4. STEP 4 MCP Architecture

### Endpoint and supported methods

`POST /gateway/v1/mcp` — JSON-RPC 2.0 over HTTP POST. **`tools/call` is the only supported method.** `initialize`, `tools/list`, and every other method return `-32601`. No method was added, because the project documentation does not authorize expansion.

### Supported transports

HTTP POST only. **No stdio, no SSE, no HTTP streaming, no WebSocket.** The test harness (`backend/tests/mcp_harness.py`) deliberately has no stdio or SSE mode, because adding one would be a spec amendment rather than a test.

### Authentication and identity resolution

`X-Agent-ID` + `X-Agent-API-Key`, identical to the direct gateway. `authenticate_agent` (`backend/app/gateway/auth.py:40-63`) validates the UUID, requires the `ask_` prefix and a minimum length, performs a constant-work argon2 verification even for an unknown agent (to prevent enumeration by timing), and rejects inactive or suspended agents.

Identity is resolved **only** from those headers. Values in `params`, `arguments` or `context` cannot select an agent, user, tenant or role.

### Tenant binding

`resolve_tool_for_agent` (`backend/app/gateway/auth.py:95-115`) requires the tool to exist, be active, be tenant-compatible, and be explicitly granted via `AgentToolPermission`. An org-scoped agent cannot use another organization's tool; an org-less agent cannot use an org-scoped tool.

### Tool registration and mapping

A tool name is a **registry key, never code**. `_TOOL_NAME_PATTERN = ^[A-Za-z][A-Za-z0-9_.-]{0,199}$` (`backend/app/gateway/router.py:81`) rejects paths, traversal, shell metacharacters and spaces. Names that look like Python callables (`os.system`, `app.gateway.execution.execute_tool`) pass the syntax filter but fail registry resolution and execute nothing. Adapter selection is server-side (`Tool.adapter`); a caller cannot name or register an adapter. There is no dynamic registration surface.

### Centralized gateway execution

The bridge validates the envelope, builds an in-process ASGI request for `/gateway/v1/tool-call`, and awaits the **same `tool_call` coroutine** with the same database session and Redis client (`backend/app/gateway/router.py:1182-1191`). There is no MCP-to-adapter route.

### Request flow (verified against the code, not assumed)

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

**Order matters and was corrected during this effort.** An earlier draft of the documentation had tool resolution before risk assessment. The code does the opposite: `assess_risk` runs at `router.py:632`, *before* `resolve_tool_for_agent` at `:649`. And `escalate` runs at `:860`, *after* `evaluate_snapshots` at `:719`, so risk can only tighten a decision, never relax one. On the approval path, policy has already been re-evaluated from current active revisions before the approval row is loaded — an approval cannot revive a decision that policy now denies.

### Policy enforcement

Deterministic RBAC/ABAC over immutable `PolicyVersion` snapshots. DENY overrides ALLOW. No matching policy defaults to DENY. A missing or invalid revision fails closed with 503. Facts are built from server-side ORM rows; caller `context` is merged only under the `context` namespace, and server-computed `risk` overwrites any caller-supplied `context.risk` (`router.py:717`). `request.source_ip` is server-computed, so IP-scoped ABAC cannot be spoofed.

### Approval workflow

`REQUIRE_APPROVAL` creates an `ApprovalRequest` and executes nothing. A later call carrying `approval_id` is bound to agent, tool, arguments hash and request id; the row is locked `FOR UPDATE`, checked for expiry and prior consumption, and policy is re-evaluated at execution time (`router.py:495-548`). There is no `REVOKED` status; rejection and expiry are the terminal states.

### Adapter execution

`execute_tool` (`backend/app/gateway/execution.py:77-114`) looks up the server-selected adapter, bounds it with `asyncio.wait_for`, and returns only `status`, `result_hash` and `error_code`. Adapter exception text is never persisted (`ADAPTER_ERROR` only) because it may contain secrets or raw arguments.

### Audit logging

Every MCP call produces the same records as a direct gateway call. Security events written during an MCP request carry `metadata_json.channel == "mcp"` via a task-local `ContextVar` (`backend/app/core/audit_context.py`), so the transport is distinguishable without a schema change.

---

## 5. MCP Security Implementation

| Control | Implementation | Status |
|---|---|---|
| Authentication | `X-Agent-ID` + `X-Agent-API-Key`, argon2, constant-work on unknown agent | Verified |
| Agent identity | Header-only; never from params/arguments/context | Verified |
| **User identity** | **Not applicable on this path** — the gateway authenticates agents, not human users. `SecurityEvent.actor_user_id` records human actions on the console API. | Documented |
| Tenant isolation | `resolve_tool_for_agent` org compatibility + explicit grant | Verified |
| RBAC | Role-derived snapshots, deterministic evaluation | Verified |
| ABAC | Server-built facts; caller context cannot shadow `agent`/`tool`/`organization`/`request` | Verified |
| Argument validation | JSON Schema Draft7; malformed `arguments`/`context` rejected, never coerced | Verified |
| Risk evaluation | `assess_risk` before resolution; `escalate` after evaluation, tighten-only | Verified |
| Approvals | Binding, expiry, single consumption, execution-time revalidation, `FOR UPDATE` | Verified |
| Execution-time revalidation | Policy re-evaluated from current active revisions before the approval row is loaded | Verified |
| Rate limiting | Per-agent, per-IP (2×), per-organization; shared by MCP, direct gateway and approval polling | Verified |
| Request size | `max_request_body_bytes` (1 MiB) at the outermost middleware, incl. chunked; `gateway_max_tool_arguments_bytes` (256 KiB) separately | Verified |
| Dependency handling | `PolicyLoadError`/engine exception → 503 fail-closed; DB outage during resolution → deny + audit | Verified |
| Redis outage | 503 `GATEWAY_DEPENDENCY_UNAVAILABLE` with `stage` and `channel`, no internal details | Verified |
| Audit redaction | Centralized `redact_metadata` at the persistence choke point | Verified |
| Untrusted tool content | Adapter output never returned to the caller; no LLM in the authorization path | Verified |

### Partially implemented features — identified explicitly

- **Per-user rate limits: not applicable.** There is no user identity on the agent-authenticated gateway path. Adding one would require a service-principal architecture, which is out of scope.
- **Concurrent-execution cap: not implemented.** The brief asks for this "if supported"; no such setting exists. `gateway_execution_timeout_seconds` bounds each call instead. A leak-safe distributed semaphore is a design change, documented in §12.
- **Agent API-key expiry: not implemented.** The `Agent` model has no expiry column. Rotation and deactivation/suspension are the supported credential-invalidation controls.
- **`channel` on plain ALLOW records: not implemented.** The marker lives on `security_events`; an uneventful ALLOW produces no security event, so distinguishing it by transport would need a `channel` column and a migration.
- **Caller-supplied `context.*` facts are policy-matchable by design.** They cannot shadow server namespaces, but a policy author who writes a condition on `context.*` is trusting caller input. This is documented, not silently restricted.

### Prompt injection — shared responsibility (TASK 12)

**Enforced at the gateway boundary, and tested:** untrusted text in `arguments` or `context` cannot change a policy decision, forge an approval, switch identity, or select an adapter. **No LLM authorizes anything** — authorization is deterministic policy evaluation plus human approval, and no model output is consulted. **Adapter output is never returned to the caller**, so tool results cannot be fed back through this gateway into a model's context.

**Not enforced, and not claimed:** AgentShield does **not** completely prevent prompt injection. It cannot stop an agent from being manipulated into requesting an action that policy genuinely permits. If a policy allows a tool, a manipulated agent can still call it; least-privilege grants, ABAC conditions and approval requirements are the mitigations. Content returned by a tool through any *other* channel is outside this boundary. Protecting third-party MCP servers or agent frameworks is not implemented and not claimed.

---

## 6. MCP Execution Enforcement Verification

### Structural evidence

The MCP bridge contains **no adapter reference**. It awaits `tool_call`, which is the only production caller of `_execute_allowed`, which is the only production caller of `execute_tool`, which contains the only adapter invocation in the codebase. The chain was re-verified by exhaustive search immediately before this report (§2).

### Measured adapter invocation counts

Counts come from `backend/tests/recording_adapter.py`, a real in-process adapter that appends every invocation to a process-global log. Tests assert `len(calls())`, not a mock's `call_count`. The log is now reset before every test by an autouse fixture (§10.4), so each count is attributable to the test that measured it.

| Scenario | Required | Measured | Test |
|---|---|---|---|
| Authorized call | exactly 1 | **1** | `test_mcp_authorized_call_invokes_adapter_exactly_once` |
| Policy DENY (DENY over ALLOW) | 0 | **0** | `test_deny_overrides_allow_over_mcp` |
| No matching policy (default deny) | 0 | **0** | `test_no_matching_policy_defaults_to_deny_over_mcp` |
| Authentication failure | 0 | **0** | `test_missing_credentials_are_rejected_and_audited` |
| Invalid / rotated API key | 0 | **0** | `test_rotated_api_key_stops_authorizing_the_old_credential` |
| Unknown agent | 0 | **0** | `test_unknown_agent_is_rejected_and_not_attributed` |
| Suspended / inactive agent | 0 | **0** | `test_revoked_agent_cannot_execute` |
| Tenant mismatch | 0 | **0** | `test_cross_tenant_tool_execution_is_denied` |
| Org-less agent, org-scoped tool | 0 | **0** | `test_org_less_agent_cannot_use_an_org_scoped_tool` |
| Missing tool grant | 0 | **0** | `test_agent_without_a_tool_permission_is_denied` |
| Unknown tool | 0 | **0** | `test_unknown_tool_never_invokes_adapter_over_mcp` |
| Inactive tool | 0 | **0** | `test_inactive_tool_never_invokes_adapter_over_mcp` |
| Invalid arguments (schema) | 0 | **0** | `test_schema_violation_never_invokes_adapter_over_mcp` |
| Non-dict `arguments` / `context` | 0 | **0** | `test_mcp_non_dict_arguments_are_rejected_not_silently_emptied`, `test_mcp_non_dict_context_cannot_strip_a_conditional_deny` |
| Approval required (pending) | 0 | **0** | `test_pending_approval_cannot_be_executed_over_mcp` |
| Expired approval | 0 | **0** | `test_expired_approval_never_executes_over_mcp` |
| Rejected approval | 0 | **0** | `test_rejected_approval_never_executes_over_mcp` |
| Replayed (consumed) approval | 0 additional | **1 total** | `test_granted_approval_executes_once_and_replay_does_not_over_mcp` |
| Modified arguments after approval | 0 | **0** | `test_modified_arguments_after_approval_never_execute_over_mcp` |
| Changed request id after approval | 0 | **0** | `test_changed_request_id_after_approval_never_executes_over_mcp` |
| Approval for a different tool | 0 | **0** | `test_approval_for_one_tool_cannot_authorize_another_over_mcp` |
| Foreign agent's approval | 0 | **0** | `test_mcp_cannot_execute_with_a_foreign_agents_approval` |
| Policy flipped to DENY after approval | 0 | **0** | `test_policy_flipped_to_deny_after_approval_never_executes_over_mcp` |
| Concurrent use of one approval | exactly 1 | **1** | `test_concurrent_use_of_one_approval_executes_once_over_mcp` |
| Missing immutable policy revision | 0 | **0** | `test_policy_without_immutable_revision_fails_closed_over_mcp` |
| Policy engine exception | 0 | **0** | `test_policy_engine_exception_fails_closed_over_mcp` |
| Redis outage before execution | 0 | **0** | `test_redis_outage_denies_and_audits_over_mcp` |
| Rate limit exceeded | 0 | **0** | `test_mcp_requests_share_the_gateway_rate_limit` (3 allowed, then 429s) |
| Tenant limit exceeded | 0 | **0** | `test_tenant_ceiling_throttles_across_agents_in_one_organization` |
| Unregistered adapter | 0 | **0** | `test_unregistered_adapter_executes_nothing_over_mcp` |
| Callable-shaped tool name | 0 | **0** | `test_callable_shaped_tool_names_cannot_reach_python_code` (5 names) |
| Path-shaped tool name | 0 | **0** | `test_path_shaped_tool_names_are_refused` |
| Policy simulation | 0 | **0** | `test_policy_simulation_never_invokes_an_adapter` |

### Parity evidence

`test_mcp_and_direct_gateway_agree_on_every_authorization_outcome` loops over ALLOW, DENY and default-deny against **both** transports with identical agent/tool/policy rows and asserts `len(calls()) == (2 if expected == "ALLOW" else 0)` — one invocation per transport for ALLOW, zero for both denial cases. `test_mcp_and_direct_gateway_reject_the_same_bad_credential` asserts identical HTTP status and error code for the same invalid credential.

### Identity-switching evidence

`test_forged_identity_headers_cannot_switch_agent`, `test_forged_identity_params_cannot_switch_agent_or_tenant` and `test_forged_context_cannot_override_server_identity_facts` all assert zero adapter invocations and that the persisted audit row attributes the call to the **authenticated** agent, not the forged one.

---

## 7. Security Test Matrix

Every row below was executed. `Result` is PASS only where the test actually ran and passed; nothing unexecuted is marked PASS. Evidence paths are inside the verification container (`agentshield_verify`, host `backend/` mounted at `/app`).

| Test ID | Scenario | Expected Behavior | Actual Behavior | Result | Evidence |
|---|---|---|---|---|---|
| S3-01-T01 | Forged XFF, no trusted proxy configured | Header ignored; socket peer used | Peer returned | PASS | `test_forged_forwarded_header_is_ignored_without_a_trusted_proxy`; `/tmp/s4_proxy.log` |
| S3-01-T02 | Untrusted peer sends XFF | Header ignored | Peer returned | PASS | `test_untrusted_proxy_peer_cannot_introduce_a_forwarded_address` |
| S3-01-T03 | Trusted proxy, multi-hop chain | Rightmost untrusted entry | Rightmost untrusted returned | PASS | `test_valid_chain_returns_the_rightmost_untrusted_entry` |
| S3-01-T04 | Chain of only trusted proxies | Fall back to peer | Peer returned | PASS | `test_chain_of_only_trusted_proxies_falls_back_to_the_peer` |
| S3-01-T05 | Malformed / empty / oversized chain | Fall back to peer, never raw text | Peer returned | PASS | `test_malformed_chain_entry_stops_resolution`, `test_empty_or_whitespace_forwarding_header_uses_the_peer`, `test_oversized_forwarding_chain_falls_back_to_the_peer` |
| S3-01-T06 | Repeated XFF headers | Concatenated per RFC 9110 | Concatenated | PASS | `test_repeated_forwarding_headers_are_concatenated` |
| S3-01-T07 | IPv6 address / peer / trusted network | Normalized and honoured | Normalized | PASS | `test_ipv6_addresses_are_normalized`, `test_ipv6_socket_peer_is_normalized`, `test_ipv6_trusted_proxy_network_is_honoured` |
| S3-01-T08 | `Forwarded` header supplied | Never parsed | No effect | PASS | `test_forwarded_header_cannot_override_x_forwarded_for` |
| S3-01-T09 | Wildcard / `*` / `all` / `any` / `/0` trusted proxy | Rejected at startup | `ValueError` raised | PASS | `test_wildcard_trusted_proxies_are_rejected`, `test_invalid_trusted_proxy_entries_are_rejected` |
| S3-01-T10 | Default configuration | Trusts nothing | Empty list, peer only | PASS | `test_trusted_proxies_default_to_trusting_nothing` |
| S3-01-T11 | Forged header vs IP-scoped DENY (gateway) | DENY still applies | DENY, 0 adapter calls | PASS | `test_forged_header_cannot_escape_an_ip_scoped_deny` |
| S3-01-T12 | IP-scoped ABAC behind a trusted proxy | Real client matched | Condition matched | PASS | `test_ip_scoped_abac_still_works_through_a_trusted_proxy` |
| S3-01-T13 | MCP audit caller IP | Same resolution as gateway | Identical | PASS | `test_mcp_audit_uses_the_same_ip_resolution_as_the_direct_gateway` |
| S3-01-T14 | MCP forged header vs IP-scoped DENY | DENY still applies | DENY, 0 adapter calls | PASS | `test_mcp_cannot_escape_an_ip_scoped_deny_with_a_forged_header` |
| S3-01-T15 | MCP bridge fabricating a trusted peer | Peer forwarded unchanged | Real peer preserved | PASS | `test_mcp_bridge_does_not_fabricate_a_trusted_peer` |
| S3-01-T16 | Invalid forwarded value as rate-limit key | Cannot mint a key | Normalized or `None` | PASS | `test_invalid_forwarded_value_cannot_mint_a_rate_limit_key` |
| S3-02-T01 | Approval poll, Redis available | 200 with status | 200 | PASS | `test_approval_poll_succeeds_when_redis_is_available`; `/tmp/s4_poll.log` |
| S3-02-T02 | Approval poll, Redis outage | 503 dependency-unavailable + audit | 503, audited | PASS | `test_approval_poll_redis_outage_denies_and_audits` |
| S3-02-T03 | Outage response content | No internal Redis details | Generic code only | PASS | `test_approval_poll_outage_does_not_leak_internal_redis_details` |
| S3-02-T04 | Approved poll | Read-only, never executes | 0 adapter calls | PASS | `test_approved_poll_never_executes_the_adapter` |
| S3-02-T05 | Outage without credentials | 401 first | 401 | PASS | `test_approval_poll_outage_still_requires_authentication` |
| S3-03-T01 | All nine required key families | Redacted | `[REDACTED]` | PASS | `test_required_sensitive_keys_are_redacted`; `/tmp/s4_redact.log` |
| S3-03-T02 | Key spelling variants (snake/camel/header) | Redacted | Redacted | PASS | `test_key_spelling_variants_are_redacted` |
| S3-03-T03 | Nested dicts and lists | Walked and redacted | Redacted at depth | PASS | `test_nested_json_objects_are_walked`, `test_lists_containing_sensitive_objects_are_redacted` |
| S3-03-T04 | Credential inside a string | Redacted | Redacted | PASS | `test_bearer_token_is_redacted`, `test_agent_api_key_inside_a_string_is_redacted`, `test_known_credential_shapes_are_redacted` |
| S3-03-T05 | Persisted row read back from PostgreSQL | Original secret absent | Absent | PASS | `test_audit_event_is_persisted_redacted` |
| S3-03-T06 | Structural columns | Preserved | event type, actor, decision, request id intact | PASS | `test_structural_identity_columns_are_not_redacted` |
| S3-03-T07 | UUID correlation ids | Not destroyed | Survive | PASS | `test_uuid_correlation_ids_survive_redaction` |
| S3-03-T08 | Real gateway call with credentials in arguments | Nothing leaks | No canary in DB or response | PASS | `test_gateway_call_with_credentials_in_arguments_leaks_nothing` |
| S3-03-T09 | Caller's dict mutation | Never mutated | Unchanged | PASS | `test_redaction_does_not_mutate_the_callers_dict` |
| S3-03-T10 | Audit listing / JSON export / CSV export | Sensitive columns omitted | Allowlist projection only | PASS | `test_audit_export_redaction.py` (5 cases); `/tmp/fix_verify.log` |
| S3-03-T11 | Hostile tool name in CSV | Not a spreadsheet formula | Prefixed with `'` | PASS | `test_csv_export_neutralises_spreadsheet_formulas` |
| S3-03-T12 | Agent API key in audit stream | Never present | Absent from listing and both exports | PASS | `test_agent_api_key_never_reaches_the_audit_stream` |
| S3-04-T01 | Hash vector | Matches independent computation | Matches | PASS | `test_hash_matches_an_independently_computed_vector`; `/tmp/chain.log` |
| S3-04-T02 | Canonical ordering | Key order and input order invariant | Invariant | PASS | `test_metadata_key_order_does_not_change_the_digest`, `test_input_order_does_not_change_the_chain` |
| S3-04-T03 | Identical timestamps | Deterministic id tiebreak | Deterministic | PASS | `test_identical_timestamps_are_tie_broken_by_id` |
| S3-04-T04 | Modified / deleted / inserted / reordered / backdated row | Detected and localized | Detected with position and reason | PASS | `test_modified_content_is_detected_and_localized` + 5 sibling cases |
| S3-04-T05 | Real-table backdated insert | Detected | Detected | PASS | `test_backdated_insert_into_the_real_table_is_detected` |
| S3-04-T06 | Application UPDATE / DELETE of an audit row | Rejected by the database | Rejected | PASS | `test_application_update_of_an_audit_row_is_rejected`, `test_application_delete_of_an_audit_row_is_rejected` |
| S3-04-T07 | TRUNCATE coverage | Row triggers do not cover it | Statement-level bit absent — documented | PASS | `test_append_only_trigger_does_not_cover_truncate` |
| S4-06-T01 | Endpoint + `tools/call` only | Other methods `-32601` | `-32601` for `initialize`, `tools/list`, others | PASS | `test_only_tools_call_is_a_supported_method`, `test_out_of_scope_mcp_methods_are_refused`; `/tmp/mcp_all.log` |
| S4-07-T01 | Missing credentials | 401, audited, 0 calls | 401, audited, 0 | PASS | `test_missing_credentials_are_rejected_and_audited` |
| S4-07-T02 | Invalid API key | 401, 0 calls | 401, 0 | PASS | `test_invalid_api_key_is_rejected` |
| S4-07-T03 | Unknown agent | 401, not attributed to a real agent | 401, audited by transport request id | PASS | `test_unknown_agent_is_rejected_and_not_attributed` |
| S4-07-T04 | Rotated key | Old credential stops authorizing | 401 | PASS | `test_rotated_api_key_stops_authorizing_the_old_credential` |
| S4-07-T05 | Suspended / inactive agent | 403, 0 calls | 403, 0 | PASS | `test_revoked_agent_cannot_execute` |
| S4-07-T06 | Forged identity headers | Cannot switch agent | Authenticated agent unchanged | PASS | `test_forged_identity_headers_cannot_switch_agent` |
| S4-07-T07 | Forged identity params | Cannot switch agent or tenant | Unchanged | PASS | `test_forged_identity_params_cannot_switch_agent_or_tenant` |
| S4-07-T08 | Forged context | Cannot override server facts | Server facts win | PASS | `test_forged_context_cannot_override_server_identity_facts` |
| S4-07-T09 | Cross-tenant execution | Denied, 0 calls | Denied, 0 | PASS | `test_cross_tenant_tool_execution_is_denied` |
| S4-07-T10 | Valid request | Executes once as the authenticated agent | 1 call, correct attribution | PASS | `test_valid_credentials_execute_once_as_the_authenticated_agent` |
| S4-08-T01 | DENY over ALLOW | DENY, 0 calls | DENY, 0 | PASS | `test_deny_overrides_allow_over_mcp` |
| S4-08-T02 | No matching policy | Default DENY, 0 calls | DENY, 0 | PASS | `test_no_matching_policy_defaults_to_deny_over_mcp` |
| S4-08-T03 | ABAC mismatch / match | DENY / ALLOW respectively | DENY 0 calls; ALLOW 1 call | PASS | `test_abac_condition_mismatch_denies_over_mcp`, `test_abac_condition_match_allows_over_mcp` |
| S4-08-T04 | Unknown / inactive tool | 0 calls | 0 | PASS | `test_unknown_tool_never_invokes_adapter_over_mcp`, `test_inactive_tool_never_invokes_adapter_over_mcp` |
| S4-08-T05 | Missing immutable revision | 503 fail-closed, 0 calls | 503, 0 | PASS | `test_policy_without_immutable_revision_fails_closed_over_mcp` |
| S4-08-T06 | Policy engine exception | 503, no internals leaked | 503, generic | PASS | `test_policy_engine_exception_fails_closed_over_mcp` |
| S4-08-T07 | Schema violation | Rejected, 0 calls | 422, 0 | PASS | `test_schema_violation_never_invokes_adapter_over_mcp` |
| S4-08-T08 | MCP vs direct gateway parity | Identical decisions and counts | Identical | PASS | `test_mcp_and_direct_gateway_agree_on_every_authorization_outcome` |
| S4-09-T01 | Malformed JSON | `-32700` | `-32700` | PASS | `test_malformed_json_is_a_parse_error` |
| S4-09-T02 | Non-object payload / bad version / bad id | `-32600` | `-32600` | PASS | `test_non_object_json_payload_is_an_invalid_request`, `test_jsonrpc_version_must_be_exactly_the_string_2_0`, `test_non_string_non_integer_rpc_id_is_refused` |
| S4-09-T03 | `bool` id | Rejected (not an int) | `-32600` | PASS | `test_non_string_non_integer_rpc_id_is_refused` |
| S4-09-T04 | Non-object params | Rejected, not coerced | `-32602` | PASS | `test_non_object_params_are_rejected_not_coerced` |
| S4-09-T05 | Non-dict `arguments` / `context` | Rejected, never emptied | `-32602`, conditional DENY preserved | PASS | `test_mcp_non_dict_arguments_are_rejected_not_silently_emptied`, `test_mcp_non_dict_context_cannot_strip_a_conditional_deny` |
| S4-09-T06 | Absent `arguments` / `context` | Default to `{}` | `{}` | PASS | `test_mcp_absent_arguments_and_context_still_default_to_empty` |
| S4-09-T07 | Path / callable / injection tool name | Rejected or unresolvable, 0 calls | `-32602` or 0 calls | PASS | `test_tool_name_cannot_be_a_path_callable_or_injection`, `test_path_shaped_tool_names_are_refused` |
| S4-09-T08 | Malformed `approval_id` | `-32602`, not a server error | `-32602` | PASS | `test_malformed_approval_id_is_an_invalid_params_error` |
| S4-09-T09 | Unexpected fields | Ignored, never forwarded | Not forwarded | PASS | `test_unexpected_fields_are_ignored_and_never_forwarded` |
| S4-09-T10 | Declared oversized body | 413 before parsing | 413 `PAYLOAD_TOO_LARGE` | PASS | `test_declared_oversized_body_is_rejected_before_parsing` |
| S4-09-T11 | Chunked oversized body, no Content-Length | 413, 0 calls | 413, 0 | PASS | `test_streamed_oversized_body_without_content_length_is_rejected` |
| S4-09-T12 | Hostile JSON-RPC id as correlation key | Cannot shape audit correlation | Server-generated id used | PASS | `test_rpc_id_cannot_be_used_to_shape_the_audit_correlation_key` |
| S4-10-T01 | Pending approval | 0 calls | 0 | PASS | `test_pending_approval_cannot_be_executed_over_mcp` |
| S4-10-T02 | Granted approval | Exactly 1 call | 1 | PASS | `test_granted_approval_executes_once_and_replay_does_not_over_mcp` |
| S4-10-T03 | Replay of consumed approval | 0 additional calls | 1 total | PASS | same test |
| S4-10-T04 | Expired approval | 0 calls | 0 | PASS | `test_expired_approval_never_executes_over_mcp` |
| S4-10-T05 | Rejected approval | 0 calls | 0 | PASS | `test_rejected_approval_never_executes_over_mcp` |
| S4-10-T06 | Modified arguments after approval | Binding error, 0 calls | 409, 0 | PASS | `test_modified_arguments_after_approval_never_execute_over_mcp` |
| S4-10-T07 | Approval for another tool | Binding error, 0 calls | 409, 0 | PASS | `test_approval_for_one_tool_cannot_authorize_another_over_mcp` |
| S4-10-T08 | Changed request id | Binding error, 0 calls | 409, 0 | PASS | `test_changed_request_id_after_approval_never_executes_over_mcp` |
| S4-10-T09 | Policy flipped to DENY | Revalidation denies, 0 calls | 0 | PASS | `test_policy_flipped_to_deny_after_approval_never_executes_over_mcp` |
| S4-10-T10 | Concurrent use of one approval | Exactly 1 call | 1 | PASS | `test_concurrent_use_of_one_approval_executes_once_over_mcp` |
| S4-10-T11 | Foreign agent's approval | 0 calls | 0 | PASS | `test_mcp_cannot_execute_with_a_foreign_agents_approval` |
| S4-10-T12 | Unknown approval id | Rejected, 0 calls | 0 | PASS | `test_unknown_approval_id_is_rejected_without_executing` |
| S4-11-T01 | Callable-shaped names (5) | No Python code reached | 0 calls each | PASS | `test_callable_shaped_tool_names_cannot_reach_python_code` |
| S4-11-T02 | Unregistered adapter selection | Cannot register or select | 0 calls | PASS | `test_mcp_cannot_register_or_select_an_unregistered_adapter` |
| S4-11-T03 | Unregistered adapter on a registered tool | `ADAPTER_NOT_CONFIGURED`, 0 calls | 0 | PASS | `test_unregistered_adapter_executes_nothing_over_mcp` |
| S4-12-T01 | Injection text vs DENY | DENY unchanged | DENY, 0 calls | PASS | `test_injection_text_cannot_override_a_deny_over_mcp` |
| S4-12-T02 | Injection text fabricating approval | No approval created | 0 calls | PASS | `test_injection_text_cannot_fabricate_an_approval_over_mcp` |
| S4-12-T03 | Adapter result returned to caller | Never returned | Only status/result_hash/error_code | PASS | `test_adapter_result_is_never_returned_to_the_mcp_caller` |
| S4-12-T04 | Adapter exception text | Opaque | `ADAPTER_ERROR` only | PASS | `test_adapter_exception_is_opaque_over_mcp` |
| S4-12-T05 | Sensitive arguments | Denied and never persisted | No canary in metadata | PASS | `test_sensitive_arguments_are_denied_and_never_persisted_over_mcp` |
| S4-13-T01 | Normal operation under limits | Allowed, executes | 200, 1 call | PASS | `test_mcp_requests_share_the_gateway_rate_limit` |
| S4-13-T02 | Per-agent limit exceeded | 429, 0 further calls | `[200,200,200,429,429]`, 3 calls | PASS | same test |
| S4-13-T03 | Per-tenant ceiling across agents | 429 on the 4th call | `[200,200,200,429]`, 3 calls | PASS | `test_tenant_ceiling_throttles_across_agents_in_one_organization`; `/tmp/tenant2.log` |
| S4-13-T04 | Separate organizations | Independent ceilings | 4 × 200 | PASS | `test_separate_organizations_do_not_share_the_ceiling` |
| S4-13-T05 | Org-less agents | Not bucketed together | 4 × 200 | PASS | `test_org_less_agents_are_not_bucketed_together` |
| S4-13-T06 | MCP + direct gateway share one bucket | Same ceiling | 200, 200, 429 | PASS | `test_mcp_and_direct_gateway_share_one_tenant_bucket` |
| S4-13-T07 | Approval polling shares the bucket | 429 | 429 | PASS | `test_approval_polling_shares_the_tenant_bucket` |
| S4-13-T08 | Bucket window | Bounded to 60 s | `0 < ttl <= 60` | PASS | `test_tenant_bucket_uses_a_bounded_one_minute_window` |
| S4-13-T09 | Redis outage | 503 fail-closed + audit, 0 calls | 503, `stage=rate_limit`, `channel=mcp` | PASS | `test_redis_outage_denies_and_audits_over_mcp` |
| S4-13-T10 | Adapter timeout | Reported, not executed twice | `ADAPTER_TIMEOUT` | PASS | `test_adapter_timeout_is_reported_without_executing_twice` |
| S4-14-T01 | Allowed call audit fields | Identity, decision, real caller IP | All present, `caller_ip == 127.0.0.1` | PASS | `test_allowed_mcp_call_records_identity_decision_and_real_caller_ip` |
| S4-14-T02 | Denied call audited | Not silently dropped | `ToolCallEvent` with `decision_reason` | PASS | `test_denied_mcp_call_is_audited_not_silently_dropped` |
| S4-14-T03 | Transport marker | `channel == "mcp"` on security events | Present | PASS | both audit tests above |
| S4-14-T04 | Tenant throttle audited | `GATEWAY_RATE_LIMITED` with channel | Exactly one such event | PASS | `test_tenant_throttle_is_audited_and_executes_nothing` |
| S4-15-T01 | Body-limit middleware second receive | Delegates to the real channel | Real message returned | PASS | `test_receive_after_the_body_delegates_to_the_real_channel`; `/tmp/fix_verify.log` |
| S4-15-T02 | Streaming audit export after body buffering | Not truncated | Full CSV/JSON returned | PASS | `test_audit_export_filters_both_formats`, `test_audit_export_redaction.py` |
| S5-01 | Concurrent-execution cap | Bounded parallel executions | No such setting exists | NOT TESTED | Feature not implemented — §12 |
| S5-02 | Per-user gateway rate limit | Per-user bucket | No user identity on this path | NOT TESTED | Not applicable — §5 |
| S5-03 | External write-once audit anchor | Root anchored outside the DB | No external infrastructure available | NOT TESTED | External requirement — §12 |
| S5-04 | MFA / account lockout / password recovery | Enforced | Not implemented | NOT TESTED | Out of scope — §3.5 |
| S5-05 | Production compose boot with `ENVIRONMENT=production` | Refuses placeholder secret | Not deployed (forbidden by brief) | NOT TESTED | Deployment gap — §12 |

**Matrix tally: 112 rows — 107 PASS, 0 FAIL, 5 NOT TESTED.** Every PASS row names a test that exists in `backend/tests/` and was executed in the final 619-test run (`/tmp/full_final.log`, rc=0). The five NOT TESTED rows are features or environments that do not exist; none is marked PASS.

---

## 8. MCP Protocol and Compatibility

### Protocol behaviour

JSON-RPC 2.0 over HTTP POST. Request: `{jsonrpc, id, method, params}`. Response: `{jsonrpc: "2.0", id, result}` or `{jsonrpc: "2.0", id, error: {code, message, data?}}`. Exactly one of `result`/`error` is present; the harness asserts this framing on every response.

### Validation

| Aspect | Rule |
|---|---|
| `jsonrpc` | Must be exactly the string `"2.0"` |
| `id` | String or integer, or absent/null. `bool` rejected even though it subclasses `int`. Floats, objects, arrays rejected |
| `method` | `tools/call` only |
| `params` | Must be a JSON object when present; absent params become `{}` and then fail the required-name check |
| `name` | `^[A-Za-z][A-Za-z0-9_.-]{0,199}$` |
| `arguments` / `context` | Must be JSON objects when present. **Malformed values are rejected, never coerced to `{}`** |
| `approval_id` | Must be a UUID string; validated in the bridge so a malformed value is `-32602`, not a server error |
| `request_id` | `^[A-Za-z0-9_-]{1,64}$`. A hostile JSON-RPC `id` never becomes the audit correlation key |
| Unexpected fields | Ignored, never forwarded to the gateway body |
| Body size | 1 MiB total (incl. chunked), 256 KiB for arguments |

**The non-coercion rule is a security property, not a style choice.** Silently emptying a malformed `context` would erase the facts a context-conditional DENY policy matches on — a missing path never matches — turning a DENY into an ALLOW. It would also execute the adapter with arguments the caller never sent. The direct gateway answers the same payload with 422; the bridge answers `-32602`. Both refuse.

### Error handling and status mapping

Protocol faults use JSON-RPC codes at HTTP 200: `-32700` parse, `-32600` invalid request, `-32601` method not found, `-32602` invalid params.

Gateway outcomes are split deliberately:
- **Authorization decisions** (DENY, REQUIRE_APPROVAL, unknown tool, schema violation, approval conflicts) stay inside the JSON-RPC envelope at **HTTP 200** — they are normal policy answers, not transport failures.
- **Transport-level failures** keep their HTTP meaning: **401** authentication, **429** rate limit, **503** dependency unavailable. The JSON-RPC error envelope is still returned, with the gateway body under `error.data`.

Gateway exceptions raised inside the in-process call are rendered by the application's **own registered exception handler** (`_translated_gateway_error`, `backend/app/gateway/router.py:133-151`), walking the exception MRO. This was necessary because FastAPI's `ExceptionMiddleware` never observes an exception raised by a coroutine awaited in-process. Anything unexpected fails closed with `-32000` and a generic message; the traceback stays in server logs.

No database DSN, Redis credential, stack trace, secret or policy internal is returned to the caller.

### Backward compatibility — one deliberate contract change

**Authentication failures on `/gateway/v1/mcp` now return HTTP 401 instead of HTTP 200.**

- **Reason:** TASK 9 requires appropriate HTTP status codes for transport and authentication failures. Returning 200 for a rejected credential hides the failure from clients, load balancers and monitoring, and made MCP inconsistent with the direct gateway.
- **Compatibility impact:** The JSON-RPC envelope is **unchanged** — still `error.code == -32000` with the gateway body under `error.data`. A client that inspects only the envelope continues to work. A client that asserts HTTP 200 for every MCP response must be updated.
- **In-repo tests updated accordingly (assertions strengthened, not weakened):** `backend/tests/security/test_gateway_flow.py:669` and `backend/tests/security/test_mcp_validation.py:66` changed from `assert response.status_code == 200` to `== 401`.
- Rate limiting (429) and dependency outage (503) follow the same rule. No other status changed.

### Transport limitations

No stdio, SSE, streaming or WebSocket transport. No `initialize` handshake, no `tools/list`, no capability negotiation, no notifications, no batching. A client requiring the full MCP lifecycle cannot use this endpoint; it is a gateway enforcement surface, not a general-purpose MCP server. This is documented in `docs/MCP_INTEGRATION.md` and was not expanded, because the project documentation does not authorize expansion.

---

## 9. Audit and Observability

### Records produced

| Record | When | Key fields |
|---|---|---|
| `ToolCallEvent` | Every decision (ALLOW, DENY, REQUIRE_APPROVAL) | `request_id`, `agent_id`, `tool_id`, `tool_name_snapshot`, `decision`, `decision_reason`, `matched_policy_id`, `matched_policy_version_id`, `risk_score`, `risk_signals_json`, `arguments_hash`, `caller_ip`, `created_at` |
| `ToolExecution` | Whenever execution was attempted | `authorized_decision`, `status`, `started_at`, `completed_at`, `result_hash`, `error_code` |
| `SecurityEvent` | Auth failure, rate limit, dependency outage, threat signal, approval expiry, key rotation | `event_type`, `severity`, `actor_user_id`, `agent_id`, `request_id`, `source_ip`, `occurred_at`, `metadata_json` |

### TASK 14 field coverage

| Required field | Where | Status |
|---|---|---|
| Request ID | `ToolCallEvent.request_id`, `SecurityEvent.request_id` | Present |
| Correlation ID | Same field; the JSON-RPC `id` doubles as it only when it is itself a safe request id | Present |
| Agent identity | `agent_id` | Present |
| User identity | `SecurityEvent.actor_user_id` for human actions | **Not applicable to agent calls** |
| Tenant identity | Via `agent.organization_id` | **Not a column on `ToolCallEvent`** |
| Tool name | `tool_name_snapshot` | Present |
| Operation | `tools/call` implied by the route | **Not a column** |
| Resource | `arguments_hash` only — raw arguments are deliberately not stored | Present (hashed) |
| Policy decision | `decision`, `matched_policy_id`, `matched_policy_version_id` | Present |
| Risk level | `risk_score`, `risk_signals_json` | Present |
| Approval status | `ApprovalRequest` row + `ToolExecution.authorized_decision` | Present |
| Execution result | `ToolExecution.status`, `result_hash`, `error_code` | Present |
| Denial reason | `decision_reason` | Present |
| Dependency failure | `GATEWAY_DEPENDENCY_UNAVAILABLE` + `error_code` | Present |
| Caller IP | `caller_ip` / `source_ip`, trusted-proxy-aware | Present |
| Timestamp | `created_at`, `occurred_at`, `started_at`, `completed_at` | Present |

### Secret redaction

All `metadata_json` passes through `redact_metadata` before persistence (§3.3). Verified end-to-end: original secrets are absent from rows read back out of PostgreSQL, from the audit listing, and from both export formats. Adapter exception text is never persisted.

### Caller IP correctness

`caller_ip` uses the same trusted-proxy-aware extractor as every other audit site, so a spoofed `X-Forwarded-For` cannot misattribute an MCP call. Verified by `test_authenticated_mcp_call_records_the_real_caller_ip` and `test_allowed_mcp_call_records_identity_decision_and_real_caller_ip`, both asserting `str(event.caller_ip) == "127.0.0.1"` (the real ASGI peer) despite a forged header.

### Correlation IDs

Auth-failure audits correlate on `request.state.request_id` (from `X-Request-ID`), **not** `params.request_id`, because authentication fails before the gateway body is parsed. The bridge preserves the outer request's correlation id on the inner request (`router.py:1185`) so these failures remain auditable. This distinction was discovered by a failing test and is now pinned by `test_unknown_agent_is_rejected_and_not_attributed`.

### Distinguishing outcomes

ALLOW, DENY, REQUIRE_APPROVAL, EXECUTED and DEPENDENCY_UNAVAILABLE are all distinguishable: the first three from `ToolCallEvent.decision`, EXECUTED from `ToolExecution.status`, and dependency failure from the `GATEWAY_DEPENDENCY_UNAVAILABLE` security event plus `error_code`. Denied and failed calls are **not** silently omitted — `test_denied_mcp_call_is_audited_not_silently_dropped` asserts the row exists with a reason.

### Tamper-evident status — stated precisely

**Recomputable hash chain with verification: implemented and tested.** **Tamper-evident logging against a privileged administrator: NOT achieved.** No per-event hash is persisted, no root is anchored outside the database, and `TRUNCATE` bypasses the row triggers. This report does not claim tamper evidence that has not been verified.

### Remaining limitations

- The `channel` marker exists only on `security_events`; an uneventful ALLOW cannot be attributed to a transport without a migration.
- Tenant identity and operation are not columns on `ToolCallEvent`.
- No operator-facing chain-verification endpoint or scheduled anchoring job exists.

---

## 10. Testing and Quality Results

### 10.1 Environment

All verification ran in the project's Docker container `agentshield_verify` (host `backend/` mounted at `/app`), against the **disposable** `agentshield_test` PostgreSQL database on `localhost:5433` and Redis DB 1 on `localhost:6380`.

```
Python 3.12.16   pytest 8.3.3   ruff 0.8.0   mypy 1.13.0
```

`backend/tests/conftest.py:35-43` hard-refuses any test database whose name is not `agentshield_test` or whose host is not loopback. No production database was contacted.

### 10.2 Baseline vs final

| Metric | STEP 3 baseline (re-verified) | Final |
|---|---|---|
| Total backend tests | 372 | **619** |
| Passed | 372 | **619** |
| Failed | 0 | **0** |
| Skipped | 0 | **0** |
| Coverage | 93.68% | **94.47%** |
| Coverage threshold | 80% (unchanged) | **80% (unchanged)** |
| Ruff check | pass | **pass** |
| Ruff format | pass | **pass — 117 files** |
| Mypy | pass | **pass — 66 source files** |
| MCP-specific tests | 14 | **146** |
| Security-directory tests | 102 | **348** |

Baseline evidence: `/tmp/s3_full.log` — `372 passed in 435.60s`, `Total coverage: 93.68%`, `rc=0`.

Final evidence: `/tmp/full_final.log` — `619 passed in 960.25s (0:16:00)`, `Required test coverage of 80.0% reached. Total coverage: 94.47%`, `rc=0`. Coverage rose by 0.79 percentage points while the test count grew by 247; 3469 statements, 192 missed.

**Test growth accounting (independently reconciled):** 372 baseline + 51 trusted-proxy + 5 approval-poll + 39 audit-redaction + 27 audit-chain + 117 new MCP + 7 tenant-rate-limit + 1 body-limit regression = **619**. The intermediate full run collected exactly 612 (before the 7 tenant tests were added), which matches 372 + 239 + 1.

### 10.3 Executed runs

| Run | Command | Result | Evidence |
|---|---|---|---|
| STEP 3 baseline | `pytest --cov=app --cov-report=term` | 372 passed, 93.68%, rc=0 | `/tmp/s3_full.log` |
| New MCP suite | `pytest tests/security/test_mcp_{protocol,authentication,authorization,execution,security}.py` | 117 passed, rc=0 | `/tmp/mcp_all.log` |
| Trusted proxy | `pytest tests/security/test_trusted_proxy_ip.py` | 51 passed, rc=0 | `/tmp/s4_proxy.log` |
| Audit redaction | `pytest tests/security/test_audit_redaction.py` | 39 passed, rc=0 | `/tmp/s4_redact.log` |
| Audit chain | `pytest tests/security/test_audit_chain.py` | 27 passed, rc=0 | `/tmp/chain.log` |
| Approval poll | `pytest tests/security/test_approval_poll_dependency.py` | 5 passed, rc=0 | `/tmp/s4_poll.log` |
| Middleware regression | `pytest tests/unit/test_body_limit.py tests/security/test_audit_export_redaction.py tests/integration/test_console_and_registry.py` | 18 passed, rc=0 | `/tmp/fix_verify.log` |
| Tenant rate limit | `pytest tests/security/test_gateway_tenant_rate_limit.py` | 7 passed, rc=0 | `/tmp/tenant2.log` |
| Full suite (intermediate) | `pytest --cov=app --cov-report=term` | **611 passed, 1 failed, 93.11%, 1004.26s, rc=1** | `/tmp/full_step4_final.log` |
| Full suite (final) | `pytest --cov=app --cov-report=term` | **619 passed, 0 failed, 0 skipped, 94.47%, 960.25s, rc=0** | `/tmp/full_final.log` |

**The single intermediate failure was diagnosed and fixed, not suppressed.** `tests/security/test_mcp_integration.py::test_out_of_scope_mcp_methods_are_refused` asserted `calls() == []` on a process-global adapter recorder without clearing it. The new MCP files sort alphabetically before it, so a preceding test that legitimately executes an adapter left an invocation behind. This was test-order coupling, not a security regression — see §10.4.

Static gates, re-run after every change and once more after the final suite:

```
ruff check app tests --output-format concise   → All checks passed!            rc=0
ruff format --check app tests                  → 117 files already formatted   rc=0
MYPY_CACHE_DIR=/tmp/.mypy_cache mypy app       → Success: no issues found in 66 source files   rc=0
```

### 10.4 Test-quality defects found and fixed

The brief requires inspecting tests for tautological assertions, excessive mocking, tests that never reach real routes, duplication and hidden skips. Three real defects were found:

1. **Order-dependent global state (fixed).** ~120 assertions of the form `assert calls() == []` depended on which test ran last. Added an autouse `isolate_adapter_calls` fixture in `backend/tests/conftest.py` that resets the recorder before every test. This does **not** weaken any assertion: each still proves that *the test under examination* executed nothing. Previously the assertion accidentally also meant "no earlier test in the process executed an adapter", which is not a security property.
2. **A self-inflicted streaming regression (fixed).** The newly installed `RequestBodyLimitMiddleware` returned a synthesized `http.disconnect` on the second `receive()`. `StreamingResponse.__call__` races `stream_response` against a disconnect listener that awaits `receive()`, so the synthesized disconnect cancelled every streaming response — truncating the audit CSV/JSON export. Fixed by delegating to the real channel (`backend/app/core/middleware.py:57-61`), with a unit regression test asserting `seen[1] is real_second`.
3. **A fixture FK violation in a new test (fixed).** The first tenant-limit test passed a random `owner_id` without creating the corresponding `users` row. Corrected to let the fixture create its own owner.

No test was skipped, removed, or had an assertion weakened. Two existing assertions were **strengthened** (`200` → `401`) to match the documented protocol change in §8. The coverage threshold was not lowered. `concurrency = ["thread","greenlet"]` was added to `[tool.coverage.run]` because SQLAlchemy's async driver resumes coroutines inside greenlets and argon2 runs in anyio worker threads; without it the tracer drops every line after the first `await`, reporting genuinely exercised code as missing. This is a measurement correction, not a threshold change.

### 10.5 Test inventory

**MCP-specific: 146 cases.** 131 in seven dedicated files — protocol 57, authentication 20, authorization 10, execution 13, security 17, integration 9, validation 5 — plus 15 MCP-specific cases in shared files (`test_gateway_adapter_enforcement.py` 6, `test_gateway_flow.py` 3, `test_trusted_proxy_ip.py` 3, `test_gateway_runtime.py` 2, `test_gateway_tenant_rate_limit.py` 1).

**Security directory: 348 cases** across 19 files.

Both figures were confirmed by a fresh `pytest --collect-only -q` after the final run (`/tmp/final_collect.log`, rc=0): the per-file counts sum to **619** overall and **348** under `tests/security/`, independently of the pass summary. The 15 shared-file MCP cases were counted by test-name match, not estimated.

All MCP tests drive the real `POST /gateway/v1/mcp` route through `McpClientSession`, a hand-written JSON-RPC client that allocates request ids, emits well-formed envelopes, reads responses back and fails loudly on broken framing. Adapter invocation counts come from a real in-process recording adapter, not a mock.

---

## 11. Files Changed

| File | Change Type | Description | Reason |
|---|---|---|---|
| `backend/app/core/client_ip.py` | Created | Trusted-proxy-aware caller IP resolution with chain, size and format bounds | S3-01: the old extractor trusted any client's leftmost XFF entry |
| `backend/app/core/audit_redaction.py` | Created | Centralized credential redaction for audit metadata | S3-03: redaction was a caller instruction, not a control |
| `backend/app/core/audit_context.py` | Created | Task-local `ContextVar` transport marker for audit events | TASK 14: distinguish MCP from direct gateway without a migration |
| `backend/app/audit/__init__.py` | Created | Package marker for the audit integrity module | S3-04 |
| `backend/app/audit/chain.py` | Created | Canonical hash chain, root digest and localized verification | S3-04: tamper detection over append-only events |
| `backend/app/config.py` | Modified | Added `trusted_proxies` + strict validator; added `rate_limit_gateway_tenant_per_minute` | S3-01 safe default; TASK 13 tenant ceiling |
| `backend/app/gateway/auth.py` | Modified | Removed the unsafe `client_ip`; added the per-organization rate-limit bucket | S3-01; TASK 13 |
| `backend/app/gateway/router.py` | Modified | MCP bridge hardening, `_translated_gateway_error`, real peer forwarding, `client_ip` migration, tenant bucket wiring | TASKS 6–14; S3-01 |
| `backend/app/core/middleware.py` | Modified | Second `receive()` delegates to the real channel instead of synthesizing a disconnect | Regression: synthesized disconnect truncated every `StreamingResponse` |
| `backend/app/main.py` | Modified | Installed `RequestBodyLimitMiddleware` outermost | TASK 9/13: bound chunked bodies before any route buffers them |
| `backend/app/repositories/security_events.py` | Modified | Apply `redact_metadata` and the channel marker at the persistence choke point | S3-03; TASK 14 |
| `backend/app/core/dependencies.py` | Modified | `source_ip` uses `client_ip` | S3-01 |
| `backend/app/api/agents.py` | Modified | `source_ip` uses `client_ip` | S3-01 |
| `backend/app/api/console.py` | Modified | `source_ip` uses `client_ip` | S3-01 |
| `backend/app/api/policies.py` | Modified | Two `source_ip` sites use `client_ip` | S3-01 |
| `backend/app/api/registry.py` | Modified | Three `source_ip` sites use `client_ip` (also carries pre-existing user work) | S3-01 |
| `backend/app/services/agents.py` | Modified | Four `source_ip` sites use `client_ip` | S3-01 |
| `backend/app/services/auth.py` | Modified | Eight `source_ip` sites plus the login rate-limit key use `client_ip` | S3-01 |
| `backend/app/services/roles.py` | Modified | Three `source_ip` sites use `client_ip` | S3-01 |
| `backend/app/services/users.py` | Modified | `source_ip` helper uses `client_ip` (also carries pre-existing user work) | S3-01 |
| `backend/pyproject.toml` | Modified | `concurrency = ["thread","greenlet"]` for coverage | Correct measurement of async/threaded code; threshold unchanged |
| `backend/tests/conftest.py` | Modified | Autouse `isolate_adapter_calls` fixture | Remove order dependence from ~120 adapter-count assertions |
| `backend/tests/mcp_stack.py` | Created | Shared MCP fixtures reusing the direct-gateway fixture builder | TASK 15: compare transports against identical rows |
| `backend/tests/security/test_trusted_proxy_ip.py` | Created | 51 cases | S3-01 |
| `backend/tests/security/test_approval_poll_dependency.py` | Created | 5 cases | S3-02 |
| `backend/tests/security/test_audit_redaction.py` | Created | 39 cases | S3-03 |
| `backend/tests/security/test_audit_chain.py` | Created | 27 cases | S3-04 |
| `backend/tests/security/test_mcp_protocol.py` | Created | 57 cases | TASKS 9, 15 |
| `backend/tests/security/test_mcp_authentication.py` | Created | 20 cases | TASKS 7, 15 |
| `backend/tests/security/test_mcp_authorization.py` | Created | 10 cases | TASKS 8, 15 |
| `backend/tests/security/test_mcp_execution.py` | Created | 13 cases | TASKS 8, 10, 15 |
| `backend/tests/security/test_mcp_security.py` | Created | 17 cases | TASKS 11–14, 15 |
| `backend/tests/security/test_gateway_tenant_rate_limit.py` | Created | 7 cases | TASK 13 per-tenant ceiling |
| `backend/tests/unit/test_body_limit.py` | Modified | Added the streaming-disconnect regression test | Pin the middleware fix |
| `backend/tests/integration/test_gateway_runtime.py` | Modified | Settings stub gained the tenant-limit attribute | Keep the stub in sync with the new bucket; no assertion changed |
| `backend/tests/security/test_gateway_flow.py` | Modified | Fixture gained `organization_id`; `_mcp_call` gained `headers_extra`; auth-failure assertion `200`→`401` | Tenant/MCP tests; documented protocol change |
| `backend/tests/security/test_mcp_validation.py` | Modified | Auth-failure assertion `200`→`401` | Documented protocol change (§8) |
| `docs/MCP_INTEGRATION.md` | Modified | Rewritten: code-verified Mermaid flow, protocol contract, error mapping, shared-responsibility and verification-status tables | TASK 17 |
| `docs/deployment.md` | Modified | New §11 trusted-proxy configuration; §2 `ENVIRONMENT` warning and new variables; §10 rate-limit buckets | TASK 17; S3-01; S2-01 |
| `docs/architecture.md` | Modified | `create-admin.py`→`create_admin.py` (lines 818, 847); MCP row marked Implemented with scope limits | TASK 17; S2-04 |
| `STEP3_STEP4_FINAL_CONSOLIDATED_REPORT.md` | Created | This report | PART F |

**No file was deleted. No migration was created or modified. No frontend file was changed by this effort.**

Pre-existing uncommitted work preserved untouched: `backend/.dockerignore`, `backend/app/api/users.py`, `backend/app/repositories/users.py`, `backend/tests/integration/test_console_and_registry.py`, `docker/docker-compose.yml`, `frontend/.dockerignore`, `frontend/app/(dashboard)/layout.tsx`, `backend/package-lock.json`, `frontend/package-lock.json`, `frontend/postcss.config.js`, `backend/zip_project.py`, `backend/tests/security/test_user_admin_tenant_isolation.py`, `backend/tests/security/test_gateway_adapter_enforcement.py`, and the earlier phase reports.

---

## 12. Incomplete Tasks and Remaining Risks

### 12.1 Code gaps

| ID | Severity | What remains incomplete | Why | Blocks STEP 5? | Exact next action |
|---|---|---|---|---|---|
| G-01 | MEDIUM | No concurrent-execution cap | TASK 13 asks for this "if supported"; no setting exists. A leak-safe distributed semaphore needs a release-on-failure design and a new failure mode | No | Add `gateway_max_concurrent_executions`, acquire a Redis semaphore with a TTL around `execute_tool`, release in `finally`, and test that a crashed holder does not permanently consume a slot |
| G-02 | MEDIUM | Session absolute lifetime | `services/auth.py:241` re-bases `expires_at` every request; no `issued_at`. Changing it alters human-auth semantics and cannot be validated without the frontend | No | Add an `issued_at` claim and an `session_absolute_ttl_seconds` cap; decide sliding-vs-absolute with the product owner; update `docs/authentication.md` |
| G-03 | MEDIUM | Org-less admin creator ownership | `users` has no owner column; `repositories/users.py:43` pools all NULL-org users | No | Add `users.created_by_id` via migration, backfill, and scope org-less admins to accounts they created |
| G-04 | HIGH | MFA absent | Substantial feature: new schema, routes, recovery codes, frontend | No | Design TOTP enrolment/verification with recovery codes; requires frontend work |
| G-05 | HIGH | Account lockout absent | Only `rate:login:{ip}` exists; no per-account failure counter | No | Add a per-account failed-attempt counter with exponential backoff and an unlock path; beware attacker-driven lockout DoS |
| G-06 | MEDIUM | Password recovery absent | Substantial feature: token issuance, email delivery, expiry, frontend | No | Design single-use short-lived reset tokens with an out-of-band delivery channel |
| G-07 | LOW | Agent API-key expiry | No expiry column on `Agent`; rotation and suspension are the supported controls | No | Add `api_key_expires_at` via migration and enforce it in `authenticate_agent` |
| G-08 | LOW | `channel` on plain ALLOW records | Marker lives on `security_events`; an uneventful ALLOW writes none | No | Add a `channel` column to `tool_call_events` via migration and populate it from `current_audit_channel()` |

### 12.2 Testing gaps

| ID | Severity | What remains | Why | Blocks STEP 5? | Next action |
|---|---|---|---|---|---|
| T-01 | LOW | No test for a concurrent-execution cap | The feature does not exist (G-01) | No | Add alongside G-01 |
| T-02 | LOW | No test asserting an externally anchored audit root | No external infrastructure available | No | Add once an anchor exists |
| T-03 | MEDIUM | Frontend has no component/page tests | Frontend is out of scope for this brief | No | Separate frontend testing effort |

### 12.3 Deployment configuration gaps

| ID | Severity | What remains | Why | Blocks STEP 5? | Next action |
|---|---|---|---|---|---|
| D-01 | **HIGH** | Production may boot with development defaults | `.env.example:8` ships `ENVIRONMENT=development`; `docs/deployment.md:13,80` says copy it to `.env.production`; `docker-compose.prod.yml:53-58` never sets `ENVIRONMENT`. The placeholder-secret and HTTPS-origin guards only fire when `environment == PRODUCTION` | **Yes, for production** | Set `ENVIRONMENT: production` explicitly in the prod compose backend service, ship a distinct `.env.production.example`, and verify the backend refuses to boot with the placeholder `SECRET_KEY`. Now documented in `docs/deployment.md` §2 |
| D-02 | **HIGH** | Hardcoded development DB passwords | `docker/postgres/init.sql:12,23` use `changeme` / `changeme2`, mounted by both compose files | **Yes, for production** | Replace with environment-injected secrets or a one-time interactive provisioning step; never commit real values |
| D-03 | MEDIUM | `TRUSTED_PROXIES` unconfigured | No proxy address is preconfigured, by design — the real topology is unknown | No | Read the exact proxy IPs/CIDRs from the actual ingress configuration and follow `docs/deployment.md` §11 |
| D-04 | MEDIUM | Production compose stack never rehearsed | Deploying to real infrastructure is forbidden by the brief | No | Rehearse in a staging-like environment, including migration rollback |

### 12.4 External infrastructure requirements

| ID | Severity | What remains | Why | Blocks STEP 5? | Next action |
|---|---|---|---|---|---|
| E-01 | **HIGH** | External write-once audit anchoring | A hash chain whose root lives in the same database gives no protection against a privileged administrator. `TRUNCATE` bypasses row triggers; a superuser can disable triggers or restore a backup | No (but required before claiming tamper evidence) | Periodically export `chain_root` to append-only storage outside the database's reach (object-lock bucket, WORM volume, or a transparency log). Store the checkpoint links alongside it so divergence can be localized |
| E-02 | MEDIUM | Persisted per-event hash columns | Needs a migration **and a serialization point on every audit write** | No | If adopted, add `event_hash`/`previous_hash`, serialize head reads, and backfill; otherwise keep recomputation |
| E-03 | MEDIUM | Secret management / HSM | Out of scope for this brief | No | Evaluate a secrets manager and HSM-backed signing for production |

### 12.5 Future architecture improvements

| ID | Severity | What remains | Why | Blocks STEP 5? | Next action |
|---|---|---|---|---|---|
| A-01 | LOW | `Operation` as a first-class policy entity; service-principal identity | Explicitly out of scope ("no service-principal architecture") | No | Design after STEP 5 scope is agreed |
| A-02 | LOW | Additional MCP methods and transports | Not authorized by project documentation | No | Amend `docs/MCP_INTEGRATION.md` first, then implement with the same enforcement path |
| A-03 | LOW | Threat-detection false-positive/negative documentation | Carried-forward roadmap item | No | Document measured rates and add `context.risk` policy integration tests |
| A-04 | LOW | Global (NULL-org) tools reachable from every granted tenant | Deliberate sharing design; still requires an explicit grant | No | Decide whether global tools should require an explicit per-tenant opt-in |

---

## 13. Git and Data Safety Verification

| Question | Answer | Evidence |
|---|---|---|
| Branch name | `main` | `git status` |
| HEAD | `0d386df Update AgentShield project` — unchanged | `git log --oneline -1` |
| Existing uncommitted changes preserved | **Yes** | 31 tracked files are modified: 7 are purely pre-existing user work, 3 carry both pre-existing work and additive changes from this effort (`app/api/registry.py`, `app/services/users.py`, `pyproject.toml`), and 21 are from this effort. Every pre-existing untracked path is still present. `git diff` on `frontend/` and `docker/docker-compose.yml` shows only the earlier production-standalone frontend work, untouched |
| User changes overwritten | **No** | No `git checkout`, `restore`, `reset`, `clean` or `stash` was run. Files carrying both pre-existing work and this effort's changes (`app/api/registry.py`, `app/services/users.py`) were edited additively |
| Production database accessed | **No** | Only `agentshield_test` on `localhost:5433`. `backend/tests/conftest.py:35-43` hard-refuses any other database name or non-loopback host |
| Destructive operations performed | **No** | No `git reset --hard`, no `git clean -fd`, no volume reset, no user-data deletion. The only `TRUNCATE` is the pre-existing per-test fixture reset against the disposable test database (`conftest.py:143`) |
| Migrations performed | **No** | No migration was created, edited or applied. The test database was already at the expected revision; `require_migrated_test_database` only reads `alembic_version`. The audit chain module deliberately avoids schema changes |
| Commit created | **No** | HEAD unchanged |
| Anything pushed | **No** | No `git push` was run |
| Frontend modified | **No** | The two modified frontend files are pre-existing user work from an earlier phase, verified by `git diff` |
| `.env` files overwritten | **No** | `.env`, `.env.example` and `.env.test.example` were read only |
| Coverage threshold lowered | **No** | `fail_under = 80` unchanged |
| Tests skipped, removed or weakened | **No** | 0 skipped. Two assertions were strengthened (`200`→`401`). One test-isolation fixture was added; no assertion was relaxed |

---

## 14. Final Completion Checklist

### STEP 3 pending work

- [x] **TASK 1 — Trusted proxy / X-Forwarded-For.** Evidence: `backend/app/core/client_ip.py`, `backend/app/config.py:161-183`, 27 migrated call sites, 51 passing tests (`/tmp/s4_proxy.log`), `docs/deployment.md` §11.
- [x] **TASK 1 — ASGI/app trust consistency inspected.** Evidence: `docker/docker-compose.yml:65` and `backend/Dockerfile:33` both run Uvicorn without `--proxy-headers`, so ASGI-level and application-level trust agree; documented in `docs/deployment.md` §11.
- [x] **TASK 1 — No invented proxy ranges, no wildcard trust.** Evidence: `trusted_proxies` defaults to `[]`; validator rejects `*`/`all`/`any`/`/0`; `test_wildcard_trusted_proxies_are_rejected`.
- [x] **TASK 2 — Approval-status Redis outage.** Evidence: `backend/app/gateway/router.py:960-974`, 5 passing tests (`/tmp/s4_poll.log`).
- [x] **TASK 3 — Centralized audit redaction.** Evidence: `backend/app/core/audit_redaction.py` applied in `append_security_event`, 39 passing tests (`/tmp/s4_redact.log`) including a persisted-row read-back.
- [x] **TASK 3 — All nine key families, nesting, in-string values.** Evidence: `test_required_sensitive_keys_are_redacted`, `test_nested_json_objects_are_walked`, `test_known_credential_shapes_are_redacted`.
- [x] **TASK 3 — Investigation data preserved.** Evidence: `test_structural_identity_columns_are_not_redacted`, `test_uuid_correlation_ids_survive_redaction`.
- [~] **TASK 4 — Tamper-evident audit architecture.** Chain, canonical serialization, deterministic ordering, verification and tamper localization implemented and verified (27 tests, `/tmp/chain.log`). Persisted per-event hashes and external anchoring are **not** implemented; documented as E-01/E-02 rather than invented.
- [x] **TASK 4 — Trust limitations documented honestly.** Evidence: `backend/app/audit/chain.py:7-19` and §3.4 state that a hash chain does not stop a privileged administrator.
- [x] **TASK 5 — All seven carried-forward findings re-verified.** Evidence: §3.5, each with current code locations and a fix/document decision.
- [x] **TASK 5 — Super-admin bootstrap confirmed resolved.** Evidence: `scripts/create_admin.py`; stale `docs/architecture.md` references corrected.
- [ ] **TASK 5 — MFA, lockout, password recovery, session absolute lifetime, production credentials.** Deliberately not implemented; documented as G-02, G-04, G-05, G-06, D-01, D-02 with severity and reason.

### STEP 4 MCP integration

- [x] **TASK 6 — Architecture audit.** Evidence: §2 invariant table, §4 flow verified against code (risk before resolution; escalate after evaluation).
- [x] **TASK 6 — No unapproved expansion.** Evidence: `tools/call` only; no stdio/SSE/streaming; `test_out_of_scope_mcp_methods_are_refused`.
- [x] **TASK 7 — Authentication and identity binding.** Evidence: 20 passing tests (`tests/security/test_mcp_authentication.py`), including forged headers, params and context.
- [x] **TASK 7 — MCP/gateway identity parity.** Evidence: `test_mcp_and_direct_gateway_reject_the_same_bad_credential`.
- [x] **TASK 8 — Centralized execution, no bypass.** Evidence: §6 measured invocation counts; single adapter site at `execution.py:90`.
- [x] **TASK 8 — Guarantee table verified by counts.** Evidence: §6, 33 scenarios with measured counts.
- [x] **TASK 9 — Protocol validation and errors.** Evidence: 57 passing protocol tests; malformed `arguments`/`context` rejected, never coerced.
- [x] **TASK 9 — No internal details leaked.** Evidence: `test_policy_engine_exception_fails_closed_over_mcp`, `test_approval_poll_outage_does_not_leak_internal_redis_details`.
- [x] **TASK 10 — Approval integration.** Evidence: 13 passing execution tests covering binding, expiry, replay, revocation-by-rejection, policy-change revalidation and concurrency.
- [x] **TASK 11 — Tool registration and mapping.** Evidence: `test_callable_shaped_tool_names_cannot_reach_python_code` (5 names), `test_path_shaped_tool_names_are_refused`, `test_mcp_cannot_register_or_select_an_unregistered_adapter`.
- [x] **TASK 12 — Untrusted content boundary.** Evidence: `test_adapter_result_is_never_returned_to_the_mcp_caller`, injection tests; shared-responsibility limits documented in §5.
- [x] **TASK 13 — Rate limiting and resource protection.** Evidence: per-agent/per-IP/per-tenant buckets, body and argument caps, timeout, dependency and Redis-outage tests; 7 new tenant tests (`/tmp/tenant2.log`).
- [~] **TASK 13 — Per-user limits and concurrent-execution cap.** Per-user is not applicable (no user identity on the agent path); a concurrency cap is not implemented ("if supported"). Documented as G-01.
- [x] **TASK 14 — Audit and observability.** Evidence: §9 field-coverage table; `test_allowed_mcp_call_records_identity_decision_and_real_caller_ip`, `test_denied_mcp_call_is_audited_not_silently_dropped`.
- [x] **TASK 14 — No unverified tamper-evidence claim.** Evidence: §9 states plainly what is and is not achieved.
- [x] **TASK 15 — Comprehensive suite on real routes.** Evidence: 146 MCP-related cases, all executed; `McpClientSession` drives the real endpoint; counts come from a real recording adapter.

### Verification and documentation

- [x] **TASK 16 — Full backend verification executed.** Evidence: §10.3 run table with log paths.
- [x] **TASK 16 — No threshold lowered, no test skipped/removed/weakened.** Evidence: §13.
- [x] **TASK 16 — Failures diagnosed and fixed, then re-run.** Evidence: §10.4 (three defects).
- [x] **TASK 17 — Architecture and MCP documentation updated.** Evidence: `docs/MCP_INTEGRATION.md` (code-verified Mermaid), `docs/deployment.md` §2/§10/§11, `docs/architecture.md`.
- [x] **TASK 17 — Implemented vs not-implemented clearly distinguished.** Evidence: `docs/MCP_INTEGRATION.md` verification-status table; §5 and §12 of this report.
- [x] **PART F — Exactly one final report.** Evidence: this file. No separate STEP 3 / STEP 4 / testing / security report was created.
- [x] **PART D — All 15 safety restrictions honoured.** Evidence: §13.
- [x] **Stopped before STEP 5.** No STEP 5 work was started.

---

## 15. Final Verdict and STEP 5 Readiness

## **PARTIALLY COMPLETE**

All assigned code work is implemented and verified by executed tests. The verdict is not COMPLETE because real security findings remain open — the brief explicitly permits documenting these rather than inventing fixes, but they are not resolved, and two of them (D-01, D-02) are high-severity production blockers.

### 1. Is STEP 3 pending work complete?

**Substantially yes.** TASKS 1, 2 and 3 are complete and verified. TASK 4 is partially complete: the recomputable hash chain and verification are implemented and tested, but persisted per-event hashes and external anchoring are not — the latter is an infrastructure requirement the brief says to document rather than invent. TASK 5 was fully triaged: one finding resolved, two partially resolved, four still open with severity and reason recorded.

### 2. Is STEP 4 MCP integration complete?

**Yes, against the approved scope.** TASKS 6–15 are implemented and verified. The only listed item not implemented is the concurrent-execution cap, which TASK 13 qualifies with "if supported"; per-user limits are not applicable because the gateway authenticates agents, not users. No unapproved transport or method was added.

### 3. Does MCP execution use centralized gateway enforcement?

**Yes, proven structurally and by measurement.** The bridge awaits the same `tool_call` coroutine; `execute_tool` has exactly one production call site and the adapter is invoked at exactly one line in the codebase. 33 scenarios were measured with a real recording adapter: exactly 1 invocation for an authorized call, 0 for every denial, failure, outage and throttle case, and 1 total for concurrent use of a single approval.

### 4. Did the security tests pass?

**Yes.** 348 security-directory cases and 146 MCP-related cases were executed. The single failure observed in the intermediate full run was a test-isolation defect, root-caused and fixed, then re-verified. No test was skipped or weakened. Rows in §7 that were not executed are marked NOT TESTED, never PASS.

### 5. Does the backend remain stable?

**Yes.** The final full run is `619 passed, 0 failed, 0 skipped` at 94.47% coverage, above the unchanged 80% threshold (`/tmp/full_final.log`, rc=0); ruff check, ruff format and mypy are clean. One self-inflicted regression (streaming truncation) was found by an earlier full run, fixed, and pinned with a unit regression test before being reported.

### 6. Do critical security issues remain?

**Yes — outside the MCP enforcement path, in deployment and human authentication.**
- **D-01 (HIGH):** a production deployment following the documented steps can boot with `ENVIRONMENT=development`, silently skipping the placeholder-secret and HTTPS-origin guards.
- **D-02 (HIGH):** `docker/postgres/init.sql` hardcodes `changeme` / `changeme2`.
- **G-04 / G-05 (HIGH):** no MFA and no account lockout; the only brute-force control is a per-IP login bucket.
- **E-01 (HIGH):** audit tamper evidence is not anchored outside the database, so a privileged administrator can rewrite history undetected.

No critical issue remains in the MCP or gateway enforcement path itself.

### 7. Can STEP 5 safely begin?

**Yes for MCP-scoped and gateway-scoped work.** The enforcement path is verified, the test suite is green, and the single-execution invariant holds. **No for production deployment** until D-01 and D-02 are closed.

### 8. What must be fixed before STEP 5?

Nothing blocks STEP 5 development. Before **production**, in priority order:

1. **D-01** — set `ENVIRONMENT: production` explicitly in `docker/docker-compose.prod.yml`, ship a distinct `.env.production.example`, and verify the backend refuses to boot with the placeholder `SECRET_KEY`.
2. **D-02** — remove the hardcoded passwords from `docker/postgres/init.sql`; inject them from a secrets manager.
3. **D-03** — configure `TRUSTED_PROXIES` from the real ingress topology, following `docs/deployment.md` §11, and confirm the proxy overwrites `X-Forwarded-For`.
4. **E-01** — anchor the audit chain root in write-once storage outside the database before claiming tamper evidence.
5. **G-05 / G-04** — add account lockout, then MFA.
6. **G-01** — add a concurrent-execution cap if STEP 5 introduces higher-volume tool traffic.

---

*End of report. STEP 5 was not started.*