# STEP 5 — GitHub Integration: Final Report

**Project:** AgentShield — Autonomous AI Agent Permission Firewall
**Scope:** STEP 5 (GitHub Integration), PART A–Q
**Branch / HEAD:** `main` @ `0d386df` (nothing committed or pushed)
**Date:** 2026-11-15
**Verdict (see §30):** STEP 5 COMPLETE WITH DOCUMENTED EXTERNAL SETUP

> Evidence policy: every claim below is backed by code inspection or an automated
> run. GitHub is exercised **only with mocked API responses**; **real GitHub API
> integration has NOT been verified**. No credentials were invented, no production
> database was touched, and no existing test, assertion, or security control was
> weakened.

---

## 1. Executive Summary

STEP 5 adds a secure, production-oriented GitHub integration to AgentShield without
creating a second execution path. A single GitHub App authenticates with RS256
App JWTs; short-lived installation tokens are minted on demand and cached
**encrypted** (Fernet) in Redis. **28 GitHub tools** (15 LOW / 10 MEDIUM / 3 HIGH)
are exposed exclusively through the existing centralized gateway, where
deterministic RBAC/ABAC policies, tenant isolation, risk evaluation, approval
binding, and the existing audit funnel already apply.

Three planes are kept strictly separate:

- **Management plane** — admin `/api/v1/github/*` (RBAC `integrations:manage` /
  `integrations:read` + CSRF): connect, attach, discover/sync repos, suspend,
  resume, disconnect. Never an agent execution route.
- **Execution plane** — agent `/gateway/v1/tool-call` and `/gateway/v1/mcp`: the
  **only** path that runs a GitHub operation, via the single `execute_tool` call
  site. DENY ⇒ zero API calls; REQUIRE_APPROVAL ⇒ zero before approval; ALLOW ⇒
  exactly one execution.
- **Webhook plane** — public `/webhooks/github`: constant-time HMAC verification,
  replay/duplicate protection, tenant/installation binding. Webhook content is
  data, never an authorization signal.

**Verification:** 762 passed, 0 failed, 0 skipped (pytest exit 0). Coverage 90.61%
(5239 statements, 492 missed); the 80% threshold is met and was
**not** lowered. `ruff check` passed; `ruff format --check` clean; `mypy` (strict)
Success: no issues found in 86 source files. **84 new GitHub tests** were added across 6 files, all using mocks.

**Not done / external:** real GitHub App credentials + webhook secret are required
for live verification (documented in §27). Frontend automated checks are **blocked**
because `frontend/node_modules` is empty (dependencies not installed); the UI was
implemented and verified by inspection (§18).

---

## 2. Initial Architecture Audit (PART A)

Inspected before implementing. Key findings that shaped the design:

| Area | Existing mechanism | Reuse decision |
|---|---|---|
| Tool execution | `app/gateway/execution.py` — `register_adapter`, `execute_tool`, `AdapterContext`, `ExecutionOutcome` | GitHub tools register as adapters; no new executor |
| Authorization | `app/gateway/router.py` — policy evaluation, risk, approval, tenant scoping | GitHub tools are ordinary `Tool` rows; inherit all enforcement |
| Approval | `ApprovalRequest` + `_load_approval` / `_validate_approval_binding` | Reused verbatim; no parallel approval system |
| Audit | `append_security_event`, hash-chained `security_events`, redaction | GitHub emits through the same funnel |
| Tenancy | `Agent.organization_id`, nullable-org global tools/policies | Installations bound to tenant; tools global |
| Crypto | `app/core/crypto.py` (Fernet + HKDF) | Reused for token encryption-at-rest |
| Config | `app/config.py` pydantic-settings + production guards | GitHub settings + guards added in the same style |
| Migrations | Alembic, additive revisions | `0007_github_integration` after `0006` |
| Frontend | Next.js App Router, `api-client` CSRF helper, `operations-pages.tsx` | New `IntegrationsPage` follows existing patterns |

No duplicate gateway, approval, audit, or credential system was introduced.

---

## 3. Existing Features Reused

- **Centralized gateway** (`execute_tool`, single call site `router.py:430`).
- **Deterministic policy engine** (RBAC/ABAC, `PolicyEffect`, policy versions).
- **Approval workflow** (binding to tool + `arguments_hash` + `request_id`, TTL,
  single-use consumption, policy-version revalidation).
- **Risk evaluation** and tier→effect seeding through the existing policy architecture.
- **Audit funnel** (`append_security_event`, chain integrity, redaction).
- **Tenant isolation** (`organization_id` scoping; global tools for org-less agents).
- **Fernet/HKDF crypto** (`app/core/crypto.py`).
- **Redis** rate limiting / caching infrastructure.
- **Frontend** `api-client` (auto-CSRF, 401→login), `usePermission`, `DataTable`,
  `ConfirmDialog`.

`app/gateway/execution.py` and `app/core/errors.py` keep their existing contracts;
GitHub-specific error types live in `app/integrations/github/errors.py`.

---

## 4. GitHub Integration Architecture

```
Agent ──► /gateway/v1/tool-call ─┐
Agent ──► /gateway/v1/mcp ───────┤  (MCP bridge strips adapter `result`)
                                 ▼
                 gateway router: authenticate → rate limit → resolve tool
                                 → evaluate policy → risk → approval binding
                                 ▼
                 execute_tool  (ONLY execution site, router.py:430)
                                 ▼
                 _github_adapter (adapters.py)
                   Phase 1: DB — agent.org → installation (tenant+ACTIVE)
                            → repository allowlist (active)
                   Phase 2: mint token (encrypted cache) → GitHub REST call
                   Phase 3: append GITHUB_OPERATION_EXECUTED
                                 ▼
                 ExecutionOutcome (result_hash persisted; result to caller only)

Admin ──► /api/v1/github/*  (RBAC + CSRF)  ──► service.py discovery/sync (App-scoped)
GitHub ─► /webhooks/github  (HMAC)         ──► webhooks.py (data only, never authz)
```

The GitHub client (`get_github_client`) is reachable from exactly two places:
`adapters.py:250` (the gateway execution path) and `service.py:164` (admin
discovery). There is **no agent-facing route** that calls GitHub directly.

---

## 5. GitHub Authentication (PART B / F)

- **App JWT:** `auth.py:create_app_jwt` signs RS256 manually with `cryptography`
  (no PyJWT dependency). `iat = now-60`, `exp = now+540` (≤ GitHub's 600s cap),
  `iss = app_id`. Non-RSA / malformed PEM ⇒ `GithubCredentialError`.
- **Installation tokens:** minted on demand at
  `POST /app/installations/{id}/access_tokens`, cached **encrypted** in Redis
  (`credentials.py`), refreshed `github_token_expiry_margin_seconds` (120s) early.
- **Private key:** env only (`GITHUB_APP_PRIVATE_KEY`, `\n`-escaped PEM restored by
  `github_app_private_key_pem`). Never persisted, logged, or returned.
- **Cache is an optimization, not a security control:** a Redis outage forces a
  fresh mint; a 401 purges the cached token and surfaces `GithubCredentialError`.
- **Least privilege:** installation-level App permissions; repository operations
  authorized against the discovered allowlist, not the installation's full reach.

---

## 6. Repository Operations (PART C — TASK 1)

8 tools, all **LOW / read** (seeded ALLOW): `list_repositories`, `get_repository`,
`list_branches`, `get_branch`, `list_commits`, `get_commit`, `get_content`,
`search_code`. Each repo-scoped tool requires `installation_id` + `owner` + `repo`,
authorized against the tenant-bound installation and active allowlist row before
any call. Reads still traverse the gateway and are audited; they are never exempt
from authentication, tenant scoping, or rate limiting.

---

## 7. Pull Request Operations (PART C — TASK 2)

9 tools: **LOW** `list_pull_requests`, `get_pull_request`,
`list_pull_request_files`, `list_pull_request_reviews`, `get_pull_request_status`;
**MEDIUM** `create_pull_request`, `create_pull_request_comment`,
`request_pull_request_review`; **HIGH** `merge_pull_request`. MEDIUM/HIGH seed to
PENDING_APPROVAL. A merge never executes merely because the LLM requested it — it
requires an approved, param-bound, unexpired, single-use approval.

---

## 8. Issue Operations (PART C — TASK 3)

6 tools: **LOW** `list_issues`, `get_issue`; **MEDIUM** `create_issue`,
`create_issue_comment`, `update_issue`, `add_issue_labels`. Writes are
approval-gated; labels arrays are bounded (`maxItems: 50`, item length ≤ 100).

---

## 9. Branch and File Operations (PART C — TASK 4)

5 tools: **MEDIUM** `create_branch`, `create_file`, `update_file`; **HIGH**
`delete_file`, `delete_branch`. File paths reject traversal
(`_FILE_PATH = ^(?!.*\.\.)[A-Za-z0-9_./ -]+$`); branch names, SHAs, and logins are
pattern-constrained; all schemas set `additionalProperties: false` so arguments
cannot smuggle extra fields (e.g. identity or decision overrides). Destructive
operations are HIGH and are **never retried** (see §16).

**Catalog totals:** 28 tools = 15 LOW + 10 MEDIUM + 3 HIGH
(`app/integrations/github/tools.py`).

---

## 10. Centralized Gateway Enforcement (PART D — most important)

- **Single execution site:** `execute_tool` is defined once
  (`execution.py:80`) and called from exactly one place (`router.py:430`). GitHub
  adapters are registered via `register_adapter` (`adapters.py:278`); registration
  grants no execution rights.
- **No bypass:** the only `get_github_client` callers are the gateway adapter and
  the admin management service. No alternative agent API route executes GitHub ops.
- **Fail closed:** dependency outages (Redis/DB) deny with an audited
  `GATEWAY_DEPENDENCY_UNAVAILABLE` (503) rather than allowing execution.
- **Adapter-level revalidation:** even after the gateway authorizes, `_github_adapter`
  Phase 1 re-resolves the agent's organization, the installation (tenant match +
  ACTIVE), and the repository allowlist before any I/O.
- **Execution-count invariants** are asserted by tests (§21): authorized = 1;
  denied / approval-required / expired / modified-params / cross-tenant /
  ungranted-repo / inactive-installation / suspended-agent / unauthenticated = 0.
- **MCP output containment:** the MCP bridge strips `data["result"]`
  (`router.py:1239`) so adapter output never flows back to the model. The direct
  `/tool-call` API may return `result` to an authorized backend caller only.

---

## 11. RBAC/ABAC and Tenant Isolation (PART F)

- **Installation↔tenant binding:** `github_installations.organization_id`
  (nullable = platform-global, usable only by org-less agents). `installation_id`
  is globally unique so one GitHub installation cannot be claimed by two tenants.
- **Authoritative tenant resolution:** the adapter reads `Agent.organization_id`
  from the DB (never from caller arguments) and requires the installation's org to
  match. Cross-tenant installation use ⇒ `GITHUB_ACCESS_DENIED`, zero API calls.
- **Repository allowlist:** `github_repositories` rows are tenant-scoped and must
  be active; an ungranted repo ⇒ `GITHUB_REPOSITORY_NOT_AUTHORIZED`, zero calls.
- **Management RBAC:** every admin route requires `integrations:manage` or
  `integrations:read` (`router.py:56-57`) plus the existing CSRF protection on
  mutations.
- **OAuth/callback hardening:** connect state is single-use and validated; forged
  or replayed state is rejected (`test_github_installations.py`).
- **Lifecycle:** suspend/revoke purge cached tokens and block execution; an
  inactive installation ⇒ `GITHUB_INSTALLATION_INACTIVE`, zero calls.

---

## 12. Approval and Risk Management (PART E)

Risk tiers are **configurable through the existing policy architecture** — `seed.py`
maps LOW→ALLOW, MEDIUM/HIGH→PENDING_APPROVAL as global per-tool policies
(`github-tier:{name}`, priority 100); operators can retune any tier. Nothing is
hardwired into the gateway.

Approval is the **existing** workflow (no parallel system):

- Bound to exact `tool_id` + `arguments_hash` + `request_id`
  (`_validate_approval_binding`, `router.py:540-551`).
- Expires (`approval_ttl_seconds`); expired ⇒ EXPIRED, zero execution.
- Single-use (`consumed_at` set on execution, `router.py:846`).
- Modified parameters invalidate the approval (hash mismatch), zero execution.
- Policy-version change after approval forces a new approval (`router.py:808-817`).
- Revalidated immediately before `execute_tool`.

---

## 13. Webhook Security (PART G)

`webhooks.py` + the public `github_webhook` route (`router.py:239`):

- **Constant-time HMAC** SHA-256 via `hmac.compare_digest`; bad signature ⇒ 401
  `GITHUB_WEBHOOK_REJECTED`. Missing secret in production ⇒ fail closed.
- **Rate limiting:** 600 deliveries/min.
- **Replay/duplicate:** `_claim_delivery` uses `SET NX` with a 600s TTL keyed by
  `X-GitHub-Delivery`; duplicates are ignored.
- **Event validation:** only `{ping, installation, installation_repositories,
  repository}` are processed; `X-GitHub-Event`/`X-GitHub-Delivery` headers bounded
  (≤128 chars, else 422).
- **Tenant/installation binding:** an unbound installation never creates a binding;
  events reconcile only existing tenant-bound rows.
- **No authorization from webhooks:** webhook events never directly authorize an
  agent operation; payloads are treated as data, not instructions.
- **Outage:** verification store unavailable ⇒ 503 `GITHUB_WEBHOOK_UNAVAILABLE`.

---

## 14. Prompt Injection Protection (PART H)

- Retrieved GitHub content is wrapped with `content_trust="untrusted"` and
  `source="github"` (`adapters.py:_result`); provenance is preserved.
- Authorization is **deterministic** (policy + tenant + allowlist + approval); no
  retrieved text can modify policy, grant permission, or act as an LLM authorization.
- Argument schemas forbid extra properties and constrain identifiers/paths, so an
  agent cannot smuggle identity or decision fields into a call.
- The MCP bridge strips adapter `result`, so tool output cannot re-enter the model
  as instructions through the bridge.
- Security tests inject malicious payloads and assert the deterministic DENY holds
  and that retrieved content is untrusted and credential-free
  (`test_github_gateway.py:493,513,538`).

---

## 15. Credential Security (PART B / F)

- **No plaintext tokens at rest:** installation tokens are Fernet-encrypted in
  Redis (`credentials.py`). Key = dedicated `GITHUB_TOKEN_ENCRYPTION_KEY`, else
  HKDF-SHA256 derived from `SECRET_KEY` with label
  `b"agentshield.github.credential.v1"`.
- **Private key & webhook secret:** env only; never in DB, logs, audit, or responses.
- **`credential_ref`** is a non-secret pointer, never a token.
- **Tamper/wrong-key fail closed:** crypto tests assert Fernet round-trip, tamper
  rejection, and wrong-key failure (`test_github_crypto.py`).
- **Leak containment:** adapter results are never persisted (only `result_hash`)
  and never logged; error types are secret-free; a 401 purges the cached token.
- **Rotation/revocation:** suspend/revoke/disconnect purge cached tokens; tokens are
  short-lived and re-minted on demand.

---

## 16. Rate Limiting and Reliability (PART I)

`client.py`:

- **Timeouts:** `github_http_timeout_seconds` (15s) on every request.
- **Retries:** idempotent methods only (`GET/HEAD/OPTIONS`); **writes are never
  retried**, preventing duplicate destructive operations.
- **Rate limits:** handles 429, 403 with `remaining=0`, and secondary-rate-limit
  `Retry-After`; bounded wait (`_MAX_RETRY_WAIT_SECONDS = 5.0`); backoff
  `min(2.0, 0.2*2^attempt) + jitter`.
- **Pagination:** `Link`-header bounded; discovery capped at
  `github_max_repository_pages` (20) so a huge installation cannot exhaust memory.
- **Structured, secret-free errors:** mapped to `errors.py` codes (§24 doc table);
  no tokens or sensitive repo data in messages.
- **API version:** pinned `2022-11-28`; connection managed via async context manager.
- **Credential expiry:** 401 ⇒ purge + `GithubCredentialError`; outage ⇒ fail closed.

---

## 17. Audit and Observability (PART J)

All GitHub activity flows through the **existing** audit funnel — no separate audit
database, no bypass:

- `GITHUB_OPERATION_EXECUTED` on success (Phase 3).
- `GITHUB_ACCESS_DENIED` (HIGH) for authorization denials; `GITHUB_OPERATION_FAILED`
  (MEDIUM) for other failures — the specific GitHub error code is carried in
  `SecurityEvent` metadata (`_audit_failure`).
- Gateway-level events (decision, approval, dependency outage) are unchanged.
- Redaction and hash-chain integrity apply as before; adapter output is never
  persisted or logged (only `result_hash`).

---

## 18. Frontend Integration Status (PART K)

**Implemented** (verified by inspection):

- `frontend/app/(dashboard)/integrations/page.tsx` renders `IntegrationsPage`.
- `frontend/components/operations-pages.tsx` — `IntegrationsPage`: configuration
  status, seed catalog, connect (redirect to GitHub), installations table
  (repos / sync / suspend / resume / disconnect via `ConfirmDialog`), repository
  allowlist viewer, safe error display. **No tokens are shown.**
- `frontend/lib/api-client.ts` — `github` namespace + types, using the existing
  `request` helper (auto-CSRF on mutations, 401→login).
- `frontend/components/dashboard-shell.tsx` — nav entry `/integrations`, icon
  `Github`, group *System*, gated by `["integrations","read"]`.

**Automated checks BLOCKED:** `frontend/node_modules` is **empty** (0 entries;
`typescript`, `next`, `.bin` absent). `tsc --noEmit` fails with `MODULE_NOT_FOUND`.
Running type-check / lint / vitest / build requires `pnpm install` (network +
previously observed OneDrive `EPERM` file locks). Per the time constraint and
PART K ("don't destabilize frontend"), no install was attempted. **Status:
implemented; verified by inspection; automated checks pending dependency install.**

---

## 19. Database and Migration Changes (PART L)

`0007_github_integration` (down_revision `0006_mfa_and_ownership`), additive and
reversible:

- **`github_installations`** — `installation_id` (BigInteger, globally unique),
  `organization_id` (FK organizations, RESTRICT, nullable), `account_login/type/id`,
  `repository_selection` (check `all|selected`), `permissions_json` (JSONB),
  `status` (enum ACTIVE/SUSPENDED/REVOKED), `credential_ref` (non-secret), `app_id`,
  `created_by_id` (FK users, RESTRICT), `suspended_at`/`revoked_at` (+ check
  constraint coupling REVOKED↔revoked_at). Indexes on installation_id/org/status.
- **`github_repositories`** — `installation_id` (FK, CASCADE), `organization_id`
  (denormalized tenant), `github_repo_id`, `full_name`, `owner`, `name`, `private`,
  `default_branch`, `is_active`; unique `(installation_id, github_repo_id)` and
  `(installation_id, full_name)`.
- **No existing table altered; no plaintext credentials stored.** Downgrade drops
  both tables. No migration was run against any production database.
- **Validation:** the disposable test DB is migrated to `0007` and the conftest
  revision guard enforces it; the full suite passed at this revision, confirming the
  upgrade applies cleanly. Reversibility is by inspection (downgrade drops only the
  two new tables); a live downgrade was not run so the test DB stays at the guarded
  revision.

---

## 20. Files Created and Modified

**Created (STEP 5):**

- `backend/app/integrations/__init__.py`, `backend/app/integrations/github/__init__.py`
- `backend/app/integrations/github/{adapters,auth,client,credentials,errors,router,schemas,seed,service,tools,webhooks}.py`
- `backend/app/models/github.py`
- `backend/migrations/versions/0007_github_integration.py`
- `backend/tests/github_mock.py`
- `backend/tests/unit/test_github_{client,crypto,tools,webhooks}.py`
- `backend/tests/security/test_github_gateway.py`
- `backend/tests/integration/test_github_installations.py`
- `docs/github-integration.md`
- `frontend/app/(dashboard)/integrations/page.tsx`
- `STEP5_GITHUB_INTEGRATION_FINAL_REPORT.md` (this report)

**Modified (STEP 5 portions):**

- `.env.example` — GitHub env block (placeholders only)
- `backend/app/config.py` — GitHub settings + production guards
- `backend/app/api/router.py` — mount `github_router` at `/github`
- `backend/app/main.py` — `register_github_adapters()` + webhook mount
- `backend/app/gateway/execution.py` — `ExecutionOutcome.result` (caller-only)
- `backend/app/gateway/router.py` — `_success` result for direct API; **MCP bridge
  strips `result`** (`router.py:1239`)
- `backend/pyproject.toml` — `cryptography==43.0.3`; coverage `concurrency`
- `backend/tests/conftest.py` — GitHub model import, table truncation, `0007` guard
- `docs/deployment.md` — §15 GitHub + env rows
- `frontend/components/operations-pages.tsx` — `IntegrationsPage`
- `frontend/components/dashboard-shell.tsx` — nav entry
- `frontend/lib/api-client.ts` — `github` namespace + types

> Note: several modified files (`config.py`, `main.py`, `gateway/router.py`,
> `execution.py`, `conftest.py`, `pyproject.toml`, auth/MFA/user files) also carry
> **pre-existing uncommitted STEP 3/4 work**, which was preserved untouched. Only
> the GitHub-specific portions above are attributable to STEP 5.

---

## 21. Security Test Results (PART M)

**84 new GitHub tests**, all mocked (`backend/tests/github_mock.py`), no network or
real credentials. No parametrization; definition count == case count.

| File | Cases | Focus |
|---|---|---|
| `unit/test_github_crypto.py` | 10 | Fernet round-trip/tamper/wrong-key fail-closed; HKDF; RS256 JWT |
| `unit/test_github_tools.py` | 12 | 28-tool catalog; Draft-7 schemas; tiers; identifier/path injection rejection |
| `unit/test_github_client.py` | 17 | Idempotent-only retries; rate limits; pagination; encrypted cache; secret-free errors |
| `unit/test_github_webhooks.py` | 10 | Constant-time HMAC; payload parsing; injection text inert |
| `security/test_github_gateway.py` | 13 | **Execution-count invariants**; untrusted content; no credential leakage |
| `integration/test_github_installations.py` | 22 | Connect state single-use/forged; attach binds tenant; suspend/revoke purge; sync; webhook replay/unbound; router RBAC/CSRF; endpoint signature/headers |

**Critical execution-count tests** (`test_github_gateway.py`) — all assert the
recording adapter's invocation count, so "the decision looked right" can never
substitute for "nothing executed":

- authorized ⇒ **exactly one** GitHub operation
- denied ⇒ **zero**
- approval-required ⇒ **zero before**, one after approval
- expired approval ⇒ **zero**
- modified parameters ⇒ **zero**
- cross-tenant installation ⇒ **zero**
- ungranted repository / inactive installation / suspended agent / unauthenticated ⇒ **zero**
- prompt injection cannot override deterministic DENY; retrieved content untrusted
  and credential-free; identity/decision cannot be smuggled into arguments.

Result: 762 passed, 0 failed, 0 skipped (includes all 84 GitHub tests).

---

## 22. Full Backend Test Results (PART N)

- **Command:** `python -m pytest --cov=app --cov-report=term-missing -p no:cacheprovider`
  (container `agentshield_verify`, disposable test DB at revision `0007`, test Redis).
- **Result:** 762 passed, 0 failed, 0 skipped — pytest exit code **0**.
- **Runtime:** 1280.66s (0:21:20).
- **Baseline:** 678 passed / 0 failed (pre-STEP 5). **Now:** 762 collected
  (678 + 84 new GitHub tests).
- No tests were deleted, skipped, or weakened; no `skip`/`xfail` markers were added.

> A prior run surfaced one genuine failure —
> `test_mcp_execution.py::test_adapter_result_is_never_returned_to_the_mcp_caller` —
> caused by the MCP bridge forwarding the adapter `result` to the model. It was
> **fixed by restoring the containment control** (strip `result` in the bridge,
> `router.py:1239`), not by weakening the test. The direct `/tool-call` API still
> returns `result` to authorized backend callers (required by the GitHub tests).

---

## 23. Coverage Comparison (PART N)

| Metric | Pre-STEP 5 baseline | STEP 5 |
|---|---|---|
| Tests passed | 678 | 762 |
| Total coverage | 94.06% | 90.61% |
| Statements | 4108 | 5239 |
| Missed | 244 | 492 |
| `fail_under` | 80 | 80 (unchanged) |

Coverage moved **-3.45 pp**. The STEP 5 integration added ~1131 statements
of new surface (client retry/pagination branches, service discovery, seed, webhook
edge cases); mocks exercise the security-critical paths but not every I/O branch,
so the aggregate dips while staying **well above the 80% threshold**. The threshold
was **not** reduced.

**GitHub module coverage (from the full run):**

| Module | Stmts | Missed | Cover |
|---|---|---|---|
| `github/adapters.py` | 110 | 29 | 74% |
| `github/auth.py` | 26 | 0 | 100% |
| `github/client.py` | 184 | 66 | 64% |
| `github/credentials.py` | 59 | 11 | 81% |
| `github/errors.py` | 46 | 0 | 100% |
| `github/router.py` | 96 | 25 | 74% |
| `github/schemas.py` | 44 | 0 | 100% |
| `github/seed.py` | 37 | 23 | 38% |
| `github/service.py` | 176 | 28 | 84% |
| `github/tools.py` | 45 | 0 | 100% |
| `github/webhooks.py` | 155 | 46 | 70% |
| `models/github.py` | 49 | 2 | 96% |

Lower-covered modules (`seed.py`, `client.py`, `webhooks.py`) are noted as remaining
coverage items in §25; their security-critical branches are tested.

---

## 24. Ruff / Format / Mypy Results (PART N)

| Gate | Command | Result |
|---|---|---|
| Lint | `ruff check app tests migrations` | **All checks passed!** |
| Format | `ruff format --check app tests migrations` | **161 files already formatted** |
| Types | `mypy app` (strict) | Success: no issues found in 86 source files |

Baseline for comparison: ruff 158 files; mypy strict Success in 71 source files.
The file-count growth reflects the new GitHub modules. No lint/type suppressions
were added to make gates pass.

---

## 25. Remaining Risks

1. **Live GitHub API unverified.** All tests use mocks; real App auth, token
   exchange, pagination, rate-limit headers, and webhook delivery must be
   smoke-tested after credentials are configured (§27).
2. **Frontend automated checks not run.** `node_modules` empty; type-check/lint/
   vitest/build pending `pnpm install`. UI verified by inspection only.
3. **Coverage of I/O-heavy modules** (`client.py`, `seed.py`, `webhooks.py`) is
   below the aggregate; additional branch tests would raise it (threshold already met).
4. **Single GitHub App** identity: installation-level permissions are broad by
   GitHub's model; the allowlist + tenant binding + approval gating are the
   compensating controls. Least-privilege App permission selection is a manual
   setup responsibility (§27).
5. **Token cache in Redis:** encrypted, but Redis compromise + key compromise would
   expose short-lived tokens; dedicated `GITHUB_TOKEN_ENCRYPTION_KEY` and Redis
   auth/TLS are recommended in production.

---

## 26. External Dependencies

- **`cryptography==43.0.3`** (added) — Fernet encryption-at-rest + RS256 App JWT.
  Ships inline typings; no separate JWT library required.
- **GitHub App** (external, not provided): App ID, slug, RSA private key, webhook
  secret, registered callback URL, installation-level permissions.
- **Redis** (existing) — encrypted token cache, webhook rate limit + delivery dedupe.
- **PostgreSQL** (existing) — installations/repositories tables.
- No other new runtime dependencies; the official GitHub REST API is used directly
  via the existing `httpx` client.

---

## 27. Exact Manual Actions Required

1. **Create a GitHub App** (org or personal): note **App ID** and **slug**; generate
   an **RSA private key** (PEM).
2. **Set installation permissions** (least privilege): e.g. Contents (read/write for
   file ops), Pull requests (write), Issues (write), Metadata (read). Choose
   repository selection (`selected` recommended).
3. **Register the callback URL** = `GITHUB_CALLBACK_URL` (public backend
   `/api/v1/github/installations/callback`).
4. **Configure a webhook** pointing at `/webhooks/github` with a **secret ≥ 16
   chars**; subscribe to `installation`, `installation_repositories`, `repository`
   (and `ping`).
5. **Set environment variables** (see `.env.example` / `docs/deployment.md` §15):
   `GITHUB_APP_ID`, `GITHUB_APP_SLUG`, `GITHUB_APP_PRIVATE_KEY` (`\n`-escaped PEM),
   `GITHUB_WEBHOOK_SECRET`, optional `GITHUB_TOKEN_ENCRYPTION_KEY` (dedicated Fernet
   key), `GITHUB_CALLBACK_URL`, `GITHUB_API_BASE_URL` (HTTPS), and the tuning knobs
   (`GITHUB_HTTP_TIMEOUT_SECONDS`, `GITHUB_MAX_RETRIES`,
   `GITHUB_TOKEN_EXPIRY_MARGIN_SECONDS`, `GITHUB_MAX_REPOSITORY_PAGES`).
6. **Install the App** on the target org/repos; in AgentShield use **Connect GitHub**
   (or attach by installation ID) to bind it to the tenant; **sync** to discover the
   repository allowlist.
7. **Seed the catalog** (`POST /api/v1/github/catalog`, `integrations:manage`) to
   register the 28 tools + tier policies; retune tiers via the policy UI as needed.
8. **Production guards** (enforced by `config.py`): HTTPS API base, PEM private key,
   webhook secret ≥ 16 chars; Redis must require auth.
9. **Smoke-test live:** connect → discover → an ALLOW read → a MEDIUM/HIGH write
   through the approval queue → webhook delivery → suspend/revoke.
10. **Frontend:** run `pnpm install` in `frontend/` then `pnpm type-check`,
    `pnpm lint`, `pnpm test` to complete the blocked automated checks.

No credentials were invented or hardcoded; `.env` files were not overwritten.

---

## 28. Git and Database Safety Confirmation (PART P)

- **HEAD unchanged:** `main` @ `0d386df`. **Nothing committed or pushed.**
- **All pre-existing uncommitted work preserved** (STEP 3/4 files and the mixed
  shared files); no `git reset`, no destructive git operations, no file deletions.
- **No production database touched.** Migrations were applied only to the disposable
  test DB (port 5433, revision `0007`); the production stack (5432/6379) was never
  modified. `0007` is additive and reversible.
- **No real GitHub credentials** used or invented; **no destructive operations on
  real repositories**; all GitHub tests use mocks.
- **No security control weakened; no second execution path introduced.** The one
  behavioral fix (MCP `result` strip) **restored** an existing containment control.
- **STEP 6 and unrelated roadmap tasks were not started.**

---

## 29. Final Task-wise Checklist (PART A–Q)

| Part | Requirement | Status |
|---|---|---|
| A | Architecture audit | ✅ Implemented + verified |
| B | App auth, installation mgmt, discovery, repo authz, API comms, tool registration, central authz, approval writes, audit, rate limit, secure tokens | ✅ Implemented + tested (mocks); live awaiting credentials |
| C | TASK 1–4 tools (28), risk-classified, writes gated | ✅ Implemented + tested |
| D | Centralized gateway enforcement, no bypass, fail closed | ✅ Implemented + tested (execution-count invariants) |
| E | Approval/risk via existing policy architecture, binding/expiry/single-use | ✅ Implemented + tested |
| F | Auth/tenant isolation, installation validation, secure callback, rotation/revocation | ✅ Implemented + tested |
| G | Webhook HMAC, event validation, replay, binding, audit, rate limit | ✅ Implemented + tested |
| H | Prompt-injection protection, provenance, deterministic authz | ✅ Implemented + tested |
| I | Timeouts, idempotent-only retry, rate limits, pagination, structured errors | ✅ Implemented + tested |
| J | Audit via existing funnel, redaction, chain integrity | ✅ Implemented + tested |
| K | Frontend connect/manage UI, no tokens, existing auth patterns | ⚠️ Implemented (inspection); automated checks BLOCKED (deps not installed) |
| L | DB/migrations, tenant ownership, no plaintext creds, reversible | ✅ Implemented + verified |
| M | 24 test categories incl. critical execution-count tests, mocked | ✅ Implemented + tested (84 new) |
| N | Full pytest, coverage, ruff, format, mypy, frontend, migration validation | ✅ Backend gates pass; frontend checks BLOCKED (§18) |
| O | Docs (architecture, setup, perms, env, tools, risk, approval, webhook, creds, rate limit, audit, errors, testing) | ✅ `docs/github-integration.md`, `docs/deployment.md` §15, `.env.example` |
| P | Safety (preserve work, no reset/commit/push, no prod DB, no real creds) | ✅ Confirmed (§28) |
| Q | One final report, 30 sections, single verdict | ✅ This document |

---

## 30. STEP 5 Completion Verdict

**STEP 5 COMPLETE WITH DOCUMENTED EXTERNAL SETUP**

All code work that can safely be completed is done: the GitHub integration is
implemented across the management, execution, and webhook planes, reuses the
existing gateway/approval/audit/tenant/crypto architecture, introduces no second
execution path, and is covered by 84 new mocked tests. Backend verification passes
(762 passed, 0 failed, 0 skipped; coverage 90.61% ≥ 80%; ruff clean; mypy strict Success).

The verdict is **"with documented external setup"** rather than unqualified
"complete" because, per the brief's own instruction not to declare completion merely
because automated tests pass:

- **Real GitHub API integration is NOT verified** — it requires an external GitHub
  App (private key, webhook secret, callback) that was not provided and must not be
  invented. Exact manual setup is documented in §27.
- **Frontend automated checks are BLOCKED** by an empty `node_modules` (dependencies
  not installed); the UI is implemented and verified by inspection only (§18).

These are external/environment gaps, not missing implementation. No production
database, real repository, or git history was affected, and no security control was
weakened.