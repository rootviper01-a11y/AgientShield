# Project Context (AgentShield)

**Last updated:** 2026-11-02T04:10:00Z
**Repo root:** `C:\Users\saura\OneDrive\Desktop\Agendshield\Agendshield`
**Workspace root:** `C:\Users\saura\OneDrive\Desktop\Agendshield\Agendshield` (parent one level up)
**Git:** initialized (`.git` present), branch `main`, last commit `7223c26 Initial project setup - Agendshield`. Working tree has modified `README.md`, `docs/architecture.md`, and untracked `backend/tests/unit/test_risk.py`.

## Environment / Platform
- OS: Windows (win32)
- Node/pnpm: pnpm available (`pnpm.cmd` at `%APPDATA%\npm\pnpm.cmd`), `frontend/node_modules` exists, `frontend/pnpm-lock.yaml` present
- Python/uv: No native Python/uv usable on Windows for this repo. `backend/.venv` is Linux-layout (`bin/`, `lib64/`) and unusable natively.
- Docker: Docker Desktop started (`C:\Users\saura\AppData\Local\Programs\DockerDesktop\Docker Desktop.exe`), engine `29.9.2`. Containers running: `agentshield_runtime` (Up), `agentshield_test_db` (Up, healthy), `agentshield_test_redis` (Up, healthy). Ports: runtime `:18000->8000`, test DB `:5433->5432`, test Redis `:6380->6379`.

## Runtime endpoints (verified)
- `GET http://localhost:18000/health` -> 200 `{"status":"ok","service":"agentshield"}`
- `GET http://localhost:18000/health/ready` -> 200 `{"status":"ready"}`
- `GET http://localhost:18000/gateway/v1/health` -> 200 `{"status":"ok","service":"agentshield-gateway"}`

Runtime container command (as configured): `pip install --no-cache-dir uv==0.5.4 -q && uv sync --extra dev --frozen -q && uv run uvicorn app.main:app --host 0.0.0.0 --port 8000`

## Auth / Architecture (verified)
- Opaque random session tokens stored in Redis as `session:{sha256(token)}`, cookie `agentshield_session` (HttpOnly/Secure/SameSite as configured), CSRF token/digest. **No JWT issued.** `docs/architecture.md` and `docs/authentication.md` reconciled to match.
- Agent auth uses API keys (owner-scoped, one-time disclosure on create/rotate).
- RBAC/ABAC policy engine, deny-by-default, deny-wins, pending approvals never execute; approval cannot be bypassed. The mounted gateway (`app/gateway/router.py`) executes ALLOW decisions only through registered server-side adapters (`app/gateway/execution.py`). Built-in adapters are `echo` plus a test-only in-process recording adapter; denied and approval-pending calls never reach an adapter. `app/services/gateway.py` is legacy and is not mounted.

## Tests / Lint / Typecheck / Coverage (verified in Docker)
Docker image `agentshield-backend-audit`, bind-mounting `backend` at `/app`, with
the disposable test services `agentshield_test_db` (`:5433`) and
`agentshield_test_redis` (`:6380`). Test-only packages installed per run:
`pytest==8.3.3 pytest-asyncio==0.24.0 asgi-lifespan==2.1.0 anyio==4.7.0`.

**Gateway verification (final run):**
```bash
python -m pytest tests/integration/test_gateway_runtime.py tests/security/test_gateway_flow.py -q
# 39 passed
```
This covers the eight required proofs through the real HTTP API and a controlled
recording adapter: ALLOW reaches the adapter, DENY never does, approval is not
executed before review, unknown agent rejected, unregistered/inactive tool
rejected, policy load/evaluation failure does not execute, suspended agent
blocked, and direct API calls are still authenticated/authorized. It also covers
agent/decision injection rejection, agent-id/key mismatch, sensitive-data deny,
cross-agent approval polling, expired approval, replay, and MCP unauth/deny/
approval paths that never reach an adapter.

**Backend full suite (fresh migrated test DB):**
```bash
python -m pytest tests -o addopts="--tb=no" -q
# 132 passed, 9 failed in 96.52s
```
The 9 failures are all in `tests/integration/test_roles_api.py` (pagination
validation/boundaries/page-size). The mounted roles endpoint currently returns a
plain list and accepts no pagination parameters; this is pre-existing, unrelated
to the gateway, and not claimed as fixed here.

**Lint/format/typecheck (changed files):**
```bash
python -m ruff format --check <changed files>   # 6 files already formatted
python -m ruff check <changed files>            # All checks passed!
python -m mypy app/gateway/router.py            # no errors in gateway modules
```
`mypy app` still reports 27 pre-existing errors across imported non-gateway
modules (`app/api/console.py`, `app/core/redis_client.py`, `app/policies/service.py`,
model `dict` annotations, etc.). Do not claim the whole backend is mypy-clean.

**Coverage (gateway-focused tests, `--cov=app.gateway --cov=app.policies`):**
```
app/gateway/auth.py              74%
app/gateway/execution.py         87%
app/gateway/router.py            56%
app/gateway/security_checks.py   72%
app/policies/evaluator.py        91%
TOTAL (gateway + policies)       49%
```
Full-suite coverage is **54%** (4031 statements, 1837 missed) and remains below
the `pyproject.toml` 80% gate. Coverage is reported, not claimed as passing.

**Frontend (local):**
- `pnpm install --frozen-lockfile` OK
- `pnpm type-check` OK
- `pnpm lint` OK
- `pnpm format:check` OK
- `pnpm test` OK (2 files, 7 tests passed)
- Production Docker build verified: image `agentshield-frontend-test:latest` built successfully after API client changes (Next.js compiled, routes generated). Local `pnpm build` fails on Windows due to symlink `EPERM` → use Docker for production build verification.

## Changes made (verified)
**Frontend:**
- Fixed `frontend/pnpm-workspace.yaml` (`packages: ["."]`)
- Added `frontend/.dockerignore`
- Fixed `frontend/lib/api-client.ts` for backend pagination envelope, one-time API keys, agent/audit types, accountability `reason` on resume
- Updated `frontend/lib/api-client.test.ts` (6 tests)

**Backend:**
- `backend/app/core/redis_client.py`: runtime-safe `RedisClient` alias (redis-py runtime not subscriptable despite stubs)
- Added `backend/tests/unit/test_risk.py` (sensitive data patterns: SSN, AWS key, GitHub token, private key, service token, Luhn card, nested/depth limits, benign input; prompt injection phrases/nesting) — unit tests now 58
- Added `backend/tests/integration/test_roles_api.py` (pagination validation/boundaries, unauthenticated 401)
- `backend/app/gateway/security_checks.py`: restored deterministic sensitive-data detection (SSN, cloud/service tokens, private keys, Luhn cards) and retained signal-only metadata.
- `backend/app/gateway/router.py`: sensitive data is an unconditional DENY in both normal and approved-execution paths; unverified agent IDs are no longer written as FK references on auth-failure audit events (bogus IDs previously made the audit insert fail and roll back); MCP inner calls preserve the request correlation id for auditing; MCP receive/decode typing fixed.
- Added `backend/tests/recording_adapter.py`: in-process recording adapter with no OS/network/filesystem access.
- Rewrote `backend/tests/security/test_gateway_flow.py` for the real `X-Agent-ID`/`X-Agent-API-Key` contract and added 18 tests covering allowed/denied/approval/unknown-agent/unregistered-tool/policy-failure/suspended/direct-API/sensitive-data/replay/expiry/MCP paths.
- `backend/tests/conftest.py`: clears `rate:gateway:*` Redis counters between tests so per-IP limits are not order-dependent.
- `backend/tests/integration/test_migrations.py`: derives the Alembic head dynamically instead of hard-coding the superseded `0005_gateway_enforcement` revision.

**Docs/CI:**
- `README.md`: corrected status/scope, documented queued execution/no adapter, frontend limitations, fixed audit-table grant revoke to include `security_events` and `policy_versions`
- `docs/architecture.md`: roadmap updated with verified checkboxes through phases 0-5/7/8, status/date updated to 2026-11-02, Argon2id wording fixed, references `PROJECT_CONTEXT.md`
- `.github/workflows/ci.yml` exists (backend lint/type/unit/integration/security, frontend lint/type/build/test). Not executed in this session.

## Checklist (reconstructed from repo + verification)
Status vocabulary: `[x] DONE`, `[~] PARTIAL`, `[ ] PENDING`, `[?] UNVERIFIED`, `[!] BLOCKED`.

### Phase 0: Foundation
- [x] DONE — Repository structure created
- [x] DONE — Docker Compose with PostgreSQL + Redis (containers healthy)
- [x] DONE — FastAPI app factory with health endpoint (HTTP 200 verified)
- [x] DONE — Alembic configured, base migration (migration tests pass)
- [x] DONE — Pydantic settings wired to `.env` (app boots/tests pass)
- [x] DONE — Pytest configured with async test client (141 collected; 132 pass, 9 unrelated roles-pagination failures)
- [x] DONE — Next.js project initialized (production Docker build passed)
- [~] PARTIAL — CI pipeline configured, but workflow has not been executed in this session

### Phase 1: Identity
- [x] DONE — `users` table + Alembic migration
- [x] DONE — Password hashing (argon2id)
- [x] DONE — POST /auth/login + Redis session + HttpOnly cookie
- [x] DONE — GET /auth/me
- [x] DONE — POST /auth/logout
- [x] DONE — `agents` table + migration
- [x] DONE — POST /api/v1/agents (agent + one-time API key)
- [x] DONE — GET /api/v1/agents
- [x] DONE — `roles` + `user_roles` tables
- [ ] PENDING — Seed non-super-admin default roles (bootstrap creates `super_admin` only)
- [x] DONE — RBAC dependency injected on all admin endpoints
- [x] DONE — Auth integration tests

### Phase 2: Tool Registration
- [x] DONE — `tools` table + migration
- [x] DONE — `agent_tool_permissions` table
- [x] DONE — POST/GET/PATCH /api/v1/tools
- [x] DONE — JSON schema validation library wired
- [x] DONE — Assign tools to agents
- [x] DONE — Tool schema validation tests

### Phase 3: Security Gateway — MVP
- [x] DONE — Gateway router at `/gateway/v1/`
- [x] DONE — Agent API key authentication middleware
- [x] DONE — Tool-call schema validation
- [x] DONE — `tool_call_events` table (append-only)
- [x] DONE — Audit logger module
- [x] DONE — Basic RBAC-only policy engine (pure function)
- [x] DONE — `policies` table + migration
- [x] DONE — POST/GET /api/v1/policies
- [x] DONE — Gateway ALLOW path (executes through registered controlled adapter)
- [x] DONE — Gateway DENY path (no execution)
- [x] DONE — Fail-closed error handler
- [x] DONE — Gateway integration tests
- [x] DONE — Security invariant tests

### Phase 4: ABAC + Sensitive Data + Injection
- [x] DONE — ABAC condition evaluator (pure Python)
- [x] DONE — Policy `conditions_json` schema defined
- [x] DONE — Policy engine extended with ABAC
- [x] DONE — Sensitive data detector (regex + Luhn)
- [x] DONE — Injection risk scorer
- [x] DONE — Risk signals stored in audit log (never raw args)
- [x] DONE — Risk threshold controls DENY vs PENDING escalation
- [x] DONE — Unit tests for detection patterns (added)
- [x] DONE — Integration tests: high-risk arg → PENDING/DENY

### Phase 5: Approval Workflow
- [x] DONE — `approval_requests` table + TTL logic
- [x] DONE — GET /api/v1/approvals (reviewer-only)
- [x] DONE — POST /api/v1/approvals/{id}/approve
- [x] DONE — POST /api/v1/approvals/{id}/reject
- [x] DONE — GET /gateway/v1/approval/{id} (agent polls; ownership-scoped)
- [x] DONE — TTL expiry (lazy DB check on list/poll/review)
- [ ] PENDING — Dashboard: approval queue UI
- [x] DONE — Approval workflow integration tests

### Phase 6: Dashboard
- [x] DONE — Next.js auth flow (login, session cookie, server-side redirect)
- [ ] PENDING — Agent management pages (list, create, suspend, rotate key)
- [ ] PENDING — Tool management pages
- [ ] PENDING — Policy management pages (RBAC/ABAC editors)
- [ ] PENDING — Audit log table with filters and export
- [ ] PENDING — Approval queue page
- [ ] PENDING — Emergency suspend button (wired + tested)
- [ ] PENDING — Role-based UI
- [x] DONE — Frontend unit tests (typed API client and health route; 7 tests)
- [ ] PENDING — Frontend component/page tests

### Phase 7: Policy Simulation + Emergency Controls
- [x] DONE — POST /api/v1/policies/simulate (dry-run)
- [x] DONE — POST /api/v1/agents/{id}/suspend (mandatory reason)
- [x] DONE — POST /api/v1/agents/{id}/resume
- [ ] PENDING — Dashboard: simulate panel
- [ ] PENDING — Dashboard: emergency suspension button + confirmation
- [ ] PENDING — Simulation tests (confirm no side effects)

### Phase 8: Production Hardening
- [x] DONE — Structured JSON logging (no raw request bodies)
- [x] DONE — Rate limiting on gateway (Redis-backed per-agent)
- [x] DONE — Rate limiting on auth endpoints
- [x] DONE — Request ID tracing (X-Request-ID)
- [ ] PENDING — Docker production Compose with proper secrets
- [x] DONE — Health checks for PostgreSQL and Redis
- [ ] PENDING — Alembic migration tested on production schema
- [ ] PENDING — Security audit: all endpoints reviewed for auth checks
- [ ] PENDING — Load test: gateway under simulated agent traffic
- [~] PARTIAL — Documentation updated (README, architecture, auth) but not complete

### Cross-cutting verification
- [~] PARTIAL — Backend coverage 54% (gate is 80%); gateway-focused coverage recorded per module
- [!] BLOCKED — Native Windows backend run (no usable Python/uv; Linux venv only)
- [~] PARTIAL — `pnpm build` locally blocked by Windows symlink EPERM; verified in Docker instead
- [~] PARTIAL — 9 pre-existing `test_roles_api.py` pagination failures (roles endpoint returns a list and accepts no pagination parameters)

## Blockers / Gaps
- **Git repo existed but was missing earlier in context?** Now present (`.git` exists). Tracked files show only `.env.example`/`.env.test.example` as env-like files; `.gitignore` excludes `.env*` except examples. No obvious secrets tracked.
- **No native Python/uv on Windows**: `backend/.venv` is Linux venv; must use Docker/runtime container for backend tests/lint/typecheck.
- **Windows symlink privilege**: local `pnpm build` fails with `EPERM` on symlink; production build verified in Docker (`agentshield-frontend-test:latest`).
- **pnpm/uv not on PATH natively**; pnpm at `%APPDATA%\npm\pnpm.cmd`.
- **Docker Desktop not auto-started** (was stopped; started manually). Containers must be restarted if Docker stops.
- **Coverage below gate**: 54% < 80% (pyproject `fail_under=80`). CI integration uses `--cov-fail-under=70`. Gateway-focused coverage: router 56%, auth 74%, execution 87%, security_checks 72%, evaluator 91%.
- **Frontend operations console**: pages exist for overview, agents, tools, policies, audit-log, approvals, threat-signals, authorization-events, and settings; component/page-level tests remain pending and the console was not re-verified in this gateway task.
- **Controlled execution adapters**: ALLOW decisions execute only through registered server-side adapters. Currently `echo` plus a test-only recording adapter; there is no arbitrary shell/OS execution and no general worker/queue.
- **Missing roadmap items**: non-super-admin role seeding, dashboard pages, simulation tests, production Compose, production-schema migration test, formal security audit, load test, docs completeness.

## Manual Configuration Required
- Start Docker Desktop and containers: `docker start agentshield_test_db agentshield_test_redis agentshield_runtime` (or via Docker Desktop)
- For local dev: copy `.env.example` to `.env`, generate secret, start services via `docker compose -f docker/docker-compose.yml up -d db redis`, run migrations with migrator creds, grant app perms, start backend/frontend
- Create initial admin: `uv run python ../scripts/create_admin.py <email>` (interactive password)
- Test env uses disposable creds/DB as documented

## Next Action (single most important)
**Close the coverage gap and the unrelated roles pagination gap.** Backend coverage
is 54% against the 80% gate. The 9 remaining full-suite failures are all in
`tests/integration/test_roles_api.py` because `/api/v1/roles` neither accepts
`page`/`page_size` nor returns the `{data, meta}` envelope. Fix or explicitly
retire those tests without weakening them. Do not claim overall coverage or the
full backend suite is green until then.
