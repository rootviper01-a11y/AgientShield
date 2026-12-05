# STEP 6 — Multi-Tenant Architecture: Final Report

**Project:** AgentShield — Autonomous AI Agent Permission Firewall
**Date:** 2026-11-18
**Branch / HEAD:** `main` / `0d386df` (no commits or pushes made during STEP 6)
**Verdict:** **COMPLETE**

> Scope note: STEP 6 audited the existing tenant architecture, closed the one
> genuine gap (tenant lifecycle + suspension enforcement), added reversible
> migration `0008`, added security tests, and updated documentation. Already
> working isolation was reused, not rebuilt. STEP 7 was not started.

---

## 1. Initial audit findings

The tenant boundary is the **organization**. Audit of models, migrations,
repositories, services, API routes, auth, authorization, gateway, MCP, GitHub,
approvals and audit logging found isolation **already robust and database-derived**:

- Direct `organization_id` FK (`ON DELETE RESTRICT`) on `users`, `agents`,
  `tools`, `policies`, `github_installations`, `github_repositories`.
- Indirect scoping for `tool_call_events`, `tool_executions`, `approval_requests`,
  `security_events` via their owning `agent_id` / `actor_user_id`.
- Tenant context is **never** taken from client data: console derives it from the
  session-resolved `User.organization_id`; gateway/MCP from the API-key-verified
  `Agent.organization_id`; GitHub from the OAuth-state-bound installation tenant.
- Repository/service scoping helpers (`organization_scope`, `user_scope`,
  agent/tool/policy/GitHub filters) fail closed; cross-tenant ids resolve to
  `404` before any mutation (no IDOR, no existence leak).
- Write schemas use Pydantic `extra="forbid"`, so smuggled `organization_id` /
  `status` / `id` fields are rejected (`422`). The MCP JSON-RPC `id` is never used
  as the audit correlation key.
- `super_admin` is the sole cross-tenant role; organization-less non-super-admin
  users are fail-closed (self + accounts they created via `created_by_id`).
- Roles are **global permission templates** (`Role.name` unique globally);
  isolation applies to resource ownership, not the role catalogue.
- The unscoped audit-anchoring read (`app/audit/anchoring.py`) is a platform CLI
  export over the append-only log, not a tenant-facing API — not a vulnerability.

**Genuine gap found:** no tenant **lifecycle**. `Organization` had no status;
there was no provisioning/suspension/activation API and no suspension enforcement.
This is what STEP 6 implemented.

Internal checklist (existing / missing / partial / vulnerable):

| Area | State at audit |
|------|----------------|
| Tenant-owned resource isolation (users/agents/tools/policies/GitHub) | Existing, robust |
| Indirect event/approval/execution scoping | Existing, robust |
| Trusted tenant-context propagation (console/gateway/MCP/GitHub) | Existing, robust |
| Client tenant-ID spoofing protection (`extra="forbid"`) | Existing |
| Org-less admin ownership / super_admin boundary | Existing |
| Cross-tenant IDOR / unscoped lookups | None found in tenant-facing paths |
| Organization status / lifecycle (provision/suspend/activate) | **Missing → implemented** |
| Suspended-tenant enforcement (console/gateway/MCP) | **Missing → implemented** |
| Tenant lifecycle security tests | **Missing → added** |
| Per-tenant quotas/billing/self-service provisioning | Out of scope (documented limitation) |

---

## 2. Existing functionality reused (not rebuilt)

- Session auth + `current_user` / `get_user_by_id` (trusted `User` with
  `organization_id` and roles).
- `authenticate_agent` gateway/MCP shared authentication pipeline.
- Repository scoping: `repositories/users.py` (`user_scope`, `get_scoped_user`,
  `list_scoped_users`), `repositories/agents.py` (`list_agents`, `get_agent`),
  `api/registry.py` tool scoping, `api/policies.py` policy scoping,
  `integrations/github/service.py` installation scope and `adapters.py`
  tenant-equality assertion.
- `require_permission` RBAC/ABAC dependency, `permissions_for_user`,
  `append_security_event`, the global `AgentShieldError` handler, and the MCP
  bridge's `_translated_gateway_error` (reuses the app's registered handler).
- Recording-adapter test harness, `_create_fixture` / `_call` gateway helpers,
  and `McpClientSession`.

---

## 3. Vulnerabilities / missing tasks discovered

- **Missing tenant lifecycle** (no organization status, no provisioning /
  suspension / activation, no suspension enforcement). Not an exploitable
  cross-tenant hole, but a required STEP 6 capability gap. Closed.
- **No new cross-tenant vulnerability** was found in the audited tenant-facing
  paths; isolation was already fail-closed and DB-derived.
- **Pre-existing, unrelated schema drift** (id indexes from `UUIDPrimaryKeyMixin`,
  unique-constraint-vs-unique-index differences, `mfa_recovery_codes.created_at`)
  surfaced by `alembic check`. **Out of scope** for STEP 6; left unchanged per the
  safety rules. None of it concerns `organizations.status`.

---

## 4. Changes implemented

**Tenant lifecycle model**
- `OrganizationStatus` (`ACTIVE` / `SUSPENDED`) and `Organization.status`
  (non-native enum → `VARCHAR(20)` + CHECK, default/server-default `ACTIVE`).

**Least-privilege lifecycle authority**
- `require_super_admin` dependency: provisioning/suspension/activation are
  **platform-operator actions**, deliberately **not** grantable permissions, so a
  tenant admin cannot acquire global lifecycle privileges. Non-super-admin
  attempts are audited (`AUTHORIZATION_DENIED`).
- `organizations:read` added to the permission registry for tenant-scoped reads.

**Suspension enforcement (fail closed)**
- `require_permission` (console): after the `super_admin` bypass and **before**
  grants, a suspended organization raises `TenantSuspendedError` (`403`, code
  `TENANT_SUSPENDED`) and audits `TENANT_SUSPENDED_ACCESS`.
- `authenticate_agent` (gateway + MCP): after agent active/suspended checks, a
  suspended organization raises `TenantSuspendedError`; the gateway audits
  `GATEWAY_AUTH_FAILED` (reason `TENANT_SUSPENDED`) attributed to the verified
  agent. The MCP bridge renders it as JSON-RPC `-32000` at HTTP 200 with
  `data.error.code = TENANT_SUSPENDED`. The adapter is never invoked.
- `super_admin` and organization-less identities are unaffected by a tenant's
  suspension. Status is read live from the DB each request (immediate effect, no
  session invalidation needed; activation restores without re-provisioning).

**Lifecycle API/service** (`/api/v1/organizations`)
- `POST ""` provision (super_admin): creates `ACTIVE`; optionally binds an
  **organization-less** initial admin (already-tenanted → `409`, missing → `404`);
  audits `TENANT_PROVISIONED` (HIGH). Initial admin validated **before** org creation.
- `GET ""` / `GET "/{id}"` (organizations:read): tenant-scoped; foreign id → `404`.
- `POST "/{id}/suspend"` / `POST "/{id}/activate"` (super_admin): `404` unknown,
  `409` already-in-state; audit `TENANT_SUSPENDED` (HIGH) / `TENANT_ACTIVATED` (MEDIUM).

**Errors:** `TenantSuspendedError(AuthorizationError)` → `403`, code `TENANT_SUSPENDED`.

---

## 5. Files created / modified (STEP 6 only)

**Created — backend**
- `backend/migrations/versions/0008_tenant_lifecycle.py`
- `backend/app/schemas/organizations.py`
- `backend/app/repositories/organizations.py`
- `backend/app/services/organizations.py`
- `backend/app/api/organizations.py`
- `backend/tests/security/test_tenant_lifecycle.py`
- `backend/tests/security/test_suspended_tenant_enforcement.py`

**Modified — backend**
- `backend/app/models/organization.py` (status enum + column)
- `backend/app/core/errors.py` (`TenantSuspendedError`)
- `backend/app/core/dependencies.py` (`require_super_admin` + suspension gate)
- `backend/app/gateway/auth.py` (suspended-org check)
- `backend/app/gateway/router.py` (`TenantSuspendedError` in audited auth branch)
- `backend/app/schemas/roles.py` (`organizations:read`)
- `backend/app/api/router.py` (mount organizations router)
- `backend/tests/conftest.py` (revision guard += `0008_tenant_lifecycle`)

**Created — docs / report**
- `docs/multi-tenant-architecture.md`
- `STEP6_MULTI_TENANT_FINAL_REPORT.md` (this file)

**Modified — docs**
- `docs/architecture.md` (corrected stale "single-tenant MVP" statements; updated date)

> The working tree also contains many **prior-step (STEP 2–5)** uncommitted
> changes (e.g. `api/agents.py`, `api/policies.py`, `api/registry.py`,
> `api/users.py`, `services/*`, GitHub integration, MFA, audit). Those were
> **preserved untouched** by STEP 6 and are not STEP 6 modifications. The
> tenant-scoping logic in those files already existed and was reused.

---

## 6. Database / migration changes

`migrations/versions/0008_tenant_lifecycle.py` — revision `0008_tenant_lifecycle`,
down-revision `0007_github_integration` (new head).

- **Upgrade:** `organizations.status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE'` +
  CHECK constraint `ck_organizations_status` (`status IN ('ACTIVE','SUSPENDED')`).
  Existing rows backfill to `ACTIVE`.
- **Downgrade:** drop CHECK constraint, then drop column.
- Non-native enum (VARCHAR + CHECK) chosen so the migration is reversible without
  `DROP TYPE`.

**Verification (disposable databases only — never production):**
- Full chain `base → 0008` on a fresh DB (`agentshield_mig_verify`).
- Sentinel-row reversibility: at `0008` status `SUSPENDED`; `downgrade -1 → 0007`
  removes the column but **preserves the row**; re-`upgrade head → 0008` restores
  status backfilled `ACTIVE`.
- `alembic check`: **no drift** for `status` / `ck_organizations_status`
  (pre-existing unrelated drift noted in §3, out of scope).
- Main test DB `agentshield_test` upgraded to `0008_tenant_lifecycle (head)`.

---

## 7. Tenant isolation test scenarios / results

**New: `tests/security/test_tenant_lifecycle.py` (7 tests — all pass)**
- Provisioning reserved to super_admin (org admin + org-less → `403`, count
  unchanged, ≥2 `AUTHORIZATION_DENIED`).
- super_admin provisions an `ACTIVE` tenant (+ `TENANT_PROVISIONED`).
- Provisioning binds only an organization-less initial admin (bind ok;
  already-tenanted → `409` no org created; missing → `404`).
- Client-supplied lifecycle fields (`status`/`organization_id`/`id`) → `422`.
- Suspend/activate reserved to super_admin (org admin own/cross → `403`; super
  suspend → `SUSPENDED`, again → `409`, activate → `ACTIVE`, unknown → `404`).
- Tenant reads scoped (member sees own only, foreign → `404`; org-less empty;
  super_admin sees all).
- Lifecycle transitions audited (`TENANT_PROVISIONED`/`SUSPENDED`/`ACTIVATED`).

**New: `tests/security/test_suspended_tenant_enforcement.py` (5 tests — all pass)**
- Suspended-tenant **gateway** call → `403 TENANT_SUSPENDED`, adapter **0** calls;
  `GATEWAY_AUTH_FAILED` audited to the verified agent; ACTIVE baseline and
  post-activation calls reach the adapter **exactly 1**.
- Suspended-tenant **MCP** `tools/call` → JSON-RPC `-32000` (`TENANT_SUSPENDED`),
  adapter **0**; authorized calls adapter **1**.
- Suspended-tenant **console** ops (GET/POST agents, GET users, GET organization)
  → `403 TENANT_SUSPENDED`; no resource created; super_admin exempt; activation
  restores. (Operator uses a separate client/cookie jar so the tenant session is
  not overwritten.)
- **Concurrent multi-tenant** requests: suspended tenant denied (adapter 0) while
  active tenant allowed (adapter exactly 1), fired via `asyncio.gather`.
- Organization-less agent unaffected by a tenant's suspension (adapter 1).

**Existing suites re-run and passing (not weakened/skipped/deleted):**
`test_cross_tenant_isolation.py`, `test_user_admin_tenant_isolation.py`,
`test_orgless_admin_ownership.py`, `test_gateway_flow.py`, `test_mcp_integration.py`,
plus all gateway/MCP/GitHub regression suites.

Adapter-call invariant honored throughout: **denied → 0 invocations; authorized →
exactly 1**.

---

## 8. Full test count / coverage

- **Tests collected:** **813** (baseline 801 + 12 new tenant tests).
- **Full backend suite:** completed with **exit code 0 — zero failures**,
  **total coverage 93.25%** (baseline 93.05%; coverage gate `fail_under=80` met).
- New tenant modules at 100% line coverage: `repositories/organizations.py`,
  `schemas/organizations.py`, `services/organizations.py`, `models/organization.py`.
- **Final confirmation re-run — COMPLETE.** Executed after the behavior-preserving
  lint/mypy fixes (EOF newlines, line wraps, removal of one unused variable, and an
  equivalent `scalar` → `execute().scalar_one_or_none()` PK lookup) on the disposable
  `agentshield_test` DB at head `0008_tenant_lifecycle`:
  - **Collected: 813 · Passed: 813 · Failed: 0 · Skipped: 0 · Errors: 0** (exit code 0).
  - **Total coverage: 93.25%** (5391 statements, 364 missed); `fail_under=80` threshold met.
  - Counts confirmed from the run's progress output (813 status characters, all `.`;
    zero `F`/`E`/`s`/`x`/`X`) and the collection-only total. The `-q` summary line is
    suppressed because `pyproject` addopts already includes `-q` (effective `-qq`).

---

## 9. Lint / format / type / frontend / migration results

- **ruff check (`app tests`):** `All checks passed!`
- **ruff format --check (`app tests`):** `158 files already formatted`
- **strict mypy (`app`):** `Success: no issues found in 90 source files`
  (plugins: pydantic.mypy, sqlalchemy.ext.mypy.plugin).
- **Frontend:** **not modified** in STEP 6 (backend-only lifecycle API). Per the
  brief's "IF frontend modified" condition, frontend TS/lint/tests/build were not
  re-run. Frontend previously passed at the STEP 5 baseline.
- **Migration up/down/re-up:** verified on disposable DBs (§6). No production
  database or infrastructure was migrated or modified.

---

## 10. Remaining incomplete tasks + exact reasons

All in-scope STEP 6 tasks are implemented and verified. The following are
**explicitly out of scope** (documented limitations, not incomplete STEP 6 work):

- **Tenant self-service provisioning, per-tenant quotas/billing** — not requested
  by STEP 6; provisioning is intentionally a platform-operator action.
- **Per-tenant custom role catalogue** — roles are global permission templates by
  existing design; isolation is on resource ownership. Rebuilding this would
  violate "do not rebuild already working features".
- **Pre-existing unrelated schema drift** (id indexes, unique-constraint-vs-index,
  `mfa_recovery_codes.created_at`) — out of scope; left unchanged per safety rules.
- **Horizontal scaling / data residency / sharding** — single-instance deployment
  assumption retained.
- **Roadmap items #10/#11/#13/#14/#15/#16 and STEP 7** — not started, per the brief.

---

## 11. Manual configuration required

- **None for STEP 6 functionality.** Migration `0008` applies automatically via
  the normal `alembic upgrade head` deploy step; `status` backfills to `ACTIVE`,
  so existing tenants remain active with no manual data change.
- **Operator note:** tenant provisioning/suspension/activation requires a
  `super_admin` account. There is no new environment variable, secret, or external
  service. No `.env` files were modified.
- **Deploy reminder (unchanged policy):** run migrations against a staging-like
  disposable DB first; never auto-migrate production on startup.

---

## 12. Git status + confirmation

- **Branch:** `main`; **HEAD:** `0d386df` (unchanged).
- **No commits and no pushes** were made during STEP 6.
- All prior uncommitted work was **preserved**; nothing was overwritten or
  discarded. STEP 6 added the files in §5 on top of the existing working tree.
- **No production database or infrastructure** was modified. Production containers
  (`agentshield_db`, `agentshield_redis`, `agentshield_backend`,
  `agentshield_frontend`) were left untouched; only disposable test containers
  (`agentshield_test_db`, `agentshield_test_redis`, `agentshield_verify`) and
  disposable databases were used.
- **No secrets or credentials** were exposed; no real GitHub API calls were made
  (GitHub isolation verified via existing mock-based suites).
- **No security control or test was weakened, skipped, or deleted.**

---

### Verdict: **COMPLETE**

Every in-scope STEP 6 requirement (audit, isolation reuse, lifecycle
implementation, reversible migration, auth/authz boundaries, gateway/MCP
suspension enforcement, security tests, documentation, and verification) was
implemented and verified against the disposable test environment. Out-of-scope
limitations are documented in §10.