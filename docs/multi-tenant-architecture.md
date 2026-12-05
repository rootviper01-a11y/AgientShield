# Multi-Tenant Architecture

AgentShield isolates tenants within a single instance. The **organization** is the
tenant boundary. This document describes the tenant model, how trusted tenant
context is derived and propagated, where isolation is enforced, the authorization
boundaries, the tenant lifecycle, the migration that introduced lifecycle status,
and the remaining limitations.

It complements `docs/architecture.md`, `docs/authentication.md`,
`docs/MCP_INTEGRATION.md` and `docs/github-integration.md`.

---

## 1. Tenant model

`Organization` (`app/models/organization.py`) is the tenant. Tenant-owned rows
carry a nullable `organization_id` foreign key (`ON DELETE RESTRICT`):

| Entity | Tenant column | Notes |
|--------|---------------|-------|
| `users` | `organization_id` | A user belongs to at most one organization. |
| `agents` | `organization_id` | The gateway derives the tenant from this column. |
| `tools` | `organization_id` | Registry tools are tenant-owned. |
| `policies` | `organization_id` | RBAC/ABAC policies are tenant-owned. |
| `github_installations` | `organization_id` | An installation is bound to exactly one tenant. |
| `github_repositories` | `organization_id` | Repositories inherit the installation's tenant. |

Entities that do **not** carry a direct tenant column are scoped **indirectly**
through their owning agent or actor:

- `tool_call_events`, `tool_executions` → via `agent_id` → `agents.organization_id`.
- `approval_requests` → via the tool-call event / agent.
- `security_events` → via `agent_id` or `actor_user_id` → the owning tenant.

**Roles are global permission templates, not tenant data.** `Role.name` is unique
globally and `RolePermission` rows define resource/permission grants. Tenant
isolation applies to *resource ownership* (the rows above), not to the role
catalogue. A role grants the same permissions everywhere; whether a user may act
on a given row is decided by that row's tenant scope. `UserRole` binds a user to a
role.

### Organization-less identities

- `super_admin` is a **platform operator**: it sees across tenants (`true()`
  scope) and is the only role that may provision/suspend/activate tenants. It is
  not a "tenant admin" and gains no tenant-specific data ownership.
- An organization-less, non-super-admin user has **no tenant**. Its scope is
  fail-closed: it may administer only itself and the organization-less accounts
  it explicitly created (`created_by_id`). Legacy organization-less rows with no
  recorded creator are reachable only by `super_admin`. This prevents orphaned
  accounts from pooling into a shared workspace.

---

## 2. Trusted tenant context and propagation

Tenant context is **always derived from the authenticated identity in the
database, never from client-supplied data**.

- **Console (session cookie):** `current_user` (`app/services/auth.py`) resolves
  the user from the Redis session token via `get_user_by_id`, loading the full
  ORM row including `organization_id` and roles. Every `require_permission`
  dependency receives this trusted `User`.
- **Gateway / MCP (agent API key):** `authenticate_agent` (`app/gateway/auth.py`)
  verifies `X-Agent-ID` + `X-Agent-API-Key` against the stored key hash and
  returns the `Agent` row. The tenant is `Agent.organization_id`. The MCP bridge
  (`POST /gateway/v1/mcp`) calls the same `authenticate_agent` through the shared
  gateway pipeline, so it cannot be a laxer second path.
- **GitHub:** the OAuth `state` is bound to the initiating user's
  `organization_id` and re-checked on callback (`integrations/github/router.py`);
  installations/repositories are scoped by `organization_id`
  (`integrations/github/service.py`). At execution time the adapter asserts the
  installation's tenant equals the calling agent's tenant
  (`integrations/github/adapters.py`) — authoritative and fail-closed.

Request bodies and headers cannot smuggle a tenant identifier: provisioning and
other write schemas use Pydantic `extra="forbid"`, so an unexpected
`organization_id`, `status` or `id` field is rejected with `422`. The JSON-RPC
`id` on the MCP path is never used as the audit correlation key.

---

## 3. Isolation strategy (repository + service layers)

Scoping is enforced where queries are built, so a missing filter cannot silently
expose another tenant's rows.

- **Organizations** — `app/repositories/organizations.py`:
  `organization_scope(actor)` returns `true()` for `super_admin`,
  `Organization.id == actor.organization_id` for a member, and `false()` for an
  organization-less actor. `get_scoped_organization` / `list_scoped_organizations`
  apply it; a foreign id yields `404` (no existence leak).
- **Users** — `app/repositories/users.py`: `user_scope(actor)`,
  `get_scoped_user`, `list_scoped_users` (member → own org; org-less → self +
  created org-less accounts; super_admin → all).
- **Agents** — `app/repositories/agents.py`: `list_agents` / `get_agent` filter by
  `Agent.organization_id == organization_id` for members, falling back to
  `owner_id` for organization-less actors.
- **Tools** — `app/api/registry.py`: queries filter
  `Tool.organization_id == user.organization_id` for members; organization-less
  actors are limited to owned/legacy rows.
- **Policies** — `app/api/policies.py`: list/read filter
  `Policy.organization_id == user.organization_id`; simulation scopes the target
  agent and tool to the caller's tenant.
- **GitHub** — `integrations/github/service.py` installation scope;
  `adapters.py` tenant equality assertion at execution.

Updates and deletes go through the same scoped lookups, so a cross-tenant id
resolves to `None` → `404` before any mutation. Indirectly-scoped entities
(events/approvals/executions) are reached only through their owning agent/actor.

The platform-only audit anchoring read (`app/audit/anchoring.py`) is intentionally
unscoped: it is a CLI/operator export over the whole append-only log, not a
tenant-facing API, and is not reachable through a tenant request.

---

## 4. Authorization boundaries

- **Deterministic authorization.** Decisions are made by the policy engine and
  RBAC/ABAC grants in code. No LLM independently authorizes a security-sensitive
  action; prompt-injection scoring only raises risk signals.
- **`require_permission(resource, permission)`** (`app/core/dependencies.py`):
  1. `super_admin` bypass (platform operator).
  2. **Tenant lifecycle gate:** if the user has an organization and its status is
     `SUSPENDED`, append a `TENANT_SUSPENDED_ACCESS` security event and raise
     `TenantSuspendedError` (`403`, code `TENANT_SUSPENDED`) — *before* grants are
     considered, so suspension fails closed regardless of role.
  3. Grant check against `permissions_for_user`; a missing grant appends
     `AUTHORIZATION_DENIED` and raises `AuthorizationError` (`403`).
- **`require_super_admin`** gates tenant provisioning/suspension/activation. These
  are deliberately **not** grantable permissions, so a tenant admin cannot acquire
  global lifecycle privileges. A non-super-admin attempt is audited
  (`AUTHORIZATION_DENIED`, resource `organizations`, permission `super_admin`).
- **Gateway/MCP** (`authenticate_agent`): after the agent `is_active` /
  `is_suspended` checks, if `Agent.organization_id` is set and the organization is
  `SUSPENDED`, raise `TenantSuspendedError`. The gateway records
  `GATEWAY_AUTH_FAILED` (reason `TENANT_SUSPENDED`) attributed to the *verified*
  agent id. The MCP bridge renders this as a JSON-RPC `-32000` error at HTTP 200
  carrying `data.error.code = TENANT_SUSPENDED`; the adapter is never invoked.
- **Admin in one tenant ≠ privileges in another.** A tenant admin's grants apply
  only within its own tenant's data scope; `super_admin` is the sole cross-tenant
  role.

---

## 5. Tenant lifecycle

Implemented in `app/services/organizations.py` + `app/api/organizations.py`
(mounted at `/api/v1/organizations`), schemas in `app/schemas/organizations.py`.

| Operation | Route | Authority | Behavior |
|-----------|-------|-----------|----------|
| Provision | `POST /api/v1/organizations` | `super_admin` | Creates an `ACTIVE` organization; optionally binds an **organization-less** initial admin. Already-tenanted admin → `409`; missing admin → `404`. Audits `TENANT_PROVISIONED` (HIGH). |
| List | `GET /api/v1/organizations` | `organizations:read` | Tenant-scoped page (member sees own; org-less sees none; super_admin sees all). |
| Read | `GET /api/v1/organizations/{id}` | `organizations:read` | Scoped; foreign id → `404`. |
| Suspend | `POST /api/v1/organizations/{id}/suspend` | `super_admin` | Sets `SUSPENDED`; already-suspended → `409`; unknown → `404`. Audits `TENANT_SUSPENDED` (HIGH). |
| Activate | `POST /api/v1/organizations/{id}/activate` | `super_admin` | Sets `ACTIVE`; already-active → `409`; unknown → `404`. Audits `TENANT_ACTIVATED` (MEDIUM). |

`Organization.status` is `OrganizationStatus` (`ACTIVE` / `SUSPENDED`), default
`ACTIVE`. Suspension is read live from the database on each request, so it takes
effect immediately without invalidating sessions; activation restores access
without re-provisioning. `super_admin` and organization-less identities are
unaffected by a tenant's suspension.

---

## 6. Migration changes

`migrations/versions/0008_tenant_lifecycle.py` (head, down-revision
`0007_github_integration`):

- **Upgrade:** add `organizations.status VARCHAR(20) NOT NULL` with
  `server_default 'ACTIVE'`, then add CHECK constraint `ck_organizations_status`
  (`status IN ('ACTIVE','SUSPENDED')`). Existing rows backfill to `ACTIVE`.
- **Downgrade:** drop the CHECK constraint, then drop the column.

The status uses a non-native enum (`VARCHAR` + CHECK) rather than a PostgreSQL
enum type so the migration is reversible without `DROP TYPE`. Verified on a
disposable database: full chain `base → 0008`, sentinel-row downgrade/re-upgrade
preserves data (status returns, backfilled `ACTIVE`), and `alembic check` reports
no drift for `status`/`ck_organizations_status`. No production database was
migrated.

---

## 7. Security tests

- `tests/security/test_tenant_lifecycle.py` — provisioning/suspension/activation
  authority, initial-admin binding rules, client-supplied lifecycle field
  rejection (`422`), tenant-scoped reads, lifecycle audit events.
- `tests/security/test_suspended_tenant_enforcement.py` — suspended-tenant
  gateway and MCP calls reach the adapter **zero** times; authorized calls reach
  it **exactly once**; activation restores; console resource operations return
  `403 TENANT_SUSPENDED`; `super_admin` exempt; organization-less agent
  unaffected; concurrent multi-tenant requests isolate a suspended tenant from an
  active one.
- Existing cross-tenant suites remain in force:
  `test_cross_tenant_isolation.py`, `test_user_admin_tenant_isolation.py`,
  `test_orgless_admin_ownership.py`, `test_gateway_flow.py`,
  `test_mcp_integration.py`.

---

## 8. Remaining limitations

- **No tenant self-service provisioning or billing/quotas.** Tenant creation is a
  platform-operator action; per-tenant resource quotas and billing are out of
  scope.
- **Roles are global templates.** There is no per-tenant custom role catalogue;
  isolation is on resource ownership, not on role definitions.
- **Suspension gates permission-checked operations.** Routes that require only
  authentication (e.g. logout, session introspection) remain available to a
  suspended tenant's members so they can end their session; no tenant resource
  operation is permitted.
- **Single-instance deployment.** Horizontal scaling and per-tenant data
  residency/sharding are not implemented.
- **Pre-existing schema drift** unrelated to tenancy (id indexes from
  `UUIDPrimaryKeyMixin`, unique-constraint-vs-index differences) is out of scope
  for STEP 6 and was left unchanged.