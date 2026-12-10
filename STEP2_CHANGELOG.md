# STEP 2 — Changelog

Scope: backend security verification and remediation (roadmap step 2).
Date: 2026-11-11
Nothing was committed or pushed. No frontend file was modified in this step.

---

## 1. Application code modified

### `backend/app/repositories/users.py`
**Purpose:** enforce the organization boundary for user administration (Critical BOLA/IDOR fix).
* Added `user_scope(actor)` — super-admin → unrestricted; organization actor → matching
  `organization_id`; organization-less actor → `organization_id IS NULL`.
* Added `get_scoped_user(session, actor, user_id)`.
* Added `list_scoped_users(session, actor, offset, limit)` — applies the scope to **both** the page
  query and the count query so `meta.total` cannot leak another tenant's size.
* **Removed** the unscoped `list_users`.
* **Retained** `get_user_by_id` unscoped (it is the session-identity lookup used by
  `app/services/auth.py:177`) and added a docstring warning that it must never be used to authorize
  administration. Scoping it would have broken authentication for all users.
* Import changed to `from sqlalchemy import ColumnElement, func, select, true`.

### `backend/app/services/users.py`
**Purpose:** route every administrative operation through the scoped repository queries.
* Import changed from `get_user_by_id, list_users` to `get_scoped_user, list_scoped_users`.
* `list_user_page` gained an `actor: User` parameter and delegates to `list_scoped_users`.
* `update_user`, `assign_role`, `remove_role` now resolve the target with `get_scoped_user`.
* **All existing privilege guards preserved unchanged**: self-deactivation, super-admin
  deactivation, self role assignment/removal, reserved-role assignment/removal,
  `PRIVILEGE_CHANGE_BLOCKED` auditing, and `auth-version` bump on deactivation.

### `backend/app/api/users.py`
**Purpose:** stop discarding the caller's identity on the listing endpoint.
* `list_users_route`: `_actor` → `actor`, and `list_user_page(session, actor, page, page_size)`.
* No route path, method, status code, permission, or response model changed.

### `backend/app/api/registry.py`
**Purpose:** input-validation consistency (Low finding L-1).
* `AssociateTools` gained `model_config = ConfigDict(extra="forbid")`. It was the only request
  schema in the API that still used Pydantic's default `extra="ignore"`. Extra fields were never
  applied to the model, so this closes a consistency gap rather than an exploitable mass-assignment
  hole.

---

## 2. Configuration modified

### `backend/pyproject.toml`
**Purpose:** correct coverage measurement (Medium finding §4.4 of the security report).
* Added to `[tool.coverage.run]`:
  ```toml
  concurrency = ["thread", "greenlet"]
  ```
  with a comment explaining that SQLAlchemy's async driver resumes inside greenlets and argon2
  hashing runs in anyio worker threads.
* **`[tool.coverage.report] fail_under = 80` was NOT changed.** No `exclude_lines` entry was added
  and no `# pragma: no cover` was introduced anywhere.
* No dependency was added, removed, upgraded or downgraded. No ruff or mypy setting was relaxed.

---

## 3. Tests modified

### `backend/tests/integration/test_console_and_registry.py`
**Purpose:** fix the suite-wide deadlock, the three failing tests, and five meaningless assertions.
* **Deadlock fix:** the final test no longer calls `test_session_factory().execute(...)` without
  `async with`. The orphaned session held a lock on `roles` and blocked the next test's `TRUNCATE`.
* `test_me_permissions_are_server_derived`: added the missing parentheses around the awaited
  response; the anonymous probe now clears the fixture client's session cookie first, so it is a
  genuine unauthenticated request. Removed the filler `assert scoped_id is not None`.
* `test_console_listings_and_filters`: creates a real DENY policy and asserts `decision == "DENY"`;
  asserts the DENY `request_id` is present in the deny-filtered page; corrected the threat-signals
  expectation (MEDIUM `AGENT_TOOLS_CONFIGURED` is excluded by design) and added a HIGH
  `GATEWAY_TOOL_CALL_DENIED` positive control.
* `test_registry_validation_and_scoping`: replaced the input-selected `if/else` with explicit 422
  cases plus a 201 case that pins the normalized default schema; replaced the self-fulfilling
  `422 or 200` assertion with explicit CSRF-rejection (403 `CSRF_VALIDATION_FAILED`) and
  clear-association (200 + verified empty listing) assertions.
* `test_console_requires_permissions`: removed the `async with client.__class__(**{})…` placeholder
  and the `_dummy()` helper. All seven real 401 assertions retained.
* `test_consent_selection_is_not_used` (`assert … or True`) **replaced** by
  `test_client_supplied_privileges_are_ignored`, which proves forged `X-Role`, `X-Permissions` and
  `X-Organization-ID` headers cannot change effective permissions or authorize `POST /users`.
* Removed the now-unused `from sqlalchemy import select` import.
* **No test was deleted, skipped, deselected or weakened.** Test count in this file is unchanged (9).

---

## 4. Files created

| File | Purpose |
| --- | --- |
| `backend/tests/security/test_user_admin_tenant_isolation.py` | 10 regression tests for the Critical cross-tenant user-administration fix, using two real organizations, real logins, real HTTP calls and direct DB read-back |
| `STEP2_BACKEND_SECURITY_REPORT.md` | Findings, severity, root cause, evidence, remediation and deferrals |
| `STEP2_REMEDIATION_CHECKLIST.md` | Per-item status with explanation and evidence |
| `STEP2_TEST_RESULTS.md` | Exact commands and measured results |
| `STEP2_CHANGELOG.md` | This file |

---

## 5. Database and migration changes

**None.**

* No migration was created, edited, run, upgraded, downgraded or deleted.
* No schema object was created, altered or dropped.
* No `DROP`, `TRUNCATE`, `DELETE`, `RESET` or recreate operation was performed by me against any
  database. The only `TRUNCATE` statements executed were the pre-existing per-test fixture in
  `tests/conftest.py`, against the disposable `agentshield_test` database.
* No database role, grant, privilege or credential was modified.
* The only direct database write I performed was terminating one stale `idle in transaction`
  backend on `agentshield_test`, after explicit user authorization, to clear the deadlock.

---

## 6. API compatibility

| Surface | Change | Compatibility |
| --- | --- | --- |
| `GET /api/v1/users` | Results and `meta.total` are now tenant-scoped | Response shape unchanged. **Intended security fix:** callers legitimately see only their own organization (super-admins still see all). |
| `PATCH /api/v1/users/{id}` | Foreign-organization target → 404 | **Intended security fix.** Same-tenant behavior unchanged. |
| `POST /api/v1/users/{id}/assign-role` | Foreign-organization target → 404 | **Intended security fix.** Same-tenant behavior unchanged. |
| `DELETE /api/v1/users/{id}/roles/{role_id}` | Foreign-organization target → 404 | **Intended security fix.** Same-tenant behavior unchanged. |
| `POST /api/v1/users` | Unchanged | New users still inherit the actor's organization; `organization_id` in the body is still rejected with 422. |
| `PUT /api/v1/registry/agents/{id}/tools` | Unknown extra body fields now → 422 instead of being silently ignored | The only contract tightening. No existing test or caller sends extra fields (verified by grep). |
| All other endpoints | Unchanged | No path, method, status code, permission or response model was altered. |

Authentication, session, CSRF, approval, gateway and MCP contracts are **unchanged**.

---

## 7. Pre-existing uncommitted changes NOT made in STEP 2

These were already present in the working tree from earlier work in this session (the Phase A
remediation) and were **left untouched** by STEP 2. They are listed for full transparency because
`git status` shows them alongside the STEP 2 changes.

| File | Nature of the pre-existing change |
| --- | --- |
| `frontend/app/(dashboard)/layout.tsx` | Server-side session fetch prefers `INTERNAL_API_URL` over `NEXT_PUBLIC_API_URL` |
| `docker/docker-compose.yml` | Frontend service converted from `pnpm dev` + bind mounts to the production standalone build |
| `frontend/.dockerignore` | Added `.pnpm-store/` |
| `backend/.dockerignore` | Added `_unreferenced_legacy/` |

Untracked artifacts also predating STEP 2: `AGENTSHIELD_FINAL_COMPLETION_REPORT.md`,
`CURRENT_STATE_VERIFICATION.md`, `backend/package-lock.json`, `frontend/package-lock.json`,
`frontend/postcss.config.js`, `backend/zip_project.py`, `backend/_unreferenced_legacy/`.

**Known side effect carried over from Phase A (disclosed, not hidden):** an interrupted package
install left `frontend/node_modules` purged, so frontend tooling (`tsc`, `next`, `vitest`) cannot
currently run. STEP 2 forbids frontend modification, so this was **not** repaired here. It must be
restored with a clean install before any frontend verification is attempted.

---

## 8. Verification status of this changelog

Every code change listed above was exercised by the backend test suite and by the ruff / ruff-format
/ mypy gates. Exact commands, counts and coverage figures are recorded in `STEP2_TEST_RESULTS.md`.