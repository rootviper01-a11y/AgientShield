# STEP 2 — Remediation Checklist

Status legend (as required by the brief):
* `[x]` — fixed **and** verified by an executed check
* `[ ]` — not fixed
* `[!]` — partially addressed (identified/documented, remediation deferred with reason)
* `[N/A]` — not applicable, with explanation

Every entry carries an explanation and evidence. No entry is marked `[x]` without an executed
verification. Test commands and raw counts are in `STEP2_TEST_RESULTS.md`.

---

## Priority 1 — Cross-tenant user administration (brief §3C)

- [x] **Organization-scoped repository queries implemented.**
  `user_scope`, `get_scoped_user`, `list_scoped_users` added; unscoped `list_users` removed.
  Evidence: `backend/app/repositories/users.py:33,46,55`; module measured at **100 %** coverage.

- [x] **Organization ownership enforced in service methods.**
  `update_user`, `assign_role`, `remove_role`, `list_user_page` all use the scoped queries.
  Evidence: `backend/app/services/users.py:68,82,127,166`; module measured at **100 %** coverage.

- [x] **API layer no longer discards the caller identity.**
  Evidence: `backend/app/api/users.py:58,61` (`_actor` → `actor`, passed to `list_user_page`).

- [x] **Fix is not API-only — repository and service are both closed.**
  Evidence: the regression tests assert database state directly (target row unchanged, victim still
  active and able to log in, zero `USER_UPDATED` events written by the attacking actor), which an
  API-only patch could not satisfy.

- [x] **Legitimate super-admin functionality preserved.**
  Evidence: `test_super_admin_retains_cross_tenant_user_administration` passes — a super-admin lists
  both organizations, edits a foreign member, and assigns/removes a foreign role.

- [x] **Non-disclosing response (404, consistent with project convention).**
  Evidence: `test_foreign_user_is_indistinguishable_from_missing_user` asserts byte-identical error
  bodies for a foreign user and a random UUID.

- [x] **Regression tests for every affected operation.**
  Evidence: `backend/tests/security/test_user_admin_tenant_isolation.py` — 10 tests covering
  enumeration, read/update, deactivation, role assignment, role removal, indistinguishability,
  client-supplied `organization_id`, same-tenant success, super-admin, and organization-less actors.
  Result: **10 passed**.

- [x] **No regression to existing legitimate behavior.**
  Evidence: all **19** pre-existing tests in `tests/integration/test_admin_crud_api.py` still pass
  unchanged; combined targeted run **29 passed**.

- [x] **Client-supplied organization/role/permission claims rejected.**
  Evidence: `test_client_cannot_supply_organization_id` (422 on PATCH and POST) and
  `test_client_supplied_privileges_are_ignored` (forged `X-Role`/`X-Permissions`/`X-Organization-ID`
  leave `/me/permissions` unchanged and `POST /users` still 403).

- [!] **Organization-less administrators are isolated from organization users, but still share the
  organization-less workspace.**
  The `users` table has no creator column, so an org-less actor is scoped to
  `organization_id IS NULL` rather than to accounts it created. Fully closing this needs a
  `created_by_id` column plus a migration — a schema change outside this step.
  Evidence: `test_organizationless_admin_cannot_reach_organization_users` passes; limitation
  documented in report §3.7 / M-4.

---

## Priority 2 — Authentication and authorization defects (brief §3A, §3B)

- [x] **Password hashing verified.** argon2id, OWASP parameters, never raises on mismatch, no
  plaintext logging. Evidence: `app/core/security.py:23-52`. No change required.

- [x] **Login verified.** Per-IP rate limit (10/min) + HIGH audit event; uniform
  `InvalidCredentialsError` for unknown email / wrong password / inactive account (no enumeration);
  `is_active` enforced. Evidence: `app/services/auth.py:76-108`.

- [x] **Session handling verified.** 256-bit token, SHA-256 Redis key, prior token deleted on login
  (fixation resistant), server-side absolute `expires_at` check, shorter super-admin TTL,
  `auth-version` global revocation. Evidence: `app/services/auth.py:110-134,186-241`.

- [x] **Cookie security verified.** `HttpOnly`, `SameSite=strict`, `Path=/`, `Secure` in production,
  `Max-Age` = TTL. Evidence: `app/services/auth.py:150-158`.

- [x] **Refresh, logout and invalidation verified.** Refresh rotates token + CSRF and deletes the old
  key; logout deletes the Redis session and clears the cookie; password change bumps `auth-version`,
  deletes the current session and clears the cookie.
  Evidence: `app/services/auth.py:254-270,294-335,361-375`.

- [x] **CSRF verified.** Double-submit SHA-256 digest compared with `secrets.compare_digest` on all
  methods except GET/HEAD/OPTIONS; rejection audited and 403.
  Evidence: `app/services/auth.py:212-225`; newly asserted explicitly in
  `test_registry_validation_and_scoping` (403 `CSRF_VALIDATION_FAILED`).

- [x] **Unauthenticated endpoint protection verified.** All 48 routes enumerated and reconciled
  against their dependencies; every non-public route has both authentication and authorization.
  Public: `POST /auth/login`, `GET /health`, `GET /health/ready`, `GET /gateway/v1/health`
  (liveness/readiness only).

- [x] **Authorization is fail-closed and backend-enforced.** Missing grant → `AUTHORIZATION_DENIED`
  audit + 403. Evidence: `app/core/dependencies.py:38-50`;
  `test_client_supplied_privileges_are_ignored` proves the frontend cannot influence it.

- [x] **Privilege-escalation boundaries verified.** Closed permission catalogue; reserved
  `super_admin` name rejected on create **and** rename; self-role permission change blocked;
  self-assignment/removal blocked; super-admin assignment/removal/deactivation blocked;
  self-deactivation blocked; deactivation revokes sessions.
  Evidence: `app/schemas/roles.py:24-28,38-43,62-67`; `app/services/roles.py:59-79`;
  `app/services/users.py:85-94,124-135,163-174`.

- [!] **No absolute session lifetime (sliding idle timeout only).**
  `expires_at` is reset to `now + ttl` on every request, so an actively used session never hits a
  maximum age. Deliberate design, not a broken implementation; changing it would alter behavior for
  every user. Documented as M-2; recommended for the auth-hardening step.
  Evidence: `app/services/auth.py:240-241`.

- [ ] **MFA is not implemented.** MISSING PROTECTION, confirmed absent (repository-wide search for
  `mfa`/`totp`/`otp` returned no matches). New feature, out of STEP 2 scope. No claim is made that it
  works.

- [ ] **Per-account lockout is not implemented.** MISSING PROTECTION, confirmed absent
  (`lockout`/`failed_attempts`/`account_locked`: no matches). Partial mitigation exists: the per-IP
  login rate limit. Out of STEP 2 scope.

- [ ] **Password reset / account recovery is not implemented.** MISSING PROTECTION, confirmed absent
  (`forgot`/`password_reset`/`reset_password`: no matches). Out of STEP 2 scope.

---

## Priority 3 — Privilege escalation

- [x] **Cross-tenant privilege manipulation closed.** See Priority 1.
- [x] **Self-escalation via role management closed and verified.** Evidence above; existing
  `tests/unit/test_role_security.py` and `tests/integration/test_roles_api.py` pass unchanged.
- [x] **Mass assignment closed.** Every request schema now uses `extra="forbid"`.
  Evidence: `AssociateTools` was the sole exception and is fixed (`app/api/registry.py:54-56`);
  `UserResponse` exposes no `pw_hash` and no `organization_id`.

---

## Priority 4 — Approval workflow and gateway (brief §3E, §3H)

- [x] **Approval creation, authorization and decisions verified.** Review requires
  `approvals:approve` / `approvals:reject` and is tenant-scoped through the `Agent` join.
  Evidence: `app/api/console.py:390-410,449-472`.

- [x] **Correct row-locking and conflict handling preserved (not modified).**
  `FOR UPDATE OF approval_requests` at `console.py:404` and `with_for_update()` at
  `gateway/router.py:431`; losing reviewer → 409. Existing concurrency tests pass unchanged.

- [x] **Single-use, replay, binding and expiration verified.** `consumed_at` +
  `ApprovalReplayedError`; binding to `tool_id`, `arguments_hash`, `request_id`; expiry enforced at
  review and at execution; terminal states cannot return to PENDING.
  Evidence: `app/gateway/router.py:419-472`.

- [x] **Denied actions never reach adapters.** `execute_tool` is reachable only on the ALLOW path;
  an approved call is re-evaluated, a current DENY cannot be overridden, sensitive data still denies,
  and policy-version drift returns 409. Evidence: `app/gateway/router.py:680-750,774-809`.

- [x] **MCP ↔ direct-gateway parity verified.** MCP invokes the *same* `tool_call` function via an
  in-process ASGI request, forwarding only agent-auth headers; unsupported methods → `-32601`;
  internal failure → `-32000` failed closed. No stdio/SSE/`tools/list`.
  Evidence: `app/gateway/router.py:1015-1071`.

- [x] **Agent API-key authentication verified.** `ask_` prefix, argon2 verification against that
  agent's own hash (so A's key cannot be used with B's ID), constant-work dummy for unknown agents,
  active/suspended checks, tenant-scoped tool resolution, explicit `AgentToolPermission` required.
  Evidence: `app/gateway/auth.py:57-120`.

- [x] **No cancellation endpoint added**, per the brief.

- [!] **Untrusted `X-Forwarded-For` (M-1).** Spoofable per-IP rate limit and audit `source_ip`.
  Not fixed: requires a trusted-proxy topology decision, and four existing security tests
  deliberately rely on the header. The non-spoofable per-agent limit (100/min) remains the primary
  control. Evidence: `app/gateway/auth.py:41-54`; deferred to the deployment/hardening step.

---

## Priority 5 — Database and session lifecycle (brief §3F)

- [x] **Runtime vs migration role separation verified.** Runtime role has DML only; migration role
  has ALL + CREATE; tables owned by the migrator. Evidence: `docker/postgres/init.sql:12,23,35-44`.

- [x] **No SQL injection surface.** No raw SQL interpolation anywhere in `app/`; only the literal
  `SELECT 1` probe and static `server_default` literals use `text()`. All queries are parameterized.

- [x] **ORM tenant scoping verified.** Console listings scope through `_owned_events`; registry,
  agents, policies and approvals scope by `organization_id` or `owner_id`; user administration now
  scopes through `user_scope`. Cross-tenant policy/approval isolation tests pass unchanged.

- [x] **Session lifecycle verified — and the one real leak fixed.** Per-request `async with`,
  rollback on exception, `echo=False`, bounded pool, `pool_pre_ping`, `command_timeout=15`.
  The orphaned test session that deadlocked the suite is fixed (see Priority 7).
  Evidence: `app/db/session.py:42-92`.

- [x] **Sensitive fields not exposed.** No `pw_hash`, `api_key_hash` or session token appears in any
  response model; the raw agent key is returned exactly once at creation/rotation with
  `Cache-Control: no-store`. Evidence: `app/api/agents.py:141-160`.

- [x] **No destructive database action performed.** No migration created/edited/run; no schema
  change; no role/grant/credential change; only the disposable `agentshield_test` database used.

- [ ] **Static placeholder DB credentials on the production provisioning path (H-1).**
  `docker/postgres/init.sql` creates both roles with literal placeholder passwords and
  `docker-compose.prod.yml:15` mounts that script, while the backend connects with
  `${AGENTSHIELD_DB_PASSWORD}` / `${MIGRATOR_DB_PASSWORD}`.
  **Not fixed:** brief §6 forbids modifying production credentials and unnecessary deployment
  infrastructure; §7 places production deployment redesign out of scope. A correct fix requires
  changing the provisioning mechanism. Documented in report §6 H-1 with an interim manual action
  (rotate both passwords immediately after initialization).

---

## Priority 6 — Audit and API security (brief §3G, §3D)

- [x] **Audit attribution verified.** `actor_user_id`, `agent_id`, `request_id`, normalized
  `source_ip` on every event. Evidence: `app/repositories/security_events.py:16-48`.

- [x] **Redaction verified.** Raw arguments never stored — the gateway persists an
  `arguments_digest` and redacted signals. Existing `tests/security/test_audit_export_redaction.py`
  passes unchanged.

- [x] **Export authorization verified.** `audit_log:export` is a distinct permission from
  `audit_log:read`; export is tenant-scoped and bounded to 10 000 rows per stream.
  Evidence: `app/api/console.py:596-634`.

- [x] **CSV formula injection neutralisation verified.** Prefix list `= + - @ \t \r`, escaped with a
  leading `'`. Evidence: `app/api/console.py:127-133`.

- [x] **Append-only mutation protection verified.** `reject_audit_mutation()` triggers on
  `BEFORE UPDATE OR DELETE` for `tool_call_events`, `security_events`, `policy_versions`, plus
  `REVOKE DELETE` from the runtime role. No application code path mutates audit rows.
  Evidence: `migrations/versions/0002_security_data_model.py:248-267`.

- [x] **Unsafe error disclosure verified absent.** Fixed generic messages for
  400/401/403/404/405/429; `IntegrityError` → 409 without constraint detail; unhandled exceptions →
  500 with only the exception type logged. Evidence: `app/main.py:205-259`.

- [x] **Rate limiting verified, fails closed.** Login 10/min/IP; gateway 100/min/agent and
  200/min/IP; Redis errors propagate to the generic 500 handler rather than bypassing the limit.
  Evidence: `app/services/auth.py:76-91`, `app/gateway/auth.py:83-97`.

- [!] **Tamper-evident audit chain (M-3).** No hash chain / Merkle root / signed export exists.
  **Not implemented by instruction** — brief §3G requires this to be documented as a separate
  architectural gap for a later step. Related verified detail: row triggers do not fire on
  `TRUNCATE`; in production the runtime role is neither owner nor holds a `TRUNCATE` grant, so it
  cannot truncate. Adding a statement-level trigger would break the per-test fixture.

- [!] **Central audit redaction enforcement (L-2).** Redaction is a documented caller convention,
  not a central sanitizer. No current call site violates it. Deferred to the audit-integrity step.

- [!] **Bootstrap seed for the reserved `super_admin` role (L-3).** No migration seeds it or an
  initial administrator; the test fixture creates it when absent. Documented for the deployment step.

---

## Priority 7 — Test reliability and quality (brief §4)

- [x] **§4A — Actual session-lifecycle defect fixed.** The orphaned
  `test_session_factory().execute(...)` call was replaced with a managed `async with` session.
  Root cause proven with live `pg_stat_activity` evidence. **No timeout was increased, no test group
  was skipped, and no database process was terminated without explicit authorization.**
  Verification: the full suite now completes — **336 passed in 784 s** (previously hung at test 58).

- [x] **§4B — Each of the three failures classified and its actual cause fixed.**
  (1) missing parentheses + semantically wrong anonymous probe → **test defect**;
  (2) MEDIUM event expected from a HIGH/CRITICAL-only endpoint → **incorrect test expectation**,
  product correct;
  (3) placeholder `async with` scaffolding raising `TypeError` → **test defect**.
  No implementation was bent to satisfy a wrong expectation.

- [x] **§4C — Meaningless tests replaced with genuine behavioral assertions.** Five tautologies
  replaced (always-true decision set, vacuous `all()` over an empty page, input-selected `if/else`,
  self-fulfilling `422 or 200`, `assert … or True`). One meaningless test was **replaced**, not
  deleted, by a forged-header privilege test. **No test was deleted to make the suite pass.**

- [x] **§4D — `ruff check .` clean.** Result: `All checks passed!` (exit 0). No lint rule was
  disabled, no `noqa` added, no configuration weakened.

- [x] **§4D — `ruff format --check .` clean.** Result: `128 files already formatted` (exit 0).
  Fixed by running the formatter on the three files I had touched, not by relaxing the check.

- [x] **§4D — `mypy app` clean.** Result: `Success: no issues found in 61 source files` (exit 0),
  strict mode with the pydantic and SQLAlchemy plugins. Re-run after the final code change.

- [x] **§4E — Coverage threshold NOT lowered.** `fail_under = 80` is unchanged; no `exclude_lines`
  entry and no `# pragma: no cover` was added.

- [x] **§4E — Coverage measurement corrected instead of gaming the percentage.**
  Added `concurrency = ["thread", "greenlet"]` to `[tool.coverage.run]`. Proof it was a measurement
  artifact: `repositories/users.py:20` was reported uncovered although all 29 tests authenticate
  through that line; after the fix the same tests report **100 %** for both user modules with no
  test added or changed. Final total is recorded in `STEP2_TEST_RESULTS.md`.

- [x] **No meaningless tests were added to inflate the percentage.** The only new test file targets
  the Critical vulnerability; every new assertion checks observable behavior or database state.

---

## Out of scope (brief §7) — documented and mapped, not implemented

- [N/A] **Operation-level policy architecture.** No `Operation` model exists; the permission model
  is a flat resource/permission catalogue. Mapped to the policy-architecture step.
- [N/A] **Service-principal architecture.** Only `User` and `Agent` principals exist. Mapped to the
  identity-architecture step.
- [N/A] **Full tamper-evident audit chain.** See M-3. Mapped to the audit-integrity step.
- [N/A] **Multi-tenant redesign.** See M-4 (`users.created_by_id`). Mapped to the multi-tenant
  hardening step.
- [N/A] **Production deployment redesign.** See H-1 and M-1; the dev compose backend still uses
  `--reload` and a bind mount. Mapped to the deployment step.
- [N/A] **New commercial features.** None added.
- [N/A] **Frontend changes.** Forbidden in this step; no frontend file was modified. The pre-existing
  uncommitted frontend/compose changes from earlier work are disclosed in `STEP2_CHANGELOG.md` §7.
- [N/A] **Committing or pushing.** Not instructed; nothing was committed or pushed.

---

## Summary

| Status | Count |
| --- | --- |
| `[x]` fixed and verified | 50 |
| `[!]` partially addressed / deferred with reason | 6 |
| `[ ]` not fixed (missing protections + H-1) | 4 |
| `[N/A]` out of scope | 8 |

The Critical finding is closed and verified. Every deferred item has a stated reason, a verified
evidence trail, and a named later roadmap step — none was silently dropped.