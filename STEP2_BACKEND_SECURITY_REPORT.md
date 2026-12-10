# STEP 2 — Backend Security Verification & Remediation Report

Project: **AgentShield** — Autonomous AI Agent Permission Firewall
Scope: `backend/` only. Step 2 of the 10-step roadmap.
Date: 2026-11-11
Status: **PARTIALLY COMPLETE** — all confirmed backend code defects in scope were remediated and
verified; four deployment/architecture-level findings were identified, verified and deliberately
deferred with reasons (see §6). No frontend file was modified in this step. Nothing was committed
or pushed.

Companion documents: `STEP2_REMEDIATION_CHECKLIST.md`, `STEP2_TEST_RESULTS.md`, `STEP2_CHANGELOG.md`.

---

## 1. Executive summary

| Area | Result |
| --- | --- |
| Critical findings | 1 found → **1 fixed and verified** (cross-tenant user administration) |
| High findings | 2 found → 1 fixed (suite-wide deadlock), 1 deferred (H-1 production credential provisioning) |
| Medium findings | 5 found → 2 fixed (coverage measurement, meaningless assertions), 3 deferred/documented (M-1, M-3, M-4) |
| Low findings | 4 found → 1 fixed (L-1 `extra="forbid"`), 3 documented (M-2, L-2, L-3) |
| Test-integrity defects | 4 found → **4 fixed** (1 deadlock + 3 failing tests) |

The deadlock appears in both the High row and the test-integrity row: it is one defect counted
along two dimensions (availability impact and test-suite reliability), not two separate defects.
M-2 was downgraded from Medium to Low after verification (§6), which is why it is tallied under Low.
| Missing protections (never implemented) | 3 confirmed absent: MFA, account lockout, password recovery |
| Backend test suite | **336 passed, 0 failed, 0 skipped, 0 deselected** |
| `ruff check .` | **pass** |
| `ruff format --check .` | **pass** |
| `mypy app` | **pass** (61 source files, strict mode) |
| Coverage | see `STEP2_TEST_RESULTS.md` — threshold **not lowered** (`fail_under = 80`) |

Checklist tallies (measured, not estimated): **50** items `[x]` fixed and verified, **6** `[!]`
deferred with reasons, **4** `[ ]` not fixed, **8** `[N/A]` out of scope.

The single Critical vulnerability was a **cross-tenant (BOLA/IDOR) break in user administration**:
any authenticated administrator could read, modify, deactivate, and assign or remove roles for
users belonging to *other* organizations. It was fixed at the repository, service **and** API
layers, and is covered by 10 new regression tests.

A second, non-obvious defect was found in the **verification tooling itself**: the coverage tracer
was not configured for SQLAlchemy's greenlet-based async driver, so it silently dropped every line
after the first `await` in a frame. This made fully exercised security code appear uncovered and
produced the misleading 78.91 % figure recorded in earlier reports. Correcting the measurement (not
the threshold) is documented in §5.

---

## 2. Method and safety boundary

* All database work used **only** the disposable `agentshield_test` PostgreSQL instance on
  `localhost:5433` (`docker/docker-compose.test.yml`). The guard in
  [backend/tests/conftest.py:35](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/tests/conftest.py#L35)
  refuses any other host or database name.
* No production database was contacted. No `DROP`, `TRUNCATE` (outside the existing per-test
  fixture), `DELETE`, schema reset, or destructive migration was run by me. No migration was
  created or edited. No DB role, grant, or credential was changed.
* No dependency was added, removed, upgraded or downgraded.
* No authorization check was weakened, no security test was disabled, skipped or deselected, and
  no test was deleted to obtain a green run. One meaningless test was **replaced** by a genuine
  behavioral test (§4.3), as the brief requires.
* No real secret was printed. Credential findings below reference placeholder names only.
* The frontend was not modified in this step.

---

## 3. CRITICAL — Cross-tenant user administration (FIXED, VERIFIED)

### 3.1 Finding

| Field | Value |
| --- | --- |
| Severity | **Critical** |
| Class | BOLA / IDOR — broken multi-tenant isolation (OWASP API1:2023) |
| Verdict before fix | DEFECT — confirmed by reading all three layers |
| Verdict after fix | FIXED and VERIFIED by regression tests |

### 3.2 Root cause

`app/repositories/users.py` exposed only **unscoped** queries. `get_user_by_id` filtered on
`User.id` alone and `list_users` had no tenant predicate at all. The service layer
(`app/services/users.py`) used those queries for every administrative operation, and the API layer
(`app/api/users.py`) never passed the caller's identity into the listing query. Consequently the
`organization_id` boundary was enforced nowhere on this surface.

### 3.3 Answers to the six questions required by the brief (§3C)

| # | Question | Before fix | After fix |
| --- | --- | --- | --- |
| 1 | Can tenant A retrieve a user belonging to tenant B? | **Yes** — `GET/PATCH /users/{id}` resolved any UUID | **No** — 404 |
| 2 | Can tenant A enumerate tenant B's users? | **Yes** — `GET /users` returned every user in the database | **No** — listing and `meta.total` are tenant-scoped |
| 3 | Can tenant A update tenant B's user? | **Yes** — rename and deactivate | **No** — 404, target row unchanged |
| 4 | Can tenant A assign/remove roles for tenant B's user? | **Yes** — full privilege manipulation across tenants | **No** — 404 |
| 5 | Can the client supply or manipulate an organization ID? | No — schemas already `extra="forbid"`; re-verified | No — 422 on `organization_id`, new users inherit the actor's org |
| 6 | Is super-admin handled separately and safely? | Yes — global bypass in `require_permission` | Yes — preserved explicitly via `user_scope`, and regression-tested |

### 3.4 Remediation (smallest safe correction, all three layers)

**Repository** — [backend/app/repositories/users.py](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/app/repositories/users.py)

* Added `user_scope(actor)` (line 33): super-admin → unrestricted; actor with an organization →
  `User.organization_id == actor.organization_id`; actor without an organization →
  `User.organization_id IS NULL`.
* Added `get_scoped_user(session, actor, user_id)` (line 46) and
  `list_scoped_users(session, actor, offset, limit)` (line 55), both applying `user_scope` to the
  row query **and** to the count query (so `meta.total` cannot leak the size of another tenant).
* Removed the unscoped `list_users`.
* **Kept** `get_user_by_id` unscoped, because it is the session-identity lookup used by
  `app/services/auth.py:177`. It now carries an explicit warning docstring:
  *"Identity lookup for session resolution; never use it to authorize administration."*
  Scoping it would have broken authentication for every user.

**Service** — [backend/app/services/users.py](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/app/services/users.py)
`update_user` (line 82), `assign_role` (line 127) and `remove_role` (line 166) now resolve the
target through `get_scoped_user`; `list_user_page` delegates to `list_scoped_users`. All previously
existing privilege guards were preserved unchanged (self-deactivation, super-admin deactivation,
self role assignment/removal, reserved-role assignment/removal, `PRIVILEGE_CHANGE_BLOCKED` audit).

**API** — [backend/app/api/users.py:61](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/app/api/users.py#L61)
`list_users_route` now passes the authenticated `actor` into `list_user_page` instead of discarding
it as `_actor`.

### 3.5 Non-disclosing failure mode

A foreign user and a genuinely missing user produce an **identical** 404 envelope, so the API cannot
be used to enumerate valid identifiers across tenants. This is asserted explicitly by
`test_foreign_user_is_indistinguishable_from_missing_user`.

### 3.6 Verification

New file:
[backend/tests/security/test_user_admin_tenant_isolation.py](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/tests/security/test_user_admin_tenant_isolation.py)
— 10 tests, two real organizations, real logins, real HTTP calls, and direct database read-back:

1. `test_tenant_admin_cannot_enumerate_foreign_users`
2. `test_tenant_admin_cannot_update_foreign_user` (also asserts **zero** `USER_UPDATED` events by the attacker)
3. `test_tenant_admin_cannot_deactivate_foreign_user` (victim can still log in afterwards)
4. `test_tenant_admin_cannot_assign_role_to_foreign_user`
5. `test_tenant_admin_cannot_remove_role_from_foreign_user`
6. `test_foreign_user_is_indistinguishable_from_missing_user`
7. `test_client_cannot_supply_organization_id`
8. `test_same_tenant_administration_still_works`
9. `test_super_admin_retains_cross_tenant_user_administration`
10. `test_organizationless_admin_cannot_reach_organization_users`

Result: **10 passed**. The 19 pre-existing tests in `tests/integration/test_admin_crud_api.py`
still pass unchanged, proving legitimate same-tenant and organization-less behavior was not broken.
Combined targeted run: **29 passed**, with `app/repositories/users.py` and `app/services/users.py`
both at **100 %** statement coverage.

### 3.7 Residual design limitation (documented, not fixed)

The `users` table has **no owner/creator column**. An administrator without an organization is
therefore limited to the *organization-less workspace*, not to accounts they personally created —
so two organization-less admins still share that workspace. Closing this properly requires a
`created_by_id` column and a migration, which is a schema change outside this step's mandate.
Recommended for the multi-tenant hardening step. Tracked as finding M-4.

---

## 4. Test-suite integrity defects (FIXED, VERIFIED)

### 4.1 HIGH — Deterministic suite-wide deadlock

| Field | Value |
| --- | --- |
| Severity | **High** (blocks all verification; not a product vulnerability) |
| Root cause | Orphaned database session left `idle in transaction` |
| Location | `tests/integration/test_console_and_registry.py:499` (before fix) |

The final test called `await test_session_factory().execute(select(Role.name))` **without**
`async with`, so the session was never closed. Its connection stayed `idle in transaction` holding
a lock on `roles`. The next test's autouse `isolate_test_data` fixture
([conftest.py:143](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/tests/conftest.py#L143))
issues `TRUNCATE … RESTART IDENTITY CASCADE`, which needs `AccessExclusiveLock` and blocked forever.

This was proven with live `pg_stat_activity` evidence (one backend `idle in transaction` for 568 s
running `SELECT roles.name FROM roles`, a second waiting on `TRUNCATE`), not inferred. The stale
connection was terminated only after explicit user authorization, and only on `agentshield_test`.

**Fix:** the offending test was rewritten to use `async with test_session_factory() as session:`.
A repository-wide grep confirms **no other** unmanaged `test_session_factory()` call exists.
No timeout was increased and no test was skipped or deselected.

**Verification:** the full suite now runs to completion — **336 passed in 784 s**, where it
previously hung at test 58.

### 4.2 The three failing tests — cause classified individually

| Test / line | Classification | Actual cause | Fix |
| --- | --- | --- | --- |
| `test_me_permissions_are_server_derived:138` | **Test defect** | `assert await client.get(...).status_code == 401` — missing parentheses, so `.status_code` was read on a coroutine (`AttributeError`). Additionally the assertion was *semantically* wrong: the fixture client already holds a session cookie, so an unauthenticated probe must clear cookies first. | Await the response, then `client.cookies.clear()` and assert 401 on a genuinely anonymous request. |
| `test_console_listings_and_filters:222` | **Incorrect test expectation** (product is correct) | Asserted `threat-signals?search=TOOLS` returns `AGENT_TOOLS_CONFIGURED`. That event is written with `severity="MEDIUM"` ([registry.py:230](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/app/api/registry.py#L230)), while `/threat-signals` deliberately filters `severity IN ('HIGH','CRITICAL')` ([console.py:486](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/app/api/console.py#L486)). The empty result is correct behavior. | Assert the MEDIUM event is **excluded**, and add a positive control proving the endpoint is not vacuously empty: a real DENY produces `GATEWAY_TOOL_CALL_DENIED` (HIGH) which **is** returned. |
| `test_console_requires_permissions:481` | **Test defect** | `async with client.__class__(**{}).__dict__.get("_noop", _dummy()):` — placeholder scaffolding that raises `TypeError` (and tripped ruff PIE804). | Deleted the placeholder and its `_dummy()` helper. The real assertions in that test (401 on all seven console paths) were kept. |

No implementation was changed to satisfy a wrong expectation, and no expectation was relaxed to
hide a real defect.

### 4.3 Meaningless assertions replaced with genuine ones

Per brief §4C, five tautological or self-referential assertions were replaced. **No test was
deleted to make the suite pass**; one meaningless test was replaced by a meaningful one.

| Location | Before | After |
| --- | --- | --- |
| `:150` | `decision in {"ALLOW","DENY","REQUIRE_APPROVAL"}` (always true) | A real DENY policy is created, then `decision == "DENY"` is asserted |
| `:175` | `all(... == "DENY")` over a possibly empty page (vacuous) | Additionally asserts the known DENY `request_id` **is present**, so the filter is proven to work |
| `:316-319` | `if payload == {} … else …` branch chosen by the input itself | Split into explicit cases: two invalid schemas → 422; `{}` → 201 **and** the response schema equals the normalized default `{"type":"object","additionalProperties":false}` |
| `:358-363` | `assert r.status_code == 422 or (await …).status_code == 200` (self-fulfilling) | Two explicit assertions: without CSRF → **403 `CSRF_VALIDATION_FAILED`**; with CSRF and `tool_ids: []` → **200**, and a follow-up GET proves the associations were actually cleared |
| `test_consent_selection_is_not_used` | `assert "super_admin" in … or True` (always true) + the orphan session | **Replaced** by `test_client_supplied_privileges_are_ignored`: a least-privilege user sends forged `X-Role: super_admin`, `X-Permissions`, and `X-Organization-ID` headers; the test asserts `/me/permissions` still returns exactly the stored grant and that `POST /users` is still **403 FORBIDDEN** |

The replacement test directly verifies the brief's principle *"never trust roles or permissions
supplied by an untrusted client"*.

### 4.4 MEDIUM — Coverage measurement was wrong (FIXED)

`[tool.coverage.run]` did not declare `concurrency`. SQLAlchemy's async driver resumes coroutines
inside **greenlets**, and argon2 hashing runs in **anyio worker threads**. Without
`concurrency = ["thread", "greenlet"]` the tracer loses the frame after the first `await`, so
executed lines are reported as missing.

**Proof this was a measurement artifact, not missing tests:** `app/repositories/users.py:20`
(the `return` of `get_user_by_email`) was reported uncovered, yet every test authenticates through
that exact line — 29 tests passed with successful logins. After adding the setting, the same 29
tests report **100 %** for both `app/repositories/users.py` and `app/services/users.py`, with no
test added or changed.

This is a correctness fix to measurement. **`fail_under = 80` was not lowered**, no
`exclude_lines` entry was added, and no `# pragma: no cover` was introduced.

---

## 5. Verified security controls (no change required)

The brief requires verifying existing implementations rather than recreating them. The following
were read and confirmed correct; they were **left untouched**.

### 5.1 Authentication (§3A)

* **Hashing** — argon2id, `time_cost=3`, `memory_cost=65536` (64 MiB), `parallelism=1`,
  `hash_len=32`, `salt_len=16`
  ([core/security.py:23](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/app/core/security.py#L23)).
  Verification never raises and never logs plaintext. `needs_rehash` exists for parameter migration.
* **Login** — per-IP rate limit (10/min) with a HIGH `AUTH_LOGIN_RATE_LIMITED` event; a single
  uniform `InvalidCredentialsError` for unknown email, wrong password, and inactive account, so no
  credential enumeration; `is_active` enforced
  ([services/auth.py:97](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/app/services/auth.py#L97)).
* **Sessions** — 256-bit `secrets.token_hex(32)`; Redis keys are SHA-256 of the token, never the
  token itself; the prior token is deleted on login (session-fixation resistant); absolute
  `expires_at` stored in the session payload and checked server-side; shorter TTL for super-admins;
  `auth-version` counter gives global revocation.
* **Cookies** — `HttpOnly`, `SameSite=strict`, `Path=/`, `Secure` in production, `Max-Age` = TTL.
* **CSRF** — double-submit: random 32-byte token, SHA-256 digest stored server-side, compared with
  `secrets.compare_digest` on every method except GET/HEAD/OPTIONS; rejection writes
  `AUTH_CSRF_REJECTED` and returns 403
  ([services/auth.py:212-225](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/app/services/auth.py#L212)).
* **Refresh / logout** — refresh rotates the token and CSRF secret and deletes the old key; logout
  deletes the Redis session and clears the cookie.
* **Password change** — requires the current password, rejects an identical new password, bumps
  `auth-version` (revoking **all** sessions), deletes the current session and clears the cookie.
* **Route protection** — all 48 routes were enumerated and reconciled against their dependencies.
  Every non-public route has both authentication and authorization. The only unauthenticated
  endpoints are `POST /auth/login`, `GET /health`, `GET /health/ready`, and
  `GET /gateway/v1/health` (liveness/readiness only, no dependency or config detail).

### 5.2 Authorization, RBAC/ABAC and privilege boundaries (§3B)

* `require_permission` is **fail-closed**: a missing grant writes `AUTHORIZATION_DENIED` and raises
  403 ([core/dependencies.py:38-50](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/app/core/dependencies.py#L38)).
  The `super_admin` bypass is explicit and limited to the grant lookup.
* Permissions are a **closed catalogue** — `PermissionGrant` rejects any resource/permission pair
  outside `PERMISSIONS`, so a role cannot be minted with arbitrary strings
  ([schemas/roles.py:24-28](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/app/schemas/roles.py#L24)).
* The reserved name `super_admin` is rejected in **both** `RoleCreate` and `RoleUpdate`, so it can
  be neither created nor renamed into existence.
* `update_role` blocks any permission change to a role the actor belongs to (self-escalation) and
  blocks the reserved role entirely, with a HIGH `PRIVILEGE_CHANGE_BLOCKED` event.
* `assign_role` / `remove_role` block self-assignment, self-removal, and any assignment/removal of
  `super_admin`. `update_user` blocks self-deactivation and super-admin deactivation. Deactivating
  a user bumps `auth-version`, immediately revoking their sessions.
* Policy engine: default-deny, deny-wins, fail-closed on malformed conditions, no side effects
  ([policies/evaluator.py:1-11](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/app/policies/evaluator.py#L1)).
* **Mass assignment** — every request schema uses `extra="forbid"`. The one exception found
  (`AssociateTools`) is fixed in this step (§6, L-1). `UserResponse` exposes no `pw_hash` and no
  `organization_id`.
* **Error handling** — 400/401/403/404/405/429 map to fixed generic messages; `IntegrityError` → 409
  with no constraint detail; unhandled exceptions → 500 `INTERNAL_ERROR` with only the exception
  *type* logged, never the message or traceback
  ([main.py:242-259](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/app/main.py#L242)).

### 5.3 Approval workflow (§3E)

* **Concurrency** — `SELECT … FOR UPDATE OF approval_requests`
  ([console.py:404](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/app/api/console.py#L404))
  makes read-check-write atomic; the losing reviewer gets **409**. A second row lock exists at
  [gateway/router.py:431](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/app/gateway/router.py#L431).
  Both were preserved unchanged.
* **Single use / replay** — `consumed_at` is set on execution; a replayed approval raises
  `ApprovalReplayedError` ([router.py:435](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/app/gateway/router.py#L435)).
* **Binding** — the approval is bound to `tool_id`, the SHA-256 `arguments_hash`, and `request_id`;
  any mismatch raises `ApprovalBindingError` (`_check_binding`, router.py:460).
* **Expiration** — enforced at review time (console.py:409) and at execution time (router.py:438),
  transitioning to `EXPIRED` with an audit event.
* **State machine** — PENDING → APPROVED/REJECTED/EXPIRED; terminal states cannot return to PENDING;
  PENDING and REJECTED are both non-executable.
* **Tenant ownership** — the review query joins to `Agent` and scopes by `organization_id`, or by
  `owner_id` for organization-less actors.
* **Denied actions never reach adapters** — `execute_tool` is reachable only after the ALLOW path.
  DENY returns through `_deny`; REQUIRE_APPROVAL returns an approval without executing. On the
  approved path the policy is **re-evaluated**: a current DENY cannot be overridden by an old
  approval, sensitive-data detection still denies, and a policy-version change since approval
  returns 409 demanding re-approval (router.py:680-724).
* **No cancellation endpoint was added**, per the brief.

### 5.4 MCP / gateway parity (§3H)

`POST /gateway/v1/mcp` translates `tools/call` into an in-process ASGI request and invokes **the
same `tool_call` function** as the direct gateway
([router.py:1056](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/app/gateway/router.py#L1056)).
Only `x-agent-id`, `x-agent-api-key`, `x-request-id`, `x-forwarded-for` and `content-type` are
forwarded, so authentication, policy evaluation, risk escalation, approval enforcement and audit
writes are structurally identical — there is no second, weaker enforcement path. Unsupported
methods return JSON-RPC `-32601`; malformed input returns `-32700`/`-32600`/`-32602`; an internal
failure returns `-32000 "Gateway enforcement failed closed"` and logs the traceback server-side
only. No stdio/SSE transport and no `tools/list` exist, matching the approved specification.

Agent authentication ([gateway/auth.py:57](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/app/gateway/auth.py#L57)):
`ask_` prefix and length check, argon2 verification against **that specific agent's** hash — so
agent A's key cannot be used with agent B's ID — a constant-work dummy hash for unknown agents to
prevent timing enumeration, `is_active`/`is_suspended` checks, tenant-scoped tool resolution, and
an explicit `AgentToolPermission.is_allowed` row required before any tool resolves.

### 5.5 Audit logging (§3G)

* Attribution: `actor_user_id`, `agent_id`, `request_id`, and a normalized `source_ip`
  (`ipaddress.ip_address(...).compressed`, invalid values dropped) on every event.
* Redaction: raw arguments are never stored — the gateway persists an `arguments_digest` and
  redacted risk signals; `append_security_event` documents the contract that callers must omit
  passwords, keys, raw arguments and tool results.
* Export authorization: `GET /audit-log/export` requires `audit_log:export` (a distinct permission
  from `audit_log:read`), is tenant-scoped, and is bounded to 10 000 rows per stream.
* **CSV formula injection** — `_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")`; `_csv_cell`
  prefixes a `'` ([console.py:127-133](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/app/api/console.py#L127)).
* **Append-only** — `reject_audit_mutation()` triggers fire `BEFORE UPDATE OR DELETE` on
  `tool_call_events`, `security_events`, `policy_versions`, and `DELETE` is revoked from the runtime
  role ([migrations/versions/0002_security_data_model.py:248-267](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/migrations/versions/0002_security_data_model.py#L248)).
  No application code path updates or deletes audit rows.

### 5.6 Database security (§3F)

* **Role separation** — `docker/postgres/init.sql` creates a runtime role (`agentshield`, DML only:
  SELECT/INSERT/UPDATE/DELETE plus sequence USAGE) and a separate migration role
  (`agentshield_migrator`, ALL PRIVILEGES + CREATE). Tables are owned by the migrator, so the
  runtime role is not the owner.
* **SQL injection** — no raw SQL string interpolation exists anywhere in `app/`. The only `text()`
  uses are the literal `SELECT 1` readiness probe and static `server_default` literals. Every query
  is SQLAlchemy Core/ORM with bound parameters.
* **Session lifecycle** — one session per request via `async with`, rollback on exception, explicit
  commits in the service layer, `expire_on_commit=False`, `echo=False` (so credentials and arguments
  cannot reach logs), bounded pool (`pool_size=10`, `max_overflow=20`, `pool_timeout=10`),
  `pool_recycle=1800`, `pool_pre_ping=True`, and `command_timeout=15`.
* **Rate limiting fails closed** — Redis errors are not swallowed; they propagate to the generic
  500 handler, so a Redis outage denies requests rather than bypassing the limit.

---

## 6. Findings identified but NOT remediated in this step

Each is reported with the reason for deferral, as the brief requires. None was silently ignored.

### H-1 — Static placeholder database credentials on the production provisioning path (High, DEFERRED)

`docker/postgres/init.sql` creates the runtime and migration roles with the literal placeholder
passwords `changeme` and `changeme2`. `docker/docker-compose.prod.yml:15` mounts that same
`init.sql`, while the backend connects using `${AGENTSHIELD_DB_PASSWORD}` and
`${MIGRATOR_DB_PASSWORD}`. Unless an operator manually alters those passwords after first
initialization, the production stack either fails to authenticate or runs with publicly known
credentials.

*Why deferred:* brief §6 forbids modifying production database permissions or credentials and
forbids unnecessary deployment-infrastructure changes; §7 places production deployment redesign out
of scope. A correct fix requires converting the provisioning script to consume environment
variables and deciding the secret-injection mechanism — a deployment change, not a backend code
change. **No credential was changed and no database was touched.**
*Recommended owner:* the production-deployment step (roadmap step for deployment hardening).
*Interim manual action:* rotate both role passwords immediately after initialization and store them
only in the secret manager referenced by `.env.production`.

### M-1 — Untrusted `X-Forwarded-For` used for rate limiting and audit attribution (Medium, DEFERRED)

[gateway/auth.py:41-54](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/app/gateway/auth.py#L41)
trusts the first `X-Forwarded-For` value unconditionally. A client can spoof it to evade the
**per-IP** gateway limit and to poison `source_ip` in the audit stream.

*Mitigation already present:* the **per-agent** limit (100/min) is keyed on the authenticated agent
ID and is not spoofable, so the primary control holds.
*Why deferred:* a correct fix needs a trusted-proxy configuration decision (deployment topology),
and four existing security tests (`tests/security/test_gateway_flow.py:177,576,587,631`) deliberately
use `X-Forwarded-For` to exercise IP-based attribution and isolation. Changing the default would
require altering those security tests, which the brief forbids.
*Recommended owner:* deployment/hardening step — honour `X-Forwarded-For` only when the immediate
peer is a configured trusted proxy.

### M-2 — No absolute session lifetime (Medium→Low, DOCUMENTED)

`current_user` slides `expires_at` to `now + ttl` on every authenticated request
([services/auth.py:240-241](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/app/services/auth.py#L240)),
so a continuously used session never reaches an absolute cap. This is an idle timeout, not a
maximum lifetime.

*Why not changed:* it is a deliberate design choice, not a broken implementation; adding an absolute
cap would change session behavior for every user and is not required by a verified defect.
*Recommendation:* add an `issued_at` claim and enforce a maximum lifetime in the auth-hardening step.

### M-3 — No tamper-evident audit chain (architectural gap, DEFERRED by instruction)

Audit integrity today rests on DB-side append-only triggers and a revoked `DELETE` grant. There is
**no** hash chain, Merkle root, or externally verifiable export signature, so a privileged DBA (or
anyone with the migration role) could alter history undetectably. Per brief §3G this is recorded as
a **separate architectural security gap** and no new audit-integrity architecture was introduced.

Related, verified detail: the row-level triggers fire on `UPDATE`/`DELETE` but **not** on `TRUNCATE`
(row triggers never fire for `TRUNCATE`). In production this is not exploitable by the runtime role,
which is neither the table owner nor holds a `TRUNCATE` grant. It *is* possible in the disposable
test database, whose single role is a superuser — which is exactly what the per-test fixture relies
on. Adding a statement-level `TRUNCATE` trigger would break the entire test harness, so it belongs
with the audit-integrity architecture, not here.
*Recommended owner:* the dedicated audit-integrity roadmap step.

### M-4 — Organization-less administrators share a workspace (Medium, DOCUMENTED)

Described in §3.7. Requires a `created_by_id` column on `users`; a schema change deliberately not
made in this step.

### L-2 — Audit redaction is a caller convention, not centrally enforced (Low, DOCUMENTED)

`append_security_event` relies on callers to omit secrets. No current call site violates this (the
gateway stores digests and redacted signals, and the dedicated redaction tests pass), but a future
caller could leak sensitive data into `metadata_json` without any central guard.
*Recommendation:* add a central allow-list/deny-list sanitizer when the audit-integrity work is done.

### L-3 — No bootstrap seed for the reserved `super_admin` role (Low, DOCUMENTED)

No migration seeds `super_admin` or an initial administrator; the test fixture creates the role when
absent. A fresh production database therefore has no documented bootstrap path.
*Recommendation:* document and script the bootstrap procedure in the deployment step.

### Informational

* `super_admin` bypasses permission checks, but audit listings remain owner/organization-scoped via
  `_owned_events`. This is **restrictive**, not permissive — a super-admin does not automatically see
  every tenant's audit stream. No change made.
* An actor holding `users:assign_role` can delegate roles to other users in the same tenant. This is
  inherent RBAC administrator power, bounded by the closed permission catalogue and the reserved-role
  and self-assignment guards.

---

## 7. Missing protections — confirmed absent (not broken)

The brief requires these to be reported separately from broken implementations. A repository-wide
search for `forgot`, `password_reset`, `reset_password`, `totp`, `mfa`, `one_time_password`,
`lockout`, `failed_attempts`, `account_locked` across `backend/app` returned **no matches**.

| Protection | Status | Existing partial mitigation |
| --- | --- | --- |
| Multi-factor authentication | **MISSING** — never implemented | none |
| Per-account lockout / progressive backoff | **MISSING** — never implemented | per-IP login rate limit, 10/min, with a HIGH audit event |
| Password reset / account recovery | **MISSING** — never implemented | an administrator can deactivate an account; `change-password` requires the current password |

These are new features, not defects in existing code. Implementing them is outside STEP 2
("do not implement unrelated product features") and they are mapped to the authentication-hardening
roadmap step. **No claim is made that any of them works.**

---

## 8. Out-of-scope gaps confirmed and mapped (brief §7)

| Gap | Negative evidence | Roadmap owner |
| --- | --- | --- |
| Operation-level policy entity | No `Operation` model; `PERMISSIONS` is a flat resource/permission catalogue | Policy-architecture step |
| Service-principal identity | Only `User` and `Agent` principals exist; no service-account model or credential type | Identity-architecture step |
| Full tamper-evident audit chain | No hash/Merkle/signature code in `app/` (see M-3) | Audit-integrity step |
| Multi-tenant redesign | `users` has no creator column (see M-4); org-less workspace is shared | Multi-tenant hardening step |
| Production deployment redesign | Backend dev compose still uses `--reload` and a bind mount; H-1 credential provisioning | Deployment step |
| New commercial features | none added | — |

---

## 9. Conclusion

The confirmed Critical cross-tenant vulnerability is fixed at all three layers and proven by
regression tests that also demonstrate no loss of legitimate functionality. The test suite is now
deterministic and fully green, the lint/format/type gates pass, and the coverage measurement is
truthful. The remaining risks are deployment-credential provisioning, trusted-proxy handling,
missing authentication features (MFA, lockout, recovery), and audit tamper-evidence — all identified,
verified, documented, and assigned to later roadmap steps rather than silently dropped.

**This report does not claim production readiness.** Local verification against a disposable
database is not a substitute for staging rehearsal, secret rotation, and an independent penetration
test. STEP 3 has not been started.