# STEP 7 — Comprehensive Security Testing & Hardening: Final Report

**Project:** AgentShield — Autonomous AI Agent Permission Firewall
**Date:** 2026-11-19
**Branch / HEAD:** `main` / `0d386df` (no commits or pushes made during STEP 7)
**Migration head:** `0008_tenant_lifecycle` (unchanged — no new migration added)
**Verdict:** **COMPLETE**

> **Honesty caveat (read first).** COMPLETE means the security assessment,
> adversarial testing, hardening of every *confirmed, safely-fixable*
> vulnerability, regression testing, and full verification are finished and
> green. It does **not** mean the application is free of all security risk.
> A passing test suite does not automatically mean the application is secure.
> §11 lists confirmed **design-level residuals that were deliberately NOT
> changed** — including one rated HIGH — because a safe fix requires a schema
> migration or an API/frontend contract change that would break existing
> functionality, which the STEP 7 safety rules forbid. Those are documented
> with severity, root cause, and a concrete remediation path, not silently
> dropped.

---

## 1. Initial security audit

The complete backend security architecture was inspected: authentication and
server-side sessions, MFA (TOTP + recovery codes), account lockout, RBAC, ABAC
policy evaluation, multi-tenant isolation, the tool gateway, the MCP JSON-RPC
bridge, the GitHub App integration, approvals, audit logging, rate limiting,
and concurrency control. Existing security tests were reviewed to avoid
duplicating coverage, and STEP 5/6 findings were re-verified as resolved.

**Architecture facts that shaped the testing (verified, not assumed):**

- **Sessions are server-side in Redis, not JWT.** A 256-bit cookie token is
  SHA-256-hashed into the Redis key; there is no client-signed bearer token to
  manipulate. CSRF uses a constant-time `X-CSRF-Token` compare; `auth_version`
  is a Redis counter for global eviction; absolute + idle expiration are
  enforced. JWT-manipulation attacks (§2 of the brief) are therefore **not
  applicable** — the equivalent attacks (token theft/fixation, expiry, revocation)
  were tested against the real session mechanism instead.
- **Single gateway execution site.** All tool calls (REST and MCP) converge on
  one `execute_tool` path. `ToolCallRequest` is validated via
  `model_validate_json(raw_body)`; the server — not the client — injects
  `context.risk` from `assess_risk`. MCP builds the same gateway body in-process.
- **Tenant context is never client-supplied.** Console derives it from the
  session-resolved `User.organization_id`; gateway/MCP from the API-key-verified
  `Agent.organization_id`; GitHub from the OAuth-state-bound installation tenant.
  Write schemas use Pydantic `extra="forbid"`.
- **Roles are global permission templates**, not tenant-scoped objects; isolation
  applies to resource ownership. Global-role mutability by `super_admin` is
  intended and already tested (see §11, design limitation).
- **GitHub installation tokens are Fernet-encrypted**, an installation is bound
  to exactly one tenant, `installation_id` is globally unique, and webhooks are
  HMAC-verified before parsing with SET-NX dedupe.

**Untested attack surfaces identified and then covered:** constant-work failed
sign-in, concurrent single-use second factors, gateway context shadowing /
unbounded depth, audit-log pagination DoS, GitHub ref/branch/path traversal,
`search_code` qualifier injection, non-ASCII webhook signatures, and
suspend/unsuspend on a revoked installation.

| Area | State at audit |
|------|----------------|
| Server-side session auth, CSRF, expiry, revocation | Existing, robust; re-verified |
| RBAC / ABAC / tenant isolation / IDOR | Existing, robust; re-verified |
| Gateway single-execution + fail-closed enforcement | Existing; **context-shadowing gap → fixed** |
| MFA TOTP / recovery single-use | Existing; **concurrency race → fixed** |
| Failed-sign-in constant work | **Timing/enumeration gap → fixed** |
| Account lockout counting under concurrency | Existing; **regression introduced by timing fix → corrected** |
| Audit-log pagination bound | **Unbounded-window DoS → fixed** |
| GitHub repo-allowlist (ref/branch/path) | **Traversal bypass → fixed** |
| GitHub `search_code` scope binding | **Qualifier injection → fixed** |
| GitHub webhook signature robustness | **Non-ASCII TypeError → fixed** |
| GitHub revoked-installation lifecycle | **Constraint-violating transition → fixed** |
| GitHub installation ownership proof (direct attach) | Existing uniqueness/state controls; **design residual → documented** |
| Gateway ALLOW replay / idempotency | **Design residual → documented** |
| MFA enable without password re-auth | **Design residual → documented** |
| Security headers / secret entropy / prod deployment | **Residuals → documented (§12)** |

---

## 2. Attack surfaces tested

- **Authentication (§2):** unknown-email timing enumeration, wrong-password
  constant work, session expiry/revocation/fixation, MFA bypass, recovery-code
  reuse, TOTP replay, lockout bypass, concurrent lockout races, password-rotation
  vs lockout, session payload integrity (`issued_at`/`expires_at`).
- **Authorization / privilege escalation (§3):** RBAC role guards, self-escalation,
  horizontal/vertical IDOR, cross-tenant resource access, org-less admin ownership,
  forged MCP identity, direct-API bypass. (Largely covered by the existing suite;
  re-verified, no new code-level gap found — see §11.)
- **Multi-tenant (§4):** cross-tenant users/agents/policies/approvals/audit/GitHub,
  tenant-ID spoofing (`extra="forbid"`), suspended-tenant enforcement. Re-verified
  against STEP 6 controls.
- **Gateway / MCP (§5):** dotted/nested context shadowing of server-injected risk,
  unbounded context depth, DENY-policy evasion, malformed MCP params, denied →
  adapter zero, authorized → adapter exactly once, fail-closed on infra errors.
- **Approvals (§6):** single-use consumption, request_id binding, expiration,
  cross-tenant usage, concurrent consumption. Re-verified; ALLOW-replay residual
  documented.
- **GitHub (§7):** ref/branch/path traversal, `search_code` qualifier injection,
  webhook signature (valid/invalid/non-ASCII/absent/wrong-algo), revoked-installation
  suspend/unsuspend, installation tenant binding. **All GitHub network access was
  stubbed; no real repository was touched.**
- **Prompt injection / untrusted input (§8):** the deterministic authorization
  path (server-injected `context.risk`, ABAC DENY override) was verified to be
  immune to caller-supplied context shadowing — untrusted content cannot override
  the server's risk assessment because dotted keys are now rejected outright.
- **Infrastructure / data (§9):** audit-log DoS (fixed), plus documented residuals
  (headers, secret entropy, non-atomic INCR+EXPIRE, redaction regex, production
  deployment weaknesses — separated from application-code vulns in §12).

---

## 3. Vulnerabilities discovered

**Confirmed and FIXED (8):**

| ID | Title |
|----|-------|
| A-V1 | Failed sign-in performed no argon2 work for unknown emails (timing enumeration) |
| A-V2 | Single-use second factors (recovery code / TOTP) double-spendable under concurrency |
| B-V1 | Gateway context dotted-key shadowing of server-injected risk + unbounded depth |
| C-V1 | GitHub ref/branch/file-path `..` traversal escaping the authorized repo subtree |
| C-V3 | `search_code` caller `repo:`/`org:`/`user:` qualifiers broadening scope |
| C-V4 | suspend/unsuspend applied to a REVOKED installation violating a check constraint |
| C-V5 | Non-ASCII webhook signature raising `TypeError` (unhandled 500) |
| D-V1 | Audit-log pagination requesting an unbounded `LIMIT` window (DoS) |

**Regression introduced by a fix and CORRECTED (1):**

| ID | Title |
|----|-------|
| A-V1-R | Lockout-order regression: the A-V1 timing fix moved the lock check ahead of failure-counting, so concurrent wrong-password attempts stopped incrementing once locked |

**Confirmed design-level residuals, NOT fixed (documented in §11):** C-V2
(installation ownership proof, HIGH), B-V4 (ALLOW replay/idempotency, MEDIUM),
B-V5 (sensitive-data DENY evasion, MEDIUM), A-V3 (MFA enable without password
re-auth, MEDIUM), A-V4 (re-auth brute force, LOW/MED), A-V5/V6/V7 (token
continuity / auth-version eviction / lockout DoS, LOW/design), plus infrastructure
and production-deployment items (§12).

---

## 4. Severity and root cause of each fixed vulnerability

| ID | Severity | Root cause |
|----|----------|-----------|
| **A-V1** | MEDIUM | `login()` short-circuited before password verification when the account did not exist, so an unknown email returned measurably faster than a known one — a timing oracle for account enumeration. |
| **A-V2** | HIGH | Recovery-code consumption and TOTP timestep acceptance used read-then-write logic. Two concurrent sign-ins could both read the factor as unused and both succeed, defeating single-use second factors (MFA bypass). |
| **B-V1** | HIGH | `resolve_path` preferred the longest literal dotted key, so a caller-supplied context key like `"context.risk.score"` could shadow the server-injected risk value and evade an ABAC DENY. Unbounded nesting also enabled a parsing/DoS vector. |
| **C-V1** | HIGH | Refs/branches/paths were interpolated into REST paths without rejecting `..`. httpx normalizes dot segments, so a crafted ref could walk the request out of the authorized `owner/repo` subtree into another repo (allowlist bypass). |
| **C-V3** | MEDIUM | `search_code` appended the authoritative `repo:` binding but left caller-supplied `repo:`/`org:`/`user:` qualifiers intact. GitHub ORs multiple scope qualifiers, broadening the search beyond the bound repo. |
| **C-V4** | MEDIUM | `_apply_installation_event` transitioned suspend/unsuspend unconditionally. On a REVOKED installation this left `revoked_at` set with a non-revoked status, violating `ck_github_installations_revoked_state` → `IntegrityError`/500. |
| **C-V5** | MEDIUM | `verify_signature` passed `str` values to `hmac.compare_digest`. A non-ASCII signature header raised `TypeError` (unhandled 500) instead of a clean verification failure. |
| **D-V1** | MEDIUM | `list_audit_log` computed the query window as `page * page_size` with no upper bound, so a large `page` requested an enormous `LIMIT` (memory/DB DoS). |
| **A-V1-R** | MEDIUM (regression) | The A-V1 fix relocated the lockout check before the failure-counting branch. Under concurrency, later attempts saw the counter already at threshold and raised early **without** `INCR`, so the counter under-counted and the lock event/threshold invariant broke. |

---

## 5. Fixes implemented

All fixes are minimal, targeted, and preserve existing guarantees. No control was
weakened; no test was deleted or relaxed.

1. **A-V1 — constant-work failed sign-in.**
   `backend/app/core/security.py:66` adds `dummy_password_hash()` returning a
   cached, real argon2 hash. `backend/app/services/auth.py:159` always performs
   exactly one `verify_password` against the user's hash or the dummy hash, so
   unknown and known accounts do identical work.

2. **A-V1-R — lockout ordering corrected.**
   `backend/app/services/auth.py:168`: the failed-credentials branch runs
   **first** and always counts toward lockout (atomic Redis `INCR`, threshold
   crossed exactly once) for any active account, even when already locked. The
   lock check at `auth.py:187` gates **only** a correct password and returns the
   same generic `INVALID_CREDENTIALS` error. This restores "count every failed
   attempt" race-free without weakening any assertion.

3. **A-V2 — atomic single-use second factors.**
   `backend/app/repositories/mfa.py:36` `mark_recovery_code_used` issues
   `UPDATE ... WHERE id = :id AND used_at IS NULL` and returns `rowcount == 1`;
   `mfa.py:50` `claim_totp_timestep` issues
   `UPDATE ... WHERE mfa_last_timestep IS NULL OR mfa_last_timestep < :timestep`.
   The service consumes the factor only when the atomic claim wins, so the
   concurrent loser is rejected even if both transactions first read it as unused.

4. **B-V1 — bounded, non-shadowable gateway context.**
   `backend/app/gateway/router.py:87` `_MAX_CONTEXT_DEPTH = 32`; the
   `context_is_bounded` validator at `router.py:101` rejects non-string keys, any
   key containing `"."`, and depth > 32. Dotted keys can no longer shadow the
   server-injected `context.risk`; malformed context fails closed with
   `422 VALIDATION_ERROR` + `GATEWAY_INVALID_REQUEST` audit.

5. **C-V1 — traversal-proof GitHub refs/branches/paths.**
   `backend/app/integrations/github/tools.py:25` `_BRANCH`, `_REF`, and
   `_FILE_PATH` patterns use a negative lookahead `^(?!.*\.\.)[A-Za-z0-9_./-]+$`
   (paths also allow spaces), rejecting any `..` while permitting legitimate refs
   (`main`, 40-char SHA, `v1.0.0`, `feature/login`, `release/1.2`).

6. **C-V3 — authoritative search scope.**
   `backend/app/integrations/github/adapters.py:132` `_SEARCH_QUALIFIER_RE` strips
   caller `repo:`/`org:`/`user:` qualifiers; `adapters.py:145` rebuilds `q` as the
   cleaned query plus the single authoritative `repo:{owner}/{repo}` binding.

7. **C-V4 — revoked-installation guard.**
   `backend/app/integrations/github/webhooks.py:123` suspend/unsuspend return
   `"ignored"` when `status == REVOKED`, preserving the check constraint and
   avoiding the 500.

8. **C-V5 — fail-closed signature comparison.**
   `backend/app/integrations/github/webhooks.py:66` compares bytes
   (`expected.encode("ascii")` vs `provided.encode("utf-8")`), so a non-ASCII
   header is a clean `False`, never a `TypeError`.

9. **D-V1 — bounded audit pagination.**
   `backend/app/api/console.py:557` `take = min(page * page_size, 10_000)`; both
   queries use `.limit(take)` and the page slice is taken from the bounded window,
   capping the DoS surface.

**Whitespace-only:** a trailing newline was added to the pre-existing STEP 6
migration `0008_tenant_lifecycle.py` to satisfy the Ruff W292 gate. Behavior is
unchanged; the migration head remains `0008`.

---

## 6. Regression tests added

**31 new tests** across 3 files (844 − 813 baseline = 31; no existing test removed):

- **`backend/tests/security/test_step7_gateway_hardening.py` — 7 tests.**
  Dotted and nested-dotted context → `422 VALIDATION_ERROR` + `GATEWAY_INVALID_REQUEST`
  audit + `calls() == []`; flat/nested legitimate context → `200 ALLOW` +
  `len(calls()) == 1`; ABAC DENY on `context.risk.score >= 0.5` with an AWS-key
  argument → DENY + `calls() == []`, and a shadow attempt → `422`; MCP dotted →
  `is_error`, code `-32000`, `calls() == []`; MCP flat → `decision == "ALLOW"`,
  `len(calls()) == 1`; audit-log bound test attaches a `before_cursor_execute`
  listener to the **app engine** (`app.db.session._engine.sync_engine`), requests
  `page=100000000&page_size=100`, and asserts every captured `LIMIT <= 10_000`
  and `data == []`.

- **`backend/tests/security/test_step7_auth_hardening.py` — 4 tests.**
  Unknown email and known-email/wrong-password each perform **exactly one** argon2
  verification against a real `$argon2` hash (structural spy, not wall-clock —
  deterministic, non-flaky). Recovery-code and TOTP concurrency races use two
  independent `AsyncClient`s + `asyncio.gather` on `/auth/mfa/verify`, asserting
  `sorted(statuses) == [200, 401]` and exactly one consumed recovery code in the DB.

- **`backend/tests/security/test_step7_github_hardening.py` — 20 tests.**
  Parametrized traversal rejection across 8 tool/field combinations × 5 payloads;
  legitimate refs/branches still validate; `search_code` strips scope-broadening
  qualifiers (`q == "password repo:acme/widgets"`) and leaves plain queries intact;
  non-ASCII / non-hex / absent / wrong-algorithm signatures fail closed; a valid
  HMAC still verifies; revoked installations ignore suspend/unsuspend
  (`effect == "ignored"`, status stays REVOKED). All GitHub I/O is stubbed.

These join the existing lockout, MFA, gateway, tenant-isolation, and GitHub suites
that already assert the surrounding guarantees.

---

## 7. Attack scenarios — passed / failed

**All 31 new adversarial scenarios PASS, and the full suite is green (844/0).**

| Attack | Expected | Result |
|--------|----------|--------|
| Unknown-email timing enumeration | one argon2 verification | PASS |
| Concurrent recovery-code double-spend | exactly one 200, one 401 | PASS |
| Concurrent TOTP replay | exactly one 200, one 401 | PASS |
| Concurrent lockout race (8 attempts) | counter == 8, one lock event | PASS (after A-V1-R correction) |
| Dotted-context risk shadowing (REST + MCP) | 422 / -32000, adapter 0 | PASS |
| ABAC DENY evasion via shadow key | 422, adapter 0 | PASS |
| GitHub ref/branch/path traversal | schema rejects `..` | PASS |
| `search_code` qualifier injection | only bound repo survives | PASS |
| Non-ASCII webhook signature | clean `False`, no 500 | PASS |
| suspend/unsuspend on REVOKED | `"ignored"`, constraint preserved | PASS |
| Audit-log unbounded pagination | `LIMIT <= 10_000`, empty data | PASS |

**Initial failure investigated and resolved (not skipped, not weakened):** the
first full run was **843 passed / 1 failed** —
`test_account_lockout.py::test_concurrent_failures_cannot_race_past_the_threshold`.
Root cause was the A-V1-R ordering regression (§4/§5). After the fix, the targeted
lockout + MFA + auth-hardening set passed **26/26**, and the second full run passed
**844/0**. No attack scenario remains failing. The §11 residuals are *documented
design limitations*, not failing tests.

---

## 8. Adapter invocation verification

The single-execution guarantee was asserted directly, not inferred:

- **Denied / invalid → adapter ZERO times.** Gateway hardening tests assert
  `calls() == []` for dotted-context `422`, ABAC DENY, and MCP `-32000`. The
  `calls`/`clear_calls` helpers instrument the one adapter execution site.
- **Authorized → adapter EXACTLY ONCE.** Flat/nested ALLOW and MCP ALLOW assert
  `len(calls()) == 1`. GitHub `search_code` uses a `_RecordingClient` asserting
  `client.calls == 1` (one request, qualifiers stripped, authoritative binding).
- **Fail-closed.** Malformed context, policy DENY, and infra errors never reach
  the adapter; the existing gateway suite continues to enforce denied → 0,
  authorized → 1, and fail-closed on Redis/DB failure.

No real GitHub adapter was invoked against a live repository; all GitHub
execution was stubbed, per the §7 safety rule.

---

## 9. Full test results and coverage

**Second (final) full backend suite — after the A-V1-R correction:**

```
EXIT=0
844 passed in 1694.09s (0:28:14)
TOTAL  5418 stmts  364 miss  93%
Required test coverage of 80.0% reached. Total coverage: 93.28%
```

| Metric | STEP 6 baseline | STEP 7 final | Delta |
|--------|-----------------|--------------|-------|
| Tests passed | 813 | **844** | **+31** |
| Tests failed | 0 | **0** | 0 |
| Coverage | 93.25% | **93.28%** | **+0.03%** |
| Coverage gate (`fail_under`) | 80% | 80% (reached) | unchanged |
| Migration head | `0008_tenant_lifecycle` | `0008_tenant_lifecycle` | unchanged |

- First run: 843 passed / 1 failed (the lockout race), 93.28% — failure
  investigated, fixed, re-run to 844/0. **No coverage regression** (coverage rose).
- Notable per-module coverage: `repositories/mfa.py` 100%, `github/tools.py` 100%,
  `github/credentials.py` 100%, `github/auth.py` 100%, `services/auth.py` 91%,
  `services/mfa.py` 94%, `gateway/router.py` 92%, `github/webhooks.py` 92%.
- The suite ran against the **isolated disposable test database and Redis**
  (`agentshield_test_db` / `agentshield_test_redis`), never production. The
  `require_migrated_test_database` guard enforced head `0008`; the green suite
  confirms the schema is current. No new migration was required (B-V4 idempotency
  was deferred precisely because it would need one).

---

## 10. Ruff / format / Mypy results

| Gate | Command | Result |
|------|---------|--------|
| Lint | `ruff check` | **All checks passed** |
| Format | `ruff format --check` | **193 files already formatted** |
| Types (app) | `mypy app` (strict) | **Success: no issues in 90 source files** |
| Types (new tests) | `mypy` on the 3 new test files | **Success** |

Strict Mypy includes `warn_unused_ignores` and `implicit_reexport=False`. Two
format/type interactions were resolved cleanly: `isinstance(x, (list, tuple))` →
`isinstance(x, list | tuple)` (UP038), and a fragile multi-line `# type: ignore`
in the GitHub revoked test was replaced with `cast(AsyncSession, None)` /
`cast(GithubInstallation, installation)` so it is stable under both Ruff format
and strict Mypy. **Frontend checks were skipped** — the frontend was not modified
in STEP 7 (per the brief's "IF frontend modified" condition).

---

## 11. Remaining risks and manual work (NOT fixed — honest disclosure)

These are confirmed findings deliberately left unchanged because a safe fix
requires a migration or an API/frontend contract change that would break existing
functionality or tests, which the STEP 7 safety rules forbid. Each needs a
scoped follow-up.

| ID | Severity | Finding | Why deferred | Remediation |
|----|----------|---------|--------------|-------------|
| **C-V2** | **HIGH** | The direct `POST /integrations/github/installations` path (`router.py:131`, `service.py:238`) trusts possession of an **unclaimed** `installation_id` as ownership proof. An authenticated admin of tenant B who obtains a valid, not-yet-bound installation id could bind it to B and gain a token scoped to the victim's repos. | Already-bound installations **cannot** be hijacked (`installation_id` globally unique → `ConflictError`), and the normal flow binds immediately via a single-use, tenant-bound state callback. The residual is the trust assumption in the direct-attach path; removing/gating it or adding ownership proof changes the API contract and existing tests. | Require the state-bound callback as the only bind path, or add ownership proof (verify the attaching user administers the installation's GitHub account via a user-to-server token). Add a cross-tenant bind-rejection test. |
| **B-V4** | MEDIUM | No idempotency/dedupe on `request_id` for ALLOW executions (`router.py:648`); a captured authorized request can be replayed to re-execute. Approvals are single-use and `request_id`-bound, but direct ALLOW is not replay-protected. | A unique constraint / Redis SET-NX dedupe requires a migration and changes execution semantics. | Add a dedupe key (unique constraint or SET-NX with TTL) keyed on `(agent_id, request_id)`; reject replays. |
| **B-V5** | MEDIUM | Sensitive-data DENY relies on regex risk scoring; content that evades the patterns can lower `context.risk.score` below a DENY threshold. | Broadening detection risks false positives and policy contract changes. | Defense-in-depth: combine regex with structured detectors; document that ABAC risk conditions are heuristic, not a DLP guarantee. |
| **A-V3** | MEDIUM | `enable()` MFA (`mfa.py:83`) does not re-authenticate with the password (unlike `disable()`/regenerate, which do). A hijacked session could enable MFA on the victim's account. | Adding a password parameter changes the API/frontend contract and existing tests. | Require password re-auth on enable, mirroring disable. |
| **A-V4** | LOW/MED | Re-auth endpoints (disable/regenerate) lack a dedicated brute-force counter beyond login/MFA rate limits. | New counter is additive but needs careful tuning to avoid lockout DoS. | Apply the existing rate-limit/lockout pattern to re-auth. |
| **A-V5/V6/V7** | LOW/design | Token continuity across renewal, `auth_version` eviction semantics, and account-lockout DoS (an attacker can lock a known account). | These are inherent design trade-offs already surfaced as generic errors; lockout DoS is bounded by the window. | Document; consider exponential backoff / unlock-on-verify and notifying the account owner. |
| **Roles** | design | Global-role mutability by `super_admin` is intended (roles are global permission templates). | Not a vulnerability; isolation applies to resource ownership. | Document the trust boundary; restrict `super_admin` count operationally. |
| **Infra** | LOW/MED | Security headers absent; `SECRET_KEY` validated for length only (not entropy); lockout `INCR`+`EXPIRE` non-atomic (a crash between them could leave a key without TTL); redaction regex is JSON-quote-shaped (latent). | Header/entropy changes are deployment/config concerns; the INCR+EXPIRE window is narrow and the redaction gap is latent (no current leak path proven). | Add headers middleware; enforce entropy; use an atomic Lua/`SET`+`INCR` pattern; broaden redaction. See §12. |

**Manual work still required:** production deployment hardening (§12), a scoped
follow-up for C-V2/B-V4/A-V3 (contract/migration changes), and a real penetration
test against a staging environment. **Mocked GitHub tests do not constitute
verification of live GitHub API integration.**

---

## 12. Production security recommendations (deployment weaknesses, separate from app code)

These are **production deployment** concerns observed in the dev/compose setup,
not application-code vulnerabilities. They were **not** changed (the safety rules
forbid modifying production infrastructure):

- **Dev compose secrets:** hardcoded root DB password and an unauthenticated Redis
  published on a host port. Use secret management, authenticate Redis, and do not
  publish data stores publicly.
- **No TLS terminator:** traffic is plaintext HTTP. Put a TLS-terminating reverse
  proxy in front; enforce HTTPS and HSTS.
- **Audit anchoring off by default:** enable tamper-evident anchoring in production
  (see roadmap #13) for audit integrity.
- **No container hardening:** add `read_only`, `cap_drop: [ALL]`, non-root user,
  resource limits, and a restricted security profile.
- **Uvicorn without `--limit-concurrency`:** add concurrency/backpressure limits
  and a request body size cap to bound DoS.
- **Redis password on the healthcheck command line:** leaks via process listing;
  use an env/file-based credential.
- **Application-level hardening to schedule:** security headers middleware
  (CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy), `SECRET_KEY`
  entropy enforcement, atomic lockout `INCR`+`EXPIRE`, and broader audit redaction.
- **Trusted proxy / CORS:** confirm `X-Forwarded-For` is only honored behind a
  trusted proxy and CORS origins are explicitly allow-listed in production.

---

## 13. Git status and confirmation

- **Branch / HEAD:** `main` / `0d386df9b13e9ebd8291931ca455a82e93b4785a` —
  **unchanged** from the start of STEP 7. Recent commits remain
  `0d386df Update AgentShield project` and `7223c26 Initial project setup`.
- **Working tree:** 121 changed entries (modified source/tests + untracked new
  files, including this report and the 3 new test files). All STEP 7 work is
  **uncommitted**, preserving the pre-existing uncommitted changes.
- **No commit. No push. No branch change. No Git history rewrite.**
- **Production untouched:** production containers (`agentshield_db`,
  `agentshield_redis`, `agentshield_backend`, `agentshield_frontend`) and
  production databases were **not** modified. All testing used the isolated
  disposable `agentshield_test_db` / `agentshield_test_redis` and a mounted
  verify container. No destructive real-world operation was performed; no real
  GitHub repository was touched (all GitHub I/O stubbed).
- **No secrets exposed:** no credentials, private keys, or tokens were printed,
  hardcoded, or committed. `.env` files were not overwritten.
- **STEP 8 was not started.** Out-of-scope roadmap items (#10/#11/#13/#14/#15/#16)
  remain pending.

---

### Verification summary

| Check | Result |
|-------|--------|
| Full backend suite | **844 passed, 0 failed** (exit 0) |
| Coverage | **93.28%** (gate 80% reached; +0.03% vs baseline) |
| New regression tests | **31** (7 gateway + 4 auth + 20 GitHub), all passing |
| Ruff check | **passed** |
| Ruff format | **193 files already formatted** |
| Mypy `app` (strict) | **Success, 90 files** |
| Mypy new tests | **Success** |
| Adapter: denied → 0 / authorized → 1 | **verified** |
| Migration head | **0008_tenant_lifecycle** (unchanged) |
| Git commit/push | **none** |
| Production / real GitHub | **untouched / stubbed** |

**Verdict: COMPLETE** — with the explicit, honest qualification that the
design-level residuals in §11 (including HIGH-severity C-V2) remain open and
require scoped follow-up work that could not be safely performed within this
pass's no-breakage mandate.