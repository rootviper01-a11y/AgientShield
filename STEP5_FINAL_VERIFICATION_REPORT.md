# AgentShield — STEP 5 Final Verification & Gap Closure

**Scope:** Independent verification of the already-implemented STEP 5 GitHub Integration,
gap investigation, and safe gap closure. No redesign/rebuild of STEP 5, no STEP 6 work.
**Date:** 2026-11-16 · **Branch:** `main` · **HEAD:** `0d386df` (nothing committed or pushed)
**Evidence policy:** every important claim below is backed by an actual command output or a
cited code location. Mocked verification is labelled as such; live GitHub is **not** claimed.

---

## 1. Executive Summary

The STEP 5 GitHub integration is **implemented and verified by automated tests, code
review, and an empirical migration rehearsal** — all without real GitHub credentials.

- **Backend regression:** `801` tests collected (`762` prior + `39` new). Actual run:
  **`800 passed, 1 failed`** in `2470.39s`. The single failure is a **pre-existing,
  timing-sensitive assertion in an unrelated session-lifetime test** (not GitHub, not
  created/modified during this verification). It **passes in isolation** (`7 passed`, RC=0),
  proving it is a load-dependent flake, not a regression.
- **Coverage:** **`93.05%`** (`5239` statements, `364` missed) — **up from `90.61%`**
  (`492` missed). Threshold `80%` **not lowered**; reached.
- **GitHub-specific tests:** **`123 passed`** (RC=0) across 8 files (`84` prior + `39` new),
  including the gateway **execution-count invariants**.
- **Lint / format / types:** `ruff check` **All checks passed!** (RC=0); `ruff format --check`
  **183 files already formatted** (RC=0); `mypy` strict **Success: no issues found in 86
  source files** (RC=0).
- **Frontend:** previously **BLOCKED** (deps not installed) → now **UNBLOCKED**. Dependency
  install preserved both lockfiles; `tsc --noEmit` RC=0, `next lint` RC=0, `vitest` **10/10**
  RC=0, `next build` RC=0 (15 routes incl. `/integrations`).
- **Migration `0007`:** previously reversibility was **inspection-only** → now **empirically
  verified** on a **newly created disposable** database: upgrade → downgrade → re-upgrade,
  schema object counts identical before/after, non-GitHub data marker survived. No existing
  database, volume, or production system was touched.
- **Gap closure:** `39` new meaningful tests exercising **real** application code (client
  mint/discovery/cache, credential key-resolution + Redis-outage fail-safe, catalog seed tier
  policies, webhook rate-limit/dedupe fail-closed + event reconciliation). Docs §14/§16
  updated to match reality.

**Verdict (§14): PARTIALLY COMPLETE.** The GitHub integration code and its mock-based
verification are complete; two items remain pending: (a) **live GitHub API end-to-end**
verification (external — requires a real GitHub App + secrets), and (b) the full regression
suite is not 100% green due to the **unrelated timing flake** documented above.

---

## 2. Previous Report Claims vs Actual Findings

Prior deliverable: `STEP5_GITHUB_INTEGRATION_FINAL_REPORT.md` (verdict *"STEP 5 COMPLETE WITH
DOCUMENTED EXTERNAL SETUP"*). Its claims were re-tested, not assumed.

| Prior claim | Actual finding (this verification) |
|---|---|
| `762 passed, 0 failed, 0 skipped`; coverage `90.61%` | `801` collected (`762`+`39` new). Run: **`800 passed, 1 failed`**; coverage **`93.05%`**. The `1 failed` is an unrelated timing flake (passes in isolation). Prior `762/0` was accurate for its run; superseded here. |
| `84` GitHub tests | **`123`** GitHub tests (`84` + `39` new), all pass (RC=0). |
| Frontend automated checks **BLOCKED** (deps not installed); UI inspection-only | **UNBLOCKED.** Deps installed (hoisted node-linker, both lockfiles unchanged). `tsc`/`lint`/`vitest`/`build` all **RC=0** (§3). |
| Migration reversibility **by inspection** (downgrade drops the two tables) | **Empirically verified**: downgrade→re-upgrade on disposable DB; counts match; data marker survived (§5). |
| "All GitHub tests use a **mocked** GitHub client" | **Nuanced/corrected:** gateway, installation, and webhook-processing tests use the mock; **client/credentials/crypto unit tests exercise REAL code** via `httpx.MockTransport` + in-memory fakes. Docs §14 updated. |
| `ruff check` passed; `ruff format` clean; `mypy` strict Success | **Confirmed:** ruff check RC=0, format RC=0 (183 files), mypy strict Success (86 files) (§10). |
| Live GitHub integration **not** verified | **Confirmed still pending** — no real App credentials configured (§6, §13). |
| Baseline `678 passed / 94.06%` (pre-STEP 5) | Not re-run (historical baseline). Coverage dip `94.06→90.61` was prior STEP 5 surface growth; this verification **raised** it to `93.05%` by covering real client/credential/seed/webhook paths. |

**Honesty note:** the prior report's `0 failed` was not reproduced here — the actual run has
`1 failed`. It is diagnosed (§8, §12) as a brittle exact-integer cookie assertion under load,
in a module unrelated to GitHub, and shown to pass in isolation. It is **not** hidden,
skipped, or weakened.

---

## 3. Frontend Verification Results

Package manager identified from lockfiles: **both `pnpm-lock.yaml` and `package-lock.json`
exist and were left UNCHANGED** (dated Nov 3). Tooling: `node v26.5.0`, `pnpm 9.15.5`,
Next.js `15.5.9`, React 19, TS `5.9.3`, vitest `2.1.9`.

**Install (lockfile-preserving).** OneDrive EPERM blocks pnpm's default symlink node-linker;
resolved with the hoisted linker (no version changes, no lockfile rewrite):

```
pnpm install --frozen-lockfile --node-linker=hoisted
```

**All four checks — actual outputs:**

```
=== TYPE-CHECK (tsc --noEmit) ===
TYPECHECK_RC=0                      # no diagnostics emitted

=== LINT (next lint) ===
✔ No ESLint warnings or errors
LINT_RC=0                           # (next lint deprecation notice is informational, not an error)

=== VITEST RUN ===
 ✓ lib/api-client.test.ts (6 tests)
 ✓ app/api/health/route.test.ts (1 test)
 ✓ components/console-ui.test.tsx (3 tests)
 Test Files  3 passed (3)
      Tests  10 passed (10)
VITEST_RC=0

=== NEXT BUILD ===
 ✓ Compiled successfully in 7.5s
 ✓ Generating static pages (15/15)
 Route (app): /integrations  160 B  119 kB   (ƒ dynamic)  … 13 routes total + /_not-found
BUILD_RC=0
```

No TypeScript, lint, or test rules were weakened; no dependency versions were bumped; no
lockfile was deleted or replaced. The GitHub UI (`/integrations`) builds and is present in
the route table. **Frontend verification: PASS.**

---

## 4. GitHub Test Coverage Improvements

**Gap analysis.** Already-covered paths (left intact): gateway 13 execution-count invariants,
webhook pure functions (HMAC/parse), crypto (Fernet/HKDF/JWT), connect-state single-use,
attach tenant binding. **Genuinely uncovered** paths targeted (the mock replaces the whole
client, so real client/credential/seed logic was untested):

| New/extended file | Cases added | Real code exercised |
|---|---|---|
| `tests/unit/test_github_client.py` (extended) | 15 | **Real `GithubClient`** via `httpx.MockTransport`: installation-token mint (path/auth/401/404/5xx-no-retry/timeout, naive-expiry→UTC), encrypted cache hit/miss, App-JWT installation metadata, bounded repo discovery, `_retry_after_seconds`, factory |
| `tests/unit/test_github_credentials.py` (**new**) | 8 | **Real Fernet cache**: explicit-key round-trip, invalid key fails closed, HKDF-derived key, Redis read/write/clear outage fail-safe, already-expired write skipped, naive-expiry read normalized |
| `tests/unit/test_github_webhooks.py` (extended) | 5 | Per-IP rate limit (allow/exceed/outage), single-use delivery claim, dedupe outage fail-closed |
| `tests/integration/test_github_seed.py` (**new**) | 2 | Catalog seed → 28 global tools + 28 tier policies (LOW→ALLOW, MEDIUM/HIGH→PENDING_APPROVAL), idempotent re-seed, audited |
| `tests/integration/test_github_installations.py` (extended) | 9 (6 fns, 1 ×4 params) | Webhook reconciliation: repos added; repository deleted/renamed/transferred/archived; installation suspend (token purge)/unsuspend/new-permissions; non-integer id unbound |
| **Total** | **39** | |

**Result:** GitHub tests `84 → 123`, all pass. Total coverage `90.61% → 93.05%`
(`492 → 364` missed; **128 more app lines covered**). Threshold stays `80%`. No existing test
removed; no assertion weakened; no test written merely for percentage — each targets a real
security/error branch.

**GitHub module coverage (from the full run, `--cov-report=term-missing`):**

```
app/integrations/github/auth.py          26   0  100%
app/integrations/github/client.py       184   6   97%   85,89,178,208,280,325
app/integrations/github/credentials.py   59   0  100%
app/integrations/github/errors.py        46   0  100%
app/integrations/github/router.py        96  25   74%   (admin management-plane routes)
app/integrations/github/schemas.py       44   0  100%
app/integrations/github/seed.py          37   0  100%
app/integrations/github/service.py      176  28   84%   (admin connect/sync/view branches)
app/integrations/github/tools.py         45   0  100%
app/integrations/github/webhooks.py     155  12   92%
app/models/github.py                     49   2   96%
```

The **security-critical execution plane** (gateway + adapter binding + credential crypto +
webhook verification) is at/near 100%. The lower `router.py`/`service.py` figures are the
**admin management plane** (resume/disconnect/list/sync error branches) — a documented
coverage gap (§12), **not** an authorization gap: those routes are gated by
`integrations:manage`/`read` + CSRF and never execute agent tools.

---

## 5. Migration 0007 Upgrade/Downgrade Results

**Safety:** performed **only** on a newly created **disposable** database
`agentshield_mig_verify` inside the test Postgres container (`agentshield_test_db`, host
`:5433`). **No** production/existing database, Docker volume, or infra was touched. URL
override via `DATABASE_URL_SYNC` (env.py reads it; the `alembic.ini` default points at prod
`:5432` and was **not** used):

```
DATABASE_URL_SYNC=postgresql://agentshield:agentshield_test_only@localhost:5433/agentshield_mig_verify
```

**Stage 0 — at head (before):**
```
alembic current → 0007_github_integration (head)
github_tables=2  indexes=11  fks=4  true_checks=2  uniques=3
marker=mig-verify-marker          # row in organizations (non-GitHub table)
```

**Stage 1 — downgrade one step (0007 → 0006):**
```
alembic downgrade -1
INFO Running downgrade 0007_github_integration -> 0006_mfa_and_ownership …
DOWNGRADE_RC=0
alembic current → 0006_mfa_and_ownership
github_tables_remaining=0         # both GitHub tables cleanly dropped
marker_survived=mig-verify-marker # non-GitHub data intact
org_count=1
```

**Stage 2 — re-upgrade (0006 → 0007):**
```
alembic upgrade head
INFO Running upgrade 0006_mfa_and_ownership -> 0007_github_integration …
UPGRADE_RC=0
alembic current → 0007_github_integration (head)
github_tables=2  indexes=11  fks=4  true_checks=2  uniques=3   # identical to Stage 0
marker_survived=mig-verify-marker
```

**Schema detail (accurate counts):** the 2 true CHECK constraints are
`ck_github_installations_repository_selection` and `ck_github_installations_revoked_state`;
`pk=2`; **20 NOT NULL columns**. (`information_schema.table_constraints` reports `22` CHECK
rows because PostgreSQL exposes NOT NULL as CHECK there — `2 true + 20 NOT NULL = 22`. The
`pg_constraint contype='c'` count of **2** is the real CHECK count.)

**Findings:** upgrade/downgrade/re-upgrade all RC=0; schema fully reverses; **data-safe**
(downgrade touches only the two GitHub tables, other data preserved); FKs/indexes/checks/
uniques restored identically; **no unintended destructive operation**. Reversibility is now
**empirical**, not inspection-only.

---

## 6. GitHub App Authentication and Security Review

Code-review verified (cited locations); **no live GitHub call was made** (no real App).

- **App auth (`auth.py`):** RS256 JWT via `cryptography` (no PyJWT), `iss`=App ID,
  `iat`=now−60, `exp`=now+540 (≤600s). Bad/non-RSA key → `GithubCredentialError`. Private key
  is **env-only** (`github_app_private_key_pem` restores `\n`); never persisted/returned/logged.
- **Installation tokens (`client.py`):** minted on demand at
  `POST /app/installations/{id}/access_tokens`; `401`→credential purge + fail closed,
  `404`→`GithubInstallationNotFoundError`, `5xx`/timeout→`GithubApiError` (**mint is never
  retried**). Cached **encrypted** (Fernet) in Redis.
- **Credential encryption (`credentials.py` + `core/crypto.py`):** key =
  `GITHUB_TOKEN_ENCRYPTION_KEY` or HKDF-SHA256 from `SECRET_KEY`
  (label `agentshield.github.credential.v1`). Tamper/decrypt failure discards entry; expiry
  checked with margin; Redis outage forces fresh mint (cache is an optimization, **not** a
  security control). **100% covered** by new `test_github_credentials.py`.
- **Tenant binding (`service.py` / adapter):** calling tenant resolved from
  `Agent.organization_id` **in the DB**, never agent-supplied context. Installation must
  exist, match tenant, be ACTIVE; repo must be in the active discovered allowlist.
  Cross-tenant → `GITHUB_ACCESS_DENIED`; ungranted repo → `GITHUB_REPOSITORY_NOT_AUTHORIZED`.
  `attach_installation` rejects cross-tenant takeover (`ConflictError`); globally unique
  installation id.
- **Connect state / OAuth / CSRF (`service.py`, `router.py`):** CSPRNG
  `secrets.token_urlsafe(32)`, Redis TTL 600, bound to user+org, **consumed single-use**;
  forged/expired/replayed → `AuthorizationError`; Redis outage → fail closed. Callback is
  public (state is the proof), re-checks user active + org match, redirects to a **fixed**
  origin `{ALLOWED_ORIGINS[0]}/integrations?github=connected` (**no open redirect**). Admin
  mutations require `integrations:manage` + CSRF (enforced by `current_user`).
- **Webhook (`webhooks.py`, `router.py`):** per-IP rate limit **first** (outage→503);
  **constant-time HMAC-SHA256** (`hmac.compare_digest`) on the **raw body before parsing**;
  invalid→`GITHUB_WEBHOOK_REJECTED` audit + 401; required `X-GitHub-Event`/`X-GitHub-Delivery`
  (≤128); delivery claimed atomically (`SET NX`, 600s) — duplicate acked once; only known
  events processed; **unbound installation never creates a binding**; suspend/deleted purge
  tokens + deactivate repos; Redis/DB failure → fail closed (503).
- **Prompt-injection:** results wrapped `content_trust="untrusted"`, `source="github"` +
  provenance; inert data, cannot alter policy/authorization. MCP bridge **strips**
  `data["result"]` so adapter output never reaches the LLM (`gateway/router.py:1239`).
- **Credential-leak review:** errors/messages are generic and secret-free; no token/private
  key/response body in logs, API responses, or audit metadata (detail goes to audit only).
  Security tests assert no credential leakage in results/audit.

**Minor wording nit (non-security, §12):** `consume_connect_state`'s docstring says
"constant time", but it is a Redis lookup of a 256-bit single-use random state (protected by
entropy + single-use + TTL, not `hmac.compare_digest`). The security properties hold; the
wording is imprecise. Left unchanged to avoid unnecessary rewrite.

**Live verification status:** **PENDING.** No real GitHub App / private key / webhook secret
is configured. All above is verified by **mocks + code review**, not a live GitHub round-trip.

---

## 7. Gateway Enforcement and Adapter Invocation Results

**Single execution path verified.** The 28 `github.*` tools are in-process gateway adapters
reachable **only** via `execute_tool`, which has exactly **one** call site
(`backend/app/gateway/router.py:430`). The MCP bridge (`mcp_rpc`) calls the **same**
`tool_call` path (`gateway/router.py:1209`), preserves the real socket peer, and strips
`result`. No route invokes a GitHub adapter directly; no second execution/approval/audit
system exists.

**Pipeline order (before any adapter/GitHub call):** authenticate agent → per-agent/IP/tenant
rate limits (Redis fail-closed) → concurrency slot → body/Pydantic/schema validation →
risk assessment → load active policy snapshots → deterministic evaluate. `DENY`→no adapter;
`PENDING_APPROVAL`→create approval, no GitHub call until approved; `ALLOW`→proceed. Approval
is loaded `with_for_update`, agent-scoped, bound to **exact tool_id + arguments_hash +
request_id**, single-use (`consumed_at` committed before execute), expiry/replay/binding
revalidated. Policy-load/evaluation failure → **503 fail closed**. Approval can never
override `DENY`; escalation only makes decisions stricter.

**Execution-count invariants** (`tests/security/test_github_gateway.py`, all pass within the
123 GitHub tests):

| Scenario | GitHub API calls |
|---|---|
| Authorized (ALLOW) | **exactly 1** |
| Denied (DENY) | **0** |
| Approval-required, before approval | **0** |
| Approval-required, after approval | **1** (replay → 0, 409) |
| Expired approval | **0** (409 `APPROVAL_EXPIRED`) |
| Modified parameters | **0** (409 `APPROVAL_BINDING_MISMATCH`) |
| Cross-tenant installation | **0** (`GITHUB_ACCESS_DENIED`) |
| Ungranted repository | **0** (`GITHUB_REPOSITORY_NOT_AUTHORIZED`) |
| Inactive installation | **0** (`GITHUB_INSTALLATION_INACTIVE`) |
| Suspended agent | **0** (403 `AGENT_SUSPENDED`) |
| Unauthenticated | **0** (401) |
| Policy-evaluation failure | **fail closed** (503), 0 calls |

RBAC/ABAC, risk tiers, approval binding/single-use, rate/concurrency limits, and the
centralized audit funnel are all enforced on this one path. **No destructive operation was
performed against any real GitHub repository** (all mocked).

---

## 8. Backend Test Results

**Full suite (actual command + output):**
```
python -m pytest -p no:cacheprovider --cov=app \
  --cov-report=term-missing --cov-report=json:/tmp/coverage_verify.json

1 failed, 800 passed in 2470.39s (0:41:10)
TOTAL  5239  364  93%
Required test coverage of 80.0% reached. Total coverage: 93.05%
Coverage JSON written to file /tmp/coverage_verify.json
```

**The single failure (actual traceback):**
```
FAILED tests/integration/test_session_absolute_lifetime.py::
       test_sliding_renewal_is_capped_at_the_absolute_deadline

tests/integration/test_session_absolute_lifetime.py:126:
    assert "Max-Age=30" in cookie or "max-age=30" in cookie.lower()
E   AssertionError: … '… HttpOnly; Max-Age=29; Path=/; SameSite=strict' …
```

**Root cause (timing flake, unrelated to GitHub).** The test crafts
`issued_at = int(time.time()) - absolute + 30`. The server sets
`max_age = remaining = (issued_at + absolute) - server_now`
([`app/services/auth.py:349-359`](file:///C:/Users/saura/OneDrive/Desktop/Agendshield/backend/app/services/auth.py#L349)).
Because both sides use `int(time.time())`, a sub-second gap crossing an integer boundary
under full-suite coverage load makes `remaining = 29`, so the **exact** `Max-Age=30`
assertion fails. The session **is** correctly capped at the absolute deadline (~30s, not the
300s idle TTL) — the security property holds; only the brittle exact-integer check failed.

**Proof it is a flake, not a regression (actual isolation re-run):**
```
python -m pytest tests/integration/test_session_absolute_lifetime.py \
  -p no:cacheprovider --no-cov
7 passed in 25.59s        # ISOLATION_RC=0  (includes the previously-failed test)
```

This file is **untracked working-tree state from earlier steps** — it was **not created or
modified during this verification**, and is unrelated to the GitHub integration. Per the
safety rules ("do not modify unrelated modules", "do not weaken assertions", "do not skip
failing tests") it was **left unchanged**; the failure is reported honestly rather than
hidden. All **39 new GitHub tests passed** within the 800 (no state pollution introduced).

**GitHub-only suite (actual):**
```
python -m pytest tests/unit/test_github_client.py tests/unit/test_github_credentials.py \
  tests/unit/test_github_crypto.py tests/unit/test_github_tools.py \
  tests/unit/test_github_webhooks.py tests/integration/test_github_installations.py \
  tests/integration/test_github_seed.py tests/security/test_github_gateway.py \
  -p no:cacheprovider --no-cov -q
123 dots, no F/E → GITHUB_RC=0   (123 passed)
```

---

## 9. Frontend Test Results

See §3 for full outputs. Summary: **vitest `Test Files 3 passed (3)`, `Tests 10 passed
(10)`, RC=0** (`lib/api-client.test.ts` 6, `app/api/health/route.test.ts` 1,
`components/console-ui.test.tsx` 3). `tsc --noEmit` RC=0; `next lint` RC=0; `next build`
RC=0. No frontend test/component coverage was added (out of STEP 5 scope; tracked as roadmap
item #14). The GitHub `/integrations` page compiles and is in the build route table; its
interactive behavior was verified by inspection + build, not by new component tests.

---

## 10. Lint / Format / Type-check Results

**Backend (actual outputs):**
```
ruff check .            → All checks passed!            RUFF_CHECK_RC=0
ruff format --check .   → 183 files already formatted   RUFF_FORMAT_RC=0
mypy app                → Success: no issues found in 86 source files   MYPY_RC=0
```
mypy is **strict** (plugins `pydantic.mypy` + `sqlalchemy.ext.mypy.plugin`). No rules
weakened; no `# type: ignore` added to silence real errors (the few in new tests are
`arg-type` ignores on deliberate fake-object injection, E501-exempt).

**Frontend (actual outputs):**
```
tsc --noEmit   → RC=0 (no diagnostics)
next lint      → ✔ No ESLint warnings or errors   RC=0
```

---

## 11. Files Created or Modified

**Changed during THIS verification (gap closure + docs):**
- **Created** `backend/tests/unit/test_github_credentials.py` (8 tests).
- **Created** `backend/tests/integration/test_github_seed.py` (2 tests).
- **Modified** `backend/tests/unit/test_github_client.py` (+15 tests; real-client mint/cache/discovery).
- **Modified** `backend/tests/unit/test_github_webhooks.py` (+5 tests; rate-limit/dedupe fail-closed).
- **Modified** `backend/tests/integration/test_github_installations.py` (+6 fns / 9 cases; webhook reconciliation).
- **Modified** `docs/github-integration.md` (§14 testing table + real-client nuance; §16 empirical migration note).
- **Created** `STEP5_FINAL_VERIFICATION_REPORT.md` (this document).

**STEP 5 implementation under test (pre-existing uncommitted working tree — preserved, NOT
modified by this verification):** `backend/app/integrations/github/*` (auth, client,
credentials, errors, router, schemas, seed, service, tools, webhooks),
`backend/app/models/github.py`, `backend/migrations/versions/0007_github_integration.py`,
`backend/tests/github_mock.py`, `backend/tests/security/test_github_gateway.py`,
`backend/tests/unit/test_github_crypto.py`, `backend/tests/unit/test_github_tools.py`,
`frontend/app/(dashboard)/integrations/`, plus the gateway/config/audit changes already in
the working tree.

**Git:** HEAD `0d386df` (`main`). **Nothing committed or pushed.** All existing uncommitted
work preserved. Both frontend lockfiles unchanged. No project file deleted. No Docker volume
reset. No production database/infra touched.

---

## 12. Remaining Bugs and Security Risks

1. **Timing-flaky regression test (test-quality, NON-security, unrelated to GitHub).**
   `test_sliding_renewal_is_capped_at_the_absolute_deadline` asserts an exact `Max-Age=30`
   cookie value that drifts to `29` under load (§8). **Impact:** intermittent full-suite
   failure; **no** product/security impact (session cap is correct). **Status:** passes in
   isolation; left unchanged per "do not modify unrelated modules / do not weaken
   assertions". **Recommended follow-up (outside STEP 5 scope):** make the assertion
   timing-robust (e.g. freeze time, or assert the cap is ≈the remaining absolute window and
   far below the idle TTL) — a test-quality fix, not a weakening of the security property.
2. **Live GitHub API integration UNVERIFIED (external blocker, not a code gap).** No real
   GitHub App/private key/webhook secret configured; all GitHub behavior verified by mocks +
   code review only. **Action:** §13 manual setup, then a live smoke test.
3. **Management-plane coverage gap (NON-security).** `router.py` 74% / `service.py` 84% —
   admin resume/disconnect/list/sync error branches not all exercised. The security-critical
   execution plane is ~100%. **Action (optional):** add admin-route tests; these routes are
   already RBAC+CSRF gated and never execute agent tools.
4. **Docstring wording nit (NON-security).** `consume_connect_state` says "constant time"
   but relies on a 256-bit single-use Redis state (entropy+single-use+TTL). Properties hold;
   wording imprecise (§6). Left unchanged to avoid unnecessary rewrite.

**No new security vulnerability was found in the GitHub integration.** Authorization,
tenant isolation, credential encryption, webhook HMAC/replay, and fail-closed behavior are
verified by tests + review. No authorization was weakened to make any test pass.

---

## 13. External Configuration and Manual Tasks

These are **external requirements**, not code gaps. No code work is blocked on them. **Never
paste private keys/tokens/secrets into this conversation** — supply them via the deployment
secret store / environment.

1. **Create a GitHub App** (org/personal); record **App ID** + **slug**.
2. **Generate an RSA private key** (PEM); set `GITHUB_APP_PRIVATE_KEY` (`\n`-escaped for
   single-line env) from a secrets manager. Never commit.
3. **Least-privilege repository permissions:** read Metadata (mandatory), Contents,
   Branches/Commits, Pull requests, Issues; read&write **only** for intended mutations
   (Issues/PRs/Contents). No Administration/org-wide write unless required. Subscribe to
   `installation`, `installation_repositories`, `repository` (+`ping`).
4. **Webhook secret** ≥16 chars on the App and in `GITHUB_WEBHOOK_SECRET`.
5. **URLs (HTTPS, publicly reachable):** callback/setup =
   `https://<api-host>/api/v1/github/installations/callback`; webhook =
   `https://<api-host>/webhooks/github`.
6. **Optional** `GITHUB_TOKEN_ENCRYPTION_KEY` (Fernet); else derived from `SECRET_KEY`.
7. **Migration:** apply `0007_github_integration` with the migrator role in a maintenance
   window after a verified backup (additive/reversible — empirically rehearsed in §5). Never
   run against production without backup + review.
8. **Seed + connect:** admin `POST /api/v1/github/catalog`, connect an installation, grant
   specific tools to specific agents.
9. **Tune** tiers/approval via the existing policy API.
10. **Live smoke test (the pending verification):** connect → discover → an ALLOW read → a
    MEDIUM/HIGH write through the approval queue → webhook delivery → suspend/revoke.

**Env vars:** see `.env.example` (GitHub block) + `docs/deployment.md`. Leaving
`GITHUB_APP_ID`/`GITHUB_APP_PRIVATE_KEY` unset disables GitHub (status "not configured"; no
GitHub tool can execute). **Production guards** (`config.py`): when `ENVIRONMENT=production`
and GitHub enabled, startup requires HTTPS `GITHUB_API_BASE_URL`, a PEM private key, and
`GITHUB_WEBHOOK_SECRET` ≥16 chars.

---

## 14. Final STEP 5 Verdict

### **PARTIALLY COMPLETE**

**What is complete (verified with evidence):**
- GitHub integration **implemented**; single centralized gateway execution path; 28 tools;
  RBAC/ABAC + risk + approval binding/single-use + tenant/repo authorization + fail-closed.
- **123 GitHub tests pass** (incl. 13 execution-count invariants); **39 new** meaningful
  tests added; coverage **90.61% → 93.05%** (threshold 80% not lowered).
- **Backend gates:** ruff check RC=0, ruff format RC=0, mypy strict Success.
- **Frontend unblocked:** tsc/lint/vitest(10/10)/build all RC=0; lockfiles preserved.
- **Migration 0007 empirically reversible + data-safe** on a disposable DB.
- **Security review:** App auth, token encryption, tenant binding, webhook HMAC/replay,
  credential-leak review, prompt-injection inertness — no new vulnerability found.
- Docs §14/§16 corrected to match reality.

**What remains pending (why verdict is not unqualified COMPLETE):**
- **(a) Live GitHub API end-to-end verification — BLOCKED on external credentials.**
  Verified by mocks + code review only; a real GitHub App + secrets are required (§13).
  *Manual/external*, not a development gap.
- **(b) Full regression suite not 100% green — `800 passed, 1 failed`.** The failure is a
  **pre-existing timing flake in an unrelated session-lifetime test** (passes in isolation,
  §8). *Development follow-up outside STEP 5 scope*; left unchanged per safety rules. Not a
  GitHub defect and not a security risk.

**Honesty statement:** no live GitHub success was invented; no test was skipped, weakened,
or deleted; no coverage threshold lowered; no authorization relaxed; nothing committed or
pushed; no production database/volume/infra touched; all existing uncommitted work preserved.
The `1 failed` is reported as observed, with root cause and isolation-pass evidence.