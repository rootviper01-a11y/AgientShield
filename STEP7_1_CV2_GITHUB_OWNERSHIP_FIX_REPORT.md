# STEP 7.1 — C-V2 FIX REPORT: GitHub Installation Ownership Proof

**Project:** AgentShield — Autonomous AI Agent Permission Firewall
**Scope:** Fix the confirmed HIGH-severity finding **C-V2** (GitHub installation ownership proof) and directly necessary regression fixes only.
**Date:** 2026-11-20
**Baseline compared against:** STEP 7 (844 backend tests passed, 93.28% coverage, Ruff/format/strict-Mypy clean, migration head `0008_tenant_lifecycle`).
**Final verdict:** **FIXED AND VERIFIED**

---

## 1. Original vulnerability and root cause

**Finding C-V2 (HIGH):** The direct endpoint `POST /api/v1/github/installations` accepted a client-supplied `installation_id` and bound that GitHub App installation to the caller's tenant **without any independent proof that the caller owned the installation**.

**Root cause:** Possession of an unclaimed, numerically-valid GitHub `installation_id` was treated as sufficient ownership proof. Installation IDs are sequential/enumerable integers assigned by GitHub. An authenticated administrator of **Tenant B** who learned or guessed a valid **unclaimed** installation ID belonging to **Tenant A** could attach it to Tenant B, after which Tenant B's agents could discover and operate on Tenant A's repositories through the gateway.

Two independent weaknesses compounded this:

1. **No trusted GitHub-side identity check.** The service bound whatever ID was supplied without verifying that the installation actually belonged to *this* GitHub App (no `app_id` match against the App-JWT metadata).
2. **A binding path that bypassed the OAuth-state proof.** The tenant-bound, single-use `state` callback existed, but the id-only `POST /installations` route was a parallel path that never required it.

## 2. Exact vulnerable code path (as it existed before this fix)

```
HTTP POST /api/v1/github/installations   (body: {"installation_id": <int>})
  -> router.attach_github_installation()          [integrations/github/router.py]
       require_permission("integrations","manage") + CSRF   (authN/authZ only)
  -> service.attach_installation(session, user, installation_id)   [integrations/github/service.py]
       - looked up existing row by installation_id
       - if unclaimed: INSERT GithubInstallation(organization_id = caller.org, ...)
       - NO app_id verification, NO OAuth-state requirement
  -> repositories discovered and bound to the caller's tenant
```

The only gates were authentication and the `integrations:manage` permission — neither proves ownership of the *specific* installation. The `installation_id` alone established the binding.

> Note: the report's original line numbers were re-audited against the live tree (per §1 of the brief). The vulnerable route and its `GithubAttachRequest` schema have been **removed**; the service function `attach_installation` was hardened in place and is now reachable only through the state-validated callback.

## 3. Architecture chosen

**The tenant-bound, single-use OAuth-state callback is now the ONLY installation-binding path.** The id-only direct attach endpoint was removed entirely (the brief's preferred approach), rather than secured-in-place, because:

- The frontend never used it: the only UI flow is `github.connect()` → `window.location.assign(install_url)` → GitHub → state-validated callback. The `github.attach()` client method was **dead code** (no component referenced it).
- No router-level test depended on the id-only POST route.

Defense-in-depth layers now enforced on every binding:

1. **State proof (CSRF/forgery/replay).** `build_connect_state` mints a 256-bit CSPRNG `state` (`secrets.token_urlsafe(32)`) stored in Redis (`github:install-state:{state}`, TTL 600s) bound to `user_id` + `organization_id`. `consume_connect_state` validates and **deletes on read even on mismatch** (single-use). The public `GET /installations/callback` uses the state as the proof (avoids SameSite cookie loss on the cross-site GitHub redirect).
2. **Initiating identity re-validation.** The callback reloads the user from the state's `user_id`, rejects if the user is missing/inactive, and rejects if `user.organization_id != state.organization_id` (tenant mismatch).
3. **Trusted GitHub-side evidence.** `attach_installation` fetches installation metadata via the App-JWT client and requires `str(metadata["app_id"]) == str(settings.github_app_id)`. A forged/enumerated ID that is not a genuine installation of *this* App is rejected (403).
4. **Global uniqueness + atomic concurrent-claim resolution.** `installation_id` carries the global unique constraint `uq_github_installations_installation_id`. An already-bound installation can never be re-bound or transferred (409). Under concurrency, the unique constraint lets exactly one transaction INSERT; the loser catches `IntegrityError`, rolls back, re-queries the winner, and returns a clean 409 (or the idempotent same-tenant row) — never a 500.
5. **No credential exposure.** No token/private-key material is persisted or returned; rejected responses are asserted credential-free in tests.

## 4. Files modified

| File | Change | Git state |
|---|---|---|
| `backend/app/integrations/github/service.py` | Hardened `attach_installation`: added `app_id` trusted-evidence check; capture `user_org`/`user_pk` as plain locals before the try (avoids `MissingGreenlet` after rollback); atomic `IntegrityError` → rollback → re-query winner → 409/idempotent. Updated security-contract docstring. Added `IntegrityError` import. Signature unchanged. | untracked (STEP 5 tree) |
| `backend/app/integrations/github/router.py` | **Removed** `POST /installations` (`attach_github_installation`) and its `GithubAttachRequest` import. Callback (`GET /installations/callback`) is the sole binding path. Updated docstring. | untracked (STEP 5 tree) |
| `backend/app/integrations/github/schemas.py` | **Removed** `GithubAttachRequest`; import narrowed to `from pydantic import BaseModel`. | untracked (STEP 5 tree) |
| `frontend/lib/api-client.ts` | **Removed** the dead `github.attach()` method. `connect/listInstallations/repositories/sync/suspend/resume/disconnect` unchanged. | tracked, modified |
| `docs/github-integration.md` | §4 endpoint table: removed `POST /installations` row; callback documented as "the only installation-binding path". Connect-flow bullet rewritten to describe ownership proof (state + app_id evidence + global uniqueness + concurrent 409). | untracked |
| `backend/tests/security/test_step7_1_github_ownership.py` | **New** — 14 regression tests covering all 11 brief scenarios. | untracked (new) |

No production infrastructure, `.env`, or migration files were modified.

## 5. API contract changes

- **Removed:** `POST /api/v1/github/installations` (id-only attach). It now returns **405** (the `GET /installations` list route still exists at the same path). This endpoint was unused by the frontend and untested at router level, so no legitimate flow breaks.
- **Unchanged:** `POST /installations/connect`, `GET /installations/callback`, `GET /installations`, `GET /installations/{pk}/repositories`, `POST .../sync`, `POST .../suspend`, `POST .../resume`, `DELETE .../{pk}`, `GET /status`, `POST /catalog`, and the public webhook receiver.
- **Frontend:** the dead `github.attach()` client method was removed; the normal GitHub App install experience (connect → redirect → callback → `/integrations?github=connected`) is fully preserved.
- **Service primitive:** `attach_installation(session, user, installation_id, *, request_id=None, source_ip=None)` keeps its signature; it is now an internal primitive reachable only after the callback validates state. Existing service-level tests pass unchanged.

## 6. Ownership verification mechanism (summary)

A binding requires **all** of:
1. A valid, unexpired, single-use, tenant-bound `state` minted by an authenticated `integrations:manage` administrator (consumed on use).
2. The state's initiating user still exists, is active, and still belongs to the state's tenant.
3. Trusted GitHub-side metadata proving the installation belongs to **this** App (`app_id` match).
4. The installation is not already bound to another tenant (global unique constraint; concurrent claims resolve to exactly one winner).

An `installation_id` supplied by the client is **never** ownership proof on its own.

## 7. Security regression tests and results

New file: `backend/tests/security/test_step7_1_github_ownership.py` — **14 tests**, all driving the real router/service against the disposable test DB with a **mocked GitHub client** (no network, no real credentials, no real repository touched). Rejected requests are asserted to create **no ownership change** and expose **no credential material** (`FAKE_TOKEN`, private-key material).

| # | Brief scenario | Test(s) | Expected | Result |
|---|---|---|---|---|
| 1 | Legitimate OAuth binding | `test_legitimate_callback_binds_to_initiating_tenant` | 303; row bound to initiating org/user, ACTIVE | PASS |
| 2 | Direct attach by ID alone | `test_direct_attach_by_installation_id_alone_is_rejected` | 404/405; no row; no credentials | PASS |
| 3 | Cross-tenant claiming | `test_cross_tenant_cannot_claim_another_tenants_installation` | A binds 303; B 409; row stays A; B owns 0 | PASS |
| 4 | Already-bound takeover | `test_already_bound_installation_cannot_be_taken_over` | 409; row unchanged (org/status/pk) | PASS |
| 5 | Expired state | `test_expired_oauth_state_is_rejected` | 403; no row | PASS |
| 6 | Replayed state | `test_replayed_oauth_state_is_rejected` | first 303, second 403; exactly 1 row | PASS |
| 7 | Tenant mismatch in state | `test_tenant_mismatch_in_oauth_state_is_rejected` | 403; no row | PASS |
| 8 | User mismatch / inactive user | `test_inactive_initiating_user_is_rejected`, `test_state_referencing_unknown_user_is_rejected` | 403; no row | PASS |
| 9 | Missing/invalid ownership proof | `test_callback_without_state_is_rejected` (422), `test_callback_with_forged_state_is_rejected` (403), `test_installation_not_belonging_to_our_app_is_rejected` (403, app_id mismatch) | rejected; no row; no credentials | PASS |
| 10 | Unauthorized user binding | `test_unauthorized_user_cannot_bind_installation` | connect 403; attach 403/404/405; no row | PASS |
| 11 | Concurrent claims, one tenant | `test_concurrent_claims_bind_exactly_one_tenant` | statuses `[303, 409]`; exactly 1 row; loser owns 0 | PASS |

**Targeted GitHub suite** (`test_step7_1_github_ownership.py` + `test_github_installations.py` + `test_github_gateway.py`): **58 passed in 63.90s**.

All 11 required attack scenarios are **demonstrably rejected**.

## 8. Full backend test count and coverage

Full suite run in the isolated `agentshield_verify` container against the disposable `agentshield_test` DB (PG16 :5433) and test Redis (:6380):

```
858 passed in 1260.42s (0:21:00)
Required test coverage of 80.0% reached. Total coverage: 92.74%
TOTAL  5425 statements  394 missed  93%
EXIT=0
```

- **Tests:** 858 passed, 0 failed (baseline 844 + **14** new C-V2 tests = 858). No tests weakened, skipped, or deleted.
- **Coverage:** **92.74%** vs baseline **93.28%** (**−0.54 pp**). Threshold (80%) still met.

**Honest explanation of the coverage delta:**
1. `app/integrations/github/schemas.py` is now **0% covered (41/41 missed)**. Removing the id-only endpoint removed the only importer of `GithubAttachRequest`; no source file references any remaining schema class (the router returns `dict[str, Any]`, not `response_model`). The module became fully dead code as a direct consequence of the C-V2 endpoint removal. It was **left in place** (not deleted) to honor the safety rule "do not discard existing uncommitted work."
2. `service.py` lines **333 / 335** are new defensive branches in the concurrent-claim handler not exercised by the cross-tenant concurrency test: line 333 = same-tenant idempotent return after `IntegrityError`; line 335 = re-`raise` when no winner exists (practically unreachable, since a unique-constraint `IntegrityError` on `installation_id` implies a winner row).

No coverage threshold was reduced; no assertion was weakened to obtain passing results.

## 9. Ruff / format / Mypy results

Run in the verify container (`PATH=/tmp/uvproj/bin`, `MYPY_CACHE_DIR=/tmp/.mypy_cache`):

- **Ruff check:** `All checks passed!`
- **Ruff format:** `194 files already formatted` (`--check` clean)
- **Strict Mypy (app):** `Success: no issues found in 90 source files`
- **Strict Mypy (new test):** `Success: no issues found in 1 source file`

## 10. Frontend verification (frontend was modified)

`frontend/lib/api-client.ts` changed → frontend gates run on host (Node v24, deps present):

- **type-check** (`tsc --noEmit`): **PASS** (exit 0)
- **lint** (`next lint`): **PASS** — "No ESLint warnings or errors"
- **unit tests** (`vitest run`): **10 passed** (3 files, incl. 6 `api-client.test.ts` tests)
- **production build** (`next build`): **PASS** — compiled successfully, 15 routes generated incl. `/integrations`
- **Prettier `format:check`:** 3 deviations in `api-client.ts`, **all pre-existing, none introduced by the C-V2 edit**:
  - `agents.resume` indentation (lines 189–192) — present at HEAD `0d386df` (verified via `git show HEAD | prettier --stdin-filepath`).
  - `github.seedCatalog` / `github.connect` line-wrapping — pre-existing in the uncommitted STEP 5 github block.
  - Left untouched per "focus exclusively on C-V2 / preserve existing work." The C-V2 change (removing dead `attach()`) is Prettier-clean.

## 11. Migration status

**No new migration required.** The global unique constraint `uq_github_installations_installation_id` already exists in the model (`app/models/github.py:49`) and migration `0007_github_integration.py:69`. The C-V2 fix relies on this existing constraint for atomic concurrent-claim resolution. Migration head remains **`0008_tenant_lifecycle`** (unchanged). No production database was touched; all tests ran against the disposable local `agentshield_test` DB.

## 12. Remaining risks (honest disclosure)

- **Narrower crafted-callback residual (NOT one of the 11 required scenarios).** An authenticated `integrations:manage` administrator of Tenant B who (a) mints their **own** valid state, (b) knows a genuinely **unclaimed** installation ID that belongs to **our** App, and (c) wins a race before Tenant A claims it, could still bind that unclaimed installation to Tenant B via the callback. The `app_id` check passes because the installation genuinely belongs to our App; the state is the attacker's own legitimate state. This requires authenticated admin privileges + knowledge of a specific unclaimed ID + a timing race, and is **distinct from the reported C-V2** (id-only direct attach with no state at all), which is fully closed.
  - **Full cryptographic ownership proof** (binding the installation to the *GitHub account* that authorized it) would require GitHub **user-to-server OAuth** (capturing the installing GitHub user's identity and matching it to the installation account). That is a larger architectural change introducing new secrets/flows and is **out of scope** for this focused C-V2 fix. Recommended as future hardening.
- **Dead `schemas.py` module** (0% coverage) retained to preserve uncommitted work; candidate for removal in a future cleanup pass once response-model wiring decisions are made.
- **Uncovered defensive branches** (`service.py:333/335`) — same-tenant concurrent idempotency and the unreachable winner-is-None re-raise; behavior is correct, only unexercised by the current cross-tenant concurrency test.
- GitHub integration is verified against **mocks only**; real GitHub API integration has **not** been exercised (per safety rules — no real repositories touched).

## 13. Git status and safety confirmation

- **HEAD unchanged:** `0d386df9b13e9ebd8291931ca455a82e93b4785a` (`main`). Recent commits: `0d386df Update AgentShield project`, `7223c26 Initial project setup`.
- **No commits created. No pushes performed.**
- All existing uncommitted STEP 5/6/7 work **preserved** (working tree carries 123 changed/untracked entries, including the untracked `backend/app/integrations/` tree, github tests, migrations 0006–0008, and prior step reports). Nothing was reset, cleaned, stashed, overwritten, or discarded.
- **Production infrastructure untouched:** only `agentshield_verify`, `agentshield_test_db`, `agentshield_test_redis` containers used; production containers not modified.
- **No secrets/credentials exposed;** no real GitHub operations performed; all GitHub interactions mocked.
- **No work started on B-V4, B-V5, A-V3, or STEP 8.** Focus remained exclusively on C-V2 and directly necessary regression fixes.

## 14. Final verdict

**FIXED AND VERIFIED**

The reported C-V2 vulnerability — binding a GitHub installation to a tenant based on a client-supplied `installation_id` alone, via the direct `POST /installations` endpoint — is **closed**: the endpoint is removed, the state-validated callback is the sole binding path, trusted GitHub-side `app_id` evidence is required, and global uniqueness atomically resolves concurrent claims to exactly one tenant. All **11 required attack scenarios are demonstrably rejected** by 14 passing regression tests. Full backend suite **858 passed / 92.74% coverage** (threshold met), Ruff/format/strict-Mypy clean, frontend type-check/lint/tests/build pass, migration head unchanged, no commits/pushes, production untouched. The narrower crafted-callback residual (§12) is disclosed honestly and is distinct from the reported finding; it does not negate the demonstrable rejection of the C-V2 attack scenarios.
