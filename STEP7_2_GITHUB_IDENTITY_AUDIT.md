# STEP 7.2 — PHASE 1 ARCHITECTURE AUDIT
## GitHub Account Identity & Installation Ownership Verification

**Project:** AgentShield — Autonomous AI Agent Permission Firewall
**Phase:** 1 — AUDIT ONLY. **No source code, frontend, tests, migrations, configuration, environment files, dependencies, or infrastructure were modified.** No secret values are printed or copied. All existing uncommitted changes are preserved.
**Date:** 2026-11-20
**Context:** STEP 7.1 closed C-V2 (id-only direct attach). Its report disclosed a narrower residual: an authenticated Tenant B admin with their **own** valid state could bind a genuinely **unclaimed** installation ID of our App, because `app_id` verification proves the installation belongs to our App but **not** that the initiating GitHub account owns/administers the associated personal or organization account.

---

## 1. GitHub App configuration audit

Settings live in `backend/app/config.py:115-138`; env template `.env.example:90-120`; production guards `config.py:371-381`; enablement predicate `config.py:396-407`.

| Setting | Config field | Exists? | Default / template state | Notes |
|---|---|---|---|---|
| GitHub **App ID** | `github_app_id: str \| None` (`config.py:121`) | Yes | `None`; `.env.example` `GITHUB_APP_ID=` (empty) | Required for App JWT (`iss`) and `github_enabled`. |
| GitHub **App slug** | `github_app_slug` (`config.py:122`) | Yes | `None`; empty | Used to build the install URL. |
| GitHub **Client ID** | — | **MISSING** | — | No `github_client_id` field anywhere. Required for user-to-server OAuth. |
| GitHub **Client Secret** | — | **MISSING** | — | No `github_client_secret` field anywhere. Required for authorization-code exchange. |
| GitHub **App Private Key** | `github_app_private_key` (`config.py:123`); PEM restored via `github_app_private_key_pem` (`config.py:401-407`) | Yes | `None`; empty | RS256 App JWT signing. Deployment secret; never persisted/logged. |
| GitHub **OAuth callback URL** | `github_callback_url` (`config.py:131`) | Yes | `None`; empty | Currently the **installation** setup/callback URL (`/api/v1/github/installations/callback`). No separate user-OAuth `redirect_uri` is registered or used. |
| GitHub **webhook secret** | `github_webhook_secret` (`config.py:124`) | Yes | `None`; empty | Constant-time HMAC for `/webhooks/github`. |
| Token encryption key | `github_token_encryption_key` (`config.py:127`) | Yes | `None` → HKDF from `SECRET_KEY` | Fernet cache key for installation tokens. |
| API base URL | `github_api_base_url` (`config.py:128`) | Yes | `https://api.github.com` | REST base. **Note:** the OAuth code-exchange endpoint lives on `https://github.com/login/oauth/access_token`, a different host — not currently reachable through this base URL. |
| Timeouts / retries / margin / page ceiling | `config.py:132-138` | Yes | 15s / 2 / 120s / 20 | Bounded, validated. |

**Permissions / scopes:**
- The App uses **installation-level repository permissions** (Metadata mandatory; Contents/Branches/Commits/PRs/Issues read; write only for intended mutations) — documented in `docs/github-integration.md:305-310`. Granted permissions are returned by GitHub and stored as data in `GithubInstallation.permissions_json` (`models/github.py:80`).
- **No OAuth user scopes exist** — there is no user-to-server OAuth flow, so no `scope`/`login`/`read:user`/`read:org` requests are made anywhere.

**Installation flow / user authorization:**
- Current flow is **App-JWT installation-token only** (`docs/github-integration.md:74-86`). The install URL is `https://github.com/apps/{slug}/installations/new?state={state}` (`service.py:68,114`).
- **"Request user authorization (OAuth) during installation" is NOT enabled/expected:** the callback (`router.py:104-129`) accepts only `installation_id`, `state`, `setup_action` — it does **not** read an OAuth `code` parameter.
- **User-to-server OAuth is NOT implemented.** A codebase-wide search for `client_id`, `client_secret`, `login/oauth`, `GET /user`, `/user/installations`, `access_token` exchange found **no** user-OAuth code (only the App-JWT `POST /app/installations/{id}/access_tokens` at `client.py:149`, and `client_secret` appearing merely as a redaction keyword in `core/audit_redaction.py:28`).

**Do existing credentials support the proposed OAuth flow?** **No.** App ID + private key support the App-JWT installation flow only. User-to-server OAuth additionally requires the App's **Client ID + Client Secret** (both missing from config) and either enabling "Request user authorization during installation" or a separate `login/oauth/authorize` step. These are external GitHub App settings plus new config fields — not present today.

---

## 2. Current OAuth / installation architecture — identity trace

Complete flow as implemented:

```
1. Admin clicks "Connect GitHub"
     frontend/components/operations-pages.tsx:1913-1918  github.connect() → window.location.assign(install_url)
     frontend/lib/api-client.ts:281-282  POST /api/v1/github/installations/connect
2. AgentShield creates OAuth state
     router.py:84-101 connect_github (integrations:manage + CSRF)
     service.py:95-115 build_connect_state: secrets.token_urlsafe(32);
       Redis github:install-state:{state} TTL 600s; payload {user_id, organization_id, issued_at}
     install_url = https://github.com/apps/{slug}/installations/new?state={state}
3. User redirects to GitHub (App installation page)
4. GitHub installation authorization (user installs the App on a personal/org account)
5. GitHub redirects to callback
     GET /api/v1/github/installations/callback?installation_id=&state=&setup_action=
     router.py:104-129 (PUBLIC; no session cookie required)
6. AgentShield validates state
     service.py:118-145 consume_connect_state: length bound, GET+DELETE (single-use, even on mismatch),
       parse user_id/organization_id; router.py:115-119 reloads User, rejects missing/inactive,
       rejects user.organization_id != state.organization_id
7. Installation metadata fetched (App JWT)
     service.py:169-176 _fetch_installation → client.get_installation (client.py:181-192, GET /app/installations/{id})
       + client.installation_token (client.py:132-168) + list_installation_repositories (client.py:194-211)
     service.py:281 trusted-evidence check: str(metadata.app_id) == str(settings.github_app_id)
8. Installation bound to tenant
     service.py:246-336 attach_installation: INSERT GithubInstallation(organization_id=user_org,
       account_login/type/id from metadata.account, app_id, created_by_id=user_pk, status=ACTIVE);
       global unique installation_id; IntegrityError → rollback → re-query winner → 409/idempotent
9. Installation token generated and stored
     client.py:140-168 mint via App JWT; credentials.py:79-95 write_cached_token (Fernet-encrypted, TTL with margin)
```

**Where each identity is established — VERIFIED vs ASSUMED:**

| Identity | Where established | Status |
|---|---|---|
| **AgentShield user** | Session + `integrations:manage` at connect (`router.py:88`); state payload `user_id`; callback reloads `User` and checks `is_active` (`router.py:115-117`) | **VERIFIED** (authenticated at mint; re-validated at callback) |
| **AgentShield tenant** | `user.organization_id` captured into state; callback re-checks `user.organization_id == state.organization_id` (`router.py:118-119`); binding uses `user_org` (`service.py:262,286`) | **VERIFIED** (bound to state, re-checked) |
| **GitHub user identity** (the human who authorized) | **NOWHERE.** No `code` exchange, no `GET /user`. The callback never learns which GitHub user performed the installation. | **NOT ESTABLISHED — assumed/trusted** |
| **GitHub personal account identity** | `metadata.account` when `account.type == "User"` (`service.py:283-289`); stored as `account_login/account_id` | **ASSUMED** — read from App-JWT metadata, but never matched to an authenticated GitHub user. No proof the initiating user *is* that account. |
| **GitHub organization identity** | `metadata.account` when `account.type == "Organization"`; stored `account_login/account_id` | **ASSUMED** — the org exists and the installation belongs to our App, but there is **no proof the initiating GitHub user administers that org**. |
| **GitHub installation identity** | `installation_id` (client-supplied) + App-JWT `get_installation` metadata + `app_id` match (`service.py:281`) | **PARTIALLY VERIFIED** — proves the installation is genuine and belongs to *our App*; does **not** prove the caller's relationship to the account. |

**Core gap (confirms the STEP 7.1 residual):** The only GitHub-side evidence is `app_id` membership. The initiating **GitHub user identity is never verified**, and **administrative authority over the installation's account is never checked**. `account_id`/`account_login` are taken from installation metadata and trusted, with no independent match against an authenticated GitHub user. A Tenant B admin who knows an unclaimed installation ID of our App (belonging to Tenant A's GitHub org) can bind it using their own legitimate state.

**Webhook plane:** `/webhooks/github` (`router.py:222-261`, `webhooks.py`) only reconciles installations **already bound** by the admin flow; `installation.created` never binds a tenant (`docs/github-integration.md:222-226`). It is not an ownership-verification path and does not establish GitHub user identity.

**Execution plane:** adapters resolve the calling tenant from `Agent.organization_id` in the DB and require the installation to match + be ACTIVE + repo allowlisted (`adapters.py:63-92,221-259`). This enforces tenant isolation **after** binding but cannot compensate for an incorrect binding established at connect time.

---

## 3. GitHub identity-verification feasibility investigation

Can the **existing** GitHub App securely support the required verification? **Yes, but only after adding Client ID/Client Secret config and enabling user authorization.** Capability-by-capability:

| Capability | Supported by current code? | What GitHub provides | What must be added |
|---|---|---|---|
| User-to-server OAuth authorization | No | GitHub Apps support user-to-server tokens. Two routes: (a) enable **"Request user authorization (OAuth) during installation"** → GitHub appends `code` to the setup-URL redirect alongside `installation_id`+`state`; (b) separate `GET https://github.com/login/oauth/authorize?client_id=&state=&redirect_uri=` | Client ID/Secret config; enable App setting (a) or add authorize step (b); callback must read `code`. |
| Authorization-code exchange | No | `POST https://github.com/login/oauth/access_token` with `client_id`, `client_secret`, `code` → user access token (short-lived; GitHub App user tokens expire ~8h, refresh optional). **Host is `github.com`, not `api.github.com`.** | New client method using an absolute URL / separate OAuth host; server-side only; secret never exposed. |
| Authenticated GitHub user identity (`GET /user`) | No | `GET https://api.github.com/user` with the **user token** → `{id, login, type, ...}`. This is the **independently verified GitHub user identity**. | New client method `get_user(user_token)`. |
| GitHub user ID verification | No | Compare `GET /user`.`id` against installation `account.id` (personal) or org membership (org). | Matching logic in service. |
| Installation listing (`GET /user/installations`) | No | `GET /user/installations` with user token → installations the user **can access**, each with `id`, `account`, `app_id`, etc. | New client method; **necessary but NOT sufficient** for org ownership (see below). |
| Account ID + type verification | Partial | App-JWT `get_installation` already returns `account.{id,login,type}` (`service.py:283-289`; mock shape `github_mock.py:33`). | Cross-match `account.id`/`type` against the **user-token** evidence (not against client input). |
| Org administrative authority | No | **`GET /user/memberships/orgs/{org}`** with user token → authenticated user's membership `{role: "admin"\|"member", state: "active"\|"pending", organization:{id,login}}`. `role=="admin"` **and** `state=="active"` is the authoritative proof of org admin. (Alternative `GET /orgs/{org}/memberships/{username}` requires org-read and the username; the `/user/memberships` form is preferred as it is self-scoped.) | New client method + admin-role check. |
| Match verified identity ↔ installation metadata | No | Combine the above. | Service-stage verification, fail-closed. |

### Personal-account installations (`account.type == "User"`)
- **Proof required:** the authenticated GitHub user **is** the account owner.
- **Evidence:** `GET /user`.`id` **==** installation `account.id` (from App-JWT `get_installation`), and `account.type == "User"`. Optionally confirm the installation appears in `GET /user/installations`.
- This is sufficient: a personal installation can only be created by the account owner, and matching the verified user ID to the account ID proves the initiator owns it.

### Organization installations (`account.type == "Organization"`)
- **IMPORTANT (per brief):** appearing in `GET /user/installations` **alone does NOT prove organization ownership/admin authority.** Regular org members, and in some configurations outside collaborators with repository access, can see installations. Installation listing proves *access*, not *administration*.
- **Additional evidence required:** `GET /user/memberships/orgs/{account.login}` must return `role == "admin"` **and** `state == "active"`, and the membership's `organization.id` must match installation `account.id`. This establishes that the authenticated GitHub user is an **active owner/admin** of the org that owns the installation.
- **Defense-in-depth:** also require the installation `id` to appear in `GET /user/installations` (the user can access it) and `app_id` to match our App.

### Credential / config feasibility conclusion
- The App **can** support this, but **today it cannot**: Client ID and Client Secret are absent from config, no OAuth host/exchange/`/user`/memberships methods exist, and the callback ignores `code`.
- **Recommended approach:** enable **"Request user authorization (OAuth) during installation"** so the existing single installation redirect also carries `code`. This preserves the current UX (one redirect) and reuses the existing tenant-bound `state`. A separate `login/oauth/authorize` round-trip is the fallback if that App setting cannot be enabled.
- All verification calls use the **user token** server-side; the token is ephemeral (used only during binding) and must **never** be persisted, cached long-term, logged, or returned to the frontend.

---

## 4. Proposed secure installation-binding design (DESIGN ONLY — not implemented)

**Principle:** binding requires a cryptographically verified chain linking the authenticated AgentShield user/tenant → an independently authenticated GitHub user → administrative authority over the installation's account → the specific genuine installation of our App. **No client-supplied installation ID, organization name, or account ID is ever ownership proof.**

### Flow (Option A — user authorization during installation)
```
1. connect (unchanged): authenticated integrations:manage admin → build_connect_state
     state = CSPRNG, Redis TTL 600s, bound {user_id, organization_id}; single-use
     install_url = https://github.com/apps/{slug}/installations/new?state={state}
     (App setting "Request user authorization during installation" ENABLED)
2. GitHub: user installs AND authorizes → redirect to callback with
     installation_id, state, setup_action, code   ← code is NEW
3. callback (PUBLIC):
     a. consume_connect_state(state)  → {user_id, organization_id}; single-use; reject forged/expired/replayed
     b. reload AgentShield User; reject missing/inactive; reject org mismatch        (existing)
     c. exchange code server-side (client_id + client_secret) → ephemeral user_token
          reject if code missing/invalid/exchange fails (fail closed)
     d. GET /user (user_token) → verified github_user {id, login, type}
     e. App-JWT get_installation(installation_id) → metadata; require app_id == our App   (existing)
     f. OWNERSHIP VERIFICATION (all must pass, else reject — no binding):
          - installation_id ∈ GET /user/installations (user can access it)
          - account = metadata.account
          - if account.type == "User":
                require verified github_user.id == account.id
          - if account.type == "Organization":
                m = GET /user/memberships/orgs/{account.login} (user_token)
                require m.role == "admin" AND m.state == "active"
                require m.organization.id == account.id
          - reject any mismatch / missing membership / non-admin / pending state
     g. bind: INSERT GithubInstallation(organization_id = state tenant,
          account_id/account_type/account_login from TRUSTED metadata,
          github_user_id = verified github_user.id, ownership_verified_at = now,
          app_id, created_by_id) — global unique installation_id;
          IntegrityError → rollback → re-query winner → 409 / idempotent same-tenant   (existing)
     h. discover repos; audit GITHUB_INSTALLATION_CONNECTED + GITHUB_IDENTITY_VERIFIED
     i. discard user_token (never persisted); redirect 303 → /integrations?github=connected
4. Failure at ANY stage (a–f) → no binding, no token mint, generic secret-free error, audit
     GITHUB_OWNERSHIP_VERIFICATION_FAILED.
```

### Security properties satisfied
- **Valid AgentShield state required**; initiating user + tenant bound to state (a–b). ✔
- **GitHub user identity independently verified** via code exchange + `GET /user` (c–d). ✔
- **Installation belongs to the authenticated account or an org the user administers** (f). ✔
- **Installation ID + account ID matched against trusted GitHub responses** (App-JWT metadata + user-token `/user`/memberships), never client input (e–f). ✔
- **Already-bound installations cannot be claimed by another tenant** — global unique constraint + existing-row conflict (g). ✔
- **State single-use + TTL**; replay/expiry rejected (a). ✔
- **Callback replay / cross-tenant binding rejected** (a–b, g). ✔
- **Concurrent claims safe** — unique-constraint race → exactly one winner, clean 409 (g). ✔
- **Tokens encrypted, never exposed** — installation tokens already Fernet-cached (`credentials.py`); the **user OAuth token is ephemeral and never stored/logged/returned**. ✔
- **Failure at any ownership stage prevents binding** (fail-closed, step f/h). ✔
- **Org admin authority explicitly proven** via active admin membership — not inferred from installation listing. ✔

### Design decisions / trade-offs to confirm in Phase 2
1. **Option A vs B:** A (authorization during installation) keeps one redirect and reuses state; B (separate authorize) adds a round-trip but works if the App setting is unavailable. Recommend A.
2. **OAuth host:** code exchange is on `github.com`, REST on `api.github.com` (and GHE differs). Need a configurable OAuth host (`github_oauth_base_url`, default `https://github.com`) separate from `github_api_base_url`.
3. **User-token lifetime:** used only within the callback; discard immediately. Do not cache. (If a future feature needs persistent user tokens, that is a separate, encrypted-storage design — out of scope here.)
4. **Backward compatibility / enablement gate:** when Client ID/Secret are unset, the integration cannot perform identity verification. Decide whether to (a) **fail closed** (refuse to bind without verification — strongest), or (b) allow the existing app_id-only binding only when an explicit `github_require_user_oauth=false` operator flag is set. **Recommend (a) fail-closed** once the feature ships; no insecure fallback. This is a contract change requiring docs + frontend status updates.
5. **Personal vs org branch** must be driven by **trusted `metadata.account.type`**, never client input.
6. **Membership endpoint choice:** `GET /user/memberships/orgs/{org}` (self-scoped, returns role+state) preferred over `/orgs/{org}/memberships/{username}`.
7. **`code` single-use / short TTL (~10 min):** exchange exactly once server-side; a replayed `code` fails at GitHub → reject.

---

## 5. Frontend / backend / API / database impact (enumeration only)

### Backend files requiring changes
| File | Anticipated change |
|---|---|
| `backend/app/config.py` | Add `github_client_id`, `github_client_secret` (`str \| None`), `github_oauth_base_url` (default `https://github.com`), and a `github_user_oauth_enabled` property; extend production guards (`:371-381`) to require client id/secret + HTTPS OAuth host when enabled. |
| `backend/app/integrations/github/client.py` | Add `exchange_oauth_code(code) -> user_token` (absolute `github.com` URL, server-side secret), `get_user(token)`, `list_user_installations(token)`, `get_org_membership(token, org)`. Reuse bounded/retry-safe `_send` (idempotent GETs); code exchange is a **write** → never retried. |
| `backend/app/integrations/github/service.py` | New ownership-verification stage before binding; `attach_installation` gains verified-identity inputs (or a new `verify_installation_ownership` helper); persist `github_user_id`/`ownership_verified_at`; fail-closed; new audit events. `build_connect_state`/`consume_connect_state` largely unchanged. |
| `backend/app/integrations/github/router.py` | Callback (`:104-129`) reads optional/required `code` query param and passes it through; connect unchanged; `/status` may report `user_oauth_configured`. |
| `backend/app/integrations/github/credentials.py` | Ensure user OAuth tokens are **never** written to the cache (installation-token cache unchanged). Possibly a helper to emphasize ephemerality. |
| `backend/app/integrations/github/errors.py` | New secret-free error codes (e.g. `GITHUB_IDENTITY_VERIFICATION_FAILED`, `GITHUB_OAUTH_EXCHANGE_FAILED`, `GITHUB_ORGANIZATION_AUTHORITY_REQUIRED`). |
| `backend/app/models/github.py` | Add `github_user_id` (BigInteger, nullable for legacy), `ownership_verified_at` (DateTime tz), possibly `verification_method`. `account_id`/`account_type` already exist (`:73-74`). |
| `backend/migrations/versions/0009_*.py` | **New additive, reversible migration** for the new columns. Must be tested on a **new disposable** DB; never production. |
| `backend/app/integrations/github/schemas.py` | Currently dead (0% coverage after STEP 7.1). If response models are wired for new status/identity fields, update here; otherwise leave. |
| `backend/app/integrations/github/webhooks.py` | Likely unchanged (still reconciles bound installations only). Confirm no identity assumptions. |
| `backend/tests/github_mock.py` | Extend mock with `exchange_oauth_code`/`get_user`/`list_user_installations`/`get_org_membership` + configurable identity/membership fixtures (mocked, no network). |

### Frontend files requiring changes
| File | Anticipated change |
|---|---|
| `frontend/lib/api-client.ts` | `GithubStatus` may add `user_oauth_configured`; `GithubConnect` unchanged (still `install_url`/`state`/`expires_in`); `GithubInstallation` may add `github_user_id`/`ownership_verified_at` if surfaced. No new mutation needed (callback is server-side). |
| `frontend/components/operations-pages.tsx` (`IntegrationsPage`, `:1865-2134`) | Connect button/redirect unchanged (`:1913-1918`). Optionally display the verified GitHub account / verification status; handle new failure codes in the existing safe-error display. |
| `frontend/app/(dashboard)/integrations/page.tsx` | Unchanged (thin wrapper). |

### API endpoints requiring changes
- `GET /api/v1/github/installations/callback` — **gains `code`** (and behavior: identity verification before binding). Contract change.
- `GET /api/v1/github/status` — may add `user_oauth_configured` (additive).
- `POST /api/v1/github/installations/connect` — contract unchanged.
- All other installation/admin/webhook endpoints — unchanged.

### Database models / migrations
- `github_installations`: add `github_user_id`, `ownership_verified_at` (+ optional `verification_method`). Additive columns, nullable for existing rows; reversible downgrade. **New migration `0009`**, head currently `0008_tenant_lifecycle`. Existing global unique constraint `uq_github_installations_installation_id` (`models/github.py:49`) is reused for concurrency safety — no change needed there.
- No plaintext credentials stored; user OAuth tokens never persisted.

### Tests (Phase 2, mocked only)
- New regression suite for identity verification: personal-account match/mismatch; org **admin** vs **non-admin member** vs **pending** membership; installation absent from `GET /user/installations`; `account.id` mismatch; missing/invalid/replayed `code`; exchange failure; `app_id` mismatch; cross-tenant; concurrent claims; fail-closed at each stage; no credential leakage. Extend `github_mock.py`; reuse `test_step7_1_github_ownership.py` patterns.

### Documentation
- `docs/github-integration.md` §3/§4/§12: document user-to-server OAuth, Client ID/Secret, "Request user authorization during installation", the ownership-verification chain, new env vars, and the fail-closed enablement gate. `.env.example` GitHub block: add `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `GITHUB_OAUTH_BASE_URL` (empty placeholders; no secrets).

---

## 6. Key risks / open questions for Phase 2

1. **External GitHub App configuration is a hard prerequisite:** Client ID/Secret must be created and "Request user authorization during installation" enabled (or Option B used). Cannot be invented or hardcoded; supplied via env/secrets manager.
2. **Real GitHub behavior is not verifiable with mocks alone.** Mocked tests can prove the verification *logic* and fail-closed paths, but real OAuth/membership semantics (GHE differences, token lifetimes, outside-collaborator visibility) need manual smoke-testing after a real App is configured. Do not claim real integration verified from mocks.
3. **`GET /user/installations` is access, not authority** — the org **admin membership** check (`role=admin`, `state=active`, org id match) is mandatory and must not be skipped.
4. **Enablement gate / backward compatibility:** decide fail-closed (recommended) vs an explicit operator opt-out. An insecure fallback must not be introduced.
5. **OAuth host separation** (`github.com` vs `api.github.com` vs GHE) must be configurable and HTTPS-enforced in production.
6. **User-token ephemerality:** never cache/persist/log/return the user OAuth token; only installation tokens remain encrypted-cached.
7. **Legacy rows:** existing installations bound before this feature have no `github_user_id`; decide whether to require re-verification on next sync or grandfather them (document the choice).
8. **Migration safety:** additive `0009`, tested on a new disposable DB; never production; preserve all uncommitted work.

---

## 7. Audit conclusion

- The current integration verifies the **AgentShield user/tenant** (state-bound, re-validated) and that the installation is a **genuine installation of our App** (`app_id`), but it **never verifies the initiating GitHub user identity nor administrative authority over the installation's account**. Personal/org account identity is **assumed** from App-JWT metadata. This is precisely the STEP 7.1 residual.
- The existing GitHub App **can** support secure ownership verification via **user-to-server OAuth** (`code` exchange → `GET /user` → `GET /user/installations` + `GET /user/memberships/orgs/{org}`), but **Client ID/Client Secret config and all OAuth/identity/membership client methods are currently missing**, and the callback ignores `code`.
- A secure, fail-closed binding design is proposed (§4) that adds an independently verified GitHub identity + explicit org-admin authority check, reuses the existing tenant-bound single-use state and global-unique concurrency safety, and keeps tokens encrypted/ephemeral.
- Impact is enumerated (§5): primarily `config.py`, `client.py`, `service.py`, `router.py`, `errors.py`, `models/github.py` + a new additive migration `0009`, mock/test extensions, and minimal frontend/status/docs updates.

**Phase 1 complete — audit and design only. No implementation performed. No code/config/test/migration/infra changes. No secrets exposed. All uncommitted work preserved. Awaiting direction before Phase 2.**
