# AgentShield — GitHub Integration (STEP 5 · ownership verification hardened in STEP 7.1 / 7.2)

A secure, production-oriented GitHub integration built on the **existing** AgentShield
architecture. It reuses the centralized gateway, RBAC/ABAC policy engine, approval
workflow, tenant isolation, risk evaluation, and audit funnel. No parallel execution,
approval, or audit system was introduced.

> **Status:** Implemented and covered by **mocked** automated tests. **Not operational
> until a real GitHub App is created and its secrets are supplied.** No real GitHub
> credentials are shipped or invented, and real end-to-end GitHub API integration has
> **not** been verified. See [Manual setup](#12-manual-setup-required) and
> [Testing](#14-testing).

---

## 1. Core security principle

An AI agent can **never** execute a GitHub operation directly. Every GitHub call passes
through the centralized AgentShield gateway, which deterministically evaluates RBAC/ABAC
policy, risk, approval state, and tenant/resource binding **before** any network call.
An LLM can request an operation but can never independently authorize a security-sensitive
one. Retrieved GitHub content is untrusted data, never instructions.

---

## 2. Architecture — three planes, one agent execution path

| Plane | Who | Entry point | Trust boundary | Can execute an agent GitHub tool? |
|---|---|---|---|---|
| **Management** | Authenticated admin | `/api/v1/github/*` | Session + `integrations:manage`/`read` RBAC + CSRF | No — only installation/repo administration |
| **Execution** | Agent | `/gateway/v1/tool-call`, `/gateway/v1/mcp` | Agent API key + gateway policy/risk/approval/binding | **Yes — the only path** |
| **Webhook** | GitHub (public) | `/webhooks/github` | Constant-time HMAC-SHA256 | No — state reconciliation only |

- The 28 `github.*` tools are registered as **in-process gateway adapters**
  (`register_github_adapters()`, called in the app lifespan). They are reachable **only**
  through `execute_tool`, which has exactly **one** call site
  (`backend/app/gateway/router.py:430`). There is **no** route that invokes a GitHub
  adapter directly, and no second execution path.
- The management plane (`service.py`) calls GitHub **App metadata** endpoints
  (`get_installation`, `list_installation_repositories`) to discover the repository
  allowlist during admin connect/sync. These are not agent tool operations and are gated
  by `integrations:manage` + CSRF.
- The webhook plane never creates a tenant binding, grants a tool, creates an approval,
  or executes anything.

### Request flow (execution plane)

```
Agent ──X-Agent-ID/X-Agent-API-Key──▶ Gateway
  1. authenticate agent (hashed key), resolve organization
  2. per-agent / per-IP / per-tenant rate limits (Redis, fail-closed)
  3. concurrency slot acquired (Redis, fail-closed)  ── before adapter
  4. validate arguments against the tool's Draft-7 schema
  5. load active policy snapshots → deterministic decision
       DENY              → no adapter, no GitHub call
       PENDING_APPROVAL  → create approval, no GitHub call until approved
       ALLOW             → proceed
  6. execute_tool → GitHub adapter:
       Phase 1 (DB): resolve Agent.organization_id authoritatively;
                     installation must exist, match tenant, be ACTIVE;
                     repo must be in the active discovered allowlist
       Phase 2:      mint short-lived installation token (encrypted cache);
                     exactly one GitHub REST call (no DB conn held during IO)
       Phase 3 (DB): append GITHUB_OPERATION_EXECUTED audit event
  7. return result wrapper (content_trust="untrusted"); audit the call
```

A binding/API failure raises → the execution is recorded **FAILED** and a specific
security event is appended. Redis/DB failures **fail closed**; they never bypass
authorization.

---

## 3. GitHub authentication

- **GitHub App** (installation-level permissions), not a personal access token or OAuth
  user token. One App; many tenant-bound installations.
- The App **private key** is a deployment secret supplied via environment
  (`GITHUB_APP_PRIVATE_KEY`, PEM; `\n`-escaped newlines are restored). It is **never**
  persisted in the database, returned by the API, or logged.
- `create_app_jwt` (`auth.py`) signs an **RS256** JWT (`iss`=App ID, `iat`=now−60,
  `exp`=now+540, lifetime ≤ 600s) using `cryptography` (no PyJWT dependency).
- The JWT is exchanged at `POST /app/installations/{id}/access_tokens` for a short-lived
  (~1h) **installation token**, used as `Bearer` for repository operations.
- Installation tokens are cached **encrypted** (see [§9](#9-credential-security)).
- **User-to-server OAuth (STEP 7.2):** installation *binding* additionally uses the App's
  OAuth **Client ID/Secret** (`GITHUB_CLIENT_ID`/`GITHUB_CLIENT_SECRET`, **distinct from the
  App ID**) to obtain an **ephemeral user access token**. The code-exchange host
  (`GITHUB_OAUTH_BASE_URL`, default `https://github.com`) is kept **separate** from the REST
  API base. The authorization code is exchanged **exactly once** and **never retried**; the
  user token is used only to verify ownership and is **discarded immediately** — never
  persisted, cached, returned to the frontend, or written to logs/audit. The Client Secret
  stays server-side and is never exposed to the frontend. The uvicorn access log also
  **redacts the `code` and `state` query parameters** on every request target, so the
  callback URL's single-use credentials never reach the logs (`app/main.py`).

---

## 4. Installation management & tenant binding

Admin endpoints (`/api/v1/github`, `integrations:manage` + CSRF for mutations):

| Method & path | Purpose |
|---|---|
| `GET /status` | Configuration status (no secrets) — `integrations:read` |
| `POST /catalog` | Idempotently seed the 28 tools + default tier policies |
| `POST /installations/connect` | Build a single-use, Redis-backed OAuth `state` + install URL |
| `GET /installations/callback` | Public state-validated redirect after App install (requires `installation_id`, `state`, and the single-use OAuth `code`) — **the only installation-binding path** |
| `GET /installations` | List the tenant's installations |
| `GET /installations/{id}/repositories` | List the discovered allowlist |
| `POST /installations/{id}/sync` | Re-discover; reconcile (deactivate vanished repos) |
| `POST /installations/{id}/suspend` | Suspend + purge cached token |
| `POST /installations/{id}/resume` | Reactivate |
| `DELETE /installations/{id}` | Revoke + deactivate repos + purge token |

- **Connect flow security (ownership proof — STEP 7.1 / C-V2):** `state` is
  CSPRNG-generated, stored in Redis with a TTL, bound to the initiating user +
  organization, and **consumed single-use**. The callback validates state, re-checks
  the user is active and the organization matches, then binds the installation. A
  forged/expired/replayed/mismatched state is rejected. The callback is public (the
  state is the proof); it redirects to `{ALLOWED_ORIGINS[0]}/integrations?github=connected`.
  **The callback is the sole binding path.** The former `POST /installations`
  id-only attach endpoint was **removed**: an installation id supplied by the client
  is never ownership proof. Binding also requires **trusted GitHub-side evidence** —
  the App-JWT `get_installation` metadata must belong to this App (`app_id` match), so
  a forged/enumerated id is rejected. `installation_id` is globally unique; an
  already-bound installation can never be claimed or transferred by another tenant,
  including under concurrency (the unique-constraint race resolves to a clean `409`).
- **Ownership verification chain (STEP 7.2 — fail closed):** the `app_id` match and the
  AgentShield `state` prove the installation belongs to our App and which AgentShield
  tenant initiated the flow, but **neither proves the initiating GitHub user owns the
  account**. Before binding, `bind_verified_installation` therefore independently verifies
  the GitHub user against GitHub's own APIs (never values from the frontend):
  1. Exchange the single-use OAuth `code` for an **ephemeral user token** (exactly once).
  2. `GET /user` → trusted numeric **user id**, login, account type.
  3. `GET /user/installations` → the target installation **must appear** in the user's
     accessible list, and its **`app_id` must equal our App**. (This proves *access*, not
     org *authority*.) The account id/type from this list must **agree** with the App-JWT
     `get_installation` metadata; any disagreement fails closed.
  4. **Personal account** (`account.type == "User"`): require
     `authenticated_user.id == installation.account.id` → method `personal_account_owner`.
  5. **Organization account** (`account.type == "Organization"`): `GET
     /user/memberships/orgs/{org}` must return `role == "admin"` **and** `state ==
     "active"` **and** `organization.id == installation.account.id` → method
     `organization_admin`. Regular members, pending members, non-members, mismatched org
     ids, missing `Members: read` permission, and API errors are **all rejected** — there
     is **no unverified fallback**.
  Only after every check passes is the installation bound to the tenant from the validated
  `state`, persisting `github_user_id`, `ownership_verified_at`, and `verification_method`.
  The ephemeral user token is discarded immediately and is never persisted, cached,
  returned, or logged. **GitHub App managers who are not organization admins do not satisfy
  the strict `role == "admin"` requirement and are intentionally rejected.**
- **Legacy / unverified installations:** rows bound before STEP 7.2 have
  `ownership_verified_at IS NULL`. They are **never** silently treated as verified and the
  gateway **refuses to execute** through them (`GITHUB_INSTALLATION_UNVERIFIED`). They
  remain listed and identifiable as unverified, are **not** deleted, and are re-verified by
  running the **connect flow again** (disconnect is not required): an admin re-initiates
  Connect, completes the GitHub user-authorization redirect, and the same ownership chain
  stamps `ownership_verified_at`. See [§12](#12-manual-setup-required).
- **Tenant binding:** each `GithubInstallation` row carries `organization_id`. The adapter
  resolves the calling tenant from `Agent.organization_id` **in the database** — never from
  agent-supplied context. An installation whose `organization_id` differs from the agent's
  is rejected (`GITHUB_ACCESS_DENIED`); NULL org matches only NULL org.
- **Repository allowlist:** only repositories discovered for that installation and marked
  `is_active` are callable. Cross-tenant or ungranted repos are rejected
  (`GITHUB_REPOSITORY_NOT_AUTHORIZED`).

---

## 5. Tool catalog (28 tools)

All tools are `github.`-prefixed, registered as **global** capabilities (`organization_id`
NULL). Registration never grants execution: an admin must still grant a tool to an agent
(`AgentToolPermission`), and the gateway still evaluates policy/risk/approval/binding.
Every repo-scoped tool requires `installation_id` + `owner` + `repo`; schemas set
`additionalProperties: false` and constrain identifiers so arguments cannot smuggle path
segments (`owner`/`repo` reject `/`, `..`, spaces, control chars; file paths reject `..`).

### TASK 1 — Repository operations (8, all LOW/read)
`list_repositories` (installation-scoped allowlist), `get_repository`, `list_branches`,
`get_branch`, `list_commits`, `get_commit`, `get_content`, `search_code` (bound to the
authorized repo via `repo:owner/name`).

### TASK 2 — Pull request operations (9)
LOW: `list_pull_requests`, `get_pull_request`, `list_pull_request_files`,
`list_pull_request_reviews`, `get_pull_request_status`.
MEDIUM: `create_pull_request`, `create_pull_request_comment`, `request_pull_request_review`.
HIGH: `merge_pull_request`.

### TASK 3 — Issue operations (6)
LOW: `list_issues`, `get_issue`.
MEDIUM: `create_issue`, `create_issue_comment`, `update_issue`, `add_issue_labels`.

### TASK 4 — Branch & file operations (5)
MEDIUM: `create_branch`, `create_file`, `update_file`.
HIGH: `delete_file`, `delete_branch`.

**Totals:** 15 LOW (reads) · 10 MEDIUM (writes) · 3 HIGH (destructive) = 28.

---

## 6. Risk classification & approval (PART E)

Default tiers are seeded as **global, per-tool policies** through the existing policy
architecture (`seed.py`), and are fully operator-configurable:

| Tier | Default effect | Examples |
|---|---|---|
| LOW | `ALLOW` | all reads |
| MEDIUM | `PENDING_APPROVAL` | create issue/comment/branch/PR, file create/update |
| HIGH | `PENDING_APPROVAL` | merge PR, delete file/branch |

- Nothing is hardwired into the gateway. An operator can override any tier per tenant with
  a higher-priority policy via the existing policy API; risk-score escalation
  (`REQUIRE_APPROVAL_FOR_RISK_SCORE_ABOVE`) and injection thresholds still apply.
- Approvals use the **existing** approval system: bound to the exact tool call event,
  operation, repository, and arguments; single-use; expire (`APPROVAL_TTL_SECONDS`);
  revalidated before execution. A modified argument set invalidates the binding
  (`APPROVAL_BINDING_MISMATCH`); an expired approval is rejected (`APPROVAL_EXPIRED`); a
  replayed approval is rejected (`APPROVAL_ALREADY_EXECUTED`). **No execution occurs before
  approval.** A write is never performed merely because the LLM requested it.

---

## 7. Centralized gateway enforcement (PART D)

Verified by execution-count security tests (`tests/security/test_github_gateway.py`):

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
| Unverified legacy installation | **0** (`GITHUB_INSTALLATION_UNVERIFIED`) |
| Suspended agent | **0** (403 `AGENT_SUSPENDED`) |
| Unauthenticated | **0** (401) |

> Note: the execution engine maps any adapter exception to `error_code="ADAPTER_ERROR"`
> on the execution record; the **specific** GitHub denial code is recorded in the
> `GITHUB_ACCESS_DENIED` / `GITHUB_OPERATION_FAILED` security-event metadata.

---

## 8. Webhook security (PART G)

Public receiver `POST /webhooks/github` (`webhooks.py`, `router.py`):

1. **Per-source-IP rate limit** (Redis fixed window, 600/min) before any work; outage → 503.
2. **Constant-time HMAC-SHA256** verification of the raw body against
   `GITHUB_WEBHOOK_SECRET` (`hmac.compare_digest`). Missing/malformed/wrong/tampered
   signature → `GITHUB_WEBHOOK_REJECTED` audit + 401. An unverified body is never parsed
   for effect.
3. Required headers `X-GitHub-Event` and `X-GitHub-Delivery` (≤128 chars) → else 422.
4. **Replay/duplicate protection:** `X-GitHub-Delivery` claimed atomically (`SET NX`,
   600s TTL); a duplicate is acknowledged once and never reprocessed.
5. Only known events (`ping`, `installation`, `installation_repositories`, `repository`)
   are processed; unknown events are ignored + audited.
6. Events only mutate an installation **already bound** to a tenant by the admin flow. An
   unbound installation id → `GITHUB_WEBHOOK_UNBOUND` (no binding created). `installation`
   `deleted`/`suspend` revoke/suspend + purge tokens + deactivate repos; `created` never
   binds a tenant. Repository add/remove/rename/transfer/archive/delete reconcile the
   allowlist.
7. Redis/DB failures **fail closed** (503) so GitHub redelivers; they never bypass
   verification or dedupe.
8. **Webhook content never authorizes an agent operation** and is treated as inert data.

---

## 9. Credential security

- **App private key:** config/env only; never in DB, API responses, logs, or audit.
- **Installation tokens:** minted on demand, short-lived, cached **encrypted** with Fernet
  (`credentials.py`, `core/crypto.py`). Key = `GITHUB_TOKEN_ENCRYPTION_KEY` if set, else
  HKDF-SHA256 derived from `SECRET_KEY` with label `agentshield.github.credential.v1`.
  - A Redis cache dump yields **no usable token**; tamper/decryption failure discards the
    entry; expiry is checked with a safety margin (`GITHUB_TOKEN_EXPIRY_MARGIN_SECONDS`).
  - The cache is an **optimization, not a security control**: a Redis outage forces a fresh
    mint; authorization is always enforced by the gateway + adapter binding.
- **Rotation/revocation:** tokens purged on suspend/revoke/delete and on webhook
  suspend/deleted. A `401` from GitHub purges the cached token and fails closed
  (`GITHUB_CREDENTIAL_UNAVAILABLE`). Rotating `SECRET_KEY` invalidates derived-key caches
  (tokens simply re-mint). Rotate the App private key by generating a new key on the App,
  updating `GITHUB_APP_PRIVATE_KEY`, and deleting the old key.
- **Least privilege:** grant the App only the repository permissions required (see §12).

---

## 10. Rate limiting & reliability (PART I)

`client.py` (async `httpx`, used as a context manager so the pool always closes):

- **Timeouts:** bounded connect/read on every request (`GITHUB_HTTP_TIMEOUT_SECONDS`).
- **Retries:** ONLY idempotent reads (`GET`/`HEAD`/`OPTIONS`) on transient 5xx/timeout,
  with exponential backoff + jitter (`GITHUB_MAX_RETRIES`). **Writes
  (`POST`/`PATCH`/`PUT`/`DELETE`) are never retried** — a retry cannot duplicate a write.
- **Rate limits:** primary (429, or 403 with `x-ratelimit-remaining: 0`) and secondary
  (403 with `Retry-After`) are detected and surfaced as a structured 429
  (`GITHUB_RATE_LIMITED`). A short `Retry-After` (≤5s) is honored **only** for idempotent
  reads. Gateway-side per-agent/IP/tenant buckets also apply.
- **Pagination:** follows the `Link` header up to `GITHUB_MAX_REPOSITORY_PAGES` so a huge
  installation cannot exhaust memory or the request budget.
- **Errors:** structured and **secret-free** — no token, private key, response body, or
  repository path is logged or returned in a message. Investigation detail goes to audit
  metadata only. `401` → credential purge + fail closed; `404`/`422`/non-rate-limit `403`
  → deterministic, never retried.
- **Outages:** GitHub/Redis/DB failures fail closed; they never bypass authorization.

---

## 11. Audit & observability (PART J)

All events flow through the **existing** centralized audit funnel
(`append_security_event` → `security_events`, redacted, hash-chained). No separate audit
store. GitHub event types:

`GITHUB_CONNECT_INITIATED`, `GITHUB_CATALOG_SEEDED`, `GITHUB_OPERATION_EXECUTED`,
`GITHUB_ACCESS_DENIED` (HIGH), `GITHUB_OPERATION_FAILED` (MEDIUM),
`GITHUB_WEBHOOK_RECEIVED`, `GITHUB_WEBHOOK_PROCESSED`, `GITHUB_WEBHOOK_IGNORED`,
`GITHUB_WEBHOOK_UNBOUND`, `GITHUB_WEBHOOK_REJECTED`, plus installation lifecycle events.

Metadata carries operation, installation id, repository identity, risk tier, and the
specific error code — **never** tokens or the private key. The execution result is returned
to the caller but is not persisted/logged.

### Prompt-injection protection (PART H)
Retrieved GitHub content is wrapped with `content_trust: "untrusted"`, `source: "github"`,
and provenance (operation, installation, repository, risk tier). It is inert data: it can
never modify policy, grant permissions, or authorize an operation. Authorization is
deterministic and independent of retrieved content. Security tests confirm a malicious
payload cannot override a DENY and that credentials never appear in results or audit.

---

## 12. Manual setup required

External configuration — **not** a code gap. No code work is blocked on it.

1. **Create a GitHub App** (org or personal). Record the **App ID** and **slug**.
2. **Generate an RSA private key** (PEM); download it. Set `GITHUB_APP_PRIVATE_KEY`
   (`\n`-escaped for single-line env). Store in a secrets manager; never commit.
3. **Least-privilege permissions** (Repository permissions):
   - Read-only: Metadata (mandatory), Contents, Branches/Commits, Pull requests, Issues.
   - Read & write **only** for the mutations you intend to allow: Issues, Pull requests,
     Contents. Do **not** grant Administration or organization-wide write unless required.
   - Subscribe to webhook events: `installation`, `installation_repositories`, `repository`
     (and `ping`).
   - **Organization permission (STEP 7.2):** grant **`Members: read`**. Ownership
     verification calls `GET /user/memberships/orgs/{org}` to confirm the initiating user is
     an **active org admin**; without this permission the check fails closed and **no
     organization installation can be bound**. Verify the exact permission against GitHub's
     current API docs before relying on it.
4. **Webhook secret:** set a strong secret (≥16 chars) on the App and in
   `GITHUB_WEBHOOK_SECRET`.
5. **URLs:** App callback/setup URL = `GITHUB_CALLBACK_URL`
   (`https://<api-host>/api/v1/github/installations/callback`); webhook URL =
   `https://<api-host>/webhooks/github`. Both HTTPS and publicly reachable by GitHub.
6. **Encryption key (optional):** set `GITHUB_TOKEN_ENCRYPTION_KEY` (Fernet); else derived
   from `SECRET_KEY`.
7. **Migration:** apply `0007_github_integration`, `0008_tenant_lifecycle`, and
   `0009_github_identity` with the migrator role in a maintenance window after
   a verified backup (all additive; reversible downgrades). Never run against production
   without backup + review.
8. **Seed + connect:** as admin, `POST /api/v1/github/catalog`, then connect an installation
   and grant specific tools to specific agents.
9. **Tune** tiers/approval via the existing policy API.

### STEP 7.2 — user-to-server OAuth setup (ownership verification)

These are **manual** GitHub Developer Settings the operator configures; no secret is ever
pasted into chat or committed. Without them the callback **fails closed** and no
installation can be bound.

1. On the GitHub App **General** page, copy the **Client ID** → `GITHUB_CLIENT_ID`.
2. Generate a **Client Secret** → `GITHUB_CLIENT_SECRET` (server-side only; store in the
   secrets manager). The Client ID/Secret are **distinct from the App ID**.
3. Enable **"Request user authorization (OAuth) during installation"**. GitHub then appends
   a single-use `code` to the setup redirect alongside `installation_id` and `state`.
4. Set the App **Callback URL** to `GITHUB_CALLBACK_URL`
   (`https://<api-host>/api/v1/github/installations/callback`). The code-exchange host is
   `GITHUB_OAUTH_BASE_URL` (default `https://github.com`), kept separate from the REST base.
5. Grant the **Organization permission `Members: read`** (see step 3 above).
6. **Approve the updated permissions for existing installations** — GitHub does not apply
   new org permissions retroactively until each installation accepts them.
7. **Re-verify legacy installations:** existing rows are unverified
   (`ownership_verified_at IS NULL`) and inert at the gateway. Re-run the **Connect** flow
   for each (no disconnect needed) so an org admin / account owner completes the OAuth
   redirect and stamps verification.

### Environment variables
See `.env.example` (GitHub block) and `docs/deployment.md` §2/§15. Summary:
`GITHUB_APP_ID`, `GITHUB_APP_SLUG`, `GITHUB_APP_PRIVATE_KEY`, `GITHUB_WEBHOOK_SECRET`,
`GITHUB_TOKEN_ENCRYPTION_KEY`, `GITHUB_CALLBACK_URL`, `GITHUB_CLIENT_ID`,
`GITHUB_CLIENT_SECRET`, `GITHUB_OAUTH_BASE_URL`, `GITHUB_API_BASE_URL`,
`GITHUB_HTTP_TIMEOUT_SECONDS`, `GITHUB_MAX_RETRIES`, `GITHUB_TOKEN_EXPIRY_MARGIN_SECONDS`,
`GITHUB_MAX_REPOSITORY_PAGES`. Leaving `GITHUB_APP_ID`/`GITHUB_APP_PRIVATE_KEY` unset
disables GitHub (status reports "not configured"; no GitHub tool can execute). Leaving
`GITHUB_CLIENT_ID`/`GITHUB_CLIENT_SECRET` unset disables user-to-server OAuth, so the
callback fails closed and **no installation can be bound** (`user_oauth_configured: false`
in `GET /status`).

### Production guards
When `ENVIRONMENT=production` and GitHub is enabled, startup requires HTTPS
`GITHUB_API_BASE_URL`, a PEM private key, and `GITHUB_WEBHOOK_SECRET` ≥16 chars
(`backend/app/config.py`).

---

## 13. Error codes

| Code | HTTP | Meaning |
|---|---|---|
| `GITHUB_NOT_CONFIGURED` | 503 | App identity / webhook secret / encryption key missing or invalid |
| `GITHUB_INSTALLATION_NOT_FOUND` | 404 | Installation id unknown |
| `GITHUB_ACCESS_DENIED` | 403 | Installation not accessible to the requesting tenant |
| `GITHUB_REPOSITORY_NOT_AUTHORIZED` | 403 | Repo not in the active allowlist |
| `GITHUB_INSTALLATION_INACTIVE` | 403 | Installation suspended/revoked |
| `GITHUB_CREDENTIAL_UNAVAILABLE` | 503 | Token expired/revoked (401) or mint failed; fail closed |
| `GITHUB_API_ERROR` | 502 | GitHub API error / outage / malformed response |
| `GITHUB_RATE_LIMITED` | 429 | Primary/secondary GitHub rate limit |
| `GITHUB_WEBHOOK_VERIFICATION_FAILED` | 401 | Bad/missing HMAC signature or malformed payload |
| `GITHUB_WEBHOOK_UNAVAILABLE` | 503 | Webhook Redis/DB dependency outage (fail closed) |
| `GITHUB_OAUTH_EXCHANGE_FAILED` | 403 | Authorization code missing/invalid/expired/used, or exchange unavailable (STEP 7.2) |
| `GITHUB_IDENTITY_VERIFICATION_FAILED` | 403 | `GET /user` did not yield a trusted numeric user id (STEP 7.2) |
| `GITHUB_INSTALLATION_ACCESS_DENIED` | 403 | Installation absent from the user's accessible list, or its app_id is not our App (STEP 7.2) |
| `GITHUB_OWNERSHIP_VERIFICATION_FAILED` | 403 | Personal-account owner mismatch, or trusted account evidence disagrees (STEP 7.2) |
| `GITHUB_ORGANIZATION_AUTHORITY_REQUIRED` | 403 | Not an active org admin, org id mismatch, non-member, or `Members: read` missing (STEP 7.2) |
| `GITHUB_INSTALLATION_UNVERIFIED` | 403 | Gateway refused: installation ownership was never verified (legacy) (STEP 7.2) |

All messages are generic and secret-free; detail lives in audit metadata.

---

## 14. Testing

No GitHub test performs network I/O or uses real credentials. Gateway, installation,
and webhook-processing tests substitute a **mocked** GitHub client
(`backend/tests/github_mock.py`). The client/credentials/crypto unit tests instead exercise
the **real** application code (`GithubClient`, Fernet credential cache, RS256 JWT) against
`httpx.MockTransport` and in-memory Redis fakes, so mint/discovery/cache/encryption logic is
covered without a live App.

| Suite | Focus |
|---|---|
| `tests/unit/test_github_crypto.py` | Fernet round-trip/tamper/wrong-key fail-closed; HKDF derivation; RS256 JWT verification |
| `tests/unit/test_github_tools.py` | 28-tool catalog; Draft-7 schemas; tiers; identifier/path injection rejection |
| `tests/unit/test_github_client.py` | Real client via `MockTransport`: idempotent-only retries; rate limits; pagination; installation-token mint (path/auth/401/404/5xx/timeout, naive-expiry normalization); encrypted token cache hit/miss; App-JWT installation metadata; bounded repo discovery; secret-free errors |
| `tests/unit/test_github_credentials.py` | Real Fernet cache: explicit-key round-trip; invalid explicit key fails closed; HKDF-derived key when unset; Redis read/write/clear outage fail-safe; already-expired write skipped; naive-expiry read normalized to UTC |
| `tests/unit/test_github_webhooks.py` | Constant-time HMAC; payload parsing; injection text inert; per-IP rate limit (allow/exceed/outage); single-use delivery claim + dedupe outage fail-closed |
| `tests/security/test_github_gateway.py` | **Execution-count invariants** (authorized=1; denied/approval/expired/modified/cross-tenant/ungranted/inactive/**unverified-legacy**/suspended=0); untrusted content; no credential leakage |
| `tests/security/test_step7_1_github_ownership.py` | C-V2: callback is the sole binding path; forged/expired/replayed/tenant-mismatch state rejected; wrong-App metadata rejected; cross-tenant + concurrent claims resolve to one tenant |
| `tests/security/test_step7_2_github_identity.py` | **Ownership verification chain:** personal owner binds / different user / account-id mismatch; org active-admin binds / regular member / pending admin / non-member / org-id mismatch / missing `Members: read`; OAuth missing/invalid/expired code + exchange-once, missing client credentials, invalid/replayed/tenant-mismatch/inactive-user state; installation absent from `/user/installations`, wrong app_id, cross-tenant, already-bound, concurrent claims, identity-API failure, revoked authorization; no token leakage + no binding after failed verification; **legacy re-verification** (unverified ACTIVE row stamped in place, failed re-verification stays unverified, verified identity never overwritten, cross-tenant re-verification rejected) |
| `tests/unit/test_access_log_redaction.py` | Access-log filter redacts `code`/`state` query values (tuple and color-formatter dict args); non-sensitive queries and query-less paths preserved |
| `tests/integration/test_github_installations.py` | Connect state single-use/forged; attach binds tenant; suspend/revoke purge; sync reconcile; webhook replay/unbound; router RBAC/CSRF; webhook endpoint signature/headers; webhook reconciliation (repos added, repository deleted/renamed/transferred/archived, installation suspend/unsuspend/new-permissions, non-integer id unbound) |
| `tests/integration/test_github_seed.py` | Catalog seeding registers 28 global tools + 28 default tier policies (LOW→ALLOW, MEDIUM/HIGH→PENDING_APPROVAL); re-seed idempotent (no duplicates); action audited |

**Real GitHub API integration is NOT verified by these mocks.** After configuring a real
App, smoke-test manually: connect → discover → an ALLOW read → a MEDIUM/HIGH write through
the approval queue → webhook delivery → suspend/revoke.

---

## 15. Frontend

The dashboard adds a **GitHub integration** page (`/integrations`, nav under *System*,
visible with `integrations:read`). It follows existing auth/CSRF patterns and displays
**no tokens**: configuration status, seed catalog, connect (redirects to GitHub),
installations table (repos / sync / suspend / resume / disconnect), a repository allowlist
viewer, and safe error display. Disconnect uses a confirmation dialog. See
`frontend/components/operations-pages.tsx` (`IntegrationsPage`),
`frontend/lib/api-client.ts` (`github` namespace), and
`frontend/app/(dashboard)/integrations/page.tsx`.

---

## 16. Database

Migration `0007_github_integration` adds `github_installations` and `github_repositories`
(SQLAlchemy 2 / Alembic conventions; FKs to `organizations`, indexes on
`installation_id`/`organization_id`/`full_name`, tenant ownership columns). **No plaintext
credentials** are stored — only an installation reference and metadata; tokens live
encrypted in Redis and the private key in env. Additive and reversible (downgrade drops the
two tables). Upgrade → downgrade → re-upgrade was empirically verified on a **newly created
disposable** database (`agentshield_mig_verify` on the test Postgres :5433): schema objects
match the model (11 indexes, 4 FKs, 2 checks, 3 uniques), a pre-downgrade data marker
survived re-upgrade, and downgrade cleanly removed both tables. Existing databases were not
modified or reset; no production migration was run.

**STEP 7.2 (revision `0009_github_identity`, file `0009_github_identity_verification.py`)**
adds three nullable, additive columns to
`github_installations` — `github_user_id` (BigInteger), `ownership_verified_at`
(timestamptz, **indexed**), and `verification_method` (VARCHAR(50)) — recording the
independently verified GitHub actor and when/how ownership was proven. Existing rows are
left NULL (identifiably **unverified**): they are never back-filled as verified and never
deleted, and the gateway refuses to execute through them until re-verification completes.
The migration is fully reversible (downgrade drops the index then the three columns) and
preserves history `0001`–`0008`. The revision id is `0009_github_identity` (not the longer
file name) because alembic stores it in `alembic_version.version_num`, a `varchar(32)`.