# AgentShield Deployment Checklist

This document describes the approved deployment architecture for AgentShield. It assumes a single-host or container-orchestrated deployment with PostgreSQL, Redis, the FastAPI backend, and the Next.js frontend behind a TLS-terminating reverse proxy.

## 1. Prerequisites
- Docker Engine / Docker Compose v2 on the target host(s).
- PostgreSQL 16 (containerized or managed). Redis 7 (containerized or managed).
- TLS certificate for the public frontend/API hostname.
- SSH/console access to the host with least-privilege credentials.
- A secrets manager or mounted secret files (Docker secrets, Vault, cloud KMS).

## 2. Required environment variables
See `.env.example`. For production, copy it to `.env.production` and set every value. Never commit `.env.production`.

| Variable | Purpose | Required |
|---|---|---|
| `SECRET_KEY` | Session signing; must be a generated 32+ byte random value | Yes |
| `DATABASE_URL` | Runtime DB (asyncpg) | Yes |
| `DATABASE_URL_SYNC` | Alembic sync URL (psycopg2) | Yes |
| `DATABASE_URL_MIGRATOR` | Migrator role URL | Yes |
| `REDIS_URL` | Session + rate-limit store | Yes |
| `ADMIN_SESSION_TTL_SECONDS` | Admin session TTL | Yes |
| `API_URL` / `NEXT_PUBLIC_API_URL` | Public backend URL for frontend | Yes |
| `POSTGRES_ROOT_PASSWORD` | Postgres superuser (Compose) | Yes (Compose) |
| `AGENTSHIELD_DB_PASSWORD` | App DB role password (Compose) | Yes (Compose) |
| `MIGRATOR_DB_PASSWORD` | Migrator role password (Compose) | Yes (Compose) |
| `REDIS_PASSWORD` | Redis AUTH password (Compose) | Yes (Compose) |
| `ENVIRONMENT` | Must be `production` in a production deployment; enables the startup guards below | Yes |
| `TRUSTED_PROXIES` | JSON list of exact proxy IPs/CIDRs whose `X-Forwarded-For` is honoured. Empty (default) trusts no forwarding header. See §11 | No |
| `RATE_LIMIT_GATEWAY_PER_MINUTE` | Per-agent gateway ceiling (default 100); the per-IP ceiling is twice this | No |
| `RATE_LIMIT_GATEWAY_TENANT_PER_MINUTE` | Aggregate gateway ceiling per organization (default 400) | No |
| `SESSION_TTL_SECONDS` | Idle session TTL (default 28800 = 8h) | No |
| `SESSION_ABSOLUTE_TTL_SECONDS` | Hard cap on total session age, enforced even while active (default 86400 = 24h). Must be ≥ both idle TTLs; refresh never resets it. See §14 | No |
| `ACCOUNT_LOCKOUT_MAX_FAILURES` | Failed logins per account before temporary lockout (default 5) | No |
| `ACCOUNT_LOCKOUT_SECONDS` | Lockout duration in seconds (default 900 = 15m); bounded, never permanent | No |
| `MFA_RECOVERY_CODE_COUNT` | One-time recovery codes issued at MFA enrollment (default 10) | No |
| `MFA_VERIFY_RATE_LIMIT_PER_MINUTE` | Max MFA verification attempts per account per minute (default 10) | No |
| `MFA_PENDING_TTL_SECONDS` | Lifetime of the password-only session awaiting TOTP (default 300; 60–900) | No |
| `GATEWAY_MAX_CONCURRENT_EXECUTIONS_PER_AGENT` | Max simultaneous tool executions per agent (default 5) | No |
| `GATEWAY_MAX_CONCURRENT_EXECUTIONS_PER_TENANT` | Max simultaneous tool executions per organization (default 20) | No |
| `AUDIT_ANCHOR_DIR` | Directory for the local write-once audit-anchor provider. Unset = anchoring not configured (interface remains for external object storage). See §14 | No |
| `GITHUB_APP_ID` | GitHub App identity. Unset (with no private key) disables the GitHub integration entirely. See §15 | No |
| `GITHUB_APP_SLUG` | GitHub App slug, used to build the installation URL | No |
| `GITHUB_APP_PRIVATE_KEY` | PEM RSA private key (deployment secret; `\n`-escaped allowed). Never persisted/logged. See §15 | No |
| `GITHUB_WEBHOOK_SECRET` | Webhook HMAC-SHA256 secret (≥16 chars in production). See §15 | No |
| `GITHUB_TOKEN_ENCRYPTION_KEY` | Optional dedicated Fernet key for cached installation tokens; else HKDF-derived from `SECRET_KEY`. See §15 | No |
| `GITHUB_CALLBACK_URL` | Public backend callback URL registered on the App. See §15 | No |
| `GITHUB_API_BASE_URL` | GitHub REST base (HTTPS required in production; default `https://api.github.com`) | No |
| `GITHUB_HTTP_TIMEOUT_SECONDS` | Per-request HTTP timeout, 1–120 (default 15) | No |
| `GITHUB_MAX_RETRIES` | Retries for safe idempotent reads only, 0–5 (default 2); writes never retried | No |
| `GITHUB_TOKEN_EXPIRY_MARGIN_SECONDS` | Refresh cached token this many seconds before expiry, 0–600 (default 120) | No |
| `GITHUB_MAX_REPOSITORY_PAGES` | Repository-discovery pagination bound, 1–100 (default 20) | No |

Validation: the backend refuses to boot with the placeholder `SECRET_KEY` in production (`backend/app/config.py`).

**These guards only run when `ENVIRONMENT=production`.** `.env.example` ships
`ENVIRONMENT=development` and `SECRET_KEY=REPLACE_WITH_GENERATED_SECRET_KEY`, and
`docker/docker-compose.prod.yml` does not set `ENVIRONMENT` itself — it inherits whatever
`.env.production` contains. Copying `.env.example` without editing `ENVIRONMENT` therefore
produces a production deployment in which the placeholder-secret and HTTPS-origin checks
are silently skipped. Set `ENVIRONMENT=production` explicitly and verify the backend
refuses to boot before substituting a real `SECRET_KEY`.

## 3. Secret management guidance
- Generate `SECRET_KEY` with a CSPRNG (`openssl rand -hex 32`).
- Store production values in a secrets manager, not in files on disk or in CI variables printed to logs.
- Rotate `SECRET_KEY` and DB passwords on a schedule and after any suspected compromise.
- The application database role must not own the schema or have superuser rights; use the migrator role only for migrations.
- Grant append-only permissions to the app role for audit tables (`tool_call_events`, `security_events`, `policy_versions`).

## 4. PostgreSQL setup
- Provision a database and two roles: `agentshield` (runtime, DML only) and `agentshield_migrator` (DDL).
- Run `docker/postgres/init.sql` or equivalent to create roles and grants.
- Do not expose PostgreSQL to the internet. Bind only to the internal network or `127.0.0.1`.

## 5. Database migration procedure
1. Take a full backup (see §7).
2. Review the migration plan: `uv run alembic current` and `uv run alembic history`.
3. Test migrations on a disposable copy of production first (`docker/docker-compose.test.yml`).
4. Apply with the migrator role:
   `DATABASE_URL_SYNC=... uv run alembic upgrade head`
5. Verify: `alembic current` matches the expected head; run smoke query against `agents`, `tools`, `policy_versions`, `security_events`.
6. If a migration fails, stop, restore from backup, and do not continue.

Never run destructive migrations without an explicit review and a verified backup.

## 6. Health and readiness checks
- `/health` — process up (no auth).
- `/health/ready` — database and Redis reachable (no auth).
- `/gateway/v1/health` — gateway up (no auth).
- Compose healthchecks in `docker/docker-compose.prod.yml` use these.

## 7. Backup and recovery
- Logical dump: `pg_dump -Fc -f agentshield_$(Get-Date -Format yyyyMMddHHmm).dump agentshield`
- Filesystem snapshot of the Postgres data volume before any migration.
- Recovery: drop and recreate the database, restore with `pg_restore`, restart services, verify `/health/ready`.
- Retention: 30 daily, 12 monthly, store off-host encrypted.

## 8. Deployment steps (manual, stop-before-destructive)
1. Provision host, install Docker, create internal network.
2. Copy `.env.example` to `.env.production` and set all values.
3. Build images:
   `docker compose -f docker/docker-compose.prod.yml build`
4. Start DB and Redis, verify healthchecks.
5. Run migrations with migrator role (see §5).
6. Create the first admin: `uv run python scripts/create_admin.py <email>` (interactive password).
7. Start backend and frontend.
8. Verify `/health`, `/health/ready`, `/gateway/v1/health`, frontend login, and a gateway tool-call with a test agent.
9. Point the TLS reverse proxy at the frontend.
10. Do not open PostgreSQL/Redis ports to the internet.

## 9. Rollback
- Keep the previous image tag available (`agentshield-backend:<tag>`, `agentshield-frontend:<tag>`).
- If the new version fails healthchecks, redeploy the previous tag:
  `docker compose -f docker/docker-compose.prod.yml up -d backend frontend`
- If a migration was applied and is incompatible, restore the pre-migration backup before reverting code.
- Record rollback in the audit log.

## 10. TLS, authentication, access control, rate limiting, network
- TLS must terminate at a reverse proxy or load balancer; the frontend and backend should not be exposed directly without TLS.
- Admin UI uses opaque session tokens in Redis; no JWTs. CSRF tokens are required for mutating admin requests.
- Agent gateway uses `X-Agent-ID` and `X-Agent-API-Key` (hashed at rest, one-time display).
- RBAC permissions are enforced server-side; frontend checks are not security controls.
- Rate limits are enforced server-side on auth and gateway endpoints. The gateway applies three independent 60-second Redis buckets to every call, on both `/gateway/v1/tool-call` and `/gateway/v1/mcp`: per agent (`RATE_LIMIT_GATEWAY_PER_MINUTE`), per resolved caller IP (twice that), and per organization (`RATE_LIMIT_GATEWAY_TENANT_PER_MINUTE`, skipped for org-less agents). Approval polling shares the same buckets. A Redis outage fails closed with HTTP 503 rather than allowing the call.
- There is no per-user gateway bucket: the gateway authenticates agents, not human users.
- Concurrent tool executions are capped **before the adapter runs**. `GATEWAY_MAX_CONCURRENT_EXECUTIONS_PER_AGENT` (default 5) and `GATEWAY_MAX_CONCURRENT_EXECUTIONS_PER_TENANT` (default 20) are enforced atomically in Redis on both `/gateway/v1/tool-call` and `/gateway/v1/mcp`, inside the single central execution path. A call that cannot acquire a slot is rejected with HTTP 429 (`CONCURRENCY_LIMIT_EXCEEDED`); a Redis outage fails closed with HTTP 503 (`GATEWAY_DEPENDENCY_UNAVAILABLE`). Slots carry a TTL and are released on success, adapter failure, timeout, and cancellation, so they cannot leak or permanently occupy capacity. `GATEWAY_EXECUTION_TIMEOUT_SECONDS` still bounds each individual call.
- Network: only the TLS endpoint is public; database and Redis are on an internal network.

## 11. Client IP resolution and trusted proxy configuration

IP-based ABAC conditions, per-IP gateway rate limits, and the `caller_ip` audit field
all depend on one function: `backend/app/core/client_ip.py::client_ip`. Its behaviour
is deliberately conservative, and **the deployment must be configured to match it**.

### Current default (safe, no forwarding trust)

`TRUSTED_PROXIES` defaults to an empty list. With that default:

- every `X-Forwarded-For` header is ignored, no matter who sent it;
- the resolved address is always the TCP socket peer;
- `Forwarded` is never parsed at all.

Both shipped uvicorn invocations run **without** `--proxy-headers`
(`docker/docker-compose.yml:65`, `backend/Dockerfile:33`), so uvicorn does not rewrite
`scope["client"]` either. Application-level and ASGI-level trust therefore agree:
nothing is trusted. This is the correct configuration when the backend is reached
directly, or when the real client address is not needed.

**Consequence behind a proxy:** with the default configuration and a reverse proxy in
front, every request appears to come from the proxy's address. Per-IP rate limits then
bucket all clients together and IP-scoped ABAC conditions match the proxy, not the
user. If you need real client addresses, you must configure trust explicitly.

### Enabling forwarding trust (only if you terminate at a known proxy)

1. Set `TRUSTED_PROXIES` to the **exact address or CIDR of each proxy that terminates
   client connections**, as a JSON list. Examples:
   `TRUSTED_PROXIES=["10.0.1.10"]` or `TRUSTED_PROXIES=["10.0.1.0/24"]`.
   Do not guess these values — read them from your actual load balancer / ingress
   configuration. No address is preconfigured in this repository.
2. Ensure that proxy **overwrites** (not appends to) `X-Forwarded-For` on ingress, so a
   client cannot pre-seed the chain.
3. Ensure no untrusted host can reach the backend while presenting a source address
   inside a trusted range. Bind the backend to the internal network only.
4. Leave uvicorn's `--proxy-headers` **disabled**. Trust is decided in one place
   (`client_ip`); enabling `--proxy-headers` with a different `--forwarded-allow-ips`
   value would create a second, contradictory trust decision.

Validation is enforced at startup (`backend/app/config.py::trusted_proxies_are_explicit`):
wildcards (`*`, `all`, `any`) and any `/0` network are rejected, and every entry must
parse as an IP address or CIDR. There is no "trust everyone" option.

### Chain handling

When the peer is trusted, entries are read right-to-left and the first entry that is
**not** itself a trusted proxy is returned. Repeated `X-Forwarded-For` headers are
concatenated per RFC 9110. Resolution falls back to the socket peer when the chain is
empty, longer than 20 entries, over 2048 characters, or contains a malformed entry —
a broken chain of custody is never guessed past. The result is always a normalized
IPv4/IPv6 address or `None`, never a raw header fragment.

The MCP bridge forwards `X-Forwarded-For` **and** the original socket peer unchanged,
so it cannot upgrade an untrusted header into a trusted identity.

## 12. Monitoring and alerting recommendations
- Export Compose/container health to a monitoring system (Prometheus + Alertmanager, or cloud equivalent).
- Alert on:
  - `/health/ready` failing for > 2 minutes
  - High 5xx rate on backend/frontend
  - Repeated `GATEWAY_AUTH_FAILED` or `AGENT_SUSPENDED` events
  - Approval queue growing without review
  - Disk usage on the Postgres volume > 80%
- Structured JSON logs (structlog) are emitted; ship them to a log aggregator.
- Audit export (`/api/v1/audit-log/export`) should be scheduled to an external write-once store.

## 13. Manual steps remaining (this deployment is not performed automatically)
- Generate and store production secrets.
- Provision managed or self-hosted PostgreSQL 16 and Redis 7.
- Create DNS record and TLS certificate.
- Copy and fill `.env.production`.
- Back up existing data (if any) before first production migration.
- Run migration in a maintenance window.
- Create initial admin user interactively.
- Configure reverse proxy and TLS.
- Decide and configure `TRUSTED_PROXIES` explicitly if real client IPs are required (see §11); otherwise leave it empty and accept proxy-address bucketing.
- Verify all health endpoints and a gateway tool-call path.
- Schedule audit export to external tamper-evident storage.
- Re-run the dependency audit on the deployed digest (`docs/dependency-vulnerabilities.md`).
- Perform formal security review before exposing to untrusted networks.

## 14. Account, session, and audit hardening (pre-STEP 5)

These controls are implemented and covered by the backend test suite. They are
active by default; the listed environment variables tune them. None requires an
external email/SMS provider.

### Multi-factor authentication (TOTP)
- RFC 6238 TOTP (SHA-1, 6 digits, 30s step, ±1 window). Endpoints under `/api/v1/auth/mfa`:
  `enroll` (provision secret + `otpauth://` URI for a QR code), `enable` (confirm a live
  code, issue one-time recovery codes), `verify` (complete sign-in), `disable`,
  `recovery-codes` (regenerate), `status`.
- The TOTP secret is stored on the user row and **never logged**. Recovery codes are
  generated with a CSPRNG, stored **argon2-hashed only**, shown once, and consumed
  one-time. Audit events record counts/method, never secret or code values.
- Replay protection: the last accepted TOTP counter (`mfa_last_timestep`) is persisted;
  a code at or before that counter is rejected. Verification is rate-limited per account
  (`MFA_VERIFY_RATE_LIMIT_PER_MINUTE`). After password success, an MFA-enabled account
  receives a short-lived pending session (`MFA_PENDING_TTL_SECONDS`) that can only reach
  the verify endpoint and still enforces expiry, revocation, and the absolute lifetime.
- **Manual step:** none to operate; users enroll via the dashboard/authenticator app.

### Account lockout
- Per-account failed-login counter in Redis (`authfail:{user_id}`), atomic `INCR`, TTL set
  on the first failure (`ACCOUNT_LOCKOUT_SECONDS`). At `ACCOUNT_LOCKOUT_MAX_FAILURES` the
  account is temporarily locked and a HIGH `AUTH_ACCOUNT_LOCKED` event is recorded. The
  counter is cleared on successful login. Lockout is always time-bounded — never permanent.
- Runs alongside the per-IP login bucket (`RATE_LIMIT_LOGIN_PER_MINUTE`). Responses do not
  reveal whether an account exists. A Redis outage fails closed (login cannot proceed).

### Session absolute lifetime
- Every session carries `issued_at`; the hard deadline is `issued_at + SESSION_ABSOLUTE_TTL_SECONDS`.
  It is enforced on validation, renewal, refresh, and MFA completion **even while the session
  is continuously active**. Refresh/renewal clamp the new idle expiry to `min(now + idle_ttl,
  absolute_deadline)` and never reset `issued_at`. After the absolute deadline the session is
  rejected and the user must re-authenticate. Startup validation requires the absolute TTL to
  be ≥ both idle TTLs.

### Organization-less administrator ownership
- User administration is tenant-scoped (`backend/app/repositories/users.py::user_scope`).
  An organization member may only administer users in their own organization. An actor
  **without** an organization may manage only itself and the organization-less accounts it
  explicitly created (`users.created_by_id`). Legacy organization-less accounts with no
  recorded creator are reachable only by a platform `super_admin` (fail-closed). This does
  not grant broad super-admin rights and does not weaken tenant isolation.
- **Manual step:** when bootstrapping organization-less admins, record the creating actor so
  ownership is explicit; otherwise treat them as platform-super-admin-managed.

### Audit-chain anchoring
- The internal hash chain (`backend/app/audit/chain.py`) is unchanged. Anchoring adds
  verifiable checkpoints written to a provider (`backend/app/audit/anchoring.py`). The shipped
  `FileAnchorProvider` is **write-once** (`O_EXCL`, fsync, mode 0600) and rejects path traversal.
  `verify` recomputes the chain and detects tamper, backdated insert, deletion/truncation, and
  reorder; provider outages fail closed and are audited (`AUDIT_ANCHOR_*` events).
- CLI: `python anchor_audit.py create|verify|list [--anchor-id ID] [--dir PATH]`.
- **External anchoring is NOT operational until configured.** Set `AUDIT_ANCHOR_DIR` to enable
  the local write-once provider, or implement `AnchorProvider` against an external immutable
  store (e.g. object-lock bucket). Until then, do not claim external anchoring is active.

## 15. GitHub integration (STEP 5)

The GitHub integration is **implemented and covered by mocked automated tests**, but it is
**not operational until a real GitHub App is created and its secrets are supplied**. No real
GitHub credentials are shipped or invented. See `docs/github-integration.md` for the full
architecture, tool catalog, risk tiers, and security model.

### Planes (no second agent execution path)
- **Management plane** — authenticated admin (`integrations:manage` RBAC + CSRF): connect/attach,
  discover/sync repositories, suspend/resume/disconnect installations. Uses GitHub App metadata
  endpoints only; it populates the tenant-bound repository allowlist. It never executes an agent tool.
- **Execution plane** — agents call the 28 `github.*` tools **only** through the central gateway
  (`/gateway/v1/tool-call` and `/gateway/v1/mcp`). `execute_tool` has exactly one call site
  (`backend/app/gateway/router.py`); the GitHub adapter is reachable only through it. DENY performs
  no API call; PENDING_APPROVAL performs none before approval; ALLOW performs exactly one.
- **Webhook plane** — public `/webhooks/github`, trusted only via constant-time HMAC-SHA256. It
  reconciles installation/repository state and **never** authorizes or executes an agent operation.

### Manual setup required (external, not a code gap)
1. Create a GitHub App (organization or personal). Record the **App ID** and **slug**.
2. Generate and download an **RSA private key** (PEM). Set `GITHUB_APP_PRIVATE_KEY` (escape
   newlines as `\n` for single-line env storage). Store it in a secrets manager — never commit it.
3. Grant **least-privilege** repository permissions (see `docs/github-integration.md`): read-only
   for metadata/contents/branches/commits/PRs/issues; write only for the specific mutations you
   intend to allow (issues, PRs, contents). Do **not** grant administration or organization-wide
   write unless required. Subscribe to webhook events: `installation`, `installation_repositories`,
   `repository` (and `ping`).
4. Set a strong **webhook secret** (≥16 chars) on the App and in `GITHUB_WEBHOOK_SECRET`.
5. Set the App **callback/setup URL** to `GITHUB_CALLBACK_URL`
   (`https://<api-host>/api/v1/github/installations/callback`) and the **webhook URL** to
   `https://<api-host>/webhooks/github`. Both must be HTTPS and publicly reachable by GitHub.
6. Optionally set `GITHUB_TOKEN_ENCRYPTION_KEY` (a Fernet key); otherwise one is HKDF-derived from
   `SECRET_KEY`. Rotating `SECRET_KEY` invalidates derived-key caches (tokens are simply re-minted).
7. Apply migration `0007_github_integration` with the migrator role in a maintenance window after a
   verified backup (additive tables; reversible downgrade). **Do not run it against production
   without a backup and review.**
8. As an admin, seed the catalog (`POST /api/v1/github/catalog`) to register the 28 tools and the
   default tier policies (LOW→ALLOW, MEDIUM/HIGH→PENDING_APPROVAL), then connect an installation.
9. Tune tiers/approval through the **existing policy architecture** — nothing is hardwired.

### Production guards
When `ENVIRONMENT=production` and GitHub is enabled (`GITHUB_APP_ID` + `GITHUB_APP_PRIVATE_KEY` set),
startup validation requires `GITHUB_API_BASE_URL` to be HTTPS, the private key to be PEM-encoded, and
`GITHUB_WEBHOOK_SECRET` (if set) to be ≥16 chars (`backend/app/config.py`).

### Credential security
- The App private key lives only in config/env; it is **never** written to the database, API
  responses, logs, or audit records.
- Installation access tokens are minted on demand (RS256 App JWT → GitHub token endpoint), short-lived
  (~1h), and cached **encrypted** (Fernet) in Redis with an expiry safety margin. A cache dump yields
  no usable token; a decryption failure or Redis outage simply forces a fresh mint (never fail-open).
- Tokens are purged from the cache on installation suspend/revoke/delete and on webhook
  suspend/deleted events.

### Verification status
All GitHub tests use a **mocked** GitHub client (`backend/tests/github_mock.py`) — no network and no
real credentials are required. Real end-to-end GitHub API integration has **not** been verified and
must be smoke-tested manually after the App is configured (connect → discover → an ALLOW read → a
MEDIUM/HIGH write through the approval queue).
