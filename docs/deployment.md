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

Validation: the backend refuses to boot with the placeholder `SECRET_KEY` in production (`backend/app/config.py`).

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
- Rate limits are enforced server-side on auth and gateway endpoints.
- Network: only the TLS endpoint is public; database and Redis are on an internal network.

## 11. Monitoring and alerting recommendations
- Export Compose/container health to a monitoring system (Prometheus + Alertmanager, or cloud equivalent).
- Alert on:
  - `/health/ready` failing for > 2 minutes
  - High 5xx rate on backend/frontend
  - Repeated `GATEWAY_AUTH_FAILED` or `AGENT_SUSPENDED` events
  - Approval queue growing without review
  - Disk usage on the Postgres volume > 80%
- Structured JSON logs (structlog) are emitted; ship them to a log aggregator.
- Audit export (`/api/v1/audit-log/export`) should be scheduled to an external write-once store.

## 12. Manual steps remaining (this deployment is not performed automatically)
- Generate and store production secrets.
- Provision managed or self-hosted PostgreSQL 16 and Redis 7.
- Create DNS record and TLS certificate.
- Copy and fill `.env.production`.
- Back up existing data (if any) before first production migration.
- Run migration in a maintenance window.
- Create initial admin user interactively.
- Configure reverse proxy and TLS.
- Verify all health endpoints and a gateway tool-call path.
- Schedule audit export to external tamper-evident storage.
- Re-run the dependency audit on the deployed digest (`docs/dependency-vulnerabilities.md`).
- Perform formal security review before exposing to untrusted networks.
