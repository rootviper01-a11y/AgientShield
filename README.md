# AgentShield

AgentShield is an early-stage platform for controlling AI agent tool access. The repository includes a Next.js security operations console, FastAPI session/authentication services, PostgreSQL records and migrations, and local development setup. The runtime tool-call enforcement gateway and MCP JSON-RPC boundary are implemented.

## Existing project documentation

- [Architecture and roadmap](docs/architecture.md)
- [Development guide](docs/development.md)
- [Frontend operations console](docs/frontend-console.md)
- [Agent Registry](docs/agent-registry.md)

## Prerequisites on Windows

Open PowerShell as your normal user and install the required tools:

```powershell
winget install --id Python.Python.3.12 --exact
winget install --id OpenJS.NodeJS.LTS --exact
winget install --id Docker.DockerDesktop --exact
npm install --global pnpm@9.15.5
powershell -ExecutionPolicy Bypass -Command "irm https://astral.sh/uv/install.ps1 | iex"
```

Restart PowerShell after installation. Start Docker Desktop and wait until its engine is running. Then open PowerShell in the directory containing this README.

## Development setup

Create a local environment file and generate a signing key. The generated value is written only to the ignored `.env` file:

```powershell
Copy-Item .env.example .env
$secret = node -e "process.stdout.write(require('node:crypto').randomBytes(32).toString('hex'))"
$contents = (Get-Content .env -Raw).Replace('REPLACE_WITH_GENERATED_SECRET_KEY', $secret)
[System.IO.File]::WriteAllText((Join-Path $PWD '.env'), $contents, [System.Text.UTF8Encoding]::new($false))
Remove-Variable secret, contents
```

Start PostgreSQL and Redis, install the backend dependencies, and apply the initial migration using the dedicated migrator account:

```powershell
docker compose -f docker/docker-compose.yml up -d db redis
Set-Location backend
uv sync --extra dev
$env:DATABASE_URL_MIGRATOR = 'postgresql://agentshield_migrator:changeme2@localhost:5432/agentshield'
uv run alembic upgrade head
```

Grant the application account data access after the schema exists:

```powershell
$sql = @'
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO agentshield;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO agentshield;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO agentshield;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO agentshield;
REVOKE UPDATE, DELETE ON tool_call_events FROM agentshield;
'@
$sql | docker compose -f ../docker/docker-compose.yml exec -T db psql -U postgres -d agentshield
Remove-Variable sql
```

Start the backend in this PowerShell window:

```powershell
uv run uvicorn app.main:app --reload
```

Open a second PowerShell window in the repository directory to install and start the frontend:

```powershell
Set-Location frontend
pnpm install
pnpm dev
```

The first `pnpm install` creates `pnpm-lock.yaml`; keep that generated lockfile in version control for reproducible dependency installs. Until the lockfile is committed, CI and Docker use the versions allowed by `package.json` and generate a lockfile during installation.

Available local endpoints:

- Frontend: <http://localhost:3000>
- Frontend health: <http://localhost:3000/api/health>
- Backend API: <http://localhost:8000>
- Backend health: <http://localhost:8000/health>
- Development API docs: <http://localhost:8000/docs>

## Tests

Tests use a separate disposable PostgreSQL database and Redis service. Start those services in a third PowerShell window:

```powershell
docker compose -f docker/docker-compose.test.yml up -d
Get-Content .env.test.example | ForEach-Object {
    if ($_ -match '^([^#=]+)=(.*)$') {
        Set-Item -Path "Env:$($matches[1])" -Value $matches[2]
    }
}
Set-Location backend
uv sync --extra dev
uv run alembic upgrade head
uv run pytest tests/unit
uv run pytest tests/security
uv run pytest tests/integration
```

Unit tests do not require the test services. Security/API tests use the isolated test services. Stop them when finished:

```powershell
docker compose -f docker/docker-compose.test.yml down
```

Frontend checks run independently:

```powershell
Set-Location frontend
pnpm install
pnpm format:check
pnpm lint
pnpm type-check
pnpm test
pnpm test:e2e
pnpm build
```

Docker keeps Next.js standalone output enabled. For a local server build on a
host that cannot write the standalone traced dependency tree, set
`$env:NEXT_STANDALONE_OUTPUT = 'false'` before `pnpm build`.

The backend formatting and lint checks are:

```powershell
Set-Location backend
uv run ruff format --check app tests
uv run ruff check app tests
uv run mypy app
```

## Local configuration and secrets

- `.env` is for local development and is ignored by Git.
- `.env.test.example` contains disposable test-only settings; it is safe to commit.
- Never commit real signing keys, database passwords, API keys, or private certificates.
- The credentials in Compose and the example environment files are for local development only. Replace them before using any shared or deployed environment.

## Current scope

The FastAPI backend currently provides Redis-backed user sessions, password change,
permission-gated user and role administration, health/readiness probes,
owner-scoped agent registration and lifecycle operations, and authenticated
operations-console read models for tools, policies, approvals, authorization
events, threat signals, and audit history.
Create the initial administrator after migrations with:

```powershell
Set-Location backend
uv run alembic upgrade head
uv run python ../scripts/create_admin.py admin@example.com
```

The initial administrator password is entered interactively. The console routes
are Overview, Registered agents, Tools, Security policies, Authorization events,
Approval queue, Threat signals, Audit logs, and Settings. The UI reads live API
records and uses explicit empty states instead of fixtures. Agent event and
approval records are scoped to the signed-in user's owned agents. Tools and
policies are read-only until the backend provides authoring and simulation APIs.
The gateway accepts agent tool calls at `POST /gateway/v1/tool-call`; the tested
MCP bridge at `POST /gateway/v1/mcp` translates `tools/call` into the same
enforcement path. Requests authenticate with `X-Agent-ID` and
`X-Agent-API-Key`, are evaluated deny-by-default against an immutable policy
revision, and execute only through a server-side adapter registered in
`app/gateway/execution.py`. Denied and approval-pending calls never execute,
and an agent cannot supply its own identity, decision, or approval result.
Only the built-in `echo` adapter and a test-only in-process recording adapter
exist; the gateway never evaluates shell commands, URLs, or arbitrary code.

The MCP bridge is the only MCP integration path implemented and tested. Other
MCP clients, transports, and external agent frameworks are not claimed to be
protected until a concrete integration path exists and is covered by tests.
MFA, SSO and password recovery also remain incomplete.

Production authentication settings and operational requirements are documented
in [docs/authentication.md](docs/authentication.md).


## Audit log immutability

Application-level immutability is enforced by append-only database triggers (	ool_call_events_append_only, security_events_append_only, policy_versions_append_only) that reject UPDATE/DELETE through the public API and ORM. This is not the same as independently protected tamper-evident storage: a database administrator or anyone with direct DDL/DML access to PostgreSQL can still alter or drop rows and triggers. True tamper-evidence requires an external, append-only store (for example, a write-once log, object storage with retention locks, or a Merkle-chained export) that is not writable by the application database role. The CSV/JSON export (/api/v1/audit-log/export) is the supported hand-off point for such storage.
