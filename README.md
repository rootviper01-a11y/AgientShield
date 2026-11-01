# AgentShield

AgentShield is an early-stage platform for controlling AI agent tool access. This repository contains the existing Next.js and FastAPI scaffolding, PostgreSQL migrations, tests, and local development setup. The full dashboard and security gateway are not implemented yet.

## Existing project documentation

- [Architecture and roadmap](docs/architecture.md)
- [Development guide](docs/development.md)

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

The first `pnpm install` creates `pnpm-lock.yaml`; keep that generated lockfile in version control so CI and Docker builds can use their frozen installs.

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
pnpm build
```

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
permission-gated user and role administration, health/readiness probes, and
owner-scoped agent registration and lifecycle operations.
Create the initial administrator after migrations with:

```powershell
Set-Location backend
uv run alembic upgrade head
uv run python ../scripts/create_admin.py admin@example.com
```

The initial administrator password is entered interactively. Tool and policy
management, audit browsing, approval review, password recovery, MFA, and the
tool-call gateway are still incomplete. No gateway call endpoint is exposed
until it can authenticate agents, evaluate policy, and durably record decisions
as one fail-closed operation.

Production authentication settings and operational requirements are documented
in [docs/authentication.md](docs/authentication.md).
