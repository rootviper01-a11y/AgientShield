# AgentShield — Development Guide

## Quick Start

### Prerequisites

| Tool | Version | Install |
|------|---------|---------|
| Python | 3.12+ | [python.org](https://python.org) |
| Node.js | 20 LTS | [nodejs.org](https://nodejs.org) |
| Docker Desktop | 4.x+ | [docker.com](https://docker.com) |
| `uv` | latest | `pip install uv` |
| `pnpm` | 9.x | `npm install -g pnpm` |

### First-time Setup

```bash
# 1. Clone and enter the repo
git clone <repo-url> agentshield
cd agentshield

# 2. Generate a real secret key
python -c "import secrets; print(secrets.token_hex(32))"

# 3. Set up environment
cp .env.example .env
# Edit .env and paste the generated key as SECRET_KEY

# 4. Run the setup script (starts Docker, migrates DB, installs deps)
bash scripts/setup-dev.sh

# 5. Create the first admin user
cd backend
python scripts/create_admin.py

# 6. Start development servers
# Terminal 1 — Backend
cd backend && uvicorn app.main:app --reload

# Terminal 2 — Frontend
cd frontend && pnpm dev
```

### URLs

| Service | URL |
|---------|-----|
| Frontend dashboard | http://localhost:3000 |
| Backend API | http://localhost:8000 |
| API docs (dev only) | http://localhost:8000/docs |
| Health check | http://localhost:8000/health |

---

## Running Tests

```bash
# All tests with coverage
bash scripts/run-tests.sh all

# Unit tests only (no DB required)
bash scripts/run-tests.sh unit

# Integration + security tests (requires running DB)
bash scripts/run-tests.sh integration
bash scripts/run-tests.sh security
```

---

## Database Migrations

```bash
cd backend

# Create a new migration (after changing ORM models)
alembic revision --autogenerate -m "describe your change"

# Apply all pending migrations
alembic upgrade head

# Roll back one migration
alembic downgrade -1

# View migration history
alembic history --verbose
```

> **Important:** Never modify existing migration files. Always create a new migration for schema changes.

---

## Environment Variables

See [`.env.example`](../.env.example) for the full list with documentation.

Critical variables that MUST be set before running:

| Variable | Description |
|----------|-------------|
| `SECRET_KEY` | 32+ byte random hex string — generate with `secrets.token_hex(32)` |
| `DATABASE_URL` | PostgreSQL async connection string |
| `REDIS_URL` | Redis connection string |

---

## Project Structure

```
agentshield/
├── backend/          ← FastAPI backend
│   ├── app/
│   │   ├── main.py   ← App factory
│   │   ├── config.py ← Settings
│   │   ├── auth/     ← /auth/* endpoints
│   │   ├── gateway/  ← /gateway/v1/* endpoints (security enforcement)
│   │   ├── api/      ← /api/v1/* admin endpoints
│   │   ├── policies/ ← Pure policy engine (no I/O)
│   │   ├── models/   ← SQLAlchemy ORM models
│   │   ├── db/       ← Session + base
│   │   └── core/     ← Security, audit, rate-limit utilities
│   ├── migrations/   ← Alembic migration files
│   └── tests/
│       ├── unit/         ← Pure function tests (no DB)
│       ├── integration/  ← API tests with real DB
│       └── security/     ← Auth bypass + invariant tests
├── frontend/         ← Next.js 15 dashboard
│   ├── app/          ← App Router pages
│   ├── components/   ← React components
│   └── lib/          ← API client + utilities
├── docker/           ← Docker Compose + DB init
├── scripts/          ← Dev tooling
└── docs/             ← Documentation
```

---

## Security Guidelines for Contributors

1. **Never store plaintext passwords or API keys.** Use `hash_password()` and `generate_api_key()` from `app/core/security.py`.
2. **Never log request bodies or argument values.** Log only hashed fingerprints.
3. **Every new admin endpoint needs a `require_permission()` dependency.** No exceptions.
4. **Every gateway change must maintain the 9-step execution order** (see architecture doc).
5. **The `tool_call_events` table is append-only.** Never add UPDATE/DELETE for it.
6. **All policy logic goes in `app/policies/engine.py`.** Keep it pure — no I/O allowed.
7. **Security tests in `tests/security/` are CI gates.** They must always pass.

