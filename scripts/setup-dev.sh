#!/usr/bin/env bash
# =============================================================
# AgentShield — Development Environment Bootstrap
# Run from the repository root: bash scripts/setup-dev.sh
# =============================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo ""
echo "╔═══════════════════════════════════════╗"
echo "║   AgentShield Development Setup       ║"
echo "╚═══════════════════════════════════════╝"
echo ""

# ---------------------------------------------------------------
# 1. Check prerequisites
# ---------------------------------------------------------------
check_cmd() {
  if ! command -v "$1" &>/dev/null; then
    echo "❌  '$1' is not installed or not in PATH. Please install it first."
    exit 1
  fi
  echo "✅  $1 found: $(command -v "$1")"
}

echo "─── Checking prerequisites ───"
check_cmd docker
check_cmd python3
check_cmd pnpm

echo ""

# ---------------------------------------------------------------
# 2. Copy .env if it doesn't exist
# ---------------------------------------------------------------
echo "─── Environment file ───"
if [ ! -f ".env" ]; then
  cp .env.example .env
  echo "✅  Created .env from .env.example"
  echo "⚠️   IMPORTANT: Edit .env and set a real SECRET_KEY before starting the backend."
  echo "     Generate one with: python3 -c \"import secrets; print(secrets.token_hex(32))\""
else
  echo "✅  .env already exists (skipping)"
fi

echo ""

# ---------------------------------------------------------------
# 3. Start infrastructure (PostgreSQL + Redis)
# ---------------------------------------------------------------
echo "─── Starting Docker services ───"
docker compose -f docker/docker-compose.yml up -d db redis
echo "⏳  Waiting for PostgreSQL to be ready..."
until docker compose -f docker/docker-compose.yml exec db pg_isready -U postgres -d agentshield &>/dev/null; do
  sleep 1
done
echo "✅  PostgreSQL ready"
echo "✅  Redis ready"

echo ""

# ---------------------------------------------------------------
# 4. Install Python backend dependencies
# ---------------------------------------------------------------
echo "─── Backend: installing Python dependencies ───"
cd backend
if command -v uv &>/dev/null; then
  uv sync --extra dev
else
  python3 -m pip install -e ".[dev]"
fi
echo "✅  Backend dependencies installed"

echo ""

# ---------------------------------------------------------------
# 5. Run Alembic migrations
# ---------------------------------------------------------------
echo "─── Backend: running database migrations ───"
export DATABASE_URL_MIGRATOR="$(grep '^DATABASE_URL_MIGRATOR=' "$ROOT/.env" | cut -d= -f2-)"
alembic upgrade head
echo "✅  Database schema up to date"

echo ""

# ---------------------------------------------------------------
# 6. Apply DML-only grants to app user (after tables exist)
# ---------------------------------------------------------------
echo "─── Database: applying least-privilege grants ───"
docker compose -f "$ROOT/docker/docker-compose.yml" exec -T db psql -U postgres -d agentshield <<'SQL'
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO agentshield;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO agentshield;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO agentshield;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO agentshield;
-- Audit table: revoke UPDATE and DELETE from app user
REVOKE UPDATE, DELETE ON tool_call_events, security_events, policy_versions FROM agentshield;
ALTER DEFAULT PRIVILEGES FOR ROLE agentshield_migrator IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO agentshield;
ALTER DEFAULT PRIVILEGES FOR ROLE agentshield_migrator IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO agentshield;
SQL
echo "✅  Database grants applied (tool_call_events is append-only for app user)"

echo ""
cd "$ROOT"

# ---------------------------------------------------------------
# 7. Install frontend dependencies
# ---------------------------------------------------------------
echo "─── Frontend: installing Node dependencies ───"
cd frontend
pnpm install
cd "$ROOT"
echo "✅  Frontend dependencies installed"

echo ""
echo "╔═══════════════════════════════════════════════════════════╗"
echo "║   Setup complete! Start the development servers:         ║"
echo "║                                                           ║"
echo "║   Backend:   cd backend && uvicorn app.main:app --reload  ║"
echo "║   Frontend:  cd frontend && pnpm dev                     ║"
echo "║   Docs:      http://localhost:8000/docs                   ║"
echo "╚═══════════════════════════════════════════════════════════╝"

