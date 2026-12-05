#!/bin/bash
# =============================================================
# AgentShield PostgreSQL Initialisation
# Runs once when the Docker container is first created.
#
# Passwords are supplied through the environment — nothing is hardcoded here.
# Development compose files provide dev-only defaults; the production compose
# file requires AGENTSHIELD_DB_PASSWORD and MIGRATOR_DB_PASSWORD to be set.
# =============================================================
set -euo pipefail

: "${AGENTSHIELD_DB_PASSWORD:?AGENTSHIELD_DB_PASSWORD must be set}"
: "${MIGRATOR_DB_PASSWORD:?MIGRATOR_DB_PASSWORD must be set}"

psql -v ON_ERROR_STOP=1 \
     --username "$POSTGRES_USER" \
     --dbname "$POSTGRES_DB" \
     --set=app_password="$AGENTSHIELD_DB_PASSWORD" \
     --set=migrator_password="$MIGRATOR_DB_PASSWORD" <<'SQL'
-- Application user (least-privilege — NO DDL rights)
CREATE USER agentshield WITH PASSWORD :'app_password';

-- Migration user (DDL rights — used only by Alembic, not the app)
CREATE USER agentshield_migrator WITH PASSWORD :'migrator_password';

-- The database itself is created via POSTGRES_DB in docker-compose.
REVOKE ALL ON DATABASE :"DBNAME" FROM PUBLIC;

GRANT CONNECT ON DATABASE :"DBNAME" TO agentshield;
GRANT CONNECT ON DATABASE :"DBNAME" TO agentshield_migrator;

-- Migrator can manage the schema
GRANT ALL PRIVILEGES ON DATABASE :"DBNAME" TO agentshield_migrator;
GRANT USAGE, CREATE ON SCHEMA public TO agentshield_migrator;
ALTER DEFAULT PRIVILEGES FOR ROLE agentshield_migrator IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO agentshield;
ALTER DEFAULT PRIVILEGES FOR ROLE agentshield_migrator IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO agentshield;

-- After Alembic runs (tables exist), grant app user DML only.
-- These grants are re-applied by setup-dev.sh after the first migration.
-- GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO agentshield;
-- GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO agentshield;
SQL