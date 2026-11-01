-- =============================================================
-- AgentShield PostgreSQL Initialisation
-- Runs once when the Docker container is first created.
-- =============================================================

-- ---------------------------------------------------------------
-- Application user (least-privilege — NO DDL rights)
-- ---------------------------------------------------------------
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'agentshield') THEN
    CREATE USER agentshield WITH PASSWORD 'changeme';
  END IF;
END
$$;

-- ---------------------------------------------------------------
-- Migration user (DDL rights — used only by Alembic, not the app)
-- ---------------------------------------------------------------
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'agentshield_migrator') THEN
    CREATE USER agentshield_migrator WITH PASSWORD 'changeme2';
  END IF;
END
$$;

-- ---------------------------------------------------------------
-- Database
-- ---------------------------------------------------------------
-- Note: The database is created via POSTGRES_DB env var in docker-compose.
-- We set ownership and revoke default public access here.
REVOKE ALL ON DATABASE agentshield FROM PUBLIC;

GRANT CONNECT ON DATABASE agentshield TO agentshield;
GRANT CONNECT ON DATABASE agentshield TO agentshield_migrator;

-- Migrator can manage the schema
GRANT ALL PRIVILEGES ON DATABASE agentshield TO agentshield_migrator;
GRANT USAGE, CREATE ON SCHEMA public TO agentshield_migrator;
ALTER DEFAULT PRIVILEGES FOR ROLE agentshield_migrator IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO agentshield;
ALTER DEFAULT PRIVILEGES FOR ROLE agentshield_migrator IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO agentshield;

-- ---------------------------------------------------------------
-- After Alembic runs (tables exist), grant app user DML only.
-- These grants are re-applied by setup-dev.sh after the first migration.
-- ---------------------------------------------------------------
-- GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO agentshield;
-- GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO agentshield;
-- ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO agentshield;
-- ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO agentshield;

