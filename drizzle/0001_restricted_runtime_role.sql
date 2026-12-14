-- =============================================================================
-- AgentFence — Restricted Runtime PostgreSQL Role Setup (Supabase / Managed PG)
-- =============================================================================
-- Run ONCE as the database owner / migration role (e.g. `postgres`) AFTER
-- applying `drizzle/0000_init_agentfence.sql`.
--
-- Replace `CHANGE_ME_STRONG_RUNTIME_PASSWORD` with a high-entropy password,
-- then configure `SUPABASE_DB_URL` / `DATABASE_URL` to connect as `agentfence_app`.
-- Never use `postgres` or any BYPASSRLS / SUPERUSER role at application runtime.
-- =============================================================================

BEGIN;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agentfence_app') THEN
    CREATE ROLE agentfence_app
      LOGIN
      PASSWORD 'CHANGE_ME_STRONG_RUNTIME_PASSWORD'
      NOSUPERUSER
      NOCREATEDB
      NOCREATEROLE
      NOINHERIT
      NOREPLICATION
      NOBYPASSRLS;
  ELSE
    ALTER ROLE agentfence_app WITH
      LOGIN
      NOSUPERUSER
      NOCREATEDB
      NOCREATEROLE
      NOINHERIT
      NOREPLICATION
      NOBYPASSRLS;
  END IF;
END $$;

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO agentfence_app;

REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM agentfence_app;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM agentfence_app;

-- Mutable tenant-scoped tables (enforced by FORCE ROW LEVEL SECURITY)
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
  users,
  refresh_tokens,
  agents,
  agent_permissions,
  security_policies,
  action_requests,
  approvals,
  attack_runs,
  incidents,
  notifications,
  agent_behavior_metrics,
  security_scores
TO agentfence_app;

-- Organization records (no DELETE)
GRANT SELECT, INSERT, UPDATE ON TABLE organizations TO agentfence_app;

-- Catalog tables (read + idempotent insert only)
GRANT SELECT, INSERT ON TABLE tools, attack_scenarios TO agentfence_app;

-- Append-only audit ledger & signed checkpoints (triple-enforced: grants + RLS + trigger)
GRANT SELECT, INSERT ON TABLE audit_logs, audit_checkpoints TO agentfence_app;
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs, audit_checkpoints FROM agentfence_app;

GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO agentfence_app;

COMMIT;
