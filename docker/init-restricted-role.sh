#!/bin/sh
# =============================================================================
# AgentFence — Least-Privilege PostgreSQL Runtime Role Initializer
# =============================================================================
# Mounted into /docker-entrypoint-initdb.d/0001_init_restricted_role.sh:ro in
# the `local-db` Docker Compose profile so it executes immediately after
# 0000_init_agentfence.sql.
#
# Wrapped in a subshell so it works identically whether executed directly (+x)
# or sourced by postgres's docker-entrypoint.sh (e.g., after Windows ZIP extract).
# =============================================================================

(
  set -eu

  APP_USER="${POSTGRES_APP_USER:-agentfence_app}"
  APP_PASSWORD="${POSTGRES_APP_PASSWORD:-}"
  OWNER_USER="${POSTGRES_USER:-agentfence_owner}"
  TARGET_DB="${POSTGRES_DB:-agentfence}"

  if [ -z "$APP_PASSWORD" ]; then
    echo "[AgentFence PG Init] ERROR: POSTGRES_APP_PASSWORD must be set." >&2
    exit 1
  fi

  case "$APP_USER" in
    *[!a-z0-9_]*|[0-9]*|"")
      echo "[AgentFence PG Init] ERROR: POSTGRES_APP_USER must be a valid lowercase SQL identifier." >&2
      exit 1
      ;;
  esac

  if [ "$APP_USER" = "$OWNER_USER" ] || [ "$APP_USER" = "postgres" ]; then
    echo "[AgentFence PG Init] ERROR: POSTGRES_APP_USER ('$APP_USER') must be distinct from the migration/superuser account ('$OWNER_USER')." >&2
    exit 1
  fi

  psql -v ON_ERROR_STOP=1 \
    --username "$OWNER_USER" \
    --dbname "$TARGET_DB" \
    -v app_user="$APP_USER" \
    -v app_password="$APP_PASSWORD" \
    -v target_db="$TARGET_DB" <<'EOSQL'
BEGIN;

-- 1. Create or harden the restricted runtime role (strictly non-superuser, NOBYPASSRLS)
SELECT format(
  'CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS',
  :'app_user',
  :'app_password'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'app_user') \gexec

ALTER ROLE :"app_user" WITH
  LOGIN
  NOSUPERUSER
  NOCREATEDB
  NOCREATEROLE
  NOINHERIT
  NOREPLICATION
  NOBYPASSRLS;

-- 2. Lock down PUBLIC DDL privileges on database and schema
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON DATABASE :"target_db" FROM PUBLIC;

-- 3. Grant minimum database and schema access to runtime role
GRANT CONNECT ON DATABASE :"target_db" TO :"app_user";
GRANT USAGE ON SCHEMA public TO :"app_user";

-- 4. Start from zero table privileges for the runtime role
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM :"app_user";
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM :"app_user";

-- 5. Operational tenant tables (subject to FORCE ROW LEVEL SECURITY)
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
TO :"app_user";

-- 6. Organizations table (tenant can read/create/update own org record; no DELETE)
GRANT SELECT, INSERT, UPDATE ON TABLE organizations TO :"app_user";

-- 7. Shared catalog tables (read + idempotent insert only)
GRANT SELECT, INSERT ON TABLE tools, attack_scenarios TO :"app_user";

-- 8. Strictly append-only audit ledger & checkpoints (NO UPDATE, NO DELETE, NO TRUNCATE)
GRANT SELECT, INSERT ON TABLE audit_logs, audit_checkpoints TO :"app_user";
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs, audit_checkpoints FROM :"app_user";

-- 9. Sequence read/usage only
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO :"app_user";

COMMIT;
EOSQL

  # Verify role attributes explicitly via pg_roles
  BAD_FLAGS=$(psql -v ON_ERROR_STOP=1 --username "$OWNER_USER" --dbname "$TARGET_DB" -tAc \
    "SELECT count(*) FROM pg_roles WHERE rolname = '${APP_USER}' AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolbypassrls)")
  if [ "$BAD_FLAGS" != "0" ]; then
    echo "[AgentFence PG Init] ERROR: Restricted role '${APP_USER}' failed privilege verification." >&2
    exit 1
  fi

  echo "[AgentFence PG Init] Provisioned restricted runtime role '${APP_USER}' (NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS, append-only audit_logs)."
)
