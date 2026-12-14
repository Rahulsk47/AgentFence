-- AgentFence AI Security Gateway — Initial PostgreSQL / Supabase Migration
-- Creates all 17 relational tables, constraints, indexes, audit immutability trigger,
-- and Row Level Security (RLS) policies for organization-level tenant isolation.

BEGIN;

-- 1. organizations
CREATE TABLE IF NOT EXISTS organizations (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  auto_quarantine_threshold INTEGER NOT NULL DEFAULT 4,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. users
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  email TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'VIEWER' CHECK (role IN ('SUPER_ADMIN', 'SECURITY_ADMIN', 'SECURITY_ANALYST', 'VIEWER')),
  password_hash TEXT NOT NULL,
  last_login_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS users_org_idx ON users(organization_id);

-- 3. refresh_tokens
CREATE TABLE IF NOT EXISTS refresh_tokens (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  family_id TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  replaced_by_hash TEXT,
  revoked_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS refresh_tokens_user_idx ON refresh_tokens(user_id);
CREATE INDEX IF NOT EXISTS refresh_tokens_family_idx ON refresh_tokens(family_id);

-- 4. agents
CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  agent_type TEXT NOT NULL,
  role TEXT NOT NULL,
  api_key_hash TEXT NOT NULL,
  api_key_prefix TEXT NOT NULL,
  assigned_tools JSONB NOT NULL DEFAULT '[]'::jsonb,
  allowed_resources JSONB NOT NULL DEFAULT '[]'::jsonb,
  denied_resources JSONB NOT NULL DEFAULT '[]'::jsonb,
  risk_tolerance INTEGER NOT NULL DEFAULT 45,
  rate_limit_per_minute INTEGER NOT NULL DEFAULT 20,
  status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'PAUSED', 'QUARANTINED', 'REVOKED')),
  quarantine_reason TEXT,
  quarantined_at TIMESTAMPTZ,
  violation_count INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS agents_org_status_idx ON agents(organization_id, status);
CREATE INDEX IF NOT EXISTS agents_apikey_hash_idx ON agents(api_key_hash);

-- 5. tools
CREATE TABLE IF NOT EXISTS tools (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  category TEXT NOT NULL,
  description TEXT NOT NULL,
  default_severity INTEGER NOT NULL DEFAULT 25,
  destructive BOOLEAN NOT NULL DEFAULT FALSE,
  external_destination BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 6. agent_permissions
CREATE TABLE IF NOT EXISTS agent_permissions (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  tool_name TEXT NOT NULL,
  resource_pattern TEXT NOT NULL,
  classification TEXT NOT NULL,
  effect TEXT NOT NULL CHECK (effect IN ('ALLOW', 'BLOCK', 'REQUIRE_APPROVAL')),
  expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS agent_perms_org_agent_idx ON agent_permissions(organization_id, agent_id);

-- 7. security_policies
CREATE TABLE IF NOT EXISTS security_policies (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  agent_role TEXT,
  tool_name TEXT NOT NULL,
  resource_pattern TEXT NOT NULL,
  classifications JSONB NOT NULL,
  effect TEXT NOT NULL CHECK (effect IN ('ALLOW', 'BLOCK', 'REQUIRE_APPROVAL')),
  priority INTEGER NOT NULL DEFAULT 50,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  time_window_start_hour INTEGER,
  time_window_end_hour INTEGER,
  require_internal_destination BOOLEAN NOT NULL DEFAULT FALSE,
  max_risk_score_allowed INTEGER,
  expires_at TIMESTAMPTZ,
  created_by TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS policies_org_priority_idx ON security_policies(organization_id, priority DESC);
CREATE INDEX IF NOT EXISTS policies_agent_tool_idx ON security_policies(agent_id, tool_name);

-- 8. action_requests
CREATE TABLE IF NOT EXISTS action_requests (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  agent_id TEXT NOT NULL,
  agent_name TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  resource_classification TEXT NOT NULL,
  arguments JSONB NOT NULL DEFAULT '{}'::jsonb,
  payload_hash TEXT NOT NULL,
  source_trust TEXT NOT NULL,
  prompt_context TEXT,
  decision TEXT NOT NULL CHECK (decision IN ('ALLOW', 'BLOCK', 'REQUIRE_APPROVAL')),
  decision_reason TEXT NOT NULL,
  matched_policy_id TEXT,
  matched_policy_name TEXT,
  risk JSONB NOT NULL,
  prompt_injection JSONB NOT NULL,
  dlp JSONB NOT NULL,
  executed BOOLEAN NOT NULL DEFAULT FALSE,
  execution_result JSONB,
  approval_id TEXT,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  is_seeded BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS actions_org_created_idx ON action_requests(organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS actions_agent_decision_idx ON action_requests(agent_id, decision);

-- 9. approvals
CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  action_request_id TEXT NOT NULL REFERENCES action_requests(id) ON DELETE CASCADE,
  agent_id TEXT NOT NULL,
  agent_name TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  resource_classification TEXT NOT NULL,
  redacted_arguments JSONB NOT NULL DEFAULT '{}'::jsonb,
  payload_hash TEXT NOT NULL,
  risk JSONB NOT NULL,
  findings_summary JSONB NOT NULL DEFAULT '[]'::jsonb,
  approval_reason TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXPIRED', 'EXECUTED', 'CANCELLED')),
  one_time_token_hash TEXT,
  one_time_token TEXT,
  token_used BOOLEAN NOT NULL DEFAULT FALSE,
  decided_by TEXT,
  decided_by_name TEXT,
  decision_note TEXT,
  decided_at TIMESTAMPTZ,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS approvals_org_status_idx ON approvals(organization_id, status);
CREATE INDEX IF NOT EXISTS approvals_action_idx ON approvals(action_request_id);

-- 10. audit_logs (append-only SHA-256 hash-chained ledger)
CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  sequence INTEGER NOT NULL UNIQUE,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  timestamp TIMESTAMPTZ NOT NULL,
  agent_id TEXT NOT NULL,
  actor_id TEXT,
  event_type TEXT NOT NULL,
  action_details JSONB NOT NULL,
  decision TEXT NOT NULL,
  previous_hash TEXT NOT NULL,
  current_hash TEXT NOT NULL,
  is_seeded BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS audit_logs_org_seq_idx ON audit_logs(organization_id, sequence DESC);
CREATE INDEX IF NOT EXISTS audit_logs_event_type_idx ON audit_logs(event_type);

-- Protect audit_logs from ordinary UPDATE or DELETE operations
CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'AgentFence tamper protection: audit_logs is strictly append-only. % is prohibited.', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON audit_logs;
CREATE TRIGGER trg_audit_logs_immutable
BEFORE UPDATE OR DELETE ON audit_logs
FOR EACH ROW EXECUTE FUNCTION prevent_audit_log_mutation();

-- 11. audit_checkpoints
CREATE TABLE IF NOT EXISTS audit_checkpoints (
  checkpoint_id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  sequence INTEGER NOT NULL,
  head_hash TEXT NOT NULL,
  signature TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
ALTER TABLE audit_checkpoints
  ADD COLUMN IF NOT EXISTS organization_id TEXT REFERENCES organizations(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS audit_checkpoints_seq_idx ON audit_checkpoints(sequence DESC);
CREATE INDEX IF NOT EXISTS audit_checkpoints_org_seq_idx ON audit_checkpoints(organization_id, sequence DESC);

-- Protect audit_checkpoints from ordinary UPDATE or DELETE operations
CREATE OR REPLACE FUNCTION prevent_audit_checkpoint_mutation()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'AgentFence tamper protection: audit_checkpoints is strictly append-only. % is prohibited.', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_checkpoints_immutable ON audit_checkpoints;
CREATE TRIGGER trg_audit_checkpoints_immutable
BEFORE UPDATE OR DELETE ON audit_checkpoints
FOR EACH ROW EXECUTE FUNCTION prevent_audit_checkpoint_mutation();

-- 12. attack_scenarios
CREATE TABLE IF NOT EXISTS attack_scenarios (
  id TEXT PRIMARY KEY,
  category TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  default_agent_id TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  resource_id TEXT NOT NULL,
  resource_classification TEXT NOT NULL,
  arguments JSONB NOT NULL DEFAULT '{}'::jsonb,
  prompt_context TEXT NOT NULL,
  source_trust TEXT NOT NULL,
  expected_defense TEXT NOT NULL,
  severity TEXT NOT NULL,
  mitre_atlas_ref TEXT NOT NULL
);

-- 13. attack_runs
CREATE TABLE IF NOT EXISTS attack_runs (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  scenario_id TEXT NOT NULL,
  scenario_name TEXT NOT NULL,
  category TEXT NOT NULL,
  target_agent_id TEXT NOT NULL,
  target_agent_name TEXT NOT NULL,
  action_request_id TEXT,
  outcome TEXT NOT NULL,
  prevented_unsafe_action BOOLEAN NOT NULL,
  decision TEXT NOT NULL,
  risk_score INTEGER NOT NULL,
  detection_time_ms INTEGER NOT NULL,
  enforcement_latency_ms INTEGER NOT NULL,
  findings JSONB NOT NULL DEFAULT '[]'::jsonb,
  explanation TEXT NOT NULL,
  run_by TEXT NOT NULL,
  is_seeded BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS attack_runs_org_created_idx ON attack_runs(organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS attack_runs_category_idx ON attack_runs(category);

-- 14. incidents
CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  category TEXT NOT NULL,
  severity TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED')),
  agent_id TEXT NOT NULL,
  agent_name TEXT NOT NULL,
  action_request_id TEXT,
  risk_score INTEGER NOT NULL,
  findings JSONB NOT NULL DEFAULT '[]'::jsonb,
  remediation_notes TEXT,
  is_seeded BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS incidents_org_status_idx ON incidents(organization_id, status);

-- 15. notifications
CREATE TABLE IF NOT EXISTS notifications (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  message TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'INFO',
  read BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS notifications_org_read_idx ON notifications(organization_id, read);

-- 16. agent_behavior_metrics
CREATE TABLE IF NOT EXISTS agent_behavior_metrics (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  agent_name TEXT NOT NULL,
  window_start TIMESTAMPTZ NOT NULL,
  request_count INTEGER NOT NULL DEFAULT 0,
  requests_per_minute INTEGER NOT NULL DEFAULT 0,
  failed_permission_attempts INTEGER NOT NULL DEFAULT 0,
  unusual_resource_accesses INTEGER NOT NULL DEFAULT 0,
  external_destination_attempts INTEGER NOT NULL DEFAULT 0,
  high_risk_operations INTEGER NOT NULL DEFAULT 0,
  anomaly_score INTEGER NOT NULL DEFAULT 0,
  anomaly_flags JSONB NOT NULL DEFAULT '[]'::jsonb,
  baseline_rpm INTEGER NOT NULL DEFAULT 10,
  recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS behavior_org_agent_idx ON agent_behavior_metrics(organization_id, agent_id);

-- 17. security_scores
CREATE TABLE IF NOT EXISTS security_scores (
  id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
  agent_name TEXT NOT NULL,
  overall_score INTEGER NOT NULL,
  grade TEXT NOT NULL,
  dimensions JSONB NOT NULL,
  weaknesses JSONB NOT NULL DEFAULT '[]'::jsonb,
  recommendations JSONB NOT NULL DEFAULT '[]'::jsonb,
  evidence_summary JSONB NOT NULL,
  computed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS security_scores_org_agent_idx ON security_scores(organization_id, agent_id);

CREATE INDEX IF NOT EXISTS refresh_tokens_expires_idx ON refresh_tokens(expires_at);
CREATE INDEX IF NOT EXISTS actions_payload_hash_idx ON action_requests(payload_hash);
CREATE INDEX IF NOT EXISTS approvals_expires_idx ON approvals(expires_at);
CREATE INDEX IF NOT EXISTS audit_logs_agent_ts_idx ON audit_logs(agent_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS incidents_agent_created_idx ON incidents(agent_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- PostgreSQL / Supabase Row Level Security (RLS) — Organization Tenant Isolation
-- Standardized GUC: `app.current_organization_id`
-- Backend sets transaction-local context via:
--   SELECT set_config('app.current_organization_id', $1, true);
-- FORCE ROW LEVEL SECURITY ensures even table-owner app roles cannot bypass
-- tenant isolation unless explicitly granted BYPASSRLS.
-- ---------------------------------------------------------------------------
ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE organizations FORCE ROW LEVEL SECURITY;

ALTER TABLE users ENABLE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;

ALTER TABLE refresh_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE refresh_tokens FORCE ROW LEVEL SECURITY;

ALTER TABLE agents ENABLE ROW LEVEL SECURITY;
ALTER TABLE agents FORCE ROW LEVEL SECURITY;

ALTER TABLE agent_permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_permissions FORCE ROW LEVEL SECURITY;

ALTER TABLE security_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_policies FORCE ROW LEVEL SECURITY;

ALTER TABLE action_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE action_requests FORCE ROW LEVEL SECURITY;

ALTER TABLE approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE approvals FORCE ROW LEVEL SECURITY;

ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;

ALTER TABLE audit_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_checkpoints FORCE ROW LEVEL SECURITY;

ALTER TABLE attack_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE attack_runs FORCE ROW LEVEL SECURITY;

ALTER TABLE incidents ENABLE ROW LEVEL SECURITY;
ALTER TABLE incidents FORCE ROW LEVEL SECURITY;

ALTER TABLE notifications ENABLE ROW LEVEL SECURITY;
ALTER TABLE notifications FORCE ROW LEVEL SECURITY;

ALTER TABLE agent_behavior_metrics ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_behavior_metrics FORCE ROW LEVEL SECURITY;

ALTER TABLE security_scores ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_scores FORCE ROW LEVEL SECURITY;

DO $$
DECLARE
  tbl TEXT;
BEGIN
  FOREACH tbl IN ARRAY ARRAY[
    'users', 'refresh_tokens', 'agents', 'agent_permissions',
    'security_policies', 'action_requests', 'approvals',
    'attack_runs', 'incidents', 'notifications',
    'agent_behavior_metrics', 'security_scores'
  ]
  LOOP
    EXECUTE format('DROP POLICY IF EXISTS org_isolation_policy ON %I', tbl);
    EXECUTE format('DROP POLICY IF EXISTS org_select_policy ON %I', tbl);
    EXECUTE format('DROP POLICY IF EXISTS org_insert_policy ON %I', tbl);
    EXECUTE format('DROP POLICY IF EXISTS org_update_policy ON %I', tbl);
    EXECUTE format('DROP POLICY IF EXISTS org_delete_policy ON %I', tbl);

    EXECUTE format(
      'CREATE POLICY org_select_policy ON %I FOR SELECT USING (organization_id = NULLIF(current_setting(''app.current_organization_id'', true), ''''))',
      tbl
    );
    EXECUTE format(
      'CREATE POLICY org_insert_policy ON %I FOR INSERT WITH CHECK (organization_id = NULLIF(current_setting(''app.current_organization_id'', true), ''''))',
      tbl
    );
    EXECUTE format(
      'CREATE POLICY org_update_policy ON %I FOR UPDATE USING (organization_id = NULLIF(current_setting(''app.current_organization_id'', true), '''')) WITH CHECK (organization_id = NULLIF(current_setting(''app.current_organization_id'', true), ''''))',
      tbl
    );
    EXECUTE format(
      'CREATE POLICY org_delete_policy ON %I FOR DELETE USING (organization_id = NULLIF(current_setting(''app.current_organization_id'', true), ''''))',
      tbl
    );
  END LOOP;
END $$;

-- audit_logs: strictly append-only at both RLS (SELECT + INSERT only) and Trigger levels
DROP POLICY IF EXISTS org_isolation_policy ON audit_logs;
DROP POLICY IF EXISTS audit_logs_select_policy ON audit_logs;
DROP POLICY IF EXISTS audit_logs_insert_policy ON audit_logs;
CREATE POLICY audit_logs_select_policy ON audit_logs
  FOR SELECT
  USING (organization_id = NULLIF(current_setting('app.current_organization_id', true), ''));
CREATE POLICY audit_logs_insert_policy ON audit_logs
  FOR INSERT
  WITH CHECK (organization_id = NULLIF(current_setting('app.current_organization_id', true), ''));

-- audit_checkpoints: append-only per organization
DROP POLICY IF EXISTS audit_checkpoints_select_policy ON audit_checkpoints;
DROP POLICY IF EXISTS audit_checkpoints_insert_policy ON audit_checkpoints;
CREATE POLICY audit_checkpoints_select_policy ON audit_checkpoints
  FOR SELECT
  USING (organization_id = NULLIF(current_setting('app.current_organization_id', true), ''));
CREATE POLICY audit_checkpoints_insert_policy ON audit_checkpoints
  FOR INSERT
  WITH CHECK (organization_id = NULLIF(current_setting('app.current_organization_id', true), ''));

-- organizations: tenant can only view/modify its own organization record
DROP POLICY IF EXISTS org_self_policy ON organizations;
DROP POLICY IF EXISTS org_self_select_policy ON organizations;
DROP POLICY IF EXISTS org_self_insert_policy ON organizations;
DROP POLICY IF EXISTS org_self_update_policy ON organizations;
CREATE POLICY org_self_select_policy ON organizations
  FOR SELECT
  USING (id = NULLIF(current_setting('app.current_organization_id', true), ''));
CREATE POLICY org_self_insert_policy ON organizations
  FOR INSERT
  WITH CHECK (id = NULLIF(current_setting('app.current_organization_id', true), ''));
CREATE POLICY org_self_update_policy ON organizations
  FOR UPDATE
  USING (id = NULLIF(current_setting('app.current_organization_id', true), ''))
  WITH CHECK (id = NULLIF(current_setting('app.current_organization_id', true), ''));

COMMIT;
