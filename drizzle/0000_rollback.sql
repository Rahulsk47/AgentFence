-- Rollback Migration for 0000_init_agentfence.sql
-- WARNING: Destroys all AgentFence tables. Always create a pg_dump backup first.

BEGIN;

DROP TRIGGER IF EXISTS trg_audit_checkpoints_immutable ON audit_checkpoints;
DROP FUNCTION IF EXISTS prevent_audit_checkpoint_mutation();
DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON audit_logs;
DROP FUNCTION IF EXISTS prevent_audit_log_mutation();

DROP TABLE IF EXISTS security_scores CASCADE;
DROP TABLE IF EXISTS agent_behavior_metrics CASCADE;
DROP TABLE IF EXISTS notifications CASCADE;
DROP TABLE IF EXISTS incidents CASCADE;
DROP TABLE IF EXISTS attack_runs CASCADE;
DROP TABLE IF EXISTS attack_scenarios CASCADE;
DROP TABLE IF EXISTS audit_checkpoints CASCADE;
DROP TABLE IF EXISTS audit_logs CASCADE;
DROP TABLE IF EXISTS approvals CASCADE;
DROP TABLE IF EXISTS action_requests CASCADE;
DROP TABLE IF EXISTS security_policies CASCADE;
DROP TABLE IF EXISTS agent_permissions CASCADE;
DROP TABLE IF EXISTS tools CASCADE;
DROP TABLE IF EXISTS agents CASCADE;
DROP TABLE IF EXISTS refresh_tokens CASCADE;
DROP TABLE IF EXISTS users CASCADE;
DROP TABLE IF EXISTS organizations CASCADE;

COMMIT;
