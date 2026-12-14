# AgentFence PostgreSQL / Supabase Database Schema

AgentFence uses **Drizzle ORM (`drizzle-orm/node-postgres`)** with PostgreSQL 16 / Supabase PostgreSQL across **17 normalized relational tables** defined in `src/db/schema.ts` and migrated via `drizzle/0000_init_agentfence.sql`.

## Entity Relationship Overview

```
organizations (1) ──┬── (N) users ── (N) refresh_tokens
                    ├── (N) agents ──┬── (N) agent_permissions
                    │                ├── (N) action_requests ── (0..1) approvals
                    │                ├── (N) incidents
                    │                ├── (N) attack_runs ── (1) attack_scenarios
                    │                ├── (N) agent_behavior_metrics
                    │                └── (N) security_scores
                    ├── (N) security_policies
                    ├── (N) audit_logs  [append-only + trigger protected]
                    ├── (N) audit_checkpoints  [append-only + trigger protected]
                    └── (N) notifications
tools (global protected tool catalog)
```

## Table Reference (17 Tables)

| # | Table | Primary Key | Key Foreign Keys / Indexes | Security Controls |
|---|-------|-------------|----------------------------|-------------------|
| 1 | `organizations` | `id` | `UNIQUE(slug)` | Tenant root + `auto_quarantine_threshold` |
| 2 | `users` | `id` | `FK organization_id`, `UNIQUE(email)` | Argon2id `password_hash`, RBAC `role` (`SUPER_ADMIN`, `SECURITY_ADMIN`, `SECURITY_ANALYST`, `VIEWER`) |
| 3 | `refresh_tokens` | `id` | `FK user_id`, `FK organization_id`, `UNIQUE(token_hash)`, `IDX(family_id)` | SHA-256 hashed refresh tokens only; supports rotation & replay family revocation |
| 4 | `agents` | `id` | `FK organization_id`, `IDX(status)` | SHA-256 `api_key_hash` only; lifecycle `ACTIVE`/`PAUSED`/`QUARANTINED`/`REVOKED` |
| 5 | `tools` | `id` | `UNIQUE(name)` | Protected tool registry with severity, destructive & external flags |
| 6 | `agent_permissions` | `id` | `FK organization_id`, `FK agent_id` | Fine-grained per-agent resource/tool grants |
| 7 | `security_policies` | `id` | `FK organization_id`, `IDX(priority)` | RBAC/ABAC policy rules (`ALLOW`/`BLOCK`/`REQUIRE_APPROVAL`), time windows, expiry |
| 8 | `action_requests` | `id` | `FK organization_id`, `FK agent_id`, `IDX(decision, created_at)` | Full gateway audit record with DLP-redacted args, SHA-256 `payload_hash`, risk JSONB |
| 9 | `approvals` | `id` | `FK organization_id`, `FK action_request_id`, `FK agent_id`, `IDX(status)` | Payload-bound one-time HMAC token, `token_used` replay lock, `expires_at` |
| 10 | `audit_logs` | `id` | `FK organization_id`, `UNIQUE(sequence)` | SHA-256 hash chain (`previous_hash`, `current_hash`) + PostgreSQL `BEFORE UPDATE OR DELETE` immutability trigger |
| 11 | `audit_checkpoints` | `id` | `FK organization_id`, `IDX(sequence)` | Independently HMAC-signed head-hash checkpoints + PostgreSQL `BEFORE UPDATE OR DELETE` immutability trigger (`trg_audit_checkpoints_immutable`) |
| 12 | `attack_scenarios` | `id` | `IDX(category)` | 12 MITRE ATLAS-mapped red-team attack scenarios |
| 13 | `attack_runs` | `id` | `FK organization_id`, `FK scenario_id`, `FK target_agent_id` | Live gateway evaluation results, detection & enforcement latency |
| 14 | `incidents` | `id` | `FK organization_id`, `FK agent_id`, `IDX(status, severity)` | Security incidents created automatically on blocked threats |
| 15 | `notifications` | `id` | `FK organization_id` | Admin alert feed (pending approvals, auto-quarantine) |
| 16 | `agent_behavior_metrics` | `id` | `FK organization_id`, `FK agent_id` | Rolling baseline RPM, denial bursts, anomaly scores |
| 17 | `security_scores` | `id` | `FK organization_id`, `FK agent_id` | Historical explainable 6-dimension security scorecard snapshots |

## Row Level Security (RLS) & Tenant Isolation

`drizzle/0000_init_agentfence.sql` enables **and forces** Row Level Security (`ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY`) on all **15** organization-scoped tables (`organizations`, `users`, `refresh_tokens`, `agents`, `agent_permissions`, `security_policies`, `action_requests`, `approvals`, `audit_logs`, `audit_checkpoints`, `attack_runs`, `incidents`, `notifications`, `agent_behavior_metrics`, `security_scores`).

All migration policies and runtime Drizzle transactions (`withOrgTransaction()` in `src/db/pgRepository.ts`) use one consistent transaction-local PostgreSQL GUC setting:

```sql
SELECT set_config('app.current_organization_id', $1, true);
```

And every RLS policy evaluates with fail-closed `NULLIF` semantics across explicit `SELECT`, `INSERT`, `UPDATE`, and `DELETE` clauses:

```sql
organization_id = NULLIF(current_setting('app.current_organization_id', true), '')
```

- Because `set_config(..., true)` is **transaction-local**, the organization context automatically resets at transaction `COMMIT`/`ROLLBACK` and cannot leak across pooled connections.
- If `app.current_organization_id` is unset or empty (unauthenticated direct access), `NULLIF(..., '')` evaluates to `NULL` and all tenant rows are hidden.
- On `audit_logs` and `audit_checkpoints`, RLS explicitly grants only `SELECT` and `INSERT` policies (no `UPDATE` or `DELETE` policy), providing defense-in-depth alongside explicit privilege revocation (`REVOKE UPDATE, DELETE, TRUNCATE`) and `BEFORE UPDATE OR DELETE` immutability triggers on both `audit_logs` (`trg_audit_logs_immutable`) and `audit_checkpoints` (`trg_audit_checkpoints_immutable`).
- In production (`NODE_ENV=production`), `src/db/connection.ts` enforces TLS (`DATABASE_SSL` / `PGSSLMODE` with `rejectUnauthorized: true` by default and optional `PG_SSL_CA`) and `src/server/db/store.ts` fails closed without falling back to JSON storage.

### Authoritative Least-Privilege Runtime Role Setup

Migration ownership and runtime application access are strictly separated:

- **Supabase / Managed PostgreSQL**: Run `drizzle/0001_restricted_runtime_role.sql` as the owner/migration role (`MIGRATION_DATABASE_URL`) immediately after `drizzle/0000_init_agentfence.sql`, then rotate the placeholder password via `ALTER ROLE agentfence_app WITH PASSWORD '...'` (never commit real passwords).
- **Local Docker (`local-db` profile)**: `docker/init-restricted-role.sh` automatically provisions `POSTGRES_APP_USER` (default `agentfence_app`) with `POSTGRES_APP_PASSWORD` separately from `POSTGRES_OWNER_USER` / `POSTGRES_OWNER_PASSWORD`.
- **Enforced Privileges**: The runtime role has `LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS`, zero schema `CREATE` rights, explicit per-table grants (never broad `GRANT ALL TABLES`), and strictly append-only (`SELECT, INSERT` only) grants on `audit_logs` and `audit_checkpoints`.

### Tamper-Evident vs. Tamper-Proof Storage

PostgreSQL `BEFORE UPDATE OR DELETE` triggers, RLS, explicit grant restrictions, SHA-256 hash chaining, and signed checkpoints make the audit ledger **tamper-evident** against application-layer compromise and ordinary DB roles. A compromised PostgreSQL superuser (`BYPASSRLS` / trigger owner) could still alter local database state; for **tamper-proof (WORM)** compliance in production, export signed `audit_checkpoints` periodically to external immutable storage (e.g., AWS S3 Object Lock in Compliance Mode, Google Cloud Storage Bucket Lock, or a KMS-backed transparency log).

## Additional Performance & Security Indexes

In addition to primary/foreign keys, `drizzle/0000_init_agentfence.sql` and `src/db/schema.ts` define:
- `refresh_tokens_expires_idx` on `refresh_tokens(expires_at)`
- `actions_payload_hash_idx` on `action_requests(payload_hash)`
- `approvals_expires_idx` on `approvals(expires_at)`
- `audit_logs_agent_ts_idx` on `audit_logs(agent_id, timestamp)`
- `incidents_agent_created_idx` on `incidents(agent_id, created_at)`

## Backup & Rollback Strategy

- **Logical Backup** (owner/backup role): `pg_dump "$MIGRATION_DATABASE_URL" --format=custom --file=backup_$(date +%Y%m%d).dump`
- **Migration Rollback** (owner role only, after verifying backups): `psql "$MIGRATION_DATABASE_URL" -f drizzle/0000_rollback.sql`
- **Safe JSON Migration**: `npm run db:migrate-json` reads local dev JSON state without deleting it, verifies SHA-256 audit hash chains pre- and post-migration, and writes a migration report.
