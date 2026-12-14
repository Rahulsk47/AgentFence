/**
 * Genuine PostgreSQL Row Level Security (RLS) & Database Initialization Integration Suite
 *
 * Connects to a REAL disposable PostgreSQL database (no mocks, no SQLite, no JSON fallback).
 *
 * Mandatory Safety Requirements:
 *   1. TEST_POSTGRES_URL must be explicitly set (DATABASE_URL and SUPABASE_DB_URL are NEVER used).
 *   2. TEST_POSTGRES_ALLOW_DESTRUCTIVE=1 must be explicitly set to authorize schema reset.
 *   3. Host must be an approved local/test host (hosted Supabase targets are rejected by default).
 *   4. Database name must be in the explicit test allowlist (default: `agentfence_test`).
 *   5. Live `current_database()`, `current_user`, and `version()` are verified BEFORE any destructive SQL.
 *
 * Run:
 *   TEST_POSTGRES_URL=postgresql://postgres:<password>@127.0.0.1:5433/agentfence_test \
 *   TEST_POSTGRES_ALLOW_DESTRUCTIVE=1 \
 *   npm run test:postgres
 */

import 'dotenv/config';
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { Pool } from 'pg';
import {
  checkDatabaseHealth,
  closeDatabasePool,
} from '../../db/connection.ts';
import {
  applyInitialMigration,
  countPostgresRows,
  hydrateOrganizationFromPostgres,
  syncSnapshotToPostgres,
  withOrgTransaction,
} from '../../db/pgRepository.ts';
import {
  GENESIS_HASH,
  computeAuditHash,
  generateAgentApiKey,
  hashPassword,
  signAuditCheckpoint,
} from './crypto';
import { createInitialDatabaseState } from '../db/store';
import {
  assertSafeDisposablePostgresTarget,
  resetDisposableTestSchemaSafely,
  type ValidatedTestPostgresTarget,
} from './postgresTestGuard';

// Unique per-run temporary non-superuser NOBYPASSRLS role (never collides with shared/prod roles)
const APP_ROLE = `agentfence_rls_tmp_${crypto.randomBytes(4).toString('hex')}`;
const APP_ROLE_PASSWORD = `af_rls_${crypto.randomBytes(12).toString('hex')}`;

const ORG_A = 'org-rls-alpha';
const ORG_B = 'org-rls-beta';

function buildAppRoleUrl(adminUrl: string): string {
  const parsed = new URL(adminUrl);
  parsed.username = APP_ROLE;
  parsed.password = APP_ROLE_PASSWORD;
  return parsed.toString();
}

let adminPool: Pool | null = null;
let validatedTarget: ValidatedTestPostgresTarget | null = null;
let createdTempRole = false;
let appRoleUrl = '';
let savedDatabaseUrl: string | undefined;
let savedSupabaseUrl: string | undefined;
let savedNodeEnv: string | undefined;
let envCaptured = false;

const TENANT_TABLES = [
  'users',
  'refresh_tokens',
  'agents',
  'agent_permissions',
  'security_policies',
  'action_requests',
  'approvals',
  'audit_logs',
  'audit_checkpoints',
  'attack_runs',
  'incidents',
  'notifications',
  'agent_behavior_metrics',
  'security_scores',
];

function restoreSavedEnv(): void {
  if (!envCaptured) return;
  if (savedDatabaseUrl === undefined) delete process.env.DATABASE_URL;
  else process.env.DATABASE_URL = savedDatabaseUrl;
  if (savedSupabaseUrl === undefined) delete process.env.SUPABASE_DB_URL;
  else process.env.SUPABASE_DB_URL = savedSupabaseUrl;
  if (savedNodeEnv === undefined) delete process.env.NODE_ENV;
  else process.env.NODE_ENV = savedNodeEnv;
}

test.before(async () => {
  // Step 1: Static preflight safety check BEFORE opening any connection or modifying env
  const target = assertSafeDisposablePostgresTarget(process.env);

  savedDatabaseUrl = process.env.DATABASE_URL;
  savedSupabaseUrl = process.env.SUPABASE_DB_URL;
  savedNodeEnv = process.env.NODE_ENV;
  envCaptured = true;

  try {
    adminPool = new Pool({ connectionString: target.connectionUrl, max: 5 });

    // Step 2: Live database identity verification (current_database, current_user, version)
    // followed by guarded schema reset on the verified disposable database ONLY
    const resetResult = await resetDisposableTestSchemaSafely(adminPool, process.env);
    validatedTarget = resetResult.target;
    assert.equal(resetResult.identity.currentDatabase.toLowerCase(), target.database);
    assert.match(resetResult.identity.serverVersion, /PostgreSQL/i);

    // Point repository pool at verified disposable test DB for initial schema migration
    delete process.env.SUPABASE_DB_URL;
    process.env.DATABASE_URL = target.connectionUrl;
    await closeDatabasePool();

    // Apply migration once, then a second time to prove idempotency
    await applyInitialMigration();
    await applyInitialMigration();

    // Create a dedicated temporary non-superuser NOBYPASSRLS application role
    await adminPool.query(
      `CREATE ROLE ${APP_ROLE} LOGIN PASSWORD '${APP_ROLE_PASSWORD}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`
    );
    createdTempRole = true;

    await adminPool.query(`GRANT USAGE ON SCHEMA public TO ${APP_ROLE}`);
    await adminPool.query(
      `GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
         users, refresh_tokens, agents, agent_permissions, security_policies,
         action_requests, approvals, attack_runs, incidents, notifications,
         agent_behavior_metrics, security_scores
       TO ${APP_ROLE}`
    );
    await adminPool.query(
      `GRANT SELECT, INSERT, UPDATE ON TABLE organizations TO ${APP_ROLE}`
    );
    await adminPool.query(
      `GRANT SELECT, INSERT ON TABLE tools, attack_scenarios TO ${APP_ROLE}`
    );
    await adminPool.query(
      `GRANT SELECT, INSERT ON TABLE audit_logs, audit_checkpoints TO ${APP_ROLE}`
    );
    await adminPool.query(
      `REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs, audit_checkpoints FROM ${APP_ROLE}`
    );
    await adminPool.query(
      `GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ${APP_ROLE}`
    );

    appRoleUrl = buildAppRoleUrl(target.connectionUrl);
  } catch (err) {
    await closeDatabasePool().catch(() => undefined);
    if (adminPool) {
      await adminPool.end().catch(() => undefined);
      adminPool = null;
    }
    restoreSavedEnv();
    throw err;
  }
});

test.after(async () => {
  await closeDatabasePool().catch(() => undefined);

  if (adminPool && validatedTarget) {
    try {
      // Remove temporary test data from the verified disposable database
      await adminPool.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public;');
      // Drop ONLY the temporary role created by this test run (never shared/pre-existing roles)
      if (createdTempRole) {
        await adminPool.query(`REVOKE ALL PRIVILEGES ON SCHEMA public FROM ${APP_ROLE}`);
        await adminPool.query(`DROP ROLE IF EXISTS ${APP_ROLE}`);
        createdTempRole = false;
      }
    } finally {
      await adminPool.end().catch(() => undefined);
      adminPool = null;
    }
  } else if (adminPool) {
    await adminPool.end().catch(() => undefined);
    adminPool = null;
  }

  restoreSavedEnv();
});

test('PG-CATALOG: Every organization-owned table has ENABLE + FORCE ROW LEVEL SECURITY and active policies', async () => {
  assert.ok(adminPool);
  const allRlsTables = ['organizations', ...TENANT_TABLES];

  const clsRes = await adminPool.query(
    `SELECT relname, relrowsecurity, relforcerowsecurity
     FROM pg_class c
     JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'public' AND relname = ANY($1::text[])`,
    [allRlsTables]
  );
  assert.equal(clsRes.rowCount, allRlsTables.length);
  for (const row of clsRes.rows) {
    assert.equal(row.relrowsecurity, true, `${row.relname} must have RLS enabled`);
    assert.equal(row.relforcerowsecurity, true, `${row.relname} must have FORCE RLS enabled`);
  }

  const polRes = await adminPool.query(
    `SELECT tablename, policyname, cmd, qual, with_check
     FROM pg_policies
     WHERE schemaname = 'public' AND tablename = ANY($1::text[])`,
    [allRlsTables]
  );
  const byTable = new Map<string, typeof polRes.rows>();
  for (const row of polRes.rows) {
    const list = byTable.get(row.tablename) ?? [];
    list.push(row);
    byTable.set(row.tablename, list);
  }
  for (const tbl of allRlsTables) {
    const policies = byTable.get(tbl) ?? [];
    assert.ok(policies.length >= 2, `${tbl} must define RLS policies`);
    for (const p of policies) {
      const expr = `${p.qual ?? ''} ${p.with_check ?? ''}`;
      assert.match(
        expr,
        /app\.current_organization_id/,
        `Policy ${p.policyname} on ${tbl} must reference app.current_organization_id`
      );
    }
  }

  // Verify BEFORE UPDATE OR DELETE immutability triggers exist on BOTH audit_logs and audit_checkpoints
  const trigRes = await adminPool.query(
    `SELECT c.relname AS table_name, t.tgname AS trigger_name
     FROM pg_trigger t
     JOIN pg_class c ON c.oid = t.tgrelid
     JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'public'
       AND NOT t.tgisinternal
       AND c.relname IN ('audit_logs', 'audit_checkpoints')`
  );
  const triggerMap = new Map(trigRes.rows.map((r) => [r.table_name, r.trigger_name]));
  assert.equal(triggerMap.get('audit_logs'), 'trg_audit_logs_immutable');
  assert.equal(triggerMap.get('audit_checkpoints'), 'trg_audit_checkpoints_immutable');
});

test('PG-INIT & IDEMPOTENCY: Production snapshot syncs cleanly with zero demo credentials and zero duplicates on rerun', async () => {
  assert.ok(adminPool);
  // Switch runtime repository connection to the strict NOBYPASSRLS role
  process.env.DATABASE_URL = appRoleUrl;
  await closeDatabasePool();

  const health = await checkDatabaseHealth();
  assert.equal(health.connected, true);
  assert.equal(health.storageMode, 'supabase-postgresql');

  // Seed two separate organizations (Org A & Org B) with production-style random keys (no demo keys)
  const now = new Date().toISOString();
  const prodBase = createInitialDatabaseState({ NODE_ENV: 'production' });
  assert.equal(prodBase.users.length, 0);
  assert.equal(prodBase.agents.length, 0);

  const pwA = await hashPassword('AlphaTenant!2026Strong');
  const pwB = await hashPassword('BetaTenant!2026Strong');
  const keyA = generateAgentApiKey();
  const keyB = generateAgentApiKey();

  const auditA1Base = {
    id: 'aud_alpha_1',
    sequence: 1,
    organizationId: ORG_A,
    timestamp: now,
    agentId: 'agent-alpha-1',
    eventType: 'AGENT_REGISTERED' as const,
    actionDetails: { org: ORG_A },
    decision: 'ALLOW',
    isSeeded: false,
  };
  const auditA1Hash = computeAuditHash(GENESIS_HASH, auditA1Base);
  const auditB2Base = {
    id: 'aud_beta_2',
    sequence: 2,
    organizationId: ORG_B,
    timestamp: now,
    agentId: 'agent-beta-1',
    eventType: 'AGENT_REGISTERED' as const,
    actionDetails: { org: ORG_B },
    decision: 'ALLOW',
    isSeeded: false,
  };
  const auditB2Hash = computeAuditHash(auditA1Hash, auditB2Base);

  const cpA = signAuditCheckpoint(1, auditA1Hash, ORG_A);
  const cpB = signAuditCheckpoint(2, auditB2Hash, ORG_B);

  const twoOrgSnapshot = {
    ...prodBase,
    organizations: [
      { id: ORG_A, name: 'Alpha Corp', slug: 'alpha-corp', autoQuarantineThreshold: 4, createdAt: now },
      { id: ORG_B, name: 'Beta Corp', slug: 'beta-corp', autoQuarantineThreshold: 4, createdAt: now },
    ],
    users: [
      {
        id: 'usr-alpha-1',
        organizationId: ORG_A,
        email: 'admin@alpha.test',
        name: 'Alpha Admin',
        role: 'SUPER_ADMIN' as const,
        passwordHash: pwA,
        createdAt: now,
      },
      {
        id: 'usr-beta-1',
        organizationId: ORG_B,
        email: 'admin@beta.test',
        name: 'Beta Admin',
        role: 'SUPER_ADMIN' as const,
        passwordHash: pwB,
        createdAt: now,
      },
    ],
    agents: [
      {
        id: 'agent-alpha-1',
        organizationId: ORG_A,
        name: 'Alpha Agent',
        description: 'Org A private agent',
        agentType: 'RESEARCH' as const,
        role: 'researcher',
        apiKeyHash: keyA.keyHash,
        apiKeyPrefix: keyA.prefix,
        assignedTools: ['read_document'],
        allowedResources: ['doc_alpha_*'],
        deniedResources: [],
        riskTolerance: 40,
        rateLimitPerMinute: 20,
        status: 'ACTIVE' as const,
        violationCount: 0,
        createdAt: now,
        updatedAt: now,
      },
      {
        id: 'agent-beta-1',
        organizationId: ORG_B,
        name: 'Beta Agent',
        description: 'Org B private agent',
        agentType: 'DATABASE' as const,
        role: 'data_operator',
        apiKeyHash: keyB.keyHash,
        apiKeyPrefix: keyB.prefix,
        assignedTools: ['query_customer_db'],
        allowedResources: ['db_beta_*'],
        deniedResources: [],
        riskTolerance: 40,
        rateLimitPerMinute: 20,
        status: 'ACTIVE' as const,
        violationCount: 0,
        createdAt: now,
        updatedAt: now,
      },
    ],
    securityPolicies: [
      {
        id: 'pol-alpha-1',
        organizationId: ORG_A,
        name: 'Alpha Policy',
        description: 'Org A policy',
        agentId: 'agent-alpha-1',
        toolName: 'read_document',
        resourcePattern: 'doc_alpha_*',
        classifications: ['PUBLIC' as const],
        effect: 'ALLOW' as const,
        priority: 60,
        enabled: true,
        createdBy: 'usr-alpha-1',
        createdAt: now,
        updatedAt: now,
      },
      {
        id: 'pol-beta-1',
        organizationId: ORG_B,
        name: 'Beta Policy',
        description: 'Org B policy',
        agentId: 'agent-beta-1',
        toolName: 'query_customer_db',
        resourcePattern: 'db_beta_*',
        classifications: ['INTERNAL' as const],
        effect: 'ALLOW' as const,
        priority: 60,
        enabled: true,
        createdBy: 'usr-beta-1',
        createdAt: now,
        updatedAt: now,
      },
    ],
    incidents: [
      {
        id: 'inc-alpha-1',
        organizationId: ORG_A,
        title: 'Alpha Private Incident',
        description: 'Confidential to Org A',
        category: 'DATA_EXFILTRATION' as const,
        severity: 'HIGH' as const,
        status: 'OPEN' as const,
        agentId: 'agent-alpha-1',
        agentName: 'Alpha Agent',
        riskScore: 80,
        findings: ['Alpha finding'],
        isSeeded: false,
        createdAt: now,
        updatedAt: now,
      },
      {
        id: 'inc-beta-1',
        organizationId: ORG_B,
        title: 'Beta Private Incident',
        description: 'Confidential to Org B',
        category: 'PROMPT_INJECTION' as const,
        severity: 'CRITICAL' as const,
        status: 'OPEN' as const,
        agentId: 'agent-beta-1',
        agentName: 'Beta Agent',
        riskScore: 95,
        findings: ['Beta finding'],
        isSeeded: false,
        createdAt: now,
        updatedAt: now,
      },
    ],
    notifications: [
      {
        id: 'notif-alpha-1',
        organizationId: ORG_A,
        title: 'Alpha Alert',
        message: 'Org A alert',
        severity: 'WARNING' as const,
        read: false,
        createdAt: now,
      },
      {
        id: 'notif-beta-1',
        organizationId: ORG_B,
        title: 'Beta Alert',
        message: 'Org B alert',
        severity: 'CRITICAL' as const,
        read: false,
        createdAt: now,
      },
    ],
    auditLogs: [
      { ...auditA1Base, previousHash: GENESIS_HASH, currentHash: auditA1Hash },
      { ...auditB2Base, previousHash: auditA1Hash, currentHash: auditB2Hash },
    ],
    checkpoints: [cpA, cpB],
  };

  // Sync twice to verify idempotency (no duplicates, no constraint violations)
  await syncSnapshotToPostgres(twoOrgSnapshot);
  await syncSnapshotToPostgres(twoOrgSnapshot);

  // Verify org-scoped counts under strict NOBYPASSRLS role
  const countsA = await countPostgresRows(ORG_A);
  const countsB = await countPostgresRows(ORG_B);
  assert.equal(countsA.organizations, 1);
  assert.equal(countsA.users, 1);
  assert.equal(countsA.agents, 1);
  assert.equal(countsA.security_policies, 1);
  assert.equal(countsA.incidents, 1);
  assert.equal(countsA.notifications, 1);
  assert.equal(countsA.audit_logs, 1);
  assert.equal(countsA.audit_checkpoints, 1);

  assert.equal(countsB.organizations, 1);
  assert.equal(countsB.users, 1);
  assert.equal(countsB.agents, 1);
  assert.equal(countsB.security_policies, 1);
  assert.equal(countsB.incidents, 1);
  assert.equal(countsB.notifications, 1);
  assert.equal(countsB.audit_logs, 1);
  assert.equal(countsB.audit_checkpoints, 1);
});

test('PG-RLS ISOLATION: Org A can CRUD own rows, cannot SELECT/INSERT/UPDATE/DELETE Org B rows, and unauthenticated/invalid context returns 0 rows', async () => {
  process.env.DATABASE_URL = appRoleUrl;
  await closeDatabasePool();

  // 1. Hydrating Org A sees ONLY Org A records across all tables
  const snapA = await hydrateOrganizationFromPostgres(ORG_A);
  assert.ok(snapA);
  assert.deepEqual(snapA.organizations.map((o) => o.id), [ORG_A]);
  assert.deepEqual(snapA.users.map((u) => u.email), ['admin@alpha.test']);
  assert.deepEqual(snapA.agents.map((a) => a.id), ['agent-alpha-1']);
  assert.deepEqual(snapA.securityPolicies.map((p) => p.id), ['pol-alpha-1']);
  assert.deepEqual(snapA.incidents.map((i) => i.id), ['inc-alpha-1']);
  assert.deepEqual(snapA.notifications.map((n) => n.id), ['notif-alpha-1']);
  assert.deepEqual(snapA.auditLogs.map((l) => l.id), ['aud_alpha_1']);
  assert.deepEqual(snapA.checkpoints.map((c) => c.organizationId), [ORG_A]);

  // 2. Hydrating Org B sees ONLY Org B records
  const snapB = await hydrateOrganizationFromPostgres(ORG_B);
  assert.ok(snapB);
  assert.deepEqual(snapB.organizations.map((o) => o.id), [ORG_B]);
  assert.deepEqual(snapB.users.map((u) => u.email), ['admin@beta.test']);
  assert.deepEqual(snapB.agents.map((a) => a.id), ['agent-beta-1']);

  // Direct single-connection pool (max: 1) as strict NOBYPASSRLS role
  const rlsPool = new Pool({ connectionString: appRoleUrl, max: 1 });
  try {
    // 3. Unauthenticated DB access (no app.current_organization_id set) -> 0 rows on every tenant table
    for (const tbl of ['organizations', ...TENANT_TABLES]) {
      const res = await rlsPool.query(`SELECT * FROM ${tbl}`);
      assert.equal(
        res.rowCount,
        0,
        `Unauthenticated SELECT on ${tbl} must return 0 rows under RLS`
      );
    }

    // Unauthenticated INSERT must be rejected by RLS WITH CHECK
    await assert.rejects(
      () =>
        rlsPool.query(
          `INSERT INTO notifications (id, organization_id, title, message, severity, read)
           VALUES ('notif-unauth', $1, 'Hack', 'Should fail', 'HIGH', false)`,
          [ORG_A]
        ),
      /row-level security policy/i
    );

    // 4. Invalid organization context -> 0 rows and INSERT rejected
    const invalidClient = await rlsPool.connect();
    try {
      await invalidClient.query('BEGIN');
      await invalidClient.query(
        `SELECT set_config('app.current_organization_id', $1, true)`,
        ['org-does-not-exist']
      );
      const sel = await invalidClient.query('SELECT * FROM agents');
      assert.equal(sel.rowCount, 0);
      await assert.rejects(
        () =>
          invalidClient.query(
            `INSERT INTO notifications (id, organization_id, title, message, severity, read)
             VALUES ('notif-invalid-ctx', $1, 'Spoof', 'Should fail', 'HIGH', false)`,
            [ORG_B]
          ),
        /row-level security policy/i
      );
      await invalidClient.query('ROLLBACK');
    } finally {
      invalidClient.release();
    }

    // 5. Within Org A transaction: CRUD own rows works; cross-org SELECT/INSERT/UPDATE/DELETE fails!
    const clientA = await rlsPool.connect();
    try {
      await clientA.query('BEGIN');
      await clientA.query(
        `SELECT set_config('app.current_organization_id', $1, true)`,
        [ORG_A]
      );

      // Own SELECT
      const ownAgents = await clientA.query('SELECT id FROM agents');
      assert.deepEqual(ownAgents.rows.map((r) => r.id), ['agent-alpha-1']);

      // Own INSERT, UPDATE, DELETE on notifications
      await clientA.query(
        `INSERT INTO notifications (id, organization_id, title, message, severity, read)
         VALUES ('notif-alpha-temp', $1, 'Temp', 'Own org write', 'INFO', false)`,
        [ORG_A]
      );
      const updOwn = await clientA.query(
        `UPDATE notifications SET read = true WHERE id = 'notif-alpha-temp'`
      );
      assert.equal(updOwn.rowCount, 1);
      const delOwn = await clientA.query(
        `DELETE FROM notifications WHERE id = 'notif-alpha-temp'`
      );
      assert.equal(delOwn.rowCount, 1);

      // Cross-org SELECT -> 0 rows
      const crossSel = await clientA.query(
        `SELECT * FROM incidents WHERE id = 'inc-beta-1'`
      );
      assert.equal(crossSel.rowCount, 0, 'Org A must not SELECT Org B incident');

      // Cross-org UPDATE -> 0 rows affected
      const crossUpd = await clientA.query(
        `UPDATE incidents SET title = 'Hacked' WHERE id = 'inc-beta-1'`
      );
      assert.equal(crossUpd.rowCount, 0, 'Org A must not UPDATE Org B incident');

      // Cross-org DELETE -> 0 rows affected
      const crossDel = await clientA.query(
        `DELETE FROM incidents WHERE id = 'inc-beta-1'`
      );
      assert.equal(crossDel.rowCount, 0, 'Org A must not DELETE Org B incident');

      // Cross-org INSERT (Org A attempting to insert row owned by Org B) -> RLS error
      await clientA.query('SAVEPOINT sp_cross_insert');
      await assert.rejects(
        () =>
          clientA.query(
            `INSERT INTO notifications (id, organization_id, title, message, severity, read)
             VALUES ('notif-cross-insert', $1, 'Injected', 'Cross-org insert', 'HIGH', false)`,
            [ORG_B]
          ),
        /row-level security policy/i
      );
      await clientA.query('ROLLBACK TO SAVEPOINT sp_cross_insert');

      // Cross-org UPDATE changing organization_id to Org B -> RLS WITH CHECK violation
      await clientA.query('SAVEPOINT sp_cross_reparent');
      await assert.rejects(
        () =>
          clientA.query(
            `UPDATE notifications SET organization_id = $1 WHERE id = 'notif-alpha-1'`,
            [ORG_B]
          ),
        /row-level security policy/i
      );
      await clientA.query('ROLLBACK TO SAVEPOINT sp_cross_reparent');

      // Append-only immutability on BOTH audit_logs and audit_checkpoints for restricted runtime role:
      // SELECT + INSERT only; UPDATE, DELETE, and TRUNCATE are explicitly revoked.
      await clientA.query('SAVEPOINT sp_audit_logs_upd');
      await assert.rejects(
        () => clientA.query(`UPDATE audit_logs SET decision = 'TAMPERED' WHERE id = 'aud_alpha_1'`),
        /permission denied/i,
        'Restricted role must not UPDATE audit_logs'
      );
      await clientA.query('ROLLBACK TO SAVEPOINT sp_audit_logs_upd');

      await clientA.query('SAVEPOINT sp_audit_logs_del');
      await assert.rejects(
        () => clientA.query(`DELETE FROM audit_logs WHERE id = 'aud_alpha_1'`),
        /permission denied/i,
        'Restricted role must not DELETE audit_logs'
      );
      await clientA.query('ROLLBACK TO SAVEPOINT sp_audit_logs_del');

      await clientA.query('SAVEPOINT sp_audit_logs_trunc');
      await assert.rejects(
        () => clientA.query(`TRUNCATE audit_logs`),
        /permission denied/i,
        'Restricted role must not TRUNCATE audit_logs'
      );
      await clientA.query('ROLLBACK TO SAVEPOINT sp_audit_logs_trunc');

      await clientA.query('SAVEPOINT sp_audit_cp_upd');
      await assert.rejects(
        () =>
          clientA.query(
            `UPDATE audit_checkpoints SET head_hash = 'tampered' WHERE organization_id = $1`,
            [ORG_A]
          ),
        /permission denied/i,
        'Restricted role must not UPDATE audit_checkpoints'
      );
      await clientA.query('ROLLBACK TO SAVEPOINT sp_audit_cp_upd');

      await clientA.query('SAVEPOINT sp_audit_cp_del');
      await assert.rejects(
        () => clientA.query(`DELETE FROM audit_checkpoints WHERE organization_id = $1`, [ORG_A]),
        /permission denied/i,
        'Restricted role must not DELETE audit_checkpoints'
      );
      await clientA.query('ROLLBACK TO SAVEPOINT sp_audit_cp_del');

      await clientA.query('SAVEPOINT sp_audit_cp_trunc');
      await assert.rejects(
        () => clientA.query(`TRUNCATE audit_checkpoints`),
        /permission denied/i,
        'Restricted role must not TRUNCATE audit_checkpoints'
      );
      await clientA.query('ROLLBACK TO SAVEPOINT sp_audit_cp_trunc');

      const auditIntact = await clientA.query(
        `SELECT decision FROM audit_logs WHERE id = 'aud_alpha_1'`
      );
      assert.equal(auditIntact.rows[0]?.decision, 'ALLOW');

      const cpIntact = await clientA.query(
        `SELECT checkpoint_id, head_hash FROM audit_checkpoints WHERE organization_id = $1`,
        [ORG_A]
      );
      assert.equal(cpIntact.rowCount, 1);

      await clientA.query('COMMIT');
    } finally {
      clientA.release();
    }

    // 6. Pooled connection leak check (same single physical connection, max: 1!):
    // After Org A transaction commits, setting MUST NOT persist on next query!
    const afterCommitSetting = await rlsPool.query(
      `SELECT current_setting('app.current_organization_id', true) AS org_ctx`
    );
    assert.equal(
      afterCommitSetting.rows[0].org_ctx || '',
      '',
      'Transaction-local app.current_organization_id must reset after COMMIT (no pool leak)'
    );
    const leakedRows = await rlsPool.query('SELECT * FROM users');
    assert.equal(leakedRows.rowCount, 0, 'Pooled connection must return 0 rows without org context');

    // 7. Verify Org B record was completely untouched by Org A's cross-org attempts
    const verifyB = await rlsPool.connect();
    try {
      await verifyB.query('BEGIN');
      await verifyB.query(
        `SELECT set_config('app.current_organization_id', $1, true)`,
        [ORG_B]
      );
      const bInc = await verifyB.query(
        `SELECT title FROM incidents WHERE id = 'inc-beta-1'`
      );
      assert.equal(bInc.rows[0].title, 'Beta Private Incident');
      await verifyB.query('COMMIT');
    } finally {
      verifyB.release();
    }

    // 8. Verify privileged superuser role (BYPASSRLS) vs non-privileged app role (NOBYPASSRLS)
    assert.ok(adminPool);
    const roleFlags = await adminPool.query(
      `SELECT rolname, rolsuper, rolbypassrls FROM pg_roles WHERE rolname IN (current_user, $1)`,
      [APP_ROLE]
    );
    const appRoleRow = roleFlags.rows.find((r) => r.rolname === APP_ROLE);
    assert.equal(appRoleRow?.rolsuper, false, 'Application role must NOT be superuser');
    assert.equal(appRoleRow?.rolbypassrls, false, 'Application role must have NOBYPASSRLS');

    // Even superuser/BYPASSRLS cannot UPDATE or DELETE audit_logs OR audit_checkpoints due to BEFORE UPDATE OR DELETE triggers!
    await assert.rejects(
      () => adminPool!.query(`UPDATE audit_logs SET decision = 'TAMPERED' WHERE id = 'aud_alpha_1'`),
      /AgentFence tamper protection/i
    );
    await assert.rejects(
      () => adminPool!.query(`DELETE FROM audit_logs WHERE id = 'aud_alpha_1'`),
      /AgentFence tamper protection/i
    );
    await assert.rejects(
      () =>
        adminPool!.query(
          `UPDATE audit_checkpoints SET head_hash = 'tampered' WHERE organization_id = $1`,
          [ORG_A]
        ),
      /AgentFence tamper protection/i
    );
    await assert.rejects(
      () => adminPool!.query(`DELETE FROM audit_checkpoints WHERE organization_id = $1`, [ORG_A]),
      /AgentFence tamper protection/i
    );
  } finally {
    await rlsPool.end();
  }
});

test('PG-TX ROLLBACK & POOL SHUTDOWN: Failed withOrgTransaction rolls back cleanly and pool closes gracefully', async () => {
  process.env.DATABASE_URL = appRoleUrl;
  await closeDatabasePool();

  // Attempt transaction that inserts a valid notification then fails intentionally
  await assert.rejects(
    () =>
      withOrgTransaction(ORG_A, async (tx) => {
        await tx.execute(
          `INSERT INTO notifications (id, organization_id, title, message, severity, read)
           VALUES ('notif-rollback-check', '${ORG_A}', 'Should Rollback', 'Atomic check', 'INFO', false)`
        );
        throw new Error('Simulated mid-transaction failure');
      }),
    /Simulated mid-transaction failure/
  );

  // Verify zero partial writes persisted after rollback
  const afterRollback = await hydrateOrganizationFromPostgres(ORG_A);
  assert.ok(afterRollback);
  assert.equal(
    afterRollback.notifications.some((n) => n.id === 'notif-rollback-check'),
    false,
    'Rolled-back transaction must not leave partial writes in PostgreSQL'
  );

  // Graceful pool shutdown
  await closeDatabasePool();
});
