/**
 * Safe, Idempotent JSON -> PostgreSQL / Supabase Migration Script
 *
 * Usage:
 *   npm run db:migrate-json
 *
 * Features:
 *   1. Reads data/agentfence.db.json and data/audit_checkpoints.json without deleting them.
 *   2. Validates JSON structure with Zod before touching PostgreSQL.
 *   3. Verifies original SHA-256 audit hash chain BEFORE migration (never rewrites hashes!).
 *   4. Applies schema migration SQL idempotently and inserts all records via Drizzle transactions
 *      with ON CONFLICT DO NOTHING / safe upsert so reruns never create duplicates.
 *   5. Re-reads migrated audit logs from PostgreSQL and verifies the SHA-256 hash chain AFTER
 *      migration plus compares record counts.
 *   6. Writes a JSON migration report to data/migration-report.json.
 */

import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import { z } from 'zod';
import { closeDatabasePool, isPostgresConfigured } from '../../db/connection.ts';
import {
  applyInitialMigration,
  countPostgresRows,
  hydrateFromPostgres,
  syncSnapshotToPostgres,
} from '../../db/pgRepository.ts';
import type { AuditCheckpoint } from '../../shared/types';
import { verifyAuditChain } from '../security/crypto';

const JsonStoreSchema = z.object({
  organizations: z.array(z.any()).min(1),
  users: z.array(z.any()),
  refreshTokens: z.array(z.any()).optional().default([]),
  agents: z.array(z.any()),
  tools: z.array(z.any()),
  agentPermissions: z.array(z.any()).optional().default([]),
  securityPolicies: z.array(z.any()),
  actionRequests: z.array(z.any()),
  approvals: z.array(z.any()),
  auditLogs: z.array(z.any()),
  attackScenarios: z.array(z.any()),
  attackRuns: z.array(z.any()),
  incidents: z.array(z.any()),
  notifications: z.array(z.any()).optional().default([]),
  behaviorMetrics: z.array(z.any()).optional().default([]),
  securityScores: z.array(z.any()).optional().default([]),
});

export interface MigrationReport {
  executedAt: string;
  sourceFile: string;
  preMigrationAuditValid: boolean;
  postMigrationAuditValid: boolean;
  sourceCounts: Record<string, number>;
  postgresCountsAfter: Record<string, number>;
  errors: string[];
  success: boolean;
}

export async function runJsonToPostgresMigration(options?: {
  dataDir?: string;
  dryRun?: boolean;
}): Promise<MigrationReport> {
  const dataDir = path.resolve(
    process.cwd(),
    options?.dataDir || process.env.AGENTFENCE_DATA_DIR || './data'
  );
  const dbFile = path.join(dataDir, 'agentfence.db.json');
  const cpFile = path.join(dataDir, 'audit_checkpoints.json');
  const errors: string[] = [];

  if (!fs.existsSync(dbFile)) {
    throw new Error(`Source JSON store not found at ${dbFile}`);
  }

  const rawJson = JSON.parse(fs.readFileSync(dbFile, 'utf8'));
  const parsed = JsonStoreSchema.safeParse(rawJson);
  if (!parsed.success) {
    throw new Error(
      `Invalid JSON store structure: ${parsed.error.issues
        .map((i) => `${i.path.join('.')}: ${i.message}`)
        .join('; ')}`
    );
  }

  const checkpoints: AuditCheckpoint[] = fs.existsSync(cpFile)
    ? JSON.parse(fs.readFileSync(cpFile, 'utf8'))
    : [];

  const data = parsed.data;
  const preAudit = verifyAuditChain(data.auditLogs, checkpoints);
  if (!preAudit.valid) {
    errors.push(
      `Pre-migration audit integrity check failed at sequence #${preAudit.brokenAtSequence}: ${preAudit.failureReason}. Historical hashes will NOT be silently rewritten.`
    );
  }

  const sourceCounts: Record<string, number> = {
    organizations: data.organizations.length,
    users: data.users.length,
    refresh_tokens: data.refreshTokens.length,
    agents: data.agents.length,
    tools: data.tools.length,
    agent_permissions: data.agentPermissions.length,
    security_policies: data.securityPolicies.length,
    action_requests: data.actionRequests.length,
    approvals: data.approvals.length,
    audit_logs: data.auditLogs.length,
    audit_checkpoints: checkpoints.length,
    attack_scenarios: data.attackScenarios.length,
    attack_runs: data.attackRuns.length,
    incidents: data.incidents.length,
    notifications: data.notifications.length,
    agent_behavior_metrics: data.behaviorMetrics.length,
    security_scores: data.securityScores.length,
  };

  if (options?.dryRun) {
    return {
      executedAt: new Date().toISOString(),
      sourceFile: dbFile,
      preMigrationAuditValid: preAudit.valid,
      postMigrationAuditValid: preAudit.valid,
      sourceCounts,
      postgresCountsAfter: {},
      errors,
      success: preAudit.valid,
    };
  }

  if (!isPostgresConfigured()) {
    throw new Error(
      'SUPABASE_DB_URL or DATABASE_URL is not configured. Set your Supabase/PostgreSQL connection string in .env before running migration.'
    );
  }

  await applyInitialMigration();
  await syncSnapshotToPostgres({
    organizations: data.organizations,
    users: data.users,
    refreshTokens: data.refreshTokens,
    agents: data.agents,
    tools: data.tools,
    agentPermissions: data.agentPermissions,
    securityPolicies: data.securityPolicies,
    actionRequests: data.actionRequests,
    approvals: data.approvals,
    auditLogs: data.auditLogs,
    checkpoints,
    attackScenarios: data.attackScenarios,
    attackRuns: data.attackRuns,
    incidents: data.incidents,
    notifications: data.notifications,
    behaviorMetrics: data.behaviorMetrics,
    securityScores: data.securityScores,
  });

  const postgresCountsAfter = await countPostgresRows();
  const hydrated = await hydrateFromPostgres();
  const postAudit = hydrated
    ? verifyAuditChain(hydrated.auditLogs, hydrated.checkpoints)
    : { valid: false, failureReason: 'Could not re-read migrated audit logs.' };

  if (!postAudit.valid) {
    errors.push(
      `Post-migration audit integrity check failed: ${postAudit.failureReason}`
    );
  }

  for (const [table, expectedMin] of Object.entries(sourceCounts)) {
    const actual = postgresCountsAfter[table] ?? 0;
    if (actual < expectedMin) {
      errors.push(
        `Row count mismatch for ${table}: expected at least ${expectedMin}, found ${actual}`
      );
    }
  }

  const report: MigrationReport = {
    executedAt: new Date().toISOString(),
    sourceFile: dbFile,
    preMigrationAuditValid: preAudit.valid,
    postMigrationAuditValid: postAudit.valid,
    sourceCounts,
    postgresCountsAfter,
    errors,
    success: errors.length === 0,
  };

  fs.writeFileSync(
    path.join(dataDir, 'migration-report.json'),
    JSON.stringify(report, null, 2),
    'utf8'
  );

  return report;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  runJsonToPostgresMigration({ dryRun: process.argv.includes('--dry-run') })
    .then(async (report) => {
      console.log(JSON.stringify(report, null, 2));
      await closeDatabasePool();
      process.exit(report.success ? 0 : 1);
    })
    .catch(async (err) => {
      console.error('Migration failed:', err.message);
      await closeDatabasePool();
      process.exit(1);
    });
}
