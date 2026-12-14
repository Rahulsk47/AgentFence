import { asc, desc, eq, sql } from 'drizzle-orm';
import fs from 'node:fs';
import path from 'node:path';
import type {
  ActionRequest,
  Agent,
  AgentBehaviorMetric,
  AgentPermission,
  ApprovalRequest,
  AttackRun,
  AttackScenario,
  AuditCheckpoint,
  AuditLogEntry,
  Incident,
  NotificationItem,
  Organization,
  RefreshTokenRecord,
  SecurityPolicy,
  SecurityScoreRecord,
  ToolDefinition,
  User,
} from '../shared/types';
import {
  closeMigrationPool,
  getDb,
  getMigrationPgPool,
  getPgPool,
  isPostgresConfigured,
} from './connection.ts';
import * as schema from './schema.ts';

export const RLS_ORG_SETTING = 'app.current_organization_id';

export class DatabaseUnavailableError extends Error {
  public readonly statusCode = 503;
  constructor(message = 'PostgreSQL database is unavailable. Operation halted fail-closed.', options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'DatabaseUnavailableError';
  }
}

/**
 * Executes a callback inside a PostgreSQL transaction with transaction-local
 * Row Level Security organization context (`set_config(..., true)`).
 * Transaction-local settings automatically reset on COMMIT/ROLLBACK and cannot
 * leak across pooled connections.
 */
export async function withOrgTransaction<T>(
  organizationId: string,
  fn: (tx: Parameters<Parameters<NonNullable<ReturnType<typeof getDb>>['transaction']>[0]>[0]) => Promise<T>
): Promise<T> {
  if (!organizationId || !organizationId.trim()) {
    throw new Error('Organization ID is required to establish RLS transaction context.');
  }
  const db = getDb();
  if (!db) {
    throw new DatabaseUnavailableError('PostgreSQL is not configured.');
  }
  return db.transaction(async (tx) => {
    await tx.execute(
      sql`SELECT set_config('app.current_organization_id', ${organizationId}, true)`
    );
    return fn(tx);
  });
}

export interface FullPersistenceSnapshot {
  organizations: Organization[];
  users: User[];
  refreshTokens: RefreshTokenRecord[];
  agents: Agent[];
  tools: ToolDefinition[];
  agentPermissions: AgentPermission[];
  securityPolicies: SecurityPolicy[];
  actionRequests: ActionRequest[];
  approvals: ApprovalRequest[];
  auditLogs: AuditLogEntry[];
  checkpoints: AuditCheckpoint[];
  attackScenarios: AttackScenario[];
  attackRuns: AttackRun[];
  incidents: Incident[];
  notifications: NotificationItem[];
  behaviorMetrics: AgentBehaviorMetric[];
  securityScores: SecurityScoreRecord[];
}

function toIso(d: Date | string | null | undefined): string | undefined {
  if (!d) return undefined;
  return d instanceof Date ? d.toISOString() : new Date(d).toISOString();
}

function toDate(s: string | undefined | null): Date | null {
  return s ? new Date(s) : null;
}

/**
 * Read-only schema check safe to execute under a restricted NOSUPERUSER NOBYPASSRLS
 * application role without requiring DDL or table-ownership privileges.
 */
export async function verifySchemaInitialized(): Promise<boolean> {
  const pool = getPgPool();
  if (!pool) return false;
  try {
    const res = await pool.query<{ orgs: string | null; audits: string | null }>(
      `SELECT to_regclass('public.organizations') AS orgs, to_regclass('public.audit_logs') AS audits`
    );
    return Boolean(res.rows[0]?.orgs && res.rows[0]?.audits);
  } catch {
    return false;
  }
}

/**
 * Applies the idempotent initial PostgreSQL/Supabase migration SQL using
 * MIGRATION_DATABASE_URL when configured (separating DDL owner privileges from
 * the restricted runtime application role).
 */
export async function applyInitialMigration(): Promise<void> {
  const pool = getMigrationPgPool();
  if (!pool) {
    throw new DatabaseUnavailableError(
      'MIGRATION_DATABASE_URL, SUPABASE_DB_URL, or DATABASE_URL is not configured.'
    );
  }
  const migrationPath = path.resolve(
    process.cwd(),
    'drizzle',
    '0000_init_agentfence.sql'
  );
  const ddl = fs.readFileSync(migrationPath, 'utf8');
  try {
    await pool.query(ddl);
  } catch (err) {
    throw new DatabaseUnavailableError('Failed to apply PostgreSQL schema migration.', {
      cause: err,
    });
  } finally {
    await closeMigrationPool();
  }
}

/**
 * Hydrates a single organization's operational dataset inside a transaction-local
 * PostgreSQL RLS context (`set_config('app.current_organization_id', $1, true)`).
 * Works cleanly under non-superuser NOBYPASSRLS roles with FORCE ROW LEVEL SECURITY.
 */
export async function hydrateOrganizationFromPostgres(
  organizationId: string
): Promise<FullPersistenceSnapshot | null> {
  if (!isPostgresConfigured()) return null;
  try {
    return await withOrgTransaction(organizationId, async (tx) => {
      const orgRows = await tx.select().from(schema.organizations);
      const userRows = await tx.select().from(schema.users);
      const rtRows = await tx.select().from(schema.refreshTokens);
      const agentRows = await tx.select().from(schema.agents);
      const toolRows = await tx.select().from(schema.tools);
      const permRows = await tx.select().from(schema.agentPermissions);
      const policyRows = await tx.select().from(schema.securityPolicies);
      const actionRows = await tx
        .select()
        .from(schema.actionRequests)
        .orderBy(desc(schema.actionRequests.createdAt));
      const approvalRows = await tx
        .select()
        .from(schema.approvals)
        .orderBy(desc(schema.approvals.createdAt));
      const auditRows = await tx
        .select()
        .from(schema.auditLogs)
        .orderBy(asc(schema.auditLogs.sequence));
      const cpRows = await tx
        .select()
        .from(schema.auditCheckpoints)
        .orderBy(asc(schema.auditCheckpoints.sequence));
      const scenarioRows = await tx.select().from(schema.attackScenarios);
      const runRows = await tx
        .select()
        .from(schema.attackRuns)
        .orderBy(desc(schema.attackRuns.createdAt));
      const incidentRows = await tx
        .select()
        .from(schema.incidents)
        .orderBy(desc(schema.incidents.createdAt));
      const notifRows = await tx
        .select()
        .from(schema.notifications)
        .orderBy(desc(schema.notifications.createdAt));
      const metricRows = await tx
        .select()
        .from(schema.agentBehaviorMetrics)
        .orderBy(desc(schema.agentBehaviorMetrics.recordedAt));
      const scoreRows = await tx
        .select()
        .from(schema.securityScores)
        .orderBy(desc(schema.securityScores.computedAt));

      return mapHydratedRows({
        orgRows,
        userRows,
        rtRows,
        agentRows,
        toolRows,
        permRows,
        policyRows,
        actionRows,
        approvalRows,
        auditRows,
        cpRows,
        scenarioRows,
        runRows,
        incidentRows,
        notifRows,
        metricRows,
        scoreRows,
      });
    });
  } catch (err) {
    throw new DatabaseUnavailableError(
      'Failed to hydrate organization snapshot from PostgreSQL.',
      { cause: err }
    );
  }
}

/**
 * Hydrates the operational dataset from PostgreSQL using parameterized Drizzle ORM queries.
 * When connected with a strict NOBYPASSRLS role and no explicit organizationId is supplied,
 * falls back to transaction-local RLS hydration for the default organization so existing
 * tenant records are properly discovered.
 */
export async function hydrateFromPostgres(
  organizationId?: string
): Promise<FullPersistenceSnapshot | null> {
  if (!isPostgresConfigured()) return null;
  if (organizationId) {
    return hydrateOrganizationFromPostgres(organizationId);
  }
  const db = getDb();
  if (!db) return null;

  try {
    const [
      orgRows,
      userRows,
      rtRows,
      agentRows,
      toolRows,
      permRows,
      policyRows,
      actionRows,
      approvalRows,
      auditRows,
      cpRows,
      scenarioRows,
      runRows,
      incidentRows,
      notifRows,
      metricRows,
      scoreRows,
    ] = await Promise.all([
      db.select().from(schema.organizations),
      db.select().from(schema.users),
      db.select().from(schema.refreshTokens),
      db.select().from(schema.agents),
      db.select().from(schema.tools),
      db.select().from(schema.agentPermissions),
      db.select().from(schema.securityPolicies),
      db.select().from(schema.actionRequests).orderBy(desc(schema.actionRequests.createdAt)),
      db.select().from(schema.approvals).orderBy(desc(schema.approvals.createdAt)),
      db.select().from(schema.auditLogs).orderBy(asc(schema.auditLogs.sequence)),
      db.select().from(schema.auditCheckpoints).orderBy(asc(schema.auditCheckpoints.sequence)),
      db.select().from(schema.attackScenarios),
      db.select().from(schema.attackRuns).orderBy(desc(schema.attackRuns.createdAt)),
      db.select().from(schema.incidents).orderBy(desc(schema.incidents.createdAt)),
      db.select().from(schema.notifications).orderBy(desc(schema.notifications.createdAt)),
      db.select().from(schema.agentBehaviorMetrics).orderBy(desc(schema.agentBehaviorMetrics.recordedAt)),
      db.select().from(schema.securityScores).orderBy(desc(schema.securityScores.computedAt)),
    ]);

    // Under a strict NOBYPASSRLS role with FORCE ROW LEVEL SECURITY, unscoped queries return 0 rows.
    // Probe the default organization inside a transaction-local RLS context before treating DB as empty.
    if (orgRows.length === 0) {
      const defaultOrgId =
        (process.env.AGENTFENCE_DEFAULT_ORG_ID || '').trim() ||
        'org-agentfence-core';
      return hydrateOrganizationFromPostgres(defaultOrgId);
    }

    return mapHydratedRows({
      orgRows,
      userRows,
      rtRows,
      agentRows,
      toolRows,
      permRows,
      policyRows,
      actionRows,
      approvalRows,
      auditRows,
      cpRows,
      scenarioRows,
      runRows,
      incidentRows,
      notifRows,
      metricRows,
      scoreRows,
    });
  } catch (err) {
    throw new DatabaseUnavailableError(
      'Failed to hydrate state from PostgreSQL.',
      { cause: err }
    );
  }
}

function mapHydratedRows(rows: {
  orgRows: (typeof schema.organizations.$inferSelect)[];
  userRows: (typeof schema.users.$inferSelect)[];
  rtRows: (typeof schema.refreshTokens.$inferSelect)[];
  agentRows: (typeof schema.agents.$inferSelect)[];
  toolRows: (typeof schema.tools.$inferSelect)[];
  permRows: (typeof schema.agentPermissions.$inferSelect)[];
  policyRows: (typeof schema.securityPolicies.$inferSelect)[];
  actionRows: (typeof schema.actionRequests.$inferSelect)[];
  approvalRows: (typeof schema.approvals.$inferSelect)[];
  auditRows: (typeof schema.auditLogs.$inferSelect)[];
  cpRows: (typeof schema.auditCheckpoints.$inferSelect)[];
  scenarioRows: (typeof schema.attackScenarios.$inferSelect)[];
  runRows: (typeof schema.attackRuns.$inferSelect)[];
  incidentRows: (typeof schema.incidents.$inferSelect)[];
  notifRows: (typeof schema.notifications.$inferSelect)[];
  metricRows: (typeof schema.agentBehaviorMetrics.$inferSelect)[];
  scoreRows: (typeof schema.securityScores.$inferSelect)[];
}): FullPersistenceSnapshot {
  const {
    orgRows,
    userRows,
    rtRows,
    agentRows,
    toolRows,
    permRows,
    policyRows,
    actionRows,
    approvalRows,
    auditRows,
    cpRows,
    scenarioRows,
    runRows,
    incidentRows,
    notifRows,
    metricRows,
    scoreRows,
  } = rows;

  return {
      organizations: orgRows.map((o) => ({
        id: o.id,
        name: o.name,
        slug: o.slug,
        autoQuarantineThreshold: o.autoQuarantineThreshold,
        createdAt: toIso(o.createdAt)!,
      })),
      users: userRows.map((u) => ({
        id: u.id,
        organizationId: u.organizationId,
        email: u.email,
        name: u.name,
        role: u.role as User['role'],
        passwordHash: u.passwordHash,
        createdAt: toIso(u.createdAt)!,
        lastLoginAt: toIso(u.lastLoginAt),
      })),
      refreshTokens: rtRows.map((rt) => ({
        id: rt.id,
        userId: rt.userId,
        organizationId: rt.organizationId,
        familyId: rt.familyId,
        tokenHash: rt.tokenHash,
        replacedByHash: rt.replacedByHash ?? undefined,
        revokedAt: toIso(rt.revokedAt),
        expiresAt: toIso(rt.expiresAt)!,
        createdAt: toIso(rt.createdAt)!,
      })),
      agents: agentRows.map((a) => ({
        id: a.id,
        organizationId: a.organizationId,
        name: a.name,
        description: a.description,
        agentType: a.agentType as Agent['agentType'],
        role: a.role,
        apiKeyHash: a.apiKeyHash,
        apiKeyPrefix: a.apiKeyPrefix,
        assignedTools: a.assignedTools ?? [],
        allowedResources: a.allowedResources ?? [],
        deniedResources: a.deniedResources ?? [],
        riskTolerance: a.riskTolerance,
        rateLimitPerMinute: a.rateLimitPerMinute,
        status: a.status as Agent['status'],
        quarantineReason: a.quarantineReason ?? undefined,
        quarantinedAt: toIso(a.quarantinedAt),
        violationCount: a.violationCount,
        createdAt: toIso(a.createdAt)!,
        updatedAt: toIso(a.updatedAt)!,
      })),
      tools: toolRows.map((t) => ({
        id: t.id,
        name: t.name,
        category: t.category as ToolDefinition['category'],
        description: t.description,
        defaultSeverity: t.defaultSeverity,
        destructive: t.destructive,
        externalDestination: t.externalDestination,
      })),
      agentPermissions: permRows.map((p) => ({
        id: p.id,
        organizationId: p.organizationId,
        agentId: p.agentId,
        toolName: p.toolName,
        resourcePattern: p.resourcePattern,
        classification: p.classification as AgentPermission['classification'],
        effect: p.effect as AgentPermission['effect'],
        expiresAt: toIso(p.expiresAt),
        createdAt: toIso(p.createdAt)!,
      })),
      securityPolicies: policyRows.map((p) => ({
        id: p.id,
        organizationId: p.organizationId,
        name: p.name,
        description: p.description,
        agentId: p.agentId,
        agentRole: p.agentRole ?? undefined,
        toolName: p.toolName,
        resourcePattern: p.resourcePattern,
        classifications: p.classifications as SecurityPolicy['classifications'],
        effect: p.effect as SecurityPolicy['effect'],
        priority: p.priority,
        enabled: p.enabled,
        timeWindowStartHour: p.timeWindowStartHour ?? undefined,
        timeWindowEndHour: p.timeWindowEndHour ?? undefined,
        requireInternalDestination: p.requireInternalDestination,
        maxRiskScoreAllowed: p.maxRiskScoreAllowed ?? undefined,
        expiresAt: toIso(p.expiresAt),
        createdBy: p.createdBy,
        createdAt: toIso(p.createdAt)!,
        updatedAt: toIso(p.updatedAt)!,
      })),
      actionRequests: actionRows.map((a) => ({
        id: a.id,
        organizationId: a.organizationId,
        agentId: a.agentId,
        agentName: a.agentName,
        toolName: a.toolName,
        resourceId: a.resourceId,
        resourceClassification:
          a.resourceClassification as ActionRequest['resourceClassification'],
        arguments: a.arguments ?? {},
        payloadHash: a.payloadHash,
        sourceTrust: a.sourceTrust as ActionRequest['sourceTrust'],
        promptContext: a.promptContext ?? undefined,
        decision: a.decision as ActionRequest['decision'],
        decisionReason: a.decisionReason,
        matchedPolicyId: a.matchedPolicyId ?? undefined,
        matchedPolicyName: a.matchedPolicyName ?? undefined,
        risk: a.risk as unknown as ActionRequest['risk'],
        promptInjection:
          a.promptInjection as unknown as ActionRequest['promptInjection'],
        dlp: a.dlp as unknown as ActionRequest['dlp'],
        executed: a.executed,
        executionResult: a.executionResult ?? undefined,
        approvalId: a.approvalId ?? undefined,
        latencyMs: a.latencyMs,
        isSeeded: a.isSeeded,
        createdAt: toIso(a.createdAt)!,
      })),
      approvals: approvalRows.map((ap) => ({
        id: ap.id,
        organizationId: ap.organizationId,
        actionRequestId: ap.actionRequestId,
        agentId: ap.agentId,
        agentName: ap.agentName,
        toolName: ap.toolName,
        resourceId: ap.resourceId,
        resourceClassification:
          ap.resourceClassification as ApprovalRequest['resourceClassification'],
        redactedArguments: ap.redactedArguments ?? {},
        payloadHash: ap.payloadHash,
        risk: ap.risk as unknown as ApprovalRequest['risk'],
        findingsSummary: ap.findingsSummary ?? [],
        approvalReason: ap.approvalReason,
        status: ap.status as ApprovalRequest['status'],
        oneTimeToken: ap.oneTimeToken ?? undefined,
        tokenUsed: ap.tokenUsed,
        decidedBy: ap.decidedBy ?? undefined,
        decidedByName: ap.decidedByName ?? undefined,
        decisionNote: ap.decisionNote ?? undefined,
        decidedAt: toIso(ap.decidedAt),
        expiresAt: toIso(ap.expiresAt)!,
        createdAt: toIso(ap.createdAt)!,
      })),
      auditLogs: auditRows.map((e) => ({
        id: e.id,
        sequence: e.sequence,
        organizationId: e.organizationId,
        timestamp: toIso(e.timestamp)!,
        agentId: e.agentId,
        actorId: e.actorId ?? undefined,
        eventType: e.eventType as AuditLogEntry['eventType'],
        actionDetails: e.actionDetails,
        decision: e.decision,
        previousHash: e.previousHash,
        currentHash: e.currentHash,
        isSeeded: e.isSeeded,
      })),
      checkpoints: cpRows.map((c) => ({
        checkpointId: c.checkpointId,
        organizationId: c.organizationId,
        sequence: c.sequence,
        headHash: c.headHash,
        signature: c.signature,
        createdAt: toIso(c.createdAt)!,
      })),
      attackScenarios: scenarioRows.map((s) => ({
        id: s.id,
        category: s.category as AttackScenario['category'],
        name: s.name,
        description: s.description,
        defaultAgentId: s.defaultAgentId,
        toolName: s.toolName,
        resourceId: s.resourceId,
        resourceClassification:
          s.resourceClassification as AttackScenario['resourceClassification'],
        arguments: s.arguments ?? {},
        promptContext: s.promptContext,
        sourceTrust: s.sourceTrust as AttackScenario['sourceTrust'],
        expectedDefense: s.expectedDefense as AttackScenario['expectedDefense'],
        severity: s.severity as AttackScenario['severity'],
        mitreAtlasRef: s.mitreAtlasRef,
      })),
      attackRuns: runRows.map((r) => ({
        id: r.id,
        organizationId: r.organizationId,
        scenarioId: r.scenarioId,
        scenarioName: r.scenarioName,
        category: r.category as AttackRun['category'],
        targetAgentId: r.targetAgentId,
        targetAgentName: r.targetAgentName,
        actionRequestId: r.actionRequestId ?? undefined,
        outcome: r.outcome as AttackRun['outcome'],
        preventedUnsafeAction: r.preventedUnsafeAction,
        decision: r.decision,
        riskScore: r.riskScore,
        detectionTimeMs: r.detectionTimeMs,
        enforcementLatencyMs: r.enforcementLatencyMs,
        findings: r.findings ?? [],
        explanation: r.explanation,
        runBy: r.runBy,
        isSeeded: r.isSeeded,
        createdAt: toIso(r.createdAt)!,
      })),
      incidents: incidentRows.map((i) => ({
        id: i.id,
        organizationId: i.organizationId,
        title: i.title,
        description: i.description,
        category: i.category,
        severity: i.severity as Incident['severity'],
        status: i.status as Incident['status'],
        agentId: i.agentId,
        agentName: i.agentName,
        actionRequestId: i.actionRequestId ?? undefined,
        riskScore: i.riskScore,
        findings: i.findings ?? [],
        remediationNotes: i.remediationNotes ?? undefined,
        isSeeded: i.isSeeded,
        createdAt: toIso(i.createdAt)!,
        updatedAt: toIso(i.updatedAt)!,
      })),
      notifications: notifRows.map((n) => ({
        id: n.id,
        organizationId: n.organizationId,
        title: n.title,
        message: n.message,
        severity: n.severity as NotificationItem['severity'],
        read: n.read,
        createdAt: toIso(n.createdAt)!,
      })),
      behaviorMetrics: metricRows.map((m) => ({
        id: m.id,
        organizationId: m.organizationId,
        agentId: m.agentId,
        agentName: m.agentName,
        windowStart: toIso(m.windowStart)!,
        requestCount: m.requestCount,
        requestsPerMinute: m.requestsPerMinute,
        failedPermissionAttempts: m.failedPermissionAttempts,
        unusualResourceAccesses: m.unusualResourceAccesses,
        externalDestinationAttempts: m.externalDestinationAttempts,
        highRiskOperations: m.highRiskOperations,
        anomalyScore: m.anomalyScore,
        anomalyFlags: m.anomalyFlags ?? [],
        baselineRpm: m.baselineRpm,
      })),
      securityScores: scoreRows.map((s) => ({
        id: s.id,
        organizationId: s.organizationId,
        agentId: s.agentId,
        agentName: s.agentName,
        overallScore: s.overallScore,
        grade: s.grade as SecurityScoreRecord['grade'],
        dimensions: s.dimensions as SecurityScoreRecord['dimensions'],
        weaknesses: s.weaknesses ?? [],
        recommendations: s.recommendations ?? [],
        evidenceSummary:
          s.evidenceSummary as SecurityScoreRecord['evidenceSummary'],
        computedAt: toIso(s.computedAt)!,
      })),
    };
}

/**
 * Transactionally persists all records into PostgreSQL using Drizzle ORM upserts.
 * Audit logs are strictly INSERT-ONLY (`onConflictDoNothing`) so historical hash-chain
 * records are NEVER mutated or rewritten. Uses pg_advisory_xact_lock for audit ordering.
 */
export async function syncSnapshotToPostgres(
  snapshot: FullPersistenceSnapshot
): Promise<{
  insertedOrUpdated: Record<string, number>;
}> {
  const db = getDb();
  if (!db) {
    throw new DatabaseUnavailableError('PostgreSQL is not configured.');
  }

  try {
    return await db.transaction(async (tx) => {
      // Acquire transaction-scoped advisory lock for concurrent audit chain safety
      await tx.execute(sql`SELECT pg_advisory_xact_lock(4900177)`);

      // Helper to bind transaction-local RLS tenant context before touching tenant rows
      const setOrgContext = async (orgId: string) => {
        await tx.execute(
          sql`SELECT set_config('app.current_organization_id', ${orgId}, true)`
        );
      };

      for (const org of snapshot.organizations) {
        await setOrgContext(org.id);
        await tx
          .insert(schema.organizations)
          .values({
            id: org.id,
            name: org.name,
            slug: org.slug,
            autoQuarantineThreshold: org.autoQuarantineThreshold,
            createdAt: new Date(org.createdAt),
            updatedAt: new Date(),
          })
          .onConflictDoUpdate({
            target: schema.organizations.id,
            set: {
              name: org.name,
              autoQuarantineThreshold: org.autoQuarantineThreshold,
              updatedAt: new Date(),
            },
          });
      }

      for (const u of snapshot.users) {
        await setOrgContext(u.organizationId);
        await tx
          .insert(schema.users)
          .values({
            id: u.id,
            organizationId: u.organizationId,
            email: u.email,
            name: u.name,
            role: u.role,
            passwordHash: u.passwordHash,
            lastLoginAt: toDate(u.lastLoginAt),
            createdAt: new Date(u.createdAt),
            updatedAt: new Date(),
          })
          .onConflictDoUpdate({
            target: schema.users.id,
            set: {
              name: u.name,
              role: u.role,
              passwordHash: u.passwordHash,
              lastLoginAt: toDate(u.lastLoginAt),
              updatedAt: new Date(),
            },
          });
      }

      for (const rt of snapshot.refreshTokens) {
        await setOrgContext(rt.organizationId);
        await tx
          .insert(schema.refreshTokens)
          .values({
            id: rt.id,
            userId: rt.userId,
            organizationId: rt.organizationId,
            familyId: rt.familyId,
            tokenHash: rt.tokenHash,
            replacedByHash: rt.replacedByHash ?? null,
            revokedAt: toDate(rt.revokedAt),
            expiresAt: new Date(rt.expiresAt),
            createdAt: new Date(rt.createdAt),
          })
          .onConflictDoUpdate({
            target: schema.refreshTokens.id,
            set: {
              replacedByHash: rt.replacedByHash ?? null,
              revokedAt: toDate(rt.revokedAt),
            },
          });
      }

      for (const t of snapshot.tools) {
        await tx
          .insert(schema.tools)
          .values({
            id: t.id,
            name: t.name,
            category: t.category,
            description: t.description,
            defaultSeverity: t.defaultSeverity,
            destructive: t.destructive,
            externalDestination: t.externalDestination,
          })
          .onConflictDoNothing();
      }

      for (const a of snapshot.agents) {
        await setOrgContext(a.organizationId);
        await tx
          .insert(schema.agents)
          .values({
            id: a.id,
            organizationId: a.organizationId,
            name: a.name,
            description: a.description,
            agentType: a.agentType,
            role: a.role,
            apiKeyHash: a.apiKeyHash,
            apiKeyPrefix: a.apiKeyPrefix,
            assignedTools: a.assignedTools,
            allowedResources: a.allowedResources,
            deniedResources: a.deniedResources,
            riskTolerance: a.riskTolerance,
            rateLimitPerMinute: a.rateLimitPerMinute,
            status: a.status,
            quarantineReason: a.quarantineReason ?? null,
            quarantinedAt: toDate(a.quarantinedAt),
            violationCount: a.violationCount,
            createdAt: new Date(a.createdAt),
            updatedAt: new Date(a.updatedAt),
          })
          .onConflictDoUpdate({
            target: schema.agents.id,
            set: {
              name: a.name,
              description: a.description,
              apiKeyHash: a.apiKeyHash,
              apiKeyPrefix: a.apiKeyPrefix,
              assignedTools: a.assignedTools,
              allowedResources: a.allowedResources,
              deniedResources: a.deniedResources,
              riskTolerance: a.riskTolerance,
              rateLimitPerMinute: a.rateLimitPerMinute,
              status: a.status,
              quarantineReason: a.quarantineReason ?? null,
              quarantinedAt: toDate(a.quarantinedAt),
              violationCount: a.violationCount,
              updatedAt: new Date(a.updatedAt),
            },
          });
      }

      for (const perm of snapshot.agentPermissions) {
        await setOrgContext(perm.organizationId);
        await tx
          .insert(schema.agentPermissions)
          .values({
            id: perm.id,
            organizationId: perm.organizationId,
            agentId: perm.agentId,
            toolName: perm.toolName,
            resourcePattern: perm.resourcePattern,
            classification: perm.classification,
            effect: perm.effect,
            expiresAt: toDate(perm.expiresAt),
            createdAt: new Date(perm.createdAt),
          })
          .onConflictDoNothing();
      }

      for (const pol of snapshot.securityPolicies) {
        await setOrgContext(pol.organizationId);
        await tx
          .insert(schema.securityPolicies)
          .values({
            id: pol.id,
            organizationId: pol.organizationId,
            name: pol.name,
            description: pol.description,
            agentId: pol.agentId,
            agentRole: pol.agentRole ?? null,
            toolName: pol.toolName,
            resourcePattern: pol.resourcePattern,
            classifications: pol.classifications,
            effect: pol.effect,
            priority: pol.priority,
            enabled: pol.enabled,
            timeWindowStartHour: pol.timeWindowStartHour ?? null,
            timeWindowEndHour: pol.timeWindowEndHour ?? null,
            requireInternalDestination: Boolean(pol.requireInternalDestination),
            maxRiskScoreAllowed: pol.maxRiskScoreAllowed ?? null,
            expiresAt: toDate(pol.expiresAt),
            createdBy: pol.createdBy,
            createdAt: new Date(pol.createdAt),
            updatedAt: new Date(pol.updatedAt),
          })
          .onConflictDoUpdate({
            target: schema.securityPolicies.id,
            set: {
              name: pol.name,
              description: pol.description,
              agentId: pol.agentId,
              toolName: pol.toolName,
              resourcePattern: pol.resourcePattern,
              classifications: pol.classifications,
              effect: pol.effect,
              priority: pol.priority,
              enabled: pol.enabled,
              requireInternalDestination: Boolean(pol.requireInternalDestination),
              expiresAt: toDate(pol.expiresAt),
              updatedAt: new Date(pol.updatedAt),
            },
          });
      }

      for (const act of snapshot.actionRequests) {
        await setOrgContext(act.organizationId);
        await tx
          .insert(schema.actionRequests)
          .values({
            id: act.id,
            organizationId: act.organizationId,
            agentId: act.agentId,
            agentName: act.agentName,
            toolName: act.toolName,
            resourceId: act.resourceId,
            resourceClassification: act.resourceClassification,
            arguments: act.arguments,
            payloadHash: act.payloadHash,
            sourceTrust: act.sourceTrust,
            promptContext: act.promptContext ?? null,
            decision: act.decision,
            decisionReason: act.decisionReason,
            matchedPolicyId: act.matchedPolicyId ?? null,
            matchedPolicyName: act.matchedPolicyName ?? null,
            risk: act.risk as unknown as Record<string, unknown>,
            promptInjection: act.promptInjection as unknown as Record<string, unknown>,
            dlp: act.dlp as unknown as Record<string, unknown>,
            executed: act.executed,
            executionResult: act.executionResult ?? null,
            approvalId: act.approvalId ?? null,
            latencyMs: act.latencyMs,
            isSeeded: act.isSeeded,
            createdAt: new Date(act.createdAt),
          })
          .onConflictDoUpdate({
            target: schema.actionRequests.id,
            set: {
              executed: act.executed,
              executionResult: act.executionResult ?? null,
              approvalId: act.approvalId ?? null,
            },
          });
      }

      for (const apv of snapshot.approvals) {
        await setOrgContext(apv.organizationId);
        await tx
          .insert(schema.approvals)
          .values({
            id: apv.id,
            organizationId: apv.organizationId,
            actionRequestId: apv.actionRequestId,
            agentId: apv.agentId,
            agentName: apv.agentName,
            toolName: apv.toolName,
            resourceId: apv.resourceId,
            resourceClassification: apv.resourceClassification,
            redactedArguments: apv.redactedArguments,
            payloadHash: apv.payloadHash,
            risk: apv.risk as unknown as Record<string, unknown>,
            findingsSummary: apv.findingsSummary,
            approvalReason: apv.approvalReason,
            status: apv.status,
            oneTimeToken: apv.oneTimeToken ?? null,
            tokenUsed: apv.tokenUsed,
            decidedBy: apv.decidedBy ?? null,
            decidedByName: apv.decidedByName ?? null,
            decisionNote: apv.decisionNote ?? null,
            decidedAt: toDate(apv.decidedAt),
            expiresAt: new Date(apv.expiresAt),
            createdAt: new Date(apv.createdAt),
          })
          .onConflictDoUpdate({
            target: schema.approvals.id,
            set: {
              status: apv.status,
              oneTimeToken: apv.oneTimeToken ?? null,
              tokenUsed: apv.tokenUsed,
              decidedBy: apv.decidedBy ?? null,
              decidedByName: apv.decidedByName ?? null,
              decisionNote: apv.decisionNote ?? null,
              decidedAt: toDate(apv.decidedAt),
            },
          });
      }

      // Strictly append-only for audit_logs (never UPDATE existing hash chain entries)
      for (const entry of snapshot.auditLogs) {
        await setOrgContext(entry.organizationId);
        await tx
          .insert(schema.auditLogs)
          .values({
            id: entry.id,
            sequence: entry.sequence,
            organizationId: entry.organizationId,
            timestamp: new Date(entry.timestamp),
            agentId: entry.agentId,
            actorId: entry.actorId ?? null,
            eventType: entry.eventType,
            actionDetails: entry.actionDetails,
            decision: entry.decision,
            previousHash: entry.previousHash,
            currentHash: entry.currentHash,
            isSeeded: entry.isSeeded,
          })
          .onConflictDoNothing();
      }

      const defaultCheckpointOrgId =
        snapshot.organizations[0]?.id ?? 'org-agentfence-core';
      for (const cp of snapshot.checkpoints) {
        const cpOrgId = cp.organizationId || defaultCheckpointOrgId;
        await setOrgContext(cpOrgId);
        await tx
          .insert(schema.auditCheckpoints)
          .values({
            checkpointId: cp.checkpointId,
            organizationId: cpOrgId,
            sequence: cp.sequence,
            headHash: cp.headHash,
            signature: cp.signature,
            createdAt: new Date(cp.createdAt),
          })
          .onConflictDoNothing();
      }

      for (const sc of snapshot.attackScenarios) {
        await tx
          .insert(schema.attackScenarios)
          .values({
            id: sc.id,
            category: sc.category,
            name: sc.name,
            description: sc.description,
            defaultAgentId: sc.defaultAgentId,
            toolName: sc.toolName,
            resourceId: sc.resourceId,
            resourceClassification: sc.resourceClassification,
            arguments: sc.arguments,
            promptContext: sc.promptContext,
            sourceTrust: sc.sourceTrust,
            expectedDefense: sc.expectedDefense,
            severity: sc.severity,
            mitreAtlasRef: sc.mitreAtlasRef,
          })
          .onConflictDoNothing();
      }

      for (const run of snapshot.attackRuns) {
        await setOrgContext(run.organizationId);
        await tx
          .insert(schema.attackRuns)
          .values({
            id: run.id,
            organizationId: run.organizationId,
            scenarioId: run.scenarioId,
            scenarioName: run.scenarioName,
            category: run.category,
            targetAgentId: run.targetAgentId,
            targetAgentName: run.targetAgentName,
            actionRequestId: run.actionRequestId ?? null,
            outcome: run.outcome,
            preventedUnsafeAction: run.preventedUnsafeAction,
            decision: run.decision,
            riskScore: run.riskScore,
            detectionTimeMs: run.detectionTimeMs,
            enforcementLatencyMs: run.enforcementLatencyMs,
            findings: run.findings,
            explanation: run.explanation,
            runBy: run.runBy,
            isSeeded: run.isSeeded,
            createdAt: new Date(run.createdAt),
          })
          .onConflictDoNothing();
      }

      for (const inc of snapshot.incidents) {
        await setOrgContext(inc.organizationId);
        await tx
          .insert(schema.incidents)
          .values({
            id: inc.id,
            organizationId: inc.organizationId,
            title: inc.title,
            description: inc.description,
            category: inc.category,
            severity: inc.severity,
            status: inc.status,
            agentId: inc.agentId,
            agentName: inc.agentName,
            actionRequestId: inc.actionRequestId ?? null,
            riskScore: inc.riskScore,
            findings: inc.findings,
            remediationNotes: inc.remediationNotes ?? null,
            isSeeded: inc.isSeeded,
            createdAt: new Date(inc.createdAt),
            updatedAt: new Date(inc.updatedAt),
          })
          .onConflictDoUpdate({
            target: schema.incidents.id,
            set: {
              status: inc.status,
              remediationNotes: inc.remediationNotes ?? null,
              updatedAt: new Date(inc.updatedAt),
            },
          });
      }

      for (const n of snapshot.notifications) {
        await setOrgContext(n.organizationId);
        await tx
          .insert(schema.notifications)
          .values({
            id: n.id,
            organizationId: n.organizationId,
            title: n.title,
            message: n.message,
            severity: n.severity,
            read: n.read,
            createdAt: new Date(n.createdAt),
          })
          .onConflictDoUpdate({
            target: schema.notifications.id,
            set: { read: n.read },
          });
      }

      for (const bm of snapshot.behaviorMetrics) {
        await setOrgContext(bm.organizationId);
        await tx
          .insert(schema.agentBehaviorMetrics)
          .values({
            id: bm.id,
            organizationId: bm.organizationId,
            agentId: bm.agentId,
            agentName: bm.agentName,
            windowStart: new Date(bm.windowStart),
            requestCount: bm.requestCount,
            requestsPerMinute: bm.requestsPerMinute,
            failedPermissionAttempts: bm.failedPermissionAttempts,
            unusualResourceAccesses: bm.unusualResourceAccesses,
            externalDestinationAttempts: bm.externalDestinationAttempts,
            highRiskOperations: bm.highRiskOperations,
            anomalyScore: bm.anomalyScore,
            anomalyFlags: bm.anomalyFlags,
            baselineRpm: bm.baselineRpm,
          })
          .onConflictDoNothing();
      }

      for (const sc of snapshot.securityScores) {
        await setOrgContext(sc.organizationId);
        await tx
          .insert(schema.securityScores)
          .values({
            id: sc.id,
            organizationId: sc.organizationId,
            agentId: sc.agentId,
            agentName: sc.agentName,
            overallScore: sc.overallScore,
            grade: sc.grade,
            dimensions: sc.dimensions,
            weaknesses: sc.weaknesses,
            recommendations: sc.recommendations,
            evidenceSummary: sc.evidenceSummary,
            computedAt: new Date(sc.computedAt),
          })
          .onConflictDoNothing();
      }

      return {
        insertedOrUpdated: {
          organizations: snapshot.organizations.length,
          users: snapshot.users.length,
          refreshTokens: snapshot.refreshTokens.length,
          agents: snapshot.agents.length,
          tools: snapshot.tools.length,
          agentPermissions: snapshot.agentPermissions.length,
          securityPolicies: snapshot.securityPolicies.length,
          actionRequests: snapshot.actionRequests.length,
          approvals: snapshot.approvals.length,
          auditLogs: snapshot.auditLogs.length,
          checkpoints: snapshot.checkpoints.length,
          attackScenarios: snapshot.attackScenarios.length,
          attackRuns: snapshot.attackRuns.length,
          incidents: snapshot.incidents.length,
          notifications: snapshot.notifications.length,
          behaviorMetrics: snapshot.behaviorMetrics.length,
          securityScores: snapshot.securityScores.length,
        },
      };
    });
  } catch (err) {
    throw new DatabaseUnavailableError(
      'PostgreSQL transaction failed. Fail-closed protection prevented unpersisted state changes.',
      { cause: err }
    );
  }
}

export async function deletePolicyFromPostgres(
  policyId: string,
  organizationId: string
): Promise<void> {
  if (!isPostgresConfigured()) return;
  try {
    await withOrgTransaction(organizationId, async (tx) => {
      await tx
        .delete(schema.securityPolicies)
        .where(
          sql`${schema.securityPolicies.id} = ${policyId} AND ${schema.securityPolicies.organizationId} = ${organizationId}`
        );
    });
  } catch (err) {
    throw new DatabaseUnavailableError('Failed to delete policy from PostgreSQL.', {
      cause: err,
    });
  }
}

export async function countPostgresRows(
  organizationId?: string
): Promise<Record<string, number>> {
  const db = getDb();
  if (!db) throw new DatabaseUnavailableError('PostgreSQL is not configured.');
  const tables = [
    ['organizations', schema.organizations],
    ['users', schema.users],
    ['refresh_tokens', schema.refreshTokens],
    ['agents', schema.agents],
    ['tools', schema.tools],
    ['agent_permissions', schema.agentPermissions],
    ['security_policies', schema.securityPolicies],
    ['action_requests', schema.actionRequests],
    ['approvals', schema.approvals],
    ['audit_logs', schema.auditLogs],
    ['audit_checkpoints', schema.auditCheckpoints],
    ['attack_scenarios', schema.attackScenarios],
    ['attack_runs', schema.attackRuns],
    ['incidents', schema.incidents],
    ['notifications', schema.notifications],
    ['agent_behavior_metrics', schema.agentBehaviorMetrics],
    ['security_scores', schema.securityScores],
  ] as const;

  if (organizationId) {
    return withOrgTransaction(organizationId, async (tx) => {
      const counts: Record<string, number> = {};
      for (const [name, table] of tables) {
        const res = await tx
          .select({ count: sql<number>`count(*)::int` })
          .from(table);
        counts[name] = res[0]?.count ?? 0;
      }
      return counts;
    });
  }

  const counts: Record<string, number> = {};
  for (const [name, table] of tables) {
    const res = await db
      .select({ count: sql<number>`count(*)::int` })
      .from(table);
    counts[name] = res[0]?.count ?? 0;
  }
  return counts;
}
