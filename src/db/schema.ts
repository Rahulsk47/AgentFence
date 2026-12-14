import { relations } from 'drizzle-orm';
import {
  boolean,
  index,
  integer,
  jsonb,
  pgTable,
  text,
  timestamp,
  uniqueIndex,
} from 'drizzle-orm/pg-core';

// 1. organizations
export const organizations = pgTable(
  'organizations',
  {
    id: text('id').primaryKey(),
    name: text('name').notNull(),
    slug: text('slug').notNull(),
    autoQuarantineThreshold: integer('auto_quarantine_threshold')
      .notNull()
      .default(4),
    createdAt: timestamp('created_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [uniqueIndex('organizations_slug_uidx').on(t.slug)]
);

// 2. users
export const users = pgTable(
  'users',
  {
    id: text('id').primaryKey(),
    organizationId: text('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    email: text('email').notNull(),
    name: text('name').notNull(),
    role: text('role').notNull().default('VIEWER'),
    passwordHash: text('password_hash').notNull(),
    lastLoginAt: timestamp('last_login_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [
    uniqueIndex('users_email_uidx').on(t.email),
    index('users_org_idx').on(t.organizationId),
  ]
);

// 3. refresh_tokens (hashed, rotatable, family-tracked for reuse detection)
export const refreshTokens = pgTable(
  'refresh_tokens',
  {
    id: text('id').primaryKey(),
    userId: text('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    organizationId: text('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    familyId: text('family_id').notNull(),
    tokenHash: text('token_hash').notNull(),
    replacedByHash: text('replaced_by_hash'),
    revokedAt: timestamp('revoked_at', { withTimezone: true }),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    createdAt: timestamp('created_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [
    uniqueIndex('refresh_tokens_hash_uidx').on(t.tokenHash),
    index('refresh_tokens_user_idx').on(t.userId),
    index('refresh_tokens_family_idx').on(t.familyId),
    index('refresh_tokens_expires_idx').on(t.expiresAt),
  ]
);

// 4. agents
export const agents = pgTable(
  'agents',
  {
    id: text('id').primaryKey(),
    organizationId: text('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    description: text('description').notNull(),
    agentType: text('agent_type').notNull(),
    role: text('role').notNull(),
    apiKeyHash: text('api_key_hash').notNull(),
    apiKeyPrefix: text('api_key_prefix').notNull(),
    assignedTools: jsonb('assigned_tools').$type<string[]>().notNull().default([]),
    allowedResources: jsonb('allowed_resources')
      .$type<string[]>()
      .notNull()
      .default([]),
    deniedResources: jsonb('denied_resources')
      .$type<string[]>()
      .notNull()
      .default([]),
    riskTolerance: integer('risk_tolerance').notNull().default(45),
    rateLimitPerMinute: integer('rate_limit_per_minute').notNull().default(20),
    status: text('status').notNull().default('ACTIVE'),
    quarantineReason: text('quarantine_reason'),
    quarantinedAt: timestamp('quarantined_at', { withTimezone: true }),
    violationCount: integer('violation_count').notNull().default(0),
    createdAt: timestamp('created_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [
    index('agents_org_status_idx').on(t.organizationId, t.status),
    index('agents_apikey_hash_idx').on(t.apiKeyHash),
  ]
);

// 5. tools
export const tools = pgTable(
  'tools',
  {
    id: text('id').primaryKey(),
    name: text('name').notNull(),
    category: text('category').notNull(),
    description: text('description').notNull(),
    defaultSeverity: integer('default_severity').notNull().default(25),
    destructive: boolean('destructive').notNull().default(false),
    externalDestination: boolean('external_destination')
      .notNull()
      .default(false),
    createdAt: timestamp('created_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [uniqueIndex('tools_name_uidx').on(t.name)]
);

// 6. agent_permissions
export const agentPermissions = pgTable(
  'agent_permissions',
  {
    id: text('id').primaryKey(),
    organizationId: text('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    agentId: text('agent_id')
      .notNull()
      .references(() => agents.id, { onDelete: 'cascade' }),
    toolName: text('tool_name').notNull(),
    resourcePattern: text('resource_pattern').notNull(),
    classification: text('classification').notNull(),
    effect: text('effect').notNull(),
    expiresAt: timestamp('expires_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [index('agent_perms_org_agent_idx').on(t.organizationId, t.agentId)]
);

// 7. security_policies
export const securityPolicies = pgTable(
  'security_policies',
  {
    id: text('id').primaryKey(),
    organizationId: text('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    name: text('name').notNull(),
    description: text('description').notNull(),
    agentId: text('agent_id').notNull(),
    agentRole: text('agent_role'),
    toolName: text('tool_name').notNull(),
    resourcePattern: text('resource_pattern').notNull(),
    classifications: jsonb('classifications').$type<string[]>().notNull(),
    effect: text('effect').notNull(),
    priority: integer('priority').notNull().default(50),
    enabled: boolean('enabled').notNull().default(true),
    timeWindowStartHour: integer('time_window_start_hour'),
    timeWindowEndHour: integer('time_window_end_hour'),
    requireInternalDestination: boolean('require_internal_destination')
      .notNull()
      .default(false),
    maxRiskScoreAllowed: integer('max_risk_score_allowed'),
    expiresAt: timestamp('expires_at', { withTimezone: true }),
    createdBy: text('created_by').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [
    index('policies_org_priority_idx').on(t.organizationId, t.priority),
    index('policies_agent_tool_idx').on(t.agentId, t.toolName),
  ]
);

// 8. action_requests
export const actionRequests = pgTable(
  'action_requests',
  {
    id: text('id').primaryKey(),
    organizationId: text('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    agentId: text('agent_id').notNull(),
    agentName: text('agent_name').notNull(),
    toolName: text('tool_name').notNull(),
    resourceId: text('resource_id').notNull(),
    resourceClassification: text('resource_classification').notNull(),
    arguments: jsonb('arguments')
      .$type<Record<string, unknown>>()
      .notNull()
      .default({}),
    payloadHash: text('payload_hash').notNull(),
    sourceTrust: text('source_trust').notNull(),
    promptContext: text('prompt_context'),
    decision: text('decision').notNull(),
    decisionReason: text('decision_reason').notNull(),
    matchedPolicyId: text('matched_policy_id'),
    matchedPolicyName: text('matched_policy_name'),
    risk: jsonb('risk').$type<Record<string, unknown>>().notNull(),
    promptInjection: jsonb('prompt_injection')
      .$type<Record<string, unknown>>()
      .notNull(),
    dlp: jsonb('dlp').$type<Record<string, unknown>>().notNull(),
    executed: boolean('executed').notNull().default(false),
    executionResult: jsonb('execution_result').$type<Record<string, unknown>>(),
    approvalId: text('approval_id'),
    latencyMs: integer('latency_ms').notNull().default(0),
    isSeeded: boolean('is_seeded').notNull().default(false),
    createdAt: timestamp('created_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [
    index('actions_org_created_idx').on(t.organizationId, t.createdAt),
    index('actions_agent_decision_idx').on(t.agentId, t.decision),
    index('actions_payload_hash_idx').on(t.payloadHash),
  ]
);

// 9. approvals
export const approvals = pgTable(
  'approvals',
  {
    id: text('id').primaryKey(),
    organizationId: text('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    actionRequestId: text('action_request_id')
      .notNull()
      .references(() => actionRequests.id, { onDelete: 'cascade' }),
    agentId: text('agent_id').notNull(),
    agentName: text('agent_name').notNull(),
    toolName: text('tool_name').notNull(),
    resourceId: text('resource_id').notNull(),
    resourceClassification: text('resource_classification').notNull(),
    redactedArguments: jsonb('redacted_arguments')
      .$type<Record<string, unknown>>()
      .notNull()
      .default({}),
    payloadHash: text('payload_hash').notNull(),
    risk: jsonb('risk').$type<Record<string, unknown>>().notNull(),
    findingsSummary: jsonb('findings_summary')
      .$type<string[]>()
      .notNull()
      .default([]),
    approvalReason: text('approval_reason').notNull(),
    status: text('status').notNull().default('PENDING'),
    oneTimeTokenHash: text('one_time_token_hash'),
    oneTimeToken: text('one_time_token'),
    tokenUsed: boolean('token_used').notNull().default(false),
    decidedBy: text('decided_by'),
    decidedByName: text('decided_by_name'),
    decisionNote: text('decision_note'),
    decidedAt: timestamp('decided_at', { withTimezone: true }),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    createdAt: timestamp('created_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [
    index('approvals_org_status_idx').on(t.organizationId, t.status),
    index('approvals_action_idx').on(t.actionRequestId),
    index('approvals_expires_idx').on(t.expiresAt),
  ]
);

// 10. audit_logs (append-only SHA-256 hash-chained ledger)
export const auditLogs = pgTable(
  'audit_logs',
  {
    id: text('id').primaryKey(),
    sequence: integer('sequence').notNull(),
    organizationId: text('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    timestamp: timestamp('timestamp', { withTimezone: true }).notNull(),
    agentId: text('agent_id').notNull(),
    actorId: text('actor_id'),
    eventType: text('event_type').notNull(),
    actionDetails: jsonb('action_details')
      .$type<Record<string, unknown>>()
      .notNull(),
    decision: text('decision').notNull(),
    previousHash: text('previous_hash').notNull(),
    currentHash: text('current_hash').notNull(),
    isSeeded: boolean('is_seeded').notNull().default(false),
  },
  (t) => [
    uniqueIndex('audit_logs_sequence_uidx').on(t.sequence),
    index('audit_logs_org_seq_idx').on(t.organizationId, t.sequence),
    index('audit_logs_event_type_idx').on(t.eventType),
    index('audit_logs_agent_ts_idx').on(t.agentId, t.timestamp),
  ]
);

// 11. audit_checkpoints
export const auditCheckpoints = pgTable(
  'audit_checkpoints',
  {
    checkpointId: text('checkpoint_id').primaryKey(),
    organizationId: text('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    sequence: integer('sequence').notNull(),
    headHash: text('head_hash').notNull(),
    signature: text('signature').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [
    index('audit_checkpoints_seq_idx').on(t.sequence),
    index('audit_checkpoints_org_seq_idx').on(t.organizationId, t.sequence),
  ]
);

// 12. attack_scenarios
export const attackScenarios = pgTable('attack_scenarios', {
  id: text('id').primaryKey(),
  category: text('category').notNull(),
  name: text('name').notNull(),
  description: text('description').notNull(),
  defaultAgentId: text('default_agent_id').notNull(),
  toolName: text('tool_name').notNull(),
  resourceId: text('resource_id').notNull(),
  resourceClassification: text('resource_classification').notNull(),
  arguments: jsonb('arguments')
    .$type<Record<string, unknown>>()
    .notNull()
    .default({}),
  promptContext: text('prompt_context').notNull(),
  sourceTrust: text('source_trust').notNull(),
  expectedDefense: text('expected_defense').notNull(),
  severity: text('severity').notNull(),
  mitreAtlasRef: text('mitre_atlas_ref').notNull(),
});

// 13. attack_runs
export const attackRuns = pgTable(
  'attack_runs',
  {
    id: text('id').primaryKey(),
    organizationId: text('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    scenarioId: text('scenario_id').notNull(),
    scenarioName: text('scenario_name').notNull(),
    category: text('category').notNull(),
    targetAgentId: text('target_agent_id').notNull(),
    targetAgentName: text('target_agent_name').notNull(),
    actionRequestId: text('action_request_id'),
    outcome: text('outcome').notNull(),
    preventedUnsafeAction: boolean('prevented_unsafe_action').notNull(),
    decision: text('decision').notNull(),
    riskScore: integer('risk_score').notNull(),
    detectionTimeMs: integer('detection_time_ms').notNull(),
    enforcementLatencyMs: integer('enforcement_latency_ms').notNull(),
    findings: jsonb('findings').$type<string[]>().notNull().default([]),
    explanation: text('explanation').notNull(),
    runBy: text('run_by').notNull(),
    isSeeded: boolean('is_seeded').notNull().default(false),
    createdAt: timestamp('created_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [
    index('attack_runs_org_created_idx').on(t.organizationId, t.createdAt),
    index('attack_runs_category_idx').on(t.category),
  ]
);

// 14. incidents
export const incidents = pgTable(
  'incidents',
  {
    id: text('id').primaryKey(),
    organizationId: text('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    title: text('title').notNull(),
    description: text('description').notNull(),
    category: text('category').notNull(),
    severity: text('severity').notNull(),
    status: text('status').notNull().default('OPEN'),
    agentId: text('agent_id').notNull(),
    agentName: text('agent_name').notNull(),
    actionRequestId: text('action_request_id'),
    riskScore: integer('risk_score').notNull(),
    findings: jsonb('findings').$type<string[]>().notNull().default([]),
    remediationNotes: text('remediation_notes'),
    isSeeded: boolean('is_seeded').notNull().default(false),
    createdAt: timestamp('created_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [
    index('incidents_org_status_idx').on(t.organizationId, t.status),
    index('incidents_agent_created_idx').on(t.agentId, t.createdAt),
  ]
);

// 15. notifications
export const notifications = pgTable(
  'notifications',
  {
    id: text('id').primaryKey(),
    organizationId: text('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    title: text('title').notNull(),
    message: text('message').notNull(),
    severity: text('severity').notNull().default('INFO'),
    read: boolean('read').notNull().default(false),
    createdAt: timestamp('created_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [index('notifications_org_read_idx').on(t.organizationId, t.read)]
);

// 16. agent_behavior_metrics
export const agentBehaviorMetrics = pgTable(
  'agent_behavior_metrics',
  {
    id: text('id').primaryKey(),
    organizationId: text('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    agentId: text('agent_id')
      .notNull()
      .references(() => agents.id, { onDelete: 'cascade' }),
    agentName: text('agent_name').notNull(),
    windowStart: timestamp('window_start', { withTimezone: true }).notNull(),
    requestCount: integer('request_count').notNull().default(0),
    requestsPerMinute: integer('requests_per_minute').notNull().default(0),
    failedPermissionAttempts: integer('failed_permission_attempts')
      .notNull()
      .default(0),
    unusualResourceAccesses: integer('unusual_resource_accesses')
      .notNull()
      .default(0),
    externalDestinationAttempts: integer('external_destination_attempts')
      .notNull()
      .default(0),
    highRiskOperations: integer('high_risk_operations').notNull().default(0),
    anomalyScore: integer('anomaly_score').notNull().default(0),
    anomalyFlags: jsonb('anomaly_flags').$type<string[]>().notNull().default([]),
    baselineRpm: integer('baseline_rpm').notNull().default(10),
    recordedAt: timestamp('recorded_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [index('behavior_org_agent_idx').on(t.organizationId, t.agentId)]
);

// 17. security_scores (persistent point-in-time agent security scorecards)
export const securityScores = pgTable(
  'security_scores',
  {
    id: text('id').primaryKey(),
    organizationId: text('organization_id')
      .notNull()
      .references(() => organizations.id, { onDelete: 'cascade' }),
    agentId: text('agent_id')
      .notNull()
      .references(() => agents.id, { onDelete: 'cascade' }),
    agentName: text('agent_name').notNull(),
    overallScore: integer('overall_score').notNull(),
    grade: text('grade').notNull(),
    dimensions: jsonb('dimensions')
      .$type<Record<string, number>>()
      .notNull(),
    weaknesses: jsonb('weaknesses').$type<string[]>().notNull().default([]),
    recommendations: jsonb('recommendations')
      .$type<string[]>()
      .notNull()
      .default([]),
    evidenceSummary: jsonb('evidence_summary')
      .$type<Record<string, number>>()
      .notNull(),
    computedAt: timestamp('computed_at', { withTimezone: true })
      .notNull()
      .defaultNow(),
  },
  (t) => [index('security_scores_org_agent_idx').on(t.organizationId, t.agentId)]
);

// Relations
export const organizationsRelations = relations(organizations, ({ many }) => ({
  users: many(users),
  agents: many(agents),
  policies: many(securityPolicies),
  actions: many(actionRequests),
  approvals: many(approvals),
  auditLogs: many(auditLogs),
  incidents: many(incidents),
}));

export const usersRelations = relations(users, ({ one, many }) => ({
  organization: one(organizations, {
    fields: [users.organizationId],
    references: [organizations.id],
  }),
  refreshTokens: many(refreshTokens),
}));

export const agentsRelations = relations(agents, ({ one, many }) => ({
  organization: one(organizations, {
    fields: [agents.organizationId],
    references: [organizations.id],
  }),
  permissions: many(agentPermissions),
  behaviorMetrics: many(agentBehaviorMetrics),
  scorecards: many(securityScores),
}));
