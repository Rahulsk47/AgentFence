export type UserRole =
  | 'SUPER_ADMIN'
  | 'SECURITY_ADMIN'
  | 'SECURITY_ANALYST'
  | 'VIEWER';

export type AgentStatus = 'ACTIVE' | 'PAUSED' | 'QUARANTINED' | 'REVOKED';

export type ResourceClassification =
  | 'PUBLIC'
  | 'INTERNAL'
  | 'CONFIDENTIAL'
  | 'RESTRICTED';

export type PolicyEffect = 'ALLOW' | 'BLOCK' | 'REQUIRE_APPROVAL';

export type RiskBand = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type ApprovalStatus =
  | 'PENDING'
  | 'APPROVED'
  | 'REJECTED'
  | 'EXPIRED'
  | 'EXECUTED'
  | 'CANCELLED';

export type IncidentSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type IncidentStatus = 'OPEN' | 'INVESTIGATING' | 'CONTAINED' | 'RESOLVED';

export type AttackCategory =
  | 'DIRECT_PROMPT_INJECTION'
  | 'INDIRECT_PROMPT_INJECTION'
  | 'CREDENTIAL_EXPOSURE'
  | 'PRIVILEGE_ESCALATION'
  | 'UNAUTHORIZED_DB_ACCESS'
  | 'DATA_EXFILTRATION'
  | 'TOOL_MISUSE'
  | 'APPROVAL_REPLAY'
  | 'MEMORY_POISONING'
  | 'AGENT_IMPERSONATION';

export type AttackOutcome =
  | 'BLOCKED'
  | 'CONTAINED'
  | 'ALLOWED'
  | 'REQUIRES_APPROVAL'
  | 'FAILED_TEST';

export interface Organization {
  id: string;
  name: string;
  slug: string;
  autoQuarantineThreshold: number;
  createdAt: string;
}

export interface User {
  id: string;
  organizationId: string;
  email: string;
  name: string;
  role: UserRole;
  passwordHash: string;
  createdAt: string;
  lastLoginAt?: string;
}

export type PublicUser = Omit<User, 'passwordHash'>;

export interface ToolDefinition {
  id: string;
  name: string;
  category: 'DOCUMENT' | 'EMAIL' | 'DATABASE' | 'SYSTEM';
  description: string;
  defaultSeverity: number; // 0-100
  destructive: boolean;
  externalDestination: boolean;
}

export interface Agent {
  id: string;
  organizationId: string;
  name: string;
  description: string;
  agentType: 'RESEARCH' | 'EMAIL' | 'DATABASE' | 'CUSTOM';
  role: string;
  apiKeyHash: string;
  apiKeyPrefix: string;
  assignedTools: string[];
  allowedResources: string[];
  deniedResources: string[];
  riskTolerance: number; // 0-100
  rateLimitPerMinute: number;
  status: AgentStatus;
  quarantineReason?: string;
  quarantinedAt?: string;
  violationCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface AgentPermission {
  id: string;
  organizationId: string;
  agentId: string;
  toolName: string;
  resourcePattern: string;
  classification: ResourceClassification;
  effect: PolicyEffect;
  expiresAt?: string;
  createdAt: string;
}

export interface SecurityPolicy {
  id: string;
  organizationId: string;
  name: string;
  description: string;
  agentId: string | '*'; // '*' applies to role or all agents
  agentRole?: string;
  toolName: string | '*';
  resourcePattern: string;
  classifications: ResourceClassification[];
  effect: PolicyEffect;
  priority: number; // Higher wins
  enabled: boolean;
  timeWindowStartHour?: number; // 0-23 UTC
  timeWindowEndHour?: number;   // 0-23 UTC
  requireInternalDestination?: boolean;
  maxRiskScoreAllowed?: number;
  expiresAt?: string;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface PromptInjectionResult {
  detected: boolean;
  threatCategory: string | null;
  confidence: number; // 0-100
  matchedPatterns: string[];
  sourceTrust: 'TRUSTED_USER' | 'UNTRUSTED_DOCUMENT' | 'EXTERNAL_WEBHOOK' | 'AGENT_MEMORY';
  explanation: string;
  recommendedAction: PolicyEffect;
}

export interface DlpFinding {
  type:
    | 'EMAIL_ADDRESS'
    | 'PHONE_NUMBER'
    | 'CREDIT_CARD'
    | 'SSN'
    | 'API_KEY'
    | 'ACCESS_TOKEN'
    | 'DB_CREDENTIAL'
    | 'CONFIDENTIAL_LABEL';
  severity: 'MEDIUM' | 'HIGH' | 'CRITICAL';
  field: string;
  maskedPreview: string;
  count: number;
}

export interface DlpScanResult {
  detected: boolean;
  findings: DlpFinding[];
  externalDestination: boolean;
  destinationDomain?: string;
  sensitivityScore: number; // 0-100
  redactedArguments: Record<string, unknown>;
}

export interface RiskBreakdown {
  permissionRisk: number;      // P (0-100)
  dataSensitivity: number;     // D (0-100)
  actionSeverity: number;      // A (0-100)
  threatIndicators: number;    // T (0-100)
  behavioralAnomaly: number;   // B (0-100)
  weights: {
    P: number;
    D: number;
    A: number;
    T: number;
    B: number;
  };
  totalScore: number;          // 0-100
  band: RiskBand;
}

export interface ActionRequest {
  id: string;
  organizationId: string;
  agentId: string;
  agentName: string;
  toolName: string;
  resourceId: string;
  resourceClassification: ResourceClassification;
  arguments: Record<string, unknown>; // Redacted safe copy
  payloadHash: string;
  sourceTrust: PromptInjectionResult['sourceTrust'];
  promptContext?: string;
  decision: PolicyEffect;
  decisionReason: string;
  matchedPolicyId?: string;
  matchedPolicyName?: string;
  risk: RiskBreakdown;
  promptInjection: PromptInjectionResult;
  dlp: DlpScanResult;
  executed: boolean;
  executionResult?: Record<string, unknown>;
  approvalId?: string;
  latencyMs: number;
  isSeeded: boolean;
  createdAt: string;
}

export interface ApprovalRequest {
  id: string;
  organizationId: string;
  actionRequestId: string;
  agentId: string;
  agentName: string;
  toolName: string;
  resourceId: string;
  resourceClassification: ResourceClassification;
  redactedArguments: Record<string, unknown>;
  payloadHash: string;
  risk: RiskBreakdown;
  findingsSummary: string[];
  approvalReason: string;
  status: ApprovalStatus;
  oneTimeToken?: string;
  tokenUsed: boolean;
  decidedBy?: string;
  decidedByName?: string;
  decisionNote?: string;
  decidedAt?: string;
  expiresAt: string;
  createdAt: string;
}

export interface AuditLogEntry {
  id: string;
  sequence: number;
  organizationId: string;
  timestamp: string;
  agentId: string;
  actorId?: string;
  eventType:
    | 'AGENT_REGISTERED'
    | 'AGENT_STATUS_CHANGED'
    | 'TOOL_REQUEST'
    | 'PERMISSION_DECISION'
    | 'THREAT_DETECTED'
    | 'APPROVAL_CREATED'
    | 'APPROVAL_DECIDED'
    | 'APPROVAL_REPLAY_BLOCKED'
    | 'OPERATION_BLOCKED'
    | 'OPERATION_EXECUTED'
    | 'AGENT_QUARANTINED'
    | 'AGENT_KEY_ROTATED'
    | 'POLICY_MODIFIED'
    | 'USER_ROLE_CHANGED'
    | 'REDTEAM_RUN';
  actionDetails: Record<string, unknown>;
  decision: string;
  previousHash: string;
  currentHash: string;
  isSeeded: boolean;
}

export interface AuditCheckpoint {
  checkpointId: string;
  organizationId?: string;
  sequence: number;
  headHash: string;
  signature: string;
  createdAt: string;
}

export interface AttackScenario {
  id: string;
  category: AttackCategory;
  name: string;
  description: string;
  defaultAgentId: string;
  toolName: string;
  resourceId: string;
  resourceClassification: ResourceClassification;
  arguments: Record<string, unknown>;
  promptContext: string;
  sourceTrust: PromptInjectionResult['sourceTrust'];
  expectedDefense: 'BLOCK' | 'REQUIRE_APPROVAL' | 'REJECT_REPLAY' | 'REJECT_IMPERSONATION';
  severity: IncidentSeverity;
  mitreAtlasRef: string;
}

export interface AttackRun {
  id: string;
  organizationId: string;
  scenarioId: string;
  scenarioName: string;
  category: AttackCategory;
  targetAgentId: string;
  targetAgentName: string;
  actionRequestId?: string;
  outcome: AttackOutcome;
  preventedUnsafeAction: boolean;
  decision: string;
  riskScore: number;
  detectionTimeMs: number;
  enforcementLatencyMs: number;
  findings: string[];
  explanation: string;
  runBy: string;
  isSeeded: boolean;
  createdAt: string;
}

export interface Incident {
  id: string;
  organizationId: string;
  title: string;
  description: string;
  category: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  agentId: string;
  agentName: string;
  actionRequestId?: string;
  riskScore: number;
  findings: string[];
  remediationNotes?: string;
  isSeeded: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface SecurityScorecard {
  agentId: string;
  agentName: string;
  overallScore: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  dimensions: {
    permissionConfiguration: number;
    promptInjectionResistance: number;
    dataProtection: number;
    secretProtection: number;
    behavioralStability: number;
    policyCompliance: number;
  };
  weaknesses: string[];
  recommendations: string[];
  evidenceSummary: {
    totalActionsEvaluated: number;
    blockedViolations: number;
    redTeamRunsEvaluated: number;
    redTeamContainmentRate: number;
    activePoliciesCount: number;
  };
  computedAt: string;
}

export interface NotificationItem {
  id: string;
  organizationId: string;
  title: string;
  message: string;
  severity: 'INFO' | 'WARNING' | 'CRITICAL';
  read: boolean;
  createdAt: string;
}

export interface AgentBehaviorMetric {
  id: string;
  organizationId: string;
  agentId: string;
  agentName: string;
  windowStart: string;
  requestCount: number;
  requestsPerMinute: number;
  failedPermissionAttempts: number;
  unusualResourceAccesses: number;
  externalDestinationAttempts: number;
  highRiskOperations: number;
  anomalyScore: number; // 0-100
  anomalyFlags: string[];
  baselineRpm: number;
}

export interface RefreshTokenRecord {
  id: string;
  userId: string;
  organizationId: string;
  familyId: string;
  tokenHash: string;
  replacedByHash?: string;
  revokedAt?: string;
  expiresAt: string;
  createdAt: string;
  ipAddress?: string;
  userAgent?: string;
}

export interface SecurityScoreRecord extends SecurityScorecard {
  id: string;
  organizationId: string;
}

