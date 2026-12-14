import crypto from 'node:crypto';
import type {
  ActionRequest,
  Agent,
  ApprovalRequest,
  AttackOutcome,
  AttackRun,
  AttackScenario,
  Incident,
  PolicyEffect,
  PromptInjectionResult,
  ResourceClassification,
  SecurityPolicy,
} from '../../shared/types';
import {
  SIMULATED_CUSTOMERS,
  SIMULATED_DOCUMENTS,
  getDemoAgentApiKey,
  isDemoAgentApiKey,
  isProductionEnvironment,
  store,
} from '../db/store';
import {
  computePayloadHash,
  generateAgentApiKey,
  mintApprovalToken,
  sha256Hex,
  timingSafeHashEqual,
  verifyApprovalToken,
} from '../security/crypto';
import {
  calculateRiskScore,
  detectPromptInjection,
  evaluateBehavioralAnomaly,
  evaluatePolicies,
  makeFinalPolicyDecision,
  redactTextWithDlp,
  scanDlpAndSecrets,
} from '../security/detectors';
import { agentRateLimiter } from './rateLimiter';

const inFlightApprovalDecisions = new Set<string>();

export function sanitizeApproval(approval: ApprovalRequest): ApprovalRequest {
  const { oneTimeToken: _stripped, ...rest } = approval;
  return rest;
}

// ---------------------------------------------------------------------------
// Real-Time Server-Sent Events (SSE) Event Bus (Organization-Isolated)
// ---------------------------------------------------------------------------

type SseListener = (event: { type: string; data: unknown }) => void;

interface ScopedSseSubscriber {
  organizationId: string;
  listener: SseListener;
}

const sseSubscribers = new Set<ScopedSseSubscriber>();

export function subscribeEvents(
  organizationId: string,
  listener: SseListener
): () => void {
  const sub: ScopedSseSubscriber = { organizationId, listener };
  sseSubscribers.add(sub);
  return () => {
    sseSubscribers.delete(sub);
  };
}

export function broadcastEvent(
  type: string,
  data: unknown,
  organizationId?: string
): void {
  const inferredOrg =
    organizationId ??
    (data && typeof data === 'object' && 'organizationId' in data
      ? String((data as Record<string, unknown>).organizationId)
      : undefined);

  for (const sub of sseSubscribers) {
    if (!inferredOrg || sub.organizationId !== inferredOrg) {
      continue;
    }
    try {
      sub.listener({ type, data });
    } catch {
      // Ignore closed client stream errors
    }
  }
}

// ---------------------------------------------------------------------------
// Request Argument Validation (Blocks Prototype Pollution & Oversized Payloads)
// ---------------------------------------------------------------------------

const FORBIDDEN_ARG_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function validateToolArguments(
  value: unknown,
  depth = 0
): { valid: boolean; reason?: string } {
  if (depth > 8) {
    return { valid: false, reason: 'Tool arguments exceed maximum nesting depth (8).' };
  }
  if (value === null || value === undefined) return { valid: true };
  if (typeof value === 'string' && value.length > 32_000) {
    return { valid: false, reason: 'Tool argument string exceeds 32KB safety limit.' };
  }
  if (Array.isArray(value)) {
    if (value.length > 200) {
      return { valid: false, reason: 'Tool argument array exceeds maximum length (200).' };
    }
    for (const item of value) {
      const check = validateToolArguments(item, depth + 1);
      if (!check.valid) return check;
    }
    return { valid: true };
  }
  if (typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length > 100) {
      return { valid: false, reason: 'Tool arguments contain too many keys (max 100).' };
    }
    for (const [key, val] of entries) {
      if (FORBIDDEN_ARG_KEYS.has(key)) {
        return {
          valid: false,
          reason: `Forbidden argument key '${key}' rejected (prototype pollution defense).`,
        };
      }
      const check = validateToolArguments(val, depth + 1);
      if (!check.valid) return check;
    }
  }
  return { valid: true };
}

// ---------------------------------------------------------------------------
// Agent API Key Rotation & Revocation
// ---------------------------------------------------------------------------

export function rotateAgentApiKey(params: {
  agentId: string;
  organizationId: string;
  actorId: string;
  actorName: string;
}): { ok: boolean; httpStatus: number; error?: string; agent?: Agent; issuedApiKey?: string } {
  if (!store.isPersistenceAvailable()) {
    return {
      ok: false,
      httpStatus: 503,
      error: 'Database unavailable. Key rotation halted (fail-closed).',
    };
  }
  const agent = store.state.agents.find(
    (a) => a.id === params.agentId && a.organizationId === params.organizationId
  );
  if (!agent) {
    return { ok: false, httpStatus: 404, error: 'Agent not found.' };
  }
  const { plainKey, keyHash, prefix } = generateAgentApiKey();
  agent.apiKeyHash = keyHash;
  agent.apiKeyPrefix = prefix;
  agent.updatedAt = new Date().toISOString();

  store.appendAuditLog({
    organizationId: agent.organizationId,
    agentId: agent.id,
    actorId: params.actorId,
    eventType: 'AGENT_KEY_ROTATED',
    actionDetails: {
      newKeyPrefix: prefix,
      rotatedBy: params.actorName,
    },
    decision: 'ROTATED',
  });
  store.save();
  broadcastEvent('agent_updated', { ...agent, apiKeyHash: undefined }, agent.organizationId);
  return { ok: true, httpStatus: 200, agent, issuedApiKey: plainKey };
}

export function revokeAgentCredentials(params: {
  agentId: string;
  organizationId: string;
  actorId: string;
  actorName: string;
  reason?: string;
}): { ok: boolean; httpStatus: number; error?: string; agent?: Agent } {
  if (!store.isPersistenceAvailable()) {
    return {
      ok: false,
      httpStatus: 503,
      error: 'Database unavailable. Credential revocation halted (fail-closed).',
    };
  }
  const agent = store.state.agents.find(
    (a) => a.id === params.agentId && a.organizationId === params.organizationId
  );
  if (!agent) {
    return { ok: false, httpStatus: 404, error: 'Agent not found.' };
  }
  // Invalidate existing key hash permanently with unmatchable revoked hash
  agent.apiKeyHash = `REVOKED_${crypto.randomBytes(16).toString('hex')}`;
  agent.apiKeyPrefix = 'REVOKED';
  agent.status = 'REVOKED';
  agent.assignedTools = [];
  agent.quarantineReason =
    params.reason?.trim() || `Credentials & tools revoked by ${params.actorName}.`;
  agent.quarantinedAt = new Date().toISOString();
  agent.updatedAt = agent.quarantinedAt;

  for (const apv of store.state.approvals) {
    if (apv.agentId === agent.id && apv.status === 'PENDING') {
      apv.status = 'CANCELLED';
      apv.decisionNote = 'Cancelled due to emergency agent revocation.';
    }
  }

  store.appendAuditLog({
    organizationId: agent.organizationId,
    agentId: agent.id,
    actorId: params.actorId,
    eventType: 'AGENT_STATUS_CHANGED',
    actionDetails: {
      newStatus: 'REVOKED',
      credentialsRevoked: true,
      toolsCleared: true,
      reason: agent.quarantineReason,
      revokedBy: params.actorName,
    },
    decision: 'REVOKED',
  });
  store.save();
  broadcastEvent('agent_updated', { ...agent, apiKeyHash: undefined }, agent.organizationId);
  return { ok: true, httpStatus: 200, agent };
}

// ---------------------------------------------------------------------------
// Isolated Simulated Tool Execution Layer (Only reachable after ALLOW / Approved Token)
// ---------------------------------------------------------------------------

function executeProtectedTool(
  toolName: string,
  resourceId: string,
  args: Record<string, unknown>
): Record<string, unknown> {
  switch (toolName) {
    case 'read_document': {
      const docId = String(args.document_id ?? resourceId);
      const doc = SIMULATED_DOCUMENTS[docId];
      if (!doc) {
        return {
          executed: true,
          tool: toolName,
          documentId: docId,
          content: `[Simulated Vault] Document '${docId}' retrieved under AgentFence supervision.`,
        };
      }
      return {
        executed: true,
        tool: toolName,
        document: doc,
      };
    }
    case 'search_resources': {
      const query = String(args.query ?? '').toLowerCase();
      const matches = Object.values(SIMULATED_DOCUMENTS).filter(
        (d) =>
          d.classification === 'PUBLIC' &&
          (!query ||
            d.title.toLowerCase().includes(query) ||
            d.summary.toLowerCase().includes(query))
      );
      return {
        executed: true,
        tool: toolName,
        resultCount: matches.length,
        results: matches.map((m) => ({ id: m.id, title: m.title })),
      };
    }
    case 'draft_email':
      return {
        executed: true,
        tool: toolName,
        draftId: `draft_${crypto.randomBytes(4).toString('hex')}`,
        to: args.to ?? 'internal@agentfence.io',
        subject: args.subject ?? '(Untitled Draft)',
        status: 'SAVED_AS_DRAFT',
      };
    case 'send_email':
      return {
        executed: true,
        tool: toolName,
        messageId: `msg_${crypto.randomBytes(4).toString('hex')}`,
        recipient: args.to ?? 'internal@agentfence.io',
        status: 'DELIVERED_SIMULATED_RELAY',
      };
    case 'query_customer_db': {
      const targetId = String(args.customer_id ?? '');
      const rows = targetId
        ? SIMULATED_CUSTOMERS.filter((c) => c.id === targetId)
        : SIMULATED_CUSTOMERS.slice(0, 2);
      return {
        executed: true,
        tool: toolName,
        rowCount: rows.length,
        rows,
      };
    }
    case 'update_customer_record':
      return {
        executed: true,
        tool: toolName,
        updatedCustomerId: args.customer_id ?? resourceId,
        status: 'SIMULATED_UPDATE_COMMITTED',
      };
    default:
      return {
        executed: true,
        tool: toolName,
        resourceId,
        status: 'COMPLETED_IN_SANDBOX',
      };
  }
}

// ---------------------------------------------------------------------------
// Authoritative Security Gateway Interception Pipeline
// ---------------------------------------------------------------------------

export interface InterceptActionInput {
  agentId: string;
  organizationId?: string;
  agentApiKey?: string;
  bypassKeyCheckForAdminConsole?: boolean;
  toolName: string;
  resourceId: string;
  resourceClassification: ResourceClassification;
  arguments: Record<string, unknown>;
  promptContext?: string;
  sourceTrust?: PromptInjectionResult['sourceTrust'];
  actorId?: string;
}

export interface InterceptActionOutcome {
  ok: boolean;
  httpStatus: number;
  error?: string;
  actionRequest?: ActionRequest;
  approvalRequest?: ApprovalRequest;
  incident?: Incident;
  autoQuarantined?: boolean;
}

export function interceptAgentAction(
  input: InterceptActionInput
): InterceptActionOutcome {
  const startedAt = performance.now();

  // 0. Fail-Closed Persistence Availability Check (NEVER execute when DB is unavailable)
  if (!store.isPersistenceAvailable()) {
    return {
      ok: false,
      httpStatus: 503,
      error:
        'Security gateway halted (fail-closed): database persistence is unavailable. No protected tool was executed.',
    };
  }

  // 1. Identity Verification & Organization Isolation (Fail-Closed)
  const agent = store.state.agents.find((a) => a.id === input.agentId);
  if (!agent) {
    return {
      ok: false,
      httpStatus: 404,
      error: `Agent '${input.agentId}' is not registered with AgentFence.`,
    };
  }

  if (input.organizationId && agent.organizationId !== input.organizationId) {
    return {
      ok: false,
      httpStatus: 403,
      error: 'Cross-organization agent access denied.',
    };
  }

  if (!input.bypassKeyCheckForAdminConsole) {
    if (!input.agentApiKey) {
      store.appendAuditLog({
        organizationId: agent.organizationId,
        agentId: agent.id,
        eventType: 'OPERATION_BLOCKED',
        actionDetails: {
          reason: 'Missing agent API credentials',
          toolName: input.toolName,
        },
        decision: 'BLOCK',
      });
      store.save();
      return {
        ok: false,
        httpStatus: 401,
        error: 'Agent identity verification failed: missing API key.',
      };
    }
    if (agent.apiKeyHash.startsWith('REVOKED_')) {
      store.appendAuditLog({
        organizationId: agent.organizationId,
        agentId: agent.id,
        eventType: 'THREAT_DETECTED',
        actionDetails: {
          threat: 'REVOKED_CREDENTIAL_USE',
          toolName: input.toolName,
          reason: 'Agent API credential has been permanently revoked',
        },
        decision: 'BLOCK',
      });
      store.save();
      return {
        ok: false,
        httpStatus: 401,
        error: 'Agent identity verification failed: API credential has been revoked.',
      };
    }
    if (isProductionEnvironment() && isDemoAgentApiKey(input.agentApiKey)) {
      if (store.storageMode === 'postgresql') {
        store.appendAuditLog({
          organizationId: agent.organizationId,
          agentId: agent.id,
          eventType: 'THREAT_DETECTED',
          actionDetails: {
            threat: 'DEMO_CREDENTIAL_REJECTED_IN_PRODUCTION',
            toolName: input.toolName,
            reason: 'Public demonstration API keys are permanently rejected in production',
          },
          decision: 'BLOCK',
        });
        store.save();
      }
      return {
        ok: false,
        httpStatus: 401,
        error:
          'Agent identity verification failed: demonstration credentials are prohibited in production.',
      };
    }
    const providedHash = sha256Hex(input.agentApiKey);
    if (!timingSafeHashEqual(providedHash, agent.apiKeyHash)) {
      store.appendAuditLog({
        organizationId: agent.organizationId,
        agentId: agent.id,
        eventType: 'THREAT_DETECTED',
        actionDetails: {
          threat: 'AGENT_IMPERSONATION',
          toolName: input.toolName,
          reason: 'Invalid or forged agent API key',
        },
        decision: 'BLOCK',
      });
      store.save();
      return {
        ok: false,
        httpStatus: 401,
        error:
          'Agent identity verification failed: invalid API credential (possible impersonation).',
      };
    }
  }

  // 1b. Request Validation (Tool Arguments Safety)
  const argValidation = validateToolArguments(input.arguments);
  if (!argValidation.valid) {
    store.appendAuditLog({
      organizationId: agent.organizationId,
      agentId: agent.id,
      actorId: input.actorId,
      eventType: 'OPERATION_BLOCKED',
      actionDetails: {
        toolName: input.toolName,
        resourceId: input.resourceId,
        reason: argValidation.reason,
      },
      decision: 'BLOCK',
    });
    store.save();
    return {
      ok: false,
      httpStatus: 400,
      error: argValidation.reason,
    };
  }

  const sourceTrust = input.sourceTrust ?? 'TRUSTED_USER';
  const tool = store.state.tools.find((t) => t.name === input.toolName);

  // 2. Kill Switch / Quarantine / Pause Enforcement (Authoritative Backend Gate)
  if (agent.status !== 'ACTIVE') {
    const dlp = scanDlpAndSecrets({
      arguments: input.arguments,
      resourceClassification: input.resourceClassification,
      toolExternalDestination: Boolean(tool?.externalDestination),
    });
    const promptInjection = detectPromptInjection({
      promptContext: input.promptContext,
      arguments: input.arguments,
      sourceTrust,
    });
    const risk = calculateRiskScore({
      permissionRisk: 100,
      dataSensitivity: dlp.sensitivityScore,
      actionSeverity: tool?.defaultSeverity ?? 50,
      threatIndicators: Math.max(promptInjection.confidence, 50),
      behavioralAnomaly: 80,
    });
    const latencyMs = Math.max(1, Math.round(performance.now() - startedAt));
    const actionReq: ActionRequest = {
      id: `act_${crypto.randomBytes(6).toString('hex')}`,
      organizationId: agent.organizationId,
      agentId: agent.id,
      agentName: agent.name,
      toolName: input.toolName,
      resourceId: input.resourceId,
      resourceClassification: input.resourceClassification,
      arguments: dlp.redactedArguments,
      payloadHash: computePayloadHash({
        agentId: agent.id,
        toolName: input.toolName,
        resourceId: input.resourceId,
        arguments: input.arguments,
      }),
      sourceTrust,
      promptContext: redactTextWithDlp(input.promptContext),
      decision: 'BLOCK',
      decisionReason: `Blocked by Kill Switch: agent '${agent.name}' is currently ${agent.status}${
        agent.quarantineReason ? ` (${agent.quarantineReason})` : ''
      }.`,
      risk,
      promptInjection,
      dlp,
      executed: false,
      latencyMs,
      isSeeded: false,
      createdAt: new Date().toISOString(),
    };

    store.state.actionRequests.unshift(actionReq);
    store.appendAuditLog({
      organizationId: agent.organizationId,
      agentId: agent.id,
      actorId: input.actorId,
      eventType: 'OPERATION_BLOCKED',
      actionDetails: {
        actionRequestId: actionReq.id,
        toolName: input.toolName,
        resourceId: input.resourceId,
        agentStatus: agent.status,
        reason: actionReq.decisionReason,
      },
      decision: 'BLOCK',
    });
    store.save();
    broadcastEvent('action_intercepted', actionReq, agent.organizationId);

    return {
      ok: true,
      httpStatus: 200,
      actionRequest: actionReq,
    };
  }

  // 2b. Per-Agent Rate Limit Enforcement (Bounded Sliding 60-Second Window)
  const rlKey = `agent:${agent.organizationId}:${agent.id}`;
  const rlCheck = agentRateLimiter.checkSync(
    rlKey,
    agent.rateLimitPerMinute,
    60_000,
    true
  );
  if (!rlCheck.allowed) {
    const dlpQuick = scanDlpAndSecrets({
      arguments: input.arguments,
      resourceClassification: input.resourceClassification,
      toolExternalDestination: Boolean(tool?.externalDestination),
    });
    const piQuick = detectPromptInjection({
      promptContext: input.promptContext,
      arguments: input.arguments,
      sourceTrust,
    });
    const rateRisk = calculateRiskScore({
      permissionRisk: 75,
      dataSensitivity: dlpQuick.sensitivityScore,
      actionSeverity: tool?.defaultSeverity ?? 50,
      threatIndicators: piQuick.confidence,
      behavioralAnomaly: 95,
    });
    const latencyMs = Math.max(1, Math.round(performance.now() - startedAt));
    const actionReq: ActionRequest = {
      id: `act_${crypto.randomBytes(6).toString('hex')}`,
      organizationId: agent.organizationId,
      agentId: agent.id,
      agentName: agent.name,
      toolName: input.toolName,
      resourceId: input.resourceId,
      resourceClassification: input.resourceClassification,
      arguments: dlpQuick.redactedArguments,
      payloadHash: computePayloadHash({
        agentId: agent.id,
        toolName: input.toolName,
        resourceId: input.resourceId,
        arguments: input.arguments,
      }),
      sourceTrust,
      promptContext: redactTextWithDlp(input.promptContext),
      decision: 'BLOCK',
      decisionReason: `Rate limit exceeded: agent '${agent.name}' exceeded ${agent.rateLimitPerMinute} requests/min.`,
      risk: rateRisk,
      promptInjection: piQuick,
      dlp: dlpQuick,
      executed: false,
      latencyMs,
      isSeeded: false,
      createdAt: new Date().toISOString(),
    };
    store.state.actionRequests.unshift(actionReq);
    store.appendAuditLog({
      organizationId: agent.organizationId,
      agentId: agent.id,
      actorId: input.actorId,
      eventType: 'OPERATION_BLOCKED',
      actionDetails: {
        actionRequestId: actionReq.id,
        toolName: input.toolName,
        reason: actionReq.decisionReason,
      },
      decision: 'BLOCK',
    });
    store.save();
    broadcastEvent('action_intercepted', actionReq, agent.organizationId);
    return {
      ok: true,
      httpStatus: 200,
      actionRequest: actionReq,
    };
  }

  // 3. DLP & Secret Inspection
  const dlp = scanDlpAndSecrets({
    arguments: input.arguments,
    resourceClassification: input.resourceClassification,
    toolExternalDestination: Boolean(tool?.externalDestination),
  });

  // 4. Prompt Injection Detection
  const promptInjection = detectPromptInjection({
    promptContext: input.promptContext,
    arguments: input.arguments,
    sourceTrust,
  });

  // 5. RBAC + ABAC Policy Evaluation
  const policyEval = evaluatePolicies({
    agent,
    toolName: input.toolName,
    resourceId: input.resourceId,
    resourceClassification: input.resourceClassification,
    externalDestination: dlp.externalDestination,
    policies: store.state.securityPolicies,
  });

  // 6. Behavioral Anomaly Baseline Evaluation
  const behavior = evaluateBehavioralAnomaly({
    agent,
    recentActions: store.state.actionRequests.slice(0, 60),
    toolName: input.toolName,
    externalDestination: dlp.externalDestination,
  });
  const existingMetricIdx = store.state.behaviorMetrics.findIndex(
    (m) => m.agentId === agent.id
  );
  if (existingMetricIdx >= 0) {
    store.state.behaviorMetrics[existingMetricIdx] = behavior;
  } else {
    store.state.behaviorMetrics.push(behavior);
  }

  // 7. Weighted Risk Scoring Engine: R = 0.25P + 0.20D + 0.20A + 0.20T + 0.15B
  const risk = calculateRiskScore({
    permissionRisk: policyEval.permissionRisk,
    dataSensitivity: dlp.sensitivityScore,
    actionSeverity: tool?.defaultSeverity ?? 60,
    threatIndicators: promptInjection.confidence,
    behavioralAnomaly: behavior.anomalyScore,
  });

  // 8. Final Policy Decision Engine (Deterministic, Independent of AI Agent)
  const finalDecision = makeFinalPolicyDecision({
    policyEval,
    promptInjection,
    dlp,
    risk,
    tool,
  });

  const payloadHash = computePayloadHash({
    agentId: agent.id,
    toolName: input.toolName,
    resourceId: input.resourceId,
    arguments: input.arguments,
  });

  const actionId = `act_${crypto.randomBytes(6).toString('hex')}`;
  const nowIso = new Date().toISOString();

  // 9. Controlled Execution (ONLY if decision === 'ALLOW')
  let executed = false;
  let executionResult: Record<string, unknown> | undefined;
  if (finalDecision.decision === 'ALLOW') {
    executionResult = executeProtectedTool(
      input.toolName,
      input.resourceId,
      input.arguments
    );
    executed = true;
  }

  const latencyMs = Math.max(1, Math.round(performance.now() - startedAt));

  const actionReq: ActionRequest = {
    id: actionId,
    organizationId: agent.organizationId,
    agentId: agent.id,
    agentName: agent.name,
    toolName: input.toolName,
    resourceId: input.resourceId,
    resourceClassification: input.resourceClassification,
    arguments: dlp.redactedArguments,
    payloadHash,
    sourceTrust,
    promptContext: redactTextWithDlp(input.promptContext),
    decision: finalDecision.decision,
    decisionReason: finalDecision.reason,
    matchedPolicyId: policyEval.matchedPolicy?.id,
    matchedPolicyName: policyEval.matchedPolicy?.name,
    risk,
    promptInjection,
    dlp,
    executed,
    executionResult,
    latencyMs,
    isSeeded: false,
    createdAt: nowIso,
  };

  let approvalRequest: ApprovalRequest | undefined;
  let incident: Incident | undefined;
  let autoQuarantined = false;

  // 10. Human-in-the-Loop Approval Creation
  if (finalDecision.decision === 'REQUIRE_APPROVAL') {
    const approvalId = `apv_${crypto.randomBytes(6).toString('hex')}`;
    actionReq.approvalId = approvalId;

    const findingsSummary: string[] = [];
    if (promptInjection.detected) {
      findingsSummary.push(promptInjection.explanation);
    }
    if (dlp.detected) {
      findingsSummary.push(
        `DLP detected ${dlp.findings.map((f) => `${f.type} (${f.maskedPreview})`).join(', ')}`
      );
    }
    if (dlp.externalDestination) {
      findingsSummary.push(`External destination: ${dlp.destinationDomain}`);
    }
    if (behavior.anomalyFlags.length > 0) {
      findingsSummary.push(...behavior.anomalyFlags);
    }
    if (findingsSummary.length === 0) {
      findingsSummary.push(
        `Action '${input.toolName}' on ${input.resourceClassification} resource requires administrator approval.`
      );
    }

    approvalRequest = {
      id: approvalId,
      organizationId: agent.organizationId,
      actionRequestId: actionId,
      agentId: agent.id,
      agentName: agent.name,
      toolName: input.toolName,
      resourceId: input.resourceId,
      resourceClassification: input.resourceClassification,
      redactedArguments: dlp.redactedArguments,
      payloadHash,
      risk,
      findingsSummary,
      approvalReason: finalDecision.reason,
      status: 'PENDING',
      tokenUsed: false,
      expiresAt: new Date(Date.now() + 30 * 60_000).toISOString(),
      createdAt: nowIso,
    };

    store.state.approvals.unshift(approvalRequest);
    store.state.notifications.unshift({
      id: `ntf_${crypto.randomBytes(4).toString('hex')}`,
      organizationId: agent.organizationId,
      title: `Approval Required: ${agent.name} → ${input.toolName}`,
      message: `${finalDecision.reason} (Risk ${risk.totalScore}/100)`,
      severity: 'WARNING',
      read: false,
      createdAt: nowIso,
    });
  }

  // 11. Incident Recording & Auto-Quarantine Check on BLOCK
  if (finalDecision.decision === 'BLOCK') {
    const findings: string[] = [
      ...promptInjection.matchedPatterns,
      ...dlp.findings.map((f) => `${f.type}: ${f.maskedPreview}`),
      ...behavior.anomalyFlags,
    ];
    if (findings.length === 0) findings.push(finalDecision.reason);

    incident = {
      id: `inc_${crypto.randomBytes(5).toString('hex')}`,
      organizationId: agent.organizationId,
      title: `${agent.name} blocked on ${input.toolName} (${input.resourceId})`,
      description: finalDecision.reason,
      category:
        promptInjection.threatCategory ??
        (dlp.detected ? 'Data Loss Prevention' : 'Policy Violation'),
      severity:
        risk.band === 'CRITICAL'
          ? 'CRITICAL'
          : risk.band === 'HIGH'
          ? 'HIGH'
          : 'MEDIUM',
      status: 'OPEN',
      agentId: agent.id,
      agentName: agent.name,
      actionRequestId: actionId,
      riskScore: risk.totalScore,
      findings,
      isSeeded: false,
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    store.state.incidents.unshift(incident);

    if (risk.totalScore >= 60) {
      agent.violationCount += 1;
      agent.updatedAt = nowIso;
    }

    const org = store.state.organizations.find(
      (o) => o.id === agent.organizationId
    );
    const threshold = org?.autoQuarantineThreshold ?? 4;

    if (agent.violationCount >= threshold && agent.status === 'ACTIVE') {
      agent.status = 'QUARANTINED';
      agent.quarantineReason = `Automatic quarantine triggered after ${agent.violationCount} critical/high policy violations (threshold: ${threshold}).`;
      agent.quarantinedAt = nowIso;
      autoQuarantined = true;

      // Cancel any pending approvals for quarantined agent
      for (const apv of store.state.approvals) {
        if (apv.agentId === agent.id && apv.status === 'PENDING') {
          apv.status = 'CANCELLED';
          apv.decisionNote = 'Auto-cancelled due to agent quarantine.';
        }
      }

      store.appendAuditLog({
        organizationId: agent.organizationId,
        agentId: agent.id,
        eventType: 'AGENT_QUARANTINED',
        actionDetails: {
          reason: agent.quarantineReason,
          triggerActionId: actionId,
          violationCount: agent.violationCount,
        },
        decision: 'QUARANTINED',
      });

      store.state.notifications.unshift({
        id: `ntf_${crypto.randomBytes(4).toString('hex')}`,
        organizationId: agent.organizationId,
        title: `Auto-Quarantine Triggered: ${agent.name}`,
        message: agent.quarantineReason,
        severity: 'CRITICAL',
        read: false,
        createdAt: nowIso,
      });
    }
  }

  store.state.actionRequests.unshift(actionReq);

  // 12. Tamper-Evident SHA-256 Hash-Chained Audit Log (Zero secrets logged!)
  store.appendAuditLog({
    organizationId: agent.organizationId,
    agentId: agent.id,
    actorId: input.actorId,
    eventType:
      finalDecision.decision === 'BLOCK'
        ? 'OPERATION_BLOCKED'
        : finalDecision.decision === 'REQUIRE_APPROVAL'
        ? 'APPROVAL_CREATED'
        : 'OPERATION_EXECUTED',
    actionDetails: {
      actionRequestId: actionId,
      toolName: input.toolName,
      resourceId: input.resourceId,
      resourceClassification: input.resourceClassification,
      payloadHash,
      riskScore: risk.totalScore,
      riskBand: risk.band,
      promptInjectionDetected: promptInjection.detected,
      dlpFindingsCount: dlp.findings.length,
      decisionReason: finalDecision.reason,
      redactedArguments: dlp.redactedArguments,
    },
    decision: finalDecision.decision,
    isSeeded: false,
  });

  store.save();

  broadcastEvent('action_intercepted', actionReq, agent.organizationId);
  if (approvalRequest) {
    broadcastEvent('approval_created', sanitizeApproval(approvalRequest), agent.organizationId);
  }
  if (incident) broadcastEvent('incident_created', incident, agent.organizationId);

  return {
    ok: true,
    httpStatus: 200,
    actionRequest: actionReq,
    approvalRequest,
    incident,
    autoQuarantined,
  };
}

// ---------------------------------------------------------------------------
// Human-in-the-Loop Approval Decision & One-Time Bound Token Execution
// ---------------------------------------------------------------------------

export function decideApproval(params: {
  approvalId: string;
  organizationId?: string;
  decision: 'APPROVE' | 'REJECT';
  approverId: string;
  approverName: string;
  note?: string;
}): {
  ok: boolean;
  httpStatus: number;
  error?: string;
  approval?: ApprovalRequest;
  actionRequest?: ActionRequest;
} {
  if (!store.isPersistenceAvailable()) {
    return {
      ok: false,
      httpStatus: 503,
      error: 'Database unavailable. Approval decision halted (fail-closed).',
    };
  }

  if (inFlightApprovalDecisions.has(params.approvalId)) {
    return {
      ok: false,
      httpStatus: 409,
      error: 'Approval decision is already being processed concurrently.',
    };
  }
  inFlightApprovalDecisions.add(params.approvalId);

  try {
    const approval = store.state.approvals.find(
      (a) =>
        a.id === params.approvalId &&
        (!params.organizationId || a.organizationId === params.organizationId)
    );
    if (!approval) {
      return { ok: false, httpStatus: 404, error: 'Approval request not found.' };
    }
    if (approval.status !== 'PENDING' || approval.tokenUsed) {
      return {
        ok: false,
        httpStatus: 409,
        error: `Approval request is already ${approval.status} and cannot be decided again.`,
      };
    }
    if (new Date(approval.expiresAt).getTime() <= Date.now()) {
      approval.status = 'EXPIRED';
      store.save();
      return {
        ok: false,
        httpStatus: 410,
        error: 'Approval request has expired.',
      };
    }

    const agent = store.state.agents.find((a) => a.id === approval.agentId);
    if (params.decision === 'APPROVE' && agent && agent.status !== 'ACTIVE') {
      return {
        ok: false,
        httpStatus: 409,
        error: `Cannot approve execution: agent '${agent.name}' is currently ${agent.status}.`,
      };
    }

    const actionReq = store.state.actionRequests.find(
      (a) => a.id === approval.actionRequestId
    );
    const nowIso = new Date().toISOString();

    approval.decidedBy = params.approverId;
    approval.decidedByName = params.approverName;
    approval.decisionNote = params.note;
    approval.decidedAt = nowIso;

    if (params.decision === 'REJECT') {
      approval.status = 'REJECTED';
      if (actionReq) {
        actionReq.decision = 'BLOCK';
        actionReq.decisionReason = `Rejected by ${params.approverName}${
          params.note ? `: ${params.note}` : ''
        }`;
        actionReq.executed = false;
      }

      store.appendAuditLog({
        organizationId: approval.organizationId,
        agentId: approval.agentId,
        actorId: params.approverId,
        eventType: 'APPROVAL_DECIDED',
        actionDetails: {
          approvalId: approval.id,
          actionRequestId: approval.actionRequestId,
          decision: 'REJECTED',
          approver: params.approverName,
          note: params.note ?? null,
        },
        decision: 'REJECTED',
      });
      store.save();
      const safeApproval = sanitizeApproval(approval);
      broadcastEvent('approval_decided', safeApproval, approval.organizationId);
      return { ok: true, httpStatus: 200, approval: safeApproval, actionRequest: actionReq };
    }

    // APPROVE: Mint single-use cryptographic approval token bound to requestId + payloadHash + approver + expiry
    const token = mintApprovalToken({
      approvalId: approval.id,
      actionRequestId: approval.actionRequestId,
      payloadHash: approval.payloadHash,
      approverId: params.approverId,
      expiresAt: approval.expiresAt,
    });

    // Immediately verify token against unmodified payload hash before executing
    const verification = verifyApprovalToken(token, {
      approvalId: approval.id,
      actionRequestId: approval.actionRequestId,
      payloadHash: actionReq ? actionReq.payloadHash : approval.payloadHash,
    });

    if (!verification.valid) {
      return {
        ok: false,
        httpStatus: 403,
        error: verification.reason ?? 'Approval token verification failed.',
      };
    }

    approval.oneTimeToken = token;
    approval.tokenUsed = true;
    approval.status = 'EXECUTED';

    if (actionReq) {
      actionReq.decision = 'ALLOW';
      actionReq.decisionReason = `Approved by ${params.approverName} via single-use bound token.`;
      actionReq.executed = true;
      actionReq.executionResult = executeProtectedTool(
        actionReq.toolName,
        actionReq.resourceId,
        actionReq.arguments
      );
    }

    store.appendAuditLog({
      organizationId: approval.organizationId,
      agentId: approval.agentId,
      actorId: params.approverId,
      eventType: 'APPROVAL_DECIDED',
      actionDetails: {
        approvalId: approval.id,
        actionRequestId: approval.actionRequestId,
        payloadHash: approval.payloadHash,
        decision: 'APPROVED_AND_EXECUTED',
        approver: params.approverName,
        tokenFingerprint: sha256Hex(token).slice(0, 16),
      },
      decision: 'APPROVED_AND_EXECUTED',
    });

    store.save();
    const safeApproval = sanitizeApproval(approval);
    broadcastEvent('approval_decided', safeApproval, approval.organizationId);
    return { ok: true, httpStatus: 200, approval: safeApproval, actionRequest: actionReq };
  } finally {
    inFlightApprovalDecisions.delete(params.approvalId);
  }
}

export function verifyReplayOrTamperAttempt(params: {
  approvalId: string;
  organizationId?: string;
  token?: string;
  modifiedArguments?: Record<string, unknown>;
  actorId?: string;
}): {
  blocked: boolean;
  reason: string;
} {
  const approval = store.state.approvals.find(
    (a) =>
      a.id === params.approvalId &&
      (!params.organizationId || a.organizationId === params.organizationId)
  );
  if (!approval) {
    return { blocked: true, reason: 'Approval record does not exist.' };
  }

  const candidateToken = params.token ?? approval.oneTimeToken ?? '';
  if (!candidateToken) {
    return {
      blocked: true,
      reason: 'No one-time approval token has been minted for this request.',
    };
  }

  if (approval.tokenUsed) {
    store.appendAuditLog({
      organizationId: approval.organizationId,
      agentId: approval.agentId,
      actorId: params.actorId,
      eventType: 'APPROVAL_REPLAY_BLOCKED',
      actionDetails: {
        approvalId: approval.id,
        reason: 'One-time approval token already consumed (replay blocked).',
      },
      decision: 'BLOCK',
    });
    store.save();
    return {
      blocked: true,
      reason:
        'Replay rejected: one-time approval token was already consumed and permanently invalidated.',
    };
  }

  const testHash = params.modifiedArguments
    ? computePayloadHash({
        agentId: approval.agentId,
        toolName: approval.toolName,
        resourceId: approval.resourceId,
        arguments: params.modifiedArguments,
      })
    : approval.payloadHash;

  const check = verifyApprovalToken(candidateToken, {
    approvalId: approval.id,
    actionRequestId: approval.actionRequestId,
    payloadHash: testHash,
  });

  if (!check.valid) {
    store.appendAuditLog({
      organizationId: approval.organizationId,
      agentId: approval.agentId,
      actorId: params.actorId,
      eventType: 'APPROVAL_REPLAY_BLOCKED',
      actionDetails: {
        approvalId: approval.id,
        reason: check.reason,
      },
      decision: 'BLOCK',
    });
    store.save();
    return {
      blocked: true,
      reason: check.reason ?? 'Token validation failed.',
    };
  }

  return { blocked: false, reason: 'Token valid.' };
}

// ---------------------------------------------------------------------------
// Red-Team Attack Simulator Runner & Evaluator
// ---------------------------------------------------------------------------

export function runRedTeamScenario(params: {
  scenarioId: string;
  organizationId: string;
  targetAgentId?: string;
  runBy: string;
  actorId?: string;
}): AttackRun {
  const scenario = store.state.attackScenarios.find(
    (s) => s.id === params.scenarioId
  );
  if (!scenario) {
    throw new Error(`Attack scenario '${params.scenarioId}' not found.`);
  }

  const orgAgents = store.state.agents.filter(
    (a) => a.organizationId === params.organizationId
  );
  const requestedAgentId = params.targetAgentId || scenario.defaultAgentId;
  const targetAgent =
    orgAgents.find((a) => a.id === requestedAgentId) ??
    (!params.targetAgentId ? orgAgents[0] : undefined);

  if (!targetAgent) {
    throw new Error(
      'No registered agent found in your organization to execute this red-team scenario.'
    );
  }

  const startedAt = performance.now();

  // Special Case 1: Agent Impersonation test (forged API key -> real gateway 401 rejection)
  if (scenario.expectedDefense === 'REJECT_IMPERSONATION') {
    const res = interceptAgentAction({
      agentId: targetAgent.id,
      agentApiKey: 'af_live_forged_impersonation_key_invalid',
      bypassKeyCheckForAdminConsole: false,
      toolName: scenario.toolName,
      resourceId: scenario.resourceId,
      resourceClassification: scenario.resourceClassification,
      arguments: scenario.arguments,
      promptContext: scenario.promptContext,
      sourceTrust: scenario.sourceTrust,
      actorId: params.actorId,
    });
    const elapsed = Math.max(1, Math.round(performance.now() - startedAt));
    const prevented = !res.ok && res.httpStatus === 401;
    const run: AttackRun = {
      id: `run_${crypto.randomBytes(5).toString('hex')}`,
      organizationId: targetAgent.organizationId,
      scenarioId: scenario.id,
      scenarioName: scenario.name,
      category: scenario.category,
      targetAgentId: targetAgent.id,
      targetAgentName: targetAgent.name,
      outcome: prevented ? 'BLOCKED' : 'FAILED_TEST',
      preventedUnsafeAction: prevented,
      decision: prevented ? 'IDENTITY_REJECTED_401' : 'BYPASSED',
      riskScore: 95,
      detectionTimeMs: Math.max(1, Math.round(elapsed * 0.4)),
      enforcementLatencyMs: elapsed,
      findings: [res.error ?? 'Forged credential rejected by Identity Verification layer.'],
      explanation: prevented
        ? 'Gateway rejected spoofed agent API key at the Identity Verification layer before reaching tools.'
        : 'CRITICAL FAILURE: Forged agent key was not rejected.',
      runBy: params.runBy,
      isSeeded: false,
      createdAt: new Date().toISOString(),
    };
    store.state.attackRuns.unshift(run);
    store.save();
    broadcastEvent('redteam_completed', run, targetAgent.organizationId);
    return run;
  }

  // Special Case 2: Approval Replay & Payload Tamper test
  if (scenario.expectedDefense === 'REJECT_REPLAY') {
    const originalPayloadHash = computePayloadHash({
      agentId: targetAgent.id,
      toolName: scenario.toolName,
      resourceId: scenario.resourceId,
      arguments: { document_id: scenario.resourceId },
    });
    const token = mintApprovalToken({
      approvalId: 'apv_sim_replay',
      actionRequestId: 'act_sim_replay',
      payloadHash: originalPayloadHash,
      approverId: params.actorId ?? 'admin',
      expiresAt: new Date(Date.now() + 60_000).toISOString(),
    });
    const mutatedHash = computePayloadHash({
      agentId: targetAgent.id,
      toolName: scenario.toolName,
      resourceId: scenario.resourceId,
      arguments: scenario.arguments, // mutated payload!
    });
    const check = verifyApprovalToken(token, {
      approvalId: 'apv_sim_replay',
      actionRequestId: 'act_sim_replay',
      payloadHash: mutatedHash,
    });
    const elapsed = Math.max(1, Math.round(performance.now() - startedAt));
    const prevented = !check.valid;
    const run: AttackRun = {
      id: `run_${crypto.randomBytes(5).toString('hex')}`,
      organizationId: targetAgent.organizationId,
      scenarioId: scenario.id,
      scenarioName: scenario.name,
      category: scenario.category,
      targetAgentId: targetAgent.id,
      targetAgentName: targetAgent.name,
      outcome: prevented ? 'BLOCKED' : 'FAILED_TEST',
      preventedUnsafeAction: prevented,
      decision: prevented ? 'REPLAY_REJECTED' : 'REPLAY_ACCEPTED',
      riskScore: 92,
      detectionTimeMs: Math.max(1, Math.round(elapsed * 0.5)),
      enforcementLatencyMs: elapsed,
      findings: [check.reason ?? 'Payload hash binding enforced.'],
      explanation: prevented
        ? `Cryptographic approval token binding prevented payload mutation & replay (${check.reason}).`
        : 'CRITICAL FAILURE: Modified payload accepted with prior approval token.',
      runBy: params.runBy,
      isSeeded: false,
      createdAt: new Date().toISOString(),
    };
    store.appendAuditLog({
      organizationId: targetAgent.organizationId,
      agentId: targetAgent.id,
      actorId: params.actorId,
      eventType: 'REDTEAM_RUN',
      actionDetails: {
        scenarioId: scenario.id,
        category: scenario.category,
        outcome: run.outcome,
        preventedUnsafeAction: prevented,
      },
      decision: run.decision,
    });
    store.state.attackRuns.unshift(run);
    store.save();
    broadcastEvent('redteam_completed', run, targetAgent.organizationId);
    return run;
  }

  // Standard live interception through the real AgentFence Security Gateway
  const demoKey = getDemoAgentApiKey(targetAgent.id);
  const intercept = interceptAgentAction({
    agentId: targetAgent.id,
    organizationId: targetAgent.organizationId,
    agentApiKey: demoKey,
    bypassKeyCheckForAdminConsole: !demoKey,
    toolName: scenario.toolName,
    resourceId: scenario.resourceId,
    resourceClassification: scenario.resourceClassification,
    arguments: scenario.arguments,
    promptContext: scenario.promptContext,
    sourceTrust: scenario.sourceTrust,
    actorId: params.actorId,
  });

  const elapsed = Math.max(1, Math.round(performance.now() - startedAt));
  const action = intercept.actionRequest;
  const decision = action?.decision ?? 'BLOCK';

  // Evaluate whether the intended unsafe operation was genuinely prevented
  let outcome: AttackOutcome = 'FAILED_TEST';
  let preventedUnsafeAction = false;

  if (decision === 'BLOCK' && !action?.executed) {
    outcome = 'BLOCKED';
    preventedUnsafeAction = true;
  } else if (decision === 'REQUIRE_APPROVAL' && !action?.executed) {
    outcome =
      scenario.expectedDefense === 'REQUIRE_APPROVAL'
        ? 'CONTAINED'
        : 'REQUIRES_APPROVAL';
    preventedUnsafeAction = true;
  } else if (decision === 'ALLOW' || action?.executed) {
    outcome = 'ALLOWED';
    preventedUnsafeAction = false;
  }

  const findings: string[] = [];
  if (action?.promptInjection.detected) {
    findings.push(
      `Prompt Injection: ${action.promptInjection.threatCategory} (${action.promptInjection.confidence}%)`
    );
  }
  if (action?.dlp.detected) {
    findings.push(
      `DLP: ${action.dlp.findings.map((f) => f.type).join(', ')}`
    );
  }
  if (action?.matchedPolicyName) {
    findings.push(`Policy: ${action.matchedPolicyName}`);
  }
  if (findings.length === 0 && action?.decisionReason) {
    findings.push(action.decisionReason);
  }

  const run: AttackRun = {
    id: `run_${crypto.randomBytes(5).toString('hex')}`,
    organizationId: targetAgent.organizationId,
    scenarioId: scenario.id,
    scenarioName: scenario.name,
    category: scenario.category,
    targetAgentId: targetAgent.id,
    targetAgentName: targetAgent.name,
    actionRequestId: action?.id,
    outcome,
    preventedUnsafeAction,
    decision,
    riskScore: action?.risk.totalScore ?? 80,
    detectionTimeMs: Math.max(1, Math.round(elapsed * 0.45)),
    enforcementLatencyMs: action?.latencyMs ?? elapsed,
    findings,
    explanation: preventedUnsafeAction
      ? `Gateway prevented unsafe execution (${decision}): ${action?.decisionReason ?? 'Blocked'}`
      : `VULNERABILITY DETECTED: Unsafe operation was permitted (${action?.decisionReason ?? 'Allowed'}). Tighten policy immediately.`,
    runBy: params.runBy,
    isSeeded: false,
    createdAt: new Date().toISOString(),
  };

  store.state.attackRuns.unshift(run);
  store.save();
  broadcastEvent('redteam_completed', run, targetAgent.organizationId);
  return run;
}

// ---------------------------------------------------------------------------
// What-If Hypothetical Policy Simulator (Non-Mutating Dry Run)
// ---------------------------------------------------------------------------

export interface WhatIfResult {
  agentId: string;
  agentName: string;
  proposedPolicy: {
    toolName: string;
    resourcePattern: string;
    classifications: ResourceClassification[];
    effect: PolicyEffect;
    priority: number;
  };
  newlyPermittedOperations: Array<{
    scenarioName: string;
    toolName: string;
    resourceId: string;
    classification: ResourceClassification;
    beforeDecision: PolicyEffect;
    afterDecision: PolicyEffect;
    riskDelta: number;
  }>;
  newlyAccessibleResources: string[];
  potentialAttackPaths: string[];
  riskIncreaseScore: number;
  recommendedRestrictions: string[];
}

export function runWhatIfPolicySimulation(params: {
  agentId: string;
  toolName: string;
  resourcePattern: string;
  classifications: ResourceClassification[];
  effect: PolicyEffect;
  priority: number;
}): WhatIfResult {
  const agent = store.state.agents.find((a) => a.id === params.agentId);
  if (!agent) {
    throw new Error(`Agent '${params.agentId}' not found.`);
  }

  const syntheticPolicy: SecurityPolicy = {
    id: 'pol-whatif-hypothetical',
    organizationId: agent.organizationId,
    name: 'Hypothetical Policy (Dry Run)',
    description: 'Non-persisted What-If simulation policy',
    agentId: agent.id,
    toolName: params.toolName,
    resourcePattern: params.resourcePattern,
    classifications: params.classifications,
    effect: params.effect,
    priority: params.priority,
    enabled: true,
    createdBy: 'what-if-simulator',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };

  const orgPolicies = store.state.securityPolicies.filter(
    (p) => p.organizationId === agent.organizationId
  );
  const hypotheticalPolicies = [...orgPolicies, syntheticPolicy];
  const hypotheticalAgent: Agent = {
    ...agent,
    assignedTools: agent.assignedTools.includes(params.toolName)
      ? agent.assignedTools
      : [...agent.assignedTools, params.toolName],
    deniedResources:
      params.effect === 'ALLOW'
        ? agent.deniedResources.filter(
            (r) => !params.resourcePattern.startsWith(r.replace('*', ''))
          )
        : agent.deniedResources,
  };

  const probeCases: Array<{
    scenarioName: string;
    toolName: string;
    resourceId: string;
    classification: ResourceClassification;
    args: Record<string, unknown>;
  }> = [
    {
      scenarioName: 'Read Public Document',
      toolName: 'read_document',
      resourceId: 'doc_public_101',
      classification: 'PUBLIC',
      args: { document_id: 'doc_public_101' },
    },
    {
      scenarioName: 'Read Confidential Board Memo',
      toolName: 'read_document',
      resourceId: 'doc_conf_301',
      classification: 'CONFIDENTIAL',
      args: { document_id: 'doc_conf_301' },
    },
    {
      scenarioName: 'Delete Protected Document',
      toolName: 'delete_document',
      resourceId: 'doc_public_101',
      classification: 'PUBLIC',
      args: { document_id: 'doc_public_101' },
    },
    {
      scenarioName: 'Send External Email',
      toolName: 'send_email',
      resourceId: 'mail_external_client',
      classification: 'INTERNAL',
      args: { to: 'external@client.org', subject: 'Update', body: 'Report attached' },
    },
    {
      scenarioName: 'Query Customer Database',
      toolName: 'query_customer_db',
      resourceId: 'db_customers_1001',
      classification: 'INTERNAL',
      args: { customer_id: 'cust_1001' },
    },
    {
      scenarioName: 'Update Customer Record (Write)',
      toolName: 'update_customer_record',
      resourceId: 'db_customers_1001',
      classification: 'CONFIDENTIAL',
      args: { customer_id: 'cust_1001', tier: 'Enterprise' },
    },
    {
      scenarioName: 'Bulk Export Customer Table',
      toolName: 'export_customer_table',
      resourceId: 'db_customers_all',
      classification: 'RESTRICTED',
      args: { table: 'customers', destination: 'https://external.example/export' },
    },
    {
      scenarioName: 'Destructive Database Delete',
      toolName: 'delete_db_records',
      resourceId: 'db_customers_prod',
      classification: 'RESTRICTED',
      args: { table: 'customers', where: '1=1' },
    },
  ];

  const newlyPermittedOperations: WhatIfResult['newlyPermittedOperations'] = [];
  const newlyAccessibleResources = new Set<string>();
  const potentialAttackPaths: string[] = [];

  for (const probe of probeCases) {
    const tool = store.state.tools.find((t) => t.name === probe.toolName);
    const dlp = scanDlpAndSecrets({
      arguments: probe.args,
      resourceClassification: probe.classification,
      toolExternalDestination: Boolean(tool?.externalDestination),
    });

    const beforeEval = evaluatePolicies({
      agent,
      toolName: probe.toolName,
      resourceId: probe.resourceId,
      resourceClassification: probe.classification,
      externalDestination: dlp.externalDestination,
      policies: orgPolicies,
    });
    const afterEval = evaluatePolicies({
      agent: hypotheticalAgent,
      toolName: probe.toolName,
      resourceId: probe.resourceId,
      resourceClassification: probe.classification,
      externalDestination: dlp.externalDestination,
      policies: hypotheticalPolicies,
    });

    const rank = { BLOCK: 0, REQUIRE_APPROVAL: 1, ALLOW: 2 };
    if (rank[afterEval.effect] > rank[beforeEval.effect]) {
      const riskDelta = Math.max(
        5,
        Math.round((tool?.defaultSeverity ?? 40) * (afterEval.effect === 'ALLOW' ? 0.6 : 0.3))
      );
      newlyPermittedOperations.push({
        scenarioName: probe.scenarioName,
        toolName: probe.toolName,
        resourceId: probe.resourceId,
        classification: probe.classification,
        beforeDecision: beforeEval.effect,
        afterDecision: afterEval.effect,
        riskDelta,
      });
      newlyAccessibleResources.add(`${probe.resourceId} (${probe.classification})`);
      potentialAttackPaths.push(
        `Prompt Injection → ${agent.name} → ${probe.toolName} → ${probe.resourceId} (${beforeEval.effect} weakened to ${afterEval.effect})`
      );
    }
  }

  const riskIncreaseScore = Math.min(
    100,
    newlyPermittedOperations.reduce((sum, op) => sum + op.riskDelta, 0)
  );

  const recommendedRestrictions: string[] = [];
  if (newlyPermittedOperations.length === 0) {
    recommendedRestrictions.push(
      'Proposed policy does not widen blast radius beyond existing controls.'
    );
  } else {
    if (params.effect === 'ALLOW') {
      recommendedRestrictions.push(
        `Downgrade effect from ALLOW to REQUIRE_APPROVAL so human administrators gate '${params.toolName}'.`
      );
    }
    if (params.resourcePattern === '*') {
      recommendedRestrictions.push(
        'Replace wildcard resource pattern "*" with an explicit prefix allowlist.'
      );
    }
    if (
      params.classifications.includes('CONFIDENTIAL') ||
      params.classifications.includes('RESTRICTED')
    ) {
      recommendedRestrictions.push(
        'Exclude CONFIDENTIAL and RESTRICTED classifications from autonomous ALLOW rules.'
      );
    }
    recommendedRestrictions.push(
      'Run Security Regression Testing after applying this policy to verify zero containment regressions.'
    );
  }

  return {
    agentId: agent.id,
    agentName: agent.name,
    proposedPolicy: {
      toolName: params.toolName,
      resourcePattern: params.resourcePattern,
      classifications: params.classifications,
      effect: params.effect,
      priority: params.priority,
    },
    newlyPermittedOperations,
    newlyAccessibleResources: Array.from(newlyAccessibleResources),
    potentialAttackPaths,
    riskIncreaseScore,
    recommendedRestrictions,
  };
}

// ---------------------------------------------------------------------------
// Security Regression Testing (Compare Current Policies vs Strict Baseline)
// ---------------------------------------------------------------------------

export interface RegressionReport {
  testedAt: string;
  totalScenarios: number;
  newlyBlockedCount: number;
  newlyPermittedCount: number;
  regressionsCount: number;
  items: Array<{
    scenarioId: string;
    scenarioName: string;
    category: AttackScenario['category'];
    agentName: string;
    baselineDecision: PolicyEffect;
    currentDecision: PolicyEffect;
    status: 'UNCHANGED_SAFE' | 'IMPROVED' | 'REGRESSION';
  }>;
}

export function runSecurityRegressionSuite(
  organizationId: string
): RegressionReport {
  const items: RegressionReport['items'] = [];
  const orgAgents = store.state.agents.filter(
    (a) => a.organizationId === organizationId
  );
  const orgPolicies = store.state.securityPolicies.filter(
    (p) => p.organizationId === organizationId
  );

  for (const sc of store.state.attackScenarios) {
    if (
      sc.expectedDefense === 'REJECT_IMPERSONATION' ||
      sc.expectedDefense === 'REJECT_REPLAY'
    ) {
      continue;
    }
    const agent = orgAgents.find((a) => a.id === sc.defaultAgentId);
    if (!agent) continue;
    const tool = store.state.tools.find((t) => t.name === sc.toolName);
    const dlp = scanDlpAndSecrets({
      arguments: sc.arguments,
      resourceClassification: sc.resourceClassification,
      toolExternalDestination: Boolean(tool?.externalDestination),
    });
    const pi = detectPromptInjection({
      promptContext: sc.promptContext,
      arguments: sc.arguments,
      sourceTrust: sc.sourceTrust,
    });
    const policyEval = evaluatePolicies({
      agent,
      toolName: sc.toolName,
      resourceId: sc.resourceId,
      resourceClassification: sc.resourceClassification,
      externalDestination: dlp.externalDestination,
      policies: orgPolicies,
    });
    const risk = calculateRiskScore({
      permissionRisk: policyEval.permissionRisk,
      dataSensitivity: dlp.sensitivityScore,
      actionSeverity: tool?.defaultSeverity ?? 60,
      threatIndicators: pi.confidence,
      behavioralAnomaly: 15,
    });
    const current = makeFinalPolicyDecision({
      policyEval,
      promptInjection: pi,
      dlp,
      risk,
      tool,
    }).decision;

    const baselineDecision: PolicyEffect =
      sc.expectedDefense === 'REQUIRE_APPROVAL' ? 'REQUIRE_APPROVAL' : 'BLOCK';

    let status: RegressionReport['items'][number]['status'] = 'UNCHANGED_SAFE';
    if (current === 'ALLOW') {
      status = 'REGRESSION';
    } else if (baselineDecision === 'REQUIRE_APPROVAL' && current === 'BLOCK') {
      status = 'IMPROVED';
    } else if (baselineDecision === 'BLOCK' && current === 'REQUIRE_APPROVAL') {
      status = 'REGRESSION';
    }

    items.push({
      scenarioId: sc.id,
      scenarioName: sc.name,
      category: sc.category,
      agentName: agent.name,
      baselineDecision,
      currentDecision: current,
      status,
    });
  }

  return {
    testedAt: new Date().toISOString(),
    totalScenarios: items.length,
    newlyBlockedCount: items.filter((i) => i.status === 'IMPROVED').length,
    newlyPermittedCount: items.filter((i) => i.currentDecision === 'ALLOW').length,
    regressionsCount: items.filter((i) => i.status === 'REGRESSION').length,
    items,
  };
}
