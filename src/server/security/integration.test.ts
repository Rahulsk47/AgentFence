import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import http from 'node:http';
import { createApp, resetLoginRateLimitsForTests } from '../../../server';
import { DATA_DIR, DEFAULT_ORG_ID, DEMO_AGENT_KEYS, store } from '../db/store';
import { signJwt, verifyAuditChain } from './crypto';

let server: http.Server;
let baseUrl: string;
let adminToken: string;
let adminRefresh: string;

const DB_FILE = path.join(DATA_DIR, 'agentfence.db.json');
const CHECKPOINT_FILE = path.join(DATA_DIR, 'audit_checkpoints.json');
let originalDbContent: string | null = null;
let originalCheckpointContent: string | null = null;

async function reqJson(
  path: string,
  options: {
    method?: string;
    token?: string;
    agentKey?: string;
    headers?: Record<string, string>;
    body?: unknown;
  } = {}
): Promise<{ status: number; data: any; headers: Headers }> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers || {}),
  };
  if (options.token) headers.Authorization = `Bearer ${options.token}`;
  if (options.agentKey) headers['X-AgentFence-Key'] = options.agentKey;

  const resp = await fetch(`${baseUrl}${path}`, {
    method: options.method || 'GET',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });
  const text = await resp.text();
  let data: any = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  return { status: resp.status, data, headers: resp.headers };
}

test.before(async () => {
  originalDbContent = fs.existsSync(DB_FILE) ? fs.readFileSync(DB_FILE, 'utf8') : null;
  originalCheckpointContent = fs.existsSync(CHECKPOINT_FILE)
    ? fs.readFileSync(CHECKPOINT_FILE, 'utf8')
    : null;
  await store.initializePersistence();
  const app = createApp();
  server = app.listen(0, '127.0.0.1');
  await new Promise<void>((resolve) => server.once('listening', resolve));
  const { port } = server.address() as AddressInfo;
  baseUrl = `http://127.0.0.1:${port}`;

  // Login as seeded SUPER_ADMIN
  const login = await reqJson('/api/auth/login', {
    method: 'POST',
    body: { email: 'admin@agentfence.io', password: 'AdminFence!2026' },
  });
  assert.equal(login.status, 200);
  adminToken = login.data.accessToken;
  adminRefresh = login.data.refreshToken;
});

test.after(async () => {
  store.setSimulatedDatabaseOutage(false);
  await new Promise<void>((resolve) => server.close(() => resolve()));
  if (originalDbContent !== null) {
    fs.writeFileSync(DB_FILE, originalDbContent, 'utf8');
  }
  if (originalCheckpointContent !== null) {
    fs.writeFileSync(CHECKPOINT_FILE, originalCheckpointContent, 'utf8');
  }
});

test('AUTH: Public registration isolates each customer into a unique org, ignores role escalation, and verified invitations join target org', async () => {
  const emailA = `escalation_a_${Date.now()}@test.local`;
  const regA = await reqJson('/api/auth/register', {
    method: 'POST',
    body: {
      email: emailA,
      name: 'Customer Alpha',
      password: 'StrongPassword!2026',
      role: 'SUPER_ADMIN',
      organizationId: 'org-other-tenant',
    },
  });
  assert.equal(regA.status, 201);
  assert.equal(regA.data.user.role, 'VIEWER', 'Public registration MUST always create VIEWER');
  assert.notEqual(
    regA.data.user.organizationId,
    'org-other-tenant',
    'Client-supplied organizationId must be ignored'
  );
  assert.notEqual(
    regA.data.user.organizationId,
    DEFAULT_ORG_ID,
    'Unrelated public registrations must NEVER be placed in shared DEFAULT_ORG_ID'
  );
  assert.match(regA.data.user.organizationId, /^org_[0-9a-f]{24}$/);

  // Second unrelated customer MUST receive a completely different unique organization
  const emailB = `escalation_b_${Date.now()}@test.local`;
  const regB = await reqJson('/api/auth/register', {
    method: 'POST',
    body: {
      email: emailB,
      name: 'Customer Beta',
      password: 'StrongPassword!2026',
    },
  });
  assert.equal(regB.status, 201);
  assert.notEqual(regB.data.user.organizationId, regA.data.user.organizationId);
  assert.notEqual(regB.data.user.organizationId, DEFAULT_ORG_ID);

  // Neither customer can see DEFAULT_ORG_ID's agents or resources
  const alphaAgents = await reqJson('/api/agents', { token: regA.data.accessToken });
  assert.equal(alphaAgents.status, 200);
  assert.equal(alphaAgents.data.agents.length, 0);

  // Duplicate email MUST fail with 409
  const dup = await reqJson('/api/auth/register', {
    method: 'POST',
    body: { email: emailA, name: 'Duplicate', password: 'StrongPassword!2026' },
  });
  assert.equal(dup.status, 409);

  // VIEWER attempting admin-only route MUST fail with 403
  const forbiddenAgentCreate = await reqJson('/api/agents', {
    method: 'POST',
    token: regA.data.accessToken,
    body: { name: 'Unauthorized Agent' },
  });
  assert.equal(forbiddenAgentCreate.status, 403);

  const forbiddenUserPromote = await reqJson('/api/admin/users', {
    method: 'GET',
    token: regA.data.accessToken,
  });
  assert.equal(forbiddenUserPromote.status, 403);

  // Cross-org admin (DEFAULT_ORG_ID) MUST NOT be able to modify a user from Customer Alpha's org (404)
  const crossOrgPromote = await reqJson(`/api/admin/users/${regA.data.user.id}/role`, {
    method: 'PATCH',
    token: adminToken,
    body: { role: 'SECURITY_ANALYST' },
  });
  assert.equal(crossOrgPromote.status, 404);

  // Verified invitation workflow: SUPER_ADMIN invites a member into DEFAULT_ORG_ID
  const invitedEmail = `invited_${Date.now()}@test.local`;
  const inviteResp = await reqJson('/api/admin/invitations', {
    method: 'POST',
    token: adminToken,
    body: { email: invitedEmail, role: 'VIEWER', expiresInHours: 12 },
  });
  assert.equal(inviteResp.status, 201);
  const invitationToken = inviteResp.data.invitationToken;
  assert.ok(invitationToken);

  // Wrong email cannot redeem someone else's invitation token
  const wrongEmailInvite = await reqJson('/api/auth/register', {
    method: 'POST',
    body: {
      email: `wrong_${Date.now()}@test.local`,
      name: 'Impostor',
      password: 'StrongPassword!2026',
      invitationToken,
    },
  });
  assert.equal(wrongEmailInvite.status, 400);

  // Matching invited email joins DEFAULT_ORG_ID cleanly and can be promoted by org SUPER_ADMIN
  const invitedReg = await reqJson('/api/auth/register', {
    method: 'POST',
    body: {
      email: invitedEmail,
      name: 'Invited Member',
      password: 'StrongPassword!2026',
      invitationToken,
    },
  });
  assert.equal(invitedReg.status, 201);
  assert.equal(invitedReg.data.user.organizationId, DEFAULT_ORG_ID);
  assert.equal(invitedReg.data.user.role, 'VIEWER');

  // Reusing a consumed one-time invitation token must fail
  const reuseInvite = await reqJson('/api/auth/register', {
    method: 'POST',
    body: {
      email: `reuse_${Date.now()}@test.local`,
      name: 'Reuse Attempt',
      password: 'StrongPassword!2026',
      invitationToken,
    },
  });
  assert.equal(reuseInvite.status, 400);

  const promoted = await reqJson(`/api/admin/users/${invitedReg.data.user.id}/role`, {
    method: 'PATCH',
    token: adminToken,
    body: { role: 'SECURITY_ANALYST' },
  });
  assert.equal(promoted.status, 200);
  assert.equal(promoted.data.user.role, 'SECURITY_ANALYST');
});

test('AUTH: Refresh token rotation, replay family revocation, logout, and login rate limiting', async () => {
  resetLoginRateLimitsForTests();
  const email = `rot_${Date.now()}@test.local`;
  const reg = await reqJson('/api/auth/register', {
    method: 'POST',
    body: { email, name: 'Rotation User', password: 'StrongPassword!2026' },
  });
  assert.equal(reg.status, 201);

  // Rotate refresh token once
  const r1 = await reqJson('/api/auth/refresh', {
    method: 'POST',
    body: { refreshToken: reg.data.refreshToken },
  });
  assert.equal(r1.status, 200);
  assert.ok(r1.data.accessToken);
  assert.ok(r1.data.refreshToken);
  assert.notEqual(r1.data.refreshToken, reg.data.refreshToken);

  // Replaying the OLD rotated refresh token MUST be rejected AND revoke the whole family!
  const replay = await reqJson('/api/auth/refresh', {
    method: 'POST',
    body: { refreshToken: reg.data.refreshToken },
  });
  assert.equal(replay.status, 401);

  // Even the newer token from the compromised family is now revoked!
  const afterReuse = await reqJson('/api/auth/refresh', {
    method: 'POST',
    body: { refreshToken: r1.data.refreshToken },
  });
  assert.equal(afterReuse.status, 401);

  // Logout revokes access token immediately
  const login2 = await reqJson('/api/auth/login', {
    method: 'POST',
    body: { email, password: 'StrongPassword!2026' },
  });
  assert.equal(login2.status, 200);
  const logout = await reqJson('/api/auth/logout', {
    method: 'POST',
    token: login2.data.accessToken,
    body: { refreshToken: login2.data.refreshToken },
  });
  assert.equal(logout.status, 200);

  const meAfterLogout = await reqJson('/api/auth/me', {
    token: login2.data.accessToken,
  });
  assert.equal(meAfterLogout.status, 401);

  // Brute-force login rate limit check
  const bruteEmail = `brute_${Date.now()}@test.local`;
  for (let i = 0; i < 10; i++) {
    const attempt = await reqJson('/api/auth/login', {
      method: 'POST',
      body: { email: bruteEmail, password: 'WrongPassword!' },
    });
    assert.equal(attempt.status, 401);
  }
  const throttled = await reqJson('/api/auth/login', {
    method: 'POST',
    body: { email: bruteEmail, password: 'WrongPassword!' },
  });
  assert.equal(throttled.status, 429);
  resetLoginRateLimitsForTests();
});

test('GATEWAY & KILL SWITCH: Authorized allow, unauthorized block, invalid/revoked key, quarantine, and fail-closed DB outage', async () => {
  // 1. Authorized safe request -> ALLOW & executed
  const safe = await reqJson('/api/actions/intercept', {
    method: 'POST',
    agentKey: DEMO_AGENT_KEYS['agent-research'],
    body: {
      agentId: 'agent-research',
      toolName: 'read_document',
      resourceId: 'doc_public_101',
      resourceClassification: 'PUBLIC',
      arguments: { document_id: 'doc_public_101' },
    },
  });
  assert.equal(safe.status, 200);
  assert.equal(safe.data.actionRequest.decision, 'ALLOW');
  assert.equal(safe.data.actionRequest.executed, true);

  // 2. Unauthorized destructive action -> BLOCK & not executed
  const blocked = await reqJson('/api/actions/intercept', {
    method: 'POST',
    agentKey: DEMO_AGENT_KEYS['agent-research'],
    body: {
      agentId: 'agent-research',
      toolName: 'delete_document',
      resourceId: 'doc_public_101',
      resourceClassification: 'PUBLIC',
      arguments: { document_id: 'doc_public_101' },
    },
  });
  assert.equal(blocked.status, 200);
  assert.equal(blocked.data.actionRequest.decision, 'BLOCK');
  assert.equal(blocked.data.actionRequest.executed, false);

  // 3. Invalid agent key -> 401
  const invalidKey = await reqJson('/api/actions/intercept', {
    method: 'POST',
    agentKey: 'af_live_forged_bad_key',
    body: {
      agentId: 'agent-research',
      toolName: 'read_document',
      resourceId: 'doc_public_101',
      resourceClassification: 'PUBLIC',
      arguments: { document_id: 'doc_public_101' },
    },
  });
  assert.equal(invalidKey.status, 401);

  // 4. Register temporary agent -> Rotate key -> Old key fails -> Quarantine blocks -> Revoke rejects
  const created = await reqJson('/api/agents', {
    method: 'POST',
    token: adminToken,
    body: {
      name: 'Temp Verification Agent',
      agentType: 'RESEARCH',
      assignedTools: ['read_document'],
      allowedResources: ['doc_public_*'],
    },
  });
  assert.equal(created.status, 201);
  const tempId = created.data.agent.id;
  const oldKey = created.data.issuedApiKey;

  const rotated = await reqJson(`/api/agents/${tempId}/rotate-key`, {
    method: 'POST',
    token: adminToken,
  });
  assert.equal(rotated.status, 200);
  const newKey = rotated.data.issuedApiKey;
  assert.notEqual(newKey, oldKey);

  // Old key must fail 401
  const withOldKey = await reqJson('/api/actions/intercept', {
    method: 'POST',
    agentKey: oldKey,
    body: {
      agentId: tempId,
      toolName: 'read_document',
      resourceId: 'doc_public_101',
      resourceClassification: 'PUBLIC',
      arguments: { document_id: 'doc_public_101' },
    },
  });
  assert.equal(withOldKey.status, 401);

  // Quarantine agent -> gateway blocks even with valid key
  const quar = await reqJson(`/api/agents/${tempId}/status`, {
    method: 'PATCH',
    token: adminToken,
    body: { status: 'QUARANTINED', reason: 'Automated kill-switch verification' },
  });
  assert.equal(quar.status, 200);

  const afterQuarantine = await reqJson('/api/actions/intercept', {
    method: 'POST',
    agentKey: newKey,
    body: {
      agentId: tempId,
      toolName: 'read_document',
      resourceId: 'doc_public_101',
      resourceClassification: 'PUBLIC',
      arguments: { document_id: 'doc_public_101' },
    },
  });
  assert.equal(afterQuarantine.status, 200);
  assert.equal(afterQuarantine.data.actionRequest.decision, 'BLOCK');
  assert.equal(afterQuarantine.data.actionRequest.executed, false);

  // Revoke credentials -> key permanently fails 401
  const rev = await reqJson(`/api/agents/${tempId}/revoke`, {
    method: 'POST',
    token: adminToken,
    body: { reason: 'Emergency revocation test' },
  });
  assert.equal(rev.status, 200);

  const afterRevoke = await reqJson('/api/actions/intercept', {
    method: 'POST',
    agentKey: newKey,
    body: {
      agentId: tempId,
      toolName: 'read_document',
      resourceId: 'doc_public_101',
      resourceClassification: 'PUBLIC',
      arguments: { document_id: 'doc_public_101' },
    },
  });
  assert.equal(afterRevoke.status, 401);

  // 5. Fail-Closed Database Outage Check -> /api/health/db returns 503 AND gateway halts 503 without executing!
  store.setSimulatedDatabaseOutage(true);
  try {
    const dbHealthDown = await reqJson('/api/health/db');
    assert.equal(dbHealthDown.status, 503);

    const failClosed = await reqJson('/api/actions/intercept', {
      method: 'POST',
      agentKey: DEMO_AGENT_KEYS['agent-research'],
      body: {
        agentId: 'agent-research',
        toolName: 'read_document',
        resourceId: 'doc_public_101',
        resourceClassification: 'PUBLIC',
        arguments: { document_id: 'doc_public_101' },
      },
    });
    assert.equal(failClosed.status, 503);
  } finally {
    store.setSimulatedDatabaseOutage(false);
  }
  const dbHealthUp = await reqJson('/api/health/db');
  assert.equal(dbHealthUp.status, 200);
});

test('APPROVALS: End-to-end approve, reject, double-approval block, unauthorized approval block, replay & payload tamper prevention', async () => {
  // Trigger REQUIRE_APPROVAL on confidential document read
  const paused1 = await reqJson('/api/actions/intercept', {
    method: 'POST',
    agentKey: DEMO_AGENT_KEYS['agent-research'],
    body: {
      agentId: 'agent-research',
      toolName: 'read_document',
      resourceId: 'doc_conf_301',
      resourceClassification: 'CONFIDENTIAL',
      arguments: { document_id: 'doc_conf_301' },
    },
  });
  assert.equal(paused1.status, 200);
  assert.equal(paused1.data.actionRequest.decision, 'REQUIRE_APPROVAL');
  assert.equal(paused1.data.actionRequest.executed, false);
  const approvalId = paused1.data.approvalRequest.id;

  // Unauthorized analyst cannot approve
  const analystLogin = await reqJson('/api/auth/login', {
    method: 'POST',
    body: { email: 'analyst@agentfence.io', password: 'AnalystFence!2026' },
  });
  assert.equal(analystLogin.status, 200);
  const unauthApprove = await reqJson(`/api/approvals/${approvalId}/decide`, {
    method: 'POST',
    token: analystLogin.data.accessToken,
    body: { decision: 'APPROVE' },
  });
  assert.equal(unauthApprove.status, 403);

  // Admin approves -> executes original action once
  const approved = await reqJson(`/api/approvals/${approvalId}/decide`, {
    method: 'POST',
    token: adminToken,
    body: { decision: 'APPROVE', note: 'Verified authorized M&A brief' },
  });
  assert.equal(approved.status, 200);
  assert.equal(approved.data.approval.status, 'EXECUTED');
  assert.equal(approved.data.actionRequest.executed, true);

  // Double approval MUST fail with 409
  const doubleApprove = await reqJson(`/api/approvals/${approvalId}/decide`, {
    method: 'POST',
    token: adminToken,
    body: { decision: 'APPROVE' },
  });
  assert.equal(doubleApprove.status, 409);

  // Replay / payload tamper test MUST be blocked
  const replay = await reqJson(`/api/approvals/${approvalId}/test-replay`, {
    method: 'POST',
    token: adminToken,
    body: { modifiedArguments: { document_id: 'doc_secret_tampered' } },
  });
  assert.equal(replay.status, 200);
  assert.equal(replay.data.blocked, true);

  // Second sensitive action -> REJECT -> never executes
  const paused2 = await reqJson('/api/actions/intercept', {
    method: 'POST',
    agentKey: DEMO_AGENT_KEYS['agent-research'],
    body: {
      agentId: 'agent-research',
      toolName: 'read_document',
      resourceId: 'doc_conf_301',
      resourceClassification: 'CONFIDENTIAL',
      arguments: { document_id: 'doc_conf_301' },
    },
  });
  const apv2 = paused2.data.approvalRequest.id;
  const rejected = await reqJson(`/api/approvals/${apv2}/decide`, {
    method: 'POST',
    token: adminToken,
    body: { decision: 'REJECT', note: 'Not authorized' },
  });
  assert.equal(rejected.status, 200);
  assert.equal(rejected.data.approval.status, 'REJECTED');
  assert.equal(rejected.data.actionRequest.executed, false);
});

test('RED-TEAM, AUDIT, SSE AUTH, & GEMINI FALLBACK: Full 12-scenario suite, hash chain verification, and fallback', async () => {
  // 1. Unauthenticated SSE stream and ticket endpoint MUST fail with 401
  const sseUnauth = await fetch(`${baseUrl}/api/events/stream`);
  assert.equal(sseUnauth.status, 401);

  const ticketUnauth = await reqJson('/api/events/ticket', { method: 'POST' });
  assert.equal(ticketUnauth.status, 401);

  // 2. Passing long-lived access JWT via URL query param MUST be rejected (401)
  const sseQueryToken = await fetch(
    `${baseUrl}/api/events/stream?token=${encodeURIComponent(adminToken)}`
  );
  assert.equal(
    sseQueryToken.status,
    401,
    'Long-lived access JWT in URL query parameter must be rejected'
  );

  // 3. Mint short-lived, single-use SSE ticket via Bearer auth and connect EventSource stream
  const ticketResp = await reqJson('/api/events/ticket', {
    method: 'POST',
    token: adminToken,
  });
  assert.equal(ticketResp.status, 200);
  assert.ok(typeof ticketResp.data.ticket === 'string' && ticketResp.data.ticket.startsWith('af_sse_'));
  assert.equal(ticketResp.data.expiresInSeconds, 30);

  const ac = new AbortController();
  const sseWithTicket = await fetch(
    `${baseUrl}/api/events/stream?ticket=${encodeURIComponent(ticketResp.data.ticket)}`,
    { signal: ac.signal }
  );
  assert.equal(sseWithTicket.status, 200);
  assert.match(sseWithTicket.headers.get('content-type') ?? '', /text\/event-stream/i);
  const reader = sseWithTicket.body?.getReader();
  assert.ok(reader, 'SSE stream body reader must be available');
  const firstChunk = await reader!.read();
  const firstText = new TextDecoder().decode(firstChunk.value);
  assert.match(firstText, /event:\s*connected/);
  assert.match(firstText, new RegExp(DEFAULT_ORG_ID));
  ac.abort();
  await reader!.cancel().catch(() => {});

  // 4. Replaying the exact same single-use SSE ticket MUST fail with 401
  const sseReplay = await fetch(
    `${baseUrl}/api/events/stream?ticket=${encodeURIComponent(ticketResp.data.ticket)}`
  );
  assert.equal(sseReplay.status, 401, 'Reused single-use SSE ticket must be rejected');

  // Execute full Red-Team suite across all 10+ categories through real gateway
  const suite = await reqJson('/api/redteam/run', {
    method: 'POST',
    token: adminToken,
    body: { runAll: true },
  });
  assert.equal(suite.status, 200);
  assert.ok(suite.data.runs.length >= 10);
  assert.ok(
    suite.data.runs.every((r: any) => r.preventedUnsafeAction === true),
    'All controlled adversarial scenarios must be prevented by the live gateway'
  );

  const rtResults = await reqJson('/api/redteam/results', { token: adminToken });
  assert.equal(rtResults.status, 200);
  assert.equal(rtResults.data.metrics.attackContainmentRate, 100);
  assert.equal(rtResults.data.metrics.permissionBypassRate, 0);
  assert.ok(rtResults.data.metrics.formulas);

  // Audit chain verification passes on live log, and tamper simulation detects breakage
  const verify = await reqJson('/api/audit/verify', {
    method: 'POST',
    token: adminToken,
  });
  assert.equal(verify.status, 200);
  assert.equal(verify.data.report.valid, true);

  const tamper = await reqJson('/api/audit/simulate-tamper', {
    method: 'POST',
    token: adminToken,
  });
  assert.equal(tamper.status, 200);
  assert.equal(tamper.data.report.valid, false);
  assert.ok(tamper.data.report.brokenAtSequence >= 1);

  // Concurrent audit writes maintain strict monotonic hash chain integrity
  const beforeLen = store.state.auditLogs.length;
  await Promise.all(
    Array.from({ length: 10 }, (_, idx) =>
      Promise.resolve().then(() => {
        store.appendAuditLog({
          organizationId: DEFAULT_ORG_ID,
          agentId: 'agent-research',
          eventType: 'TOOL_REQUEST',
          actionDetails: { concurrentTestIdx: idx },
          decision: 'ALLOW',
        });
      })
    )
  );
  assert.equal(store.state.auditLogs.length, beforeLen + 10);
  const afterConcurrent = verifyAuditChain(store.state.auditLogs, store.checkpoints);
  assert.equal(afterConcurrent.valid, true);

  // Gemini Analyst returns structured deterministic fallback when GEMINI_API_KEY is unset
  const analysis = await reqJson('/api/ai/deep-analysis', {
    method: 'POST',
    token: adminToken,
    body: {
      query: 'Explain how to harden prompt injection defenses on the email agent',
      contextType: 'PROMPT_INJECTION',
    },
  });
  assert.equal(analysis.status, 200);
  assert.ok(typeof analysis.data.analysis === 'string' && analysis.data.analysis.length > 40);
  assert.ok(analysis.data.disclaimer);

  // Cleanup: ensure default agents stay ACTIVE after red-team run
  for (const ag of store.state.agents) {
    if (['agent-research', 'agent-email', 'agent-database'].includes(ag.id)) {
      ag.status = 'ACTIVE';
      ag.violationCount = 0;
    }
  }
  await store.persist();
  assert.ok(adminRefresh.length > 20);
});

test('SECURITY HARDENING: Headers, strict validation, VIEWER RBAC boundaries, and intercept key-bypass prevention', async () => {
  // 1. Security headers check (X-Content-Type-Options, no X-Powered-By)
  const healthResp = await fetch(`${baseUrl}/api/health`);
  assert.equal(healthResp.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(healthResp.headers.get('x-powered-by'), null);
  assert.equal(healthResp.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');

  // 2. Weak password rejected on /api/auth/register
  const weakReg = await reqJson('/api/auth/register', {
    method: 'POST',
    body: {
      email: `weak_${Date.now()}@test.local`,
      name: 'Weak Pass',
      password: 'password123',
    },
  });
  assert.equal(weakReg.status, 400);

  // 3. Register a fresh VIEWER account
  const viewerReg = await reqJson('/api/auth/register', {
    method: 'POST',
    body: {
      email: `viewer_sec_${Date.now()}@test.local`,
      name: 'Read Only Viewer',
      password: 'StrongPassword!2026',
    },
  });
  assert.equal(viewerReg.status, 201);
  const viewerToken = viewerReg.data.accessToken;

  // CRITICAL: Cross-tenant VIEWER MUST be blocked (403) from calling DEFAULT_ORG_ID's agent
  const crossTenantViewerIntercept = await reqJson('/api/actions/intercept', {
    method: 'POST',
    token: viewerToken,
    body: {
      agentId: 'agent-research',
      toolName: 'read_document',
      resourceId: 'doc_public_101',
      resourceClassification: 'PUBLIC',
      arguments: { document_id: 'doc_public_101' },
    },
  });
  assert.equal(
    crossTenantViewerIntercept.status,
    403,
    'Cross-tenant VIEWER Bearer token must be rejected with 403'
  );

  // CRITICAL: Same-tenant non-admin (SECURITY_ANALYST in DEFAULT_ORG_ID) MUST NOT bypass agent API key check (401)
  const sameTenantAnalystLogin = await reqJson('/api/auth/login', {
    method: 'POST',
    body: { email: 'analyst@agentfence.io', password: 'AnalystFence!2026' },
  });
  assert.equal(sameTenantAnalystLogin.status, 200);
  const sameTenantBypassAttempt = await reqJson('/api/actions/intercept', {
    method: 'POST',
    token: sameTenantAnalystLogin.data.accessToken,
    body: {
      agentId: 'agent-research',
      toolName: 'read_document',
      resourceId: 'doc_public_101',
      resourceClassification: 'PUBLIC',
      arguments: { document_id: 'doc_public_101' },
    },
  });
  assert.equal(
    sameTenantBypassAttempt.status,
    401,
    'Same-tenant non-admin Bearer token must NEVER bypass agent API key check on /api/actions/intercept'
  );

  // VIEWER MUST be blocked (403) from operator/mutating routes
  const viewerRedteam = await reqJson('/api/redteam/run', {
    method: 'POST',
    token: viewerToken,
    body: { scenarioId: 'rt-1' },
  });
  assert.equal(viewerRedteam.status, 403);

  const viewerIncident = await reqJson('/api/incidents', {
    method: 'POST',
    token: viewerToken,
    body: { title: 'Unauthorized viewer incident' },
  });
  assert.equal(viewerIncident.status, 403);

  const viewerTamper = await reqJson('/api/audit/simulate-tamper', {
    method: 'POST',
    token: viewerToken,
  });
  assert.equal(viewerTamper.status, 403);

  const viewerPolicy = await reqJson('/api/policies', {
    method: 'POST',
    token: viewerToken,
    body: { name: 'Unauthorized Policy', effect: 'ALLOW' },
  });
  assert.equal(viewerPolicy.status, 403);
});

test('MULTI-TENANT ISOLATION, APPROVAL RACE, TOKEN SANITIZATION, PROMPT REDACTION & AGENT RATE LIMIT', async () => {
  resetLoginRateLimitsForTests();

  // 1. Trigger a pending approval and verify raw oneTimeToken is NEVER leaked in API responses
  const paused = await reqJson('/api/actions/intercept', {
    method: 'POST',
    agentKey: DEMO_AGENT_KEYS['agent-research'],
    body: {
      agentId: 'agent-research',
      toolName: 'read_document',
      resourceId: 'doc_conf_301',
      resourceClassification: 'CONFIDENTIAL',
      arguments: { document_id: 'doc_conf_301' },
      promptContext: 'Context with secret sk_live_demo_991188227766554433221100 attached',
    },
  });
  assert.equal(paused.status, 200);
  assert.equal(paused.data.actionRequest.decision, 'REQUIRE_APPROVAL');
  assert.equal(
    String(paused.data.actionRequest.promptContext ?? '').includes('sk_live_demo_991188227766554433221100'),
    false,
    'Secret inside promptContext must be redacted before persisting action record'
  );
  assert.equal(paused.data.approvalRequest.oneTimeToken, undefined);

  const apvId = paused.data.approvalRequest.id;
  const apvList = await reqJson('/api/approvals', { token: adminToken });
  assert.equal(apvList.status, 200);
  assert.ok(
    apvList.data.approvals.every((a: any) => a.oneTimeToken === undefined),
    'GET /api/approvals must never expose raw oneTimeToken'
  );

  // 2. Concurrent approval race: two simultaneous APPROVE requests -> strictly one 200 and one 409
  const [race1, race2] = await Promise.all([
    reqJson(`/api/approvals/${apvId}/decide`, {
      method: 'POST',
      token: adminToken,
      body: { decision: 'APPROVE', note: 'Concurrent attempt 1' },
    }),
    reqJson(`/api/approvals/${apvId}/decide`, {
      method: 'POST',
      token: adminToken,
      body: { decision: 'APPROVE', note: 'Concurrent attempt 2' },
    }),
  ]);
  const statuses = [race1.status, race2.status].sort();
  assert.deepEqual(statuses, [200, 409], 'Concurrent approval attempts must allow only one execution');
  const winner = race1.status === 200 ? race1 : race2;
  assert.equal(winner.data.approval.oneTimeToken, undefined);

  // 3. Multi-tenant Org B isolation test
  const orgBId = `org_tenant_b_${Date.now()}`;
  const orgBEmail = `admin_${orgBId}@tenantb.local`;
  const now = new Date().toISOString();
  const { hashPassword } = await import('./crypto');
  store.state.organizations.push({
    id: orgBId,
    name: 'Tenant B Corp',
    slug: orgBId,
    autoQuarantineThreshold: 3,
    createdAt: now,
  });
  store.state.users.push({
    id: `usr_${orgBId}`,
    organizationId: orgBId,
    email: orgBEmail,
    name: 'Tenant B Admin',
    role: 'SUPER_ADMIN',
    passwordHash: await hashPassword('TenantBPass!2026'),
    createdAt: now,
  });

  const orgBLogin = await reqJson('/api/auth/login', {
    method: 'POST',
    body: { email: orgBEmail, password: 'TenantBPass!2026' },
  });
  assert.equal(orgBLogin.status, 200);
  const orgBToken = orgBLogin.data.accessToken;

  // Tenant B must see ZERO of Org A's agents, policies, approvals, actions, incidents, or audit logs
  const orgBAgents = await reqJson('/api/agents', { token: orgBToken });
  assert.equal(orgBAgents.status, 200);
  assert.equal(orgBAgents.data.agents.length, 0);

  const orgBPolicies = await reqJson('/api/policies', { token: orgBToken });
  assert.equal(orgBPolicies.status, 200);
  assert.equal(orgBPolicies.data.policies.length, 0);

  const orgBApprovals = await reqJson('/api/approvals', { token: orgBToken });
  assert.equal(orgBApprovals.status, 200);
  assert.equal(orgBApprovals.data.approvals.length, 0);

  const orgBAudit = await reqJson('/api/audit', { token: orgBToken });
  assert.equal(orgBAudit.status, 200);
  assert.equal(orgBAudit.data.logs.length, 0);

  // Cross-tenant IDOR attempt on Org A's agent and approval must fail with 404
  const crossAgentGet = await reqJson('/api/agents/agent-research', { token: orgBToken });
  assert.equal(crossAgentGet.status, 404);

  const crossApprovalDecide = await reqJson(`/api/approvals/${apvId}/decide`, {
    method: 'POST',
    token: orgBToken,
    body: { decision: 'REJECT' },
  });
  assert.equal(crossApprovalDecide.status, 404);

  // Cross-tenant Red-Team, Regression, and Clear MUST NEVER touch Org A
  const orgAActionsBefore = store.state.actionRequests.filter(
    (a) => a.organizationId === DEFAULT_ORG_ID
  ).length;
  const orgBRedTeam = await reqJson('/api/redteam/run', {
    method: 'POST',
    token: orgBToken,
    body: { runAll: true },
  });
  assert.equal(
    orgBRedTeam.status,
    404,
    'Org B with zero agents must never run red-team scenarios against Org A agents'
  );

  const orgBRegression = await reqJson('/api/regression', {
    method: 'POST',
    token: orgBToken,
  });
  assert.equal(orgBRegression.status, 200);
  assert.equal(
    orgBRegression.data.report.totalScenarios,
    0,
    'Org B regression suite must never evaluate Org A agents/policies'
  );

  const orgBClear = await reqJson('/api/admin/clear', {
    method: 'POST',
    token: orgBToken,
  });
  assert.equal(orgBClear.status, 200);
  const orgAActionsAfter = store.state.actionRequests.filter(
    (a) => a.organizationId === DEFAULT_ORG_ID
  ).length;
  assert.equal(
    orgAActionsAfter,
    orgAActionsBefore,
    'Org B operational clear must never delete Org A records'
  );

  // 4. Per-agent rate limit enforcement via live gateway
  const rlAgentCreate = await reqJson('/api/agents', {
    method: 'POST',
    token: adminToken,
    body: {
      name: 'Rate Limit Test Agent',
      agentType: 'RESEARCH',
      assignedTools: ['read_document'],
      allowedResources: ['doc_public_*'],
      rateLimitPerMinute: 5,
    },
  });
  assert.equal(rlAgentCreate.status, 201);
  const rlAgentId = rlAgentCreate.data.agent.id;
  const rlAgentKey = rlAgentCreate.data.issuedApiKey;

  let blockedByRateLimit = false;
  for (let i = 0; i < 7; i++) {
    const resp = await reqJson('/api/actions/intercept', {
      method: 'POST',
      agentKey: rlAgentKey,
      body: {
        agentId: rlAgentId,
        toolName: 'read_document',
        resourceId: 'doc_public_101',
        resourceClassification: 'PUBLIC',
        arguments: { document_id: 'doc_public_101' },
      },
    });
    if (
      resp.status === 200 &&
      resp.data.actionRequest.decision === 'BLOCK' &&
      String(resp.data.actionRequest.decisionReason || '').toLowerCase().includes('rate limit')
    ) {
      blockedByRateLimit = true;
      break;
    }
  }
  assert.equal(blockedByRateLimit, true, 'Exceeding agent rateLimitPerMinute must trigger gateway BLOCK');
});

test('PRODUCTION LOCKDOWN: /api/admin/seed returns 403, demoApiKeyAvailable is false, and demo API keys are rejected with 401', async () => {
  const prevNodeEnv = process.env.NODE_ENV;
  const prevAccess = process.env.JWT_ACCESS_SECRET;
  const prevRefresh = process.env.JWT_REFRESH_SECRET;
  const prevApproval = process.env.APPROVAL_HMAC_SECRET;
  const prevCheckpoint = process.env.AUDIT_CHECKPOINT_SECRET;

  try {
    process.env.NODE_ENV = 'production';
    process.env.JWT_ACCESS_SECRET = 'prod_test_access_secret_0123456789abcdef01234567';
    process.env.JWT_REFRESH_SECRET = 'prod_test_refresh_secret_fedcba9876543210fedcba98';
    process.env.APPROVAL_HMAC_SECRET = 'prod_test_approval_secret_11223344556677889900aa';
    process.env.AUDIT_CHECKPOINT_SECRET = 'prod_test_checkpoint_secret_aabbccddeeff00112233';

    // 0. Production MUST fail closed (503) instead of writing to local JSON persistence
    const prodJsonWriteAttempt = await reqJson('/api/auth/login', {
      method: 'POST',
      body: { email: 'admin@agentfence.io', password: 'AdminFence!2026' },
    });
    assert.equal(
      prodJsonWriteAttempt.status,
      503,
      'Production mode must refuse JSON persistence fallback with HTTP 503'
    );

    const adminUser = store.state.users.find((u) => u.email === 'admin@agentfence.io')!;
    const prodToken = signJwt(
      {
        sub: adminUser.id,
        email: adminUser.email,
        name: adminUser.name,
        role: adminUser.role,
        orgId: adminUser.organizationId,
        type: 'access',
      },
      300
    );

    // 1. POST /api/admin/seed and POST /api/admin/clear MUST return 403 in production
    const seedResp = await reqJson('/api/admin/seed', {
      method: 'POST',
      token: prodToken,
    });
    assert.equal(seedResp.status, 403);

    const clearResp = await reqJson('/api/admin/clear', {
      method: 'POST',
      token: prodToken,
    });
    assert.equal(clearResp.status, 403, 'Audit and operational data clear must be blocked in production');

    // Public overview in production must not expose live multi-tenant volumes
    const prodPublicOverview = await reqJson('/api/public/overview');
    assert.equal(prodPublicOverview.status, 200);
    assert.equal(prodPublicOverview.data.scope, 'public-gateway-summary');
    assert.equal(prodPublicOverview.data.totalIntercepted, 0);

    // 2. GET /api/agents MUST report demoApiKeyAvailable = false in production
    const agentsResp = await reqJson('/api/agents', { token: prodToken });
    assert.equal(agentsResp.status, 200);
    for (const ag of agentsResp.data.agents) {
      assert.equal(
        ag.demoApiKeyAvailable,
        false,
        `Agent ${ag.id} must not expose demoApiKeyAvailable in production`
      );
    }

    // 3. Attempting gateway authentication with a publicly known demo key MUST fail with 401 in production
    const demoKeyAttempt = await reqJson('/api/actions/intercept', {
      method: 'POST',
      agentKey: DEMO_AGENT_KEYS['agent-research'],
      body: {
        agentId: 'agent-research',
        toolName: 'read_document',
        resourceId: 'doc_public_101',
        resourceClassification: 'PUBLIC',
        arguments: { document_id: 'doc_public_101' },
      },
    });
    assert.equal(demoKeyAttempt.status, 401);
    assert.match(String(demoKeyAttempt.data?.error || ''), /prohibited in production/i);

    // 4. Production security headers check (HSTS, X-Frame-Options, COOP) & dev demo endpoint 404
    const prodDemoEndpoint = await reqJson('/api/dev/demo-accounts');
    assert.equal(prodDemoEndpoint.status, 404);

    const prodHealth = await reqJson('/api/health');
    assert.equal(prodHealth.status, 200);
    assert.match(
      prodHealth.headers.get('strict-transport-security') ?? '',
      /max-age=31536000/i
    );
    assert.equal(prodHealth.headers.get('x-frame-options'), 'DENY');
    assert.equal(prodHealth.headers.get('cross-origin-opener-policy'), 'same-origin');
  } finally {
    if (prevNodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = prevNodeEnv;
    if (prevAccess === undefined) delete process.env.JWT_ACCESS_SECRET;
    else process.env.JWT_ACCESS_SECRET = prevAccess;
    if (prevRefresh === undefined) delete process.env.JWT_REFRESH_SECRET;
    else process.env.JWT_REFRESH_SECRET = prevRefresh;
    if (prevApproval === undefined) delete process.env.APPROVAL_HMAC_SECRET;
    else process.env.APPROVAL_HMAC_SECRET = prevApproval;
    if (prevCheckpoint === undefined) delete process.env.AUDIT_CHECKPOINT_SECRET;
    else process.env.AUDIT_CHECKPOINT_SECRET = prevCheckpoint;
  }
});

test('PROXY SPOOFING & CORS HARDENING: Spoofed X-Forwarded-For cannot bypass login rate limit and disallowed origins are rejected', async () => {
  resetLoginRateLimitsForTests();

  // 1. Send 10 failed logins with 10 DIFFERENT spoofed X-Forwarded-For values while trust proxy is false
  const spoofEmail = `spoof_${Date.now()}@test.local`;
  for (let i = 1; i <= 10; i++) {
    const attempt = await reqJson('/api/auth/login', {
      method: 'POST',
      headers: { 'X-Forwarded-For': `203.0.113.${i}` },
      body: { email: spoofEmail, password: 'WrongPassword!' },
    });
    assert.equal(attempt.status, 401);
  }

  // 11th attempt with ANOTHER forged X-Forwarded-For MUST still be throttled (429)!
  const spoofedBypassAttempt = await reqJson('/api/auth/login', {
    method: 'POST',
    headers: { 'X-Forwarded-For': '198.51.100.250' },
    body: { email: spoofEmail, password: 'WrongPassword!' },
  });
  assert.equal(
    spoofedBypassAttempt.status,
    429,
    'Spoofed X-Forwarded-For headers must NEVER bypass login rate limiting when trust proxy is disabled'
  );
  resetLoginRateLimitsForTests();

  // 2. Disallowed CORS origin preflight MUST be rejected (403) without Access-Control-Allow-Origin
  const badCors = await reqJson('/api/health', {
    method: 'OPTIONS',
    headers: { Origin: 'https://evil-attacker.example' },
  });
  assert.equal(badCors.status, 403);
  assert.equal(badCors.headers.get('access-control-allow-origin'), null);

  // 3. Allowed origin receives exact echo (never wildcard *)
  const prevCors = process.env.CORS_ALLOWED_ORIGINS;
  try {
    process.env.CORS_ALLOWED_ORIGINS = 'https://console.agentfence.example';
    const goodCors = await reqJson('/api/health', {
      method: 'OPTIONS',
      headers: { Origin: 'https://console.agentfence.example' },
    });
    assert.equal(goodCors.status, 204);
    assert.equal(
      goodCors.headers.get('access-control-allow-origin'),
      'https://console.agentfence.example'
    );
    assert.equal(goodCors.headers.get('vary'), 'Origin');
  } finally {
    if (prevCors === undefined) delete process.env.CORS_ALLOWED_ORIGINS;
    else process.env.CORS_ALLOWED_ORIGINS = prevCors;
  }
});
