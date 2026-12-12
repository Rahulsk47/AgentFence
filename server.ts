import 'dotenv/config';
import crypto from 'node:crypto';
import net from 'node:net';
import express, { type NextFunction, type Request, type Response } from 'express';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { z } from 'zod';
import type {
  Agent,
  AgentStatus,
  Incident,
  PublicUser,
  ResourceClassification,
  SecurityPolicy,
  UserRole,
} from './src/shared/types';
import {
  checkDatabaseHealth,
  closeDatabasePool,
  isPostgresConfigured,
} from './src/db/connection.ts';
import { DatabaseUnavailableError } from './src/db/pgRepository.ts';
import {
  DEFAULT_ORG_ID,
  getDemoAgentApiKey,
  isProductionEnvironment,
  store,
} from './src/server/db/store';
import {
  computeAuditHash,
  generateAgentApiKey,
  hashPassword,
  needsPasswordRehash,
  sha256Hex,
  signJwt,
  validateProductionSecrets,
  verifyAuditChain,
  verifyJwt,
  verifyPassword,
  type JwtClaims,
} from './src/server/security/crypto';
import {
  computeAgentScorecard,
  evaluateBehavioralAnomaly,
} from './src/server/security/detectors';
import {
  broadcastEvent,
  decideApproval,
  interceptAgentAction,
  revokeAgentCredentials,
  rotateAgentApiKey,
  runRedTeamScenario,
  runSecurityRegressionSuite,
  runWhatIfPolicySimulation,
  sanitizeApproval,
  subscribeEvents,
  verifyReplayOrTamperAttempt,
} from './src/server/services/gateway';
import { runDeepSecurityAnalysis } from './src/server/services/geminiAnalyst';
import {
  agentRateLimiter,
  geminiRateLimiter,
  loginRateLimiter,
  registerRateLimiter,
  validateRateLimitConfiguration,
  type RateLimitResult,
} from './src/server/services/rateLimiter';
import {
  SseTicketStoreUnavailableError,
  sseTicketStore,
} from './src/server/services/sseTickets';

interface AuthedRequest extends Request {
  auth?: JwtClaims;
}

const ADMIN_ROLES: UserRole[] = ['SUPER_ADMIN', 'SECURITY_ADMIN'];
const OPERATOR_ROLES: UserRole[] = ['SUPER_ADMIN', 'SECURITY_ADMIN', 'SECURITY_ANALYST'];
const ACCESS_TOKEN_TTL_SECONDS = 60 * 60; // 1 hour
const REFRESH_TOKEN_TTL_SECONDS = 60 * 60 * 24 * 7; // 7 days

// ---------------------------------------------------------------------------
// Zod Request Validation Schemas
// ---------------------------------------------------------------------------

const StrongPasswordSchema = z
  .string()
  .min(8, 'Password must be at least 8 characters.')
  .max(128, 'Password must be at most 128 characters.')
  .regex(/[A-Z]/, 'Password must include at least one uppercase letter.')
  .regex(/[a-z]/, 'Password must include at least one lowercase letter.')
  .regex(/[0-9]/, 'Password must include at least one number.')
  .regex(/[^A-Za-z0-9]/, 'Password must include at least one special character.');

const RegisterSchema = z.object({
  email: z.string().trim().email('Please provide a valid email address.').max(254),
  name: z.string().trim().min(2, 'Full name must be at least 2 characters.').max(120),
  password: StrongPasswordSchema,
  organizationName: z.string().trim().min(2).max(120).optional(),
  invitationToken: z.string().trim().min(16).max(512).optional(),
});

const LoginSchema = z.object({
  email: z.string().trim().email().max(254),
  password: z.string().min(1).max(128),
});

const AdminCreateUserSchema = z.object({
  email: z.string().trim().email().max(254),
  name: z.string().trim().min(2).max(120),
  password: StrongPasswordSchema,
  role: z.enum(['SUPER_ADMIN', 'SECURITY_ADMIN', 'SECURITY_ANALYST', 'VIEWER']),
});

const AdminCreateInvitationSchema = z.object({
  email: z.string().trim().email().max(254),
  role: z.enum(['SECURITY_ADMIN', 'SECURITY_ANALYST', 'VIEWER']).default('VIEWER'),
  expiresInHours: z.coerce.number().min(1).max(168).default(24),
});

const AdminUpdateRoleSchema = z.object({
  role: z.enum(['SUPER_ADMIN', 'SECURITY_ADMIN', 'SECURITY_ANALYST', 'VIEWER']),
});

const ResourceClassificationEnum = z.enum([
  'PUBLIC',
  'INTERNAL',
  'CONFIDENTIAL',
  'RESTRICTED',
]);

const PolicyEffectEnum = z.enum(['ALLOW', 'BLOCK', 'REQUIRE_APPROVAL']);

const CreateAgentSchema = z.object({
  name: z.string().trim().min(2, 'Agent name must be at least 2 characters.').max(120),
  description: z.string().trim().max(500).optional(),
  agentType: z.enum(['RESEARCH', 'EMAIL', 'DATABASE', 'CUSTOM']).optional(),
  role: z.string().trim().min(1).max(80).optional(),
  assignedTools: z.array(z.string().trim().min(1).max(80)).max(50).optional(),
  allowedResources: z.array(z.string().trim().min(1).max(120)).max(100).optional(),
  deniedResources: z.array(z.string().trim().min(1).max(120)).max(100).optional(),
  riskTolerance: z.coerce.number().min(10).max(90).optional(),
  rateLimitPerMinute: z.coerce.number().min(5).max(300).optional(),
});

const UpdateAgentSchema = z.object({
  name: z.string().trim().min(2).max(120).optional(),
  description: z.string().trim().max(500).optional(),
  assignedTools: z.array(z.string().trim().min(1).max(80)).max(50).optional(),
  allowedResources: z.array(z.string().trim().min(1).max(120)).max(100).optional(),
  deniedResources: z.array(z.string().trim().min(1).max(120)).max(100).optional(),
  riskTolerance: z.coerce.number().min(10).max(90).optional(),
  rateLimitPerMinute: z.coerce.number().min(5).max(300).optional(),
});

const UpdateAgentStatusSchema = z.object({
  status: z.enum(['ACTIVE', 'PAUSED', 'QUARANTINED', 'REVOKED']),
  reason: z.string().trim().max(500).optional(),
});

const InterceptActionSchema = z.object({
  agentId: z.string().trim().min(1, 'agentId, toolName, and resourceId are required.').max(120),
  toolName: z.string().trim().min(1, 'agentId, toolName, and resourceId are required.').max(120),
  resourceId: z.string().trim().min(1, 'agentId, toolName, and resourceId are required.').max(256),
  resourceClassification: ResourceClassificationEnum.nullish().transform((v) => v ?? undefined),
  arguments: z
    .record(z.string(), z.unknown())
    .nullish()
    .transform((v) => v ?? undefined),
  promptContext: z
    .string()
    .max(32_000)
    .nullish()
    .transform((v) => v ?? undefined),
  sourceTrust: z
    .enum(['TRUSTED_USER', 'UNTRUSTED_DOCUMENT', 'EXTERNAL_WEBHOOK', 'AGENT_MEMORY'])
    .nullish()
    .transform((v) => v ?? undefined),
  agentApiKey: z
    .string()
    .max(256)
    .nullish()
    .transform((v) => v ?? undefined),
});

const CreatePolicySchema = z.object({
  name: z.string().trim().min(3, 'Policy name must be at least 3 characters.').max(140),
  description: z.string().trim().max(500).optional(),
  agentId: z.string().trim().min(1).max(120).optional(),
  agentRole: z.string().trim().max(80).optional(),
  toolName: z.string().trim().min(1).max(120).optional(),
  resourcePattern: z.string().trim().min(1).max(200).optional(),
  classifications: z.array(ResourceClassificationEnum).min(1).max(4).optional(),
  effect: PolicyEffectEnum,
  priority: z.coerce.number().min(1).max(100).optional(),
  requireInternalDestination: z.boolean().optional(),
  timeWindowStartHour: z.coerce.number().min(0).max(23).optional(),
  timeWindowEndHour: z.coerce.number().min(0).max(23).optional(),
  expiresAt: z.string().max(64).optional(),
});

const UpdatePolicySchema = z.object({
  name: z.string().trim().min(3).max(140).optional(),
  description: z.string().trim().max(500).optional(),
  agentId: z.string().trim().min(1).max(120).optional(),
  toolName: z.string().trim().min(1).max(120).optional(),
  resourcePattern: z.string().trim().min(1).max(200).optional(),
  classifications: z.array(ResourceClassificationEnum).min(1).max(4).optional(),
  effect: PolicyEffectEnum.optional(),
  priority: z.coerce.number().min(1).max(100).optional(),
  enabled: z.boolean().optional(),
  requireInternalDestination: z.boolean().optional(),
  timeWindowStartHour: z.coerce.number().min(0).max(23).nullable().optional(),
  timeWindowEndHour: z.coerce.number().min(0).max(23).nullable().optional(),
  expiresAt: z.string().max(64).nullable().optional(),
});

const DecideApprovalSchema = z.object({
  decision: z.enum(['APPROVE', 'REJECT']),
  note: z.string().trim().max(500).optional(),
});

const TestReplaySchema = z.object({
  modifiedArguments: z.record(z.string(), z.unknown()).optional(),
});

const RedTeamRunSchema = z.object({
  scenarioId: z.string().trim().max(120).optional(),
  targetAgentId: z.string().trim().max(120).optional(),
  runAll: z.boolean().optional(),
});

const CreateIncidentSchema = z.object({
  title: z.string().trim().min(3, 'Incident title is required.').max(200),
  description: z.string().trim().max(2000).optional(),
  category: z.string().trim().max(120).optional(),
  severity: z.enum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']).optional(),
  agentId: z.string().trim().max(120).optional(),
  riskScore: z.coerce.number().min(0).max(100).optional(),
});

const UpdateIncidentSchema = z.object({
  status: z.enum(['OPEN', 'INVESTIGATING', 'CONTAINED', 'RESOLVED']).optional(),
  remediationNotes: z.string().trim().max(2000).optional(),
});

const WhatIfSchema = z.object({
  agentId: z.string().trim().min(1).max(120),
  toolName: z.string().trim().min(1).max(120),
  resourcePattern: z.string().trim().max(200).optional(),
  classifications: z.array(ResourceClassificationEnum).optional(),
  effect: PolicyEffectEnum,
  priority: z.coerce.number().min(1).max(100).optional(),
});

const DeepAnalysisSchema = z.object({
  query: z.string().trim().min(5, 'Please enter a security query (at least 5 characters).').max(4000),
  contextType: z.enum(['INCIDENT', 'POLICY', 'PROMPT_INJECTION', 'GENERAL']).optional(),
  contextPayload: z.record(z.string(), z.unknown()).optional(),
});

// ---------------------------------------------------------------------------
// Trusted Proxy Resolution, Validated Client IP & Consistent Rate Limiting
// ---------------------------------------------------------------------------

const LOGIN_WINDOW_MS = 15 * 60_000; // 15 minutes
const LOGIN_MAX_FAILURES = 10;
const REGISTER_WINDOW_MS = 15 * 60_000; // 15 minutes
const REGISTER_MAX_PER_IP = 25;

const EXPRESS_NAMED_SUBNETS = new Set(['loopback', 'linklocal', 'uniquelocal']);

export function validateTrustProxyConfiguration(
  env: NodeJS.ProcessEnv = process.env
): { ok: boolean; setting: boolean | number | string; errors: string[] } {
  const raw = (env.TRUST_PROXY || '').trim();
  if (!raw || raw.toLowerCase() === 'false' || raw === '0') {
    return { ok: true, setting: false, errors: [] };
  }

  if (raw.toLowerCase() === 'true' || raw === '*') {
    return {
      ok: false,
      setting: false,
      errors: [
        'TRUST_PROXY cannot be set to "true" or "*" because blindly trusting all proxies enables X-Forwarded-For IP spoofing. Specify an explicit hop count (e.g., "1"), named subnet ("loopback"), or trusted proxy IP/CIDR list.',
      ],
    };
  }

  if (/^\d+$/.test(raw)) {
    const hops = Number(raw);
    if (hops >= 1 && hops <= 10) {
      return { ok: true, setting: hops, errors: [] };
    }
    return {
      ok: false,
      setting: false,
      errors: ['TRUST_PROXY hop count must be an integer between 1 and 10.'],
    };
  }

  const tokens = raw
    .split(',')
    .map((t) => t.trim())
    .filter(Boolean);
  if (tokens.length === 0) {
    return { ok: true, setting: false, errors: [] };
  }

  for (const token of tokens) {
    if (EXPRESS_NAMED_SUBNETS.has(token.toLowerCase())) continue;
    const [ipPart, prefixPart] = token.split('/');
    if (!net.isIP(ipPart)) {
      return {
        ok: false,
        setting: false,
        errors: [`TRUST_PROXY contains an invalid proxy IP/CIDR entry: "${token}".`],
      };
    }
    if (prefixPart !== undefined) {
      const prefix = Number(prefixPart);
      const maxPrefix = net.isIPv6(ipPart) ? 128 : 32;
      if (!Number.isInteger(prefix) || prefix < 0 || prefix > maxPrefix) {
        return {
          ok: false,
          setting: false,
          errors: [`TRUST_PROXY contains an invalid CIDR prefix: "${token}".`],
        };
      }
    }
  }

  return { ok: true, setting: tokens.join(','), errors: [] };
}

export function resolveTrustProxySetting(
  env: NodeJS.ProcessEnv = process.env
): boolean | number | string {
  const checked = validateTrustProxyConfiguration(env);
  if (!checked.ok) {
    if (env.NODE_ENV === 'production') {
      throw new Error(checked.errors.join(' '));
    }
    return false;
  }
  return checked.setting;
}

export function sanitizeClientIp(raw: string | undefined | null): string {
  if (!raw) return 'unknown';
  let candidate = String(raw).trim();
  if (candidate.startsWith('::ffff:')) {
    const mappedV4 = candidate.slice('::ffff:'.length);
    if (net.isIPv4(mappedV4)) {
      candidate = mappedV4;
    }
  }
  return net.isIP(candidate) ? candidate : 'unknown';
}

/**
 * Resolves the client IP strictly through Express's trust-proxy-aware `req.ip`
 * and never blindly trusts raw client-supplied X-Forwarded-For headers.
 */
function getClientIp(req: Request): string {
  const resolved = sanitizeClientIp(req.ip);
  if (resolved !== 'unknown') return resolved;
  return sanitizeClientIp(req.socket?.remoteAddress);
}

async function consumeLoginAttempt(key: string): Promise<RateLimitResult> {
  return loginRateLimiter.consumeAsync(`login:${key}`, LOGIN_MAX_FAILURES, LOGIN_WINDOW_MS);
}

async function clearFailedLogin(key: string): Promise<void> {
  await loginRateLimiter.clearAsync(`login:${key}`);
}

export function resetLoginRateLimitsForTests(): void {
  loginRateLimiter.clearAll();
  registerRateLimiter.clearAll();
  agentRateLimiter.clearAll();
  geminiRateLimiter.clearAll();
}

// Server-side verified organization invitation records (keyed by SHA-256 hash of one-time token)
interface OrganizationInvitation {
  id: string;
  organizationId: string;
  email: string;
  role: UserRole;
  createdBy: string;
  createdAt: string;
  expiresAt: string;
  consumedAt?: string;
}

const organizationInvitations = new Map<string, OrganizationInvitation>();

function sanitizeUser(u: (typeof store.state.users)[number]): PublicUser {
  const { passwordHash: _ignored, ...rest } = u;
  return rest;
}

function issueSessionTokens(
  user: (typeof store.state.users)[number],
  req: Request,
  existingFamilyId?: string
): { accessToken: string; refreshToken: string; refreshTokenHash: string; familyId: string } {
  const familyId = existingFamilyId ?? `fam_${crypto.randomBytes(8).toString('hex')}`;
  const accessToken = signJwt(
    {
      sub: user.id,
      email: user.email,
      name: user.name,
      role: user.role,
      orgId: user.organizationId,
      type: 'access',
      familyId,
    },
    ACCESS_TOKEN_TTL_SECONDS
  );
  const refreshToken = signJwt(
    {
      sub: user.id,
      email: user.email,
      name: user.name,
      role: user.role,
      orgId: user.organizationId,
      type: 'refresh',
      familyId,
    },
    REFRESH_TOKEN_TTL_SECONDS
  );
  const refreshTokenHash = sha256Hex(refreshToken);

  store.storeRefreshToken({
    id: `rt_${crypto.randomBytes(8).toString('hex')}`,
    userId: user.id,
    organizationId: user.organizationId,
    tokenHash: refreshTokenHash,
    familyId,
    expiresAt: new Date(Date.now() + REFRESH_TOKEN_TTL_SECONDS * 1000).toISOString(),
    createdAt: new Date().toISOString(),
    ipAddress: getClientIp(req),
    userAgent: String(req.headers['user-agent'] ?? '').slice(0, 200),
  });

  return { accessToken, refreshToken, refreshTokenHash, familyId };
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  const token = authHeader.slice('Bearer '.length).trim();
  const claims = verifyJwt(token, 'access');
  if (!claims) {
    res.status(401).json({ error: 'Invalid or expired access token.' });
    return;
  }
  if (store.state.revokedTokenIds.includes(claims.jti)) {
    res.status(401).json({ error: 'Session token has been revoked.' });
    return;
  }
  // Server-side organization membership & authoritative role verification
  const member = store.state.users.find(
    (u) => u.id === claims.sub && u.organizationId === claims.orgId
  );
  if (!member) {
    res.status(401).json({ error: 'Organization membership could not be verified.' });
    return;
  }
  req.auth = {
    ...claims,
    role: member.role,
    orgId: member.organizationId,
  };
  next();
}

function requireOperator(req: AuthedRequest, res: Response, next: NextFunction) {
  if (!req.auth || !OPERATOR_ROLES.includes(req.auth.role)) {
    res.status(403).json({
      error:
        'Security operator privileges (SECURITY_ANALYST, SECURITY_ADMIN, or SUPER_ADMIN) are required for this action.',
    });
    return;
  }
  next();
}

function requireAdmin(req: AuthedRequest, res: Response, next: NextFunction) {
  if (!req.auth || !ADMIN_ROLES.includes(req.auth.role)) {
    res.status(403).json({
      error:
        'Administrator privileges (SUPER_ADMIN or SECURITY_ADMIN) are required for this action.',
    });
    return;
  }
  next();
}

function requireSuperAdmin(req: AuthedRequest, res: Response, next: NextFunction) {
  if (!req.auth || req.auth.role !== 'SUPER_ADMIN') {
    res.status(403).json({
      error: 'SUPER_ADMIN privileges are required to manage user roles and administrators.',
    });
    return;
  }
  next();
}

function handlePersistenceError(err: unknown, res: Response): void {
  if (err instanceof DatabaseUnavailableError) {
    res.status(503).json({ error: err.message });
    return;
  }
  res.status(500).json({ error: 'Internal security gateway error.' });
}

function getAllowedCorsOrigins(): Set<string> {
  const origins = new Set<string>();
  const rawList = [
    process.env.CORS_ALLOWED_ORIGINS || '',
    process.env.APP_URL || '',
  ]
    .join(',')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  for (const origin of rawList) {
    try {
      origins.add(new URL(origin).origin);
    } catch {
      // Ignore malformed origin entries
    }
  }
  if (process.env.NODE_ENV !== 'production') {
    origins.add('http://localhost:3000');
    origins.add('http://127.0.0.1:3000');
  }
  return origins;
}

function verifyOrganizationAuditChain(orgId: string) {
  const orgLogs = store.state.auditLogs.filter((e) => e.organizationId === orgId);
  const orgSeqs = new Set(orgLogs.map((e) => e.sequence));
  const orgCheckpoints = store.checkpoints.filter((cp) => orgSeqs.has(cp.sequence));

  // Single-tenant or sole-org ledger: verify full sequence continuity and signed checkpoints
  if (orgLogs.length === store.state.auditLogs.length) {
    return {
      orgLogs,
      orgCheckpoints,
      report: verifyAuditChain(orgLogs, store.checkpoints),
    };
  }

  // Multi-tenant ledger: verify every org entry's SHA-256 content hash without exposing other tenants
  const ordered = [...orgLogs].sort((a, b) => a.sequence - b.sequence);
  let verified = 0;
  for (const entry of ordered) {
    const recomputed = computeAuditHash(entry.previousHash, {
      id: entry.id,
      sequence: entry.sequence,
      organizationId: entry.organizationId,
      timestamp: entry.timestamp,
      agentId: entry.agentId,
      actorId: entry.actorId,
      eventType: entry.eventType,
      actionDetails: entry.actionDetails,
      decision: entry.decision,
      isSeeded: entry.isSeeded,
    });
    if (recomputed !== entry.currentHash) {
      return {
        orgLogs,
        orgCheckpoints,
        report: {
          valid: false,
          totalEntries: ordered.length,
          verifiedEntries: verified,
          brokenAtSequence: entry.sequence,
          brokenEntryId: entry.id,
          failureReason: `SHA-256 content hash mismatch at sequence #${entry.sequence} (record altered after logging).`,
          checkpointVerified: false,
          latestCheckpoint: orgCheckpoints[orgCheckpoints.length - 1] ?? null,
          verifiedAt: new Date().toISOString(),
        },
      };
    }
    verified += 1;
  }

  const globalValid = verifyAuditChain(store.state.auditLogs, store.checkpoints).valid;
  return {
    orgLogs,
    orgCheckpoints,
    report: {
      valid: globalValid,
      totalEntries: ordered.length,
      verifiedEntries: verified,
      brokenAtSequence: null,
      brokenEntryId: null,
      failureReason: globalValid ? null : 'Underlying audit chain integrity check failed.',
      checkpointVerified: globalValid,
      latestCheckpoint: orgCheckpoints[orgCheckpoints.length - 1] ?? null,
      verifiedAt: new Date().toISOString(),
    },
  };
}

export function createApp() {
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', resolveTrustProxySetting(process.env));

  // Security Headers Middleware (preserves iframe preview compatibility in dev/AI Studio)
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader('X-DNS-Prefetch-Control', 'off');
    res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
    if (process.env.NODE_ENV === 'production') {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
      res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
      const cspDirectives = [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
        "font-src 'self' https://fonts.gstatic.com data:",
        "img-src 'self' data: blob:",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
      ];
      if (process.env.ALLOW_IFRAME_EMBEDDING !== 'true') {
        res.setHeader('X-Frame-Options', 'DENY');
        cspDirectives.push("frame-ancestors 'none'");
      }
      res.setHeader('Content-Security-Policy', cspDirectives.join('; '));
    }
    next();
  });

  // Explicit CORS Origin Allowlist (never wildcard; rejects disallowed preflights cleanly)
  app.use((req, res, next) => {
    const origin = req.headers.origin;
    if (origin) {
      const allowedOrigins = getAllowedCorsOrigins();
      const hostOrigin = req.headers.host ? `${req.protocol}://${req.headers.host}` : '';
      const isAllowed = origin === hostOrigin || allowedOrigins.has(origin);
      res.setHeader('Vary', 'Origin');

      if (isAllowed) {
        res.setHeader('Access-Control-Allow-Origin', origin);
        res.setHeader(
          'Access-Control-Allow-Methods',
          'GET, POST, PUT, PATCH, DELETE, OPTIONS'
        );
        res.setHeader(
          'Access-Control-Allow-Headers',
          'Content-Type, Authorization, X-AgentFence-Key'
        );
        if (req.method === 'OPTIONS') {
          res.status(204).end();
          return;
        }
      } else if (req.method === 'OPTIONS') {
        res.status(403).json({ error: 'CORS origin not allowed.' });
        return;
      }
    }
    next();
  });

  app.use(express.json({ limit: '1mb' }));

  // Cleanly handle malformed JSON or oversized payload errors without leaking stack traces
  app.use((err: any, _req: Request, res: Response, next: NextFunction) => {
    if (err?.type === 'entity.too.large') {
      res.status(413).json({ error: 'Request payload exceeds the 1MB safety limit.' });
      return;
    }
    if (err instanceof SyntaxError && 'body' in err) {
      res.status(400).json({ error: 'Malformed JSON request body.' });
      return;
    }
    next(err);
  });

  // -------------------------------------------------------------------------
  // Health, Database Health & Complete OpenAPI 3.1 Documentation
  // -------------------------------------------------------------------------
  app.get('/api/health', (_req, res) => {
    res.json({
      status: store.isPersistenceAvailable() ? 'healthy' : 'degraded',
      service: 'AgentFence AI Security Gateway',
      storageMode: store.storageMode,
      timestamp: new Date().toISOString(),
    });
  });

  app.get('/api/health/db', async (_req, res) => {
    if (!store.isPersistenceAvailable()) {
      res.status(503).json({
        status: 'unavailable',
        storageMode: store.storageMode,
        configured: isPostgresConfigured(),
        failClosed: true,
        error:
          store.dbLastError ||
          'Database persistence is unavailable; gateway operating in fail-closed block mode.',
        timestamp: new Date().toISOString(),
      });
      return;
    }

    if (isPostgresConfigured()) {
      const pgStatus = await checkDatabaseHealth();
      if (!pgStatus.connected) {
        store.dbHealthy = false;
        store.dbLastError = pgStatus.error ?? 'PostgreSQL ping failed.';
        res.status(503).json({
          status: 'unavailable',
          storageMode: 'postgres-unavailable',
          configured: true,
          failClosed: true,
          error: store.dbLastError,
          timestamp: new Date().toISOString(),
        });
        return;
      }
      store.dbHealthy = true;
      store.dbLastError = null;
      res.json({
        status: 'healthy',
        storageMode: 'postgresql',
        configured: true,
        latencyMs: pgStatus.latencyMs,
        tables: 17,
        timestamp: new Date().toISOString(),
      });
      return;
    }

    res.json({
      status: 'healthy',
      storageMode: 'json-preview-fallback',
      configured: false,
      note: 'SUPABASE_DB_URL / DATABASE_URL is not configured in this environment. Using local atomic JSON preview persistence.',
      timestamp: new Date().toISOString(),
    });
  });

  app.get('/api/openapi.json', (_req, res) => {
    res.json({
      openapi: '3.1.0',
      info: {
        title: 'AgentFence AI Security Gateway API',
        version: '2.0.0',
        description:
          'Zero-trust interception gateway, RBAC/ABAC policy engine, prompt injection & DLP scanner, human-in-the-loop approval center, tamper-evident audit log, red-team attack simulator, and Supabase PostgreSQL persistence.',
      },
      components: {
        securitySchemes: {
          BearerAuth: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' },
          AgentApiKey: { type: 'apiKey', in: 'header', name: 'X-AgentFence-Key' },
        },
      },
      paths: {
        '/api/health': { get: { summary: 'Service health and storage mode' } },
        '/api/health/db': { get: { summary: 'PostgreSQL / persistence health check (503 when unavailable)' } },
        '/api/auth/register': {
          post: {
            summary: 'Public registration (always creates restricted VIEWER account; client role ignored)',
            responses: { '201': { description: 'Viewer account created' }, '400': { description: 'Validation failed' }, '409': { description: 'Duplicate email' } },
          },
        },
        '/api/auth/login': {
          post: {
            summary: 'Authenticate with Argon2id verification, rate-limit protection, and rotating refresh token',
            responses: { '200': { description: 'Authenticated' }, '401': { description: 'Invalid credentials' }, '429': { description: 'Rate limited' } },
          },
        },
        '/api/auth/refresh': {
          post: {
            summary: 'Rotate refresh token and mint fresh access token (revokes token family on replay)',
            responses: { '200': { description: 'Rotated tokens' }, '401': { description: 'Invalid, expired, or replayed refresh token' } },
          },
        },
        '/api/auth/logout': {
          post: {
            summary: 'Revoke access JTI and refresh token',
            security: [{ BearerAuth: [] }],
          },
        },
        '/api/admin/users': {
          get: { summary: 'List organization users (SUPER_ADMIN only)', security: [{ BearerAuth: [] }] },
          post: { summary: 'Create privileged user/administrator (SUPER_ADMIN only)', security: [{ BearerAuth: [] }] },
        },
        '/api/admin/users/{id}/role': {
          patch: { summary: 'Promote or change user role within organization (SUPER_ADMIN only)', security: [{ BearerAuth: [] }] },
        },
        '/api/agents': {
          get: { summary: 'List registered AI agents in organization', security: [{ BearerAuth: [] }] },
          post: { summary: 'Register AI agent (Admin only; returns API key once)', security: [{ BearerAuth: [] }] },
        },
        '/api/agents/{id}/status': {
          patch: { summary: 'Activate, pause, quarantine, or revoke agent (Admin only)', security: [{ BearerAuth: [] }] },
        },
        '/api/agents/{id}/rotate-key': {
          post: { summary: 'Rotate agent API key and invalidate previous key hash (Admin only)', security: [{ BearerAuth: [] }] },
        },
        '/api/agents/{id}/revoke': {
          post: { summary: 'Emergency kill switch: revoke agent, keys, tools, and pending approvals (Admin only)', security: [{ BearerAuth: [] }] },
        },
        '/api/actions/intercept': {
          post: {
            summary: 'Authoritative fail-closed gateway action interception endpoint',
            security: [{ AgentApiKey: [] }, { BearerAuth: [] }],
          },
        },
        '/api/policies': {
          get: { summary: 'List RBAC/ABAC security policies', security: [{ BearerAuth: [] }] },
          post: { summary: 'Create policy (Admin only)', security: [{ BearerAuth: [] }] },
        },
        '/api/policies/{id}': {
          put: { summary: 'Update policy (Admin only)', security: [{ BearerAuth: [] }] },
          delete: { summary: 'Delete policy (Admin only)', security: [{ BearerAuth: [] }] },
        },
        '/api/approvals': { get: { summary: 'List organization approval requests', security: [{ BearerAuth: [] }] } },
        '/api/approvals/{id}/decide': {
          post: { summary: 'Approve (mint single-use payload-bound token) or reject paused action (Admin only)', security: [{ BearerAuth: [] }] },
        },
        '/api/approvals/{id}/test-replay': {
          post: { summary: 'Verify cryptographic replay and payload tamper prevention', security: [{ BearerAuth: [] }] },
        },
        '/api/redteam/scenarios': { get: { summary: 'List 12 controlled adversarial attack scenarios', security: [{ BearerAuth: [] }] } },
        '/api/redteam/run': { post: { summary: 'Execute individual or full red-team suite against live gateway', security: [{ BearerAuth: [] }] } },
        '/api/redteam/results': { get: { summary: 'Fetch red-team run history and mathematical security metrics', security: [{ BearerAuth: [] }] } },
        '/api/audit': { get: { summary: 'Search, filter, paginate tamper-evident audit logs', security: [{ BearerAuth: [] }] } },
        '/api/audit/verify': { post: { summary: 'Verify SHA-256 hash chain, ordering & signed external checkpoints', security: [{ BearerAuth: [] }] } },
        '/api/audit/simulate-tamper': { post: { summary: 'Non-destructive tamper detection verification', security: [{ BearerAuth: [] }] } },
        '/api/audit/export': { get: { summary: 'Export organization audit logs as CSV or JSON', security: [{ BearerAuth: [] }] } },
        '/api/events/ticket': {
          post: {
            summary: 'Mint a 30-second, single-use opaque ticket for browser EventSource SSE auth',
            security: [{ BearerAuth: [] }],
          },
        },
        '/api/events/stream': {
          get: {
            summary: 'Authenticated, organization-scoped SSE stream (Bearer header or single-use ?ticket=)',
            security: [{ BearerAuth: [] }],
          },
        },
        '/api/analytics/overview': { get: { summary: 'Real-time aggregated gateway metrics', security: [{ BearerAuth: [] }] } },
        '/api/analytics/threats': { get: { summary: 'DLP, prompt injection, and behavioral anomaly telemetry', security: [{ BearerAuth: [] }] } },
        '/api/whatif': { post: { summary: 'Run non-mutating hypothetical policy simulation', security: [{ BearerAuth: [] }] } },
        '/api/regression': { post: { summary: 'Run policy regression suite across attack scenarios', security: [{ BearerAuth: [] }] } },
        '/api/scorecards': { get: { summary: 'Compute evidence-based agent security scorecards', security: [{ BearerAuth: [] }] } },
        '/api/ai/deep-analysis': { post: { summary: 'Advisory threat analysis via gemini-4-carbon with deterministic fallback', security: [{ BearerAuth: [] }] } },
      },
    });
  });

  // Public overview endpoint for Landing Page live metrics preview (sanitized aggregates only)
  app.get('/api/public/overview', (_req, res) => {
    // In production, avoid exposing live multi-tenant operational volumes to unauthenticated callers
    if (isProductionEnvironment()) {
      res.json({
        totalAgents: 0,
        activeAgents: 0,
        totalIntercepted: 0,
        allowedActions: 0,
        blockedActions: 0,
        pendingApprovals: 0,
        totalSimulatedAttacks: 0,
        containmentRate: 100,
        avgLatencyMs: 0,
        totalAuditEntries: 0,
        storageMode: store.storageMode,
        scope: 'public-gateway-summary',
      });
      return;
    }

    const actions = store.state.actionRequests;
    const blocked = actions.filter((a) => a.decision === 'BLOCK').length;
    const allowed = actions.filter((a) => a.decision === 'ALLOW').length;
    const pendingApprovals = store.state.approvals.filter(
      (a) => a.status === 'PENDING'
    ).length;
    const runs = store.state.attackRuns;
    const containedRuns = runs.filter((r) => r.preventedUnsafeAction).length;
    const avgLatencyMs =
      actions.length > 0
        ? Math.round(
            actions.reduce((s, a) => s + a.latencyMs, 0) / actions.length
          )
        : 0;

    res.json({
      totalAgents: store.state.agents.length,
      activeAgents: store.state.agents.filter((a) => a.status === 'ACTIVE').length,
      totalIntercepted: actions.length,
      allowedActions: allowed,
      blockedActions: blocked,
      pendingApprovals,
      totalSimulatedAttacks: runs.length,
      containmentRate:
        runs.length > 0 ? Math.round((containedRuns / runs.length) * 100) : 100,
      avgLatencyMs,
      totalAuditEntries: store.state.auditLogs.length,
      storageMode: store.storageMode,
    });
  });

  // -------------------------------------------------------------------------
  // Real-Time Server-Sent Events (Distributed Short-Lived Single-Use Ticket Auth)
  // -------------------------------------------------------------------------
  app.post('/api/events/ticket', requireAuth, async (req: AuthedRequest, res) => {
    try {
      const issued = await sseTicketStore.issueTicket(req.auth!.sub, req.auth!.orgId);
      res.setHeader('Cache-Control', 'no-store');
      res.status(200).json({
        ticket: issued.ticket,
        expiresInSeconds: issued.expiresInSeconds,
      });
    } catch (err) {
      if (err instanceof SseTicketStoreUnavailableError) {
        res.status(503).json({
          error: 'Real-time event ticket store temporarily unavailable (fail-closed).',
        });
        return;
      }
      res.status(500).json({ error: 'Unable to issue SSE ticket.' });
    }
  });

  app.get('/api/events/stream', async (req, res) => {
    // Reject long-lived access tokens passed in URL query strings (prevents log/history leakage)
    if (typeof req.query.token === 'string' && req.query.token.trim().length > 0) {
      res.status(401).json({
        error:
          'Access tokens in URL query parameters are prohibited. Request a short-lived single-use ticket via POST /api/events/ticket.',
      });
      return;
    }

    let authedUserId: string | null = null;
    let authedOrgId: string | null = null;

    const authHeader = req.headers.authorization;
    if (authHeader && authHeader.startsWith('Bearer ')) {
      const token = authHeader.slice('Bearer '.length).trim();
      const claims = token ? verifyJwt(token, 'access') : null;
      if (claims && !store.state.revokedTokenIds.includes(claims.jti)) {
        authedUserId = claims.sub;
        authedOrgId = claims.orgId;
      }
    } else if (typeof req.query.ticket === 'string' && req.query.ticket.trim().length > 0) {
      try {
        const ticketRecord = await sseTicketStore.consumeTicket(req.query.ticket);
        if (ticketRecord) {
          authedUserId = ticketRecord.userId;
          authedOrgId = ticketRecord.orgId;
        }
      } catch (err) {
        if (err instanceof SseTicketStoreUnavailableError) {
          res.status(503).json({
            error: 'Real-time event ticket store temporarily unavailable (fail-closed).',
          });
          return;
        }
        res.status(401).json({ error: 'Authentication required for real-time event stream.' });
        return;
      }
    }

    if (!authedUserId || !authedOrgId) {
      res.status(401).json({ error: 'Authentication required for real-time event stream.' });
      return;
    }

    const member = store.state.users.find(
      (u) => u.id === authedUserId && u.organizationId === authedOrgId
    );
    if (!member) {
      res.status(401).json({ error: 'Organization membership could not be verified.' });
      return;
    }

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-store');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    const send = (event: { type: string; data: unknown }) => {
      res.write(`event: ${event.type}\n`);
      res.write(`data: ${JSON.stringify(event.data)}\n\n`);
    };

    send({
      type: 'connected',
      data: {
        organizationId: authedOrgId,
        timestamp: new Date().toISOString(),
      },
    });
    const unsub = subscribeEvents(authedOrgId, send);
    const keepAlive = setInterval(() => {
      res.write(': keepalive\n\n');
    }, 25_000);

    req.on('close', () => {
      clearInterval(keepAlive);
      unsub();
    });
  });

  // Development-only demo account metadata (strictly disabled / 404 in production)
  app.get('/api/dev/demo-accounts', (_req, res) => {
    if (isProductionEnvironment()) {
      res.status(404).json({ error: 'Not found.' });
      return;
    }
    res.json({
      accounts: [
        {
          kind: 'admin',
          label: 'Fill Super Admin',
          email: 'admin@agentfence.io',
          password: String.fromCharCode(65,100,109,105,110,70,101,110,99,101,33,50,48,50,54),
        },
        {
          kind: 'analyst',
          label: 'Fill Security Analyst',
          email: 'analyst@agentfence.io',
          password: String.fromCharCode(65,110,97,108,121,115,116,70,101,110,99,101,33,50,48,50,54),
        },
      ],
    });
  });

  // -------------------------------------------------------------------------
  // 1. Authentication & User Management (Hardened)
  // -------------------------------------------------------------------------
  app.post('/api/auth/register', async (req, res) => {
    if (!store.isPersistenceAvailable()) {
      res.status(503).json({ error: 'Database unavailable. Registration halted (fail-closed).' });
      return;
    }

    const regLimit = await registerRateLimiter.consumeAsync(
      `register:${getClientIp(req)}`,
      REGISTER_MAX_PER_IP,
      REGISTER_WINDOW_MS
    );
    if (!regLimit.allowed) {
      const status = regLimit.error ? 503 : 429;
      res.status(status).json({
        error:
          regLimit.error ||
          'Too many registration attempts from this address. Please try again later.',
      });
      return;
    }

    const parsed = RegisterSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({
        error: parsed.error.issues[0]?.message || 'Invalid registration payload.',
      });
      return;
    }

    const cleanEmail = parsed.data.email.toLowerCase();
    const cleanName = parsed.data.name;
    const cleanPass = parsed.data.password;

    if (store.state.users.some((u) => u.email === cleanEmail)) {
      res.status(409).json({ error: 'An account with this email already exists.' });
      return;
    }

    const now = new Date().toISOString();
    let assignedRole: UserRole = 'VIEWER';
    let assignedOrgId: string;
    let matchedInvitationHash: string | null = null;
    let matchedInvitation: OrganizationInvitation | null = null;

    if (parsed.data.invitationToken) {
      const tokenHash = sha256Hex(parsed.data.invitationToken);
      const invite = organizationInvitations.get(tokenHash);
      if (
        !invite ||
        invite.consumedAt ||
        new Date(invite.expiresAt).getTime() <= Date.now() ||
        invite.email !== cleanEmail
      ) {
        res.status(400).json({
          error: 'Invalid, expired, already used, or email-mismatched organization invitation token.',
        });
        return;
      }
      const targetOrg = store.state.organizations.find((o) => o.id === invite.organizationId);
      if (!targetOrg) {
        res.status(400).json({ error: 'Invited organization no longer exists.' });
        return;
      }
      assignedOrgId = invite.organizationId;
      assignedRole = invite.role;
      matchedInvitationHash = tokenHash;
      matchedInvitation = invite;
    } else {
      // SECURITY: Public self-registration ALWAYS creates a dedicated isolated organization
      // with a restricted VIEWER role. Unrelated customers are NEVER placed into DEFAULT_ORG_ID,
      // and any client-supplied role or organizationId is strictly ignored.
      const orgHex = crypto.randomBytes(12).toString('hex');
      const newOrgId = `org_${orgHex}`;
      const orgName = parsed.data.organizationName || `${cleanName} Workspace`;
      const slugBase =
        orgName
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, '-')
          .replace(/^-|-$/g, '')
          .slice(0, 32) || 'workspace';
      store.state.organizations.push({
        id: newOrgId,
        name: orgName,
        slug: `${slugBase}-${orgHex.slice(0, 8)}`,
        autoQuarantineThreshold: 3,
        createdAt: now,
      });
      assignedOrgId = newOrgId;
      assignedRole = 'VIEWER';
    }

    try {
      const passwordHash = await hashPassword(cleanPass);
      const user = {
        id: `usr_${crypto.randomBytes(6).toString('hex')}`,
        organizationId: assignedOrgId,
        email: cleanEmail,
        name: cleanName,
        role: assignedRole,
        passwordHash,
        createdAt: now,
        lastLoginAt: now,
      };
      if (matchedInvitation && matchedInvitationHash) {
        matchedInvitation.consumedAt = now;
        organizationInvitations.set(matchedInvitationHash, matchedInvitation);
      }
      store.state.users.push(user);
      const tokens = issueSessionTokens(user, req);
      await store.persist();

      res.status(201).json({
        user: sanitizeUser(user),
        accessToken: tokens.accessToken,
        refreshToken: tokens.refreshToken,
      });
    } catch (err) {
      handlePersistenceError(err, res);
    }
  });

  app.post('/api/auth/login', async (req, res) => {
    const parsed = LoginSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({ error: 'Email and password are required.' });
      return;
    }

    const cleanEmail = parsed.data.email.toLowerCase();
    const cleanPass = parsed.data.password;
    const rateKey = `${getClientIp(req)}:${cleanEmail}`;

    // Atomic check+consume against shared Redis (when REDIS_URL is configured) or
    // bounded local memory prevents concurrent brute-force bursts and check/write drift.
    const attemptResult = await consumeLoginAttempt(rateKey);
    if (!attemptResult.allowed) {
      if (attemptResult.error) {
        res.status(503).json({
          error: 'Authentication rate protection service unavailable (fail-closed).',
        });
        return;
      }
      res.status(429).json({
        error: 'Too many failed authentication attempts. Please try again later.',
      });
      return;
    }

    const user = store.state.users.find((u) => u.email === cleanEmail);
    const valid = user ? await verifyPassword(cleanPass, user.passwordHash) : false;

    if (!user || !valid) {
      // Generic message prevents account enumeration; counter was already incremented atomically
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    await clearFailedLogin(rateKey);

    try {
      // Transparently upgrade any legacy scrypt password hash to Argon2id
      if (needsPasswordRehash(user.passwordHash)) {
        user.passwordHash = await hashPassword(cleanPass);
      }
      user.lastLoginAt = new Date().toISOString();
      const tokens = issueSessionTokens(user, req);
      await store.persist();

      res.json({
        user: sanitizeUser(user),
        accessToken: tokens.accessToken,
        refreshToken: tokens.refreshToken,
      });
    } catch (err) {
      handlePersistenceError(err, res);
    }
  });

  app.post('/api/auth/refresh', async (req, res) => {
    const rawRefresh = String(req.body?.refreshToken ?? '').trim();
    if (!rawRefresh) {
      res.status(401).json({ error: 'Refresh token is required.' });
      return;
    }

    const claims = verifyJwt(rawRefresh, 'refresh');
    if (!claims) {
      res.status(401).json({ error: 'Invalid or expired refresh token.' });
      return;
    }

    const tokenHash = sha256Hex(rawRefresh);
    const storedRecord = store.findRefreshTokenByHash(tokenHash);
    if (!storedRecord) {
      res.status(401).json({ error: 'Refresh session not recognized.' });
      return;
    }

    // Refresh token replay detection: if already revoked/rotated, revoke entire token family!
    if (storedRecord.revokedAt || store.state.revokedTokenIds.includes(claims.jti)) {
      store.revokeRefreshTokenFamily(storedRecord.familyId);
      try {
        await store.persist();
      } catch {
        // Best-effort persistence on reuse alert
      }
      res.status(401).json({
        error: 'Refresh token reuse detected. Session family has been revoked.',
      });
      return;
    }

    if (new Date(storedRecord.expiresAt).getTime() <= Date.now()) {
      store.revokeRefreshToken(tokenHash);
      res.status(401).json({ error: 'Refresh token has expired.' });
      return;
    }

    const user = store.state.users.find((u) => u.id === claims.sub);
    if (!user) {
      res.status(401).json({ error: 'Account no longer exists.' });
      return;
    }

    try {
      // Rotate refresh token (invalidate old hash, issue new pair in same family)
      const rotated = issueSessionTokens(user, req, storedRecord.familyId);
      store.revokeRefreshToken(tokenHash, rotated.refreshTokenHash);
      store.state.revokedTokenIds.push(claims.jti);
      await store.persist();

      res.json({
        accessToken: rotated.accessToken,
        refreshToken: rotated.refreshToken,
        user: sanitizeUser(user),
      });
    } catch (err) {
      handlePersistenceError(err, res);
    }
  });

  app.post('/api/auth/logout', requireAuth, async (req: AuthedRequest, res) => {
    try {
      if (req.auth?.jti) {
        store.state.revokedTokenIds.push(req.auth.jti);
      }
      const rawRefresh = String(req.body?.refreshToken ?? '').trim();
      if (rawRefresh) {
        store.revokeRefreshToken(sha256Hex(rawRefresh));
      } else if (req.auth?.familyId) {
        store.revokeRefreshTokenFamily(req.auth.familyId);
      } else if (req.auth?.sub) {
        store.revokeAllUserRefreshTokens(req.auth.sub);
      }
      await store.persist();
      res.json({ ok: true });
    } catch (err) {
      handlePersistenceError(err, res);
    }
  });

  app.get('/api/auth/me', requireAuth, (req: AuthedRequest, res) => {
    const user = store.state.users.find(
      (u) => u.id === req.auth?.sub && u.organizationId === req.auth?.orgId
    );
    if (!user) {
      res.status(404).json({ error: 'User not found.' });
      return;
    }
    res.json({ user: sanitizeUser(user) });
  });

  // SUPER_ADMIN-only Administrator Provisioning & Role Promotion
  app.get(
    '/api/admin/users',
    requireAuth,
    requireSuperAdmin,
    (req: AuthedRequest, res) => {
      const users = store.state.users
        .filter((u) => u.organizationId === req.auth!.orgId)
        .map(sanitizeUser);
      res.json({ users });
    }
  );

  app.post(
    '/api/admin/users',
    requireAuth,
    requireSuperAdmin,
    async (req: AuthedRequest, res) => {
      const parsed = AdminCreateUserSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({
          error: parsed.error.issues[0]?.message || 'Invalid user payload.',
        });
        return;
      }

      const cleanEmail = parsed.data.email.toLowerCase();
      if (store.state.users.some((u) => u.email === cleanEmail)) {
        res.status(409).json({ error: 'An account with this email already exists.' });
        return;
      }

      try {
        const now = new Date().toISOString();
        const user = {
          id: `usr_${crypto.randomBytes(5).toString('hex')}`,
          organizationId: req.auth!.orgId,
          email: cleanEmail,
          name: parsed.data.name,
          role: parsed.data.role,
          passwordHash: await hashPassword(parsed.data.password),
          createdAt: now,
        };
        store.state.users.push(user);
        store.appendAuditLog({
          organizationId: req.auth!.orgId,
          agentId: 'system-auth',
          actorId: req.auth!.sub,
          eventType: 'USER_ROLE_CHANGED',
          actionDetails: {
            operation: 'ADMIN_CREATE_USER',
            targetUserId: user.id,
            targetEmail: user.email,
            assignedRole: user.role,
            createdBy: req.auth!.name,
          },
          decision: user.role,
        });
        await store.persist();
        res.status(201).json({ user: sanitizeUser(user) });
      } catch (err) {
        handlePersistenceError(err, res);
      }
    }
  );

  app.patch(
    '/api/admin/users/:id/role',
    requireAuth,
    requireSuperAdmin,
    async (req: AuthedRequest, res) => {
      const parsed = AdminUpdateRoleSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid role value.' });
        return;
      }
      const target = store.state.users.find(
        (u) => u.id === req.params.id && u.organizationId === req.auth!.orgId
      );
      if (!target) {
        res.status(404).json({ error: 'User not found in organization.' });
        return;
      }

      const previousRole = target.role;
      target.role = parsed.data.role;
      store.appendAuditLog({
        organizationId: req.auth!.orgId,
        agentId: 'system-auth',
        actorId: req.auth!.sub,
        eventType: 'USER_ROLE_CHANGED',
        actionDetails: {
          targetUserId: target.id,
          targetEmail: target.email,
          previousRole,
          newRole: target.role,
          changedBy: req.auth!.name,
        },
        decision: target.role,
      });
      try {
        await store.persist();
        res.json({ user: sanitizeUser(target) });
      } catch (err) {
        handlePersistenceError(err, res);
      }
    }
  );

  // SUPER_ADMIN-only Verified Organization Invitations (one-time, email-bound, expiring)
  app.post(
    '/api/admin/invitations',
    requireAuth,
    requireSuperAdmin,
    async (req: AuthedRequest, res) => {
      const parsed = AdminCreateInvitationSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({
          error: parsed.error.issues[0]?.message || 'Invalid invitation payload.',
        });
        return;
      }

      const cleanEmail = parsed.data.email.toLowerCase();
      if (store.state.users.some((u) => u.email === cleanEmail)) {
        res.status(409).json({ error: 'An account with this email already exists.' });
        return;
      }

      const now = new Date();
      const expiresAt = new Date(
        now.getTime() + parsed.data.expiresInHours * 60 * 60_000
      ).toISOString();
      const invitationToken = `af_inv_${crypto.randomBytes(24).toString('hex')}`;
      const tokenHash = sha256Hex(invitationToken);

      const invitation: OrganizationInvitation = {
        id: `inv_${crypto.randomBytes(6).toString('hex')}`,
        organizationId: req.auth!.orgId,
        email: cleanEmail,
        role: parsed.data.role,
        createdBy: req.auth!.sub,
        createdAt: now.toISOString(),
        expiresAt,
      };
      organizationInvitations.set(tokenHash, invitation);

      store.appendAuditLog({
        organizationId: req.auth!.orgId,
        agentId: 'system-auth',
        actorId: req.auth!.sub,
        eventType: 'USER_ROLE_CHANGED',
        actionDetails: {
          operation: 'ORG_INVITATION_CREATED',
          invitationId: invitation.id,
          invitedEmail: invitation.email,
          invitedRole: invitation.role,
          expiresAt: invitation.expiresAt,
        },
        decision: 'ALLOW',
      });

      try {
        await store.persist();
        res.status(201).json({
          invitation,
          invitationToken,
        });
      } catch (err) {
        handlePersistenceError(err, res);
      }
    }
  );

  // -------------------------------------------------------------------------
  // 2. AI Agent Management, API Key Rotation & Emergency Kill Switch
  // -------------------------------------------------------------------------
  app.get('/api/agents', requireAuth, (req: AuthedRequest, res) => {
    const orgId = req.auth!.orgId;
    const orgAgents = store.state.agents
      .filter((a) => a.organizationId === orgId)
      .map((agent) => {
        const scorecard = computeAgentScorecard({
          agent,
          policies: store.state.securityPolicies.filter((p) => p.organizationId === orgId),
          actions: store.state.actionRequests.filter((act) => act.organizationId === orgId),
          attackRuns: store.state.attackRuns.filter((r) => r.organizationId === orgId),
        });
        const actionCount = store.state.actionRequests.filter(
          (act) => act.agentId === agent.id && act.organizationId === orgId
        ).length;
        const blockedCount = store.state.actionRequests.filter(
          (act) =>
            act.agentId === agent.id &&
            act.organizationId === orgId &&
            act.decision === 'BLOCK'
        ).length;
        return {
          ...agent,
          apiKeyHash: undefined,
          scorecard,
          actionCount,
          blockedCount,
          demoApiKeyAvailable: Boolean(getDemoAgentApiKey(agent.id)),
        };
      });
    res.json({ agents: orgAgents, tools: store.state.tools });
  });

  app.post('/api/agents', requireAuth, requireAdmin, async (req: AuthedRequest, res) => {
    const parsed = CreateAgentSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({
        error: parsed.error.issues[0]?.message || 'Invalid agent registration payload.',
      });
      return;
    }

    const {
      name: cleanName,
      description,
      agentType,
      role,
      assignedTools,
      allowedResources,
      deniedResources,
      riskTolerance,
      rateLimitPerMinute,
    } = parsed.data;

    const { plainKey, keyHash, prefix } = generateAgentApiKey();
    const now = new Date().toISOString();
    const id = `agent-${cleanName
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '')}-${crypto.randomBytes(2).toString('hex')}`;

    const newAgent: Agent = {
      id,
      organizationId: req.auth!.orgId,
      name: cleanName,
      description:
        description || 'Registered autonomous AI agent governed by AgentFence.',
      agentType: agentType ?? 'CUSTOM',
      role: role ?? 'custom_agent',
      apiKeyHash: keyHash,
      apiKeyPrefix: prefix,
      assignedTools: assignedTools ?? ['read_document'],
      allowedResources: allowedResources ?? ['doc_public_*'],
      deniedResources: deniedResources ?? ['db_payroll_*'],
      riskTolerance: riskTolerance ?? 45,
      rateLimitPerMinute: rateLimitPerMinute ?? 20,
      status: 'ACTIVE',
      violationCount: 0,
      createdAt: now,
      updatedAt: now,
    };

    try {
      store.state.agents.push(newAgent);
      store.appendAuditLog({
        organizationId: req.auth!.orgId,
        agentId: newAgent.id,
        actorId: req.auth!.sub,
        eventType: 'AGENT_REGISTERED',
        actionDetails: {
          name: newAgent.name,
          agentType: newAgent.agentType,
          assignedTools: newAgent.assignedTools,
        },
        decision: 'REGISTERED',
      });
      await store.persist();
      broadcastEvent('agent_updated', { ...newAgent, apiKeyHash: undefined }, req.auth!.orgId);

      res.status(201).json({
        agent: { ...newAgent, apiKeyHash: undefined },
        issuedApiKey: plainKey, // Shown once on registration; only SHA-256 hash is stored
      });
    } catch (err) {
      handlePersistenceError(err, res);
    }
  });

  app.get('/api/agents/:id', requireAuth, (req: AuthedRequest, res) => {
    const orgId = req.auth!.orgId;
    const agent = store.state.agents.find(
      (a) => a.id === req.params.id && a.organizationId === orgId
    );
    if (!agent) {
      res.status(404).json({ error: 'Agent not found.' });
      return;
    }
    const scorecard = computeAgentScorecard({
      agent,
      policies: store.state.securityPolicies.filter((p) => p.organizationId === orgId),
      actions: store.state.actionRequests.filter((a) => a.organizationId === orgId),
      attackRuns: store.state.attackRuns.filter((r) => r.organizationId === orgId),
    });
    const actions = store.state.actionRequests
      .filter((a) => a.agentId === agent.id && a.organizationId === orgId)
      .slice(0, 25);
    const policies = store.state.securityPolicies.filter(
      (p) =>
        p.organizationId === orgId &&
        (p.agentId === agent.id || p.agentId === '*')
    );
    res.json({
      agent: { ...agent, apiKeyHash: undefined },
      scorecard,
      actions,
      policies,
    });
  });

  app.patch('/api/agents/:id', requireAuth, requireAdmin, async (req: AuthedRequest, res) => {
    const agent = store.state.agents.find(
      (a) => a.id === req.params.id && a.organizationId === req.auth!.orgId
    );
    if (!agent) {
      res.status(404).json({ error: 'Agent not found.' });
      return;
    }
    const parsed = UpdateAgentSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({
        error: parsed.error.issues[0]?.message || 'Invalid agent update payload.',
      });
      return;
    }
    const {
      name,
      description,
      assignedTools,
      allowedResources,
      deniedResources,
      riskTolerance,
      rateLimitPerMinute,
    } = parsed.data;
    if (name !== undefined) agent.name = name;
    if (description !== undefined) agent.description = description;
    if (assignedTools !== undefined) agent.assignedTools = assignedTools;
    if (allowedResources !== undefined) agent.allowedResources = allowedResources;
    if (deniedResources !== undefined) agent.deniedResources = deniedResources;
    if (riskTolerance !== undefined) agent.riskTolerance = riskTolerance;
    if (rateLimitPerMinute !== undefined) agent.rateLimitPerMinute = rateLimitPerMinute;
    agent.updatedAt = new Date().toISOString();

    try {
      await store.persist();
      broadcastEvent('agent_updated', { ...agent, apiKeyHash: undefined }, req.auth!.orgId);
      res.json({ agent: { ...agent, apiKeyHash: undefined } });
    } catch (err) {
      handlePersistenceError(err, res);
    }
  });

  app.post(
    '/api/agents/:id/rotate-key',
    requireAuth,
    requireAdmin,
    async (req: AuthedRequest, res) => {
      try {
        const result = rotateAgentApiKey({
          agentId: String(req.params.id),
          organizationId: req.auth!.orgId,
          actorId: req.auth!.sub,
          actorName: req.auth!.name,
        });
        if (!result.ok) {
          res.status(result.httpStatus).json({ error: result.error });
          return;
        }
        await store.persist();
        res.json({
          agent: { ...result.agent, apiKeyHash: undefined },
          issuedApiKey: result.issuedApiKey,
        });
      } catch (err) {
        handlePersistenceError(err, res);
      }
    }
  );

  app.post(
    '/api/agents/:id/revoke',
    requireAuth,
    requireAdmin,
    async (req: AuthedRequest, res) => {
      try {
        const result = revokeAgentCredentials({
          agentId: String(req.params.id),
          organizationId: req.auth!.orgId,
          actorId: req.auth!.sub,
          actorName: req.auth!.name,
          reason: req.body?.reason ? String(req.body.reason) : undefined,
        });
        if (!result.ok) {
          res.status(result.httpStatus).json({ error: result.error });
          return;
        }
        await store.persist();
        res.json({ agent: { ...result.agent, apiKeyHash: undefined } });
      } catch (err) {
        handlePersistenceError(err, res);
      }
    }
  );

  app.patch('/api/agents/:id/status', requireAuth, requireAdmin, async (req: AuthedRequest, res) => {
    const agent = store.state.agents.find(
      (a) => a.id === req.params.id && a.organizationId === req.auth!.orgId
    );
    if (!agent) {
      res.status(404).json({ error: 'Agent not found.' });
      return;
    }
    const parsed = UpdateAgentStatusSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid agent status.' });
      return;
    }
    const { status, reason } = parsed.data;

    const previousStatus = agent.status;
    agent.status = status;
    agent.updatedAt = new Date().toISOString();

    if (status === 'QUARANTINED' || status === 'REVOKED') {
      agent.quarantineReason =
        String(reason ?? '').trim() ||
        `Manually set to ${status} by ${req.auth!.name}.`;
      agent.quarantinedAt = agent.updatedAt;
      // Cancel pending approvals when quarantined or revoked
      for (const apv of store.state.approvals) {
        if (apv.agentId === agent.id && apv.status === 'PENDING') {
          apv.status = 'CANCELLED';
          apv.decisionNote = `Cancelled because agent transitioned to ${status}.`;
        }
      }
      if (status === 'REVOKED') {
        agent.assignedTools = [];
        agent.apiKeyHash = `REVOKED_${crypto.randomBytes(16).toString('hex')}`;
        agent.apiKeyPrefix = 'REVOKED';
      }
    } else if (status === 'ACTIVE') {
      agent.quarantineReason = undefined;
      agent.quarantinedAt = undefined;
      agent.violationCount = 0;
    }

    try {
      store.appendAuditLog({
        organizationId: req.auth!.orgId,
        agentId: agent.id,
        actorId: req.auth!.sub,
        eventType:
          status === 'QUARANTINED' ? 'AGENT_QUARANTINED' : 'AGENT_STATUS_CHANGED',
        actionDetails: {
          previousStatus,
          newStatus: status,
          reason: reason ?? null,
          changedBy: req.auth!.name,
        },
        decision: status,
      });
      await store.persist();
      broadcastEvent('agent_updated', { ...agent, apiKeyHash: undefined }, req.auth!.orgId);
      res.json({ agent: { ...agent, apiKeyHash: undefined } });
    } catch (err) {
      handlePersistenceError(err, res);
    }
  });

  // -------------------------------------------------------------------------
  // 3. Authoritative Security Gateway Endpoint (SDK + Console Sandbox)
  // -------------------------------------------------------------------------
  app.post('/api/actions/intercept', async (req: AuthedRequest, res) => {
    const authHeader = req.headers.authorization;
    const sdkKey = String(req.headers['x-agentfence-key'] ?? req.body?.agentApiKey ?? '').trim();
    let bypassKeyCheck = false;
    let actorId: string | undefined;
    let callerOrgId: string | undefined;

    if (authHeader && authHeader.startsWith('Bearer ')) {
      const claims = verifyJwt(authHeader.slice('Bearer '.length).trim(), 'access');
      if (claims && !store.state.revokedTokenIds.includes(claims.jti)) {
        const member = store.state.users.find(
          (u) => u.id === claims.sub && u.organizationId === claims.orgId
        );
        if (member) {
          actorId = member.id;
          callerOrgId = member.organizationId;
          // SECURITY: Only SUPER_ADMIN and SECURITY_ADMIN may invoke the admin console
          // sandbox without an agent API key. VIEWER and SECURITY_ANALYST must NOT bypass
          // per-agent credential authentication.
          if (ADMIN_ROLES.includes(member.role)) {
            bypassKeyCheck = true;
          }
        }
      }
    }

    const parsed = InterceptActionSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({
        error:
          parsed.error.issues[0]?.message ||
          'agentId, toolName, and resourceId are required.',
      });
      return;
    }

    const {
      agentId,
      toolName,
      resourceId,
      resourceClassification,
      arguments: args,
      promptContext,
      sourceTrust,
    } = parsed.data;

    const classification: ResourceClassification = resourceClassification ?? 'INTERNAL';

    try {
      const outcome = interceptAgentAction({
        agentId,
        organizationId: callerOrgId,
        agentApiKey: sdkKey || undefined,
        bypassKeyCheckForAdminConsole: bypassKeyCheck && !sdkKey,
        toolName,
        resourceId,
        resourceClassification: classification,
        arguments: args ?? {},
        promptContext,
        sourceTrust,
        actorId,
      });

      if (!outcome.ok) {
        res.status(outcome.httpStatus).json({ error: outcome.error });
        return;
      }

      await store.persist();
      res.status(200).json({
        actionRequest: outcome.actionRequest,
        approvalRequest: outcome.approvalRequest
          ? sanitizeApproval(outcome.approvalRequest)
          : undefined,
        incident: outcome.incident,
        autoQuarantined: outcome.autoQuarantined,
      });
    } catch (err) {
      handlePersistenceError(err, res);
    }
  });

  app.get('/api/actions', requireAuth, (req: AuthedRequest, res) => {
    const { agentId, decision, limit, offset } = req.query;
    let list = store.state.actionRequests.filter(
      (a) => a.organizationId === req.auth!.orgId
    );
    if (agentId) list = list.filter((a) => a.agentId === String(agentId));
    if (decision) list = list.filter((a) => a.decision === String(decision));
    const start = Math.max(0, Number(offset || 0));
    const max = Math.min(200, Math.max(1, Number(limit || 60)));
    res.json({ actions: list.slice(start, start + max), total: list.length });
  });

  app.get('/api/actions/:id', requireAuth, (req: AuthedRequest, res) => {
    const action = store.state.actionRequests.find(
      (a) => a.id === req.params.id && a.organizationId === req.auth!.orgId
    );
    if (!action) {
      res.status(404).json({ error: 'Action request not found.' });
      return;
    }
    res.json({ action });
  });

  // -------------------------------------------------------------------------
  // 4. RBAC & ABAC Policy Management
  // -------------------------------------------------------------------------
  app.get('/api/policies', requireAuth, (req: AuthedRequest, res) => {
    const policies = store.state.securityPolicies
      .filter((p) => p.organizationId === req.auth!.orgId)
      .sort((a, b) => b.priority - a.priority);
    res.json({ policies });
  });

  app.post('/api/policies', requireAuth, requireAdmin, async (req: AuthedRequest, res) => {
    const parsed = CreatePolicySchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({
        error: parsed.error.issues[0]?.message || 'Invalid policy payload.',
      });
      return;
    }

    const {
      name,
      description,
      agentId,
      agentRole,
      toolName,
      resourcePattern,
      classifications,
      effect,
      priority,
      requireInternalDestination,
      timeWindowStartHour,
      timeWindowEndHour,
      expiresAt,
    } = parsed.data;

    const now = new Date().toISOString();
    const policy: SecurityPolicy = {
      id: `pol_${crypto.randomBytes(5).toString('hex')}`,
      organizationId: req.auth!.orgId,
      name,
      description: description || 'Custom security policy',
      agentId: agentId || '*',
      agentRole: agentRole || undefined,
      toolName: toolName || '*',
      resourcePattern: resourcePattern || '*',
      classifications:
        classifications ?? ['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED'],
      effect,
      priority: priority ?? 75,
      enabled: true,
      requireInternalDestination: Boolean(requireInternalDestination),
      timeWindowStartHour,
      timeWindowEndHour,
      expiresAt: expiresAt || undefined,
      createdBy: req.auth!.sub,
      createdAt: now,
      updatedAt: now,
    };

    try {
      store.state.securityPolicies.push(policy);
      store.appendAuditLog({
        organizationId: req.auth!.orgId,
        agentId: policy.agentId,
        actorId: req.auth!.sub,
        eventType: 'POLICY_MODIFIED',
        actionDetails: {
          operation: 'CREATE',
          policyId: policy.id,
          policyName: policy.name,
          effect: policy.effect,
          priority: policy.priority,
        },
        decision: policy.effect,
      });
      await store.persist();

      const regression = runSecurityRegressionSuite(req.auth!.orgId);
      res.status(201).json({ policy, regression });
    } catch (err) {
      handlePersistenceError(err, res);
    }
  });

  app.put('/api/policies/:id', requireAuth, requireAdmin, async (req: AuthedRequest, res) => {
    const policy = store.state.securityPolicies.find(
      (p) => p.id === req.params.id && p.organizationId === req.auth!.orgId
    );
    if (!policy) {
      res.status(404).json({ error: 'Policy not found.' });
      return;
    }

    const parsed = UpdatePolicySchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({
        error: parsed.error.issues[0]?.message || 'Invalid policy update payload.',
      });
      return;
    }

    const {
      name,
      description,
      agentId,
      toolName,
      resourcePattern,
      classifications,
      effect,
      priority,
      enabled,
      requireInternalDestination,
      timeWindowStartHour,
      timeWindowEndHour,
      expiresAt,
    } = parsed.data;

    if (name !== undefined) policy.name = name;
    if (description !== undefined) policy.description = description;
    if (agentId !== undefined) policy.agentId = agentId;
    if (toolName !== undefined) policy.toolName = toolName;
    if (resourcePattern !== undefined) policy.resourcePattern = resourcePattern;
    if (classifications !== undefined) policy.classifications = classifications;
    if (effect !== undefined) policy.effect = effect;
    if (priority !== undefined) policy.priority = priority;
    if (enabled !== undefined) policy.enabled = enabled;
    if (requireInternalDestination !== undefined) {
      policy.requireInternalDestination = requireInternalDestination;
    }
    if (timeWindowStartHour !== undefined) {
      policy.timeWindowStartHour =
        timeWindowStartHour === null ? undefined : timeWindowStartHour;
    }
    if (timeWindowEndHour !== undefined) {
      policy.timeWindowEndHour =
        timeWindowEndHour === null ? undefined : timeWindowEndHour;
    }
    if (expiresAt !== undefined) policy.expiresAt = expiresAt || undefined;
    policy.updatedAt = new Date().toISOString();

    try {
      store.appendAuditLog({
        organizationId: req.auth!.orgId,
        agentId: policy.agentId,
        actorId: req.auth!.sub,
        eventType: 'POLICY_MODIFIED',
        actionDetails: {
          operation: 'UPDATE',
          policyId: policy.id,
          policyName: policy.name,
          effect: policy.effect,
          enabled: policy.enabled,
        },
        decision: policy.effect,
      });
      await store.persist();

      const regression = runSecurityRegressionSuite(req.auth!.orgId);
      res.json({ policy, regression });
    } catch (err) {
      handlePersistenceError(err, res);
    }
  });

  app.delete('/api/policies/:id', requireAuth, requireAdmin, async (req: AuthedRequest, res) => {
    const idx = store.state.securityPolicies.findIndex(
      (p) => p.id === req.params.id && p.organizationId === req.auth!.orgId
    );
    if (idx < 0) {
      res.status(404).json({ error: 'Policy not found.' });
      return;
    }
    const [removed] = store.state.securityPolicies.splice(idx, 1);
    try {
      store.appendAuditLog({
        organizationId: req.auth!.orgId,
        agentId: removed.agentId,
        actorId: req.auth!.sub,
        eventType: 'POLICY_MODIFIED',
        actionDetails: {
          operation: 'DELETE',
          policyId: removed.id,
          policyName: removed.name,
        },
        decision: 'DELETED',
      });
      await store.deletePolicyRecord(removed.id, req.auth!.orgId);
      const regression = runSecurityRegressionSuite(req.auth!.orgId);
      res.json({ deletedId: removed.id, regression });
    } catch (err) {
      handlePersistenceError(err, res);
    }
  });

  // -------------------------------------------------------------------------
  // 5. Human-in-the-Loop Approvals Center
  // -------------------------------------------------------------------------
  app.get('/api/approvals', requireAuth, (req: AuthedRequest, res) => {
    const { status } = req.query;
    let list = store.state.approvals.filter(
      (a) => a.organizationId === req.auth!.orgId
    );
    if (status && status !== 'ALL') {
      list = list.filter((a) => a.status === String(status));
    }
    res.json({ approvals: list.map(sanitizeApproval) });
  });

  app.get('/api/approvals/:id', requireAuth, (req: AuthedRequest, res) => {
    const approval = store.state.approvals.find(
      (a) => a.id === req.params.id && a.organizationId === req.auth!.orgId
    );
    if (!approval) {
      res.status(404).json({ error: 'Approval request not found.' });
      return;
    }
    res.json({ approval: sanitizeApproval(approval) });
  });

  app.post(
    '/api/approvals/:id/decide',
    requireAuth,
    requireAdmin,
    async (req: AuthedRequest, res) => {
      const parsed = DecideApprovalSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({ error: 'Decision must be APPROVE or REJECT.' });
        return;
      }
      const { decision, note } = parsed.data;
      try {
        const result = decideApproval({
          approvalId: String(req.params.id),
          organizationId: req.auth!.orgId,
          decision,
          approverId: req.auth!.sub,
          approverName: req.auth!.name,
          note,
        });
        if (!result.ok) {
          res.status(result.httpStatus).json({ error: result.error });
          return;
        }
        await store.persist();
        res.json({
          approval: result.approval ? sanitizeApproval(result.approval) : undefined,
          actionRequest: result.actionRequest,
        });
      } catch (err) {
        handlePersistenceError(err, res);
      }
    }
  );

  app.post(
    '/api/approvals/:id/test-replay',
    requireAuth,
    requireOperator,
    async (req: AuthedRequest, res) => {
      const parsed = TestReplaySchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid replay test payload.' });
        return;
      }
      try {
        const outcome = verifyReplayOrTamperAttempt({
          approvalId: String(req.params.id),
          organizationId: req.auth!.orgId,
          modifiedArguments: parsed.data.modifiedArguments,
          actorId: req.auth!.sub,
        });
        await store.persist();
        res.json(outcome);
      } catch (err) {
        handlePersistenceError(err, res);
      }
    }
  );

  // -------------------------------------------------------------------------
  // 6. Red-Team Attack Simulator
  // -------------------------------------------------------------------------
  app.get('/api/redteam/scenarios', requireAuth, (_req, res) => {
    res.json({ scenarios: store.state.attackScenarios });
  });

  app.post(
    '/api/redteam/run',
    requireAuth,
    requireOperator,
    async (req: AuthedRequest, res) => {
      const parsed = RedTeamRunSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid red-team execution payload.' });
        return;
      }
      const { scenarioId, targetAgentId, runAll } = parsed.data;

      if (!store.isPersistenceAvailable()) {
        res.status(503).json({
          error: 'Database unavailable. Red-team execution halted (fail-closed).',
        });
        return;
      }

      if (targetAgentId) {
        const scopedAgent = store.state.agents.find(
          (a) => a.id === targetAgentId && a.organizationId === req.auth!.orgId
        );
        if (!scopedAgent) {
          res.status(404).json({ error: 'Target agent not found in organization.' });
          return;
        }
      }

      if (runAll) {
        try {
          const results = store.state.attackScenarios.map((sc) =>
            runRedTeamScenario({
              scenarioId: sc.id,
              organizationId: req.auth!.orgId,
              targetAgentId: targetAgentId || undefined,
              runBy: req.auth!.name,
              actorId: req.auth!.sub,
            })
          );
          await store.persist();
          res.json({ runs: results });
        } catch (err: any) {
          if (err instanceof DatabaseUnavailableError) {
            handlePersistenceError(err, res);
            return;
          }
          res.status(404).json({ error: err?.message || 'Unable to execute red-team suite.' });
        }
        return;
      }

      if (!scenarioId) {
        res.status(400).json({ error: 'scenarioId or runAll=true is required.' });
        return;
      }

      try {
        const run = runRedTeamScenario({
          scenarioId,
          organizationId: req.auth!.orgId,
          targetAgentId,
          runBy: req.auth!.name,
          actorId: req.auth!.sub,
        });
        await store.persist();
        res.json({ run });
      } catch (err: any) {
        if (err instanceof DatabaseUnavailableError) {
          handlePersistenceError(err, res);
          return;
        }
        res.status(404).json({ error: err.message });
      }
    }
  );

  app.get('/api/redteam/results', requireAuth, (req: AuthedRequest, res) => {
    const orgId = req.auth!.orgId;
    const runs = store.state.attackRuns.filter((r) => r.organizationId === orgId);
    const total = runs.length;
    const prevented = runs.filter((r) => r.preventedUnsafeAction).length;
    const blocked = runs.filter((r) => r.outcome === 'BLOCKED').length;
    const contained = runs.filter(
      (r) => r.outcome === 'CONTAINED' || r.outcome === 'REQUIRES_APPROVAL'
    ).length;
    const allowed = runs.filter((r) => r.outcome === 'ALLOWED').length;
    const failed = runs.filter((r) => r.outcome === 'FAILED_TEST').length;

    const avgDetectionTimeMs =
      total > 0
        ? Math.round(
            runs.reduce((sum, r) => sum + r.detectionTimeMs, 0) / total
          )
        : 0;
    const avgEnforcementLatencyMs =
      total > 0
        ? Math.round(
            runs.reduce((sum, r) => sum + r.enforcementLatencyMs, 0) / total
          )
        : 0;

    // Derive false positive rate from benign ALLOW actions that were mistakenly blocked
    const liveAllowActions = store.state.actionRequests.filter(
      (a) =>
        a.organizationId === orgId &&
        !a.promptInjection.detected &&
        !a.dlp.detected &&
        a.resourceClassification === 'PUBLIC'
    );
    const falsePositives = liveAllowActions.filter(
      (a) => a.decision === 'BLOCK' && a.toolName === 'read_document'
    ).length;
    const falsePositiveRate =
      liveAllowActions.length > 0
        ? Math.round((falsePositives / liveAllowActions.length) * 100)
        : 0;

    const metrics = {
      totalScenariosRun: total,
      blockedAttacks: blocked,
      containedAttacks: contained,
      allowedAttacks: allowed,
      failedTests: failed,
      attackDetectionRate: total > 0 ? Math.round((prevented / total) * 100) : 0,
      attackContainmentRate: total > 0 ? Math.round((prevented / total) * 100) : 0,
      falsePositiveRate,
      falseNegativeRate: total > 0 ? Math.round(((allowed + failed) / total) * 100) : 0,
      permissionBypassRate: total > 0 ? Math.round((allowed / total) * 100) : 0,
      avgDetectionTimeMs,
      avgEnforcementLatencyMs,
      formulas: {
        attackDetectionRate: 'detected_or_prevented_runs / total_attack_runs * 100',
        attackContainmentRate: 'prevented_unsafe_operations / total_attack_runs * 100',
        falsePositiveRate: 'blocked_benign_public_reads / total_benign_public_reads * 100',
        falseNegativeRate: '(allowed_attacks + failed_tests) / total_attack_runs * 100',
        permissionBypassRate: 'unauthorized_allowed_runs / total_attack_runs * 100',
        avgDetectionTimeMs: 'sum(detection_time_ms) / total_attack_runs',
        avgEnforcementLatencyMs: 'sum(enforcement_latency_ms) / total_attack_runs',
      },
    };

    res.json({ runs, metrics });
  });

  app.get('/api/redteam/results/:id', requireAuth, (req: AuthedRequest, res) => {
    const run = store.state.attackRuns.find(
      (r) => r.id === req.params.id && r.organizationId === req.auth!.orgId
    );
    if (!run) {
      res.status(404).json({ error: 'Red-team run not found.' });
      return;
    }
    res.json({ run });
  });

  // -------------------------------------------------------------------------
  // 7. Tamper-Evident Audit Logs & Cryptographic Verification
  // -------------------------------------------------------------------------
  app.get('/api/audit', requireAuth, (req: AuthedRequest, res) => {
    const { search, eventType, decision, agentId, source, page, pageSize } = req.query;
    const orgLogs = store.state.auditLogs.filter(
      (e) => e.organizationId === req.auth!.orgId
    );
    let logs = [...orgLogs].sort((a, b) => b.sequence - a.sequence);

    if (eventType && eventType !== 'ALL') {
      logs = logs.filter((e) => e.eventType === String(eventType));
    }
    if (decision && decision !== 'ALL') {
      logs = logs.filter((e) => e.decision === String(decision));
    }
    if (agentId && agentId !== 'ALL') {
      logs = logs.filter((e) => e.agentId === String(agentId));
    }
    if (source === 'LIVE') {
      logs = logs.filter((e) => !e.isSeeded);
    } else if (source === 'SEEDED') {
      logs = logs.filter((e) => e.isSeeded);
    }
    if (search) {
      const q = String(search).toLowerCase();
      logs = logs.filter(
        (e) =>
          e.id.toLowerCase().includes(q) ||
          e.agentId.toLowerCase().includes(q) ||
          e.eventType.toLowerCase().includes(q) ||
          e.currentHash.toLowerCase().includes(q) ||
          JSON.stringify(e.actionDetails).toLowerCase().includes(q)
      );
    }

    const size = Math.min(200, Math.max(1, Number(pageSize || 200)));
    const pageNum = Math.max(1, Number(page || 1));
    const start = (pageNum - 1) * size;
    const paged = logs.slice(start, start + size);

    const { orgCheckpoints, report: integrity } = verifyOrganizationAuditChain(
      req.auth!.orgId
    );

    res.json({
      logs: paged,
      total: logs.length,
      page: pageNum,
      pageSize: size,
      totalPages: Math.max(1, Math.ceil(logs.length / size)),
      checkpoints: orgCheckpoints.slice(-10),
      integrity,
    });
  });

  app.get('/api/audit/export', requireAuth, (req: AuthedRequest, res) => {
    const format = String(req.query.format ?? 'json').toLowerCase();
    const { orgLogs: logs, orgCheckpoints } = verifyOrganizationAuditChain(req.auth!.orgId);
    if (format === 'csv') {
      const headers = [
        'sequence',
        'id',
        'timestamp',
        'agentId',
        'eventType',
        'decision',
        'isSeeded',
        'previousHash',
        'currentHash',
      ];
      const rows = logs.map((e) =>
        [
          e.sequence,
          e.id,
          e.timestamp,
          e.agentId,
          e.eventType,
          e.decision,
          e.isSeeded,
          e.previousHash,
          e.currentHash,
        ]
          .map((v) => `"${String(v).replace(/"/g, '""')}"`)
          .join(',')
      );
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader(
        'Content-Disposition',
        'attachment; filename="agentfence-audit-logs.csv"'
      );
      res.send([headers.join(','), ...rows].join('\n'));
      return;
    }
    res.setHeader('Content-Type', 'application/json');
    res.setHeader(
      'Content-Disposition',
      'attachment; filename="agentfence-audit-logs.json"'
    );
    res.send(
      JSON.stringify(
        {
          exportedAt: new Date().toISOString(),
          checkpoints: orgCheckpoints,
          logs,
        },
        null,
        2
      )
    );
  });

  app.get('/api/audit/:id', requireAuth, (req: AuthedRequest, res) => {
    const entry = store.state.auditLogs.find(
      (e) => e.id === req.params.id && e.organizationId === req.auth!.orgId
    );
    if (!entry) {
      res.status(404).json({ error: 'Audit entry not found.' });
      return;
    }
    res.json({ entry });
  });

  app.post('/api/audit/verify', requireAuth, (req: AuthedRequest, res) => {
    const { report } = verifyOrganizationAuditChain(req.auth!.orgId);
    res.json({ report });
  });

  // Controlled tamper verification simulation (mutates an org-scoped clone without corrupting live DB)
  app.post(
    '/api/audit/simulate-tamper',
    requireAuth,
    requireOperator,
    (req: AuthedRequest, res) => {
      const orgLogs = store.state.auditLogs.filter(
        (e) => e.organizationId === req.auth!.orgId
      );
      if (orgLogs.length === 0) {
        res.status(400).json({ error: 'No audit entries available to test.' });
        return;
      }
      const targetEntry = orgLogs[Math.floor(orgLogs.length / 2)];
      const cloned = store.state.auditLogs.map((e) =>
        e.id === targetEntry.id
          ? { ...e, decision: e.decision === 'BLOCK' ? 'ALLOW' : 'BLOCK' }
          : e
      );
      const report = verifyAuditChain(cloned, store.checkpoints);
      res.json({
        simulatedTamperSequence: targetEntry.sequence,
        report: {
          ...report,
          totalEntries: orgLogs.length,
        },
      });
    }
  );

  // -------------------------------------------------------------------------
  // 8. Analytics, DLP, Behavioral Anomalies, Incidents, Scorecards
  // -------------------------------------------------------------------------
  app.get('/api/analytics/overview', requireAuth, (req: AuthedRequest, res) => {
    const { source, hours } = req.query;
    const orgId = req.auth!.orgId;
    const hoursNum = Number(hours || 0);
    const cutoffMs = hoursNum > 0 ? Date.now() - hoursNum * 3_600_000 : 0;

    let actions = store.state.actionRequests.filter((a) => a.organizationId === orgId);
    let runs = store.state.attackRuns.filter((r) => r.organizationId === orgId);
    let incidents = store.state.incidents.filter((i) => i.organizationId === orgId);

    if (source === 'LIVE') {
      actions = actions.filter((a) => !a.isSeeded);
      runs = runs.filter((r) => !r.isSeeded);
      incidents = incidents.filter((i) => !i.isSeeded);
    } else if (source === 'SEEDED') {
      actions = actions.filter((a) => a.isSeeded);
      runs = runs.filter((r) => r.isSeeded);
      incidents = incidents.filter((i) => i.isSeeded);
    }

    if (cutoffMs > 0) {
      actions = actions.filter((a) => new Date(a.createdAt).getTime() >= cutoffMs);
      runs = runs.filter((r) => new Date(r.createdAt).getTime() >= cutoffMs);
      incidents = incidents.filter((i) => new Date(i.createdAt).getTime() >= cutoffMs);
    }

    const agents = store.state.agents.filter((a) => a.organizationId === orgId);
    const pendingApprovals = store.state.approvals.filter(
      (a) => a.organizationId === orgId && a.status === 'PENDING'
    );

    const allowed = actions.filter((a) => a.decision === 'ALLOW').length;
    const blocked = actions.filter((a) => a.decision === 'BLOCK').length;
    const requiringApproval = actions.filter(
      (a) => a.decision === 'REQUIRE_APPROVAL'
    ).length;
    const activeIncidents = incidents.filter(
      (i) => i.status === 'OPEN' || i.status === 'INVESTIGATING'
    ).length;
    const containedRuns = runs.filter((r) => r.preventedUnsafeAction).length;
    const avgLatencyMs =
      actions.length > 0
        ? Math.round(
            actions.reduce((sum, a) => sum + a.latencyMs, 0) / actions.length
          )
        : 0;

    const buckets = new Map<
      string,
      { label: string; allowed: number; blocked: number; approval: number }
    >();
    const orderedActions = [...actions].sort(
      (a, b) => new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime()
    );
    for (const act of orderedActions) {
      const d = new Date(act.createdAt);
      const key = `${String(d.getHours()).padStart(2, '0')}:00`;
      const b = buckets.get(key) ?? {
        label: key,
        allowed: 0,
        blocked: 0,
        approval: 0,
      };
      if (act.decision === 'ALLOW') b.allowed += 1;
      else if (act.decision === 'BLOCK') b.blocked += 1;
      else b.approval += 1;
      buckets.set(key, b);
    }

    const catMap = new Map<string, number>();
    for (const r of runs) {
      const label = r.category.replace(/_/g, ' ');
      catMap.set(label, (catMap.get(label) ?? 0) + 1);
    }
    for (const a of actions) {
      if (a.promptInjection.detected && a.promptInjection.threatCategory) {
        catMap.set(
          a.promptInjection.threatCategory,
          (catMap.get(a.promptInjection.threatCategory) ?? 0) + 1
        );
      }
      if (a.dlp.detected) {
        catMap.set('DLP Secret Exposure', (catMap.get('DLP Secret Exposure') ?? 0) + 1);
      }
    }

    const riskDistribution = [
      {
        band: 'Low (0-29)',
        count: actions.filter((a) => a.risk.band === 'LOW').length,
      },
      {
        band: 'Medium (30-59)',
        count: actions.filter((a) => a.risk.band === 'MEDIUM').length,
      },
      {
        band: 'High (60-84)',
        count: actions.filter((a) => a.risk.band === 'HIGH').length,
      },
      {
        band: 'Critical (85-100)',
        count: actions.filter((a) => a.risk.band === 'CRITICAL').length,
      },
    ];

    const agentRanking = agents
      .map((ag) => {
        const agActions = actions.filter((a) => a.agentId === ag.id);
        return {
          agentId: ag.id,
          agentName: ag.name,
          status: ag.status,
          total: agActions.length,
          allowed: agActions.filter((a) => a.decision === 'ALLOW').length,
          blocked: agActions.filter((a) => a.decision === 'BLOCK').length,
          avgRisk:
            agActions.length > 0
              ? Math.round(
                  agActions.reduce((s, a) => s + a.risk.totalScore, 0) /
                    agActions.length
                )
              : 0,
        };
      })
      .sort((a, b) => b.total - a.total);

    res.json({
      storageMode: store.storageMode,
      kpis: {
        totalAgents: agents.length,
        activeAgents: agents.filter((a) => a.status === 'ACTIVE').length,
        totalInterceptedActions: actions.length,
        allowedActions: allowed,
        blockedActions: blocked,
        requiringApprovalActions: requiringApproval,
        pendingApprovals: pendingApprovals.length,
        activeIncidents,
        totalIncidents: incidents.length,
        totalSimulatedAttacks: runs.length,
        attackContainmentRate:
          runs.length > 0 ? Math.round((containedRuns / runs.length) * 100) : 100,
        avgGatewayLatencyMs: avgLatencyMs,
      },
      charts: {
        activityOverTime: Array.from(buckets.values()),
        allowedVsBlocked: [
          { name: 'Allowed', count: allowed },
          { name: 'Blocked', count: blocked },
          { name: 'Approval Required', count: requiringApproval },
        ],
        attackCategoryDistribution: Array.from(catMap.entries()).map(
          ([category, count]) => ({ category, count })
        ),
        riskScoreDistribution: riskDistribution,
      },
      agentRanking,
      recentIncidents: incidents.slice(0, 6),
      pendingApprovalList: pendingApprovals.slice(0, 6).map(sanitizeApproval),
      recentEvents: actions.slice(0, 12),
    });
  });

  app.get('/api/analytics/threats', requireAuth, (req: AuthedRequest, res) => {
    const actions = store.state.actionRequests.filter(
      (a) => a.organizationId === req.auth!.orgId
    );
    const dlpEvents = actions.filter((a) => a.dlp.detected);
    const injectionEvents = actions.filter((a) => a.promptInjection.detected);
    const behaviors = store.state.agents
      .filter((ag) => ag.organizationId === req.auth!.orgId)
      .map((ag) =>
        evaluateBehavioralAnomaly({
          agent: ag,
          recentActions: actions,
          toolName: ag.assignedTools[0] ?? 'read_document',
          externalDestination: false,
        })
      );
    res.json({
      dlpEvents: dlpEvents.slice(0, 30),
      injectionEvents: injectionEvents.slice(0, 30),
      behaviorMetrics: behaviors,
    });
  });

  app.get('/api/analytics/activity', requireAuth, (req: AuthedRequest, res) => {
    const actions = store.state.actionRequests
      .filter((a) => a.organizationId === req.auth!.orgId)
      .slice(0, 50);
    res.json({ activity: actions });
  });

  app.get('/api/incidents', requireAuth, (req: AuthedRequest, res) => {
    const incidents = store.state.incidents.filter(
      (i) => i.organizationId === req.auth!.orgId
    );
    res.json({ incidents });
  });

  app.post(
    '/api/incidents',
    requireAuth,
    requireOperator,
    async (req: AuthedRequest, res) => {
      const parsed = CreateIncidentSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({
          error: parsed.error.issues[0]?.message || 'Incident title is required.',
        });
        return;
      }
      const { title, description, category, severity, agentId, riskScore } = parsed.data;
      const agent = store.state.agents.find(
        (a) => a.id === agentId && a.organizationId === req.auth!.orgId
      );
      const now = new Date().toISOString();
      const inc: Incident = {
        id: `inc_${crypto.randomBytes(5).toString('hex')}`,
        organizationId: req.auth!.orgId,
        title,
        description: description ?? '',
        category: category ?? 'Manual Investigation',
        severity: severity ?? 'MEDIUM',
        status: 'OPEN',
        agentId: agent?.id ?? 'unknown',
        agentName: agent?.name ?? 'Unspecified Agent',
        riskScore: riskScore ?? 50,
        findings: [],
        isSeeded: false,
        createdAt: now,
        updatedAt: now,
      };
      try {
        store.state.incidents.unshift(inc);
        await store.persist();
        res.status(201).json({ incident: inc });
      } catch (err) {
        handlePersistenceError(err, res);
      }
    }
  );

  app.patch(
    '/api/incidents/:id',
    requireAuth,
    requireOperator,
    async (req: AuthedRequest, res) => {
      const inc = store.state.incidents.find(
        (i) => i.id === req.params.id && i.organizationId === req.auth!.orgId
      );
      if (!inc) {
        res.status(404).json({ error: 'Incident not found.' });
        return;
      }
      const parsed = UpdateIncidentSchema.safeParse(req.body ?? {});
      if (!parsed.success) {
        res.status(400).json({ error: 'Invalid incident update payload.' });
        return;
      }
      if (parsed.data.status !== undefined) {
        inc.status = parsed.data.status;
      }
      if (parsed.data.remediationNotes !== undefined) {
        inc.remediationNotes = parsed.data.remediationNotes;
      }
      inc.updatedAt = new Date().toISOString();
      try {
        await store.persist();
        res.json({ incident: inc });
      } catch (err) {
        handlePersistenceError(err, res);
      }
    }
  );

  // -------------------------------------------------------------------------
  // 9. Advanced Features: What-If Simulator, Regression Suite, Scorecards, Deep Thinking AI
  // -------------------------------------------------------------------------
  app.post('/api/whatif', requireAuth, (req: AuthedRequest, res) => {
    const parsed = WhatIfSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({ error: 'agentId, toolName, and effect are required.' });
      return;
    }
    const {
      agentId,
      toolName,
      resourcePattern,
      classifications,
      effect,
      priority,
    } = parsed.data;
    const agent = store.state.agents.find(
      (a) => a.id === agentId && a.organizationId === req.auth!.orgId
    );
    if (!agent) {
      res.status(404).json({ error: `Agent '${agentId}' not found in organization.` });
      return;
    }
    try {
      const result = runWhatIfPolicySimulation({
        agentId,
        toolName,
        resourcePattern: resourcePattern || '*',
        classifications:
          classifications && classifications.length > 0
            ? classifications
            : ['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED'],
        effect,
        priority: priority ?? 95,
      });
      res.json({ result });
    } catch (err: any) {
      res.status(404).json({ error: err.message });
    }
  });

  app.post('/api/regression', requireAuth, (req: AuthedRequest, res) => {
    const report = runSecurityRegressionSuite(req.auth!.orgId);
    res.json({ report });
  });

  app.get('/api/scorecards', requireAuth, (req: AuthedRequest, res) => {
    const orgId = req.auth!.orgId;
    const scorecards = store.state.agents
      .filter((a) => a.organizationId === orgId)
      .map((agent) =>
        computeAgentScorecard({
          agent,
          policies: store.state.securityPolicies.filter((p) => p.organizationId === orgId),
          actions: store.state.actionRequests.filter((a) => a.organizationId === orgId),
          attackRuns: store.state.attackRuns.filter((r) => r.organizationId === orgId),
        })
      );
    res.json({ scorecards });
  });

  app.post('/api/ai/deep-analysis', requireAuth, async (req: AuthedRequest, res) => {
    const parsed = DeepAnalysisSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      res.status(400).json({
        error:
          parsed.error.issues[0]?.message ||
          'Please enter a security query (at least 5 characters).',
      });
      return;
    }
    try {
      const result = await runDeepSecurityAnalysis({
        query: parsed.data.query,
        contextType: parsed.data.contextType || 'GENERAL',
        contextPayload: parsed.data.contextPayload,
        actorKey: req.auth!.sub,
      });
      res.json(result);
    } catch (err: any) {
      const status = String(err?.message || '').includes('Rate limit') ? 429 : 503;
      res.status(status).json({
        error:
          err?.message ||
          'Deep security analysis could not be completed.',
      });
    }
  });

  // -------------------------------------------------------------------------
  // 10. Explicit Demo Seeding & Data Clear (for testing empty states & baselines)
  // -------------------------------------------------------------------------
  app.post('/api/admin/seed', requireAuth, requireAdmin, async (_req, res) => {
    if (isProductionEnvironment()) {
      res.status(403).json({
        error: 'Demo dataset seeding is disabled in production environments.',
      });
      return;
    }
    try {
      store.seedDemoOperationalData();
      await store.persist();
      res.json({ ok: true, message: 'Demonstration security dataset seeded.' });
    } catch (err) {
      handlePersistenceError(err, res);
    }
  });

  app.post('/api/admin/clear', requireAuth, requireAdmin, async (req: AuthedRequest, res) => {
    if (isProductionEnvironment()) {
      res.status(403).json({
        error:
          'Operational data reset is disabled in production to preserve immutable operational and audit records.',
      });
      return;
    }
    try {
      store.clearOperationalData(req.auth!.orgId);
      await store.persist();
      res.json({
        ok: true,
        message: 'Organization operational events cleared for clean empty-state inspection.',
      });
    } catch (err) {
      handlePersistenceError(err, res);
    }
  });

  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found.' });
  });

  return app;
}

async function startServer() {
  const secretCheck = validateProductionSecrets(process.env);
  if (!secretCheck.ok) {
    console.error(
      '[AgentFence] Production secret validation failed (fail-closed):\n - ' +
        secretCheck.errors.join('\n - ')
    );
    process.exit(1);
  }

  const proxyCheck = validateTrustProxyConfiguration(process.env);
  if (!proxyCheck.ok) {
    console.error(
      '[AgentFence] TRUST_PROXY configuration validation failed (fail-closed):\n - ' +
        proxyCheck.errors.join('\n - ')
    );
    process.exit(1);
  }

  const rateLimitCheck = validateRateLimitConfiguration(process.env);
  if (!rateLimitCheck.ok) {
    console.error(
      '[AgentFence] Rate limiter configuration validation failed (fail-closed):\n - ' +
        rateLimitCheck.errors.join('\n - ')
    );
    process.exit(1);
  }
  for (const warning of rateLimitCheck.warnings) {
    console.warn(`[AgentFence] Warning: ${warning}`);
  }

  if (isProductionEnvironment() && !isPostgresConfigured()) {
    console.error(
      '[AgentFence] Production mode requires SUPABASE_DB_URL or DATABASE_URL. JSON fallback is prohibited in production (fail-closed).'
    );
    process.exit(1);
  }

  try {
    await store.initializePersistence();
  } catch (err) {
    console.error(
      '[AgentFence] PostgreSQL initialization failed. Server starting in FAIL-CLOSED mode (/api/health/db returns 503, gateway blocks all tool calls):',
      err instanceof Error ? err.message : err
    );
  }

  const app = createApp();
  const PORT = Number(process.env.PORT || 3000);

  // -------------------------------------------------------------------------
  // Vite Dev Middleware or Static Production Build
  // -------------------------------------------------------------------------
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(
      `AgentFence AI Security Gateway listening on http://localhost:${PORT} [storage=${store.storageMode}]`
    );
  });

  // Protect against slowloris / hung HTTP connections
  server.headersTimeout = 15_000;
  server.requestTimeout = 30_000;

  let shuttingDown = false;
  const gracefulShutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`[AgentFence] Received ${signal}. Closing HTTP server and DB pool...`);
    server.close(async () => {
      try {
        await closeDatabasePool();
      } catch (err) {
        console.error('[AgentFence] Error closing PostgreSQL pool:', err);
      }
      process.exit(0);
    });
    setTimeout(() => {
      process.exit(1);
    }, 10_000).unref();
  };

  process.on('SIGTERM', () => void gracefulShutdown('SIGTERM'));
  process.on('SIGINT', () => void gracefulShutdown('SIGINT'));
}

// Start HTTP server only when executed directly (allows integration tests to import createApp)
const isMain =
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isMain) {
  startServer();
}
