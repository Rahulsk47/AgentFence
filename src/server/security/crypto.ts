import argon2 from 'argon2';
import crypto from 'node:crypto';
import type { AuditCheckpoint, AuditLogEntry, UserRole } from '../../shared/types';

// Process-scoped ephemeral secret used ONLY in non-production (development/test)
// when signing secrets are not explicitly configured in environment variables.
// Production strictly fails closed and NEVER uses an ephemeral or hardcoded fallback.
const DEV_TEST_EPHEMERAL_FALLBACK = crypto.randomBytes(32).toString('hex');

const PLACEHOLDER_RE =
  /(replace_with|dev-only|changeme|example|placeholder|your_|secret_here|change_me|default_secret|test_secret_placeholder)/i;

function isLowEntropySecret(value: string): boolean {
  if (/^(.)\1+$/.test(value)) return true;
  const uniqueChars = new Set(value).size;
  return uniqueChars < 6;
}

function assertValidProductionSecret(name: string, value: string): void {
  if (value.length < 32 || PLACEHOLDER_RE.test(value) || isLowEntropySecret(value)) {
    throw new Error(
      `Configuration error: ${name} must be set to a high-entropy random >=32-character secret in production.`
    );
  }
}

/**
 * Dynamically resolves the JWT access signing secret from process.env at runtime
 * so dotenv initialization order never causes stale fallback capture.
 */
export function getAccessSecret(env: NodeJS.ProcessEnv = process.env): string {
  const configured = (
    env.JWT_ACCESS_SECRET ||
    env.AGENTFENCE_JWT_SECRET ||
    ''
  ).trim();
  if (env.NODE_ENV === 'production') {
    assertValidProductionSecret('JWT_ACCESS_SECRET', configured);
    return configured;
  }
  return configured || DEV_TEST_EPHEMERAL_FALLBACK;
}

/**
 * Dynamically resolves the JWT refresh signing secret from process.env at runtime.
 */
export function getRefreshSecret(env: NodeJS.ProcessEnv = process.env): string {
  const configured = (env.JWT_REFRESH_SECRET || '').trim();
  if (env.NODE_ENV === 'production') {
    assertValidProductionSecret('JWT_REFRESH_SECRET', configured);
    const access = getAccessSecret(env);
    if (configured === access) {
      throw new Error(
        'Configuration error: JWT_ACCESS_SECRET and JWT_REFRESH_SECRET must be distinct secrets in production.'
      );
    }
    return configured;
  }
  if (configured) return configured;
  return crypto
    .createHash('sha256')
    .update(`refresh:${getAccessSecret(env)}`)
    .digest('hex');
}

/**
 * Dynamically resolves the HMAC key used for one-time cryptographic approval tokens.
 * In production, APPROVAL_HMAC_SECRET is strictly required as an independent secret
 * and is NEVER derived from JWT_ACCESS_SECRET or any other secret.
 */
export function getApprovalHmacKey(env: NodeJS.ProcessEnv = process.env): Buffer {
  const configured = (env.APPROVAL_HMAC_SECRET || '').trim();
  if (env.NODE_ENV === 'production') {
    assertValidProductionSecret('APPROVAL_HMAC_SECRET', configured);
    const access = (env.JWT_ACCESS_SECRET || env.AGENTFENCE_JWT_SECRET || '').trim();
    const refresh = (env.JWT_REFRESH_SECRET || '').trim();
    const checkpoint = (env.AUDIT_CHECKPOINT_SECRET || '').trim();
    if (configured === access || configured === refresh || configured === checkpoint) {
      throw new Error(
        'Configuration error: APPROVAL_HMAC_SECRET must be distinct from all other signing secrets in production.'
      );
    }
    return crypto.createHash('sha256').update(`approval:${configured}`).digest();
  }
  const keyMaterial = configured || getAccessSecret(env);
  return crypto.createHash('sha256').update(`approval:${keyMaterial}`).digest();
}

/**
 * Dynamically resolves the HMAC key used for signed audit checkpoints.
 * In production, AUDIT_CHECKPOINT_SECRET is strictly required as an independent secret.
 */
export function getCheckpointHmacKey(env: NodeJS.ProcessEnv = process.env): Buffer {
  const configured = (env.AUDIT_CHECKPOINT_SECRET || '').trim();
  if (env.NODE_ENV === 'production') {
    assertValidProductionSecret('AUDIT_CHECKPOINT_SECRET', configured);
    const access = (env.JWT_ACCESS_SECRET || env.AGENTFENCE_JWT_SECRET || '').trim();
    const refresh = (env.JWT_REFRESH_SECRET || '').trim();
    const approval = (env.APPROVAL_HMAC_SECRET || '').trim();
    if (configured === access || configured === refresh || configured === approval) {
      throw new Error(
        'Configuration error: AUDIT_CHECKPOINT_SECRET must be distinct from all other signing secrets in production.'
      );
    }
    return crypto.createHash('sha256').update(`checkpoint:${configured}`).digest();
  }
  const keyMaterial = configured || getAccessSecret(env);
  return crypto.createHash('sha256').update(`checkpoint:${keyMaterial}`).digest();
}

/**
 * Validates that ALL FOUR mandatory cryptographic signing secrets are independently
 * configured in production:
 *   1. JWT_ACCESS_SECRET
 *   2. JWT_REFRESH_SECRET
 *   3. APPROVAL_HMAC_SECRET
 *   4. AUDIT_CHECKPOINT_SECRET
 *
 * Fails closed if any secret is missing, empty, weak (<32 chars), low-entropy,
 * placeholder-like, or reused across any two roles.
 * Never includes secret values in returned error messages.
 */
export function validateProductionSecrets(
  env: NodeJS.ProcessEnv = process.env
): { ok: boolean; errors: string[] } {
  const errors: string[] = [];
  if (env.NODE_ENV !== 'production') {
    return { ok: true, errors };
  }

  const secrets: Array<{ name: string; value: string }> = [
    { name: 'JWT_ACCESS_SECRET', value: (env.JWT_ACCESS_SECRET || '').trim() },
    { name: 'JWT_REFRESH_SECRET', value: (env.JWT_REFRESH_SECRET || '').trim() },
    { name: 'APPROVAL_HMAC_SECRET', value: (env.APPROVAL_HMAC_SECRET || '').trim() },
    { name: 'AUDIT_CHECKPOINT_SECRET', value: (env.AUDIT_CHECKPOINT_SECRET || '').trim() },
  ];

  for (const s of secrets) {
    if (!s.value) {
      errors.push(`${s.name} is required in production (must be >=32 random characters).`);
    } else if (s.value.length < 32) {
      errors.push(`${s.name} must be at least 32 characters long in production.`);
    } else if (PLACEHOLDER_RE.test(s.value)) {
      errors.push(`${s.name} must not use a placeholder or example value in production.`);
    } else if (isLowEntropySecret(s.value)) {
      errors.push(`${s.name} must be a high-entropy random secret in production.`);
    }
  }

  // Enforce strict pairwise uniqueness across all four cryptographic secrets
  for (let i = 0; i < secrets.length; i++) {
    for (let j = i + 1; j < secrets.length; j++) {
      if (secrets[i].value && secrets[j].value && secrets[i].value === secrets[j].value) {
        errors.push(
          `${secrets[i].name} and ${secrets[j].name} must be distinct, independent secrets in production.`
        );
      }
    }
  }

  return { ok: errors.length === 0, errors };
}

export const GENESIS_HASH =
  '0000000000000000000000000000000000000000000000000000000000000000';

// ---------------------------------------------------------------------------
// Password Hashing — Argon2id (with backward-compatible scrypt verification)
// ---------------------------------------------------------------------------

export async function hashPassword(password: string): Promise<string> {
  return argon2.hash(password, {
    type: argon2.argon2id,
    memoryCost: 65536, // 64 MiB
    timeCost: 3,
    parallelism: 1,
  });
}

export function hashPasswordSyncLegacy(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

export async function verifyPassword(
  password: string,
  storedHash: string
): Promise<boolean> {
  if (!storedHash || !password) return false;

  // Argon2id hashes start with "$argon2id$"
  if (storedHash.startsWith('$argon2')) {
    try {
      return await argon2.verify(storedHash, password);
    } catch {
      return false;
    }
  }

  // Legacy scrypt format support for smooth migration of pre-existing records
  const parts = storedHash.split('$');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
  const [, salt, originalHex] = parts;
  try {
    const derived = crypto.scryptSync(password, salt, 64);
    const original = Buffer.from(originalHex, 'hex');
    if (derived.length !== original.length) return false;
    return crypto.timingSafeEqual(derived, original);
  } catch {
    return false;
  }
}

export function needsPasswordRehash(storedHash: string): boolean {
  return !storedHash.startsWith('$argon2id$');
}

// ---------------------------------------------------------------------------
// Agent API Key & Refresh Token Hashing
// ---------------------------------------------------------------------------

export function generateAgentApiKey(): {
  plainKey: string;
  keyHash: string;
  prefix: string;
} {
  const raw = crypto.randomBytes(24).toString('hex');
  const plainKey = `af_live_${raw}`;
  const keyHash = sha256Hex(plainKey);
  return { plainKey, keyHash, prefix: plainKey.slice(0, 14) };
}

export function sha256Hex(input: string): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function timingSafeHashEqual(hexA: string, hexB: string): boolean {
  if (!hexA || !hexB || hexA.length !== hexB.length) return false;
  try {
    const a = Buffer.from(hexA, 'utf8');
    const b = Buffer.from(hexB, 'utf8');
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

export function canonicalStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map((item) => canonicalStringify(item)).join(',') + ']';
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => a.localeCompare(b));
  return (
    '{' +
    entries
      .map(([k, v]) => `${JSON.stringify(k)}:${canonicalStringify(v)}`)
      .join(',') +
    '}'
  );
}

export function computePayloadHash(payload: {
  agentId: string;
  toolName: string;
  resourceId: string;
  arguments: Record<string, unknown>;
}): string {
  return sha256Hex(canonicalStringify(payload));
}

// ---------------------------------------------------------------------------
// JWT Access & Refresh Tokens (HS256, Separate Signing Keys + Token Family)
// ---------------------------------------------------------------------------

export interface JwtClaims {
  sub: string;
  email: string;
  name: string;
  role: UserRole;
  orgId: string;
  type: 'access' | 'refresh';
  familyId?: string;
  jti: string;
  iat: number;
  exp: number;
}

function base64UrlEncode(input: string | Buffer): string {
  return Buffer.from(input)
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

function base64UrlDecode(input: string): string {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (padded.length % 4)) % 4;
  return Buffer.from(padded + '='.repeat(padLen), 'base64').toString('utf8');
}

function secretForTokenType(type: 'access' | 'refresh'): string {
  return type === 'refresh' ? getRefreshSecret() : getAccessSecret();
}

export function signJwt(
  payload: Omit<JwtClaims, 'iat' | 'exp' | 'jti'>,
  ttlSeconds: number
): string {
  const now = Math.floor(Date.now() / 1000);
  const claims: JwtClaims = {
    ...payload,
    jti: crypto.randomUUID(),
    iat: now,
    exp: now + ttlSeconds,
  };
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const body = base64UrlEncode(JSON.stringify(claims));
  const signature = crypto
    .createHmac('sha256', secretForTokenType(payload.type))
    .update(`${header}.${body}`)
    .digest();
  return `${header}.${body}.${base64UrlEncode(signature)}`;
}

export function verifyJwt(
  token: string,
  expectedType?: 'access' | 'refresh'
): JwtClaims | null {
  try {
    const segments = token.split('.');
    if (segments.length !== 3) return null;
    const [header, body, sig] = segments;

    const parsedHeader = JSON.parse(base64UrlDecode(header)) as {
      alg?: string;
      typ?: string;
    };
    if (parsedHeader.alg !== 'HS256' || parsedHeader.typ !== 'JWT') {
      return null;
    }

    const claims = JSON.parse(base64UrlDecode(body)) as JwtClaims;
    if (claims.type !== 'access' && claims.type !== 'refresh') return null;
    if (expectedType && claims.type !== expectedType) return null;

    const expectedSig = base64UrlEncode(
      crypto
        .createHmac('sha256', secretForTokenType(claims.type))
        .update(`${header}.${body}`)
        .digest()
    );
    const sigBuf = Buffer.from(sig);
    const expectedBuf = Buffer.from(expectedSig);
    if (
      sigBuf.length !== expectedBuf.length ||
      !crypto.timingSafeEqual(sigBuf, expectedBuf)
    ) {
      return null;
    }

    const now = Math.floor(Date.now() / 1000);
    if (claims.exp <= now) return null;
    return claims;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// One-Time Cryptographic Approval Tokens (Bound to requestId, payloadHash, approver, expiry)
// ---------------------------------------------------------------------------

export interface ApprovalTokenPayload {
  approvalId: string;
  actionRequestId: string;
  payloadHash: string;
  approverId: string;
  expiresAt: string;
  nonce: string;
}

export function mintApprovalToken(params: {
  approvalId: string;
  actionRequestId: string;
  payloadHash: string;
  approverId: string;
  expiresAt: string;
}): string {
  const payload: ApprovalTokenPayload = {
    ...params,
    nonce: crypto.randomBytes(12).toString('hex'),
  };
  const encoded = base64UrlEncode(canonicalStringify(payload));
  const mac = base64UrlEncode(
    crypto.createHmac('sha256', getApprovalHmacKey()).update(encoded).digest()
  );
  return `af_apv_${encoded}.${mac}`;
}

export function verifyApprovalToken(
  token: string,
  expected: {
    approvalId: string;
    actionRequestId: string;
    payloadHash: string;
    now?: Date;
  }
): { valid: boolean; reason?: string; payload?: ApprovalTokenPayload } {
  if (!token || !token.startsWith('af_apv_')) {
    return { valid: false, reason: 'Malformed approval token prefix.' };
  }
  const stripped = token.slice('af_apv_'.length);
  const parts = stripped.split('.');
  if (parts.length !== 2) {
    return { valid: false, reason: 'Malformed approval token structure.' };
  }
  const [encoded, mac] = parts;
  const expectedMac = base64UrlEncode(
    crypto.createHmac('sha256', getApprovalHmacKey()).update(encoded).digest()
  );
  const macBuf = Buffer.from(mac);
  const expectedBuf = Buffer.from(expectedMac);
  if (
    macBuf.length !== expectedBuf.length ||
    !crypto.timingSafeEqual(macBuf, expectedBuf)
  ) {
    return { valid: false, reason: 'Invalid approval token HMAC signature.' };
  }
  let payload: ApprovalTokenPayload;
  try {
    payload = JSON.parse(base64UrlDecode(encoded)) as ApprovalTokenPayload;
  } catch {
    return { valid: false, reason: 'Corrupted approval token payload.' };
  }

  if (payload.approvalId !== expected.approvalId) {
    return { valid: false, reason: 'Approval token bound to a different approval ID.' };
  }
  if (payload.actionRequestId !== expected.actionRequestId) {
    return { valid: false, reason: 'Approval token bound to a different request ID.' };
  }
  if (payload.payloadHash !== expected.payloadHash) {
    return {
      valid: false,
      reason:
        'Payload hash mismatch: request arguments were modified after approval.',
    };
  }
  const now = expected.now ?? new Date();
  if (new Date(payload.expiresAt).getTime() <= now.getTime()) {
    return { valid: false, reason: 'Approval token has expired.' };
  }
  return { valid: true, payload };
}

// ---------------------------------------------------------------------------
// SHA-256 Hash-Chained Audit Logging + External Signed Checkpoints
// ---------------------------------------------------------------------------

export function computeAuditHash(
  previousHash: string,
  entry: Omit<AuditLogEntry, 'currentHash' | 'previousHash'>
): string {
  const canonical = canonicalStringify({
    id: entry.id,
    sequence: entry.sequence,
    organizationId: entry.organizationId,
    timestamp: entry.timestamp,
    agentId: entry.agentId,
    actorId: entry.actorId ?? null,
    eventType: entry.eventType,
    actionDetails: entry.actionDetails,
    decision: entry.decision,
    isSeeded: entry.isSeeded,
  });
  return sha256Hex(`${previousHash}|${canonical}`);
}

export function signAuditCheckpoint(
  sequence: number,
  headHash: string,
  organizationId?: string
): AuditCheckpoint {
  const checkpointId = `chk_${sequence}_${crypto.randomBytes(4).toString('hex')}`;
  const createdAt = new Date().toISOString();
  const signature = crypto
    .createHmac('sha256', getCheckpointHmacKey())
    .update(`${checkpointId}|${sequence}|${headHash}|${createdAt}`)
    .digest('hex');

  return {
    checkpointId,
    ...(organizationId ? { organizationId } : {}),
    sequence,
    headHash,
    signature,
    createdAt,
  };
}

export function verifyAuditCheckpointSignature(
  checkpoint: AuditCheckpoint
): boolean {
  const expected = crypto
    .createHmac('sha256', getCheckpointHmacKey())
    .update(
      `${checkpoint.checkpointId}|${checkpoint.sequence}|${checkpoint.headHash}|${checkpoint.createdAt}`
    )
    .digest('hex');
  try {
    const sigBuf = Buffer.from(checkpoint.signature, 'hex');
    const expBuf = Buffer.from(expected, 'hex');
    if (sigBuf.length !== expBuf.length) return false;
    return crypto.timingSafeEqual(sigBuf, expBuf);
  } catch {
    return false;
  }
}

export interface AuditVerificationReport {
  valid: boolean;
  totalEntries: number;
  verifiedEntries: number;
  brokenAtSequence: number | null;
  brokenEntryId: string | null;
  failureReason: string | null;
  checkpointVerified: boolean;
  latestCheckpoint: AuditCheckpoint | null;
  verifiedAt: string;
}

export function verifyAuditChain(
  entries: AuditLogEntry[],
  checkpoints: AuditCheckpoint[]
): AuditVerificationReport {
  // Check if input entries are out of sequence order or contain gaps/duplicates
  let prevHash = GENESIS_HASH;
  let verifiedCount = 0;

  // Verify chronological ordering matches sequence numbers (detects reordering)
  const ordered = [...entries].sort((a, b) => a.sequence - b.sequence);
  for (let i = 0; i < entries.length; i++) {
    if (entries[i].sequence !== ordered[i].sequence) {
      return {
        valid: false,
        totalEntries: entries.length,
        verifiedEntries: i,
        brokenAtSequence: entries[i].sequence,
        brokenEntryId: entries[i].id,
        failureReason: `Audit entry ordering mismatch at index ${i}: expected sequence #${ordered[i].sequence}, found #${entries[i].sequence} (possible reordering).`,
        checkpointVerified: false,
        latestCheckpoint: checkpoints[checkpoints.length - 1] ?? null,
        verifiedAt: new Date().toISOString(),
      };
    }
  }

  for (let i = 0; i < ordered.length; i++) {
    const entry = ordered[i];
    const expectedSequence = i + 1;
    if (entry.sequence !== expectedSequence) {
      return {
        valid: false,
        totalEntries: ordered.length,
        verifiedEntries: verifiedCount,
        brokenAtSequence: expectedSequence,
        brokenEntryId: entry.id,
        failureReason: `Sequence gap detected: expected sequence #${expectedSequence}, found #${entry.sequence} (possible record deletion).`,
        checkpointVerified: false,
        latestCheckpoint: checkpoints[checkpoints.length - 1] ?? null,
        verifiedAt: new Date().toISOString(),
      };
    }

    if (entry.previousHash !== prevHash) {
      return {
        valid: false,
        totalEntries: ordered.length,
        verifiedEntries: verifiedCount,
        brokenAtSequence: entry.sequence,
        brokenEntryId: entry.id,
        failureReason: `Previous hash link mismatch at sequence #${entry.sequence}.`,
        checkpointVerified: false,
        latestCheckpoint: checkpoints[checkpoints.length - 1] ?? null,
        verifiedAt: new Date().toISOString(),
      };
    }

    const recomputed = computeAuditHash(prevHash, {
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
        valid: false,
        totalEntries: ordered.length,
        verifiedEntries: verifiedCount,
        brokenAtSequence: entry.sequence,
        brokenEntryId: entry.id,
        failureReason: `SHA-256 content hash mismatch at sequence #${entry.sequence} (record altered after logging).`,
        checkpointVerified: false,
        latestCheckpoint: checkpoints[checkpoints.length - 1] ?? null,
        verifiedAt: new Date().toISOString(),
      };
    }

    prevHash = entry.currentHash;
    verifiedCount += 1;
  }

  // Verify external signed checkpoints against the chain (detects full-chain rewrite or tail truncation)
  let checkpointVerified = checkpoints.length === 0;
  const latestCheckpoint = checkpoints[checkpoints.length - 1] ?? null;

  if (latestCheckpoint) {
    if (!verifyAuditCheckpointSignature(latestCheckpoint)) {
      return {
        valid: false,
        totalEntries: ordered.length,
        verifiedEntries: verifiedCount,
        brokenAtSequence: latestCheckpoint.sequence,
        brokenEntryId: null,
        failureReason: `External checkpoint ${latestCheckpoint.checkpointId} HMAC signature is invalid.`,
        checkpointVerified: false,
        latestCheckpoint,
        verifiedAt: new Date().toISOString(),
      };
    }
    const matchingEntry = ordered.find(
      (e) => e.sequence === latestCheckpoint.sequence
    );
    if (!matchingEntry || matchingEntry.currentHash !== latestCheckpoint.headHash) {
      return {
        valid: false,
        totalEntries: ordered.length,
        verifiedEntries: verifiedCount,
        brokenAtSequence: latestCheckpoint.sequence,
        brokenEntryId: matchingEntry?.id ?? null,
        failureReason: `Audit chain diverges from external signed checkpoint #${latestCheckpoint.sequence} (possible history truncation or full-chain rewrite).`,
        checkpointVerified: false,
        latestCheckpoint,
        verifiedAt: new Date().toISOString(),
      };
    }
    checkpointVerified = true;
  }

  return {
    valid: true,
    totalEntries: ordered.length,
    verifiedEntries: verifiedCount,
    brokenAtSequence: null,
    brokenEntryId: null,
    failureReason: null,
    checkpointVerified,
    latestCheckpoint,
    verifiedAt: new Date().toISOString(),
  };
}
