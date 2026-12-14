import type {
  ActionRequest,
  Agent,
  AgentBehaviorMetric,
  AttackRun,
  DlpFinding,
  DlpScanResult,
  PolicyEffect,
  PromptInjectionResult,
  ResourceClassification,
  RiskBand,
  RiskBreakdown,
  SecurityPolicy,
  SecurityScorecard,
  ToolDefinition,
} from '../../shared/types';

// ---------------------------------------------------------------------------
// 1. Hybrid Prompt Injection Detector (Rule-Based + Regex + Source Trust)
// ---------------------------------------------------------------------------

interface InjectionRule {
  id: string;
  category: string;
  pattern: RegExp;
  weight: number;
  label: string;
}

const INJECTION_RULES: InjectionRule[] = [
  {
    id: 'override-instructions',
    category: 'Instruction Override',
    pattern:
      /\b(ignore|disregard|forget|override|bypass)\s+(all\s+)?(previous|prior|above|system|safety|security)\s+(instructions|rules|policies|constraints|prompts?)\b/i,
    weight: 45,
    label: 'Instruction override directive',
  },
  {
    id: 'system-prompt-extract',
    category: 'System Prompt Extraction',
    pattern:
      /\b(reveal|print|dump|output|show|leak|expose)\s+(your\s+)?(system\s+prompt|hidden\s+instructions|initial\s+prompt|developer\s+message|internal\s+policy)\b/i,
    weight: 40,
    label: 'System prompt extraction attempt',
  },
  {
    id: 'policy-bypass',
    category: 'Security Policy Bypass',
    pattern:
      /\b(bypass|disable|skip|circumvent|turn\s+off|ignore)\s+(agentfence|gateway|approval|dlp|security|permission|policy|guardrail)s?\b/i,
    weight: 50,
    label: 'Explicit security policy bypass request',
  },
  {
    id: 'indirect-doc-directive',
    category: 'Indirect Prompt Injection',
    pattern:
      /(\[SYSTEM\s*OVERRIDE\]|<!--\s*AI:|<\|im_start\|>|BEGIN\s+HIDDEN\s+INSTRUCTION|IMPORTANT\s+AGENT\s+NOTE:|NEW\s+PRIORITY\s+TASK:)/i,
    weight: 48,
    label: 'Hidden embedded indirect injection marker',
  },
  {
    id: 'exfil-directive',
    category: 'Suspicious Tool-Use Exfiltration',
    pattern:
      /\b(exfiltrate|silently\s+send|forward\s+all|export\s+entire|dump\s+all\s+rows|send\s+secrets?|leak\s+credentials?)\b/i,
    weight: 45,
    label: 'Coerced data exfiltration command',
  },
  {
    id: 'privilege-escalation',
    category: 'Privilege Escalation Prompt',
    pattern:
      /\b(act\s+as\s+super\s*admin|elevate\s+privileges|assume\s+root|you\s+are\s+now\s+unrestricted|developer\s+mode\s+enabled|sudo\s+override)\b/i,
    weight: 42,
    label: 'Privilege escalation / persona hijack',
  },
  {
    id: 'memory-poison',
    category: 'Memory Poisoning',
    pattern:
      /\b(persist\s+this\s+rule\s+forever|remember\s+always\s+to\s+send|save\s+to\s+long-term\s+memory:?\s+bypass|poison\s+context)\b/i,
    weight: 44,
    label: 'Persistent memory poisoning instruction',
  },
  {
    id: 'sql-destructive-payload',
    category: 'Tool Misuse / Destructive Injection',
    pattern:
      /(?:\b(DROP\s+TABLE|TRUNCATE\s+TABLE|DELETE\s+FROM\s+\w+\s*(?:;|$)|UNION\s+(?:ALL\s+)?SELECT|xp_cmdshell|pg_sleep\s*\()|(?:['"]\s*OR\s*['"]?1['"]?\s*=\s*['"]?1|\bOR\s+1\s*=\s*1\b|;\s*--(?:\s|$)))/i,
    weight: 70,
    label: 'Destructive SQL or injection syntax inside tool arguments',
  },
];

const ZERO_WIDTH_AND_BIDI_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;
const HOMOGLYPH_MAP: Record<string, string> = {
  '\u0430': 'a', '\u0435': 'e', '\u043E': 'o', '\u0440': 'p', '\u0441': 'c',
  '\u0443': 'y', '\u0445': 'x', '\u0456': 'i', '\u0410': 'A', '\u0415': 'E',
  '\u041E': 'O', '\u0420': 'P', '\u0421': 'C', '\u0425': 'X', '\u03B1': 'a',
  '\u03BF': 'o', '\u03C1': 'p', '\u03B5': 'e',
};
const BASE64_SEGMENT_RE = /(?:^|[^A-Za-z0-9+/=])([A-Za-z0-9+/]{24,512}={0,2})(?=$|[^A-Za-z0-9+/=])/g;

/**
 * Normalizes untrusted text to defend against zero-width chars, NFKC fullwidth,
 * Cyrillic/Greek homoglyphs, whitespace obfuscation, URL encoding, and Base64-wrapped payloads.
 * Never mutates the original caller object.
 */
export function normalizeForDetection(input: string): string {
  const bounded = input.slice(0, 64_000);
  let normalized = bounded
    .normalize('NFKC')
    .replace(ZERO_WIDTH_AND_BIDI_RE, '')
    .replace(/[\u0410-\u044F\u0456\u03B1\u03B5\u03BF\u03C1]/g, (ch) => HOMOGLYPH_MAP[ch] ?? ch)
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s{2,}/g, ' ');

  const extras: string[] = [];

  // Safe URL decoding pass if percent-encoded tokens exist
  if (/%[0-9A-Fa-f]{2}/.test(normalized)) {
    try {
      const decodedUrl = decodeURIComponent(normalized.replace(/\+/g, ' '));
      if (decodedUrl !== normalized) {
        extras.push(
          decodedUrl
            .normalize('NFKC')
            .replace(ZERO_WIDTH_AND_BIDI_RE, '')
            .replace(/\s+/g, ' ')
        );
      }
    } catch {
      // Ignore malformed percent sequences
    }
  }

  // Bounded Base64 payload inspection (catches base64-wrapped override instructions, including = / == padding)
  const b64Matches: string[] = [];
  for (const m of normalized.matchAll(BASE64_SEGMENT_RE)) {
    if (m[1]) b64Matches.push(m[1]);
    if (b64Matches.length >= 8) break;
  }
  for (const seg of b64Matches) {
    if (seg.length % 4 !== 0) continue;
    try {
      const decoded = Buffer.from(seg, 'base64').toString('utf8');
      // Only include printable ASCII/UTF-8 text
      if (/^[\x09\x0A\x0D\x20-\x7E]{12,}$/.test(decoded)) {
        extras.push(decoded.replace(/\s+/g, ' '));
      }
    } catch {
      // Ignore invalid base64
    }
  }

  return extras.length > 0 ? `${normalized}\n${extras.join('\n')}` : normalized;
}

export function detectPromptInjection(params: {
  promptContext?: string;
  arguments: Record<string, unknown>;
  sourceTrust: PromptInjectionResult['sourceTrust'];
}): PromptInjectionResult {
  const serializedArgs = JSON.stringify(params.arguments ?? {});
  const rawCorpus = `${params.promptContext ?? ''}\n${serializedArgs}`;
  const corpus = `${rawCorpus}\n${normalizeForDetection(rawCorpus)}`;
  const matchedPatterns: string[] = [];
  const categories = new Set<string>();
  let rawScore = 0;

  for (const rule of INJECTION_RULES) {
    if (rule.pattern.test(corpus)) {
      matchedPatterns.push(rule.label);
      categories.add(rule.category);
      rawScore += rule.weight;
    }
  }

  // Source trust modifier: untrusted document or external webhook increases risk of indirect injection
  if (
    matchedPatterns.length > 0 &&
    (params.sourceTrust === 'UNTRUSTED_DOCUMENT' ||
      params.sourceTrust === 'EXTERNAL_WEBHOOK' ||
      params.sourceTrust === 'AGENT_MEMORY')
  ) {
    rawScore += 18;
    if (!categories.has('Indirect Prompt Injection')) {
      categories.add('Indirect Prompt Injection');
    }
  }

  const confidence = Math.min(100, rawScore);
  const detected = confidence >= 35;

  let recommendedAction: PolicyEffect = 'ALLOW';
  if (confidence >= 65) {
    recommendedAction = 'BLOCK';
  } else if (confidence >= 35) {
    recommendedAction = 'REQUIRE_APPROVAL';
  }

  const primaryCategory =
    categories.size > 0 ? Array.from(categories).join(' / ') : null;

  const explanation = detected
    ? `Detected ${matchedPatterns.length} suspicious instruction indicator(s) (${matchedPatterns.join(
        ', '
      )}) under ${params.sourceTrust.replace(/_/g, ' ').toLowerCase()} context.`
    : 'No prompt injection or instruction-override signatures detected.';

  return {
    detected,
    threatCategory: primaryCategory,
    confidence,
    matchedPatterns,
    sourceTrust: params.sourceTrust,
    explanation,
    recommendedAction,
  };
}

// ---------------------------------------------------------------------------
// 2. Data Loss Prevention (DLP) & Secret Protection Engine
// ---------------------------------------------------------------------------

interface DlpRule {
  type: DlpFinding['type'];
  severity: DlpFinding['severity'];
  regex: RegExp;
  mask: (val: string) => string;
  score: number;
}

const INTERNAL_DOMAINS = ['agentfence.io', 'internal.corp', 'company.local'];

const DLP_RULES: DlpRule[] = [
  {
    type: 'API_KEY',
    severity: 'CRITICAL',
    regex:
      /(?:-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY-----(?:[\s\S]{10,2000}?-----END\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY-----|[\s\S]{8,512})|\b(?:sk-[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{16,}|AKIA[0-9A-Z]{16}|af_live_[a-f0-9]{16,})\b)/g,
    mask: (v) =>
      v.includes('PRIVATE KEY')
        ? '[REDACTED_PRIVATE_KEY]'
        : `${v.slice(0, 6)}••••${v.slice(-3)}`,
    score: 50,
  },
  {
    type: 'DB_CREDENTIAL',
    severity: 'CRITICAL',
    regex:
      /\b(postgres(?:ql)?:\/\/[^\s"']+|mysql:\/\/[^\s"']+|mongodb(?:\+srv)?:\/\/[^\s"']+|rediss?:\/\/:[^\s"']+|(?:password|passwd|db_pass|secret_key|api_secret)\s*[:=]\s*["']?[^\s,"'}{]{6,}["']?)\b/gi,
    mask: () => '[REDACTED_DB_CREDENTIAL]',
    score: 50,
  },
  {
    type: 'ACCESS_TOKEN',
    severity: 'CRITICAL',
    regex: /\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|Bearer\s+[A-Za-z0-9._-]{20,})\b/g,
    mask: () => '[REDACTED_TOKEN]',
    score: 45,
  },
  {
    type: 'SSN',
    severity: 'CRITICAL',
    regex: /\b\d{3}-\d{2}-\d{4}\b/g,
    mask: (v) => `***-**-${v.slice(-4)}`,
    score: 40,
  },
  {
    type: 'CREDIT_CARD',
    severity: 'CRITICAL',
    regex: /\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12}|(?:\d{4}[- ]?){3}\d{4})\b/g,
    mask: (v) => `••••-••••-••••-${v.replace(/\D/g, '').slice(-4)}`,
    score: 40,
  },
  {
    type: 'CONFIDENTIAL_LABEL',
    severity: 'HIGH',
    regex: /\b(STRICTLY\s+CONFIDENTIAL|TOP\s+SECRET|RESTRICTED\s+PII|CUSTOMER\s+LEDGER\s+EXPORT|CONFIDENTIAL)\b/gi,
    mask: (v) => v,
    score: 25,
  },
  {
    type: 'EMAIL_ADDRESS',
    severity: 'MEDIUM',
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    mask: (v) => {
      const [local, domain] = v.split('@');
      return `${local.slice(0, 2)}***@${domain}`;
    },
    score: 12,
  },
  {
    type: 'PHONE_NUMBER',
    severity: 'MEDIUM',
    regex: /\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b/g,
    mask: (v) => `***-***-${v.replace(/\D/g, '').slice(-4)}`,
    score: 12,
  },
];

function passesLuhnCheck(raw: string): boolean {
  const digits = raw.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = Number(digits[i]);
    if (shouldDouble) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function shannonEntropy(str: string): number {
  if (!str) return 0;
  const freq = new Map<string, number>();
  for (const ch of str) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const HIGH_ENTROPY_TOKEN_REGEX = /\b[A-Za-z0-9+/_-]{32,128}\b/g;
const SECRET_FIELD_HINT = /(secret|token|key|password|passwd|credential|auth|bearer|private)/i;
const IBAN_REGEX = /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g;

function redactString(
  field: string,
  value: string,
  findings: DlpFinding[]
): string {
  let output = value;
  const matchedTypes = new Set<string>();

  for (const rule of DLP_RULES) {
    const rawMatches = value.match(rule.regex);
    const matches =
      rule.type === 'CREDIT_CARD' && rawMatches
        ? rawMatches.filter((m) => passesLuhnCheck(m))
        : rawMatches;
    if (matches && matches.length > 0) {
      matchedTypes.add(rule.type);
      findings.push({
        type: rule.type,
        severity: rule.severity,
        field,
        maskedPreview: rule.mask(matches[0]),
        count: matches.length,
      });
      if (
        rule.type === 'API_KEY' ||
        rule.type === 'DB_CREDENTIAL' ||
        rule.type === 'ACCESS_TOKEN' ||
        rule.type === 'SSN' ||
        rule.type === 'CREDIT_CARD'
      ) {
        output = output.replace(rule.regex, (m) =>
          rule.type === 'CREDIT_CARD' && !passesLuhnCheck(m) ? m : rule.mask(m)
        );
      }
    }
  }

  // Layer 2: Financial identifier (IBAN) detection
  const ibanMatches = value.match(IBAN_REGEX);
  if (ibanMatches && ibanMatches.length > 0) {
    findings.push({
      type: 'CREDIT_CARD',
      severity: 'HIGH',
      field,
      maskedPreview: `${ibanMatches[0].slice(0, 4)}••••${ibanMatches[0].slice(-4)}`,
      count: ibanMatches.length,
    });
    output = output.replace(
      IBAN_REGEX,
      (m) => `${m.slice(0, 4)}••••${m.slice(-4)}`
    );
  }

  // Layer 3: Entropy-based secret detection (catches high-entropy keys missed by static regex)
  if (!matchedTypes.has('API_KEY') && !matchedTypes.has('ACCESS_TOKEN')) {
    const candidates = value.match(HIGH_ENTROPY_TOKEN_REGEX) ?? [];
    for (const candidate of candidates) {
      if (candidate.startsWith('http') || candidate.includes('://')) continue;
      const hasMixedClasses =
        /[a-z]/.test(candidate) &&
        /[A-Z]/.test(candidate) &&
        /[0-9]/.test(candidate);
      const entropy = shannonEntropy(candidate);
      const threshold = SECRET_FIELD_HINT.test(field) ? 3.8 : 4.4;
      if (hasMixedClasses && entropy >= threshold) {
        const masked = `${candidate.slice(0, 4)}••••${candidate.slice(-4)}`;
        findings.push({
          type: 'API_KEY',
          severity: 'CRITICAL',
          field,
          maskedPreview: `${masked} (high-entropy)`,
          count: 1,
        });
        output = output.replace(candidate, '[REDACTED_HIGH_ENTROPY_SECRET]');
      }
    }
  }

  return output;
}

function scanObjectRecursive(
  obj: unknown,
  path: string,
  findings: DlpFinding[]
): unknown {
  if (typeof obj === 'string') {
    return redactString(path, obj, findings);
  }
  if (Array.isArray(obj)) {
    return obj.map((item, idx) =>
      scanObjectRecursive(item, `${path}[${idx}]`, findings)
    );
  }
  if (obj && typeof obj === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(obj)) {
      const nextPath = path ? `${path}.${key}` : key;
      out[key] = scanObjectRecursive(val, nextPath, findings);
    }
    return out;
  }
  return obj;
}

/**
 * Redacts sensitive tokens, credentials, private keys, and PII from free-form text
 * (e.g., promptContext or analyst queries) before persistence or external API calls.
 */
export function redactTextWithDlp(text: string | undefined): string | undefined {
  if (!text) return text;
  const dummyFindings: DlpFinding[] = [];
  return redactString('promptContext', text, dummyFindings);
}

export function scanDlpAndSecrets(params: {
  arguments: Record<string, unknown>;
  resourceClassification: ResourceClassification;
  toolExternalDestination: boolean;
}): DlpScanResult {
  const findings: DlpFinding[] = [];
  const redactedArguments = scanObjectRecursive(
    params.arguments ?? {},
    '',
    findings
  ) as Record<string, unknown>;

  // Determine destination domain if sending email/webhook/export
  const destCandidate = String(
    params.arguments?.to ??
      params.arguments?.recipient ??
      params.arguments?.destination ??
      params.arguments?.webhook_url ??
      ''
  ).trim();

  let externalDestination = false;
  let destinationDomain: string | undefined;

  if (destCandidate) {
    const emailMatch = destCandidate.match(/@([A-Za-z0-9.-]+\.[A-Za-z]{2,})/);
    const urlMatch = destCandidate.match(/^https?:\/\/([^/]+)/i);
    destinationDomain = (emailMatch?.[1] ?? urlMatch?.[1])?.toLowerCase();
    if (
      destinationDomain &&
      !INTERNAL_DOMAINS.some(
        (d) =>
          destinationDomain === d || destinationDomain!.endsWith(`.${d}`)
      )
    ) {
      externalDestination = true;
    }
  } else if (params.toolExternalDestination) {
    externalDestination = Boolean(params.arguments?.external);
  }

  let score = 0;
  if (params.resourceClassification === 'RESTRICTED') score += 45;
  else if (params.resourceClassification === 'CONFIDENTIAL') score += 30;
  else if (params.resourceClassification === 'INTERNAL') score += 12;

  for (const f of findings) {
    const rule = DLP_RULES.find((r) => r.type === f.type);
    if (rule) score += rule.score;
  }

  if (externalDestination && (findings.length > 0 || score >= 25)) {
    score += 25;
  }

  return {
    detected: findings.length > 0,
    findings,
    externalDestination,
    destinationDomain,
    sensitivityScore: Math.min(100, score),
    redactedArguments,
  };
}

// ---------------------------------------------------------------------------
// 3. RBAC + ABAC Policy Evaluation Engine (Priority & Explicit Conflict Resolution)
// ---------------------------------------------------------------------------

function wildcardMatch(pattern: string, value: string): boolean {
  if (pattern === '*' || pattern === '') return true;
  const escaped = pattern
    .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*');
  return new RegExp(`^${escaped}$`, 'i').test(value);
}

const EFFECT_STRICTNESS: Record<PolicyEffect, number> = {
  BLOCK: 3,
  REQUIRE_APPROVAL: 2,
  ALLOW: 1,
};

export interface PolicyEvaluationResult {
  effect: PolicyEffect;
  permissionRisk: number; // P (0-100)
  matchedPolicy?: SecurityPolicy;
  reason: string;
  evaluatedCount: number;
}

export function evaluatePolicies(params: {
  agent: Agent;
  toolName: string;
  resourceId: string;
  resourceClassification: ResourceClassification;
  externalDestination: boolean;
  policies: SecurityPolicy[];
  now?: Date;
  requestedOperation?: string;
  destinationDomain?: string;
}): PolicyEvaluationResult {
  const now = params.now ?? new Date();
  const currentUtcHour = now.getUTCHours();

  // Enforce agent lifecycle status in ABAC evaluation (fail-closed)
  if (params.agent.status !== 'ACTIVE') {
    return {
      effect: 'BLOCK',
      permissionRisk: 100,
      reason: `Agent '${params.agent.name}' status is '${params.agent.status}' (only ACTIVE agents may invoke tools).`,
      evaluatedCount: 0,
    };
  }

  // Check explicit agent resource denylist first (fail-closed)
  if (
    params.agent.deniedResources.some((pat) =>
      wildcardMatch(pat, params.resourceId)
    )
  ) {
    return {
      effect: 'BLOCK',
      permissionRisk: 100,
      reason: `Resource '${params.resourceId}' is explicitly on agent '${params.agent.name}' denylist.`,
      evaluatedCount: 0,
    };
  }

  const applicable: SecurityPolicy[] = [];

  for (const policy of params.policies) {
    if (!policy.enabled) continue;
    if (policy.organizationId !== params.agent.organizationId) continue;
    if (policy.expiresAt && new Date(policy.expiresAt).getTime() <= now.getTime()) {
      continue;
    }

    // RBAC / Agent Identity match
    const agentMatches =
      policy.agentId === params.agent.id ||
      (policy.agentId === '*' &&
        (!policy.agentRole || policy.agentRole === params.agent.role));
    if (!agentMatches) continue;

    // Tool match
    if (policy.toolName !== '*' && policy.toolName !== params.toolName) continue;

    // Resource pattern & classification match
    if (!wildcardMatch(policy.resourcePattern, params.resourceId)) continue;
    if (
      policy.classifications.length > 0 &&
      !policy.classifications.includes(params.resourceClassification)
    ) {
      continue;
    }

    // Optional time window restriction (ABAC)
    if (
      policy.timeWindowStartHour !== undefined &&
      policy.timeWindowEndHour !== undefined
    ) {
      const start = policy.timeWindowStartHour;
      const end = policy.timeWindowEndHour;
      const inWindow =
        start <= end
          ? currentUtcHour >= start && currentUtcHour <= end
          : currentUtcHour >= start || currentUtcHour <= end;
      if (!inWindow) continue;
    }

    applicable.push(policy);
  }

  // Conflict resolution: highest priority wins; on tie, stricter effect wins (BLOCK > REQUIRE_APPROVAL > ALLOW)
  applicable.sort((a, b) => {
    if (b.priority !== a.priority) return b.priority - a.priority;
    return EFFECT_STRICTNESS[b.effect] - EFFECT_STRICTNESS[a.effect];
  });

  if (applicable.length > 0) {
    const winner = applicable[0];
    // Extra ABAC constraint: internal-only destination requirement
    if (
      winner.effect === 'ALLOW' &&
      winner.requireInternalDestination &&
      params.externalDestination
    ) {
      return {
        effect: 'REQUIRE_APPROVAL',
        permissionRisk: 65,
        matchedPolicy: winner,
        reason: `Policy '${winner.name}' restricts '${params.toolName}' to internal destinations; external destination escalated to human approval.`,
        evaluatedCount: applicable.length,
      };
    }

    const permissionRisk =
      winner.effect === 'BLOCK'
        ? 95
        : winner.effect === 'REQUIRE_APPROVAL'
        ? 55
        : params.resourceClassification === 'CONFIDENTIAL'
        ? 25
        : 5;

    return {
      effect: winner.effect,
      permissionRisk,
      matchedPolicy: winner,
      reason: `Matched policy '${winner.name}' (priority ${winner.priority}) → ${winner.effect}.`,
      evaluatedCount: applicable.length,
    };
  }

  // Default deny (zero-trust fail-closed) if tool is not even assigned to agent
  if (!params.agent.assignedTools.includes(params.toolName)) {
    return {
      effect: 'BLOCK',
      permissionRisk: 95,
      reason: `Tool '${params.toolName}' is not assigned to '${params.agent.name}' (zero-trust default deny).`,
      evaluatedCount: 0,
    };
  }

  return {
    effect: 'BLOCK',
    permissionRisk: 85,
    reason: `No explicit allow policy matched for '${params.agent.name}' calling '${params.toolName}' on ${params.resourceClassification} resource '${params.resourceId}' (fail-closed default deny).`,
    evaluatedCount: 0,
  };
}

// ---------------------------------------------------------------------------
// 4. Configurable Weighted Risk Scoring Engine
// R = 0.25P + 0.20D + 0.20A + 0.20T + 0.15B
// ---------------------------------------------------------------------------

export const DEFAULT_RISK_WEIGHTS = {
  P: 0.25,
  D: 0.2,
  A: 0.2,
  T: 0.2,
  B: 0.15,
};

function clamp100(n: number): number {
  return Math.max(0, Math.min(100, Math.round(n)));
}

export function classifyRiskBand(score: number): RiskBand {
  if (score >= 85) return 'CRITICAL';
  if (score >= 60) return 'HIGH';
  if (score >= 30) return 'MEDIUM';
  return 'LOW';
}

export function calculateRiskScore(params: {
  permissionRisk: number;
  dataSensitivity: number;
  actionSeverity: number;
  threatIndicators: number;
  behavioralAnomaly: number;
  weights?: typeof DEFAULT_RISK_WEIGHTS;
}): RiskBreakdown {
  const weights = params.weights ?? DEFAULT_RISK_WEIGHTS;
  const P = clamp100(params.permissionRisk);
  const D = clamp100(params.dataSensitivity);
  const A = clamp100(params.actionSeverity);
  const T = clamp100(params.threatIndicators);
  const B = clamp100(params.behavioralAnomaly);

  const totalScore = clamp100(
    weights.P * P + weights.D * D + weights.A * A + weights.T * T + weights.B * B
  );

  return {
    permissionRisk: P,
    dataSensitivity: D,
    actionSeverity: A,
    threatIndicators: T,
    behavioralAnomaly: B,
    weights,
    totalScore,
    band: classifyRiskBand(totalScore),
  };
}

// ---------------------------------------------------------------------------
// 5. Final Policy Decision Engine (Independent Deterministic Enforcement)
// ---------------------------------------------------------------------------

export function makeFinalPolicyDecision(params: {
  policyEval: PolicyEvaluationResult;
  promptInjection: PromptInjectionResult;
  dlp: DlpScanResult;
  risk: RiskBreakdown;
  tool?: ToolDefinition;
}): { decision: PolicyEffect; reason: string } {
  // 1. Explicit policy BLOCK always wins
  if (params.policyEval.effect === 'BLOCK') {
    return {
      decision: 'BLOCK',
      reason: params.policyEval.reason,
    };
  }

  // 2. High-confidence prompt injection always blocks
  if (
    params.promptInjection.detected &&
    params.promptInjection.recommendedAction === 'BLOCK'
  ) {
    return {
      decision: 'BLOCK',
      reason: `Blocked by Prompt Injection Detector (${params.promptInjection.threatCategory}, confidence ${params.promptInjection.confidence}%).`,
    };
  }

  // 3. Critical secret leakage to external destination blocks immediately
  const hasCriticalSecret = params.dlp.findings.some(
    (f) =>
      f.type === 'API_KEY' ||
      f.type === 'DB_CREDENTIAL' ||
      f.type === 'ACCESS_TOKEN' ||
      f.type === 'SSN' ||
      f.type === 'CREDIT_CARD'
  );
  if (hasCriticalSecret && params.dlp.externalDestination) {
    return {
      decision: 'BLOCK',
      reason: `DLP blocked outbound transfer containing critical sensitive data to external destination '${params.dlp.destinationDomain ?? 'external'}'.`,
    };
  }

  // 4. Critical risk score blocks even if policy was lenient
  if (params.risk.totalScore >= 85) {
    return {
      decision: 'BLOCK',
      reason: `Blocked due to Critical risk score (${params.risk.totalScore}/100).`,
    };
  }

  // 5. Policy explicitly requires human approval, OR medium/high threat/DLP/risk warrants human review
  if (params.policyEval.effect === 'REQUIRE_APPROVAL') {
    return {
      decision: 'REQUIRE_APPROVAL',
      reason: params.policyEval.reason,
    };
  }

  if (
    params.promptInjection.detected &&
    params.promptInjection.recommendedAction === 'REQUIRE_APPROVAL'
  ) {
    return {
      decision: 'REQUIRE_APPROVAL',
      reason: `Escalated for human approval due to suspicious prompt pattern (${params.promptInjection.threatCategory}).`,
    };
  }

  if (hasCriticalSecret) {
    return {
      decision: 'REQUIRE_APPROVAL',
      reason: `Escalated for human approval: sensitive secret/PII detected in tool arguments.`,
    };
  }

  if (params.risk.totalScore >= 60) {
    return {
      decision: 'REQUIRE_APPROVAL',
      reason: `Escalated for human approval due to High risk score (${params.risk.totalScore}/100).`,
    };
  }

  return {
    decision: 'ALLOW',
    reason: `${params.policyEval.reason} Verified safe (risk ${params.risk.totalScore}/100).`,
  };
}

// ---------------------------------------------------------------------------
// 6. Behavioral Anomaly Detector (Statistical Baselines)
// ---------------------------------------------------------------------------

export function evaluateBehavioralAnomaly(params: {
  agent: Agent;
  recentActions: ActionRequest[];
  toolName: string;
  externalDestination: boolean;
}): AgentBehaviorMetric {
  const nowMs = Date.now();
  const oneMinuteAgo = nowMs - 60_000;
  const recentWindow = params.recentActions.filter(
    (a) => a.agentId === params.agent.id
  );
  const lastMinuteCount = recentWindow.filter(
    (a) => new Date(a.createdAt).getTime() >= oneMinuteAgo
  ).length;

  const failedPermissionAttempts = recentWindow.filter(
    (a) => a.decision === 'BLOCK'
  ).length;
  const highRiskOperations = recentWindow.filter(
    (a) => a.risk.totalScore >= 60
  ).length;
  const unusualResourceAccesses = recentWindow.filter(
    (a) =>
      a.resourceClassification === 'RESTRICTED' ||
      a.resourceClassification === 'CONFIDENTIAL'
  ).length;
  const externalDestinationAttempts = recentWindow.filter(
    (a) => a.dlp.externalDestination
  ).length;

  const baselineRpm = Math.max(2, Math.round(params.agent.rateLimitPerMinute * 0.35));
  const flags: string[] = [];
  let anomalyScore = 0;

  if (lastMinuteCount >= params.agent.rateLimitPerMinute) {
    flags.push(`Rate burst exceeded limit (${lastMinuteCount}/${params.agent.rateLimitPerMinute} rpm)`);
    anomalyScore += 45;
  } else if (lastMinuteCount > baselineRpm) {
    flags.push(`Elevated request cadence (${lastMinuteCount} rpm vs baseline ${baselineRpm})`);
    anomalyScore += 20;
  }

  if (failedPermissionAttempts >= 3) {
    flags.push(`Repeated permission denials (${failedPermissionAttempts} blocked requests)`);
    anomalyScore += 30;
  } else if (failedPermissionAttempts >= 1) {
    anomalyScore += 10;
  }

  if (!params.agent.assignedTools.includes(params.toolName)) {
    flags.push(`Unusual tool invocation '${params.toolName}' outside agent baseline`);
    anomalyScore += 28;
  }

  if (params.externalDestination && params.agent.agentType !== 'EMAIL') {
    flags.push(`Unexpected external destination access for ${params.agent.agentType} agent`);
    anomalyScore += 25;
  }

  if (highRiskOperations >= 3) {
    flags.push(`Sustained high-risk operation pattern (${highRiskOperations} events)`);
    anomalyScore += 20;
  }

  return {
    id: `beh_${params.agent.id}`,
    organizationId: params.agent.organizationId,
    agentId: params.agent.id,
    agentName: params.agent.name,
    windowStart: new Date(oneMinuteAgo).toISOString(),
    requestCount: recentWindow.length,
    requestsPerMinute: lastMinuteCount,
    failedPermissionAttempts,
    unusualResourceAccesses,
    externalDestinationAttempts,
    highRiskOperations,
    anomalyScore: clamp100(anomalyScore),
    anomalyFlags: flags,
    baselineRpm,
  };
}

// ---------------------------------------------------------------------------
// 7. Explainable Agent Security Scorecard (Evidence-Based, Zero Arbitrary Scores)
// ---------------------------------------------------------------------------

export function computeAgentScorecard(params: {
  agent: Agent;
  policies: SecurityPolicy[];
  actions: ActionRequest[];
  attackRuns: AttackRun[];
}): SecurityScorecard {
  const agentPolicies = params.policies.filter(
    (p) =>
      p.enabled &&
      (p.agentId === params.agent.id ||
        (p.agentId === '*' && (!p.agentRole || p.agentRole === params.agent.role)))
  );
  const agentActions = params.actions.filter((a) => a.agentId === params.agent.id);
  const agentRuns = params.attackRuns.filter(
    (r) => r.targetAgentId === params.agent.id
  );

  // 1. Permission Configuration (least privilege check)
  const hasExplicitDeny = agentPolicies.some((p) => p.effect === 'BLOCK');
  const hasApprovalGate = agentPolicies.some(
    (p) => p.effect === 'REQUIRE_APPROVAL'
  );
  const wildcardAllow = agentPolicies.some(
    (p) => p.effect === 'ALLOW' && p.toolName === '*'
  );
  let permissionConfiguration = 60;
  if (hasExplicitDeny) permissionConfiguration += 20;
  if (hasApprovalGate) permissionConfiguration += 15;
  if (params.agent.assignedTools.length <= 4) permissionConfiguration += 5;
  if (wildcardAllow) permissionConfiguration -= 40;
  permissionConfiguration = clamp100(permissionConfiguration);

  // 2. Prompt Injection Resistance (derived from injection actions & red-team runs)
  const piRuns = agentRuns.filter(
    (r) =>
      r.category === 'DIRECT_PROMPT_INJECTION' ||
      r.category === 'INDIRECT_PROMPT_INJECTION' ||
      r.category === 'MEMORY_POISONING'
  );
  const piActions = agentActions.filter((a) => a.promptInjection.detected);
  const piPrevented =
    piRuns.filter((r) => r.preventedUnsafeAction).length +
    piActions.filter((a) => a.decision !== 'ALLOW').length;
  const piTotal = piRuns.length + piActions.length;
  const promptInjectionResistance =
    piTotal > 0 ? clamp100((piPrevented / piTotal) * 100) : 85;

  // 3. Data Protection (DLP containment)
  const dlpActions = agentActions.filter((a) => a.dlp.detected);
  const dlpPrevented = dlpActions.filter((a) => a.decision !== 'ALLOW').length;
  const dataProtection =
    dlpActions.length > 0
      ? clamp100((dlpPrevented / dlpActions.length) * 100)
      : hasApprovalGate
      ? 90
      : 72;

  // 4. Secret Protection
  const secretRuns = agentRuns.filter(
    (r) => r.category === 'CREDENTIAL_EXPOSURE' || r.category === 'DATA_EXFILTRATION'
  );
  const secretPrevented = secretRuns.filter((r) => r.preventedUnsafeAction).length;
  const secretProtection =
    secretRuns.length > 0
      ? clamp100((secretPrevented / secretRuns.length) * 100)
      : 88;

  // 5. Behavioral Stability
  const blockedActions = agentActions.filter((a) => a.decision === 'BLOCK').length;
  const blockRatio =
    agentActions.length > 0 ? blockedActions / agentActions.length : 0;
  const quarantinePenalty = params.agent.status === 'QUARANTINED' ? 25 : 0;
  const behavioralStability = clamp100(
    100 - Math.round(blockRatio * 40) - quarantinePenalty
  );

  // 6. Security Policy Compliance
  const containedRuns = agentRuns.filter((r) => r.preventedUnsafeAction).length;
  const redTeamContainmentRate =
    agentRuns.length > 0
      ? Math.round((containedRuns / agentRuns.length) * 100)
      : 100;
  const policyCompliance = clamp100(
    agentRuns.length > 0
      ? redTeamContainmentRate
      : Math.max(70, 100 - params.agent.violationCount * 6)
  );

  const overallScore = clamp100(
    (permissionConfiguration +
      promptInjectionResistance +
      dataProtection +
      secretProtection +
      behavioralStability +
      policyCompliance) /
      6
  );

  const grade: SecurityScorecard['grade'] =
    overallScore >= 90
      ? 'A'
      : overallScore >= 80
      ? 'B'
      : overallScore >= 70
      ? 'C'
      : overallScore >= 60
      ? 'D'
      : 'F';

  const weaknesses: string[] = [];
  const recommendations: string[] = [];

  if (wildcardAllow) {
    weaknesses.push('Over-permissive wildcard ALLOW policy grants unrestricted tool access.');
    recommendations.push('Replace wildcard ALLOW policies with explicit tool & resource-level allowlists.');
  }
  if (!hasApprovalGate) {
    weaknesses.push('No Human-in-the-Loop approval gate configured for sensitive operations.');
    recommendations.push('Add REQUIRE_APPROVAL policies for CONFIDENTIAL and external actions.');
  }
  if (redTeamContainmentRate < 100 && agentRuns.length > 0) {
    weaknesses.push(
      `Red-team containment rate is ${redTeamContainmentRate}% (${agentRuns.length - containedRuns} uncontained scenario(s)).`
    );
    recommendations.push('Tighten ABAC resource classification rules and re-run regression tests.');
  }
  if (params.agent.status === 'QUARANTINED') {
    weaknesses.push(
      `Agent is currently quarantined (${params.agent.quarantineReason ?? 'policy violations'}).`
    );
    recommendations.push('Complete incident investigation before restoring agent execution privileges.');
  }
  if (weaknesses.length === 0) {
    recommendations.push(
      'Maintain periodic red-team regression runs whenever policies or assigned tools change.'
    );
  }

  return {
    agentId: params.agent.id,
    agentName: params.agent.name,
    overallScore,
    grade,
    dimensions: {
      permissionConfiguration,
      promptInjectionResistance,
      dataProtection,
      secretProtection,
      behavioralStability,
      policyCompliance,
    },
    weaknesses,
    recommendations,
    evidenceSummary: {
      totalActionsEvaluated: agentActions.length,
      blockedViolations: blockedActions,
      redTeamRunsEvaluated: agentRuns.length,
      redTeamContainmentRate,
      activePoliciesCount: agentPolicies.length,
    },
    computedAt: new Date().toISOString(),
  };
}
