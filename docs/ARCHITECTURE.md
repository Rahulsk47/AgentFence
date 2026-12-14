# AgentFence System Architecture

## High-Level Zero-Trust Interception Architecture

```
+-----------------------------+        +------------------------------------------+
|   External AI Agents        |        |     AgentFence Web Security Console      |
|  (Research / Email / DB)    |        |  React + TypeScript + Three.js + Recharts|
|  via agent_sdk/agentfence.py|        |  + React Flow Threat Graph + SSE Stream  |
+--------------+--------------+        +--------------------+---------------------+
               | HTTPS + X-AgentFence-Key                   | HTTPS + Bearer JWT
               v                                            v
+---------------------------------------------------------------------------------+
|                AgentFence Express + TypeScript Security Gateway                 |
|                                                                                 |
|  [0] Fail-Closed DB Health Check (503 halt if PostgreSQL unavailable)           |
|  [1] Agent Identity Verification (SHA-256 timing-safe key check + revocation)   |
|  [2] Agent Status / Emergency Kill Switch (ACTIVE / PAUSED / QUARANTINED)       |
|  [3] Request Validation (Zod + prototype-pollution & payload depth guard)       |
|  [4] Sliding-Window Rate Limit Check (per-agent requests/min)                   |
|  [5] Deterministic RBAC + ABAC Policy Engine (priority + deny-by-default)       |
|  [6] Hybrid Prompt Injection Detector (direct, indirect, memory, SQL misuse)    |
|  [7] Layered DLP & Secret Engine (regex + IBAN + Shannon entropy + redaction)   |
|  [8] Behavioral Anomaly Detector (RPM baseline, denials, unusual tools/targets) |
|  [9] Weighted Risk Scoring Engine: R = 0.25P + 0.20D + 0.20A + 0.20T + 0.15B    |
| [10] Deterministic Policy Decision (ALLOW | BLOCK | REQUIRE_APPROVAL)           |
+----------------------+------------------------------+---------------------------+
                       |                              |
         ALLOW --------+                              +----- REQUIRE_APPROVAL
         |                                            |
         v                                            v
+-----------------------------+        +------------------------------------------+
| Isolated Simulated Tool     |        | Human-in-the-Loop Approval Center        |
| Execution Sandbox           |        | One-time HMAC token bound to requestId + |
| (Docs / Mail / Customer DB) |        | canonical SHA-256 payloadHash + expiry   |
+--------------+--------------+        +--------------------+---------------------+
               |                                            |
               +----------------------+---------------------+
                                      v
+---------------------------------------------------------------------------------+
|          PostgreSQL / Supabase Persistence (Drizzle ORM — 17 Tables)            |
|  - Transactional writes & Row Level Security (organization_id isolation)        |
|  - SHA-256 Hash-Chained Audit Logs + PostgreSQL Immutability Trigger            |
|  - Independently HMAC-Signed Audit Checkpoints                                  |
|  - Optional Server-Side Gemini Advisory Analyst (never overrides policies)      |
+---------------------------------------------------------------------------------+
```

## Security Guarantees & Honest Threat-Model Boundaries

1. **Deterministic Authorization Independence**: AI models (neither the calling agent nor the optional Gemini advisory analyst) can ever authorize or override a tool execution decision.
2. **Fail-Closed Enforcement**: Both the backend gateway (`POST /api/actions/intercept`) and the Python SDK (`agent_sdk/agentfence.py`) refuse tool execution if the gateway or database persistence is unreachable (`HTTP 503`). In `NODE_ENV=production`, startup fails closed if signing secrets are missing/placeholder or if PostgreSQL persistence is unavailable (no accidental JSON fallback).
3. **Prompt Injection Detection Boundaries**: The hybrid detector normalizes Unicode (NFKC), strips zero-width/bidi characters, folds Cyrillic/Greek homoglyphs, decodes URL and bounded Base64 payloads, and applies rule-based + source-trust scoring. However, **no heuristic or pattern-based detector can guarantee 100% detection of every novel or semantically obfuscated prompt injection**. Primary defense therefore relies on defense-in-depth: strict RBAC/ABAC least-privilege policies, deny-by-default tool/resource boundaries, layered DLP redaction, and mandatory human approval for sensitive operations.
4. **Shared Rate Limiting**: Login, per-agent, and Gemini analyst rate limiters use bounded in-memory sliding windows locally (`maxKeys` eviction preventing memory exhaustion) and automatically switch to shared Redis (`REDIS_URL`) for multi-instance production deployments, failing closed in production if Redis is configured and unreachable.
5. **Tamper-Evident (Not Magic Tamper-Proof) Audit Logging**: SHA-256 hash chaining + PostgreSQL `BEFORE UPDATE OR DELETE` triggers + append-only `audit_logs` RLS + externally keyed HMAC checkpoints detect silent modification, deletion, or reordering of audit records. For production compliance, checkpoints should be replicated to an external WORM ledger (e.g., AWS S3 Object Lock or external KMS/timestamp authority).
6. **Zero-Trust Public Registration**: Public `/api/auth/register` strictly creates `VIEWER` accounts with strong password complexity enforced. Privileged administrators are provisioned solely via the one-time CLI bootstrap (`npm run db:bootstrap-admin`) or by an existing `SUPER_ADMIN`.
