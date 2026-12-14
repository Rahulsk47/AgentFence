# AgentFence REST API & OpenAPI 3.1 Documentation

Live machine-readable OpenAPI 3.1 JSON specification is served at:
`GET /api/openapi.json`

## Authentication Schemes

| Scheme | Header / Parameter | Used By |
|--------|--------------------|---------|
| Bearer JWT | `Authorization: Bearer <accessToken>` | Web console, CLI operators, `GET /api/events/stream?token=<jwt>` |
| Agent API Key | `X-AgentFence-Key: af_live_...` | Autonomous AI Agents & Python SDK (`POST /api/actions/intercept`) |

## Core Endpoints

### Health & System
- `GET /api/health` — Service liveness & active `storageMode` (`postgresql` | `postgres-unavailable` | `json-preview-fallback`).
- `GET /api/health/db` — Database connectivity & latency check. Returns `503` when PostgreSQL is unreachable (fail-closed).
- `GET /api/public/overview` — Sanitized aggregate gateway metrics for landing page preview.

### Authentication & Role Management
- `POST /api/auth/register` — Public signup. **Always assigns `VIEWER` role**; ignores any client-supplied `role` or `organizationId`. Hashes password with Argon2id.
- `POST /api/auth/login` — Rate-limited login (10 failures / 15 min -> `429`), Argon2id verification, issues JWT access token (1h) + rotating refresh token (7d, stored as SHA-256 hash).
- `POST /api/auth/refresh` — Rotates refresh token and issues new access + refresh pair. Reusing a previously rotated token immediately revokes the entire token family (`401`).
- `POST /api/auth/logout` — Revokes active access JTI and refresh token (`BearerAuth`).
- `GET /api/auth/me` — Returns current authenticated profile (`BearerAuth`).
- `GET /api/admin/users` — Lists organization users (`SUPER_ADMIN` only).
- `POST /api/admin/users` — Creates a privileged user or administrator (`SUPER_ADMIN` only).
- `PATCH /api/admin/users/:id/role` — Promotes or updates a user's role within the organization (`SUPER_ADMIN` only, audit logged).

### AI Agent Management & Kill Switch
- `GET /api/agents` — List organization agents + scorecards (`BearerAuth`).
- `POST /api/agents` — Register agent (`SECURITY_ADMIN` / `SUPER_ADMIN`). Returns `issuedApiKey` **once**; only SHA-256 hash is stored.
- `GET /api/agents/:id` — Agent detail, policies, recent actions, scorecard.
- `PATCH /api/agents/:id` — Update tools, resource patterns, risk tolerance, rate limit (Admin).
- `PATCH /api/agents/:id/status` — Set `ACTIVE`, `PAUSED`, `QUARANTINED`, or `REVOKED` (Admin). Cancels pending approvals on quarantine/revoke.
- `POST /api/agents/:id/rotate-key` — Rotate agent API key and invalidate previous key hash (Admin).
- `POST /api/agents/:id/revoke` — Emergency kill switch: revokes credentials, clears tools, cancels pending approvals (Admin).

### Authoritative Security Gateway
- `POST /api/actions/intercept` — Fail-closed interception pipeline (`X-AgentFence-Key` for agents/SDK; only `SUPER_ADMIN` / `SECURITY_ADMIN` Bearer sessions may invoke the admin console sandbox without an agent key). Returns `503` if database is unavailable, `401` on invalid/missing/revoked key, `400` on invalid arguments, or `200` with `ALLOW` / `BLOCK` / `REQUIRE_APPROVAL` decision. Raw `oneTimeToken` values are never returned in API responses.
- `GET /api/actions` — Paginated (`limit`, `offset`) & filtered (`agentId`, `decision`) action log.

### RBAC/ABAC Policies
- `GET /api/policies` — List policies ordered by priority.
- `POST /api/policies` — Create policy + automatic security regression report (`SUPER_ADMIN` / `SECURITY_ADMIN`).
- `PUT /api/policies/:id` — Update policy + regression report (`SUPER_ADMIN` / `SECURITY_ADMIN`).
- `DELETE /api/policies/:id` — Delete policy + regression report (`SUPER_ADMIN` / `SECURITY_ADMIN`).

### Human-in-the-Loop Approvals
- `GET /api/approvals` — List approvals (`?status=PENDING|EXECUTED|REJECTED|EXPIRED|CANCELLED`); raw `oneTimeToken` stripped from responses.
- `POST /api/approvals/:id/decide` — `APPROVE` (mints single-use payload-bound HMAC token & resumes original action atomically) or `REJECT` (`SUPER_ADMIN` / `SECURITY_ADMIN` only). Prevents double approval and concurrent approval races (`409`) and expired approvals (`410`).
- `POST /api/approvals/:id/test-replay` — Verifies replay and payload-mutation rejection (`SECURITY_ANALYST` / `SECURITY_ADMIN` / `SUPER_ADMIN`).

### Tamper-Evident Audit Logging
- `GET /api/audit` — Organization-scoped search, filter (`eventType`, `decision`, `agentId`, `source`), paginate (`page`, `pageSize`), plus chain integrity report.
- `POST /api/audit/verify` — Organization-scoped SHA-256 hash chain, sequence continuity, ordering, and signed checkpoint verification.
- `POST /api/audit/simulate-tamper` — Non-destructive tamper verification test (`SECURITY_ANALYST` / `SECURITY_ADMIN` / `SUPER_ADMIN`).
- `GET /api/audit/export?format=csv|json` — Export organization audit trail and org-scoped checkpoints.

### Red-Team Simulator, Incidents, Analytics & Advisory AI
- `GET /api/redteam/scenarios` — 12 adversarial scenarios across 10 attack categories.
- `POST /api/redteam/run` — Execute single scenario (`scenarioId`) or full suite (`runAll: true`) through the live gateway (`SECURITY_ANALYST` / `SECURITY_ADMIN` / `SUPER_ADMIN`).
- `GET /api/redteam/results` — Historical runs + 7 mathematical security metrics with formulas.
- `POST /api/incidents`, `PATCH /api/incidents/:id` — Create/triage security incidents (`SECURITY_ANALYST` / `SECURITY_ADMIN` / `SUPER_ADMIN`).
- `GET /api/events/stream?token=<jwt>` — Authenticated, organization-scoped SSE stream with 25s heartbeats.
- `GET /api/analytics/overview`, `GET /api/analytics/threats`, `GET /api/scorecards`, `POST /api/whatif`, `POST /api/regression`.
- `POST /api/ai/deep-analysis` — Server-side `gemini-4-carbon` advisory analyst with shared rate limit, DLP redaction of both query and context, timeout, and deterministic fallback.

## HTTP Security Controls
- Strict Zod schema validation on all write endpoints (`400` on malformed/invalid inputs, `413` above `1MB`).
- Explicit CORS allowlist (`CORS_ALLOWED_ORIGINS` / `APP_URL`; no wildcard `*` on authenticated routes).
- Security headers: `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, `Cross-Origin-Resource-Policy: same-origin`, `Strict-Transport-Security` (in production), and `X-Powered-By` disabled.
