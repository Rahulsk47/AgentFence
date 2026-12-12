# AgentFence — Zero-Trust AI Agent Security Gateway

**AgentFence** is a full-stack AI Agent Security Platform that sits between autonomous AI agents and enterprise tools (documents, email relays, databases). Every agent tool call passes through a deterministic, fail-closed security pipeline enforcing identity verification, RBAC/ABAC policies, prompt injection defense, layered DLP secret protection, behavioral anomaly detection, weighted risk scoring, human-in-the-loop payload-bound approvals, and SHA-256 hash-chained audit logging.

---

## Key Security Capabilities

- **Authoritative Fail-Closed Interception Gateway** (`POST /api/actions/intercept`): Halts with HTTP `503` if database persistence is unavailable; verifies SHA-256 hashed agent API keys with timing-safe comparison; blocks paused, quarantined, or revoked agents; rejects publicly known demo keys in `NODE_ENV=production`; enforces per-agent sliding-window rate limits and argument sanitization.
- **Hardened Authentication, Multi-Tenant Isolation & RBAC**:
  - Public self-registration (`POST /api/auth/register`) provisions a **dedicated, isolated organization** (`org_<random>`) with a restricted `VIEWER` account and ignores any client-supplied role or `organizationId`. Unrelated customers are never placed into a shared default organization.
  - Joining an existing organization requires a server-verified, one-time, email-bound, expiring invitation minted by that organization's `SUPER_ADMIN` (`POST /api/admin/invitations`).
  - Passwords hashed with **Argon2id** (64 MiB memory cost).
  - Four **independent, non-derived** cryptographic production secrets (`JWT_ACCESS_SECRET`, `JWT_REFRESH_SECRET`, `APPROVAL_HMAC_SECRET`, `AUDIT_CHECKPOINT_SECRET`). Production fails closed on startup if any secret is missing, `<32` characters, low-entropy, placeholder-like, or duplicated across any two roles.
  - Refresh-token rotation with SHA-256 hashed storage and automatic token-family revocation on replay.
  - Server-side membership verification on every authenticated HTTP and SSE request.
- **Consistent Atomic Rate Limiting & Trusted Proxy IP Enforcement**:
  - Express `trust proxy` defaults to `false` (configurable via `TRUST_PROXY` hop count or CIDR/subnet list; blind `true`/`*` rejected) so spoofed `X-Forwarded-For` headers cannot bypass login or registration throttling.
  - Atomic Redis Lua `EVAL` (`INCR` + `PEXPIRE`) shared rate limiting across login, registration, agent interception, and AI advisor routes when `REDIS_URL` is configured (fails closed in production if Redis becomes unreachable).
- **Supabase PostgreSQL + Drizzle ORM + Privilege Separation**:
  - 17 normalized relational tables (`src/db/schema.ts`), idempotent SQL schema with `BEFORE UPDATE OR DELETE` immutability triggers on both `audit_logs` (`trg_audit_logs_immutable`) and `audit_checkpoints` (`trg_audit_checkpoints_immutable`), plus `FORCE ROW LEVEL SECURITY` (`drizzle/0000_init_agentfence.sql`).
  - Supports separate `MIGRATION_DATABASE_URL` (DDL owner) and restricted `NOSUPERUSER NOBYPASSRLS` runtime `SUPABASE_DB_URL` / `DATABASE_URL`, plus `SKIP_STARTUP_MIGRATIONS=true` for multi-replica rollouts.
- **RBAC + ABAC Policy Engine**: Priority conflict resolution (`BLOCK > REQUIRE_APPROVAL > ALLOW`), deny-by-default zero-trust posture, wildcard resource matching, time-window restrictions, expiration checks, non-mutating **What-If Policy Simulator**, and **Security Regression Testing**.
- **Prompt Injection & Layered DLP Engine**: Unicode NFKC normalization, zero-width/bidi stripping, homoglyph folding, URL/Base64 decoding, SQL tool-misuse checks, Luhn-validated cards, API keys, DB credentials, PEM keys, JWTs, SSNs, IBANs, and Shannon-entropy detection with pre-persistence redaction.
- **Human-in-the-Loop Approval Center**: Single-use HMAC approval tokens bound to `approvalId + actionRequestId + canonical SHA-256 payloadHash + expiry`, signed with the independent `APPROVAL_HMAC_SECRET`.
- **Tamper-Evident Audit Trail**: SHA-256 hash chain with monotonic sequence verification, external HMAC-signed checkpoints (`AUDIT_CHECKPOINT_SECRET`), controlled non-destructive tamper simulation, and CSV/JSON export.
- **Live Red-Team Attack Simulator**: 12 MITRE ATLAS-mapped adversarial scenarios across 10 attack categories executed against the live gateway.
- **Interactive Security Console**: Dark-mode cybersecurity interface with Three.js 3D Gateway Topology, Recharts dashboards, React Flow Threat Graph, authenticated org-scoped SSE updates, and optional server-side Gemini deep threat advisor with deterministic fallback.

---

## Technology Stack

- **Frontend**: React 19, TypeScript, Vite 8, Tailwind CSS 4, Three.js, React Flow (`@xyflow/react`), Recharts, Motion, Lucide React
- **Backend**: Node.js 22 LTS, Express 4, TypeScript (`tsx`), Zod 4, Argon2id (`argon2`)
- **Database**: PostgreSQL 15/16 / Supabase PostgreSQL, `pg` connection pooling, Drizzle ORM + Drizzle Kit
- **Rate Limiting**: Built-in zero-dependency Redis RESP client (atomic Lua `EVAL`) or bounded single-instance memory
- **SDK & Demo Agents**: Zero-dependency Python 3 SDK (`agent_sdk/agentfence.py`) + live demonstration agents (`agent_sdk/demo_agents.py`)

---

## Local Development Setup

```bash
bun install --frozen-lockfile   # or: npm install
cp .env.example .env
npm run dev
```

In development (`NODE_ENV=development`):
- Local preview persistence seeds demonstration organizations, agents, and dev-only helper accounts so you can test the UI and live Python SDK immediately.
- Demonstration login quick-fill helpers appear **only** in Vite development builds (`import.meta.env.DEV`) and are completely stripped from production bundles (`dist/`).
- Production databases and production builds **never** contain seeded demo users, demo agents, or demo API keys.

---

## Production Deployment Guide (Supabase / PostgreSQL)

### 1. Generate Four Independent Cryptographic Secrets

Generate four **distinct** 64-character hex secrets (never reuse or derive one from another):

```bash
export JWT_ACCESS_SECRET="$(openssl rand -hex 32)"
export JWT_REFRESH_SECRET="$(openssl rand -hex 32)"
export APPROVAL_HMAC_SECRET="$(openssl rand -hex 32)"
export AUDIT_CHECKPOINT_SECRET="$(openssl rand -hex 32)"
```

> **Key Rotation Strategy**:
> - Rotate `JWT_ACCESS_SECRET` and `JWT_REFRESH_SECRET` during planned maintenance windows (active sessions re-authenticate cleanly).
> - Rotate `APPROVAL_HMAC_SECRET` only when no pending HITL approval tokens are mid-flight (or after pending approvals expire).
> - Before rotating `AUDIT_CHECKPOINT_SECRET`, export and archive existing signed audit checkpoints to immutable WORM storage (e.g., S3 Object Lock), rotate the secret, and issue a new signed checkpoint over the verified chain head.

### 2. Provision Least-Privilege PostgreSQL / Supabase Roles

Separate DDL migration ownership from runtime application queries so PostgreSQL `FORCE ROW LEVEL SECURITY` cannot be bypassed and `audit_logs` / `audit_checkpoints` remain strictly append-only. **Never grant `ALL TABLES` broadly or connect the runtime application as `postgres` or any superuser / `BYPASSRLS` role.**

1. Apply schema migrations **once per release** using your owner/migration connection (`MIGRATION_DATABASE_URL`):
   ```bash
   psql "$MIGRATION_DATABASE_URL" -v ON_ERROR_STOP=1 -f drizzle/0000_init_agentfence.sql
   ```
   *(Or execute `drizzle/0000_init_agentfence.sql` directly in the Supabase SQL Editor, or run `MIGRATION_DATABASE_URL="..." npm run db:push`.)*

2. Provision the restricted runtime role using the **authoritative SQL script** [`drizzle/0001_restricted_runtime_role.sql`](drizzle/0001_restricted_runtime_role.sql):
   - Creates `agentfence_app` with `LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS`.
   - Revokes `CREATE ON SCHEMA public FROM PUBLIC` and grants explicit per-table DML privileges only (no broad `GRANT ... ON ALL TABLES`).
   - Enforces append-only `audit_logs` and `audit_checkpoints` (`SELECT, INSERT` only; `UPDATE, DELETE, TRUNCATE` explicitly revoked alongside append-only RLS policies and `BEFORE UPDATE OR DELETE` immutability triggers on both `audit_logs` (`trg_audit_logs_immutable`) and `audit_checkpoints` (`trg_audit_checkpoints_immutable`)).
   - **Replacing the placeholder password securely** (never commit a real password into `drizzle/0001_restricted_runtime_role.sql`):
     ```bash
     # Generate a high-entropy runtime password in memory
     export AGENTFENCE_APP_PW="$(openssl rand -hex 24)"

     # Apply the authoritative role & least-privilege grants script using owner credentials
     psql "$MIGRATION_DATABASE_URL" -v ON_ERROR_STOP=1 -f drizzle/0001_restricted_runtime_role.sql

     # Immediately replace the placeholder password via psql variable binding (never written to disk/git)
     psql "$MIGRATION_DATABASE_URL" -v ON_ERROR_STOP=1 -v app_pw="$AGENTFENCE_APP_PW" <<'EOSQL'
SELECT format('ALTER ROLE agentfence_app WITH PASSWORD %L', :'app_pw') \gexec
EOSQL
     ```
     *(If using the Supabase SQL Editor UI instead of `psql`, paste the contents of `drizzle/0001_restricted_runtime_role.sql`, replace `CHANGE_ME_STRONG_RUNTIME_PASSWORD` in the editor buffer with your generated password before clicking Run, and do not save the secret back to the repository.)*

3. Configure your runtime deployment with **runtime-only credentials**:
   - `SUPABASE_DB_URL` pointing to `agentfence_app` (never `postgres` or any `BYPASSRLS` role).
   - Keep `MIGRATION_DATABASE_URL` **out** of the long-running runtime container (use it only in one-off migration/release jobs).
   - `SKIP_STARTUP_MIGRATIONS=true` so replicas never attempt owner DDL on startup.
   - `DATABASE_SSL=true` and `PG_SSL_REJECT_UNAUTHORIZED=true` (plus optional `PG_SSL_CA` for custom root CAs).

### 3. One-Time Production `SUPER_ADMIN` Bootstrap

Public registration never creates administrators. Provision your initial `SUPER_ADMIN` once using the idempotent CLI (`npm run db:bootstrap-admin:prod` in compiled production images, or `npm run db:bootstrap-admin` from source):

```bash
NODE_ENV=production \
SUPABASE_DB_URL="postgresql://agentfence_app:<STRONG_APP_PASSWORD>@db.<project-ref>.supabase.co:5432/postgres?sslmode=require" \
SKIP_STARTUP_MIGRATIONS=true \
BOOTSTRAP_ADMIN_EMAIL="security.lead@yourdomain.com" \
BOOTSTRAP_ADMIN_PASSWORD="<12+-char-upper-lower-digit-symbol-password>" \
BOOTSTRAP_ADMIN_NAME="Principal Security Lead" \
npm run db:bootstrap-admin:prod
```

**Immediately unset `BOOTSTRAP_ADMIN_EMAIL` and `BOOTSTRAP_ADMIN_PASSWORD`** from your shell, CI/CD, and container environment once bootstrap succeeds. Re-running without `--rotate-password` is idempotent and will never overwrite an existing administrator.

### 4. Reverse Proxy, CORS & Rate Limiting Configuration

- **Reverse Proxy (`TRUST_PROXY`)**: Defaults to `false`. Behind a single load balancer/reverse proxy (Nginx, ALB, Cloudflare, Fly, Render), set `TRUST_PROXY=1` or an explicit trusted proxy IP/CIDR list (`TRUST_PROXY=loopback,10.0.0.0/8`). Setting `TRUST_PROXY=true` or `*` is rejected to prevent `X-Forwarded-For` spoofing.
- **CORS (`CORS_ALLOWED_ORIGINS`)**: Set an explicit comma-separated list of allowed frontend origins (e.g., `https://security.yourdomain.com`). Wildcards are never sent.
- **Rate Limiting (`REDIS_URL` / `RATE_LIMIT_MODE`)**:
  - **Multi-instance production**: Set `REDIS_URL=rediss://...` and `RATE_LIMIT_MODE=redis`. All replicas share atomic Lua `EVAL` counters and fail closed if Redis is unreachable.
  - **Single-instance production**: Set `RATE_LIMIT_MODE=single-instance-memory` to explicitly acknowledge bounded single-node in-memory rate limiting.

### 5. Docker Build & Container Deployment

Both Docker Compose profiles build from `docker/production.dockerfile` (multi-stage Node.js 22 LTS, non-root `agentfence` user, `CMD ["node", "dist-server/server.mjs"]`).

```bash
# Build production multi-stage non-root image directly
docker build -f docker/production.dockerfile -t agentfence:prod .
```

#### Profile 1: `local-db` (Local PostgreSQL 16 + Redis 7 + AgentFence Gateway)

`postgres` initializes the schema (`drizzle/0000_init_agentfence.sql`) using `POSTGRES_OWNER_USER` (default `agentfence_owner`) / `POSTGRES_OWNER_PASSWORD` and automatically provisions the restricted `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS` runtime role (`POSTGRES_APP_USER`, default `agentfence_app`) via `docker/init-restricted-role.sh`. The `agentfence-local` container connects **exclusively** with `POSTGRES_APP_USER` / `POSTGRES_APP_PASSWORD` and never receives owner credentials.

```bash
JWT_ACCESS_SECRET="$(openssl rand -hex 32)" \
JWT_REFRESH_SECRET="$(openssl rand -hex 32)" \
APPROVAL_HMAC_SECRET="$(openssl rand -hex 32)" \
AUDIT_CHECKPOINT_SECRET="$(openssl rand -hex 32)" \
POSTGRES_OWNER_PASSWORD="$(openssl rand -hex 24)" \
POSTGRES_APP_PASSWORD="$(openssl rand -hex 24)" \
REDIS_PASSWORD="$(openssl rand -hex 24)" \
docker compose --profile local-db config

JWT_ACCESS_SECRET="$(openssl rand -hex 32)" \
JWT_REFRESH_SECRET="$(openssl rand -hex 32)" \
APPROVAL_HMAC_SECRET="$(openssl rand -hex 32)" \
AUDIT_CHECKPOINT_SECRET="$(openssl rand -hex 32)" \
POSTGRES_OWNER_PASSWORD="$(openssl rand -hex 24)" \
POSTGRES_APP_PASSWORD="$(openssl rand -hex 24)" \
REDIS_PASSWORD="$(openssl rand -hex 24)" \
docker compose --profile local-db up --build
```

#### Profile 2: `supabase` (Managed Supabase PostgreSQL + AgentFence Gateway)

Use restricted `agentfence_app` credentials provisioned via `drizzle/0001_restricted_runtime_role.sql` (never the `postgres` owner role). For multi-instance deployments, also set `REDIS_URL`, `DEPLOYMENT_TOPOLOGY=multi-instance`, and `RATE_LIMIT_MODE=redis`.

```bash
SUPABASE_DB_URL="postgresql://agentfence_app:<STRONG_APP_PASSWORD>@db.<project-ref>.supabase.co:5432/postgres?sslmode=require" \
CORS_ALLOWED_ORIGINS="https://security.yourdomain.com" \
JWT_ACCESS_SECRET="$(openssl rand -hex 32)" \
JWT_REFRESH_SECRET="$(openssl rand -hex 32)" \
APPROVAL_HMAC_SECRET="$(openssl rand -hex 32)" \
AUDIT_CHECKPOINT_SECRET="$(openssl rand -hex 32)" \
docker compose --profile supabase config

SUPABASE_DB_URL="postgresql://agentfence_app:<STRONG_APP_PASSWORD>@db.<project-ref>.supabase.co:5432/postgres?sslmode=require" \
CORS_ALLOWED_ORIGINS="https://security.yourdomain.com" \
JWT_ACCESS_SECRET="$(openssl rand -hex 32)" \
JWT_REFRESH_SECRET="$(openssl rand -hex 32)" \
APPROVAL_HMAC_SECRET="$(openssl rand -hex 32)" \
AUDIT_CHECKPOINT_SECRET="$(openssl rand -hex 32)" \
docker compose --profile supabase up --build
```

### 6. Health Checks & Graceful Shutdown

- `GET /api/health` — Liveness & storage mode.
- `GET /api/health/db` — Readiness & live PostgreSQL connectivity check (returns HTTP `503` when DB persistence is unavailable; gateway operates fail-closed).
- `GET /api/openapi.json` — OpenAPI 3.1 API specification.
- `SIGTERM` / `SIGINT` cleanly stops accepting new HTTP requests and drains the PostgreSQL connection pool before exiting.

---

## Automated Verification & Testing

```bash
# 1. Lockfile-matched install
bun install --frozen-lockfile

# 2. TypeScript typecheck & production frontend build
npm run lint
npm run build

# 3. Unit & HTTP integration security suites
npm run test:unit
npm run test:integration
npm test

# 4. Real PostgreSQL RLS & immutability tests (requires dedicated disposable test DB)
TEST_POSTGRES_URL="postgresql://postgres:postgres@127.0.0.1:5433/agentfence_test" \
TEST_POSTGRES_ALLOW_DESTRUCTIVE=1 \
npm run test:postgres

# 5. Live Python SDK demonstration agents (against local dev server on port 3000)
python3 agent_sdk/demo_agents.py --gateway http://localhost:3000
```

> **PostgreSQL Test Safety Guard**: `npm run test:postgres` refuses to execute unless BOTH `TEST_POSTGRES_URL` (pointing to an allowlisted local disposable test database such as `agentfence_test`) AND `TEST_POSTGRES_ALLOW_DESTRUCTIVE=1` are explicitly set. It never falls back to `DATABASE_URL` or `SUPABASE_DB_URL` and rejects hosted Supabase endpoints by default.

---

## Backup, Recovery & Security Checklist

- **Backups**: Enable Supabase Point-in-Time Recovery (PITR) or scheduled `pg_dump --format=custom` encrypted off-site backups. Export signed audit checkpoints periodically to external WORM storage so even a compromised DB superuser cannot rewrite history undetected.
- **Pre-Production Security Checklist**:
  - [ ] All 4 independent signing secrets generated (`>=32` random chars, all distinct).
  - [ ] Runtime DB URL (`SUPABASE_DB_URL` / `DATABASE_URL`) uses the restricted `NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS` role provisioned via `drizzle/0001_restricted_runtime_role.sql` (or `docker/init-restricted-role.sh` for `local-db`); owner/migration credentials remain separate and absent from runtime containers.
  - [ ] `SKIP_STARTUP_MIGRATIONS=true` set on application replicas.
  - [ ] Initial `SUPER_ADMIN` provisioned via `npm run db:bootstrap-admin:prod`, and `BOOTSTRAP_ADMIN_*` env vars removed afterwards.
  - [ ] `TRUST_PROXY` matches exact reverse-proxy hop count or CIDR list (never `true`/`*`).
  - [ ] `CORS_ALLOWED_ORIGINS` restricted to exact production origin(s).
  - [ ] `REDIS_URL` + `RATE_LIMIT_MODE=redis` configured for multi-instance deployments.
  - [ ] Verified `dist/` frontend bundle contains zero demo credentials or server secrets, and `.env` / `node_modules` are excluded from distribution packages.

## Documentation Index

- **Database Schema, RLS & Backups**: [`docs/DATABASE_SCHEMA.md`](docs/DATABASE_SCHEMA.md)
- **REST API & OpenAPI 3.1 Reference**: [`docs/API.md`](docs/API.md)
- **Architecture & Threat Model**: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
