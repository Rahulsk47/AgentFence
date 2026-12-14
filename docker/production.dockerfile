# =============================================================================
# AgentFence AI Security Gateway — Reproducible Multi-Stage Production Dockerfile
# =============================================================================
# - Base runtime: Node.js 22 LTS (node:22-slim)
# - Dependency resolution: Reproducible `bun install --frozen-lockfile` against bun.lock
# - Build stage: Compiles Vite frontend (`dist/`) + Node ESM backend (`dist-server/`)
# - Runtime deps: `bun install --frozen-lockfile --production` + native Argon2 verification
# - Security: Non-root UID/GID 1001, no .env/secrets/dev data copied, healthcheck, SIGTERM
# =============================================================================

# Stage 0: Reproducible Bun binary matching project bun.lock
FROM oven/bun:1-slim AS bun-bin

# Stage 1: Full locked dependency tree for building frontend & compiling backend
FROM node:22-slim AS deps
WORKDIR /app

COPY --from=bun-bin /usr/local/bin/bun /usr/local/bin/bun
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile

# Stage 2: Build Vite production frontend (`dist/`) + Node ESM server (`dist-server/`)
FROM deps AS builder
WORKDIR /app

ENV NODE_ENV=production
COPY tsconfig.json vite.config.ts index.html server.ts ./
COPY src ./src
RUN npm run build

# Stage 3: Production-only dependency tree + native Argon2 binary verification
FROM node:22-slim AS prod-deps
WORKDIR /app

COPY --from=bun-bin /usr/local/bin/bun /usr/local/bin/bun
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile --production \
  && node -e "import('argon2').then((a) => a.hash('agentfence-build-check')).then(() => console.log('Native Argon2 verified'))"

# Stage 4: Minimal non-root Node.js 22 LTS runtime image
FROM node:22-slim AS runner
WORKDIR /app

ENV NODE_ENV=production
ENV PORT=3000
# Apply schema migrations once per release via MIGRATION_DATABASE_URL instead of
# running owner DDL on every replica startup.
ENV SKIP_STARTUP_MIGRATIONS=true

# Create dedicated unprivileged system user
RUN groupadd --system --gid 1001 agentfence \
  && useradd --system --uid 1001 --gid agentfence --home-dir /app agentfence \
  && chown -R agentfence:agentfence /app

# Copy production-only node_modules, compiled frontend (`dist/`), compiled backend (`dist-server/`),
# and SQL migrations (`drizzle/`). No src/, no data/, no .env, no devDependencies.
COPY --from=prod-deps --chown=agentfence:agentfence /app/package.json ./package.json
COPY --from=prod-deps --chown=agentfence:agentfence /app/node_modules ./node_modules
COPY --from=builder --chown=agentfence:agentfence /app/dist ./dist
COPY --from=builder --chown=agentfence:agentfence /app/dist-server ./dist-server
COPY --chown=agentfence:agentfence drizzle ./drizzle

USER agentfence

EXPOSE 3000

STOPSIGNAL SIGTERM

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:3000/api/health/db').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

# Exec compiled Node ESM server directly (no tsx, no npm wrapper) for clean SIGTERM shutdown
CMD ["node", "dist-server/server.mjs"]
