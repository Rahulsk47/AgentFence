import { drizzle, type NodePgDatabase } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import * as schema from './schema.ts';

declare global {
  var _agentfencePgPool: Pool | undefined;
  var _agentfenceMigrationPgPool: Pool | undefined;
}

function normalizeConfiguredDbUrl(raw: string | undefined): string | null {
  const url = (raw || '').trim();
  if (
    !url ||
    url.includes('YOUR_SUPABASE') ||
    url.includes('YOUR_DB_PASSWORD') ||
    url === 'MY_DATABASE_URL'
  ) {
    return null;
  }
  return url;
}

export function getDatabaseUrl(): string | null {
  return (
    normalizeConfiguredDbUrl(process.env.SUPABASE_DB_URL) ||
    normalizeConfiguredDbUrl(process.env.DATABASE_URL)
  );
}

/**
 * Returns the dedicated migration/owner PostgreSQL URL when configured via
 * MIGRATION_DATABASE_URL, falling back to the primary database URL.
 * Separating MIGRATION_DATABASE_URL from runtime DATABASE_URL allows the
 * application runtime to connect as a restricted NOSUPERUSER NOBYPASSRLS role.
 */
export function getMigrationDatabaseUrl(): string | null {
  return (
    normalizeConfiguredDbUrl(process.env.MIGRATION_DATABASE_URL) ||
    getDatabaseUrl()
  );
}

export function isPostgresConfigured(): boolean {
  return Boolean(getDatabaseUrl());
}

function shouldUseSsl(connectionString: string): boolean {
  const dbSsl = (process.env.DATABASE_SSL || '').trim().toLowerCase();
  if (dbSsl === 'false' || dbSsl === '0') return false;
  if (dbSsl === 'true' || dbSsl === '1') return true;

  const pgSslMode = (process.env.PGSSLMODE || '').trim().toLowerCase();
  if (pgSslMode === 'disable') return false;
  if (pgSslMode === 'require' || pgSslMode === 'verify-ca' || pgSslMode === 'verify-full') {
    return true;
  }

  if (
    connectionString.includes('supabase.co') ||
    connectionString.includes('supabase.com') ||
    connectionString.includes('sslmode=require') ||
    connectionString.includes('sslmode=verify-full')
  ) {
    return true;
  }

  // In production, default to SSL for remote non-local PostgreSQL hosts unless explicitly disabled
  if (process.env.NODE_ENV === 'production') {
    try {
      const parsed = new URL(connectionString);
      const host = parsed.hostname.toLowerCase();
      const isLocalHost =
        host === 'localhost' ||
        host === '127.0.0.1' ||
        host === '::1' ||
        host === 'postgres' ||
        host === 'db';
      if (!isLocalHost) {
        return true;
      }
    } catch {
      return true;
    }
  }
  return false;
}

function buildSslConfig(connectionString: string): boolean | { rejectUnauthorized: boolean; ca?: string } {
  if (!shouldUseSsl(connectionString)) return false;
  const ca = process.env.PG_SSL_CA?.replace(/\\n/g, '\n').trim();
  return {
    rejectUnauthorized: process.env.PG_SSL_REJECT_UNAUTHORIZED !== 'false',
    ...(ca ? { ca } : {}),
  };
}

export function getPgPool(): Pool | null {
  const connectionString = getDatabaseUrl();
  if (!connectionString) return null;

  if (!global._agentfencePgPool) {
    global._agentfencePgPool = new Pool({
      connectionString,
      max: Math.max(1, Math.min(50, Number(process.env.PG_POOL_MAX || 10))),
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 10_000,
      statement_timeout: 15_000,
      ssl: buildSslConfig(connectionString),
    });

    global._agentfencePgPool.on('error', (err) => {
      console.error('[AgentFence DB Pool] Idle PostgreSQL client error:', err.message);
    });
  }
  return global._agentfencePgPool;
}

export function getMigrationPgPool(): Pool | null {
  const migrationUrl = getMigrationDatabaseUrl();
  if (!migrationUrl) return null;
  const runtimeUrl = getDatabaseUrl();
  if (runtimeUrl && migrationUrl === runtimeUrl) {
    return getPgPool();
  }

  if (!global._agentfenceMigrationPgPool) {
    global._agentfenceMigrationPgPool = new Pool({
      connectionString: migrationUrl,
      max: 2,
      idleTimeoutMillis: 15_000,
      connectionTimeoutMillis: 10_000,
      statement_timeout: 30_000,
      ssl: buildSslConfig(migrationUrl),
    });

    global._agentfenceMigrationPgPool.on('error', (err) => {
      console.error('[AgentFence Migration Pool] Idle PostgreSQL client error:', err.message);
    });
  }
  return global._agentfenceMigrationPgPool;
}

export function getDb(): NodePgDatabase<typeof schema> | null {
  const pool = getPgPool();
  if (!pool) return null;
  return drizzle(pool, { schema });
}

export interface DbHealthReport {
  configured: boolean;
  connected: boolean;
  storageMode: 'supabase-postgresql' | 'json-preview-fallback';
  latencyMs: number | null;
  serverTime?: string;
  error?: string;
}

export async function checkDatabaseHealth(): Promise<DbHealthReport> {
  const pool = getPgPool();
  if (!pool) {
    return {
      configured: false,
      connected: false,
      storageMode: 'json-preview-fallback',
      latencyMs: null,
      error:
        'SUPABASE_DB_URL / DATABASE_URL is not configured. Running in local preview fallback mode.',
    };
  }

  const started = performance.now();
  try {
    const res = await pool.query('SELECT NOW() AS server_time');
    return {
      configured: true,
      connected: true,
      storageMode: 'supabase-postgresql',
      latencyMs: Math.max(1, Math.round(performance.now() - started)),
      serverTime: res.rows[0]?.server_time
        ? new Date(res.rows[0].server_time).toISOString()
        : new Date().toISOString(),
    };
  } catch {
    return {
      configured: true,
      connected: false,
      storageMode: 'supabase-postgresql',
      latencyMs: Math.max(1, Math.round(performance.now() - started)),
      error: 'Database connectivity check failed.',
    };
  }
}

export async function closeMigrationPool(): Promise<void> {
  if (global._agentfenceMigrationPgPool) {
    await global._agentfenceMigrationPgPool.end();
    global._agentfenceMigrationPgPool = undefined;
  }
}

export async function closeDatabasePool(): Promise<void> {
  await closeMigrationPool();
  if (global._agentfencePgPool) {
    await global._agentfencePgPool.end();
    global._agentfencePgPool = undefined;
  }
}
