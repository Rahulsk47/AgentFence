/**
 * Strict Safety Guards for Destructive PostgreSQL Test Execution.
 *
 * Prevents destructive test SQL (such as DROP SCHEMA public CASCADE) from ever
 * targeting a production database, a hosted Supabase project, or the application's
 * configured DATABASE_URL / SUPABASE_DB_URL.
 */

export const DEFAULT_ALLOWED_TEST_DATABASES = ['agentfence_test'] as const;
export const DEFAULT_ALLOWED_TEST_HOSTS = ['127.0.0.1', 'localhost', '::1'] as const;

const FORBIDDEN_PRODUCTION_DB_NAMES = new Set([
  'postgres',
  'template0',
  'template1',
  'prod',
  'production',
  'main',
  'primary',
  'live',
  'staging',
  'supabase',
  'agentfence',
  'agentfence_prod',
  'agentfence_production',
]);

const FORBIDDEN_DB_NAME_PATTERN = /(^|[_-])(prod|production|live|staging)($|[_-])/i;
const HOSTED_SUPABASE_HOST_PATTERN = /(^|\.)supabase\.(co|com|in|net)$/i;
const SAFE_DB_NAME_PATTERN = /^[a-z0-9_]+$/i;

export interface ValidatedTestPostgresTarget {
  connectionUrl: string;
  host: string;
  port: string;
  database: string;
  username: string;
  allowedDatabases: string[];
  allowedHosts: string[];
}

export interface PgQueryable {
  query(sql: string, params?: unknown[]): Promise<{ rows: Array<Record<string, unknown>> }>;
}

export interface VerifiedConnectedDatabase {
  currentDatabase: string;
  currentUser: string;
  serverVersion: string;
  serverAddr: string | null;
}

function parseAllowlist(
  raw: string | undefined,
  defaults: readonly string[]
): string[] {
  const trimmed = (raw || '').trim();
  if (!trimmed) return [...defaults];
  return trimmed
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
}

function isHostedSupabaseHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return (
    HOSTED_SUPABASE_HOST_PATTERN.test(lower) ||
    lower.includes('.supabase.') ||
    lower.includes('pooler.supabase')
  );
}

function isForbiddenProductionDatabaseName(dbName: string): boolean {
  const lower = dbName.toLowerCase();
  return (
    FORBIDDEN_PRODUCTION_DB_NAMES.has(lower) ||
    FORBIDDEN_DB_NAME_PATTERN.test(lower)
  );
}

function normalizeHost(hostname: string): string {
  return hostname.replace(/^\[|\]$/g, '').trim().toLowerCase();
}

function buildUsageHelp(): string {
  return (
    'Configure a dedicated disposable local PostgreSQL database and run:\n' +
    '  TEST_POSTGRES_URL=postgresql://postgres:<password>@127.0.0.1:5432/agentfence_test \\\n' +
    '  TEST_POSTGRES_ALLOW_DESTRUCTIVE=1 \\\n' +
    '  npm run test:postgres'
  );
}

/**
 * Validates environment variables and connection string BEFORE opening any
 * PostgreSQL connection or executing any SQL.
 */
export function assertSafeDisposablePostgresTarget(
  env: NodeJS.ProcessEnv = process.env
): ValidatedTestPostgresTarget {
  const rawTestUrl = (env.TEST_POSTGRES_URL || '').trim();
  if (!rawTestUrl) {
    throw new Error(
      'Refusing to run PostgreSQL RLS tests: TEST_POSTGRES_URL must be explicitly set. ' +
        'DATABASE_URL and SUPABASE_DB_URL are intentionally never used as fallbacks.\n' +
        buildUsageHelp()
    );
  }

  if (env.TEST_POSTGRES_ALLOW_DESTRUCTIVE !== '1') {
    throw new Error(
      'Refusing to run destructive PostgreSQL RLS tests: set TEST_POSTGRES_ALLOW_DESTRUCTIVE=1 ' +
        'to explicitly authorize schema reset on the disposable test database.\n' +
        buildUsageHelp()
    );
  }

  // Never allow TEST_POSTGRES_URL to match the application's configured DB URLs
  const appDbUrl = (env.DATABASE_URL || '').trim();
  const appSupabaseUrl = (env.SUPABASE_DB_URL || '').trim();
  if (appDbUrl && rawTestUrl === appDbUrl) {
    throw new Error(
      'Refusing to run destructive PostgreSQL tests: TEST_POSTGRES_URL must not match DATABASE_URL.'
    );
  }
  if (appSupabaseUrl && rawTestUrl === appSupabaseUrl) {
    throw new Error(
      'Refusing to run destructive PostgreSQL tests: TEST_POSTGRES_URL must not match SUPABASE_DB_URL.'
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(rawTestUrl);
  } catch {
    throw new Error(
      'Refusing to run PostgreSQL RLS tests: TEST_POSTGRES_URL could not be safely parsed as a valid PostgreSQL URL.'
    );
  }

  if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') {
    throw new Error(
      `Refusing to run PostgreSQL RLS tests: unsupported protocol "${parsed.protocol}". Expected postgres: or postgresql:.`
    );
  }

  const host = normalizeHost(parsed.hostname);
  if (!host) {
    throw new Error(
      'Refusing to run PostgreSQL RLS tests: TEST_POSTGRES_URL must specify an explicit hostname.'
    );
  }

  if (isHostedSupabaseHost(host)) {
    throw new Error(
      `Refusing to run destructive PostgreSQL tests against hosted Supabase target "${host}". ` +
        'Hosted Supabase databases are rejected by default.\n' +
        buildUsageHelp()
    );
  }

  const allowedHosts = parseAllowlist(
    env.TEST_POSTGRES_ALLOWED_HOSTS,
    DEFAULT_ALLOWED_TEST_HOSTS
  );
  if (!allowedHosts.includes(host)) {
    throw new Error(
      `Refusing to run destructive PostgreSQL tests against unapproved host "${host}". ` +
        `Approved test hosts: ${allowedHosts.join(', ')}.`
    );
  }

  const rawPath = parsed.pathname.replace(/^\/+/, '');
  if (!rawPath || rawPath.includes('/') || !SAFE_DB_NAME_PATTERN.test(rawPath)) {
    throw new Error(
      'Refusing to run PostgreSQL RLS tests: TEST_POSTGRES_URL must specify a single valid database name.'
    );
  }

  const database = rawPath.toLowerCase();
  if (isForbiddenProductionDatabaseName(database)) {
    throw new Error(
      `Refusing to run destructive PostgreSQL tests against protected/production database name "${rawPath}".`
    );
  }

  const allowedDatabases = parseAllowlist(
    env.TEST_POSTGRES_ALLOWED_DBS,
    DEFAULT_ALLOWED_TEST_DATABASES
  );
  // Ensure even a custom allowlist cannot smuggle a forbidden production database name
  for (const candidate of allowedDatabases) {
    if (isForbiddenProductionDatabaseName(candidate)) {
      throw new Error(
        `Refusing to run destructive PostgreSQL tests: allowlist contains forbidden production database name "${candidate}".`
      );
    }
  }
  if (!allowedDatabases.includes(database)) {
    throw new Error(
      `Refusing to run destructive PostgreSQL tests against database "${rawPath}". ` +
        `Allowed test databases: ${allowedDatabases.join(', ')}.`
    );
  }

  // Also reject if host+port+database matches DATABASE_URL or SUPABASE_DB_URL even with different query params/credentials
  for (const [label, otherUrl] of [
    ['DATABASE_URL', appDbUrl],
    ['SUPABASE_DB_URL', appSupabaseUrl],
  ] as const) {
    if (!otherUrl) continue;
    try {
      const other = new URL(otherUrl);
      const otherHost = normalizeHost(other.hostname);
      const otherPort = other.port || '5432';
      const otherDb = other.pathname.replace(/^\/+/, '').toLowerCase();
      if (
        otherHost === host &&
        otherPort === (parsed.port || '5432') &&
        otherDb === database
      ) {
        throw new Error(
          `Refusing to run destructive PostgreSQL tests: TEST_POSTGRES_URL targets the same host/port/database as ${label}.`
        );
      }
    } catch (err) {
      if (err instanceof Error && err.message.includes('Refusing to run destructive')) {
        throw err;
      }
    }
  }

  return {
    connectionUrl: rawTestUrl,
    host,
    port: parsed.port || '5432',
    database,
    username: decodeURIComponent(parsed.username || ''),
    allowedDatabases,
    allowedHosts,
  };
}

/**
 * Verifies the live connected PostgreSQL database identity BEFORE any destructive SQL runs.
 */
export async function verifyConnectedDisposableDatabase(
  client: PgQueryable,
  target: ValidatedTestPostgresTarget
): Promise<VerifiedConnectedDatabase> {
  const res = await client.query(
    `SELECT current_database() AS db_name,
            current_user AS db_user,
            version() AS server_version,
            inet_server_addr()::text AS server_addr`
  );

  const row = res.rows[0] ?? {};
  const currentDatabase = String(row.db_name ?? '').trim();
  const currentUser = String(row.db_user ?? '').trim();
  const serverVersion = String(row.server_version ?? '').trim();
  const serverAddr = row.server_addr ? String(row.server_addr).trim() : null;

  if (!/PostgreSQL/i.test(serverVersion)) {
    throw new Error(
      'Database identity verification failed: connected server did not report a valid PostgreSQL version.'
    );
  }

  if (!currentDatabase || !currentUser) {
    throw new Error(
      'Database identity verification failed: unable to confirm current_database() and current_user.'
    );
  }

  if (isForbiddenProductionDatabaseName(currentDatabase)) {
    throw new Error(
      `Database identity verification failed: connected database "${currentDatabase}" is a protected/production database.`
    );
  }

  if (!target.allowedDatabases.includes(currentDatabase.toLowerCase())) {
    throw new Error(
      `Database identity verification failed: connected database "${currentDatabase}" is not in allowed test databases (${target.allowedDatabases.join(', ')}).`
    );
  }

  if (currentDatabase.toLowerCase() !== target.database) {
    throw new Error(
      `Database identity verification failed: connected database "${currentDatabase}" does not match URL database "${target.database}".`
    );
  }

  if (isHostedSupabaseHost(target.host) || !target.allowedHosts.includes(target.host)) {
    throw new Error(
      `Database identity verification failed: host "${target.host}" is not an approved test host.`
    );
  }

  // If connecting via loopback host and server reports a concrete IP, verify it is loopback
  const isLoopbackHost =
    target.host === '127.0.0.1' || target.host === 'localhost' || target.host === '::1';
  if (
    isLoopbackHost &&
    serverAddr &&
    !serverAddr.startsWith('127.') &&
    serverAddr !== '::1' &&
    !serverAddr.startsWith('::1/') &&
    !serverAddr.startsWith('127.0.0.1/')
  ) {
    throw new Error(
      `Database identity verification failed: loopback host "${target.host}" resolved to non-loopback server address "${serverAddr}".`
    );
  }

  return {
    currentDatabase,
    currentUser,
    serverVersion,
    serverAddr,
  };
}

/**
 * Runs the destructive test-schema reset ONLY after both static env/URL validation
 * AND live database identity verification succeed.
 */
export async function resetDisposableTestSchemaSafely(
  client: PgQueryable,
  env: NodeJS.ProcessEnv = process.env
): Promise<{
  target: ValidatedTestPostgresTarget;
  identity: VerifiedConnectedDatabase;
}> {
  const target = assertSafeDisposablePostgresTarget(env);
  const identity = await verifyConnectedDisposableDatabase(client, target);
  await client.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public;');
  return { target, identity };
}
