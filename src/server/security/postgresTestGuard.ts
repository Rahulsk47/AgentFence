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
  clientAddr: string | null;
  serverPort: number | null;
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

function stripCidrMask(addr: string): string {
  return addr.split('/')[0].trim().toLowerCase();
}

function parseIpv4Octets(addr: string): [number, number, number, number] | null {
  const ip = stripCidrMask(addr);
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0], nums[1], nums[2], nums[3]];
}

function isLoopbackIp(addr: string): boolean {
  const ip = stripCidrMask(addr);
  if (ip === '::1') return true;
  const octets = parseIpv4Octets(ip);
  return octets !== null && octets[0] === 127;
}

/**
 * Narrowly matches Docker's default bridge address space (172.16.0.0/12).
 * Deliberately excludes 10.0.0.0/8, 192.168.0.0/16, link-local, and public ranges.
 */
function isDockerBridgeIpv4(octets: [number, number, number, number]): boolean {
  return octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31;
}

function isSameSlash16Subnet(
  a: [number, number, number, number],
  b: [number, number, number, number]
): boolean {
  return a[0] === b[0] && a[1] === b[1];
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
 *
 * When connecting via a loopback host (`127.0.0.1`, `localhost`, `::1`):
 * - By default (fail-closed), `inet_server_addr()` must be loopback (`127.0.0.0/8` or `::1`)
 *   or `null` (local Unix domain socket).
 * - For local Docker port-forwarded containers (e.g., GitHub Actions `services.postgres`
 *   publishing `5432:5432` to `127.0.0.1`), PostgreSQL reports its container bridge interface IP
 *   (e.g., `172.18.0.2/32`) while `inet_client_addr()` reports the local Docker bridge gateway
 *   in the exact same `/16` subnet (e.g., `172.18.0.1/32`). This topology is permitted ONLY
 *   when `TEST_POSTGRES_ALLOW_DOCKER_LOOPBACK=1` is explicitly set AND all independent checks
 *   pass: Docker bridge range (`172.16.0.0/12`), matching `/16` client/server subnet, exact
 *   database name and user match, non-production DB allowlist, and destructive authorization.
 */
export async function verifyConnectedDisposableDatabase(
  client: PgQueryable,
  target: ValidatedTestPostgresTarget,
  env: NodeJS.ProcessEnv = process.env
): Promise<VerifiedConnectedDatabase> {
  const res = await client.query(
    `SELECT current_database() AS db_name,
            current_user AS db_user,
            version() AS server_version,
            inet_server_addr()::text AS server_addr,
            inet_client_addr()::text AS client_addr,
            inet_server_port() AS server_port`
  );

  const row = res.rows[0] ?? {};
  const currentDatabase = String(row.db_name ?? '').trim();
  const currentUser = String(row.db_user ?? '').trim();
  const serverVersion = String(row.server_version ?? '').trim();
  const serverAddr = row.server_addr ? String(row.server_addr).trim() : null;
  const clientAddr = row.client_addr ? String(row.client_addr).trim() : null;
  const rawServerPort = row.server_port;
  const serverPort =
    rawServerPort !== undefined && rawServerPort !== null && Number.isFinite(Number(rawServerPort))
      ? Number(rawServerPort)
      : null;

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

  if (target.username && currentUser.toLowerCase() !== target.username.toLowerCase()) {
    throw new Error(
      `Database identity verification failed: connected user "${currentUser}" does not match URL user "${target.username}".`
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

  // Verify client vs server address topology when connecting to a loopback host
  const isLoopbackHost =
    target.host === '127.0.0.1' || target.host === 'localhost' || target.host === '::1';
  if (isLoopbackHost && serverAddr && !isLoopbackIp(serverAddr)) {
    const allowDockerLoopback = env.TEST_POSTGRES_ALLOW_DOCKER_LOOPBACK === '1';
    if (!allowDockerLoopback) {
      throw new Error(
        `Database identity verification failed: loopback host "${target.host}" resolved to non-loopback server address "${serverAddr}". ` +
          'For local Docker port-forwarded test containers (e.g. GitHub Actions postgres service), set TEST_POSTGRES_ALLOW_DOCKER_LOOPBACK=1.'
      );
    }

    const serverOctets = parseIpv4Octets(serverAddr);
    const clientOctets = clientAddr ? parseIpv4Octets(clientAddr) : null;

    if (!serverOctets || !isDockerBridgeIpv4(serverOctets)) {
      throw new Error(
        `Database identity verification failed: non-loopback server address "${serverAddr}" is outside the allowed local Docker bridge subnet (172.16.0.0/12).`
      );
    }

    if (
      !clientOctets ||
      !isDockerBridgeIpv4(clientOctets) ||
      !isSameSlash16Subnet(serverOctets, clientOctets)
    ) {
      throw new Error(
        `Database identity verification failed: Docker bridge server "${serverAddr}" requires matching same-subnet Docker bridge client address (observed inet_client_addr="${clientAddr ?? 'null'}").`
      );
    }
  }

  return {
    currentDatabase,
    currentUser,
    serverVersion,
    serverAddr,
    clientAddr,
    serverPort,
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
  const identity = await verifyConnectedDisposableDatabase(client, target, env);
  await client.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public;');
  return { target, identity };
}
