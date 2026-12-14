import net from 'node:net';
import tls from 'node:tls';

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  limit: number;
  resetAtMs: number;
  backend: 'memory' | 'redis';
  count?: number;
  error?: string;
}

interface MemoryBucket {
  timestamps: number[];
  lastSeen: number;
}

/**
 * Bounded in-memory sliding-window store (prevents memory exhaustion under distributed sprays).
 */
export class BoundedMemoryRateLimiter {
  private readonly buckets = new Map<string, MemoryBucket>();
  private readonly maxKeys: number;

  constructor(maxKeys = 10_000) {
    this.maxKeys = maxKeys;
  }

  private evictIfNeeded(now: number, windowMs: number): void {
    if (this.buckets.size < this.maxKeys) return;
    // First remove expired entries
    for (const [k, b] of this.buckets.entries()) {
      if (now - b.lastSeen > windowMs) {
        this.buckets.delete(k);
      }
    }
    // If still above capacity, evict oldest entries (FIFO/LRU order)
    while (this.buckets.size >= this.maxKeys) {
      const oldestKey = this.buckets.keys().next().value;
      if (!oldestKey) break;
      this.buckets.delete(oldestKey);
    }
  }

  public check(key: string, limit: number, windowMs: number, consume = true): RateLimitResult {
    const now = Date.now();
    const cutoff = now - windowMs;
    const existing = this.buckets.get(key);
    const active = existing
      ? existing.timestamps.filter((t) => t > cutoff)
      : [];

    if (active.length >= limit) {
      this.buckets.set(key, { timestamps: active, lastSeen: now });
      return {
        allowed: false,
        remaining: 0,
        limit,
        count: active.length,
        resetAtMs: active[0] + windowMs,
        backend: 'memory',
      };
    }

    if (consume) {
      if (!existing) this.evictIfNeeded(now, windowMs);
      active.push(now);
      this.buckets.set(key, { timestamps: active, lastSeen: now });
    }

    return {
      allowed: true,
      remaining: Math.max(0, limit - active.length),
      limit,
      count: active.length,
      resetAtMs: (active[0] ?? now) + windowMs,
      backend: 'memory',
    };
  }

  public record(key: string, limit: number, windowMs: number): RateLimitResult {
    return this.check(key, limit, windowMs, true);
  }

  public clear(key: string): void {
    this.buckets.delete(key);
  }

  public clearAll(): void {
    this.buckets.clear();
  }

  public size(): number {
    return this.buckets.size;
  }
}

// ---------------------------------------------------------------------------
// Zero-Dependency Redis RESP Client (Atomic Lua EVAL, GET/PTTL, DEL, AUTH, SELECT)
// ---------------------------------------------------------------------------

export type RespValue = string | number | null | Error | RespValue[];

function encodeRespCommand(args: string[]): Buffer {
  const parts: Buffer[] = [Buffer.from(`*${args.length}\r\n`, 'utf8')];
  for (const arg of args) {
    const buf = Buffer.from(arg, 'utf8');
    parts.push(Buffer.from(`$${buf.length}\r\n`, 'utf8'));
    parts.push(buf);
    parts.push(Buffer.from('\r\n', 'utf8'));
  }
  return Buffer.concat(parts);
}

function parseRespValue(
  buf: Buffer,
  offset: number
): { value: RespValue; nextOffset: number } | null {
  if (offset >= buf.length) return null;
  const crlf = buf.indexOf('\r\n', offset);
  if (crlf === -1) return null;

  const prefix = buf[offset];
  const line = buf.subarray(offset + 1, crlf).toString('utf8');

  // Simple String (+)
  if (prefix === 0x2b) {
    return { value: line, nextOffset: crlf + 2 };
  }
  // Error (-)
  if (prefix === 0x2d) {
    return { value: new Error(line), nextOffset: crlf + 2 };
  }
  // Integer (:)
  if (prefix === 0x3a) {
    return { value: Number(line), nextOffset: crlf + 2 };
  }
  // Bulk String ($)
  if (prefix === 0x24) {
    const len = Number(line);
    if (len === -1) {
      return { value: null, nextOffset: crlf + 2 };
    }
    const start = crlf + 2;
    const end = start + len;
    if (end + 2 > buf.length) return null;
    return { value: buf.subarray(start, end).toString('utf8'), nextOffset: end + 2 };
  }
  // Array (*)
  if (prefix === 0x2a) {
    const count = Number(line);
    if (count === -1) {
      return { value: null, nextOffset: crlf + 2 };
    }
    const items: RespValue[] = [];
    let cursor = crlf + 2;
    for (let i = 0; i < count; i++) {
      const parsed = parseRespValue(buf, cursor);
      if (!parsed) return null;
      items.push(parsed.value);
      cursor = parsed.nextOffset;
    }
    return { value: items, nextOffset: cursor };
  }

  throw new Error(`Unsupported Redis RESP prefix byte: 0x${prefix.toString(16)}`);
}

export async function runRedisPipeline(
  redisUrl: string,
  commands: string[][],
  timeoutMs = 2_000
): Promise<RespValue[]> {
  const parsed = new URL(redisUrl);
  const useTls = parsed.protocol === 'rediss:';
  const host = parsed.hostname;
  const port = Number(parsed.port || (useTls ? 6380 : 6379));
  const password = parsed.password ? decodeURIComponent(parsed.password) : undefined;
  const username = parsed.username ? decodeURIComponent(parsed.username) : undefined;
  const dbIndexRaw = parsed.pathname.replace(/^\//, '').trim();
  const dbIndex = dbIndexRaw && /^\d+$/.test(dbIndexRaw) ? dbIndexRaw : null;

  const fullCommands: string[][] = [];
  if (password) {
    fullCommands.push(username ? ['AUTH', username, password] : ['AUTH', password]);
  }
  if (dbIndex && dbIndex !== '0') {
    fullCommands.push(['SELECT', dbIndex]);
  }
  const preambleCount = fullCommands.length;
  fullCommands.push(...commands);

  const wirePayload = Buffer.concat(fullCommands.map(encodeRespCommand));

  return new Promise<RespValue[]>((resolve, reject) => {
    let settled = false;
    const finish = (err: Error | null, values?: RespValue[]) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      if (err) reject(err);
      else resolve(values ?? []);
    };

    const socket = useTls
      ? tls.connect({
          host,
          port,
          servername: host,
          rejectUnauthorized: process.env.REDIS_TLS_REJECT_UNAUTHORIZED !== 'false',
        })
      : net.createConnection({ host, port });

    const timer = setTimeout(() => {
      finish(new Error('Redis rate-limit request timed out.'));
    }, timeoutMs);
    timer.unref?.();

    let buffer: Buffer = Buffer.alloc(0);

    socket.on('connect', () => {
      socket.write(wirePayload);
    });

    socket.on('data', (chunk: Buffer | string) => {
      const piece = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk;
      buffer = Buffer.concat([buffer, piece]);

      const replies: RespValue[] = [];
      let offset = 0;
      try {
        while (replies.length < fullCommands.length) {
          const parsedItem = parseRespValue(buffer, offset);
          if (!parsedItem) return; // Wait for more TCP bytes
          replies.push(parsedItem.value);
          offset = parsedItem.nextOffset;
        }
      } catch (parseErr) {
        finish(parseErr instanceof Error ? parseErr : new Error(String(parseErr)));
        return;
      }

      for (const reply of replies) {
        if (reply instanceof Error) {
          finish(new Error(`Redis error: ${reply.message}`));
          return;
        }
      }
      finish(null, replies.slice(preambleCount));
    });

    socket.on('error', (err) => {
      finish(err);
    });

    socket.on('close', () => {
      if (!settled) {
        finish(new Error('Redis connection closed before completing response.'));
      }
    });
  });
}

// Atomic Lua script: increments counter and sets PEXPIRE on initial creation so
// concurrent requests across multiple replicas cannot race or bypass window limits.
const ATOMIC_INCR_TTL_LUA =
  "local c = redis.call('INCR', KEYS[1]) if c == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end local ttl = redis.call('PTTL', KEYS[1]) return {c, ttl}";

function redisKeyFor(key: string): string {
  return `agentfence:rl:${key}`;
}

export function validateRateLimitConfiguration(
  env: NodeJS.ProcessEnv = process.env
): { ok: boolean; mode: 'redis' | 'single-instance-memory'; errors: string[]; warnings: string[] } {
  const errors: string[] = [];
  const warnings: string[] = [];
  const rawMode = (env.RATE_LIMIT_MODE || 'auto').trim().toLowerCase();
  const topology = (env.DEPLOYMENT_TOPOLOGY || '').trim().toLowerCase();
  const rawRedis = (env.REDIS_URL || '').trim();
  const hasRedis = Boolean(rawRedis && !rawRedis.includes('YOUR_REDIS'));

  if (hasRedis) {
    try {
      const parsed = new URL(rawRedis);
      if (parsed.protocol !== 'redis:' && parsed.protocol !== 'rediss:') {
        errors.push('REDIS_URL must use redis:// or rediss:// protocol.');
      }
    } catch {
      errors.push('REDIS_URL is not a valid URL.');
    }
  }

  const requireRedis =
    rawMode === 'redis' ||
    rawMode === 'multi-instance' ||
    topology === 'multi-instance';

  if (requireRedis && !hasRedis) {
    errors.push(
      'Multi-instance / Redis rate limiting requires REDIS_URL to be configured.'
    );
  }

  if (env.NODE_ENV === 'production' && !hasRedis) {
    if (rawMode !== 'single-instance-memory' && env.ALLOW_SINGLE_INSTANCE_MEMORY_RATE_LIMIT !== 'true') {
      warnings.push(
        'REDIS_URL is not configured in production; rate limiting uses bounded single-instance memory. Set REDIS_URL for multi-instance deployments or RATE_LIMIT_MODE=single-instance-memory to acknowledge single-instance mode.'
      );
    }
  }

  return {
    ok: errors.length === 0,
    mode: hasRedis ? 'redis' : 'single-instance-memory',
    errors,
    warnings,
  };
}

export class SharedRateLimiter {
  private readonly memory: BoundedMemoryRateLimiter;
  private readonly overrideRedisUrl?: string;

  constructor(maxKeys = 10_000, options?: { redisUrl?: string }) {
    this.memory = new BoundedMemoryRateLimiter(maxKeys);
    this.overrideRedisUrl = options?.redisUrl;
  }

  public getRedisUrl(): string | null {
    const url = (this.overrideRedisUrl ?? process.env.REDIS_URL ?? '').trim();
    if (!url || url.includes('YOUR_REDIS')) return null;
    return url;
  }

  /**
   * Synchronous bounded in-memory check (used only on non-Redis fallback paths).
   */
  public checkSync(
    key: string,
    limit: number,
    windowMs: number,
    consume = true
  ): RateLimitResult {
    return this.memory.check(key, limit, windowMs, consume);
  }

  /**
   * Consistent async read-only check without incrementing counters.
   * Uses Redis when REDIS_URL is configured; fails closed in production on Redis outage.
   */
  public async peekAsync(
    key: string,
    limit: number,
    windowMs: number
  ): Promise<RateLimitResult> {
    const redisUrl = this.getRedisUrl();
    if (!redisUrl) {
      return this.memory.check(key, limit, windowMs, false);
    }

    const fullKey = redisKeyFor(key);
    try {
      const [rawCount, rawTtl] = await runRedisPipeline(redisUrl, [
        ['GET', fullKey],
        ['PTTL', fullKey],
      ]);
      const count = rawCount === null ? 0 : Number(rawCount);
      const ttlMs = typeof rawTtl === 'number' && rawTtl > 0 ? rawTtl : windowMs;
      return {
        allowed: count < limit,
        remaining: Math.max(0, limit - count),
        limit,
        count,
        resetAtMs: Date.now() + ttlMs,
        backend: 'redis',
      };
    } catch (err) {
      if (process.env.NODE_ENV === 'production') {
        return {
          allowed: false,
          remaining: 0,
          limit,
          resetAtMs: Date.now() + 5_000,
          backend: 'redis',
          error:
            err instanceof Error
              ? `Shared Redis rate limiter unavailable (fail-closed): ${err.message}`
              : 'Shared Redis rate limiter unavailable (fail-closed).',
        };
      }
      return this.memory.check(key, limit, windowMs, false);
    }
  }

  /**
   * Atomic shared consume: uses Redis Lua EVAL (`INCR` + `PEXPIRE` on first hit)
   * when REDIS_URL is configured; fails closed in production if Redis is unavailable.
   */
  public async consumeAsync(
    key: string,
    limit: number,
    windowMs: number
  ): Promise<RateLimitResult> {
    const redisUrl = this.getRedisUrl();
    if (!redisUrl) {
      return this.memory.check(key, limit, windowMs, true);
    }

    const fullKey = redisKeyFor(key);
    try {
      const [evalReply] = await runRedisPipeline(redisUrl, [
        ['EVAL', ATOMIC_INCR_TTL_LUA, '1', fullKey, String(windowMs)],
      ]);

      let count = 0;
      let ttlMs = windowMs;
      if (Array.isArray(evalReply)) {
        count = Number(evalReply[0] ?? 0);
        const parsedTtl = Number(evalReply[1] ?? windowMs);
        ttlMs = parsedTtl > 0 ? parsedTtl : windowMs;
      } else {
        count = Number(evalReply ?? 0);
      }

      return {
        allowed: count <= limit,
        remaining: Math.max(0, limit - count),
        limit,
        count,
        resetAtMs: Date.now() + ttlMs,
        backend: 'redis',
      };
    } catch (err) {
      // Fail-closed in production when shared Redis rate limiter fails
      if (process.env.NODE_ENV === 'production') {
        return {
          allowed: false,
          remaining: 0,
          limit,
          resetAtMs: Date.now() + 5_000,
          backend: 'redis',
          error:
            err instanceof Error
              ? `Shared Redis rate limiter unavailable (fail-closed): ${err.message}`
              : 'Shared Redis rate limiter unavailable (fail-closed).',
        };
      }
      // In non-production dev, fall back to bounded in-memory limiter so protection remains active
      return this.memory.check(key, limit, windowMs, true);
    }
  }

  /**
   * Clears a key from both local memory and Redis (when configured).
   */
  public async clearAsync(key: string): Promise<void> {
    this.memory.clear(key);
    const redisUrl = this.getRedisUrl();
    if (!redisUrl) return;
    try {
      await runRedisPipeline(redisUrl, [['DEL', redisKeyFor(key)]]);
    } catch {
      // Non-fatal on clear: expiration will naturally clear the Redis window
    }
  }

  public clear(key: string): void {
    this.memory.clear(key);
  }

  public clearAll(): void {
    this.memory.clearAll();
  }

  public size(): number {
    return this.memory.size();
  }
}

export const loginRateLimiter = new SharedRateLimiter(10_000);
export const registerRateLimiter = new SharedRateLimiter(10_000);
export const agentRateLimiter = new SharedRateLimiter(5_000);
export const geminiRateLimiter = new SharedRateLimiter(5_000);
