import crypto from 'node:crypto';
import { sha256Hex } from '../security/crypto';
import { runRedisPipeline } from './rateLimiter';

export interface SseTicketPayload {
  userId: string;
  orgId: string;
}

export interface IssuedSseTicket {
  ticket: string;
  expiresInSeconds: number;
  backend: 'redis' | 'memory';
}

export class SseTicketStoreUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SseTicketStoreUnavailableError';
  }
}

// Atomic Redis Lua script: reads and immediately deletes a ticket key so
// concurrent redemption attempts across multiple replicas can succeed at most once.
const ATOMIC_CONSUME_TICKET_LUA =
  "local v = redis.call('GET', KEYS[1]) if v then redis.call('DEL', KEYS[1]) end return v";

function redisTicketKey(ticketHash: string): string {
  return `agentfence:sse_ticket:${ticketHash}`;
}

/**
 * Cross-replica, short-lived, single-use SSE ticket store.
 * - Uses shared Redis (`SET ... PX <ttl> NX` + atomic Lua GET+DEL) when `REDIS_URL` is configured,
 *   allowing any replica to redeem a ticket minted by another replica while strictly enforcing
 *   single-use and short expiry.
 * - Fails closed in production when Redis is configured but unreachable.
 * - Uses bounded in-memory storage for single-instance / development deployments.
 */
export class SharedSseTicketStore {
  private readonly memory = new Map<
    string,
    { userId: string; orgId: string; expiresAt: number }
  >();
  private readonly ttlMs: number;
  private readonly maxKeys: number;
  private readonly overrideRedisUrl?: string;

  constructor(options?: { ttlMs?: number; maxKeys?: number; redisUrl?: string }) {
    this.ttlMs = options?.ttlMs ?? 30_000;
    this.maxKeys = options?.maxKeys ?? 2_000;
    this.overrideRedisUrl = options?.redisUrl;
  }

  public getRedisUrl(): string | null {
    const raw = (this.overrideRedisUrl ?? process.env.REDIS_URL ?? '').trim();
    if (!raw || raw.includes('YOUR_REDIS')) return null;
    return raw;
  }

  private pruneMemory(nowMs: number): void {
    for (const [hash, rec] of this.memory.entries()) {
      if (rec.expiresAt <= nowMs) {
        this.memory.delete(hash);
      }
    }
    while (this.memory.size >= this.maxKeys) {
      const oldest = this.memory.keys().next().value;
      if (!oldest) break;
      this.memory.delete(oldest);
    }
  }

  public async issueTicket(
    userId: string,
    orgId: string
  ): Promise<IssuedSseTicket> {
    const rawTicket = `af_sse_${crypto.randomBytes(24).toString('base64url')}`;
    const ticketHash = sha256Hex(rawTicket);
    const expiresInSeconds = Math.max(1, Math.floor(this.ttlMs / 1000));
    const redisUrl = this.getRedisUrl();

    if (redisUrl) {
      const serialized = JSON.stringify({ userId, orgId });
      try {
        const [reply] = await runRedisPipeline(redisUrl, [
          ['SET', redisTicketKey(ticketHash), serialized, 'PX', String(this.ttlMs), 'NX'],
        ]);
        if (reply !== 'OK') {
          throw new Error('Redis rejected SSE ticket storage.');
        }
        return { ticket: rawTicket, expiresInSeconds, backend: 'redis' };
      } catch (err) {
        if (process.env.NODE_ENV === 'production') {
          throw new SseTicketStoreUnavailableError(
            err instanceof Error
              ? `Shared Redis SSE ticket store unavailable (fail-closed): ${err.message}`
              : 'Shared Redis SSE ticket store unavailable (fail-closed).'
          );
        }
      }
    }

    const nowMs = Date.now();
    this.pruneMemory(nowMs);
    this.memory.set(ticketHash, {
      userId,
      orgId,
      expiresAt: nowMs + this.ttlMs,
    });
    return { ticket: rawTicket, expiresInSeconds, backend: 'memory' };
  }

  public async consumeTicket(
    rawTicket: string
  ): Promise<(SseTicketPayload & { backend: 'redis' | 'memory' }) | null> {
    const trimmed = rawTicket.trim();
    if (!trimmed) return null;

    const ticketHash = sha256Hex(trimmed);
    const redisUrl = this.getRedisUrl();

    if (redisUrl) {
      try {
        const [reply] = await runRedisPipeline(redisUrl, [
          ['EVAL', ATOMIC_CONSUME_TICKET_LUA, '1', redisTicketKey(ticketHash)],
        ]);
        if (typeof reply !== 'string' || !reply) {
          return null;
        }
        const parsed = JSON.parse(reply) as Partial<SseTicketPayload>;
        if (!parsed.userId || !parsed.orgId) {
          return null;
        }
        return {
          userId: String(parsed.userId),
          orgId: String(parsed.orgId),
          backend: 'redis',
        };
      } catch (err) {
        if (process.env.NODE_ENV === 'production') {
          throw new SseTicketStoreUnavailableError(
            err instanceof Error
              ? `Shared Redis SSE ticket store unavailable (fail-closed): ${err.message}`
              : 'Shared Redis SSE ticket store unavailable (fail-closed).'
          );
        }
      }
    }

    const rec = this.memory.get(ticketHash);
    // Strictly single-use: delete immediately on lookup
    this.memory.delete(ticketHash);
    if (!rec || rec.expiresAt <= Date.now()) {
      return null;
    }
    return { userId: rec.userId, orgId: rec.orgId, backend: 'memory' };
  }

  public clearAll(): void {
    this.memory.clear();
  }
}

export const sseTicketStore = new SharedSseTicketStore({
  ttlMs: 30_000,
  maxKeys: 2_000,
});
