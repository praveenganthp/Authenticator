import { Inject, Injectable, OnModuleDestroy } from '@nestjs/common';
import { randomBytes } from 'node:crypto';
import Redis from 'ioredis';
import { APP_CONFIG, AppConfig } from '../../common/config';

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  resetAfterSeconds: number;
}

/**
 * Distributed Redis sliding-window rate limiter (`sa:{env}:rl:...`).
 * Designed for API abuse & anti-MFA-fatigue protection (docs/DATABASE_DESIGN.md §5).
 */
@Injectable()
export class RateLimiterService implements OnModuleDestroy {
  private readonly redis: Redis | null;
  private readonly memoryWindows = new Map<string, number[]>();
  private readonly memoryFlags = new Map<string, number>();

  constructor(@Inject(APP_CONFIG) private readonly config: AppConfig) {
    if (config.redisUrl) {
      this.redis = new Redis(config.redisUrl, {
        maxRetriesPerRequest: 2,
        lazyConnect: true,
        enableOfflineQueue: false,
      });
    } else {
      this.redis = null;
    }
  }

  async checkConnectivity(): Promise<boolean> {
    if (!this.redis) return false;
    try {
      const res = await this.redis.ping();
      return res === 'PONG';
    } catch {
      return false;
    }
  }

  async consume(bucketKey: string, limit: number, windowSeconds: number): Promise<RateLimitResult> {
    const fullKey = `${this.config.redisKeyPrefix}:rl:${bucketKey}`;
    const nowMs = Date.now();
    const windowMs = windowSeconds * 1000;

    if (this.redis) {
      try {
        const cutoff = nowMs - windowMs;
        const member = `${nowMs}:${randomBytes(6).toString('hex')}`;
        const pipeline = this.redis.multi();
        pipeline.zremrangebyscore(fullKey, 0, cutoff);
        pipeline.zadd(fullKey, nowMs, member);
        pipeline.zcard(fullKey);
        pipeline.pexpire(fullKey, windowMs);
        const results = await pipeline.exec();
        const count = Number(results?.[2]?.[1] ?? 1);
        return {
          allowed: count <= limit,
          remaining: Math.max(0, limit - count),
          resetAfterSeconds: windowSeconds,
        };
      } catch {
        // Fail conservatively via local fallback if Redis briefly hiccups
      }
    }

    const cutoff = nowMs - windowMs;
    const entries = (this.memoryWindows.get(fullKey) ?? []).filter((ts) => ts > cutoff);
    entries.push(nowMs);
    this.memoryWindows.set(fullKey, entries);
    return {
      allowed: entries.length <= limit,
      remaining: Math.max(0, limit - entries.length),
      resetAfterSeconds: windowSeconds,
    };
  }

  /**
   * Anti-MFA-fatigue suspicious report cooldown flag (`sa:{env}:lock:...`).
   */
  async setCooldownFlag(key: string, ttlSeconds: number): Promise<void> {
    const fullKey = `${this.config.redisKeyPrefix}:lock:${key}`;
    if (this.redis) {
      try {
        await this.redis.set(fullKey, '1', 'EX', ttlSeconds);
        return;
      } catch {
        // Fallback below
      }
    }
    this.memoryFlags.set(fullKey, Date.now() + ttlSeconds * 1000);
  }

  async isCooldownActive(key: string): Promise<boolean> {
    const fullKey = `${this.config.redisKeyPrefix}:lock:${key}`;
    if (this.redis) {
      try {
        const val = await this.redis.get(fullKey);
        return val === '1';
      } catch {
        // Fallback below
      }
    }
    const expiresAt = this.memoryFlags.get(fullKey);
    if (!expiresAt) return false;
    if (Date.now() >= expiresAt) {
      this.memoryFlags.delete(fullKey);
      return false;
    }
    return true;
  }

  async onModuleDestroy(): Promise<void> {
    if (this.redis) {
      await this.redis.quit().catch(() => undefined);
    }
  }
}
