import {
  CanActivate,
  ExecutionContext,
  HttpException,
  HttpStatus,
  Injectable,
  SetMetadata,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { AuthenticatedRequest } from '../../common/auth.guard';
import { sha256 } from '../../common/crypto-utils';
import { RateLimiterService } from './rate-limiter.service';

export interface RateLimitSpec {
  bucket: string;
  limit: number;
  windowSeconds: number;
}

export const RATE_LIMIT_KEY = 'secureauth:rate_limit';
export const RateLimit = (bucket: string, limit: number, windowSeconds: number) =>
  SetMetadata(RATE_LIMIT_KEY, { bucket, limit, windowSeconds } satisfies RateLimitSpec);

/**
 * Route-level sliding-window rate limiter guard backed by Redis (with local fallback).
 * Uses hashed IP/subject identifiers so raw IPs are never stored as Redis keys.
 */
@Injectable()
export class RateLimitGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly rateLimiter: RateLimiterService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const spec = this.reflector.getAllAndOverride<RateLimitSpec | undefined>(RATE_LIMIT_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);
    if (!spec) {
      return true;
    }
    const req = context.switchToHttp().getRequest<AuthenticatedRequest>();
    const actorKey = req.authClaims?.sub ?? req.ip ?? 'unknown';
    const hashedActor = sha256(actorKey).toString('hex').slice(0, 16);
    const result = await this.rateLimiter.consume(
      `${spec.bucket}:${hashedActor}`,
      spec.limit,
      spec.windowSeconds,
    );
    if (!result.allowed) {
      throw new HttpException(
        {
          error: 'RATE_LIMITED',
          message: 'Too many requests. Please slow down and try again.',
          retryAfterSeconds: result.resetAfterSeconds,
        },
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }
    return true;
  }
}
