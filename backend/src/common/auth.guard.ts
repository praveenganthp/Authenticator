import {
  CanActivate,
  ExecutionContext,
  ForbiddenException,
  Inject,
  Injectable,
  SetMetadata,
  UnauthorizedException,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { APP_CONFIG, AppConfig } from './config';
import { constantTimeEqual, ScopedTokenClaims, sha256, verifyScopedToken } from './crypto-utils';

export type AuthRole = 'ADMIN' | 'AUDITOR' | 'RP_APP' | 'DEVICE' | 'MEMBER';

export const ROLES_KEY = 'secureauth:roles';
export const Roles = (...roles: AuthRole[]) => SetMetadata(ROLES_KEY, roles);

export interface AuthenticatedRequest {
  headers: Record<string, string | string[] | undefined>;
  ip?: string;
  url?: string;
  authClaims?: ScopedTokenClaims;
}

function extractBearer(req: AuthenticatedRequest): string {
  const raw = req.headers['authorization'];
  const header = Array.isArray(raw) ? raw[0] : raw;
  if (!header || !header.startsWith('Bearer ')) {
    throw new UnauthorizedException('Missing Bearer token');
  }
  return header.slice(7).trim();
}

/**
 * Guard for platform-level bootstrap actions (e.g., creating a brand-new tenant).
 * Compares SHA-256(X-Platform-Admin-Key) against PLATFORM_ADMIN_KEY_HASH_HEX in constant time.
 */
@Injectable()
export class PlatformAdminGuard implements CanActivate {
  constructor(@Inject(APP_CONFIG) private readonly config: AppConfig) {}

  canActivate(context: ExecutionContext): boolean {
    if (!this.config.platformAdminKeyHash) {
      throw new ForbiddenException('Platform admin bootstrap key is not configured');
    }
    const req = context.switchToHttp().getRequest<AuthenticatedRequest>();
    const raw = req.headers['x-platform-admin-key'];
    const key = Array.isArray(raw) ? raw[0] : raw;
    if (!key || key.length < 24) {
      throw new UnauthorizedException('Missing or invalid platform admin key');
    }
    const digest = sha256(key);
    if (!constantTimeEqual(digest, this.config.platformAdminKeyHash)) {
      throw new ForbiddenException('Invalid platform admin key');
    }
    return true;
  }
}

/**
 * Guard for Push Auth tenant endpoints (`aud: secureauth-push` + required UUID `tid`).
 * Strictly rejects `secureauth-backup` tokens with 403 Forbidden (ADR-006).
 */
@Injectable()
export class PushAuthGuard implements CanActivate {
  constructor(@Inject(APP_CONFIG) private readonly config: AppConfig) {}

  canActivate(context: ExecutionContext): boolean {
    const req = context.switchToHttp().getRequest<AuthenticatedRequest>();
    const token = extractBearer(req);
    let claims: ScopedTokenClaims;
    try {
      claims = verifyScopedToken(
        this.config.tokenSigningSecret,
        token,
        this.config.authIssuer,
        this.config.pushAudience,
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Invalid token';
      if (msg === 'Invalid token audience') {
        throw new ForbiddenException('Token audience is not permitted for Push Auth endpoints');
      }
      throw new UnauthorizedException('Invalid or expired authentication token');
    }
    if (!claims.tid || !/^[0-9a-f-]{36}$/i.test(claims.tid)) {
      throw new ForbiddenException('Push Auth token requires a valid tenant context (tid)');
    }
    req.authClaims = claims;
    return true;
  }
}

/**
 * Role-Based Access Control guard (must run after PushAuthGuard).
 */
@Injectable()
export class RolesGuard implements CanActivate {
  constructor(private readonly reflector: Reflector) {}

  canActivate(context: ExecutionContext): boolean {
    const required = this.reflector.getAllAndOverride<AuthRole[] | undefined>(ROLES_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);
    if (!required || required.length === 0) {
      return true;
    }
    const req = context.switchToHttp().getRequest<AuthenticatedRequest>();
    const role = req.authClaims?.role as AuthRole | undefined;
    if (!role || !required.includes(role)) {
      throw new ForbiddenException(`Requires role: ${required.join(' | ')}`);
    }
    return true;
  }
}

/**
 * Guard for Zero-Knowledge E2EE Backup endpoints (`aud: secureauth-backup`).
 * Strictly rejects `secureauth-push` enterprise tenant tokens with 403 Forbidden (ADR-006).
 */
@Injectable()
export class BackupAuthGuard implements CanActivate {
  constructor(@Inject(APP_CONFIG) private readonly config: AppConfig) {}

  canActivate(context: ExecutionContext): boolean {
    const req = context.switchToHttp().getRequest<AuthenticatedRequest>();
    const token = extractBearer(req);
    let claims: ScopedTokenClaims;
    try {
      claims = verifyScopedToken(
        this.config.tokenSigningSecret,
        token,
        this.config.authIssuer,
        this.config.backupAudience,
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Invalid token';
      if (msg === 'Invalid token audience') {
        throw new ForbiddenException(
          'Enterprise Push Auth tokens cannot access personal E2EE backup vaults',
        );
      }
      throw new UnauthorizedException('Invalid or expired backup authentication token');
    }
    req.authClaims = claims;
    return true;
  }
}
