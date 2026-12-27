import {
  CanActivate,
  ExecutionContext,
  ForbiddenException,
  Inject,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { APP_CONFIG, AppConfig } from './config';
import { ScopedTokenClaims, verifyScopedToken } from './crypto-utils';

export interface AuthenticatedRequest {
  headers: Record<string, string | string[] | undefined>;
  ip?: string;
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
