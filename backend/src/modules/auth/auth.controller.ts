import {
  BadRequestException,
  Body,
  ConflictException,
  Controller,
  HttpCode,
  HttpStatus,
  Inject,
  Injectable,
  Post,
  UnauthorizedException,
  UseGuards,
} from '@nestjs/common';
import { ApiOperation, ApiTags } from '@nestjs/swagger';
import { and, eq, gt, isNull } from 'drizzle-orm';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { APP_CONFIG, AppConfig } from '../../common/config';
import {
  buildDeviceAuthMessage,
  constantTimeEqual,
  generateTokenBase64Url,
  hashPasswordScrypt,
  sha256,
  signScopedToken,
  verifyEs256Signature,
  verifyPasswordScrypt,
} from '../../common/crypto-utils';
import { DbService } from '../../database/db.service';
import {
  applications,
  backupAuthCredentials,
  deviceAuthNonces,
  deviceKeys,
  devices,
} from '../../database/schema';
import { AuditService } from '../audit/audit.service';
import { RateLimit, RateLimitGuard } from '../monitoring/rate-limit.guard';

const rpTokenSchema = z.object({
  tenantId: z.string().uuid(),
  clientId: z.string().min(10).max(120),
  clientSecret: z.string().min(20).max(200),
});

const deviceNonceSchema = z.object({
  tenantId: z.string().uuid(),
  deviceId: z.string().uuid(),
});

const deviceTokenSchema = z.object({
  tenantId: z.string().uuid(),
  deviceId: z.string().uuid(),
  kid: z.string().uuid(),
  nonceBase64Url: z.string().min(20).max(128),
  timestampSeconds: z.number().int(),
  signatureBase64Url: z.string().min(60).max(256),
});

const backupCredentialSchema = z.object({
  subject: z
    .string()
    .min(3)
    .max(120)
    .regex(/^[a-zA-Z0-9._@+-]+$/),
  password: z.string().min(12).max(256),
});

/**
 * Real token issuance service (strictly separating `aud: secureauth-push` and `aud: secureauth-backup`).
 *
 * Security notes:
 * - Backup login password (`scrypt`) is ONLY for authenticating to the backup API.
 *   It is NEVER the E2EE vault encryption passphrase (which stays strictly on the client!).
 * - Device session tokens require live ES256 Proof-of-Possession over a single-use CSPRNG nonce.
 */
@Injectable()
export class AuthService {
  constructor(
    private readonly db: DbService,
    private readonly audit: AuditService,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  async issueRpToken(input: z.infer<typeof rpTokenSchema>) {
    const secretHashHex = sha256(input.clientSecret).toString('hex');
    const now = Math.floor(Date.now() / 1000);

    return this.db.withTenantContext(input.tenantId, async (tx) => {
      const [app] = await tx
        .select({
          id: applications.id,
          tenantId: applications.tenantId,
          clientSecretHash: applications.clientSecretHash,
          status: applications.status,
        })
        .from(applications)
        .where(and(eq(applications.tenantId, input.tenantId), eq(applications.clientId, input.clientId)))
        .limit(1);

      if (!app || app.status !== 'ACTIVE' || !constantTimeEqual(app.clientSecretHash, secretHashHex)) {
        throw new UnauthorizedException('Invalid RP application credentials');
      }

      const token = signScopedToken(this.config.tokenSigningSecret, {
        iss: this.config.authIssuer,
        aud: this.config.pushAudience,
        sub: app.id,
        tid: app.tenantId,
        role: 'RP_APP',
        scope: ['challenges:create', 'challenges:read'],
        iat: now,
        exp: now + this.config.tokenTtlSeconds,
        jti: randomUUID(),
      });

      await this.audit.appendInTransaction(tx, {
        tenantId: app.tenantId,
        actorType: 'RP_APP',
        actorId: app.id,
        eventType: 'RP_TOKEN_ISSUED',
        resourceType: 'application',
        resourceId: app.id,
        outcome: 'SUCCESS',
      });

      return {
        accessToken: token,
        tokenType: 'Bearer',
        expiresIn: this.config.tokenTtlSeconds,
        audience: this.config.pushAudience,
        role: 'RP_APP',
      };
    });
  }

  async issueDeviceAuthNonce(input: z.infer<typeof deviceNonceSchema>) {
    const nonce = generateTokenBase64Url(32);
    const expiresAt = new Date(Date.now() + 120_000);

    return this.db.withTenantContext(input.tenantId, async (tx) => {
      const [dev] = await tx
        .select({ id: devices.id, status: devices.status })
        .from(devices)
        .where(and(eq(devices.tenantId, input.tenantId), eq(devices.id, input.deviceId)))
        .limit(1);

      if (!dev || dev.status !== 'ACTIVE') {
        throw new UnauthorizedException('Device is not active in this tenant');
      }

      await tx.insert(deviceAuthNonces).values({
        id: randomUUID(),
        tenantId: input.tenantId,
        deviceId: input.deviceId,
        nonceHash: sha256(nonce),
        expiresAt,
      });

      return {
        nonceBase64Url: nonce,
        expiresAt: expiresAt.toISOString(),
      };
    });
  }

  async issueDeviceToken(
    input: z.infer<typeof deviceTokenSchema>,
    nowSeconds = Math.floor(Date.now() / 1000),
  ) {
    if (Math.abs(nowSeconds - input.timestampSeconds) > 120) {
      throw new BadRequestException('Authentication timestamp drift exceeds 120 seconds');
    }
    const nowDate = new Date(nowSeconds * 1000);
    const nonceHash = sha256(input.nonceBase64Url);

    return this.db.withTenantContext(input.tenantId, async (tx) => {
      const [dev] = await tx
        .select({ id: devices.id, userId: devices.userId, status: devices.status })
        .from(devices)
        .where(and(eq(devices.tenantId, input.tenantId), eq(devices.id, input.deviceId)))
        .limit(1);

      if (!dev || dev.status !== 'ACTIVE') {
        throw new UnauthorizedException('Device is revoked or not found');
      }

      const [key] = await tx
        .select({ id: deviceKeys.id, spki: deviceKeys.publicKeySpki, status: deviceKeys.status })
        .from(deviceKeys)
        .where(
          and(
            eq(deviceKeys.tenantId, input.tenantId),
            eq(deviceKeys.deviceId, input.deviceId),
            eq(deviceKeys.id, input.kid),
            eq(deviceKeys.status, 'ACTIVE'),
          ),
        )
        .limit(1);

      if (!key) {
        throw new UnauthorizedException('Active device signing key not found');
      }

      const msg = buildDeviceAuthMessage({
        tenantId: input.tenantId,
        deviceId: input.deviceId,
        kid: input.kid,
        nonceBase64Url: input.nonceBase64Url,
        timestampSeconds: input.timestampSeconds,
      });
      const sig = Buffer.from(input.signatureBase64Url, 'base64url');
      if (!verifyEs256Signature(key.spki, msg, sig, 'auto')) {
        throw new UnauthorizedException('Invalid ES256 device authentication signature');
      }

      // Atomic single-use nonce consumption (replay prevention)
      const consumed = await tx
        .update(deviceAuthNonces)
        .set({ consumedAt: nowDate })
        .where(
          and(
            eq(deviceAuthNonces.tenantId, input.tenantId),
            eq(deviceAuthNonces.deviceId, input.deviceId),
            eq(deviceAuthNonces.nonceHash, nonceHash),
            isNull(deviceAuthNonces.consumedAt),
            gt(deviceAuthNonces.expiresAt, nowDate),
          ),
        )
        .returning({ id: deviceAuthNonces.id });

      if (consumed.length !== 1) {
        throw new ConflictException('Device auth nonce is invalid, expired, or already used');
      }

      await tx
        .update(devices)
        .set({ lastActiveAt: nowDate })
        .where(and(eq(devices.tenantId, input.tenantId), eq(devices.id, input.deviceId)));

      const token = signScopedToken(this.config.tokenSigningSecret, {
        iss: this.config.authIssuer,
        aud: this.config.pushAudience,
        sub: dev.id,
        tid: input.tenantId,
        role: 'DEVICE',
        scope: ['challenges:read', 'challenges:respond', 'keys:rotate'],
        iat: nowSeconds,
        exp: nowSeconds + this.config.tokenTtlSeconds,
        jti: randomUUID(),
      });

      return {
        accessToken: token,
        tokenType: 'Bearer',
        expiresIn: this.config.tokenTtlSeconds,
        audience: this.config.pushAudience,
        role: 'DEVICE',
        userId: dev.userId,
      };
    });
  }

  async registerBackupAccount(input: z.infer<typeof backupCredentialSchema>) {
    const normalized = input.subject.toLowerCase();
    const passwordHash = hashPasswordScrypt(input.password);
    const id = randomUUID();

    return this.db.withBackupScope(async (tx) => {
      const [existing] = await tx
        .select({ id: backupAuthCredentials.id })
        .from(backupAuthCredentials)
        .where(eq(backupAuthCredentials.authSubject, normalized))
        .limit(1);

      if (existing) {
        throw new ConflictException('Backup account identifier is already registered');
      }

      await tx.insert(backupAuthCredentials).values({
        id,
        authSubject: normalized,
        passwordHash,
      });

      return this.mintBackupToken(id);
    });
  }

  async loginBackupAccount(input: z.infer<typeof backupCredentialSchema>) {
    const normalized = input.subject.toLowerCase();
    return this.db.withBackupScope(async (tx) => {
      const [account] = await tx
        .select()
        .from(backupAuthCredentials)
        .where(eq(backupAuthCredentials.authSubject, normalized))
        .limit(1);

      if (!account || account.status !== 'ACTIVE' || !verifyPasswordScrypt(input.password, account.passwordHash)) {
        throw new UnauthorizedException('Invalid backup account credentials');
      }

      return this.mintBackupToken(account.id);
    });
  }

  private mintBackupToken(backupSubjectId: string) {
    const now = Math.floor(Date.now() / 1000);
    const token = signScopedToken(this.config.tokenSigningSecret, {
      iss: this.config.authIssuer,
      aud: this.config.backupAudience,
      sub: backupSubjectId,
      scope: ['backup:rw'],
      iat: now,
      exp: now + this.config.tokenTtlSeconds,
      jti: randomUUID(),
    });
    return {
      accessToken: token,
      tokenType: 'Bearer',
      expiresIn: this.config.tokenTtlSeconds,
      audience: this.config.backupAudience,
    };
  }
}

@ApiTags('Authentication & Token Issuance')
@Controller('api/v1/auth')
@UseGuards(RateLimitGuard)
export class AuthController {
  constructor(private readonly authService: AuthService) {}

  @Post('rp/token')
  @HttpCode(HttpStatus.OK)
  @RateLimit('auth-rp', 30, 60)
  @ApiOperation({ summary: 'Exchange RP clientId + clientSecret for a scoped Push Auth token' })
  rpToken(@Body() body: unknown) {
    const parsed = rpTokenSchema.safeParse(body);
    if (!parsed.success) throw new BadRequestException(parsed.error.flatten());
    return this.authService.issueRpToken(parsed.data);
  }

  @Post('device/nonce')
  @HttpCode(HttpStatus.OK)
  @RateLimit('auth-dev-nonce', 20, 60)
  @ApiOperation({ summary: 'Request a single-use CSPRNG nonce for ES256 device authentication' })
  deviceNonce(@Body() body: unknown) {
    const parsed = deviceNonceSchema.safeParse(body);
    if (!parsed.success) throw new BadRequestException(parsed.error.flatten());
    return this.authService.issueDeviceAuthNonce(parsed.data);
  }

  @Post('device/token')
  @HttpCode(HttpStatus.OK)
  @RateLimit('auth-dev-token', 20, 60)
  @ApiOperation({ summary: 'Exchange an ES256-signed nonce for a scoped DEVICE session token' })
  deviceToken(@Body() body: unknown) {
    const parsed = deviceTokenSchema.safeParse(body);
    if (!parsed.success) throw new BadRequestException(parsed.error.flatten());
    return this.authService.issueDeviceToken(parsed.data);
  }

  @Post('backup/register')
  @HttpCode(HttpStatus.CREATED)
  @RateLimit('auth-backup-reg', 5, 300)
  @ApiOperation({
    summary: 'Register an isolated personal E2EE backup account (separate from vault passphrase!)',
  })
  backupRegister(@Body() body: unknown) {
    const parsed = backupCredentialSchema.safeParse(body);
    if (!parsed.success) throw new BadRequestException(parsed.error.flatten());
    return this.authService.registerBackupAccount(parsed.data);
  }

  @Post('backup/token')
  @HttpCode(HttpStatus.OK)
  @RateLimit('auth-backup-login', 10, 60)
  @ApiOperation({ summary: 'Authenticate to the isolated E2EE backup service (aud: secureauth-backup)' })
  backupLogin(@Body() body: unknown) {
    const parsed = backupCredentialSchema.safeParse(body);
    if (!parsed.success) throw new BadRequestException(parsed.error.flatten());
    return this.authService.loginBackupAccount(parsed.data);
  }
}
