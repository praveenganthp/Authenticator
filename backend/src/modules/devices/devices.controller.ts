import {
  BadRequestException,
  Body,
  ConflictException,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Inject,
  Injectable,
  NotFoundException,
  Param,
  Post,
  Req,
  UnauthorizedException,
  UseGuards,
} from '@nestjs/common';
import { ApiBearerAuth, ApiOperation, ApiTags } from '@nestjs/swagger';
import { and, eq, gt, isNull } from 'drizzle-orm';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { AuthenticatedRequest, PushAuthGuard, Roles, RolesGuard } from '../../common/auth.guard';
import { APP_CONFIG, AppConfig } from '../../common/config';
import {
  buildEnrollmentPopMessage,
  encryptAes256Gcm,
  generateTokenBase64Url,
  sha256,
  validateP256Spki,
  verifyEs256Signature,
} from '../../common/crypto-utils';
import { DbService } from '../../database/db.service';
import { deviceKeys, devices, enrollmentTokens, tenantMemberships, users } from '../../database/schema';
import { AuditService } from '../audit/audit.service';

const createEnrollmentTokenSchema = z.object({
  externalUserRef: z.string().min(1).max(160),
  displayHandle: z.string().min(1).max(120).optional(),
  ttlSeconds: z.number().int().min(60).max(900).optional().default(300),
});

const enrollDeviceSchema = z.object({
  enrollmentToken: z.string().min(32).max(200),
  platform: z.enum(['ANDROID', 'IOS']),
  friendlyName: z.string().min(1).max(80),
  osVersion: z.string().max(40).optional(),
  appVersion: z.string().max(40).optional(),
  pushProvider: z.enum(['FCM', 'APNS']),
  pushToken: z.string().min(10).max(4096).optional(),
  securityLevel: z.enum(['HARDWARE_SECURE_ELEMENT', 'HARDWARE_TEE', 'SOFTWARE_FALLBACK']),
  publicKeySpkiBase64: z.string().min(60).max(1024),
  popSignatureBase64Url: z.string().min(60).max(256),
  timestampSeconds: z.number().int(),
});

const revokeDeviceSchema = z.object({
  reason: z.string().min(2).max(200).optional().default('USER_REVOKED'),
});

const rotateKeySchema = z.object({
  oldKid: z.string().uuid(),
  newPublicKeySpkiBase64: z.string().min(60).max(1024),
  newSecurityLevel: z.enum(['HARDWARE_SECURE_ELEMENT', 'HARDWARE_TEE', 'SOFTWARE_FALLBACK']),
  /** ES256 signature by the EXISTING active key over `SECUREAUTH-ROTATE-V1\ndevice_id=...\nold_kid=...\nnew_pub_fp=...\nts=...` */
  oldKeySignatureBase64Url: z.string().min(60).max(256),
  /** ES256 Proof-of-Possession signature by the NEW key over the same message */
  newKeyPopSignatureBase64Url: z.string().min(60).max(256),
  timestampSeconds: z.number().int(),
});

/**
 * Device Registration & Public-Key Registry (ADR-004, docs/CRYPTOGRAPHY_DESIGN.md §5.1).
 *
 * Security guarantees:
 * - Single-use 5-minute enrollment token (256-bit CSPRNG, stored SHA-256 hashed).
 * - Public key MUST be EC P-256 (`prime256v1`); NEVER accepts private keys.
 * - Mandatory ES256 Proof-of-Possession signature (accepts DER or IEEE P1363 64-byte format).
 * - Exact `securityLevel` stored honestly without claiming software fallback is hardware-backed.
 * - Atomic token consumption prevents replay.
 */
@Injectable()
export class DevicesService {
  constructor(
    private readonly db: DbService,
    private readonly audit: AuditService,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  async issueEnrollmentToken(
    tenantId: string,
    actorId: string | null,
    input: z.infer<typeof createEnrollmentTokenSchema>,
  ) {
    const rawToken = `sa_enr_${generateTokenBase64Url(32)}`;
    const tokenHash = sha256(rawToken);
    const expiresAt = new Date(Date.now() + input.ttlSeconds * 1000);
    const tokenId = randomUUID();

    return this.db.withTenantContext(tenantId, async (tx) => {
      const [existingMembership] = await tx
        .select({ userId: tenantMemberships.userId })
        .from(tenantMemberships)
        .where(
          and(
            eq(tenantMemberships.tenantId, tenantId),
            eq(tenantMemberships.externalUserRef, input.externalUserRef),
          ),
        )
        .limit(1);

      let userId: string;
      if (existingMembership) {
        userId = existingMembership.userId;
      } else {
        userId = randomUUID();
        await tx.insert(users).values({
          id: userId,
          displayHandle: input.displayHandle ?? null,
        });
        await tx.insert(tenantMemberships).values({
          id: randomUUID(),
          tenantId,
          userId,
          externalUserRef: input.externalUserRef,
          role: 'MEMBER',
        });
      }

      await tx.insert(enrollmentTokens).values({
        id: tokenId,
        tenantId,
        userId,
        tokenHash,
        expiresAt,
        createdBy: actorId ?? 'system',
      });

      await this.audit.appendInTransaction(tx, {
        tenantId,
        actorType: 'ADMIN',
        actorId,
        eventType: 'ENROLLMENT_TOKEN_ISSUED',
        resourceType: 'enrollment_token',
        resourceId: tokenId,
        outcome: 'SUCCESS',
        metadata: { userId, ttlSeconds: input.ttlSeconds },
      });

      return {
        tokenId,
        userId,
        enrollmentToken: rawToken, // returned ONCE; only SHA-256 hash stored
        expiresAt: expiresAt.toISOString(),
      };
    });
  }

  async enrollDevice(
    tenantId: string,
    input: z.infer<typeof enrollDeviceSchema>,
    nowSeconds = Math.floor(Date.now() / 1000),
  ) {
    if (Math.abs(nowSeconds - input.timestampSeconds) > 120) {
      throw new BadRequestException('Enrollment timestamp drift exceeds 120 seconds');
    }

    const spkiDer = Buffer.from(input.publicKeySpkiBase64, 'base64');
    let pubFingerprint: Buffer;
    try {
      pubFingerprint = validateP256Spki(spkiDer);
    } catch (err) {
      throw new BadRequestException(err instanceof Error ? err.message : 'Invalid P-256 public key');
    }

    const tokenHash = sha256(input.enrollmentToken);
    const popMsg = buildEnrollmentPopMessage({
      tokenHashHex: tokenHash.toString('hex'),
      publicKeyFingerprintHex: pubFingerprint.toString('hex'),
      timestampSeconds: input.timestampSeconds,
    });
    const popSig = Buffer.from(input.popSignatureBase64Url, 'base64url');
    if (!verifyEs256Signature(spkiDer, popMsg, popSig, 'auto')) {
      throw new UnauthorizedException('Proof-of-Possession ES256 signature verification failed');
    }

    const deviceId = randomUUID();
    const kid = randomUUID();
    const now = new Date();

    let pushTokenEnc: Buffer | null = null;
    let pushTokenNonce: Buffer | null = null;
    if (input.pushToken) {
      const sealed = encryptAes256Gcm(
        this.config.envelopeMasterKey,
        Buffer.from(input.pushToken, 'utf8'),
        Buffer.from(`${tenantId}|${deviceId}|push_token`, 'utf8'),
      );
      pushTokenEnc = sealed.ciphertext;
      pushTokenNonce = sealed.nonce;
    }

    return this.db.withTenantContext(tenantId, async (tx) => {
      // Atomic single-use token consumption
      const consumed = await tx
        .update(enrollmentTokens)
        .set({ consumedAt: now })
        .where(
          and(
            eq(enrollmentTokens.tenantId, tenantId),
            eq(enrollmentTokens.tokenHash, tokenHash),
            isNull(enrollmentTokens.consumedAt),
            gt(enrollmentTokens.expiresAt, now),
          ),
        )
        .returning({ id: enrollmentTokens.id, userId: enrollmentTokens.userId });

      if (consumed.length !== 1) {
        throw new ConflictException('Enrollment token is invalid, expired, or already consumed');
      }
      const userId = consumed[0].userId;

      await tx.insert(devices).values({
        id: deviceId,
        userId,
        tenantId,
        platform: input.platform,
        friendlyName: input.friendlyName,
        osVersion: input.osVersion ?? null,
        appVersion: input.appVersion ?? null,
        pushProvider: input.pushProvider,
        pushTokenEnc,
        pushTokenNonce,
        securityLevel: input.securityLevel,
        attestationStatus: 'UNVERIFIED',
        status: 'ACTIVE',
        lastActiveAt: now,
      });

      await tx.insert(deviceKeys).values({
        id: kid,
        tenantId,
        deviceId,
        algorithm: 'ES256',
        publicKeySpki: spkiDer,
        publicKeyFingerprint: pubFingerprint,
        securityLevel: input.securityLevel,
        status: 'ACTIVE',
      });

      await this.audit.appendInTransaction(tx, {
        tenantId,
        actorType: 'DEVICE',
        actorId: deviceId,
        eventType: 'DEVICE_ENROLLED',
        resourceType: 'device',
        resourceId: deviceId,
        outcome: 'SUCCESS',
        metadata: {
          platform: input.platform,
          securityLevel: input.securityLevel,
          kid,
        },
      });

      return {
        deviceId,
        kid,
        userId,
        securityLevel: input.securityLevel,
        publicKeyFingerprintHex: pubFingerprint.toString('hex'),
        status: 'ACTIVE',
      };
    });
  }

  async listDevices(tenantId: string) {
    return this.db.withTenantContext(tenantId, async (tx) =>
      tx
        .select({
          id: devices.id,
          userId: devices.userId,
          platform: devices.platform,
          friendlyName: devices.friendlyName,
          securityLevel: devices.securityLevel,
          attestationStatus: devices.attestationStatus,
          status: devices.status,
          lastActiveAt: devices.lastActiveAt,
          revokedAt: devices.revokedAt,
          createdAt: devices.createdAt,
        })
        .from(devices)
        .where(eq(devices.tenantId, tenantId)),
    );
  }

  async revokeDevice(tenantId: string, actorId: string | null, deviceId: string, reason: string) {
    const now = new Date();
    return this.db.withTenantContext(tenantId, async (tx) => {
      const updated = await tx
        .update(devices)
        .set({ status: 'REVOKED', revokedAt: now, revokedReason: reason })
        .where(and(eq(devices.tenantId, tenantId), eq(devices.id, deviceId)))
        .returning({ id: devices.id });

      if (updated.length === 0) {
        throw new NotFoundException('Device not found in tenant');
      }

      await tx
        .update(deviceKeys)
        .set({ status: 'REVOKED', revokedAt: now })
        .where(and(eq(deviceKeys.tenantId, tenantId), eq(deviceKeys.deviceId, deviceId)));

      await this.audit.appendInTransaction(tx, {
        tenantId,
        actorType: 'ADMIN',
        actorId,
        eventType: 'DEVICE_REVOKED',
        resourceType: 'device',
        resourceId: deviceId,
        outcome: 'SUCCESS',
        metadata: { reason },
      });

      return { deviceId, status: 'REVOKED', revokedAt: now.toISOString() };
    });
  }

  async rotateDeviceKey(
    tenantId: string,
    deviceId: string,
    input: z.infer<typeof rotateKeySchema>,
    nowSeconds = Math.floor(Date.now() / 1000),
  ) {
    if (Math.abs(nowSeconds - input.timestampSeconds) > 120) {
      throw new BadRequestException('Key rotation timestamp drift exceeds 120 seconds');
    }
    const newSpki = Buffer.from(input.newPublicKeySpkiBase64, 'base64');
    let newFingerprint: Buffer;
    try {
      newFingerprint = validateP256Spki(newSpki);
    } catch (err) {
      throw new BadRequestException(err instanceof Error ? err.message : 'Invalid new P-256 key');
    }
    const canonical = Buffer.from(
      [
        'SECUREAUTH-ROTATE-V1',
        `device_id=${deviceId}`,
        `old_kid=${input.oldKid}`,
        `new_pub_fp=${newFingerprint.toString('hex')}`,
        `ts=${input.timestampSeconds}`,
      ].join('\n'),
      'utf8',
    );
    const oldSig = Buffer.from(input.oldKeySignatureBase64Url, 'base64url');
    const newPop = Buffer.from(input.newKeyPopSignatureBase64Url, 'base64url');
    if (!verifyEs256Signature(newSpki, canonical, newPop, 'auto')) {
      throw new UnauthorizedException('New key Proof-of-Possession verification failed');
    }

    const newKid = randomUUID();
    const now = new Date(nowSeconds * 1000);
    return this.db.withTenantContext(tenantId, async (tx) => {
      const [oldKey] = await tx
        .select()
        .from(deviceKeys)
        .where(
          and(
            eq(deviceKeys.tenantId, tenantId),
            eq(deviceKeys.deviceId, deviceId),
            eq(deviceKeys.id, input.oldKid),
            eq(deviceKeys.status, 'ACTIVE'),
          ),
        )
        .limit(1);
      if (!oldKey) {
        throw new NotFoundException('Active key not found for rotation');
      }
      if (!verifyEs256Signature(oldKey.publicKeySpki, canonical, oldSig, 'auto')) {
        throw new UnauthorizedException('Existing key rotation signature verification failed');
      }

      await tx
        .update(deviceKeys)
        .set({ status: 'ROTATED', rotatedAt: now })
        .where(and(eq(deviceKeys.tenantId, tenantId), eq(deviceKeys.id, oldKey.id)));

      await tx.insert(deviceKeys).values({
        id: newKid,
        tenantId,
        deviceId,
        algorithm: 'ES256',
        publicKeySpki: newSpki,
        publicKeyFingerprint: newFingerprint,
        securityLevel: input.newSecurityLevel,
        status: 'ACTIVE',
      });

      await this.audit.appendInTransaction(tx, {
        tenantId,
        actorType: 'DEVICE',
        actorId: deviceId,
        eventType: 'DEVICE_KEY_ROTATED',
        resourceType: 'device_key',
        resourceId: newKid,
        outcome: 'SUCCESS',
        metadata: { oldKid: oldKey.id, newSecurityLevel: input.newSecurityLevel },
      });

      return {
        deviceId,
        rotatedOutKid: oldKey.id,
        newKid,
        publicKeyFingerprintHex: newFingerprint.toString('hex'),
        status: 'ACTIVE',
      };
    });
  }
}

@ApiTags('Devices & Public-Key Registry')
@ApiBearerAuth()
@Controller('api/v1')
@UseGuards(PushAuthGuard, RolesGuard)
export class DevicesController {
  constructor(private readonly devicesService: DevicesService) {}

  @Post('enrollment-tokens')
  @HttpCode(HttpStatus.CREATED)
  @Roles('ADMIN', 'RP_APP')
  @ApiOperation({ summary: 'Issue a single-use 5-minute CSPRNG device enrollment token' })
  issueToken(@Req() req: AuthenticatedRequest, @Body() body: unknown) {
    const parsed = createEnrollmentTokenSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.flatten());
    }
    return this.devicesService.issueEnrollmentToken(
      req.authClaims!.tid!,
      req.authClaims!.sub,
      parsed.data,
    );
  }

  @Post('devices/enroll')
  @HttpCode(HttpStatus.CREATED)
  @Roles('ADMIN', 'RP_APP', 'MEMBER')
  @ApiOperation({ summary: 'Register device and P-256 public key with ES256 Proof-of-Possession' })
  enroll(@Req() req: AuthenticatedRequest, @Body() body: unknown) {
    const parsed = enrollDeviceSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.flatten());
    }
    return this.devicesService.enrollDevice(req.authClaims!.tid!, parsed.data);
  }

  @Get('devices')
  @Roles('ADMIN', 'AUDITOR')
  @ApiOperation({ summary: 'List registered devices inside current tenant (RLS-scoped)' })
  list(@Req() req: AuthenticatedRequest) {
    return this.devicesService.listDevices(req.authClaims!.tid!);
  }

  @Post('devices/:id/keys/rotate')
  @HttpCode(HttpStatus.OK)
  @Roles('DEVICE')
  @ApiOperation({ summary: 'Rotate device ES256 signing key (dual-signed by old + new key)' })
  rotateKey(@Req() req: AuthenticatedRequest, @Param('id') id: string, @Body() body: unknown) {
    if (req.authClaims!.sub !== id) {
      throw new UnauthorizedException('Device can only rotate its own signing key');
    }
    const parsed = rotateKeySchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.flatten());
    }
    return this.devicesService.rotateDeviceKey(req.authClaims!.tid!, id, parsed.data);
  }

  @Delete('devices/:id')
  @Roles('ADMIN', 'DEVICE')
  @ApiOperation({ summary: 'Revoke a device and all associated ES256 public keys' })
  revoke(@Req() req: AuthenticatedRequest, @Param('id') id: string, @Body() body: unknown) {
    if (req.authClaims!.role === 'DEVICE' && req.authClaims!.sub !== id) {
      throw new UnauthorizedException('Device can only revoke itself');
    }
    const parsed = revokeDeviceSchema.safeParse(body ?? {});
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.flatten());
    }
    return this.devicesService.revokeDevice(
      req.authClaims!.tid!,
      req.authClaims!.sub,
      id,
      parsed.data.reason,
    );
  }
}
