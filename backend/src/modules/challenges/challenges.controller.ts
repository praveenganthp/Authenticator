import {
  BadRequestException,
  Body,
  ConflictException,
  Controller,
  Get,
  HttpCode,
  HttpException,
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
import { and, desc, eq, gt } from 'drizzle-orm';
import { randomBytes, randomUUID } from 'node:crypto';
import { z } from 'zod';
import { AuthenticatedRequest, PushAuthGuard, Roles, RolesGuard } from '../../common/auth.guard';
import { APP_CONFIG, AppConfig } from '../../common/config';
import {
  buildChallengeCanonicalMessage,
  coarseIp,
  constantTimeEqual,
  decryptAes256Gcm,
  generateMatchNumber,
  verifyEs256Signature,
} from '../../common/crypto-utils';
import { DbService } from '../../database/db.service';
import {
  applications,
  authChallenges,
  deviceKeys,
  devices,
  tenantMemberships,
  tenants,
} from '../../database/schema';
import { AuditService } from '../audit/audit.service';
import { RateLimiterService } from '../monitoring/rate-limiter.service';
import { PushDispatcherService } from '../push/push-dispatcher.service';
import { WebhookService } from '../push/webhook.service';

const createChallengeSchema = z.object({
  externalUserRef: z.string().min(1).max(160),
  actionLabel: z.string().min(2).max(120),
  idempotencyKey: z.string().min(8).max(120).optional(),
  clientIp: z.string().max(64).optional(),
  geoSummary: z.string().max(80).optional(),
  userAgentSummary: z.string().max(120).optional(),
});

const respondChallengeSchema = z.object({
  kid: z.string().uuid(),
  decision: z.enum(['APPROVE', 'DENY', 'REPORT_SUSPICIOUS']),
  matchNumber: z.string().regex(/^[0-9]{2,3}$/).optional().default(''),
  clientSignedAtSeconds: z.number().int(),
  signatureBase64Url: z.string().min(60).max(256),
});

/**
 * Phase 7 — Push Authentication & Number Matching Service (ADR-004).
 *
 * Non-negotiable security invariants enforced here:
 * 1. Push notification wake-up NEVER approves authentication and NEVER contains `match_number`.
 * 2. `GET /challenges/pending` and `GET /challenges/:id` (for DEVICE) STRICTLY omit `match_number`.
 * 3. `match_number` is compared in constant time; 3 failures transition atomically to `FAILED_LOCKED`.
 * 4. Every decision signature is verified against server-stored DB attributes + active `kid` for THAT device.
 * 5. Conditional `WHERE status = 'PENDING' AND expires_at > now()` makes approval strictly single-use.
 * 6. Anti-MFA-fatigue: max 3/2m, 10/1h per user, and 900s cooldown after `REPORT_SUSPICIOUS`.
 */
@Injectable()
export class ChallengesService {
  constructor(
    private readonly db: DbService,
    private readonly audit: AuditService,
    private readonly rateLimiter: RateLimiterService,
    private readonly pushDispatcher: PushDispatcherService,
    private readonly webhookService: WebhookService,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  async createChallenge(
    tenantId: string,
    appId: string,
    input: z.infer<typeof createChallengeSchema>,
  ) {
    const { challenge, pushTargets, matchNumber } = await this.db.withTenantContext(
      tenantId,
      async (tx) => {
        const [tenant] = await tx.select().from(tenants).where(eq(tenants.id, tenantId)).limit(1);
        if (!tenant || tenant.status !== 'ACTIVE') {
          throw new NotFoundException('Tenant not active');
        }

        const [app] = await tx
          .select({ id: applications.id, status: applications.status })
          .from(applications)
          .where(and(eq(applications.tenantId, tenantId), eq(applications.id, appId)))
          .limit(1);
        if (!app || app.status !== 'ACTIVE') {
          throw new UnauthorizedException('RP application not active');
        }

        const [membership] = await tx
          .select({ userId: tenantMemberships.userId })
          .from(tenantMemberships)
          .where(
            and(
              eq(tenantMemberships.tenantId, tenantId),
              eq(tenantMemberships.externalUserRef, input.externalUserRef),
              eq(tenantMemberships.status, 'ACTIVE'),
            ),
          )
          .limit(1);
        if (!membership) {
          throw new NotFoundException('User membership not found in tenant');
        }

        // Anti-MFA-fatigue: suspicious cooldown & sliding windows
        const cooldownKey = `t:${tenantId}:u:${membership.userId}:suspicious`;
        if (await this.rateLimiter.isCooldownActive(cooldownKey)) {
          throw new HttpException(
            {
              error: 'SUSPICIOUS_COOLDOWN',
              message: 'Push prompts are temporarily paused after a suspicious sign-in report.',
            },
            HttpStatus.TOO_MANY_REQUESTS,
          );
        }
        const shortWin = await this.rateLimiter.consume(`push:2m:${tenantId}:${membership.userId}`, 3, 120);
        const hourWin = await this.rateLimiter.consume(`push:1h:${tenantId}:${membership.userId}`, 10, 3600);
        if (!shortWin.allowed || !hourWin.allowed) {
          throw new HttpException(
            { error: 'MFA_FATIGUE_LIMIT', message: 'Push challenge rate limit exceeded.' },
            HttpStatus.TOO_MANY_REQUESTS,
          );
        }

        // Idempotency check
        if (input.idempotencyKey) {
          const [existing] = await tx
            .select()
            .from(authChallenges)
            .where(
              and(
                eq(authChallenges.tenantId, tenantId),
                eq(authChallenges.appId, appId),
                eq(authChallenges.idempotencyKey, input.idempotencyKey),
              ),
            )
            .limit(1);
          if (existing) {
            return { challenge: existing, pushTargets: [], matchNumber: existing.matchNumber };
          }
        }

        const activeDevices = await tx
          .select({
            id: devices.id,
            pushProvider: devices.pushProvider,
            pushTokenEnc: devices.pushTokenEnc,
            pushTokenNonce: devices.pushTokenNonce,
          })
          .from(devices)
          .where(
            and(
              eq(devices.tenantId, tenantId),
              eq(devices.userId, membership.userId),
              eq(devices.status, 'ACTIVE'),
            ),
          );

        if (activeDevices.length === 0) {
          throw new ConflictException('User has no active enrolled devices');
        }

        const challengeId = randomUUID();
        const nonce = randomBytes(32);
        const digits = (tenant.matchDigits === 3 ? 3 : 2) as 2 | 3;
        const generatedMatch = tenant.requireNumberMatching ? generateMatchNumber(digits) : null;
        const now = new Date();
        const expiresAt = new Date(now.getTime() + tenant.challengeTtlSeconds * 1000);

        const [inserted] = await tx
          .insert(authChallenges)
          .values({
            id: challengeId,
            tenantId,
            appId,
            userId: membership.userId,
            idempotencyKey: input.idempotencyKey ?? null,
            nonce,
            matchNumber: generatedMatch,
            actionLabel: input.actionLabel,
            contextIpCoarse: coarseIp(input.clientIp),
            contextGeo: input.geoSummary ?? null,
            contextUaSummary: input.userAgentSummary ?? null,
            status: 'PENDING',
            maxAttempts: tenant.maxMatchAttempts,
            pushDispatchedAt: now,
            expiresAt,
            createdAt: now,
          })
          .returning();

        await this.audit.appendInTransaction(tx, {
          tenantId,
          actorType: 'RP_APP',
          actorId: appId,
          eventType: 'CHALLENGE_CREATED',
          resourceType: 'auth_challenge',
          resourceId: challengeId,
          outcome: 'SUCCESS',
          metadata: { userId: membership.userId, numberMatching: Boolean(generatedMatch) },
        });

        return { challenge: inserted, pushTargets: activeDevices, matchNumber: generatedMatch };
      },
    );

    // Fire opaque wake-up pushes (NEVER include matchNumber!)
    for (const target of pushTargets) {
      if (target.pushTokenEnc && target.pushTokenNonce) {
        try {
          const pushToken = decryptAes256Gcm(
            this.config.envelopeMasterKey,
            target.pushTokenNonce,
            target.pushTokenEnc,
            Buffer.from(`${tenantId}|${target.id}|push_token`, 'utf8'),
          ).toString('utf8');
          await this.pushDispatcher.sendWakeup({
            provider: target.pushProvider as 'FCM' | 'APNS',
            pushToken,
            challengeId: challenge.id,
          });
        } catch {
          // Non-fatal: device can still pull pending challenge directly
        }
      }
    }

    // `matchNumber` returned EXCLUSIVELY to the originating RP login screen!
    return {
      challengeId: challenge.id,
      status: challenge.status,
      matchNumber,
      expiresAt: challenge.expiresAt.toISOString(),
    };
  }

  async listPendingForDevice(tenantId: string, deviceId: string) {
    const now = new Date();
    return this.db.withTenantContext(tenantId, async (tx) => {
      const [dev] = await tx
        .select({ userId: devices.userId, status: devices.status })
        .from(devices)
        .where(and(eq(devices.tenantId, tenantId), eq(devices.id, deviceId)))
        .limit(1);
      if (!dev || dev.status !== 'ACTIVE') {
        throw new UnauthorizedException('Device not active');
      }

      const rows = await tx
        .select({
          challengeId: authChallenges.id,
          appName: applications.name,
          actionLabel: authChallenges.actionLabel,
          contextIpCoarse: authChallenges.contextIpCoarse,
          contextGeo: authChallenges.contextGeo,
          contextUaSummary: authChallenges.contextUaSummary,
          matchNumber: authChallenges.matchNumber,
          expiresAt: authChallenges.expiresAt,
          createdAt: authChallenges.createdAt,
        })
        .from(authChallenges)
        .innerJoin(applications, eq(applications.id, authChallenges.appId))
        .where(
          and(
            eq(authChallenges.tenantId, tenantId),
            eq(authChallenges.userId, dev.userId),
            eq(authChallenges.status, 'PENDING'),
            gt(authChallenges.expiresAt, now),
          ),
        )
        .orderBy(desc(authChallenges.createdAt));

      // STRICT INVARIANT: NEVER expose `matchNumber` to device — only its digit length!
      return rows.map((r) => ({
        challengeId: r.challengeId,
        rpName: r.appName,
        actionLabel: r.actionLabel,
        contextIpCoarse: r.contextIpCoarse,
        contextGeo: r.contextGeo,
        contextUaSummary: r.contextUaSummary,
        matchLength: r.matchNumber ? r.matchNumber.length : 0,
        expiresAt: r.expiresAt.toISOString(),
        issuedAtSeconds: Math.floor(r.createdAt.getTime() / 1000),
      }));
    });
  }

  async getChallenge(tenantId: string, role: string, actorSub: string, challengeId: string) {
    return this.db.withTenantContext(tenantId, async (tx) => {
      const [row] = await tx
        .select({
          id: authChallenges.id,
          appId: authChallenges.appId,
          userId: authChallenges.userId,
          appName: applications.name,
          actionLabel: authChallenges.actionLabel,
          contextIpCoarse: authChallenges.contextIpCoarse,
          contextGeo: authChallenges.contextGeo,
          contextUaSummary: authChallenges.contextUaSummary,
          nonce: authChallenges.nonce,
          matchNumber: authChallenges.matchNumber,
          status: authChallenges.status,
          expiresAt: authChallenges.expiresAt,
          resolvedAt: authChallenges.resolvedAt,
          createdAt: authChallenges.createdAt,
        })
        .from(authChallenges)
        .innerJoin(applications, eq(applications.id, authChallenges.appId))
        .where(and(eq(authChallenges.tenantId, tenantId), eq(authChallenges.id, challengeId)))
        .limit(1);

      if (!row) {
        throw new NotFoundException('Challenge not found');
      }

      if (role === 'RP_APP') {
        if (row.appId !== actorSub) {
          throw new NotFoundException('Challenge not found');
        }
        return {
          challengeId: row.id,
          status: row.status === 'PENDING' && row.expiresAt.getTime() <= Date.now() ? 'EXPIRED' : row.status,
          expiresAt: row.expiresAt.toISOString(),
          resolvedAt: row.resolvedAt?.toISOString() ?? null,
        };
      }

      // DEVICE view: verify ownership via user_id & STRICTLY OMIT `matchNumber`!
      const [dev] = await tx
        .select({ userId: devices.userId, status: devices.status })
        .from(devices)
        .where(and(eq(devices.tenantId, tenantId), eq(devices.id, actorSub)))
        .limit(1);
      if (!dev || dev.status !== 'ACTIVE' || dev.userId !== row.userId) {
        throw new NotFoundException('Challenge not found');
      }

      return {
        challengeId: row.id,
        rpName: row.appName,
        actionLabel: row.actionLabel,
        nonceBase64Url: row.nonce.toString('base64url'),
        contextIpCoarse: row.contextIpCoarse,
        contextGeo: row.contextGeo,
        contextUaSummary: row.contextUaSummary,
        matchLength: row.matchNumber ? row.matchNumber.length : 0,
        status: row.status === 'PENDING' && row.expiresAt.getTime() <= Date.now() ? 'EXPIRED' : row.status,
        issuedAtSeconds: Math.floor(row.createdAt.getTime() / 1000),
        expiresAt: row.expiresAt.toISOString(),
      };
    });
  }

  async respondToChallenge(
    tenantId: string,
    deviceId: string,
    challengeId: string,
    input: z.infer<typeof respondChallengeSchema>,
    nowSeconds = Math.floor(Date.now() / 1000),
  ) {
    if (Math.abs(nowSeconds - input.clientSignedAtSeconds) > 120) {
      throw new BadRequestException('Client signing timestamp drift exceeds 120 seconds');
    }
    const nowDate = new Date(nowSeconds * 1000);
    const sigBytes = Buffer.from(input.signatureBase64Url, 'base64url');

    const outcome = await this.db.withTenantContext(tenantId, async (tx) => {
      const [dev] = await tx
        .select({ id: devices.id, userId: devices.userId, status: devices.status })
        .from(devices)
        .where(and(eq(devices.tenantId, tenantId), eq(devices.id, deviceId)))
        .limit(1);
      if (!dev || dev.status !== 'ACTIVE') {
        throw new UnauthorizedException('Device is not active');
      }

      const [key] = await tx
        .select({ id: deviceKeys.id, spki: deviceKeys.publicKeySpki })
        .from(deviceKeys)
        .where(
          and(
            eq(deviceKeys.tenantId, tenantId),
            eq(deviceKeys.deviceId, deviceId),
            eq(deviceKeys.id, input.kid),
            eq(deviceKeys.status, 'ACTIVE'),
          ),
        )
        .limit(1);
      if (!key) {
        throw new UnauthorizedException('Active signing key not found for this device');
      }

      const [ch] = await tx
        .select()
        .from(authChallenges)
        .where(
          and(
            eq(authChallenges.tenantId, tenantId),
            eq(authChallenges.id, challengeId),
            eq(authChallenges.userId, dev.userId),
          ),
        )
        .limit(1);
      if (!ch) {
        throw new NotFoundException('Challenge not found');
      }
      if (ch.status !== 'PENDING') {
        throw new ConflictException(`Challenge already resolved (${ch.status})`);
      }
      if (ch.expiresAt.getTime() <= nowDate.getTime()) {
        await tx
          .update(authChallenges)
          .set({ status: 'EXPIRED', resolvedAt: nowDate })
          .where(and(eq(authChallenges.id, ch.id), eq(authChallenges.status, 'PENDING')));
        throw new ConflictException('Challenge has expired');
      }

      // Reconstruct canonical payload EXCLUSIVELY from server-stored attributes
      const serverIssuedAtSeconds = Math.floor(ch.createdAt.getTime() / 1000);
      const canonical = buildChallengeCanonicalMessage({
        tenantId,
        appId: ch.appId,
        challengeId: ch.id,
        deviceId,
        kid: key.id,
        nonceBase64Url: ch.nonce.toString('base64url'),
        decision: input.decision,
        matchNumber: input.matchNumber,
        serverIssuedAtSeconds,
        clientSignedAtSeconds: input.clientSignedAtSeconds,
      });

      if (!verifyEs256Signature(key.spki, canonical, sigBytes, 'auto')) {
        throw new UnauthorizedException('ES256 decision signature verification failed');
      }

      // Constant-time Number Matching verification on APPROVE
      if (input.decision === 'APPROVE' && ch.matchNumber !== null) {
        if (!constantTimeEqual(input.matchNumber, ch.matchNumber)) {
          const nextAttempts = ch.failedAttempts + 1;
          const locked = nextAttempts >= ch.maxAttempts;
          await tx
            .update(authChallenges)
            .set({
              failedAttempts: nextAttempts,
              ...(locked ? { status: 'FAILED_LOCKED', resolvedAt: nowDate } : {}),
            })
            .where(and(eq(authChallenges.id, ch.id), eq(authChallenges.status, 'PENDING')));

          await this.audit.appendInTransaction(tx, {
            tenantId,
            actorType: 'DEVICE',
            actorId: deviceId,
            eventType: locked ? 'CHALLENGE_FAILED_LOCKED' : 'CHALLENGE_MATCH_FAILED',
            resourceType: 'auth_challenge',
            resourceId: ch.id,
            outcome: 'DENIED',
            metadata: { failedAttempts: nextAttempts, locked },
          });

          return {
            matchFailed: true as const,
            locked,
            attemptsRemaining: Math.max(0, ch.maxAttempts - nextAttempts),
            appId: ch.appId,
            challengeId: ch.id,
            status: locked ? 'FAILED_LOCKED' : 'PENDING',
            userId: dev.userId,
          };
        }
      }

      const finalStatus =
        input.decision === 'APPROVE'
          ? 'APPROVED'
          : input.decision === 'DENY'
            ? 'DENIED'
            : 'REPORTED_SUSPICIOUS';

      // Atomic single-use transition (prevents concurrent replay races)
      const updated = await tx
        .update(authChallenges)
        .set({
          status: finalStatus,
          targetDeviceId: deviceId,
          approvedKeyId: key.id,
          responseSignature: sigBytes,
          resolvedAt: nowDate,
        })
        .where(
          and(
            eq(authChallenges.id, ch.id),
            eq(authChallenges.status, 'PENDING'),
            gt(authChallenges.expiresAt, nowDate),
          ),
        )
        .returning({ id: authChallenges.id });

      if (updated.length !== 1) {
        throw new ConflictException('Challenge replay rejected — already resolved or expired');
      }

      await this.audit.appendInTransaction(tx, {
        tenantId,
        actorType: 'DEVICE',
        actorId: deviceId,
        eventType: `CHALLENGE_${finalStatus}`,
        resourceType: 'auth_challenge',
        resourceId: ch.id,
        outcome: finalStatus === 'APPROVED' ? 'SUCCESS' : 'DENIED',
        metadata: { kid: key.id },
      });

      return {
        matchFailed: false as const,
        locked: false,
        attemptsRemaining: 0,
        appId: ch.appId,
        challengeId: ch.id,
        status: finalStatus,
        userId: dev.userId,
      };
    });

    if (outcome.status === 'REPORTED_SUSPICIOUS') {
      await this.rateLimiter.setCooldownFlag(`t:${tenantId}:u:${outcome.userId}:suspicious`, 900);
    }

    if (outcome.status !== 'PENDING') {
      await this.webhookService.recordAndDeliver(tenantId, outcome.appId, outcome.challengeId, {
        event: 'challenge.resolved',
        tenant_id: tenantId,
        app_id: outcome.appId,
        challenge_id: outcome.challengeId,
        status: outcome.status,
        resolved_at: nowDate.toISOString(),
      });
    }

    if (outcome.matchFailed) {
      throw new BadRequestException({
        error: outcome.locked ? 'FAILED_LOCKED' : 'MATCH_FAILED',
        attemptsRemaining: outcome.attemptsRemaining,
      });
    }

    return {
      challengeId: outcome.challengeId,
      status: outcome.status,
      resolvedAt: nowDate.toISOString(),
    };
  }
}

@ApiTags('Push Authentication & Number Matching')
@ApiBearerAuth()
@Controller('api/v1/challenges')
@UseGuards(PushAuthGuard, RolesGuard)
export class ChallengesController {
  constructor(private readonly challenges: ChallengesService) {}

  @Post()
  @HttpCode(HttpStatus.CREATED)
  @Roles('RP_APP', 'ADMIN')
  @ApiOperation({
    summary: 'Initiate a Push Auth challenge (returns matchNumber exclusively to originating RP)',
  })
  create(@Req() req: AuthenticatedRequest, @Body() body: unknown) {
    const parsed = createChallengeSchema.safeParse(body);
    if (!parsed.success) throw new BadRequestException(parsed.error.flatten());
    return this.challenges.createChallenge(req.authClaims!.tid!, req.authClaims!.sub, parsed.data);
  }

  @Get('pending')
  @Roles('DEVICE')
  @ApiOperation({ summary: 'List active pending challenges for device (matchNumber strictly omitted)' })
  listPending(@Req() req: AuthenticatedRequest) {
    return this.challenges.listPendingForDevice(req.authClaims!.tid!, req.authClaims!.sub);
  }

  @Get(':id')
  @Roles('DEVICE', 'RP_APP', 'ADMIN')
  @ApiOperation({ summary: 'Fetch challenge details (DEVICE never receives matchNumber)' })
  getOne(@Req() req: AuthenticatedRequest, @Param('id') id: string) {
    return this.challenges.getChallenge(
      req.authClaims!.tid!,
      req.authClaims!.role ?? '',
      req.authClaims!.sub,
      id,
    );
  }

  @Post(':id/respond')
  @HttpCode(HttpStatus.OK)
  @Roles('DEVICE')
  @ApiOperation({
    summary: 'Submit ES256-signed APPROVE/DENY/REPORT_SUSPICIOUS decision with constant-time number match',
  })
  respond(@Req() req: AuthenticatedRequest, @Param('id') id: string, @Body() body: unknown) {
    const parsed = respondChallengeSchema.safeParse(body);
    if (!parsed.success) throw new BadRequestException(parsed.error.flatten());
    return this.challenges.respondToChallenge(
      req.authClaims!.tid!,
      req.authClaims!.sub,
      id,
      parsed.data,
    );
  }
}
