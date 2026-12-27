import {
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  NotFoundException,
  Param,
  Query,
  Req,
  UseGuards,
} from '@nestjs/common';
import { ApiBearerAuth, ApiOperation, ApiTags } from '@nestjs/swagger';
import { and, asc, desc, eq } from 'drizzle-orm';
import { AuthenticatedRequest, PushAuthGuard, Roles, RolesGuard } from '../../common/auth.guard';
import { DbService } from '../../database/db.service';
import {
  auditEvents,
  deviceKeys,
  devices,
  tenantMemberships,
  users,
} from '../../database/schema';
import { AuditService } from './audit.service';

@ApiTags('Audit & Privacy (GDPR)')
@ApiBearerAuth()
@Controller('api/v1')
@UseGuards(PushAuthGuard, RolesGuard)
export class AuditController {
  constructor(
    private readonly db: DbService,
    private readonly audit: AuditService,
  ) {}

  @Get('audit')
  @Roles('ADMIN', 'AUDITOR')
  @ApiOperation({ summary: 'Query append-only hash-chained audit events for current tenant' })
  async listEvents(@Req() req: AuthenticatedRequest, @Query('limit') limitStr?: string) {
    const limit = Math.min(Math.max(Number(limitStr ?? 50) || 50, 1), 200);
    const tenantId = req.authClaims!.tid!;
    return this.db.withTenantContext(tenantId, async (tx) => {
      const rows = await tx
        .select({
          eventUuid: auditEvents.eventUuid,
          actorType: auditEvents.actorType,
          actorId: auditEvents.actorId,
          eventType: auditEvents.eventType,
          resourceType: auditEvents.resourceType,
          resourceId: auditEvents.resourceId,
          outcome: auditEvents.outcome,
          metadata: auditEvents.metadataJson,
          occurredAt: auditEvents.occurredAt,
        })
        .from(auditEvents)
        .where(eq(auditEvents.tenantId, tenantId))
        .orderBy(desc(auditEvents.id))
        .limit(limit);
      return rows.map((r) => ({ ...r, occurredAt: r.occurredAt.toISOString() }));
    });
  }

  @Get('audit/verify')
  @Roles('ADMIN', 'AUDITOR')
  @ApiOperation({ summary: 'Verify cryptographic SHA-256 hash-chain integrity across tenant audit log' })
  async verifyTenantChain(@Req() req: AuthenticatedRequest) {
    const tenantId = req.authClaims!.tid!;
    return this.db.withTenantContext(tenantId, async (tx) => {
      const rows = await tx
        .select()
        .from(auditEvents)
        .where(eq(auditEvents.tenantId, tenantId))
        .orderBy(asc(auditEvents.id));
      return this.audit.verifyChain(rows);
    });
  }

  @Delete('users/:id/gdpr-erase')
  @HttpCode(HttpStatus.OK)
  @Roles('ADMIN')
  @ApiOperation({
    summary: 'GDPR erasure: revoke devices/keys and strip PII while preserving audit chain integrity',
  })
  async gdprEraseUser(@Req() req: AuthenticatedRequest, @Param('id') userId: string) {
    const tenantId = req.authClaims!.tid!;
    const now = new Date();
    return this.db.withTenantContext(tenantId, async (tx) => {
      const [membership] = await tx
        .select({ id: tenantMemberships.id })
        .from(tenantMemberships)
        .where(and(eq(tenantMemberships.tenantId, tenantId), eq(tenantMemberships.userId, userId)))
        .limit(1);

      if (!membership) {
        throw new NotFoundException('User membership not found in tenant');
      }

      const userDevices = await tx
        .select({ id: devices.id })
        .from(devices)
        .where(and(eq(devices.tenantId, tenantId), eq(devices.userId, userId)));

      for (const dev of userDevices) {
        await tx
          .update(devices)
          .set({ status: 'REVOKED', pushTokenEnc: null, pushTokenNonce: null, revokedAt: now, revokedReason: 'GDPR_ERASURE' })
          .where(and(eq(devices.tenantId, tenantId), eq(devices.id, dev.id)));
        await tx
          .update(deviceKeys)
          .set({ status: 'REVOKED', revokedAt: now })
          .where(and(eq(deviceKeys.tenantId, tenantId), eq(deviceKeys.deviceId, dev.id)));
      }

      await tx
        .update(tenantMemberships)
        .set({ status: 'DELETED', externalUserRef: `erased-${userId}` })
        .where(and(eq(tenantMemberships.tenantId, tenantId), eq(tenantMemberships.userId, userId)));

      await tx
        .update(users)
        .set({ status: 'DELETED', emailHash: null, displayHandle: null, deletedAt: now, updatedAt: now })
        .where(eq(users.id, userId));

      await this.audit.appendInTransaction(tx, {
        tenantId,
        actorType: 'ADMIN',
        actorId: req.authClaims!.sub,
        eventType: 'USER_GDPR_ERASED',
        resourceType: 'user',
        resourceId: userId,
        outcome: 'SUCCESS',
        metadata: { revokedDevices: userDevices.length },
      });

      return { erased: true, userId, revokedDevices: userDevices.length, erasedAt: now.toISOString() };
    });
  }
}
