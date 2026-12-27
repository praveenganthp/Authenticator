import {
  BadRequestException,
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Inject,
  Injectable,
  Param,
  Post,
  Req,
  UseGuards,
} from '@nestjs/common';
import { ApiBearerAuth, ApiOperation, ApiTags } from '@nestjs/swagger';
import { eq } from 'drizzle-orm';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import {
  AuthenticatedRequest,
  PlatformAdminGuard,
  PushAuthGuard,
  Roles,
  RolesGuard,
} from '../../common/auth.guard';
import { APP_CONFIG, AppConfig } from '../../common/config';
import {
  encryptAes256Gcm,
  generateTokenBase64Url,
  sha256,
  validateWebhookUrl,
} from '../../common/crypto-utils';
import { DbService } from '../../database/db.service';
import { applications, tenants } from '../../database/schema';
import { AuditService } from '../audit/audit.service';

const createTenantSchema = z.object({
  slug: z.string().regex(/^[a-z0-9][a-z0-9-]{2,62}$/),
  displayName: z.string().min(2).max(120),
  requireNumberMatching: z.boolean().optional().default(true),
  matchDigits: z.union([z.literal(2), z.literal(3)]).optional().default(2),
  challengeTtlSeconds: z.number().int().min(30).max(120).optional().default(60),
  maxMatchAttempts: z.number().int().min(1).max(5).optional().default(3),
  requireHwAttestation: z.boolean().optional().default(false),
});

const createAppSchema = z.object({
  name: z.string().min(2).max(120),
  webhookUrl: z.string().url().optional(),
});

@Injectable()
export class TenantsService {
  constructor(
    private readonly db: DbService,
    private readonly audit: AuditService,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  async createTenant(input: z.infer<typeof createTenantSchema>) {
    const id = randomUUID();
    await this.db.withTenantContext(id, async (tx) => {
      await tx.insert(tenants).values({
        id,
        slug: input.slug,
        displayName: input.displayName,
        requireNumberMatching: input.requireNumberMatching,
        matchDigits: input.matchDigits,
        challengeTtlSeconds: input.challengeTtlSeconds,
        maxMatchAttempts: input.maxMatchAttempts,
        requireHwAttestation: input.requireHwAttestation,
      });
      await this.audit.appendInTransaction(tx, {
        tenantId: id,
        actorType: 'ADMIN',
        actorId: null,
        eventType: 'TENANT_CREATED',
        resourceType: 'tenant',
        resourceId: id,
        outcome: 'SUCCESS',
        metadata: { slug: input.slug, matchDigits: input.matchDigits },
      });
    });
    return {
      id,
      slug: input.slug,
      displayName: input.displayName,
      requireNumberMatching: input.requireNumberMatching,
      matchDigits: input.matchDigits,
      challengeTtlSeconds: input.challengeTtlSeconds,
    };
  }

  async getTenant(tenantId: string) {
    return this.db.withTenantContext(tenantId, async (tx) => {
      const [row] = await tx.select().from(tenants).where(eq(tenants.id, tenantId)).limit(1);
      return row ?? null;
    });
  }

  async registerApplication(
    tenantId: string,
    actorId: string | null,
    input: z.infer<typeof createAppSchema>,
  ) {
    if (input.webhookUrl) {
      try {
        validateWebhookUrl(input.webhookUrl);
      } catch (err) {
        throw new BadRequestException(err instanceof Error ? err.message : 'Invalid webhook URL');
      }
    }
    const appId = randomUUID();
    const clientId = `sa_app_${generateTokenBase64Url(12)}`;
    const clientSecret = `sa_sec_${generateTokenBase64Url(32)}`;
    const clientSecretHash = sha256(clientSecret).toString('hex');

    let webhookSecret: string | undefined;
    let webhookSecretEnc: Buffer | undefined;
    let webhookSecretNonce: Buffer | undefined;
    if (input.webhookUrl) {
      webhookSecret = `whsec_${generateTokenBase64Url(32)}`;
      const sealed = encryptAes256Gcm(
        this.config.envelopeMasterKey,
        Buffer.from(webhookSecret, 'utf8'),
        Buffer.from(`${tenantId}|${appId}|webhook_secret`, 'utf8'),
      );
      webhookSecretEnc = sealed.ciphertext;
      webhookSecretNonce = sealed.nonce;
    }

    await this.db.withTenantContext(tenantId, async (tx) => {
      await tx.insert(applications).values({
        id: appId,
        tenantId,
        name: input.name,
        clientId,
        clientSecretHash,
        webhookUrl: input.webhookUrl ?? null,
        webhookSecretEnc: webhookSecretEnc ?? null,
        webhookSecretNonce: webhookSecretNonce ?? null,
      });
      await this.audit.appendInTransaction(tx, {
        tenantId,
        actorType: 'ADMIN',
        actorId,
        eventType: 'APPLICATION_REGISTERED',
        resourceType: 'application',
        resourceId: appId,
        outcome: 'SUCCESS',
        metadata: { name: input.name, hasWebhook: Boolean(input.webhookUrl) },
      });
    });

    // Returned ONCE at creation time; only hash/envelope stored at rest.
    return {
      id: appId,
      tenantId,
      name: input.name,
      clientId,
      clientSecret,
      webhookUrl: input.webhookUrl ?? null,
      webhookSecret: webhookSecret ?? null,
    };
  }

  async listApplications(tenantId: string) {
    return this.db.withTenantContext(tenantId, async (tx) =>
      tx
        .select({
          id: applications.id,
          name: applications.name,
          clientId: applications.clientId,
          webhookUrl: applications.webhookUrl,
          status: applications.status,
          createdAt: applications.createdAt,
        })
        .from(applications)
        .where(eq(applications.tenantId, tenantId)),
    );
  }
}

@ApiTags('Tenants & Applications')
@Controller('api/v1')
export class TenantsController {
  constructor(private readonly tenantsService: TenantsService) {}

  @Post('tenants')
  @HttpCode(HttpStatus.CREATED)
  @UseGuards(PlatformAdminGuard)
  @ApiOperation({
    summary: 'Bootstrap a new Push Auth tenant (requires X-Platform-Admin-Key)',
  })
  createTenant(@Body() body: unknown) {
    const parsed = createTenantSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.flatten());
    }
    return this.tenantsService.createTenant(parsed.data);
  }

  @Get('tenants/current')
  @ApiBearerAuth()
  @UseGuards(PushAuthGuard, RolesGuard)
  @Roles('ADMIN', 'AUDITOR', 'RP_APP')
  @ApiOperation({ summary: 'Fetch the authenticated tenant configuration (RLS-scoped)' })
  getCurrent(@Req() req: AuthenticatedRequest) {
    return this.tenantsService.getTenant(req.authClaims!.tid!);
  }

  @Post('applications')
  @HttpCode(HttpStatus.CREATED)
  @ApiBearerAuth()
  @UseGuards(PushAuthGuard, RolesGuard)
  @Roles('ADMIN')
  @ApiOperation({ summary: 'Register an integrated Relying Party application with SSRF-validated webhook URL' })
  registerApp(@Req() req: AuthenticatedRequest, @Body() body: unknown) {
    const parsed = createAppSchema.safeParse(body);
    if (!parsed.success) {
      throw new BadRequestException(parsed.error.flatten());
    }
    return this.tenantsService.registerApplication(req.authClaims!.tid!, req.authClaims!.sub, parsed.data);
  }

  @Get('applications')
  @ApiBearerAuth()
  @UseGuards(PushAuthGuard, RolesGuard)
  @Roles('ADMIN', 'AUDITOR')
  @ApiOperation({ summary: 'List integrated RP applications inside the current tenant (RLS-scoped)' })
  listApps(@Req() req: AuthenticatedRequest) {
    return this.tenantsService.listApplications(req.authClaims!.tid!);
  }

  @Get('applications/:id')
  @ApiBearerAuth()
  @UseGuards(PushAuthGuard, RolesGuard)
  @Roles('ADMIN', 'AUDITOR')
  @ApiOperation({ summary: 'Get application metadata by ID inside the current tenant' })
  async getApp(@Req() req: AuthenticatedRequest, @Param('id') id: string) {
    const list = await this.tenantsService.listApplications(req.authClaims!.tid!);
    return list.find((a) => a.id === id) ?? null;
  }
}
