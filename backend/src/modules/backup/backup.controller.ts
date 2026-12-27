import {
  BadRequestException,
  Body,
  Controller,
  Delete,
  Get,
  Headers,
  HttpCode,
  HttpStatus,
  Inject,
  Injectable,
  NotFoundException,
  PayloadTooLargeException,
  PreconditionFailedException,
  Put,
  Req,
  Res,
  UseGuards,
} from '@nestjs/common';
import { ApiBearerAuth, ApiHeader, ApiOperation, ApiTags } from '@nestjs/swagger';
import { eq } from 'drizzle-orm';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { AuthenticatedRequest, BackupAuthGuard } from '../../common/auth.guard';
import { APP_CONFIG, AppConfig } from '../../common/config';
import { sha256 } from '../../common/crypto-utils';
import { DbService } from '../../database/db.service';
import { backupAccounts, vaultSnapshots } from '../../database/schema';

/**
 * Strict Zero-Knowledge E2EE Backup Envelope Schema (ADR-003, ADR-006).
 * `.strict()` rejects ANY unexpected plaintext field (such as `secret`, `issuer`, `otp`, `passphrase`).
 */
const passphraseSlotSchema = z
  .object({
    slot_id: z.literal('passphrase-v1'),
    kdf: z.enum(['argon2id', 'pbkdf2-hmac-sha256']),
    m_kib: z.number().int().min(8192).max(262144).optional(),
    t: z.number().int().min(1).max(10).optional(),
    p: z.number().int().min(1).max(8).optional(),
    iterations: z.number().int().min(600000).max(5000000).optional(),
    salt_b64: z.string().min(16).max(128),
    nonce_b64: z.string().min(16).max(64),
    wrapped_vmk_b64: z.string().min(40).max(256),
  })
  .strict();

const recoverySlotSchema = z
  .object({
    slot_id: z.literal('recovery-key-v1'),
    kdf: z.literal('hkdf-sha256'),
    nonce_b64: z.string().min(16).max(64),
    wrapped_vmk_b64: z.string().min(40).max(256),
  })
  .strict();

export const backupEnvelopeSchema = z
  .object({
    format: z.literal('secureauth-backup'),
    version: z.literal(1),
    backup_id: z.string().uuid(),
    revision: z.number().int().min(1),
    cipher: z.literal('AES-256-GCM'),
    snapshot_salt_b64: z.string().min(20).max(128),
    snapshot_nonce_b64: z.string().min(16).max(64),
    key_slots: z.tuple([passphraseSlotSchema, recoverySlotSchema]),
    ciphertext_b64: z.string().min(20),
  })
  .strict();

export type BackupEnvelopeDto = z.infer<typeof backupEnvelopeSchema>;

/**
 * Isolated E2EE Backup Storage Service (ADR-006).
 * Server NEVER inspects or possesses passphrase, recovery key, VMK, or OTP secrets.
 */
@Injectable()
export class BackupService {
  constructor(
    private readonly db: DbService,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  validateEnvelopePayload(raw: unknown): { dto: BackupEnvelopeDto; serialized: Buffer; digest: Buffer } {
    const parsed = backupEnvelopeSchema.safeParse(raw);
    if (!parsed.success) {
      throw new BadRequestException(
        'Invalid E2EE backup envelope. Plaintext secret fields are strictly prohibited.',
      );
    }
    const serialized = Buffer.from(JSON.stringify(parsed.data), 'utf8');
    if (serialized.length > this.config.backupMaxBytes) {
      throw new PayloadTooLargeException(
        `Backup envelope exceeds maximum allowed size (${this.config.backupMaxBytes} bytes)`,
      );
    }
    return { dto: parsed.data, serialized, digest: sha256(serialized) };
  }

  /**
   * Checks optimistic concurrency `If-Match` revision guard.
   */
  verifyIfMatch(currentRevision: number | null, ifMatchHeader: string | undefined): void {
    if (currentRevision === null) {
      if (ifMatchHeader && ifMatchHeader !== '"0"' && ifMatchHeader !== '0') {
        throw new PreconditionFailedException('Backup does not exist yet; use If-Match: "0" or omit');
      }
      return;
    }
    if (!ifMatchHeader) {
      throw new PreconditionFailedException('If-Match header with expected revision is required');
    }
    const normalized = ifMatchHeader.replace(/^W\//, '').replace(/^"|"$/g, '').trim();
    if (normalized !== String(currentRevision)) {
      throw new PreconditionFailedException(
        `Backup revision conflict: expected "${currentRevision}", received "${normalized}"`,
      );
    }
  }

  async putBackup(authSubject: string, rawBody: unknown, ifMatchHeader: string | undefined) {
    const { dto, serialized, digest } = this.validateEnvelopePayload(rawBody);
    const subjectHash = sha256(`backup-sub:${authSubject}`);

    return this.db.withBackupScope(async (tx) => {
      let [account] = await tx
        .select()
        .from(backupAccounts)
        .where(eq(backupAccounts.authSubjectHash, subjectHash))
        .limit(1);

      if (!account) {
        const accountId = randomUUID();
        [account] = await tx
          .insert(backupAccounts)
          .values({ id: accountId, authSubjectHash: subjectHash })
          .returning();
      }

      const [existing] = await tx
        .select()
        .from(vaultSnapshots)
        .where(eq(vaultSnapshots.backupAccountId, account.id))
        .limit(1);

      this.verifyIfMatch(existing?.revision ?? null, ifMatchHeader);

      const expectedNextRev = (existing?.revision ?? 0) + 1;
      if (dto.revision !== expectedNextRev) {
        throw new PreconditionFailedException(
          `Envelope revision (${dto.revision}) must equal ${expectedNextRev}`,
        );
      }

      if (serialized.length > account.quotaBytes) {
        throw new PayloadTooLargeException('Backup exceeds account quota');
      }

      const storageKey = `${account.id}/${dto.backup_id}/rev-${dto.revision}.json`;
      await this.writeBlob(storageKey, serialized);
      const now = new Date();

      if (existing) {
        await tx
          .update(vaultSnapshots)
          .set({
            revision: dto.revision,
            objectStorageKey: storageKey,
            ciphertextSizeBytes: serialized.length,
            ciphertextSha256: digest,
            clientUpdatedAt: now,
            updatedAt: now,
          })
          .where(eq(vaultSnapshots.backupId, existing.backupId));
      } else {
        await tx.insert(vaultSnapshots).values({
          backupId: dto.backup_id,
          backupAccountId: account.id,
          revision: dto.revision,
          envelopeVersion: dto.version,
          objectStorageKey: storageKey,
          ciphertextSizeBytes: serialized.length,
          ciphertextSha256: digest,
          clientUpdatedAt: now,
        });
      }

      return {
        backupId: dto.backup_id,
        revision: dto.revision,
        sizeBytes: serialized.length,
        sha256Hex: digest.toString('hex'),
        etag: `"${dto.revision}"`,
      };
    });
  }

  async getBackup(authSubject: string) {
    const subjectHash = sha256(`backup-sub:${authSubject}`);
    return this.db.withBackupScope(async (tx) => {
      const [account] = await tx
        .select()
        .from(backupAccounts)
        .where(eq(backupAccounts.authSubjectHash, subjectHash))
        .limit(1);
      if (!account) {
        throw new NotFoundException('No E2EE backup found for this account');
      }
      const [snapshot] = await tx
        .select()
        .from(vaultSnapshots)
        .where(eq(vaultSnapshots.backupAccountId, account.id))
        .limit(1);
      if (!snapshot) {
        throw new NotFoundException('No E2EE backup snapshot found');
      }
      const blob = await this.readBlob(snapshot.objectStorageKey);
      return {
        revision: snapshot.revision,
        etag: `"${snapshot.revision}"`,
        envelope: JSON.parse(blob.toString('utf8')) as BackupEnvelopeDto,
      };
    });
  }

  async deleteBackup(authSubject: string) {
    const subjectHash = sha256(`backup-sub:${authSubject}`);
    return this.db.withBackupScope(async (tx) => {
      const [account] = await tx
        .select()
        .from(backupAccounts)
        .where(eq(backupAccounts.authSubjectHash, subjectHash))
        .limit(1);
      if (!account) {
        return { deleted: false };
      }
      const snapshots = await tx
        .select()
        .from(vaultSnapshots)
        .where(eq(vaultSnapshots.backupAccountId, account.id));
      await tx.delete(backupAccounts).where(eq(backupAccounts.id, account.id));
      for (const s of snapshots) {
        await this.deleteBlob(s.objectStorageKey);
      }
      return { deleted: true, purgedSnapshots: snapshots.length };
    });
  }

  private resolveSafeBlobPath(key: string): string {
    const root = path.resolve(this.config.backupStorageDir);
    const full = path.resolve(root, key);
    if (!full.startsWith(`${root}${path.sep}`)) {
      throw new BadRequestException('Invalid storage key path');
    }
    return full;
  }

  private async writeBlob(key: string, data: Buffer): Promise<void> {
    const fullPath = this.resolveSafeBlobPath(key);
    await fs.mkdir(path.dirname(fullPath), { recursive: true, mode: 0o700 });
    await fs.writeFile(fullPath, data, { mode: 0o600 });
  }

  private async readBlob(key: string): Promise<Buffer> {
    return fs.readFile(this.resolveSafeBlobPath(key));
  }

  private async deleteBlob(key: string): Promise<void> {
    await fs.rm(this.resolveSafeBlobPath(key), { force: true });
  }
}

@ApiTags('E2EE Cloud Backup (Zero-Knowledge, Isolated Audience)')
@ApiBearerAuth()
@Controller('api/v1/backup')
@UseGuards(BackupAuthGuard)
export class BackupController {
  constructor(private readonly backupService: BackupService) {}

  @Put()
  @HttpCode(HttpStatus.OK)
  @ApiHeader({
    name: 'If-Match',
    required: false,
    description: 'Expected current revision (e.g. "0" for initial upload, "1" for update)',
  })
  @ApiOperation({ summary: 'Upload an opaque client-encrypted E2EE backup envelope' })
  async put(
    @Req() req: AuthenticatedRequest,
    @Headers('if-match') ifMatch: string | undefined,
    @Body() body: unknown,
    @Res({ passthrough: true }) res: { header: (k: string, v: string) => void },
  ) {
    const result = await this.backupService.putBackup(req.authClaims!.sub, body, ifMatch);
    res.header('ETag', result.etag);
    return result;
  }

  @Get()
  @ApiOperation({ summary: 'Download the latest opaque E2EE backup envelope' })
  async get(
    @Req() req: AuthenticatedRequest,
    @Res({ passthrough: true }) res: { header: (k: string, v: string) => void },
  ) {
    const result = await this.backupService.getBackup(req.authClaims!.sub);
    res.header('ETag', result.etag);
    return result.envelope;
  }

  @Delete()
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Permanently hard-delete the backup account and encrypted snapshots' })
  async remove(@Req() req: AuthenticatedRequest) {
    return this.backupService.deleteBackup(req.authClaims!.sub);
  }
}
