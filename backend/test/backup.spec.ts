import {
  BadRequestException,
  ExecutionContext,
  ForbiddenException,
  PayloadTooLargeException,
  PreconditionFailedException,
} from '@nestjs/common';
import { randomBytes } from 'node:crypto';
import { BackupAuthGuard, PushAuthGuard } from '../src/common/auth.guard';
import { AppConfig } from '../src/common/config';
import { signScopedToken } from '../src/common/crypto-utils';
import { DbService } from '../src/database/db.service';
import { BackupService } from '../src/modules/backup/backup.controller';
import { BackupStorageService } from '../src/modules/backup/storage-adapter';

function makeConfig(): AppConfig {
  return {
    nodeEnv: 'test',
    port: 3000,
    host: '127.0.0.1',
    authIssuer: 'secureauth-api',
    pushAudience: 'secureauth-push',
    backupAudience: 'secureauth-backup',
    tokenSigningSecret: randomBytes(32),
    envelopeMasterKey: randomBytes(32),
    redisUrl: undefined,
    redisKeyPrefix: 'sa:test',
    backupStorageDir: '/tmp/secureauth-test-blobs',
    backupMaxBytes: 10 * 1024 * 1024,
    tokenTtlSeconds: 900,
    platformAdminKeyHash: null,
    s3: null,
    fcm: null,
    apns: null,
    corsOrigins: [],
  };
}

function makeEnvelope(overrides?: Record<string, unknown>) {
  return {
    format: 'secureauth-backup',
    version: 1,
    backup_id: '11111111-1111-4111-8111-111111111111',
    revision: 1,
    cipher: 'AES-256-GCM',
    snapshot_salt_b64: Buffer.alloc(32, 1).toString('base64'),
    snapshot_nonce_b64: Buffer.alloc(12, 2).toString('base64'),
    key_slots: [
      {
        slot_id: 'passphrase-v1',
        kdf: 'argon2id',
        m_kib: 65536,
        t: 3,
        p: 1,
        salt_b64: Buffer.alloc(16, 3).toString('base64'),
        nonce_b64: Buffer.alloc(12, 4).toString('base64'),
        wrapped_vmk_b64: Buffer.alloc(48, 5).toString('base64'),
      },
      {
        slot_id: 'recovery-key-v1',
        kdf: 'hkdf-sha256',
        nonce_b64: Buffer.alloc(12, 6).toString('base64'),
        wrapped_vmk_b64: Buffer.alloc(48, 7).toString('base64'),
      },
    ],
    ciphertext_b64: Buffer.alloc(4096, 8).toString('base64'),
    ...overrides,
  };
}

function mockCtx(token: string): ExecutionContext {
  const req = { headers: { authorization: `Bearer ${token}` } };
  return {
    switchToHttp: () => ({
      getRequest: () => req,
    }),
  } as unknown as ExecutionContext;
}

describe('E2EE Backup isolation & envelope validation (ADR-003, ADR-006)', () => {
  const config = makeConfig();
  const svc = new BackupService({} as DbService, config, new BackupStorageService(config));

  it('accepts valid dual-slot E2EE backup envelope', () => {
    const validated = svc.validateEnvelopePayload(makeEnvelope());
    expect(validated.dto.revision).toBe(1);
    expect(validated.digest.length).toBe(32);
  });

  it('rejects any envelope containing plaintext secret/issuer/passphrase fields', () => {
    expect(() => svc.validateEnvelopePayload(makeEnvelope({ secret: 'JBSWY3DPEHPK3PXP' }))).toThrow(
      BadRequestException,
    );
    expect(() => svc.validateEnvelopePayload(makeEnvelope({ issuer: 'Google' }))).toThrow(
      BadRequestException,
    );
  });

  it('rejects envelopes exceeding 10 MiB quota', () => {
    const huge = makeEnvelope({ ciphertext_b64: Buffer.alloc(9 * 1024 * 1024, 1).toString('base64') });
    expect(() => svc.validateEnvelopePayload(huge)).toThrow(PayloadTooLargeException);
  });

  it('enforces If-Match optimistic concurrency checks', () => {
    expect(() => svc.verifyIfMatch(null, undefined)).not.toThrow();
    expect(() => svc.verifyIfMatch(null, '"0"')).not.toThrow();
    expect(() => svc.verifyIfMatch(null, '"2"')).toThrow(PreconditionFailedException);
    expect(() => svc.verifyIfMatch(3, undefined)).toThrow(PreconditionFailedException);
    expect(() => svc.verifyIfMatch(3, '"2"')).toThrow(PreconditionFailedException);
    expect(() => svc.verifyIfMatch(3, '"3"')).not.toThrow();
  });

  it('blocks enterprise Push tokens from accessing personal E2EE backup endpoints with 403', () => {
    const now = Math.floor(Date.now() / 1000);
    const pushToken = signScopedToken(config.tokenSigningSecret, {
      iss: config.authIssuer,
      aud: config.pushAudience,
      sub: 'admin-1',
      tid: '22222222-2222-4222-8222-222222222222',
      scope: ['push:admin'],
      iat: now,
      exp: now + 300,
      jti: 'j1',
    });
    const backupToken = signScopedToken(config.tokenSigningSecret, {
      iss: config.authIssuer,
      aud: config.backupAudience,
      sub: 'personal-user-1',
      scope: ['backup:rw'],
      iat: now,
      exp: now + 300,
      jti: 'j2',
    });

    const pushGuard = new PushAuthGuard(config);
    const backupGuard = new BackupAuthGuard(config);

    expect(pushGuard.canActivate(mockCtx(pushToken))).toBe(true);
    expect(() => backupGuard.canActivate(mockCtx(pushToken))).toThrow(ForbiddenException);

    expect(backupGuard.canActivate(mockCtx(backupToken))).toBe(true);
    expect(() => pushGuard.canActivate(mockCtx(backupToken))).toThrow(ForbiddenException);
  });
});
