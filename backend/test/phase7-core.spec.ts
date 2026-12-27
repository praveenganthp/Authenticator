import { ExecutionContext, ForbiddenException, UnauthorizedException } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { generateKeyPairSync, randomBytes, sign as cryptoSign } from 'node:crypto';
import { PlatformAdminGuard, RolesGuard } from '../src/common/auth.guard';
import { AppConfig } from '../src/common/config';
import {
  buildDeviceAuthMessage,
  hashPasswordScrypt,
  sha256,
  verifyEs256Signature,
  verifyPasswordScrypt,
} from '../src/common/crypto-utils';
import { buildS3SigV4Headers } from '../src/modules/backup/storage-adapter';
import { RateLimiterService } from '../src/modules/monitoring/rate-limiter.service';
import { buildOpaqueWakeupPayload } from '../src/modules/push/push-dispatcher.service';
import { computeWebhookBackoffSeconds, resolvePinnedSafeIp } from '../src/modules/push/webhook.service';

function makeConfig(overrides?: Partial<AppConfig>): AppConfig {
  return {
    nodeEnv: 'test',
    port: 3000,
    host: '127.0.0.1',
    authIssuer: 'secureauth-api',
    pushAudience: 'secureauth-push',
    backupAudience: 'secureauth-backup',
    tokenTtlSeconds: 900,
    tokenSigningSecret: randomBytes(32),
    envelopeMasterKey: randomBytes(32),
    platformAdminKeyHash: null,
    redisUrl: undefined,
    redisKeyPrefix: 'sa:test',
    backupStorageDir: '/tmp/sa-test',
    backupMaxBytes: 10 * 1024 * 1024,
    s3: null,
    fcm: null,
    apns: null,
    corsOrigins: [],
    ...overrides,
  };
}

describe('Phase 7 core security: auth, RBAC, opaque push, DNS pinning, S3 SigV4 & fatigue limits', () => {
  it('hashes and verifies isolated backup passwords with scrypt', () => {
    const hash = hashPasswordScrypt('Strong!BackupAuth#Passphrase2026');
    expect(hash.startsWith('scrypt$16384$8$1$')).toBe(true);
    expect(verifyPasswordScrypt('Strong!BackupAuth#Passphrase2026', hash)).toBe(true);
    expect(verifyPasswordScrypt('Wrong!Password', hash)).toBe(false);
    expect(verifyPasswordScrypt('anything', 'invalid-format')).toBe(false);
  });

  it('verifies ES256 device session auth canonical message', () => {
    const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const spki = publicKey.export({ format: 'der', type: 'spki' });
    const msg = buildDeviceAuthMessage({
      tenantId: '11111111-1111-4111-8111-111111111111',
      deviceId: '22222222-2222-4222-8222-222222222222',
      kid: '33333333-3333-4333-8333-333333333333',
      nonceBase64Url: 'nonce_xyz_123456',
      timestampSeconds: 1700000000,
    });
    const sig = cryptoSign('sha256', msg, { key: privateKey, dsaEncoding: 'ieee-p1363' });
    expect(verifyEs256Signature(spki, msg, sig, 'p1363')).toBe(true);
  });

  it('enforces PlatformAdminGuard constant-time bootstrap key verification', () => {
    const rawKey = 'sa_admin_bootstrap_super_secret_key_12345';
    const guard = new PlatformAdminGuard(makeConfig({ platformAdminKeyHash: sha256(rawKey) }));

    const ctx = (val?: string) =>
      ({
        switchToHttp: () => ({ getRequest: () => ({ headers: val ? { 'x-platform-admin-key': val } : {} }) }),
      }) as unknown as ExecutionContext;

    expect(guard.canActivate(ctx(rawKey))).toBe(true);
    expect(() => guard.canActivate(ctx())).toThrow(UnauthorizedException);
    expect(() => guard.canActivate(ctx('wrong_key_of_sufficient_length_123456789'))).toThrow(ForbiddenException);
  });

  it('enforces RolesGuard RBAC', () => {
    const reflector = { getAllAndOverride: () => ['ADMIN', 'AUDITOR'] } as unknown as Reflector;
    const guard = new RolesGuard(reflector);
    const ctx = (role?: string) =>
      ({
        getHandler: () => ({}),
        getClass: () => ({}),
        switchToHttp: () => ({ getRequest: () => ({ authClaims: { role } }) }),
      }) as unknown as ExecutionContext;

    expect(guard.canActivate(ctx('ADMIN'))).toBe(true);
    expect(guard.canActivate(ctx('AUDITOR'))).toBe(true);
    expect(() => guard.canActivate(ctx('DEVICE'))).toThrow(ForbiddenException);
    expect(() => guard.canActivate(ctx('RP_APP'))).toThrow(ForbiddenException);
  });

  it('builds strictly opaque push wake-up payloads with zero match_number or actions', () => {
    const payload = buildOpaqueWakeupPayload('44444444-4444-4444-8444-444444444444');
    expect(payload).toEqual({
      type: 'auth_challenge',
      cid: '44444444-4444-4444-8444-444444444444',
      v: 1,
    });
    expect(Object.keys(payload).sort()).toEqual(['cid', 'type', 'v']);
  });

  it('blocks DNS-rebinding webhook IPs before opening TCP connections', async () => {
    const safe = await resolvePinnedSafeIp('hooks.example.com', async () => [
      { address: '93.184.216.34', family: 4 },
    ]);
    expect(safe.address).toBe('93.184.216.34');

    await expect(
      resolvePinnedSafeIp('evil.example.com', async () => [{ address: '169.254.169.254', family: 4 }]),
    ).rejects.toThrow(/blocked IP/);

    await expect(
      resolvePinnedSafeIp('dual.example.com', async () => [
        { address: '93.184.216.34', family: 4 },
        { address: '10.0.0.5', family: 4 },
      ]),
    ).rejects.toThrow(/blocked IP/);
  });

  it('computes bounded exponential webhook backoff', () => {
    expect(computeWebhookBackoffSeconds(1)).toBe(5);
    expect(computeWebhookBackoffSeconds(2)).toBe(10);
    expect(computeWebhookBackoffSeconds(3)).toBe(20);
    expect(computeWebhookBackoffSeconds(10)).toBe(160);
  });

  it('signs S3-compatible requests with AWS Signature V4 and optional SSE-AES256', () => {
    const headers = buildS3SigV4Headers({
      method: 'PUT',
      url: new URL('https://s3.example.com/secureauth-backups/acc/snap/rev-1.json'),
      region: 'us-east-1',
      accessKeyId: 'AKIAEXAMPLE',
      secretAccessKey: 'SECRETEXAMPLE',
      payloadHashHex: sha256('ciphertext').toString('hex'),
      amzDate: '20261227T120000Z',
      sseAes256: true,
    });
    expect(headers.authorization).toContain('AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261227/us-east-1/s3/aws4_request');
    expect(headers.authorization).toContain('x-amz-server-side-encryption');
    expect(headers['x-amz-server-side-encryption']).toBe('AES256');
  });

  it('enforces sliding-window rate limits and suspicious report cooldown flags', async () => {
    const limiter = new RateLimiterService(makeConfig());
    expect((await limiter.consume('u1', 2, 60)).allowed).toBe(true);
    expect((await limiter.consume('u1', 2, 60)).allowed).toBe(true);
    expect((await limiter.consume('u1', 2, 60)).allowed).toBe(false);

    expect(await limiter.isCooldownActive('t1:u1:suspicious')).toBe(false);
    await limiter.setCooldownFlag('t1:u1:suspicious', 60);
    expect(await limiter.isCooldownActive('t1:u1:suspicious')).toBe(true);
  });
});
