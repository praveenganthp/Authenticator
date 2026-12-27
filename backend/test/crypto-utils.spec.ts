import { generateKeyPairSync, sign as cryptoSign, randomBytes } from 'node:crypto';
import {
  buildChallengeCanonicalMessage,
  buildEnrollmentPopMessage,
  coarseIp,
  computeAuditEntryHash,
  decryptAes256Gcm,
  derToP1363,
  encryptAes256Gcm,
  generateMatchNumber,
  GENESIS_AUDIT_HASH,
  p1363ToDer,
  signScopedToken,
  signWebhookPayload,
  validateP256Spki,
  validateWebhookUrl,
  verifyEs256Signature,
  verifyScopedToken,
  verifyWebhookSignature,
} from '../src/common/crypto-utils';
import { redactObject, redactString } from '../src/common/redacting-logger';
import { AuditService } from '../src/modules/audit/audit.service';

describe('crypto-utils & security primitives', () => {
  it('converts ECDSA P-256 DER <-> IEEE P1363 round-trip and verifies both formats (ADR-004)', () => {
    const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
    const fp = validateP256Spki(spkiDer);
    expect(fp.length).toBe(32);

    const popMsg = buildEnrollmentPopMessage({
      tokenHashHex: 'a'.repeat(64),
      publicKeyFingerprintHex: fp.toString('hex'),
      timestampSeconds: 1700000000,
    });
    const derSig = cryptoSign('sha256', popMsg, privateKey);
    const p1363Sig = derToP1363(derSig);
    expect(p1363Sig.length).toBe(64);
    expect(derToP1363(p1363ToDer(p1363Sig))).toEqual(p1363Sig);

    expect(verifyEs256Signature(spkiDer, popMsg, derSig, 'der')).toBe(true);
    expect(verifyEs256Signature(spkiDer, popMsg, p1363Sig, 'p1363')).toBe(true);
    expect(verifyEs256Signature(spkiDer, popMsg, derSig, 'auto')).toBe(true);
    expect(verifyEs256Signature(spkiDer, popMsg, p1363Sig, 'auto')).toBe(true);

    // Tampered message MUST fail
    const tampered = Buffer.from(popMsg);
    tampered[0] ^= 0xff;
    expect(verifyEs256Signature(spkiDer, tampered, p1363Sig, 'auto')).toBe(false);
  });

  it('rejects malformed DER signatures and non-P256 keys', () => {
    expect(() => derToP1363(Buffer.from([0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]))).toThrow();
    expect(() => p1363ToDer(Buffer.alloc(63, 1))).toThrow();

    const p384 = generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    const spki384 = p384.publicKey.export({ format: 'der', type: 'spki' });
    expect(() => validateP256Spki(spki384)).toThrow(/P-256/);
  });

  it('binds match_number and context into canonical challenge message', () => {
    const msgApprove = buildChallengeCanonicalMessage({
      tenantId: '11111111-1111-1111-1111-111111111111',
      appId: '22222222-2222-2222-2222-222222222222',
      challengeId: '33333333-3333-3333-3333-333333333333',
      deviceId: '44444444-4444-4444-4444-444444444444',
      kid: '55555555-5555-5555-5555-555555555555',
      nonceBase64Url: 'abc123',
      decision: 'APPROVE',
      matchNumber: '42',
      serverIssuedAtSeconds: 1700000000,
      clientSignedAtSeconds: 1700000010,
    }).toString('utf8');
    expect(msgApprove).toContain('SECUREAUTH-PUSH-V1');
    expect(msgApprove).toContain('match_number=42');

    const msgDeny = buildChallengeCanonicalMessage({
      tenantId: '11111111-1111-1111-1111-111111111111',
      appId: '22222222-2222-2222-2222-222222222222',
      challengeId: '33333333-3333-3333-3333-333333333333',
      deviceId: '44444444-4444-4444-4444-444444444444',
      kid: '55555555-5555-5555-5555-555555555555',
      nonceBase64Url: 'abc123',
      decision: 'DENY',
      matchNumber: '42',
      serverIssuedAtSeconds: 1700000000,
      clientSignedAtSeconds: 1700000010,
    }).toString('utf8');
    expect(msgDeny).toContain('match_number=\n');
  });

  it('encrypts/decrypts AES-256-GCM envelopes and rejects tampered AAD', () => {
    const key = randomBytes(32);
    const pt = Buffer.from('fcm-push-token-value', 'utf8');
    const aad = Buffer.from('tenant|device|push_token', 'utf8');
    const sealed = encryptAes256Gcm(key, pt, aad);
    expect(decryptAes256Gcm(key, sealed.nonce, sealed.ciphertext, aad)).toEqual(pt);
    expect(() =>
      decryptAes256Gcm(key, sealed.nonce, sealed.ciphertext, Buffer.from('other|device|push_token')),
    ).toThrow();
  });

  it('generates unbiased padded matching numbers', () => {
    for (let i = 0; i < 50; i++) {
      expect(generateMatchNumber(2)).toMatch(/^[0-9]{2}$/);
      expect(generateMatchNumber(3)).toMatch(/^[0-9]{3}$/);
    }
  });

  it('blocks SSRF webhook targets (HTTP, localhost, RFC1918, cloud metadata, IPv6 loopback)', () => {
    expect(validateWebhookUrl('https://rp.example.com/webhooks/secureauth').hostname).toBe('rp.example.com');
    const blocked = [
      'http://rp.example.com/hook',
      'https://user:pass@rp.example.com/hook',
      'https://localhost/hook',
      'https://127.0.0.1/hook',
      'https://10.0.0.5/hook',
      'https://172.16.0.1/hook',
      'https://192.168.1.1/hook',
      'https://169.254.169.254/latest/meta-data',
      'https://metadata.google.internal/computeMetadata/v1',
      'https://[::1]/hook',
      'https://[::ffff:127.0.0.1]/hook',
    ];
    for (const url of blocked) {
      expect(() => validateWebhookUrl(url)).toThrow();
    }
  });

  it('verifies HMAC-SHA256 webhook signatures with replay skew guard', () => {
    const secret = 'whsec_test_secret_key';
    const body = JSON.stringify({ challenge_id: 'cid-1', status: 'APPROVED' });
    const ts = 1700000000;
    const header = signWebhookPayload(secret, ts, body);
    expect(verifyWebhookSignature(secret, ts, body, header, ts + 10)).toBe(true);
    expect(verifyWebhookSignature(secret, ts, body, header, ts + 301)).toBe(false);
    expect(verifyWebhookSignature(secret, ts, `${body} `, header, ts + 10)).toBe(false);
  });

  it('detects tampering in hash-chained audit logs', () => {
    const svc = new AuditService();
    const base = {
      tenantId: '11111111-1111-1111-1111-111111111111',
      actorType: 'ADMIN',
      actorId: null,
      eventType: 'TENANT_CREATED',
      resourceType: 'tenant',
      resourceId: '11111111-1111-1111-1111-111111111111',
      outcome: 'SUCCESS',
      metadataJson: { slug: 'acme' },
      occurredAt: new Date('2026-12-27T00:00:00.000Z'),
    };
    const e1Hash = computeAuditEntryHash(GENESIS_AUDIT_HASH, {
      ...base,
      eventUuid: 'e1',
      occurredAtIso: base.occurredAt.toISOString(),
    });
    const e2Hash = computeAuditEntryHash(e1Hash, {
      ...base,
      eventUuid: 'e2',
      eventType: 'DEVICE_ENROLLED',
      occurredAtIso: base.occurredAt.toISOString(),
    });

    const chain = [
      { ...base, eventUuid: 'e1', prevHash: GENESIS_AUDIT_HASH, entryHash: e1Hash },
      { ...base, eventUuid: 'e2', eventType: 'DEVICE_ENROLLED', prevHash: e1Hash, entryHash: e2Hash },
    ];
    expect(svc.verifyChain(chain)).toEqual({ valid: true, checkedCount: 2 });

    // Tamper event 1 metadata
    const tampered = [{ ...chain[0], metadataJson: { slug: 'evil' } }, chain[1]];
    expect(svc.verifyChain(tampered)).toMatchObject({ valid: false, brokenAtEventUuid: 'e1' });
  });

  it('truncates IP addresses for privacy and redacts secrets from logs', () => {
    expect(coarseIp('203.0.113.42')).toBe('203.0.113.0/24');
    expect(coarseIp('::ffff:198.51.100.7')).toBe('198.51.100.0/24');
    expect(coarseIp('2001:db8:abcd:0012::1')).toBe('2001:db8:abcd::/48');

    expect(redactString('Imported otpauth://totp/Acme:a@b.com?secret=JBSWY3DPEHPK3PXP')).not.toContain('JBSWY3DPEHPK3PXP');
    expect(redactObject({ secret: 'topsecret', slug: 'ok' })).toEqual({
      secret: '[REDACTED]',
      slug: 'ok',
    });
  });

  it('enforces strict JWT audience isolation between Push and Backup tokens', () => {
    const signingKey = randomBytes(32);
    const now = 1700000000;
    const pushToken = signScopedToken(signingKey, {
      iss: 'secureauth-api',
      aud: 'secureauth-push',
      sub: 'user-1',
      tid: '11111111-1111-1111-1111-111111111111',
      scope: ['push:admin'],
      iat: now,
      exp: now + 300,
      jti: 'jti-1',
    });
    expect(verifyScopedToken(signingKey, pushToken, 'secureauth-api', 'secureauth-push', now).sub).toBe('user-1');
    expect(() =>
      verifyScopedToken(signingKey, pushToken, 'secureauth-api', 'secureauth-backup', now),
    ).toThrow(/audience/);
  });
});
