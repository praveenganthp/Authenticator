import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  createPublicKey,
  randomBytes,
  randomInt,
  scryptSync,
  timingSafeEqual,
  verify as cryptoVerify,
} from 'node:crypto';
import * as net from 'node:net';

/**
 * Approved cryptographic utilities (ADR-002, ADR-003, ADR-004).
 * Zero custom primitives — exclusively Node.js `node:crypto`.
 */

export const GENESIS_AUDIT_HASH = Buffer.alloc(32, 0);

export function generateCsprngTokenBytes(byteLength = 32): Buffer {
  return randomBytes(byteLength);
}

export function generateTokenBase64Url(byteLength = 32): string {
  return randomBytes(byteLength).toString('base64url');
}

/**
 * Unbiased rejection-sampled numeric matching code (2 or 3 digits).
 * Never uses modulo arithmetic directly.
 */
export function generateMatchNumber(digits: 2 | 3 = 2): string {
  const max = digits === 3 ? 1000 : 100;
  return randomInt(0, max).toString().padStart(digits, '0');
}

export function sha256(data: Buffer | string): Buffer {
  return createHash('sha256').update(data).digest();
}

export function hmacSha256(key: Buffer | string, data: Buffer | string): Buffer {
  return createHmac('sha256', key).update(data).digest();
}

export function constantTimeEqual(a: Buffer | string, b: Buffer | string): boolean {
  const bufA = Buffer.isBuffer(a) ? a : Buffer.from(a, 'utf8');
  const bufB = Buffer.isBuffer(b) ? b : Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

/**
 * AES-256-GCM envelope helper for encrypting push tokens & webhook secrets at rest.
 */
export function encryptAes256Gcm(
  key: Buffer,
  plaintext: Buffer,
  aad: Buffer,
): { ciphertext: Buffer; nonce: Buffer } {
  if (key.length !== 32) {
    throw new Error('AES-256-GCM key must be 32 bytes');
  }
  const nonce = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(aad);
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { ciphertext: Buffer.concat([encrypted, tag]), nonce };
}

export function decryptAes256Gcm(
  key: Buffer,
  nonce: Buffer,
  ciphertextWithTag: Buffer,
  aad: Buffer,
): Buffer {
  if (key.length !== 32 || nonce.length !== 12 || ciphertextWithTag.length < 16) {
    throw new Error('Invalid AES-256-GCM envelope parameters');
  }
  const ciphertext = ciphertextWithTag.subarray(0, ciphertextWithTag.length - 16);
  const tag = ciphertextWithTag.subarray(ciphertextWithTag.length - 16);
  const decipher = createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

/**
 * Strict ASN.1 DER ECDSA signature <-> IEEE P1363 raw (r || s, 64 bytes for P-256).
 * Required by ADR-004 for Android StrongBox / iOS Secure Enclave / WebCrypto ES256 interop.
 */
export function derToP1363(der: Buffer): Buffer {
  let offset = 0;
  if (der.length < 8 || der[offset++] !== 0x30) {
    throw new Error('Invalid ASN.1 DER ECDSA signature: missing SEQUENCE tag');
  }
  const seqLenByte = der[offset++];
  const seqLen =
    (seqLenByte & 0x80) === 0
      ? seqLenByte
      : (() => {
          const numBytes = seqLenByte & 0x7f;
          if (numBytes !== 1 || offset >= der.length) {
            throw new Error('Invalid ASN.1 DER length encoding');
          }
          return der[offset++];
        })();

  if (offset + seqLen !== der.length) {
    throw new Error('Invalid ASN.1 DER signature length mismatch');
  }

  const readInt = (): Buffer => {
    if (offset >= der.length || der[offset++] !== 0x02) {
      throw new Error('Invalid ASN.1 DER ECDSA signature: missing INTEGER tag');
    }
    if (offset >= der.length) {
      throw new Error('Truncated ASN.1 DER integer length');
    }
    const len = der[offset++];
    if (len === 0 || len > 33 || offset + len > der.length) {
      throw new Error('Invalid ASN.1 DER P-256 integer length');
    }
    let bytes = der.subarray(offset, offset + len);
    offset += len;
    if ((bytes[0] & 0x80) !== 0) {
      throw new Error('Negative ASN.1 DER ECDSA integer');
    }
    if (bytes.length > 1 && bytes[0] === 0x00 && (bytes[1] & 0x80) === 0) {
      throw new Error('Non-minimal ASN.1 DER integer padding');
    }
    if (bytes.length === 33) {
      if (bytes[0] !== 0x00) {
        throw new Error('P-256 coordinate exceeds 32 bytes');
      }
      bytes = bytes.subarray(1);
    }
    const out = Buffer.alloc(32, 0);
    bytes.copy(out, 32 - bytes.length);
    return out;
  };

  const r = readInt();
  const s = readInt();
  if (offset !== der.length) {
    throw new Error('Trailing bytes in ASN.1 DER ECDSA signature');
  }
  return Buffer.concat([r, s]);
}

export function p1363ToDer(p1363: Buffer): Buffer {
  if (p1363.length !== 64) {
    throw new Error('IEEE P1363 ES256 signature must be exactly 64 bytes');
  }
  const encodeInt = (raw: Buffer): Buffer => {
    let start = 0;
    while (start < raw.length - 1 && raw[start] === 0x00) {
      start++;
    }
    let slice = raw.subarray(start);
    if ((slice[0] & 0x80) !== 0) {
      slice = Buffer.concat([Buffer.from([0x00]), slice]);
    }
    return Buffer.concat([Buffer.from([0x02, slice.length]), slice]);
  };
  const rDer = encodeInt(p1363.subarray(0, 32));
  const sDer = encodeInt(p1363.subarray(32, 64));
  const bodyLen = rDer.length + sDer.length;
  return Buffer.concat([Buffer.from([0x30, bodyLen]), rDer, sDer]);
}

/**
 * Validates that a DER-encoded SubjectPublicKeyInfo is strictly an EC P-256 key.
 */
export function validateP256Spki(spkiDer: Buffer): Buffer {
  const keyObj = createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
  if (keyObj.asymmetricKeyType !== 'ec') {
    throw new Error('Device public key must be an EC key');
  }
  const details = keyObj.asymmetricKeyDetails;
  if (!details || details.namedCurve !== 'prime256v1') {
    throw new Error('Device public key must use NIST P-256 (prime256v1)');
  }
  return sha256(spkiDer);
}

/**
 * Verifies an ES256 signature accepting either strict ASN.1 DER or 64-byte IEEE P1363.
 */
export function verifyEs256Signature(
  spkiDer: Buffer,
  message: Buffer | string,
  signature: Buffer,
  encoding: 'der' | 'p1363' | 'auto' = 'auto',
): boolean {
  try {
    validateP256Spki(spkiDer);
    const keyObj = createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
    const msgBuf = Buffer.isBuffer(message) ? message : Buffer.from(message, 'utf8');
    let derSig: Buffer;
    if (encoding === 'p1363' || (encoding === 'auto' && signature.length === 64)) {
      derSig = p1363ToDer(signature);
    } else {
      // Strictly validate DER structure before verifying
      derToP1363(signature);
      derSig = signature;
    }
    return cryptoVerify('sha256', msgBuf, keyObj, derSig);
  } catch {
    return false;
  }
}

/**
 * Canonical enrollment Proof-of-Possession message (docs/CRYPTOGRAPHY_DESIGN.md §5.1).
 */
export function buildEnrollmentPopMessage(params: {
  tokenHashHex: string;
  publicKeyFingerprintHex: string;
  timestampSeconds: number;
}): Buffer {
  return Buffer.from(
    [
      'SECUREAUTH-ENROLL-V1',
      `token_hash=${params.tokenHashHex}`,
      `pub_fp=${params.publicKeyFingerprintHex}`,
      `ts=${params.timestampSeconds}`,
    ].join('\n'),
    'utf8',
  );
}

/**
 * Canonical challenge decision signing format (docs/CRYPTOGRAPHY_DESIGN.md §5.2).
 */
export function buildChallengeCanonicalMessage(params: {
  tenantId: string;
  appId: string;
  challengeId: string;
  deviceId: string;
  kid: string;
  nonceBase64Url: string;
  decision: 'APPROVE' | 'DENY' | 'REPORT_SUSPICIOUS';
  matchNumber: string;
  serverIssuedAtSeconds: number;
  clientSignedAtSeconds: number;
}): Buffer {
  return Buffer.from(
    [
      'SECUREAUTH-PUSH-V1',
      `tenant_id=${params.tenantId}`,
      `app_id=${params.appId}`,
      `challenge_id=${params.challengeId}`,
      `device_id=${params.deviceId}`,
      `kid=${params.kid}`,
      `nonce=${params.nonceBase64Url}`,
      `decision=${params.decision}`,
      `match_number=${params.decision === 'APPROVE' ? params.matchNumber : ''}`,
      `server_issued_at=${params.serverIssuedAtSeconds}`,
      `client_signed_at=${params.clientSignedAtSeconds}`,
    ].join('\n'),
    'utf8',
  );
}

/**
 * Outbound RP webhook signing (docs/CRYPTOGRAPHY_DESIGN.md §5.4).
 */
export function signWebhookPayload(
  secret: Buffer | string,
  timestampSeconds: number,
  rawJsonBody: string,
): string {
  const mac = hmacSha256(secret, `${timestampSeconds}.${rawJsonBody}`).toString('hex');
  return `v1=${mac}`;
}

export function verifyWebhookSignature(
  secret: Buffer | string,
  timestampSeconds: number,
  rawJsonBody: string,
  headerValue: string,
  nowSeconds = Math.floor(Date.now() / 1000),
  maxSkewSeconds = 300,
): boolean {
  if (Math.abs(nowSeconds - timestampSeconds) > maxSkewSeconds) {
    return false;
  }
  const expected = signWebhookPayload(secret, timestampSeconds, rawJsonBody);
  return constantTimeEqual(expected, headerValue);
}

/**
 * Tamper-evident append-only audit log hash chain:
 * H_n = SHA-256(H_{n-1} || canonical(event_n))
 */
export function computeAuditEntryHash(
  prevHash: Buffer,
  event: {
    eventUuid: string;
    tenantId: string;
    actorType: string;
    actorId: string | null;
    eventType: string;
    resourceType: string;
    resourceId: string | null;
    outcome: string;
    metadataJson: Record<string, unknown>;
    occurredAtIso: string;
  },
): Buffer {
  if (prevHash.length !== 32) {
    throw new Error('prevHash must be 32 bytes');
  }
  const canonical = JSON.stringify({
    event_uuid: event.eventUuid,
    tenant_id: event.tenantId,
    actor_type: event.actorType,
    actor_id: event.actorId,
    event_type: event.eventType,
    resource_type: event.resourceType,
    resource_id: event.resourceId,
    outcome: event.outcome,
    metadata: sortKeysDeep(event.metadataJson),
    occurred_at: event.occurredAtIso,
  });
  return sha256(Buffer.concat([prevHash, Buffer.from(canonical, 'utf8')]));
}

function sortKeysDeep(val: unknown): unknown {
  if (val === null || typeof val !== 'object' || Array.isArray(val)) {
    return val;
  }
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(val as Record<string, unknown>).sort()) {
    out[key] = sortKeysDeep((val as Record<string, unknown>)[key]);
  }
  return out;
}

/**
 * SSRF-hardened HTTPS webhook URL validator.
 * Blocks HTTP, credentials in URL, loopback, private RFC1918, link-local, metadata IPs, and .local/.internal hosts.
 */
export function validateWebhookUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Invalid webhook URL');
  }
  if (parsed.protocol !== 'https:') {
    throw new Error('Webhook URL must use HTTPS');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Webhook URL must not embed credentials');
  }
  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    hostname === 'localhost' ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname === 'metadata.google.internal'
  ) {
    throw new Error('Webhook URL host is blocked by SSRF policy');
  }
  if (net.isIP(hostname) && isBlockedIp(hostname)) {
    throw new Error('Webhook URL IP is blocked by SSRF policy');
  }
  return parsed;
}

export function isBlockedIp(ip: string): boolean {
  const version = net.isIP(ip);
  if (version === 4) {
    const parts = ip.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true; // unspecified, RFC1918, loopback
    if (a === 169 && b === 254) return true; // link-local / cloud metadata 169.254.169.254
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
    if (a === 192 && b === 168) return true; // RFC1918
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // multicast / reserved
    return false;
  }
  if (version === 6) {
    const norm = ip.toLowerCase();
    if (norm === '::' || norm === '::1') return true;
    if (norm.startsWith('fc') || norm.startsWith('fd')) return true; // ULA
    if (norm.startsWith('fe8') || norm.startsWith('fe9') || norm.startsWith('fea') || norm.startsWith('feb')) return true; // link-local
    if (norm.startsWith('::ffff:')) {
      return isBlockedIp(norm.slice(7));
    }
    if (norm.startsWith('ff')) return true; // multicast
    return false;
  }
  return true;
}

/**
 * Truncates client IP to coarse privacy prefix (/24 IPv4, /48 IPv6).
 */
export function coarseIp(rawIp: string | undefined): string | null {
  if (!rawIp) return null;
  const cleaned = rawIp.startsWith('::ffff:') ? rawIp.slice(7) : rawIp;
  if (net.isIPv4(cleaned)) {
    const parts = cleaned.split('.');
    return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
  }
  if (net.isIPv6(cleaned)) {
    const parts = cleaned.split(':').slice(0, 3);
    while (parts.length < 3) parts.push('0');
    return `${parts.join(':')}::/48`;
  }
  return null;
}

/**
 * Minimal HS256 JWT verifier/signer with strict issuer & audience enforcement (ADR-006).
 * Separates `aud: secureauth-push` from `aud: secureauth-backup`.
 */
export interface ScopedTokenClaims {
  iss: string;
  aud: string;
  sub: string;
  tid?: string;
  role?: string;
  scope: string[];
  iat: number;
  exp: number;
  jti: string;
}

export function signScopedToken(secret: Buffer, claims: ScopedTokenClaims): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const sig = hmacSha256(secret, `${header}.${payload}`).toString('base64url');
  return `${header}.${payload}.${sig}`;
}

export function verifyScopedToken(
  secret: Buffer,
  token: string,
  expectedIssuer: string,
  expectedAudience: string,
  nowSeconds = Math.floor(Date.now() / 1000),
): ScopedTokenClaims {
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed token');
  }
  const [headerB64, payloadB64, sigB64] = parts;
  const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8')) as { alg?: string };
  if (header.alg !== 'HS256') {
    throw new Error('Unsupported token algorithm');
  }
  const expectedSig = hmacSha256(secret, `${headerB64}.${payloadB64}`).toString('base64url');
  if (!constantTimeEqual(expectedSig, sigB64)) {
    throw new Error('Invalid token signature');
  }
  const claims = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as ScopedTokenClaims;
  if (claims.iss !== expectedIssuer) {
    throw new Error('Invalid token issuer');
  }
  if (claims.aud !== expectedAudience) {
    throw new Error('Invalid token audience');
  }
  if (typeof claims.exp !== 'number' || claims.exp <= nowSeconds) {
    throw new Error('Token expired');
  }
  if (typeof claims.iat !== 'number' || claims.iat > nowSeconds + 60) {
    throw new Error('Token issued in the future');
  }
  return claims;
}

/**
 * Memory-hard scrypt password verifier for isolated backup account login credentials.
 * Format: `scrypt$N$r$p$salt_b64$hash_b64` (NEVER used as an E2EE vault encryption key!).
 */
const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEY_LEN = 32;

export function hashPasswordScrypt(password: string): string {
  const salt = randomBytes(16);
  const derived = scryptSync(password, salt, SCRYPT_KEY_LEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: 64 * 1024 * 1024,
  });
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('base64')}$${derived.toString('base64')}`;
}

export function verifyPasswordScrypt(password: string, stored: string): boolean {
  const parts = stored.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') {
    return false;
  }
  const N = Number(parts[1]);
  const r = Number(parts[2]);
  const p = Number(parts[3]);
  if (!Number.isInteger(N) || !Number.isInteger(r) || !Number.isInteger(p) || N < 4096 || N > 131072) {
    return false;
  }
  try {
    const salt = Buffer.from(parts[4], 'base64');
    const expected = Buffer.from(parts[5], 'base64');
    const actual = scryptSync(password, salt, expected.length, {
      N,
      r,
      p,
      maxmem: 64 * 1024 * 1024,
    });
    return constantTimeEqual(actual, expected);
  } catch {
    return false;
  }
}

/**
 * Canonical ES256 message for enrolled device session authentication.
 */
export function buildDeviceAuthMessage(params: {
  tenantId: string;
  deviceId: string;
  kid: string;
  nonceBase64Url: string;
  timestampSeconds: number;
}): Buffer {
  return Buffer.from(
    [
      'SECUREAUTH-DEVICE-AUTH-V1',
      `tenant_id=${params.tenantId}`,
      `device_id=${params.deviceId}`,
      `kid=${params.kid}`,
      `nonce=${params.nonceBase64Url}`,
      `ts=${params.timestampSeconds}`,
    ].join('\n'),
    'utf8',
  );
}
