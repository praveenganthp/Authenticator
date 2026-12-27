import { randomBytes } from 'node:crypto';

export interface S3StorageConfig {
  endpoint: string;
  region: string;
  bucket: string;
  accessKeyId: string;
  secretAccessKey: string;
  sseAlgorithm?: 'AES256';
}

export interface FcmConfig {
  projectId: string;
  clientEmail: string;
  privateKeyPem: string;
}

export interface ApnsConfig {
  keyId: string;
  teamId: string;
  bundleId: string;
  privateKeyPem: string;
  production: boolean;
}

export interface AppConfig {
  nodeEnv: string;
  port: number;
  host: string;
  authIssuer: string;
  pushAudience: string;
  backupAudience: string;
  tokenTtlSeconds: number;
  tokenSigningSecret: Buffer;
  envelopeMasterKey: Buffer;
  platformAdminKeyHash: Buffer | null;
  redisUrl: string | undefined;
  redisKeyPrefix: string;
  backupStorageDir: string;
  backupMaxBytes: number;
  s3: S3StorageConfig | null;
  fcm: FcmConfig | null;
  apns: ApnsConfig | null;
  corsOrigins: string[];
}

function parseHexKey(envName: string, isProd: boolean): Buffer {
  const val = process.env[envName];
  if (val && /^[0-9a-fA-F]{64}$/.test(val)) {
    return Buffer.from(val, 'hex');
  }
  if (isProd) {
    throw new Error(`${envName} must be set to a 64-char hex (256-bit) secret in production`);
  }
  // Ephemeral random key for non-production local boot (never a static secret!)
  return randomBytes(32);
}

function parseOptionalHexKey(envName: string): Buffer | null {
  const val = process.env[envName];
  if (!val) return null;
  if (!/^[0-9a-fA-F]{64}$/.test(val)) {
    throw new Error(`${envName} must be a 64-char hex SHA-256 digest`);
  }
  return Buffer.from(val, 'hex');
}

function parseS3Config(): S3StorageConfig | null {
  const endpoint = process.env.S3_ENDPOINT;
  const bucket = process.env.S3_BUCKET;
  const accessKeyId = process.env.S3_ACCESS_KEY_ID;
  const secretAccessKey = process.env.S3_SECRET_ACCESS_KEY;
  if (!endpoint || !bucket || !accessKeyId || !secretAccessKey) return null;
  return {
    endpoint: endpoint.replace(/\/$/, ''),
    region: process.env.S3_REGION ?? 'us-east-1',
    bucket,
    accessKeyId,
    secretAccessKey,
    sseAlgorithm: process.env.S3_SSE_AES256 === 'true' ? 'AES256' : undefined,
  };
}

function parseFcmConfig(): FcmConfig | null {
  const projectId = process.env.FCM_PROJECT_ID;
  const clientEmail = process.env.FCM_CLIENT_EMAIL;
  const privateKeyPem = process.env.FCM_PRIVATE_KEY_PEM?.replace(/\\n/g, '\n');
  if (!projectId || !clientEmail || !privateKeyPem) return null;
  return { projectId, clientEmail, privateKeyPem };
}

function parseApnsConfig(): ApnsConfig | null {
  const keyId = process.env.APNS_KEY_ID;
  const teamId = process.env.APNS_TEAM_ID;
  const bundleId = process.env.APNS_BUNDLE_ID;
  const privateKeyPem = process.env.APNS_PRIVATE_KEY_PEM?.replace(/\\n/g, '\n');
  if (!keyId || !teamId || !bundleId || !privateKeyPem) return null;
  return {
    keyId,
    teamId,
    bundleId,
    privateKeyPem,
    production: process.env.APNS_ENV === 'production',
  };
}

export function loadConfig(): AppConfig {
  const nodeEnv = process.env.NODE_ENV ?? 'development';
  const isProd = nodeEnv === 'production';
  return {
    nodeEnv,
    port: Number(process.env.PORT ?? 3000),
    host: process.env.HOST ?? '127.0.0.1',
    authIssuer: process.env.AUTH_ISSUER ?? 'secureauth-api',
    pushAudience: process.env.PUSH_AUDIENCE ?? 'secureauth-push',
    backupAudience: process.env.BACKUP_AUDIENCE ?? 'secureauth-backup',
    tokenTtlSeconds: Math.min(Math.max(Number(process.env.TOKEN_TTL_SECONDS ?? 900), 60), 3600),
    tokenSigningSecret: parseHexKey('TOKEN_SIGNING_SECRET_HEX', isProd),
    envelopeMasterKey: parseHexKey('ENVELOPE_MASTER_KEY_HEX', isProd),
    platformAdminKeyHash: parseOptionalHexKey('PLATFORM_ADMIN_KEY_HASH_HEX'),
    redisUrl: process.env.REDIS_URL,
    redisKeyPrefix: process.env.REDIS_KEY_PREFIX ?? 'sa:dev',
    backupStorageDir: process.env.BACKUP_STORAGE_DIR ?? './data/backup-blobs',
    backupMaxBytes: Number(process.env.BACKUP_MAX_BYTES ?? 10 * 1024 * 1024),
    s3: parseS3Config(),
    fcm: parseFcmConfig(),
    apns: parseApnsConfig(),
    corsOrigins: (process.env.CORS_ORIGINS ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
  };
}

export const APP_CONFIG = Symbol('APP_CONFIG');
