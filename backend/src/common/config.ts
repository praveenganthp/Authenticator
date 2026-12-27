import { randomBytes } from 'node:crypto';

export interface AppConfig {
  nodeEnv: string;
  port: number;
  host: string;
  authIssuer: string;
  pushAudience: string;
  backupAudience: string;
  tokenSigningSecret: Buffer;
  envelopeMasterKey: Buffer;
  redisUrl: string | undefined;
  redisKeyPrefix: string;
  backupStorageDir: string;
  backupMaxBytes: number;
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
    tokenSigningSecret: parseHexKey('TOKEN_SIGNING_SECRET_HEX', isProd),
    envelopeMasterKey: parseHexKey('ENVELOPE_MASTER_KEY_HEX', isProd),
    redisUrl: process.env.REDIS_URL,
    redisKeyPrefix: process.env.REDIS_KEY_PREFIX ?? 'sa:dev',
    backupStorageDir: process.env.BACKUP_STORAGE_DIR ?? './data/backup-blobs',
    backupMaxBytes: Number(process.env.BACKUP_MAX_BYTES ?? 10 * 1024 * 1024),
    corsOrigins: (process.env.CORS_ORIGINS ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
  };
}

export const APP_CONFIG = Symbol('APP_CONFIG');
