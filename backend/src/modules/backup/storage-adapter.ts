import { BadRequestException, Inject, Injectable } from '@nestjs/common';
import * as fs from 'node:fs/promises';
import * as path from 'node:path';
import { APP_CONFIG, AppConfig, S3StorageConfig } from '../../common/config';
import { hmacSha256, sha256 } from '../../common/crypto-utils';

export interface BackupStorageAdapter {
  put(key: string, data: Buffer): Promise<void>;
  get(key: string): Promise<Buffer>;
  remove(key: string): Promise<void>;
  readonly backendName: 'local_fs' | 's3_compatible';
}

/**
 * AWS Signature V4 signing helper (zero external SDK bloat) for S3 / MinIO / R2.
 */
export function buildS3SigV4Headers(params: {
  method: 'PUT' | 'GET' | 'DELETE';
  url: URL;
  region: string;
  accessKeyId: string;
  secretAccessKey: string;
  payloadHashHex: string;
  amzDate: string; // YYYYMMDDTHHMMSSZ
  sseAes256?: boolean;
}): Record<string, string> {
  const dateStamp = params.amzDate.slice(0, 8);
  const service = 's3';
  const host = params.url.host;

  const baseHeaders: Record<string, string> = {
    host,
    'x-amz-content-sha256': params.payloadHashHex,
    'x-amz-date': params.amzDate,
  };
  if (params.method === 'PUT' && params.sseAes256) {
    baseHeaders['x-amz-server-side-encryption'] = 'AES256';
  }
  const sortedKeys = Object.keys(baseHeaders).sort();
  const canonicalHeaders = sortedKeys.map((k) => `${k}:${baseHeaders[k]}\n`).join('');
  const signedHeaders = sortedKeys.join(';');

  const canonicalRequest = [
    params.method,
    params.url.pathname,
    params.url.search ? params.url.search.slice(1) : '',
    canonicalHeaders,
    signedHeaders,
    params.payloadHashHex,
  ].join('\n');

  const credentialScope = `${dateStamp}/${params.region}/${service}/aws4_request`;
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    params.amzDate,
    credentialScope,
    sha256(canonicalRequest).toString('hex'),
  ].join('\n');

  const kDate = hmacSha256(`AWS4${params.secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, params.region);
  const kService = hmacSha256(kRegion, service);
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = hmacSha256(kSigning, stringToSign).toString('hex');

  return {
    ...baseHeaders,
    authorization: `AWS4-HMAC-SHA256 Credential=${params.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
}

function formatAmzDate(date = new Date()): string {
  return date.toISOString().replace(/[:-]|\.\d{3}/g, '');
}

/**
 * Backup object storage service: uses S3-compatible storage (MinIO/AWS S3/R2)
 * when `S3_*` env vars are configured, otherwise safe local filesystem storage.
 */
@Injectable()
export class BackupStorageService implements BackupStorageAdapter {
  private readonly s3: S3StorageConfig | null;
  readonly backendName: 'local_fs' | 's3_compatible';

  constructor(@Inject(APP_CONFIG) private readonly config: AppConfig) {
    this.s3 = config.s3;
    this.backendName = this.s3 ? 's3_compatible' : 'local_fs';
  }

  async put(key: string, data: Buffer): Promise<void> {
    if (this.s3) {
      const url = new URL(`${this.s3.endpoint}/${this.s3.bucket}/${encodeKey(key)}`);
      const headers = buildS3SigV4Headers({
        method: 'PUT',
        url,
        region: this.s3.region,
        accessKeyId: this.s3.accessKeyId,
        secretAccessKey: this.s3.secretAccessKey,
        payloadHashHex: sha256(data).toString('hex'),
        amzDate: formatAmzDate(),
        sseAes256: this.s3.sseAlgorithm === 'AES256',
      });
      const res = await fetch(url, {
        method: 'PUT',
        headers: { ...headers, 'content-type': 'application/json' },
        body: new Uint8Array(data),
      });
      if (!res.ok) {
        throw new Error(`S3 PUT failed with HTTP ${res.status}`);
      }
      return;
    }

    const fullPath = this.resolveSafeBlobPath(key);
    await fs.mkdir(path.dirname(fullPath), { recursive: true, mode: 0o700 });
    await fs.writeFile(fullPath, data, { mode: 0o600 });
  }

  async get(key: string): Promise<Buffer> {
    if (this.s3) {
      const url = new URL(`${this.s3.endpoint}/${this.s3.bucket}/${encodeKey(key)}`);
      const headers = buildS3SigV4Headers({
        method: 'GET',
        url,
        region: this.s3.region,
        accessKeyId: this.s3.accessKeyId,
        secretAccessKey: this.s3.secretAccessKey,
        payloadHashHex: sha256(Buffer.alloc(0)).toString('hex'),
        amzDate: formatAmzDate(),
      });
      const res = await fetch(url, { method: 'GET', headers });
      if (!res.ok) {
        throw new Error(`S3 GET failed with HTTP ${res.status}`);
      }
      return Buffer.from(await res.arrayBuffer());
    }

    return fs.readFile(this.resolveSafeBlobPath(key));
  }

  async remove(key: string): Promise<void> {
    if (this.s3) {
      const url = new URL(`${this.s3.endpoint}/${this.s3.bucket}/${encodeKey(key)}`);
      const headers = buildS3SigV4Headers({
        method: 'DELETE',
        url,
        region: this.s3.region,
        accessKeyId: this.s3.accessKeyId,
        secretAccessKey: this.s3.secretAccessKey,
        payloadHashHex: sha256(Buffer.alloc(0)).toString('hex'),
        amzDate: formatAmzDate(),
      });
      await fetch(url, { method: 'DELETE', headers });
      return;
    }

    await fs.rm(this.resolveSafeBlobPath(key), { force: true });
  }

  private resolveSafeBlobPath(key: string): string {
    const root = path.resolve(this.config.backupStorageDir);
    const full = path.resolve(root, key);
    if (!full.startsWith(`${root}${path.sep}`)) {
      throw new BadRequestException('Invalid storage key path');
    }
    return full;
  }
}

function encodeKey(key: string): string {
  return key
    .split('/')
    .map((seg) => encodeURIComponent(seg))
    .join('/');
}
