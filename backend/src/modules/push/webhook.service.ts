import { Inject, Injectable } from '@nestjs/common';
import { and, eq, lt, lte } from 'drizzle-orm';
import { lookup as dnsLookup } from 'node:dns/promises';
import * as https from 'node:https';
import { randomUUID } from 'node:crypto';
import { APP_CONFIG, AppConfig } from '../../common/config';
import {
  decryptAes256Gcm,
  isBlockedIp,
  signWebhookPayload,
  validateWebhookUrl,
} from '../../common/crypto-utils';
import { RedactingLogger } from '../../common/redacting-logger';
import { DbService } from '../../database/db.service';
import { applications, authChallenges, webhookDeliveries } from '../../database/schema';

export interface WebhookEventPayload {
  event: 'challenge.resolved';
  tenant_id: string;
  app_id: string;
  challenge_id: string;
  status: string;
  resolved_at: string;
}

/**
 * Resolves hostname via DNS and verifies EVERY returned IP against the SSRF blocklist.
 * Returns the first safe IP so the HTTPS request pins directly to it (prevents DNS rebinding!).
 */
export async function resolvePinnedSafeIp(
  hostname: string,
  lookupFn: (host: string) => Promise<Array<{ address: string; family: number }>> = (h) =>
    dnsLookup(h, { all: true }),
): Promise<{ address: string; family: number }> {
  const results = await lookupFn(hostname);
  if (results.length === 0) {
    throw new Error('Webhook hostname did not resolve to any IP address');
  }
  for (const entry of results) {
    if (isBlockedIp(entry.address)) {
      throw new Error(`Webhook DNS resolved to blocked IP address`);
    }
  }
  return results[0];
}

export function computeWebhookBackoffSeconds(attemptCount: number): number {
  const clamped = Math.min(Math.max(attemptCount, 1), 6);
  return Math.min(5 * 2 ** (clamped - 1), 300);
}

export const MAX_WEBHOOK_ATTEMPTS = 5;

/**
 * Outbound RP webhook delivery service with DNS-pinned SSRF protection,
 * HMAC-SHA256 signing, and persisted delivery audit state.
 */
@Injectable()
export class WebhookService {
  private readonly logger = new RedactingLogger('WebhookService');

  constructor(
    private readonly db: DbService,
    @Inject(APP_CONFIG) private readonly config: AppConfig,
  ) {}

  async recordAndDeliver(
    tenantId: string,
    appId: string,
    challengeId: string,
    payload: WebhookEventPayload,
  ): Promise<{ deliveryId: string; status: 'DELIVERED' | 'FAILED' | 'SKIPPED' }> {
    const appMeta = await this.db.withTenantContext(tenantId, async (tx) => {
      const [app] = await tx
        .select({
          webhookUrl: applications.webhookUrl,
          webhookSecretEnc: applications.webhookSecretEnc,
          webhookSecretNonce: applications.webhookSecretNonce,
        })
        .from(applications)
        .where(eq(applications.id, appId))
        .limit(1);
      return app ?? null;
    });

    if (!appMeta?.webhookUrl || !appMeta.webhookSecretEnc || !appMeta.webhookSecretNonce) {
      return { deliveryId: '', status: 'SKIPPED' };
    }

    const deliveryId = randomUUID();
    await this.db.withTenantContext(tenantId, async (tx) => {
      await tx.insert(webhookDeliveries).values({
        id: deliveryId,
        tenantId,
        appId,
        challengeId,
        status: 'PENDING',
        attemptCount: 0,
      });
    });

    const rawBody = JSON.stringify(payload);
    const tsSeconds = Math.floor(Date.now() / 1000);
    const webhookSecret = decryptAes256Gcm(
      this.config.envelopeMasterKey,
      appMeta.webhookSecretNonce,
      appMeta.webhookSecretEnc,
      Buffer.from(`${tenantId}|${appId}|webhook_secret`, 'utf8'),
    ).toString('utf8');
    const signature = signWebhookPayload(webhookSecret, tsSeconds, rawBody);

    let httpStatus: number | null = null;
    let delivered = false;
    try {
      const parsed = validateWebhookUrl(appMeta.webhookUrl);
      const pinned = await resolvePinnedSafeIp(parsed.hostname);
      httpStatus = await this.postPinnedHttps(parsed, pinned, rawBody, {
        'content-type': 'application/json',
        'content-length': String(Buffer.byteLength(rawBody, 'utf8')),
        'x-secureauth-delivery-id': deliveryId,
        'x-secureauth-timestamp': String(tsSeconds),
        'x-secureauth-signature': signature,
      });
      delivered = httpStatus >= 200 && httpStatus < 300;
    } catch (err) {
      this.logger.warn('Outbound webhook delivery failed', {
        deliveryId,
        challengeId,
        reason: err instanceof Error ? err.message : 'unknown',
      });
    }

    const nextRetry = delivered ? null : new Date(Date.now() + computeWebhookBackoffSeconds(1) * 1000);
    await this.db.withTenantContext(tenantId, async (tx) => {
      await tx
        .update(webhookDeliveries)
        .set({
          status: delivered ? 'DELIVERED' : 'FAILED',
          attemptCount: 1,
          lastHttpStatus: httpStatus,
          deliveredAt: delivered ? new Date() : null,
          nextRetryAt: nextRetry,
        })
        .where(eq(webhookDeliveries.id, deliveryId));
    });

    return { deliveryId, status: delivered ? 'DELIVERED' : 'FAILED' };
  }

  /**
   * Retries due failed webhook deliveries for a tenant (RLS-scoped) with DNS-pinned SSRF
   * validation and bounded exponential backoff (`MAX_WEBHOOK_ATTEMPTS = 5`).
   */
  async processDueRetries(
    tenantId: string,
    limit = 20,
    now = new Date(),
  ): Promise<{ processed: number; delivered: number; failed: number }> {
    const due = await this.db.withTenantContext(tenantId, async (tx) =>
      tx
        .select({
          id: webhookDeliveries.id,
          appId: webhookDeliveries.appId,
          challengeId: webhookDeliveries.challengeId,
          attemptCount: webhookDeliveries.attemptCount,
          challengeStatus: authChallenges.status,
          resolvedAt: authChallenges.resolvedAt,
          webhookUrl: applications.webhookUrl,
          webhookSecretEnc: applications.webhookSecretEnc,
          webhookSecretNonce: applications.webhookSecretNonce,
        })
        .from(webhookDeliveries)
        .innerJoin(authChallenges, eq(authChallenges.id, webhookDeliveries.challengeId))
        .innerJoin(applications, eq(applications.id, webhookDeliveries.appId))
        .where(
          and(
            eq(webhookDeliveries.tenantId, tenantId),
            eq(webhookDeliveries.status, 'FAILED'),
            lt(webhookDeliveries.attemptCount, MAX_WEBHOOK_ATTEMPTS),
            lte(webhookDeliveries.nextRetryAt, now),
          ),
        )
        .limit(limit),
    );

    let deliveredCount = 0;
    let failedCount = 0;
    for (const row of due) {
      if (!row.webhookUrl || !row.webhookSecretEnc || !row.webhookSecretNonce) {
        continue;
      }
      const nextAttempt = row.attemptCount + 1;
      const payload: WebhookEventPayload = {
        event: 'challenge.resolved',
        tenant_id: tenantId,
        app_id: row.appId,
        challenge_id: row.challengeId,
        status: row.challengeStatus,
        resolved_at: (row.resolvedAt ?? now).toISOString(),
      };
      const rawBody = JSON.stringify(payload);
      const tsSeconds = Math.floor(Date.now() / 1000);
      const webhookSecret = decryptAes256Gcm(
        this.config.envelopeMasterKey,
        row.webhookSecretNonce,
        row.webhookSecretEnc,
        Buffer.from(`${tenantId}|${row.appId}|webhook_secret`, 'utf8'),
      ).toString('utf8');
      const signature = signWebhookPayload(webhookSecret, tsSeconds, rawBody);

      let httpStatus: number | null = null;
      let ok = false;
      try {
        const parsed = validateWebhookUrl(row.webhookUrl);
        const pinned = await resolvePinnedSafeIp(parsed.hostname);
        httpStatus = await this.postPinnedHttps(parsed, pinned, rawBody, {
          'content-type': 'application/json',
          'content-length': String(Buffer.byteLength(rawBody, 'utf8')),
          'x-secureauth-delivery-id': row.id,
          'x-secureauth-timestamp': String(tsSeconds),
          'x-secureauth-signature': signature,
        });
        ok = httpStatus >= 200 && httpStatus < 300;
      } catch (err) {
        this.logger.warn('Webhook retry failed', {
          deliveryId: row.id,
          attempt: nextAttempt,
          reason: err instanceof Error ? err.message : 'unknown',
        });
      }

      const nextRetryAt =
        ok || nextAttempt >= MAX_WEBHOOK_ATTEMPTS
          ? null
          : new Date(Date.now() + computeWebhookBackoffSeconds(nextAttempt) * 1000);

      await this.db.withTenantContext(tenantId, async (tx) => {
        await tx
          .update(webhookDeliveries)
          .set({
            status: ok ? 'DELIVERED' : 'FAILED',
            attemptCount: nextAttempt,
            lastHttpStatus: httpStatus,
            deliveredAt: ok ? new Date() : null,
            nextRetryAt,
          })
          .where(eq(webhookDeliveries.id, row.id));
      });

      if (ok) deliveredCount++;
      else failedCount++;
    }

    return { processed: due.length, delivered: deliveredCount, failed: failedCount };
  }

  private postPinnedHttps(
    url: URL,
    pinned: { address: string; family: number },
    body: string,
    headers: Record<string, string>,
  ): Promise<number> {
    return new Promise((resolve, reject) => {
      const req = https.request(
        {
          hostname: url.hostname,
          port: url.port ? Number(url.port) : 443,
          path: `${url.pathname}${url.search}`,
          method: 'POST',
          headers,
          timeout: 5000,
          servername: url.hostname,
          // Pin directly to SSRF-validated IP — closes DNS-rebinding window!
          lookup: (_host, _opts, cb) => {
            cb(null, pinned.address, pinned.family);
          },
        },
        (res) => {
          res.resume();
          res.on('end', () => resolve(res.statusCode ?? 0));
        },
      );
      req.on('timeout', () => {
        req.destroy(new Error('Webhook request timed out'));
      });
      req.on('error', reject);
      req.write(body);
      req.end();
    });
  }
}
