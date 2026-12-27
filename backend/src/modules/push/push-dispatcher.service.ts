import { Inject, Injectable } from '@nestjs/common';
import { sign as cryptoSign } from 'node:crypto';
import * as http2 from 'node:http2';
import { APP_CONFIG, AppConfig } from '../../common/config';
import { RedactingLogger } from '../../common/redacting-logger';

export interface WakeupDispatchInput {
  provider: 'FCM' | 'APNS';
  pushToken: string;
  challengeId: string;
}

export interface WakeupDispatchResult {
  delivered: boolean;
  mode: 'fcm_v1' | 'apns_h2' | 'unconfigured';
  error?: string;
}

/**
 * Strictly opaque push wake-up payload builder (Rule #6, SYSTEM_ARCHITECTURE.md §6).
 * NEVER contains `match_number`, RP secrets, or approve/deny action buttons.
 */
export function buildOpaqueWakeupPayload(challengeId: string): {
  type: 'auth_challenge';
  cid: string;
  v: 1;
} {
  return { type: 'auth_challenge', cid: challengeId, v: 1 };
}

/**
 * Push notification dispatcher wrapping FCM HTTP v1 and APNs HTTP/2.
 * Falls back cleanly to `unconfigured` mode when provider credentials are omitted.
 */
@Injectable()
export class PushDispatcherService {
  private readonly logger = new RedactingLogger('PushDispatcher');
  private fcmAccessToken: { token: string; expiresAtMs: number } | null = null;

  constructor(@Inject(APP_CONFIG) private readonly config: AppConfig) {}

  async sendWakeup(input: WakeupDispatchInput): Promise<WakeupDispatchResult> {
    const payload = buildOpaqueWakeupPayload(input.challengeId);
    if (input.provider === 'FCM') {
      if (!this.config.fcm) {
        this.logger.info('FCM not configured; device may pull pending challenge directly', {
          challengeId: input.challengeId,
        });
        return { delivered: false, mode: 'unconfigured' };
      }
      return this.sendFcmV1(input.pushToken, payload);
    }

    if (!this.config.apns) {
      this.logger.info('APNs not configured; device may pull pending challenge directly', {
        challengeId: input.challengeId,
      });
      return { delivered: false, mode: 'unconfigured' };
    }
    return this.sendApnsH2(input.pushToken, payload);
  }

  private async getFcmAccessToken(): Promise<string> {
    if (this.fcmAccessToken && Date.now() < this.fcmAccessToken.expiresAtMs - 60_000) {
      return this.fcmAccessToken.token;
    }
    const fcm = this.config.fcm!;
    const now = Math.floor(Date.now() / 1000);
    const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
    const claim = Buffer.from(
      JSON.stringify({
        iss: fcm.clientEmail,
        scope: 'https://www.googleapis.com/auth/firebase.messaging',
        aud: 'https://oauth2.googleapis.com/token',
        iat: now,
        exp: now + 3600,
      }),
    ).toString('base64url');
    const sig = cryptoSign('sha256', Buffer.from(`${header}.${claim}`), fcm.privateKeyPem).toString(
      'base64url',
    );
    const assertion = `${header}.${claim}.${sig}`;

    const res = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
        assertion,
      }),
    });
    if (!res.ok) {
      throw new Error(`FCM OAuth token exchange failed (${res.status})`);
    }
    const json = (await res.json()) as { access_token: string; expires_in: number };
    this.fcmAccessToken = {
      token: json.access_token,
      expiresAtMs: Date.now() + json.expires_in * 1000,
    };
    return json.access_token;
  }

  private async sendFcmV1(
    deviceToken: string,
    payload: { type: 'auth_challenge'; cid: string; v: 1 },
  ): Promise<WakeupDispatchResult> {
    try {
      const accessToken = await this.getFcmAccessToken();
      const url = `https://fcm.googleapis.com/v1/projects/${this.config.fcm!.projectId}/messages:send`;
      const res = await fetch(url, {
        method: 'POST',
        headers: {
          authorization: `Bearer ${accessToken}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({
          message: {
            token: deviceToken,
            data: { type: payload.type, cid: payload.cid, v: String(payload.v) },
            android: { priority: 'HIGH', ttl: '60s' },
          },
        }),
      });
      if (!res.ok) {
        return { delivered: false, mode: 'fcm_v1', error: `HTTP ${res.status}` };
      }
      return { delivered: true, mode: 'fcm_v1' };
    } catch (err) {
      return {
        delivered: false,
        mode: 'fcm_v1',
        error: err instanceof Error ? err.message : 'FCM dispatch failed',
      };
    }
  }

  private buildApnsJwt(): string {
    const apns = this.config.apns!;
    const header = Buffer.from(JSON.stringify({ alg: 'ES256', kid: apns.keyId })).toString('base64url');
    const claims = Buffer.from(
      JSON.stringify({ iss: apns.teamId, iat: Math.floor(Date.now() / 1000) }),
    ).toString('base64url');
    const sig = cryptoSign(
      'sha256',
      Buffer.from(`${header}.${claims}`),
      { key: apns.privateKeyPem, dsaEncoding: 'ieee-p1363' },
    ).toString('base64url');
    return `${header}.${claims}.${sig}`;
  }

  private sendApnsH2(
    deviceToken: string,
    payload: { type: 'auth_challenge'; cid: string; v: 1 },
  ): Promise<WakeupDispatchResult> {
    const apns = this.config.apns!;
    const authority = apns.production
      ? 'https://api.push.apple.com'
      : 'https://api.sandbox.push.apple.com';
    const jwt = this.buildApnsJwt();
    const body = JSON.stringify({
      aps: { 'content-available': 1, alert: { title: 'Sign-in request', body: 'Open SecureAuth to verify' } },
      sa: payload,
    });

    return new Promise((resolve) => {
      const client = http2.connect(authority);
      client.on('error', (err) => {
        client.close();
        resolve({ delivered: false, mode: 'apns_h2', error: err.message });
      });
      const req = client.request({
        ':method': 'POST',
        ':path': `/3/device/${deviceToken}`,
        authorization: `bearer ${jwt}`,
        'apns-topic': apns.bundleId,
        'apns-push-type': 'alert',
        'apns-priority': '10',
        'content-type': 'application/json',
      });
      let status = 0;
      req.on('response', (headers) => {
        status = Number(headers[':status'] ?? 0);
      });
      req.on('end', () => {
        client.close();
        resolve(
          status >= 200 && status < 300
            ? { delivered: true, mode: 'apns_h2' }
            : { delivered: false, mode: 'apns_h2', error: `HTTP ${status}` },
        );
      });
      req.on('error', (err) => {
        client.close();
        resolve({ delivered: false, mode: 'apns_h2', error: err.message });
      });
      req.end(body);
    });
  }
}
