import { Injectable } from '@nestjs/common';
import { desc, eq } from 'drizzle-orm';
import { randomUUID } from 'node:crypto';
import { computeAuditEntryHash, constantTimeEqual, GENESIS_AUDIT_HASH } from '../../common/crypto-utils';
import { redactObject } from '../../common/redacting-logger';
import { SecureAuthDb } from '../../database/db.service';
import { auditEvents } from '../../database/schema';

export interface AppendAuditInput {
  tenantId: string;
  actorType: 'USER' | 'DEVICE' | 'RP_APP' | 'ADMIN' | 'SYSTEM';
  actorId: string | null;
  eventType: string;
  resourceType: string;
  resourceId: string | null;
  outcome: 'SUCCESS' | 'FAILURE' | 'DENIED';
  metadata?: Record<string, unknown>;
}

export interface AuditChainVerification {
  valid: boolean;
  checkedCount: number;
  brokenAtEventUuid?: string;
}

/**
 * Append-only hash-chained audit trail (ADR-002, docs/DATABASE_DESIGN.md §3.2).
 * Must always run inside `db.withTenantContext(tenantId, ...)` so RLS scopes the chain per tenant.
 */
@Injectable()
export class AuditService {
  async appendInTransaction(tx: SecureAuthDb, input: AppendAuditInput): Promise<{ eventUuid: string; entryHashHex: string }> {
    const [latest] = await tx
      .select({ entryHash: auditEvents.entryHash })
      .from(auditEvents)
      .where(eq(auditEvents.tenantId, input.tenantId))
      .orderBy(desc(auditEvents.id))
      .limit(1);

    const prevHash = latest?.entryHash ?? GENESIS_AUDIT_HASH;
    const eventUuid = randomUUID();
    const occurredAt = new Date();
    const sanitizedMeta = (redactObject(input.metadata ?? {}) as Record<string, unknown>) ?? {};

    const entryHash = computeAuditEntryHash(prevHash, {
      eventUuid,
      tenantId: input.tenantId,
      actorType: input.actorType,
      actorId: input.actorId,
      eventType: input.eventType,
      resourceType: input.resourceType,
      resourceId: input.resourceId,
      outcome: input.outcome,
      metadataJson: sanitizedMeta,
      occurredAtIso: occurredAt.toISOString(),
    });

    await tx.insert(auditEvents).values({
      eventUuid,
      tenantId: input.tenantId,
      actorType: input.actorType,
      actorId: input.actorId,
      eventType: input.eventType,
      resourceType: input.resourceType,
      resourceId: input.resourceId,
      outcome: input.outcome,
      metadataJson: sanitizedMeta,
      prevHash,
      entryHash,
      occurredAt,
    });

    return { eventUuid, entryHashHex: entryHash.toString('hex') };
  }

  /**
   * Verifies tamper-evident SHA-256 hash chain over ordered rows.
   */
  verifyChain(
    events: Array<{
      eventUuid: string;
      tenantId: string;
      actorType: string;
      actorId: string | null;
      eventType: string;
      resourceType: string;
      resourceId: string | null;
      outcome: string;
      metadataJson: Record<string, unknown>;
      prevHash: Buffer;
      entryHash: Buffer;
      occurredAt: Date;
    }>,
  ): AuditChainVerification {
    let expectedPrev: Buffer = GENESIS_AUDIT_HASH;
    for (const row of events) {
      if (!constantTimeEqual(row.prevHash, expectedPrev)) {
        return { valid: false, checkedCount: events.length, brokenAtEventUuid: row.eventUuid };
      }
      const recomputed = computeAuditEntryHash(row.prevHash, {
        eventUuid: row.eventUuid,
        tenantId: row.tenantId,
        actorType: row.actorType,
        actorId: row.actorId,
        eventType: row.eventType,
        resourceType: row.resourceType,
        resourceId: row.resourceId,
        outcome: row.outcome,
        metadataJson: row.metadataJson,
        occurredAtIso: row.occurredAt.toISOString(),
      });
      if (!constantTimeEqual(recomputed, row.entryHash)) {
        return { valid: false, checkedCount: events.length, brokenAtEventUuid: row.eventUuid };
      }
      expectedPrev = row.entryHash;
    }
    return { valid: true, checkedCount: events.length };
  }
}
