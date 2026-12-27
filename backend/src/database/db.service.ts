import { Injectable, OnModuleDestroy } from '@nestjs/common';
import { drizzle, NodePgDatabase } from 'drizzle-orm/node-postgres';
import { sql } from 'drizzle-orm';
import { Pool } from 'pg';
import * as schema from './schema';

export type SecureAuthDb = NodePgDatabase<typeof schema>;

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Database Service enforcing transaction-local PostgreSQL RLS context (ADR-002).
 *
 * Every tenant-scoped operation MUST execute inside `withTenantContext(tenantId, fn)`.
 * Because `set_config(..., true)` is transaction-local, pooled connections never leak
 * tenant context across concurrent requests.
 */
@Injectable()
export class DbService implements OnModuleDestroy {
  private readonly pool: Pool | null;
  readonly db: SecureAuthDb | null;

  constructor() {
    const connectionString = process.env.DATABASE_URL;
    if (connectionString) {
      this.pool = new Pool({
        connectionString,
        max: 20,
        idleTimeoutMillis: 30_000,
        connectionTimeoutMillis: 5_000,
      });
      this.db = drizzle(this.pool, { schema });
    } else {
      this.pool = null;
      this.db = null;
    }
  }

  isConfigured(): boolean {
    return this.db !== null;
  }

  async checkConnectivity(): Promise<boolean> {
    if (!this.pool) return false;
    try {
      await this.pool.query('SELECT 1');
      return true;
    } catch {
      return false;
    }
  }

  async withTenantContext<T>(
    tenantId: string,
    fn: (tx: SecureAuthDb) => Promise<T>,
  ): Promise<T> {
    if (!UUID_PATTERN.test(tenantId)) {
      throw new Error('Invalid tenant ID format for RLS context');
    }
    if (!this.db) {
      throw new Error('DATABASE_URL is not configured');
    }
    return this.db.transaction(async (tx) => {
      await tx.execute(sql`SELECT set_config('app.current_tenant_id', ${tenantId}, true)`);
      return fn(tx as unknown as SecureAuthDb);
    });
  }

  /**
   * Executes backup_vault queries explicitly outside any push_core tenant context (ADR-006).
   */
  async withBackupScope<T>(fn: (tx: SecureAuthDb) => Promise<T>): Promise<T> {
    if (!this.db) {
      throw new Error('DATABASE_URL is not configured');
    }
    return this.db.transaction(async (tx) => {
      await tx.execute(sql`SELECT set_config('app.current_tenant_id', '', true)`);
      return fn(tx as unknown as SecureAuthDb);
    });
  }

  async onModuleDestroy(): Promise<void> {
    if (this.pool) {
      await this.pool.end();
    }
  }
}
