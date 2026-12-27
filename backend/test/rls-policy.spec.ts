import * as fs from 'node:fs';
import * as path from 'node:path';

const MIGRATION_PATH = path.resolve(
  __dirname,
  '../src/database/migrations/0001_init_schemas_and_rls.sql',
);
const DB_SERVICE_PATH = path.resolve(__dirname, '../src/database/db.service.ts');

const TENANT_TABLES = [
  'tenant_memberships',
  'applications',
  'enrollment_tokens',
  'devices',
  'device_keys',
  'auth_challenges',
  'webhook_deliveries',
  'audit_events',
];

describe('PostgreSQL RLS & schema isolation static security audit (ADR-002, ADR-006)', () => {
  const migrationSql = fs.readFileSync(MIGRATION_PATH, 'utf8');
  const dbServiceSrc = fs.readFileSync(DB_SERVICE_PATH, 'utf8');

  it('creates non-superuser secureauth_app role without BYPASSRLS', () => {
    expect(migrationSql).toMatch(/CREATE ROLE secureauth_app\s+NOLOGIN\s+NOSUPERUSER\s+NOCREATEDB\s+NOCREATEROLE\s+NOBYPASSRLS/i);
  });

  it('enables and FORCES fail-closed Row-Level Security on every tenant-scoped table', () => {
    for (const table of TENANT_TABLES) {
      expect(migrationSql).toContain(`ALTER TABLE push_core.${table} ENABLE ROW LEVEL SECURITY;`);
      expect(migrationSql).toContain(`ALTER TABLE push_core.${table} FORCE ROW LEVEL SECURITY;`);
      expect(migrationSql).toContain(`CREATE POLICY tenant_isolation_policy ON push_core.${table}`);
    }
    expect(migrationSql).toContain(
      "NULLIF(current_setting('app.current_tenant_id', true), '')::uuid",
    );
  });

  it('revokes UPDATE, DELETE, and TRUNCATE on append-only audit_events', () => {
    expect(migrationSql).toContain(
      'REVOKE UPDATE, DELETE, TRUNCATE ON push_core.audit_events FROM secureauth_app;',
    );
  });

  it('isolates backup_vault with ZERO foreign keys referencing push_core', () => {
    const backupSection = migrationSql.split('3. ISOLATED E2EE BACKUP SCHEMA')[1] ?? '';
    const backupTablesOnly = backupSection.split('4. LEAST-PRIVILEGE GRANTS')[0] ?? '';
    expect(backupTablesOnly).toContain('backup_vault.backup_accounts');
    expect(backupTablesOnly).toContain('backup_vault.vault_snapshots');
    expect(backupTablesOnly).not.toContain('push_core.');
  });

  it('uses transaction-local set_config(..., true) in DbService', () => {
    expect(dbServiceSrc).toContain("set_config('app.current_tenant_id', ${tenantId}, true)");
    expect(dbServiceSrc).toContain("set_config('app.current_tenant_id', '', true)");
  });

  it('migration 0002 enables FORCE RLS on device_auth_nonces and isolates backup_auth_credentials', () => {
    const m2Path = path.resolve(
      __dirname,
      '../src/database/migrations/0002_backup_auth_and_device_auth.sql',
    );
    const m2 = fs.readFileSync(m2Path, 'utf8');
    expect(m2).toContain('ALTER TABLE push_core.device_auth_nonces ENABLE ROW LEVEL SECURITY;');
    expect(m2).toContain('ALTER TABLE push_core.device_auth_nonces FORCE ROW LEVEL SECURITY;');
    expect(m2).toContain('CREATE POLICY tenant_isolation_policy ON push_core.device_auth_nonces');

    const backupTableSql = m2.split('-- 2. Single-use nonces')[0] ?? '';
    expect(backupTableSql).toContain('backup_vault.backup_auth_credentials');
    expect(backupTableSql).not.toContain('REFERENCES push_core.');
  });
});
