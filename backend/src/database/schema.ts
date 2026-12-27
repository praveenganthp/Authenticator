import {
  bigserial,
  boolean,
  customType,
  inet,
  integer,
  bigint,
  jsonb,
  pgSchema,
  smallint,
  text,
  timestamp,
  unique,
  uuid,
} from 'drizzle-orm/pg-core';

const bytea = customType<{ data: Buffer; driverData: Buffer }>({
  dataType() {
    return 'bytea';
  },
});

/**
 * Push Authentication Schema (`push_core`) — strict multi-tenant PostgreSQL RLS (ADR-002).
 * Contains ZERO third-party TOTP/HOTP secrets.
 */
export const pushCore = pgSchema('push_core');

export const tenants = pushCore.table('tenants', {
  id: uuid('id').primaryKey(),
  slug: text('slug').notNull().unique(),
  displayName: text('display_name').notNull(),
  status: text('status').notNull().default('ACTIVE'),
  requireNumberMatching: boolean('require_number_matching').notNull().default(true),
  matchDigits: smallint('match_digits').notNull().default(2),
  challengeTtlSeconds: smallint('challenge_ttl_seconds').notNull().default(60),
  maxMatchAttempts: smallint('max_match_attempts').notNull().default(3),
  requireHwAttestation: boolean('require_hw_attestation').notNull().default(false),
  blockCompromisedDev: boolean('block_compromised_dev').notNull().default(false),
  recoveryCooldownHours: smallint('recovery_cooldown_hours').notNull().default(24),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
});

export const users = pushCore.table('users', {
  id: uuid('id').primaryKey(),
  emailHash: bytea('email_hash').unique(),
  displayHandle: text('display_handle'),
  status: text('status').notNull().default('ACTIVE'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
  deletedAt: timestamp('deleted_at', { withTimezone: true }),
});

export const tenantMemberships = pushCore.table(
  'tenant_memberships',
  {
    id: uuid('id').primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'cascade' }),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    externalUserRef: text('external_user_ref').notNull(),
    role: text('role').notNull().default('MEMBER'),
    status: text('status').notNull().default('ACTIVE'),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [
    unique().on(t.tenantId, t.userId),
    unique().on(t.tenantId, t.externalUserRef),
  ],
);

export const applications = pushCore.table('applications', {
  id: uuid('id').primaryKey(),
  tenantId: uuid('tenant_id')
    .notNull()
    .references(() => tenants.id, { onDelete: 'cascade' }),
  name: text('name').notNull(),
  clientId: text('client_id').notNull().unique(),
  clientSecretHash: text('client_secret_hash').notNull(),
  logoUrl: text('logo_url'),
  webhookUrl: text('webhook_url'),
  webhookSecretEnc: bytea('webhook_secret_enc'),
  webhookSecretNonce: bytea('webhook_secret_nonce'),
  status: text('status').notNull().default('ACTIVE'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
});

export const enrollmentTokens = pushCore.table('enrollment_tokens', {
  id: uuid('id').primaryKey(),
  tenantId: uuid('tenant_id')
    .notNull()
    .references(() => tenants.id, { onDelete: 'cascade' }),
  userId: uuid('user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  tokenHash: bytea('token_hash').notNull().unique(),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  consumedAt: timestamp('consumed_at', { withTimezone: true }),
  createdBy: text('created_by').notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

export const devices = pushCore.table('devices', {
  id: uuid('id').primaryKey(),
  userId: uuid('user_id')
    .notNull()
    .references(() => users.id, { onDelete: 'cascade' }),
  tenantId: uuid('tenant_id')
    .notNull()
    .references(() => tenants.id, { onDelete: 'cascade' }),
  platform: text('platform').notNull(),
  friendlyName: text('friendly_name').notNull(),
  osVersion: text('os_version'),
  appVersion: text('app_version'),
  pushProvider: text('push_provider').notNull(),
  pushTokenEnc: bytea('push_token_enc'),
  pushTokenNonce: bytea('push_token_nonce'),
  securityLevel: text('security_level').notNull(),
  attestationStatus: text('attestation_status').notNull().default('UNVERIFIED'),
  attestationCheckedAt: timestamp('attestation_checked_at', { withTimezone: true }),
  status: text('status').notNull().default('ACTIVE'),
  lastActiveAt: timestamp('last_active_at', { withTimezone: true }),
  revokedAt: timestamp('revoked_at', { withTimezone: true }),
  revokedReason: text('revoked_reason'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

export const deviceKeys = pushCore.table('device_keys', {
  id: uuid('id').primaryKey(),
  tenantId: uuid('tenant_id')
    .notNull()
    .references(() => tenants.id, { onDelete: 'cascade' }),
  deviceId: uuid('device_id')
    .notNull()
    .references(() => devices.id, { onDelete: 'cascade' }),
  algorithm: text('algorithm').notNull().default('ES256'),
  publicKeySpki: bytea('public_key_spki').notNull(),
  publicKeyFingerprint: bytea('public_key_fingerprint').notNull().unique(),
  securityLevel: text('security_level').notNull(),
  status: text('status').notNull().default('ACTIVE'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  rotatedAt: timestamp('rotated_at', { withTimezone: true }),
  revokedAt: timestamp('revoked_at', { withTimezone: true }),
});

export const authChallenges = pushCore.table(
  'auth_challenges',
  {
    id: uuid('id').primaryKey(),
    tenantId: uuid('tenant_id')
      .notNull()
      .references(() => tenants.id, { onDelete: 'cascade' }),
    appId: uuid('app_id')
      .notNull()
      .references(() => applications.id, { onDelete: 'cascade' }),
    userId: uuid('user_id')
      .notNull()
      .references(() => users.id, { onDelete: 'cascade' }),
    targetDeviceId: uuid('target_device_id').references(() => devices.id, { onDelete: 'set null' }),
    idempotencyKey: text('idempotency_key'),
    nonce: bytea('nonce').notNull(),
    matchNumber: text('match_number'),
    actionLabel: text('action_label').notNull(),
    contextIpCoarse: inet('context_ip_coarse'),
    contextGeo: text('context_geo'),
    contextUaSummary: text('context_ua_summary'),
    status: text('status').notNull().default('PENDING'),
    failedAttempts: smallint('failed_attempts').notNull().default(0),
    maxAttempts: smallint('max_attempts').notNull().default(3),
    approvedKeyId: uuid('approved_key_id').references(() => deviceKeys.id),
    responseSignature: bytea('response_signature'),
    pushDispatchedAt: timestamp('push_dispatched_at', { withTimezone: true }),
    expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
    resolvedAt: timestamp('resolved_at', { withTimezone: true }),
    createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  },
  (t) => [unique().on(t.tenantId, t.appId, t.idempotencyKey)],
);

export const webhookDeliveries = pushCore.table('webhook_deliveries', {
  id: uuid('id').primaryKey(),
  tenantId: uuid('tenant_id')
    .notNull()
    .references(() => tenants.id, { onDelete: 'cascade' }),
  appId: uuid('app_id')
    .notNull()
    .references(() => applications.id, { onDelete: 'cascade' }),
  challengeId: uuid('challenge_id')
    .notNull()
    .references(() => authChallenges.id, { onDelete: 'cascade' }),
  status: text('status').notNull().default('PENDING'),
  attemptCount: smallint('attempt_count').notNull().default(0),
  lastHttpStatus: smallint('last_http_status'),
  nextRetryAt: timestamp('next_retry_at', { withTimezone: true }),
  deliveredAt: timestamp('delivered_at', { withTimezone: true }),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

export const auditEvents = pushCore.table('audit_events', {
  id: bigserial('id', { mode: 'bigint' }).primaryKey(),
  eventUuid: uuid('event_uuid').notNull().unique(),
  tenantId: uuid('tenant_id')
    .notNull()
    .references(() => tenants.id),
  actorType: text('actor_type').notNull(),
  actorId: uuid('actor_id'),
  eventType: text('event_type').notNull(),
  resourceType: text('resource_type').notNull(),
  resourceId: text('resource_id'),
  outcome: text('outcome').notNull(),
  metadataJson: jsonb('metadata_json').$type<Record<string, unknown>>().notNull().default({}),
  prevHash: bytea('prev_hash').notNull(),
  entryHash: bytea('entry_hash').notNull(),
  occurredAt: timestamp('occurred_at', { withTimezone: true }).notNull().defaultNow(),
});

export const deviceAuthNonces = pushCore.table('device_auth_nonces', {
  id: uuid('id').primaryKey(),
  tenantId: uuid('tenant_id')
    .notNull()
    .references(() => tenants.id, { onDelete: 'cascade' }),
  deviceId: uuid('device_id')
    .notNull()
    .references(() => devices.id, { onDelete: 'cascade' }),
  nonceHash: bytea('nonce_hash').notNull().unique(),
  expiresAt: timestamp('expires_at', { withTimezone: true }).notNull(),
  consumedAt: timestamp('consumed_at', { withTimezone: true }),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
});

/**
 * Isolated Zero-Knowledge E2EE Backup Schema (`backup_vault`) — ADR-006.
 * ZERO foreign keys to `push_core.tenants` or `push_core.applications`.
 */
export const backupVault = pgSchema('backup_vault');

export const backupAuthCredentials = backupVault.table('backup_auth_credentials', {
  id: uuid('id').primaryKey(),
  authSubject: text('auth_subject').notNull().unique(),
  passwordHash: text('password_hash').notNull(),
  status: text('status').notNull().default('ACTIVE'),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
});

export const backupAccounts = backupVault.table('backup_accounts', {
  id: uuid('id').primaryKey(),
  authSubjectHash: bytea('auth_subject_hash').notNull().unique(),
  quotaBytes: bigint('quota_bytes', { mode: 'number' }).notNull().default(10_485_760),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  deletedAt: timestamp('deleted_at', { withTimezone: true }),
});

export const vaultSnapshots = backupVault.table('vault_snapshots', {
  backupId: uuid('backup_id').primaryKey(),
  backupAccountId: uuid('backup_account_id')
    .notNull()
    .references(() => backupAccounts.id, { onDelete: 'cascade' }),
  revision: integer('revision').notNull().default(1),
  envelopeVersion: smallint('envelope_version').notNull().default(1),
  objectStorageKey: text('object_storage_key').notNull().unique(),
  ciphertextSizeBytes: integer('ciphertext_size_bytes').notNull(),
  ciphertextSha256: bytea('ciphertext_sha256').notNull(),
  clientUpdatedAt: timestamp('client_updated_at', { withTimezone: true }).notNull(),
  createdAt: timestamp('created_at', { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp('updated_at', { withTimezone: true }).notNull().defaultNow(),
});
