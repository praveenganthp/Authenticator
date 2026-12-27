-- SecureAuth Phase 6 Initial Migration
-- Enforces strict PostgreSQL Row-Level Security (ADR-002), audit immutability,
-- and complete isolation between `push_core` and `backup_vault` (ADR-006).

CREATE SCHEMA IF NOT EXISTS push_core;
CREATE SCHEMA IF NOT EXISTS backup_vault;

-- Non-superuser application role (NEVER grant SUPERUSER or BYPASSRLS)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'secureauth_app') THEN
        CREATE ROLE secureauth_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

-- =====================================================================
-- 1. PUSH AUTHENTICATION SCHEMA (push_core)
-- =====================================================================

CREATE TABLE IF NOT EXISTS push_core.tenants (
    id                      UUID PRIMARY KEY,
    slug                    TEXT NOT NULL UNIQUE,
    display_name            TEXT NOT NULL,
    status                  TEXT NOT NULL DEFAULT 'ACTIVE'
                            CHECK (status IN ('ACTIVE', 'SUSPENDED', 'DELETING')),
    require_number_matching BOOLEAN NOT NULL DEFAULT TRUE,
    match_digits            SMALLINT NOT NULL DEFAULT 2 CHECK (match_digits BETWEEN 2 AND 3),
    challenge_ttl_seconds   SMALLINT NOT NULL DEFAULT 60 CHECK (challenge_ttl_seconds BETWEEN 30 AND 120),
    max_match_attempts      SMALLINT NOT NULL DEFAULT 3 CHECK (max_match_attempts BETWEEN 1 AND 5),
    require_hw_attestation  BOOLEAN NOT NULL DEFAULT FALSE,
    block_compromised_dev   BOOLEAN NOT NULL DEFAULT FALSE,
    recovery_cooldown_hours SMALLINT NOT NULL DEFAULT 24 CHECK (recovery_cooldown_hours BETWEEN 0 AND 168),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS push_core.users (
    id                      UUID PRIMARY KEY,
    email_hash              BYTEA UNIQUE,
    display_handle          TEXT,
    status                  TEXT NOT NULL DEFAULT 'ACTIVE'
                            CHECK (status IN ('ACTIVE', 'SUSPENDED', 'DELETED')),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at              TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS push_core.tenant_memberships (
    id                      UUID PRIMARY KEY,
    tenant_id               UUID NOT NULL REFERENCES push_core.tenants(id) ON DELETE CASCADE,
    user_id                 UUID NOT NULL REFERENCES push_core.users(id) ON DELETE CASCADE,
    external_user_ref       TEXT NOT NULL,
    role                    TEXT NOT NULL DEFAULT 'MEMBER'
                            CHECK (role IN ('MEMBER', 'AUDITOR', 'ADMIN')),
    status                  TEXT NOT NULL DEFAULT 'ACTIVE'
                            CHECK (status IN ('ACTIVE', 'SUSPENDED', 'DELETED')),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, user_id),
    UNIQUE (tenant_id, external_user_ref)
);

CREATE TABLE IF NOT EXISTS push_core.applications (
    id                      UUID PRIMARY KEY,
    tenant_id               UUID NOT NULL REFERENCES push_core.tenants(id) ON DELETE CASCADE,
    name                    TEXT NOT NULL,
    client_id               TEXT NOT NULL UNIQUE,
    client_secret_hash      TEXT NOT NULL,
    logo_url                TEXT,
    webhook_url             TEXT,
    webhook_secret_enc      BYTEA,
    webhook_secret_nonce    BYTEA,
    status                  TEXT NOT NULL DEFAULT 'ACTIVE'
                            CHECK (status IN ('ACTIVE', 'DISABLED', 'REVOKED')),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS push_core.enrollment_tokens (
    id                      UUID PRIMARY KEY,
    tenant_id               UUID NOT NULL REFERENCES push_core.tenants(id) ON DELETE CASCADE,
    user_id                 UUID NOT NULL REFERENCES push_core.users(id) ON DELETE CASCADE,
    token_hash              BYTEA NOT NULL UNIQUE,
    expires_at              TIMESTAMPTZ NOT NULL,
    consumed_at             TIMESTAMPTZ,
    created_by              TEXT NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS push_core.devices (
    id                      UUID PRIMARY KEY,
    user_id                 UUID NOT NULL REFERENCES push_core.users(id) ON DELETE CASCADE,
    tenant_id               UUID NOT NULL REFERENCES push_core.tenants(id) ON DELETE CASCADE,
    platform                TEXT NOT NULL CHECK (platform IN ('ANDROID', 'IOS')),
    friendly_name           TEXT NOT NULL,
    os_version              TEXT,
    app_version             TEXT,
    push_provider           TEXT NOT NULL CHECK (push_provider IN ('FCM', 'APNS')),
    push_token_enc          BYTEA,
    push_token_nonce        BYTEA,
    security_level          TEXT NOT NULL
                            CHECK (security_level IN ('HARDWARE_SECURE_ELEMENT', 'HARDWARE_TEE', 'SOFTWARE_FALLBACK')),
    attestation_status      TEXT NOT NULL DEFAULT 'UNVERIFIED'
                            CHECK (attestation_status IN ('VERIFIED', 'ADVISORY', 'FAILED', 'UNVERIFIED')),
    attestation_checked_at  TIMESTAMPTZ,
    status                  TEXT NOT NULL DEFAULT 'ACTIVE'
                            CHECK (status IN ('ACTIVE', 'REVOKED', 'PENDING_RECOVERY')),
    last_active_at          TIMESTAMPTZ,
    revoked_at              TIMESTAMPTZ,
    revoked_reason          TEXT,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS push_core.device_keys (
    id                      UUID PRIMARY KEY,
    tenant_id               UUID NOT NULL REFERENCES push_core.tenants(id) ON DELETE CASCADE,
    device_id               UUID NOT NULL REFERENCES push_core.devices(id) ON DELETE CASCADE,
    algorithm               TEXT NOT NULL DEFAULT 'ES256' CHECK (algorithm = 'ES256'),
    public_key_spki         BYTEA NOT NULL,
    public_key_fingerprint  BYTEA NOT NULL UNIQUE,
    security_level          TEXT NOT NULL
                            CHECK (security_level IN ('HARDWARE_SECURE_ELEMENT', 'HARDWARE_TEE', 'SOFTWARE_FALLBACK')),
    status                  TEXT NOT NULL DEFAULT 'ACTIVE'
                            CHECK (status IN ('ACTIVE', 'ROTATED', 'REVOKED')),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    rotated_at              TIMESTAMPTZ,
    revoked_at              TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS push_core.auth_challenges (
    id                      UUID PRIMARY KEY,
    tenant_id               UUID NOT NULL REFERENCES push_core.tenants(id) ON DELETE CASCADE,
    app_id                  UUID NOT NULL REFERENCES push_core.applications(id) ON DELETE CASCADE,
    user_id                 UUID NOT NULL REFERENCES push_core.users(id) ON DELETE CASCADE,
    target_device_id        UUID REFERENCES push_core.devices(id) ON DELETE SET NULL,
    idempotency_key         TEXT,
    nonce                   BYTEA NOT NULL,
    match_number            TEXT,
    action_label            TEXT NOT NULL,
    context_ip_coarse       INET,
    context_geo             TEXT,
    context_ua_summary      TEXT,
    status                  TEXT NOT NULL DEFAULT 'PENDING'
                            CHECK (status IN ('PENDING', 'APPROVED', 'DENIED', 'EXPIRED', 'FAILED_LOCKED', 'REPORTED_SUSPICIOUS', 'CANCELLED')),
    failed_attempts         SMALLINT NOT NULL DEFAULT 0,
    max_attempts            SMALLINT NOT NULL DEFAULT 3,
    approved_key_id         UUID REFERENCES push_core.device_keys(id),
    response_signature      BYTEA,
    push_dispatched_at      TIMESTAMPTZ,
    expires_at              TIMESTAMPTZ NOT NULL,
    resolved_at             TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, app_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_challenges_pending_user
    ON push_core.auth_challenges(tenant_id, user_id, expires_at)
    WHERE status = 'PENDING';

CREATE TABLE IF NOT EXISTS push_core.webhook_deliveries (
    id                      UUID PRIMARY KEY,
    tenant_id               UUID NOT NULL REFERENCES push_core.tenants(id) ON DELETE CASCADE,
    app_id                  UUID NOT NULL REFERENCES push_core.applications(id) ON DELETE CASCADE,
    challenge_id            UUID NOT NULL REFERENCES push_core.auth_challenges(id) ON DELETE CASCADE,
    status                  TEXT NOT NULL DEFAULT 'PENDING'
                            CHECK (status IN ('PENDING', 'DELIVERED', 'FAILED')),
    attempt_count           SMALLINT NOT NULL DEFAULT 0,
    last_http_status        SMALLINT,
    next_retry_at           TIMESTAMPTZ,
    delivered_at            TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS push_core.audit_events (
    id                      BIGSERIAL PRIMARY KEY,
    event_uuid              UUID NOT NULL UNIQUE,
    tenant_id               UUID NOT NULL REFERENCES push_core.tenants(id),
    actor_type              TEXT NOT NULL
                            CHECK (actor_type IN ('USER', 'DEVICE', 'RP_APP', 'ADMIN', 'SYSTEM')),
    actor_id                UUID,
    event_type              TEXT NOT NULL,
    resource_type           TEXT NOT NULL,
    resource_id             TEXT,
    outcome                 TEXT NOT NULL CHECK (outcome IN ('SUCCESS', 'FAILURE', 'DENIED')),
    metadata_json           JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash               BYTEA NOT NULL,
    entry_hash              BYTEA NOT NULL,
    occurred_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_audit_tenant_time
    ON push_core.audit_events(tenant_id, occurred_at DESC);

-- =====================================================================
-- 2. MANDATORY ROW-LEVEL SECURITY (FAIL-CLOSED) ON ALL TENANT TABLES
-- =====================================================================

ALTER TABLE push_core.tenant_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE push_core.tenant_memberships FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON push_core.tenant_memberships;
CREATE POLICY tenant_isolation_policy ON push_core.tenant_memberships
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE push_core.applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE push_core.applications FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON push_core.applications;
CREATE POLICY tenant_isolation_policy ON push_core.applications
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE push_core.enrollment_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE push_core.enrollment_tokens FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON push_core.enrollment_tokens;
CREATE POLICY tenant_isolation_policy ON push_core.enrollment_tokens
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE push_core.devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE push_core.devices FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON push_core.devices;
CREATE POLICY tenant_isolation_policy ON push_core.devices
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE push_core.device_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE push_core.device_keys FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON push_core.device_keys;
CREATE POLICY tenant_isolation_policy ON push_core.device_keys
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE push_core.auth_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE push_core.auth_challenges FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON push_core.auth_challenges;
CREATE POLICY tenant_isolation_policy ON push_core.auth_challenges
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE push_core.webhook_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE push_core.webhook_deliveries FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON push_core.webhook_deliveries;
CREATE POLICY tenant_isolation_policy ON push_core.webhook_deliveries
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE push_core.audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE push_core.audit_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON push_core.audit_events;
CREATE POLICY tenant_isolation_policy ON push_core.audit_events
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

-- =====================================================================
-- 3. ISOLATED E2EE BACKUP SCHEMA (backup_vault) — ZERO FKs TO push_core
-- =====================================================================

CREATE TABLE IF NOT EXISTS backup_vault.backup_accounts (
    id                      UUID PRIMARY KEY,
    auth_subject_hash       BYTEA NOT NULL UNIQUE,
    quota_bytes             BIGINT NOT NULL DEFAULT 10485760 CHECK (quota_bytes > 0),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at              TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS backup_vault.vault_snapshots (
    backup_id               UUID PRIMARY KEY,
    backup_account_id       UUID NOT NULL REFERENCES backup_vault.backup_accounts(id) ON DELETE CASCADE,
    revision                INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
    envelope_version        SMALLINT NOT NULL DEFAULT 1,
    object_storage_key      TEXT NOT NULL UNIQUE,
    ciphertext_size_bytes   INTEGER NOT NULL CHECK (ciphertext_size_bytes > 0 AND ciphertext_size_bytes <= 10485760),
    ciphertext_sha256       BYTEA NOT NULL,
    client_updated_at       TIMESTAMPTZ NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- =====================================================================
-- 4. LEAST-PRIVILEGE GRANTS & AUDIT IMMUTABILITY
-- =====================================================================

GRANT USAGE ON SCHEMA push_core, backup_vault TO secureauth_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA push_core TO secureauth_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA backup_vault TO secureauth_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA push_core TO secureauth_app;

-- Strictly revoke mutation/deletion on append-only audit trail
REVOKE UPDATE, DELETE, TRUNCATE ON push_core.audit_events FROM secureauth_app;
GRANT SELECT, INSERT ON push_core.audit_events TO secureauth_app;
