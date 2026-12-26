# SecureAuth — Database Design (Local Vault + Backend PostgreSQL + Redis)

**Document Version:** 1.0.0  
**Status:** Draft for Architecture Review (No Implementation Started)  
**Date:** 2026-12-26

---

## 1. Storage Separation Principle

SecureAuth maintains **three strictly separated storage domains**:

1. **Mobile Local Encrypted Vault (SQLCipher):** Stores all third-party TOTP/HOTP accounts, categories, ordering, local history, and Push Auth enrollment metadata. **Never leaves device in plaintext.**
2. **Backend Push Auth Database (PostgreSQL 16+ with RLS):** Multi-tenant operational data exclusively for **integrated Push Authentication** organizations, users, RP applications, enrolled devices, **public keys only**, challenges, and append-only audit logs. **Contains zero third-party TOTP/HOTP secrets.**
3. **Backend E2EE Backup Store (Separate DB Schema + S3-Compatible Object Storage):** Isolated from Push Auth tenant administration. Stores only opaque client-encrypted backup envelopes and optimistic-lock revision metadata.

---

## 2. Mobile Local Vault Schema (SQLCipher Encrypted SQLite)

Entire database file is encrypted via SQLCipher (AES-256-CBC + HMAC-SHA512 per page, `DBKEY = HKDF-SHA256(DEK, 'secureauth/v1/local-db')`). Sensitive secret bytes receive an additional per-row AES-256-GCM envelope bound via AAD.

```sql
-- OTP & Integrated Service Accounts (Local Device)
CREATE TABLE accounts (
    id                  TEXT PRIMARY KEY,          -- UUIDv7
    account_kind        TEXT NOT NULL,             -- 'TOTP' | 'HOTP' | 'SECUREAUTH_PUSH'
    issuer              TEXT NOT NULL,
    display_name        TEXT NOT NULL,             -- User-editable rename override
    account_label       TEXT NOT NULL,             -- Username / email from URI
    category            TEXT NOT NULL DEFAULT 'OTHER',
                                                   -- PERSONAL|WORK|FINANCE|DEVELOPER|SOCIAL|EDUCATION|OTHER
    sort_order          INTEGER NOT NULL DEFAULT 0,
    icon_token          TEXT,                      -- Local monogram/bundled vector ID ONLY (never URL)

    -- Standard OTP parameters (NULL for SECUREAUTH_PUSH)
    algorithm           TEXT,                      -- 'SHA1' | 'SHA256' | 'SHA512'
    digits              INTEGER,                   -- 6 | 8
    period_seconds      INTEGER,                   -- 15..120 (TOTP only)
    hotp_counter        INTEGER,                   -- >= 0 monotonic (HOTP only)

    -- Double-encrypted secret material (AES-256-GCM under SECKEY)
    -- AAD = id || '|' || account_kind || '|' || created_at_epoch_ms
    secret_ciphertext   BLOB,
    secret_nonce        BLOB,                      -- 12 bytes CSPRNG
    secret_key_version  INTEGER NOT NULL DEFAULT 1,

    -- Non-secret deduplication / fingerprint (HKDF/HMAC-keyed with local DB key, NOT raw SHA256 of secret!)
    secret_fingerprint  TEXT,

    -- Push-only reference (NULL for ordinary TOTP/HOTP)
    push_tenant_id      TEXT,
    push_app_id         TEXT,
    push_device_id      TEXT,

    -- Lifecycle
    created_at          INTEGER NOT NULL,          -- Unix epoch ms
    updated_at          INTEGER NOT NULL,
    deleted_at          INTEGER                    -- Soft tombstone for E2EE sync merge; purged on local wipe
);

CREATE INDEX idx_accounts_category_order ON accounts(category, sort_order) WHERE deleted_at IS NULL;
CREATE INDEX idx_accounts_search ON accounts(issuer, display_name, account_label) WHERE deleted_at IS NULL;

-- Local Authentication & Security History (ZERO OTP values or secrets ever stored!)
CREATE TABLE local_history (
    id                  TEXT PRIMARY KEY,          -- UUIDv7
    event_type          TEXT NOT NULL,
                                                   -- ACCOUNT_ADDED|ACCOUNT_EDITED|ACCOUNT_DELETED|
                                                   -- BACKUP_COMPLETED|BACKUP_RESTORED|
                                                   -- PUSH_APPROVED|PUSH_DENIED|PUSH_EXPIRED|
                                                   -- PUSH_MATCH_FAILED|PUSH_SUSPICIOUS|
                                                   -- DEVICE_ENROLLED|DEVICE_REVOKED|EXPORT_WARNING_ACCEPTED
    outcome             TEXT NOT NULL,             -- SUCCESS | DENIED | FAILED | WARNING
    account_id          TEXT,                      -- Nullable if purged
    service_label       TEXT,                      -- Non-secret issuer/RP display snapshot
    detail_json         TEXT,                      -- Strictly allowlisted keys (ip_coarse, browser, etc.)
    occurred_at         INTEGER NOT NULL
);

CREATE INDEX idx_local_history_time ON local_history(occurred_at DESC);

-- Local App Preferences (Non-secret UX settings)
CREATE TABLE vault_settings (
    key                 TEXT PRIMARY KEY,
    value_json          TEXT NOT NULL,
    updated_at          INTEGER NOT NULL
);
```

> **Security Detail:** `secret_fingerprint` MUST use a **keyed HMAC** derived from the local vault `DEK` rather than raw `SHA-256(secret)`, preventing dictionary confirmation attacks on short/low-entropy secrets.

---

## 3. Backend Push Auth Schema (PostgreSQL 16+ with Strict RLS)

### 3.1 Entity-Relationship Overview

```mermaid
erDiagram
    TENANTS ||--o{ TENANT_MEMBERSHIPS : has
    USERS ||--o{ TENANT_MEMBERSHIPS : joins
    TENANTS ||--o{ APPLICATIONS : owns
    TENANTS ||--o{ TENANT_ADMIN_KEYS : manages
    USERS ||--o{ DEVICES : registers
    DEVICES ||--o{ DEVICE_KEYS : holds
    TENANTS ||--o{ ENROLLMENT_TOKENS : issues
    APPLICATIONS ||--o{ AUTH_CHALLENGES : initiates
    USERS ||--o{ AUTH_CHALLENGES : authenticates
    DEVICES ||--o{ AUTH_CHALLENGES : responds
    APPLICATIONS ||--o{ WEBHOOK_DELIVERIES : receives
    TENANTS ||--o{ AUDIT_EVENTS : logs
```

### 3.2 Core Relational DDL (Push Auth Schema: `push_core`)

```sql
CREATE SCHEMA IF NOT EXISTS push_core;

-- 1. Tenants (Organizations integrating with SecureAuth Push)
CREATE TABLE push_core.tenants (
    id                      UUID PRIMARY KEY,
    slug                    TEXT NOT NULL UNIQUE,
    display_name            TEXT NOT NULL,
    status                  TEXT NOT NULL DEFAULT 'ACTIVE',  -- ACTIVE | SUSPENDED | DELETING
    require_number_matching BOOLEAN NOT NULL DEFAULT TRUE,
    match_digits            SMALLINT NOT NULL DEFAULT 2 CHECK (match_digits BETWEEN 2 AND 3),
    challenge_ttl_seconds   SMALLINT NOT NULL DEFAULT 60 CHECK (challenge_ttl_seconds BETWEEN 30 AND 120),
    max_match_attempts      SMALLINT NOT NULL DEFAULT 3 CHECK (max_match_attempts BETWEEN 1 AND 5),
    require_hw_attestation  BOOLEAN NOT NULL DEFAULT FALSE,
    block_compromised_dev   BOOLEAN NOT NULL DEFAULT FALSE,
    recovery_cooldown_hours SMALLINT NOT NULL DEFAULT 24,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. Users (Minimal PII; separate from personal local-only OTP usage)
CREATE TABLE push_core.users (
    id                      UUID PRIMARY KEY,
    email_hash              BYTEA UNIQUE,                    -- Optional HMAC-SHA256 for lookup without plaintext exposure if omitted
    display_handle          TEXT,                            -- Minimal label / opaque subject
    status                  TEXT NOT NULL DEFAULT 'ACTIVE',  -- ACTIVE | SUSPENDED | DELETED
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at              TIMESTAMPTZ
);

-- 3. Tenant Memberships (Maps users to tenants with RP external subject ref)
CREATE TABLE push_core.tenant_memberships (
    id                      UUID PRIMARY KEY,
    tenant_id               UUID NOT NULL REFERENCES push_core.tenants(id) ON DELETE CASCADE,
    user_id                 UUID NOT NULL REFERENCES push_core.users(id) ON DELETE CASCADE,
    external_user_ref       TEXT NOT NULL,                   -- RP's opaque user ID
    role                    TEXT NOT NULL DEFAULT 'MEMBER',  -- MEMBER | AUDITOR | ADMIN
    status                  TEXT NOT NULL DEFAULT 'ACTIVE',
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, user_id),
    UNIQUE (tenant_id, external_user_ref)
);

-- 4. Integrated RP Applications
CREATE TABLE push_core.applications (
    id                      UUID PRIMARY KEY,
    tenant_id               UUID NOT NULL REFERENCES push_core.tenants(id) ON DELETE CASCADE,
    name                    TEXT NOT NULL,
    client_id               TEXT NOT NULL UNIQUE,
    client_secret_hash      TEXT NOT NULL,                   -- Argon2id / salted SHA-256 hash (never plaintext)
    logo_url                TEXT,                            -- Verified SecureAuth-hosted asset only
    webhook_url             TEXT,                            -- HTTPS only; SSRF-validated private IP blocklist
    webhook_secret_enc      BYTEA,                           -- Envelope-encrypted via KMS/master key
    webhook_secret_nonce    BYTEA,
    status                  TEXT NOT NULL DEFAULT 'ACTIVE',  -- ACTIVE | DISABLED | REVOKED
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 5. Single-Use Device Enrollment Tokens
CREATE TABLE push_core.enrollment_tokens (
    id                      UUID PRIMARY KEY,
    tenant_id               UUID NOT NULL REFERENCES push_core.tenants(id) ON DELETE CASCADE,
    user_id                 UUID NOT NULL REFERENCES push_core.users(id) ON DELETE CASCADE,
    token_hash              BYTEA NOT NULL UNIQUE,           -- SHA-256 of 256-bit CSPRNG token
    expires_at              TIMESTAMPTZ NOT NULL,
    consumed_at             TIMESTAMPTZ,
    created_by              TEXT NOT NULL,                   -- Admin/app principal
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 6. Registered User Devices
CREATE TABLE push_core.devices (
    id                      UUID PRIMARY KEY,
    user_id                 UUID NOT NULL REFERENCES push_core.users(id) ON DELETE CASCADE,
    tenant_id               UUID NOT NULL REFERENCES push_core.tenants(id) ON DELETE CASCADE,
    platform                TEXT NOT NULL,                   -- 'ANDROID' | 'IOS'
    friendly_name           TEXT NOT NULL,                   -- e.g. "Pixel 9"
    os_version              TEXT,
    app_version             TEXT,
    push_provider           TEXT NOT NULL,                   -- 'FCM' | 'APNS'
    push_token_enc          BYTEA,                           -- Envelope-encrypted at rest
    push_token_nonce        BYTEA,
    security_level          TEXT NOT NULL,                   -- HARDWARE_SECURE_ELEMENT | HARDWARE_TEE | SOFTWARE_FALLBACK
    attestation_status      TEXT NOT NULL DEFAULT 'UNVERIFIED', -- VERIFIED | ADVISORY | FAILED | UNVERIFIED
    attestation_checked_at  TIMESTAMPTZ,
    status                  TEXT NOT NULL DEFAULT 'ACTIVE',  -- ACTIVE | REVOKED | PENDING_RECOVERY
    last_active_at          TIMESTAMPTZ,
    revoked_at              TIMESTAMPTZ,
    revoked_reason          TEXT,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 7. Public-Key Registry (NEVER stores private keys!)
CREATE TABLE push_core.device_keys (
    id                      UUID PRIMARY KEY,                -- Serves as kid
    tenant_id               UUID NOT NULL REFERENCES push_core.tenants(id) ON DELETE CASCADE,
    device_id               UUID NOT NULL REFERENCES push_core.devices(id) ON DELETE CASCADE,
    algorithm               TEXT NOT NULL DEFAULT 'ES256',   -- Strictly 'ES256' in V1
    public_key_spki         BYTEA NOT NULL,                  -- DER SubjectPublicKeyInfo
    public_key_fingerprint  BYTEA NOT NULL UNIQUE,           -- SHA-256(spki)
    security_level          TEXT NOT NULL,
    status                  TEXT NOT NULL DEFAULT 'ACTIVE',  -- ACTIVE | ROTATED | REVOKED
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    rotated_at              TIMESTAMPTZ,
    revoked_at              TIMESTAMPTZ
);

-- 8. Push Authentication Challenges
CREATE TABLE push_core.auth_challenges (
    id                      UUID PRIMARY KEY,                -- UUIDv7
    tenant_id               UUID NOT NULL REFERENCES push_core.tenants(id) ON DELETE CASCADE,
    app_id                  UUID NOT NULL REFERENCES push_core.applications(id) ON DELETE CASCADE,
    user_id                 UUID NOT NULL REFERENCES push_core.users(id) ON DELETE CASCADE,
    target_device_id        UUID REFERENCES push_core.devices(id) ON DELETE SET NULL,
    idempotency_key         TEXT,
    nonce                   BYTEA NOT NULL,                  -- 32 bytes CSPRNG
    match_number            TEXT,                            -- NULL only if tenant explicitly disabled (discouraged)
    action_label            TEXT NOT NULL,                   -- e.g. "Sign in to Portal"
    context_ip_coarse       INET,                            -- Truncated /24 (IPv4) or /48 (IPv6) for privacy
    context_geo             TEXT,                            -- Coarse city/country only
    context_ua_summary      TEXT,                            -- e.g. "Chrome on macOS"
    status                  TEXT NOT NULL DEFAULT 'PENDING',
                                                             -- PENDING | APPROVED | DENIED | EXPIRED |
                                                             -- FAILED_LOCKED | REPORTED_SUSPICIOUS | CANCELLED
    failed_attempts         SMALLINT NOT NULL DEFAULT 0,
    max_attempts            SMALLINT NOT NULL DEFAULT 3,
    approved_key_id         UUID REFERENCES push_core.device_keys(id),
    response_signature      BYTEA,                           -- Stored for non-repudiation / forensics
    push_dispatched_at      TIMESTAMPTZ,
    expires_at              TIMESTAMPTZ NOT NULL,
    resolved_at             TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, app_id, idempotency_key)
);

CREATE INDEX idx_challenges_pending_user
    ON push_core.auth_challenges(tenant_id, user_id, expires_at)
    WHERE status = 'PENDING';

-- 9. Outbound Webhook Delivery Tracking
CREATE TABLE push_core.webhook_deliveries (
    id                      UUID PRIMARY KEY,
    tenant_id               UUID NOT NULL REFERENCES push_core.tenants(id) ON DELETE CASCADE,
    app_id                  UUID NOT NULL REFERENCES push_core.applications(id) ON DELETE CASCADE,
    challenge_id            UUID NOT NULL REFERENCES push_core.auth_challenges(id) ON DELETE CASCADE,
    status                  TEXT NOT NULL DEFAULT 'PENDING', -- PENDING | DELIVERED | FAILED
    attempt_count           SMALLINT NOT NULL DEFAULT 0,
    last_http_status        SMALLINT,
    next_retry_at           TIMESTAMPTZ,
    delivered_at            TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 10. Append-Only Hash-Chained Audit Log
CREATE TABLE push_core.audit_events (
    id                      BIGSERIAL PRIMARY KEY,
    event_uuid              UUID NOT NULL UNIQUE,
    tenant_id               UUID NOT NULL REFERENCES push_core.tenants(id),
    actor_type              TEXT NOT NULL,                   -- USER | DEVICE | RP_APP | ADMIN | SYSTEM
    actor_id                UUID,
    event_type              TEXT NOT NULL,
    resource_type           TEXT NOT NULL,
    resource_id             TEXT,
    outcome                 TEXT NOT NULL,                   -- SUCCESS | FAILURE | DENIED
    metadata_json           JSONB NOT NULL DEFAULT '{}',     -- Strict allowlist; zero secrets/tokens/OTPs
    prev_hash               BYTEA NOT NULL,                  -- SHA-256 of prior event for tenant (32 zero bytes for genesis)
    entry_hash              BYTEA NOT NULL,                  -- SHA-256(prev_hash || canonical(row))
    occurred_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_audit_tenant_time ON push_core.audit_events(tenant_id, occurred_at DESC);
```

### 3.3 Mandatory Row-Level Security (RLS) Policy Template
Applied to every tenant-scoped table (`tenant_memberships`, `applications`, `enrollment_tokens`, `devices`, `device_keys`, `auth_challenges`, `webhook_deliveries`, `audit_events`):

```sql
ALTER TABLE push_core.auth_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE push_core.auth_challenges FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_policy ON push_core.auth_challenges
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);
```

- **Fail-Closed Behavior:** If an application bug forgets to call `set_config('app.current_tenant_id', ..., true)`, `NULLIF(..., '')` returns `NULL`, so queries return **0 rows** and writes fail outright.
- **Audit Immutability:** Application DB role is granted **only `INSERT` and `SELECT`** on `push_core.audit_events` — `UPDATE` and `DELETE` are revoked (except via controlled retention archival job running under separate maintenance role).

---

## 4. Isolated E2EE Backup Schema (`backup_vault`)

Completely isolated schema with **zero foreign keys** to `push_core.tenants` or `push_core.applications`. Accessed solely with `aud: secureauth-backup` tokens:

```sql
CREATE SCHEMA IF NOT EXISTS backup_vault;

CREATE TABLE backup_vault.backup_accounts (
    id                      UUID PRIMARY KEY,
    auth_subject_hash       BYTEA NOT NULL UNIQUE,           -- Opaque backup account identifier (no coupling to RP tenant IDs)
    quota_bytes             BIGINT NOT NULL DEFAULT 10485760,-- 10 MiB generous default for padded JSON vaults
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at              TIMESTAMPTZ
);

CREATE TABLE backup_vault.vault_snapshots (
    backup_id               UUID PRIMARY KEY,
    backup_account_id       UUID NOT NULL REFERENCES backup_vault.backup_accounts(id) ON DELETE CASCADE,
    revision                INTEGER NOT NULL DEFAULT 1,
    envelope_version        SMALLINT NOT NULL DEFAULT 1,
    object_storage_key      TEXT NOT NULL UNIQUE,            -- S3 key pointing to E2EE ciphertext JSON envelope
    ciphertext_size_bytes   INTEGER NOT NULL,
    ciphertext_sha256       BYTEA NOT NULL,                  -- Integrity check only
    client_updated_at       TIMESTAMPTZ NOT NULL,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

> **Server Blindness Guarantee:** Neither `backup_vault` tables nor S3 objects ever store account issuers, usernames, counts, categories, TOTP secrets, passphrases, or recovery keys.

---

## 5. Redis Keyspace Design (Ephemeral State)

All keys use strict prefix `sa:{env}:`:

| Key Pattern | Type | TTL | Purpose |
| :--- | :--- | :--- | :--- |
| `sa:{env}:rl:ip:{ipHash}:{route}` | Counter / Sorted Set | `60s`–`3600s` | API abuse & brute-force rate limiting |
| `sa:{env}:rl:t:{tid}:u:{uid}:push` | Sorted Set | `3600s` | Anti-MFA-fatigue push window (`max 3 / 2m`, `10 / 1h`) |
| `sa:{env}:rl:t:{tid}:app:{appId}` | Token Bucket | `60s` | Per-RP challenge burst limit |
| `sa:{env}:lock:t:{tid}:u:{uid}:suspicious` | Flag | `900s` | Temporary cooldown after "Report Suspicious" tap |
| `sa:{env}:cid:replay:{cid}` | String (`1`) | `challenge_ttl + 120s` | Fast-path replay guard complementing DB atomic transition |
| `sa:{env}:wh:idem:{deliveryId}` | String (`1`) | `86400s` | Internal webhook dispatcher deduplication |

Redis MUST run with TLS enabled, `requirepass` / ACL least privilege, and `noeviction` or dedicated separated DB instances so security rate-limit/replay keys aren't prematurely evicted under cache pressure.

---

## 6. Data Retention & Cryptographic Erasure Policy

| Data Class | Default Retention | Deletion / Erasure Behavior |
| :--- | :--- | :--- |
| Local OTP Vault | User-controlled (device local) | Immediate SQLCipher wipe + Keystore/Keychain key destruction on "Reset App" |
| Local Auth History | `90 days` (configurable: `30d`, `90d`, `1y`, `Off`) | Auto-prune on app launch; one-tap clear |
| Push `auth_challenges` | `90 days` metadata; `response_signature` archived per tenant policy | Scheduled purge job deletes expired rows past retention |
| `enrollment_tokens` | `24 hours` post-expiry/consumption | Auto-purged by scheduled worker |
| `audit_events` | Tenant-configurable (`1y` default for enterprise) | Cryptographic erasure of `user_id` PII / pseudonymous mapping on GDPR deletion request while preserving chain integrity |
| E2EE Backup Snapshots | Active until user disables/deletes | Immediate hard delete from `backup_vault` + S3 object delete marker & lifecycle purge (`≤ 24h`) |
