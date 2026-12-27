-- SecureAuth Migration 0002: Real Auth & Token Issuance Support
-- Keeps backup_vault completely isolated from push_core (ZERO foreign keys across schemas).

-- 1. Isolated backup account login credentials (scrypt verifier — NEVER the E2EE vault passphrase!)
CREATE TABLE IF NOT EXISTS backup_vault.backup_auth_credentials (
    id                      UUID PRIMARY KEY,
    auth_subject            TEXT NOT NULL UNIQUE,
    password_hash           TEXT NOT NULL,     -- scrypt$N$r$p$salt_b64$hash_b64
    status                  TEXT NOT NULL DEFAULT 'ACTIVE'
                            CHECK (status IN ('ACTIVE', 'LOCKED', 'DELETED')),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. Single-use nonces for ES256 device session authentication (RLS-protected)
CREATE TABLE IF NOT EXISTS push_core.device_auth_nonces (
    id                      UUID PRIMARY KEY,
    tenant_id               UUID NOT NULL REFERENCES push_core.tenants(id) ON DELETE CASCADE,
    device_id               UUID NOT NULL REFERENCES push_core.devices(id) ON DELETE CASCADE,
    nonce_hash              BYTEA NOT NULL UNIQUE,
    expires_at              TIMESTAMPTZ NOT NULL,
    consumed_at             TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE push_core.device_auth_nonces ENABLE ROW LEVEL SECURITY;
ALTER TABLE push_core.device_auth_nonces FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation_policy ON push_core.device_auth_nonces;
CREATE POLICY tenant_isolation_policy ON push_core.device_auth_nonces
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

-- 3. Least-privilege grants for secureauth_app
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'secureauth_app') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON push_core.device_auth_nonces TO secureauth_app;
        GRANT SELECT, INSERT, UPDATE, DELETE ON backup_vault.backup_auth_credentials TO secureauth_app;
    END IF;
END
$$;
