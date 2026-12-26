# ADR-003: E2EE Cloud Backup KDF (Argon2id Default, Versioned AES-256-GCM Envelope)

- **Status:** APPROVED
- **Date:** 2026-12-26
- **Deciders:** Project Owner & Architecture Team

## Context
Optional cloud backup (disabled by default) must provide zero-knowledge confidentiality against database compromise, server operators, and offline brute-force attacks while supporting safe recovery without server-side backdoors.

## Decision
Use **Argon2id (RFC 9106)** as the default password-based key derivation function inside a **versioned envelope encryption format**:
- Unique CSPRNG random salt per key slot (`16 bytes`).
- Configurable KDF parameters persisted explicitly in the envelope header (baseline `m = 65536 KiB`, `t = 3`, `p = 1`).
- Random 256-bit Vault Master Key (`VMK`) wrapped independently in two slots:
  1. Passphrase slot (`Argon2id` → `AES-256-GCM` key wrap).
  2. Recovery Key slot (`256-bit` CSPRNG Recovery Key → `HKDF-SHA256` → `AES-256-GCM` key wrap).
- Per-snapshot key derived via `HKDF-SHA256(VMK, fresh_32B_salt, domain_info)` encrypting the padded payload with **AES-256-GCM (NIST SP 800-38D)** and header-committed AAD.
- Explicit `format` and `version` fields enabling future algorithm agility — including **extensibility for `pbkdf2-hmac-sha256`** (NIST SP 800-132, high iteration count) if a future deployment runs inside a validated FIPS 140-3 cryptographic module.

## Security Rationale
- Memory-hard Argon2id significantly raises GPU/ASIC offline brute-force cost compared to non-memory-hard KDFs.
- Fresh snapshot salt/key per upload eliminates AES-GCM nonce-reuse risk across multi-device edits or rollbacks.
- Dual-slot wrapping strictly separates authentication credentials from vault encryption keys.

## Explicit Non-Claim
Using `PBKDF2-HMAC-SHA256` alone **does NOT confer FIPS 140-3 compliance or validation**. FIPS claims require an active CMVP-validated cryptographic module certificate.
