# SecureAuth — Cryptography Design & Key Hierarchy

**Document Version:** 1.0.0  
**Status:** Draft for Architecture Review (No Implementation Started)  
**Date:** 2026-12-26  
**Core Rule:** Zero custom cryptographic primitives. Zero custom authentication or encryption protocols. All randomness sourced exclusively from OS/hardware CSPRNGs.

---

## 1. Approved Cryptographic Primitives

| Purpose | Algorithm / Standard | Parameters / Profile | Platform / Library Implementation |
| :--- | :--- | :--- | :--- |
| **TOTP / HOTP** | RFC 6238 / RFC 4226 | `HMAC-SHA1`, `HMAC-SHA256`, `HMAC-SHA512`; `6` or `8` digits; dynamic truncation per RFC 4226 §5.3 | Android `javax.crypto.Mac`; iOS `CryptoKit.HMAC` / CommonCrypto |
| **OTP Encoding** | RFC 4648 Base32 | Case-insensitive, whitespace/hyphen stripped, tolerant of missing `=` padding | Strict decoder with bounded buffers |
| **Symmetric Encryption (AEAD)** | **AES-256-GCM** (NIST SP 800-38D) | `256-bit` key, `96-bit` CSPRNG nonce (never reused under same key!), `128-bit` auth tag, mandatory AAD | Android `AndroidKeyStore` / JCA; iOS `CryptoKit.AES.GCM`; Node.js `node:crypto` |
| **Key Derivation (Domain Separation)** | **HKDF-SHA256** (RFC 5869) | Explicit `salt` + domain-specific `info` labels (`secureauth/v1/...`) | `CryptoKit.HKDF` / BouncyCastle/Tink / `node:crypto` |
| **Password-Based KDF (Cloud Backup)** | **Argon2id** (RFC 9106) | `m = 65536 KiB (64 MiB)`, `t = 3`, `p = 1`, `salt = 16 bytes` CSPRNG, `out = 32 bytes` (tunable higher on newer hardware via envelope version) | Audited native library (e.g., Libsodium `crypto_pwhash_argon2id` / audited Rust/C binding); *note on FIPS mode in §8* |
| **Push Auth Asymmetric Signing** | **ECDSA P-256 + SHA-256** (`ES256`, FIPS 186-5) | Deterministic RFC 6979 or hardware TRNG signing; ASN.1 DER verified strictly | Android `StrongBox`/`AndroidKeyStore` EC key; iOS `Secure Enclave` `P256.Signing`; Node.js `node:crypto` |
| **API / Webhook Integrity** | **HMAC-SHA256** | `256-bit` CSPRNG secret, constant-time compare (`timingSafeEqual`) | `node:crypto` |
| **CSPRNG** | OS / Hardware CSPRNG | `SecureRandom` (Android), `SecRandomCopyBytes` (iOS), `crypto.randomBytes` (Node.js) | Platform native only |
| **Audit Log Chaining & Hashing** | **SHA-256** (FIPS 180-4) | Append-only chain `H_n = SHA256(H_{n-1} || canonical(event_n))` | `node:crypto` |
| **Credential Exchange (Phase 8)** | **HPKE** (RFC 9180) inside FIDO **CXP/CXF** | Per official FIDO CXF/CXP specification | OS Credential Exchange frameworks |

### Explicitly Prohibited Algorithms
- Custom/proprietary ciphers, XOR "obfuscation", homemade Base64/encryption wrappers.
- `MD5`, `SHA-1` for **anything except RFC 4226/6238 TOTP/HOTP interoperability** where issuers require it.
- `AES-ECB`, `AES-CBC` without Encrypt-then-MAC, static IVs/nonces.
- `RSA-1024`, `RSA-2048` PKCS#1 v1.5 signing for new keys.
- `Math.random()`, `kotlin.random.Random`, `Int.random()`, or predictable seeds for any security value.
- `PBKDF2` with low iterations (`< 600,000` for HMAC-SHA256 per OWASP guidance if ever used in a FIPS-only profile).

---

## 2. Hardware-Backed vs. Software-Backed Key Honesty

SecureAuth **never** claims that software-backed keys provide the same security guarantees as hardware-backed keys. Each device records and transparently surfaces its exact `KeySecurityLevel` in Security Settings and (for enrolled Push Auth devices) in the backend registry:

| Tier Enum | Android Source | iOS Source | Guarantees & Honest Limitations |
| :--- | :--- | :--- | :--- |
| `HARDWARE_SECURE_ELEMENT` | `StrongBox` (`FEATURE_STRONGBOX_KEYSTORE`) | `Secure Enclave` (`kSecAttrTokenIDSecureEnclave`) | Dedicated tamper-resistant silicon; private key material cannot be extracted even with OS root/jailbreak. Note: unlocked runtime can still *request* operations unless gated by biometric `CryptoObject` / `SecAccessControl`. |
| `HARDWARE_TEE` | Trusted Execution Environment (`SECURITY_LEVEL_TRUSTED_ENVIRONMENT`) | N/A (iOS uses Secure Enclave directly) | Isolated CPU execution mode separated from Android OS; stronger than software, slightly weaker physical/side-channel resistance than dedicated SE/StrongBox. |
| `SOFTWARE_FALLBACK` | Android Software Keystore (`SECURITY_LEVEL_SOFTWARE`) | Keychain item without SE wrapping (legacy/simulator) | Encrypted at rest by OS, but key material resides in OS-accessible storage/memory. Vulnerable on rooted/jailbroken devices or forensic OS dumps. **Never marketed as hardware-backed.** |

---

## 3. Local-First Vault Key Hierarchy

```mermaid
flowchart TD
    HW["Platform Key Material\n(Android StrongBox/TEE Keystore AES-256-GCM Key\nOR iOS Secure Enclave P-256 / Keychain KEK)"]
    WRAP["Wrapped Local Vault DEK\n(Encrypted 256-bit CSPRNG DEK stored in protected app prefs/Keychain)"]
    DEK["Local Vault Data Encryption Key (DEK)\n(256-bit, zeroed in memory when locked)"]
    DBKEY["SQLCipher Database Key\nHKDF-SHA256(DEK, info='secureauth/v1/local-db')"]
    SECKEY["Per-Record Secret Wrapper Key\nHKDF-SHA256(DEK, info='secureauth/v1/otp-record')"]
    DB["SQLCipher Encrypted SQLite\n(Encrypted metadata + category + history + wrapped OTP secrets)"]
    REC["Each OTP Secret Column\nAES-256-GCM(SECKEY, nonce_96b, secret_bytes, AAD=account_id||type||created_at)"]

    HW -->|"Unwraps (biometric-gated when configured)"| WRAP
    WRAP --> DEK
    DEK --> DBKEY
    DEK --> SECKEY
    DBKEY --> DB
    SECKEY --> REC
    DB --- REC
```

### Design Rationale
- **Double-layer local encryption:** Even though SQLCipher encrypts the entire database (protecting issuer, username, categories, order, and history against offline inspection), individual OTP secret blobs are additionally wrapped with AES-256-GCM bound via AAD (`account_id || version || created_at`) to prevent silent row-swapping/tampering attacks.
- **Biometric binding nuance:**
  - When biometric lock is **enabled**, `AndroidKeyStore` uses `setUserAuthenticationRequired(true)` with `AUTH_BIOMETRIC_STRONG` (and `setInvalidatedByBiometricEnrollment(true)` configurable with clear warning so enrolling a new fingerprint doesn't unexpectedly lock out users without backup — *tradeoff documented below*).
  - On iOS, Secure Enclave wrapping uses `SecAccessControlCreateWithFlags(..., kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, ...)` OR `.biometryAny` depending on user's Security Level choice (Strict vs. Usability).
  - **Lockout recovery UX:** Because `biometryCurrentSet` / `InvalidatedByBiometricEnrollment` permanently invalidates the hardware key if the user adds/replaces a fingerprint or Face ID, the onboarding & Security Settings screens MUST clearly warn the user and recommend keeping either an offline encrypted export or E2EE cloud backup enabled before toggling strict biometric-change invalidation.

---

## 4. Optional E2EE Cloud Backup & Recovery Key Hierarchy

> **Prerequisite Reminder:** Cloud backup is **disabled by default**. This design MUST be reviewed and approved before any Phase 5 implementation.

### 4.1 Strict Separation from Authentication Credentials
A fundamental security mistake is deriving the vault encryption key from the user's cloud login password. In SecureAuth:
- **Backup Auth Credential** (e.g., OIDC / Passkey / opaque auth verifier proving account ownership to the backup API) is **completely independent** from the **Vault Encryption Keys**.
- Even if the user's cloud login session is hijacked or the backup server is fully breached, the attacker obtains **only opaque AEAD ciphertext**.

### 4.2 Dual-Slot Key Wrapping (Envelope Encryption)

A random **256-bit Master Vault Key (`VMK`)** encrypts the backup snapshot (never the user's passphrase directly!). The `VMK` is independently wrapped in **two key slots** inside the backup header envelope:

```mermaid
flowchart TD
    PASS["User Backup Passphrase\n(Never leaves device!)"] --> ARGON["Argon2id (m=64MiB, t=3, p=1)\n+ 16B random salt"]
    ARGON --> PKEK["Passphrase KEK (256-bit)"]
    PKEK -->|"AES-256-GCM wrap\n(AAD=envelope_header_slot1)"| SLOT1["Key Slot 1:\nWrapped VMK (Passphrase)"]

    RK["256-bit CSPRNG Recovery Key\n(Printed/saved offline by user:\nBase32-grouped w/ CRC/SHA256 checksum)"] --> HKDF_RK["HKDF-SHA256\n(salt=envelope_id, info='secureauth/v1/recovery-kek')"]
    HKDF_RK --> RKEK["Recovery KEK (256-bit)"]
    RKEK -->|"AES-256-GCM wrap\n(AAD=envelope_header_slot2)"| SLOT2["Key Slot 2:\nWrapped VMK (Recovery Key)"]

    SLOT1 --> VMK["Vault Master Key (VMK - 256-bit CSPRNG)"]
    SLOT2 --> VMK
    VMK --> HKDF_V["HKDF-SHA256\n(salt=snapshot_salt_32B, info='secureauth/v1/backup-snapshot-key')"]
    HKDF_V --> SK["Per-Snapshot Encryption Key (256-bit)"]
    SK -->|"AES-256-GCM (nonce_96b)\nAAD = version || backup_id || revision || kdf_params_hash"| BLOB["Encrypted Vault Snapshot Ciphertext\n(Compressed canonical JSON/CBOR of accounts,\nNEVER plaintext on network or server)"]
```

### 4.3 Backup Envelope Format (JSON Metadata + Binary Ciphertext)
```json
{
  "format": "secureauth-backup",
  "version": 1,
  "backup_id": "uuid-v7",
  "revision": 42,
  "cipher": "AES-256-GCM",
  "snapshot_salt_b64": "<32 random bytes>",
  "snapshot_nonce_b64": "<12 random bytes>",
  "key_slots": [
    {
      "slot_id": "passphrase-v1",
      "kdf": "argon2id",
      "params": { "m_kib": 65536, "t": 3, "p": 1, "salt_b64": "<16 random bytes>" },
      "nonce_b64": "<12 random bytes>",
      "wrapped_vmk_b64": "<32B VMK + 16B GCM tag>"
    },
    {
      "slot_id": "recovery-key-v1",
      "kdf": "hkdf-sha256",
      "params": { "info": "secureauth/v1/recovery-kek" },
      "nonce_b64": "<12 random bytes>",
      "wrapped_vmk_b64": "<32B VMK + 16B GCM tag>"
    }
  ],
  "ciphertext_b64": "<AES-256-GCM ciphertext + 16B tag>"
}
```

### 4.4 Security Properties & Nonce Uniqueness
- **Unique Snapshot Key per Upload:** Every upload draws a fresh 32-byte `snapshot_salt` and derives a brand-new `SK` via HKDF-SHA256 + fresh 12-byte nonce — eliminating catastrophic AES-GCM nonce reuse even across concurrent devices or restore-then-edit rollbacks.
- **AAD Binding (Rollback / Swap Protection):** `AAD` commits to `format || version || backup_id || revision || SHA256(canonical(key_slots))`. A malicious server cannot swap key slots, downgrade KDF parameters, or mix ciphertexts across accounts or versions without breaking GCM tag verification.
- **Size-Padding (Traffic/Count Analysis Mitigation):** Pad plaintext JSON/CBOR snapshot to discrete power-of-two/bucket boundaries (e.g., multiples of `4 KiB` / `16 KiB`) before encryption so observing blob size does not reveal exact account additions/deletions.
- **Compression Side-Channel Note:** All backup contents belong exclusively to the single user (no attacker-controlled cross-origin secrets mixed into the same vault), avoiding CRIME/BREACH oracle models; however, standard padding further masks exact deltas.
- **Optimistic Concurrency:** Server requires `If-Match: <expected_revision>` on `PUT /api/v1/backup`; conflicts force client-side fetch, decrypt, CRDT/deterministic merge (by account UUID + `updated_at`), and re-upload.

### 4.5 Recovery Model & Permanent-Loss Tradeoff
| User Situation | Outcome |
| :--- | :--- |
| Lost phone; **knows** Backup Passphrase | Install app → authenticate backup account → download envelope → unwrap `Slot 1` → restore vault |
| Forgot Backup Passphrase; **has** 256-bit Recovery Key | Unwrap `Slot 2` → restore vault → set new Backup Passphrase (re-wraps `Slot 1`; optionally rotate `VMK` + `Slot 2`) |
| Lost Backup Passphrase **AND** lost Recovery Key | **Cryptographically UNRECOVERABLE.** SecureAuth has zero escrowed backdoor. Disclosed explicitly during opt-in consent. |
| Suspected Recovery Key exposure | User triggers **Rotate Vault Master Key** (generates new `VMK`, re-encrypts new snapshot, revokes old `Slot 2` key). |

### 4.6 Threat Assumptions for E2EE Backup
- Assumes the user's client binary is authentic and uncompromised during unlock/backup.
- Assumes user selects a high-entropy passphrase (minimum 12 chars enforced with zxcvbn-style feedback) *or* stores the 256-bit Recovery Key safely offline.
- Does **not** protect against an adversary holding full real-time malware control of the unlocked device.

---

## 5. Push Authentication Cryptographic Protocol

### 5.1 Device Key Enrollment (Proof-of-Possession)
1. RP/Authenticated session creates a single-use, 5-minute `enrollment_token` (`256-bit` CSPRNG, stored hashed as `SHA-256`).
2. Mobile app generates an **ECDSA P-256** keypair directly inside **StrongBox** / **TEE** / **Secure Enclave** (marking key non-exportable; falls back to software only if allowed by tenant policy, accurately tagged).
3. App sends:
   - `enrollment_token`
   - Public key in JWK (`kty: "EC", crv: "P-256", x, y`) or SPKI DER
   - `key_security_level` claim + platform attestation payload (Android Key Attestation / Play Integrity; iOS App Attest)
   - **Proof-of-Possession signature:** `ES256` signature over canonical JSON `{ "act": "enroll", "token_hash": SHA256(token), "pub_fp": SHA256(spki), "ts": server_ts }`
4. Backend verifies token freshness, verifies PoP signature using the submitted public key, validates attestation (where required), assigns `device_id` & `kid`, persists public key in `device_keys`, consumes `enrollment_token` atomically.

### 5.2 Canonical Challenge Signing Format (Decision Payload)
To prevent cross-protocol, cross-tenant, or parameter-substitution attacks, the mobile device signs a strictly canonicalized, length-prefixed/domain-separated UTF-8 string (or RFC 8785 JCS JSON) using `ES256`:

```text
SECUREAUTH-PUSH-V1\n
tenant_id=<uuid>\n
app_id=<uuid>\n
challenge_id=<uuid>\n
device_id=<uuid>\n
kid=<uuid>\n
nonce=<base64url_32_bytes>\n
decision=<APPROVE|DENY|REPORT_SUSPICIOUS>\n
match_number=<digits_or_empty_on_deny>\n
server_issued_at=<unix_epoch_seconds>\n
client_signed_at=<unix_epoch_seconds>
```

**Why domain separation prefix + newline framing?**
- Prevents ambiguity / concatenation collisions (`"ab" + "c"` vs `"a" + "bc"`).
- Fixed strict format prohibits signature malleability across endpoints or future protocol versions (`V1` vs `V2`).
- Binding `match_number` inside the signed bytes proves cryptographically that *the user's private key signed that exact matching number*, not merely an unauthenticated HTTP parameter alongside a generic signature.

### 5.3 Server Verification Checklist (Fail-Closed)
Every step runs inside a single atomic DB transaction / lock:
1. Resolve authenticated `device_id` and active `tenant_id` (RLS enforced).
2. Confirm challenge exists, belongs to `tenant_id` and `device_id`, has `status == PENDING`, and `now() < expires_at`.
3. Look up `kid` belonging strictly to `device_id` with `status == ACTIVE` (never trust a key supplied in the request body!).
4. Reconstruct exact canonical signing string from **server-stored** challenge attributes (`tenant_id`, `app_id`, `challenge_id`, `nonce`, `server_issued_at`) + submitted `decision`, `match_number`, `client_signed_at`.
5. Check `|client_signed_at - server_now| ≤ 120s` (tolerates mild phone clock drift while preventing stale pre-computed signatures).
6. Verify `ES256` signature over reconstructed canonical bytes.
7. If `decision == APPROVE` and number matching is enabled: compare submitted `match_number` against stored `match_number` using **constant-time equality** (`crypto.timingSafeEqual`). On mismatch, increment `failed_attempts`; if `≥ max_attempts (3)`, transition to `FAILED_LOCKED`.
8. Execute atomic conditional update `UPDATE auth_challenges SET status = $new_status, resolved_at = now() WHERE id = $cid AND status = 'PENDING'`. Reject `409 Conflict` if `rowCount != 1`.
9. Append hash-chained audit record.
10. Dispatch HMAC-SHA256 signed webhook to RP.

### 5.4 Outbound RP Webhook Signing
Headers attached to every webhook delivery:
- `X-SecureAuth-Delivery-Id`: `<uuid>` (for RP idempotency)
- `X-SecureAuth-Timestamp`: `<unix_epoch_seconds>`
- `X-SecureAuth-Signature`: `v1=<hex(HMAC-SHA256(webhook_secret, timestamp + "." + raw_json_body))>`

RP integration guidance mandates rejecting requests where `|now - timestamp| > 300s`, verifying signature in constant time, and deduplicating by `Delivery-Id`.

---

## 6. Secret Memory Hygiene & Redaction Rules

1. OTP secrets decoded to `ByteArray` / `Data`, passed into `Mac` / `HMAC`, and zero-filled (`Arrays.fill(bytes, 0)` / `resetBytes(in: 0..<count)`) in `finally` / `defer` blocks.
2. Never put raw secrets, OTPs, Recovery Keys, or passphrases inside:
   - Log messages or exceptions.
   - Analytics or crash-reporting breadcrumbs.
   - Navigation route URI arguments (pass `accountId: UUID`, never `secret=BASE32...`).
   - Saved instance state (`onSaveInstanceState` / `Bundle` on Android, `NSUserActivity` / `StateRestoration` on iOS).
   - Automated keyboard autofill/dictionary caches (`imeOptions = flagNoPersonalizedLearning`, `autocorrectionDisabled(true)`).
3. On Android 13+, set `ClipDescription.EXTRA_IS_SENSITIVE = true` when copying OTPs or recovery keys. Auto-clear clipboard after `30s` default TTL.

---

## 7. Cryptographic Randomness Inventory

| Generated Value | Entropy | Source |
| :--- | :--- | :--- |
| Local Vault `DEK` | `256 bits` (32 B) | `SecureRandom` / `SecRandomCopyBytes` |
| Backup `VMK` | `256 bits` (32 B) | `SecureRandom` / `SecRandomCopyBytes` |
| Backup Recovery Key | `256 bits` (32 B) + `8-bit` checksum | `SecureRandom` / `SecRandomCopyBytes` |
| AES-GCM Nonce | `96 bits` (12 B) | Fresh CSPRNG per encryption |
| Argon2id Salt | `128 bits` (16 B) | Fresh CSPRNG per slot |
| Backup Snapshot Salt | `256 bits` (32 B) | Fresh CSPRNG per upload |
| Push Challenge `nonce` | `256 bits` (32 B) | `crypto.randomBytes(32)` |
| Matching Number (`match_number`) | Uniform random `[00..99]` (or `[000..999]`) | `crypto.randomInt(0, 100)` (unbiased rejection sampling — no `% 100` modulo bias!) |
| Enrollment Token | `256 bits` (32 B) | `crypto.randomBytes(32)` |
| RP API Key / Webhook Secret | `256 bits` (32 B) | `crypto.randomBytes(32)` |

---

## 8. FIPS 140-3 & Algorithm Compliance Nuance

- **FIPS 140-2 Sunset:** Per NIST/CCCS CMVP, FIPS 140-2 certificates moved to the **Historical List on September 21, 2026**. Any new regulated procurement demanding FIPS validation requires **FIPS 140-3** validated cryptographic modules.
- **Argon2id vs. FIPS 140-3:** Standard Argon2id (RFC 9106) is an industry-best memory-hard KDF recommended by OWASP for zero-knowledge vaults, **but** is not currently a NIST SP 800-132 approved KDF inside standard FIPS 140-3 module boundaries. If a future enterprise/regulated deployment requires strict FIPS-approved KDF mode, our envelope `key_slots[].kdf` schema is explicitly extensible to support `pbkdf2-hmac-sha256` (≥ 600,000 iterations, NIST SP 800-132) inside a FIPS 140-3 validated provider — **without** downgrading default users from Argon2id.
- **No Unsubstantiated Claims:** Using standard AES-256-GCM / ECDSA P-256 algorithms does **not** make SecureAuth "FIPS 140-3 validated." See `COMPLIANCE_MATRIX.md`.
