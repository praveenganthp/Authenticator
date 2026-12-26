# SecureAuth — Interoperability Specification & Platform Limitations

**Document Version:** 1.0.0  
**Status:** Draft for Architecture Review (No Implementation Started)  
**Date:** 2026-12-26

---

## 1. Universal `otpauth://` URI Specification & Parsing Rules

SecureAuth implements full generic compatibility with the de-facto Key URI Format popularized by Google Authenticator and governed by **RFC 4226 (HOTP)**, **RFC 6238 (TOTP)**, and **RFC 4648 (Base32)**. No service names or proprietary extensions are hardcoded into the OTP engine.

### 1.1 Supported Grammar
```text
otpauth://<type>/<label>?<parameters>
```
- `<type>`: `totp` or `hotp` (case-insensitive check, normalized lowercase). Reject any other type.
- `<label>`: URL-decoded UTF-8 string. Supports:
  - `Issuer:AccountName` (split on **first** `:` only; trim surrounding whitespace)
  - `AccountName` (no colon)
  - Empty label allowed *only* if `issuer` parameter is non-empty; otherwise warn/require user to supply label before saving.
- **Query Parameters:**

| Parameter | Required | Default | Supported Values & Validation Rules |
| :--- | :---: | :--- | :--- |
| `secret` | **Yes** | — | RFC 4648 Base32. Strip ASCII spaces and hyphens (`-`), uppercase, tolerate missing trailing `=` padding. Decoded byte length: reject `< 10` bytes (`80 bits`, below RFC 4226 §4 minimum) as **error** unless user explicitly acknowledges legacy risk (`< 10` B should show hard warning or block; recommend `≥ 16` B / `128 bits` and `≥ 20` B / `160 bits`). Cap at `128 bytes` (`1024 bits`) to prevent DoS. |
| `issuer` | No | Inferred from label prefix | Recommended strongly. If both label prefix and `issuer` parameter exist and differ, preserve `issuer` param as canonical issuer and display conflict warning during import review. |
| `algorithm` | No | `SHA1` | Allowlist: `SHA1`, `SHA256`, `SHA512` (case-insensitive; normalize `SHA-1`/`SHA-256`/`SHA-512` aliases safely). Reject unknown algorithms (e.g., `MD5`, `SM3`, `BLAKE3`) with clear error. |
| `digits` | No | `6` | Allowlist: `6` or `8`. Reject other lengths (e.g., `4`, `7`, `10`) with clear message ("Only standard 6- or 8-digit codes are supported"). |
| `period` | TOTP only | **`30`** | Positive integer seconds. **Default is strictly `30s`; custom periods are applied ONLY when explicitly specified by provisioning data** (`otpauth://` parameter or manual entry). Safe range: `15`–`120`. Values outside `15`–`120` rejected; values `!= 30` accepted with a subtle badge warning ("Non-standard interval: Xs"). Ignored safely with info notice if present on HOTP. |
| `counter` | HOTP only | `0` | Non-negative 64-bit unsigned integer (`0` to `2^64 - 2`). Reject negative or non-numeric values. |
| Unknown params | No | Ignored | Ignore safely (e.g. `image`, `encoder`) — **CRITICAL:** NEVER fetch remote `image=` URLs! (Prevents tracking pixels, SSRF, and metadata leakage.) |

### 1.1.1 HOTP Counter Ownership, Increment & Resynchronization
- **Ownership:** The client (SecureAuth local vault) owns the *next candidate counter* for each HOTP account; the relying party (server) independently tracks its *last accepted counter*. There is zero automatic backend synchronization for third-party HOTP accounts.
- **Increment Behavior:**
  - HOTP codes are **never** auto-advanced on timer ticks or screen refreshes.
  - Generating a new code on explicit user tap atomically persists `counter = counter + 1` in local storage **before** rendering/copying the value, preventing duplicate reuse after crashes or restarts.
  - Apply a short UI cooldown (e.g., `2s`) after each manual advance to minimize accidental double-taps that cause counter drift.
- **Resynchronization Considerations:**
  - Per RFC 4226 §7.2, relying parties maintain a bounded look-ahead window (`s`) to resynchronize after skipped client codes.
  - If the client falls **behind** the server (e.g., device restored from an older backup), SecureAuth will provide an explicit "Adjust Counter" control inside Account Details (gated by warning + confirmation) allowing manual fast-forward without recreating the account.
  - Never allow silent counter rewind in normal UX, because reusing prior HOTP values violates single-use semantics and triggers server replay rejection.

### 1.2 Real-World Interoperability Matrix
*No hardcoded integration code is needed — listed issuers represent standard `otpauth://` profiles tested via generic parameter handling:*

| Issuer / Ecosystem | Typical Defaults | Known Quirks & Compatibility Notes |
| :--- | :--- | :--- |
| **Google** | TOTP, SHA1, 6 digits, 30s | Manual secret shown in spaced lowercase blocks (`abcd efgh ...`). Normalization handles seamlessly. |
| **Microsoft** | TOTP, SHA1, 6 digits, 30s | Standard `otpauth://totp/` works with SecureAuth. *Microsoft Authenticator's proprietary number-matching push is NOT interoperable with third-party apps.* |
| **GitHub / GitLab** | TOTP, SHA1, 6 digits, 30s | GitHub supports standard TOTP + WebAuthn passkeys. |
| **AWS (IAM / Identity Center)** | TOTP, SHA1, 6 digits, 30s | Standard URI works; note AWS sometimes uses long labels (`Amazon Web Services:...`). UI wraps/truncates safely without losing account username. |
| **Discord / Cloudflare / Meta (Facebook, Instagram)** | TOTP, SHA1, 6 digits, 30s | Standard TOTP URIs. Some services display Base32 secret without `=` padding. |
| **Enterprise / Banking / Custom** | TOTP/HOTP, SHA1/256/512, 6 or 8 digits, 30s/60s | Some legacy banks use 60s or 8-digit SHA-256/SHA-512; some older hardware-token migrations use HOTP. All supported natively. |
| **Steam Guard** *(Explicit Note)* | Proprietary 5-char alphanumeric (`steam://`) | **Out of scope** for generic RFC 6238 mode. Rejected cleanly with informative error stating it uses a non-standard format. |

### 1.3 Error Handling Contract (Zero Secret Leakage)
Invalid URIs MUST return structured error codes and safe human-readable messages that **never echo the `secret` query parameter**:

| Error Code | Trigger | User-Facing Message |
| :--- | :--- | :--- |
| `URI_TOO_LONG` | `> 2048` bytes | "This QR code exceeds the maximum supported length for an authenticator setup code." |
| `UNSUPPORTED_SCHEME` | Not `otpauth://` (or `otpauth-migration://` / SecureAuth enrollment) | "This QR code isn't a supported authenticator setup code." |
| `UNSUPPORTED_TYPE` | Neither `totp` nor `hotp` | "Only time-based (TOTP) and counter-based (HOTP) accounts are supported." |
| `MISSING_SECRET` | Absent/empty `secret` | "This setup code is missing a secret key. Try manual entry or regenerate the QR code." |
| `INVALID_BASE32` | Invalid Base32 characters or malformed encoding | "The secret key format is invalid (expected Base32 letters A–Z and digits 2–7)." |
| `SECRET_TOO_SHORT` | `< 10` bytes (`80 bits`) decoded | "This secret key is shorter than the standard 80-bit minimum required by RFC 4226." |
| `UNSUPPORTED_ALGORITHM` | Not `SHA1`/`SHA256`/`SHA512` | "Unsupported hash algorithm. Supported values: SHA-1, SHA-256, SHA-512." |
| `UNSUPPORTED_DIGITS` | Not `6` or `8` | "Only 6-digit and 8-digit verification codes are supported." |
| `INVALID_PERIOD` | Non-integer or outside `15–120` | "Refresh interval must be between 15 and 120 seconds." |
| `INVALID_COUNTER` | Negative or non-integer | "HOTP counter must be a non-negative whole number." |
| `DUPLICATE_ACCOUNT` | Same issuer + label + secret fingerprint already stored | "This account appears to already exist in SecureAuth." (Offer Cancel / Update / Keep Both) |

### 1.4 Required RFC Verification Test Vectors
CI MUST validate both Android (`core-otp`) and iOS (`CoreOTP`) against identical shared JSON vectors:
- **RFC 4226 Appendix D:** All 10 HOTP values (counters `0`–`9`) with ASCII secret `"12345678901234567890"`.
- **RFC 6238 Appendix B:** All 18 TOTP test vectors covering `SHA-1` (20-byte key), `SHA-256` (32-byte key), and `SHA-512` (64-byte key) at timestamps `59`, `1111111109`, `1111111111`, `1234567890`, `2000000000`, `20000000000` (8 digits, truncated to verify 6-digit compatibility too).
- **Custom edge cases:** Lowercase/spaced/unpadded Base32, colon inside account name, percent-encoded UTF-8 emojis/Unicode issuers, duplicate params, `image=` tracking param ignored, `period=60`, invalid lengths.

---

## 2. Bulk Account Import / Export Interoperability

| Format | Direction | Status / Plan | Security & Interoperability Caveats |
| :--- | :--- | :--- | :--- |
| **SecureAuth Encrypted Archive (`.sabak`)** | Export & Import | **Primary (Phase 4–5)** | AES-256-GCM + Argon2id (exact same well-reviewed envelope design as `CRYPTOGRAPHY_DESIGN.md`). Zero plaintext on disk. |
| **FIDO CXP / CXF (Credential Exchange Format)** | Export & Import | **Target Standard (Phase 8)** | Open industry standard using HPKE (RFC 9180) + JWE for app-to-app encrypted transfer of TOTP seeds, passwords, and passkeys via Android `androidx.credentials:providerevents` and iOS `ASCredentialImportManager` / `ASCredentialExportManager`. |
| **Google Authenticator `otpauth-migration://offline?data=...`** | **Import Only** (Optional Export with warning) | **Supported (Phase 3/4)** | Proprietary protobuf wrapper containing multiple `otpauth://` accounts. Useful for onboarding migrants from Google Authenticator. **Strict Import Validation Limits:** URI length `≤ 4,096` chars; decoded protobuf payload `≤ 8,192` bytes; max `20` accounts per QR frame; max `20` frames per batch (`batch_size` `1..20`, `batch_index` `0..batch_size-1`); reject truncated varints, malformed wire types, unknown critical enum values, duplicate `batch_index` collisions, mismatched `batch_id`, and oversized fields cleanly; detect duplicate account entries via normalized issuer/label/secret fingerprint before save; never log decoded payloads or secrets; **wipe temporary decoded protobuf & secret byte buffers immediately upon completion or error**. One-way ecosystem lock-in (Google Auth doesn't import back) and bulk-compromise risk if photographed. |
| **Plaintext `otpauth://` URI list / QR** | Export & Import | **Gated Escape Hatch** | Requires fresh biometric auth + unmistakable high-friction warning ("Anyone who sees this file or QR can clone all codes permanently"). Written only to user-chosen destination, never logged or cached. |

> **NIST SP 800-63B-4 AAL Note:** Syncable or bulk-exportable TOTP credentials are fundamentally **not phishing-resistant** and cannot satisfy **AAL3** (capped at **AAL2** max). Any exported/synced TOTP migration carries bulk-compromise risk if the transfer container is exposed.

---

## 3. Passkeys, FIDO2, WebAuthn & Platform Limitations

**Reality Check:** A third-party authenticator **cannot** freely read, copy, or export passkeys out of Apple iCloud Keychain, Google Password Manager, or Windows Hello outside explicit OS-mediated import/export frameworks.

### 3.1 Standards Landscape
- **W3C WebAuthn Level 3:** Origin-bound public-key authentication API for Relying Parties (RPs). Key flags: `BE` (Backup Eligibility) and `BS` (Backup State).
- **FIDO CTAP2 / CTAP2.1:** Protocol between client/browser and external/roaming authenticators (USB/NFC/BLE) plus hybrid transport (`caBLEv2` QR-triggered cross-device auth).
- **FIDO CXP / CXF:** Standardized encrypted credential exchange protocol/format using HPKE (RFC 9180) + JWE; **importing provider resets signature counter to `0`** per spec to prevent clone-detection anomalies.

### 3.2 Android Platform Requirements & Constraints
- **API:** `CredentialProviderService` (introduced in **Android 14 / API 34**), declared with `BIND_CREDENTIAL_PROVIDER_SERVICE` and `<capability name="androidx.credentials.TYPE_PUBLIC_KEY_CREDENTIAL" />`.
- **User Opt-in:** Users must explicitly enable SecureAuth under *Settings → Passwords, passkeys & accounts*. We use `createSettingsPendingIntent()` to guide them directly.
- **Credential Transfer:** Android `androidx.credentials:providerevents` using secure temporary `FileProvider` URIs for CXP/CXF peer-to-peer transfer.
- **Hardware Key Limitation:** Third-party passkey providers *cannot* natively place exportable/syncable passkey private keys into hardware `StrongBox` Keystore domains owned by other apps, nor can a `StrongBox` hardware-bound key be synced across devices.
  - **Device-Bound Mode:** True non-exportable `StrongBox`/`TEE` EC P-256 key (`BE=0`, `BS=0`) — single device only.
  - **Syncable Mode:** Software-managed EC P-256 key inside SecureAuth's E2EE vault (`BE=1`, `BS=1`) — encrypted at rest under hardware-wrapped vault DEK, syncable across devices via E2EE backup.

### 3.3 iOS Platform Requirements & Constraints
- **API:** `ASCredentialProviderExtension` (`AuthenticationServices` framework) for autofill and passkey creation/assertion (`completeRegistrationRequest` / `completeCredentialRequest`).
- **Strict Sandbox Limits:** Runs out-of-process with **tight jetsam memory ceilings** and **no background execution**. The extension must read a compact, indexed subset of the App Group encrypted vault rather than loading the entire history/asset graph.
- **Secure Enclave Limitation:** Apple's Secure Enclave does **not** allow third-party apps to store exportable or cross-platform synced passkey private keys natively inside the SE, nor assign SE ownership to a third-party cloud account.
  - **Device-Bound Mode:** SE-resident non-exportable key (`BE=0`, `BS=0`).
  - **Syncable Mode:** Passkey private key encrypted in SecureAuth's E2EE vault (`BE=1`, `BS=1`), where the *wrapping key* is protected by the Secure Enclave locally.
- **Credential Transfer:** Apple `ASCredentialImportManager` and `ASCredentialExportManager` implementing CXP/CXF for direct encrypted migration with Apple Passwords and participating managers (subject to minimum iOS version gating and explicit user consent).
- **UX Difference:** Native iCloud Keychain prompts remain more streamlined on older iOS versions than third-party extensions; SecureAuth must provide clear in-app setup guidance.

### 3.4 Cross-Device Authentication (Hybrid / caBLEv2)
- Full CTAP2 hybrid roaming-authenticator support (scanning a desktop browser's `FIDO:/...` QR code via BLE proximity + noise-encrypted tunnel) requires specialized BLE/WebSocket tunnel infrastructure and FIDO certification scrutiny; scoped as a **Phase 8 evaluation / optional milestone** after native OS passkey provider support stabilizes.

### 3.5 Distinguish Third-Party Push vs. SecureAuth Push
- **Google Prompt, Microsoft Authenticator Push, Duo Push, Okta Verify Push** all use proprietary, closed backend protocols tied to those IdPs.
- SecureAuth **does not** attempt to reverse-engineer or impersonate them.
- SecureAuth's push + number matching operates exclusively with Relying Parties that integrate SecureAuth's documented REST/OpenAPI + Webhook contract.
