# SecureAuth — Threat Model

**Document Version:** 1.0.0  
**Status:** Draft for Architecture Review (No Implementation Started)  
**Date:** 2026-12-26  
**Methodology:** STRIDE + Attack-Tree Risk Analysis aligned with OWASP MASVS v2.1.0, OWASP ASVS v5.0, OWASP API Security Top 10 (2023), and NIST SP 800-63B-4.

---

## 1. System Assets & Trust Boundaries

### 1.1 Critical Assets
| Asset ID | Asset | Impact if Compromised | Security Properties Required |
| :--- | :--- | :--- | :--- |
| **A1** | Third-party TOTP/HOTP shared secrets | Permanent cloning of user's 2FA on external services | Confidentiality, Integrity, Local-only |
| **A2** | Generated OTP codes (6/8 digits) | Temporary session hijack / ATO during validity window | Confidentiality, Short-lived display |
| **A3** | Device Push Auth private signing key (`ES256`) | Silent impersonation / approval of push challenges | Non-exportability, User-Verification gating |
| **A4** | E2EE Cloud Backup Master Key / Recovery Key | Decryption of all backed-up TOTP/HOTP secrets | Confidentiality, Integrity, Key separation |
| **A5** | Encrypted Backup Ciphertext Blob | Offline brute-force attempts if KDF/passphrase weak | Confidentiality, Authenticity (AEAD), Version integrity |
| **A6** | Push Challenge (`nonce`, `match_number`, state) | Replay, spoofing, unauthorized login approval | Integrity, Single-use, Freshness, Binding |
| **A7** | RP API Credentials & Webhook Signing Secrets | Forged push requests or forged approval callbacks | Confidentiality, Scoped authorization, Rotation |
| **A8** | Account Metadata (issuer, username, categories) | Targeted spear-phishing, financial/privacy exposure | Confidentiality (encrypted at rest & zero remote favicon leaks) |
| **A9** | Multi-Tenant Audit Logs | Loss of forensics / repudiation / cross-tenant leak | Integrity (hash-chained), Availability, Isolation |

### 1.2 Trust Boundaries
- **TB1 — Device Hardware vs. App Process:** StrongBox / TEE / Secure Enclave vs. Android/iOS userspace memory.
- **TB2 — App Sandbox vs. Other Apps / OS Services:** IPC, clipboard, screenshots, system backup daemons, QR camera frames.
- **TB3 — Mobile Client vs. Network / Edge:** Public Wi-Fi, hostile proxies, TLS termination, certificate validation.
- **TB4 — Push Network (FCM / APNs):** Untrusted third-party delivery relays.
- **TB5 — Integrated RP vs. SecureAuth API:** External server-to-server authentication & webhook delivery.
- **TB6 — Tenant A vs. Tenant B (and Push Tenants vs. Personal E2EE Backup):** Logical isolation in DB, Redis, and object storage.

---

## 2. Threat Actors

| Actor | Capability | Primary Targets |
| :--- | :--- | :--- |
| **TA1: Remote Phisher / AitM** | Reverse-proxy phishing sites, social engineering, push bombing | A2, A6 (OTP & push approvals) |
| **TA2: Opportunistic Malware / Rogue App** | Clipboard snooping, screen capture, accessibility abuse, phishing overlays on device | A1, A2, A3 |
| **TA3: Physical Thief / Forensic Extractor** | Unlocked/locked stolen device, backup extraction (`adb backup`/iTunes), disk dump | A1, A4, A8 |
| **TA4: Compromised Server / Insider / DB Breach** | Full read access to PostgreSQL, Redis, S3 backup blobs, server logs | A4, A5, A6, A7, A8, A9 |
| **TA5: Malicious / Compromised Tenant or RP** | Valid API key for Tenant A attempting cross-tenant escalation or API abuse | A6, A7, A9 |
| **TA6: Nation-State / Rooted-Device Attacker** | Root/jailbreak, Frida/objection dynamic instrumentation, hardware side-channel | A1, A3 |

---

## 3. Comprehensive Threat Register

Risk Rating = **Likelihood × Impact** (`Critical`, `High`, `Medium`, `Low`).

| ID | Threat Scenario | STRIDE | Actor | Risk | Mitigations (Control Architecture) | Residual Risk / Honest Limitation |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **TM-01** | **OTP Theft (Shoulder Surfing, Screenshots, Clipboard Snooping)** | I | TA1, TA2, TA3 | High | Concealed "tap-to-reveal" mode; `FLAG_SECURE` on Android; privacy overlay in iOS app switcher; `EXTRA_IS_SENSITIVE` clipboard flag (Android 13+) + auto-clear TTL (30s); never show OTPs in notifications. | Physical camera recording a revealed screen or a compromised OS clipboard manager cannot be fully prevented by an app. |
| **TM-02** | **OTP Replay** | S, T | TA1 | Medium | Relying party responsibility (per RFC 6238 §5.2) to track last accepted time step. On client: HOTP strictly increments counter atomically with accidental-tap cooldown; documentation warns RPs about replay windows. | SecureAuth cannot prevent a third-party RP from accepting a replayed TOTP if the RP fails to implement RFC 6238 replay tracking. |
| **TM-03** | **Phishing / Adversary-in-the-Middle (AitM) of OTPs** | S, I | TA1 | **Critical** | Educate users clearly that **TOTP/HOTP is NOT phishing-resistant** (NIST SP 800-63B-4 caps software OTP at AAL2). For integrated services, steer users to Push + Number Matching (stronger against push fatigue) and **Passkeys/WebAuthn** (true origin-bound phishing resistance). | Standard TOTP codes entered manually into a real-time phishing proxy can still be forwarded immediately. |
| **TM-04** | **Device Compromise / Loss / Theft** | I, E | TA3 | High | Mandatory biometric/device-credential lock (`BiometricPrompt` / `LocalAuthentication`), short auto-lock timer, hardware-wrapped vault key (`StrongBox`/`Secure Enclave` where available), `WhenUnlockedThisDeviceOnly`, instant remote revocation for Push Auth devices. | If an attacker observes the device passcode AND the user enabled passcode fallback, local vault access is possible on stolen unlocked hardware. |
| **TM-05** | **Rooted Android Devices** | E, T, I | TA6, TA2 | High | Play Integrity API advisory signal + root indicators; explicit user warning; optional enterprise Push tenant policy to block Push enrollment/approval on unverified integrity devices; hardware StrongBox keys remain non-exportable even on rooted OS (though attacker can request signatures while unlocked). | Rooted OS cannot be made unconditionally trustworthy for software-only OTP secrets. Do not falsely claim tamper-proof software execution. |
| **TM-06** | **Jailbroken iOS Devices** | E, T, I | TA6, TA2 | High | App Attest advisory signal + jailbreak heuristics; explicit user warning; optional enterprise Push tenant policy block; Secure Enclave keys remain hardware-isolated even under jailbreak. | Determined attackers with kernel access can hook app memory at runtime while unlocked to read revealed OTPs/TOTP seeds. |
| **TM-07** | **Malware / Overlay / Accessibility Hijacking** | T, E, I | TA2 | High | Android: `filterTouchesWhenObscured="true"` on sensitive Approve/Reveal/Export actions; hide OTP codes from accessibility nodes on lock screen; minimal exported components (`android:exported="false"`). iOS: sandbox isolation. | Active accessibility malware granted explicit OS permissions by the user remains a severe platform-level risk; clearly warned in docs. |
| **TM-08** | **Reverse Engineering & Tampering** | I, T | TA6 | Medium | R8/ProGuard obfuscation (Android), symbol stripping (iOS), zero hardcoded API secrets/master keys in binaries, all security invariants enforced server-side for Push Auth. | Client-side code is inherently inspectable; security MUST rely on standard cryptography and user keys, never obscurity. |
| **TM-09** | **Insecure OS / Cloud Backups** | I | TA3, TA4 | High | Android `allowBackup="false"` + `dataExtractionRules` excluding all files/DB/shared prefs; iOS `NSURLIsExcludedFromBackupKey = true` + `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`; SecureAuth cloud backup **OFF by default** and E2EE only. | Manual user export of plaintext `otpauth://` or `otpauth-migration://` QR codes shifts physical security responsibility to the user (gated by biometric + warning). |
| **TM-10** | **Credential / Secret Extraction from Local DB or Logs** | I | TA2, TA3, TA4 | **Critical** | SQLCipher full-DB encryption (including issuer/username metadata); Keystore/Keychain wrapping; zero `Log`/`print`/Sentry secret leakage via custom redacting logger & automated CI grep/runtime tests; ephemeral byte arrays zeroed post-HMAC. | Managed runtime GC (ART/JVM) may retain transient copies briefly until collection; minimize `String` representations of secrets. |
| **TM-11** | **Push Bombing / MFA Fatigue** | D, S | TA1 | **Critical** | Mandatory **Number Matching** (user cannot blind-tap "Approve"); `match_number` **never** in push payload or app GET response; strict per-user/per-RP sliding-window rate limits (e.g., max `3` challenges / `2 min`, `10` / `hour`); exponential backoff after denials; **"Report Suspicious"** freezes push briefly & alerts tenant SOC. | User could still be socially engineered via phone call into typing a matching number read aloud by a caller (vishing). Clear contextual warning ("Never share or approve codes you did not start") mitigates this. |
| **TM-12** | **Challenge Replay / Forged Push Approval** | S, T, R | TA1, TA4 | **Critical** | 256-bit CSPRNG nonce + UUIDv7 challenge ID; strict TTL (default `60s`); atomic single-use transition (`PENDING → APPROVED/DENIED/FAILED_LOCKED`) via PostgreSQL `UPDATE ... WHERE status = 'PENDING'` / Redis Lua; ES256 signature over canonical payload binding `tid`, `app_id`, `cid`, `nonce`, `match_number`, `decision`, `ts`. | None if ES256 private key and atomic transition invariants hold. |
| **TM-13** | **API Abuse / BOLA / Resource Exhaustion** | E, D | TA1, TA5 | High | OWASP API Top 10 (2023) controls: strict object-level tenant & user ownership checks + PostgreSQL `FORCE ROW LEVEL SECURITY`; scoped OAuth2 client credentials; per-IP/tenant/user rate limits at Nginx + Redis; strict JSON Schema validation & body caps (`64 KB` API, bounded backup blob size); idempotency keys. | DDoS at network L3/L4 requires upstream CDN/WAF protection outside the application container. |
| **TM-14** | **Database Compromise / Server Breach** | I, T | TA4 | **Critical** | Zero plaintext TOTP/HOTP secrets on server (architectural invariant); E2EE backup blobs are opaque ciphertext under Argon2id/Recovery Key; Push Auth stores **only public keys** (never private keys); RP API keys stored as Argon2id/SHA-256 salted hashes; webhook secrets encrypted with KMS/envelope key; hash-chained append-only audit logs. | Attacker with DB read access learns metadata for **Push Auth users only** (tenant membership, device metadata, public keys, audit timestamps) — **never** personal third-party TOTP accounts. |
| **TM-15** | **Cloud Backup Offline Brute-Force** | I | TA4 | High | Argon2id memory-hard KDF (`64 MiB`, `t=3`, `p=1`, per-backup 16-byte random salt) for passphrase-derived KEK; high-entropy 256-bit random Recovery Key option; enforce strong minimum passphrase policy + strength meter; versioned envelope with AEAD. | Weak user-chosen passphrase can still be brute-forced offline if the ciphertext blob is stolen; UI strongly encourages Recovery Key / strong passphrase. |
| **TM-16** | **Recovery Abuse / Social-Engineered Account Takeover** | S, E | TA1, TA5 | **Critical** | **Backup Recovery:** Zero server-side backdoors — support staff **cannot** reset or decrypt an E2EE backup! **Push Auth Device Recovery:** Requires independent step-up identity verification, mandatory cooling-off delay (configurable e.g. `24h` for enterprise) OR tenant admin out-of-band approval, notifies all existing devices, revokes old device keys upon replacement. | Enterprise admin misconfiguration or weak RP identity verification during recovery could enable fraudulent re-enrollment. |
| **TM-17** | **Unauthorized Device Registration** | S, E | TA1, TA5 | **Critical** | Device enrollment requires a short-lived (`5 min`), single-use enrollment token issued by an already-authenticated RP/admin session; Proof-of-Possession (PoP) signature verifying the device controls the private key matching the uploaded public key; hardware attestation (`Play Integrity` / `Key Attestation` / `App Attest`) evaluated & logged; device ID (`ANDROID_ID`/`IDFV`) is **never** accepted as an auth credential. | Without mandatory hardware attestation, a compromised enrollment token allows software-key enrollment; enterprise policy should mandate attestation where required. |
| **TM-18** | **Cross-Tenant Data Leak (Tenant A → Tenant B)** | I, E | TA5 | **Critical** | `tenant_id` derived strictly from authenticated token/API key; PostgreSQL `FORCE ROW LEVEL SECURITY` with non-superuser role; Redis key namespacing; separate auth audience & schema for E2EE Backup vs. Push Tenants; automated cross-tenant negative integration tests in CI. | Application bugs bypassing transaction setup fail **closed** (RLS returns zero rows when `app.current_tenant_id` is unset). |
| **TM-19** | **Push Transport Compromise (FCM / APNs Spoofing or Snooping)** | S, I | TA4, TA1 | High | Push notification carries **only** opaque `cid` & message type (zero secrets, zero `match_number`, zero RP context). Approval buttons are **not** offered on the OS notification shade. App fetches full context over TLS 1.3 and verifies `cid` belongs to the authenticated user/device. | Attacker controlling FCM/APNs could drop/delay wake-up pushes (DoS); mitigated by manual pull inside the app (`GET /api/v1/challenges/pending`). |
| **TM-20** | **Supply Chain / Malicious SDK / Telemetry Leak** | I, T | TA4 | High | Zero ad/marketing/analytics SDKs; native crypto/QR primitives preferred; pinned lockfiles + SHA-256 verification; SBOM generation (CycloneDX); Dependabot/OSV/Renovate scanning; deterministic release signing with protected CI keys. | Compromised upstream OS/toolchain remains a residual supply-chain risk. |
| **TM-21** | **Unintended Metadata Leak via QR API or Favicons** | I | TA4, TA1 | Medium | 100% on-device bundled QR decoding; zero remote favicon/logo fetching for TOTP accounts (uses monogram initials or bundled local vectors); no server-side validation of `otpauth://` URIs. | Push Auth RP logos are served solely by SecureAuth's own tenant-verified CDN/API (only for explicitly integrated RPs). |
| **TM-22** | **Malicious/Malformed `otpauth://` QR Code** | T, D | TA1 | Medium | Strict RFC/schema parser with bounded URI length (`≤ 2,048 bytes`), secret byte-length limits (`10–128 bytes`), algorithm allowlist (`SHA1`, `SHA256`, `SHA512`), digits allowlist (`6`, `8`), period bounds (`15–120s`), no automatic intent/URL launching from scanned QR payloads, explicit confirmation preview before saving. | Users could still scan an attacker-controlled TOTP secret ("MFA planting" phishing where attacker lures user into adding attacker's seed) — preview clearly highlights Issuer & Account before saving. |
| **TM-23** | **TLS Interception / Cert Pinning Misconfiguration** | I, T | TA1 | High | TLS 1.3 strict configuration (TLS 1.2 strong AEAD fallback only if client legacy required); system trust store validation **never disabled**; Android Network Security Config forbids user-installed CAs in release builds; carefully planned dynamic/backup SPKI pinning evaluated for Push endpoints with rotation runbook to avoid bricking apps. | Overly aggressive hard-pinned leaf certs cause outages; if pinning is enabled, pin intermediate/backup SPKI hashes with graceful remote-independent fallback plan. |
| **TM-24** | **Webhook Spoofing / Replay Against Integrated RP** | S, T | TA1 | High | Every outbound webhook is signed using `HMAC-SHA256` (with per-app secret) over `{timestamp}.{raw_body}`, includes `X-SecureAuth-Timestamp` & `X-SecureAuth-Delivery-Id`, strict 5-minute replay window documented for RP SDKs, SSRF protection blocking private/link-local/metadata IP ranges on webhook URL registration. | RP must actually verify the webhook signature and reject stale timestamps (enforced in RP integration docs & SDK helpers). |

---

## 4. Security Assumptions & Non-Assumptions

**Explicit Assumptions:**
1. Operating system kernel, secure boot, and platform hardware modules (StrongBox / TEE / Secure Enclave) function as documented by Google/Apple.
2. Users safeguard their device passcode/biometrics and E2EE backup passphrase/recovery key.
3. Integrated RPs correctly verify SecureAuth webhook signatures, enforce anti-replay windows, and display `match_number` only to the active authenticated login session.

**Explicit Non-Assumptions (We Do NOT Assume):**
- That FCM/APNs delivery is confidential, timely, or authentic.
- That software-backed keys equal hardware-backed StrongBox/Secure Enclave security.
- That client-reported device IDs (`ANDROID_ID`, `IDFV`, device model) prove identity.
- That standard TOTP protects against real-time AitM phishing proxies.
- That any cloud/backup server operator is fully trusted with plaintext user secrets.

---

## 5. Threat Model Verification Mapping

| Control Area | Verification Method |
| :--- | :--- |
| Compile-time OTP network isolation | CI dependency graph check (`core-network` cannot import `core-otp` secrets) |
| Zero secret logging | Unit test capturing logger sink during provisioning, tick, backup, and push errors |
| Tenant RLS isolation | Automated integration tests querying Tenant B records with Tenant A context & unset context |
| Challenge replay & race safety | Concurrent load test firing 20 simultaneous approvals for 1 challenge (exactly 1 succeeds) |
| Number matching omission | Contract test asserting `match_number` never appears in FCM/APNs payload or `GET /challenges/:id` |
| Static & dynamic mobile checks | OWASP MASTG checklist, MobSF/Semgrep SAST, TLS validation test, `allowBackup=false` manifest check |
