# SecureAuth — Product Requirements Document (PRD)

**Document Version:** 1.0.0  
**Status:** Draft for Architecture Review (No Implementation Started)  
**Date:** 2026-12-26  
**Repository Baseline:** Greenfield empty workspace (`/home/developer/Desktop/Authenticator`, not yet initialized as a Git repository)

---

## 1. Executive Summary & Product Positioning

**SecureAuth** is an independent, privacy-first, cross-platform universal authenticator platform built for individuals, developers, businesses, enterprises, financial institutions, educational institutions, government organizations, and any application supporting open authentication standards.

- **Not government-specific:** SecureAuth contains zero government-exclusive workflows, proprietary national-ID assumptions, or agency-specific branding.
- **Not a visual clone:** SecureAuth adopts an original, calm, high-contrast native design system in both light and dark themes optimized for rapid code readability, accessible touch targets, and unambiguous security prompts.
- **Standards-first & interoperable:** Built strictly on RFC 4226, RFC 6238, RFC 4648, W3C WebAuthn / FIDO2 / CTAP2, CXP/CXF, and NIST SP 800-63B-4 guidance without inventing proprietary cryptography or authentication protocols.
- **Local-first by default:** Standard third-party TOTP/HOTP accounts work 100% offline with zero network calls and zero secret transmission to any SecureAuth server.

---

## 2. Explicit Product Capability Boundaries

To prevent user confusion and architectural coupling, SecureAuth strictly separates three distinct authentication planes:

| Capability Plane | Network / Backend Required? | Works with Arbitrary 3rd-Party Services? | Where Secrets Live | Default State |
| :--- | :--- | :--- | :--- | :--- |
| **1. Universal OTP (TOTP/HOTP)** | **No** (100% offline) | **Yes** — Google, Microsoft, GitHub, GitLab, AWS, Discord, Cloudflare, banks, enterprise & custom `otpauth://` issuers | Local device only (Android Keystore / iOS Keychain + optional Secure Enclave wrapping) | **Enabled** |
| **2. Optional E2EE Cloud Backup & Sync** | Yes (opaque ciphertext storage) | N/A (backs up user's own vault) | Client-encrypted ciphertext on server; decryption keys held solely by user | **Disabled** (explicit opt-in) |
| **3. Integrated Push Authentication & Number Matching** | Yes (multi-tenant SecureAuth Push Platform) | **No** — requires explicit relying party (RP) integration with SecureAuth APIs | Asymmetric private signing key generated on-device (StrongBox/TEE/Secure Enclave where available); **only public key** on backend | **Available** when user enrolls with an integrated RP |
| **4. Passkeys & Passwordless (FIDO2/WebAuthn)** | Depends on RP (relying party); OS provider APIs used | **Yes** — for standard WebAuthn RPs once OS passkey provider extension is enabled (subject to OS & CXP/CXF limits) | Local encrypted vault / platform APIs; non-exportable device-bound keys distinguished from syncable passkeys | **Phased** (see Roadmap Phase 8) |

> **Clear User Disclosure Rule:** The UI MUST visually distinguish **Standard Offline OTP Accounts** (no backend, no push) from **Connected SecureAuth Services** (push + number matching via registered asymmetric device key) and **Passkeys**.

---

## 3. Target Audience & Personas

| Persona | Primary Needs | Key Capabilities |
| :--- | :--- | :--- |
| **Individual User** | Simple, reliable MFA for email, banking, social, and shopping without lock-in or ads | QR scan, manual entry, search, categories, biometric lock, optional E2EE backup, clear export |
| **Software Developer / SRE** | Fast access to GitHub, GitLab, AWS, Cloudflare, SSH/VPN TOTP accounts; SHA-256/512 and 8-digit support | Full `otpauth://` parameter fidelity, keyboard/quick copy, dark theme, zero telemetry |
| **Enterprise / Business Admin** | Phishing-resistant push MFA with number matching, device revocation, tenant isolation, audit trails | Multi-tenant Push API, RP credentials, challenge policies, RBAC, audit exports |
| **Financial / Regulated Institution** | High-assurance security transparency, accurate claims on hardware backing, standards traceability | Key backing indicators, NIST SP 800-63B-4 AAL mapping, OWASP MASVS/ASVS alignment, compliance dossier |
| **Educational Institution** | Accessible, low-friction MFA across mixed BYOD Android/iOS fleets | Native light/dark themes, accessibility (WCAG AA / TalkBack / VoiceOver), offline reliability |

---

## 4. Functional Requirements

### 4.1 Universal TOTP & HOTP Provisioning (P0 — Core MVP)
- **FR-OTP-01:** Parse and validate standard `otpauth://totp/...` and `otpauth://hotp/...` URIs (see `INTEROPERABILITY.md` for full grammar and edge cases).
- **FR-OTP-02:** Support RFC 6238 (TOTP) and RFC 4226 (HOTP) with `HMAC-SHA1`, `HMAC-SHA256`, and `HMAC-SHA512`.
- **FR-OTP-03:** Support `6`-digit and `8`-digit OTP outputs. Reject unsupported digit lengths safely with explicit user feedback.
- **FR-OTP-04:** Support configurable TOTP `period` (default `30s`; bounded safe range e.g. `15s`–`120s` with warnings for non-standard values) and HOTP `counter` (default `0`, monotonic increment persisted atomically).
- **FR-OTP-05:** Support strict Base32 decoding (RFC 4648) with whitespace/hyphen normalization, case-insensitivity, and optional padding handling for real-world issuer compatibility.
- **FR-OTP-06:** Offline QR scanning using on-device camera decoding (Android CameraX + local ML Kit/ZXing bundled model; iOS AVFoundation/Vision) with zero network upload of frames or QR payloads.
- **FR-OTP-07:** Optional QR import from local image picker with strict memory cleanup after decode.
- **FR-OTP-08:** Manual account provisioning with real-time validation of secret length, Base32 validity, algorithm, digits, period/counter, issuer, account name, and category.
- **FR-OTP-09:** Display actionable, non-leaking error messages for invalid/corrupted/unsupported URIs (never echo the raw secret in errors or logs).
- **FR-OTP-10:** Completely offline OTP generation; must never send any imported TOTP/HOTP secret to SecureAuth backend or any third party.
- **FR-OTP-11:** Optional clock-skew awareness indicator (comparing device uptime/local clock against optional user-triggered NTP/HTTP Date diagnostic check *without* transmitting any account data).

### 4.2 Account Management & Dashboard (P0 — Core MVP)
- **FR-ACC-01:** Display per account: Service name, Account username/label, Issuer, Current OTP (grouped e.g. `123 456` for readability), Countdown timer (progress ring/bar + remaining seconds), Account icon (initials monogram or bundled privacy-preserving vector badge — never fetch remote favicons by default because that leaks which services a user uses!), Account category, Creation date.
- **FR-ACC-02:** Support account categories: `Personal`, `Work`, `Finance`, `Developer`, `Social`, `Education`, `Other`.
- **FR-ACC-03:** Operations: Add (QR / manual), Search (by service, issuer, username, category), Filter (by category, type TOTP/HOTP/Push), Group (by category or issuer), Rename (display label override without altering cryptographic metadata), Reorder (drag-and-drop persisted order), Delete (with confirmation & optional grace undo in-session before purge), Tap-to-copy OTP.
- **FR-ACC-04:** Visually distinguish active code state, expiring-soon warning state (e.g., last 5 seconds), and expired/transition state (or HOTP tap-to-generate + cooldown indicator to prevent accidental counter drift).
- **FR-ACC-05:** Performance target: smooth 60fps scrolling and instant search filtering for **1,000+ accounts** (lazy rendering, indexed local metadata separate from lazily decrypted secret material on reveal/tick).
- **FR-ACC-06:** Secure clipboard handling: mark copied OTPs as sensitive (`EXTRA_IS_SENSITIVE` on Android 13+) and auto-clear clipboard after configurable TTL (default `30s`, only if clipboard still contains the copied value where OS allows).
- **FR-ACC-07:** Optional concealed-code mode ("tap to reveal") for shoulder-surfing protection in public spaces.

### 4.3 Security & Local Storage Controls (P0 — Core MVP)
- **FR-SEC-01:** Local-first encrypted vault using platform hardware-backed key wrapping where available (Android Keystore / StrongBox; iOS Keychain / Secure Enclave), with explicit in-app Security Status transparency distinguishing **Hardware-Backed (StrongBox/SE)**, **TEE-Backed**, and **Software-Backed** protection.
- **FR-SEC-02:** Application-level biometric lock (`BiometricPrompt` on Android, `LocalAuthentication` Face ID / Touch ID / device credential fallback on iOS) with configurable auto-lock timeout (`Immediate`, `30s`, `1m`, `5m`).
- **FR-SEC-03:** Screen capture / app-switcher snapshot protection (`FLAG_SECURE` on Android; blurred/redacted privacy overlay in iOS `sceneWillResignActive`).
- **FR-SEC-04:** Disable OS automatic plaintext/unintended app backups (`allowBackup="false"` / `dataExtractionRules` on Android; `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` on iOS).
- **FR-SEC-05:** Zero logging of secrets, OTP codes, QR payloads, recovery keys, or private keys in debug/release logs, crash reports, or analytics.
- **FR-SEC-06:** Secure local export/import (encrypted archive by default; explicit high-friction warning + biometric re-auth if user requests plaintext `otpauth://` export or QR transfer).

### 4.4 Optional E2EE Cloud Backup & Recovery (P1 — Phase 5)
- **FR-BKP-01:** Cloud backup is **OFF by default**. Local-only mode requires no SecureAuth account.
- **FR-BKP-02:** Explicit opt-in consent flow explaining zero-knowledge encryption, recovery key responsibility, and that lost password + lost recovery key = permanent unrecoverable loss of cloud backup.
- **FR-BKP-03:** Client-side encryption before upload; server never receives plaintext secrets or wrapping keys.
- **FR-BKP-04:** Explicit manual "Back Up Now", "Restore", "Rotate Recovery Key", "Pause Sync", and "Delete Cloud Backup" controls.
- **FR-BKP-05:** Backup status indicator (Local Only / Synced / Pending / Conflict / Error) with last backup timestamp and cryptographic integrity check.
- **FR-BKP-06:** Separate backup encryption credentials from Push Auth account credentials.

### 4.5 Integrated Push Authentication & Number Matching (P2 — Phases 6–7)
- **FR-PSH-01:** Multi-tenant organization & RP application registration with isolated API credentials and webhook endpoints.
- **FR-PSH-02:** Asymmetric device enrollment binding a user account + device hardware/OS metadata + ECDSA P-256 public key (never trusting device ID alone as a credential).
- **FR-PSH-03:** Integrated RP initiates auth challenge; SecureAuth creates short-lived, single-use challenge (default TTL `60s`, configurable `30s–120s`).
- **FR-PSH-04:** Deliver wake-up notification via FCM (Android) and APNs (iOS) containing only opaque challenge ID & minimal routing metadata (no sensitive auth payloads in plaintext push).
- **FR-PSH-05:** App fetches full challenge details over TLS 1.3 and displays: Relying Party name/logo (verified by tenant), Action/context, Approximate IP/geo (coarse, privacy-preserving), Browser/OS, Timestamp, Countdown expiry.
- **FR-PSH-06:** **Number Matching:** RP login screen displays a 2-digit (or configurable 2–3 digit) matching number cryptographically bound to the challenge ID; user must enter or select the exact matching number on-device. Wrong attempts decrement a strict retry budget (max `3` attempts, then challenge terminates & locks cooldown).
- **FR-PSH-07:** Explicit **Approve** or **Deny** (plus optional **"Report Suspicious Request"** that flags security telemetry and triggers temporary alert). Push delivery or dismissing a notification **never** counts as approval.
- **FR-PSH-08:** On approval, device signs canonical challenge payload (including challenge ID, tenant ID, RP ID, nonce, user-selected matching number, timestamp, decision) using its local private key after mandatory user verification (biometric/PIN).
- **FR-PSH-09:** Device revocation immediately blocks future approvals; rate limiting & MFA-fatigue detection throttle repeated requests per user/RP.
- **FR-PSH-10:** Backend delivers signed/verified outcome via RP polling and/or signed webhook (HMAC-SHA256 / Ed25519 signature + timestamp anti-replay header).

### 4.6 Passkeys & Passwordless Authentication (P3 — Phase 8)
- **FR-PK-01:** Support standard WebAuthn / FIDO2 / CTAP2 workflows as a registered OS passkey provider where permitted by platform APIs (Android `CredentialProviderService` API 34+, iOS `ASCredentialProviderExtension`).
- **FR-PK-02:** Support FIDO Credential Exchange Protocol/Format (**CXP/CXF**) for standardized encrypted credential import/export as OS APIs become generally available.
- **FR-PK-03:** Clearly label credentials as **Device-Bound (Non-Exportable)** vs. **Syncable (Multi-Device)** in line with NIST SP 800-63B-4 and WebAuthn `BE`/`BS` flags.

### 4.7 History, Privacy & Settings (P0–P2)
- **FR-HIS-01:** Local-only authentication history (never stores OTP values or secrets!) recording: timestamp, event type (account added/edited/deleted, backup completed, push approved/denied/expired/number-mismatch, device registered/revoked), issuer/RP name, and outcome. Configurable retention (`30d`, `90d`, `1y`, `Off`) and one-tap clear.
- **FR-PRV-01:** Zero ad SDKs, zero third-party marketing trackers, zero analytics containing secrets, account names, issuers, or OTPs.
- **FR-PRV-02:** Privacy Settings provide transparent data-retention controls, local-vs-cloud inventory, export all data, and **Delete Account / Wipe All Local Data**.

---

## 5. Mobile Information Architecture (15 Required Screens)

| # | Screen Name | Plane | Purpose & Key Elements |
| :-: | :--- | :--- | :--- |
| 1 | **Welcome** | Foundation | Brand introduction, explicit promise ("Offline-first, no ads, your secrets stay on your device"), Get Started / Restore Backup |
| 2 | **Onboarding** | Foundation | 3-step concise walkthrough: (a) Universal Offline OTP vs. Push, (b) Enable Biometric Lock, (c) Optional Backup later (defaults OFF) |
| 3 | **OTP Dashboard** | OTP / Core | Search bar, category chips, grouped/flat toggle, account cards (icon monogram, issuer, username, OTP, countdown ring, copy button, active/expiring/HOTP states), FAB for Add (+), subtle lock & sync status badges |
| 4 | **QR Scanner** | OTP / Provision | Live camera preview, torch toggle, gallery import, framing overlay, instant `otpauth://` / `otpauth-migration://` (with warning) / SecureAuth enrollment QR routing |
| 5 | **Manual Account Entry** | OTP / Provision | Service/Issuer, Account label, Secret (masked toggle, Base32 validation), Type (`TOTP`/`HOTP`), Algorithm (`SHA-1`/`256`/`512`), Digits (`6`/`8`), Period/Counter, Category, Save |
| 6 | **Account Details** | OTP / Mgmt | Large readable OTP, countdown, copy, HOTP counter/next, technical metadata (algorithm, digits, period, key-backing tier), creation date, edit/rename, show encrypted/warning-gated export QR, delete |
| 7 | **Account Management** | OTP / Mgmt | Bulk organization: drag-and-drop reorder, category assignment, grouping preferences, filter management, batch delete |
| 8 | **Push Approval** | Push | High-contrast request card: verified RP badge, action context, coarse location/IP/device/browser, expiry countdown, Approve / Deny / Report Suspicious |
| 9 | **Number Matching** | Push | Dedicated prompt requiring entry/selection of the matching number shown on the login screen, remaining attempts indicator, error/lockout feedback |
| 10 | **Registered Devices** | Push / Sync | Current device badge (with hardware-backing level), other enrolled devices, last active timestamp, key fingerprint, one-tap Revoke |
| 11 | **Backup and Recovery** | Backup | Explicit Local-Only vs. E2EE Cloud Backup toggle, recovery key status, backup now / restore, device migration guide, permanent-loss disclaimer, delete cloud backup |
| 12 | **Security Settings** | Security | Biometric/PIN lock, auto-lock timer, screen capture protection, clipboard auto-clear TTL, concealed OTP mode, key storage backing diagnostic, rooted/jailbroken device warning policy |
| 13 | **Privacy Settings** | Privacy | Data flow summary (zero TOTP transmission guarantee), zero-tracker disclosure, history retention, export/wipe local data, delete SecureAuth cloud account |
| 14 | **Authentication History** | Audit | Filterable timeline of local security events and Push Auth approvals/denials/anomalies (zero OTP values ever recorded) |
| 15 | **About and Documentation** | Info | Version, cryptographic & standards summary, clear non-certification disclaimer, open-source licenses, offline help / troubleshooting (e.g. clock drift guide), security disclosure contact |

**Design System Requirements:**
- Native UI toolkits: **Jetpack Compose (Material 3 customized)** on Android; **SwiftUI (HIG-native)** on iOS.
- Full **Light and Dark** theme support respecting OS preference with manual override.
- Typography: tabular/monospaced numerals (`fontFeatureSettings = "tnum"` / `.monospacedDigit()`) for OTP codes to eliminate layout jitter during ticks.
- Accessibility: WCAG 2.1 AA contrast (`≥ 4.5:1`), Dynamic Type / font scaling support, minimum `48dp`/`44pt` touch targets, TalkBack/VoiceOver announcements that do not expose OTP codes on lock screen notifications.

---

## 6. Non-Functional Requirements (NFRs)

| Category | Target | Measurement / Verification |
| :--- | :--- | :--- |
| **Offline Availability** | 100% of TOTP/HOTP functions work in Airplane Mode | Automated E2E test with network disabled |
| **Cold Start Time** | `< 800 ms` to lock prompt / dashboard metadata on mid-tier device | Macrobenchmark (Android) / MetricKit (iOS) |
| **Large Vault Scale** | Smooth 60 fps scrolling with `1,000` accounts; search `< 50 ms` | Synthetic 1,000-account benchmark |
| **Push End-to-End Latency** | p95 challenge creation → notification dispatch `< 1.5 s` | Backend histogram + synthetic canary |
| **Backend Availability** | `99.9%` monthly target for Push Auth APIs (OTP unaffected by outages) | Multi-AZ health checks & SLO alerts |
| **Cryptographic Correctness** | 100% pass rate on RFC 4226 Appendix D & RFC 6238 Appendix B test vectors | CI unit test suite on Android, iOS, and shared specs |
| **Security Posture** | Target alignment with OWASP MASVS v2.1.0, ASVS v5.0 L2 (L3 for crypto/auth endpoints), API Top 10 (2023) | SAST, DAST, dependency scanning, pen test |
| **Privacy** | Zero ad SDKs; zero third-party analytics SDKs; zero secret bytes in logs | Automated binary/SDK audit + log-redaction tests |

---

## 7. Non-Goals & Explicit Out-of-Scope Items

1. Replacing OS-built-in hardware attestation or claiming that software-backed keys match hardware-backed StrongBox/Secure Enclave security.
2. Providing automated push approval for arbitrary third-party sites (e.g., Google, GitHub, AWS) that have not explicitly integrated SecureAuth APIs.
3. Sending SMS or PSTN voice OTPs (classified as *restricted* in NIST SP 800-63B-4).
4. Bypassing OS passkey import/export sandboxes via scraping or accessibility hacks.
5. Claiming any government, FIPS, FIDO, Common Criteria, or ISO certification prior to completing accredited third-party evaluation.
