# SecureAuth — Implementation Roadmap (Phases 0–9)

**Document Version:** 1.0.0  
**Status:** Draft for Architecture Review (No Implementation Started)  
**Date:** 2026-12-26  
**Execution Gate:** Implementation begins at **Phase 2** *only after* explicit review and approval of the Phase 1 documentation deliverables.

---

## Roadmap Overview

```mermaid
flowchart LR
    P0["Phase 0\nRepo Inspect\n(DONE)"] --> P1["Phase 1\nStandards & Arch\n(REVIEW GATE)"]
    P1 --> P2["Phase 2\nMobile Foundation\n& 15-Screen Shell"]
    P2 --> P3["Phase 3\nTOTP/HOTP &\nOffline QR"]
    P3 --> P4["Phase 4\nSecure Storage &\nAccount Mgmt"]
    P4 --> P5["Phase 5\nOptional E2EE\nBackup & Recovery"]
    P4 --> P6["Phase 6\nPush Backend &\nMulti-Tenant APIs"]
    P6 --> P7["Phase 7\nPush Auth &\nNumber Matching"]
    P5 --> P8["Phase 8\nPasskeys &\nCXP/CXF"]
    P7 --> P8
    P8 --> P9["Phase 9\nSecurity Audit &\nCert Readiness"]
```

---

## Phase 0 — Inspect Existing Repository *(Completed)*
- **Objective:** Establish exact starting state without modifying existing files.
- **Findings:** Workspace `/home/developer/Desktop/Authenticator` is completely empty (greenfield directory, not yet initialized as a Git repository). Zero legacy code or conflicting architectures present.
- **Completion Criteria:** Confirmed empty directory; documented in PRD and Architecture docs.

---

## Phase 1 — Research Standards & Architecture *(Current Deliverable — Awaiting Review)*
- **Objective:** Establish standards-grounded architecture, threat model, cryptography design, interoperability spec, database schema, compliance matrix, and roadmap before writing application code.
- **Deliverables Created:**
  - `docs/PRODUCT_REQUIREMENTS.md`
  - `docs/SYSTEM_ARCHITECTURE.md`
  - `docs/THREAT_MODEL.md`
  - `docs/CRYPTOGRAPHY_DESIGN.md`
  - `docs/INTEROPERABILITY.md`
  - `docs/DATABASE_DESIGN.md`
  - `docs/COMPLIANCE_MATRIX.md`
  - `docs/IMPLEMENTATION_ROADMAP.md`
- **Completion Criteria / Gate:** Stakeholder approves architecture, ADRs (ADR-001 to ADR-007), E2EE key hierarchy, and multi-tenant isolation model. No source code is written until sign-off.

---

## Phase 2 — Mobile Application Foundation (Android & iOS)
- **Objective:** Initialize monorepo structure, native build pipelines, design system (light/dark), compile-time module isolation, and skeleton navigation for all 15 required screens.
- **Architecture Decisions Applied:** ADR-001 (native Kotlin/Compose & Swift/SwiftUI), ADR-003 (compile-time isolation of network modules from OTP secret models).
- **Implementation Tasks:**
  - Initialize Git repo, `.gitignore`, CI pipelines (lint, unit test, dependency check, SBOM).
  - Create shared `/specs/test-vectors/` directory (RFC 4226, RFC 6238, Base32, malformed URIs).
  - Scaffold Android multi-module Gradle project (`app`, `core-crypto`, `core-otp`, `core-storage`, `core-network`, feature modules).
  - Scaffold iOS SwiftPM multi-module project (`SecureAuthApp`, `CoreCrypto`, `CoreOTP`, `CoreStorage`, `CoreNetwork`, feature modules).
  - Build custom accessible Light & Dark themes (tabular/monospaced OTP typography, WCAG AA contrast, `48dp`/`44pt` touch targets).
  - Wire navigation shell for Welcome, Onboarding, OTP Dashboard, QR Scanner, Manual Entry, Account Details, Account Management, Push Approval, Number Matching, Registered Devices, Backup & Recovery, Security Settings, Privacy Settings, Auth History, About & Docs.
  - Install custom zero-secret redacting logger on both platforms.
- **Automated Tests:** Build/compile checks, snapshot/UI rendering tests (light/dark/large font), CI module-dependency guard asserting `core-network` has zero dependency on `core-otp`.
- **Security Tests:** Verify `allowBackup="false"`, `usesCleartextTraffic="false"`, zero ad/analytics SDKs in Gradle/SPM dependency graphs, ATS strict defaults on iOS.
- **Documentation:** Developer setup guide, design token guide, ADR log.
- **Completion Criteria:** Both native apps build cleanly in CI, launch Welcome → Onboarding → Dashboard cleanly in light/dark themes, and pass dependency isolation checks.

---

## Phase 3 — Universal TOTP/HOTP Engine & Offline QR Provisioning
- **Objective:** Deliver 100% offline, standards-compliant TOTP/HOTP generation, strict `otpauth://` URI parsing, local QR scanning, and manual entry.
- **Architecture Decisions Applied:** ADR-006 (local bundled QR decoding only, zero remote image/favicon calls).
- **Implementation Tasks:**
  - Implement pure Kotlin (`core-otp`) & pure Swift (`CoreOTP`) engines: RFC 4226, RFC 6238, `HMAC-SHA1/256/512`, `6`/`8` digits, configurable period (`15–120s`), monotonic HOTP counter, strict Base32 decoder.
  - Implement `otpauth://` URI parser with full allowlist validation, bounded lengths, issuer/label conflict handling, and zero-secret error messages (see `INTEROPERABILITY.md` §1.3).
  - Implement `otpauth-migration://` (Google Authenticator) **import** decoder (multi-frame batching + immediate memory wipe).
  - Integrate Android CameraX + bundled local QR analyzer; iOS `AVFoundation` + native `VNDetectBarcodesRequest`; optional local image import.
  - Build Manual Account Entry screen with masked secret toggle & real-time validation.
  - Build live OTP countdown & HOTP next-code cooldown UX.
- **Automated Tests:** 100% pass on RFC 4226 Appendix D & RFC 6238 Appendix B test vectors across both platforms; fuzz/property tests on malformed URI inputs; duplicate-detection tests.
- **Security Tests:** Airplane-mode E2E proving zero network calls during QR scan, manual add, and OTP ticks; verify `image=` tracking params are ignored; verify secret bytes are never present in error messages, logs, or navigation arguments.
- **Documentation:** Interoperability test report & user manual entry / clock drift troubleshooting guide.
- **Completion Criteria:** Interoperability verified against real-world standard test URIs (Google, Microsoft, GitHub, AWS, GitLab, Discord, Cloudflare profiles) with 100% offline reliability.

---

## Phase 4 — Secure Local Storage, Biometrics & Account Management
- **Objective:** Harden local persistence with hardware-backed wrapping, biometric protection, privacy protections, full account management UX (1,000+ scale), and local encrypted export/import.
- **Architecture Decisions Applied:** Double-layer local encryption (SQLCipher + per-row AES-256-GCM under HKDF-derived `SECKEY`).
- **Implementation Tasks:**
  - Implement `core-crypto` key wrapping (`StrongBox` / `TEE` / Software tier reporting on Android; `Secure Enclave` / Keychain `WhenUnlockedThisDeviceOnly` on iOS).
  - Implement SQLCipher schema (`accounts`, `local_history`, `vault_settings`) with keyed-HMAC `secret_fingerprint`.
  - Integrate `BiometricPrompt` (bound to `CryptoObject`) and `LocalAuthentication` with auto-lock timer & biometric-change invalidation warning UX.
  - Implement `FLAG_SECURE`, iOS app-switcher blur overlay, `EXTRA_IS_SENSITIVE` clipboard + `30s` auto-clear, concealed OTP tap-to-reveal mode, `filterTouchesWhenObscured="true"`.
  - Build full Dashboard & Management: search, category filter (all 7 categories), grouping, rename, drag-and-drop reorder, delete, account details (showing actual key-backing tier), local Auth History (zero OTP values).
  - Implement encrypted local `.sabak` archive export/import + biometric-gated plaintext warning escape hatch.
- **Automated Tests:** DB migration tests, vault unlock/lock state machine tests, 1,000-account performance benchmark (`< 50 ms` search, smooth 60fps scroll), clipboard auto-clear tests, history retention pruning tests.
- **Security Tests:** Extract app data dir on test device/emulator confirming zero plaintext secrets or issuer names; verify `adb backup` yields zero vault data; test tamper detection by flipping bytes in `secret_ciphertext` (must fail GCM auth tag).
- **Documentation:** Local storage security note, honest hardware-backing matrix for end users.
- **Completion Criteria:** Full offline universal authenticator is release-candidate quality with zero backend dependency.

---

## Phase 5 — Optional End-to-End Encrypted Cloud Backup & Recovery
- **Objective:** Implement opt-in zero-knowledge E2EE cloud backup using reviewed envelope encryption (disabled by default).
- **Architecture Decisions Applied:** ADR-005 (isolated `backup_vault` schema & auth audience); dual-slot envelope encryption (`CRYPTOGRAPHY_DESIGN.md` §4).
- **Implementation Tasks:**
  - Implement backend `backup` module (`backup_vault` schema + S3-compatible ciphertext store + `If-Match` revision concurrency + quota & rate limits).
  - Integrate audited Argon2id (`64 MiB, t=3, p=1`), HKDF-SHA256, AES-256-GCM envelope encoder/decoder + 256-bit Recovery Key generator with checksum.
  - Implement size padding (`4 KiB` / `16 KiB` buckets) and deterministic client-side conflict merge.
  - Build explicit opt-in consent UI explaining zero-knowledge tradeoffs & permanent-loss disclaimer, plus Back Up Now / Restore / Rotate Recovery Key / Pause / Delete Cloud Backup controls.
- **Automated Tests:** Cross-platform round-trip test (Android backup → iOS restore and vice versa), wrong passphrase rejection, Recovery Key Slot 2 restore, concurrent upload `412 Precondition Failed` merge handling, `VMK` rotation test.
- **Security Tests:** Inspect captured TLS payloads & DB/S3 storage confirming zero plaintext account names/secrets; mutate header/key-slot metadata confirming AAD tag failure; verify backup API rejects RP Push tenant tokens (`aud` isolation).
- **Documentation:** Formal E2EE whitepaper summary & user recovery guide.
- **Completion Criteria:** Independent internal crypto review passes; cloud backup remains strictly **OFF** unless explicitly enabled.

---

## Phase 6 — Push Authentication Backend & Multi-Tenant APIs
- **Objective:** Stand up the production-hardened NestJS modular monolith, PostgreSQL RLS schema, Redis rate limiter, OpenAPI 3.1 contract, and Docker/Nginx deployment stack.
- **Architecture Decisions Applied:** ADR-002 (modular monolith + PostgreSQL `FORCE ROW LEVEL SECURITY`).
- **Implementation Tasks:**
  - Build `infra/docker`, `infra/nginx` (TLS 1.3, headers, body limits, rate zones), and `infra/compose` local stack.
  - Implement Prisma/Drizzle migrations for `push_core` schema + mandatory `FORCE ROW LEVEL SECURITY` policies + restricted non-superuser app role.
  - Implement NestJS modules: `tenants`, `users`, `applications`, `devices`, `keys`, `recovery`, `audit` (hash-chained append-only), `monitoring`, `auth`.
  - Enforce SSRF protections on webhook URL registration & HMAC-SHA256 webhook signing.
  - Publish versioned OpenAPI 3.1 specification + minimal RP integration guide/sample verifier.
  - Implement redacting structured logger and OpenTelemetry metrics.
- **Automated Tests:** Full module unit & integration tests, OpenAPI schema contract tests, audit hash-chain verification test, SSRF blocklist tests (`127.0.0.1`, `169.254.169.254`, `10.0.0.0/8`, IPv6 loopback).
- **Security Tests:** Automated cross-tenant negative suite (Tenant A token reading/mutating Tenant B IDs; unset RLS context returns 0 rows); API Top 10 checklist (BOLA, mass assignment, rate limits); container non-root/trivy scan.
- **Documentation:** OpenAPI reference, RP Integration Guide, Tenant Admin Runbook, DB backup/restore runbook.
- **Completion Criteria:** Backend passes CI security & tenant-isolation gates and runs reproducibly via Docker Compose + TLS proxy.

---

## Phase 7 — Push Authentication & Number Matching (End-to-End)
- **Objective:** Integrate FCM/APNs wake-up delivery, device ECDSA P-256 enrollment (PoP), Push Approval & Number Matching screens, anti-MFA-fatigue throttling, and signed challenge verification.
- **Architecture Decisions Applied:** ADR-004 (`ES256` hardware-backed signing), canonical domain-separated payload (`CRYPTOGRAPHY_DESIGN.md` §5.2).
- **Implementation Tasks:**
  - Backend: implement `challenges` & `push` modules (FCM HTTP v1 + APNs HTTP/2), atomic conditional DB transitions, Redis sliding-window fatigue limits, suspicious-report cooldown, webhook retry worker.
  - Android/iOS: implement Enrollment QR flow (PoP signing + Play Integrity / App Attest advisory upload), Push Approval & Number Matching screens (explicitly omitting any notification-shade Approve button), Registered Devices management & remote revocation, pull fallback (`GET /challenges/pending`).
  - Handle device recovery workflow with cooldown / admin approval & old-device revocation notifications.
- **Automated Tests:** Full E2E flow (`RP initiate → Push → App fetch → Wrong match × 3 lockout → Valid match + ES256 sign → RP webhook`), expired challenge rejection, revoked device rejection, signature tampering rejection, concurrency race test (20 parallel approvals → exactly 1 succeeds).
- **Security Tests:** Assert `match_number` never appears in FCM/APNs payload or `GET /challenges/:id`; assert push delivery alone never approves; MFA-fatigue flood test triggering rate limits; spoofed/replayed webhook test.
- **Documentation:** Push protocol spec, anti-fatigue policy guide, incident response playbook for suspicious reports.
- **Completion Criteria:** Zero replay/race bugs under load testing; clean distinction between offline OTP accounts and connected Push Auth accounts in UI.

---

## Phase 8 — Passkeys & FIDO CXP/CXF Integration
- **Objective:** Deliver standards-compliant OS passkey provider extensions and encrypted credential migration using FIDO CXP/CXF without violating OS sandbox rules.
- **Implementation Tasks:**
  - Android (API 34+): implement `CredentialProviderService` for `TYPE_PUBLIC_KEY_CREDENTIAL` creation/assertion + `androidx.credentials:providerevents` CXP/CXF transfer.
  - iOS: implement `ASCredentialProviderExtension` (strict jetsam memory budget using compact index in App Group container) + `ASCredentialImportManager` / `ASCredentialExportManager` CXP/CXF transfer.
  - Enforce explicit `BE`/`BS` flag labeling (**Device-Bound Non-Exportable** vs. **Syncable Multi-Device**) per NIST SP 800-63B-4; reset signature counters to `0` on CXP import per FIDO spec.
  - Evaluate optional CTAP2 hybrid (`caBLEv2`) cross-device tunnel feasibility as a separate Go/No-Go ADR.
- **Automated Tests:** WebAuthn registration/assertion conformance tests against official relying-party test suites (`webauthn.io` / FIDO conformance harness), CXP/CXF import/export round-trips, iOS extension memory stress test with 1,000 credentials.
- **Security Tests:** Origin/RP ID binding verification, user-verification flag enforcement, signature-counter reset audit, phishing-origin mismatch rejection.
- **Documentation:** Passkey provider setup guide & honest platform-limitation FAQ (device-bound vs. syncable, AAL2 vs. AAL3).
- **Completion Criteria:** Passes WebAuthn conformance checks and OS-mediated CXP/CXF migration tests on current Android/iOS releases.

---

## Phase 9 — Security Assessment & Certification Readiness
- **Objective:** Conduct independent security validation, remediate findings, verify privacy guarantees, and assemble evidence dossiers for optional commercial certifications.
- **Implementation Tasks:**
  - Engage independent third-party penetration testing (Android MASTG, iOS MASTG, Backend ASVS v5.0 L2/L3 + API Top 10, Cryptography review of E2EE Backup & Push signing).
  - Run formal SBOM generation (CycloneDX), license compliance audit, dependency vulnerability triage, and reproducible release-build checks.
  - Conduct tabletop incident-response exercises (compromised signing key, DB read breach, push-gateway outage, webhook SSRF attempt).
  - Prepare compliance evidence packets: OWASP MASVS/ASVS traceability, ISO/IEC 27001:2022 ISMS gap analysis (if targeting enterprise SaaS certification), FIDO2 functional certification readiness & MDS3 submission package (for Phase 8 passkeys), and optional FIPS 140-3 procurement memo.
  - Publish transparent Security Whitepaper & responsible disclosure `security.txt` / VDP policy.
- **Completion Criteria:** Zero open Critical/High pen-test findings; zero unsubstantiated certification claims across UI/docs/marketing; signed Go-Live readiness review.

---

## Key Review Decisions Needed Before Phase 2

Please confirm approval (or request revisions) on these specific choices before implementation begins:

1. **Mobile Stack (ADR-001):** Confirm **native Kotlin/Compose + Swift/SwiftUI** rather than a cross-platform framework (Flutter/React Native).
2. **Backend Stack (ADR-002):** Confirm **NestJS + TypeScript + PostgreSQL (with RLS) + Redis + Prisma or Drizzle** modular monolith (specify preference between **Prisma** vs. **Drizzle** if any).
3. **E2EE Backup KDF (Cryptography Design §4 & §8):** Confirm **Argon2id** as default for the optional E2EE cloud backup (with future schema extensibility for `pbkdf2-hmac-sha256` if a strict FIPS 140-3 procurement mode is ever requested).
4. **Push Auth Signing Algorithm (ADR-004):** Confirm **ECDSA P-256 (`ES256`)** for native StrongBox & Secure Enclave compatibility.
5. **Phase Sequencing:** Confirm starting implementation at **Phase 2 (Mobile Foundation)** → **Phase 3 (OTP/QR)** → **Phase 4 (Secure Storage)** before cloud backup (Phase 5) and Push Auth backend (Phases 6–7).
