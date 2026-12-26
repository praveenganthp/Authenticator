# SecureAuth — Development Status

**Last Updated:** 2026-12-26  
**Baseline Commit on `main`:** `adf3fef` (Phase 2 foundation)  
**Current Phase:** **Phase 3 — TOTP/HOTP & Offline QR Provisioning (In Progress)**  
**Production Readiness:** **NOT production-ready.** Pre-release only; zero third-party security audits or certifications completed.

---

## Phase 2 Gate Summary

| Check | Status | Evidence |
| :--- | :---: | :--- |
| **Android CI** | **PASSED** | GitHub Actions `Android Foundation CI` [`#51980002586`](https://github.com/praveenganthp/Authenticator/actions/runs/51980002586) (`success` in `2m55s`) |
| **Static security audit** | **PASSED** | `bash scripts/verify-phase2-security.sh` & `./gradlew verifySecurityArchitecture` |
| **RFC test vectors** | **PASSED** | 10/10 RFC 4226 Appendix D HOTP & 18/18 RFC 6238 Appendix B TOTP independently verified |
| **iOS CI** | **DEFERRED / UNVERIFIED — pending macOS/Xcode runner** | Hosted GitHub macOS runner `#51981406733` (`macos-15`) timed out after 15m00s with 0 steps executed due to GitHub-side macOS arm64 capacity constraints (unrelated to local Ubuntu OS). Project owner authorized proceeding to Phase 3 while tracking iOS compilation & XCTest as deferred debt until macOS/Xcode is available. See [docs/IOS_VERIFICATION_GUIDE.md](docs/IOS_VERIFICATION_GUIDE.md). |

---

## Phase Tracker

| Phase | Name | Status | Verification Gate |
| :---: | :--- | :---: | :--- |
| **0** | Inspect Existing Repository | Complete | Empty greenfield directory verified |
| **1** | Research Standards & Architecture | Approved | 8 core docs + 7 ADRs approved by project owner |
| **2** | Mobile Foundation (Android & iOS) | Android **PASSED** / iOS **DEFERRED** | Android CI green; iOS `swift test` + Xcode app build deferred to macOS |
| **3** | TOTP/HOTP & Offline QR Provisioning | **Android VERIFIED / iOS CODE COMPLETE (uncompiled locally)** | Android: 18/18 JVM unit tests pass (all 10 RFC 4226 + 18 RFC 6238 vectors), merged manifest has **ZERO `INTERNET` permission** (only `CAMERA`), `app-debug.apk` (19 MB) built cleanly. iOS `CoreOTP` + `CoreOTPTests` mirror all 18 RFC 6238 + 10 RFC 4226 vectors; **awaiting macOS/Xcode execution**. |
| **4** | Secure Local Storage & Account Mgmt | Pending | SQLCipher + Keystore/StrongBox + Secure Enclave + `BiometricPrompt`/`LocalAuth` |
| **5** | Optional E2EE Cloud Backup & Recovery | Pending | Argon2id + AES-256-GCM versioned envelope + Recovery Key |
| **6** | Backend Foundation & App Integration | Pending | NestJS + PostgreSQL RLS + Drizzle ORM + Redis + cross-tenant tests |
| **7** | Push Authentication & Number Matching | Pending | FCM/APNs wake-up + `ES256` DER/P1363 interop + replay/fatigue tests |
| **8** | Passkeys & FIDO CXP/CXF | Deferred (post-Phase 7) | `CredentialProviderService` / `ASCredentialProviderExtension` |
| **9** | Security Assessment & Cert Readiness | Pending | Independent pen test, crypto audit, SBOM, dossier |

---

## Approved Architecture Decision Records (ADRs)

| ADR | Title | Status |
| :--- | :--- | :---: |
| [ADR-001](docs/adr/ADR-001-native-mobile-architecture.md) | Native Mobile Architecture (Kotlin/Compose & Swift/SwiftUI) | APPROVED |
| [ADR-002](docs/adr/ADR-002-backend-modular-monolith-drizzle-rls.md) | Backend Modular Monolith (NestJS + PostgreSQL RLS + Drizzle ORM + Redis) | APPROVED |
| [ADR-003](docs/adr/ADR-003-e2ee-backup-argon2id-versioned-envelope.md) | E2EE Backup KDF (Argon2id Default, Versioned AES-256-GCM Envelope) | APPROVED |
| [ADR-004](docs/adr/ADR-004-push-signing-ecdsa-p256-es256.md) | Push Auth Signing (ECDSA P-256 / ES256, DER ↔ IEEE P1363) | APPROVED |
| [ADR-005](docs/adr/ADR-005-compile-time-otp-network-isolation.md) | Compile-Time Isolation Between OTP Secrets and Network Modules | APPROVED |
| [ADR-006](docs/adr/ADR-006-isolated-backup-namespace.md) | Isolated E2EE Backup Namespace & Auth Audience | APPROVED |
| [ADR-007](docs/adr/ADR-007-offline-qr-zero-remote-favicons.md) | Offline Local QR Decoding & Zero Remote Favicons | APPROVED |
