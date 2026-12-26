# SecureAuth — Development Status

**Last Updated:** 2026-12-26  
**Current Phase:** **Phase 2 — Mobile Application Foundation (COMPLETE — awaiting review for Phase 3)**  
**Production Readiness:** **NOT production-ready.** Pre-release foundation only; zero third-party security audits or certifications completed.

---

## Phase Tracker

| Phase | Name | Status | Verification Gate |
| :---: | :--- | :---: | :--- |
| **0** | Inspect Existing Repository | Complete | Empty greenfield directory verified |
| **1** | Research Standards & Architecture | Approved | 8 core docs + 7 ADRs approved by project owner |
| **2** | Mobile Foundation (Android & iOS) | **Complete** | Android build green (`app-debug.apk`), 8/8 JVM unit tests pass, `verifySecurityArchitecture` + `verify-phase2-security.sh` pass; iOS SwiftPM authored (uncompiled locally — requires macOS CI) |
| **3** | TOTP/HOTP & Offline QR Provisioning | **Next** | RFC 4226/6238 vectors, `otpauth://` parser, local CameraX/Vision QR |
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

---

## Phase 2 Verification Evidence (2026-12-26)
- **Android Build:** `./gradlew verifySecurityArchitecture :core-security:test :core-otp:test :core-network:test testDebugUnitTest :app:assembleDebug --no-daemon` → **`BUILD SUCCESSFUL` (114 tasks, `app-debug.apk` = 16 MB)**.
- **Android Unit Tests:** `8/8` passing (`SecurityPrimitivesTest`: 4, `OtpModelsTest`: 2, `NetworkIsolationTest`: 2).
- **Static Security Checks:** `bash scripts/verify-phase2-security.sh` → **ALL PASS**.
- **iOS Build / XCTest:** **NOT executed locally** (`swift`/Xcode unavailable on Linux host). Verified statically via `scripts/verify-phase2-security.sh` (`Package.swift` ADR-005 isolation, `Info.plist` ATS strict, `PrivacyInfo.xcprivacy` zero tracking). GitHub Actions workflow `.github/workflows/ios-foundation.yml` runs `swift test` on `macos-latest`.

## Build Environment Notes (Host)
- **Android / JVM:** OpenJDK `17.0.21.1`, Android SDK `android-34/35/36`, Build-Tools `34.0.0/35.0.0/36.0.0`, Gradle `8.11.1`, AGP `8.7.2`, Kotlin `2.0.21`, Compose BOM `2024.10.01`.
- **iOS / Swift:** Requires macOS/Xcode runner.
- **Node.js:** `v24.21.0` available for Phases 6–7.
