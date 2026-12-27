# SecureAuth — Development Status

**Last Updated:** 2026-12-27  
**Current Release (Internal Debug Testing):** **`v0.6.0`** (`versionCode = 8`, Android offline APK)  
**Production Readiness:** **NOT production-ready.** Pre-release only; zero third-party security audits or certifications completed.

---

## Verification Summary

| Check | Status | Evidence |
| :--- | :---: | :--- |
| **Android CI (Phase 2 baseline)** | **PASSED** | GitHub Actions `Android Foundation CI` [`#51980002586`](https://github.com/praveenganthp/Authenticator/actions/runs/51980002586) (`success` in `2m55s`) |
| **Static security audit** | **PASSED** | `bash scripts/verify-phase2-security.sh` & `./gradlew verifySecurityArchitecture` |
| **RFC test vectors** | **PASSED** | 10/10 RFC 4226 HOTP, 18/18 RFC 6238 TOTP, RFC 5869 HKDF-SHA256 |
| **Phase 4 / `v0.6.0` Android Build & Tests** | **PASSED** | **24/24 unit tests passing**; `apksigner` (`v2 + v3`); `zipalign -c -P 16 4` (**16KB aligned**); merged manifest permissions: `CAMERA`, `USE_BIOMETRIC`, `USE_FINGERPRINT` (**ZERO `INTERNET` permission**); R8 release compilation verified (DEX `19.23 MiB → 1.34 MiB`) |
| **Phase 5 E2EE Dual-Slot Crypto (`:core-crypto`)** | **PASSED** | `CryptoPrimitivesTest` (`3/3`) + `DualSlotBackupEnvelopeTest` (`4/4`) passing (28/28 total Android unit tests); Android offline invariant intact (no `INTERNET` permission) |
| **Phase 6 Backend & RLS Verification** | **PASSED (unit + live PG RLS)** | `nest build` clean (`strict: true`); Jest `3/3` suites (`20/20` tests) passing; live PostgreSQL `FORCE ROW LEVEL SECURITY` verified (unset=0, alpha=1, beta=1, post-tx=0, cross-tenant insert blocked) |
| **iOS CI & Compilation** | **DEFERRED / UNVERIFIED — pending macOS/Xcode** | Hosted GitHub macOS runner `#51981406733` (`macos-15`) timed out after 15m00s with 0 steps executed due to GitHub-side macOS arm64 capacity constraints. See [docs/IOS_VERIFICATION_GUIDE.md](docs/IOS_VERIFICATION_GUIDE.md). |

---

## Phase Tracker

| Phase | Name | Status | Verification Gate |
| :---: | :--- | :---: | :--- |
| **0** | Inspect Existing Repository | Complete | Empty greenfield directory verified |
| **1** | Research Standards & Architecture | Approved | 8 core docs + 7 ADRs approved |
| **2** | Mobile Foundation (Android & iOS) | Android **PASSED** / iOS **DEFERRED** | Android CI green; iOS `swift test` + Xcode app build deferred to macOS |
| **3** | TOTP/HOTP & Offline QR Provisioning | Android **VERIFIED** / iOS code mirrored | 10 RFC 4226 + 18 RFC 6238 vectors, `otpauth://` parser, migration importer, CameraX + ZXing QR UI |
| **4** | Secure Local Storage, Account Mgmt & `v0.6.0` UI | Android **VERIFIED** / iOS **PENDING** | SQLCipher + `AndroidKeyStore` (StrongBox preferred) + HKDF-SHA256 + AES-256-GCM + Argon2id `.sabak` (off main thread) + `BiometricPrompt` + Obsidian-Blue UI + animated Splash Screen + smooth timers/odometer OTP digits + WCAG AA + custom branding |
| **5** | Optional E2EE Cloud Backup & Recovery | Crypto & API **BUILT** / Mobile sync UI **PENDING** | Dual-slot Argon2id + 256-bit Recovery Key envelope (4/4 tests) + isolated `backup_vault` API (`aud: secureauth-backup`, `If-Match` `412`, 10 MiB cap). Off by default; Android manifest stays offline until opt-in sync phase. |
| **6** | Backend Foundation & App Integration | **BUILT & VERIFIED** (local) | NestJS + Fastify + Drizzle ORM + PostgreSQL (`FORCE ROW LEVEL SECURITY`) + Redis + OpenAPI 3.1 + Docker/Nginx + `20/20` Jest tests + live PG RLS check. Role-level `secureauth_app` grant check requires `CREATEROLE`/Docker Postgres. |
| **7** | Push Authentication & Number Matching | Planned | FCM/APNs wake-up + `ES256` DER/P1363 interop + replay/fatigue tests + signed webhooks |
| **8** | Passkeys & FIDO CXP/CXF | Planned (post-Phase 7) | `CredentialProviderService` / `ASCredentialProviderExtension` |
| **9** | Security Assessment & Cert Readiness | Planned | Independent pen test, crypto audit, SBOM/SCA, release signing, dossier |

---

## Design Workspace
- **Stitch Canvas (Obsidian Blue):** https://stitch.google.com/projects/17675651383686381596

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
