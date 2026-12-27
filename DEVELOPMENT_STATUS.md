# SecureAuth — Development Status

**Last Updated:** 2026-12-27  
**Current Release (Internal Debug Testing):** **`v0.7.0`** (`versionCode = 9`, Android `offline` + opt-in `connected` flavors)  
**Production Readiness:** **NOT production-ready.** Pre-release only; zero third-party security audits or certifications completed.

---

## Verification Summary

| Check | Status | Evidence |
| :--- | :---: | :--- |
| **Android CI (Phase 2 baseline)** | **PASSED** | GitHub Actions `Android Foundation CI` [`#51980002586`](https://github.com/praveenganthp/Authenticator/actions/runs/51980002586) (`success` in `2m55s`) |
| **Static security audit** | **PASSED** | `bash scripts/verify-phase2-security.sh` & `./gradlew verifySecurityArchitecture` |
| **RFC test vectors** | **PASSED** | 10/10 RFC 4226 HOTP, 18/18 RFC 6238 TOTP, RFC 5869 HKDF-SHA256 |
| **Phase 4 / `v0.6.0` Android Build & Tests** | **PASSED** | **24/24 unit tests passing**; `apksigner` (`v2 + v3`); `zipalign -c -P 16 4` (**16KB aligned**); merged manifest permissions: `CAMERA`, `USE_BIOMETRIC`, `USE_FINGERPRINT` (**ZERO `INTERNET` permission**); R8 release compilation verified (DEX `19.23 MiB → 1.34 MiB`) |
| **Phase 5 E2EE Dual-Slot Crypto & UI** | **PASSED** | `CryptoPrimitivesTest` (`3/3`) + `DualSlotBackupEnvelopeTest` (`4/4`) + `PushSigningProtocolTest` (`2/2`) + `:core-network` (`4/4`) passing (**32/32** total Android unit tests); `offlineDebug` (**zero `INTERNET` permission**) and `connectedDebug` (opt-in `INTERNET` only) APKs both compiled cleanly |
| **Phase 6 & 7 Backend Core & E2E RLS Verification** | **PASSED (unit + live PG E2E)** | `nest build` clean (`dist/main.js`, `strict: true`); Jest `4/4` suites (`30/30` tests) passing; live PostgreSQL E2E verified (`0001`+`0002` migrations, tenant+RP token, ES256 device enroll/auth/replay block, Number Matching secrecy/mismatch/approve/replay block, suspicious cooldown, dual-signed key rotation, 11-event audit hash-chain verify, isolated backup auth + `PUT`/`412`/`GET`/`DELETE`) |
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
| **5** | Optional E2EE Cloud Backup & Recovery | **CRYPTO, API & ANDROID UI BUILT** | Dual-slot Argon2id + 256-bit Recovery Key envelope + isolated `backup_vault` API (`aud: secureauth-backup`, `If-Match` `412`, S3 SigV4 adapter) + Android opt-in UI (`CloudBackupScreen`). Off by default; offline APK still omits `INTERNET` permission. |
| **6** | Backend Foundation & App Integration | **BUILT & VERIFIED** (local) | NestJS + Fastify + Drizzle ORM + PostgreSQL (`FORCE ROW LEVEL SECURITY`) + Redis + auth/token issuance + RBAC + rate-limit guard + S3 SigV4 adapter + GDPR erasure + OpenAPI 3.1 + Docker/Nginx. Role-level `secureauth_app` grant check requires `CREATEROLE`/Docker Postgres. |
| **7** | Push Authentication & Number Matching | Backend **BUILT & VERIFIED** / Mobile UI **PENDING** | Challenges API, `match_number` strictly omitted from device & push wake-ups, constant-time match check, replay/fatigue/suspicious cooldown, dual-signed key rotation, FCM/APNs adapters, DNS-pinned HTTPS webhooks. Mobile Push Approval UI & real FCM/APNs credentials pending. |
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
