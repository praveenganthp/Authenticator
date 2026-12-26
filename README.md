<p align="center">
  <img src="docs/assets/secureauth-logo.png" alt="SecureAuth Logo" width="640" />
</p>

# SecureAuth — Universal Authenticator Platform

An independent, privacy-first, standards-based universal authenticator platform designed for individuals, developers, businesses, enterprises, financial institutions, educational institutions, and government organizations.

> **Project Status:** **Phase 1 — Architecture & Security Design Complete (Pre-Implementation).**  
> This repository currently contains the complete product, architecture, threat model, cryptography, interoperability, database, compliance, and implementation roadmap specifications. Source code implementation begins at Phase 2 after architecture review.

---

## Core Design Goals

- **Universal Offline OTP First:** Full RFC 6238 (TOTP) and RFC 4226 (HOTP) compatibility with standard `otpauth://` URIs (`HMAC-SHA1`, `HMAC-SHA256`, `HMAC-SHA512`, `6` or `8` digits, configurable intervals) — works 100% offline with arbitrary third-party services (Google, Microsoft, GitHub, GitLab, AWS, Discord, Cloudflare, banks, enterprises).
- **Zero Secret Transmission:** Ordinary third-party TOTP/HOTP secrets never leave the device in plaintext and are never sent to SecureAuth servers. Network modules are structurally isolated from OTP secret models at compile time.
- **Local-First Storage:** Hardware-backed key wrapping where supported (`Android Keystore` / `StrongBox`, `iOS Keychain` / `Secure Enclave`), honest disclosure of software fallbacks, biometric protection, `FLAG_SECURE` / privacy overlays, and OS backup exclusions.
- **Optional E2EE Cloud Backup:** Disabled by default. Client-side envelope encryption (`Argon2id` + `HKDF-SHA256` + `AES-256-GCM`) with a separate 256-bit Recovery Key and strict separation from login credentials.
- **Integrated Push Authentication & Number Matching:** Multi-tenant push authentication platform (NestJS, TypeScript, PostgreSQL with Row-Level Security, Redis) exclusively for relying parties that explicitly integrate with SecureAuth. FCM/APNs act only as untrusted wake-up relays; approvals require biometric/PIN user verification, cryptographic number matching, and `ES256` device signatures.
- **Passkeys & Standards Alignment:** Planned OS-native passkey provider support (`CredentialProviderService` on Android 14+, `ASCredentialProviderExtension` on iOS) and FIDO **CXP/CXF** encrypted credential exchange, explicitly distinguishing device-bound vs. syncable passkeys per **NIST SP 800-63B-4**.
- **Privacy by Architecture:** No advertising SDKs, no third-party analytics containing secrets, no remote favicon fetching, no cloud QR decoding, and transparent retention/deletion controls.

---

## Planned Technology Stack

| Layer | Planned Stack |
| :--- | :--- |
| **Android** | Kotlin, Jetpack Compose, Android Keystore / StrongBox, `BiometricPrompt`, SQLCipher, CameraX (offline QR), FCM |
| **iOS** | Swift, SwiftUI, Keychain, Secure Enclave, `LocalAuthentication`, SQLCipher / encrypted SQLite, AVFoundation/Vision, APNs |
| **Backend (Push & Opt-in Backup)** | Node.js, TypeScript, NestJS, PostgreSQL (strict `FORCE ROW LEVEL SECURITY`), Redis, Prisma or Drizzle, OpenAPI 3.1, Docker, Nginx |

---

## Architecture & Security Documentation

| Document | Description |
| :--- | :--- |
| [Product Requirements](docs/PRODUCT_REQUIREMENTS.md) | Vision, capability boundaries, functional/non-functional requirements, 15 native mobile screens, and non-goals |
| [System Architecture](docs/SYSTEM_ARCHITECTURE.md) | Decoupled 4-plane architecture, proposed monorepo topology, mobile/backend designs, Push + Number Matching sequence, and ADRs |
| [Threat Model](docs/THREAT_MODEL.md) | Assets, trust boundaries, 6 threat actors, 24-item STRIDE register (`TM-01`–`TM-24`), mitigations, and residual risks |
| [Cryptography Design](docs/CRYPTOGRAPHY_DESIGN.md) | Approved primitives, hardware-vs-software tier honesty, local vault & E2EE backup key hierarchies, canonical `ES256` Push signing |
| [Interoperability](docs/INTEROPERABILITY.md) | `otpauth://` URI grammar, error codes, RFC test vectors, `otpauth-migration://` import caveats, FIDO CXP/CXF, and Android/iOS passkey limits |
| [Database Design](docs/DATABASE_DESIGN.md) | Mobile SQLCipher schema, PostgreSQL `push_core` schema with RLS, isolated `backup_vault` schema, Redis keyspace, and retention policy |
| [Compliance Matrix](docs/COMPLIANCE_MATRIX.md) | Current status of FIPS 140-3, NIST SP 800-63B-4, FIDO2/MDS3, Common Criteria, ISO/IEC 27001:2022, OWASP MASVS v2.1.0 / ASVS v5.0 / API Top 10 (2023) |
| [Implementation Roadmap](docs/IMPLEMENTATION_ROADMAP.md) | Phases 0–9 with objectives, tasks, automated & security test gates, and completion criteria |

---

## Non-Negotiable Engineering Rules

1. Never store secrets in plaintext.
2. Never transmit ordinary TOTP secrets to the SecureAuth backend.
3. Never implement cryptographic primitives manually.
4. Never invent authentication protocols.
5. Never treat device IDs as authentication credentials.
6. Never treat push delivery as approval.
7. Never allow challenge replay.
8. Never log credentials, OTPs, or private keys.
9. Never disable certificate validation.
10. Never claim certification without evidence.
11. Never compromise interoperability for proprietary features.
12. Never enable cloud backup by default.
13. Never silently replace existing architecture.
14. Document all security-sensitive decisions.

---

## Security & License

- **Security Policy & Disclosure:** See [SECURITY.md](SECURITY.md).
- **License:** Released under the [MIT License](LICENSE).
- **Certification Notice:** SecureAuth currently holds **no** third-party security certifications (FIPS 140-3, FIDO, Common Criteria, ISO/IEC 27001). See [docs/COMPLIANCE_MATRIX.md](docs/COMPLIANCE_MATRIX.md) for details.
