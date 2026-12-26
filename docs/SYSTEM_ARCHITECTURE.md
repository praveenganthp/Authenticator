# SecureAuth — System Architecture

**Document Version:** 1.0.0  
**Status:** Draft for Architecture Review (No Implementation Started)  
**Date:** 2026-12-26

---

## 1. Architectural Principles

1. **Strict Plane Isolation:** The Universal OTP Engine operates completely offline with zero dependency on backend connectivity or user accounts. Backend outages never degrade TOTP/HOTP access.
2. **Zero-Knowledge Secret Boundary:** Ordinary third-party TOTP/HOTP secrets MUST NEVER cross the network boundary in plaintext. Cloud backup (when opted in) transmits only client-encrypted AEAD ciphertext blobs.
3. **Defense-in-Depth & Least Privilege:** Multi-tenant PostgreSQL Row-Level Security (RLS), scoped service credentials, short-lived cryptographic challenges, and hardware-backed device signing keys where platform hardware allows.
4. **Native Platform Security:** Dedicated native Android (Kotlin / Jetpack Compose) and iOS (Swift / SwiftUI) clients directly consume Keystore/StrongBox, `BiometricPrompt`, Keychain, Secure Enclave, `LocalAuthentication`, `CredentialProviderService`, and `ASCredentialProviderExtension` without cross-platform bridge exposure of raw keys.
5. **Untrusted Push Channel:** FCM and APNs are strictly **wake-up transports**, never trusted authentication or authorization channels.

---

## 2. High-Level Platform Architecture

```mermaid
flowchart TB
    subgraph Device["User Mobile Device (Android Kotlin / iOS Swift)"]
        direction TB
        UI["Native UI Layer (15 Screens)\nCompose / SwiftUI"]
        OTP["Universal OTP Engine\n(RFC 4226 / RFC 6238 / Offline QR)"]
        VAULT["Local Encrypted Vault\n(SQLCipher / Encrypted DB + Keystore / Keychain)"]
        HW["Platform Security Boundary\nStrongBox / TEE / Secure Enclave\n+ BiometricPrompt / LocalAuth"]
        BKP_C["E2EE Backup Client\n(Disabled by Default)"]
        PUSH_C["Push Auth & Signing Client\n(ECDSA P-256 + Number Matching)"]
        PK_C["Passkey Provider Extension\n(CredentialProvider / ASCredentialProvider)"]

        UI --> OTP
        UI --> PUSH_C
        UI --> BKP_C
        OTP --> VAULT
        VAULT --> HW
        BKP_C --> VAULT
        PUSH_C --> HW
        PK_C --> VAULT
    end

    subgraph ThirdParty["Third-Party Services (No Integration Needed)"]
        TP["Google / GitHub / AWS /\nBanks / Any otpauth:// RP"]
    end

    subgraph PushTransport["Untrusted Push Networks"]
        FCM["Firebase Cloud Messaging"]
        APNS["Apple Push Notification service"]
    end

    subgraph Backend["SecureAuth Cloud Platform (Optional / Integrated Ecosystem)"]
        direction TB
        EDGE["Nginx Reverse Proxy / TLS 1.3\nRate Limiting / WAF Rules"]
        API["NestJS Modular Monolith (TypeScript)\nOpenAPI 3.1 REST API"]
        PG[("PostgreSQL\n(Strict Tenant RLS)")]
        RD[("Redis\n(Challenges TTL, Rate Limits, Replay Nonces)")]
        OBJ[("Encrypted Blob Storage\n(S3-compatible, Ciphertext Only)")]
        OBS["Audit Log Pipeline & Security Monitoring\n(Zero-Secret Redaction Filter)"]

        EDGE --> API
        API --> PG
        API --> RD
        API --> OBJ
        API --> OBS
    end

    subgraph IntegratedRP["Integrated Relying Parties (Opt-In)"]
        RP["Enterprise IdP / SaaS / Bank API"]
    end

    TP -. "User scans QR / enters secret\n(ZERO backend call)" .-> OTP
    BKP_C -. "Opt-in only: E2EE ciphertext\n(TLS 1.3 + Pinning Consideration)" .-> EDGE
    PUSH_C <--> |"Challenge fetch & signed decision\n(TLS 1.3)"| EDGE
    RP <--> |"Auth request, status & signed webhook\n(OAuth2/HMAC-signed/mTLS option)"| EDGE
    API --> |"Opaque wake-up notification"| FCM
    API --> |"Opaque wake-up notification"| APNS
    FCM -. "Wake-up" .-> PUSH_C
    APNS -. "Wake-up" .-> PUSH_C
```

---

## 3. Repository & Monorepo Topology (Proposed)

The current workspace (`/home/developer/Desktop/Authenticator`) is empty. Upon architecture approval, initialize a clean monorepo separating mobile clients, backend, shared specs/test vectors, and infrastructure:

```text
/
├── docs/                          # Architecture, threat model, crypto, compliance docs
├── specs/                         # Language-neutral OpenAPI 3.1, JSON schemas, RFC test vectors
│   ├── openapi/
│   └── test-vectors/              # RFC 4226, RFC 6238, Base32, otpauth URI edge cases
├── mobile/
│   ├── android/                   # Kotlin, Jetpack Compose, Gradle (Multi-module)
│   │   ├── app/
│   │   ├── core-crypto/           # Keystore/StrongBox, AES-GCM, HKDF, Argon2id
│   │   ├── core-otp/              # Pure Kotlin TOTP/HOTP, Base32, otpauth parser
│   │   ├── core-storage/          # Encrypted vault, Room/SQLCipher, history
│   │   ├── core-network/          # Push & opt-in backup API client (no OTP secret types!)
│   │   ├── feature-dashboard/
│   │   ├── feature-provisioning/  # CameraX local QR + manual entry
│   │   ├── feature-push/          # FCM receiver, Push Approval, Number Matching
│   │   ├── feature-backup/
│   │   ├── feature-passkeys/      # CredentialProviderService (Phase 8)
│   │   └── feature-settings/
│   └── ios/                       # Swift, SwiftUI, Swift Package Manager modules
│       ├── SecureAuthApp/
│       ├── CoreCrypto/            # Keychain, Secure Enclave, CryptoKit, Argon2id
│       ├── CoreOTP/               # Pure Swift TOTP/HOTP, Base32, otpauth parser
│       ├── CoreStorage/
│       ├── CoreNetwork/
│       ├── Features/
│       └── CredentialProviderExt/ # ASCredentialProviderExtension (Phase 8)
├── backend/                       # Node.js, TypeScript, NestJS, Prisma/Drizzle
│   ├── src/
│   │   ├── modules/
│   │   │   ├── auth/              # Account/admin auth, JWT/DPoP or session tokens
│   │   │   ├── tenants/           # Multi-tenant isolation, RBAC, tenant lifecycle
│   │   │   ├── users/             # User management, erasure/GDPR workflows
│   │   │   ├── applications/      # RP app registration, client IDs, API keys, webhooks
│   │   │   ├── devices/           # Device registration, status, revocation
│   │   │   ├── keys/              # Asymmetric public-key registry & key rotation
│   │   │   ├── challenges/        # Challenge lifecycle, number matching, replay prevention
│   │   │   ├── push/              # FCM / APNs dispatcher & delivery tracking
│   │   │   ├── backup/            # Optional zero-knowledge E2EE blob storage endpoints
│   │   │   ├── recovery/          # Push-device recovery / re-enrollment flows
│   │   │   ├── audit/             # Append-only tamper-evident audit logs
│   │   │   └── monitoring/        # Rate limits, MFA-fatigue anomaly detection, health
│   │   ├── common/                # RLS context interceptor, redaction logger, guards
│   │   └── database/              # Migrations, RLS policies, seed scripts
│   └── test/                      # Unit, integration, tenant-isolation, security e2e
└── infra/
    ├── docker/                    # Multi-stage hardened non-root Dockerfiles
    ├── nginx/                     # Reverse proxy, TLS 1.3, headers, rate limit zones
    └── compose/                   # Local dev compose (PostgreSQL, Redis, MinIO, API)
```

> **Compile-Time Secret Isolation:** In both Android (`core-network`) and iOS (`CoreNetwork`), network modules MUST have **no Gradle/SPM dependency** on `core-otp`'s raw secret model classes. This enforces Rule #2 (*Never transmit ordinary TOTP secrets to our backend*) structurally at compile time, not just by code review.

---

## 4. Mobile Client Architecture

Both Android and iOS follow **Unidirectional Data Flow (UDF) + Clean Layered Architecture** (`UI → Domain/UseCases → Data/Repositories → Platform Security/Storage`).

### 4.1 Android Stack
- **Language / UI:** Kotlin, Jetpack Compose, Material 3 (custom SecureAuth design tokens, light/dark).
- **Concurrency:** Kotlin Coroutines & `Flow`.
- **DI:** Hilt (scoped components; vault keys not exposed to network/logging modules).
- **Crypto & Key Wrapping:** `AndroidKeyStore` (prefers `StrongBox` when hardware present via `FEATURE_STRONGBOX_KEYSTORE`, falls back to TEE-backed Keystore, clearly recording and displaying actual `SecurityLevel`). `BiometricPrompt` bound to `CryptoObject` (`BIOMETRIC_STRONG` where supported).
- **Database:** SQLCipher-encrypted SQLite (`Room` + SQLCipher) storing encrypted vault records; database passphrase wrapped by `AndroidKeyStore` key. Separate unencrypted metadata table is *avoided* — even issuer/username metadata is encrypted inside SQLCipher because knowing *which* bank/exchange a user has accounts at is sensitive PII.
- **QR Scanning:** CameraX + offline bundled barcode analyzer (ZXing / bundled ML Kit Barcode Scanning model — **no Google Play Services thin-client cloud dependency**).
- **Push:** Firebase Cloud Messaging (`FirebaseMessagingService`) receiving minimal data payload `{ "type": "auth_challenge", "cid": "<uuid>", "v": 1 }`.
- **Hardening:** `FLAG_SECURE`, `android:allowBackup="false"`, `android:dataExtractionRules` excluding all vault/DB/prefs, `usesCleartextTraffic="false"`, R8/ProGuard hardening, Play Integrity API advisory signal (non-blocking warning on rooted/tampered devices).
- **Passkeys (Phase 8):** `CredentialProviderService` (Android 14 / API 34+) + `androidx.credentials:credentials-provider`.

### 4.2 iOS Stack
- **Language / UI:** Swift, SwiftUI (HIG-native, light/dark).
- **Concurrency:** Swift Concurrency (`async/await`, `Actor`-isolated vault access).
- **Crypto & Key Wrapping:** Keychain Services (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly` — excluded from iCloud/Finder backups) + Secure Enclave EC P-256 key (`kSecAttrTokenIDSecureEnclave`, `SecAccessControl` with `.biometryCurrentSet`) for Push Auth signing and optional vault DEK wrapping. Apple `CryptoKit` (`AES.GCM`, `HKDF`, `P256.Signing`) + audited C/Swift Argon2id implementation (Phase 5).
- **Database:** SQLCipher or per-entry AES-GCM encrypted SQLite inside app sandbox with `FileProtectionType.complete`, excluded from iCloud backup (`NSURLIsExcludedFromBackupKey = true`).
- **QR Scanning:** `AVFoundation` + native on-device `VNDetectBarcodesRequest` (zero third-party SDK needed).
- **Push:** APNs (silent/alert mutable notification with `NotificationServiceExtension` strictly fetching *no* sensitive data and never approving; user must open app to view & sign).
- **Hardening:** Privacy blur snapshot in `sceneWillResignActive`, App Attest advisory signal, universal strict ATS (no arbitrary loads).
- **Passkeys (Phase 8):** `ASCredentialProviderExtension` + App Group encrypted container with strict memory budgeting (noting iOS extension jetsam constraints) + `ASCredentialImportManager` / `ASCredentialExportManager` for CXP/CXF.

### 4.3 OTP Rendering Pipeline (Memory & Performance Safety)
- Vault loads *display metadata* (ID, issuer, label, category, order, type, digits, period, algorithm, icon key) into memory upon unlock for instant search/filtering of 1,000+ entries.
- Raw secret bytes are decrypted **only** for visible viewport rows (or transiently inside the OTP generator call) and represented as mutable `ByteArray` / zeroable buffer, wiped (`fill(0)`) immediately after HMAC computation.
- Note: Managed runtimes (JVM/ART GC, Swift ARC) cannot offer absolute guarantees against memory copies; minimize `String` conversions of raw secrets and keep OTP display lifetime tightly bounded.

---

## 5. Backend Architecture (Modular Monolith → Microservice-Ready)

We deliberately adopt a **Modular Monolith** in NestJS + TypeScript rather than premature microservices to guarantee transactional integrity (e.g., atomic challenge consume + audit write), lower operational surface area, and strict tenant boundary enforcement. Module boundaries use explicit NestJS providers/events so high-volume modules (`push`, `challenges`) can be extracted later without rewriting domain contracts.

### 5.1 Core Technology Stack
- **Runtime:** Node.js LTS + TypeScript (`strict: true`).
- **Framework:** NestJS with Fastify adapter (high throughput, JSON schema validation).
- **ORM & DB:** **Drizzle ORM** (parameterized SQL exclusively, transparent SQL migrations & RLS session helpers) over **PostgreSQL 16+** with **Row-Level Security (RLS)** enabled on all tenant-scoped tables.
- **Ephemeral State:** **Redis 7+** (TLS-enabled, ACL-isolated) for distributed rate limiting, short-lived challenge lockouts, and replay nonce tracking.
- **Blob Storage (Optional E2EE Backup):** S3-compatible object storage (SSE-KMS enabled at rest as defense-in-depth over client-side E2EE ciphertext).
- **API Spec:** OpenAPI 3.1 generated from DTOs/schemas, versioned under `/api/v1/...`.
- **Edge & Deployment:** Nginx reverse proxy (TLS 1.3 only, HSTS, security headers, body-size limits, connection/request rate limits), hardened non-root Docker containers, Kubernetes/ECS-ready stateless API pods.

### 5.2 Backend Module Responsibilities

| Module | Responsibility | Tenant Scoped? |
| :--- | :--- | :---: |
| `tenants` | Tenant onboarding, status, isolation policies, per-tenant push/number-match config | Root |
| `users` | SecureAuth user identity (minimal PII), tenant memberships, deletion/erasure | Yes (membership) |
| `applications` | Registered RP applications, OAuth2/API client credentials (hashed secrets), webhook URLs & signing secrets, allowed origins | Yes |
| `devices` | Device enrollment records, platform type, push token (encrypted at rest), attestation summary, security-level label, revocation | Yes (via user) |
| `keys` | Public-key registry (`ES256` JWK/SPKI), key status (`ACTIVE`, `ROTATED`, `REVOKED`), key ID (`kid`), fingerprint | Yes (via device) |
| `challenges` | Challenge creation, canonical payload construction, number-match binding, state machine, signature verification, atomic consumption | Yes |
| `push` | Adapter interface over FCM HTTP v1 (OAuth2 service account) and APNs HTTP/2 (token-based `.p8` key); retry/DLQ; minimal wake-up payload builder | Yes |
| `backup` | Opt-in E2EE vault blob CRUD, optimistic concurrency (`version`/ETag), quota enforcement, zero plaintext visibility | User-scoped (isolated from RP tenants!) |
| `recovery` | Authenticated re-enrollment & recovery policy checks for **Push Auth** device loss (cooldown, admin approval for enterprise tenants, audit alert) | Yes |
| `audit` | Append-only hash-chained audit events (`SHA-256` prev-hash link per tenant) with strict secret-redaction middleware | Yes |
| `monitoring` | Sliding-window rate limits, MFA-fatigue detection, Prometheus/OpenTelemetry metrics (cardinality-safe, zero PII/secrets) | Root / Yes |

### 5.3 Multi-Tenant Isolation Model
1. Every tenant-scoped request resolves `tenant_id` from verified service/user auth credentials — **never** from client-supplied request body alone.
2. NestJS request interceptor opens a scoped DB transaction executing `SELECT set_config('app.current_tenant_id', $1, true);` (transaction-local!).
3. PostgreSQL enforces `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` on every tenant-owned table; the application DB role is **non-superuser** and lacks `BYPASSRLS`.
4. Redis keys are strictly prefixed: `sa:{env}:t:{tenantId}:...`.
5. **Backup Isolation:** The E2EE Cloud Backup service uses a separate logical namespace/DB schema and separate auth audience (`aud: secureauth-backup`) from enterprise Push Auth tenants (`aud: secureauth-push`) so an enterprise tenant admin can **never** inspect, enumerate, or delete a user's personal backup vault.

---

## 6. Push Authentication & Number Matching Sequence

```mermaid
sequenceDiagram
    autonumber
    participant User
    participant Browser as RP Login Screen
    participant RP as Integrated RP Backend
    participant SA as SecureAuth Backend
    participant Push as FCM / APNs (Untrusted)
    participant App as SecureAuth Mobile App
    participant HW as StrongBox / Secure Enclave

    RP->>SA: POST /api/v1/challenges (user_ref, app_id, context, idempotency_key)
    SA->>SA: Enforce rate limit & MFA-fatigue rules
    SA->>SA: Generate CSPRNG challenge_id, nonce (256b), match_number (2 digits)
    SA->>SA: Store challenge (PENDING, expires_at = +60s)
    SA-->>RP: 201 { challenge_id, match_number, expires_at }
    RP-->>Browser: Display match_number to User
    SA->>Push: Send opaque wake-up { cid: challenge_id } (NO approval action, NO match_number!)
    Push-->>App: Wake-up notification
    User->>App: Opens request (or taps notification)
    App->>SA: GET /api/v1/challenges/{challenge_id} (Device-authenticated TLS 1.3)
    SA-->>App: { rp_name, action, ip_coarse, browser, expires_at, match_length } (match_number OMITTED!)
    App->>User: Display context + Number Matching input + Approve / Deny / Report
    User->>App: Enters match_number shown on Browser & taps Approve
    App->>HW: Sign canonical payload (Biometric/PIN User Verification required)
    HW-->>App: ES256 signature over { v, tid, app_id, cid, nonce, match_number, decision, ts }
    App->>SA: POST /api/v1/challenges/{challenge_id}/respond { decision, match_number, signature, kid }
    SA->>SA: Atomic Lua/SQL lock + check TTL + verify ES256 sig + constant-time compare match_number
    alt Valid match & signature
        SA->>SA: Transition PENDING -> APPROVED (single-use) + append audit event
        SA-->>App: 200 { status: "APPROVED" }
        SA-->>RP: Signed webhook (or poll) -> APPROVED
    else Wrong match_number
        SA->>SA: Increment failed_attempts (max 3 -> FAILED_LOCKED)
        SA-->>App: 400 { error: "MATCH_FAILED", attempts_remaining }
    end
```

> **Critical Invariant:** The `match_number` is **never** sent inside the FCM/APNs notification AND **never** returned by `GET /api/v1/challenges/{challenge_id}`. Only the originating RP login screen receives it, ensuring the user must actually be looking at the genuine login session!

---

## 7. Authentication Error & Resilience Design

| Failure Scenario | Expected Behavior |
| :--- | :--- |
| Backend unreachable / offline | TOTP/HOTP continues 100% unaffected; Push shows clear offline banner; E2EE backup queues local dirty state |
| FCM/APNs delayed or blocked | User can open SecureAuth app directly and pull pending challenges (`GET /api/v1/challenges/pending`) |
| Device clock skewed > 60s | Push Auth uses **server UTC timestamps** for TTL and canonical signing; OTP screen displays optional local clock-drift advisory |
| Wrong RP webhook receiver down | Exponential backoff retry queue (up to challenge TTL + grace window for audit), plus RP pull endpoint `GET /api/v1/challenges/{id}` |
| Compromised/rooted device signal | Advisory risk signal shown to user; integrated enterprise RP can configure tenant policy (`ALLOW_WITH_WARNING` / `BLOCK_PUSH`) |
| Hardware Keystore unavailable | Degrade gracefully to software-backed vault only for local OTP (with explicit banner); enterprise Push tenant policy may require hardware-backed keys |

---

## 8. Key Architecture Decision Records (ADRs Summary)

| ADR | Decision | Status | Rationale |
| :--- | :--- | :---: | :--- |
| [**ADR-001**](adr/ADR-001-native-mobile-architecture.md) | Native Android (Kotlin/Compose) & iOS (Swift/SwiftUI); no Flutter/RN | APPROVED | Direct StrongBox/Secure Enclave/`BiometricPrompt`/`LocalAuthentication` & passkey provider API access, zero bridge exposure |
| [**ADR-002**](adr/ADR-002-backend-modular-monolith-drizzle-rls.md) | NestJS Modular Monolith + PostgreSQL RLS + **Drizzle ORM** + Redis | APPROVED | ACID single-use challenges, engine-layer DB tenant isolation (`FORCE ROW LEVEL SECURITY`), transparent SQL migrations |
| [**ADR-003**](adr/ADR-003-e2ee-backup-argon2id-versioned-envelope.md) | Argon2id default KDF + versioned AES-256-GCM envelope + Recovery Key (extensible for PBKDF2-HMAC-SHA256) | APPROVED | Memory-hard brute-force resistance, fresh snapshot key/salt, strict key separation, future FIPS-module extensibility without false claims |
| [**ADR-004**](adr/ADR-004-push-signing-ecdsa-p256-es256.md) | ECDSA P-256 (`ES256`) w/ DER ↔ IEEE P1363 conversion & full context binding | APPROVED | Universal hardware signing in StrongBox & Secure Enclave; strict challenge/user/device/app binding |
| [**ADR-005**](adr/ADR-005-compile-time-otp-network-isolation.md) | Compile-time isolation between OTP secrets and network modules | APPROVED | Structurally enforces Rule #2 via Gradle/SPM dependency graph checks |
| [**ADR-006**](adr/ADR-006-isolated-backup-namespace.md) | Separate E2EE Backup schema (`backup_vault`) & auth audience | APPROVED | Prevents enterprise tenant admins from ever accessing personal backups |
| [**ADR-007**](adr/ADR-007-offline-qr-zero-remote-favicons.md) | Offline bundled QR decoding & zero remote favicons | APPROVED | Prevents secret QR image leakage & service-metadata tracking |
