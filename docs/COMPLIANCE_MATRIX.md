# SecureAuth — Standards, Security Validation & Compliance Matrix

**Document Version:** 1.0.0  
**Status:** Draft for Architecture Review (No Certification Claimed)  
**Date:** 2026-12-26

> **Non-Negotiable Disclaimer (Rule #10):** SecureAuth holds **zero** third-party security certifications at this stage (architecture phase). Using standardized algorithms (AES-256-GCM, ECDSA P-256, RFC 6238) or aligning internally with OWASP/NIST guidelines **does not** constitute FIPS 140-3 validation, FIDO certification, Common Criteria certification, or ISO/IEC 27001 certification. Claims may only be published after independent accredited evaluation with verifiable certificate numbers.

---

## 1. Current Official Standards Status (Verified as of December 2026)

| Standard / Program | Current Version / Milestone | Key Official Status Notes |
| :--- | :--- | :--- |
| **FIPS 140-3 & NIST CMVP** | Active (aligned with ISO/IEC 19790 & 24759) | **FIPS 140-2 sunset occurred September 21, 2026** — remaining 140-2 certs moved to the CMVP *Historical List*. New federal/regulated procurements require **FIPS 140-3**. Adds pre-operational self-tests, SSPs, and readiness for PQC standards (FIPS 203/204/205). |
| **NIST SP 800-63B-4** | **Final Revision 4** (published **July 31, 2025**) | Formally separates **syncable** (multi-device) vs. **device-bound** authenticators. **AAL2** requires offering at least one phishing-resistant option. **Syncable passkeys SHALL NOT be used at AAL3** (requires non-exportable hardware-bound keys). SMS/PSTN restricted. |
| **FIDO Alliance Certification** | FIDO2 / WebAuthn / CTAP2 + **MDS3** + **CXP/CXF** | Security tiers: **L1/L1+** (baseline software/questionnaire), **L2/L2+** (AROE: TEE or SE against basic physical/scalable software attacks), **L3/L3+** (independent lab, advanced hardware/side-channel resistance). MDS3 enables RPs to distinguish certified & synced vs. device-bound keys via `AAGUID` & `BE`/`BS` flags. |
| **Common Criteria (ISO/IEC 15408)** | **ISO/IEC 15408:2022 (CC:2022 R1)** + ISO/IEC 18045:2022 (CEM) | Modernized 4th edition adopted under CCRA (replacing CC v3.1 R5 for new evaluations), featuring collaborative Protection Profiles (cPPs), exact conformance, and updated multi-assurance packages. |
| **ISO/IEC 27001** | **ISO/IEC 27001:2022** | 3-year transition period from 2013 edition **ended October 31, 2025**. Annex A streamlined to **93 controls** across 4 themes (Organizational, People, Physical, Technological) with explicit threat intel & cloud security controls. |
| **OWASP MASVS** | **v2.1.0** (incl. `MASVS-PRIVACY`) | 8 control groups (`STORAGE`, `CRYPTO`, `AUTH`, `NETWORK`, `PLATFORM`, `CODE`, `RESILIENCE`, `PRIVACY`), tested with **MASTG** & mapped to **MASWE**. |
| **OWASP ASVS** | **v5.0** (released **May 30, 2025**) | First major upgrade since v4.0 (2019). Reorganized into **17 chapters** covering modern JWTs, OAuth/OIDC, WebRTC, and outcome-oriented testable requirements across **L1 / L2 / L3**. |
| **OWASP API Security Top 10** | **2023 Edition** | Prioritizes BOLA (API1:2023), Broken Authentication, Broken Object Property Level Authorization, Unrestricted Resource Consumption, SSRF, and Unsafe Consumption of APIs. |
| **RFC 4226 / RFC 6238 / RFC 4648** | IETF Standards (Active) | Baseline cryptographic interoperability for HOTP, TOTP, and Base32 encoding. |

---

## 2. Applicability Matrix by Product Scope

Legend:
- **M** = Mandatory technical standard / baseline requirement
- **P** = Customer / Procurement / Regulated-Sector Requirement (not universally mandatory for independent consumer apps)
- **O** = Optional / Competitive Trust Differentiator
- **N/A** = Not directly applicable to this component alone

| Standard / Certification | 1. Independent TOTP App (Offline) | 2. Push Auth Platform (Mobile + Backend) | 3. Passkey Authenticator (WebAuthn/CXP) | 4. Enterprise IdP Integration | Notes / Evidence Needed |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **RFC 4226 / 6238 / 4648** | **M** | O | O (TOTP fallback) | **M** (if OTP supported) | Automated RFC Appendix D & B test vector pass |
| **OWASP MASVS v2.1.0 + MASTG** | **M** (internal baseline) | **M** | **M** | **M** | Independent mobile penetration test mapped to MASVS + `MASVS-PRIVACY` |
| **OWASP ASVS v5.0 (L2/L3)** | N/A (local-only) | **M** (L2 min; L3 for auth/crypto) | **M** (for sync/RP backend) | **M** | Code review + DAST + verification matrix across 17 chapters |
| **OWASP API Security Top 10 (2023)** | N/A | **M** | O | **M** | BOLA, rate-limit, SSRF, tenant-isolation tests |
| **NIST SP 800-63B-4** | P (caps at **AAL2**; NOT phishing-resistant) | P (stronger w/ number match; still OOB/syncable unless hardware-bound RP origin verified) | P (**AAL2** if syncable; **AAL3** *only* if non-exportable hardware-bound!) | P (RP selects AAL target) | Architectural mapping & explicit AAL ceilings |
| **FIPS 140-3 (CMVP)** | P (US/CA federal & select banks only) | P (federal/regulated backend HSM/crypto modules) | P (for AAL3/gov tokens) | P | Requires **CMVP-validated** cryptographic module (NOT custom code). *Argon2id caveat — see `CRYPTOGRAPHY_DESIGN.md` §8.* |
| **FIDO Alliance Certification (L1/L2/L3 + MDS3)** | N/A | O (custom push is outside WebAuthn) | **O / P** (strongly recommended for RP trust & MDS3 allowlisting) | P (enterprise RPs often filter MDS3 AAGUIDs) | Functional conformance test + accredited lab security eval (for L2/L3) |
| **Common Criteria (ISO/IEC 15408:2022)** | N/A | P (rare; high-assurance gov/defense only) | P (hardware security keys / secure elements) | P | Very high cost/timeline (12–24+ mo); requires Security Target & accredited lab (CCRA) |
| **ISO/IEC 27001:2022 (ISMS)** | O (org-level) | **P** (standard enterprise SaaS procurement) | O / P | **P** (standard enterprise procurement) | Accredited certification body audit of **organizational ISMS** (not just app code) |
| **SOC 2 Type II** *(Supplemental Market Context)* | N/A | P (common US enterprise requirement) | O | P | Independent CPA audit over Security/Availability/Confidentiality |
| **GDPR / CCPA / Privacy Frameworks** | **M** (minimized by zero-data design) | **M** (user accounts, push tokens, logs) | **M** (if cloud-synced) | **M** (DPA / processor role) | Data inventory, erasure API, zero ad trackers, explicit opt-in backup consent |

---

## 3. Distinguishing Mandatory vs. Optional vs. Procurement Requirements

### 3.1 Must-Have Engineering Baseline (Before Public Launch)
- 100% conformance with RFC 4226, RFC 6238, RFC 4648 test vectors.
- Internal verification + external pen test against **OWASP MASVS v2.1.0** (including `MASVS-PRIVACY`), **OWASP ASVS v5.0 L2**, and **OWASP API Security Top 10 (2023)**.
- Clear privacy documentation (zero trackers, local-only default, explicit consent for optional E2EE backup, data retention & deletion).
- Honest hardware-backing telemetry (`StrongBox`/`Secure Enclave` vs. `TEE` vs. `Software Fallback`).

### 3.2 Recommended Commercial / Enterprise Milestones (Post-MVP)
1. **ISO/IEC 27001:2022** certification once operating the hosted Push Auth Platform & Enterprise tenant cloud (expected in RFPs from businesses, banks, and universities).
2. **FIDO2 Functional Certification + L1** (minimum) for the SecureAuth Passkey Provider once Phase 8 matures, followed by **MDS3** listing so enterprise RPs can verify `AAGUID` & backup flags.
3. **Independent Cryptography Audit** specifically targeting the E2EE Cloud Backup envelope & Push Auth canonical signing protocol before broad production rollout.

### 3.3 Specialized Procurement-Only Targets (Trigger-Driven, Not Default)
- **FIPS 140-3 CMVP Module Integration:** Pursue *only* when pursuing US/Canadian federal or regulated banking contracts that explicitly mandate CMVP certificates — use validated OS/HSM modules (`BoringCrypto`/`OpenSSL FIPS Provider 3.x`, AWS CloudHSM/KMS FIPS endpoints, validated Android/iOS OS modules where applicable) and offer a selectable `pbkdf2-hmac-sha256` FIPS profile for backup KDF.
- **FIDO L2 / L3 & Common Criteria (ISO/IEC 15408:2022):** Only economically viable for dedicated hardware authenticators or ultra-high-assurance national/defense contracts. Generally **not** appropriate for a consumer/cross-platform mobile app running on general-purpose smartphones outside vendor-controlled hardware enclaves.

---

## 4. Technical Control Mapping Summary

| Standard Area | SecureAuth Architectural Control | Primary Doc Reference |
| :--- | :--- | :--- |
| `MASVS-STORAGE` | SQLCipher + Keystore/Keychain wrapping; `allowBackup="false"`; `WhenUnlockedThisDeviceOnly`; zero secret logging | `CRYPTOGRAPHY_DESIGN.md` §3 |
| `MASVS-CRYPTO` | Zero custom crypto; AES-256-GCM, HKDF-SHA256, Argon2id, ES256; CSPRNG only; honest hardware tiering | `CRYPTOGRAPHY_DESIGN.md` §1–2 |
| `MASVS-AUTH` | `BiometricPrompt` / `LocalAuthentication` + `CryptoObject`; user verification required for Push signing | `SYSTEM_ARCHITECTURE.md` §4 |
| `MASVS-NETWORK` | TLS 1.3 strict; no cleartext; system CA validation never disabled; no user CAs in release Android builds | `THREAT_MODEL.md` TM-23 |
| `MASVS-PLATFORM` | Minimal exported components; `FLAG_SECURE`; iOS privacy overlay; `EXTRA_IS_SENSITIVE` clipboard; obscured-touch filter | `PRODUCT_REQUIREMENTS.md` §4.3 |
| `MASVS-RESILIENCE` | Play Integrity / App Attest advisory signals; R8/symbol strip; tenant-configurable push block policy | `THREAT_MODEL.md` TM-05/06/08 |
| `MASVS-PRIVACY` | Local-only default; zero ad/analytics SDKs; no remote favicons; offline QR decoding; clear deletion controls | `PRODUCT_REQUIREMENTS.md` §4.7 |
| `ASVS v5.0` (17 Chapters) | Parameterized ORM; RLS multi-tenancy; canonical ES256 signatures; rate limits; append-only hash-chained audit | `DATABASE_DESIGN.md` §3 |
| `API1:2023 BOLA` | DB `FORCE ROW LEVEL SECURITY` + explicit `tenant_id` / `user_id` ownership verification on every query | `DATABASE_DESIGN.md` §3.3 |
| `API4:2023 Resource Exhaustion` | Nginx + Redis sliding-window limits; anti-MFA-fatigue throttling; `64 KB` API payload cap; `10 MiB` backup cap | `SYSTEM_ARCHITECTURE.md` §5 |
| `API7:2023 SSRF` | Webhook URL validator enforces HTTPS + DNS/IP check blocking private, loopback, link-local, metadata ranges | `THREAT_MODEL.md` TM-24 |
| `NIST SP 800-63B-4` | Phishing-resistance warnings on TOTP; syncable vs. device-bound labeling; mandatory Number Matching for Push | `INTEROPERABILITY.md` §2–3 |

---

## 5. Honest Security Claims Checklist (Marketing & UI Copy Guardrails)

| Permitted Statement (Accurate) | Prohibited Statement (False / Unsubstantiated) |
| :--- | :--- |
| "Designed to align with OWASP MASVS v2.1.0 & ASVS v5.0." | "OWASP Certified" *(no such formal certification exists)* |
| "Uses industry-standard AES-256-GCM, HKDF-SHA256, and ECDSA P-256." | "FIPS 140-3 Certified" *(without active CMVP cert #)* |
| "Protected by StrongBox / Secure Enclave on supported devices (fallback disclosed)." | "Hardware-secured on all phones" |
| "Standard TOTP codes never leave your device in default local-only mode." | "Unhackable / 100% phishing-proof 2FA" *(TOTP is NOT phishing-resistant!)* |
| "Optional end-to-end encrypted cloud backup (disabled by default)." | "Zero-risk cloud sync with password reset" *(contradicts true E2EE!)* |
| "Push + Number Matching works for services integrating SecureAuth." | "Universal push approval for Google, Microsoft, and GitHub" |
