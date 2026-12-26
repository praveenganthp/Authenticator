# ADR-004: Push Authentication Signing (ECDSA P-256 / ES256)

- **Status:** APPROVED
- **Date:** 2026-12-26
- **Deciders:** Project Owner & Architecture Team

## Context
Integrated Push Authentication requires asymmetric proof-of-possession signing backed by dedicated mobile secure hardware wherever available, verified reliably by the Node.js/TypeScript backend.

## Decision
Use **ECDSA over NIST P-256 with SHA-256 (`ES256`, FIPS 186-5)** for device authentication signing:
- **Android:** `AndroidKeyStore` EC P-256 key, **preferring StrongBox** (`FEATURE_STRONGBOX_KEYSTORE`) when hardware is available, falling back to TEE, and falling back to software only when permitted by tenant policy — with accurate `KeySecurityLevel` recording and user-visible disclosure.
- **iOS:** **Secure Enclave** (`kSecAttrTokenIDSecureEnclave`) EC P-256 key where supported, accurately recording fallback status on unsupported hardware/simulators.
- **Encoding Conversion & Interoperability:** Mobile OS APIs typically emit **ASN.1 DER-encoded** ECDSA signatures, whereas JWS/ES256 uses fixed-width **64-byte IEEE P1363 raw `r || s`** concatenation. Implement strict, constant-bounds **DER ↔ IEEE P1363** conversion (rejecting negative/oversized integers, trailing bytes, and non-canonical lengths) covered by cross-platform interoperability test vectors in `/specs/test-vectors/`.
- **Canonical Context Binding:** Every signature covers a domain-separated canonical payload (`SECUREAUTH-PUSH-V1`) binding **tenant ID, application ID, challenge ID, user/device ID, key ID, CSPRNG nonce, decision, matching number, and timestamps**.

## Security Rationale
- ECDSA P-256 is universally supported inside both Android StrongBox/TEE and Apple Secure Enclave (unlike Ed25519).
- Binding challenge, user, device, and application identifiers plus the matching number prevents cross-challenge, cross-app, and parameter-substitution attacks.

## Consequences
- Backend and mobile must strictly enforce canonical low-level encoding checks and test both DER and IEEE P1363 representations before Phase 7 sign-off.
- Software-backed fallback keys MUST never be marketed or tagged as hardware-backed.
