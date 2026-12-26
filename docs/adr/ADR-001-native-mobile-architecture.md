# ADR-001: Native Mobile Architecture (Kotlin/Compose & Swift/SwiftUI)

- **Status:** APPROVED
- **Date:** 2026-12-26
- **Deciders:** Project Owner & Architecture Team

## Context
SecureAuth handles high-sensitivity credentials: third-party TOTP/HOTP shared secrets, hardware-backed asymmetric device signing keys, optional E2EE backup master keys, and future OS passkey provider extensions. Cross-platform frameworks (Flutter, React Native) introduce additional runtime bridges, third-party plugin layers, and indirection between application memory and platform security modules.

## Decision
Build **native mobile clients** for both platforms:
- **Android:** Kotlin + Jetpack Compose, Android Keystore (preferring StrongBox when available), `BiometricPrompt`, SQLCipher encrypted vault, CameraX offline QR scanning, and FCM for wake-up notifications only.
- **iOS:** Swift + SwiftUI, Keychain Services, Secure Enclave where supported, `LocalAuthentication`, encrypted SQLite/SQLCipher vault, AVFoundation/Vision offline QR scanning, and APNs for wake-up notifications only.

**Do NOT use Flutter or React Native** for the core authenticator implementation.

## Security Rationale
- Direct, zero-bridge access to `AndroidKeyStore` / `StrongBox` / `CryptoObject` and Apple `Secure Enclave` / `SecAccessControl` / `CryptoKit`.
- Native integration for Phase 8 passkey provider extensions (`CredentialProviderService` on Android 14+, `ASCredentialProviderExtension` on iOS, strict memory ceilings).
- Smaller trusted computing base and dependency/supply-chain footprint.

## Consequences
- Separate UI and platform security codebases must be maintained in lockstep.
- Shared language-neutral specifications and RFC test vectors in `/specs/test-vectors/` guarantee identical cryptographic and parsing behavior on Android and iOS.
- iOS compilation and XCTest execution require a macOS/Xcode environment or CI runner.
