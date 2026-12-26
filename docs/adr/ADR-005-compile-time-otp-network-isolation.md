# ADR-005: Compile-Time Isolation Between OTP Secrets and Network Modules

- **Status:** APPROVED (Derived from Engineering Rule #2)
- **Date:** 2026-12-26

## Decision
In both mobile monorepos:
- Android: `:core-network` has **zero Gradle dependency** (direct or transitive) on `:core-otp` or `:core-storage`.
- iOS: `CoreNetwork` SwiftPM target has **zero dependency** on `CoreOTP` or `CoreStorage`.

CI and Gradle build tasks (`verifySecurityArchitecture`) enforce this boundary automatically on every build.

## Rationale
Enforces *"Never transmit ordinary TOTP secrets to our backend"* structurally at compile time rather than relying solely on code review.
