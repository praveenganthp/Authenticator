package com.secureauth.app

/**
 * All 15 required SecureAuth screens defined in docs/PRODUCT_REQUIREMENTS.md §5.
 * Navigation routes carry non-secret identifiers only (never raw OTP secrets).
 */
enum class SecureAuthRoute(
    val title: String,
    val phaseLabel: String,
    val subtitle: String,
) {
    WELCOME(
        title = "Welcome",
        phaseLabel = "Phase 2",
        subtitle = "Offline-first universal authenticator. No ads, no tracking, secrets stay on device.",
    ),
    ONBOARDING(
        title = "Onboarding",
        phaseLabel = "Phase 2",
        subtitle = "Understand offline TOTP vs. integrated push auth, biometric lock, and optional backup (OFF by default).",
    ),
    OTP_DASHBOARD(
        title = "Authenticator",
        phaseLabel = "Phase 2–3",
        subtitle = "Multi-account TOTP & HOTP dashboard with categories, search, and offline generation.",
    ),
    QR_SCANNER(
        title = "QR Scanner",
        phaseLabel = "Phase 3",
        subtitle = "On-device CameraX barcode scanning for standard otpauth:// URIs (zero cloud image upload).",
    ),
    MANUAL_ENTRY(
        title = "Add Manually",
        phaseLabel = "Phase 3",
        subtitle = "Enter issuer, account, Base32 secret, algorithm (SHA-1/256/512), digits (6/8), and interval.",
    ),
    ACCOUNT_DETAILS(
        title = "Account Details",
        phaseLabel = "Phase 4",
        subtitle = "Large readable code, metadata, key-backing level, rename, safe export, and delete.",
    ),
    ACCOUNT_MANAGEMENT(
        title = "Manage Accounts",
        phaseLabel = "Phase 4",
        subtitle = "Reorder, filter, group, and categorize accounts across 7 standard categories.",
    ),
    PUSH_APPROVAL(
        title = "Push Approval",
        phaseLabel = "Phase 7",
        subtitle = "Integrated services only — displays verified RP context before signing (delivery never equals approval).",
    ),
    NUMBER_MATCHING(
        title = "Number Matching",
        phaseLabel = "Phase 7",
        subtitle = "Enter the short-lived matching number shown on the originating login screen.",
    ),
    REGISTERED_DEVICES(
        title = "Registered Devices",
        phaseLabel = "Phase 7",
        subtitle = "Manage enrolled ES256 device signing keys, hardware backing tier, and remote revocation.",
    ),
    BACKUP_RECOVERY(
        title = "Backup & Recovery",
        phaseLabel = "Phase 5",
        subtitle = "Disabled by default. Optional client-side Argon2id + AES-256-GCM E2EE cloud backup & recovery key.",
    ),
    SECURITY_SETTINGS(
        title = "Security Settings",
        phaseLabel = "Phase 4",
        subtitle = "Biometric lock, auto-lock timeout, screen protection, clipboard TTL, and key-backing diagnostics.",
    ),
    PRIVACY_SETTINGS(
        title = "Privacy Settings",
        phaseLabel = "Phase 4",
        subtitle = "Zero trackers, local-only default disclosure, history retention, export, and full wipe.",
    ),
    AUTH_HISTORY(
        title = "Authentication History",
        phaseLabel = "Phase 4–7",
        subtitle = "Local event timeline recording actions and outcomes only — never OTP codes or secrets.",
    ),
    ABOUT_DOCS(
        title = "About & Documentation",
        phaseLabel = "Phase 2",
        subtitle = "Standards summary, honest non-certification notice, MIT license, and troubleshooting.",
    ),
}
