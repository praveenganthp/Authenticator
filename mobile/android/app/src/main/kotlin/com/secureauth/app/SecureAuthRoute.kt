package com.secureauth.app

/**
 * Production navigation routes for SecureAuth.
 * Navigation keys carry non-secret identifiers only (never raw OTP secrets).
 */
enum class SecureAuthRoute(
    val title: String,
) {
    WELCOME("Welcome"),
    ONBOARDING("Getting Started"),
    OTP_DASHBOARD("SecureAuth"),
    ACCOUNT_MANAGEMENT("Manage"),
    SETTINGS_HUB("Settings"),
    QR_SCANNER("Scan QR Code"),
    MANUAL_ENTRY("Add Account"),
    ACCOUNT_DETAILS("Account Details"),
    SECURITY_SETTINGS("Security"),
    PRIVACY_SETTINGS("Privacy & Backup"),
    AUTH_HISTORY("Activity History"),
    BACKUP_RECOVERY("Cloud Sync"),
    REGISTERED_DEVICES("Devices"),
    ABOUT_DOCS("About"),
}
