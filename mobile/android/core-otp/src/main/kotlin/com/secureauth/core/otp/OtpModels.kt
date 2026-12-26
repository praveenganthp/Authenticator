package com.secureauth.core.otp

enum class OtpType {
    TOTP,
    HOTP,
}

enum class OtpAlgorithm(val jcaName: String) {
    SHA1("HmacSHA1"),
    SHA256("HmacSHA256"),
    SHA512("HmacSHA512"),
}

enum class AccountCategory(val displayName: String) {
    PERSONAL("Personal"),
    WORK("Work"),
    FINANCE("Finance"),
    DEVELOPER("Developer"),
    SOCIAL("Social"),
    EDUCATION("Education"),
    OTHER("Other"),
}

/**
 * Non-secret display metadata safe for UI lists, search, and grouping.
 * Raw shared secrets MUST NEVER be added to this model or passed to network modules.
 */
data class OtpAccountMetadata(
    val id: String,
    val type: OtpType,
    val issuer: String,
    val displayName: String,
    val accountLabel: String,
    val category: AccountCategory = AccountCategory.OTHER,
    val algorithm: OtpAlgorithm = OtpAlgorithm.SHA1,
    val digits: Int = 6,
    val periodSeconds: Int = 30,
    val hotpCounter: Long = 0L,
    val sortOrder: Int = 0,
    val createdAtEpochMs: Long,
)

/**
 * Zero-leak validation error codes matching docs/INTEROPERABILITY.md §1.3.
 * Messages intentionally never echo secret values or raw otpauth URIs.
 */
enum class OtpErrorCode(val userMessage: String) {
    URI_TOO_LONG("This QR code exceeds the maximum supported length for an authenticator setup code."),
    UNSUPPORTED_SCHEME("This QR code isn't a supported authenticator setup code."),
    UNSUPPORTED_TYPE("Only time-based (TOTP) and counter-based (HOTP) accounts are supported."),
    MISSING_SECRET("This setup code is missing a secret key. Try manual entry or regenerate the QR code."),
    INVALID_BASE32("The secret key format is invalid (expected Base32 letters A-Z and digits 2-7)."),
    SECRET_TOO_SHORT("This secret key is shorter than the standard 80-bit minimum required by RFC 4226."),
    UNSUPPORTED_ALGORITHM("Unsupported hash algorithm. Supported values: SHA-1, SHA-256, SHA-512."),
    UNSUPPORTED_DIGITS("Only 6-digit and 8-digit verification codes are supported."),
    INVALID_PERIOD("Refresh interval must be between 15 and 120 seconds."),
    INVALID_COUNTER("HOTP counter must be a non-negative whole number."),
    DUPLICATE_ACCOUNT("This account appears to already exist in SecureAuth."),
}
