package com.secureauth.core.security

/**
 * Honest representation of actual key protection backing reported to the user
 * and (for Push Auth enrollment) to integrated Relying Parties.
 * Software fallback MUST never be presented as hardware-backed.
 */
enum class KeySecurityLevel(
    val displayLabel: String,
    val isHardwareBacked: Boolean,
) {
    HARDWARE_SECURE_ELEMENT(
        displayLabel = "Hardware-backed (StrongBox / Secure Element)",
        isHardwareBacked = true,
    ),
    HARDWARE_TEE(
        displayLabel = "Hardware-backed (TEE)",
        isHardwareBacked = true,
    ),
    SOFTWARE_FALLBACK(
        displayLabel = "Software-backed (no dedicated hardware keystore)",
        isHardwareBacked = false,
    ),
}
