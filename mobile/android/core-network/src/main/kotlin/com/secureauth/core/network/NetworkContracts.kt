package com.secureauth.core.network

/**
 * Push challenge DTO contract fetched strictly over TLS 1.3 after opaque wake-up notification.
 * Note: `matchNumber` is intentionally ABSENT from this response contract so the user must
 * read it directly from the originating Relying Party login screen.
 */
data class PushChallengeSummary(
    val challengeId: String,
    val tenantId: String,
    val appId: String,
    val rpDisplayName: String,
    val actionLabel: String,
    val contextIpCoarse: String?,
    val contextGeo: String?,
    val contextUaSummary: String?,
    val matchLength: Int,
    val serverIssuedAtEpochSeconds: Long,
    val expiresAtEpochSeconds: Long,
)

enum class PushDecision {
    APPROVE,
    DENY,
    REPORT_SUSPICIOUS,
}

/**
 * Signed response envelope matching ADR-004 (`ES256` signature encoded in IEEE P1363 raw 64-byte form).
 */
data class SignedPushResponse(
    val challengeId: String,
    val decision: PushDecision,
    val matchNumber: String?,
    val keyId: String,
    val clientSignedAtEpochSeconds: Long,
    val es256SignatureBase64Url: String,
)

/**
 * Opaque E2EE backup blob envelope contract (ADR-003, ADR-006).
 * Server never receives plaintext TOTP/HOTP secrets, passphrases, or recovery keys.
 */
data class EncryptedBackupPayload(
    val format: String = "secureauth-backup",
    val version: Int = 1,
    val backupId: String,
    val revision: Int,
    val cipher: String = "AES-256-GCM",
    val envelopeJsonBase64: String,
)
