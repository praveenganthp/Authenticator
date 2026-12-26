package com.secureauth.core.storage

import com.secureauth.core.otp.OtpAccountMetadata

/**
 * Local-only encrypted vault repository contract.
 * SQLCipher + double-layer AES-256-GCM per-row secret wrapping are implemented in Phase 4.
 */
interface LocalVaultRepository {
    suspend fun listAccountMetadata(): List<OtpAccountMetadata>
    suspend fun listHistoryEvents(): List<LocalHistoryEvent>
    suspend fun wipeAllLocalData()
}

enum class HistoryOutcome {
    SUCCESS,
    DENIED,
    FAILED,
    WARNING,
}

/**
 * Local authentication history entry.
 * Invariant: NEVER stores OTP values, shared secrets, passphrases, or private keys.
 */
data class LocalHistoryEvent(
    val id: String,
    val eventType: String,
    val outcome: HistoryOutcome,
    val serviceLabel: String?,
    val occurredAtEpochMs: Long,
)
