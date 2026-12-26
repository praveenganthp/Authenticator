package com.secureauth.app

import androidx.compose.runtime.mutableStateListOf
import com.secureauth.core.otp.AccountCategory
import com.secureauth.core.otp.GoogleAuthMigrationDecoder
import com.secureauth.core.otp.OtpAccountMetadata
import com.secureauth.core.otp.OtpErrorCode
import com.secureauth.core.otp.OtpGenerator
import com.secureauth.core.otp.ParsedOtpEntry
import com.secureauth.core.security.ZeroableBytes
import java.util.UUID

/**
 * Phase 3 ephemeral in-memory OTP store.
 *
 * SECURITY DISCLOSURE:
 * - Zero plaintext secrets written to disk, SharedPreferences, or SQLite.
 * - All raw secret ByteArrays live solely in process memory and are wiped when removed/cleared.
 * - Persistent encrypted SQLCipher + Android Keystore / StrongBox storage is Phase 4.
 */
class SessionOtpStore {
    private val secretMap = mutableMapOf<String, ByteArray>()
    val accounts = mutableStateListOf<OtpAccountMetadata>()

    fun addEntry(
        entry: ParsedOtpEntry,
        category: AccountCategory = AccountCategory.OTHER,
        displayNameOverride: String? = null,
    ): OtpErrorCode? {
        // Duplicate check using constant-time secret comparison
        val duplicate = accounts.any { existing ->
            val existingSecret = secretMap[existing.id] ?: return@any false
            existing.type == entry.type &&
                existing.issuer.equals(entry.issuer, ignoreCase = true) &&
                existing.accountLabel.equals(entry.accountLabel, ignoreCase = true) &&
                ZeroableBytes.constantTimeEquals(existingSecret, entry.secretBytes)
        }
        if (duplicate) {
            entry.close()
            return OtpErrorCode.DUPLICATE_ACCOUNT
        }

        val id = UUID.randomUUID().toString()
        val copy = entry.secretBytes.copyOf()
        entry.close()

        secretMap[id] = copy
        accounts.add(
            OtpAccountMetadata(
                id = id,
                type = entry.type,
                issuer = entry.issuer,
                displayName = displayNameOverride?.trim().takeUnless { it.isNullOrEmpty() } ?: entry.issuer,
                accountLabel = entry.accountLabel,
                category = category,
                algorithm = entry.algorithm,
                digits = entry.digits,
                periodSeconds = entry.periodSeconds,
                hotpCounter = entry.hotpCounter,
                sortOrder = accounts.size,
                createdAtEpochMs = System.currentTimeMillis(),
            ),
        )
        return null
    }

    fun generateCurrentCode(accountId: String, epochSeconds: Long): String? {
        val meta = accounts.firstOrNull { it.id == accountId } ?: return null
        val secret = secretMap[accountId] ?: return null
        return if (meta.type == com.secureauth.core.otp.OtpType.TOTP) {
            OtpGenerator.generateTotp(
                secret = secret,
                epochSeconds = epochSeconds,
                periodSeconds = meta.periodSeconds,
                algorithm = meta.algorithm,
                digits = meta.digits,
            )
        } else {
            OtpGenerator.generateHotp(
                secret = secret,
                counter = meta.hotpCounter,
                algorithm = meta.algorithm,
                digits = meta.digits,
            )
        }
    }

    /**
     * Advances HOTP counter monotonically BEFORE rendering/returning the newly generated code.
     */
    fun advanceHotpAndGenerate(accountId: String): String? {
        val idx = accounts.indexOfFirst { it.id == accountId }
        if (idx < 0) return null
        val meta = accounts[idx]
        val secret = secretMap[accountId] ?: return null
        val nextCounter = OtpGenerator.nextHotpCounter(meta.hotpCounter)
        val updated = meta.copy(hotpCounter = nextCounter)
        accounts[idx] = updated
        return OtpGenerator.generateHotp(
            secret = secret,
            counter = nextCounter,
            algorithm = updated.algorithm,
            digits = updated.digits,
        )
    }

    fun importMigrationBatch(assembler: GoogleAuthMigrationDecoder.BatchAssembler): Pair<Int, Int> {
        var added = 0
        var skipped = assembler.duplicateCount
        assembler.entries().forEach { entry ->
            val err = addEntry(entry, AccountCategory.OTHER)
            if (err == null) added++ else skipped++
        }
        assembler.close()
        return added to skipped
    }

    fun clearAll() {
        secretMap.values.forEach { ZeroableBytes.wipe(it) }
        secretMap.clear()
        accounts.clear()
    }
}
