package com.secureauth.app

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.secureauth.core.crypto.DualSlotBackupEnvelope
import com.secureauth.core.crypto.LocalBackupArchive
import com.secureauth.core.otp.AccountCategory
import com.secureauth.core.otp.GoogleAuthMigrationDecoder
import com.secureauth.core.otp.OtpAccountMetadata
import com.secureauth.core.otp.OtpErrorCode
import com.secureauth.core.otp.ParsedOtpEntry
import com.secureauth.core.security.KeySecurityLevel
import com.secureauth.core.security.ZeroableBytes
import com.secureauth.core.storage.HistoryOutcome
import com.secureauth.core.storage.LocalHistoryEvent
import com.secureauth.core.storage.SqlCipherLocalVault
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * UI state controller bridging Compose screens to the persistent encrypted [SqlCipherLocalVault].
 * Raw secrets are NEVER held in Compose state; codes are generated on demand from transient decrypted bytes.
 * Expensive Argon2id archive operations run strictly on [Dispatchers.IO] to prevent UI jank/ANRs.
 */
class VaultController(private val vault: SqlCipherLocalVault) {
    val accounts = mutableStateListOf<OtpAccountMetadata>()
    val historyEvents = mutableStateListOf<LocalHistoryEvent>()

    var keySecurityLevel by mutableStateOf(KeySecurityLevel.SOFTWARE_FALLBACK)
        private set
    var biometricLockEnabled by mutableStateOf(false)
        private set
    var autoLockSeconds by mutableIntStateOf(30)
        private set
    var concealedOtpMode by mutableStateOf(false)
        private set
    var clipboardTtlSeconds by mutableIntStateOf(30)
        private set
    var historyRetentionDays by mutableIntStateOf(90)
        private set
    var onboardingCompleted by mutableStateOf(true)
        private set
    var selectedAccountId by mutableStateOf<String?>(null)
    var vaultError by mutableStateOf<String?>(null)
        private set

    fun unlockAndLoad() {
        try {
            vault.openIfNeeded()
            keySecurityLevel = vault.securityLevel
            biometricLockEnabled = vault.getSetting(SqlCipherLocalVault.SETTING_BIOMETRIC_LOCK, "false") == "true"
            autoLockSeconds = vault.getSetting(SqlCipherLocalVault.SETTING_AUTO_LOCK_SECONDS, "30").toIntOrNull() ?: 30
            concealedOtpMode = vault.getSetting(SqlCipherLocalVault.SETTING_CONCEALED_OTP, "false") == "true"
            clipboardTtlSeconds = vault.getSetting(SqlCipherLocalVault.SETTING_CLIPBOARD_TTL_SECONDS, "30").toIntOrNull() ?: 30
            historyRetentionDays = vault.getSetting(SqlCipherLocalVault.SETTING_HISTORY_RETENTION_DAYS, "90").toIntOrNull() ?: 90
            onboardingCompleted = vault.getSetting(SqlCipherLocalVault.SETTING_ONBOARDING_COMPLETED, "false") == "true"
            refreshLists()
            vaultError = null
        } catch (_: Exception) {
            vaultError = "Unable to open encrypted local vault."
        }
    }

    fun markOnboardingCompleted() {
        onboardingCompleted = true
        vault.putSetting(SqlCipherLocalVault.SETTING_ONBOARDING_COMPLETED, "true")
    }

    fun lockSession() {
        vault.closeSession()
    }

    fun refreshLists() {
        accounts.clear()
        accounts.addAll(vault.listAccountMetadataSync())
        historyEvents.clear()
        historyEvents.addAll(vault.listHistoryEventsSync())
    }

    fun addEntry(entry: ParsedOtpEntry, category: AccountCategory = AccountCategory.OTHER): OtpErrorCode? {
        val err = vault.addAccount(entry, category)
        if (err == null) refreshLists()
        return err
    }

    fun importMigrationBatch(assembler: GoogleAuthMigrationDecoder.BatchAssembler): Pair<Int, Int> {
        var added = 0
        var skipped = assembler.duplicateCount
        assembler.entries().forEach { entry ->
            val err = vault.addAccount(entry, AccountCategory.OTHER)
            if (err == null) added++ else skipped++
        }
        assembler.close()
        refreshLists()
        return added to skipped
    }

    fun generateCurrentCode(accountId: String, epochSeconds: Long): String? {
        return runCatching { vault.generateCurrentCode(accountId, epochSeconds) }.getOrNull()
    }

    fun advanceHotpAndGenerate(accountId: String): String? {
        val code = runCatching { vault.advanceHotpAndGenerate(accountId) }.getOrNull()
        refreshLists()
        return code
    }

    fun fastForwardHotp(accountId: String, newCounter: Long): Boolean {
        val ok = vault.fastForwardHotpCounter(accountId, newCounter)
        if (ok) refreshLists()
        return ok
    }

    fun renameAndCategorize(accountId: String, displayName: String, category: AccountCategory) {
        vault.renameAndCategorize(accountId, displayName, category)
        refreshLists()
    }

    fun moveAccount(accountId: String, delta: Int) {
        val ids = accounts.map { it.id }.toMutableList()
        val idx = ids.indexOf(accountId)
        val target = idx + delta
        if (idx < 0 || target !in ids.indices) return
        val item = ids.removeAt(idx)
        ids.add(target, item)
        vault.reorderAccounts(ids)
        refreshLists()
    }

    fun deleteAccount(accountId: String) {
        vault.deleteAccount(accountId)
        if (selectedAccountId == accountId) selectedAccountId = null
        refreshLists()
    }

    fun setBiometricLock(enabled: Boolean) {
        biometricLockEnabled = enabled
        vault.putSetting(SqlCipherLocalVault.SETTING_BIOMETRIC_LOCK, enabled.toString())
        vault.recordHistory("SECURITY_SETTING_CHANGED", HistoryOutcome.SUCCESS, "Biometric lock: $enabled")
        refreshLists()
    }

    fun setAutoLock(seconds: Int) {
        autoLockSeconds = seconds
        vault.putSetting(SqlCipherLocalVault.SETTING_AUTO_LOCK_SECONDS, seconds.toString())
    }

    fun setConcealedMode(enabled: Boolean) {
        concealedOtpMode = enabled
        vault.putSetting(SqlCipherLocalVault.SETTING_CONCEALED_OTP, enabled.toString())
    }

    fun setClipboardTtl(seconds: Int) {
        clipboardTtlSeconds = seconds
        vault.putSetting(SqlCipherLocalVault.SETTING_CLIPBOARD_TTL_SECONDS, seconds.toString())
    }

    fun setHistoryRetention(days: Int) {
        historyRetentionDays = days
        vault.putSetting(SqlCipherLocalVault.SETTING_HISTORY_RETENTION_DAYS, days.toString())
        refreshLists()
    }

    fun clearHistory() {
        vault.clearHistory()
        refreshLists()
    }

    suspend fun exportEncryptedArchiveAsync(passphrase: CharArray): String {
        val archive = withContext(Dispatchers.IO) {
            val plaintext = vault.exportAccountsPlaintextJson()
            try {
                LocalBackupArchive.encryptArchive(passphrase, plaintext)
            } finally {
                ZeroableBytes.wipe(plaintext)
                ZeroableBytes.wipe(passphrase)
            }
        }
        vault.recordHistory("BACKUP_EXPORTED", HistoryOutcome.SUCCESS, "Encrypted .sabak backup")
        refreshLists()
        return archive
    }

    suspend fun importEncryptedArchiveAsync(passphrase: CharArray, archiveJson: String): Pair<Int, Int> {
        val result = withContext(Dispatchers.IO) {
            val plaintext = try {
                LocalBackupArchive.decryptArchive(passphrase, archiveJson)
            } finally {
                ZeroableBytes.wipe(passphrase)
            }
            vault.importAccountsFromPlaintextJson(plaintext)
        }
        refreshLists()
        return result
    }

    /**
     * Phase 5 Dual-Slot E2EE Cloud Backup envelope creation (runs Argon2id on Dispatchers.IO).
     * Passphrase & plaintext are zeroed immediately after encryption.
     */
    suspend fun createDualSlotBackupAsync(passphrase: CharArray): DualSlotBackupEnvelope.CreatedBackup {
        val created = withContext(Dispatchers.IO) {
            val plaintext = vault.exportAccountsPlaintextJson()
            try {
                DualSlotBackupEnvelope.createInitialBackup(passphrase, plaintext)
            } finally {
                ZeroableBytes.wipe(plaintext)
                ZeroableBytes.wipe(passphrase)
            }
        }
        vault.putSetting("cloud_backup_id", created.backupId)
        vault.putSetting("cloud_backup_revision", created.revision.toString())
        vault.recordHistory("CLOUD_ENVELOPE_CREATED", HistoryOutcome.SUCCESS, "Dual-slot E2EE envelope rev ${created.revision}")
        refreshLists()
        return created
    }

    suspend fun rotateDualSlotBackupAsync(newPassphrase: CharArray): DualSlotBackupEnvelope.CreatedBackup {
        val backupId = vault.getSetting("cloud_backup_id", "").ifBlank { java.util.UUID.randomUUID().toString() }
        val nextRev = (vault.getSetting("cloud_backup_revision", "1").toIntOrNull() ?: 1) + 1
        val rotated = withContext(Dispatchers.IO) {
            val plaintext = vault.exportAccountsPlaintextJson()
            try {
                DualSlotBackupEnvelope.rotateVaultMasterKey(newPassphrase, plaintext, backupId, nextRev)
            } finally {
                ZeroableBytes.wipe(plaintext)
                ZeroableBytes.wipe(newPassphrase)
            }
        }
        vault.putSetting("cloud_backup_id", rotated.backupId)
        vault.putSetting("cloud_backup_revision", rotated.revision.toString())
        vault.recordHistory("CLOUD_VMK_ROTATED", HistoryOutcome.SUCCESS, "Rotated VMK to rev ${rotated.revision}")
        refreshLists()
        return rotated
    }

    suspend fun restoreDualSlotWithPassphraseAsync(passphrase: CharArray, envelopeJson: String): Pair<Int, Int> {
        val result = withContext(Dispatchers.IO) {
            val restored = try {
                DualSlotBackupEnvelope.restoreWithPassphrase(passphrase, envelopeJson)
            } finally {
                ZeroableBytes.wipe(passphrase)
            }
            try {
                vault.importAccountsFromPlaintextJson(restored.plaintextUtf8)
            } finally {
                ZeroableBytes.wipe(restored.plaintextUtf8)
            }
        }
        refreshLists()
        return result
    }

    suspend fun restoreDualSlotWithRecoveryKeyAsync(recoveryKey: String, envelopeJson: String): Pair<Int, Int> {
        val result = withContext(Dispatchers.IO) {
            val restored = DualSlotBackupEnvelope.restoreWithRecoveryKey(recoveryKey, envelopeJson)
            try {
                vault.importAccountsFromPlaintextJson(restored.plaintextUtf8)
            } finally {
                ZeroableBytes.wipe(restored.plaintextUtf8)
            }
        }
        refreshLists()
        return result
    }

    fun getCloudBackupRevision(): Int = vault.getSetting("cloud_backup_revision", "0").toIntOrNull() ?: 0
    fun getCloudBackupId(): String = vault.getSetting("cloud_backup_id", "")

    fun wipeAllLocalData() {
        vault.wipeAllLocalDataSync()
        accounts.clear()
        historyEvents.clear()
        selectedAccountId = null
        biometricLockEnabled = false
        unlockAndLoad()
    }
}
