package com.secureauth.core.storage

import android.content.ContentValues
import android.content.Context
import com.secureauth.core.crypto.AesGcmEnvelope
import com.secureauth.core.crypto.AndroidKeystoreWrapper
import com.secureauth.core.crypto.HkdfSha256
import com.secureauth.core.otp.AccountCategory
import com.secureauth.core.otp.OtpAccountMetadata
import com.secureauth.core.otp.OtpAlgorithm
import com.secureauth.core.otp.OtpErrorCode
import com.secureauth.core.otp.OtpGenerator
import com.secureauth.core.otp.OtpType
import com.secureauth.core.otp.ParsedOtpEntry
import com.secureauth.core.security.KeySecurityLevel
import com.secureauth.core.security.ZeroableBytes
import net.zetetic.database.sqlcipher.SQLiteDatabase
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.Base64
import java.util.UUID

/**
 * Pure helper functions for vault security invariants (unit-testable on JVM without SQLCipher native .so).
 */
object VaultSecurityHelpers {
    fun buildSecretAad(accountId: String, type: OtpType, createdAtEpochMs: Long): ByteArray {
        return "$accountId|${type.name}|$createdAtEpochMs".toByteArray(StandardCharsets.UTF_8)
    }

    /**
     * Keyed HMAC fingerprint (NEVER raw SHA-256 of secret!) preventing dictionary confirmation attacks.
     */
    fun computeKeyedFingerprint(fingerprintKey: ByteArray, secretBytes: ByteArray): String {
        val mac = HkdfSha256.hmacSha256(fingerprintKey, secretBytes)
        return try {
            Base64.getUrlEncoder().withoutPadding().encodeToString(mac)
        } finally {
            ZeroableBytes.wipe(mac)
        }
    }

    /**
     * Sanitizes optional history service labels ensuring no OTP URI or long secret token enters `local_history`.
     */
    fun sanitizeHistoryLabel(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val trimmed = raw.trim().take(80)
        if (trimmed.contains("otpauth://", ignoreCase = true) || trimmed.contains("secret=", ignoreCase = true)) {
            return "[REDACTED]"
        }
        return trimmed
    }
}

/**
 * Double-encrypted persistent local vault backed by SQLCipher + AndroidKeyStore (docs/DATABASE_DESIGN.md §2):
 * - Layer 1: Full-database SQLCipher encryption using `HKDF-SHA256(DEK, 'secureauth/v1/local-db')`
 * - Layer 2: Per-row AES-256-GCM encryption of `secret_ciphertext` under `HKDF-SHA256(DEK, 'secureauth/v1/otp-record')`
 *   with mandatory AAD (`id|account_kind|created_at`).
 * - Master `DEK` wrapped inside `AndroidKeyStore` (StrongBox preferred when available; honest `KeyInfo` reporting).
 */
class SqlCipherLocalVault(
    private val context: Context,
    private val keystoreWrapper: AndroidKeystoreWrapper = AndroidKeystoreWrapper(context),
) : LocalVaultRepository {
    private val lock = Any()
    private var db: SQLiteDatabase? = null
    private var recordKey: ByteArray? = null
    private var fingerprintKey: ByteArray? = null
    var securityLevel: KeySecurityLevel = KeySecurityLevel.SOFTWARE_FALLBACK
        private set

    init {
        System.loadLibrary("sqlcipher")
    }

    fun openIfNeeded() {
        synchronized(lock) {
            if (db?.isOpen == true) return
            val (dek, level) = keystoreWrapper.getOrCreateVaultDek()
            securityLevel = level
            try {
                val dbKeyRaw = HkdfSha256.derive(dek, info = INFO_LOCAL_DB, outputLength = 32)
                recordKey = HkdfSha256.derive(dek, info = INFO_OTP_RECORD, outputLength = 32)
                fingerprintKey = HkdfSha256.derive(dek, info = INFO_DEDUPE_FP, outputLength = 32)

                val dbFile = context.getDatabasePath(DB_NAME)
                dbFile.parentFile?.mkdirs()

                val opened = SQLiteDatabase.openOrCreateDatabase(dbFile, dbKeyRaw, null, null)
                ZeroableBytes.wipe(dbKeyRaw)
                createSchema(opened)
                db = opened
                pruneHistoryLocked(opened)
            } finally {
                ZeroableBytes.wipe(dek)
            }
        }
    }

    fun closeSession() {
        synchronized(lock) {
            db?.close()
            db = null
            ZeroableBytes.wipe(recordKey)
            ZeroableBytes.wipe(fingerprintKey)
            recordKey = null
            fingerprintKey = null
        }
    }

    private fun requireOpen(): SQLiteDatabase {
        openIfNeeded()
        return checkNotNull(db) { "Vault failed to open" }
    }

    private fun createSchema(database: SQLiteDatabase) {
        database.execSQL(
            """
            CREATE TABLE IF NOT EXISTS accounts (
                id                  TEXT PRIMARY KEY,
                account_kind        TEXT NOT NULL,
                issuer              TEXT NOT NULL,
                display_name        TEXT NOT NULL,
                account_label       TEXT NOT NULL,
                category            TEXT NOT NULL DEFAULT 'OTHER',
                sort_order          INTEGER NOT NULL DEFAULT 0,
                algorithm           TEXT,
                digits              INTEGER,
                period_seconds      INTEGER,
                hotp_counter        INTEGER,
                secret_ciphertext   BLOB,
                secret_nonce        BLOB,
                secret_key_version  INTEGER NOT NULL DEFAULT 1,
                secret_fingerprint  TEXT,
                created_at          INTEGER NOT NULL,
                updated_at          INTEGER NOT NULL,
                deleted_at          INTEGER
            )
            """.trimIndent(),
        )
        database.execSQL(
            """
            CREATE INDEX IF NOT EXISTS idx_accounts_category_order
            ON accounts(category, sort_order) WHERE deleted_at IS NULL
            """.trimIndent(),
        )
        database.execSQL(
            """
            CREATE TABLE IF NOT EXISTS local_history (
                id                  TEXT PRIMARY KEY,
                event_type          TEXT NOT NULL,
                outcome             TEXT NOT NULL,
                account_id          TEXT,
                service_label       TEXT,
                occurred_at         INTEGER NOT NULL
            )
            """.trimIndent(),
        )
        database.execSQL(
            """
            CREATE INDEX IF NOT EXISTS idx_local_history_time
            ON local_history(occurred_at DESC)
            """.trimIndent(),
        )
        database.execSQL(
            """
            CREATE TABLE IF NOT EXISTS vault_settings (
                key                 TEXT PRIMARY KEY,
                value_json          TEXT NOT NULL,
                updated_at          INTEGER NOT NULL
            )
            """.trimIndent(),
        )
    }

    fun addAccount(
        entry: ParsedOtpEntry,
        category: AccountCategory = AccountCategory.OTHER,
        displayNameOverride: String? = null,
    ): OtpErrorCode? = synchronized(lock) {
        val database = requireOpen()
        val rk = checkNotNull(recordKey)
        val fk = checkNotNull(fingerprintKey)

        val fp = VaultSecurityHelpers.computeKeyedFingerprint(fk, entry.secretBytes)
        // Duplicate check using keyed fingerprint (same type + issuer + label + HMAC fingerprint)
        database.rawQuery(
            """
            SELECT 1 FROM accounts
            WHERE deleted_at IS NULL AND account_kind = ? AND lower(issuer) = lower(?)
              AND lower(account_label) = lower(?) AND secret_fingerprint = ? LIMIT 1
            """.trimIndent(),
            arrayOf(entry.type.name, entry.issuer, entry.accountLabel, fp),
        ).use { cursor ->
            if (cursor.moveToFirst()) {
                entry.close()
                return OtpErrorCode.DUPLICATE_ACCOUNT
            }
        }

        val now = System.currentTimeMillis()
        val id = UUID.randomUUID().toString()
        val displayName = displayNameOverride?.trim().takeUnless { it.isNullOrEmpty() } ?: entry.issuer
        val aad = VaultSecurityHelpers.buildSecretAad(id, entry.type, now)
        val sealed = try {
            AesGcmEnvelope.encrypt(rk, entry.secretBytes, aad)
        } finally {
            entry.close()
        }

        val nextOrder = database.rawQuery(
            "SELECT COALESCE(MAX(sort_order), -1) + 1 FROM accounts WHERE deleted_at IS NULL",
            emptyArray(),
        ).use { c -> if (c.moveToFirst()) c.getInt(0) else 0 }

        val values = ContentValues().apply {
            put("id", id)
            put("account_kind", entry.type.name)
            put("issuer", entry.issuer)
            put("display_name", displayName)
            put("account_label", entry.accountLabel)
            put("category", category.name)
            put("sort_order", nextOrder)
            put("algorithm", entry.algorithm.name)
            put("digits", entry.digits)
            put("period_seconds", entry.periodSeconds)
            put("hotp_counter", entry.hotpCounter)
            put("secret_ciphertext", sealed.ciphertext)
            put("secret_nonce", sealed.nonce)
            put("secret_key_version", 1)
            put("secret_fingerprint", fp)
            put("created_at", now)
            put("updated_at", now)
        }
        database.insertOrThrow("accounts", null, values)
        appendHistoryLocked(database, "ACCOUNT_ADDED", HistoryOutcome.SUCCESS, id, displayName)
        return null
    }

    override suspend fun listAccountMetadata(): List<OtpAccountMetadata> = listAccountMetadataSync()

    fun listAccountMetadataSync(): List<OtpAccountMetadata> = synchronized(lock) {
        val database = requireOpen()
        val result = mutableListOf<OtpAccountMetadata>()
        database.rawQuery(
            """
            SELECT id, account_kind, issuer, display_name, account_label, category,
                   algorithm, digits, period_seconds, hotp_counter, sort_order, created_at
            FROM accounts WHERE deleted_at IS NULL
            ORDER BY sort_order ASC, created_at ASC
            """.trimIndent(),
            emptyArray(),
        ).use { c ->
            while (c.moveToNext()) {
                val type = runCatching { OtpType.valueOf(c.getString(1)) }.getOrDefault(OtpType.TOTP)
                val cat = runCatching { AccountCategory.valueOf(c.getString(5)) }.getOrDefault(AccountCategory.OTHER)
                val alg = runCatching { OtpAlgorithm.valueOf(c.getString(6)) }.getOrDefault(OtpAlgorithm.SHA1)
                result.add(
                    OtpAccountMetadata(
                        id = c.getString(0),
                        type = type,
                        issuer = c.getString(2),
                        displayName = c.getString(3),
                        accountLabel = c.getString(4),
                        category = cat,
                        algorithm = alg,
                        digits = c.getInt(7),
                        periodSeconds = c.getInt(8),
                        hotpCounter = c.getLong(9),
                        sortOrder = c.getInt(10),
                        createdAtEpochMs = c.getLong(11),
                    ),
                )
            }
        }
        return result
    }

    fun generateCurrentCode(accountId: String, epochSeconds: Long): String? = synchronized(lock) {
        val database = requireOpen()
        val rk = checkNotNull(recordKey)
        database.rawQuery(
            """
            SELECT account_kind, algorithm, digits, period_seconds, hotp_counter,
                   secret_ciphertext, secret_nonce, created_at
            FROM accounts WHERE id = ? AND deleted_at IS NULL LIMIT 1
            """.trimIndent(),
            arrayOf(accountId),
        ).use { c ->
            if (!c.moveToFirst()) return null
            val type = OtpType.valueOf(c.getString(0))
            val alg = OtpAlgorithm.valueOf(c.getString(1))
            val digits = c.getInt(2)
            val period = c.getInt(3)
            val counter = c.getLong(4)
            val ciphertext = c.getBlob(5)
            val nonce = c.getBlob(6)
            val createdAt = c.getLong(7)
            val aad = VaultSecurityHelpers.buildSecretAad(accountId, type, createdAt)
            val secret = AesGcmEnvelope.decrypt(rk, nonce, ciphertext, aad)
            return ZeroableBytes.useSecret(secret) { s ->
                if (type == OtpType.TOTP) {
                    OtpGenerator.generateTotp(s, epochSeconds, period, alg, digits)
                } else {
                    OtpGenerator.generateHotp(s, counter, alg, digits)
                }
            }
        }
    }

    /**
     * Atomically persists `hotp_counter + 1` BEFORE returning the generated code.
     */
    fun advanceHotpAndGenerate(accountId: String): String? = synchronized(lock) {
        val database = requireOpen()
        var current = 0L
        database.rawQuery(
            "SELECT hotp_counter FROM accounts WHERE id = ? AND account_kind = 'HOTP' AND deleted_at IS NULL LIMIT 1",
            arrayOf(accountId),
        ).use { c ->
            if (!c.moveToFirst()) return null
            current = c.getLong(0)
        }
        val next = OtpGenerator.nextHotpCounter(current)
        val cv = ContentValues().apply {
            put("hotp_counter", next)
            put("updated_at", System.currentTimeMillis())
        }
        database.update("accounts", cv, "id = ?", arrayOf(accountId))
        return generateCurrentCode(accountId, System.currentTimeMillis() / 1000L)
    }

    /**
     * Explicit manual HOTP fast-forward for RFC 4226 §7.2 resynchronization. Never rewinds silently.
     */
    fun fastForwardHotpCounter(accountId: String, newCounter: Long): Boolean = synchronized(lock) {
        if (newCounter < 0L) return false
        val database = requireOpen()
        var current = 0L
        database.rawQuery(
            "SELECT hotp_counter FROM accounts WHERE id = ? AND account_kind = 'HOTP' AND deleted_at IS NULL LIMIT 1",
            arrayOf(accountId),
        ).use { c ->
            if (!c.moveToFirst()) return false
            current = c.getLong(0)
        }
        if (newCounter < current) return false
        val cv = ContentValues().apply {
            put("hotp_counter", newCounter)
            put("updated_at", System.currentTimeMillis())
        }
        database.update("accounts", cv, "id = ?", arrayOf(accountId))
        appendHistoryLocked(database, "HOTP_RESYNC", HistoryOutcome.WARNING, accountId, "Counter adjusted")
        return true
    }

    fun renameAndCategorize(accountId: String, newDisplayName: String, category: AccountCategory) = synchronized(lock) {
        val database = requireOpen()
        val safeName = newDisplayName.trim().take(80).ifEmpty { return }
        val cv = ContentValues().apply {
            put("display_name", safeName)
            put("category", category.name)
            put("updated_at", System.currentTimeMillis())
        }
        database.update("accounts", cv, "id = ?", arrayOf(accountId))
        appendHistoryLocked(database, "ACCOUNT_EDITED", HistoryOutcome.SUCCESS, accountId, safeName)
    }

    fun reorderAccounts(orderedIds: List<String>) = synchronized(lock) {
        val database = requireOpen()
        database.beginTransaction()
        try {
            orderedIds.forEachIndexed { idx, id ->
                val cv = ContentValues().apply {
                    put("sort_order", idx)
                    put("updated_at", System.currentTimeMillis())
                }
                database.update("accounts", cv, "id = ?", arrayOf(id))
            }
            database.setTransactionSuccessful()
        } finally {
            database.endTransaction()
        }
    }

    fun deleteAccount(accountId: String) = synchronized(lock) {
        val database = requireOpen()
        val label = database.rawQuery(
            "SELECT display_name FROM accounts WHERE id = ? LIMIT 1",
            arrayOf(accountId),
        ).use { if (it.moveToFirst()) it.getString(0) else null }
        database.delete("accounts", "id = ?", arrayOf(accountId))
        appendHistoryLocked(database, "ACCOUNT_DELETED", HistoryOutcome.WARNING, null, label)
    }

    fun recordHistory(eventType: String, outcome: HistoryOutcome, serviceLabel: String?) = synchronized(lock) {
        appendHistoryLocked(requireOpen(), eventType, outcome, null, serviceLabel)
    }

    override suspend fun listHistoryEvents(): List<LocalHistoryEvent> = listHistoryEventsSync()

    fun listHistoryEventsSync(): List<LocalHistoryEvent> = synchronized(lock) {
        val database = requireOpen()
        val events = mutableListOf<LocalHistoryEvent>()
        database.rawQuery(
            "SELECT id, event_type, outcome, service_label, occurred_at FROM local_history ORDER BY occurred_at DESC LIMIT 200",
            emptyArray(),
        ).use { c ->
            while (c.moveToNext()) {
                val out = runCatching { HistoryOutcome.valueOf(c.getString(2)) }.getOrDefault(HistoryOutcome.SUCCESS)
                events.add(
                    LocalHistoryEvent(
                        id = c.getString(0),
                        eventType = c.getString(1),
                        outcome = out,
                        serviceLabel = if (c.isNull(3)) null else c.getString(3),
                        occurredAtEpochMs = c.getLong(4),
                    ),
                )
            }
        }
        return events
    }

    fun clearHistory() = synchronized(lock) {
        requireOpen().delete("local_history", null, null)
    }

    fun getSetting(key: String, defaultValue: String): String = synchronized(lock) {
        requireOpen().rawQuery(
            "SELECT value_json FROM vault_settings WHERE key = ? LIMIT 1",
            arrayOf(key),
        ).use { if (it.moveToFirst()) it.getString(0) else defaultValue }
    }

    fun putSetting(key: String, value: String) = synchronized(lock) {
        val database = requireOpen()
        val cv = ContentValues().apply {
            put("key", key)
            put("value_json", value)
            put("updated_at", System.currentTimeMillis())
        }
        database.insertWithOnConflict("vault_settings", null, cv, SQLiteDatabase.CONFLICT_REPLACE)
        if (key == SETTING_HISTORY_RETENTION_DAYS) {
            pruneHistoryLocked(database)
        }
    }

    /**
     * Serializes vault accounts into canonical JSON for encrypted local `.sabak` archive export.
     * Caller MUST wipe the returned ByteArray immediately after encryption!
     */
    fun exportAccountsPlaintextJson(): ByteArray = synchronized(lock) {
        val database = requireOpen()
        val rk = checkNotNull(recordKey)
        val sb = StringBuilder("[")
        var first = true
        database.rawQuery(
            """
            SELECT id, account_kind, issuer, display_name, account_label, category,
                   algorithm, digits, period_seconds, hotp_counter, secret_ciphertext, secret_nonce, created_at
            FROM accounts WHERE deleted_at IS NULL ORDER BY sort_order ASC
            """.trimIndent(),
            emptyArray(),
        ).use { c ->
            while (c.moveToNext()) {
                val id = c.getString(0)
                val type = OtpType.valueOf(c.getString(1))
                val issuer = c.getString(2)
                val displayName = c.getString(3)
                val label = c.getString(4)
                val cat = c.getString(5)
                val alg = c.getString(6)
                val digits = c.getInt(7)
                val period = c.getInt(8)
                val counter = c.getLong(9)
                val ct = c.getBlob(10)
                val nonce = c.getBlob(11)
                val createdAt = c.getLong(12)
                val secret = AesGcmEnvelope.decrypt(rk, nonce, ct, VaultSecurityHelpers.buildSecretAad(id, type, createdAt))
                val secretB64 = try {
                    Base64.getEncoder().encodeToString(secret)
                } finally {
                    ZeroableBytes.wipe(secret)
                }
                if (!first) sb.append(',')
                first = false
                sb.append(
                    """{"type":"${esc(type.name)}","issuer":"${esc(issuer)}","display_name":"${esc(displayName)}","account_label":"${esc(label)}","category":"${esc(cat)}","algorithm":"${esc(alg)}","digits":$digits,"period":$period,"counter":$counter,"secret_b64":"$secretB64"}""",
                )
            }
        }
        sb.append(']')
        return sb.toString().toByteArray(StandardCharsets.UTF_8)
    }

    fun importAccountsFromPlaintextJson(plaintextUtf8: ByteArray): Pair<Int, Int> {
        val json = String(plaintextUtf8, StandardCharsets.UTF_8)
        ZeroableBytes.wipe(plaintextUtf8)
        var added = 0
        var skipped = 0
        val objRegex = Regex("""\{[^}]+\}""")
        objRegex.findAll(json).forEach { match ->
            val obj = match.value
            val secretB64 = extractStr(obj, "secret_b64") ?: return@forEach
            val secretBytes = runCatching { Base64.getDecoder().decode(secretB64) }.getOrNull() ?: return@forEach
            val type = runCatching { OtpType.valueOf(extractStr(obj, "type") ?: "TOTP") }.getOrDefault(OtpType.TOTP)
            val alg = runCatching { OtpAlgorithm.valueOf(extractStr(obj, "algorithm") ?: "SHA1") }.getOrDefault(OtpAlgorithm.SHA1)
            val cat = runCatching { AccountCategory.valueOf(extractStr(obj, "category") ?: "OTHER") }.getOrDefault(AccountCategory.OTHER)
            val entry = ParsedOtpEntry(
                type = type,
                issuer = extractStr(obj, "issuer") ?: "Imported",
                accountLabel = extractStr(obj, "account_label") ?: "Account",
                secretBytes = secretBytes,
                algorithm = alg,
                digits = extractInt(obj, "digits") ?: 6,
                periodSeconds = extractInt(obj, "period") ?: 30,
                hotpCounter = extractInt(obj, "counter")?.toLong() ?: 0L,
            )
            val err = addAccount(entry, cat, extractStr(obj, "display_name"))
            if (err == null) added++ else skipped++
        }
        recordHistory("BACKUP_RESTORED", HistoryOutcome.SUCCESS, "$added imported")
        return added to skipped
    }

    override suspend fun wipeAllLocalData() = wipeAllLocalDataSync()

    fun wipeAllLocalDataSync() = synchronized(lock) {
        closeSession()
        val dbFile: File = context.getDatabasePath(DB_NAME)
        if (dbFile.exists()) dbFile.delete()
        File(dbFile.path + "-wal").delete()
        File(dbFile.path + "-shm").delete()
        File(dbFile.path + "-journal").delete()
        keystoreWrapper.destroyVaultKeyAndMetadata()
    }

    private fun appendHistoryLocked(
        database: SQLiteDatabase,
        eventType: String,
        outcome: HistoryOutcome,
        accountId: String?,
        serviceLabel: String?,
    ) {
        val retentionDays = getRetentionDaysLocked(database)
        if (retentionDays == 0) return
        val cv = ContentValues().apply {
            put("id", UUID.randomUUID().toString())
            put("event_type", eventType)
            put("outcome", outcome.name)
            put("account_id", accountId)
            put("service_label", VaultSecurityHelpers.sanitizeHistoryLabel(serviceLabel))
            put("occurred_at", System.currentTimeMillis())
        }
        database.insert("local_history", null, cv)
    }

    private fun pruneHistoryLocked(database: SQLiteDatabase) {
        val days = getRetentionDaysLocked(database)
        if (days < 0) return
        if (days == 0) {
            database.delete("local_history", null, null)
            return
        }
        val cutoff = System.currentTimeMillis() - (days.toLong() * 24L * 60L * 60L * 1000L)
        database.delete("local_history", "occurred_at < ?", arrayOf(cutoff.toString()))
    }

    private fun getRetentionDaysLocked(database: SQLiteDatabase): Int {
        return database.rawQuery(
            "SELECT value_json FROM vault_settings WHERE key = ? LIMIT 1",
            arrayOf(SETTING_HISTORY_RETENTION_DAYS),
        ).use {
            if (it.moveToFirst()) it.getString(0).toIntOrNull() ?: 90 else 90
        }
    }

    private fun esc(s: String): String = s.replace("\\", "\\\\").replace("\"", "\\\"")
    private fun extractStr(json: String, key: String): String? =
        Regex(""""$key"\s*:\s*"((?:[^"\\]|\\.)*)"""").find(json)?.groupValues?.get(1)?.replace("\\\"", "\"")?.replace("\\\\", "\\")
    private fun extractInt(json: String, key: String): Int? =
        Regex(""""$key"\s*:\s*(\d+)""").find(json)?.groupValues?.get(1)?.toIntOrNull()

    companion object {
        private const val DB_NAME = "secureauth_vault.db"
        const val SETTING_BIOMETRIC_LOCK = "biometric_lock_enabled"
        const val SETTING_AUTO_LOCK_SECONDS = "auto_lock_seconds"
        const val SETTING_CONCEALED_OTP = "concealed_otp_mode"
        const val SETTING_CLIPBOARD_TTL_SECONDS = "clipboard_ttl_seconds"
        const val SETTING_HISTORY_RETENTION_DAYS = "history_retention_days"
        const val SETTING_ONBOARDING_COMPLETED = "onboarding_completed"

        private val INFO_LOCAL_DB = "secureauth/v1/local-db".toByteArray(StandardCharsets.UTF_8)
        private val INFO_OTP_RECORD = "secureauth/v1/otp-record".toByteArray(StandardCharsets.UTF_8)
        private val INFO_DEDUPE_FP = "secureauth/v1/dedupe-fp".toByteArray(StandardCharsets.UTF_8)
    }
}
