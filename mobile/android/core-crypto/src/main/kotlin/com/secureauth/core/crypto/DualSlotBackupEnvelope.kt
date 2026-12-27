package com.secureauth.core.crypto

import com.secureauth.core.security.ZeroableBytes
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID

/**
 * Phase 5 zero-knowledge dual-slot E2EE Cloud Backup envelope (ADR-003, ADR-006).
 *
 * Key hierarchy (docs/CRYPTOGRAPHY_DESIGN.md §4):
 * - Random 256-bit Vault Master Key (`VMK`) encrypts snapshots — NEVER the user passphrase directly.
 * - Slot 1 (`passphrase-v1`): Argon2id (64 MiB, t=3, p=1, 16B salt) -> AES-256-GCM wraps `VMK`.
 * - Slot 2 (`recovery-key-v1`): 256-bit CSPRNG Recovery Key (with SHA-256 checksum byte!) ->
 *   HKDF-SHA256 -> AES-256-GCM wraps `VMK`.
 * - Per-snapshot encryption key: HKDF-SHA256(VMK, fresh_32B_salt, "secureauth/v1/backup-snapshot-key")
 *   -> AES-256-GCM with fresh 96-bit nonce and size-padded plaintext (4 KiB buckets).
 * - Snapshot AAD commits to `format|version|backup_id|revision|SHA256(canonical_slots)`.
 * - Schema keeps `kdf` extensible for future `pbkdf2-hmac-sha256` inside a validated FIPS module
 *   (no FIPS claim is made by default).
 */
object DualSlotBackupEnvelope {
    const val FORMAT = "secureauth-backup"
    const val VERSION = 1
    const val KEY_BYTES = 32
    const val SALT_BYTES = 16
    const val SNAPSHOT_SALT_BYTES = 32
    const val PADDING_BUCKET_BYTES = 4096

    private val INFO_RECOVERY_KEK = "secureauth/v1/recovery-kek".toByteArray(StandardCharsets.UTF_8)
    private val INFO_SNAPSHOT_KEY = "secureauth/v1/backup-snapshot-key".toByteArray(StandardCharsets.UTF_8)
    private val BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    private val csprng = SecureRandom()

    data class CreatedBackup(
        val backupId: String,
        val revision: Int,
        val envelopeJson: String,
        val recoveryKeyFormatted: String,
    )

    data class RestoredBackup(
        val backupId: String,
        val revision: Int,
        val plaintextUtf8: ByteArray,
    )

    fun createInitialBackup(
        passphrase: CharArray,
        plaintextUtf8: ByteArray,
        params: LocalBackupArchive.Argon2Params = LocalBackupArchive.Argon2Params(),
        backupId: String = UUID.randomUUID().toString(),
    ): CreatedBackup {
        require(passphrase.size >= LocalBackupArchive.MIN_PASSPHRASE_LENGTH) {
            "Backup passphrase must be at least ${LocalBackupArchive.MIN_PASSPHRASE_LENGTH} characters."
        }
        val vmk = ByteArray(KEY_BYTES).also { csprng.nextBytes(it) }
        val recoveryRaw = ByteArray(KEY_BYTES).also { csprng.nextBytes(it) }
        return try {
            val slot1 = wrapVmkWithPassphrase(vmk, passphrase, params, backupId)
            val slot2 = wrapVmkWithRecoveryKey(vmk, recoveryRaw, backupId)
            val envelopeJson = sealSnapshot(backupId, revision = 1, vmk = vmk, slotsJson = "[$slot1,$slot2]", plaintextUtf8 = plaintextUtf8)
            CreatedBackup(
                backupId = backupId,
                revision = 1,
                envelopeJson = envelopeJson,
                recoveryKeyFormatted = formatRecoveryKey(recoveryRaw),
            )
        } finally {
            ZeroableBytes.wipe(vmk)
            ZeroableBytes.wipe(recoveryRaw)
        }
    }

    fun restoreWithPassphrase(passphrase: CharArray, envelopeJson: String): RestoredBackup {
        val header = parseHeader(envelopeJson)
        val vmk = unwrapVmkWithPassphrase(header, passphrase)
        return try {
            val plaintext = openSnapshot(header, vmk)
            RestoredBackup(header.backupId, header.revision, plaintext)
        } finally {
            ZeroableBytes.wipe(vmk)
        }
    }

    fun restoreWithRecoveryKey(formattedRecoveryKey: String, envelopeJson: String): RestoredBackup {
        val recoveryRaw = parseAndVerifyRecoveryKey(formattedRecoveryKey)
        val header = parseHeader(envelopeJson)
        return try {
            val vmk = unwrapVmkWithRecoveryKey(header, recoveryRaw)
            try {
                val plaintext = openSnapshot(header, vmk)
                RestoredBackup(header.backupId, header.revision, plaintext)
            } finally {
                ZeroableBytes.wipe(vmk)
            }
        } finally {
            ZeroableBytes.wipe(recoveryRaw)
        }
    }

    /**
     * Rotates the Vault Master Key (generates new VMK + new Recovery Key),
     * re-encrypting snapshot at `revision + 1` and invalidating old keys.
     */
    fun rotateVaultMasterKey(
        newPassphrase: CharArray,
        plaintextUtf8: ByteArray,
        backupId: String,
        nextRevision: Int,
        params: LocalBackupArchive.Argon2Params = LocalBackupArchive.Argon2Params(),
    ): CreatedBackup {
        require(nextRevision >= 2) { "Rotated revision must increment" }
        require(newPassphrase.size >= LocalBackupArchive.MIN_PASSPHRASE_LENGTH) {
            "Backup passphrase must be at least ${LocalBackupArchive.MIN_PASSPHRASE_LENGTH} characters."
        }
        val vmk = ByteArray(KEY_BYTES).also { csprng.nextBytes(it) }
        val recoveryRaw = ByteArray(KEY_BYTES).also { csprng.nextBytes(it) }
        return try {
            val slot1 = wrapVmkWithPassphrase(vmk, newPassphrase, params, backupId)
            val slot2 = wrapVmkWithRecoveryKey(vmk, recoveryRaw, backupId)
            val envelopeJson = sealSnapshot(backupId, nextRevision, vmk, "[$slot1,$slot2]", plaintextUtf8)
            CreatedBackup(backupId, nextRevision, envelopeJson, formatRecoveryKey(recoveryRaw))
        } finally {
            ZeroableBytes.wipe(vmk)
            ZeroableBytes.wipe(recoveryRaw)
        }
    }

    fun formatRecoveryKey(rawKey: ByteArray): String {
        require(rawKey.size == KEY_BYTES)
        val checksum = sha256(rawKey)[0]
        val withCheck = rawKey + checksum // 33 bytes = 264 bits -> 53 Base32 chars
        val b32 = base32Encode(withCheck)
        ZeroableBytes.wipe(withCheck)
        return b32.chunked(4).joinToString("-")
    }

    fun parseAndVerifyRecoveryKey(formatted: String): ByteArray {
        val cleaned = formatted.replace(Regex("[\\s-]"), "").uppercase()
        val decoded = base32DecodeExact(cleaned)
            ?: throw IllegalArgumentException("Invalid recovery key format.")
        require(decoded.size == KEY_BYTES + 1) { "Invalid recovery key length." }
        val key = decoded.copyOf(KEY_BYTES)
        val expectedCheck = sha256(key)[0]
        val actualCheck = decoded[KEY_BYTES]
        ZeroableBytes.wipe(decoded)
        if (expectedCheck != actualCheck) {
            ZeroableBytes.wipe(key)
            throw IllegalArgumentException("Recovery key checksum mismatch — check for typos.")
        }
        return key
    }

    private fun wrapVmkWithPassphrase(
        vmk: ByteArray,
        passphrase: CharArray,
        params: LocalBackupArchive.Argon2Params,
        backupId: String,
    ): String {
        val salt = ByteArray(SALT_BYTES).also { csprng.nextBytes(it) }
        val kek = deriveArgon2id(passphrase, salt, params)
        return try {
            val aad = "slot1|passphrase-v1|$backupId|argon2id|${params.memoryKiB}|${params.iterations}|${params.parallelism}"
                .toByteArray(StandardCharsets.UTF_8)
            val sealed = AesGcmEnvelope.encrypt(kek, vmk, aad)
            """{"slot_id":"passphrase-v1","kdf":"argon2id","m_kib":${params.memoryKiB},"t":${params.iterations},"p":${params.parallelism},"salt_b64":"${b64(salt)}","nonce_b64":"${b64(sealed.nonce)}","wrapped_vmk_b64":"${b64(sealed.ciphertext)}"}"""
        } finally {
            ZeroableBytes.wipe(kek)
            ZeroableBytes.wipe(salt)
        }
    }

    private fun wrapVmkWithRecoveryKey(vmk: ByteArray, recoveryRaw: ByteArray, backupId: String): String {
        val kek = HkdfSha256.derive(
            ikm = recoveryRaw,
            salt = backupId.toByteArray(StandardCharsets.UTF_8),
            info = INFO_RECOVERY_KEK,
            outputLength = KEY_BYTES,
        )
        return try {
            val aad = "slot2|recovery-key-v1|$backupId|hkdf-sha256".toByteArray(StandardCharsets.UTF_8)
            val sealed = AesGcmEnvelope.encrypt(kek, vmk, aad)
            """{"slot_id":"recovery-key-v1","kdf":"hkdf-sha256","nonce_b64":"${b64(sealed.nonce)}","wrapped_vmk_b64":"${b64(sealed.ciphertext)}"}"""
        } finally {
            ZeroableBytes.wipe(kek)
        }
    }

    private fun sealSnapshot(
        backupId: String,
        revision: Int,
        vmk: ByteArray,
        slotsJson: String,
        plaintextUtf8: ByteArray,
    ): String {
        val padded = padPlaintext(plaintextUtf8)
        val snapSalt = ByteArray(SNAPSHOT_SALT_BYTES).also { csprng.nextBytes(it) }
        val snapKey = HkdfSha256.derive(vmk, snapSalt, INFO_SNAPSHOT_KEY, KEY_BYTES)
        return try {
            val aad = snapshotAad(backupId, revision, slotsJson)
            val sealed = AesGcmEnvelope.encrypt(snapKey, padded, aad)
            """{"format":"$FORMAT","version":$VERSION,"backup_id":"$backupId","revision":$revision,"cipher":"AES-256-GCM","snapshot_salt_b64":"${b64(snapSalt)}","snapshot_nonce_b64":"${b64(sealed.nonce)}","key_slots":$slotsJson,"ciphertext_b64":"${b64(sealed.ciphertext)}"}"""
        } finally {
            ZeroableBytes.wipe(padded)
            ZeroableBytes.wipe(snapSalt)
            ZeroableBytes.wipe(snapKey)
        }
    }

    private fun unwrapVmkWithPassphrase(h: ParsedHeader, passphrase: CharArray): ByteArray {
        val m = extractInt(h.slot1Json, "m_kib") ?: throw IllegalArgumentException("Missing m_kib")
        val t = extractInt(h.slot1Json, "t") ?: throw IllegalArgumentException("Missing t")
        val p = extractInt(h.slot1Json, "p") ?: throw IllegalArgumentException("Missing p")
        require(m in 8192..262144 && t in 1..10 && p in 1..8) { "Unsafe Argon2id parameters" }
        val salt = unb64(extractStr(h.slot1Json, "salt_b64") ?: error("Missing slot salt"))
        val nonce = unb64(extractStr(h.slot1Json, "nonce_b64") ?: error("Missing slot nonce"))
        val wrapped = unb64(extractStr(h.slot1Json, "wrapped_vmk_b64") ?: error("Missing wrapped VMK"))
        val kek = deriveArgon2id(passphrase, salt, LocalBackupArchive.Argon2Params(m, t, p))
        return try {
            val aad = "slot1|passphrase-v1|${h.backupId}|argon2id|$m|$t|$p".toByteArray(StandardCharsets.UTF_8)
            AesGcmEnvelope.decrypt(kek, nonce, wrapped, aad)
        } finally {
            ZeroableBytes.wipe(kek)
            ZeroableBytes.wipe(salt)
        }
    }

    private fun unwrapVmkWithRecoveryKey(h: ParsedHeader, recoveryRaw: ByteArray): ByteArray {
        val nonce = unb64(extractStr(h.slot2Json, "nonce_b64") ?: error("Missing recovery nonce"))
        val wrapped = unb64(extractStr(h.slot2Json, "wrapped_vmk_b64") ?: error("Missing recovery wrapped VMK"))
        val kek = HkdfSha256.derive(
            ikm = recoveryRaw,
            salt = h.backupId.toByteArray(StandardCharsets.UTF_8),
            info = INFO_RECOVERY_KEK,
            outputLength = KEY_BYTES,
        )
        return try {
            val aad = "slot2|recovery-key-v1|${h.backupId}|hkdf-sha256".toByteArray(StandardCharsets.UTF_8)
            AesGcmEnvelope.decrypt(kek, nonce, wrapped, aad)
        } finally {
            ZeroableBytes.wipe(kek)
        }
    }

    private fun openSnapshot(h: ParsedHeader, vmk: ByteArray): ByteArray {
        val snapKey = HkdfSha256.derive(vmk, h.snapshotSalt, INFO_SNAPSHOT_KEY, KEY_BYTES)
        return try {
            val aad = snapshotAad(h.backupId, h.revision, h.slotsJson)
            val padded = AesGcmEnvelope.decrypt(snapKey, h.snapshotNonce, h.ciphertext, aad)
            try {
                unpadPlaintext(padded)
            } finally {
                ZeroableBytes.wipe(padded)
            }
        } finally {
            ZeroableBytes.wipe(snapKey)
        }
    }

    /**
     * Length-prefixed padding to discrete 4 KiB buckets so server cannot infer exact account counts.
     */
    internal fun padPlaintext(raw: ByteArray): ByteArray {
        val totalMin = 4 + raw.size
        val target = ((totalMin + PADDING_BUCKET_BYTES - 1) / PADDING_BUCKET_BYTES) * PADDING_BUCKET_BYTES
        val out = ByteArray(target)
        out[0] = ((raw.size ushr 24) and 0xFF).toByte()
        out[1] = ((raw.size ushr 16) and 0xFF).toByte()
        out[2] = ((raw.size ushr 8) and 0xFF).toByte()
        out[3] = (raw.size and 0xFF).toByte()
        System.arraycopy(raw, 0, out, 4, raw.size)
        return out
    }

    internal fun unpadPlaintext(padded: ByteArray): ByteArray {
        require(padded.size >= 4) { "Invalid padded payload" }
        val len = ((padded[0].toInt() and 0xFF) shl 24) or
            ((padded[1].toInt() and 0xFF) shl 16) or
            ((padded[2].toInt() and 0xFF) shl 8) or
            (padded[3].toInt() and 0xFF)
        require(len in 0..(padded.size - 4)) { "Corrupted length prefix" }
        return padded.copyOfRange(4, 4 + len)
    }

    private fun snapshotAad(backupId: String, revision: Int, slotsJson: String): ByteArray {
        val slotsHash = b64(sha256(slotsJson.toByteArray(StandardCharsets.UTF_8)))
        return "$FORMAT|$VERSION|$backupId|$revision|$slotsHash".toByteArray(StandardCharsets.UTF_8)
    }

    private fun deriveArgon2id(passphrase: CharArray, salt: ByteArray, params: LocalBackupArchive.Argon2Params): ByteArray {
        val gen = Argon2BytesGenerator()
        gen.init(
            Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withSalt(salt)
                .withMemoryAsKB(params.memoryKiB)
                .withIterations(params.iterations)
                .withParallelism(params.parallelism)
                .build(),
        )
        return ByteArray(KEY_BYTES).also { gen.generateBytes(passphrase, it) }
    }

    private data class ParsedHeader(
        val backupId: String,
        val revision: Int,
        val snapshotSalt: ByteArray,
        val snapshotNonce: ByteArray,
        val slotsJson: String,
        val slot1Json: String,
        val slot2Json: String,
        val ciphertext: ByteArray,
    )

    private fun parseHeader(json: String): ParsedHeader {
        require(extractStr(json, "format") == FORMAT) { "Unsupported backup format" }
        require(extractInt(json, "version") == VERSION) { "Unsupported backup version" }
        require(extractStr(json, "cipher") == "AES-256-GCM") { "Unsupported backup cipher" }
        val backupId = extractStr(json, "backup_id") ?: error("Missing backup_id")
        val revision = extractInt(json, "revision") ?: error("Missing revision")
        val snapSalt = unb64(extractStr(json, "snapshot_salt_b64") ?: error("Missing snapshot_salt_b64"))
        val snapNonce = unb64(extractStr(json, "snapshot_nonce_b64") ?: error("Missing snapshot_nonce_b64"))
        val ct = unb64(extractStr(json, "ciphertext_b64") ?: error("Missing ciphertext_b64"))
        val slotsJson = Regex(""""key_slots"\s*:\s*(\[.*?\])""").find(json)?.groupValues?.get(1)
            ?: error("Missing key_slots")
        val slotObjs = Regex("""\{[^}]+\}""").findAll(slotsJson).map { it.value }.toList()
        val slot1 = slotObjs.firstOrNull { it.contains(""""passphrase-v1"""") } ?: error("Missing passphrase slot")
        val slot2 = slotObjs.firstOrNull { it.contains(""""recovery-key-v1"""") } ?: error("Missing recovery slot")
        return ParsedHeader(backupId, revision, snapSalt, snapNonce, slotsJson, slot1, slot2, ct)
    }

    private fun base32Encode(data: ByteArray): String {
        val sb = StringBuilder((data.size * 8 + 4) / 5)
        var buffer = 0
        var bits = 0
        for (b in data) {
            buffer = (buffer shl 8) or (b.toInt() and 0xFF)
            bits += 8
            while (bits >= 5) {
                bits -= 5
                sb.append(BASE32_ALPHABET[(buffer ushr bits) and 0x1F])
            }
        }
        if (bits > 0) {
            sb.append(BASE32_ALPHABET[(buffer shl (5 - bits)) and 0x1F])
        }
        return sb.toString()
    }

    private fun base32DecodeExact(str: String): ByteArray? {
        if (str.isEmpty()) return null
        val out = ArrayList<Byte>((str.length * 5) / 8)
        var buffer = 0
        var bits = 0
        for (ch in str) {
            val idx = BASE32_ALPHABET.indexOf(ch)
            if (idx < 0) return null
            buffer = (buffer shl 5) or idx
            bits += 5
            if (bits >= 8) {
                bits -= 8
                out.add(((buffer ushr bits) and 0xFF).toByte())
            }
        }
        return out.toByteArray()
    }

    private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
    private fun b64(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)
    private fun unb64(str: String): ByteArray = Base64.getDecoder().decode(str)
    private fun extractStr(json: String, key: String): String? =
        Regex(""""$key"\s*:\s*"([^"]*)"""").find(json)?.groupValues?.get(1)
    private fun extractInt(json: String, key: String): Int? =
        Regex(""""$key"\s*:\s*(\d+)""").find(json)?.groupValues?.get(1)?.toIntOrNull()
}
