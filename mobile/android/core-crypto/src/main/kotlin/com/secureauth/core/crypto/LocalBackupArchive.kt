package com.secureauth.core.crypto

import com.secureauth.core.security.ZeroableBytes
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.Base64

/**
 * Versioned local encrypted archive (`.sabak`) implementing ADR-003:
 * - Default KDF: **Argon2id** (RFC 9106) with unique 16-byte CSPRNG salt & configurable params
 * - Cipher: **AES-256-GCM** (NIST SP 800-38D) with fresh 96-bit nonce & header-committed AAD
 * - Extensible envelope schema (`kdf` field) allowing future PBKDF2-HMAC-SHA256 inside a
 *   validated FIPS 140-3 module without claiming FIPS compliance today.
 */
object LocalBackupArchive {
    const val FORMAT = "secureauth-backup"
    const val VERSION = 1
    const val DEFAULT_MEMORY_KIB = 65536
    const val DEFAULT_ITERATIONS = 3
    const val DEFAULT_PARALLELISM = 1
    const val MIN_PASSPHRASE_LENGTH = 12
    const val SALT_BYTES = 16

    private val csprng = SecureRandom()

    data class Argon2Params(
        val memoryKiB: Int = DEFAULT_MEMORY_KIB,
        val iterations: Int = DEFAULT_ITERATIONS,
        val parallelism: Int = DEFAULT_PARALLELISM,
    )

    fun encryptArchive(
        passphrase: CharArray,
        plaintextUtf8: ByteArray,
        params: Argon2Params = Argon2Params(),
    ): String {
        require(passphrase.size >= MIN_PASSPHRASE_LENGTH) {
            "Backup passphrase must be at least $MIN_PASSPHRASE_LENGTH characters."
        }
        val salt = ByteArray(SALT_BYTES).also { csprng.nextBytes(it) }
        val kek = deriveArgon2id(passphrase, salt, params)
        return try {
            val saltB64 = Base64.getEncoder().encodeToString(salt)
            val aad = buildHeaderAad("argon2id", params, saltB64)
            val sealed = AesGcmEnvelope.encrypt(kek, plaintextUtf8, aad)
            val nonceB64 = Base64.getEncoder().encodeToString(sealed.nonce)
            val ctB64 = Base64.getEncoder().encodeToString(sealed.ciphertext)
            """{"format":"$FORMAT","version":$VERSION,"kdf":"argon2id","m_kib":${params.memoryKiB},"t":${params.iterations},"p":${params.parallelism},"salt_b64":"$saltB64","cipher":"AES-256-GCM","nonce_b64":"$nonceB64","ciphertext_b64":"$ctB64"}"""
        } finally {
            ZeroableBytes.wipe(kek)
            ZeroableBytes.wipe(salt)
        }
    }

    fun decryptArchive(
        passphrase: CharArray,
        archiveJson: String,
    ): ByteArray {
        val format = extractString(archiveJson, "format") ?: throw IllegalArgumentException("Missing format")
        require(format == FORMAT) { "Unsupported archive format" }
        val version = extractInt(archiveJson, "version") ?: throw IllegalArgumentException("Missing version")
        require(version == VERSION) { "Unsupported archive version" }
        val kdf = extractString(archiveJson, "kdf") ?: throw IllegalArgumentException("Missing kdf")
        require(kdf == "argon2id") { "Unsupported KDF in archive" }
        val cipher = extractString(archiveJson, "cipher") ?: throw IllegalArgumentException("Missing cipher")
        require(cipher == "AES-256-GCM") { "Unsupported cipher in archive" }

        val mKiB = extractInt(archiveJson, "m_kib") ?: throw IllegalArgumentException("Missing m_kib")
        val t = extractInt(archiveJson, "t") ?: throw IllegalArgumentException("Missing t")
        val p = extractInt(archiveJson, "p") ?: throw IllegalArgumentException("Missing p")
        require(mKiB in 8192..262144 && t in 1..10 && p in 1..8) { "Unsafe Argon2id parameters" }

        val saltB64 = extractString(archiveJson, "salt_b64") ?: throw IllegalArgumentException("Missing salt")
        val nonceB64 = extractString(archiveJson, "nonce_b64") ?: throw IllegalArgumentException("Missing nonce")
        val ctB64 = extractString(archiveJson, "ciphertext_b64") ?: throw IllegalArgumentException("Missing ciphertext")

        val salt = Base64.getDecoder().decode(saltB64)
        val nonce = Base64.getDecoder().decode(nonceB64)
        val ciphertext = Base64.getDecoder().decode(ctB64)
        val params = Argon2Params(memoryKiB = mKiB, iterations = t, parallelism = p)
        val kek = deriveArgon2id(passphrase, salt, params)
        return try {
            val aad = buildHeaderAad(kdf, params, saltB64)
            AesGcmEnvelope.decrypt(kek, nonce, ciphertext, aad)
        } finally {
            ZeroableBytes.wipe(kek)
            ZeroableBytes.wipe(salt)
        }
    }

    private fun deriveArgon2id(passphrase: CharArray, salt: ByteArray, params: Argon2Params): ByteArray {
        val builder = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withSalt(salt)
            .withMemoryAsKB(params.memoryKiB)
            .withIterations(params.iterations)
            .withParallelism(params.parallelism)
        val gen = Argon2BytesGenerator()
        gen.init(builder.build())
        val out = ByteArray(AesGcmEnvelope.KEY_BYTES)
        gen.generateBytes(passphrase, out)
        return out
    }

    private fun buildHeaderAad(kdf: String, params: Argon2Params, saltB64: String): ByteArray {
        return "$FORMAT|$VERSION|$kdf|${params.memoryKiB}|${params.iterations}|${params.parallelism}|$saltB64|AES-256-GCM"
            .toByteArray(StandardCharsets.UTF_8)
    }

    private fun extractString(json: String, key: String): String? {
        return Regex(""""$key"\s*:\s*"([^"]*)"""").find(json)?.groupValues?.get(1)
    }

    private fun extractInt(json: String, key: String): Int? {
        return Regex(""""$key"\s*:\s*(\d+)""").find(json)?.groupValues?.get(1)?.toIntOrNull()
    }
}
