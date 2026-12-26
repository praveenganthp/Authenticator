package com.secureauth.core.crypto

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Standard NIST SP 800-38D AES-256-GCM authenticated encryption helper.
 * - 256-bit key
 * - Fresh 96-bit (12-byte) CSPRNG nonce per encryption
 * - 128-bit authentication tag
 * - Mandatory AAD binding (e.g., `account_id|type|created_at_ms`)
 */
object AesGcmEnvelope {
    const val KEY_BYTES = 32
    const val NONCE_BYTES = 12
    const val TAG_BITS = 128
    private val csprng = SecureRandom()

    data class SealedData(
        val nonce: ByteArray,
        val ciphertext: ByteArray,
    )

    fun encrypt(
        key: ByteArray,
        plaintext: ByteArray,
        aad: ByteArray,
    ): SealedData {
        require(key.size == KEY_BYTES) { "AES-256-GCM requires a 32-byte key" }
        val nonce = ByteArray(NONCE_BYTES).also { csprng.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(aad)
        val ciphertext = cipher.doFinal(plaintext)
        return SealedData(nonce = nonce, ciphertext = ciphertext)
    }

    fun decrypt(
        key: ByteArray,
        nonce: ByteArray,
        ciphertext: ByteArray,
        aad: ByteArray,
    ): ByteArray {
        require(key.size == KEY_BYTES) { "AES-256-GCM requires a 32-byte key" }
        require(nonce.size == NONCE_BYTES) { "AES-256-GCM requires a 12-byte nonce" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(aad)
        return cipher.doFinal(ciphertext)
    }
}
