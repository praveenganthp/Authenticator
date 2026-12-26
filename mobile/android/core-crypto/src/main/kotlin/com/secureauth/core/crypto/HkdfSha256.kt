package com.secureauth.core.crypto

import com.secureauth.core.security.ZeroableBytes
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Standard RFC 5869 HKDF-SHA256 using JCA `HmacSHA256` (zero custom cryptographic primitives).
 * Used for strict domain separation across SQLCipher DB key, per-record OTP wrapper key,
 * and keyed deduplication fingerprint key.
 */
object HkdfSha256 {
    private const val HASH_LEN = 32
    private const val MAX_OUTPUT_LEN = 255 * HASH_LEN

    fun derive(
        ikm: ByteArray,
        salt: ByteArray = ByteArray(HASH_LEN),
        info: ByteArray,
        outputLength: Int = HASH_LEN,
    ): ByteArray {
        require(ikm.isNotEmpty()) { "IKM must not be empty" }
        require(outputLength in 1..MAX_OUTPUT_LEN) { "Invalid HKDF output length" }

        val effectiveSalt = if (salt.isEmpty()) ByteArray(HASH_LEN) else salt
        val prk = hmacSha256(effectiveSalt, ikm)
        return try {
            expand(prk, info, outputLength)
        } finally {
            ZeroableBytes.wipe(prk)
        }
    }

    fun hmacSha256(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data)
    }

    private fun expand(prk: ByteArray, info: ByteArray, outputLength: Int): ByteArray {
        val okm = ByteArray(outputLength)
        var t = ByteArray(0)
        var offset = 0
        var counter = 1
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(prk, "HmacSHA256"))

        try {
            while (offset < outputLength) {
                mac.reset()
                mac.update(t)
                mac.update(info)
                mac.update(counter.toByte())
                val nextT = mac.doFinal()
                ZeroableBytes.wipe(t)
                t = nextT
                val toCopy = minOf(t.size, outputLength - offset)
                System.arraycopy(t, 0, okm, offset, toCopy)
                offset += toCopy
                counter++
            }
            return okm
        } finally {
            ZeroableBytes.wipe(t)
        }
    }
}
