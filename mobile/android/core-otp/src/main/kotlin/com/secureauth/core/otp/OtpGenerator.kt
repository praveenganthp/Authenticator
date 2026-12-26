package com.secureauth.core.otp

import com.secureauth.core.security.ZeroableBytes
import java.nio.ByteBuffer
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Standards-compliant HOTP (RFC 4226) and TOTP (RFC 6238) generator.
 * Uses exclusively JCA `javax.crypto.Mac` (zero custom cryptographic primitives).
 * Wipes temporary digest buffers after dynamic truncation.
 */
object OtpGenerator {
    private val POW10_6 = 1_000_000
    private val POW10_8 = 100_000_000

    fun generateHotp(
        secret: ByteArray,
        counter: Long,
        algorithm: OtpAlgorithm = OtpAlgorithm.SHA1,
        digits: Int = 6,
    ): String {
        require(counter >= 0L) { OtpErrorCode.INVALID_COUNTER.userMessage }
        require(digits == 6 || digits == 8) { OtpErrorCode.UNSUPPORTED_DIGITS.userMessage }
        require(secret.isNotEmpty()) { OtpErrorCode.MISSING_SECRET.userMessage }

        val counterBytes = ByteBuffer.allocate(8).putLong(counter).array()
        val mac = Mac.getInstance(algorithm.jcaName)
        mac.init(SecretKeySpec(secret, algorithm.jcaName))
        val digest = mac.doFinal(counterBytes)
        return try {
            // RFC 4226 §5.3 Dynamic Truncation
            val offset = digest[digest.lastIndex].toInt() and 0x0F
            val binary = ((digest[offset].toInt() and 0x7F) shl 24) or
                ((digest[offset + 1].toInt() and 0xFF) shl 16) or
                ((digest[offset + 2].toInt() and 0xFF) shl 8) or
                (digest[offset + 3].toInt() and 0xFF)
            val modulus = if (digits == 6) POW10_6 else POW10_8
            val otp = binary % modulus
            otp.toString().padStart(digits, '0')
        } finally {
            ZeroableBytes.wipe(digest)
            ZeroableBytes.wipe(counterBytes)
        }
    }

    fun generateTotp(
        secret: ByteArray,
        epochSeconds: Long,
        periodSeconds: Int = OtpDefaults.DEFAULT_TOTP_PERIOD_SECONDS,
        algorithm: OtpAlgorithm = OtpAlgorithm.SHA1,
        digits: Int = 6,
    ): String {
        require(periodSeconds in OtpDefaults.MIN_TOTP_PERIOD_SECONDS..OtpDefaults.MAX_TOTP_PERIOD_SECONDS) {
            OtpErrorCode.INVALID_PERIOD.userMessage
        }
        require(epochSeconds >= 0L) { "Epoch timestamp must be non-negative." }
        val timeStep = epochSeconds / periodSeconds.toLong()
        return generateHotp(secret = secret, counter = timeStep, algorithm = algorithm, digits = digits)
    }

    fun remainingSeconds(
        epochSeconds: Long,
        periodSeconds: Int = OtpDefaults.DEFAULT_TOTP_PERIOD_SECONDS,
    ): Int {
        require(periodSeconds in OtpDefaults.MIN_TOTP_PERIOD_SECONDS..OtpDefaults.MAX_TOTP_PERIOD_SECONDS) {
            OtpErrorCode.INVALID_PERIOD.userMessage
        }
        val elapsed = ((epochSeconds % periodSeconds) + periodSeconds) % periodSeconds
        return (periodSeconds - elapsed).toInt()
    }

    fun formatCodeForDisplay(code: String): String {
        return when (code.length) {
            6 -> "${code.substring(0, 3)} ${code.substring(3, 6)}"
            8 -> "${code.substring(0, 4)} ${code.substring(4, 8)}"
            else -> code
        }
    }

    /**
     * Explicit HOTP counter advancement (RFC 4226 §7.2).
     * Never rewind silently; guards against Long overflow.
     */
    fun nextHotpCounter(currentCounter: Long): Long {
        require(currentCounter >= 0L && currentCounter < Long.MAX_VALUE) {
            OtpErrorCode.INVALID_COUNTER.userMessage
        }
        return currentCounter + 1L
    }
}

object OtpDefaults {
    const val DEFAULT_TOTP_PERIOD_SECONDS = 30
    const val MIN_TOTP_PERIOD_SECONDS = 15
    const val MAX_TOTP_PERIOD_SECONDS = 120
    const val MAX_URI_LENGTH_BYTES = 2048
}
