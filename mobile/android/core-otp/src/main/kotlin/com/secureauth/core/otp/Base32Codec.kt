package com.secureauth.core.otp

/**
 * Strict RFC 4648 Base32 decoder with real-world authenticator normalization:
 * - Strips ASCII whitespace and hyphens (`-`) commonly displayed for manual entry.
 * - Case-insensitive (`a-z` normalized to `A-Z`).
 * - Tolerates missing trailing `=` padding.
 * - Enforces decoded secret byte bounds (min 10 bytes / 80 bits per RFC 4226 §4; max 128 bytes).
 * - Never echoes input characters inside errors.
 */
object Base32Codec {
    const val MIN_SECRET_BYTES = 10
    const val MAX_SECRET_BYTES = 128

    private val DECODE_TABLE = IntArray(128) { -1 }.apply {
        for (c in 'A'..'Z') this[c.code] = c - 'A'
        for (c in 'a'..'z') this[c.code] = c - 'a'
        for (c in '2'..'7') this[c.code] = (c - '2') + 26
    }

    sealed class DecodeResult {
        data class Success(val bytes: ByteArray) : DecodeResult()
        data class Failure(val error: OtpErrorCode) : DecodeResult()
    }

    fun decodeSecret(raw: String?): DecodeResult {
        if (raw == null || raw.isBlank()) {
            return DecodeResult.Failure(OtpErrorCode.MISSING_SECRET)
        }

        // Normalize by removing whitespace/hyphens into a compact CharArray (avoid extra String allocations)
        val filtered = CharArray(raw.length)
        var filteredLen = 0
        var seenPadding = false

        for (i in raw.indices) {
            val ch = raw[i]
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '-') {
                continue
            }
            if (ch == '=') {
                seenPadding = true
                continue
            }
            if (seenPadding) {
                filtered.fill('\u0000')
                return DecodeResult.Failure(OtpErrorCode.INVALID_BASE32)
            }
            val code = ch.code
            if (code !in 0..127 || DECODE_TABLE[code] == -1) {
                filtered.fill('\u0000')
                return DecodeResult.Failure(OtpErrorCode.INVALID_BASE32)
            }
            filtered[filteredLen++] = ch
        }

        if (filteredLen == 0) {
            filtered.fill('\u0000')
            return DecodeResult.Failure(OtpErrorCode.MISSING_SECRET)
        }

        // RFC 4648 valid unpadded lengths mod 8 are 0, 2, 4, 5, 7.
        when (filteredLen % 8) {
            1, 3, 6 -> {
                filtered.fill('\u0000')
                return DecodeResult.Failure(OtpErrorCode.INVALID_BASE32)
            }
        }

        val estimatedOut = (filteredLen * 5) / 8
        if (estimatedOut > MAX_SECRET_BYTES) {
            filtered.fill('\u0000')
            return DecodeResult.Failure(OtpErrorCode.URI_TOO_LONG)
        }

        val output = ByteArray(estimatedOut)
        var buffer = 0
        var bitsLeft = 0
        var outIndex = 0

        for (i in 0 until filteredLen) {
            val value = DECODE_TABLE[filtered[i].code]
            buffer = (buffer shl 5) or value
            bitsLeft += 5
            if (bitsLeft >= 8) {
                bitsLeft -= 8
                output[outIndex++] = ((buffer shr bitsLeft) and 0xFF).toByte()
            }
        }
        filtered.fill('\u0000')

        // Non-zero trailing unused bits are rejected? Wait: some real-world issuers emit
        // non-canonical padding bits; strictly validate zero unused bits per RFC 4648 §3.5.
        if (bitsLeft > 0) {
            val mask = (1 shl bitsLeft) - 1
            if ((buffer and mask) != 0) {
                output.fill(0)
                return DecodeResult.Failure(OtpErrorCode.INVALID_BASE32)
            }
        }

        if (outIndex < MIN_SECRET_BYTES) {
            output.fill(0)
            return DecodeResult.Failure(OtpErrorCode.SECRET_TOO_SHORT)
        }

        return DecodeResult.Success(if (outIndex == output.size) output else output.copyOf(outIndex))
    }
}
