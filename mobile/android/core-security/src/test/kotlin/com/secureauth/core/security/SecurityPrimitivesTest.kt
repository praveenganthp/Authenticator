package com.secureauth.core.security

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SecurityPrimitivesTest {
    @Test
    fun redact_stripsOtpAuthUriAndSecrets() {
        val captured = mutableListOf<String>()
        val logger = RedactingLogger(sink = { _, _, msg -> captured.add(msg) }, debugEnabled = true)

        logger.e(
            "Provision",
            "Failed parsing otpauth://totp/Example:u@e.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example",
        )
        assertFalse(captured.last().contains("GEZDGNBV"))
        assertTrue(captured.last().contains("otpauth://[REDACTED]"))
    }

    @Test
    fun redact_stripsQueryParamsJwtBearerOtpAndBase32() {
        val captured = mutableListOf<String>()
        val logger = RedactingLogger(sink = { _, _, msg -> captured.add(msg) })

        logger.w(
            "Auth",
            "token=supersecret123 code=123456 key=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP " +
                "Bearer abc.def.ghi eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123def456",
        )
        val out = captured.single()
        assertFalse(out.contains("supersecret123"))
        assertFalse(out.contains("123456"))
        assertFalse(out.contains("JBSWY3DPEHPK3PXP"))
        assertFalse(out.contains("eyJhbGciOiJFUzI1NiJ9"))
        assertFalse(out.contains("abc.def.ghi"))
    }

    @Test
    fun zeroableBytes_wipesSecretAfterUse() {
        val secret = "1234567890".encodeToByteArray()
        val lengthSeen = ZeroableBytes.useSecret(secret) { it.size }
        assertEquals(10, lengthSeen)
        assertArrayEquals(ByteArray(10), secret)
    }

    @Test
    fun constantTimeEquals_matchesExpectedBehavior() {
        assertTrue(ZeroableBytes.constantTimeEquals(byteArrayOf(1, 2, 3), byteArrayOf(1, 2, 3)))
        assertFalse(ZeroableBytes.constantTimeEquals(byteArrayOf(1, 2, 3), byteArrayOf(1, 2, 4)))
        assertFalse(ZeroableBytes.constantTimeEquals(byteArrayOf(1, 2), byteArrayOf(1, 2, 3)))
    }
}
