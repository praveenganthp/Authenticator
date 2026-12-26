package com.secureauth.core.otp

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.charset.StandardCharsets

class RfcVectorParityTest {
    private fun specFile(name: String): File {
        // Gradle runs JVM tests with working dir = module dir (mobile/android/core-otp)
        val candidates = listOf(
            File("../../../specs/test-vectors/$name"),
            File("specs/test-vectors/$name"),
        )
        return candidates.first { it.exists() }
    }

    @Test
    fun rfc4226_hotp_allTenVectorsMatch() {
        val text = specFile("rfc4226_hotp.json").readText(StandardCharsets.UTF_8)
        val secretBase32 = Regex(""""secret_base32"\s*:\s*"([^"]+)"""").find(text)!!.groupValues[1]
        val decodeResult = Base32Codec.decodeSecret(secretBase32)
        assertTrue(decodeResult is Base32Codec.DecodeResult.Success)
        val secret = (decodeResult as Base32Codec.DecodeResult.Success).bytes

        val pairRegex = Regex("""\{\s*"counter"\s*:\s*(\d+)\s*,\s*"expected"\s*:\s*"(\d+)"\s*\}""")
        val vectors = pairRegex.findAll(text).toList()
        assertEquals(10, vectors.size)

        vectors.forEach { m ->
            val counter = m.groupValues[1].toLong()
            val expected = m.groupValues[2]
            val actual = OtpGenerator.generateHotp(secret, counter, OtpAlgorithm.SHA1, digits = 6)
            assertEquals("HOTP mismatch at counter=$counter", expected, actual)
        }
        secret.fill(0)
    }

    @Test
    fun rfc6238_totp_allEighteenVectorsMatch() {
        val text = specFile("rfc6238_totp.json").readText(StandardCharsets.UTF_8)
        val secrets = mapOf(
            OtpAlgorithm.SHA1 to "12345678901234567890".toByteArray(StandardCharsets.US_ASCII),
            OtpAlgorithm.SHA256 to "12345678901234567890123456789012".toByteArray(StandardCharsets.US_ASCII),
            OtpAlgorithm.SHA512 to "1234567890123456789012345678901234567890123456789012345678901234".toByteArray(StandardCharsets.US_ASCII),
        )

        val pairRegex = Regex("""\{\s*"timestamp"\s*:\s*(\d+)\s*,\s*"algorithm"\s*:\s*"(SHA\d+)"\s*,\s*"expected"\s*:\s*"(\d+)"\s*\}""")
        val vectors = pairRegex.findAll(text).toList()
        assertEquals(18, vectors.size)

        vectors.forEach { m ->
            val ts = m.groupValues[1].toLong()
            val alg = OtpAlgorithm.valueOf(m.groupValues[2])
            val expected = m.groupValues[3]
            val actual = OtpGenerator.generateTotp(
                secret = secrets.getValue(alg),
                epochSeconds = ts,
                periodSeconds = 30,
                algorithm = alg,
                digits = 8,
            )
            assertEquals("TOTP mismatch at ts=$ts alg=$alg", expected, actual)
        }
        secrets.values.forEach { it.fill(0) }
    }

    @Test
    fun totpRemainingSeconds_andDisplayFormatting() {
        assertEquals(30, OtpGenerator.remainingSeconds(0L, 30))
        assertEquals(1, OtpGenerator.remainingSeconds(29L, 30))
        assertEquals(30, OtpGenerator.remainingSeconds(30L, 30))
        assertEquals("123 456", OtpGenerator.formatCodeForDisplay("123456"))
        assertEquals("1234 5678", OtpGenerator.formatCodeForDisplay("12345678"))
        assertEquals(1L, OtpGenerator.nextHotpCounter(0L))
    }

    @Test(expected = IllegalArgumentException::class)
    fun hotpNextCounter_rejectsOverflow() {
        OtpGenerator.nextHotpCounter(Long.MAX_VALUE)
    }

    @Test
    fun base32_normalizesAndWipesErrors() {
        val ok = Base32Codec.decodeSecret("gezd-gnbv gy3t-qojq")
        assertTrue(ok is Base32Codec.DecodeResult.Success)
        assertArrayEquals(
            "1234567890".toByteArray(StandardCharsets.US_ASCII),
            (ok as Base32Codec.DecodeResult.Success).bytes,
        )
        assertEquals(
            OtpErrorCode.INVALID_BASE32,
            (Base32Codec.decodeSecret("INVALID!0189") as Base32Codec.DecodeResult.Failure).error,
        )
        assertEquals(
            OtpErrorCode.SECRET_TOO_SHORT,
            (Base32Codec.decodeSecret("GEZDGNBV") as Base32Codec.DecodeResult.Failure).error,
        )
        assertEquals(
            OtpErrorCode.MISSING_SECRET,
            (Base32Codec.decodeSecret("   ") as Base32Codec.DecodeResult.Failure).error,
        )
    }
}
