package com.secureauth.core.otp

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.util.Base64

class ParserAndMigrationTest {
    @Test
    fun otpAuthParser_handlesStandardNormalizedAndCustomCases() {
        val std = OtpAuthUriParser.parse(
            "otpauth://totp/Example:user@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&period=30&digits=6&algorithm=SHA1",
        ) as OtpParseResult.Success
        std.entry.use { e ->
            assertEquals(OtpType.TOTP, e.type)
            assertEquals("Example", e.issuer)
            assertEquals("user@example.com", e.accountLabel)
            assertEquals(OtpAlgorithm.SHA1, e.algorithm)
            assertEquals(6, e.digits)
            assertEquals(30, e.periodSeconds)
            assertTrue(e.warnings.isEmpty())
        }

        // Default period is strictly 30s; spaces/lowercase/unpadded Base32 normalized
        val norm = OtpAuthUriParser.parse(
            "otpauth://totp/GitHub:dev@example.org?secret=gezd%20gnbv%20gy3t%20qojq&issuer=GitHub",
        ) as OtpParseResult.Success
        norm.entry.use { e ->
            assertEquals(30, e.periodSeconds)
            assertEquals(OtpAlgorithm.SHA1, e.algorithm)
            assertEquals(6, e.digits)
        }

        // Custom period 60s + SHA512 + 8 digits + colon inside label
        val custom = OtpAuthUriParser.parse(
            "otpauth://totp/Acme%20Bank:alice%3Aops?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Acme%20Bank&algorithm=SHA512&digits=8&period=60",
        ) as OtpParseResult.Success
        custom.entry.use { e ->
            assertEquals("Acme Bank", e.issuer)
            assertEquals("alice:ops", e.accountLabel)
            assertEquals(OtpAlgorithm.SHA512, e.algorithm)
            assertEquals(8, e.digits)
            assertEquals(60, e.periodSeconds)
            assertTrue(e.warnings.any { it.contains("Non-standard interval: 60s") })
        }

        // HOTP with counter + ignored image param
        val hotp = OtpAuthUriParser.parse(
            "otpauth://hotp/Corp:token-01?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Corp&counter=42&image=https://evil.example/track.png",
        ) as OtpParseResult.Success
        hotp.entry.use { e ->
            assertEquals(OtpType.HOTP, e.type)
            assertEquals(42L, e.hotpCounter)
        }

        // Close wipes secret bytes
        assertArrayEquals(ByteArray(20), custom.entry.secretBytes)
    }

    @Test
    fun otpAuthParser_rejectsInvalidInputsWithoutLeakingSecret() {
        val cases = listOf(
            "https://example.com?secret=ABCDEFGH" to OtpErrorCode.UNSUPPORTED_SCHEME,
            "steam://totp/user?secret=GEZDGNBVGY3TQOJQ" to OtpErrorCode.UNSUPPORTED_SCHEME,
            "otpauth://motp/user?secret=GEZDGNBVGY3TQOJQ" to OtpErrorCode.UNSUPPORTED_TYPE,
            "otpauth://totp/Example:user?issuer=Example" to OtpErrorCode.MISSING_SECRET,
            "otpauth://totp/Example:user?secret=INVALID!0189" to OtpErrorCode.INVALID_BASE32,
            "otpauth://totp/Example:user?secret=GEZDGNBV" to OtpErrorCode.SECRET_TOO_SHORT,
            "otpauth://totp/Example:user?secret=GEZDGNBVGY3TQOJQ&algorithm=MD5" to OtpErrorCode.UNSUPPORTED_ALGORITHM,
            "otpauth://totp/Example:user?secret=GEZDGNBVGY3TQOJQ&digits=7" to OtpErrorCode.UNSUPPORTED_DIGITS,
            "otpauth://totp/Example:user?secret=GEZDGNBVGY3TQOJQ&period=5" to OtpErrorCode.INVALID_PERIOD,
            "otpauth://totp/Example:user?secret=GEZDGNBVGY3TQOJQ&period=300" to OtpErrorCode.INVALID_PERIOD,
            "otpauth://hotp/Example:user?secret=GEZDGNBVGY3TQOJQ&counter=-1" to OtpErrorCode.INVALID_COUNTER,
            "otpauth://totp/Example:user?secret=" + "A".repeat(2100) to OtpErrorCode.URI_TOO_LONG,
        )
        cases.forEach { (uri, expected) ->
            val res = OtpAuthUriParser.parse(uri)
            assertTrue("Expected failure for $uri", res is OtpParseResult.Failure)
            val err = (res as OtpParseResult.Failure).error
            assertEquals("Error mismatch for $uri", expected, err)
            assertFalse(err.userMessage.contains("GEZDGNBV"))
            assertFalse(err.userMessage.contains("INVALID!"))
        }
    }

    @Test
    fun otpAuthParser_warnsOnConflictingIssuerPrefixAndParam() {
        val res = OtpAuthUriParser.parse(
            "otpauth://totp/PrefixCo:alice@example.com?secret=GEZDGNBVGY3TQOJQ&issuer=ParamCo",
        ) as OtpParseResult.Success
        res.entry.use { e ->
            assertEquals("ParamCo", e.issuer)
            assertTrue(e.warnings.any { it.contains("differs") })
        }
    }

    @Test
    fun migrationDecoder_handlesMultiFrameBatchDeduplicatesAndWipes() {
        val secret1 = "12345678901234567890".toByteArray(StandardCharsets.US_ASCII)
        val secret2 = "abcdefghij1234567890".toByteArray(StandardCharsets.US_ASCII)

        val uri0 = buildMigrationUri(
            entries = listOf(
                encodeOtpParam(secret1, "Alice", "Example", alg = 1, digits = 1, type = 2),
                encodeOtpParam(secret1, "Alice", "Example", alg = 1, digits = 1, type = 2), // duplicate!
            ),
            batchSize = 2,
            batchIndex = 0,
            batchId = 77,
        )
        val uri1 = buildMigrationUri(
            entries = listOf(
                encodeOtpParam(secret2, "Bob", "Corp", alg = 2, digits = 2, type = 1, counter = 7),
            ),
            batchSize = 2,
            batchIndex = 1,
            batchId = 77,
        )

        val f0 = (GoogleAuthMigrationDecoder.decodeFrame(uri0) as GoogleAuthMigrationDecoder.DecodeFrameResult.Success).frame
        val f1 = (GoogleAuthMigrationDecoder.decodeFrame(uri1) as GoogleAuthMigrationDecoder.DecodeFrameResult.Success).frame

        val assembler = GoogleAuthMigrationDecoder.BatchAssembler()
        assembler.use {
            assertEquals(null, it.addFrame(f0))
            assertFalse(it.isComplete())
            assertEquals(null, it.addFrame(f1))
            assertTrue(it.isComplete())
            assertEquals(2, it.entries().size)
            assertEquals(1, it.duplicateCount)
            assertEquals(OtpAlgorithm.SHA256, it.entries()[1].algorithm)
            assertEquals(8, it.entries()[1].digits)
            assertEquals(7L, it.entries()[1].hotpCounter)
        }
        // Buffers wiped on close
        assertArrayEquals(ByteArray(20), f0.entries[0].secretBytes)
        assertArrayEquals(ByteArray(20), f1.entries[0].secretBytes)
    }

    @Test
    fun migrationDecoder_rejectsMalformedOversizedDuplicateAndWrongBatch() {
        assertEquals(
            GoogleAuthMigrationDecoder.MigrationError.UNSUPPORTED_URI,
            (GoogleAuthMigrationDecoder.decodeFrame("otpauth://totp/a:b?secret=GEZDGNBVGY3TQOJQ") as GoogleAuthMigrationDecoder.DecodeFrameResult.Failure).error,
        )
        assertEquals(
            GoogleAuthMigrationDecoder.MigrationError.INVALID_BASE64,
            (GoogleAuthMigrationDecoder.decodeFrame("otpauth-migration://offline?data=!!!notbase64!!!") as GoogleAuthMigrationDecoder.DecodeFrameResult.Failure).error,
        )
        assertEquals(
            GoogleAuthMigrationDecoder.MigrationError.MALFORMED_PROTOBUF,
            (GoogleAuthMigrationDecoder.decodeFrame("otpauth-migration://offline?data=${Base64.getEncoder().encodeToString(byteArrayOf(0x0A, 0x7F))}") as GoogleAuthMigrationDecoder.DecodeFrameResult.Failure).error,
        )
        // Reject MD5 (alg = 4)
        val md5Uri = buildMigrationUri(
            entries = listOf(encodeOtpParam("1234567890".toByteArray(), "u", "i", alg = 4, digits = 1, type = 2)),
            batchSize = 1,
            batchIndex = 0,
            batchId = 1,
        )
        assertEquals(
            GoogleAuthMigrationDecoder.MigrationError.MALFORMED_PROTOBUF,
            (GoogleAuthMigrationDecoder.decodeFrame(md5Uri) as GoogleAuthMigrationDecoder.DecodeFrameResult.Failure).error,
        )
        // Reject > 20 accounts per frame
        val tooMany = (0..20).map { encodeOtpParam("1234567890".toByteArray(), "u$it", "i", alg = 1, digits = 1, type = 2) }
        val overUri = buildMigrationUri(tooMany, batchSize = 1, batchIndex = 0, batchId = 1)
        assertEquals(
            GoogleAuthMigrationDecoder.MigrationError.TOO_MANY_ACCOUNTS,
            (GoogleAuthMigrationDecoder.decodeFrame(overUri) as GoogleAuthMigrationDecoder.DecodeFrameResult.Failure).error,
        )
        // Reject duplicate frame & mismatched batch id
        val valid = buildMigrationUri(
            listOf(encodeOtpParam("1234567890".toByteArray(), "u", "i", alg = 1, digits = 1, type = 2)),
            batchSize = 2,
            batchIndex = 0,
            batchId = 10,
        )
        val wrongId = buildMigrationUri(
            listOf(encodeOtpParam("1234567890".toByteArray(), "u2", "i", alg = 1, digits = 1, type = 2)),
            batchSize = 2,
            batchIndex = 1,
            batchId = 99,
        )
        GoogleAuthMigrationDecoder.BatchAssembler().use { asm ->
            val fa = (GoogleAuthMigrationDecoder.decodeFrame(valid) as GoogleAuthMigrationDecoder.DecodeFrameResult.Success).frame
            val fb = (GoogleAuthMigrationDecoder.decodeFrame(valid) as GoogleAuthMigrationDecoder.DecodeFrameResult.Success).frame
            val fc = (GoogleAuthMigrationDecoder.decodeFrame(wrongId) as GoogleAuthMigrationDecoder.DecodeFrameResult.Success).frame
            assertEquals(null, asm.addFrame(fa))
            assertEquals(GoogleAuthMigrationDecoder.MigrationError.DUPLICATE_BATCH_FRAME, asm.addFrame(fb))
            assertEquals(GoogleAuthMigrationDecoder.MigrationError.BATCH_ID_MISMATCH, asm.addFrame(fc))
        }
    }

    private fun writeVarint(out: ByteArrayOutputStream, value: Long) {
        var v = value
        while ((v and 0x7FL.inv()) != 0L) {
            out.write(((v and 0x7FL) or 0x80L).toInt())
            v = v ushr 7
        }
        out.write((v and 0x7FL).toInt())
    }

    private fun writeBytesField(out: ByteArrayOutputStream, field: Int, bytes: ByteArray) {
        writeVarint(out, ((field shl 3) or 2).toLong())
        writeVarint(out, bytes.size.toLong())
        out.write(bytes)
    }

    private fun writeIntField(out: ByteArrayOutputStream, field: Int, value: Long) {
        writeVarint(out, ((field shl 3) or 0).toLong())
        writeVarint(out, value)
    }

    private fun encodeOtpParam(
        secret: ByteArray,
        name: String,
        issuer: String,
        alg: Int,
        digits: Int,
        type: Int,
        counter: Long = 0L,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        writeBytesField(out, 1, secret)
        writeBytesField(out, 2, name.toByteArray(StandardCharsets.UTF_8))
        writeBytesField(out, 3, issuer.toByteArray(StandardCharsets.UTF_8))
        writeIntField(out, 4, alg.toLong())
        writeIntField(out, 5, digits.toLong())
        writeIntField(out, 6, type.toLong())
        if (type == 1) writeIntField(out, 7, counter)
        return out.toByteArray()
    }

    private fun buildMigrationUri(
        entries: List<ByteArray>,
        batchSize: Int,
        batchIndex: Int,
        batchId: Int,
    ): String {
        val out = ByteArrayOutputStream()
        entries.forEach { writeBytesField(out, 1, it) }
        writeIntField(out, 2, 1)
        writeIntField(out, 3, batchSize.toLong())
        writeIntField(out, 4, batchIndex.toLong())
        writeIntField(out, 5, batchId.toLong())
        val b64 = Base64.getEncoder().encodeToString(out.toByteArray())
            .replace("+", "%2B")
            .replace("/", "%2F")
            .replace("=", "%3D")
        return "otpauth-migration://offline?data=$b64"
    }
}
