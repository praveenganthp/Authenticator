package com.secureauth.core.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import javax.crypto.AEADBadTagException

class CryptoPrimitivesTest {
    @Test
    fun hkdfSha256_matchesRfc5869TestCase1() {
        val ikm = ByteArray(22) { 0x0B.toByte() }
        val salt = hexToBytes("000102030405060708090a0b0c")
        val info = hexToBytes("f0f1f2f3f4f5f6f7f8f9")
        val expectedOkm = hexToBytes(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        )
        val actual = HkdfSha256.derive(ikm, salt, info, outputLength = 42)
        assertArrayEquals(expectedOkm, actual)
    }

    @Test
    fun aesGcm_roundTripsAndDetectsBitFlipAndAadTamper() {
        val key = ByteArray(32) { (it + 1).toByte() }
        val plaintext = "top-secret-otp-seed".toByteArray(StandardCharsets.UTF_8)
        val aad = "acc-1|TOTP|1700000000".toByteArray(StandardCharsets.UTF_8)

        val sealed1 = AesGcmEnvelope.encrypt(key, plaintext, aad)
        val sealed2 = AesGcmEnvelope.encrypt(key, plaintext, aad)
        assertFalse("Fresh random nonce required on every encryption", sealed1.nonce.contentEquals(sealed2.nonce))
        assertArrayEquals(plaintext, AesGcmEnvelope.decrypt(key, sealed1.nonce, sealed1.ciphertext, aad))

        // Flip 1 bit in ciphertext -> MUST throw AEADBadTagException
        val corrupted = sealed1.ciphertext.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }
        var failed = false
        try {
            AesGcmEnvelope.decrypt(key, sealed1.nonce, corrupted, aad)
        } catch (_: AEADBadTagException) {
            failed = true
        }
        assertTrue("Tampered ciphertext must fail GCM tag", failed)

        // Wrong AAD (e.g. swapped row ID) -> MUST throw AEADBadTagException
        failed = false
        try {
            AesGcmEnvelope.decrypt(key, sealed1.nonce, sealed1.ciphertext, "acc-2|TOTP|1700000000".toByteArray())
        } catch (_: AEADBadTagException) {
            failed = true
        }
        assertTrue("Swapped AAD must fail GCM tag", failed)
    }

    @Test
    fun localBackupArchive_argon2idRoundTripWrongPassAndHeaderTamper() {
        // Use lighter memory in JVM unit test while preserving production defaults (64 MiB, t=3)
        val testParams = LocalBackupArchive.Argon2Params(memoryKiB = 8192, iterations = 1, parallelism = 1)
        val pass = "correct-horse-battery-staple".toCharArray()
        val payload = """[{"issuer":"Example","label":"alice"}]""".toByteArray(StandardCharsets.UTF_8)

        val archive = LocalBackupArchive.encryptArchive(pass, payload, testParams)
        assertTrue(archive.contains(""""kdf":"argon2id""""))
        assertFalse("Archive must never contain plaintext", archive.contains("Example"))

        assertArrayEquals(payload, LocalBackupArchive.decryptArchive(pass, archive))

        var failed = false
        try {
            LocalBackupArchive.decryptArchive("wrong-passphrase-12345".toCharArray(), archive)
        } catch (_: AEADBadTagException) {
            failed = true
        }
        assertTrue("Wrong passphrase must fail GCM verification", failed)

        // Tamper header parameter (m_kib) -> MUST break AAD verification
        val tampered = archive.replace(""""m_kib":8192""", """"m_kib":8193""")
        failed = false
        try {
            LocalBackupArchive.decryptArchive(pass, tampered)
        } catch (_: AEADBadTagException) {
            failed = true
        }
        assertTrue("Header tampering must fail AAD tag", failed)
    }

    private fun hexToBytes(hex: String): ByteArray {
        return ByteArray(hex.length / 2) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }
}
