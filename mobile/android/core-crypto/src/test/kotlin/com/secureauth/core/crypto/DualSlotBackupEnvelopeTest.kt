package com.secureauth.core.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import javax.crypto.AEADBadTagException

class DualSlotBackupEnvelopeTest {
    private val testParams = LocalBackupArchive.Argon2Params(memoryKiB = 8192, iterations = 1, parallelism = 1)

    @Test
    fun dualSlot_restoresViaPassphraseAndRecoveryKey_andHidesPlaintext() {
        val pass = "strong-unique-passphrase-2026".toCharArray()
        val payload = """[{"issuer":"GitHub","secret_b64":"AAA="}]""".toByteArray(StandardCharsets.UTF_8)

        val created = DualSlotBackupEnvelope.createInitialBackup(pass, payload, testParams)
        assertEquals(1, created.revision)
        assertFalse(created.envelopeJson.contains("GitHub"))
        assertTrue(created.recoveryKeyFormatted.contains("-"))

        val r1 = DualSlotBackupEnvelope.restoreWithPassphrase(pass, created.envelopeJson)
        assertArrayEquals(payload, r1.plaintextUtf8)
        assertEquals(created.backupId, r1.backupId)

        val r2 = DualSlotBackupEnvelope.restoreWithRecoveryKey(created.recoveryKeyFormatted, created.envelopeJson)
        assertArrayEquals(payload, r2.plaintextUtf8)
    }

    @Test
    fun recoveryKey_rejectsTypoViaChecksum() {
        val created = DualSlotBackupEnvelope.createInitialBackup("strong-unique-passphrase-2026".toCharArray(), byteArrayOf(1, 2, 3), testParams)
        val flipped = created.recoveryKeyFormatted.let {
            val first = if (it[0] == 'A') 'B' else 'A'
            first + it.substring(1)
        }
        var failed = false
        try {
            DualSlotBackupEnvelope.restoreWithRecoveryKey(flipped, created.envelopeJson)
        } catch (e: IllegalArgumentException) {
            failed = e.message?.contains("checksum") == true
        }
        assertTrue("Typo in Recovery Key must fail checksum", failed)
    }

    @Test
    fun rotation_invalidatesOldRecoveryKey_andHeaderTamperFailsAad() {
        val pass = "strong-unique-passphrase-2026".toCharArray()
        val payload = "vault-v1".toByteArray(StandardCharsets.UTF_8)
        val v1 = DualSlotBackupEnvelope.createInitialBackup(pass, payload, testParams)
        val v2 = DualSlotBackupEnvelope.rotateVaultMasterKey(pass, "vault-v2".toByteArray(), v1.backupId, 2, testParams)

        assertNotEquals(v1.recoveryKeyFormatted, v2.recoveryKeyFormatted)
        assertEquals(2, v2.revision)
        assertArrayEquals("vault-v2".toByteArray(), DualSlotBackupEnvelope.restoreWithRecoveryKey(v2.recoveryKeyFormatted, v2.envelopeJson).plaintextUtf8)

        var oldFailed = false
        try {
            DualSlotBackupEnvelope.restoreWithRecoveryKey(v1.recoveryKeyFormatted, v2.envelopeJson)
        } catch (_: AEADBadTagException) {
            oldFailed = true
        }
        assertTrue("Old recovery key must NOT decrypt rotated VMK", oldFailed)

        val tamperedRev = v2.envelopeJson.replace(""""revision":2""", """"revision":1""")
        var aadFailed = false
        try {
            DualSlotBackupEnvelope.restoreWithPassphrase(pass, tamperedRev)
        } catch (_: AEADBadTagException) {
            aadFailed = true
        }
        assertTrue("Revision tamper must fail AAD check", aadFailed)
    }

    @Test
    fun padding_roundsToFourKiBBuckets() {
        val p1 = DualSlotBackupEnvelope.padPlaintext(ByteArray(10))
        val p2 = DualSlotBackupEnvelope.padPlaintext(ByteArray(200))
        assertEquals(DualSlotBackupEnvelope.PADDING_BUCKET_BYTES, p1.size)
        assertEquals(DualSlotBackupEnvelope.PADDING_BUCKET_BYTES, p2.size)
        assertArrayEquals(ByteArray(200), DualSlotBackupEnvelope.unpadPlaintext(p2))
    }
}
