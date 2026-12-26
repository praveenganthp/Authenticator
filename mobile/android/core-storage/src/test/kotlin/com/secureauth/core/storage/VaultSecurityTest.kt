package com.secureauth.core.storage

import com.secureauth.core.otp.OtpType
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Test
import java.nio.charset.StandardCharsets

class VaultSecurityTest {
    @Test
    fun aad_bindsAccountIdTypeAndTimestamp() {
        val a1 = String(VaultSecurityHelpers.buildSecretAad("id-1", OtpType.TOTP, 100L), StandardCharsets.UTF_8)
        val a2 = String(VaultSecurityHelpers.buildSecretAad("id-2", OtpType.TOTP, 100L), StandardCharsets.UTF_8)
        assertEquals("id-1|TOTP|100", a1)
        assertNotEquals(a1, a2)
    }

    @Test
    fun keyedFingerprint_differsAcrossVaultKeys() {
        val keyA = ByteArray(32) { 1 }
        val keyB = ByteArray(32) { 2 }
        val secret = "12345678901234567890".toByteArray(StandardCharsets.US_ASCII)
        val fpA = VaultSecurityHelpers.computeKeyedFingerprint(keyA, secret)
        val fpB = VaultSecurityHelpers.computeKeyedFingerprint(keyB, secret)
        assertNotEquals("Keyed HMAC fingerprint must isolate vaults", fpA, fpB)
    }

    @Test
    fun sanitizeHistoryLabel_redactsSecretPatterns() {
        val dirty = "otpauth://totp/Ex:u?secret=GEZDGNBVGY3TQOJQ"
        assertEquals("[REDACTED]", VaultSecurityHelpers.sanitizeHistoryLabel(dirty))
        val clean = VaultSecurityHelpers.sanitizeHistoryLabel("GitHub")
        assertEquals("GitHub", clean)
        assertFalse(VaultSecurityHelpers.sanitizeHistoryLabel("secret=ABCDEFG")!!.contains("ABCDEFG"))
    }
}
