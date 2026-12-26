package com.secureauth.core.network

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkIsolationTest {
    @Test
    fun pushChallengeSummary_doesNotExposeMatchNumberField() {
        val fieldNames = PushChallengeSummary::class.java.declaredFields.map { it.name.lowercase() }
        assertFalse("PushChallengeSummary must NEVER contain matchNumber!", fieldNames.any { it.contains("matchnumber") })
        assertTrue(fieldNames.contains("matchlength"))
    }

    @Test
    fun networkModule_hasNoOtpSecretTypesOnClasspath() {
        val otpClassAvailable = try {
            Class.forName("com.secureauth.core.otp.OtpAccountMetadata")
            true
        } catch (_: ClassNotFoundException) {
            false
        }
        assertFalse("ADR-005 violation: :core-otp must NOT be on :core-network classpath", otpClassAvailable)
    }
}
