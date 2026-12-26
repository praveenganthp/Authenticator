package com.secureauth.core.otp

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class OtpModelsTest {
    @Test
    fun accountCategories_containAllSevenRequiredCategories() {
        val names = AccountCategory.entries.map { it.displayName }.toSet()
        assertEquals(
            setOf("Personal", "Work", "Finance", "Developer", "Social", "Education", "Other"),
            names,
        )
    }

    @Test
    fun errorCodes_neverLeakSecretKeywords() {
        OtpErrorCode.entries.forEach { code ->
            assertFalse(code.userMessage.contains("otpauth://"))
            assertFalse(code.userMessage.contains("secret="))
        }
    }
}
