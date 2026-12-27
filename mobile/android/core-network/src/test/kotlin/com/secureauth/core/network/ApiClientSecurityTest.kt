package com.secureauth.core.network

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class ApiClientSecurityTest {
    @Test
    fun acceptsValidHttpsBaseUrlAndTrimsTrailingSlash() {
        val client = SecureAuthApiClient("https://auth.example.com/")
        assertEquals("https://auth.example.com", client.baseUrl)
    }

    @Test
    fun rejectsCleartextHttpAndEmbeddedCredentials() {
        assertThrows(IllegalArgumentException::class.java) {
            SecureAuthApiClient("http://auth.example.com")
        }
        assertThrows(IllegalArgumentException::class.java) {
            SecureAuthApiClient("https://user:pass@auth.example.com")
        }
        assertThrows(IllegalArgumentException::class.java) {
            SecureAuthApiClient("https://auth.example.com?leak=1")
        }
        assertThrows(IllegalArgumentException::class.java) {
            SecureAuthApiClient("not-a-url")
        }
    }

    @Test
    fun parsesChallengeItemWithoutMatchNumber() {
        val sample = """{"challengeId":"cid-1","rpName":"Acme","actionLabel":"Sign in","nonceBase64Url":"abc","matchLength":2,"matchNumber":"42","issuedAtSeconds":1700000000}"""
        val res = SecureAuthApiClient.parseChallengeItem(sample) as ApiResult.Success
        assertEquals("cid-1", res.value.challengeId)
        assertEquals("Acme", res.value.rpName)
        assertEquals(2, res.value.matchLength)
        assertEquals(1700000000L, res.value.issuedAtSeconds)
    }
}
