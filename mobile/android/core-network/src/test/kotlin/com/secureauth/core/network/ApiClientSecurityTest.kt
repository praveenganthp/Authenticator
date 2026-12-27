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
}
