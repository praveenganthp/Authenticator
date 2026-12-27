package com.secureauth.core.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec

class PushSigningProtocolTest {
    @Test
    fun derAndP1363RoundTripMatchesJvmEcdsaSignature() {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val kp = kpg.generateKeyPair()

        val msg = PushSigningProtocol.buildChallengeCanonicalMessage(
            tenantId = "11111111-1111-4111-8111-111111111111",
            appId = "22222222-2222-4222-8222-222222222222",
            challengeId = "33333333-3333-4333-8333-333333333333",
            deviceId = "44444444-4444-4444-8444-444444444444",
            kid = "55555555-5555-4555-8555-555555555555",
            nonceBase64Url = "abc_nonce",
            decision = "APPROVE",
            matchNumber = "73",
            serverIssuedAtSeconds = 1700000000L,
            clientSignedAtSeconds = 1700000005L,
        )
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(kp.private)
        signer.update(msg)
        val der = signer.sign()

        val p1363 = PushSigningProtocol.derToP1363(der)
        assertEquals(64, p1363.size)
        val rebuiltDer = PushSigningProtocol.p1363ToDer(p1363)
        assertArrayEquals(p1363, PushSigningProtocol.derToP1363(rebuiltDer))

        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(kp.public)
        verifier.update(msg)
        assertTrue(verifier.verify(rebuiltDer))
    }

    @Test
    fun canonicalDenyOmitsMatchNumberAndRejectsMalformedDer() {
        val deny = String(
            PushSigningProtocol.buildChallengeCanonicalMessage(
                tenantId = "t",
                appId = "a",
                challengeId = "c",
                deviceId = "d",
                kid = "k",
                nonceBase64Url = "n",
                decision = "DENY",
                matchNumber = "99",
                serverIssuedAtSeconds = 1L,
                clientSignedAtSeconds = 2L,
            ),
            StandardCharsets.UTF_8,
        )
        assertTrue(deny.contains("match_number=\n"))
        assertThrows(IllegalArgumentException::class.java) {
            PushSigningProtocol.derToP1363(byteArrayOf(0x31, 0x02, 0x00, 0x00))
        }
        assertThrows(IllegalArgumentException::class.java) {
            PushSigningProtocol.p1363ToDer(ByteArray(63))
        }
    }
}
