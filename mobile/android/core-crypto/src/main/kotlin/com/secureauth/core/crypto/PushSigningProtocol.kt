package com.secureauth.core.crypto

import java.nio.charset.StandardCharsets

/**
 * Push Authentication ES256 canonical signing format & DER <-> IEEE P1363 converter (ADR-004).
 * Matches backend `src/common/crypto-utils.ts` byte-for-byte.
 */
object PushSigningProtocol {
    fun buildEnrollmentPopMessage(
        tokenHashHex: String,
        publicKeyFingerprintHex: String,
        timestampSeconds: Long,
    ): ByteArray = listOf(
        "SECUREAUTH-ENROLL-V1",
        "token_hash=$tokenHashHex",
        "pub_fp=$publicKeyFingerprintHex",
        "ts=$timestampSeconds",
    ).joinToString("\n").toByteArray(StandardCharsets.UTF_8)

    fun buildChallengeCanonicalMessage(
        tenantId: String,
        appId: String,
        challengeId: String,
        deviceId: String,
        kid: String,
        nonceBase64Url: String,
        decision: String,
        matchNumber: String,
        serverIssuedAtSeconds: Long,
        clientSignedAtSeconds: Long,
    ): ByteArray {
        val boundMatch = if (decision == "APPROVE") matchNumber else ""
        return listOf(
            "SECUREAUTH-PUSH-V1",
            "tenant_id=$tenantId",
            "app_id=$appId",
            "challenge_id=$challengeId",
            "device_id=$deviceId",
            "kid=$kid",
            "nonce=$nonceBase64Url",
            "decision=$decision",
            "match_number=$boundMatch",
            "server_issued_at=$serverIssuedAtSeconds",
            "client_signed_at=$clientSignedAtSeconds",
        ).joinToString("\n").toByteArray(StandardCharsets.UTF_8)
    }

    /**
     * Converts ASN.1 DER ECDSA P-256 signature (produced by Android Keystore / Java Signature)
     * into fixed 64-byte IEEE P1363 (`r || s`) format for ES256 interoperability.
     */
    fun derToP1363(der: ByteArray): ByteArray {
        var offset = 0
        require(der.size >= 8 && der[offset++].toInt() == 0x30) {
            "Invalid ASN.1 DER ECDSA signature: missing SEQUENCE tag"
        }
        val seqLenByte = der[offset++].toInt() and 0xFF
        val seqLen = if ((seqLenByte and 0x80) == 0) {
            seqLenByte
        } else {
            val numBytes = seqLenByte and 0x7F
            require(numBytes == 1 && offset < der.size) { "Invalid ASN.1 DER length" }
            der[offset++].toInt() and 0xFF
        }
        require(offset + seqLen == der.size) { "Invalid ASN.1 DER signature length mismatch" }

        fun readCoord(): ByteArray {
            require(offset < der.size && der[offset++].toInt() == 0x02) { "Missing INTEGER tag" }
            require(offset < der.size) { "Truncated INTEGER length" }
            val len = der[offset++].toInt() and 0xFF
            require(len in 1..33 && offset + len <= der.size) { "Invalid P-256 integer length" }
            var start = offset
            var count = len
            offset += len
            require((der[start].toInt() and 0x80) == 0) { "Negative DER integer" }
            if (count > 1 && der[start].toInt() == 0 && (der[start + 1].toInt() and 0x80) == 0) {
                throw IllegalArgumentException("Non-minimal DER integer padding")
            }
            if (count == 33) {
                require(der[start].toInt() == 0) { "Coordinate exceeds 32 bytes" }
                start += 1
                count = 32
            }
            val out = ByteArray(32)
            System.arraycopy(der, start, out, 32 - count, count)
            return out
        }

        val r = readCoord()
        val s = readCoord()
        require(offset == der.size) { "Trailing bytes in DER signature" }
        return r + s
    }

    /**
     * Converts fixed 64-byte IEEE P1363 ES256 signature back to ASN.1 DER.
     */
    fun p1363ToDer(p1363: ByteArray): ByteArray {
        require(p1363.size == 64) { "IEEE P1363 ES256 signature must be 64 bytes" }
        fun encodeCoord(raw: ByteArray): ByteArray {
            var start = 0
            while (start < raw.size - 1 && raw[start].toInt() == 0) start++
            val slice = raw.copyOfRange(start, raw.size)
            val prefixed = if ((slice[0].toInt() and 0x80) != 0) byteArrayOf(0x00) + slice else slice
            return byteArrayOf(0x02, prefixed.size.toByte()) + prefixed
        }
        val rDer = encodeCoord(p1363.copyOfRange(0, 32))
        val sDer = encodeCoord(p1363.copyOfRange(32, 64))
        return byteArrayOf(0x30, (rDer.size + sDer.size).toByte()) + rDer + sDer
    }
}
