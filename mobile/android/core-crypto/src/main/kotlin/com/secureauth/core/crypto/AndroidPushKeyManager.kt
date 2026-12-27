package com.secureauth.core.crypto

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import com.secureauth.core.security.KeySecurityLevel
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/**
 * Hardware-backed ECDSA P-256 (ES256) Push Auth signing key manager (ADR-004).
 *
 * Security properties:
 * - Private key NEVER leaves AndroidKeyStore (prefers StrongBox, falls back to TEE/software).
 * - Reports exact [KeyInfo.securityLevel] honestly via [KeySecurityLevel].
 * - Outputs IEEE P1363 64-byte raw ES256 signatures matching backend `verifyEs256Signature`.
 */
class AndroidPushKeyManager(
    private val context: Context,
    private val keyAlias: String = DEFAULT_KEY_ALIAS,
) {
    private val keyStore: KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    data class KeyMetadata(
        val publicKeySpkiBase64: String,
        val publicKeyFingerprintHex: String,
        val securityLevel: KeySecurityLevel,
    )

    fun hasKey(): Boolean = keyStore.containsAlias(keyAlias)

    fun ensureKey(): KeyMetadata {
        if (!hasKey()) {
            generateP256KeyPair()
        }
        val pubEncoded = keyStore.getCertificate(keyAlias).publicKey.encoded
        val fpHex = MessageDigest.getInstance("SHA-256").digest(pubEncoded)
            .joinToString("") { "%02x".format(it) }
        return KeyMetadata(
            publicKeySpkiBase64 = Base64.getEncoder().encodeToString(pubEncoded),
            publicKeyFingerprintHex = fpHex,
            securityLevel = resolveSecurityLevel(),
        )
    }

    fun deleteKey() {
        if (hasKey()) {
            keyStore.deleteEntry(keyAlias)
        }
    }

    /**
     * Signs canonical UTF-8 payload using ES256 and encodes as Base64URL IEEE P1363 (64 bytes).
     */
    fun signEs256P1363Base64Url(canonicalMessage: ByteArray): String {
        val privateKey = keyStore.getKey(keyAlias, null) as PrivateKey
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(privateKey)
        sig.update(canonicalMessage)
        val derBytes = sig.sign()
        val p1363 = PushSigningProtocol.derToP1363(derBytes)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(p1363)
    }

    private fun generateP256KeyPair() {
        val hasStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

        val builder = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)

        if (hasStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                builder.setIsStrongBoxBacked(true)
                generateWithSpec(builder.build())
                return
            } catch (_: Exception) {
                // Fall back to TEE-backed AndroidKeyStore if StrongBox refuses spec
                builder.setIsStrongBoxBacked(false)
            }
        }
        generateWithSpec(builder.build())
    }

    private fun generateWithSpec(spec: KeyGenParameterSpec) {
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
        kpg.initialize(spec)
        kpg.generateKeyPair()
    }

    private fun resolveSecurityLevel(): KeySecurityLevel {
        return try {
            val privateKey = keyStore.getKey(keyAlias, null) as PrivateKey
            val factory = KeyFactory.getInstance(privateKey.algorithm, ANDROID_KEYSTORE)
            val info = factory.getKeySpec(privateKey, KeyInfo::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> KeySecurityLevel.HARDWARE_SECURE_ELEMENT
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> KeySecurityLevel.HARDWARE_TEE
                    else -> KeySecurityLevel.SOFTWARE_FALLBACK
                }
            } else {
                @Suppress("DEPRECATION")
                if (info.isInsideSecureHardware) KeySecurityLevel.HARDWARE_TEE
                else KeySecurityLevel.SOFTWARE_FALLBACK
            }
        } catch (_: Exception) {
            KeySecurityLevel.SOFTWARE_FALLBACK
        }
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val DEFAULT_KEY_ALIAS = "secureauth_push_es256_v1"
    }
}
