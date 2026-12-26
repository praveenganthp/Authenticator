package com.secureauth.core.crypto

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import com.secureauth.core.security.KeySecurityLevel
import com.secureauth.core.security.ZeroableBytes
import java.security.KeyStore
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-backed Android Keystore wrapper for the local 256-bit vault DEK.
 *
 * Security behavior (Non-Negotiable Rule #1 & Hardware Honesty):
 * - Prefers StrongBox (`setIsStrongBoxBacked(true)`) when supported.
 * - Falls back cleanly to TEE/Software ONLY if StrongBox is absent/unavailable.
 * - Verifies ACTUAL backing via `KeyInfo.securityLevel` (API 31+) or `isInsideSecureHardware`.
 * - Never claims software-backed keys equal hardware-backed security.
 */
class AndroidKeystoreWrapper(
    private val context: Context,
    private val keyAlias: String = DEFAULT_KEY_ALIAS,
) {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val csprng = SecureRandom()

    fun getOrCreateVaultDek(): Pair<ByteArray, KeySecurityLevel> {
        val secretKey = getOrCreateMasterKey()
        val level = inspectActualSecurityLevel(secretKey)

        val wrappedB64 = prefs.getString(KEY_WRAPPED_DEK, null)
        val ivB64 = prefs.getString(KEY_WRAPPED_IV, null)
        if (wrappedB64 != null && ivB64 != null) {
            val wrapped = Base64.getDecoder().decode(wrappedB64)
            val iv = Base64.getDecoder().decode(ivB64)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
            cipher.updateAAD(AAD_VAULT_DEK)
            val dek = cipher.doFinal(wrapped)
            return dek to level
        }

        // First run: generate fresh 256-bit CSPRNG DEK and wrap inside AndroidKeyStore
        val dek = ByteArray(32).also { csprng.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secretKey)
        cipher.updateAAD(AAD_VAULT_DEK)
        val wrapped = cipher.doFinal(dek)
        val iv = cipher.iv

        prefs.edit()
            .putString(KEY_WRAPPED_DEK, Base64.getEncoder().encodeToString(wrapped))
            .putString(KEY_WRAPPED_IV, Base64.getEncoder().encodeToString(iv))
            .apply()

        ZeroableBytes.wipe(wrapped)
        return dek to level
    }

    fun inspectCurrentSecurityLevel(): KeySecurityLevel {
        val secretKey = getOrCreateMasterKey()
        return inspectActualSecurityLevel(secretKey)
    }

    fun destroyVaultKeyAndMetadata() {
        prefs.edit().clear().apply()
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (ks.containsAlias(keyAlias)) {
            ks.deleteEntry(keyAlias)
        }
    }

    private fun getOrCreateMasterKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (ks.containsAlias(keyAlias)) {
            val existing = ks.getKey(keyAlias, null) as? SecretKey
            if (existing != null) return existing
        }

        val useStrongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            AndroidHardwareCapabilityProbe(context).hasStrongBoxFeature()

        if (useStrongBox) {
            try {
                return generateKey(strongBox = true)
            } catch (_: StrongBoxUnavailableException) {
                // Fall back transparently to TEE/software keystore; exact level reported via KeyInfo.
            }
        }
        return generateKey(strongBox = false)
    }

    private fun generateKey(strongBox: Boolean): SecretKey {
        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)

        if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }
        keyGen.init(builder.build())
        return keyGen.generateKey()
    }

    private fun inspectActualSecurityLevel(secretKey: SecretKey): KeySecurityLevel {
        return try {
            val factory = SecretKeyFactory.getInstance(secretKey.algorithm, ANDROID_KEYSTORE)
            val info = factory.getKeySpec(secretKey, KeyInfo::class.java) as KeyInfo
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> KeySecurityLevel.HARDWARE_SECURE_ELEMENT
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> KeySecurityLevel.HARDWARE_TEE
                    else -> KeySecurityLevel.SOFTWARE_FALLBACK
                }
            } else {
                @Suppress("DEPRECATION")
                if (info.isInsideSecureHardware) KeySecurityLevel.HARDWARE_TEE else KeySecurityLevel.SOFTWARE_FALLBACK
            }
        } catch (_: Exception) {
            KeySecurityLevel.SOFTWARE_FALLBACK
        }
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val DEFAULT_KEY_ALIAS = "secureauth_local_vault_kek_v1"
        private const val PREFS_NAME = "secureauth_wrapped_dek"
        private const val KEY_WRAPPED_DEK = "wrapped_dek_b64"
        private const val KEY_WRAPPED_IV = "wrapped_iv_b64"
        private val AAD_VAULT_DEK = "secureauth/v1/local-vault-dek".toByteArray(Charsets.UTF_8)
    }
}
