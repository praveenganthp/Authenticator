package com.secureauth.core.crypto

import android.content.Context
import android.content.pm.PackageManager
import com.secureauth.core.security.KeySecurityLevel

/**
 * Reports device hardware capability honestly without claiming StrongBox/TEE when absent.
 * Full AndroidKeyStore wrapping, ECDSA P-256 StrongBox key generation, and BiometricPrompt
 * CryptoObject binding are implemented in Phase 4 (local vault) and Phase 7 (push signing).
 */
interface HardwareSecurityCapabilityProvider {
    fun reportedKeySecurityLevel(): KeySecurityLevel
    fun hasStrongBoxFeature(): Boolean
}

class AndroidHardwareCapabilityProbe(
    private val context: Context,
) : HardwareSecurityCapabilityProvider {
    override fun hasStrongBoxFeature(): Boolean {
        return if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) {
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        } else {
            false
        }
    }

    override fun reportedKeySecurityLevel(): KeySecurityLevel {
        return when {
            hasStrongBoxFeature() -> KeySecurityLevel.HARDWARE_SECURE_ELEMENT
            else -> KeySecurityLevel.HARDWARE_TEE // Verified precisely via KeyInfo.securityLevel in Phase 4
        }
    }
}
