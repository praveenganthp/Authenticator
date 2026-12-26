package com.secureauth.app

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.core.splashscreen.SplashScreen.Companion.installSplashScreen
import androidx.core.view.WindowCompat
import androidx.fragment.app.FragmentActivity
import com.secureauth.core.designsystem.AmbientBlueBackdrop
import com.secureauth.core.designsystem.GradientPillButton
import com.secureauth.core.designsystem.SecureAuthTheme
import com.secureauth.core.security.RedactingLogger
import com.secureauth.core.storage.SqlCipherLocalVault

class MainActivity : FragmentActivity() {
    private val logger = RedactingLogger(
        sink = { _, _, _ -> /* Zero runtime secret logging sink */ },
        debugEnabled = false,
    )

    private lateinit var vaultController: VaultController
    private var isUnlockedState = mutableStateOf(false)
    private var lockMessageState = mutableStateOf<String?>(null)
    private var showSplashState = mutableStateOf(true)
    private var lastBackgroundedEpochMs: Long = 0L

    override fun onCreate(savedInstanceState: Bundle?) {
        installSplashScreen()
        super.onCreate(savedInstanceState)

        // Block screenshots, screen recording, and sensitive recents snapshots (MASVS-PLATFORM).
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )

        enableEdgeToEdge()
        val vault = SqlCipherLocalVault(applicationContext)
        vaultController = VaultController(vault)
        vaultController.unlockAndLoad()

        isUnlockedState.value = !vaultController.biometricLockEnabled
        logger.i("MainActivity", "Initialized SecureAuth")

        setContent {
            // Default to signature Obsidian-Blue Dark theme (user can toggle to crisp Light mode anytime)
            var darkTheme by remember { mutableStateOf(true) }
            val showSplash = showSplashState.value
            val unlocked = isUnlockedState.value
            val lockError = lockMessageState.value

            SecureAuthTheme(darkTheme = darkTheme) {
                // Keep system status bar & navigation bar icons crisp white in dark mode, dark in light mode
                SideEffect {
                    val controller = WindowCompat.getInsetsController(window, window.decorView)
                    controller.isAppearanceLightStatusBars = !darkTheme && !showSplash
                    controller.isAppearanceLightNavigationBars = !darkTheme && !showSplash
                }
                AnimatedContent(
                    targetState = when {
                        showSplash -> "splash"
                        !unlocked -> "locked"
                        else -> "app"
                    },
                    transitionSpec = { fadeIn(tween(260)) togetherWith fadeOut(tween(220)) },
                    label = "rootTransition",
                ) { state ->
                    when (state) {
                        "splash" -> SecureAuthSplashScreen(
                            onFinished = {
                                showSplashState.value = false
                                if (!isUnlockedState.value) {
                                    promptBiometricUnlock()
                                }
                            },
                        )
                        "locked" -> AmbientBlueBackdrop {
                            Column(
                                modifier = Modifier.fillMaxSize().padding(28.dp),
                                verticalArrangement = Arrangement.spacedBy(18.dp, Alignment.CenterVertically),
                                horizontalAlignment = Alignment.CenterHorizontally,
                            ) {
                                Image(
                                    painter = painterResource(id = R.drawable.ic_launcher_adaptive),
                                    contentDescription = "SecureAuth logo",
                                    contentScale = ContentScale.Crop,
                                    modifier = Modifier
                                        .size(84.dp)
                                        .clip(RoundedCornerShape(24.dp)),
                                )
                                Text("SecureAuth Locked", style = MaterialTheme.typography.headlineMedium, color = MaterialTheme.colorScheme.onBackground)
                                Text(
                                    "Verify with biometrics or your device PIN to unlock your encrypted codes.",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                lockError?.let {
                                    Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium)
                                }
                                GradientPillButton(
                                    text = "Unlock Vault",
                                    leadingIcon = Icons.Rounded.LockOpen,
                                    onClick = ::promptBiometricUnlock,
                                )
                            }
                        }
                        else -> SecureAuthAppShell(
                            controller = vaultController,
                            isDarkTheme = darkTheme,
                            onToggleTheme = { darkTheme = !darkTheme },
                        )
                    }
                }
            }
        }
    }

    override fun onStop() {
        super.onStop()
        lastBackgroundedEpochMs = System.currentTimeMillis()
        if (vaultController.biometricLockEnabled && vaultController.autoLockSeconds == 0) {
            isUnlockedState.value = false
            vaultController.lockSession()
        }
    }

    override fun onStart() {
        super.onStart()
        if (!showSplashState.value && vaultController.biometricLockEnabled && lastBackgroundedEpochMs > 0L) {
            val elapsedSec = (System.currentTimeMillis() - lastBackgroundedEpochMs) / 1000L
            if (elapsedSec >= vaultController.autoLockSeconds) {
                isUnlockedState.value = false
                vaultController.lockSession()
                promptBiometricUnlock()
            }
        }
    }

    private fun promptBiometricUnlock() {
        val authenticators = BiometricManager.Authenticators.BIOMETRIC_STRONG or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL
        val canAuth = BiometricManager.from(this).canAuthenticate(authenticators)
        if (canAuth != BiometricManager.BIOMETRIC_SUCCESS) {
            vaultController.unlockAndLoad()
            isUnlockedState.value = true
            lockMessageState.value = null
            return
        }

        val executor = ContextCompat.getMainExecutor(this)
        val prompt = BiometricPrompt(
            this,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    vaultController.unlockAndLoad()
                    isUnlockedState.value = true
                    lockMessageState.value = null
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    lockMessageState.value = "Authentication cancelled. Tap Unlock to try again."
                }
            },
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock SecureAuth")
            .setSubtitle("Verify your identity to access your verification codes")
            .setAllowedAuthenticators(authenticators)
            .build()
        prompt.authenticate(info)
    }
}
