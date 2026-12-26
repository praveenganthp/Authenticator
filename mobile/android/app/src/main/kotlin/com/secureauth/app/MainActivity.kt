package com.secureauth.app

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import com.secureauth.core.crypto.AndroidHardwareCapabilityProbe
import com.secureauth.core.designsystem.SecureAuthTheme
import com.secureauth.core.security.RedactingLogger

class MainActivity : ComponentActivity() {
    private val logger = RedactingLogger(
        sink = { _, _, _ ->
            // Phase 2 foundation: zero runtime secret logging sink; release builds emit no Logcat secrets.
        },
        debugEnabled = false,
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Prevent screenshots, screen recording, and sensitive recents snapshots (MASVS-PLATFORM).
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )

        enableEdgeToEdge()
        val capabilityProbe = AndroidHardwareCapabilityProbe(applicationContext)
        val securityLevel = capabilityProbe.reportedKeySecurityLevel()
        logger.i("MainActivity", "Initialized SecureAuth shell (phase=2)")

        setContent {
            val systemDark = isSystemInDarkTheme()
            var darkThemeOverride by remember { mutableStateOf<Boolean?>(null) }
            val useDarkTheme = darkThemeOverride ?: systemDark

            SecureAuthTheme(darkTheme = useDarkTheme) {
                SecureAuthAppShell(
                    hardwareSecurityLabel = securityLevel.displayLabel,
                    isHardwareBacked = securityLevel.isHardwareBacked,
                    isDarkTheme = useDarkTheme,
                    onToggleTheme = { darkThemeOverride = !useDarkTheme },
                )
            }
        }
    }
}
