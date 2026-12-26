package com.secureauth.app

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.DarkMode
import androidx.compose.material.icons.filled.LightMode
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.secureauth.core.designsystem.MonogramAvatar
import com.secureauth.core.designsystem.OtpCodeTextStyle
import com.secureauth.core.designsystem.SectionCard
import com.secureauth.core.designsystem.StatusBadge
import com.secureauth.core.otp.AccountCategory

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SecureAuthAppShell(
    hardwareSecurityLabel: String,
    isHardwareBacked: Boolean,
    isDarkTheme: Boolean,
    onToggleTheme: () -> Unit,
) {
    val backStack = remember { mutableStateListOf(SecureAuthRoute.WELCOME) }
    val currentRoute = backStack.last()

    fun navigateTo(route: SecureAuthRoute) {
        if (backStack.lastOrNull() != route) {
            backStack.add(route)
        }
    }

    fun navigateBack() {
        if (backStack.size > 1) {
            backStack.removeAt(backStack.lastIndex)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(currentRoute.title) },
                navigationIcon = {
                    if (backStack.size > 1) {
                        IconButton(onClick = ::navigateBack) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                                contentDescription = "Back",
                            )
                        }
                    }
                },
                actions = {
                    IconButton(onClick = onToggleTheme) {
                        Icon(
                            imageVector = if (isDarkTheme) Icons.Default.LightMode else Icons.Default.DarkMode,
                            contentDescription = if (isDarkTheme) "Switch to light theme" else "Switch to dark theme",
                        )
                    }
                },
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(horizontal = 16.dp),
        ) {
            when (currentRoute) {
                SecureAuthRoute.WELCOME -> WelcomeScreen(
                    onGetStarted = { navigateTo(SecureAuthRoute.ONBOARDING) },
                    onOpenDashboard = { navigateTo(SecureAuthRoute.OTP_DASHBOARD) },
                )
                SecureAuthRoute.ONBOARDING -> OnboardingScreen(
                    onContinue = { navigateTo(SecureAuthRoute.OTP_DASHBOARD) },
                )
                SecureAuthRoute.OTP_DASHBOARD -> DashboardShellScreen(
                    onNavigate = ::navigateTo,
                )
                SecureAuthRoute.SECURITY_SETTINGS -> SecuritySettingsShellScreen(
                    hardwareSecurityLabel = hardwareSecurityLabel,
                    isHardwareBacked = isHardwareBacked,
                )
                SecureAuthRoute.ABOUT_DOCS -> AboutShellScreen()
                else -> PlaceholderDetailScreen(route = currentRoute)
            }
        }
    }
}

@Composable
private fun WelcomeScreen(
    onGetStarted: () -> Unit,
    onOpenDashboard: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(vertical = 24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Icon(
            imageVector = Icons.Default.Security,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.primary,
            modifier = Modifier.height(48.dp),
        )
        Text(
            text = "SecureAuth",
            style = MaterialTheme.typography.headlineMedium,
        )
        Text(
            text = "Independent, privacy-first universal authenticator. Standard TOTP/HOTP codes stay strictly offline on your device. No ads, no tracking, and cloud backup is disabled by default.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        StatusBadge(text = "Phase 2 Foundation • Pre-release (not certified)")
        Spacer(modifier = Modifier.weight(1f))
        Button(
            onClick = onGetStarted,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp),
        ) {
            Text("Get Started")
        }
        OutlinedButton(
            onClick = onOpenDashboard,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp),
        ) {
            Text("Explore All 15 Screens")
        }
    }
}

@Composable
private fun OnboardingScreen(
    onContinue: () -> Unit,
) {
    LazyColumn(
        verticalArrangement = Arrangement.spacedBy(12.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        item {
            SectionCard {
                Text("1. Offline Universal OTP", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Standard third-party TOTP/HOTP accounts work 100% offline. Secrets never leave your device.",
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        }
        item {
            SectionCard {
                Text("2. Optional Integrated Push Auth", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Push approval with number matching applies only to services explicitly integrating SecureAuth.",
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        }
        item {
            SectionCard {
                Text("3. Cloud Backup Off by Default", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Local-only mode is active by default. Opt-in E2EE backup arrives in Phase 5.",
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        }
        item {
            Button(
                onClick = onContinue,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp)
                    .padding(vertical = 8.dp),
            ) {
                Text("Continue to Dashboard")
            }
        }
    }
}

@Composable
private fun DashboardShellScreen(
    onNavigate: (SecureAuthRoute) -> Unit,
) {
    val secondaryRoutes = SecureAuthRoute.entries.filter {
        it != SecureAuthRoute.WELCOME && it != SecureAuthRoute.ONBOARDING && it != SecureAuthRoute.OTP_DASHBOARD
    }
    LazyColumn(
        verticalArrangement = Arrangement.spacedBy(12.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        item {
            SectionCard {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    MonogramAvatar(label = "SecureAuth")
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Offline OTP Engine", style = MaterialTheme.typography.titleMedium)
                        Text(
                            "Scheduled for Phase 3 (RFC 4226 / RFC 6238)",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                Text(
                    text = "--- ---",
                    style = OtpCodeTextStyle,
                    color = MaterialTheme.colorScheme.primary,
                )
                Text(
                    text = "Categories ready: ${AccountCategory.entries.joinToString(" • ") { it.displayName }}",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        item {
            Text(
                text = "Screen Navigation Shell (15 Required Screens)",
                style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.padding(top = 8.dp),
            )
        }
        items(secondaryRoutes) { route ->
            SectionCard(
                modifier = Modifier
                    .heightIn(min = 48.dp)
                    .clickable { onNavigate(route) },
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(route.title, style = MaterialTheme.typography.titleMedium)
                        Text(
                            route.subtitle,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    StatusBadge(text = route.phaseLabel)
                }
            }
        }
        item { Spacer(modifier = Modifier.height(16.dp)) }
    }
}

@Composable
private fun SecuritySettingsShellScreen(
    hardwareSecurityLabel: String,
    isHardwareBacked: Boolean,
) {
    LazyColumn(
        verticalArrangement = Arrangement.spacedBy(12.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        item {
            SectionCard {
                Text("Key Storage Capability (Diagnostic)", style = MaterialTheme.typography.titleMedium)
                Text(hardwareSecurityLabel, style = MaterialTheme.typography.bodyMedium)
                StatusBadge(
                    text = if (isHardwareBacked) "Hardware feature detected" else "Software fallback",
                )
                Text(
                    "Note: Phase 4 verifies exact backing using KeyInfo.securityLevel after key creation. Software-backed keys are never represented as hardware-backed.",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        item {
            SectionCard {
                Text("Active Phase 2 Protections", style = MaterialTheme.typography.titleMedium)
                Text("• FLAG_SECURE enabled (blocks screenshots & recents previews)", style = MaterialTheme.typography.bodyMedium)
                Text("• allowBackup=false & dataExtractionRules exclude vault data", style = MaterialTheme.typography.bodyMedium)
                Text("• Cleartext traffic forbidden; system CAs only", style = MaterialTheme.typography.bodyMedium)
                Text("• filterTouchesWhenObscured=true on MainActivity", style = MaterialTheme.typography.bodyMedium)
                Text("• Zero ad SDKs, zero analytics SDKs, zero INTERNET permission yet", style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}

@Composable
private fun AboutShellScreen() {
    LazyColumn(
        verticalArrangement = Arrangement.spacedBy(12.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        item {
            SectionCard {
                Text("SecureAuth v0.2.0-phase2", style = MaterialTheme.typography.titleLarge)
                Text("Licensed under the MIT License.", style = MaterialTheme.typography.bodyMedium)
                Text(
                    "Honest Certification Notice: SecureAuth currently holds NO third-party certifications (FIPS 140-3, FIDO Alliance, Common Criteria, ISO/IEC 27001). Standard TOTP is NOT phishing-resistant (capped at NIST SP 800-63B-4 AAL2).",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        item {
            SectionCard {
                Text("Target Standards", style = MaterialTheme.typography.titleMedium)
                Text("RFC 4226 • RFC 6238 • RFC 4648 • RFC 5869 • RFC 9106 • NIST SP 800-63B-4 • OWASP MASVS v2.1.0 • OWASP ASVS v5.0", style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}

@Composable
private fun PlaceholderDetailScreen(route: SecureAuthRoute) {
    Column(
        verticalArrangement = Arrangement.spacedBy(12.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        SectionCard {
            StatusBadge(text = route.phaseLabel)
            Text(route.title, style = MaterialTheme.typography.titleLarge)
            Text(route.subtitle, style = MaterialTheme.typography.bodyMedium)
            Text(
                "This screen shell is wired in Phase 2. Cryptographic/storage/backend logic will be implemented in its scheduled phase without skipping security tests.",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
