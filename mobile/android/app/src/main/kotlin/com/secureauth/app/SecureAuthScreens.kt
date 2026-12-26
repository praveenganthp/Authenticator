package com.secureauth.app

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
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
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DarkMode
import androidx.compose.material.icons.filled.LightMode
import androidx.compose.material.icons.filled.Refresh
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
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.secureauth.core.designsystem.MonogramAvatar
import com.secureauth.core.designsystem.OtpCodeTextStyle
import com.secureauth.core.designsystem.SectionCard
import com.secureauth.core.designsystem.StatusBadge
import com.secureauth.core.otp.AccountCategory
import com.secureauth.core.otp.OtpGenerator
import com.secureauth.core.otp.OtpType
import kotlinx.coroutines.delay

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SecureAuthAppShell(
    hardwareSecurityLabel: String,
    isHardwareBacked: Boolean,
    isDarkTheme: Boolean,
    onToggleTheme: () -> Unit,
) {
    val backStack = remember { mutableStateListOf(SecureAuthRoute.WELCOME) }
    val store = remember { SessionOtpStore() }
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
                SecureAuthRoute.OTP_DASHBOARD -> DashboardScreen(
                    store = store,
                    onNavigate = ::navigateTo,
                )
                SecureAuthRoute.QR_SCANNER -> QrScannerScreen(
                    store = store,
                    onSaved = { navigateBack() },
                )
                SecureAuthRoute.MANUAL_ENTRY -> ManualEntryScreen(
                    store = store,
                    onSaved = { navigateBack() },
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
        Text("SecureAuth", style = MaterialTheme.typography.headlineMedium)
        Text(
            "Independent, privacy-first universal authenticator. Standard TOTP/HOTP codes stay strictly offline on your device. No ads, no tracking, and cloud backup is disabled by default.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        StatusBadge(text = "Phase 3 Offline OTP • Pre-release (not certified)")
        Spacer(modifier = Modifier.weight(1f))
        Button(onClick = onGetStarted, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
            Text("Get Started")
        }
        OutlinedButton(onClick = onOpenDashboard, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
            Text("Open Authenticator Dashboard")
        }
    }
}

@Composable
private fun OnboardingScreen(onContinue: () -> Unit) {
    LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.fillMaxSize()) {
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
                    "Local-only mode is active by default. Persistent encrypted storage arrives in Phase 4; optional E2EE backup in Phase 5.",
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        }
        item {
            Button(
                onClick = onContinue,
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).padding(vertical = 8.dp),
            ) {
                Text("Continue to Dashboard")
            }
        }
    }
}

@Composable
private fun DashboardScreen(
    store: SessionOtpStore,
    onNavigate: (SecureAuthRoute) -> Unit,
) {
    val context = LocalContext.current
    var nowEpochSeconds by remember { mutableLongStateOf(System.currentTimeMillis() / 1000L) }
    val hotpCooldownUntil = remember { mutableStateMapOf<String, Long>() }
    var copiedNotice by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(Unit) {
        while (true) {
            delay(1000L)
            nowEpochSeconds = System.currentTimeMillis() / 1000L
        }
    }

    fun copySensitiveOtp(code: String) {
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("OTP Code", code)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        clipboard.setPrimaryClip(clip)
        copiedNotice = "Code copied (marked sensitive)."
    }

    val secondaryRoutes = SecureAuthRoute.entries.filter {
        it != SecureAuthRoute.WELCOME && it != SecureAuthRoute.ONBOARDING && it != SecureAuthRoute.OTP_DASHBOARD
    }

    LazyColumn(
        verticalArrangement = Arrangement.spacedBy(12.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                Button(
                    onClick = { onNavigate(SecureAuthRoute.QR_SCANNER) },
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Text("Scan QR")
                }
                OutlinedButton(
                    onClick = { onNavigate(SecureAuthRoute.MANUAL_ENTRY) },
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                ) {
                    Text("Add Manually")
                }
            }
        }

        item {
            StatusBadge(text = "In-memory session vault — SQLCipher persistence in Phase 4")
        }

        copiedNotice?.let { notice ->
            item {
                Text(notice, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
            }
        }

        if (store.accounts.isEmpty()) {
            item {
                SectionCard {
                    Text("No accounts added yet", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "Scan a standard otpauth:// QR code, import a Google Authenticator migration QR, or add an account manually. Everything runs 100% offline.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        "Categories ready: ${AccountCategory.entries.joinToString(" • ") { it.displayName }}",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        } else {
            items(store.accounts, key = { it.id }) { account ->
                val rawCode = store.generateCurrentCode(account.id, nowEpochSeconds) ?: "------"
                val formatted = OtpGenerator.formatCodeForDisplay(rawCode)
                val remaining = if (account.type == OtpType.TOTP) {
                    OtpGenerator.remainingSeconds(nowEpochSeconds, account.periodSeconds)
                } else 0
                val expiringSoon = account.type == OtpType.TOTP && remaining <= 5
                val inCooldown = (hotpCooldownUntil[account.id] ?: 0L) > nowEpochSeconds

                SectionCard(
                    modifier = Modifier.clickable { copySensitiveOtp(rawCode) },
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        MonogramAvatar(label = account.displayName)
                        Column(modifier = Modifier.weight(1f)) {
                            Text(account.displayName, style = MaterialTheme.typography.titleMedium)
                            Text(
                                "${account.accountLabel} • ${account.category.displayName}",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        if (account.type == OtpType.TOTP) {
                            StatusBadge(text = "${remaining}s")
                        } else {
                            IconButton(
                                enabled = !inCooldown,
                                onClick = {
                                    store.advanceHotpAndGenerate(account.id)
                                    hotpCooldownUntil[account.id] = nowEpochSeconds + 2L
                                },
                            ) {
                                Icon(Icons.Default.Refresh, contentDescription = "Generate next HOTP code")
                            }
                        }
                        IconButton(onClick = { copySensitiveOtp(rawCode) }) {
                            Icon(Icons.Default.ContentCopy, contentDescription = "Copy OTP")
                        }
                    }
                    Text(
                        text = formatted,
                        style = OtpCodeTextStyle,
                        color = if (expiringSoon) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
                    )
                }
            }
        }

        item {
            Text(
                text = "All 15 Screens",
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
    LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.fillMaxSize()) {
        item {
            SectionCard {
                Text("Key Storage Capability (Diagnostic)", style = MaterialTheme.typography.titleMedium)
                Text(hardwareSecurityLabel, style = MaterialTheme.typography.bodyMedium)
                StatusBadge(text = if (isHardwareBacked) "Hardware feature detected" else "Software fallback")
                Text(
                    "Note: Phase 4 verifies exact backing using KeyInfo.securityLevel after key creation. Software-backed keys are never represented as hardware-backed.",
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        item {
            SectionCard {
                Text("Active Phase 3 Protections", style = MaterialTheme.typography.titleMedium)
                Text("• FLAG_SECURE enabled (blocks screenshots & recents previews)", style = MaterialTheme.typography.bodyMedium)
                Text("• allowBackup=false & dataExtractionRules exclude vault data", style = MaterialTheme.typography.bodyMedium)
                Text("• Zero INTERNET permission (100% offline OTP & QR decoding)", style = MaterialTheme.typography.bodyMedium)
                Text("• Clipboard marked EXTRA_IS_SENSITIVE on Android 13+", style = MaterialTheme.typography.bodyMedium)
                Text("• Zero ad SDKs, zero analytics SDKs, zero remote favicons", style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
}

@Composable
private fun AboutShellScreen() {
    LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.fillMaxSize()) {
        item {
            SectionCard {
                Text("SecureAuth v0.3.0-phase3", style = MaterialTheme.typography.titleLarge)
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
                Text(
                    "RFC 4226 • RFC 6238 • RFC 4648 • RFC 5869 • RFC 9106 • NIST SP 800-63B-4 • OWASP MASVS v2.1.0 • OWASP ASVS v5.0",
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        }
    }
}

@Composable
private fun PlaceholderDetailScreen(route: SecureAuthRoute) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.fillMaxSize()) {
        SectionCard {
            StatusBadge(text = route.phaseLabel)
            Text(route.title, style = MaterialTheme.typography.titleLarge)
            Text(route.subtitle, style = MaterialTheme.typography.bodyMedium)
            Text(
                "This screen shell is wired for its scheduled phase and will be implemented sequentially with security tests.",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}
