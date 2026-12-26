package com.secureauth.app

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.ArrowForward
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.Devices
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Keyboard
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.SwapVert
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.secureauth.core.designsystem.AmbientBlueBackdrop
import com.secureauth.core.designsystem.AnimatedCopyIconButton
import com.secureauth.core.designsystem.AnimatedCounterText
import com.secureauth.core.designsystem.AnimatedOtpCode
import com.secureauth.core.designsystem.CountdownRing
import com.secureauth.core.designsystem.GlassCircleIconButton
import com.secureauth.core.designsystem.GradientPillButton
import com.secureauth.core.designsystem.LocalSecureAuthColors
import com.secureauth.core.designsystem.MonogramAvatar
import com.secureauth.core.designsystem.SectionCard
import com.secureauth.core.designsystem.SectionHeading
import com.secureauth.core.designsystem.SettingsNavigationRow
import com.secureauth.core.designsystem.StatusBadge
import com.secureauth.core.designsystem.rememberReduceMotion
import com.secureauth.core.otp.AccountCategory
import com.secureauth.core.otp.OtpGenerator
import com.secureauth.core.otp.OtpType
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SecureAuthAppShell(
    controller: VaultController,
    isDarkTheme: Boolean,
    onToggleTheme: () -> Unit,
) {
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }
    val reduceMotion = rememberReduceMotion()
    val extra = LocalSecureAuthColors.current

    val startRoute = remember {
        if (controller.onboardingCompleted) SecureAuthRoute.OTP_DASHBOARD else SecureAuthRoute.WELCOME
    }
    val backStack = remember { mutableStateListOf(startRoute) }
    val currentRoute = backStack.last()
    var fabExpanded by remember { mutableStateOf(false) }

    val topLevelTabs = listOf(
        Triple(SecureAuthRoute.OTP_DASHBOARD, "Codes", Icons.Rounded.Key),
        Triple(SecureAuthRoute.ACCOUNT_MANAGEMENT, "Manage", Icons.Rounded.SwapVert),
        Triple(SecureAuthRoute.SETTINGS_HUB, "Settings", Icons.Rounded.Settings),
    )
    val showBottomBar = topLevelTabs.any { it.first == currentRoute }

    fun navigateTo(route: SecureAuthRoute) {
        fabExpanded = false
        if (topLevelTabs.any { it.first == route }) {
            backStack.clear()
            backStack.add(route)
        } else if (backStack.lastOrNull() != route) {
            backStack.add(route)
        }
    }

    fun navigateBack() {
        if (backStack.size > 1) backStack.removeAt(backStack.lastIndex)
    }

    fun showMessage(msg: String) {
        scope.launch {
            snackbarHostState.currentSnackbarData?.dismiss()
            snackbarHostState.showSnackbar(msg)
        }
    }

    fun copySensitiveOtp(code: String) {
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("Verification code", code)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        clipboard.setPrimaryClip(clip)
        haptic.performHapticFeedback(HapticFeedbackType.LongPress)
        val ttl = controller.clipboardTtlSeconds
        showMessage("Code copied • auto-clears in ${ttl}s")
        scope.launch {
            delay(ttl * 1000L)
            val current = clipboard.primaryClip?.getItemAt(0)?.text?.toString()
            if (current == code) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    clipboard.clearPrimaryClip()
                } else {
                    clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
                }
            }
        }
    }

    AmbientBlueBackdrop {
        Scaffold(
            containerColor = Color.Transparent,
            contentColor = MaterialTheme.colorScheme.onBackground,
            snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
            topBar = {
                if (currentRoute != SecureAuthRoute.WELCOME) {
                    TopAppBar(
                        colors = TopAppBarDefaults.topAppBarColors(
                            containerColor = Color.Transparent,
                            titleContentColor = MaterialTheme.colorScheme.onBackground,
                        ),
                        title = {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = currentRoute.title,
                                    style = MaterialTheme.typography.titleLarge,
                                    modifier = Modifier.semantics { heading() },
                                )
                                if (currentRoute == SecureAuthRoute.OTP_DASHBOARD) {
                                    Icon(
                                        imageVector = Icons.Rounded.Lock,
                                        contentDescription = "Offline encrypted vault",
                                        tint = MaterialTheme.colorScheme.primary,
                                        modifier = Modifier.size(16.dp),
                                    )
                                }
                            }
                        },
                        navigationIcon = {
                            if (!showBottomBar && backStack.size > 1) {
                                GlassCircleIconButton(
                                    icon = Icons.AutoMirrored.Rounded.ArrowBack,
                                    contentDescription = "Go back",
                                    onClick = ::navigateBack,
                                    modifier = Modifier.padding(start = 10.dp, end = 6.dp),
                                )
                            }
                        },
                        actions = {
                            GlassCircleIconButton(
                                icon = if (isDarkTheme) Icons.Rounded.LightMode else Icons.Rounded.DarkMode,
                                contentDescription = if (isDarkTheme) "Switch to light theme" else "Switch to dark theme",
                                onClick = onToggleTheme,
                                modifier = Modifier.padding(end = 12.dp),
                            )
                        },
                    )
                }
            },
            bottomBar = {
                if (showBottomBar) {
                    NavigationBar(
                        containerColor = MaterialTheme.colorScheme.surface.copy(alpha = if (extra.isDark) 0.94f else 0.98f),
                        tonalElevation = 0.dp,
                    ) {
                        topLevelTabs.forEach { (route, label, icon) ->
                            NavigationBarItem(
                                selected = currentRoute == route,
                                onClick = { navigateTo(route) },
                                icon = { Icon(icon, contentDescription = null) },
                                label = { Text(label) },
                            )
                        }
                    }
                }
            },
            floatingActionButton = {
                if (currentRoute == SecureAuthRoute.OTP_DASHBOARD) {
                    Column(
                        horizontalAlignment = Alignment.End,
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        AnimatedVisibility(
                            visible = fabExpanded,
                            enter = if (reduceMotion) fadeIn(tween(0)) else fadeIn(tween(180)) + expandVertically(),
                            exit = if (reduceMotion) fadeOut(tween(0)) else fadeOut(tween(140)) + shrinkVertically(),
                        ) {
                            Column(
                                horizontalAlignment = Alignment.End,
                                verticalArrangement = Arrangement.spacedBy(10.dp),
                            ) {
                                ExtendedFloatingActionButton(
                                    onClick = { navigateTo(SecureAuthRoute.MANUAL_ENTRY) },
                                    icon = { Icon(Icons.Rounded.Keyboard, contentDescription = null) },
                                    text = { Text("Enter setup key") },
                                    containerColor = MaterialTheme.colorScheme.surfaceVariant,
                                    contentColor = MaterialTheme.colorScheme.onSurface,
                                )
                                ExtendedFloatingActionButton(
                                    onClick = { navigateTo(SecureAuthRoute.QR_SCANNER) },
                                    icon = { Icon(Icons.Rounded.QrCodeScanner, contentDescription = null) },
                                    text = { Text("Scan QR code") },
                                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                                    contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                                )
                            }
                        }
                        FloatingActionButton(
                            onClick = {
                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                fabExpanded = !fabExpanded
                            },
                            containerColor = extra.buttonGradientStart,
                            contentColor = Color.White,
                            shape = CircleShape,
                        ) {
                            Icon(
                                imageVector = if (fabExpanded) Icons.Rounded.Close else Icons.Rounded.Add,
                                contentDescription = if (fabExpanded) "Close add menu" else "Add account",
                            )
                        }
                    }
                }
            },
        ) { innerPadding ->
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
                    .padding(horizontal = 16.dp),
            ) {
                AnimatedContent(
                    targetState = currentRoute,
                    transitionSpec = {
                        if (reduceMotion) {
                            fadeIn(tween(0)) togetherWith fadeOut(tween(0))
                        } else {
                            (fadeIn(tween(200)) + slideInHorizontally { it / 12 }) togetherWith
                                (fadeOut(tween(140)) + slideOutHorizontally { -it / 16 })
                        }
                    },
                    label = "routeTransition",
                ) { route ->
                    when (route) {
                        SecureAuthRoute.WELCOME -> WelcomeScreen(
                            onGetStarted = { navigateTo(SecureAuthRoute.ONBOARDING) },
                            onSkipToDashboard = {
                                controller.markOnboardingCompleted()
                                navigateTo(SecureAuthRoute.OTP_DASHBOARD)
                            },
                        )
                        SecureAuthRoute.ONBOARDING -> OnboardingScreen(
                            onFinish = {
                                controller.markOnboardingCompleted()
                                navigateTo(SecureAuthRoute.OTP_DASHBOARD)
                            },
                        )
                        SecureAuthRoute.OTP_DASHBOARD -> DashboardScreen(
                            controller = controller,
                            onCopyOtp = ::copySensitiveOtp,
                            onScanQr = { navigateTo(SecureAuthRoute.QR_SCANNER) },
                            onManualEntry = { navigateTo(SecureAuthRoute.MANUAL_ENTRY) },
                            onOpenDetails = { id ->
                                controller.selectedAccountId = id
                                navigateTo(SecureAuthRoute.ACCOUNT_DETAILS)
                            },
                        )
                        SecureAuthRoute.QR_SCANNER -> QrScannerScreen(
                            store = controller,
                            onSaved = {
                                showMessage("Account saved securely offline")
                                navigateBack()
                            },
                        )
                        SecureAuthRoute.MANUAL_ENTRY -> ManualEntryScreen(
                            store = controller,
                            onSaved = {
                                showMessage("Account saved securely offline")
                                navigateBack()
                            },
                        )
                        SecureAuthRoute.ACCOUNT_DETAILS -> AccountDetailsScreen(
                            controller = controller,
                            onDeletedOrBack = { navigateBack() },
                            onCopyOtp = ::copySensitiveOtp,
                        )
                        SecureAuthRoute.ACCOUNT_MANAGEMENT -> AccountManagementScreen(controller = controller)
                        SecureAuthRoute.SETTINGS_HUB -> SettingsHubScreen(
                            controller = controller,
                            onNavigate = ::navigateTo,
                        )
                        SecureAuthRoute.SECURITY_SETTINGS -> SecuritySettingsScreen(controller = controller)
                        SecureAuthRoute.PRIVACY_SETTINGS -> PrivacySettingsScreen(
                            controller = controller,
                            onMessage = ::showMessage,
                        )
                        SecureAuthRoute.AUTH_HISTORY -> AuthHistoryScreen(controller = controller)
                        SecureAuthRoute.BACKUP_RECOVERY -> UpcomingFeatureScreen(
                            icon = Icons.Rounded.CloudOff,
                            title = "Encrypted Cloud Sync",
                            description = "Cloud backup is OFF by default. Optional zero-knowledge end-to-end encrypted sync (Argon2id + AES-256-GCM + 256-bit Recovery Key) is planned in a future release. You can export an encrypted local .sabak backup today in Privacy & Backup.",
                        )
                        SecureAuthRoute.REGISTERED_DEVICES -> UpcomingFeatureScreen(
                            icon = Icons.Rounded.Devices,
                            title = "Connected Devices & Push Auth",
                            description = "Hardware-backed push authentication with number matching applies only to services that explicitly integrate SecureAuth. This device currently operates in standalone offline mode.",
                        )
                        SecureAuthRoute.ABOUT_DOCS -> AboutScreen()
                    }
                }
            }
        }
    }
}

@Composable
private fun WelcomeScreen(
    onGetStarted: () -> Unit,
    onSkipToDashboard: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(vertical = 32.dp),
        verticalArrangement = Arrangement.SpaceBetween,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Spacer(modifier = Modifier.height(12.dp))
        Column(
            verticalArrangement = Arrangement.spacedBy(16.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Image(
                painter = painterResource(id = R.drawable.ic_launcher_adaptive),
                contentDescription = "SecureAuth logo",
                contentScale = ContentScale.Crop,
                modifier = Modifier
                    .size(116.dp)
                    .clip(RoundedCornerShape(30.dp))
                    .border(1.5.dp, Color(0x4460A5FA), RoundedCornerShape(30.dp)),
            )
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "Protect Every Account\nPrivately & Offline",
                style = MaterialTheme.typography.headlineLarge,
                color = MaterialTheme.colorScheme.onBackground,
                textAlign = androidx.compose.ui.text.style.TextAlign.Center,
            )
            Text(
                text = "Universal TOTP & HOTP codes encrypted on your device. No ads, no tracking, no account required.",
                style = MaterialTheme.typography.bodyLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = androidx.compose.ui.text.style.TextAlign.Center,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                StatusBadge(text = "Zero tracking")
                StatusBadge(text = "Local-first")
            }
        }
        Column(
            verticalArrangement = Arrangement.spacedBy(12.dp),
            modifier = Modifier.fillMaxWidth(),
        ) {
            GradientPillButton(
                text = "Get Started",
                trailingIcon = Icons.AutoMirrored.Rounded.ArrowForward,
                onClick = onGetStarted,
            )
            OutlinedButton(
                onClick = onSkipToDashboard,
                modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp),
                shape = RoundedCornerShape(999.dp),
            ) {
                Text("Skip Intro", style = MaterialTheme.typography.labelLarge)
            }
        }
    }
}

@Composable
private fun OnboardingScreen(onFinish: () -> Unit) {
    LazyColumn(
        verticalArrangement = Arrangement.spacedBy(14.dp),
        contentPadding = PaddingValues(vertical = 12.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        item {
            SectionCard {
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.VerifiedUser, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Text("Standard TOTP & HOTP", style = MaterialTheme.typography.titleMedium)
                }
                Text(
                    "Works with Google, GitHub, Microsoft, AWS, Discord, Cloudflare, banking apps, and any standard otpauth:// service.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        item {
            SectionCard {
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.Lock, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Text("Double-Layer Local Encryption", style = MaterialTheme.typography.titleMedium)
                }
                Text(
                    "Your accounts are protected with SQLCipher and AES-256-GCM under Android Keystore. Enable biometric lock anytime in Settings.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        item {
            SectionCard {
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.CloudOff, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Text("No Cloud Required", style = MaterialTheme.typography.titleMedium)
                }
                Text(
                    "SecureAuth does not request internet access. Export a passphrase-protected .sabak backup file locally whenever you choose.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        item {
            Spacer(modifier = Modifier.height(10.dp))
            GradientPillButton(
                text = "Start Using SecureAuth",
                trailingIcon = Icons.AutoMirrored.Rounded.ArrowForward,
                onClick = onFinish,
            )
        }
    }
}

@Composable
private fun DashboardScreen(
    controller: VaultController,
    onCopyOtp: (String) -> Unit,
    onScanQr: () -> Unit,
    onManualEntry: () -> Unit,
    onOpenDetails: (String) -> Unit,
) {
    val haptic = LocalHapticFeedback.current
    val extra = LocalSecureAuthColors.current
    val scope = rememberCoroutineScope()
    var nowEpochMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    val nowEpochSeconds = nowEpochMs / 1000L
    var searchQuery by remember { mutableStateOf("") }
    var selectedCategory by remember { mutableStateOf<AccountCategory?>(null) }
    val hotpCooldownUntil = remember { mutableStateMapOf<String, Long>() }
    val revealedIds = remember { mutableStateMapOf<String, Long>() }
    val copiedAccountId = remember { mutableStateOf<String?>(null) }

    // Smooth sub-second frame clock for liquid-smooth CountdownRing sweep (OTP SQLCipher reads cached per step!)
    LaunchedEffect(Unit) {
        while (true) {
            nowEpochMs = System.currentTimeMillis()
            delay(50L)
        }
    }

    val filtered = controller.accounts.filter { acc ->
        val matchesCategory = selectedCategory == null || acc.category == selectedCategory
        val q = searchQuery.trim().lowercase()
        val matchesQuery = q.isEmpty() ||
            acc.displayName.lowercase().contains(q) ||
            acc.issuer.lowercase().contains(q) ||
            acc.accountLabel.lowercase().contains(q) ||
            acc.category.displayName.lowercase().contains(q)
        matchesCategory && matchesQuery
    }

    LazyColumn(
        verticalArrangement = Arrangement.spacedBy(12.dp),
        contentPadding = PaddingValues(top = 6.dp, bottom = 96.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        controller.vaultError?.let { err ->
            item {
                SectionCard {
                    Text(
                        text = err,
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                    )
                }
            }
        }

        if (controller.accounts.isNotEmpty()) {
            item {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    placeholder = { Text("Search accounts") },
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                    trailingIcon = {
                        if (searchQuery.isNotEmpty()) {
                            IconButton(onClick = { searchQuery = "" }) {
                                Icon(Icons.Rounded.Close, contentDescription = "Clear search")
                            }
                        }
                    },
                    singleLine = true,
                    shape = RoundedCornerShape(999.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedContainerColor = MaterialTheme.colorScheme.surface,
                        unfocusedContainerColor = MaterialTheme.colorScheme.surface,
                        unfocusedBorderColor = extra.cardBorder,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            item {
                LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    item {
                        FilterChip(
                            selected = selectedCategory == null,
                            onClick = { selectedCategory = null },
                            label = { Text("All") },
                        )
                    }
                    items(AccountCategory.entries) { cat ->
                        FilterChip(
                            selected = selectedCategory == cat,
                            onClick = { selectedCategory = if (selectedCategory == cat) null else cat },
                            label = { Text(cat.displayName) },
                        )
                    }
                }
            }
        }

        if (filtered.isEmpty()) {
            item {
                Spacer(modifier = Modifier.height(28.dp))
                SectionCard {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                        modifier = Modifier.fillMaxWidth().padding(vertical = 18.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .size(64.dp)
                                .clip(CircleShape)
                                .background(extra.iconWellBg)
                                .border(1.dp, extra.iconWellBorder, CircleShape),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(
                                imageVector = if (controller.accounts.isEmpty()) Icons.Rounded.QrCodeScanner else Icons.Rounded.Search,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(30.dp),
                            )
                        }
                        Text(
                            text = if (controller.accounts.isEmpty()) "Add your first account" else "No matching accounts",
                            style = MaterialTheme.typography.titleLarge,
                        )
                        Text(
                            text = if (controller.accounts.isEmpty()) {
                                "Scan a QR code from any supported service or enter a setup key manually. Works completely offline."
                            } else {
                                "Try a different search term or clear the category filter."
                            },
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = androidx.compose.ui.text.style.TextAlign.Center,
                        )
                        if (controller.accounts.isEmpty()) {
                            Spacer(modifier = Modifier.height(4.dp))
                            GradientPillButton(
                                text = "Scan QR Code",
                                leadingIcon = Icons.Rounded.QrCodeScanner,
                                onClick = onScanQr,
                            )
                            OutlinedButton(
                                onClick = onManualEntry,
                                modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp),
                                shape = RoundedCornerShape(999.dp),
                            ) {
                                Text("Enter Setup Key")
                            }
                        }
                    }
                }
            }
        } else {
            items(filtered, key = { it.id }) { account ->
                val isConcealed = controller.concealedOtpMode && (revealedIds[account.id] ?: 0L) <= nowEpochSeconds
                val timeStepKey = if (account.type == OtpType.TOTP) nowEpochSeconds / account.periodSeconds.toLong() else account.hotpCounter
                val rawCode = remember(account.id, timeStepKey, isConcealed) {
                    if (isConcealed) "" else (controller.generateCurrentCode(account.id, nowEpochSeconds) ?: "------")
                }
                val formatted = if (isConcealed) "••• •••" else OtpGenerator.formatCodeForDisplay(rawCode)
                val periodMs = account.periodSeconds.toLong().coerceAtLeast(1L) * 1000L
                val remainingMs = if (account.type == OtpType.TOTP) periodMs - (nowEpochMs % periodMs) else 0L
                val remaining = if (account.type == OtpType.TOTP) ((remainingMs + 999L) / 1000L).toInt().coerceIn(1, account.periodSeconds) else 0
                val progressFraction = if (account.type == OtpType.TOTP) remainingMs.toFloat() / periodMs.toFloat() else 0f
                val expiringSoon = !isConcealed && account.type == OtpType.TOTP && remaining <= 5
                val inCooldown = (hotpCooldownUntil[account.id] ?: 0L) > nowEpochSeconds
                val isCopied = copiedAccountId.value == account.id

                val a11yDescription = if (isConcealed) {
                    "${account.displayName}, ${account.accountLabel}. Code hidden. Double tap to reveal."
                } else if (account.type == OtpType.TOTP) {
                    "${account.displayName}, ${account.accountLabel}. Code ${rawCode.toCharArray().joinToString(" ")}. Expires in $remaining seconds. Tap for details."
                } else {
                    "${account.displayName}, ${account.accountLabel}. Counter code ${rawCode.toCharArray().joinToString(" ")}. Tap for details."
                }

                SectionCard(
                    modifier = Modifier
                        .animateItem()
                        .animateContentSize()
                        .clickable {
                            if (isConcealed) {
                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                revealedIds[account.id] = nowEpochSeconds + 10L
                            } else {
                                onOpenDetails(account.id)
                            }
                        }
                        .semantics { contentDescription = a11yDescription },
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        MonogramAvatar(label = account.displayName)
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = account.displayName,
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                            )
                            Text(
                                text = account.accountLabel,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        if (account.type == OtpType.TOTP) {
                            CountdownRing(
                                remainingSeconds = remaining,
                                progressFraction = progressFraction,
                            )
                        } else {
                            IconButton(
                                enabled = !inCooldown,
                                onClick = {
                                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    controller.advanceHotpAndGenerate(account.id)
                                    hotpCooldownUntil[account.id] = nowEpochSeconds + 2L
                                },
                            ) {
                                Icon(Icons.Rounded.Refresh, contentDescription = "Generate next HOTP code")
                            }
                        }
                    }

                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        AnimatedOtpCode(formattedCode = formatted, isExpiringSoon = expiringSoon)
                        if (isConcealed) {
                            IconButton(
                                onClick = {
                                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    revealedIds[account.id] = nowEpochSeconds + 10L
                                },
                            ) {
                                Icon(Icons.Rounded.Visibility, contentDescription = "Reveal code")
                            }
                        } else {
                            AnimatedCopyIconButton(
                                copied = isCopied,
                                contentDescription = "Copy verification code",
                                onClick = {
                                    onCopyOtp(rawCode)
                                    copiedAccountId.value = account.id
                                    scope.launch {
                                        delay(1600L)
                                        if (copiedAccountId.value == account.id) copiedAccountId.value = null
                                    }
                                },
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsHubScreen(
    controller: VaultController,
    onNavigate: (SecureAuthRoute) -> Unit,
) {
    LazyColumn(
        verticalArrangement = Arrangement.spacedBy(12.dp),
        contentPadding = PaddingValues(top = 6.dp, bottom = 28.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        item {
            SectionCard {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    Image(
                        painter = painterResource(id = R.drawable.ic_launcher_adaptive),
                        contentDescription = null,
                        contentScale = ContentScale.Crop,
                        modifier = Modifier
                            .size(52.dp)
                            .clip(RoundedCornerShape(14.dp)),
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Local Encrypted Vault", style = MaterialTheme.typography.titleMedium)
                        AnimatedCounterText(
                            count = controller.accounts.size,
                            suffix = " account(s) • Offline mode",
                        )
                    }
                }
            }
        }
        item { SectionHeading("Security & Privacy") }
        item {
            SectionCard(padding = 0.dp) {
                SettingsNavigationRow(
                    icon = Icons.Rounded.Lock,
                    title = "Security",
                    subtitle = "App lock, concealed codes, clipboard, key backing",
                    badge = if (controller.biometricLockEnabled) "Locked" else null,
                    showDivider = true,
                    onClick = { onNavigate(SecureAuthRoute.SECURITY_SETTINGS) },
                )
                SettingsNavigationRow(
                    icon = Icons.Rounded.Shield,
                    title = "Privacy & Backup",
                    subtitle = "Encrypted .sabak export, history retention, wipe",
                    showDivider = true,
                    onClick = { onNavigate(SecureAuthRoute.PRIVACY_SETTINGS) },
                )
                SettingsNavigationRow(
                    icon = Icons.Rounded.History,
                    title = "Activity History",
                    subtitle = "Local audit timeline (no codes recorded)",
                    onClick = { onNavigate(SecureAuthRoute.AUTH_HISTORY) },
                )
            }
        }
        item { SectionHeading("Optional Services") }
        item {
            SectionCard(padding = 0.dp) {
                SettingsNavigationRow(
                    icon = Icons.Rounded.CloudOff,
                    title = "Cloud Sync",
                    subtitle = "End-to-end encrypted (off by default)",
                    badge = "Planned",
                    showDivider = true,
                    onClick = { onNavigate(SecureAuthRoute.BACKUP_RECOVERY) },
                )
                SettingsNavigationRow(
                    icon = Icons.Rounded.Devices,
                    title = "Connected Devices",
                    subtitle = "Push authentication for integrated apps",
                    badge = "Planned",
                    onClick = { onNavigate(SecureAuthRoute.REGISTERED_DEVICES) },
                )
            }
        }
        item { SectionHeading("Information") }
        item {
            SectionCard(padding = 0.dp) {
                SettingsNavigationRow(
                    icon = Icons.Rounded.Info,
                    title = "About SecureAuth",
                    subtitle = "Version 0.6.0, standards & MIT license",
                    onClick = { onNavigate(SecureAuthRoute.ABOUT_DOCS) },
                )
            }
        }
    }
}

@Composable
private fun UpcomingFeatureScreen(
    icon: ImageVector,
    title: String,
    description: String,
) {
    val extra = LocalSecureAuthColors.current
    Column(
        verticalArrangement = Arrangement.spacedBy(12.dp),
        modifier = Modifier.fillMaxSize().padding(top = 12.dp),
    ) {
        SectionCard {
            Box(
                modifier = Modifier
                    .size(54.dp)
                    .clip(CircleShape)
                    .background(extra.iconWellBg)
                    .border(1.dp, extra.iconWellBorder, CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
            }
            Text(title, style = MaterialTheme.typography.titleLarge)
            Text(description, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            StatusBadge(text = "Not yet enabled")
        }
    }
}

@Composable
private fun AboutScreen() {
    LazyColumn(
        verticalArrangement = Arrangement.spacedBy(12.dp),
        contentPadding = PaddingValues(vertical = 8.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        item {
            SectionCard {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(14.dp),
                ) {
                    Image(
                        painter = painterResource(id = R.drawable.ic_launcher_adaptive),
                        contentDescription = "SecureAuth logo",
                        contentScale = ContentScale.Crop,
                        modifier = Modifier
                            .size(56.dp)
                            .clip(RoundedCornerShape(16.dp)),
                    )
                    Column {
                        Text("SecureAuth", style = MaterialTheme.typography.titleLarge)
                        Text("Version 0.6.0 • MIT License", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
                Text(
                    "An independent, open-standards authenticator designed to work completely offline with zero ads or tracking.",
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
        }
        item {
            SectionCard {
                Text("Security & Standards Transparency", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Built on RFC 4226, RFC 6238, RFC 4648, RFC 5869, and Argon2id (RFC 9106). SecureAuth currently holds no third-party certifications (FIPS 140-3, FIDO Alliance, Common Criteria, ISO/IEC 27001). Standard TOTP is not phishing-resistant.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}
