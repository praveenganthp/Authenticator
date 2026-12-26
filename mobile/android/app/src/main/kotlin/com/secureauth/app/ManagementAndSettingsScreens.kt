package com.secureauth.app

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ArrowDownward
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.secureauth.core.crypto.LocalBackupArchive
import com.secureauth.core.designsystem.AnimatedCounterText
import com.secureauth.core.designsystem.AnimatedOtpCode
import com.secureauth.core.designsystem.CountdownRing
import com.secureauth.core.designsystem.GradientPillButton
import com.secureauth.core.designsystem.OtpCodeLargeTextStyle
import com.secureauth.core.designsystem.SectionCard
import com.secureauth.core.designsystem.SectionHeading
import com.secureauth.core.designsystem.StatusBadge
import com.secureauth.core.otp.AccountCategory
import com.secureauth.core.otp.OtpGenerator
import com.secureauth.core.otp.OtpType
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AccountDetailsScreen(
    controller: VaultController,
    onDeletedOrBack: () -> Unit,
    onCopyOtp: (String) -> Unit,
) {
    val account = controller.accounts.firstOrNull { it.id == controller.selectedAccountId }
    if (account == null) {
        SectionCard {
            Text("No account selected", style = MaterialTheme.typography.titleMedium)
            Text("Select an account from your Codes list to view details.", style = MaterialTheme.typography.bodyMedium)
        }
        return
    }

    var nowEpochMs by remember { mutableLongStateOf(System.currentTimeMillis()) }
    val nowEpoch = nowEpochMs / 1000L
    var renameText by remember(account.id) { mutableStateOf(account.displayName) }
    var category by remember(account.id) { mutableStateOf(account.category) }
    var resyncInput by remember(account.id) { mutableStateOf(account.hotpCounter.toString()) }
    var statusMsg by remember { mutableStateOf<String?>(null) }
    var showDeleteConfirm by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        while (true) {
            nowEpochMs = System.currentTimeMillis()
            delay(50L)
        }
    }

    val timeStepKey = if (account.type == OtpType.TOTP) nowEpoch / account.periodSeconds.toLong() else account.hotpCounter
    val rawCode = remember(account.id, timeStepKey) {
        controller.generateCurrentCode(account.id, nowEpoch) ?: "------"
    }
    val formatted = OtpGenerator.formatCodeForDisplay(rawCode)
    val periodMs = account.periodSeconds.toLong().coerceAtLeast(1L) * 1000L
    val remainingMs = if (account.type == OtpType.TOTP) periodMs - (nowEpochMs % periodMs) else 0L
    val remaining = if (account.type == OtpType.TOTP) ((remainingMs + 999L) / 1000L).toInt().coerceIn(1, account.periodSeconds) else 0
    val progressFraction = if (account.type == OtpType.TOTP) remainingMs.toFloat() / periodMs.toFloat() else 0f
    val dateFmt = remember { SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()) }

    if (showDeleteConfirm) {
        AlertDialog(
            onDismissRequest = { showDeleteConfirm = false },
            title = { Text("Delete account?") },
            text = { Text("Remove \"${account.displayName}\" from SecureAuth? Ensure you have another sign-in method enabled on the service first.") },
            confirmButton = {
                TextButton(onClick = {
                    controller.deleteAccount(account.id)
                    showDeleteConfirm = false
                    onDeletedOrBack()
                }) { Text("Delete", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { showDeleteConfirm = false }) { Text("Cancel") } },
        )
    }

    LazyColumn(
        verticalArrangement = Arrangement.spacedBy(12.dp),
        contentPadding = PaddingValues(vertical = 8.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        item {
            SectionCard {
                Row(
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(account.displayName, style = MaterialTheme.typography.titleLarge)
                        Text(account.accountLabel, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    if (account.type == OtpType.TOTP) {
                        CountdownRing(
                            remainingSeconds = remaining,
                            progressFraction = progressFraction,
                            size = 48.dp,
                        )
                    }
                }
                AnimatedOtpCode(
                    formattedCode = formatted,
                    isExpiringSoon = account.type == OtpType.TOTP && remaining <= 5,
                    style = OtpCodeLargeTextStyle,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = { onCopyOtp(rawCode) },
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(18.dp))
                        Text("  Copy")
                    }
                    if (account.type == OtpType.HOTP) {
                        OutlinedButton(
                            onClick = { controller.advanceHotpAndGenerate(account.id) },
                            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                            shape = RoundedCornerShape(14.dp),
                        ) { Text("Next code") }
                    }
                }
            }
        }
        item { SectionHeading("Details") }
        item {
            SectionCard {
                Text("Type: ${account.type} • ${account.algorithm} • ${account.digits} digits", style = MaterialTheme.typography.bodyMedium)
                if (account.type == OtpType.TOTP) {
                    Text("Interval: ${account.periodSeconds}s", style = MaterialTheme.typography.bodyMedium)
                } else {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("Current counter: ", style = MaterialTheme.typography.bodyMedium)
                        AnimatedCounterText(count = account.hotpCounter.toInt(), color = MaterialTheme.colorScheme.primary)
                    }
                }
                Text("Added: ${dateFmt.format(Date(account.createdAtEpochMs))}", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        item { SectionHeading("Organize") }
        item {
            SectionCard {
                OutlinedTextField(
                    value = renameText,
                    onValueChange = { renameText = it },
                    label = { Text("Display name") },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    AccountCategory.entries.forEach { cat ->
                        FilterChip(selected = category == cat, onClick = { category = cat }, label = { Text(cat.displayName) })
                    }
                }
                Button(
                    onClick = {
                        controller.renameAndCategorize(account.id, renameText, category)
                        statusMsg = "Changes saved."
                    },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    shape = RoundedCornerShape(14.dp),
                ) { Text("Save Changes") }
            }
        }
        if (account.type == OtpType.HOTP) {
            item {
                SectionCard {
                    Text("Counter resynchronization", style = MaterialTheme.typography.titleMedium)
                    Text(
                        "Fast-forward only if this device fell behind the service.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedTextField(
                        value = resyncInput,
                        onValueChange = { resyncInput = it.filter(Char::isDigit) },
                        label = { Text("New counter (≥ ${account.hotpCounter})") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedButton(
                        onClick = {
                            val v = resyncInput.toLongOrNull()
                            statusMsg = if (v != null && controller.fastForwardHotp(account.id, v)) {
                                "Counter adjusted to $v."
                            } else {
                                "Enter a value ≥ ${account.hotpCounter}."
                            }
                        },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                        shape = RoundedCornerShape(14.dp),
                    ) { Text("Adjust Counter") }
                }
            }
        }
        statusMsg?.let { item { Text(it, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.primary) } }
        item {
            OutlinedButton(
                onClick = { showDeleteConfirm = true },
                colors = ButtonDefaults.outlinedButtonColors(contentColor = MaterialTheme.colorScheme.error),
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                shape = RoundedCornerShape(14.dp),
            ) {
                Icon(Icons.Rounded.Delete, contentDescription = null, modifier = Modifier.size(18.dp))
                Text("  Delete Account")
            }
        }
        item { Spacer(modifier = Modifier.height(16.dp)) }
    }
}

@Composable
fun AccountManagementScreen(controller: VaultController) {
    val list = controller.accounts.toList()
    LazyColumn(
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = PaddingValues(top = 4.dp, bottom = 24.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        if (list.isEmpty()) {
            item {
                SectionCard {
                    Text("No accounts yet", style = MaterialTheme.typography.titleMedium)
                    Text("Add accounts from the Codes tab to reorder or remove them here.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        } else {
            itemsIndexed(list, key = { _, a -> a.id }) { index, account ->
                SectionCard(modifier = Modifier.animateItem()) {
                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(account.displayName, style = MaterialTheme.typography.titleMedium)
                            Text("${account.accountLabel} • ${account.category.displayName}", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                        IconButton(enabled = index > 0, onClick = { controller.moveAccount(account.id, -1) }) {
                            Icon(Icons.Rounded.ArrowUpward, contentDescription = "Move ${account.displayName} up")
                        }
                        IconButton(enabled = index < list.lastIndex, onClick = { controller.moveAccount(account.id, 1) }) {
                            Icon(Icons.Rounded.ArrowDownward, contentDescription = "Move ${account.displayName} down")
                        }
                        IconButton(onClick = { controller.deleteAccount(account.id) }) {
                            Icon(Icons.Rounded.Delete, contentDescription = "Delete ${account.displayName}", tint = MaterialTheme.colorScheme.error)
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SecuritySettingsScreen(controller: VaultController) {
    LazyColumn(
        verticalArrangement = Arrangement.spacedBy(12.dp),
        contentPadding = PaddingValues(vertical = 8.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        item { SectionHeading("App Lock & Display") }
        item {
            SectionCard {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Biometric & PIN lock", style = MaterialTheme.typography.titleMedium)
                        Text("Require verification when opening SecureAuth", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Switch(checked = controller.biometricLockEnabled, onCheckedChange = { controller.setBiometricLock(it) })
                }
                Text("Auto-lock timeout", style = MaterialTheme.typography.titleMedium)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(0 to "Immediate", 30 to "30s", 60 to "1 min", 300 to "5 min").forEach { (sec, label) ->
                        FilterChip(selected = controller.autoLockSeconds == sec, onClick = { controller.setAutoLock(sec) }, label = { Text(label) })
                    }
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Hide codes by default", style = MaterialTheme.typography.titleMedium)
                        Text("Tap a card to reveal for 10 seconds", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Switch(checked = controller.concealedOtpMode, onCheckedChange = { controller.setConcealedMode(it) })
                }
                Text("Clipboard auto-clear", style = MaterialTheme.typography.titleMedium)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(15 to "15s", 30 to "30s", 60 to "60s").forEach { (sec, label) ->
                        FilterChip(selected = controller.clipboardTtlSeconds == sec, onClick = { controller.setClipboardTtl(sec) }, label = { Text(label) })
                    }
                }
            }
        }
        item { SectionHeading("Key Storage Diagnostic") }
        item {
            SectionCard {
                Text(controller.keySecurityLevel.displayLabel, style = MaterialTheme.typography.titleMedium)
                StatusBadge(text = if (controller.keySecurityLevel.isHardwareBacked) "Hardware-backed" else "Software fallback")
                Text(
                    "Vault encrypted with SQLCipher and per-row AES-256-GCM. Screen capture protection and backup exclusions are always active.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun PrivacySettingsScreen(
    controller: VaultController,
    onMessage: (String) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var archivePass by remember { mutableStateOf("") }
    var isBusy by remember { mutableStateOf(false) }
    var showWipeDialog by remember { mutableStateOf(false) }

    val exportLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        val passChars = archivePass.toCharArray()
        archivePass = ""
        isBusy = true
        scope.launch {
            try {
                val content = controller.exportEncryptedArchiveAsync(passChars)
                context.contentResolver.openOutputStream(uri)?.use { it.write(content.toByteArray(Charsets.UTF_8)) }
                onMessage("Encrypted backup saved.")
            } catch (e: Exception) {
                onMessage(e.message ?: "Export failed (use 12+ character passphrase).")
            } finally {
                isBusy = false
            }
        }
    }

    val importLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        val passChars = archivePass.toCharArray()
        archivePass = ""
        isBusy = true
        scope.launch {
            try {
                val json = context.contentResolver.openInputStream(uri)?.use { it.readBytes().toString(Charsets.UTF_8) }
                    ?: return@launch
                val (added, skipped) = controller.importEncryptedArchiveAsync(passChars, json)
                onMessage("Restored $added account(s) ($skipped skipped).")
            } catch (_: Exception) {
                onMessage("Restore failed: wrong passphrase or invalid file.")
            } finally {
                isBusy = false
            }
        }
    }

    if (showWipeDialog) {
        AlertDialog(
            onDismissRequest = { showWipeDialog = false },
            title = { Text("Wipe all local data?") },
            text = { Text("This permanently deletes all saved accounts, history, and destroys your local encryption key. This cannot be undone.") },
            confirmButton = {
                TextButton(onClick = {
                    controller.wipeAllLocalData()
                    showWipeDialog = false
                    onMessage("All local data wiped.")
                }) { Text("Wipe Everything", color = MaterialTheme.colorScheme.error) }
            },
            dismissButton = { TextButton(onClick = { showWipeDialog = false }) { Text("Cancel") } },
        )
    }

    LazyColumn(
        verticalArrangement = Arrangement.spacedBy(12.dp),
        contentPadding = PaddingValues(vertical = 8.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        item { SectionHeading("Encrypted Local Backup") }
        item {
            SectionCard {
                Text(
                    "Export or restore an Argon2id + AES-256-GCM encrypted .sabak file. Passphrase must be at least 12 characters.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedTextField(
                    value = archivePass,
                    onValueChange = { archivePass = it },
                    label = { Text("Passphrase (12+ characters)") },
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Password),
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                if (isBusy) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                        Text("Processing encrypted backup...", style = MaterialTheme.typography.bodyMedium)
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                    GradientPillButton(
                        text = "Export",
                        enabled = !isBusy && archivePass.length >= LocalBackupArchive.MIN_PASSPHRASE_LENGTH,
                        onClick = { exportLauncher.launch("secureauth-backup.sabak") },
                        modifier = Modifier.weight(1f),
                    )
                    OutlinedButton(
                        enabled = !isBusy && archivePass.length >= LocalBackupArchive.MIN_PASSPHRASE_LENGTH,
                        onClick = { importLauncher.launch(arrayOf("*/*")) },
                        modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                        shape = RoundedCornerShape(14.dp),
                    ) { Text("Import") }
                }
            }
        }
        item { SectionHeading("Activity Retention") }
        item {
            SectionCard {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(30 to "30 days", 90 to "90 days", 365 to "1 year", 0 to "Off").forEach { (days, label) ->
                        FilterChip(selected = controller.historyRetentionDays == days, onClick = { controller.setHistoryRetention(days) }, label = { Text(label) })
                    }
                }
                OutlinedButton(
                    onClick = {
                        controller.clearHistory()
                        onMessage("Activity history cleared.")
                    },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    shape = RoundedCornerShape(14.dp),
                ) { Text("Clear History Now") }
            }
        }
        item { SectionHeading("Danger Zone") }
        item {
            Button(
                onClick = { showWipeDialog = true },
                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                shape = RoundedCornerShape(14.dp),
            ) { Text("Wipe All Local Data") }
        }
    }
}

@Composable
fun AuthHistoryScreen(controller: VaultController) {
    val fmt = remember { SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault()) }
    LazyColumn(
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = PaddingValues(vertical = 8.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        if (controller.historyEvents.isEmpty()) {
            item {
                SectionCard {
                    Text("No activity recorded", style = MaterialTheme.typography.titleMedium)
                    Text("Account additions, edits, backups, and security changes appear here. OTP codes are never stored.", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        } else {
            itemsIndexed(controller.historyEvents, key = { _, e -> e.id }) { _, event ->
                SectionCard {
                    Row(horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                        Text(event.eventType.replace('_', ' ').lowercase().replaceFirstChar { it.uppercase() }, style = MaterialTheme.typography.titleMedium)
                        StatusBadge(text = event.outcome.name)
                    }
                    event.serviceLabel?.let { Text(it, style = MaterialTheme.typography.bodyMedium) }
                    Text(fmt.format(Date(event.occurredAtEpochMs)), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }
}
