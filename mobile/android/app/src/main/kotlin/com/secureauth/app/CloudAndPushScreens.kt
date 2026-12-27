package com.secureauth.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.CloudOff
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.secureauth.core.crypto.AndroidPushKeyManager
import com.secureauth.core.crypto.LocalBackupArchive
import com.secureauth.core.crypto.PushSigningProtocol
import com.secureauth.core.designsystem.GradientPillButton
import com.secureauth.core.designsystem.SectionCard
import com.secureauth.core.designsystem.SectionHeading
import com.secureauth.core.designsystem.StatusBadge
import com.secureauth.core.network.ApiResult
import com.secureauth.core.network.PushDecision
import com.secureauth.core.network.SecureAuthApiClient
import com.secureauth.core.network.SignedPushResponse
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Phase 5 Opt-In Zero-Knowledge E2EE Cloud Backup & Recovery Screen (ADR-003, ADR-006).
 *
 * Security notes:
 * - Cloud backup is OFF by default.
 * - Uses dual-slot envelope (Argon2id passphrase + 256-bit Recovery Key with SHA-256 checksum).
 * - Recovery Key is copied with ClipDescription.EXTRA_IS_SENSITIVE = true.
 * - This offline APK intentionally omits android.permission.INTERNET until networked sync is enabled.
 */
@Composable
fun CloudBackupScreen(
    controller: VaultController,
    onMessage: (String) -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var consentAccepted by remember { mutableStateOf(false) }
    var passphrase by remember { mutableStateOf("") }
    var recoveryKeyInput by remember { mutableStateOf("") }
    var serverUrl by remember { mutableStateOf("https://") }
    var loginSubject by remember { mutableStateOf("") }
    var loginPassword by remember { mutableStateOf("") }
    var backupBearerToken by remember { mutableStateOf("") }
    var generatedRecoveryKey by remember { mutableStateOf<String?>(null) }
    var pendingEnvelopeJson by remember { mutableStateOf<String?>(null) }
    var recoveryConfirmed by remember { mutableStateOf(false) }
    var isBusy by remember { mutableStateOf(false) }
    var serverCheckMessage by remember { mutableStateOf<String?>(null) }

    val saveEnvelopeLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        val json = pendingEnvelopeJson ?: return@rememberLauncherForActivityResult
        if (uri == null) return@rememberLauncherForActivityResult
        try {
            context.contentResolver.openOutputStream(uri)?.use {
                it.write(json.toByteArray(Charsets.UTF_8))
            }
            onMessage("Encrypted dual-slot envelope saved.")
        } catch (_: Exception) {
            onMessage("Failed to save encrypted envelope.")
        }
    }

    val restoreWithPassLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        val passChars = passphrase.toCharArray()
        passphrase = ""
        isBusy = true
        scope.launch {
            try {
                val json = context.contentResolver.openInputStream(uri)?.use {
                    it.readBytes().toString(Charsets.UTF_8)
                } ?: return@launch
                val (added, skipped) = controller.restoreDualSlotWithPassphraseAsync(passChars, json)
                onMessage("Restored $added account(s) ($skipped skipped).")
            } catch (_: Exception) {
                onMessage("Restore failed: wrong passphrase or tampered envelope.")
            } finally {
                isBusy = false
            }
        }
    }

    val restoreWithRecoveryLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        val rk = recoveryKeyInput.trim()
        recoveryKeyInput = ""
        isBusy = true
        scope.launch {
            try {
                val json = context.contentResolver.openInputStream(uri)?.use {
                    it.readBytes().toString(Charsets.UTF_8)
                } ?: return@launch
                val (added, skipped) = controller.restoreDualSlotWithRecoveryKeyAsync(rk, json)
                onMessage("Recovered $added account(s) using Recovery Key ($skipped skipped).")
            } catch (e: Exception) {
                onMessage(e.message ?: "Recovery failed: verify Recovery Key checksum.")
            } finally {
                isBusy = false
            }
        }
    }

    fun copySensitiveRecoveryKey(value: String) {
        val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("SecureAuth Recovery Key", value)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean("android.content.extra.IS_SENSITIVE", true)
            }
        }
        clipboard.setPrimaryClip(clip)
        onMessage("Recovery Key copied securely. Store it offline and clear clipboard.")
    }

    val rev = controller.getCloudBackupRevision()

    LazyColumn(
        verticalArrangement = Arrangement.spacedBy(12.dp),
        contentPadding = PaddingValues(vertical = 8.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        item {
            SectionCard {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Icon(Icons.Rounded.CloudOff, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Zero-Knowledge Cloud Backup", style = MaterialTheme.typography.titleMedium)
                        Text(
                            if (BuildConfig.CLOUD_SYNC_ENABLED) {
                                "OFF by default • Connected flavor (HTTPS-only opt-in)"
                            } else {
                                "OFF by default • Offline build (no INTERNET permission)"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    StatusBadge(text = if (rev > 0) "Rev $rev" else "Local-only")
                }
                Text(
                    "Your accounts are encrypted locally into a dual-slot envelope (Argon2id passphrase + 256-bit Recovery Key + 4 KiB padding) before leaving this device.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        item { SectionHeading("1. Zero-Knowledge Disclosure") }
        item {
            SectionCard {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.Top,
                ) {
                    Icon(Icons.Rounded.Warning, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Text(
                        "If you lose BOTH your Backup Passphrase AND your 256-bit Recovery Key, your backup is cryptographically unrecoverable. SecureAuth has no backdoor.",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = consentAccepted, onCheckedChange = { consentAccepted = it })
                    Text(
                        "I understand there is no server-side recovery.",
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }
            }
        }

        item { SectionHeading("2. Create or Rotate E2EE Envelope") }
        item {
            SectionCard {
                OutlinedTextField(
                    value = passphrase,
                    onValueChange = { passphrase = it },
                    label = { Text("Backup passphrase (12+ chars)") },
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        autoCorrectEnabled = false,
                        keyboardType = KeyboardType.Password,
                    ),
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                if (isBusy) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        CircularProgressIndicator(modifier = Modifier.size(20.dp), strokeWidth = 2.dp)
                        Text("Deriving Argon2id key & sealing envelope…", style = MaterialTheme.typography.bodyMedium)
                    }
                }
                GradientPillButton(
                    text = if (rev > 0) "Create New Envelope" else "Generate Dual-Slot Backup",
                    leadingIcon = Icons.Rounded.Lock,
                    enabled = consentAccepted && !isBusy && passphrase.length >= LocalBackupArchive.MIN_PASSPHRASE_LENGTH,
                    onClick = {
                        val chars = passphrase.toCharArray()
                        passphrase = ""
                        isBusy = true
                        recoveryConfirmed = false
                        scope.launch {
                            try {
                                val created = controller.createDualSlotBackupAsync(chars)
                                generatedRecoveryKey = created.recoveryKeyFormatted
                                pendingEnvelopeJson = created.envelopeJson
                                onMessage("Dual-slot envelope rev ${created.revision} ready.")
                            } catch (e: Exception) {
                                onMessage(e.message ?: "Failed to create encrypted backup.")
                            } finally {
                                isBusy = false
                            }
                        }
                    },
                )
                if (rev > 0) {
                    OutlinedButton(
                        enabled = consentAccepted && !isBusy && passphrase.length >= LocalBackupArchive.MIN_PASSPHRASE_LENGTH,
                        onClick = {
                            val chars = passphrase.toCharArray()
                            passphrase = ""
                            isBusy = true
                            recoveryConfirmed = false
                            scope.launch {
                                try {
                                    val rotated = controller.rotateDualSlotBackupAsync(chars)
                                    generatedRecoveryKey = rotated.recoveryKeyFormatted
                                    pendingEnvelopeJson = rotated.envelopeJson
                                    onMessage("Vault Master Key rotated to rev ${rotated.revision}.")
                                } catch (e: Exception) {
                                    onMessage(e.message ?: "Failed to rotate master key.")
                                } finally {
                                    isBusy = false
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Icon(Icons.Rounded.Refresh, contentDescription = null, modifier = Modifier.size(18.dp))
                        Text("  Rotate Vault Master Key")
                    }
                }
            }
        }

        generatedRecoveryKey?.let { rk ->
            item { SectionHeading("Save Your 256-Bit Recovery Key") }
            item {
                SectionCard {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Rounded.Key, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                        Text("Write this down offline (SHA-256 checksum included):", style = MaterialTheme.typography.labelLarge)
                    }
                    Text(
                        text = rk,
                        style = MaterialTheme.typography.bodyMedium.copy(
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.SemiBold,
                        ),
                    )
                    OutlinedButton(
                        onClick = { copySensitiveRecoveryKey(rk) },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                        shape = RoundedCornerShape(14.dp),
                    ) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(18.dp))
                        Text("  Copy Recovery Key (Sensitive)")
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = recoveryConfirmed, onCheckedChange = { recoveryConfirmed = it })
                        Text("I saved this Recovery Key offline.", style = MaterialTheme.typography.bodyMedium)
                    }
                    GradientPillButton(
                        text = "Save Encrypted Envelope (.json)",
                        leadingIcon = Icons.Rounded.CheckCircle,
                        enabled = recoveryConfirmed && pendingEnvelopeJson != null,
                        onClick = { saveEnvelopeLauncher.launch("secureauth-cloud-envelope.json") },
                    )
                }
            }
        }

        item { SectionHeading("3. Restore from Dual-Slot Envelope") }
        item {
            SectionCard {
                OutlinedButton(
                    enabled = !isBusy && passphrase.length >= LocalBackupArchive.MIN_PASSPHRASE_LENGTH,
                    onClick = { restoreWithPassLauncher.launch(arrayOf("*/*")) },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    shape = RoundedCornerShape(14.dp),
                ) { Text("Restore with Passphrase") }

                OutlinedTextField(
                    value = recoveryKeyInput,
                    onValueChange = { recoveryKeyInput = it },
                    label = { Text("Or enter 256-bit Recovery Key") },
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedButton(
                    enabled = !isBusy && recoveryKeyInput.replace("-", "").replace(" ", "").length >= 40,
                    onClick = { restoreWithRecoveryLauncher.launch(arrayOf("*/*")) },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    shape = RoundedCornerShape(14.dp),
                ) { Text("Restore with Recovery Key") }
            }
        }

        item { SectionHeading("4. HTTPS Server Sync (${BuildConfig.BUILD_MODE_LABEL} Flavor)") }
        item {
            SectionCard {
                OutlinedTextField(
                    value = serverUrl,
                    onValueChange = { serverUrl = it },
                    label = { Text("SecureAuth Backup Server (https://...)") },
                    singleLine = true,
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier.fillMaxWidth(),
                )
                if (BuildConfig.CLOUD_SYNC_ENABLED) {
                    Text(
                        "Account login password is ONLY for server auth — separate from your E2EE Vault Passphrase above.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedTextField(
                        value = loginSubject,
                        onValueChange = { loginSubject = it },
                        label = { Text("Backup account email / handle") },
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = loginPassword,
                        onValueChange = { loginPassword = it },
                        label = { Text("Login password (12+ chars)") },
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Password),
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedButton(
                            enabled = !isBusy && loginSubject.length >= 3 && loginPassword.length >= 12,
                            onClick = {
                                val sub = loginSubject.trim()
                                val pw = loginPassword
                                loginPassword = ""
                                isBusy = true
                                scope.launch {
                                    val res = withContext(Dispatchers.IO) {
                                        runCatching { SecureAuthApiClient(serverUrl).registerBackupAccount(sub, pw) }
                                            .getOrElse { ApiResult.Failure(0, it.message ?: "Invalid URL") }
                                    }
                                    isBusy = false
                                    when (res) {
                                        is ApiResult.Success -> {
                                            backupBearerToken = res.value.accessToken
                                            serverCheckMessage = "Registered backup account (in-memory session active)."
                                        }
                                        is ApiResult.Failure -> serverCheckMessage = "Register failed (${res.statusCode}): ${res.message}"
                                    }
                                }
                            },
                            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                            shape = RoundedCornerShape(14.dp),
                        ) { Text("Register") }
                        OutlinedButton(
                            enabled = !isBusy && loginSubject.length >= 3 && loginPassword.length >= 12,
                            onClick = {
                                val sub = loginSubject.trim()
                                val pw = loginPassword
                                loginPassword = ""
                                isBusy = true
                                scope.launch {
                                    val res = withContext(Dispatchers.IO) {
                                        runCatching { SecureAuthApiClient(serverUrl).loginBackupAccount(sub, pw) }
                                            .getOrElse { ApiResult.Failure(0, it.message ?: "Invalid URL") }
                                    }
                                    isBusy = false
                                    when (res) {
                                        is ApiResult.Success -> {
                                            backupBearerToken = res.value.accessToken
                                            serverCheckMessage = "Signed in to backup service (in-memory token active)."
                                        }
                                        is ApiResult.Failure -> serverCheckMessage = "Sign-in failed (${res.statusCode}): ${res.message}"
                                    }
                                }
                            },
                            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                            shape = RoundedCornerShape(14.dp),
                        ) { Text("Sign In") }
                    }
                    OutlinedTextField(
                        value = backupBearerToken,
                        onValueChange = { backupBearerToken = it },
                        label = { Text("Backup Bearer Token (aud: secureauth-backup)") },
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Password),
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                        GradientPillButton(
                            text = "Upload",
                            enabled = !isBusy && pendingEnvelopeJson != null && backupBearerToken.isNotBlank(),
                            onClick = {
                                val envJson = pendingEnvelopeJson ?: return@GradientPillButton
                                val tok = backupBearerToken.trim()
                                val expectedPrev = (rev - 1).coerceAtLeast(0)
                                isBusy = true
                                scope.launch {
                                    val res = withContext(Dispatchers.IO) {
                                        runCatching {
                                            SecureAuthApiClient(serverUrl).putBackupEnvelope(tok, envJson, expectedPrev)
                                        }.getOrElse { ApiResult.Failure(0, it.message ?: "Invalid server URL") }
                                    }
                                    isBusy = false
                                    serverCheckMessage = when (res) {
                                        is ApiResult.Success -> "Uploaded rev ${res.value.revision} (${res.value.sizeBytes} bytes)."
                                        is ApiResult.Failure -> "Upload failed (${res.statusCode}): ${res.message}"
                                    }
                                }
                            },
                            modifier = Modifier.weight(1f),
                        )
                        OutlinedButton(
                            enabled = !isBusy && backupBearerToken.isNotBlank(),
                            onClick = {
                                val tok = backupBearerToken.trim()
                                isBusy = true
                                scope.launch {
                                    val res = withContext(Dispatchers.IO) {
                                        runCatching {
                                            SecureAuthApiClient(serverUrl).getBackupEnvelope(tok)
                                        }.getOrElse { ApiResult.Failure(0, it.message ?: "Invalid server URL") }
                                    }
                                    isBusy = false
                                    when (res) {
                                        is ApiResult.Success -> {
                                            pendingEnvelopeJson = res.value
                                            serverCheckMessage = "Downloaded opaque E2EE envelope. Decrypt above with Passphrase or Recovery Key."
                                        }
                                        is ApiResult.Failure -> serverCheckMessage = "Download failed (${res.statusCode}): ${res.message}"
                                    }
                                }
                            },
                            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                            shape = RoundedCornerShape(14.dp),
                        ) { Text("Download") }
                    }
                }
                OutlinedButton(
                    onClick = {
                        serverCheckMessage = try {
                            val valid = SecureAuthApiClient.validateHttpsBaseUrl(serverUrl)
                            if (BuildConfig.CLOUD_SYNC_ENABLED) {
                                "Valid HTTPS endpoint: $valid"
                            } else {
                                "Valid HTTPS endpoint: $valid (Use `connected` flavor to upload over HTTPS.)"
                            }
                        } catch (e: Exception) {
                            e.message ?: "Invalid server URL"
                        }
                    },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    shape = RoundedCornerShape(14.dp),
                ) { Text("Validate Endpoint") }
                serverCheckMessage?.let {
                    Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
                }
            }
        }
        item { Spacer(modifier = Modifier.height(16.dp)) }
    }
}

/**
 * Connected Devices & Integrated Push Authentication overview (ADR-001, ADR-004).
 * Clearly separates standard offline third-party TOTP from integrated SecureAuth Push Auth.
 */
@Composable
fun ConnectedDevicesAndPushScreen(controller: VaultController) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val pushKeyManager = remember { AndroidPushKeyManager(context.applicationContext) }
    var keyMeta by remember { mutableStateOf<AndroidPushKeyManager.KeyMetadata?>(null) }
    var statusText by remember { mutableStateOf<String?>(null) }

    var pushServerUrl by remember { mutableStateOf("https://") }
    var tenantId by remember { mutableStateOf("") }
    var appId by remember { mutableStateOf("") }
    var deviceId by remember { mutableStateOf("") }
    var kid by remember { mutableStateOf("") }
    var challengeId by remember { mutableStateOf("") }
    var deviceToken by remember { mutableStateOf("") }
    var matchDigits by remember { mutableStateOf("") }
    var isBusy by remember { mutableStateOf(false) }

    LazyColumn(
        verticalArrangement = Arrangement.spacedBy(12.dp),
        contentPadding = PaddingValues(vertical = 8.dp),
        modifier = Modifier.fillMaxSize(),
    ) {
        item {
            SectionCard {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.Shield, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Column(modifier = Modifier.weight(1f)) {
                        Text("This Device", style = MaterialTheme.typography.titleMedium)
                        Text(controller.keySecurityLevel.displayLabel, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    StatusBadge(text = if (controller.keySecurityLevel.isHardwareBacked) "Hardware" else "Software")
                }
                Text(
                    "Push signing uses ECDSA P-256 (ES256). Hardware-backed StrongBox / TEE is used when available, and software fallback is always labeled honestly.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                OutlinedButton(
                    onClick = {
                        try {
                            keyMeta = pushKeyManager.ensureKey()
                            statusText = "ES256 signing key ready in AndroidKeyStore."
                        } catch (e: Exception) {
                            statusText = e.message ?: "Unable to initialize Push signing key."
                        }
                    },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    shape = RoundedCornerShape(14.dp),
                ) { Text("Generate / Inspect ES256 Key") }
                keyMeta?.let { meta ->
                    Text("Push key tier: ${meta.securityLevel.displayLabel}", style = MaterialTheme.typography.bodySmall)
                    Text(
                        "SPKI SHA-256: ${meta.publicKeyFingerprintHex.take(24)}…",
                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
        item { SectionHeading("Push Authentication & Number Matching") }
        item {
            SectionCard {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.VerifiedUser, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                    Text(
                        if (BuildConfig.CLOUD_SYNC_ENABLED) "Ready to Enroll (Connected Build)" else "Not Enrolled (Offline Build)",
                        style = MaterialTheme.typography.titleMedium,
                    )
                }
                Text(
                    "Push approval with Number Matching works exclusively with applications that integrate the SecureAuth Backend (NestJS + PostgreSQL RLS). Ordinary third-party TOTP accounts (Google, GitHub, banks, etc.) work 100% offline with zero enrollment.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (BuildConfig.CLOUD_SYNC_ENABLED) {
                    OutlinedTextField(value = pushServerUrl, onValueChange = { pushServerUrl = it }, label = { Text("Server (https://...)") }, singleLine = true, shape = RoundedCornerShape(14.dp), modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(value = tenantId, onValueChange = { tenantId = it }, label = { Text("Tenant UUID") }, singleLine = true, shape = RoundedCornerShape(14.dp), modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(value = appId, onValueChange = { appId = it }, label = { Text("App UUID") }, singleLine = true, shape = RoundedCornerShape(14.dp), modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(value = deviceId, onValueChange = { deviceId = it }, label = { Text("Device UUID") }, singleLine = true, shape = RoundedCornerShape(14.dp), modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(value = kid, onValueChange = { kid = it }, label = { Text("Key ID (kid)") }, singleLine = true, shape = RoundedCornerShape(14.dp), modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(value = challengeId, onValueChange = { challengeId = it }, label = { Text("Challenge UUID") }, singleLine = true, shape = RoundedCornerShape(14.dp), modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(value = deviceToken, onValueChange = { deviceToken = it }, label = { Text("Device Bearer Token") }, visualTransformation = PasswordVisualTransformation(), singleLine = true, shape = RoundedCornerShape(14.dp), modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(
                        value = matchDigits,
                        onValueChange = { matchDigits = it.filter(Char::isDigit).take(3) },
                        label = { Text("Number shown on login screen") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    fun submitDecision(decision: PushDecision) {
                        isBusy = true
                        scope.launch {
                            val res = withContext(Dispatchers.IO) {
                                runCatching {
                                    val client = SecureAuthApiClient(pushServerUrl)
                                    val ch = when (val fetched = client.getChallengeForDevice(deviceToken.trim(), challengeId.trim())) {
                                        is ApiResult.Failure -> return@runCatching fetched
                                        is ApiResult.Success -> fetched.value
                                    }
                                    val signedAt = System.currentTimeMillis() / 1000L
                                    val canonical = PushSigningProtocol.buildChallengeCanonicalMessage(
                                        tenantId = tenantId.trim(),
                                        appId = appId.trim(),
                                        challengeId = ch.challengeId,
                                        deviceId = deviceId.trim(),
                                        kid = kid.trim(),
                                        nonceBase64Url = ch.nonceBase64Url,
                                        decision = decision.name,
                                        matchNumber = matchDigits.trim(),
                                        serverIssuedAtSeconds = ch.issuedAtSeconds,
                                        clientSignedAtSeconds = signedAt,
                                    )
                                    val sig = pushKeyManager.signEs256P1363Base64Url(canonical)
                                    client.respondToChallenge(
                                        deviceToken.trim(),
                                        SignedPushResponse(
                                            challengeId = ch.challengeId,
                                            decision = decision,
                                            matchNumber = if (decision == PushDecision.APPROVE) matchDigits.trim() else null,
                                            keyId = kid.trim(),
                                            clientSignedAtEpochSeconds = signedAt,
                                            es256SignatureBase64Url = sig,
                                        ),
                                    )
                                }.getOrElse { ApiResult.Failure(0, it.message ?: "Signing failed") }
                            }
                            isBusy = false
                            statusText = when (res) {
                                is ApiResult.Success -> "Decision submitted: ${decision.name}"
                                is ApiResult.Failure -> "Request failed (${res.statusCode}): ${res.message}"
                            }
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        GradientPillButton(
                            text = "Approve",
                            enabled = !isBusy && matchDigits.length >= 2 && challengeId.isNotBlank() && deviceToken.isNotBlank(),
                            onClick = { submitDecision(PushDecision.APPROVE) },
                            modifier = Modifier.weight(1f),
                        )
                        OutlinedButton(
                            enabled = !isBusy && challengeId.isNotBlank() && deviceToken.isNotBlank(),
                            onClick = { submitDecision(PushDecision.DENY) },
                            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                            shape = RoundedCornerShape(14.dp),
                        ) { Text("Deny") }
                    }
                    OutlinedButton(
                        enabled = !isBusy && challengeId.isNotBlank() && deviceToken.isNotBlank(),
                        onClick = { submitDecision(PushDecision.REPORT_SUSPICIOUS) },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                        shape = RoundedCornerShape(14.dp),
                    ) { Text("Report Suspicious Attempt") }
                } else {
                    Text(
                        "When enrolled in the connected build:\n• Push wake-ups never contain the matching number or approve buttons.\n• You enter the 2- or 3-digit code from your login screen.\n• Your device signs SECUREAUTH-PUSH-V1 with its private ES256 key.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                statusText?.let {
                    Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
                }
            }
        }
    }
}
