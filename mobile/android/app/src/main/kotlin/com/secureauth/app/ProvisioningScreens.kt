package com.secureauth.app

import android.Manifest
import android.content.pm.PackageManager
import android.graphics.ImageDecoder
import android.os.Build
import android.provider.MediaStore
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.secureauth.core.designsystem.SectionCard
import com.secureauth.core.designsystem.StatusBadge
import com.secureauth.core.otp.AccountCategory
import com.secureauth.core.otp.Base32Codec
import com.secureauth.core.otp.GoogleAuthMigrationDecoder
import com.secureauth.core.otp.OtpAlgorithm
import com.secureauth.core.otp.OtpAuthUriParser
import com.secureauth.core.otp.OtpDefaults
import com.secureauth.core.otp.OtpErrorCode
import com.secureauth.core.otp.OtpParseResult
import com.secureauth.core.otp.OtpType
import com.secureauth.core.otp.ParsedOtpEntry
import java.util.concurrent.Executors

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun QrScannerScreen(
    store: VaultController,
    onSaved: () -> Unit,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current

    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED,
        )
    }
    var pendingEntry by remember { mutableStateOf<ParsedOtpEntry?>(null) }
    var selectedCategory by remember { mutableStateOf(AccountCategory.OTHER) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var statusMessage by remember { mutableStateOf<String?>(null) }
    var pastedUri by remember { mutableStateOf("") }
    var activeBatch by remember { mutableStateOf<GoogleAuthMigrationDecoder.BatchAssembler?>(null) }
    var lastScannedPayloadHash by remember { mutableStateOf<Int?>(null) }

    DisposableEffect(Unit) {
        onDispose {
            pendingEntry?.close()
            activeBatch?.close()
        }
    }

    fun handleScannedPayload(payload: String) {
        val hash = payload.hashCode()
        if (hash == lastScannedPayloadHash && pendingEntry != null) return
        lastScannedPayloadHash = hash
        errorMessage = null

        if (payload.trim().startsWith("otpauth-migration://", ignoreCase = true)) {
            when (val res = GoogleAuthMigrationDecoder.decodeFrame(payload)) {
                is GoogleAuthMigrationDecoder.DecodeFrameResult.Failure -> {
                    errorMessage = res.error.userMessage
                }
                is GoogleAuthMigrationDecoder.DecodeFrameResult.Success -> {
                    val assembler = activeBatch ?: GoogleAuthMigrationDecoder.BatchAssembler().also { activeBatch = it }
                    val addErr = assembler.addFrame(res.frame)
                    if (addErr != null) {
                        errorMessage = addErr.userMessage
                    } else if (assembler.isComplete()) {
                        val (added, skipped) = store.importMigrationBatch(assembler)
                        activeBatch = null
                        statusMessage = "Imported $added account(s) ($skipped duplicate(s) skipped). Temporary buffers wiped."
                    } else {
                        statusMessage = "Migration frame ${res.frame.batchIndex + 1} of ${res.frame.batchSize} scanned. Scan the next QR frame."
                    }
                }
            }
            return
        }

        when (val res = OtpAuthUriParser.parse(payload)) {
            is OtpParseResult.Success -> {
                pendingEntry?.close()
                pendingEntry = res.entry
                statusMessage = null
            }
            is OtpParseResult.Failure -> {
                errorMessage = res.error.userMessage
            }
        }
    }

    val permissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { granted ->
        hasCameraPermission = granted
    }

    val imagePicker = rememberLauncherForActivityResult(
        ActivityResultContracts.PickVisualMedia(),
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        try {
            val bitmap = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                ImageDecoder.decodeBitmap(ImageDecoder.createSource(context.contentResolver, uri)) { decoder, _, _ ->
                    decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
                }
            } else {
                @Suppress("DEPRECATION")
                MediaStore.Images.Media.getBitmap(context.contentResolver, uri)
            }
            val decoded = OfflineQrDecoder.decodeBitmap(bitmap)
            bitmap.recycle()
            if (decoded != null) handleScannedPayload(decoded)
            else errorMessage = "No valid QR code found in the selected image."
        } catch (_: Exception) {
            errorMessage = "Could not read selected image."
        }
    }

    val previewEntry = pendingEntry
    if (previewEntry != null) {
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                SectionCard {
                    StatusBadge(text = "Review before saving (offline)")
                    Text(previewEntry.issuer, style = MaterialTheme.typography.titleLarge)
                    Text(previewEntry.accountLabel, style = MaterialTheme.typography.bodyMedium)
                    Text(
                        "${previewEntry.type} • ${previewEntry.algorithm} • ${previewEntry.digits} digits • " +
                            if (previewEntry.type == OtpType.TOTP) "${previewEntry.periodSeconds}s" else "counter=${previewEntry.hotpCounter}",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    previewEntry.warnings.forEach { warn ->
                        Text("Warning: $warn", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.tertiary)
                    }
                    Text("Category", style = MaterialTheme.typography.titleMedium)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        AccountCategory.entries.forEach { cat ->
                            FilterChip(
                                selected = selectedCategory == cat,
                                onClick = { selectedCategory = cat },
                                label = { Text(cat.displayName) },
                            )
                        }
                    }
                    errorMessage?.let {
                        Text(it, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedButton(
                            onClick = {
                                previewEntry.close()
                                pendingEntry = null
                                errorMessage = null
                            },
                            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                        ) {
                            Text("Cancel")
                        }
                        Button(
                            onClick = {
                                val err = store.addEntry(previewEntry, selectedCategory)
                                pendingEntry = null
                                if (err != null) errorMessage = err.userMessage else onSaved()
                            },
                            modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                        ) {
                            Text("Save Account")
                        }
                    }
                }
            }
        }
        return
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            SectionCard {
                StatusBadge(text = "100% On-Device ZXing Decoder (Zero Cloud)")
                if (hasCameraPermission) {
                    val cameraExecutor = remember { Executors.newSingleThreadExecutor() }
                    DisposableEffect(Unit) {
                        onDispose { cameraExecutor.shutdown() }
                    }
                    AndroidView(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(240.dp),
                        factory = { ctx ->
                            val previewView = PreviewView(ctx)
                            val future = ProcessCameraProvider.getInstance(ctx)
                            future.addListener({
                                val provider = future.get()
                                val preview = Preview.Builder().build().also {
                                    it.surfaceProvider = previewView.surfaceProvider
                                }
                                val analysis = ImageAnalysis.Builder()
                                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                                    .build()
                                    .also {
                                        it.setAnalyzer(cameraExecutor) { proxy ->
                                            val decoded = OfflineQrDecoder.decodeImageProxy(proxy)
                                            proxy.close()
                                            if (decoded != null) {
                                                ContextCompat.getMainExecutor(ctx).execute {
                                                    handleScannedPayload(decoded)
                                                }
                                            }
                                        }
                                    }
                                try {
                                    provider.unbindAll()
                                    provider.bindToLifecycle(lifecycleOwner, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
                                } catch (_: Exception) {
                                    errorMessage = "Camera preview unavailable on this device."
                                }
                            }, ContextCompat.getMainExecutor(ctx))
                            previewView
                        },
                    )
                } else {
                    Text("Camera permission is needed to scan QR codes offline.", style = MaterialTheme.typography.bodyMedium)
                    Button(
                        onClick = { permissionLauncher.launch(Manifest.permission.CAMERA) },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) {
                        Text("Allow Camera")
                    }
                }
                OutlinedButton(
                    onClick = {
                        imagePicker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly))
                    },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                ) {
                    Text("Import QR From Gallery (Offline)")
                }
            }
        }
        item {
            SectionCard {
                Text("Or Paste Provisioning URI", style = MaterialTheme.typography.titleMedium)
                OutlinedTextField(
                    value = pastedUri,
                    onValueChange = { pastedUri = it },
                    label = { Text("otpauth:// or otpauth-migration://") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Password),
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(
                    onClick = {
                        val candidate = pastedUri
                        pastedUri = ""
                        handleScannedPayload(candidate)
                    },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                ) {
                    Text("Parse URI Offline")
                }
                statusMessage?.let {
                    Text(it, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.primary)
                }
                errorMessage?.let {
                    Text(it, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
                }
            }
        }
        item { Spacer(modifier = Modifier.height(16.dp)) }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ManualEntryScreen(
    store: VaultController,
    onSaved: () -> Unit,
) {
    var issuer by remember { mutableStateOf("") }
    var accountLabel by remember { mutableStateOf("") }
    var secretInput by remember { mutableStateOf("") }
    var showSecret by remember { mutableStateOf(false) }
    var type by remember { mutableStateOf(OtpType.TOTP) }
    var algorithm by remember { mutableStateOf(OtpAlgorithm.SHA1) }
    var digits by remember { mutableIntStateOf(6) }
    var periodInput by remember { mutableStateOf(OtpDefaults.DEFAULT_TOTP_PERIOD_SECONDS.toString()) }
    var counterInput by remember { mutableStateOf("0") }
    var category by remember { mutableStateOf(AccountCategory.PERSONAL) }
    var errorMessage by remember { mutableStateOf<String?>(null) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            SectionCard {
                OutlinedTextField(
                    value = issuer,
                    onValueChange = { issuer = it },
                    label = { Text("Service / Issuer") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = accountLabel,
                    onValueChange = { accountLabel = it },
                    label = { Text("Account Name / Email") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = secretInput,
                    onValueChange = {
                        secretInput = it
                        errorMessage = null
                    },
                    label = { Text("Base32 Secret Key") },
                    singleLine = true,
                    visualTransformation = if (showSecret) VisualTransformation.None else PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, keyboardType = KeyboardType.Password),
                    trailingIcon = {
                        IconButton(onClick = { showSecret = !showSecret }) {
                            Icon(
                                imageVector = if (showSecret) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                contentDescription = if (showSecret) "Hide secret" else "Show secret",
                            )
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                )
                Text("Type", style = MaterialTheme.typography.titleMedium)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OtpType.entries.forEach { t ->
                        FilterChip(selected = type == t, onClick = { type = t }, label = { Text(t.name) })
                    }
                }
                Text("Algorithm", style = MaterialTheme.typography.titleMedium)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OtpAlgorithm.entries.forEach { alg ->
                        FilterChip(selected = algorithm == alg, onClick = { algorithm = alg }, label = { Text(alg.name) })
                    }
                }
                Text("Digits", style = MaterialTheme.typography.titleMedium)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(6, 8).forEach { d ->
                        FilterChip(selected = digits == d, onClick = { digits = d }, label = { Text("$d digits") })
                    }
                }
                if (type == OtpType.TOTP) {
                    OutlinedTextField(
                        value = periodInput,
                        onValueChange = { periodInput = it.filter(Char::isDigit) },
                        label = { Text("Period in seconds (default 30)") },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier.fillMaxWidth(),
                    )
                } else {
                    OutlinedTextField(
                        value = counterInput,
                        onValueChange = { counterInput = it.filter(Char::isDigit) },
                        label = { Text("Initial HOTP Counter") },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                Text("Category", style = MaterialTheme.typography.titleMedium)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    AccountCategory.entries.forEach { cat ->
                        FilterChip(selected = category == cat, onClick = { category = cat }, label = { Text(cat.displayName) })
                    }
                }
                errorMessage?.let {
                    Text(it, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
                }
                Button(
                    onClick = {
                        val decoded = Base32Codec.decodeSecret(secretInput)
                        if (decoded is Base32Codec.DecodeResult.Failure) {
                            errorMessage = decoded.error.userMessage
                            return@Button
                        }
                        val secretBytes = (decoded as Base32Codec.DecodeResult.Success).bytes
                        val period = if (type == OtpType.TOTP) {
                            periodInput.toIntOrNull()?.takeIf {
                                it in OtpDefaults.MIN_TOTP_PERIOD_SECONDS..OtpDefaults.MAX_TOTP_PERIOD_SECONDS
                            } ?: run {
                                secretBytes.fill(0)
                                errorMessage = OtpErrorCode.INVALID_PERIOD.userMessage
                                return@Button
                            }
                        } else OtpDefaults.DEFAULT_TOTP_PERIOD_SECONDS

                        val counter = if (type == OtpType.HOTP) {
                            counterInput.toLongOrNull()?.takeIf { it >= 0L } ?: run {
                                secretBytes.fill(0)
                                errorMessage = OtpErrorCode.INVALID_COUNTER.userMessage
                                return@Button
                            }
                        } else 0L

                        val entry = ParsedOtpEntry(
                            type = type,
                            issuer = issuer.trim().ifEmpty { "Manual Account" },
                            accountLabel = accountLabel.trim().ifEmpty { issuer.trim().ifEmpty { "Account" } },
                            secretBytes = secretBytes,
                            algorithm = algorithm,
                            digits = digits,
                            periodSeconds = period,
                            hotpCounter = counter,
                        )
                        val addErr = store.addEntry(entry, category)
                        secretInput = ""
                        if (addErr != null) errorMessage = addErr.userMessage else onSaved()
                    },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                ) {
                    Text("Save Account (Offline)")
                }
            }
        }
        item { Spacer(modifier = Modifier.height(16.dp)) }
    }
}
