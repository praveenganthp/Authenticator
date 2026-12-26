package com.secureauth.core.designsystem

import android.provider.Settings
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ChevronRight
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/**
 * Respects the Android system "Remove animations" / reduced-motion accessibility setting.
 */
@Composable
fun rememberReduceMotion(): Boolean {
    val context = LocalContext.current
    return remember(context) {
        try {
            Settings.Global.getFloat(
                context.contentResolver,
                Settings.Global.ANIMATOR_DURATION_SCALE,
                1f,
            ) == 0f
        } catch (_: Exception) {
            false
        }
    }
}

/**
 * Luxury obsidian-blue atmospheric backdrop.
 * Explicitly provides [LocalContentColor] = `onBackground` so nested transparent
 * Scaffolds/Containers NEVER fall back to black text in dark mode.
 */
@Composable
fun AmbientBlueBackdrop(
    modifier: Modifier = Modifier,
    content: @Composable BoxScope.() -> Unit,
) {
    val extra = LocalSecureAuthColors.current
    val baseBg = MaterialTheme.colorScheme.background
    val onBg = MaterialTheme.colorScheme.onBackground

    CompositionLocalProvider(LocalContentColor provides onBg) {
        Box(modifier = modifier.fillMaxSize().background(baseBg)) {
            Canvas(modifier = Modifier.fillMaxSize()) {
                drawRect(
                    brush = Brush.radialGradient(
                        colors = listOf(
                            extra.ambientGlowTop.copy(alpha = if (extra.isDark) 0.44f else 0.70f),
                            extra.ambientGlowMid.copy(alpha = if (extra.isDark) 0.25f else 0.35f),
                            Color.Transparent,
                        ),
                        center = Offset(size.width * 0.5f, 0f),
                        radius = size.maxDimension * 0.62f,
                    ),
                )
            }
            content()
        }
    }
}

@Composable
fun GlassCircleIconButton(
    icon: ImageVector,
    contentDescription: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val extra = LocalSecureAuthColors.current
    val reduceMotion = rememberReduceMotion()
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed && !reduceMotion) 0.90f else 1f,
        animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessMedium),
        label = "glassBtnScale",
    )

    Box(
        modifier = modifier
            .size(44.dp)
            .scale(scale)
            .clip(CircleShape)
            .background(MaterialTheme.colorScheme.surface.copy(alpha = if (extra.isDark) 0.78f else 0.92f))
            .border(1.dp, extra.cardBorder, CircleShape)
            .clickable(interactionSource = interaction, indication = null, role = Role.Button, onClick = onClick)
            .semantics { this.contentDescription = contentDescription },
        contentAlignment = Alignment.Center,
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.onSurface,
            modifier = Modifier.size(20.dp),
        )
    }
}

@Composable
fun GradientPillButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    leadingIcon: ImageVector? = null,
    trailingIcon: ImageVector? = null,
) {
    val extra = LocalSecureAuthColors.current
    val reduceMotion = rememberReduceMotion()
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed && enabled && !reduceMotion) 0.96f else 1f,
        animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessMedium),
        label = "pillBtnScale",
    )

    val brush = if (enabled) {
        Brush.horizontalGradient(
            colors = listOf(extra.buttonGradientStart, extra.buttonGradientEnd),
        )
    } else {
        Brush.horizontalGradient(
            colors = listOf(MaterialTheme.colorScheme.surfaceVariant, MaterialTheme.colorScheme.surfaceVariant),
        )
    }
    val fgColor = if (enabled) Color.White else MaterialTheme.colorScheme.onSurfaceVariant

    Box(
        modifier = modifier
            .fillMaxWidth()
            .heightIn(min = 54.dp)
            .scale(scale)
            .clip(RoundedCornerShape(999.dp))
            .background(brush)
            .border(
                width = 1.dp,
                color = if (enabled) Color.White.copy(alpha = 0.22f) else extra.cardBorder,
                shape = RoundedCornerShape(999.dp),
            )
            .clickable(
                interactionSource = interaction,
                indication = null,
                enabled = enabled,
                role = Role.Button,
                onClick = onClick,
            )
            .padding(horizontal = 20.dp, vertical = 14.dp),
        contentAlignment = Alignment.Center,
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            leadingIcon?.let {
                Icon(it, contentDescription = null, tint = fgColor, modifier = Modifier.size(19.dp))
            }
            Text(
                text = text,
                style = MaterialTheme.typography.labelLarge,
                color = fgColor,
            )
            trailingIcon?.let {
                Icon(it, contentDescription = null, tint = fgColor, modifier = Modifier.size(19.dp))
            }
        }
    }
}

@Composable
fun MonogramAvatar(
    label: String,
    modifier: Modifier = Modifier,
    size: Dp = 44.dp,
) {
    val extra = LocalSecureAuthColors.current
    val initials = label.trim()
        .split(" ")
        .filter { it.isNotEmpty() }
        .take(2)
        .joinToString("") { it.first().uppercaseChar().toString() }
        .ifEmpty { "SA" }

    Box(
        modifier = modifier
            .size(size)
            .clip(CircleShape)
            .background(
                Brush.linearGradient(
                    listOf(
                        MaterialTheme.colorScheme.primaryContainer,
                        extra.iconWellBg,
                    ),
                ),
            )
            .border(1.dp, extra.iconWellBorder, CircleShape)
            .clearAndSetSemantics { },
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = initials,
            style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Bold),
            color = MaterialTheme.colorScheme.primary,
        )
    }
}

/**
 * Silky-smooth sub-second continuous TOTP countdown ring with:
 * - Real fractional arc sweep (`progress` in `0f..1f` driven from `System.currentTimeMillis()`).
 * - Smooth semantic color shift: Electric Blue (>10s) -> Amber (6..10s) -> Crimson (<=5s).
 * - Gentle urgency heartbeat pulse when <= 5s.
 * - Rolling vertical odometer transition on the center seconds numeral!
 */
@Composable
fun CountdownRing(
    remainingSeconds: Int,
    progressFraction: Float,
    modifier: Modifier = Modifier,
    size: Dp = 44.dp,
) {
    val reduceMotion = rememberReduceMotion()
    val targetFraction = progressFraction.coerceIn(0f, 1f)
    val isUrgent = remainingSeconds in 1..5

    val targetColor = when {
        remainingSeconds <= 5 -> MaterialTheme.colorScheme.error
        remainingSeconds <= 10 -> MaterialTheme.colorScheme.tertiary
        else -> MaterialTheme.colorScheme.primary
    }
    val ringColor by animateColorAsState(
        targetValue = targetColor,
        animationSpec = if (reduceMotion) tween(0) else tween(durationMillis = 320),
        label = "countdownColor",
    )

    val pulseScale = if (isUrgent && !reduceMotion) {
        val infinite = rememberInfiniteTransition(label = "urgentPulse")
        val p by infinite.animateFloat(
            initialValue = 1f,
            targetValue = 1.09f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 480, easing = FastOutSlowInEasing),
                repeatMode = RepeatMode.Reverse,
            ),
            label = "urgentPulseScale",
        )
        p
    } else {
        1f
    }

    val trackColor = MaterialTheme.colorScheme.surfaceVariant

    Box(
        modifier = modifier
            .size(size)
            .scale(pulseScale)
            .semantics { contentDescription = "Expires in $remainingSeconds seconds" },
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.size(size)) {
            val strokeWidth = 3.6.dp.toPx()
            drawArc(
                color = trackColor,
                startAngle = 0f,
                sweepAngle = 360f,
                useCenter = false,
                style = Stroke(width = strokeWidth, cap = StrokeCap.Round),
            )
            // Soft outer halo when urgent
            if (isUrgent && !reduceMotion) {
                drawArc(
                    color = ringColor.copy(alpha = 0.22f),
                    startAngle = -90f,
                    sweepAngle = 360f * targetFraction,
                    useCenter = false,
                    style = Stroke(width = strokeWidth + 4.dp.toPx(), cap = StrokeCap.Round),
                )
            }
            drawArc(
                color = ringColor,
                startAngle = -90f,
                sweepAngle = 360f * targetFraction,
                useCenter = false,
                style = Stroke(width = strokeWidth, cap = StrokeCap.Round),
            )
        }
        // Rolling seconds numeral
        AnimatedContent(
            targetState = remainingSeconds,
            transitionSpec = {
                if (reduceMotion) {
                    fadeIn(tween(0)) togetherWith fadeOut(tween(0))
                } else {
                    (slideInVertically(tween(190)) { -it } + fadeIn(tween(170))) togetherWith
                        (slideOutVertically(tween(170)) { it } + fadeOut(tween(130)))
                }
            },
            label = "secondsRoll",
        ) { sec ->
            Text(
                text = sec.toString(),
                style = MaterialTheme.typography.labelMedium.copy(
                    fontWeight = FontWeight.Bold,
                    fontFeatureSettings = "tnum",
                ),
                color = ringColor,
            )
        }
    }
}

/**
 * Per-digit odometer / slot-machine rolling number animation for OTP codes.
 * Each digit animates independently with a subtle staggered vertical slide + fade
 * when rotating to a new TOTP/HOTP value, respecting `rememberReduceMotion()`.
 */
@Composable
fun AnimatedOtpCode(
    formattedCode: String,
    isExpiringSoon: Boolean,
    style: TextStyle = OtpCodeTextStyle,
    modifier: Modifier = Modifier,
) {
    val reduceMotion = rememberReduceMotion()
    val color by animateColorAsState(
        targetValue = if (isExpiringSoon) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
        animationSpec = if (reduceMotion) tween(0) else tween(260),
        label = "otpColor",
    )

    Row(modifier = modifier, verticalAlignment = Alignment.CenterVertically) {
        formattedCode.forEachIndexed { index, ch ->
            if (ch == ' ') {
                Text(text = " ", style = style, color = color)
            } else {
                AnimatedContent(
                    targetState = ch,
                    transitionSpec = {
                        if (reduceMotion) {
                            fadeIn(tween(0)) togetherWith fadeOut(tween(0))
                        } else {
                            val stagger = (index * 24).coerceAtMost(140)
                            (slideInVertically(tween(260, delayMillis = stagger)) { it } +
                                fadeIn(tween(220, delayMillis = stagger))) togetherWith
                                (slideOutVertically(tween(200, delayMillis = stagger)) { -it } +
                                    fadeOut(tween(160, delayMillis = stagger)))
                        }
                    },
                    label = "otpDigit_$index",
                ) { digit ->
                    Text(text = digit.toString(), style = style, color = color)
                }
            }
        }
    }
}

/**
 * Smooth rolling integer counter (e.g. account count, HOTP counter).
 */
@Composable
fun AnimatedCounterText(
    count: Int,
    style: TextStyle = MaterialTheme.typography.bodyMedium,
    color: Color = MaterialTheme.colorScheme.onSurfaceVariant,
    suffix: String = "",
) {
    val reduceMotion = rememberReduceMotion()
    Row(verticalAlignment = Alignment.CenterVertically) {
        AnimatedContent(
            targetState = count,
            transitionSpec = {
                if (reduceMotion) {
                    fadeIn(tween(0)) togetherWith fadeOut(tween(0))
                } else {
                    (slideInVertically(tween(220)) { -it } + fadeIn(tween(180))) togetherWith
                        (slideOutVertically(tween(180)) { it } + fadeOut(tween(140)))
                }
            },
            label = "counterRoll",
        ) { value ->
            Text(text = value.toString(), style = style, color = color)
        }
        if (suffix.isNotEmpty()) {
            Text(text = suffix, style = style, color = color)
        }
    }
}

/**
 * Animated Copy -> Checkmark morph icon button for crisp tactile confirmation.
 */
@Composable
fun AnimatedCopyIconButton(
    copied: Boolean,
    contentDescription: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val reduceMotion = rememberReduceMotion()
    val tint by animateColorAsState(
        targetValue = if (copied) Color(0xFF34D399) else MaterialTheme.colorScheme.onSurfaceVariant,
        animationSpec = if (reduceMotion) tween(0) else tween(200),
        label = "copyTint",
    )
    IconButton(onClick = onClick, modifier = modifier) {
        AnimatedContent(
            targetState = copied,
            transitionSpec = {
                if (reduceMotion) {
                    fadeIn(tween(0)) togetherWith fadeOut(tween(0))
                } else {
                    (scaleIn(spring(dampingRatio = Spring.DampingRatioMediumBouncy)) + fadeIn(tween(150))) togetherWith
                        (scaleOut(tween(120)) + fadeOut(tween(120)))
                }
            },
            label = "copyIconMorph",
        ) { isCopied ->
            Icon(
                imageVector = if (isCopied) Icons.Rounded.Check else Icons.Rounded.ContentCopy,
                contentDescription = if (isCopied) "Copied" else contentDescription,
                tint = tint,
            )
        }
    }
}

@Composable
fun SectionHeading(
    text: String,
    modifier: Modifier = Modifier,
) {
    Text(
        text = text,
        style = MaterialTheme.typography.labelLarge,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = modifier
            .padding(start = 6.dp, top = 8.dp, bottom = 4.dp)
            .semantics { heading() },
    )
}

@Composable
fun SectionCard(
    modifier: Modifier = Modifier,
    padding: Dp = 16.dp,
    content: @Composable ColumnScope.() -> Unit,
) {
    val extra = LocalSecureAuthColors.current
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        color = MaterialTheme.colorScheme.surface.copy(alpha = if (extra.isDark) 0.90f else 1f),
        contentColor = MaterialTheme.colorScheme.onSurface,
        border = BorderStroke(1.dp, extra.cardBorder),
        tonalElevation = 0.dp,
    ) {
        Column(
            modifier = Modifier.padding(padding),
            verticalArrangement = Arrangement.spacedBy(10.dp),
            content = content,
        )
    }
}

@Composable
fun SettingsNavigationRow(
    icon: ImageVector,
    title: String,
    subtitle: String? = null,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    badge: String? = null,
    showDivider: Boolean = false,
) {
    val extra = LocalSecureAuthColors.current
    Column(modifier = modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 58.dp)
                .clickable(onClick = onClick)
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(38.dp)
                    .clip(RoundedCornerShape(12.dp))
                    .background(extra.iconWellBg)
                    .border(1.dp, extra.iconWellBorder, RoundedCornerShape(12.dp)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(19.dp),
                )
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(text = title, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
                if (!subtitle.isNullOrBlank()) {
                    Text(text = subtitle, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            if (badge != null) {
                StatusBadge(text = badge)
            }
            Icon(
                imageVector = Icons.Rounded.ChevronRight,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(20.dp),
            )
        }
        if (showDivider) {
            HorizontalDivider(
                thickness = 0.75.dp,
                color = extra.dividerHairline,
                modifier = Modifier.padding(start = 68.dp, end = 16.dp),
            )
        }
    }
}

@Composable
fun StatusBadge(
    text: String,
    modifier: Modifier = Modifier,
) {
    val extra = LocalSecureAuthColors.current
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(999.dp),
        color = MaterialTheme.colorScheme.surfaceVariant,
        contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
        border = BorderStroke(0.75.dp, extra.cardBorder),
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
        )
    }
}
