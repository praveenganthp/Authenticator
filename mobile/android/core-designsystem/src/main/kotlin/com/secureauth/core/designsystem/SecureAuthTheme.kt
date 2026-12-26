package com.secureauth.core.designsystem

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Extended visual tokens for the Obsidian-Blue ambient glass design system.
 */
data class SecureAuthExtraColors(
    val ambientGlowTop: Color,
    val ambientGlowMid: Color,
    val cardBorder: Color,
    val dividerHairline: Color,
    val buttonGradientStart: Color,
    val buttonGradientEnd: Color,
    val iconWellBg: Color,
    val iconWellBorder: Color,
    val isDark: Boolean,
)

private val DarkExtraColors = SecureAuthExtraColors(
    ambientGlowTop = Color(0xFF1D4ED8),
    ambientGlowMid = Color(0xFF0B1E4A),
    cardBorder = Color(0x22FFFFFF),
    dividerHairline = Color(0x16FFFFFF),
    buttonGradientStart = Color(0xFF3B82F6),
    buttonGradientEnd = Color(0xFF1E3A8A),
    iconWellBg = Color(0xFF131B2C),
    iconWellBorder = Color(0x2660A5FA),
    isDark = true,
)

private val LightExtraColors = SecureAuthExtraColors(
    ambientGlowTop = Color(0xFFDBEAFE),
    ambientGlowMid = Color(0xFFEFF6FF),
    cardBorder = Color(0xFFE2E8F0),
    dividerHairline = Color(0xFFE2E8F0),
    buttonGradientStart = Color(0xFF2563EB),
    buttonGradientEnd = Color(0xFF1E40AF),
    iconWellBg = Color(0xFFEFF6FF),
    iconWellBorder = Color(0xFFBFDBFE),
    isDark = false,
)

val LocalSecureAuthColors = staticCompositionLocalOf { DarkExtraColors }

/**
 * WCAG 2.1 AA verified Obsidian & Electric-Blue palette (all text/surface ratios >= 4.5:1):
 * - Dark:  #F8FAFC on #0D121D (18.1:1), #A8B3C7 on #0D121D (8.7:1), #60A5FA on #0D121D (7.3:1)
 *          #FFFFFF on #1D4ED8 (6.7:1), #FFFFFF on #2563EB (5.2:1)
 * - Light: #0F172A on #FFFFFF (17.9:1), #475569 on #FFFFFF (7.5:1), #1D4ED8 on #FFFFFF (6.7:1)
 */
private val ObsidianBg = Color(0xFF05070D)
private val ObsidianCard = Color(0xFF0D121D)
private val ObsidianCardAlt = Color(0xFF141C2E)
private val ElectricBlue = Color(0xFF2563EB)
private val ElectricBlueLight = Color(0xFF60A5FA)
private val DeepRoyalBlue = Color(0xFF1D4ED8)
private val MutedDark = Color(0xFFA8B3C7)
private val InkDark = Color(0xFFF8FAFC)

private val LightBg = Color(0xFFF4F7FC)
private val LightCard = Color(0xFFFFFFFF)
private val LightCardAlt = Color(0xFFE8EEF8)
private val InkLight = Color(0xFF0F172A)
private val MutedLight = Color(0xFF475569)

private val DarkColors = darkColorScheme(
    primary = ElectricBlueLight,
    onPrimary = Color(0xFF061633),
    primaryContainer = Color(0xFF122854),
    onPrimaryContainer = Color(0xFFDBEAFE),
    secondary = Color(0xFF93C5FD),
    onSecondary = Color(0xFF061633),
    secondaryContainer = Color(0xFF141C2E),
    onSecondaryContainer = InkDark,
    background = ObsidianBg,
    onBackground = InkDark,
    surface = ObsidianCard,
    onSurface = InkDark,
    surfaceVariant = ObsidianCardAlt,
    onSurfaceVariant = MutedDark,
    outline = Color(0xFF334155),
    outlineVariant = Color(0xFF1E293B),
    tertiary = Color(0xFFFBBF24),
    error = Color(0xFFF87171),
    onError = Color(0xFF450A0A),
)

private val LightColors = lightColorScheme(
    primary = DeepRoyalBlue,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFDBEAFE),
    onPrimaryContainer = Color(0xFF1E3A8A),
    secondary = Color(0xFF334155),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFE2E8F0),
    onSecondaryContainer = InkLight,
    background = LightBg,
    onBackground = InkLight,
    surface = LightCard,
    onSurface = InkLight,
    surfaceVariant = LightCardAlt,
    onSurfaceVariant = MutedLight,
    outline = Color(0xFF94A3B8),
    outlineVariant = Color(0xFFCBD5E1),
    tertiary = Color(0xFFB45309),
    error = Color(0xFFB91C1C),
    onError = Color.White,
)

/**
 * WhatsApp's Android typeface is **Roboto** (`FontFamily.SansSerif` — native OS font,
 * zero external download, crisp legibility, authentic Android messaging clarity).
 * OTP digits use tabular monospace (`tnum`) to prevent jitter on tick transitions.
 */
private val AppFontFamily = FontFamily.SansSerif

val OtpCodeTextStyle = TextStyle(
    fontFamily = FontFamily.Monospace,
    fontWeight = FontWeight.Bold,
    fontSize = 30.sp,
    lineHeight = 36.sp,
    letterSpacing = 2.5.sp,
    fontFeatureSettings = "tnum",
)

val OtpCodeLargeTextStyle = TextStyle(
    fontFamily = FontFamily.Monospace,
    fontWeight = FontWeight.Bold,
    fontSize = 38.sp,
    lineHeight = 44.sp,
    letterSpacing = 3.sp,
    fontFeatureSettings = "tnum",
)

private val SecureAuthTypography = Typography(
    headlineLarge = TextStyle(
        fontFamily = AppFontFamily,
        fontWeight = FontWeight.Bold,
        fontSize = 30.sp,
        lineHeight = 36.sp,
        letterSpacing = (-0.6).sp,
    ),
    headlineMedium = TextStyle(
        fontFamily = AppFontFamily,
        fontWeight = FontWeight.Bold,
        fontSize = 26.sp,
        lineHeight = 32.sp,
        letterSpacing = (-0.4).sp,
    ),
    titleLarge = TextStyle(
        fontFamily = AppFontFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 20.sp,
        lineHeight = 26.sp,
        letterSpacing = (-0.2).sp,
    ),
    titleMedium = TextStyle(
        fontFamily = AppFontFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 16.sp,
        lineHeight = 22.sp,
    ),
    bodyLarge = TextStyle(
        fontFamily = AppFontFamily,
        fontWeight = FontWeight.Normal,
        fontSize = 16.sp,
        lineHeight = 24.sp,
    ),
    bodyMedium = TextStyle(
        fontFamily = AppFontFamily,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp,
    ),
    labelLarge = TextStyle(
        fontFamily = AppFontFamily,
        fontWeight = FontWeight.SemiBold,
        fontSize = 15.sp,
        lineHeight = 20.sp,
    ),
    labelMedium = TextStyle(
        fontFamily = AppFontFamily,
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 16.sp,
    ),
)

private val SecureAuthShapes = Shapes(
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(18.dp),
    large = RoundedCornerShape(24.dp),
)

@Composable
fun SecureAuthTheme(
    darkTheme: Boolean,
    content: @Composable () -> Unit,
) {
    val extra = if (darkTheme) DarkExtraColors else LightExtraColors
    val colors = if (darkTheme) DarkColors else LightColors
    CompositionLocalProvider(
        LocalSecureAuthColors provides extra,
        LocalContentColor provides colors.onBackground,
    ) {
        MaterialTheme(
            colorScheme = colors,
            typography = SecureAuthTypography,
            shapes = SecureAuthShapes,
            content = content,
        )
    }
}
