package com.secureauth.core.designsystem

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

// Original SecureAuth calm, high-contrast palette (WCAG AA compliant)
private val BrandTeal = Color(0xFF0F766E)
private val BrandTealLight = Color(0xFF5EEAD4)
private val BrandSlate = Color(0xFF1E293B)
private val SurfaceLight = Color(0xFFF8FAFC)
private val CardLight = Color(0xFFFFFFFF)
private val SurfaceDark = Color(0xFF0B1120)
private val CardDark = Color(0xFF111827)
private val WarningAmber = Color(0xFFD97706)
private val ErrorCrimson = Color(0xFFDC2626)

private val LightColors = lightColorScheme(
    primary = BrandTeal,
    onPrimary = Color.White,
    primaryContainer = Color(0xFFCCFBF1),
    onPrimaryContainer = Color(0xFF115E59),
    secondary = Color(0xFF334155),
    onSecondary = Color.White,
    background = SurfaceLight,
    onBackground = BrandSlate,
    surface = CardLight,
    onSurface = BrandSlate,
    surfaceVariant = Color(0xFFE2E8F0),
    onSurfaceVariant = Color(0xFF475569),
    tertiary = WarningAmber,
    error = ErrorCrimson,
)

private val DarkColors = darkColorScheme(
    primary = BrandTealLight,
    onPrimary = Color(0xFF042F2E),
    primaryContainer = Color(0xFF134E4A),
    onPrimaryContainer = Color(0xFFCCFBF1),
    secondary = Color(0xFF94A3B8),
    onSecondary = Color(0xFF0F172A),
    background = SurfaceDark,
    onBackground = Color(0xFFF1F5F9),
    surface = CardDark,
    onSurface = Color(0xFFF1F5F9),
    surfaceVariant = Color(0xFF1E293B),
    onSurfaceVariant = Color(0xFF94A3B8),
    tertiary = Color(0xFFFBBF24),
    error = Color(0xFFF87171),
)

/**
 * Tabular numeral OTP typography prevents horizontal jitter during countdown ticks.
 */
val OtpCodeTextStyle = TextStyle(
    fontFamily = FontFamily.Monospace,
    fontWeight = FontWeight.SemiBold,
    fontSize = 28.sp,
    letterSpacing = 2.sp,
    fontFeatureSettings = "tnum",
)

private val SecureAuthTypography = Typography(
    headlineMedium = TextStyle(
        fontWeight = FontWeight.Bold,
        fontSize = 24.sp,
        lineHeight = 32.sp,
    ),
    titleLarge = TextStyle(
        fontWeight = FontWeight.SemiBold,
        fontSize = 20.sp,
        lineHeight = 28.sp,
    ),
    titleMedium = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 16.sp,
        lineHeight = 22.sp,
    ),
    bodyMedium = TextStyle(
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp,
    ),
    labelMedium = TextStyle(
        fontWeight = FontWeight.Medium,
        fontSize = 12.sp,
        lineHeight = 16.sp,
    ),
)

@Composable
fun SecureAuthTheme(
    darkTheme: Boolean,
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        typography = SecureAuthTypography,
        content = content,
    )
}
