package dev.normacore.ncmesh.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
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
import dev.normacore.ncmesh.settings.NcmeshSettings

object NcmeshColors {
    val StatusOnline = Color(0xFF22C55E)
    val StatusWarning = Color(0xFFF59E0B)
    val StatusError = Color(0xFFEF4444)
    val StatusOffline = Color(0xFF64748B)
}

private val DarkColors = darkColorScheme(
    primary = Color(0xFF2DD4BF),
    onPrimary = Color(0xFF042F2E),
    primaryContainer = Color(0xFF0F3D39),
    onPrimaryContainer = Color(0xFF99F6E4),
    secondary = Color(0xFF60A5FA),
    onSecondary = Color(0xFF0B2545),
    secondaryContainer = Color(0xFF172C47),
    onSecondaryContainer = Color(0xFFDBEAFE),
    background = Color(0xFF0A0F16),
    onBackground = Color(0xFFE6EDF3),
    surface = Color(0xFF0D141D),
    onSurface = Color(0xFFE6EDF3),
    surfaceVariant = Color(0xFF16202E),
    onSurfaceVariant = Color(0xFF94A3B8),
    surfaceContainerLowest = Color(0xFF080C12),
    surfaceContainerLow = Color(0xFF0F1722),
    surfaceContainer = Color(0xFF131D2A),
    surfaceContainerHigh = Color(0xFF1A2636),
    surfaceContainerHighest = Color(0xFF213044),
    outline = Color(0xFF334155),
    outlineVariant = Color(0xFF1E2B3C),
    error = Color(0xFFF87171),
    onError = Color(0xFF450A0A),
    errorContainer = Color(0xFF451217),
    onErrorContainer = Color(0xFFFECACA),
)

private val LightColors = lightColorScheme(
    primary = Color(0xFF0F766E),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFCCFBF1),
    onPrimaryContainer = Color(0xFF042F2E),
    secondary = Color(0xFF1D4ED8),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFDBEAFE),
    onSecondaryContainer = Color(0xFF172554),
    background = Color(0xFFF4F7FA),
    onBackground = Color(0xFF0F172A),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFE8EEF5),
    onSurfaceVariant = Color(0xFF475569),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFF8FAFC),
    surfaceContainer = Color(0xFFFFFFFF),
    surfaceContainerHigh = Color(0xFFF1F5F9),
    surfaceContainerHighest = Color(0xFFE2E8F0),
    outline = Color(0xFFCBD5E1),
    outlineVariant = Color(0xFFE2E8F0),
    error = Color(0xFFDC2626),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFEE2E2),
    onErrorContainer = Color(0xFF7F1D1D),
)

/** Typography strictly >= NcmeshSettings.Standard.ui.minFontSp (12sp). */
fun ncmeshTypography(settings: NcmeshSettings = NcmeshSettings.Standard): Typography {
    val minSp = settings.ui.minFontSp.coerceAtLeast(12f)
    return Typography(
        titleLarge = TextStyle(fontSize = 20f.coerceAtLeast(minSp).sp, fontWeight = FontWeight.SemiBold, lineHeight = 26.sp),
        titleMedium = TextStyle(fontSize = 16f.coerceAtLeast(minSp).sp, fontWeight = FontWeight.SemiBold, lineHeight = 22.sp),
        titleSmall = TextStyle(fontSize = 14f.coerceAtLeast(minSp).sp, fontWeight = FontWeight.SemiBold, lineHeight = 20.sp),
        bodyLarge = TextStyle(fontSize = 15f.coerceAtLeast(minSp).sp, lineHeight = 22.sp),
        bodyMedium = TextStyle(fontSize = 14f.coerceAtLeast(minSp).sp, lineHeight = 20.sp),
        bodySmall = TextStyle(fontSize = 12f.coerceAtLeast(minSp).sp, lineHeight = 17.sp),
        labelLarge = TextStyle(fontSize = 14f.coerceAtLeast(minSp).sp, fontWeight = FontWeight.Medium),
        labelMedium = TextStyle(fontSize = 12f.coerceAtLeast(minSp).sp, fontWeight = FontWeight.Medium),
        labelSmall = TextStyle(
            fontSize = 12f.coerceAtLeast(minSp).sp,
            fontFamily = FontFamily.Monospace,
            lineHeight = 17.sp,
        ),
    )
}

@Composable
fun NcmeshTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        typography = ncmeshTypography(),
        content = content,
    )
}
