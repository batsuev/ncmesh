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

private val DarkColors = darkColorScheme(
    primary = Color(0xFF5EEAD4),
    onPrimary = Color(0xFF003731),
    primaryContainer = Color(0xFF005048),
    onPrimaryContainer = Color(0xFF99F6E4),
    secondary = Color(0xFF93C5FD),
    onSecondary = Color(0xFF003063),
    secondaryContainer = Color(0xFF1E3A5F),
    onSecondaryContainer = Color(0xFFDBEAFE),
    background = Color(0xFF0B1117),
    onBackground = Color(0xFFE6EDF3),
    surface = Color(0xFF111923),
    onSurface = Color(0xFFE6EDF3),
    surfaceVariant = Color(0xFF1B2635),
    onSurfaceVariant = Color(0xFFA9B7C6),
    error = Color(0xFFFCA5A5),
    onError = Color(0xFF690005),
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
    background = Color(0xFFF6F8FA),
    onBackground = Color(0xFF0F172A),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFE9EEF5),
    onSurfaceVariant = Color(0xFF475569),
    error = Color(0xFFDC2626),
    onError = Color(0xFFFFFFFF),
)

/** Typography guaranteed >= NcmeshSettings.Standard.ui.minFontSp (12sp). */
fun ncmeshTypography(settings: NcmeshSettings = NcmeshSettings.Standard): Typography {
    val minSp = settings.ui.minFontSp.coerceAtLeast(12f)
    return Typography(
        titleLarge = TextStyle(fontSize = 20f.coerceAtLeast(minSp).sp, fontWeight = FontWeight.SemiBold),
        titleMedium = TextStyle(fontSize = 16f.coerceAtLeast(minSp).sp, fontWeight = FontWeight.SemiBold),
        titleSmall = TextStyle(fontSize = 14f.coerceAtLeast(minSp).sp, fontWeight = FontWeight.SemiBold),
        bodyLarge = TextStyle(fontSize = 15f.coerceAtLeast(minSp).sp),
        bodyMedium = TextStyle(fontSize = 14f.coerceAtLeast(minSp).sp),
        bodySmall = TextStyle(fontSize = 12f.coerceAtLeast(minSp).sp),
        labelLarge = TextStyle(fontSize = 14f.coerceAtLeast(minSp).sp, fontWeight = FontWeight.Medium),
        labelMedium = TextStyle(fontSize = 12f.coerceAtLeast(minSp).sp, fontWeight = FontWeight.Medium),
        labelSmall = TextStyle(fontSize = 12f.coerceAtLeast(minSp).sp, fontFamily = FontFamily.Monospace),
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
