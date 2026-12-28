package dev.normacore.ncmesh.voice.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

object VoicePalette {
    val Bg = Color(0xFF0A0F1A)
    val Surface = Color(0xFF111827)
    val Surface2 = Color(0xFF1C2536)
    val Border = Color(0xFF243045)
    val Text = Color(0xFFF1F5FB)
    val TextMuted = Color(0xFF94A3B8)
    val Teal = Color(0xFF14B8A6)
    val TealSoft = Color(0x2E14B8A6)
    val Brass = Color(0xFFF5A623)
    val BrassSoft = Color(0x2BF5A623)
    val Green = Color(0xFF22C55E)
    val GreenSoft = Color(0x2E22C55E)
    val Red = Color(0xFFEF4444)
    val RedSoft = Color(0x2EEF4444)
}

private val VoiceColorScheme = darkColorScheme(
    primary = VoicePalette.Teal,
    onPrimary = Color(0xFF042F2E),
    secondary = VoicePalette.Brass,
    onSecondary = Color(0xFF1F1300),
    background = VoicePalette.Bg,
    onBackground = VoicePalette.Text,
    surface = VoicePalette.Surface,
    onSurface = VoicePalette.Text,
    surfaceVariant = VoicePalette.Surface2,
    onSurfaceVariant = VoicePalette.TextMuted,
    outline = VoicePalette.Border,
    error = VoicePalette.Red,
    onError = Color.White,
)

private val VoiceTypography = Typography(
    headlineSmall = TextStyle(fontSize = 22.sp, fontWeight = FontWeight.Bold, color = VoicePalette.Text),
    titleMedium = TextStyle(fontSize = 16.sp, fontWeight = FontWeight.SemiBold, color = VoicePalette.Text),
    bodyMedium = TextStyle(fontSize = 14.sp, fontWeight = FontWeight.Normal, color = VoicePalette.Text),
    bodySmall = TextStyle(fontSize = 12.sp, fontWeight = FontWeight.Normal, color = VoicePalette.TextMuted),
    labelMedium = TextStyle(fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = VoicePalette.Text),
)

@Composable
fun NcmeshVoiceTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = VoiceColorScheme,
        typography = VoiceTypography,
        content = content,
    )
}
