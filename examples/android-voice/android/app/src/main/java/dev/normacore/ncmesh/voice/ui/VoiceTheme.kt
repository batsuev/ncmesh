package dev.normacore.ncmesh.voice.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.abs

object VoicePalette {
    val Bg = Color(0xFF0A0F1A)
    val Surface = Color(0xFF111827)
    val Surface2 = Color(0xFF1A2334)
    val Border = Color(0xFF233046)
    val Text = Color(0xFFF3F6FC)
    val TextMuted = Color(0xFF94A3B8)
    val Teal = Color(0xFF14B8A6)
    val TealSoft = Color(0x2814B8A6)
    val Blue = Color(0xFF38BDF8)
    val BlueSoft = Color(0x2638BDF8)
    val Brass = Color(0xFFF5A623)
    val BrassSoft = Color(0x28F5A623)
    val Green = Color(0xFF22C55E)
    val GreenSoft = Color(0x2822C55E)
    val Red = Color(0xFFEF4444)
    val RedSoft = Color(0x28EF4444)

    private val avatarColors = listOf(
        Color(0xFF0D9488),
        Color(0xFF2563EB),
        Color(0xFF7C3AED),
        Color(0xFFD97706),
        Color(0xFF059669),
        Color(0xFFDB2777),
        Color(0xFF0284C7),
    )

    fun avatarColorFor(seed: String): Color {
        val h = abs(seed.hashCode())
        return avatarColors[h % avatarColors.size]
    }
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
    headlineMedium = TextStyle(fontSize = 26.sp, fontWeight = FontWeight.Bold, color = VoicePalette.Text),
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

fun initialsFor(name: String): String {
    val parts = name.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
    return when {
        parts.size >= 2 -> "${parts[0].first()}${parts[1].first()}".uppercase()
        parts.isNotEmpty() -> parts[0].take(2).uppercase()
        else -> "?"
    }
}

@Composable
fun AvatarCircle(
    name: String,
    seed: String = name,
    size: Dp = 44.dp,
    speaking: Boolean = false,
) {
    val base = VoicePalette.avatarColorFor(seed)
    val fontSize = (size.value * 0.36f).coerceAtLeast(13f).sp
    Box(
        modifier = Modifier
            .size(size)
            .clip(CircleShape)
            .background(base.copy(alpha = 0.24f))
            .border(
                width = if (speaking) 2.5.dp else 1.dp,
                color = if (speaking) VoicePalette.Teal else base.copy(alpha = 0.65f),
                shape = CircleShape,
            ),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = initialsFor(name),
            color = VoicePalette.Text,
            fontSize = fontSize,
            fontWeight = FontWeight.Bold,
        )
    }
}

fun formatCallDuration(totalSec: Long): String {
    val hrs = totalSec / 3600
    val mins = (totalSec % 3600) / 60
    val secs = totalSec % 60
    return if (hrs > 0) "%d:%02d:%02d".format(hrs, mins, secs) else "%02d:%02d".format(mins, secs)
}

fun formatRelativeTime(timestampMs: Long): String {
    val deltaSec = ((System.currentTimeMillis() - timestampMs) / 1000L).coerceAtLeast(0L)
    return when {
        deltaSec < 60 -> "Just now"
        deltaSec < 3600 -> "${deltaSec / 60}m ago"
        deltaSec < 86_400 -> "${deltaSec / 3600}h ago"
        else -> "${deltaSec / 86_400}d ago"
    }
}

fun copyText(context: Context, label: String, text: String) {
    val cm = context.getSystemService(ClipboardManager::class.java) ?: return
    cm.setPrimaryClip(ClipData.newPlainText(label, text))
}

fun readClipboard(context: Context): String {
    val cm = context.getSystemService(ClipboardManager::class.java) ?: return ""
    return cm.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty().trim()
}

fun shareText(context: Context, subject: String, text: String) {
    val intent = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_SUBJECT, subject)
        putExtra(Intent.EXTRA_TEXT, text)
    }
    context.startActivity(Intent.createChooser(intent, subject))
}
