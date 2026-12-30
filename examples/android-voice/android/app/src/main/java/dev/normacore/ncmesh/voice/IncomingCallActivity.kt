package dev.normacore.ncmesh.voice

import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.CallEnd
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.normacore.ncmesh.voice.service.VoiceCallController
import dev.normacore.ncmesh.voice.ui.NcmeshVoiceTheme
import dev.normacore.ncmesh.voice.ui.VoicePalette

/**
 * Full-screen lockscreen incoming call UI launched by `NcmeshCallConnection.onShowIncomingCallUi()`
 * and `Notification.CallStyle.forIncomingCall`.
 */
class IncomingCallActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        configureLockscreenVisibility()
        VoiceCallController.init(applicationContext)

        val callId = intent.getStringExtra(EXTRA_CALL_ID).orEmpty()
        val callerName = intent.getStringExtra(EXTRA_CALLER_NAME).orEmpty().ifBlank { "ncmesh Caller" }
        val roomName = intent.getStringExtra(EXTRA_ROOM_NAME).orEmpty().ifBlank { "ncmesh Voice Call" }

        setContent {
            NcmeshVoiceTheme {
                val uiState by VoiceCallController.uiState.collectAsState()
                LaunchedEffect(uiState.status.incomingRing, uiState.status.state) {
                    val activeRing = uiState.status.incomingRing
                    if (activeRing == null && uiState.status.state != "ringing") {
                        finish()
                    }
                }

                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(VoicePalette.Bg)
                        .windowInsetsPadding(WindowInsets.safeDrawing)
                        .padding(horizontal = 24.dp, vertical = 48.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Text(
                            text = "POST-QUANTUM ENCRYPTED CALL",
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = VoicePalette.Teal,
                        )
                        Spacer(Modifier.height(28.dp))
                        Box(
                            modifier = Modifier
                                .size(96.dp)
                                .clip(CircleShape)
                                .background(VoicePalette.TealSoft),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                text = callerName.take(2).uppercase(),
                                fontSize = 32.sp,
                                fontWeight = FontWeight.Bold,
                                color = VoicePalette.Teal,
                            )
                        }
                        Spacer(Modifier.height(20.dp))
                        Text(
                            text = callerName,
                            fontSize = 28.sp,
                            fontWeight = FontWeight.Bold,
                            color = VoicePalette.Text,
                        )
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = roomName,
                            fontSize = 15.sp,
                            color = VoicePalette.TextMuted,
                        )
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceEvenly,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            IconButton(
                                onClick = {
                                    VoiceCallController.declineIncomingCall(callId, "declined")
                                    finish()
                                },
                                modifier = Modifier
                                    .size(72.dp)
                                    .clip(CircleShape)
                                    .background(VoicePalette.Red),
                            ) {
                                Icon(
                                    Icons.Default.CallEnd,
                                    contentDescription = "Decline",
                                    tint = Color.White,
                                    modifier = Modifier.size(32.dp),
                                )
                            }
                            Spacer(Modifier.height(8.dp))
                            Text("Decline", fontSize = 14.sp, color = VoicePalette.TextMuted)
                        }

                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            IconButton(
                                onClick = {
                                    VoiceCallController.answerIncomingCall(callId)
                                    startActivity(
                                        Intent(this@IncomingCallActivity, MainActivity::class.java)
                                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
                                    )
                                    finish()
                                },
                                modifier = Modifier
                                    .size(72.dp)
                                    .clip(CircleShape)
                                    .background(VoicePalette.Green),
                            ) {
                                Icon(
                                    Icons.Default.Call,
                                    contentDescription = "Answer",
                                    tint = Color(0xFF052E16),
                                    modifier = Modifier.size(32.dp),
                                )
                            }
                            Spacer(Modifier.height(8.dp))
                            Text("Answer", fontSize = 14.sp, color = VoicePalette.Text)
                        }
                    }
                }
            }
        }
    }

    private fun configureLockscreenVisibility() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            setShowWhenLocked(true)
            setTurnScreenOn(true)
            getSystemService(KeyguardManager::class.java)?.requestDismissKeyguard(this, null)
        } else {
            @Suppress("DEPRECATION")
            window.addFlags(
                WindowManager.LayoutParams.FLAG_SHOW_WHEN_LOCKED or
                    WindowManager.LayoutParams.FLAG_TURN_SCREEN_ON,
            )
        }
    }

    companion object {
        private const val EXTRA_CALL_ID = "call_id"
        private const val EXTRA_CALLER_NAME = "caller_name"
        private const val EXTRA_ROOM_NAME = "room_name"

        fun createIntent(context: Context, callId: String, callerName: String, roomName: String): Intent =
            Intent(context, IncomingCallActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                putExtra(EXTRA_CALL_ID, callId)
                putExtra(EXTRA_CALLER_NAME, callerName)
                putExtra(EXTRA_ROOM_NAME, roomName)
            }
    }
}
