package dev.normacore.ncmesh.voice.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.VolumeUp
import androidx.compose.material.icons.filled.BluetoothAudio
import androidx.compose.material.icons.filled.CallEnd
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Headset
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.MicOff
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PhoneInTalk
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.normacore.ncmesh.voice.model.AudioRouteKind
import dev.normacore.ncmesh.voice.model.ParticipantSnapshot
import dev.normacore.ncmesh.voice.model.VoiceUiState
import dev.normacore.ncmesh.voice.service.VoiceCallController

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ActiveCallScreen(state: VoiceUiState) {
    val context = LocalContext.current
    var showAudioSheet by rememberSaveable { mutableStateOf(false) }
    var showDiagnosticsSheet by rememberSaveable { mutableStateOf(false) }

    val participants = state.status.participants
    val remotePeers = participants.filterNot { it.isSelf }
    val isRingingOut = state.status.outgoingRingStatus in setOf("dialing", "ringing")
    val shareableInvite = state.status.shortCallUrl.ifBlank { state.status.inviteToken }
    val hasShortLink = state.status.shortCallUrl.isNotBlank()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(VoicePalette.Bg)
            .padding(horizontal = 20.dp, vertical = 14.dp),
    ) {
        // Minimal Phone Call Header
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Surface(
                    color = VoicePalette.TealSoft,
                    shape = RoundedCornerShape(999.dp),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(5.dp),
                    ) {
                        Icon(
                            Icons.Default.Lock,
                            contentDescription = null,
                            tint = VoicePalette.Teal,
                            modifier = Modifier.size(13.dp),
                        )
                        Text(
                            text = if (state.onHold) "On Hold" else "E2E",
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = if (state.onHold) VoicePalette.Brass else VoicePalette.Teal,
                        )
                    }
                }
                if (state.status.locked) {
                    Surface(
                        color = VoicePalette.BrassSoft,
                        shape = RoundedCornerShape(999.dp),
                    ) {
                        Text(
                            text = "Locked",
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = VoicePalette.Brass,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                        )
                    }
                }
            }

            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                if (state.status.isHost && !state.status.locked && shareableInvite.isNotEmpty()) {
                    OutlinedButton(
                        onClick = {
                            copyText(context, "Voice Room Link", shareableInvite)
                            VoiceCallController.showToast(
                                if (hasShortLink) "Call link copied" else "Invite key copied",
                            )
                        },
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                        shape = RoundedCornerShape(999.dp),
                    ) {
                        Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(14.dp))
                        Spacer(Modifier.width(5.dp))
                        Text(if (hasShortLink) "Link" else "Invite", fontSize = 12.sp)
                    }
                }
                if (state.status.isHost) {
                    OutlinedButton(
                        onClick = { VoiceCallController.toggleRoomLocked() },
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                        shape = RoundedCornerShape(999.dp),
                    ) {
                        Icon(
                            if (state.status.locked) Icons.Default.LockOpen else Icons.Default.Lock,
                            contentDescription = if (state.status.locked) "Unlock room" else "Lock room",
                            modifier = Modifier.size(14.dp),
                        )
                        Spacer(Modifier.width(4.dp))
                        Text(if (state.status.locked) "Unlock" else "Lock", fontSize = 12.sp)
                    }
                }
                IconButton(onClick = { showDiagnosticsSheet = true }) {
                    Icon(Icons.Default.Info, contentDescription = "Call details", tint = VoicePalette.TextMuted)
                }
            }
        }

        // Main Call Stage (Centered Hero for 1-to-1 / Solo, 2-Column Grid for Group Rooms)
        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth(),
            contentAlignment = Alignment.Center,
        ) {
            if (remotePeers.size <= 1) {
                val heroPeer = remotePeers.firstOrNull()
                val heroName = when {
                    heroPeer != null -> heroPeer.name
                    isRingingOut && state.status.outgoingTargetName.isNotBlank() -> state.status.outgoingTargetName
                    else -> state.status.roomName.ifBlank { state.status.displayName }
                }
                val heroSpeaking = heroPeer?.speaking ?: (state.localSpeaking && !state.status.muted)

                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.Center,
                    modifier = Modifier.padding(horizontal = 16.dp),
                ) {
                    AvatarCircle(
                        name = heroName,
                        seed = heroPeer?.peerId ?: heroName,
                        size = 112.dp,
                        speaking = heroSpeaking,
                    )
                    Spacer(Modifier.height(22.dp))
                    Text(
                        text = heroName,
                        style = MaterialTheme.typography.headlineMedium,
                        textAlign = TextAlign.Center,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Spacer(Modifier.height(8.dp))
                    val subtitle = when {
                        state.onHold -> "Call on hold · ${formatCallDuration(state.callDurationSec)}"
                        state.status.outgoingRingStatus == "ringing" -> "Ringing…"
                        state.status.outgoingRingStatus == "dialing" -> "Dialing…"
                        heroPeer != null -> formatCallDuration(state.callDurationSec)
                        else -> "Waiting for others · ${formatCallDuration(state.callDurationSec)}"
                    }
                    Text(
                        text = subtitle,
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Medium,
                        color = if (isRingingOut) VoicePalette.Brass else VoicePalette.Teal,
                    )

                    if (isRingingOut) {
                        Spacer(Modifier.height(14.dp))
                        TextButton(onClick = { VoiceCallController.cancelOutgoingRing() }) {
                            Text("Cancel Ring", color = VoicePalette.Brass, fontSize = 14.sp)
                        }
                    } else if (heroPeer == null && state.status.isHost) {
                        Spacer(Modifier.height(22.dp))
                        if (state.status.locked) {
                            Text(
                                text = "Room locked — tap Unlock for a fresh link",
                                fontSize = 13.sp,
                                color = VoicePalette.Brass,
                                textAlign = TextAlign.Center,
                            )
                        } else if (shareableInvite.isNotEmpty()) {
                            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                Button(
                                    onClick = {
                                        copyText(context, "Voice Room Link", shareableInvite)
                                        VoiceCallController.showToast(
                                            if (hasShortLink) "Call link copied" else "Invite key copied",
                                        )
                                    },
                                    shape = RoundedCornerShape(999.dp),
                                ) {
                                    Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text(
                                        if (hasShortLink) "Copy Link" else "Copy Key",
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.Bold,
                                    )
                                }
                                OutlinedButton(
                                    onClick = {
                                        shareText(context, "Join my MyMesh Voice Room", shareableInvite)
                                    },
                                    shape = RoundedCornerShape(999.dp),
                                ) {
                                    Icon(Icons.Default.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(6.dp))
                                    Text("Share", fontSize = 13.sp)
                                }
                            }
                        }
                    }
                }
            } else {
                Column(modifier = Modifier.fillMaxSize()) {
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = state.status.roomName.ifBlank { "Voice Room" },
                        style = MaterialTheme.typography.headlineSmall,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = "${formatCallDuration(state.callDurationSec)} · ${participants.size} participants",
                        fontSize = 13.sp,
                        color = VoicePalette.Teal,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Spacer(Modifier.height(14.dp))
                    LazyVerticalGrid(
                        columns = GridCells.Fixed(2),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        modifier = Modifier.weight(1f),
                    ) {
                        items(participants, key = { it.peerId.ifEmpty { "${it.name}-${it.slot}" } }) { p ->
                            ParticipantTile(
                                participant = p,
                                localSpeaking = state.localSpeaking,
                            )
                        }
                    }
                }
            }
        }

        // Native Phone-Style Control Pad + Centered End Call Button
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = 8.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(18.dp),
        ) {
            Surface(
                color = VoicePalette.Surface,
                shape = RoundedCornerShape(26.dp),
                border = BorderStroke(1.dp, VoicePalette.Border),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 16.dp),
                    horizontalArrangement = Arrangement.SpaceEvenly,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    CallDockButton(
                        label = if (state.status.muted) "Unmute" else "Mute",
                        active = state.status.muted,
                        activeColor = VoicePalette.Red,
                        onClick = { VoiceCallController.toggleMute() },
                    ) {
                        Icon(
                            imageVector = if (state.status.muted) Icons.Default.MicOff else Icons.Default.Mic,
                            contentDescription = "Mute",
                            tint = Color.White,
                        )
                    }

                    CallDockButton(
                        label = state.audioRoute.label,
                        active = state.audioRoute != AudioRouteKind.EARPIECE,
                        activeColor = VoicePalette.Teal,
                        onClick = { showAudioSheet = true },
                    ) {
                        Icon(
                            imageVector = routeIcon(state.audioRoute),
                            contentDescription = "Audio Output",
                            tint = Color.White,
                        )
                    }

                    CallDockButton(
                        label = if (state.onHold) "Resume" else "Hold",
                        active = state.onHold,
                        activeColor = VoicePalette.Brass,
                        onClick = { VoiceCallController.toggleHold() },
                    ) {
                        Icon(
                            imageVector = if (state.onHold) Icons.Default.PlayArrow else Icons.Default.Pause,
                            contentDescription = "Hold",
                            tint = Color.White,
                        )
                    }
                }
            }

            IconButton(
                onClick = { VoiceCallController.hangupCall() },
                modifier = Modifier
                    .size(72.dp)
                    .clip(CircleShape)
                    .background(VoicePalette.Red),
            ) {
                Icon(
                    Icons.Default.CallEnd,
                    contentDescription = "End Call",
                    tint = Color.White,
                    modifier = Modifier.size(32.dp),
                )
            }
        }
    }

    if (showAudioSheet) {
        val routes = state.availableRoutes.ifEmpty {
            listOf(AudioRouteKind.EARPIECE, AudioRouteKind.SPEAKER)
        }
        ModalBottomSheet(
            onDismissRequest = { showAudioSheet = false },
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
            containerColor = VoicePalette.Surface,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text("Audio Output", style = MaterialTheme.typography.headlineSmall)
                Spacer(Modifier.height(4.dp))
                routes.forEach { route ->
                    val selected = route == state.audioRoute
                    Surface(
                        color = if (selected) VoicePalette.TealSoft else VoicePalette.Surface2,
                        shape = RoundedCornerShape(14.dp),
                        border = BorderStroke(1.dp, if (selected) VoicePalette.Teal else VoicePalette.Border),
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                VoiceCallController.selectAudioRoute(route)
                                showAudioSheet = false
                            },
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 14.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            Icon(
                                imageVector = routeIcon(route),
                                contentDescription = null,
                                tint = if (selected) VoicePalette.Teal else VoicePalette.TextMuted,
                            )
                            Text(
                                text = route.label,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.weight(1f),
                            )
                            if (selected) {
                                Icon(Icons.Default.Check, contentDescription = "Selected", tint = VoicePalette.Teal)
                            }
                        }
                    }
                }
            }
        }
    }

    if (showDiagnosticsSheet) {
        ModalBottomSheet(
            onDismissRequest = { showDiagnosticsSheet = false },
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
            containerColor = VoicePalette.Surface,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text("Call Details", style = MaterialTheme.typography.headlineSmall)
                Text(
                    text = "${if (state.status.isHost) "Host" else "Participant"} · TX G.711 u-law 16k · RX ${state.rxCodecLabel}",
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    color = VoicePalette.Teal,
                )
                Text(
                    text = "TX ${state.status.txPackets} pkts (${state.status.txBytes} B) · RX ${state.status.rxPackets} pkts (${state.status.rxBytes} B) · Route ${state.audioRoute.label}",
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    color = VoicePalette.TextMuted,
                )
                if (state.status.isHost && !state.status.locked) {
                    Spacer(Modifier.height(4.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        if (state.status.shortCallUrl.isNotBlank()) {
                            OutlinedButton(
                                onClick = {
                                    copyText(context, "Call Link", state.status.shortCallUrl)
                                    VoiceCallController.showToast("Short call link copied")
                                },
                                shape = RoundedCornerShape(10.dp),
                            ) {
                                Text("Copy Short Link", fontSize = 12.sp)
                            }
                        }
                        if (state.status.inviteToken.isNotBlank()) {
                            OutlinedButton(
                                onClick = {
                                    copyText(context, "Full Invite Key", state.status.inviteToken)
                                    VoiceCallController.showToast("Full invite key copied")
                                },
                                shape = RoundedCornerShape(10.dp),
                            ) {
                                Text("Copy Full Key", fontSize = 12.sp)
                            }
                        }
                    }
                }
                if (state.status.events.isNotEmpty()) {
                    Spacer(Modifier.height(4.dp))
                    state.status.events.takeLast(6).forEach { ev ->
                        Text("• ${ev.message}", fontSize = 12.sp, color = VoicePalette.TextMuted)
                    }
                }
            }
        }
    }
}

@Composable
private fun ParticipantTile(
    participant: ParticipantSnapshot,
    localSpeaking: Boolean,
) {
    val isSpeaking = if (participant.isSelf) localSpeaking && !participant.muted else participant.speaking
    Surface(
        color = VoicePalette.Surface,
        shape = RoundedCornerShape(18.dp),
        border = BorderStroke(
            width = if (isSpeaking) 2.dp else 1.dp,
            color = if (isSpeaking) VoicePalette.Teal else VoicePalette.Border,
        ),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 18.dp, horizontal = 12.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            AvatarCircle(
                name = participant.name,
                seed = participant.peerId.ifEmpty { participant.name },
                size = 58.dp,
                speaking = isSpeaking,
            )
            Spacer(Modifier.height(10.dp))
            Text(
                text = if (participant.isSelf) "${participant.name} (You)" else participant.name,
                fontSize = 14.sp,
                fontWeight = FontWeight.SemiBold,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(Modifier.height(2.dp))
            Text(
                text = when {
                    participant.muted -> "Muted"
                    isSpeaking -> "Speaking"
                    participant.isHost -> "Host"
                    else -> "Connected"
                },
                fontSize = 12.sp,
                color = when {
                    participant.muted -> VoicePalette.Red
                    isSpeaking -> VoicePalette.Teal
                    else -> VoicePalette.TextMuted
                },
            )
        }
    }
}

@Composable
private fun CallDockButton(
    label: String,
    active: Boolean,
    activeColor: Color,
    onClick: () -> Unit,
    icon: @Composable () -> Unit,
) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        IconButton(
            onClick = onClick,
            modifier = Modifier
                .size(56.dp)
                .clip(CircleShape)
                .background(if (active) activeColor else VoicePalette.Surface2),
        ) {
            icon()
        }
        Spacer(Modifier.height(6.dp))
        Text(
            text = label,
            fontSize = 12.sp,
            color = VoicePalette.TextMuted,
        )
    }
}

private fun routeIcon(route: AudioRouteKind) = when (route) {
    AudioRouteKind.BLUETOOTH -> Icons.Default.BluetoothAudio
    AudioRouteKind.WIRED_HEADSET -> Icons.Default.Headset
    AudioRouteKind.SPEAKER -> Icons.AutoMirrored.Filled.VolumeUp
    AudioRouteKind.EARPIECE -> Icons.Default.PhoneInTalk
}
