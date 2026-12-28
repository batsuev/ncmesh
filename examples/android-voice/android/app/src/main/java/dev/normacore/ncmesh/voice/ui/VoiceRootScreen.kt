package dev.normacore.ncmesh.voice.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.VolumeUp
import androidx.compose.material.icons.filled.BluetoothAudio
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.CallEnd
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Groups
import androidx.compose.material.icons.filled.Headset
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.MicOff
import androidx.compose.material.icons.filled.Pause
import androidx.compose.material.icons.filled.PersonAdd
import androidx.compose.material.icons.filled.PhoneInTalk
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.normacore.ncmesh.voice.VoiceAppSettings
import dev.normacore.ncmesh.voice.model.AudioRouteKind
import dev.normacore.ncmesh.voice.model.ParticipantSnapshot
import dev.normacore.ncmesh.voice.model.SavedContact
import dev.normacore.ncmesh.voice.model.VoiceAddressClassifier
import dev.normacore.ncmesh.voice.model.VoiceUiState
import dev.normacore.ncmesh.voice.service.VoiceCallController
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
fun VoiceRootScreen(
    state: VoiceUiState,
    pendingDeepLink: String?,
    onDeepLinkConsumed: () -> Unit,
) {
    val inCall = state.status.state in setOf("in_call", "dialing") ||
        (state.status.state == "ringing" && state.status.outgoingRingStatus.isNotEmpty())

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(VoicePalette.Bg)
            .windowInsetsPadding(WindowInsets.safeDrawing),
    ) {
        if (inCall) {
            ActiveCallScreen(state = state)
        } else {
            DialerHomeScreen(
                state = state,
                pendingDeepLink = pendingDeepLink,
                onDeepLinkConsumed = onDeepLinkConsumed,
            )
        }

        state.toast?.let { msg ->
            Surface(
                color = VoicePalette.Surface2,
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(1.dp, VoicePalette.Border),
                shadowElevation = 8.dp,
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .padding(bottom = 24.dp, start = 20.dp, end = 20.dp),
            ) {
                Text(
                    text = msg,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = VoicePalette.Text,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DialerHomeScreen(
    state: VoiceUiState,
    pendingDeepLink: String?,
    onDeepLinkConsumed: () -> Unit,
) {
    val context = LocalContext.current
    val settings = VoiceAppSettings.Standard
    var dialInput by rememberSaveable { mutableStateOf("") }
    var displayNameInput by rememberSaveable { mutableStateOf(state.status.displayName) }
    var roomNameInput by rememberSaveable { mutableStateOf("") }
    var relaysInput by rememberSaveable { mutableStateOf(VoiceCallController.getRelaysCsv()) }
    var showRelays by rememberSaveable { mutableStateOf(false) }

    LaunchedEffect(pendingDeepLink) {
        if (!pendingDeepLink.isNullOrBlank()) {
            dialInput = pendingDeepLink
            onDeepLinkConsumed()
        }
    }

    var qrBitmap by remember { mutableStateOf<Bitmap?>(null) }
    LaunchedEffect(state.status.callCard) {
        qrBitmap = withContext(Dispatchers.Default) {
            QrCodeGenerator.render(
                state.status.callCard,
                settings.ui.qrSizePx,
                settings.ui.maxQrPayloadBytes,
            )
        }
    }

    val isCall = VoiceAddressClassifier.isCallAddress(dialInput)
    val isRoom = VoiceAddressClassifier.isRoomInvite(dialInput)

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Spacer(Modifier.height(6.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column {
                    Text(
                        text = "ncmesh Voice",
                        style = MaterialTheme.typography.headlineSmall,
                    )
                    Text(
                        text = "Native Android Telecom · Browser Interop",
                        fontSize = 12.sp,
                        color = VoicePalette.TextMuted,
                    )
                }
                StatusBadge(
                    text = if (state.status.running) "Ready" else "Offline",
                    color = if (state.status.running) VoicePalette.Green else VoicePalette.TextMuted,
                    bg = if (state.status.running) VoicePalette.GreenSoft else VoicePalette.Surface2,
                )
            }
        }

        // Security & Phone API Posture Strip
        item {
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                StatusBadge(
                    text = if (state.phoneAccountRegistered) "Phone API: Registered" else "Phone API: Fallback",
                    color = if (state.phoneAccountRegistered) VoicePalette.Teal else VoicePalette.Brass,
                    bg = if (state.phoneAccountRegistered) VoicePalette.TealSoft else VoicePalette.BrassSoft,
                )
                StatusBadge(
                    text = if (state.seedCustodyLabel.startsWith("Android Keystore")) {
                        "Keystore AES-256-GCM"
                    } else {
                        state.seedCustodyLabel.take(36)
                    },
                    color = VoicePalette.Text,
                    bg = VoicePalette.Surface2,
                )
            }
        }

        // Availability + Personal Call Card
        item {
            SectionCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Accept Incoming Calls", style = MaterialTheme.typography.titleMedium)
                        Text(
                            text = if (state.status.running) {
                                "Listening on ncmesh (native Phone API ringing)"
                            } else {
                                "Enable to receive calls from browser or Android"
                            },
                            fontSize = 12.sp,
                            color = VoicePalette.TextMuted,
                        )
                    }
                    Switch(
                        checked = state.status.running,
                        onCheckedChange = { VoiceCallController.toggleAvailability(it) },
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = Color.White,
                            checkedTrackColor = VoicePalette.Teal,
                        ),
                    )
                }

                Spacer(Modifier.height(10.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedTextField(
                        value = displayNameInput,
                        onValueChange = { displayNameInput = it.take(settings.ui.maxDisplayNameChars) },
                        label = { Text("Your Caller Name", fontSize = 12.sp) },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    FilledTonalButton(
                        onClick = {
                            VoiceCallController.setDisplayName(displayNameInput)
                            VoiceCallController.showToast("Caller name updated")
                        },
                    ) {
                        Text("Save", fontSize = 13.sp)
                    }
                }

                if (state.status.callCard.isNotEmpty()) {
                    Spacer(Modifier.height(12.dp))
                    Text(
                        text = "Your Personal Call Card (paste in browser-voice to ring this phone)",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = VoicePalette.Teal,
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = state.status.callCard,
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                        color = VoicePalette.TextMuted,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(VoicePalette.Bg)
                            .padding(10.dp),
                    )
                    Spacer(Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = {
                                copyText(context, "ncmesh Call Card", state.status.callCard)
                                VoiceCallController.showToast("Call card copied")
                            },
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Copy Card", fontSize = 13.sp)
                        }
                        OutlinedButton(
                            onClick = { shareText(context, "Call me on ncmesh Voice", state.status.callCard) },
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(Icons.Default.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Share", fontSize = 13.sp)
                        }
                    }

                    qrBitmap?.let { bmp ->
                        Spacer(Modifier.height(10.dp))
                        Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                            Image(
                                bitmap = bmp.asImageBitmap(),
                                contentDescription = "Call Card QR Code",
                                modifier = Modifier
                                    .size(170.dp)
                                    .clip(RoundedCornerShape(12.dp))
                                    .background(Color.White)
                                    .padding(6.dp),
                            )
                        }
                    } ?: run {
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = "Post-quantum ML-KEM-768 + ML-DSA-65 call card (${state.status.callCard.length} chars) exceeds QR v40 capacity — use Copy Card or Share.",
                            fontSize = 12.sp,
                            color = VoicePalette.TextMuted,
                        )
                    }
                }
            }
        }

        // Call Peer / Join Browser Room
        item {
            SectionCard {
                Text("Call Browser / Join Voice Room", style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "Paste a browser ncmesh-voice:? room invite or a peer's ncmesh-call:? card.",
                    fontSize = 12.sp,
                    color = VoicePalette.TextMuted,
                )
                Spacer(Modifier.height(10.dp))
                OutlinedTextField(
                    value = dialInput,
                    onValueChange = { dialInput = it },
                    placeholder = { Text("ncmesh-call:?... or ncmesh-voice:?...", fontSize = 13.sp) },
                    minLines = 2,
                    maxLines = 4,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = {
                            val pasted = readClipboard(context)
                            if (pasted.isNotBlank()) dialInput = pasted
                        },
                    ) {
                        Icon(Icons.Default.ContentPaste, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Paste", fontSize = 13.sp)
                    }
                    if (isCall) {
                        OutlinedButton(
                            onClick = {
                                VoiceCallController.saveContact(
                                    VoiceAddressClassifier.extractDisplayName(dialInput),
                                    dialInput,
                                )
                            },
                        ) {
                            Icon(Icons.Default.PersonAdd, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Save", fontSize = 13.sp)
                        }
                    }
                    Button(
                        onClick = { VoiceCallController.dialOrJoin(dialInput) },
                        enabled = dialInput.isNotBlank(),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (isCall) VoicePalette.Green else VoicePalette.Teal,
                            contentColor = Color(0xFF042F2E),
                        ),
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(
                            imageVector = if (isCall) Icons.Default.Call else Icons.Default.Groups,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = when {
                                isCall -> "Call"
                                isRoom -> "Join Room"
                                else -> "Call / Join"
                            },
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                }
            }
        }

        // Start Group Voice Room (Browser-compatible invite)
        item {
            SectionCard {
                Text("Host Encrypted Group Room", style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "Creates a room up to 32 peers. Any desktop or mobile browser running examples/browser-voice/ can join with your invite code.",
                    fontSize = 12.sp,
                    color = VoicePalette.TextMuted,
                )
                Spacer(Modifier.height(10.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedTextField(
                        value = roomNameInput,
                        onValueChange = { roomNameInput = it.take(settings.ui.maxDisplayNameChars) },
                        placeholder = { Text("Room name (optional)", fontSize = 13.sp) },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    Button(
                        onClick = { VoiceCallController.startGroupRoom(roomNameInput) },
                    ) {
                        Icon(Icons.Default.PhoneInTalk, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Start Room", fontSize = 13.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }

        // Saved Contacts
        if (state.contacts.isNotEmpty()) {
            item {
                Text(
                    text = "Saved Contacts",
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.padding(top = 4.dp),
                )
            }
            items(state.contacts, key = { it.callCard }) { contact ->
                ContactRow(contact = contact)
            }
        }

        // Relay Settings
        item {
            SectionCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Icon(Icons.Default.Security, contentDescription = null, tint = VoicePalette.Teal, modifier = Modifier.size(18.dp))
                        Text("Relay Settings", style = MaterialTheme.typography.titleMedium)
                    }
                    TextButton(onClick = { showRelays = !showRelays }) {
                        Text(if (showRelays) "Hide" else "Configure", fontSize = 13.sp)
                    }
                }
                if (showRelays) {
                    OutlinedTextField(
                        value = relaysInput,
                        onValueChange = { relaysInput = it },
                        label = { Text("Relays (comma-separated)", fontSize = 12.sp) },
                        minLines = 2,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(8.dp))
                    Button(
                        onClick = {
                            VoiceCallController.setRelaysCsv(relaysInput)
                            VoiceCallController.showToast("Relays saved (reconnect to apply)")
                        },
                    ) {
                        Text("Save Relays", fontSize = 13.sp)
                    }
                }
            }
        }

        state.lastError?.let { err ->
            item {
                Surface(
                    color = VoicePalette.RedSoft,
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, VoicePalette.Red),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = err,
                        color = VoicePalette.Text,
                        fontSize = 13.sp,
                        modifier = Modifier.padding(12.dp),
                    )
                }
            }
        }

        item { Spacer(Modifier.height(36.dp)) }
    }
}

@Composable
private fun ContactRow(contact: SavedContact) {
    SectionCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(CircleShape)
                    .background(VoicePalette.TealSoft),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = contact.name.take(2).uppercase(),
                    fontWeight = FontWeight.Bold,
                    color = VoicePalette.Teal,
                    fontSize = 14.sp,
                )
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(contact.name, fontWeight = FontWeight.SemiBold, fontSize = 15.sp, color = VoicePalette.Text)
                Text(
                    text = contact.callCard,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    color = VoicePalette.TextMuted,
                )
            }
            IconButton(onClick = { VoiceCallController.removeContact(contact.callCard) }) {
                Icon(Icons.Default.Delete, contentDescription = "Remove contact", tint = VoicePalette.TextMuted)
            }
            Button(
                onClick = { VoiceCallController.dialOrJoin(contact.callCard) },
                colors = ButtonDefaults.buttonColors(
                    containerColor = VoicePalette.Green,
                    contentColor = Color(0xFF052E16),
                ),
            ) {
                Icon(Icons.Default.Call, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(Modifier.width(4.dp))
                Text("Call", fontSize = 13.sp, fontWeight = FontWeight.Bold)
            }
        }
    }
}

@Composable
private fun ActiveCallScreen(state: VoiceUiState) {
    val context = LocalContext.current
    var showDiagnostics by rememberSaveable { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 12.dp),
    ) {
        // Slim Call Top Bar
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = state.status.roomName.ifBlank { "ncmesh Voice Call" },
                    style = MaterialTheme.typography.headlineSmall,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = "${formatDuration(state.callDurationSec)} · ${state.status.participants.size} in call" +
                        if (state.onHold) " · ON HOLD" else "",
                    fontSize = 13.sp,
                    color = if (state.onHold) VoicePalette.Brass else VoicePalette.Teal,
                    fontWeight = FontWeight.SemiBold,
                )
            }
            if (state.status.isHost && state.status.inviteToken.isNotEmpty()) {
                OutlinedButton(
                    onClick = {
                        copyText(context, "ncmesh Voice Room Invite", state.status.inviteToken)
                        VoiceCallController.showToast("Browser invite code copied")
                    },
                ) {
                    Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Invite", fontSize = 13.sp)
                }
            }
            IconButton(onClick = { showDiagnostics = !showDiagnostics }) {
                Icon(
                    Icons.Default.Info,
                    contentDescription = "Call details",
                    tint = if (showDiagnostics) VoicePalette.Teal else VoicePalette.TextMuted,
                )
            }
        }

        // Outgoing Ring Banner
        if (state.status.outgoingRingStatus in setOf("dialing", "ringing")) {
            Spacer(Modifier.height(10.dp))
            Surface(
                color = VoicePalette.BrassSoft,
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.dp, VoicePalette.Brass),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = if (state.status.outgoingRingStatus == "ringing") {
                            "Ringing ${state.status.outgoingTargetName}…"
                        } else {
                            "Dialing ${state.status.outgoingTargetName}…"
                        },
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = VoicePalette.Text,
                    )
                    TextButton(onClick = { VoiceCallController.cancelOutgoingRing() }) {
                        Text("Cancel", color = VoicePalette.Brass, fontSize = 13.sp)
                    }
                }
            }
        }

        // Real Diagnostics Drawer
        if (showDiagnostics) {
            Spacer(Modifier.height(10.dp))
            SectionCard {
                Text(
                    text = "${if (state.status.isHost) "Host" else "Peer"} · TX u-law 16k · RX ${state.rxCodecLabel}",
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    color = VoicePalette.Teal,
                )
                Spacer(Modifier.height(4.dp))
                Text(
                    text = "TX ${state.status.txPackets} pkts (${state.status.txBytes} B) · RX ${state.status.rxPackets} pkts (${state.status.rxBytes} B) · Route ${state.audioRoute.label}",
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    color = VoicePalette.TextMuted,
                )
                if (state.status.events.isNotEmpty()) {
                    Spacer(Modifier.height(6.dp))
                    state.status.events.takeLast(4).forEach { ev ->
                        Text(
                            text = "• ${ev.message}",
                            fontSize = 12.sp,
                            color = VoicePalette.TextMuted,
                        )
                    }
                }
            }
        }

        Spacer(Modifier.height(14.dp))

        // Participants List
        LazyColumn(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            items(state.status.participants, key = { it.peerId.ifEmpty { it.name + it.slot } }) { p ->
                ParticipantCard(
                    participant = p,
                    localSpeaking = state.localSpeaking,
                )
            }
        }

        Spacer(Modifier.height(12.dp))

        // Native Phone-Call 4-Button Dock
        Surface(
            color = VoicePalette.Surface,
            shape = RoundedCornerShape(24.dp),
            border = BorderStroke(1.dp, VoicePalette.Border),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 14.dp),
                horizontalArrangement = Arrangement.SpaceEvenly,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                DockCircleButton(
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

                DockCircleButton(
                    label = state.audioRoute.label,
                    active = state.audioRoute != AudioRouteKind.EARPIECE,
                    activeColor = VoicePalette.Teal,
                    onClick = {
                        val routes = state.availableRoutes.ifEmpty {
                            listOf(AudioRouteKind.EARPIECE, AudioRouteKind.SPEAKER)
                        }
                        val nextIdx = (routes.indexOf(state.audioRoute) + 1) % routes.size
                        VoiceCallController.selectAudioRoute(routes[nextIdx])
                    },
                ) {
                    val icon = when (state.audioRoute) {
                        AudioRouteKind.BLUETOOTH -> Icons.Default.BluetoothAudio
                        AudioRouteKind.WIRED_HEADSET -> Icons.Default.Headset
                        AudioRouteKind.SPEAKER -> Icons.AutoMirrored.Filled.VolumeUp
                        AudioRouteKind.EARPIECE -> Icons.Default.PhoneInTalk
                    }
                    Icon(icon, contentDescription = "Audio Route", tint = Color.White)
                }

                DockCircleButton(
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

                DockCircleButton(
                    label = "End",
                    active = true,
                    activeColor = VoicePalette.Red,
                    onClick = { VoiceCallController.hangupCall() },
                ) {
                    Icon(Icons.Default.CallEnd, contentDescription = "Hang Up", tint = Color.White)
                }
            }
        }
    }
}

@Composable
private fun ParticipantCard(
    participant: ParticipantSnapshot,
    localSpeaking: Boolean,
) {
    val isSpeaking = if (participant.isSelf) {
        localSpeaking && !participant.muted
    } else {
        participant.speaking
    }
    SectionCard(
        borderColor = if (isSpeaking) VoicePalette.Teal else VoicePalette.Border,
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(46.dp)
                    .clip(CircleShape)
                    .background(if (isSpeaking) VoicePalette.TealSoft else VoicePalette.Surface2)
                    .border(
                        width = if (isSpeaking) 2.dp else 1.dp,
                        color = if (isSpeaking) VoicePalette.Teal else VoicePalette.Border,
                        shape = CircleShape,
                    ),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = participant.name.take(2).uppercase(),
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    color = VoicePalette.Text,
                )
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = if (participant.isSelf) "${participant.name} (You)" else participant.name,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = VoicePalette.Text,
                )
                Text(
                    text = buildString {
                        append(if (participant.isHost) "Host" else "Participant")
                        if (participant.muted) append(" · Muted")
                        else if (isSpeaking) append(" · Speaking")
                    },
                    fontSize = 12.sp,
                    color = if (isSpeaking) VoicePalette.Teal else VoicePalette.TextMuted,
                )
            }
            if (participant.muted) {
                Icon(Icons.Default.MicOff, contentDescription = "Muted", tint = VoicePalette.Red)
            }
        }
    }
}

@Composable
private fun DockCircleButton(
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
                .size(54.dp)
                .clip(CircleShape)
                .background(if (active) activeColor else VoicePalette.Surface2),
        ) {
            icon()
        }
        Spacer(Modifier.height(4.dp))
        Text(
            text = label,
            fontSize = 12.sp,
            color = VoicePalette.TextMuted,
        )
    }
}

@Composable
private fun SectionCard(
    borderColor: Color = VoicePalette.Border,
    content: @Composable () -> Unit,
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = VoicePalette.Surface),
        shape = RoundedCornerShape(16.dp),
        border = BorderStroke(1.dp, borderColor),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.padding(14.dp)) {
            content()
        }
    }
}

@Composable
private fun StatusBadge(text: String, color: Color, bg: Color) {
    Surface(
        color = bg,
        shape = RoundedCornerShape(999.dp),
    ) {
        Text(
            text = text,
            color = color,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
        )
    }
}

private fun formatDuration(totalSec: Long): String {
    val hrs = totalSec / 3600
    val mins = (totalSec % 3600) / 60
    val secs = totalSec % 60
    return if (hrs > 0) "%d:%02d:%02d".format(hrs, mins, secs) else "%02d:%02d".format(mins, secs)
}

private fun copyText(context: Context, label: String, text: String) {
    val cm = context.getSystemService(ClipboardManager::class.java) ?: return
    cm.setPrimaryClip(ClipData.newPlainText(label, text))
}

private fun readClipboard(context: Context): String {
    val cm = context.getSystemService(ClipboardManager::class.java) ?: return ""
    return cm.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty().trim()
}

private fun shareText(context: Context, subject: String, text: String) {
    val intent = Intent(Intent.ACTION_SEND).apply {
        type = "text/plain"
        putExtra(Intent.EXTRA_SUBJECT, subject)
        putExtra(Intent.EXTRA_TEXT, text)
    }
    context.startActivity(Intent.createChooser(intent, subject))
}
