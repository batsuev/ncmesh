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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.CallMade
import androidx.compose.material.icons.automirrored.filled.CallMissed
import androidx.compose.material.icons.automirrored.filled.CallReceived
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Dialpad
import androidx.compose.material.icons.filled.Groups
import androidx.compose.material.icons.filled.PhoneInTalk
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.normacore.ncmesh.voice.model.CallDirection
import dev.normacore.ncmesh.voice.model.CallHistoryEntry
import dev.normacore.ncmesh.voice.model.VoiceAddressClassifier
import dev.normacore.ncmesh.voice.model.VoiceUiState
import dev.normacore.ncmesh.voice.service.VoiceCallController

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CallsTab(
    state: VoiceUiState,
    prefillDial: String?,
    onPrefillConsumed: () -> Unit,
    onOpenProfile: () -> Unit,
) {
    val context = LocalContext.current
    var showDialSheet by rememberSaveable { mutableStateOf(false) }
    var dialInput by rememberSaveable { mutableStateOf("") }
    var missedOnly by rememberSaveable { mutableStateOf(false) }

    LaunchedEffect(prefillDial) {
        if (!prefillDial.isNullOrBlank()) {
            dialInput = prefillDial
            showDialSheet = true
            onPrefillConsumed()
        }
    }

    val visibleHistory = if (missedOnly) {
        state.callHistory.filter { it.direction == CallDirection.MISSED }
    } else {
        state.callHistory
    }

    Box(modifier = Modifier.fillMaxSize()) {
        Column(modifier = Modifier.fillMaxSize()) {
            // Google-Phone-style Quick Search / Dial Bar
            Surface(
                color = VoicePalette.Surface,
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(1.dp, VoicePalette.Border),
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 6.dp)
                    .clip(RoundedCornerShape(999.dp))
                    .clickable { showDialSheet = true },
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 13.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Icon(Icons.Default.Search, contentDescription = null, tint = VoicePalette.TextMuted, modifier = Modifier.size(20.dp))
                    Text(
                        text = "Call a contact, Call Card, or Room invite",
                        fontSize = 14.sp,
                        color = VoicePalette.TextMuted,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }

            if (state.callHistory.isEmpty()) {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .padding(horizontal = 32.dp),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Box(
                        modifier = Modifier
                            .size(76.dp)
                            .clip(CircleShape)
                            .background(VoicePalette.TealSoft),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = Icons.Default.PhoneInTalk,
                            contentDescription = null,
                            tint = VoicePalette.Teal,
                            modifier = Modifier.size(34.dp),
                        )
                    }
                    Spacer(Modifier.height(18.dp))
                    Text(
                        text = "No recent calls",
                        style = MaterialTheme.typography.headlineSmall,
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "Dial a browser or Android peer with their Call Card, or share your card so others can ring your phone.",
                        fontSize = 14.sp,
                        color = VoicePalette.TextMuted,
                        textAlign = TextAlign.Center,
                    )
                    Spacer(Modifier.height(22.dp))
                    Button(
                        onClick = { showDialSheet = true },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = VoicePalette.Green,
                            contentColor = Color(0xFF052E16),
                        ),
                        shape = RoundedCornerShape(999.dp),
                        modifier = Modifier.height(48.dp),
                    ) {
                        Icon(Icons.Default.Call, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("New Call", fontSize = 15.sp, fontWeight = FontWeight.Bold)
                    }
                    Spacer(Modifier.height(10.dp))
                    if (state.status.callCard.isNotEmpty()) {
                        OutlinedButton(
                            onClick = { shareText(context, "Call me on ncmesh Voice", state.status.callCard) },
                            shape = RoundedCornerShape(999.dp),
                        ) {
                            Icon(Icons.Default.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Share My Call Card", fontSize = 13.sp)
                        }
                    } else {
                        TextButton(onClick = {
                            VoiceCallController.toggleAvailability(true)
                            onOpenProfile()
                        }) {
                            Text("Go Online & Get Call Card", color = VoicePalette.Teal, fontSize = 13.sp)
                        }
                    }
                }
            } else {
                LazyColumn(
                    modifier = Modifier.weight(1f).fillMaxWidth(),
                    contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 6.dp, bottom = 92.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    item {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                FilterChip(
                                    selected = !missedOnly,
                                    onClick = { missedOnly = false },
                                    label = { Text("All", fontSize = 12.sp) },
                                )
                                FilterChip(
                                    selected = missedOnly,
                                    onClick = { missedOnly = true },
                                    label = { Text("Missed", fontSize = 12.sp) },
                                )
                            }
                            TextButton(onClick = { VoiceCallController.clearCallHistory() }) {
                                Text("Clear", fontSize = 12.sp, color = VoicePalette.TextMuted)
                            }
                        }
                    }
                    items(visibleHistory, key = { it.id }) { entry ->
                        CallHistoryRow(entry = entry)
                    }
                }
            }
        }

        FloatingActionButton(
            onClick = { showDialSheet = true },
            containerColor = VoicePalette.Green,
            contentColor = Color(0xFF052E16),
            shape = CircleShape,
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(20.dp),
        ) {
            Icon(Icons.Default.Dialpad, contentDescription = "New Call")
        }
    }

    if (showDialSheet) {
        val isCall = VoiceAddressClassifier.isCallAddress(dialInput)
        val isRoom = VoiceAddressClassifier.isRoomInvite(dialInput)
        ModalBottomSheet(
            onDismissRequest = { showDialSheet = false },
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
            containerColor = VoicePalette.Surface,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Text("Start a Call", style = MaterialTheme.typography.headlineSmall)
                Text(
                    text = "Paste a peer's Call Card to ring their device, or pick a saved contact below.",
                    fontSize = 13.sp,
                    color = VoicePalette.TextMuted,
                )
                OutlinedTextField(
                    value = dialInput,
                    onValueChange = { dialInput = it },
                    placeholder = { Text("Paste Call Card or Room Invite", fontSize = 14.sp) },
                    minLines = 2,
                    maxLines = 3,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = {
                            val clip = readClipboard(context)
                            if (clip.isNotBlank()) dialInput = clip
                        },
                    ) {
                        Icon(Icons.Default.ContentPaste, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Paste", fontSize = 13.sp)
                    }
                    Button(
                        onClick = {
                            val raw = dialInput.trim()
                            showDialSheet = false
                            dialInput = ""
                            VoiceCallController.dialOrJoin(raw)
                        },
                        enabled = dialInput.isNotBlank(),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (isRoom) VoicePalette.Teal else VoicePalette.Green,
                            contentColor = Color(0xFF052E16),
                        ),
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(
                            imageVector = if (isRoom) Icons.Default.Groups else Icons.Default.Call,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(Modifier.width(6.dp))
                        Text(
                            text = when {
                                isCall -> "Call ${VoiceAddressClassifier.extractDisplayName(dialInput)}"
                                isRoom -> "Join Room"
                                else -> "Call"
                            },
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }

                if (state.contacts.isNotEmpty()) {
                    HorizontalDivider(color = VoicePalette.Border)
                    Text(
                        text = "Quick Dial Contacts",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = VoicePalette.TextMuted,
                    )
                    state.contacts.take(5).forEach { contact ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .clickable {
                                    showDialSheet = false
                                    VoiceCallController.dialOrJoin(contact.callCard)
                                }
                                .padding(vertical = 8.dp, horizontal = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            AvatarCircle(name = contact.name, seed = contact.callCard, size = 38.dp)
                            Text(
                                text = contact.name,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.SemiBold,
                                modifier = Modifier.weight(1f),
                            )
                            Icon(Icons.Default.Call, contentDescription = "Call", tint = VoicePalette.Green)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun CallHistoryRow(entry: CallHistoryEntry) {
    val canRedial = entry.targetPayload.isNotBlank()
    Surface(
        color = VoicePalette.Surface,
        shape = RoundedCornerShape(16.dp),
        border = BorderStroke(1.dp, VoicePalette.Border),
        modifier = Modifier
            .fillMaxWidth()
            .then(
                if (canRedial) {
                    Modifier.clickable { VoiceCallController.dialOrJoin(entry.targetPayload) }
                } else {
                    Modifier
                },
            ),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            AvatarCircle(name = entry.title, seed = entry.title, size = 44.dp)
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = entry.title,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = if (entry.direction == CallDirection.MISSED) VoicePalette.Red else VoicePalette.Text,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(Modifier.height(2.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                ) {
                    val (icon, tint, label) = when (entry.direction) {
                        CallDirection.INCOMING -> Triple(Icons.AutoMirrored.Filled.CallReceived, VoicePalette.Green, "Incoming")
                        CallDirection.OUTGOING -> Triple(Icons.AutoMirrored.Filled.CallMade, VoicePalette.Blue, "Outgoing")
                        CallDirection.MISSED -> Triple(Icons.AutoMirrored.Filled.CallMissed, VoicePalette.Red, "Missed")
                        CallDirection.ROOM -> Triple(Icons.Default.Groups, VoicePalette.Teal, "Room")
                    }
                    Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size(14.dp))
                    val dur = if (entry.durationSec > 0) " · ${formatCallDuration(entry.durationSec)}" else ""
                    Text(
                        text = "$label · ${formatRelativeTime(entry.timestampMs)}$dur",
                        fontSize = 12.sp,
                        color = VoicePalette.TextMuted,
                    )
                }
            }
            if (canRedial) {
                IconButton(
                    onClick = { VoiceCallController.dialOrJoin(entry.targetPayload) },
                    modifier = Modifier
                        .size(40.dp)
                        .clip(CircleShape)
                        .background(VoicePalette.GreenSoft),
                ) {
                    Icon(
                        imageVector = if (entry.direction == CallDirection.ROOM) Icons.Default.Groups else Icons.Default.Call,
                        contentDescription = "Call back",
                        tint = VoicePalette.Green,
                        modifier = Modifier.size(20.dp),
                    )
                }
            }
        }
    }
}
