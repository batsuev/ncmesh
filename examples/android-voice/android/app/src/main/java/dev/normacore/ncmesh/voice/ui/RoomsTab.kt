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
import androidx.compose.material.icons.automirrored.filled.Login
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Groups
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.normacore.ncmesh.voice.VoiceAppSettings
import dev.normacore.ncmesh.voice.model.CallDirection
import dev.normacore.ncmesh.voice.model.VoiceAddressClassifier
import dev.normacore.ncmesh.voice.model.VoiceUiState
import dev.normacore.ncmesh.voice.service.VoiceCallController

@Composable
fun RoomsTab(
    state: VoiceUiState,
    prefillInvite: String?,
    onPrefillConsumed: () -> Unit,
) {
    val context = LocalContext.current
    val settings = VoiceAppSettings.Standard
    var roomName by rememberSaveable { mutableStateOf("") }
    var inviteInput by rememberSaveable { mutableStateOf("") }

    LaunchedEffect(prefillInvite) {
        if (!prefillInvite.isNullOrBlank()) {
            inviteInput = prefillInvite
            onPrefillConsumed()
        }
    }

    val recentRooms = remember(state.callHistory) {
        state.callHistory.filter { it.direction == CallDirection.ROOM }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Start Group Voice Room Hero Card
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = VoicePalette.Surface),
                shape = RoundedCornerShape(20.dp),
                border = BorderStroke(1.dp, VoicePalette.Teal.copy(alpha = 0.4f)),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(18.dp)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .size(44.dp)
                                .clip(CircleShape)
                                .background(VoicePalette.TealSoft),
                            contentAlignment = Alignment.Center,
                        ) {
                            Icon(Icons.Default.Groups, contentDescription = null, tint = VoicePalette.Teal)
                        }
                        Column {
                            Text("Start a Voice Room", style = MaterialTheme.typography.titleMedium)
                            Text(
                                text = "Encrypted group audio for up to 32 browser & mobile peers",
                                fontSize = 12.sp,
                                color = VoicePalette.TextMuted,
                            )
                        }
                    }
                    Spacer(Modifier.height(14.dp))
                    OutlinedTextField(
                        value = roomName,
                        onValueChange = { roomName = it.take(settings.ui.maxDisplayNameChars) },
                        placeholder = { Text("Room name (optional)", fontSize = 14.sp) },
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(12.dp))
                    Button(
                        onClick = {
                            val name = roomName
                            roomName = ""
                            VoiceCallController.startGroupRoom(name)
                        },
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth().height(48.dp),
                    ) {
                        Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Create & Join Room", fontSize = 15.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }

        // Join Existing Room Card
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = VoicePalette.Surface),
                shape = RoundedCornerShape(20.dp),
                border = BorderStroke(1.dp, VoicePalette.Border),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(18.dp)) {
                    Text("Join with Call Link or Invite Key", style = MaterialTheme.typography.titleMedium)
                    Spacer(Modifier.height(4.dp))
                    Text(
                        text = "Paste a https://mymesh.dev/#call=... link or full invite key from a browser or friend.",
                        fontSize = 12.sp,
                        color = VoicePalette.TextMuted,
                    )
                    Spacer(Modifier.height(12.dp))
                    OutlinedTextField(
                        value = inviteInput,
                        onValueChange = { inviteInput = it },
                        placeholder = { Text("https://mymesh.dev/#call=... or ncmesh-voice:?...", fontSize = 14.sp) },
                        minLines = 2,
                        maxLines = 3,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = {
                                val clip = readClipboard(context)
                                if (clip.isNotBlank()) inviteInput = clip
                            },
                            shape = RoundedCornerShape(12.dp),
                        ) {
                            Icon(Icons.Default.ContentPaste, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Paste", fontSize = 13.sp)
                        }
                        Button(
                            onClick = {
                                val raw = inviteInput.trim()
                                inviteInput = ""
                                VoiceCallController.dialOrJoin(raw)
                            },
                            enabled = VoiceAddressClassifier.isRoomInvite(inviteInput),
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(Icons.AutoMirrored.Filled.Login, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(Modifier.width(6.dp))
                            Text("Join Room", fontSize = 14.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                }
            }
        }

        if (recentRooms.isNotEmpty()) {
            item {
                Text(
                    text = "Recent Rooms",
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = VoicePalette.TextMuted,
                    modifier = Modifier.padding(top = 4.dp),
                )
            }
            items(recentRooms.take(6), key = { it.id }) { room ->
                Surface(
                    color = VoicePalette.Surface,
                    shape = RoundedCornerShape(14.dp),
                    border = BorderStroke(1.dp, VoicePalette.Border),
                    modifier = Modifier
                        .fillMaxWidth()
                        .then(
                            if (room.targetPayload.isNotBlank()) {
                                Modifier.clickable { VoiceCallController.dialOrJoin(room.targetPayload) }
                            } else {
                                Modifier
                            },
                        ),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        AvatarCircle(name = room.title, seed = room.title, size = 40.dp)
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = room.title,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = "${formatRelativeTime(room.timestampMs)}" +
                                    if (room.durationSec > 0) " · ${formatCallDuration(room.durationSec)}" else "",
                                fontSize = 12.sp,
                                color = VoicePalette.TextMuted,
                            )
                        }
                    }
                }
            }
        }
    }
}
