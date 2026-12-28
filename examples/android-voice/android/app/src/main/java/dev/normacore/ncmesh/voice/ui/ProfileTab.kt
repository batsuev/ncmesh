package dev.normacore.ncmesh.voice.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.PhoneAndroid
import androidx.compose.material.icons.filled.Router
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.normacore.ncmesh.voice.VoiceAppSettings
import dev.normacore.ncmesh.voice.model.VoiceUiState
import dev.normacore.ncmesh.voice.service.VoiceCallController

@Composable
fun ProfileTab(state: VoiceUiState) {
    val context = LocalContext.current
    val settings = VoiceAppSettings.Standard
    var editingName by rememberSaveable { mutableStateOf(false) }
    var nameDraft by rememberSaveable(state.status.displayName) { mutableStateOf(state.status.displayName) }
    var showRawCard by rememberSaveable { mutableStateOf(false) }
    var showRelays by rememberSaveable { mutableStateOf(false) }
    var relaysDraft by rememberSaveable { mutableStateOf(VoiceCallController.getRelaysCsv()) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 32.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // User Identity Header Card
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = VoicePalette.Surface),
                shape = RoundedCornerShape(20.dp),
                border = BorderStroke(1.dp, VoicePalette.Border),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(18.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    AvatarCircle(
                        name = state.status.displayName,
                        seed = state.status.nodeId.ifEmpty { state.status.displayName },
                        size = 72.dp,
                    )
                    Spacer(Modifier.height(12.dp))
                    if (editingName) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            OutlinedTextField(
                                value = nameDraft,
                                onValueChange = { nameDraft = it.take(settings.ui.maxDisplayNameChars) },
                                label = { Text("Caller Name", fontSize = 12.sp) },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                            Button(
                                onClick = {
                                    VoiceCallController.setDisplayName(nameDraft)
                                    editingName = false
                                    VoiceCallController.showToast("Name updated")
                                },
                            ) {
                                Text("Save", fontSize = 13.sp)
                            }
                        }
                    } else {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                text = state.status.displayName,
                                style = MaterialTheme.typography.headlineSmall,
                            )
                            IconButton(onClick = { editingName = true }) {
                                Icon(
                                    Icons.Default.Edit,
                                    contentDescription = "Edit name",
                                    tint = VoicePalette.TextMuted,
                                    modifier = Modifier.size(18.dp),
                                )
                            }
                        }
                    }

                    Spacer(Modifier.height(8.dp))
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .background(VoicePalette.Bg)
                            .padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Available for Calls", fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                            Text(
                                text = if (state.status.running) "Your phone can receive incoming calls" else "Turn on to answer incoming calls",
                                fontSize = 12.sp,
                                color = VoicePalette.TextMuted,
                            )
                        }
                        Switch(
                            checked = state.status.running,
                            onCheckedChange = { VoiceCallController.toggleAvailability(it) },
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = Color.White,
                                checkedTrackColor = VoicePalette.Green,
                            ),
                        )
                    }

                    if (state.status.callCard.isNotEmpty()) {
                        Spacer(Modifier.height(14.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Button(
                                onClick = {
                                    copyText(context, "My ncmesh Call Card", state.status.callCard)
                                    VoiceCallController.showToast("Call card copied")
                                },
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.weight(1f).height(44.dp),
                            ) {
                                Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Copy Card", fontSize = 13.sp, fontWeight = FontWeight.Bold)
                            }
                            OutlinedButton(
                                onClick = { shareText(context, "Call me on ncmesh Voice", state.status.callCard) },
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.weight(1f).height(44.dp),
                            ) {
                                Icon(Icons.Default.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Share", fontSize = 13.sp)
                            }
                        }
                        TextButton(onClick = { showRawCard = !showRawCard }) {
                            Text(
                                text = if (showRawCard) "Hide Call Card text" else "Inspect Call Card",
                                fontSize = 12.sp,
                                color = VoicePalette.TextMuted,
                            )
                        }
                        if (showRawCard) {
                            Text(
                                text = state.status.callCard,
                                fontSize = 12.sp,
                                fontFamily = FontFamily.Monospace,
                                maxLines = 4,
                                overflow = TextOverflow.Ellipsis,
                                color = VoicePalette.TextMuted,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(VoicePalette.Bg)
                                    .padding(10.dp),
                            )
                        }
                    }
                }
            }
        }

        // System & Security Card
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = VoicePalette.Surface),
                shape = RoundedCornerShape(20.dp),
                border = BorderStroke(1.dp, VoicePalette.Border),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("Phone & Security", style = MaterialTheme.typography.titleMedium)
                    SettingStatusRow(
                        icon = Icons.Default.PhoneAndroid,
                        title = "Android Phone API",
                        value = if (state.phoneAccountRegistered) "Registered" else "Fallback",
                        valueColor = if (state.phoneAccountRegistered) VoicePalette.Green else VoicePalette.Brass,
                    )
                    HorizontalDivider(color = VoicePalette.Border)
                    SettingStatusRow(
                        icon = Icons.Default.Security,
                        title = "Key Custody",
                        value = if (state.seedCustodyLabel.startsWith("Android Keystore")) "Hardware Keystore" else "Private Storage",
                        valueColor = if (state.seedCustodyLabel.startsWith("Android Keystore")) VoicePalette.Teal else VoicePalette.Brass,
                    )
                    HorizontalDivider(color = VoicePalette.Border)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Icon(Icons.Default.Router, contentDescription = null, tint = VoicePalette.TextMuted, modifier = Modifier.size(20.dp))
                            Text("Mesh Relays", fontSize = 14.sp, color = VoicePalette.Text)
                        }
                        TextButton(onClick = { showRelays = !showRelays }) {
                            Text(if (showRelays) "Done" else "Edit", fontSize = 13.sp)
                        }
                    }
                    if (showRelays) {
                        OutlinedTextField(
                            value = relaysDraft,
                            onValueChange = { relaysDraft = it },
                            label = { Text("Relay URLs (comma-separated)", fontSize = 12.sp) },
                            minLines = 2,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Button(
                            onClick = {
                                VoiceCallController.setRelaysCsv(relaysDraft)
                                VoiceCallController.showToast("Relays saved (toggle availability to apply)")
                                showRelays = false
                            },
                        ) {
                            Text("Save Relays", fontSize = 13.sp)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingStatusRow(
    icon: ImageVector,
    title: String,
    value: String,
    valueColor: Color,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Icon(icon, contentDescription = null, tint = VoicePalette.TextMuted, modifier = Modifier.size(20.dp))
            Text(title, fontSize = 14.sp, color = VoicePalette.Text)
        }
        Text(value, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = valueColor)
    }
}
