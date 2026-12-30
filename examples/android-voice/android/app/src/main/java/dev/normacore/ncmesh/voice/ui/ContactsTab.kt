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
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.PersonAdd
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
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
import dev.normacore.ncmesh.voice.model.SavedContact
import dev.normacore.ncmesh.voice.model.VoiceAddressClassifier
import dev.normacore.ncmesh.voice.model.VoiceUiState
import dev.normacore.ncmesh.voice.service.VoiceCallController

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ContactsTab(state: VoiceUiState) {
    val context = LocalContext.current
    var query by rememberSaveable { mutableStateOf("") }
    var showAddSheet by rememberSaveable { mutableStateOf(false) }
    var newName by rememberSaveable { mutableStateOf("") }
    var newCard by rememberSaveable { mutableStateOf("") }
    var selectedContact by remember { mutableStateOf<SavedContact?>(null) }

    val filtered = remember(state.contacts, query) {
        val q = query.trim()
        if (q.isEmpty()) state.contacts
        else state.contacts.filter { it.name.contains(q, ignoreCase = true) }
    }

    Box(modifier = Modifier.fillMaxSize()) {
        if (state.contacts.isEmpty()) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(horizontal = 32.dp),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Box(
                    modifier = Modifier
                        .size(76.dp)
                        .clip(CircleShape)
                        .background(VoicePalette.BlueSoft),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Default.PersonAdd,
                        contentDescription = null,
                        tint = VoicePalette.Blue,
                        modifier = Modifier.size(34.dp),
                    )
                }
                Spacer(Modifier.height(18.dp))
                Text("No contacts yet", style = MaterialTheme.typography.headlineSmall)
                Spacer(Modifier.height(6.dp))
                Text(
                    text = "Save Call Cards from friends, teammates, or your desktop browser for one-tap encrypted calling.",
                    fontSize = 14.sp,
                    color = VoicePalette.TextMuted,
                    textAlign = TextAlign.Center,
                )
                Spacer(Modifier.height(22.dp))
                Button(
                    onClick = { showAddSheet = true },
                    shape = RoundedCornerShape(999.dp),
                    modifier = Modifier.height(46.dp),
                ) {
                    Icon(Icons.Default.PersonAdd, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Add Contact", fontSize = 14.sp, fontWeight = FontWeight.Bold)
                }
            }
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 92.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                item {
                    OutlinedTextField(
                        value = query,
                        onValueChange = { query = it },
                        placeholder = { Text("Search contacts", fontSize = 14.sp) },
                        leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                items(filtered, key = { it.callCard }) { contact ->
                    Surface(
                        color = VoicePalette.Surface,
                        shape = RoundedCornerShape(16.dp),
                        border = BorderStroke(1.dp, VoicePalette.Border),
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { selectedContact = contact },
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            AvatarCircle(name = contact.name, seed = contact.callCard, size = 44.dp)
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = contact.name,
                                    fontSize = 16.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = "Encrypted ncmesh peer",
                                    fontSize = 12.sp,
                                    color = VoicePalette.TextMuted,
                                )
                            }
                            IconButton(
                                onClick = { VoiceCallController.dialOrJoin(contact.callCard) },
                                modifier = Modifier
                                    .size(42.dp)
                                    .clip(CircleShape)
                                    .background(VoicePalette.GreenSoft),
                            ) {
                                Icon(
                                    Icons.Default.Call,
                                    contentDescription = "Call ${contact.name}",
                                    tint = VoicePalette.Green,
                                    modifier = Modifier.size(20.dp),
                                )
                            }
                        }
                    }
                }
            }
        }

        FloatingActionButton(
            onClick = { showAddSheet = true },
            containerColor = VoicePalette.Teal,
            contentColor = Color(0xFF042F2E),
            shape = CircleShape,
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(20.dp),
        ) {
            Icon(Icons.Default.PersonAdd, contentDescription = "Add Contact")
        }
    }

    if (showAddSheet) {
        ModalBottomSheet(
            onDismissRequest = { showAddSheet = false },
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
                Text("Add Contact", style = MaterialTheme.typography.headlineSmall)
                OutlinedTextField(
                    value = newCard,
                    onValueChange = { raw ->
                        newCard = raw
                        if (newName.isBlank() && VoiceAddressClassifier.isCallAddress(raw)) {
                            newName = VoiceAddressClassifier.extractDisplayName(raw)
                        }
                    },
                    label = { Text("Call Card", fontSize = 12.sp) },
                    placeholder = { Text("Paste ncmesh-call:?... card", fontSize = 14.sp) },
                    minLines = 2,
                    maxLines = 3,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = newName,
                    onValueChange = { newName = it },
                    label = { Text("Name", fontSize = 12.sp) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = {
                            val clip = readClipboard(context)
                            if (clip.isNotBlank()) {
                                newCard = clip
                                if (newName.isBlank() && VoiceAddressClassifier.isCallAddress(clip)) {
                                    newName = VoiceAddressClassifier.extractDisplayName(clip)
                                }
                            }
                        },
                    ) {
                        Icon(Icons.Default.ContentPaste, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Paste", fontSize = 13.sp)
                    }
                    Button(
                        onClick = {
                            if (VoiceCallController.saveContact(newName, newCard)) {
                                newName = ""
                                newCard = ""
                                showAddSheet = false
                            }
                        },
                        enabled = newCard.isNotBlank(),
                        modifier = Modifier.weight(1f),
                    ) {
                        Text("Save Contact", fontSize = 14.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }
    }

    selectedContact?.let { contact ->
        var editName by remember(contact.callCard) { mutableStateOf(contact.name) }
        ModalBottomSheet(
            onDismissRequest = { selectedContact = null },
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
            containerColor = VoicePalette.Surface,
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 20.dp)
                    .padding(bottom = 28.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                AvatarCircle(name = contact.name, seed = contact.callCard, size = 64.dp)
                Text(contact.name, style = MaterialTheme.typography.headlineSmall)
                Button(
                    onClick = {
                        selectedContact = null
                        VoiceCallController.dialOrJoin(contact.callCard)
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = VoicePalette.Green,
                        contentColor = Color(0xFF052E16),
                    ),
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                ) {
                    Icon(Icons.Default.Call, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                    Text("Call ${contact.name}", fontSize = 15.sp, fontWeight = FontWeight.Bold)
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    OutlinedTextField(
                        value = editName,
                        onValueChange = { editName = it },
                        label = { Text("Display Name", fontSize = 12.sp) },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    OutlinedButton(
                        onClick = {
                            VoiceCallController.renameContact(contact.callCard, editName)
                            selectedContact = null
                        },
                    ) {
                        Text("Rename", fontSize = 13.sp)
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedButton(
                        onClick = {
                            copyText(context, contact.name, contact.callCard)
                            VoiceCallController.showToast("Call card copied")
                        },
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Copy Card", fontSize = 13.sp)
                    }
                    OutlinedButton(
                        onClick = {
                            VoiceCallController.removeContact(contact.callCard)
                            selectedContact = null
                        },
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = VoicePalette.Red),
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Default.Delete, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Delete", fontSize = 13.sp)
                    }
                }
            }
        }
    }
}
