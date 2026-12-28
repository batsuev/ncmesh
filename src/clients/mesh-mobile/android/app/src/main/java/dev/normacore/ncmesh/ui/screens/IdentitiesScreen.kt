package dev.normacore.ncmesh.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import dev.normacore.ncmesh.settings.NcmeshSettings
import dev.normacore.ncmesh.store.VpnStore
import dev.normacore.ncmesh.store.VpnUiState
import kotlinx.coroutines.launch

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun IdentitiesScreen(
    state: VpnUiState,
    store: VpnStore,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var newIdName by remember { mutableStateOf("") }
    var newIdEphemeral by remember { mutableStateOf(false) }
    var newIdAutoStart by remember { mutableStateOf(true) }

    var exportTargetId by remember { mutableStateOf<String?>(null) }
    var exportPassphrase by remember { mutableStateOf("") }
    var exportedArmored by remember { mutableStateOf<String?>(null) }

    var showImportDialog by remember { mutableStateOf(false) }
    var importTargetId by remember { mutableStateOf("default") }
    var importArmored by remember { mutableStateOf("") }
    var importPassphrase by remember { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Derive Simultaneous Local Identity", style = MaterialTheme.typography.titleMedium)
                    OutlinedTextField(
                        value = newIdName,
                        onValueChange = { newIdName = it },
                        label = { Text("Identity slug (e.g. work, lab)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("Ephemeral (wiped on stop/delete)", style = MaterialTheme.typography.bodyMedium)
                        Switch(checked = newIdEphemeral, onCheckedChange = { newIdEphemeral = it })
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("Start immediately alongside siblings", style = MaterialTheme.typography.bodyMedium)
                        Switch(checked = newIdAutoStart, onCheckedChange = { newIdAutoStart = it })
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            enabled = state.connected && newIdName.isNotBlank(),
                            onClick = {
                                store.createIdentity(newIdName.trim(), newIdEphemeral, newIdAutoStart)
                                newIdName = ""
                            },
                        ) {
                            Text("Derive Identity")
                        }
                        OutlinedButton(
                            enabled = state.connected,
                            onClick = { showImportDialog = true },
                        ) {
                            Text("Import .ncmesh-id")
                        }
                    }
                }
            }
        }

        items(state.identities.identities, key = { it.id }) { idSummary ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "${idSummary.id} (${idSummary.kind})",
                            style = MaterialTheme.typography.titleMedium,
                        )
                        Text(
                            text = "${idSummary.statusLabel} • ${idSummary.peersSummary}",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                    Text(
                        text = "IPv6: ${idSummary.overlayIpv6.ifBlank { "—" }}  •  IPv4: ${idSummary.cgnatIpv4.ifBlank { "—" }}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        OutlinedButton(onClick = { store.selectIdentity(idSummary.id) }) {
                            Text(if (state.selectedIdentityId == idSummary.id) "Selected" else "Inspect")
                        }
                        if (idSummary.running) {
                            OutlinedButton(onClick = { store.stopIdentity(idSummary.id) }) {
                                Text("Stop")
                            }
                        } else {
                            Button(onClick = { store.startIdentity(idSummary.id) }) {
                                Text("Start")
                            }
                        }
                        OutlinedButton(onClick = {
                            exportTargetId = idSummary.id
                            exportPassphrase = ""
                            exportedArmored = null
                        }) {
                            Text("Export Backup")
                        }
                        if (idSummary.id != "default") {
                            TextButton(onClick = { store.deleteIdentity(idSummary.id) }) {
                                Text("Delete")
                            }
                        }
                    }
                }
            }
        }
    }

    exportTargetId?.let { target ->
        AlertDialog(
            onDismissRequest = { exportTargetId = null },
            title = { Text("Export Encrypted Backup ($target)") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = exportPassphrase,
                        onValueChange = { exportPassphrase = it },
                        label = {
                            Text("Passphrase (>= ${NcmeshSettings.Standard.security.minBackupPassphraseBytes} bytes)")
                        },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                    )
                    exportedArmored?.let { armored ->
                        Text(
                            text = armored.take(180) + if (armored.length > 180) "…" else "",
                            style = MaterialTheme.typography.labelSmall,
                        )
                    }
                }
            },
            confirmButton = {
                if (exportedArmored != null) {
                    Button(onClick = {
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        cm.setPrimaryClip(ClipData.newPlainText("ncmesh-id backup", exportedArmored))
                        store.showToast("Encrypted .ncmesh-id backup copied")
                        exportTargetId = null
                    }) {
                        Text("Copy Armored")
                    }
                } else {
                    Button(
                        enabled = exportPassphrase.toByteArray().size >= NcmeshSettings.Standard.security.minBackupPassphraseBytes,
                        onClick = {
                            scope.launch {
                                val result = store.exportIdentityBackup(target, exportPassphrase)
                                if (result.ok && !result.armored.isNullOrBlank()) {
                                    exportedArmored = result.armored
                                } else {
                                    store.showToast(result.error ?: "Export failed")
                                }
                            }
                        },
                    ) {
                        Text("Encrypt")
                    }
                }
            },
            dismissButton = {
                TextButton(onClick = { exportTargetId = null }) {
                    Text("Close")
                }
            },
        )
    }

    if (showImportDialog) {
        AlertDialog(
            onDismissRequest = { showImportDialog = false },
            title = { Text("Import .ncmesh-id Backup") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = importTargetId,
                        onValueChange = { importTargetId = it },
                        label = { Text("Target slot (e.g. default or work)") },
                        singleLine = true,
                    )
                    OutlinedTextField(
                        value = importArmored,
                        onValueChange = { importArmored = it },
                        label = { Text("Armored -----BEGIN NCMESH ENCRYPTED IDENTITY-----") },
                        minLines = 3,
                        maxLines = 5,
                    )
                    OutlinedTextField(
                        value = importPassphrase,
                        onValueChange = { importPassphrase = it },
                        label = { Text("Passphrase") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                    )
                }
            },
            confirmButton = {
                Button(
                    enabled = importTargetId.isNotBlank() && importArmored.isNotBlank() && importPassphrase.isNotBlank(),
                    onClick = {
                        scope.launch {
                            val res = store.importIdentityBackup(
                                importTargetId.trim(),
                                importArmored.trim(),
                                importPassphrase,
                            )
                            if (res.ok) {
                                store.showToast("Imported identity (${res.shortId ?: res.nodeId ?: importTargetId})")
                                showImportDialog = false
                                importArmored = ""
                                importPassphrase = ""
                            } else {
                                store.showToast(res.error ?: "Import failed")
                            }
                        }
                    },
                ) {
                    Text("Import")
                }
            },
            dismissButton = {
                TextButton(onClick = { showImportDialog = false }) {
                    Text("Cancel")
                }
            },
        )
    }
}
