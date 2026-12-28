package dev.normacore.ncmesh.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Download
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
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
import dev.normacore.ncmesh.ui.components.CopyableMonoRow
import dev.normacore.ncmesh.ui.components.SectionCard
import dev.normacore.ncmesh.ui.components.StatusPill
import dev.normacore.ncmesh.ui.components.TagPill
import dev.normacore.ncmesh.ui.components.copyTextToClipboard
import dev.normacore.ncmesh.ui.theme.NcmeshColors
import kotlinx.coroutines.launch

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun IdentitiesScreen(
    state: VpnUiState,
    store: VpnStore,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var showCreateDialog by remember { mutableStateOf(false) }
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
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Compact Action Header (Active Identities sit right below, front & center!)
        item {
            SectionCard {
                Text("Multi-Identity Hub", style = MaterialTheme.typography.titleMedium)
                Text(
                    text = "All child identities derive from your single Android Keystore master key with zero extra keystore entries.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(
                        enabled = state.connected,
                        onClick = { showCreateDialog = true },
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Derive ID")
                    }
                    OutlinedButton(
                        enabled = state.connected,
                        onClick = { showImportDialog = true },
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Default.Download, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Import")
                    }
                }
            }
        }

        if (state.identities.identities.isEmpty()) {
            item {
                SectionCard {
                    Text(
                        text = "Connect the tunnel to manage your master and derived identities.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        } else {
            items(state.identities.identities, key = { it.id }) { idSummary ->
                val kindBadge = when {
                    idSummary.ephemeral -> "Ephemeral"
                    idSummary.kind.equals("default", ignoreCase = true) -> "Master"
                    idSummary.kind.equals("derived", ignoreCase = true) -> "Derived"
                    idSummary.kind.equals("imported", ignoreCase = true) -> "Imported"
                    else -> idSummary.kind
                }
                SectionCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text(idSummary.id, style = MaterialTheme.typography.titleMedium)
                            TagPill(label = kindBadge)
                            if (state.selectedIdentityId == idSummary.id) {
                                TagPill(
                                    label = "Active",
                                    containerColor = MaterialTheme.colorScheme.primaryContainer,
                                    contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                                )
                            }
                        }
                        StatusPill(
                            label = "${idSummary.statusLabel} · ${idSummary.peersSummary}",
                            color = if (idSummary.running) NcmeshColors.StatusOnline else NcmeshColors.StatusOffline,
                        )
                    }

                    CopyableMonoRow(
                        label = "IPv6",
                        value = idSummary.overlayIpv6,
                        onCopied = { store.showToast(it) },
                    )
                    if (idSummary.cgnatIpv4.isNotBlank()) {
                        CopyableMonoRow(
                            label = "IPv4",
                            value = idSummary.cgnatIpv4,
                            onCopied = { store.showToast(it) },
                        )
                    }

                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        if (state.selectedIdentityId != idSummary.id) {
                            OutlinedButton(onClick = { store.selectIdentity(idSummary.id) }) {
                                Text("Inspect")
                            }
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
                            Text("Export")
                        }
                        if (idSummary.id != "default") {
                            TextButton(onClick = { store.deleteIdentity(idSummary.id) }) {
                                Text("Delete", color = MaterialTheme.colorScheme.error)
                            }
                        }
                    }
                }
            }
        }
    }

    if (showCreateDialog) {
        AlertDialog(
            onDismissRequest = { showCreateDialog = false },
            title = { Text("Derive Simultaneous Identity") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = newIdName,
                        onValueChange = { newIdName = it },
                        label = { Text("Slug (e.g. work, lab)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("Ephemeral (wiped on stop)", style = MaterialTheme.typography.bodyMedium)
                        Switch(checked = newIdEphemeral, onCheckedChange = { newIdEphemeral = it })
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("Start immediately", style = MaterialTheme.typography.bodyMedium)
                        Switch(checked = newIdAutoStart, onCheckedChange = { newIdAutoStart = it })
                    }
                }
            },
            confirmButton = {
                Button(
                    enabled = newIdName.isNotBlank(),
                    onClick = {
                        store.createIdentity(newIdName.trim(), newIdEphemeral, newIdAutoStart)
                        newIdName = ""
                        showCreateDialog = false
                    },
                ) {
                    Text("Derive")
                }
            },
            dismissButton = {
                TextButton(onClick = { showCreateDialog = false }) { Text("Cancel") }
            },
        )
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
                            text = armored.take(160) + if (armored.length > 160) "…" else "",
                            style = MaterialTheme.typography.labelSmall,
                        )
                    }
                }
            },
            confirmButton = {
                if (exportedArmored != null) {
                    Button(onClick = {
                        copyTextToClipboard(context, "ncmesh-id backup", exportedArmored!!)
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
                TextButton(onClick = { exportTargetId = null }) { Text("Close") }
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
                        label = { Text("Armored .ncmesh-id text") },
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
                TextButton(onClick = { showImportDialog = false }) { Text("Cancel") }
            },
        )
    }
}
