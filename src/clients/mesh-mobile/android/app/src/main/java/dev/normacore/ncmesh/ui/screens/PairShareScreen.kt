package dev.normacore.ncmesh.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import dev.normacore.ncmesh.store.VpnStore
import dev.normacore.ncmesh.store.VpnUiState

@Composable
fun PairShareScreen(
    state: VpnUiState,
    store: VpnStore,
) {
    val context = LocalContext.current
    var permanentPrivate by remember { mutableStateOf(true) }
    var includeRelays by remember { mutableStateOf(true) }
    var includeDirect by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Pair a Peer via ncmesh:// URI", style = MaterialTheme.typography.titleMedium)
                    OutlinedTextField(
                        value = state.pairInput,
                        onValueChange = { store.updatePairInput(it) },
                        label = { Text("Paste ncmesh:// URI") },
                        minLines = 2,
                        maxLines = 4,
                        modifier = Modifier.fillMaxWidth(),
                    )

                    state.uriPreview?.let { preview ->
                        if (preview.valid) {
                            Text(
                                text = "Node: ${preview.shortId ?: preview.nodeId ?: "—"}",
                                style = MaterialTheme.typography.bodyMedium,
                            )
                            Text(
                                text = "IPv6: ${preview.overlayIpv6 ?: "—"}  •  IPv4: ${preview.cgnatIpv4 ?: "—"}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Text(
                                text = "Redacted URI: ${preview.redactedUri ?: "—"}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        } else {
                            Text(
                                text = preview.error ?: "Invalid ncmesh:// URI",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                    }

                    Button(
                        enabled = state.connected && state.uriPreview?.valid == true,
                        onClick = { store.pairCurrentUri() },
                    ) {
                        Text("Pair & Connect")
                    }
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Share This Device", style = MaterialTheme.typography.titleMedium)
                    LabeledToggle("Permanent Private Address", permanentPrivate) { permanentPrivate = it }
                    LabeledToggle("Embed Configured Relays", includeRelays) { includeRelays = it }
                    LabeledToggle(
                        label = "Include Direct LAN Hint",
                        checked = includeDirect && !state.snapshot.relayOnly,
                        enabled = !state.snapshot.relayOnly,
                    ) { includeDirect = it }

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            enabled = state.connected,
                            onClick = {
                                store.generateShareUri(
                                    permanentPrivate = permanentPrivate,
                                    includeRelays = includeRelays,
                                    includeDirect = includeDirect && !state.snapshot.relayOnly,
                                )
                            },
                        ) {
                            Text("Generate URI")
                        }
                        if (state.shareUri.isNotBlank()) {
                            OutlinedButton(onClick = {
                                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                cm.setPrimaryClip(ClipData.newPlainText("ncmesh URI", state.shareUri))
                                store.showToast("Share URI copied")
                            }) {
                                Text("Copy")
                            }
                            OutlinedButton(onClick = {
                                val sendIntent = Intent(Intent.ACTION_SEND).apply {
                                    type = "text/plain"
                                    putExtra(Intent.EXTRA_TEXT, state.shareUri)
                                }
                                context.startActivity(Intent.createChooser(sendIntent, "Share ncmesh URI"))
                            }) {
                                Text("Share")
                            }
                        }
                    }

                    if (state.shareUri.isNotBlank()) {
                        Text(
                            text = state.shareUri,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun LabeledToggle(
    label: String,
    checked: Boolean,
    enabled: Boolean = true,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(label, style = MaterialTheme.typography.bodyMedium)
        Switch(checked = checked, enabled = enabled, onCheckedChange = onCheckedChange)
    }
}
