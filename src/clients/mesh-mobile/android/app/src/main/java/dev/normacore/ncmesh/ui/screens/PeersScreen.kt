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
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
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
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.normacore.ncmesh.model.PeerModel
import dev.normacore.ncmesh.store.VpnStore
import dev.normacore.ncmesh.store.VpnUiState

private enum class PeerFilter(val label: String) {
    ALL("All"),
    ONLINE("Online"),
    DIRECT("Direct"),
    RELAYED("Relayed"),
    EXIT("Exit"),
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun PeersScreen(
    state: VpnUiState,
    store: VpnStore,
) {
    var filter by remember { mutableStateOf(PeerFilter.ALL) }
    var renameTarget by remember { mutableStateOf<PeerModel?>(null) }
    var renameDraft by remember { mutableStateOf("") }
    var dnsLabelDraft by remember { mutableStateOf("") }
    var dnsPeerDraft by remember { mutableStateOf("") }

    val peers = remember(state.snapshot.peers, filter) {
        state.snapshot.peers.filter { peer ->
            when (filter) {
                PeerFilter.ALL -> true
                PeerFilter.ONLINE -> peer.status.equals("online", ignoreCase = true)
                PeerFilter.DIRECT -> peer.transportKind.equals("direct", ignoreCase = true)
                PeerFilter.RELAYED -> peer.transportKind.contains("relay", ignoreCase = true)
                PeerFilter.EXIT -> peer.canExit || peer.isActiveExit
            }
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(
                        text = state.snapshot.local.fqdn.ifBlank { "Local Node" },
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Text(
                        text = "IPv6: ${state.snapshot.local.overlayIpv6.ifBlank { "—" }}   •   IPv4: ${state.snapshot.local.cgnatIpv4.ifBlank { "—" }}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        text = "Online: ${state.snapshot.metrics.peersOnline}/${state.snapshot.metrics.peersTotal}  •  " +
                            "Direct: ${state.snapshot.metrics.directPeers}  •  " +
                            "Relayed: ${state.snapshot.metrics.relayedPeers}  •  " +
                            "DNS answered: ${state.snapshot.metrics.dnsQueriesAnswered}",
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        }

        item {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                PeerFilter.entries.forEach { option ->
                    FilterChip(
                        selected = filter == option,
                        onClick = { filter = option },
                        label = { Text(option.label) },
                    )
                }
            }
        }

        if (peers.isEmpty()) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = if (state.connected) {
                            "No peers match this filter. Open the Pair tab to add a peer via ncmesh:// URI."
                        } else {
                            "Connect the tunnel to view and manage peers."
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.padding(16.dp),
                    )
                }
            }
        } else {
            items(peers, key = { it.id }) { peer ->
                PeerCard(
                    peer = peer,
                    onPing = { store.pingPeer(peer.id) },
                    onReprobe = { store.reprobePeer(peer.id) },
                    onToggleExitAllowed = { allowed -> store.setPeerExitAllowed(peer.id, allowed) },
                    onSelectExitNode = {
                        store.setExitNode(if (peer.isActiveExit) null else peer.id)
                    },
                    onRenameClick = {
                        renameTarget = peer
                        renameDraft = peer.name
                    },
                    onDisconnect = { store.disconnectPeer(peer.id) },
                    onRemove = { store.removePeer(peer.id) },
                )
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Custom *.mesh DNS Bindings", style = MaterialTheme.typography.titleSmall)
                    if (state.snapshot.dnsBindings.isEmpty()) {
                        Text(
                            text = "No custom DNS aliases bound yet.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    } else {
                        state.snapshot.dnsBindings.forEach { binding ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(binding.fqdn, style = MaterialTheme.typography.bodyMedium)
                                    Text(
                                        "${binding.overlayIpv6} • ${binding.cgnatIpv4}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                TextButton(onClick = { store.unbindDnsName(binding.label) }) {
                                    Text("Unbind")
                                }
                            }
                        }
                    }
                    HorizontalDivider()
                    OutlinedTextField(
                        value = dnsLabelDraft,
                        onValueChange = { dnsLabelDraft = it },
                        label = { Text("Label (e.g. api or db.staging)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = dnsPeerDraft,
                        onValueChange = { dnsPeerDraft = it },
                        label = { Text("Target peer name or NodeId") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Button(
                        enabled = state.connected && dnsLabelDraft.isNotBlank() && dnsPeerDraft.isNotBlank(),
                        onClick = {
                            store.bindDnsName(dnsLabelDraft.trim(), dnsPeerDraft.trim())
                            dnsLabelDraft = ""
                            dnsPeerDraft = ""
                        },
                    ) {
                        Text("Bind *.mesh Name")
                    }
                }
            }
        }
    }

    renameTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { renameTarget = null },
            title = { Text("Rename Peer") },
            text = {
                OutlinedTextField(
                    value = renameDraft,
                    onValueChange = { renameDraft = it },
                    label = { Text("New peer label") },
                    singleLine = true,
                )
            },
            confirmButton = {
                Button(
                    enabled = renameDraft.isNotBlank(),
                    onClick = {
                        store.renamePeer(target.id, renameDraft.trim())
                        renameTarget = null
                    },
                ) {
                    Text("Save")
                }
            },
            dismissButton = {
                TextButton(onClick = { renameTarget = null }) {
                    Text("Cancel")
                }
            },
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PeerCard(
    peer: PeerModel,
    onPing: () -> Unit,
    onReprobe: () -> Unit,
    onToggleExitAllowed: (Boolean) -> Unit,
    onSelectExitNode: () -> Unit,
    onRenameClick: () -> Unit,
    onDisconnect: () -> Unit,
    onRemove: () -> Unit,
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = peer.name.ifBlank { peer.shortId },
                        style = MaterialTheme.typography.titleMedium,
                    )
                    Text(
                        text = peer.fqdn.ifBlank { peer.shortId },
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                AssistChip(
                    onClick = {},
                    label = { Text("${peer.status} • ${peer.transportLabel.ifBlank { peer.transportKind }}") },
                )
            }

            Text(
                text = "IPv6: ${peer.overlayIpv6}   •   IPv4: ${peer.cgnatIpv4}",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                text = "RTT: ${peer.rttDisplay}   •   RX/TX: ${peer.throughputDisplay}",
                style = MaterialTheme.typography.bodySmall,
            )
            peer.endpoint?.takeIf { it.isNotBlank() }?.let { ep ->
                Text(
                    text = "Endpoint: $ep",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("Allow Exit Node traffic", style = MaterialTheme.typography.bodyMedium)
                Switch(
                    checked = peer.canExit,
                    onCheckedChange = onToggleExitAllowed,
                )
            }

            Spacer(Modifier.height(2.dp))
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedButton(onClick = onPing) { Text("Ping") }
                OutlinedButton(onClick = onReprobe) { Text("Re-probe") }
                if (peer.canExit || peer.isActiveExit) {
                    Button(onClick = onSelectExitNode) {
                        Text(if (peer.isActiveExit) "Clear Exit" else "Use as Exit")
                    }
                }
                OutlinedButton(onClick = onRenameClick) { Text("Rename") }
                OutlinedButton(onClick = onDisconnect) { Text("Disconnect") }
                TextButton(onClick = onRemove) { Text("Unpair") }
            }
        }
    }
}
