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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.normacore.ncmesh.model.MainTab
import dev.normacore.ncmesh.model.PeerModel
import dev.normacore.ncmesh.store.VpnStore
import dev.normacore.ncmesh.store.VpnUiState
import dev.normacore.ncmesh.ui.components.CopyableMonoRow
import dev.normacore.ncmesh.ui.components.SectionCard
import dev.normacore.ncmesh.ui.components.StatTile
import dev.normacore.ncmesh.ui.components.StatusPill
import dev.normacore.ncmesh.ui.components.TagPill
import dev.normacore.ncmesh.ui.theme.NcmeshColors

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
    onRequestConnect: () -> Unit,
) {
    var filter by remember { mutableStateOf(PeerFilter.ALL) }
    var renameTarget by remember { mutableStateOf<PeerModel?>(null) }
    var renameDraft by remember { mutableStateOf("") }
    var showBindDnsDialog by remember { mutableStateOf(false) }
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
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Hero Local Device & Tunnel Summary Card
        item {
            SectionCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (state.connected) {
                                state.snapshot.local.fqdn.ifBlank { "This Device" }
                            } else {
                                "This Device"
                            },
                            style = MaterialTheme.typography.titleMedium,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            text = if (state.connected) {
                                "VPN Tunnel Active · MTU ${state.snapshot.mtu}"
                            } else {
                                "VPN tunnel disconnected"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    if (!state.snapshot.exitNodeId.isNullOrBlank()) {
                        TagPill(
                            label = "Exit Active",
                            containerColor = MaterialTheme.colorScheme.primaryContainer,
                            contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                        )
                    }
                }

                if (state.connected) {
                    CopyableMonoRow(
                        label = "IPv6",
                        value = state.snapshot.local.overlayIpv6,
                        onCopied = { store.showToast(it) },
                    )
                    if (state.snapshot.cgnatIpv4 && state.snapshot.local.cgnatIpv4.isNotBlank()) {
                        CopyableMonoRow(
                            label = "IPv4",
                            value = state.snapshot.local.cgnatIpv4,
                            onCopied = { store.showToast(it) },
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        StatTile(
                            label = "Peers",
                            value = "${state.snapshot.metrics.peersOnline}/${state.snapshot.metrics.peersTotal}",
                            modifier = Modifier.weight(1f),
                        )
                        StatTile(
                            label = "Relays",
                            value = "${state.snapshot.metrics.healthyRelays}/${state.snapshot.metrics.relaysTotal}",
                            modifier = Modifier.weight(1f),
                        )
                        StatTile(
                            label = "DNS",
                            value = "${state.snapshot.metrics.dnsQueriesAnswered}",
                            modifier = Modifier.weight(1f),
                        )
                    }
                } else {
                    Button(
                        enabled = !state.busy,
                        onClick = onRequestConnect,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Icon(
                            imageVector = Icons.Default.PowerSettingsNew,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(Modifier.width(8.dp))
                        Text("Connect VPN")
                    }
                }
            }
        }

        // Only show filter chips when peers exist
        if (state.snapshot.peers.isNotEmpty()) {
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
        }

        if (peers.isEmpty()) {
            item {
                SectionCard {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 8.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Default.Hub,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(34.dp),
                        )
                        Text(
                            text = if (state.snapshot.peers.isEmpty()) {
                                "No paired peers yet"
                            } else {
                                "No peers match '${filter.label}'"
                            },
                            style = MaterialTheme.typography.titleSmall,
                        )
                        Text(
                            text = if (state.connected) {
                                "Scan a QR code or paste an ncmesh:// URI from another device to establish an encrypted post-quantum link."
                            } else {
                                "Connect your tunnel first to pair devices and route overlay traffic."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                        if (state.connected) {
                            Button(
                                onClick = { store.selectTab(MainTab.PAIR_SHARE) },
                                modifier = Modifier.padding(top = 4.dp),
                            ) {
                                Icon(
                                    imageVector = Icons.Default.QrCode2,
                                    contentDescription = null,
                                    modifier = Modifier.size(18.dp),
                                )
                                Spacer(Modifier.width(8.dp))
                                Text("Pair a Peer")
                            }
                        }
                    }
                }
            }
        } else {
            items(peers, key = { it.id }) { peer ->
                PeerCard(
                    peer = peer,
                    onCopied = { store.showToast(it) },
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

        // Compact Custom *.mesh DNS Bindings Card (Modal dialog for adding)
        item {
            SectionCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Default.Dns,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(18.dp),
                        )
                        Text("Custom *.mesh DNS", style = MaterialTheme.typography.titleSmall)
                    }
                    OutlinedButton(
                        enabled = state.connected,
                        onClick = { showBindDnsDialog = true },
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Default.Add,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(Modifier.width(4.dp))
                        Text("Bind", style = MaterialTheme.typography.labelMedium)
                    }
                }

                if (state.snapshot.dnsBindings.isEmpty()) {
                    Text(
                        text = "Bind friendly hostnames (e.g. api.mesh) to paired peers without restarting.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    state.snapshot.dnsBindings.forEachIndexed { idx, binding ->
                        if (idx > 0) {
                            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(binding.fqdn, style = MaterialTheme.typography.bodyMedium)
                                Text(
                                    text = binding.overlayIpv6,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            IconButton(onClick = { store.unbindDnsName(binding.label) }) {
                                Icon(
                                    imageVector = Icons.Default.DeleteOutline,
                                    contentDescription = "Unbind ${binding.fqdn}",
                                    tint = MaterialTheme.colorScheme.error,
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    if (showBindDnsDialog) {
        AlertDialog(
            onDismissRequest = { showBindDnsDialog = false },
            title = { Text("Bind Custom *.mesh Name") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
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
                }
            },
            confirmButton = {
                Button(
                    enabled = dnsLabelDraft.isNotBlank() && dnsPeerDraft.isNotBlank(),
                    onClick = {
                        store.bindDnsName(dnsLabelDraft.trim(), dnsPeerDraft.trim())
                        dnsLabelDraft = ""
                        dnsPeerDraft = ""
                        showBindDnsDialog = false
                    },
                ) {
                    Text("Bind Name")
                }
            },
            dismissButton = {
                TextButton(onClick = { showBindDnsDialog = false }) { Text("Cancel") }
            },
        )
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
                TextButton(onClick = { renameTarget = null }) { Text("Cancel") }
            },
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun PeerCard(
    peer: PeerModel,
    onCopied: (String) -> Unit,
    onPing: () -> Unit,
    onReprobe: () -> Unit,
    onToggleExitAllowed: (Boolean) -> Unit,
    onSelectExitNode: () -> Unit,
    onRenameClick: () -> Unit,
    onDisconnect: () -> Unit,
    onRemove: () -> Unit,
) {
    val isOnline = peer.status.equals("online", ignoreCase = true)
    SectionCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                Text(
                    text = peer.name.ifBlank { peer.shortId },
                    style = MaterialTheme.typography.titleMedium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = peer.fqdn.ifBlank { peer.shortId },
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            StatusPill(
                label = peer.transportLabel.ifBlank { peer.status },
                color = if (isOnline) NcmeshColors.StatusOnline else NcmeshColors.StatusOffline,
            )
        }

        CopyableMonoRow(label = "IPv6", value = peer.overlayIpv6, onCopied = onCopied)
        if (peer.cgnatIpv4.isNotBlank()) {
            CopyableMonoRow(label = "IPv4", value = peer.cgnatIpv4, onCopied = onCopied)
        }

        Text(
            text = "RTT: ${peer.rttDisplay}  ·  RX/TX: ${peer.throughputDisplay}",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text("Authorize Exit Node", style = MaterialTheme.typography.bodyMedium)
            Switch(checked = peer.canExit, onCheckedChange = onToggleExitAllowed)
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
            TextButton(onClick = onRemove) {
                Text("Unpair", color = MaterialTheme.colorScheme.error)
            }
        }
    }
}
