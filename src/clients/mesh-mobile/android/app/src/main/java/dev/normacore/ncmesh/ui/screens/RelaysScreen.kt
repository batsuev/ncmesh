package dev.normacore.ncmesh.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.Refresh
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
import dev.normacore.ncmesh.store.VpnStore
import dev.normacore.ncmesh.store.VpnUiState
import dev.normacore.ncmesh.ui.components.SectionCard
import dev.normacore.ncmesh.ui.components.StatusPill
import dev.normacore.ncmesh.ui.components.TagPill
import dev.normacore.ncmesh.ui.theme.NcmeshColors

@Composable
fun RelaysScreen(
    state: VpnUiState,
    store: VpnStore,
) {
    var showAddDialog by remember { mutableStateOf(false) }
    var endpointDraft by remember { mutableStateOf("") }
    var isTcp by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Pool Health & Actions Header
        item {
            SectionCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column {
                        Text("Relay Pool", style = MaterialTheme.typography.titleMedium)
                        Text(
                            text = "${state.snapshot.metrics.healthyRelays} of ${state.snapshot.metrics.relaysTotal} relays reachable",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    StatusPill(
                        label = if (state.snapshot.metrics.healthyRelays > 0) "Healthy" else "Standby",
                        color = if (state.snapshot.metrics.healthyRelays > 0) {
                            NcmeshColors.StatusOnline
                        } else {
                            NcmeshColors.StatusOffline
                        },
                    )
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(
                        enabled = state.connected,
                        onClick = { showAddDialog = true },
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Default.Add, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Add Relay")
                    }
                    OutlinedButton(
                        enabled = state.connected,
                        onClick = { store.restoreDefaultRelays() },
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Defaults")
                    }
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
                        Text("Community Edge Relays", style = MaterialTheme.typography.bodyMedium)
                        Text(
                            "Opt-in volunteer relay discovery over pure mesh",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Switch(
                        enabled = state.connected,
                        checked = state.snapshot.communityRelaysEnabled,
                        onCheckedChange = { store.setCommunityRelaysEnabled(it) },
                    )
                }
            }
        }

        // Live Relay List Front & Center
        if (state.snapshot.relays.isEmpty()) {
            item {
                SectionCard {
                    Text(
                        text = if (state.connected) {
                            "No relays configured. Tap Add Relay or Defaults above."
                        } else {
                            "Connect the tunnel to probe operator and custom relays."
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        } else {
            items(state.snapshot.relays, key = { "${it.proto}:${it.addr}" }) { relay ->
                val statusColor = when {
                    relay.status.equals("healthy", ignoreCase = true) -> NcmeshColors.StatusOnline
                    relay.status.equals("degraded", ignoreCase = true) -> NcmeshColors.StatusWarning
                    else -> NcmeshColors.StatusError
                }
                SectionCard {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.weight(1f),
                        ) {
                            TagPill(
                                label = relay.proto,
                                containerColor = if (relay.isTcp) {
                                    MaterialTheme.colorScheme.secondaryContainer
                                } else {
                                    MaterialTheme.colorScheme.primaryContainer
                                },
                                contentColor = if (relay.isTcp) {
                                    MaterialTheme.colorScheme.onSecondaryContainer
                                } else {
                                    MaterialTheme.colorScheme.onPrimaryContainer
                                },
                            )
                            Text(
                                text = relay.addr,
                                style = MaterialTheme.typography.titleSmall,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        IconButton(
                            enabled = state.connected,
                            onClick = { store.removeRelay(relay.addr, relay.isTcp) },
                        ) {
                            Icon(
                                imageVector = Icons.Default.DeleteOutline,
                                contentDescription = "Remove ${relay.addr}",
                                tint = MaterialTheme.colorScheme.error,
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        StatusPill(label = relay.status, color = statusColor)
                        Text(
                            text = "RTT ${relay.rttDisplay}  ·  Loss ${relay.lossDisplay}",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                    }

                    if (relay.ips.isNotBlank()) {
                        Text(
                            text = relay.ips,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
        }
    }

    if (showAddDialog) {
        AlertDialog(
            onDismissRequest = { showAddDialog = false },
            title = { Text("Add Custom Relay") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedTextField(
                        value = endpointDraft,
                        onValueChange = { endpointDraft = it },
                        label = { Text("host:port (e.g. relay.example.net:443)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(
                            selected = !isTcp,
                            onClick = { isTcp = false },
                            label = { Text("UDP (QUIC)") },
                        )
                        FilterChip(
                            selected = isTcp,
                            onClick = { isTcp = true },
                            label = { Text("TCP (TLS 1.3)") },
                        )
                    }
                }
            },
            confirmButton = {
                Button(
                    enabled = endpointDraft.isNotBlank(),
                    onClick = {
                        store.addRelay(endpointDraft.trim(), isTcp)
                        endpointDraft = ""
                        showAddDialog = false
                    },
                ) {
                    Text("Add Relay")
                }
            },
            dismissButton = {
                TextButton(onClick = { showAddDialog = false }) { Text("Cancel") }
            },
        )
    }
}
