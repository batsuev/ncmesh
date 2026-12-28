package dev.normacore.ncmesh.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.FilterChip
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
import dev.normacore.ncmesh.store.VpnStore
import dev.normacore.ncmesh.store.VpnUiState

@Composable
fun RelaysScreen(
    state: VpnUiState,
    store: VpnStore,
) {
    var endpointDraft by remember { mutableStateOf("") }
    var isTcp by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Relay Pool", style = MaterialTheme.typography.titleMedium)
                    Text(
                        text = "Healthy: ${state.snapshot.metrics.healthyRelays}/${state.snapshot.metrics.relaysTotal}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Community Edge Relays", style = MaterialTheme.typography.bodyMedium)
                            Text(
                                "Opt-in volunteer relay discovery",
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
                    OutlinedButton(
                        enabled = state.connected,
                        onClick = { store.restoreDefaultRelays() },
                    ) {
                        Text("Restore Default Operator Relays")
                    }
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Add Relay Endpoint", style = MaterialTheme.typography.titleSmall)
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
                            label = { Text("UDP (QUIC cover)") },
                        )
                        FilterChip(
                            selected = isTcp,
                            onClick = { isTcp = true },
                            label = { Text("TCP/443 (TLS 1.3 cover)") },
                        )
                    }
                    Button(
                        enabled = state.connected && endpointDraft.isNotBlank(),
                        onClick = {
                            store.addRelay(endpointDraft.trim(), isTcp)
                            endpointDraft = ""
                        },
                    ) {
                        Text("Add Relay")
                    }
                }
            }
        }

        items(state.snapshot.relays, key = { "${it.proto}:${it.addr}" }) { relay ->
            Card(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("${relay.proto} • ${relay.addr}", style = MaterialTheme.typography.titleSmall)
                        Text(
                            text = "Status: ${relay.status}  •  RTT: ${relay.rttDisplay}  •  Loss: ${relay.lossDisplay}",
                            style = MaterialTheme.typography.bodySmall,
                        )
                        if (relay.ips.isNotBlank()) {
                            Text(
                                text = "Resolved: ${relay.ips}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    TextButton(
                        enabled = state.connected,
                        onClick = { store.removeRelay(relay.addr, relay.isTcp) },
                    ) {
                        Text("Remove")
                    }
                }
            }
        }
    }
}
