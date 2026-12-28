package dev.normacore.ncmesh.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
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
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import dev.normacore.ncmesh.model.RuntimeMode
import dev.normacore.ncmesh.store.VpnStore
import dev.normacore.ncmesh.store.VpnUiState
import kotlinx.coroutines.launch

@Composable
fun TunnelSecurityScreen(
    state: VpnUiState,
    store: VpnStore,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Runtime Mode", style = MaterialTheme.typography.titleMedium)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        RuntimeMode.entries.forEach { mode ->
                            FilterChip(
                                selected = state.mode == mode,
                                enabled = !state.connected,
                                onClick = { store.setMode(mode) },
                                label = { Text(mode.label) },
                            )
                        }
                    }
                    Text(
                        text = "Android VpnService routes overlay L3 packets through a native C/Rust TUN loop with self-package underlay loop exclusion. Local Mesh runs in-process without VPN permission.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Privacy & Transport Controls", style = MaterialTheme.typography.titleMedium)
                    SettingSwitchRow(
                        title = "Relay-Only Privacy Mode",
                        subtitle = "Suppress direct UDP probes and LAN address hints",
                        checked = state.snapshot.relayOnly,
                        enabled = state.connected,
                    ) { store.setRelayOnly(it) }
                    SettingSwitchRow(
                        title = "Local *.mesh Split DNS",
                        subtitle = "Answer *.mesh locally and fall through on REFUSED",
                        checked = state.snapshot.splitDns,
                        enabled = state.connected,
                    ) { store.setSplitDns(it) }
                    SettingSwitchRow(
                        title = "Deterministic CGNAT IPv4",
                        subtitle = "Assign deterministic IPv4 overlay addresses alongside IPv6",
                        checked = state.snapshot.cgnatIpv4,
                        enabled = state.connected,
                    ) { store.setCgnatIpv4(it) }
                    SettingSwitchRow(
                        title = "Allow Inbound Peer Pairing",
                        subtitle = "Enforced live via connect_hook without restart",
                        checked = state.snapshot.inboundPairingAllowed,
                        enabled = state.connected,
                    ) { store.setInboundPairingAllowed(it) }
                }
            }
        }

        item {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Address Space & Dataplane Provenance", style = MaterialTheme.typography.titleMedium)
                    Text(
                        text = "Seed custody: ${state.seedCustodyPosture}",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Text(
                        text = "Probe source: ${state.snapshot.addressSpaceProbeSource.ifBlank { "—" }}",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    Text(
                        text = "IPv6 prefix: ${state.snapshot.overlayIpv6Prefix}  •  DNS: ${state.snapshot.overlayIpv6Dns}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        text = "IPv4 prefix: ${state.snapshot.cgnatIpv4Prefix}  •  DNS: ${state.snapshot.cgnatIpv4Dns ?: "—"}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        text = "MTU: ${state.snapshot.mtu}  •  TUN RX/TX pkts: ${state.tunStats.rxPackets} / ${state.tunStats.txPackets}  •  Write errs: ${state.tunStats.writeErrors}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Text(
                        text = "Anti-spoof drops: ${state.snapshot.metrics.spoofDropsTotal}  •  Rekeys: ${state.snapshot.metrics.totalRekeys}",
                        style = MaterialTheme.typography.bodySmall,
                    )
                    if (state.snapshot.overlayIpv6Shifted) {
                        Text(
                            text = "Shifted IPv6 ULA: ${state.snapshot.overlayIpv6ShiftReason ?: "host conflict avoided"}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                    if (state.snapshot.cgnatIpv4Shifted) {
                        Text(
                            text = "Shifted IPv4 prefix: ${state.snapshot.cgnatIpv4ShiftReason ?: "host conflict avoided"}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }

                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        modifier = Modifier.padding(top = 6.dp),
                    ) {
                        OutlinedButton(
                            enabled = state.connected,
                            onClick = { store.notifyWake() },
                        ) {
                            Text("Wake / Re-probe")
                        }
                        Button(
                            enabled = state.connected,
                            onClick = {
                                scope.launch {
                                    runCatching { store.fetchDiagnosticsText() }
                                        .onSuccess { diag ->
                                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                            cm.setPrimaryClip(ClipData.newPlainText("ncmesh diagnostics", diag))
                                            store.showToast("Redacted diagnostics copied")
                                        }
                                        .onFailure { store.showToast(it.message ?: "Failed to fetch diagnostics") }
                                }
                            },
                        ) {
                            Text("Copy Diagnostics")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    enabled: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
            Text(title, style = MaterialTheme.typography.bodyMedium)
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Switch(checked = checked, enabled = enabled, onCheckedChange = onCheckedChange)
    }
}
