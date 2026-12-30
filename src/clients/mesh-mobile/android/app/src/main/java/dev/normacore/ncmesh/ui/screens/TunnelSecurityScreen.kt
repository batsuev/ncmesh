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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import dev.normacore.ncmesh.store.VpnStore
import dev.normacore.ncmesh.store.VpnUiState
import dev.normacore.ncmesh.ui.components.KeyValueRow
import dev.normacore.ncmesh.ui.components.SectionCard
import dev.normacore.ncmesh.ui.components.StatusPill
import dev.normacore.ncmesh.ui.components.copyTextToClipboard
import dev.normacore.ncmesh.ui.theme.NcmeshColors
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TunnelSecurityScreen(
    state: VpnUiState,
    store: VpnStore,
) {
    var selectedSection by remember { mutableIntStateOf(0) }
    val eventCount = state.snapshot.events.size

    Column(modifier = Modifier.fillMaxSize()) {
        SingleChoiceSegmentedButtonRow(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 12.dp),
        ) {
            SegmentedButton(
                selected = selectedSection == 0,
                onClick = { selectedSection = 0 },
                shape = SegmentedButtonDefaults.itemShape(index = 0, count = 2),
                label = { Text("Tunnel & Security") },
            )
            SegmentedButton(
                selected = selectedSection == 1,
                onClick = { selectedSection = 1 },
                shape = SegmentedButtonDefaults.itemShape(index = 1, count = 2),
                label = { Text(if (eventCount > 0) "Events ($eventCount)" else "Live Events") },
            )
        }

        if (selectedSection == 1) {
            LiveEventsScreen(state = state)
        } else {
            TunnelSecurityDetails(state = state, store = store)
        }
    }
}

@Composable
private fun TunnelSecurityDetails(
    state: VpnUiState,
    store: VpnStore,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val keystoreActive = state.seedCustodyPosture.contains("Android Keystore", ignoreCase = true)

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 36.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Seed Custody Posture Card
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
                            imageVector = Icons.Default.Key,
                            contentDescription = null,
                            tint = if (keystoreActive) NcmeshColors.StatusOnline else NcmeshColors.StatusWarning,
                            modifier = Modifier.size(18.dp),
                        )
                        Text("Master Seed Custody", style = MaterialTheme.typography.titleSmall)
                    }
                    StatusPill(
                        label = if (keystoreActive) "Keystore TEE" else "Disk",
                        color = if (keystoreActive) NcmeshColors.StatusOnline else NcmeshColors.StatusWarning,
                    )
                }
                Text(
                    text = state.seedCustodyPosture,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        // Privacy & Transport Controls
        item {
            SectionCard {
                Text("Privacy & Transport Controls", style = MaterialTheme.typography.titleSmall)
                SettingSwitchRow(
                    title = "Relay-Only Privacy Mode",
                    subtitle = "Suppress direct UDP probes and LAN address hints",
                    checked = state.snapshot.relayOnly,
                    enabled = state.connected,
                ) { store.setRelayOnly(it) }
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                SettingSwitchRow(
                    title = "Local *.mesh Split DNS",
                    subtitle = "Answer *.mesh locally and fall through on REFUSED",
                    checked = state.snapshot.splitDns,
                    enabled = state.connected,
                ) { store.setSplitDns(it) }
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                SettingSwitchRow(
                    title = "Deterministic CGNAT IPv4",
                    subtitle = "Assign deterministic IPv4 overlay addresses alongside IPv6",
                    checked = state.snapshot.cgnatIpv4,
                    enabled = state.connected,
                ) { store.setCgnatIpv4(it) }
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                SettingSwitchRow(
                    title = "Allow Inbound Peer Pairing",
                    subtitle = "Enforced live via connect_hook without restart",
                    checked = state.snapshot.inboundPairingAllowed,
                    enabled = state.connected,
                ) { store.setInboundPairingAllowed(it) }
            }
        }

        // Address Space & Dataplane Provenance
        item {
            SectionCard {
                Text("Dataplane & Address Space", style = MaterialTheme.typography.titleSmall)
                KeyValueRow("Host probe", state.snapshot.addressSpaceProbeSource)
                KeyValueRow("IPv6 prefix", "${state.snapshot.overlayIpv6Prefix} · DNS ${state.snapshot.overlayIpv6Dns}", monospaceValue = true)
                KeyValueRow("IPv4 prefix", "${state.snapshot.cgnatIpv4Prefix} · DNS ${state.snapshot.cgnatIpv4Dns ?: "—"}", monospaceValue = true)
                KeyValueRow("MTU / TUN pkts", "${state.snapshot.mtu} B · RX ${state.tunStats.rxPackets} / TX ${state.tunStats.txPackets}", monospaceValue = true)
                KeyValueRow("Errors / Anti-spoof", "Write errs ${state.tunStats.writeErrors} · Spoof drops ${state.snapshot.metrics.spoofDropsTotal}", monospaceValue = true)
                KeyValueRow("PQ Rekeys", "${state.snapshot.metrics.totalRekeys}", monospaceValue = true)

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
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 6.dp),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    OutlinedButton(
                        enabled = state.connected,
                        onClick = { store.notifyWake() },
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Re-probe")
                    }
                    Button(
                        enabled = state.connected,
                        onClick = {
                            scope.launch {
                                runCatching { store.fetchDiagnosticsText() }
                                    .onSuccess { diag ->
                                        copyTextToClipboard(context, "ncmesh diagnostics", diag)
                                        store.showToast("Redacted diagnostics copied")
                                    }
                                    .onFailure { store.showToast(it.message ?: "Failed to fetch diagnostics") }
                            }
                        },
                        modifier = Modifier.weight(1f),
                    ) {
                        Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("Diagnostics")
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
