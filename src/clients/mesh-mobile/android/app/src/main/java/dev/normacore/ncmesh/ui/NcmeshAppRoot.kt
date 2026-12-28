package dev.normacore.ncmesh.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Badge
import androidx.compose.material.icons.filled.Devices
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Timeline
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.normacore.ncmesh.model.MainTab
import dev.normacore.ncmesh.store.VpnStore
import dev.normacore.ncmesh.ui.screens.IdentitiesScreen
import dev.normacore.ncmesh.ui.screens.LiveEventsScreen
import dev.normacore.ncmesh.ui.screens.PairShareScreen
import dev.normacore.ncmesh.ui.screens.PeersScreen
import dev.normacore.ncmesh.ui.screens.RelaysScreen
import dev.normacore.ncmesh.ui.screens.TunnelSecurityScreen

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NcmeshAppRoot(
    store: VpnStore,
    onRequestConnect: () -> Unit,
) {
    val state by store.state.collectAsStateWithLifecycle()
    val snackbarHostState = remember { SnackbarHostState() }
    var identityMenuExpanded by remember { mutableStateOf(false) }

    LaunchedEffect(state.toastMessage) {
        val msg = state.toastMessage
        if (!msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(msg)
            store.clearToast()
        }
    }

    Scaffold(
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            TopAppBar(
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(10.dp)
                                .clip(CircleShape)
                                .background(
                                    if (state.connected) Color(0xFF22C55E) else MaterialTheme.colorScheme.outline,
                                ),
                        )
                        Spacer(Modifier.width(8.dp))
                        Column {
                            Text(
                                text = "ncmesh",
                                style = MaterialTheme.typography.titleMedium,
                                maxLines = 1,
                            )
                            val subtitle = if (state.connected) {
                                state.snapshot.local.fqdn.ifBlank { state.mode.label }
                            } else {
                                "Disconnected • ${state.mode.label}"
                            }
                            Text(
                                text = subtitle,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                },
                actions = {
                    if (state.identities.identities.isNotEmpty()) {
                        Box {
                            OutlinedButton(
                                onClick = { identityMenuExpanded = true },
                                modifier = Modifier.padding(end = 6.dp),
                            ) {
                                Text(
                                    text = state.selectedIdentityId,
                                    style = MaterialTheme.typography.labelMedium,
                                    maxLines = 1,
                                )
                            }
                            DropdownMenu(
                                expanded = identityMenuExpanded,
                                onDismissRequest = { identityMenuExpanded = false },
                            ) {
                                state.identities.identities.forEach { summary ->
                                    DropdownMenuItem(
                                        text = {
                                            Text("${summary.id} (${summary.statusLabel})")
                                        },
                                        onClick = {
                                            identityMenuExpanded = false
                                            store.selectIdentity(summary.id)
                                        },
                                    )
                                }
                            }
                        }
                    }

                    Button(
                        enabled = !state.busy,
                        onClick = {
                            if (state.connected) store.disconnect() else onRequestConnect()
                        },
                        colors = if (state.connected) {
                            ButtonDefaults.buttonColors(
                                containerColor = MaterialTheme.colorScheme.error,
                                contentColor = MaterialTheme.colorScheme.onError,
                            )
                        } else {
                            ButtonDefaults.buttonColors()
                        },
                        modifier = Modifier.padding(end = 8.dp),
                    ) {
                        Text(if (state.connected) "Disconnect" else "Connect")
                    }
                },
            )
        },
        bottomBar = {
            NavigationBar {
                MainTab.entries.forEach { tab ->
                    val icon = when (tab) {
                        MainTab.PEERS -> Icons.Default.Devices
                        MainTab.RELAYS -> Icons.Default.Hub
                        MainTab.PAIR_SHARE -> Icons.Default.QrCode2
                        MainTab.IDENTITIES -> Icons.Default.Badge
                        MainTab.EVENTS -> Icons.Default.Timeline
                        MainTab.TUNNEL_SECURITY -> Icons.Default.Security
                    }
                    NavigationBarItem(
                        selected = state.selectedTab == tab,
                        onClick = { store.selectTab(tab) },
                        icon = { Icon(icon, contentDescription = tab.label) },
                        label = { Text(tab.label, style = MaterialTheme.typography.labelMedium) },
                    )
                }
            }
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            state.lastError?.takeIf { it.isNotBlank() }?.let { err ->
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = err,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                        )
                    }
                }
            }

            when (state.selectedTab) {
                MainTab.PEERS -> PeersScreen(state = state, store = store)
                MainTab.RELAYS -> RelaysScreen(state = state, store = store)
                MainTab.PAIR_SHARE -> PairShareScreen(state = state, store = store)
                MainTab.IDENTITIES -> IdentitiesScreen(state = state, store = store)
                MainTab.EVENTS -> LiveEventsScreen(state = state)
                MainTab.TUNNEL_SECURITY -> TunnelSecurityScreen(state = state, store = store)
            }
        }
    }
}
