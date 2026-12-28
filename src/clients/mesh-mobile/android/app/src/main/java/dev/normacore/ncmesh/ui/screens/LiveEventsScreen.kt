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
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import dev.normacore.ncmesh.settings.NcmeshSettings
import dev.normacore.ncmesh.store.VpnUiState

@Composable
fun LiveEventsScreen(state: VpnUiState) {
    var query by remember { mutableStateOf("") }
    val maxEvents = NcmeshSettings.Standard.ui.maxEventsDisplayed

    val filtered = remember(state.snapshot.events, query) {
        state.snapshot.events
            .asReversed()
            .filter { ev ->
                query.isBlank() ||
                    ev.title.contains(query, ignoreCase = true) ||
                    ev.detail.contains(query, ignoreCase = true) ||
                    ev.kind.contains(query, ignoreCase = true)
            }
            .take(maxEvents)
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                label = { Text("Filter live vpn-core events") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        }

        if (filtered.isEmpty()) {
            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = if (state.connected) {
                            "No matching engine events yet."
                        } else {
                            "Connect to stream live ncmesh-vpn-core events."
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        modifier = Modifier.padding(16.dp),
                    )
                }
            }
        } else {
            items(filtered, key = { it.seq }) { ev ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(ev.title, style = MaterialTheme.typography.titleSmall)
                            Text(
                                text = ev.ts,
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        if (ev.detail.isNotBlank()) {
                            Text(
                                text = ev.detail,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
            }
        }
    }
}
