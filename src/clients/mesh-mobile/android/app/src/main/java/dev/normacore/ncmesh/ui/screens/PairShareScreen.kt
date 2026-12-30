package dev.normacore.ncmesh.ui.screens

import android.content.Intent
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
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Link
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import dev.normacore.ncmesh.store.VpnStore
import dev.normacore.ncmesh.store.VpnUiState
import dev.normacore.ncmesh.ui.components.QrCodePreview
import dev.normacore.ncmesh.ui.components.SectionCard
import dev.normacore.ncmesh.ui.components.StatusPill
import dev.normacore.ncmesh.ui.components.copyTextToClipboard
import dev.normacore.ncmesh.ui.components.readTextFromClipboard
import dev.normacore.ncmesh.ui.theme.NcmeshColors

@Composable
fun PairShareScreen(
    state: VpnUiState,
    store: VpnStore,
) {
    val context = LocalContext.current
    var permanentPrivate by remember { mutableStateOf(true) }
    var includeRelays by remember { mutableStateOf(true) }
    var includeDirect by remember { mutableStateOf(false) }

    // Auto-generate share URI whenever connected or options/identity change (zero extra clicks).
    LaunchedEffect(
        state.connected,
        state.selectedIdentityId,
        permanentPrivate,
        includeRelays,
        includeDirect,
        state.snapshot.relayOnly,
    ) {
        if (state.connected) {
            store.generateShareUri(
                permanentPrivate = permanentPrivate,
                includeRelays = includeRelays,
                includeDirect = includeDirect && !state.snapshot.relayOnly,
            )
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Pair a Peer via URI
        item {
            SectionCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Pair a Peer", style = MaterialTheme.typography.titleMedium)
                    OutlinedButton(
                        onClick = {
                            val pasted = readTextFromClipboard(context)
                            if (pasted.isNullOrBlank()) {
                                store.showToast("Clipboard is empty")
                            } else {
                                store.updatePairInput(pasted)
                            }
                        },
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                    ) {
                        Icon(
                            imageVector = Icons.Default.ContentPaste,
                            contentDescription = null,
                            modifier = Modifier.size(16.dp),
                        )
                        Spacer(Modifier.width(6.dp))
                        Text("Paste", style = MaterialTheme.typography.labelMedium)
                    }
                }

                OutlinedTextField(
                    value = state.pairInput,
                    onValueChange = { store.updatePairInput(it) },
                    label = { Text("ncmesh:// peer URI") },
                    minLines = 2,
                    maxLines = 3,
                    trailingIcon = {
                        if (state.pairInput.isNotEmpty()) {
                            IconButton(onClick = { store.updatePairInput("") }) {
                                Icon(Icons.Default.Clear, contentDescription = "Clear URI")
                            }
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                )

                state.uriPreview?.let { preview ->
                    Surface(
                        shape = MaterialTheme.shapes.medium,
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp),
                        ) {
                            if (preview.valid) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Text(
                                        text = preview.peerName ?: preview.shortId ?: "Valid ncmesh URI",
                                        style = MaterialTheme.typography.titleSmall,
                                    )
                                    StatusPill(
                                        label = if (preview.isPermanentPrivate) "Private" else "Public",
                                        color = NcmeshColors.StatusOnline,
                                    )
                                }
                                Text(
                                    text = "IPv6: ${preview.overlayIpv6 ?: "—"}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = "IPv4: ${preview.cgnatIpv4 ?: "—"}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                preview.redactedUri?.takeIf { it.isNotBlank() }?.let { redacted ->
                                    Text(
                                        text = redacted,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 2,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            } else {
                                Text(
                                    text = preview.error ?: "Invalid ncmesh:// URI",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error,
                                )
                            }
                        }
                    }
                }

                Button(
                    enabled = state.connected && state.uriPreview?.valid == true,
                    onClick = { store.pairCurrentUri() },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Icon(
                        imageVector = Icons.Default.Link,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(Modifier.width(8.dp))
                    Text("Pair & Connect")
                }
            }
        }

        // Share This Device (with scannable QR code + compact preview)
        item {
            SectionCard {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column {
                        Text("Share This Device", style = MaterialTheme.typography.titleMedium)
                        Text(
                            text = "Identity: ${state.selectedIdentityId}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    if (state.shareUri.isNotBlank()) {
                        StatusPill(
                            label = if (permanentPrivate) "Private URI" else "Public ID",
                            color = MaterialTheme.colorScheme.primary,
                        )
                    }
                }

                if (state.connected && state.shareUri.isNotBlank()) {
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        if (state.shareUri.length <= 2900) {
                            QrCodePreview(payload = state.shareUri, sizeDp = 210.dp)
                        } else {
                            Surface(
                                shape = MaterialTheme.shapes.medium,
                                color = MaterialTheme.colorScheme.secondaryContainer.copy(alpha = 0.45f),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    text = "Post-quantum private URI (${state.shareUri.length} chars) exceeds QR code capacity. Use Copy URI / Share, or disable Permanent Private for a scannable QR code.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.padding(12.dp),
                                )
                            }
                        }

                        Surface(
                            shape = MaterialTheme.shapes.medium,
                            color = MaterialTheme.colorScheme.surfaceContainerHigh,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Column(
                                modifier = Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(2.dp),
                            ) {
                                Text(
                                    text = "${if (permanentPrivate) "Permanent private" else "Public NodeId"} URI · ${state.shareUri.length} chars",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Text(
                                    text = compactUriPreview(state.shareUri),
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurface,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                        ) {
                            Button(
                                onClick = {
                                    copyTextToClipboard(context, "ncmesh URI", state.shareUri)
                                    store.showToast("Share URI copied")
                                },
                                modifier = Modifier.weight(1f),
                            ) {
                                Icon(
                                    imageVector = Icons.Default.ContentCopy,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp),
                                )
                                Spacer(Modifier.width(6.dp))
                                Text("Copy URI")
                            }
                            OutlinedButton(
                                onClick = {
                                    val sendIntent = Intent(Intent.ACTION_SEND).apply {
                                        type = "text/plain"
                                        putExtra(Intent.EXTRA_TEXT, state.shareUri)
                                    }
                                    context.startActivity(Intent.createChooser(sendIntent, "Share ncmesh URI"))
                                },
                                modifier = Modifier.weight(1f),
                            ) {
                                Icon(
                                    imageVector = Icons.Default.Share,
                                    contentDescription = null,
                                    modifier = Modifier.size(16.dp),
                                )
                                Spacer(Modifier.width(6.dp))
                                Text("Share")
                            }
                        }
                    }
                } else {
                    Text(
                        text = "Connect the tunnel to generate a scannable pairing QR code and shareable ncmesh:// URI.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }

                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)

                ShareOptionToggle(
                    title = "Permanent Private Address",
                    subtitle = "Embeds ML-KEM/ML-DSA private pairing credentials",
                    checked = permanentPrivate,
                ) { permanentPrivate = it }
                ShareOptionToggle(
                    title = "Embed Configured Relays",
                    subtitle = "Helps peers connect across strict NATs immediately",
                    checked = includeRelays,
                ) { includeRelays = it }
                ShareOptionToggle(
                    title = "Include Direct LAN Hint",
                    subtitle = if (state.snapshot.relayOnly) {
                        "Suppressed while Relay-Only privacy mode is enabled"
                    } else {
                        "Speeds up same-LAN direct UDP handshakes"
                    },
                    checked = includeDirect && !state.snapshot.relayOnly,
                    enabled = !state.snapshot.relayOnly,
                ) { includeDirect = it }
            }
        }
    }
}

private fun compactUriPreview(raw: String): String {
    if (raw.length <= 72) return raw
    val fragment = raw.substringAfter('#', "")
    val prefix = raw.take(36)
    val suffix = if (fragment.isNotEmpty()) "…#$fragment" else "…${raw.takeLast(14)}"
    return "$prefix$suffix"
}

@Composable
private fun ShareOptionToggle(
    title: String,
    subtitle: String,
    checked: Boolean,
    enabled: Boolean = true,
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
