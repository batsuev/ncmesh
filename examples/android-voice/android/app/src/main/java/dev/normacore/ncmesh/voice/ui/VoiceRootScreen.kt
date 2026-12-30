package dev.normacore.ncmesh.voice.ui

import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.Contacts
import androidx.compose.material.icons.filled.Groups
import androidx.compose.material.icons.filled.MicOff
import androidx.compose.material.icons.filled.Person
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.normacore.ncmesh.voice.model.VoiceAddressClassifier
import dev.normacore.ncmesh.voice.model.VoiceTab
import dev.normacore.ncmesh.voice.model.VoiceUiState
import dev.normacore.ncmesh.voice.service.VoiceCallController

@Composable
fun VoiceRootScreen(
    state: VoiceUiState,
    pendingDeepLink: String?,
    onDeepLinkConsumed: () -> Unit,
    onRequestMicPermission: () -> Unit = {},
) {
    val context = LocalContext.current
    val inCall = state.status.state in setOf("in_call", "dialing") ||
        (state.status.state == "ringing" && state.status.outgoingRingStatus.isNotEmpty())

    var selectedTab by rememberSaveable { mutableStateOf(VoiceTab.CALLS) }
    var prefillDial by rememberSaveable { mutableStateOf<String?>(null) }
    var prefillInvite by rememberSaveable { mutableStateOf<String?>(null) }

    LaunchedEffect(pendingDeepLink) {
        if (!pendingDeepLink.isNullOrBlank()) {
            if (VoiceAddressClassifier.isRoomInvite(pendingDeepLink)) {
                prefillInvite = pendingDeepLink
                selectedTab = VoiceTab.ROOMS
            } else {
                prefillDial = pendingDeepLink
                selectedTab = VoiceTab.CALLS
            }
            onDeepLinkConsumed()
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(VoicePalette.Bg),
    ) {
        if (inCall) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .windowInsetsPadding(WindowInsets.safeDrawing),
            ) {
                ActiveCallScreen(state = state)
            }
        } else {
            Scaffold(
                containerColor = VoicePalette.Bg,
                contentWindowInsets = WindowInsets.safeDrawing,
                topBar = {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .statusBarsPadding()
                            .padding(horizontal = 20.dp, vertical = 14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            text = selectedTab.label,
                            style = MaterialTheme.typography.headlineMedium,
                        )

                        // 1-tap Online / Offline availability pill
                        Surface(
                            color = if (state.status.running) VoicePalette.GreenSoft else VoicePalette.Surface2,
                            shape = RoundedCornerShape(999.dp),
                            border = BorderStroke(
                                1.dp,
                                if (state.status.running) VoicePalette.Green.copy(alpha = 0.5f) else VoicePalette.Border,
                            ),
                            modifier = Modifier
                                .clip(RoundedCornerShape(999.dp))
                                .clickable {
                                    VoiceCallController.toggleAvailability(!state.status.running)
                                },
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(7.dp),
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(8.dp)
                                        .clip(CircleShape)
                                        .background(if (state.status.running) VoicePalette.Green else VoicePalette.TextMuted),
                                )
                                Text(
                                    text = if (state.status.running) "Online" else "Offline",
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = if (state.status.running) VoicePalette.Green else VoicePalette.TextMuted,
                                )
                            }
                        }
                    }
                },
                bottomBar = {
                    NavigationBar(
                        containerColor = VoicePalette.Surface,
                        tonalElevation = 0.dp,
                    ) {
                        VoiceTab.entries.forEach { tab ->
                            val selected = selectedTab == tab
                            NavigationBarItem(
                                selected = selected,
                                onClick = { selectedTab = tab },
                                icon = {
                                    Icon(
                                        imageVector = when (tab) {
                                            VoiceTab.CALLS -> Icons.Default.Call
                                            VoiceTab.CONTACTS -> Icons.Default.Contacts
                                            VoiceTab.ROOMS -> Icons.Default.Groups
                                            VoiceTab.PROFILE -> Icons.Default.Person
                                        },
                                        contentDescription = tab.label,
                                    )
                                },
                                label = { Text(tab.label, fontSize = 12.sp) },
                                colors = NavigationBarItemDefaults.colors(
                                    selectedIconColor = VoicePalette.Teal,
                                    selectedTextColor = VoicePalette.Teal,
                                    indicatorColor = VoicePalette.TealSoft,
                                    unselectedIconColor = VoicePalette.TextMuted,
                                    unselectedTextColor = VoicePalette.TextMuted,
                                ),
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
                    if (!state.hasMicPermission) {
                        Surface(
                            color = VoicePalette.BrassSoft,
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, VoicePalette.Brass.copy(alpha = 0.6f)),
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 4.dp),
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Icon(
                                    Icons.Default.MicOff,
                                    contentDescription = null,
                                    tint = VoicePalette.Brass,
                                    modifier = Modifier.size(18.dp),
                                )
                                Text(
                                    text = "Mic permission off (listen-only)",
                                    color = VoicePalette.Text,
                                    fontSize = 12.sp,
                                    modifier = Modifier.weight(1f),
                                )
                                TextButton(onClick = onRequestMicPermission) {
                                    Text("Allow", color = VoicePalette.Brass, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                                }
                                TextButton(onClick = {
                                    val intent = Intent(
                                        Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                        Uri.fromParts("package", context.packageName, null),
                                    )
                                    runCatching { context.startActivity(intent) }
                                }) {
                                    Text("Settings", color = VoicePalette.TextMuted, fontSize = 12.sp)
                                }
                            }
                        }
                    }

                    state.lastError?.let { err ->
                        Surface(
                            color = VoicePalette.RedSoft,
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, VoicePalette.Red),
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 16.dp, vertical = 4.dp),
                        ) {
                            Text(
                                text = err,
                                color = VoicePalette.Text,
                                fontSize = 12.sp,
                                modifier = Modifier.padding(10.dp),
                            )
                        }
                    }

                    Box(modifier = Modifier.weight(1f)) {
                        when (selectedTab) {
                            VoiceTab.CALLS -> CallsTab(
                                state = state,
                                prefillDial = prefillDial,
                                onPrefillConsumed = { prefillDial = null },
                                onOpenProfile = { selectedTab = VoiceTab.PROFILE },
                            )
                            VoiceTab.CONTACTS -> ContactsTab(state = state)
                            VoiceTab.ROOMS -> RoomsTab(
                                state = state,
                                prefillInvite = prefillInvite,
                                onPrefillConsumed = { prefillInvite = null },
                            )
                            VoiceTab.PROFILE -> ProfileTab(state = state)
                        }
                    }
                }
            }
        }

        state.toast?.let { msg ->
            Surface(
                color = VoicePalette.Surface2,
                shape = RoundedCornerShape(999.dp),
                border = BorderStroke(1.dp, VoicePalette.Border),
                shadowElevation = 8.dp,
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .padding(bottom = if (inCall) 118.dp else 92.dp, start = 20.dp, end = 20.dp),
            ) {
                Text(
                    text = msg,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = VoicePalette.Text,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
                )
            }
        }
    }
}
