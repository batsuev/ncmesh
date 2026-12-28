package dev.normacore.ncmesh.voice

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.core.content.ContextCompat
import dev.normacore.ncmesh.voice.service.VoiceCallController
import dev.normacore.ncmesh.voice.ui.NcmeshVoiceTheme
import dev.normacore.ncmesh.voice.ui.VoiceRootScreen

class MainActivity : ComponentActivity() {

    private val pendingDeepLink = mutableStateOf<String?>(null)

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) { /* Permissions applied on next call/service start */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        VoiceCallController.init(applicationContext)
        requestRuntimePermissions()
        extractDeepLink(intent)

        setContent {
            NcmeshVoiceTheme {
                val uiState by VoiceCallController.uiState.collectAsState()
                VoiceRootScreen(
                    state = uiState,
                    pendingDeepLink = pendingDeepLink.value,
                    onDeepLinkConsumed = { pendingDeepLink.value = null },
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        extractDeepLink(intent)
    }

    private fun extractDeepLink(intent: Intent?) {
        val raw = intent?.dataString?.trim()
        if (!raw.isNullOrEmpty() && (raw.startsWith("ncmesh-call:") || raw.startsWith("ncmesh-voice:"))) {
            pendingDeepLink.value = raw
        }
    }

    private fun requestRuntimePermissions() {
        val needed = buildList {
            add(Manifest.permission.RECORD_AUDIO)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                add(Manifest.permission.POST_NOTIFICATIONS)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                add(Manifest.permission.BLUETOOTH_CONNECT)
            }
        }.filter {
            ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED
        }
        if (needed.isNotEmpty()) {
            permissionLauncher.launch(needed.toTypedArray())
        }
    }
}
