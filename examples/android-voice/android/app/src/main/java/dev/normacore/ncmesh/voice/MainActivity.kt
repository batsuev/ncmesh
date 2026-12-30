package dev.normacore.ncmesh.voice

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.core.content.ContextCompat
import dev.normacore.ncmesh.voice.model.VoiceAddressClassifier
import dev.normacore.ncmesh.voice.service.VoiceCallController
import dev.normacore.ncmesh.voice.ui.NcmeshVoiceTheme
import dev.normacore.ncmesh.voice.ui.VoiceRootScreen

class MainActivity : ComponentActivity() {

    private val pendingDeepLink = mutableStateOf<String?>(null)

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions(),
    ) {
        VoiceCallController.refreshMicPermission()
    }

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
                    onRequestMicPermission = { requestMicOrOpenSettings() },
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        VoiceCallController.refreshMicPermission()
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        extractDeepLink(intent)
    }

    private fun extractDeepLink(intent: Intent?) {
        val raw = intent?.dataString?.trim()
        if (!raw.isNullOrEmpty() && (VoiceAddressClassifier.isCallAddress(raw) || VoiceAddressClassifier.isRoomInvite(raw))) {
            pendingDeepLink.value = raw
        }
    }

    private fun requestMicOrOpenSettings() {
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED) {
            VoiceCallController.refreshMicPermission()
            return
        }
        if (shouldShowRequestPermissionRationale(Manifest.permission.RECORD_AUDIO)) {
            permissionLauncher.launch(arrayOf(Manifest.permission.RECORD_AUDIO))
        } else {
            // Try system prompt first; if permanently denied / restricted, open app settings
            permissionLauncher.launch(arrayOf(Manifest.permission.RECORD_AUDIO))
        }
    }

    fun openAppSettings() {
        val intent = Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.fromParts("package", packageName, null),
        )
        runCatching { startActivity(intent) }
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
