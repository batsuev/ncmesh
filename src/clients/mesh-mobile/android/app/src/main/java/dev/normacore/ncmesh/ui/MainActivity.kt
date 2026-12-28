package dev.normacore.ncmesh.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import dev.normacore.ncmesh.model.MainTab
import dev.normacore.ncmesh.store.VpnStore
import dev.normacore.ncmesh.ui.theme.NcmeshTheme

class MainActivity : ComponentActivity() {
    private lateinit var store: VpnStore

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            store.connectAndroidVpnService()
        } else {
            store.showToast("Android VPN permission was denied")
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { _ ->
        proceedWithAndroidVpnPrepare()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.auto(Color.TRANSPARENT, Color.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.auto(Color.TRANSPARENT, Color.TRANSPARENT),
        )
        super.onCreate(savedInstanceState)
        store = VpnStore(applicationContext)
        handleIncomingIntent(intent)

        setContent {
            NcmeshTheme {
                NcmeshAppRoot(
                    store = store,
                    onRequestConnect = { handleConnectRequested() },
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
    }

    override fun onStart() {
        super.onStart()
        store.setForegroundActive(true)
        store.refreshNow()
    }

    override fun onStop() {
        store.setForegroundActive(false)
        super.onStop()
    }

    override fun onDestroy() {
        store.close()
        super.onDestroy()
    }

    private fun handleIncomingIntent(intent: Intent?) {
        val data = intent?.dataString ?: return
        if (data.startsWith("ncmesh://", ignoreCase = true)) {
            store.selectTab(MainTab.PAIR_SHARE)
            store.updatePairInput(data)
        }
    }

    private fun handleConnectRequested() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        } else {
            proceedWithAndroidVpnPrepare()
        }
    }

    private fun proceedWithAndroidVpnPrepare() {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            vpnConsentLauncher.launch(prepareIntent)
        } else {
            store.connectAndroidVpnService()
        }
    }
}
