package dev.normacore.ncmesh.settings

/**
 * Centralized Android client settings (zero inline magic constants in app/service logic).
 * Exposed via scoped data classes so values can be overridden cleanly in tests or profiles.
 */
data class NcmeshSettings(
    val tunnel: TunnelSettings = TunnelSettings(),
    val storage: StorageSettings = StorageSettings(),
    val ui: UiSettings = UiSettings(),
    val security: SecuritySettings = SecuritySettings(),
) {
    data class TunnelSettings(
        val mtu: Int = 1280,
        val tunMaxPacketBytes: Int = 4096,
        val sessionName: String = "ncmesh VPN",
        val splitDnsDomain: String = "mesh",
        val defaultListenAddr: String = "[::]:0",
        val defaultNodeNamePrefix: String = "android",
        val activePollIntervalMs: Long = 1_500L,
        val idlePollIntervalMs: Long = 5_000L,
        val notificationChannelId: String = "ncmesh_vpn_tunnel",
        val notificationId: Int = 0x4E43_0001,
        val hostRouteHandoffMaxEntries: Int = 128,
        val selfInterfacePrefixes: List<String> = listOf("tun", "lo"),
    )

    data class StorageSettings(
        val stateDirName: String = "ncmesh-state",
        val runtimeSeedDirName: String = ".runtime-seed",
        val rawSeedFileName: String = ".crypto_seed",
        val seedVaultFileName: String = ".crypto_seed.android.enc",
        val keystoreAlias: String = "ncmesh_android_seed_vault_v1",
        val seedByteLength: Int = 32,
    )

    data class UiSettings(
        val minFontSp: Float = 12f,
        val maxEventsDisplayed: Int = 200,
        val toastDurationMs: Long = 3_500L,
        val uriPreviewDebounceMs: Long = 150L,
    )

    data class SecuritySettings(
        val minBackupPassphraseBytes: Int = 8,
        val defaultUseDefaultRelays: Boolean = true,
        val defaultRelayOnly: Boolean = false,
        val gcmIvBytes: Int = 12,
        val gcmTagBits: Int = 128,
        val maxSeedBytes: Int = 64,
    )

    companion object {
        val Standard: NcmeshSettings = NcmeshSettings()
    }
}
