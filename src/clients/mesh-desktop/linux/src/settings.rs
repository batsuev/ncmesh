//! Centralized per-subsystem settings for `ncmesh-vpn-linux` (`ncmesh-vpnd` & `ncmesh-vpnctl`).
//!
//! All caps, timeouts, paths, route protocol tags, and fallback CIDRs live here and are
//! exposed via context-scoped accessor methods on [`LinuxVpnSettings`] (zero inline constants
//! in daemon logic).

use std::net::Ipv4Addr;
use std::time::Duration;

/// Scoped view over Linux kernel TUN and routing parameters.
#[derive(Debug, Clone, Copy)]
pub struct TunnelSettings<'a>(&'a LinuxVpnSettings);

impl<'a> TunnelSettings<'a> {
    /// Default Linux TUN interface name (`ncmesh0`).
    pub fn default_interface_name(&self) -> &str {
        &self.0.default_interface_name
    }

    /// Maximum Linux `IFNAMSIZ - 1` interface name length (15 bytes).
    pub const fn max_interface_name_len(&self) -> usize {
        15
    }

    /// Hard upper bound on concurrent TUN interfaces managed by one `ncmesh-vpnd` daemon.
    pub const fn max_concurrent_tunnels(&self) -> usize {
        self.0.max_concurrent_tunnels
    }

    /// Maximum raw IP packet read buffer size for `/dev/net/tun` (`IFF_NO_PI`).
    pub const fn tun_packet_buf_len(&self) -> usize {
        self.0.tun_packet_buf_len
    }

    /// Non-conflicting RFC 5737 fallback IPv4 `/32` used when Exit Node is active while
    /// overlay IPv4 is disabled/unavailable (mirrors macOS `TunnelRouteBuilder`).
    pub const fn fallback_exit_ipv4(&self) -> Ipv4Addr {
        self.0.fallback_exit_ipv4
    }

    /// RFC 1918 private LAN ranges bypassed around full-tunnel Exit Node unless they
    /// overlap the active shifted IPv4 overlay prefix (mirrors macOS `TunnelRouteBuilder`).
    pub const fn excluded_rfc1918_ipv4_cidrs(&self) -> &'static [&'static str] {
        &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
    }

    /// Default split-DNS routing domain (`mesh` -> `~mesh` in `systemd-resolved`).
    pub fn default_split_dns_domain(&self) -> &str {
        &self.0.default_split_dns_domain
    }

    /// Linux `rtm_protocol` tag for routes installed by `ncmesh-vpnd` so teardown and
    /// reconciliation only ever remove routes owned by this daemon.
    pub const fn route_protocol_tag(&self) -> u8 {
        self.0.route_protocol_tag
    }

    /// Route metric for overlay device routes.
    pub const fn overlay_route_metric(&self) -> u32 {
        self.0.overlay_route_metric
    }

    /// Route metric for Exit Node `/1` split-default routes.
    pub const fn exit_route_metric(&self) -> u32 {
        self.0.exit_route_metric
    }

    /// Route metric for `/32` and `/128` underlay bypass routes via the physical gateway.
    pub const fn underlay_bypass_metric(&self) -> u32 {
        self.0.underlay_bypass_metric
    }
}

/// Scoped view over Unix domain socket IPC and filesystem limits.
#[derive(Debug, Clone, Copy)]
pub struct IpcSettings<'a>(&'a LinuxVpnSettings);

impl<'a> IpcSettings<'a> {
    /// Default Unix domain socket path for `ncmesh-vpnd` / `ncmesh-vpnctl`.
    pub fn default_socket_path(&self) -> &str {
        &self.0.default_socket_path
    }

    /// Default persistent state directory root.
    pub fn default_state_dir(&self) -> &str {
        &self.0.default_state_dir
    }

    /// Maximum IPC request payload in bytes (newline-delimited JSON).
    pub const fn max_request_bytes(&self) -> usize {
        self.0.max_ipc_request_bytes
    }

    /// Maximum IPC response payload in bytes accepted by `ncmesh-vpnctl`.
    pub const fn max_response_bytes(&self) -> usize {
        self.0.max_ipc_response_bytes
    }

    /// Maximum concurrent IPC client connections accepted by `ncmesh-vpnd`.
    pub const fn max_concurrent_clients(&self) -> usize {
        self.0.max_ipc_clients
    }

    /// POSIX permission mode applied to the daemon's Unix domain socket (`0600` root-only,
    /// or `0660` when `socket_group` is configured).
    pub const fn socket_mode(&self) -> u32 {
        self.0.socket_mode
    }

    /// Effective POSIX permission mode (`0660` when `socket_group` is set, else `socket_mode`).
    pub fn effective_socket_mode(&self) -> u32 {
        if self.0.socket_group.is_some() {
            self.0.socket_group_mode
        } else {
            self.0.socket_mode
        }
    }

    /// Optional POSIX group name or numeric GID granted `0660` access to the IPC socket
    /// so an unprivileged `ncmesh-desktop` user can attach to the kernel daemon.
    pub fn socket_group(&self) -> Option<&str> {
        self.0.socket_group.as_deref()
    }

    /// POSIX permission mode applied to created state directories (`0700`).
    pub const fn state_dir_mode(&self) -> u32 {
        self.0.state_dir_mode
    }

    /// Default environment variable name supplying the identity backup passphrase in CLI tools.
    pub const fn default_backup_passphrase_env(&self) -> &'static str {
        "NCMESH_BACKUP_PASSPHRASE"
    }

    /// Owner-only POSIX file mode (`0600`) for exported `.ncmesh-id` backup files.
    pub const fn backup_file_mode(&self) -> u32 {
        0o600
    }
}

/// Scoped view over Linux netlink, DNS, and lifecycle timers.
#[derive(Debug, Clone, Copy)]
pub struct TimerSettings<'a>(&'a LinuxVpnSettings);

impl<'a> TimerSettings<'a> {
    /// Periodic underlay route-sync interval (matches macOS `routeSyncIntervalSeconds = 5`).
    pub const fn route_sync_interval(&self) -> Duration {
        self.0.route_sync_interval
    }

    /// Per-request IPC read/write timeout (matches macOS `ipcTimeoutSeconds = 5`).
    pub const fn ipc_timeout(&self) -> Duration {
        self.0.ipc_timeout
    }

    /// Socket receive timeout for synchronous Netlink request/ACK exchanges.
    pub const fn netlink_io_timeout(&self) -> Duration {
        self.0.netlink_io_timeout
    }

    /// Backoff before restarting the Netlink path monitor after transient I/O errors.
    pub const fn netlink_monitor_backoff(&self) -> Duration {
        self.0.netlink_monitor_backoff
    }

    /// Debounce window coalescing bursts of Netlink link/route notifications into one wake.
    pub const fn path_change_debounce(&self) -> Duration {
        self.0.path_change_debounce
    }

    /// Maximum time allowed for `resolvectl` subprocess invocations.
    pub const fn resolvectl_timeout(&self) -> Duration {
        self.0.resolvectl_timeout
    }

    /// Maximum graceful drain window on `SIGTERM`/`SIGINT`.
    pub const fn shutdown_timeout(&self) -> Duration {
        self.0.shutdown_timeout
    }
}

/// Scoped view over Netlink buffer caps.
#[derive(Debug, Clone, Copy)]
pub struct NetlinkSettings<'a>(&'a LinuxVpnSettings);

impl<'a> NetlinkSettings<'a> {
    /// Receive buffer size for Netlink ACK/dump messages.
    pub const fn recv_buf_bytes(&self) -> usize {
        self.0.netlink_recv_buf_bytes
    }

    /// Upper bound on total bytes read during a single Netlink route dump.
    pub const fn max_dump_bytes(&self) -> usize {
        self.0.netlink_max_dump_bytes
    }

    /// Upper bound on route messages processed in a single dump.
    pub const fn max_route_entries(&self) -> usize {
        self.0.netlink_max_route_entries
    }
}

/// Scoped view over RAM-only ephemeral identity (`--ephemeral`) defaults.
#[derive(Debug, Clone, Copy)]
pub struct EphemeralSettings<'a>(&'a LinuxVpnSettings);

impl<'a> EphemeralSettings<'a> {
    /// Default RAM-backed base directory for ephemeral identities
    /// (`/run/ncmesh-ephemeral` on Linux, `/var/run/ncmesh-ephemeral` on FreeBSD).
    pub fn default_base_dir(&self) -> &'a str {
        &self.0.ephemeral_base_dir
    }

    /// Owner-only POSIX directory mode (`0700`) for ephemeral per-interface directories.
    pub const fn dir_mode(&self) -> u32 {
        self.0.ephemeral_dir_mode
    }

    /// Secret identity seed filename created by `ncmesh` inside the ephemeral directory.
    pub const fn crypto_seed_filename(&self) -> &'static str {
        ".crypto_seed"
    }

    /// Whether `--ephemeral` refuses to start if the target directory is not RAM-backed
    /// (`tmpfs`/`ramfs` on Linux, `tmpfs`/`mfs` on FreeBSD). Defaults to `true`.
    pub const fn require_ramfs(&self) -> bool {
        self.0.ephemeral_require_ramfs
    }

    /// Hard upper bound on bytes overwritten per file during ephemeral wipe cleanup.
    pub const fn max_wipe_file_bytes(&self) -> u64 {
        self.0.ephemeral_max_wipe_file_bytes
    }

    /// Maximum directory recursion depth walked during ephemeral wipe cleanup.
    pub const fn max_wipe_depth(&self) -> usize {
        self.0.ephemeral_max_wipe_depth
    }
}

/// Scoped view over server-side Exit Node (`--exit-server`) OS forwarding & NAT defaults.
#[derive(Debug, Clone, Copy)]
pub struct ExitServerSettings<'a>(&'a LinuxVpnSettings);

impl<'a> ExitServerSettings<'a> {
    /// Default exit-server mode (disabled).
    pub const fn default_enabled(&self) -> bool {
        false
    }

    /// Isolated Linux `nftables` `inet` table name owned by `ncmesh-vpnd --exit-server`.
    pub fn nft_table_name(&self) -> &'a str {
        &self.0.exit_nft_table_name
    }

    /// Linux `nft` executable name/path.
    pub fn nft_bin(&self) -> &'a str {
        &self.0.exit_nft_bin
    }

    /// Isolated FreeBSD `pf` anchor name owned by `ncmesh-vpnd --exit-server`.
    pub fn pf_anchor_name(&self) -> &'a str {
        &self.0.exit_pf_anchor_name
    }

    /// FreeBSD `pfctl` executable path.
    pub fn pfctl_bin(&self) -> &'a str {
        &self.0.exit_pfctl_bin
    }

    /// FreeBSD `sysctl` executable path.
    pub fn sysctl_bin(&self) -> &'a str {
        &self.0.exit_sysctl_bin
    }

    /// Linux procfs path controlling IPv4 packet forwarding.
    pub fn linux_ipv4_forward_sysctl(&self) -> &'a str {
        &self.0.exit_linux_ipv4_forward_sysctl
    }

    /// Linux procfs path controlling IPv6 packet forwarding.
    pub fn linux_ipv6_forward_sysctl(&self) -> &'a str {
        &self.0.exit_linux_ipv6_forward_sysctl
    }

    /// FreeBSD sysctl MIB controlling IPv4 packet forwarding.
    pub fn freebsd_ipv4_forward_sysctl(&self) -> &'a str {
        &self.0.exit_freebsd_ipv4_forward_sysctl
    }

    /// FreeBSD sysctl MIB controlling IPv6 packet forwarding.
    pub fn freebsd_ipv6_forward_sysctl(&self) -> &'a str {
        &self.0.exit_freebsd_ipv6_forward_sysctl
    }

    /// Bounded timeout for `nft`, `pfctl`, and `sysctl` subprocess invocations.
    pub const fn command_timeout(&self) -> Duration {
        self.0.exit_command_timeout
    }
}

/// Scoped view over Linux hardware security key seed custody and presence-enforcement settings.
#[derive(Debug, Clone, Copy)]
pub struct HardwareKeySettings<'a>(&'a LinuxVpnSettings);

impl<'a> HardwareKeySettings<'a> {
    /// Filename of the encrypted multi-slot hardware key seed envelope stored alongside state.
    pub const fn envelope_filename(&self) -> &'static str {
        ".crypto_seed.hwkey"
    }

    /// Supported schema version of `.crypto_seed.hwkey`.
    pub const fn envelope_version(&self) -> u32 {
        1
    }

    /// Owner-only POSIX file mode (`0600`) for `.crypto_seed.hwkey`.
    pub const fn envelope_file_mode(&self) -> u32 {
        0o600
    }

    /// Hard upper bound on `.crypto_seed.hwkey` file size in bytes.
    pub const fn max_envelope_bytes(&self) -> usize {
        self.0.hwkey_max_envelope_bytes
    }

    /// Maximum enrolled hardware key slots per identity (primary + backups).
    pub const fn max_slots(&self) -> usize {
        self.0.hwkey_max_slots
    }

    /// Maximum length of a user-supplied hardware key slot label.
    pub const fn max_label_len(&self) -> usize {
        self.0.hwkey_max_label_len
    }

    /// Default WebAuthn/FIDO2 relying party ID for `hmac-secret` credentials.
    pub fn default_fido2_rp_id(&self) -> &'a str {
        &self.0.hwkey_fido2_rp_id
    }

    /// Default OTP challenge-response slot (Slot 2).
    pub const fn default_chalresp_slot(&self) -> u8 {
        2
    }

    /// Yubico USB Vendor ID (`0x1050`) used as a fallback hint for `ykchalresp` OTP tokens.
    pub const fn yubico_usb_vid(&self) -> &'static str {
        "1050"
    }

    /// Linux sysfs USB devices directory scanned for attached hardware keys.
    pub fn sysfs_usb_devices_dir(&self) -> &'a str {
        &self.0.hwkey_sysfs_usb_dir
    }

    /// Linux sysfs hidraw class directory used to map `/dev/hidrawN` to its parent USB device.
    pub fn sysfs_hidraw_dir(&self) -> &'a str {
        &self.0.hwkey_sysfs_hidraw_dir
    }

    /// Interval between continuous presence polls while a hardware-key-protected tunnel runs.
    pub const fn presence_poll_interval(&self) -> Duration {
        self.0.hwkey_presence_poll_interval
    }

    /// Consecutive missed presence polls before tearing down the tunnel and wiping RAM seed.
    pub const fn presence_miss_threshold(&self) -> u8 {
        self.0.hwkey_presence_miss_threshold
    }

    /// Maximum wall-clock wait for interactive hardware key touch/PIN operations.
    pub const fn hardware_op_timeout(&self) -> Duration {
        self.0.hwkey_hardware_op_timeout
    }

    /// `ykchalresp` executable name/path.
    pub fn ykchalresp_bin(&self) -> &'a str {
        &self.0.hwkey_ykchalresp_bin
    }

    /// `ykinfo` executable name/path.
    pub fn ykinfo_bin(&self) -> &'a str {
        &self.0.hwkey_ykinfo_bin
    }

    /// `fido2-token` executable name/path.
    pub fn fido2_token_bin(&self) -> &'a str {
        &self.0.hwkey_fido2_token_bin
    }

    /// `fido2-cred` executable name/path.
    pub fn fido2_cred_bin(&self) -> &'a str {
        &self.0.hwkey_fido2_cred_bin
    }

    /// `fido2-assert` executable name/path.
    pub fn fido2_assert_bin(&self) -> &'a str {
        &self.0.hwkey_fido2_assert_bin
    }
}

/// Top-level centralized settings struct for `ncmesh-vpn-linux`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxVpnSettings {
    default_interface_name: String,
    max_concurrent_tunnels: usize,
    tun_packet_buf_len: usize,
    fallback_exit_ipv4: Ipv4Addr,
    default_split_dns_domain: String,
    route_protocol_tag: u8,
    overlay_route_metric: u32,
    exit_route_metric: u32,
    underlay_bypass_metric: u32,

    default_socket_path: String,
    default_state_dir: String,
    max_ipc_request_bytes: usize,
    max_ipc_response_bytes: usize,
    max_ipc_clients: usize,
    socket_mode: u32,
    socket_group_mode: u32,
    socket_group: Option<String>,
    state_dir_mode: u32,

    route_sync_interval: Duration,
    ipc_timeout: Duration,
    netlink_io_timeout: Duration,
    netlink_monitor_backoff: Duration,
    path_change_debounce: Duration,
    resolvectl_timeout: Duration,
    shutdown_timeout: Duration,

    netlink_recv_buf_bytes: usize,
    netlink_max_dump_bytes: usize,
    netlink_max_route_entries: usize,

    ephemeral_base_dir: String,
    ephemeral_dir_mode: u32,
    ephemeral_require_ramfs: bool,
    ephemeral_max_wipe_file_bytes: u64,
    ephemeral_max_wipe_depth: usize,

    exit_nft_table_name: String,
    exit_nft_bin: String,
    exit_pf_anchor_name: String,
    exit_pfctl_bin: String,
    exit_sysctl_bin: String,
    exit_linux_ipv4_forward_sysctl: String,
    exit_linux_ipv6_forward_sysctl: String,
    exit_freebsd_ipv4_forward_sysctl: String,
    exit_freebsd_ipv6_forward_sysctl: String,
    exit_command_timeout: Duration,

    hwkey_max_envelope_bytes: usize,
    hwkey_max_slots: usize,
    hwkey_max_label_len: usize,
    hwkey_fido2_rp_id: String,
    hwkey_sysfs_usb_dir: String,
    hwkey_sysfs_hidraw_dir: String,
    hwkey_presence_poll_interval: Duration,
    hwkey_presence_miss_threshold: u8,
    hwkey_hardware_op_timeout: Duration,
    hwkey_ykchalresp_bin: String,
    hwkey_ykinfo_bin: String,
    hwkey_fido2_token_bin: String,
    hwkey_fido2_cred_bin: String,
    hwkey_fido2_assert_bin: String,
}

impl Default for LinuxVpnSettings {
    fn default() -> Self {
        #[cfg(target_os = "freebsd")]
        let (default_socket_path, default_state_dir, ephemeral_base_dir) = (
            "/var/run/ncmesh/vpnd.sock",
            "/var/db/ncmesh",
            "/var/run/ncmesh-ephemeral",
        );
        #[cfg(not(target_os = "freebsd"))]
        let (default_socket_path, default_state_dir, ephemeral_base_dir) = (
            "/run/ncmesh/vpnd.sock",
            "/var/lib/ncmesh",
            "/run/ncmesh-ephemeral",
        );

        Self {
            default_interface_name: "ncmesh0".to_string(),
            max_concurrent_tunnels: 16,
            tun_packet_buf_len: 2048,
            fallback_exit_ipv4: Ipv4Addr::new(192, 0, 2, 2),
            default_split_dns_domain: "mesh".to_string(),
            route_protocol_tag: 99,
            overlay_route_metric: 100,
            exit_route_metric: 50,
            underlay_bypass_metric: 20,

            default_socket_path: default_socket_path.to_string(),
            default_state_dir: default_state_dir.to_string(),
            max_ipc_request_bytes: 65_536,
            max_ipc_response_bytes: 2 * 1024 * 1024,
            max_ipc_clients: 32,
            socket_mode: 0o600,
            socket_group_mode: 0o660,
            socket_group: None,
            state_dir_mode: 0o700,

            route_sync_interval: Duration::from_secs(5),
            ipc_timeout: Duration::from_secs(5),
            netlink_io_timeout: Duration::from_secs(2),
            netlink_monitor_backoff: Duration::from_millis(500),
            path_change_debounce: Duration::from_millis(250),
            resolvectl_timeout: Duration::from_secs(3),
            shutdown_timeout: Duration::from_secs(5),

            netlink_recv_buf_bytes: 65_536,
            netlink_max_dump_bytes: 4 * 1024 * 1024,
            netlink_max_route_entries: 16_384,

            ephemeral_base_dir: ephemeral_base_dir.to_string(),
            ephemeral_dir_mode: 0o700,
            ephemeral_require_ramfs: true,
            ephemeral_max_wipe_file_bytes: 16 * 1024 * 1024,
            ephemeral_max_wipe_depth: 8,

            exit_nft_table_name: "ncmesh_exit".to_string(),
            exit_nft_bin: "nft".to_string(),
            exit_pf_anchor_name: "ncmesh_exit".to_string(),
            exit_pfctl_bin: "/sbin/pfctl".to_string(),
            exit_sysctl_bin: "/sbin/sysctl".to_string(),
            exit_linux_ipv4_forward_sysctl: "/proc/sys/net/ipv4/ip_forward".to_string(),
            exit_linux_ipv6_forward_sysctl: "/proc/sys/net/ipv6/conf/all/forwarding".to_string(),
            exit_freebsd_ipv4_forward_sysctl: "net.inet.ip.forwarding".to_string(),
            exit_freebsd_ipv6_forward_sysctl: "net.inet6.ip6.forwarding".to_string(),
            exit_command_timeout: Duration::from_secs(5),

            hwkey_max_envelope_bytes: 64 * 1024,
            hwkey_max_slots: 8,
            hwkey_max_label_len: 48,
            hwkey_fido2_rp_id: "ncmesh.local".to_string(),
            hwkey_sysfs_usb_dir: "/sys/bus/usb/devices".to_string(),
            hwkey_sysfs_hidraw_dir: "/sys/class/hidraw".to_string(),
            hwkey_presence_poll_interval: Duration::from_secs(1),
            hwkey_presence_miss_threshold: 2,
            hwkey_hardware_op_timeout: Duration::from_secs(30),
            hwkey_ykchalresp_bin: "ykchalresp".to_string(),
            hwkey_ykinfo_bin: "ykinfo".to_string(),
            hwkey_fido2_token_bin: "fido2-token".to_string(),
            hwkey_fido2_cred_bin: "fido2-cred".to_string(),
            hwkey_fido2_assert_bin: "fido2-assert".to_string(),
        }
    }
}

impl LinuxVpnSettings {
    pub fn tunnel(&self) -> TunnelSettings<'_> {
        TunnelSettings(self)
    }

    pub fn ipc(&self) -> IpcSettings<'_> {
        IpcSettings(self)
    }

    pub fn timers(&self) -> TimerSettings<'_> {
        TimerSettings(self)
    }

    pub fn netlink(&self) -> NetlinkSettings<'_> {
        NetlinkSettings(self)
    }

    pub fn ephemeral(&self) -> EphemeralSettings<'_> {
        EphemeralSettings(self)
    }

    pub fn exit_server(&self) -> ExitServerSettings<'_> {
        ExitServerSettings(self)
    }

    pub fn hwkey(&self) -> HardwareKeySettings<'_> {
        HardwareKeySettings(self)
    }

    /// Grants `0660` group access on the IPC socket to `group` (name or numeric GID).
    pub fn with_socket_group(mut self, group: Option<String>) -> Self {
        self.socket_group = group
            .map(|g| g.trim().to_string())
            .filter(|g| !g.is_empty());
        self
    }

    /// Overrides whether `--ephemeral` requires a RAM-backed filesystem (`tmpfs`/`ramfs`).
    /// Intended for deterministic tests running in standard temp directories.
    pub fn with_require_ramfs(mut self, require: bool) -> Self {
        self.ephemeral_require_ramfs = require;
        self
    }

    /// Overrides the default ephemeral RAM base directory (useful in tests).
    pub fn with_ephemeral_base_dir(mut self, dir: impl Into<String>) -> Self {
        self.ephemeral_base_dir = dir.into();
        self
    }

    /// Overrides the hardware key presence poll interval (useful in tests).
    pub fn with_hwkey_presence_poll(mut self, interval: Duration) -> Self {
        self.hwkey_presence_poll_interval = interval.max(Duration::from_millis(10));
        self
    }

    /// Overrides the consecutive missed-poll threshold before hardware key detach lock (useful in tests).
    pub fn with_hwkey_miss_threshold(mut self, misses: u8) -> Self {
        self.hwkey_presence_miss_threshold = misses.max(1);
        self
    }

    /// Overrides the sysfs USB devices root scanned for attached hardware keys (useful in tests).
    pub fn with_hwkey_sysfs_dir(mut self, dir: impl Into<String>) -> Self {
        self.hwkey_sysfs_usb_dir = dir.into();
        self
    }
}
