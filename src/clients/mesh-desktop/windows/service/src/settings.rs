//! Centralized settings for `ncmesh-vpn-windows` (`ncmesh-vpnd-win` / `ncmesh-vpnctl-win`).
//!
//! All caps, timeouts, default paths, pipe names, SDDL strings, and Wintun/route parameters
//! live here behind context-scoped accessors so zero magic constants leak into logic modules.

use std::time::Duration;

#[derive(Debug, Clone)]
pub struct WindowsVpnSettings {
    default_adapter_name: String,
    default_tunnel_type: String,
    default_state_dir: String,
    default_pipe_name: String,
    default_pipe_sddl: String,
    admin_only_pipe_sddl: String,
    service_name: String,
    service_display_name: String,
    service_description: String,
    default_wintun_dll: String,
    default_dns_domain: String,
    nrpt_key_prefix: String,
    wintun_ring_capacity: u32,
    mtu: u32,
    max_packet_bytes: usize,
    max_adapter_name_len: usize,
    max_dns_domain_len: usize,
    max_ipc_request_bytes: usize,
    max_ipc_response_bytes: usize,
    max_ipc_clients: usize,
    ipc_io_timeout: Duration,
    pipe_busy_retry_delay: Duration,
    pipe_busy_max_retries: usize,
    route_sync_interval: Duration,
    wake_debounce_interval: Duration,
    shutdown_join_timeout: Duration,
    max_underlay_bypass_routes: usize,
    overlay_route_metric: u32,
    exit_route_metric: u32,
    bypass_route_metric: u32,
    wintun_stop_poll_ms: u32,
    seed_vault_filename: String,
    runtime_seed_subdir: String,
    raw_seed_filename: String,
    seed_byte_len: usize,
    dpapi_entropy: Vec<u8>,
}

impl Default for WindowsVpnSettings {
    fn default() -> Self {
        Self {
            default_adapter_name: "ncmesh0".to_string(),
            default_tunnel_type: "ncmesh".to_string(),
            default_state_dir: r"C:\ProgramData\ncmesh\default".to_string(),
            default_pipe_name: r"\\.\pipe\ncmesh-vpnd".to_string(),
            // Protected DACL: SYSTEM full, Built-in Administrators full, Authenticated Users read/write
            // (interactive desktop GUI runs unprivileged while service runs as LocalSystem).
            default_pipe_sddl: "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)".to_string(),
            // High-security option: SYSTEM + Built-in Administrators only.
            admin_only_pipe_sddl: "D:P(A;;GA;;;SY)(A;;GA;;;BA)".to_string(),
            service_name: "NcmeshVpnd".to_string(),
            service_display_name: "ncmesh VPN Service".to_string(),
            service_description:
                "Post-quantum L3 mesh VPN tunnel service (Wintun + Split DNS + Multi-Identity Hub)"
                    .to_string(),
            default_wintun_dll: "wintun.dll".to_string(),
            default_dns_domain: "mesh".to_string(),
            nrpt_key_prefix: "ncmesh-".to_string(),
            wintun_ring_capacity: 0x0040_0000, // 4 MiB ring buffer
            mtu: 1280,
            max_packet_bytes: 65_536,
            max_adapter_name_len: 64,
            max_dns_domain_len: 63,
            max_ipc_request_bytes: 64 * 1024,
            max_ipc_response_bytes: 2 * 1024 * 1024,
            max_ipc_clients: 32,
            ipc_io_timeout: Duration::from_secs(5),
            pipe_busy_retry_delay: Duration::from_millis(25),
            pipe_busy_max_retries: 40,
            route_sync_interval: Duration::from_secs(5),
            wake_debounce_interval: Duration::from_millis(250),
            shutdown_join_timeout: Duration::from_secs(5),
            max_underlay_bypass_routes: 512,
            overlay_route_metric: 5,
            exit_route_metric: 5,
            bypass_route_metric: 1,
            wintun_stop_poll_ms: 250,
            seed_vault_filename: "seed.dpapi".to_string(),
            runtime_seed_subdir: ".runtime-seed".to_string(),
            raw_seed_filename: ".crypto_seed".to_string(),
            seed_byte_len: 32,
            dpapi_entropy: b"ncmesh-windows-service-seed-custody-v1".to_vec(),
        }
    }
}

impl WindowsVpnSettings {
    pub fn tunnel(&self) -> TunnelSettings<'_> {
        TunnelSettings(self)
    }

    pub fn ipc(&self) -> IpcSettings<'_> {
        IpcSettings(self)
    }

    pub fn dns(&self) -> DnsSettings<'_> {
        DnsSettings(self)
    }

    pub fn service(&self) -> ServiceSettings<'_> {
        ServiceSettings(self)
    }

    pub fn timing(&self) -> TimingSettings<'_> {
        TimingSettings(self)
    }

    pub fn security(&self) -> SecuritySettings<'_> {
        SecuritySettings(self)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct TunnelSettings<'a>(&'a WindowsVpnSettings);

impl<'a> TunnelSettings<'a> {
    pub fn default_adapter_name(&self) -> &'a str {
        &self.0.default_adapter_name
    }

    pub fn default_tunnel_type(&self) -> &'a str {
        &self.0.default_tunnel_type
    }

    pub fn default_state_dir(&self) -> &'a str {
        &self.0.default_state_dir
    }

    pub fn default_wintun_dll(&self) -> &'a str {
        &self.0.default_wintun_dll
    }

    pub fn wintun_ring_capacity(&self) -> u32 {
        self.0.wintun_ring_capacity
    }

    pub fn mtu(&self) -> u32 {
        self.0.mtu
    }

    pub fn max_packet_bytes(&self) -> usize {
        self.0.max_packet_bytes
    }

    pub fn max_adapter_name_len(&self) -> usize {
        self.0.max_adapter_name_len
    }

    pub fn max_underlay_bypass_routes(&self) -> usize {
        self.0.max_underlay_bypass_routes
    }

    pub fn overlay_route_metric(&self) -> u32 {
        self.0.overlay_route_metric
    }

    pub fn exit_route_metric(&self) -> u32 {
        self.0.exit_route_metric
    }

    pub fn bypass_route_metric(&self) -> u32 {
        self.0.bypass_route_metric
    }

    pub fn wintun_stop_poll_ms(&self) -> u32 {
        self.0.wintun_stop_poll_ms
    }
}

#[derive(Debug, Clone, Copy)]
pub struct IpcSettings<'a>(&'a WindowsVpnSettings);

impl<'a> IpcSettings<'a> {
    pub fn default_pipe_name(&self) -> &'a str {
        &self.0.default_pipe_name
    }

    pub fn default_pipe_sddl(&self) -> &'a str {
        &self.0.default_pipe_sddl
    }

    pub fn admin_only_pipe_sddl(&self) -> &'a str {
        &self.0.admin_only_pipe_sddl
    }

    pub fn max_request_bytes(&self) -> usize {
        self.0.max_ipc_request_bytes
    }

    pub fn max_response_bytes(&self) -> usize {
        self.0.max_ipc_response_bytes
    }

    pub fn max_concurrent_clients(&self) -> usize {
        self.0.max_ipc_clients
    }

    pub fn io_timeout(&self) -> Duration {
        self.0.ipc_io_timeout
    }

    pub fn pipe_busy_retry_delay(&self) -> Duration {
        self.0.pipe_busy_retry_delay
    }

    pub fn pipe_busy_max_retries(&self) -> usize {
        self.0.pipe_busy_max_retries
    }
}

#[derive(Debug, Clone, Copy)]
pub struct DnsSettings<'a>(&'a WindowsVpnSettings);

impl<'a> DnsSettings<'a> {
    pub fn default_domain(&self) -> &'a str {
        &self.0.default_dns_domain
    }

    pub fn max_domain_len(&self) -> usize {
        self.0.max_dns_domain_len
    }

    pub fn nrpt_key_prefix(&self) -> &'a str {
        &self.0.nrpt_key_prefix
    }

    pub fn nrpt_parent_subkey(&self) -> &'static str {
        r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig"
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ServiceSettings<'a>(&'a WindowsVpnSettings);

impl<'a> ServiceSettings<'a> {
    pub fn service_name(&self) -> &'a str {
        &self.0.service_name
    }

    pub fn display_name(&self) -> &'a str {
        &self.0.service_display_name
    }

    pub fn description(&self) -> &'a str {
        &self.0.service_description
    }
}

#[derive(Debug, Clone, Copy)]
pub struct TimingSettings<'a>(&'a WindowsVpnSettings);

impl<'a> TimingSettings<'a> {
    pub fn route_sync_interval(&self) -> Duration {
        self.0.route_sync_interval
    }

    pub fn wake_debounce_interval(&self) -> Duration {
        self.0.wake_debounce_interval
    }

    pub fn shutdown_join_timeout(&self) -> Duration {
        self.0.shutdown_join_timeout
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SecuritySettings<'a>(&'a WindowsVpnSettings);

impl<'a> SecuritySettings<'a> {
    pub fn seed_vault_filename(&self) -> &'a str {
        &self.0.seed_vault_filename
    }

    pub fn runtime_seed_subdir(&self) -> &'a str {
        &self.0.runtime_seed_subdir
    }

    pub fn raw_seed_filename(&self) -> &'a str {
        &self.0.raw_seed_filename
    }

    pub fn seed_byte_len(&self) -> usize {
        self.0.seed_byte_len
    }

    pub fn dpapi_entropy(&self) -> &'a [u8] {
        &self.0.dpapi_entropy
    }
}
