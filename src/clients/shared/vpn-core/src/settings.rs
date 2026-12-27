//! Centralized per-subsystem settings for `ncmesh-vpn-core`.
//!
//! All capacities, MTU/prefix defaults, DNS parameters, diagnostics limits,
//! and timeouts live here and are exposed via context-scoped accessor methods
//! on [`VpnSettings`] so constants can evolve into runtime configuration or
//! test overrides without changing call sites.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use crate::addr_space::AddressSpacePlan;

/// Scoped view over L3 tunnel parameters.
#[derive(Debug, Clone, Copy)]
pub struct TunnelSettings<'a>(&'a VpnSettings);

impl<'a> TunnelSettings<'a> {
    /// Interface MTU (1280 B IPv6 minimum, fits in 1–2 ncmesh UDP chunks).
    pub const fn mtu(&self) -> u16 {
        self.0.mtu
    }

    /// Hard upper bound on any L3 packet accepted from TUN or peer datagrams.
    pub const fn max_ip_packet_len(&self) -> usize {
        self.0.max_ip_packet_len
    }

    /// Minimum IPv4 header length in bytes.
    pub const fn ipv4_min_header_len(&self) -> usize {
        20
    }

    /// Fixed IPv6 base header length in bytes.
    pub const fn ipv6_header_len(&self) -> usize {
        40
    }

    /// UDP header length in bytes.
    pub const fn udp_header_len(&self) -> usize {
        8
    }

    /// Canonical overlay ULA IPv6 prefix string (`fd00::/16`, matching `ncmesh::NodeId::overlay_ipv6()`).
    pub const fn overlay_ipv6_prefix(&self) -> &'static str {
        "fd00::/16"
    }

    /// Deterministic CGNAT IPv4 prefix string.
    pub const fn cgnat_ipv4_prefix(&self) -> &'static str {
        "100.64.0.0/10"
    }

    /// Ordered candidate pool of `/16` ULA IPv6 overlay prefixes (canonical first).
    pub const fn ipv6_overlay_candidates(&self) -> &'static [&'static str] {
        &[
            "fd00::/16",
            "fd6e::/16",
            "fd6d::/16",
            "fd9c::/16",
            "fdc4::/16",
            "fde9::/16",
        ]
    }

    /// Ordered candidate pool of IPv4 overlay prefixes (canonical CGNAT first).
    pub const fn ipv4_overlay_candidates(&self) -> &'static [&'static str] {
        &[
            "100.64.0.0/10",
            "198.18.0.0/15",
            "172.31.0.0/16",
            "172.30.0.0/16",
            "172.29.0.0/16",
            "10.250.0.0/16",
            "10.251.0.0/16",
            "10.244.0.0/16",
        ]
    }

    /// First octet of CGNAT IPv4 range (`100.64.0.0/10`).
    pub const fn cgnat_first_octet(&self) -> u8 {
        100
    }

    /// Base second octet of CGNAT IPv4 range (`64..=127`).
    pub const fn cgnat_second_octet_base(&self) -> u8 {
        64
    }

    /// Mask for second octet offset within `/10` (`0..=63`).
    pub const fn cgnat_second_octet_mask(&self) -> u8 {
        0x3f
    }

    /// First usable host last octet (avoids `.0` network and `.1` local gateway).
    pub const fn cgnat_min_host_octet(&self) -> u8 {
        2
    }

    /// Number of usable host values in the last octet (`2..=254` => 253).
    pub const fn cgnat_usable_host_span(&self) -> u8 {
        253
    }

    /// Domain separator used to derive deterministic CGNAT IPv4 addresses.
    pub const fn cgnat_domain_sep(&self) -> &'static [u8] {
        b"mesh/cgnat-v4/v1|"
    }

    /// Maximum linear probe attempts when resolving a rare CGNAT IPv4 hash collision.
    pub const fn cgnat_collision_probe_limit(&self) -> usize {
        256
    }

    /// Maximum host-stepping iterations when advancing past reserved IPv4 host octets.
    pub const fn ipv4_host_probe_step_cap(&self) -> u32 {
        260
    }

    /// Default IPv4 TTL / IPv6 Hop Limit for locally synthesized packets (e.g. split-DNS replies).
    pub const fn default_ttl_hops(&self) -> u8 {
        64
    }

    /// Maximum IPv6 extension headers walked in `parse_ip_packet` before stopping.
    pub const fn max_ipv6_ext_headers(&self) -> usize {
        self.0.max_ipv6_ext_headers
    }

    /// Default UDP bind address when caller omits `listen_addr` (dual-stack, matches `ncmesh` 0.1.5).
    pub const fn default_listen_addr(&self) -> &'static str {
        "[::]:0"
    }

    /// Default Tier-2 UDP relay port (`mesh.normacore.dev:443`).
    pub const fn default_udp_relay_port(&self) -> u16 {
        443
    }

    /// Default Tier-3 TCP relay port (`mesh.normacore.dev:443`).
    pub const fn default_tcp_relay_port(&self) -> u16 {
        443
    }

    /// Returns whether an IPv6 address lies inside the canonical `fd00::/16` overlay prefix.
    pub const fn is_overlay_ipv6(&self, ip: Ipv6Addr) -> bool {
        let o = ip.octets();
        o[0] == 0xfd && o[1] == 0x00
    }

    /// Returns whether an IPv6 address lies inside either canonical `fd00::/16` or the active plan's IPv6 prefix.
    pub const fn is_overlay_ipv6_in_plan(&self, ip: Ipv6Addr, plan: &AddressSpacePlan) -> bool {
        self.is_overlay_ipv6(ip) || plan.ipv6_prefix.contains(ip)
    }

    /// Returns whether an IPv4 address lies inside canonical `100.64.0.0/10`.
    pub const fn is_cgnat_ipv4(&self, ip: Ipv4Addr) -> bool {
        let o = ip.octets();
        o[0] == self.cgnat_first_octet()
            && (o[1] & !self.cgnat_second_octet_mask()) == self.cgnat_second_octet_base()
    }

    /// Returns whether an IPv4 address lies inside either canonical `100.64.0.0/10` or the active plan's IPv4 prefix.
    pub const fn is_overlay_ipv4_in_plan(&self, ip: Ipv4Addr, plan: &AddressSpacePlan) -> bool {
        if self.is_cgnat_ipv4(ip) {
            return true;
        }
        match plan.ipv4_prefix {
            Some(cidr) => cidr.contains(ip),
            None => false,
        }
    }
}

/// Scoped view over bounded queue and ring buffer capacities.
#[derive(Debug, Clone, Copy)]
pub struct QueueSettings<'a>(&'a VpnSettings);

impl<'a> QueueSettings<'a> {
    /// Bounded outbound TUN -> MeshService datagram queue capacity (drop-at-edge).
    pub const fn tx_capacity(&self) -> usize {
        self.0.tx_queue_capacity
    }

    /// Bounded inbound MeshService -> TUN dispatch queue capacity (drop-at-edge).
    pub const fn rx_capacity(&self) -> usize {
        self.0.rx_queue_capacity
    }

    /// Bounded live event ring buffer capacity for UI/diagnostics.
    pub const fn event_ring_capacity(&self) -> usize {
        self.0.event_ring_capacity
    }

    /// Fixed sample length for per-peer RTT/throughput history sparklines.
    pub const fn telemetry_history_len(&self) -> usize {
        self.0.telemetry_history_len
    }

    /// Bounded sample window length for per-peer RTT min/avg/max and jitter stats.
    pub const fn rtt_sample_window_len(&self) -> usize {
        self.0.rtt_sample_window_len
    }

    /// Worker thread count for the owned Tokio runtime.
    pub const fn runtime_worker_threads(&self) -> usize {
        self.0.runtime_worker_threads
    }
}

/// Scoped view over local `*.mesh` split-DNS settings.
#[derive(Debug, Clone, Copy)]
pub struct DnsSettings<'a>(&'a VpnSettings);

impl<'a> DnsSettings<'a> {
    /// UDP port intercepted for split-DNS queries.
    pub const fn port(&self) -> u16 {
        self.0.dns_port
    }

    /// TTL in seconds advertised in synthetic `*.mesh` DNS answers.
    pub const fn ttl_secs(&self) -> u32 {
        self.0.dns_ttl_secs
    }

    /// Canonical split-DNS suffix (without leading dot).
    pub const fn suffix(&self) -> &'static str {
        "mesh"
    }

    /// Local overlay IPv6 DNS resolver address (`fd00::53`).
    pub const fn server_ipv6(&self) -> Ipv6Addr {
        Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x0053)
    }

    /// Local CGNAT IPv4 DNS resolver address (`100.64.0.53`).
    pub const fn server_ipv4(&self) -> Ipv4Addr {
        Ipv4Addr::new(100, 64, 0, 53)
    }

    /// Returns whether `ip` is one of the local split-DNS server endpoints (`fd00::53` or `100.64.0.53`).
    pub const fn is_local_dns_server(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V6(v6) => {
                let a = v6.octets();
                let b = self.server_ipv6().octets();
                a[0] == b[0]
                    && a[1] == b[1]
                    && a[2] == b[2]
                    && a[3] == b[3]
                    && a[4] == b[4]
                    && a[5] == b[5]
                    && a[6] == b[6]
                    && a[7] == b[7]
                    && a[8] == b[8]
                    && a[9] == b[9]
                    && a[10] == b[10]
                    && a[11] == b[11]
                    && a[12] == b[12]
                    && a[13] == b[13]
                    && a[14] == b[14]
                    && a[15] == b[15]
            }
            IpAddr::V4(v4) => {
                let a = v4.octets();
                let b = self.server_ipv4().octets();
                a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3]
            }
        }
    }

    /// Minimum valid RFC 1035 DNS header length.
    pub const fn header_len(&self) -> usize {
        12
    }

    /// Maximum accepted DNS payload length for local split-DNS queries/replies.
    pub const fn max_payload_len(&self) -> usize {
        self.0.dns_max_payload_len
    }

    /// Maximum RFC 1035 QNAME wire length.
    pub const fn max_qname_len(&self) -> usize {
        255
    }

    /// Maximum RFC 1035 single DNS label length.
    pub const fn max_label_len(&self) -> usize {
        63
    }

    /// Maximum DNS label count in a query QNAME to bound parsing loops.
    pub const fn max_labels(&self) -> usize {
        32
    }

    /// Extra capacity slack (bytes) preallocated for synthetic DNS answer records.
    pub const fn reply_capacity_slack(&self) -> usize {
        32
    }

    /// Maximum explicit custom `*.mesh` DNS name bindings stored and persisted.
    pub const fn max_dns_bindings(&self) -> usize {
        self.0.max_dns_bindings
    }

    /// Maximum character length of a custom DNS binding label (excluding `.mesh`, so +5 <= 253).
    pub const fn max_binding_name_len(&self) -> usize {
        248
    }

    /// Maximum `.`-separated sub-labels allowed in a custom DNS binding label (e.g. `db.staging`).
    pub const fn max_binding_sublabels(&self) -> usize {
        8
    }
}

/// Scoped view over peer, relay, and FFI bounds.
#[derive(Debug, Clone, Copy)]
pub struct LimitSettings<'a>(&'a VpnSettings);

impl<'a> LimitSettings<'a> {
    /// Maximum tracked peers in the routing table and `MeshService`.
    pub const fn max_peers(&self) -> usize {
        self.0.max_peers
    }

    /// Maximum revoked peer IDs persisted in the denylist (`vpn_desktop_state.tsv`).
    pub const fn max_revoked_peers(&self) -> usize {
        self.0.max_revoked_peers
    }

    /// Maximum configured relays tracked by the VPN engine.
    pub const fn max_relays(&self) -> usize {
        self.0.max_relays
    }

    /// Dynamic TCP relay connector cap (mirrors `ncmesh` 0.1.5).
    pub const fn max_dynamic_tcp_trunks(&self) -> usize {
        16
    }

    /// In-flight relay query cap (mirrors `ncmesh` 0.1.5).
    pub const fn max_in_flight_queries(&self) -> usize {
        4096
    }

    /// Per-peer learned UDP relay cap (mirrors `ncmesh` 0.1.5).
    pub const fn per_peer_udp_relay_cap(&self) -> usize {
        4
    }

    /// Per-peer learned TCP relay cap (mirrors `ncmesh` 0.1.5).
    pub const fn per_peer_tcp_relay_cap(&self) -> usize {
        2
    }

    /// Maximum length of a sanitized human node/peer label.
    pub const fn max_name_len(&self) -> usize {
        64
    }

    /// Maximum byte length accepted for an FFI URI string (accommodates 0.1.5 4196-char shares + hints).
    pub const fn max_ffi_uri_len(&self) -> usize {
        8192
    }

    /// Maximum byte length accepted for an FFI filesystem path.
    pub const fn max_ffi_path_len(&self) -> usize {
        4096
    }

    /// Maximum byte length accepted for an FFI endpoint or peer identifier string.
    pub const fn max_ffi_ident_len(&self) -> usize {
        512
    }

    /// Number of hex characters displayed as a compact peer `short_id`.
    pub const fn short_id_hex_len(&self) -> usize {
        8
    }

    /// Threshold above which an authority token is treated as a private share for redaction.
    pub const fn public_id_max_chars(&self) -> usize {
        96
    }

    /// Prefix length retained when redacting a private authority token.
    pub const fn redacted_prefix_chars(&self) -> usize {
        8
    }

    /// Maximum concurrent background DNS / relay reachability probes.
    pub const fn max_dns_concurrent_lookups(&self) -> usize {
        self.0.max_dns_concurrent_lookups
    }

    /// Maximum resolved IP addresses stored and displayed per relay entry.
    pub const fn max_relay_resolved_ips(&self) -> usize {
        self.0.max_relay_resolved_ips
    }

    /// Maximum resolved IP addresses formatted inline in relay summary text before `(+N)`.
    pub const fn max_relay_displayed_ips(&self) -> usize {
        2
    }

    /// Maximum concurrent in-flight diagnostic pong reply sends (bounded via semaphore).
    pub const fn max_in_flight_diag_pongs(&self) -> usize {
        self.0.max_in_flight_diag_pongs
    }

    /// Maximum `getifaddrs` linked-list entries traversed during host address-space probing.
    pub const fn max_ifaddrs_walk(&self) -> usize {
        4096
    }

    /// Maximum byte size accepted for a macOS `sysctl(NET_RT_DUMP)` kernel routing table buffer.
    pub const fn max_route_buf_bytes(&self) -> usize {
        8 * 1024 * 1024
    }

    /// Maximum routing table messages parsed from `sysctl(NET_RT_DUMP)`.
    pub const fn max_route_entries(&self) -> usize {
        65_536
    }

    /// Extra slack bytes added to the `sysctl(NET_RT_DUMP)` buffer to absorb concurrent table growth.
    pub const fn route_buf_growth_slack(&self) -> usize {
        4096
    }

    /// Maximum `ENOMEM` retries when fetching the macOS kernel routing table via `sysctl`.
    pub const fn max_route_sysctl_retries(&self) -> usize {
        4
    }

    /// Initial buffer capacity hint for `snapshot_json` output.
    pub const fn snapshot_json_initial_capacity(&self) -> usize {
        4096
    }

    /// Initial buffer capacity hint for `redact_uri` output.
    pub const fn redacted_uri_initial_capacity(&self) -> usize {
        256
    }

    /// Initial buffer capacity hint for `UriPreview::to_json` output.
    pub const fn uri_preview_json_initial_capacity(&self) -> usize {
        384
    }
}

/// Scoped view over crash-atomic desktop metadata persistence (`vpn_desktop_state.tsv`).
#[derive(Debug, Clone, Copy)]
pub struct PersistenceSettings<'a>(&'a VpnSettings);

impl<'a> PersistenceSettings<'a> {
    /// Non-secret desktop metadata filename stored under `<state_dir>`.
    pub const fn state_filename(&self) -> &'static str {
        "vpn_desktop_state.tsv"
    }

    /// Supported desktop metadata TSV schema version.
    pub const fn schema_version(&self) -> u32 {
        1
    }

    /// Staging temp filename prefix in `<state_dir>` for crash-atomic rename.
    pub const fn temp_file_prefix(&self) -> &'static str {
        ".vpn_desktop_state."
    }

    /// Staging temp filename suffix in `<state_dir>` for crash-atomic rename.
    pub const fn temp_file_suffix(&self) -> &'static str {
        ".tmp"
    }

    /// Owner-only POSIX file mode (`0600`) for persisted metadata files.
    pub const fn file_mode(&self) -> u32 {
        0o600
    }

    /// Owner-only POSIX directory mode (`0700`) when creating `<state_dir>`.
    pub const fn dir_mode(&self) -> u32 {
        0o700
    }

    /// Maximum accepted byte length when reading persisted desktop metadata.
    pub const fn max_file_bytes(&self) -> usize {
        self.0.max_persisted_state_bytes
    }

    /// Maximum accepted line count when parsing persisted desktop metadata.
    pub const fn max_lines(&self) -> usize {
        self.0.max_persisted_state_lines
    }

    /// Initial buffer capacity hint when serializing `vpn_desktop_state.tsv`.
    pub const fn tsv_initial_capacity(&self) -> usize {
        512
    }
}

/// Scoped view over polling, refresh, and shutdown timers.
#[derive(Debug, Clone, Copy)]
pub struct TimerSettings<'a>(&'a VpnSettings);

impl<'a> TimerSettings<'a> {
    /// Periodic status/telemetry refresh interval for snapshots and sparklines.
    pub const fn status_poll_interval(&self) -> Duration {
        self.0.status_poll_interval
    }

    /// DNS pool refresh period reported to the UI and used by the background relay resolver.
    pub const fn dns_refresh_interval(&self) -> Duration {
        self.0.dns_refresh_interval
    }

    /// DNS pool refresh period in whole seconds (minimum 1s).
    pub const fn dns_refresh_interval_secs(&self) -> u64 {
        let secs = self.0.dns_refresh_interval.as_secs();
        if secs == 0 { 1 } else { secs }
    }

    /// Bounded timeout for each background relay DNS `lookup_host` call.
    pub const fn dns_lookup_timeout(&self) -> Duration {
        self.0.dns_lookup_timeout
    }

    /// Bounded timeout for each background relay reachability probe (TCP connect / UDP HELLO).
    pub const fn relay_probe_timeout(&self) -> Duration {
        self.0.relay_probe_timeout
    }

    /// Bounded grace window when waiting for `MeshService::shutdown` during stop.
    pub const fn shutdown_drain_timeout(&self) -> Duration {
        self.0.shutdown_drain_timeout
    }

    /// Default path-score loss penalty in ms per 1% packet loss (mirrors `ncmesh::quality`).
    pub const fn loss_penalty_ms_per_pct(&self) -> f64 {
        5.0
    }

    /// Minimum elapsed interval floor (in seconds) used when computing telemetry throughput.
    pub const fn min_telemetry_dt_secs(&self) -> f64 {
        0.05
    }
}

/// Scoped view over redacted diagnostics output limits.
#[derive(Debug, Clone, Copy)]
pub struct DiagnosticsSettings<'a>(&'a VpnSettings);

impl<'a> DiagnosticsSettings<'a> {
    /// Maximum peers printed in the diagnostics bundle.
    pub const fn max_peer_lines(&self) -> usize {
        self.0.diagnostics_max_peers
    }

    /// Maximum recent events printed in the diagnostics bundle.
    pub const fn max_events(&self) -> usize {
        self.0.diagnostics_max_events
    }

    /// Initial buffer capacity hint when formatting the diagnostics text bundle.
    pub const fn text_initial_capacity(&self) -> usize {
        1024
    }
}

/// Scoped view over host address-space probing and handoff limits.
#[derive(Debug, Clone, Copy)]
pub struct AddrSpaceSettings<'a>(&'a VpnSettings);

impl<'a> AddrSpaceSettings<'a> {
    /// Maximum accepted byte length for serialized host-route handoff (`"<iface>\t<cidr>\n"`).
    pub const fn max_handoff_cidrs_bytes(&self) -> usize {
        self.0.max_handoff_cidrs_bytes
    }

    /// Maximum accepted line count for serialized host-route handoff.
    pub const fn max_handoff_cidrs_lines(&self) -> usize {
        self.0.max_handoff_cidrs_lines
    }

    /// Maximum sanitized ASCII character length for an interface token in handoff payloads.
    pub const fn max_iface_name_len(&self) -> usize {
        32
    }

    /// Initial buffer capacity hint when formatting host-route handoff payloads.
    pub const fn handoff_initial_capacity(&self) -> usize {
        1024
    }
}

/// Scoped view over authenticated diagnostic E2E ping/pong frame limits and timeouts.
#[derive(Debug, Clone, Copy)]
pub struct DiagPingSettings<'a>(&'a VpnSettings);

impl<'a> DiagPingSettings<'a> {
    /// Bounded timeout window after which a pending diagnostic ping is treated as stale.
    pub const fn timeout(&self) -> Duration {
        self.0.diag_ping_timeout
    }

    /// Hard upper bound on any accepted diagnostic ping/pong frame payload.
    pub const fn max_frame_len(&self) -> usize {
        self.0.diag_ping_max_frame_len
    }
}

/// Scoped view over server-side Exit Node forwarding defaults.
#[derive(Debug, Clone, Copy)]
pub struct ExitServerSettings<'a>(&'a VpnSettings);

impl<'a> ExitServerSettings<'a> {
    /// Default exit-server forwarding mode (disabled for normal clients).
    pub const fn default_enabled(&self) -> bool {
        self.0.exit_server_default
    }
}

/// Scoped view over cross-OS encrypted identity backup parameters and bounds.
#[derive(Debug, Clone, Copy)]
pub struct IdentityBackupSettings<'a>(&'a VpnSettings);

impl<'a> IdentityBackupSettings<'a> {
    /// Outer binary envelope magic (`NCMESHID`).
    pub const fn magic(&self) -> &'static [u8; 8] {
        b"NCMESHID"
    }

    /// Outer binary envelope version.
    pub const fn format_version(&self) -> u8 {
        1
    }

    /// KDF identifier for PBKDF2-HMAC-SHA-384.
    pub const fn kdf_pbkdf2_hmac_sha384_id(&self) -> u8 {
        1
    }

    /// Cipher/MAC suite identifier for RFC 8439 ChaCha20 + Encrypt-then-MAC HMAC-SHA-384.
    pub const fn cipher_chacha20_hmac_sha384_id(&self) -> u8 {
        1
    }

    /// Inner plaintext payload TLV magic (`NCMPLV01`).
    pub const fn inner_magic(&self) -> &'static [u8; 8] {
        b"NCMPLV01"
    }

    /// Fixed authenticated binary envelope header length in bytes.
    pub const fn header_len(&self) -> usize {
        64
    }

    /// Random PBKDF2 salt length in bytes.
    pub const fn salt_len(&self) -> usize {
        32
    }

    /// Random RFC 8439 ChaCha20 nonce length in bytes.
    pub const fn nonce_len(&self) -> usize {
        12
    }

    /// HMAC-SHA-384 tag length in bytes.
    pub const fn mac_len(&self) -> usize {
        ncmesh::sys::MESH_HASH_SIZE
    }

    /// ChaCha20 encryption key length in bytes.
    pub const fn enc_key_len(&self) -> usize {
        32
    }

    /// Initial RFC 8439 ChaCha20 block counter (counter 0 reserved).
    pub const fn chacha20_initial_counter(&self) -> u32 {
        1
    }

    /// Domain separator for deriving the 32-byte ChaCha20 encryption key from PBKDF2 output.
    pub const fn enc_key_domain(&self) -> &'static [u8] {
        b"ncmesh-identity-backup/v1/chacha20-enc"
    }

    /// Domain separator for deriving the 48-byte HMAC-SHA-384 MAC key from PBKDF2 output.
    pub const fn mac_key_domain(&self) -> &'static [u8] {
        b"ncmesh-identity-backup/v1/hmac-sha384"
    }

    /// PBKDF2-HMAC-SHA-384 iteration count used when sealing new backups (default: 210,000).
    pub const fn default_kdf_iterations(&self) -> u32 {
        self.0.backup_kdf_iterations
    }

    /// Minimum PBKDF2-HMAC-SHA-384 iteration count accepted when opening a backup.
    pub const fn min_kdf_iterations(&self) -> u32 {
        self.0.backup_min_kdf_iterations
    }

    /// Maximum PBKDF2-HMAC-SHA-384 iteration count accepted when opening a backup (CPU DoS bound).
    pub const fn max_kdf_iterations(&self) -> u32 {
        5_000_000
    }

    /// Minimum passphrase length in UTF-8 bytes.
    pub const fn min_passphrase_bytes(&self) -> usize {
        8
    }

    /// Maximum passphrase length in UTF-8 bytes.
    pub const fn max_passphrase_bytes(&self) -> usize {
        512
    }

    /// Hard upper bound on serialized plaintext backup payload size in bytes (2 MiB).
    pub const fn max_plaintext_bytes(&self) -> usize {
        2 * 1024 * 1024
    }

    /// Hard upper bound on ASCII-armored backup size in bytes (3 MiB).
    pub const fn max_armored_bytes(&self) -> usize {
        3 * 1024 * 1024
    }

    /// Maximum peer state files bundled in a single backup (128 peers × 4 files).
    pub const fn max_peer_files(&self) -> usize {
        512
    }

    /// Maximum byte size accepted for a single `peers/<id>.meta` file (64 KiB).
    pub const fn max_meta_file_bytes(&self) -> usize {
        64 * 1024
    }

    /// Exact byte length of `.seq` and `.floor` anti-replay counter files.
    pub const fn seq_floor_file_len(&self) -> usize {
        8
    }

    /// Opening ASCII armor header line.
    pub const fn armor_begin(&self) -> &'static str {
        "-----BEGIN NCMESH ENCRYPTED IDENTITY-----"
    }

    /// Closing ASCII armor footer line.
    pub const fn armor_end(&self) -> &'static str {
        "-----END NCMESH ENCRYPTED IDENTITY-----"
    }

    /// Base64 wrap column width inside ASCII armor.
    pub const fn armor_line_width(&self) -> usize {
        64
    }

    /// Derived ML-DSA-65 public key filename under `<state_dir>` (deleted on seed import).
    pub const fn identity_pub_filename(&self) -> &'static str {
        "identity.pub"
    }

    /// Exclusive `DurableStore` writer lock filename under `<state_dir>`.
    pub const fn store_lock_filename(&self) -> &'static str {
        ".store.lock"
    }

    /// Subdirectory under `<state_dir>` holding per-peer `.contact/.meta/.seq/.floor` files.
    pub const fn peers_subdir(&self) -> &'static str {
        "peers"
    }
}

/// Scoped view over single-master-key multi-identity keyring parameters and bounds.
#[derive(Debug, Clone, Copy)]
pub struct IdentityKeyringSettings<'a>(&'a VpnSettings);

impl<'a> IdentityKeyringSettings<'a> {
    /// Reserved primary identity identifier mapping directly to `<root>` + `<root>/.crypto_seed`.
    pub const fn default_identity_id(&self) -> &'static str {
        "default"
    }

    /// Crash-atomic registry metadata filename under `<root>`.
    pub const fn registry_filename(&self) -> &'static str {
        "identities.tsv"
    }

    /// Supported `identities.tsv` schema version.
    pub const fn registry_schema_version(&self) -> u32 {
        1
    }

    /// Subdirectory under `<root>` holding named child/imported identity directories.
    pub const fn identities_subdir(&self) -> &'static str {
        "identities"
    }

    /// Subdirectory under `<root>/identities/<id>/` holding durable peer/desktop state.
    pub const fn state_subdir(&self) -> &'static str {
        "state"
    }

    /// Subdirectory under `<root>/identities/<id>/` holding transient hydrated `.crypto_seed`.
    pub const fn seed_subdir(&self) -> &'static str {
        "seed"
    }

    /// Filename under `<root>/identities/<id>/` storing an AEAD-wrapped imported root seed.
    pub const fn wrapped_seed_filename(&self) -> &'static str {
        ".wrapped_seed"
    }

    /// Temp filename prefix in `<root>` for crash-atomic `identities.tsv` rename.
    pub const fn temp_file_prefix(&self) -> &'static str {
        ".identities."
    }

    /// Temp filename suffix in `<root>` for crash-atomic `identities.tsv` rename.
    pub const fn temp_file_suffix(&self) -> &'static str {
        ".tmp"
    }

    /// Prefix for `0700` ephemeral identity temp directories.
    pub const fn ephemeral_dir_prefix(&self) -> &'static str {
        "ncmesh-ephemeral-"
    }

    /// Domain separator prefix for deterministic child root seed derivation.
    pub const fn child_seed_domain(&self) -> &'static [u8] {
        b"ncmesh/local-identity/v1|"
    }

    /// Domain separator for deriving the wrapping master key from the root master seed.
    pub const fn wrap_master_domain(&self) -> &'static [u8] {
        b"ncmesh/identity-wrap/v1"
    }

    /// Domain separator for deriving the 32-byte ChaCha20 wrapping encryption key.
    pub const fn wrap_enc_domain(&self) -> &'static [u8] {
        b"ncmesh/identity-wrap/v1/chacha20-enc"
    }

    /// Domain separator for deriving the 48-byte HMAC-SHA-384 wrapping authentication key.
    pub const fn wrap_mac_domain(&self) -> &'static [u8] {
        b"ncmesh/identity-wrap/v1/hmac-sha384"
    }

    /// Binary envelope magic for `.wrapped_seed` files.
    pub const fn wrap_magic(&self) -> &'static [u8; 8] {
        b"NCMWRP01"
    }

    /// Binary envelope version for `.wrapped_seed` files.
    pub const fn wrap_format_version(&self) -> u8 {
        1
    }

    /// Cipher suite ID for ChaCha20 + Encrypt-then-MAC HMAC-SHA-384 seed wrapping.
    pub const fn wrap_cipher_id(&self) -> u8 {
        1
    }

    /// RFC 8439 ChaCha20 nonce length in bytes for wrapped seeds.
    pub const fn wrap_nonce_len(&self) -> usize {
        12
    }

    /// Fixed authenticated header length in bytes for `.wrapped_seed` (8 magic + 4 meta + 12 nonce).
    pub const fn wrap_header_len(&self) -> usize {
        24
    }

    /// HMAC-SHA-384 tag length in bytes for `.wrapped_seed`.
    pub const fn wrap_mac_len(&self) -> usize {
        ncmesh::sys::MESH_HASH_SIZE
    }

    /// Initial RFC 8439 ChaCha20 block counter for wrapped seeds.
    pub const fn wrap_chacha20_initial_counter(&self) -> u32 {
        1
    }

    /// Maximum total identities managed by an [`crate::identity_keyring::IdentityRegistry`]
    /// (including `"default"`, persistent, and ephemeral identities).
    pub const fn max_identities(&self) -> usize {
        self.0.max_identities
    }

    /// Maximum length in ASCII bytes of a local identity identifier.
    pub const fn max_identity_id_len(&self) -> usize {
        48
    }

    /// Maximum accepted byte length when reading `<root>/identities.tsv`.
    pub const fn max_registry_bytes(&self) -> usize {
        self.0.max_identity_registry_bytes
    }

    /// Maximum accepted line count when parsing `<root>/identities.tsv`.
    pub const fn max_registry_lines(&self) -> usize {
        self.0.max_identity_registry_lines
    }

    /// Initial buffer capacity hint when serializing `identities.tsv`.
    pub const fn registry_tsv_initial_capacity(&self) -> usize {
        512
    }
}

/// Scoped view over simultaneous multi-identity single-`utun` hub parameters and bounds.
#[derive(Debug, Clone, Copy)]
pub struct HubSettings<'a>(&'a VpnSettings);

impl<'a> HubSettings<'a> {
    /// Maximum tracked reverse-NAT flows for default-source -> sibling-identity translation.
    pub const fn max_nat_flows(&self) -> usize {
        self.0.max_hub_nat_flows
    }

    /// Idle TTL after which a reverse-NAT flow entry expires and may be evicted.
    pub const fn nat_flow_ttl(&self) -> Duration {
        self.0.hub_nat_flow_ttl
    }

    /// Initial buffer capacity hint for `identities_json` output.
    pub const fn identities_json_initial_capacity(&self) -> usize {
        1024
    }
}

/// Scoped view over multi-slot hardware security key envelope (`.crypto_seed.hwkey`) bounds.
#[derive(Debug, Clone, Copy)]
pub struct HardwareKeySettings<'a>(&'a VpnSettings);

impl<'a> HardwareKeySettings<'a> {
    /// Sealed hardware-key envelope filename under `<seed_dir>`.
    pub const fn envelope_filename(&self) -> &'static str {
        ".crypto_seed.hwkey"
    }

    /// Supported `.crypto_seed.hwkey` envelope schema version.
    pub const fn envelope_version(&self) -> u32 {
        1
    }

    /// Maximum number of enrolled hardware key slots per identity.
    pub const fn max_slots(&self) -> usize {
        self.0.hwkey_max_slots
    }

    /// Maximum accepted byte length when reading or writing `.crypto_seed.hwkey`.
    pub const fn max_envelope_bytes(&self) -> usize {
        self.0.hwkey_max_envelope_bytes
    }

    /// Maximum byte length of a caller-supplied slot metadata JSON string over FFI.
    pub const fn max_slot_meta_json_bytes(&self) -> usize {
        8192
    }

    /// Maximum UTF-8 length of a user-friendly slot label.
    pub const fn max_label_len(&self) -> usize {
        64
    }

    /// Minimum accepted hardware-derived secret length (bytes).
    pub const fn min_secret_len(&self) -> usize {
        16
    }

    /// Maximum accepted hardware-derived secret length (bytes).
    pub const fn max_secret_len(&self) -> usize {
        128
    }

    /// POSIX file mode for `.crypto_seed.hwkey` and unsealed `.crypto_seed`.
    pub const fn envelope_file_mode(&self) -> u32 {
        0o600
    }

    /// POSIX directory mode for newly created seed directories.
    pub const fn seed_dir_mode(&self) -> u32 {
        0o700
    }

    /// Default FIDO2 relying party identifier for `hmac-secret` credentials.
    pub const fn default_fido2_rp_id(&self) -> &'static str {
        "ncmesh.hwkey"
    }

    /// Maximum JSON parser nesting depth for `.crypto_seed.hwkey` and FFI metadata.
    pub const fn max_json_depth(&self) -> usize {
        8
    }
}

/// Root settings aggregate for `ncmesh-vpn-core`.
#[derive(Debug, Clone)]
pub struct VpnSettings {
    mtu: u16,
    max_ip_packet_len: usize,
    max_ipv6_ext_headers: usize,
    tx_queue_capacity: usize,
    rx_queue_capacity: usize,
    event_ring_capacity: usize,
    telemetry_history_len: usize,
    rtt_sample_window_len: usize,
    runtime_worker_threads: usize,
    dns_port: u16,
    dns_ttl_secs: u32,
    dns_max_payload_len: usize,
    max_dns_bindings: usize,
    max_peers: usize,
    max_revoked_peers: usize,
    max_relays: usize,
    max_dns_concurrent_lookups: usize,
    max_relay_resolved_ips: usize,
    max_in_flight_diag_pongs: usize,
    max_persisted_state_bytes: usize,
    max_persisted_state_lines: usize,
    status_poll_interval: Duration,
    dns_refresh_interval: Duration,
    dns_lookup_timeout: Duration,
    relay_probe_timeout: Duration,
    shutdown_drain_timeout: Duration,
    diagnostics_max_peers: usize,
    diagnostics_max_events: usize,
    diag_ping_timeout: Duration,
    diag_ping_max_frame_len: usize,
    max_handoff_cidrs_bytes: usize,
    max_handoff_cidrs_lines: usize,
    exit_server_default: bool,
    backup_kdf_iterations: u32,
    backup_min_kdf_iterations: u32,
    max_identities: usize,
    max_identity_registry_bytes: usize,
    max_identity_registry_lines: usize,
    max_hub_nat_flows: usize,
    hub_nat_flow_ttl: Duration,
    hwkey_max_slots: usize,
    hwkey_max_envelope_bytes: usize,
}

impl Default for VpnSettings {
    fn default() -> Self {
        Self {
            mtu: 1280,
            // Allow packets up to ncmesh's chunked datagram ceiling (<= 8192 B),
            // while normal utun MTU is 1280 B.
            max_ip_packet_len: ncmesh::chunk::MAX_MESSAGE_SIZE,
            max_ipv6_ext_headers: 8,
            tx_queue_capacity: 512,
            rx_queue_capacity: 512,
            event_ring_capacity: 128,
            telemetry_history_len: 20,
            rtt_sample_window_len: 64,
            runtime_worker_threads: 2,
            dns_port: 53,
            dns_ttl_secs: 60,
            dns_max_payload_len: 512,
            max_dns_bindings: 128,
            max_peers: 128,
            max_revoked_peers: 512,
            max_relays: 32,
            max_dns_concurrent_lookups: 8,
            max_relay_resolved_ips: 16,
            max_in_flight_diag_pongs: 16,
            max_persisted_state_bytes: 256 * 1024,
            max_persisted_state_lines: 1536,
            status_poll_interval: Duration::from_secs(1),
            dns_refresh_interval: Duration::from_secs(60),
            dns_lookup_timeout: Duration::from_secs(2),
            relay_probe_timeout: Duration::from_secs(2),
            shutdown_drain_timeout: Duration::from_secs(3),
            diagnostics_max_peers: 64,
            diagnostics_max_events: 25,
            diag_ping_timeout: Duration::from_secs(5),
            diag_ping_max_frame_len: 64,
            max_handoff_cidrs_bytes: 65_536,
            max_handoff_cidrs_lines: 2048,
            exit_server_default: false,
            backup_kdf_iterations: 210_000,
            backup_min_kdf_iterations: 100_000,
            max_identities: 32,
            max_identity_registry_bytes: 128 * 1024,
            max_identity_registry_lines: 512,
            max_hub_nat_flows: 2048,
            hub_nat_flow_ttl: Duration::from_secs(120),
            hwkey_max_slots: 8,
            hwkey_max_envelope_bytes: 64 * 1024,
        }
    }
}

impl VpnSettings {
    pub fn tunnel(&self) -> TunnelSettings<'_> {
        TunnelSettings(self)
    }

    pub fn queues(&self) -> QueueSettings<'_> {
        QueueSettings(self)
    }

    pub fn dns(&self) -> DnsSettings<'_> {
        DnsSettings(self)
    }

    pub fn limits(&self) -> LimitSettings<'_> {
        LimitSettings(self)
    }

    pub fn timers(&self) -> TimerSettings<'_> {
        TimerSettings(self)
    }

    pub fn diagnostics(&self) -> DiagnosticsSettings<'_> {
        DiagnosticsSettings(self)
    }

    pub fn persistence(&self) -> PersistenceSettings<'_> {
        PersistenceSettings(self)
    }

    pub fn diag_ping(&self) -> DiagPingSettings<'_> {
        DiagPingSettings(self)
    }

    pub fn addr_space(&self) -> AddrSpaceSettings<'_> {
        AddrSpaceSettings(self)
    }

    pub fn exit_server(&self) -> ExitServerSettings<'_> {
        ExitServerSettings(self)
    }

    pub fn identity_backup(&self) -> IdentityBackupSettings<'_> {
        IdentityBackupSettings(self)
    }

    pub fn identity_keyring(&self) -> IdentityKeyringSettings<'_> {
        IdentityKeyringSettings(self)
    }

    pub fn hub(&self) -> HubSettings<'_> {
        HubSettings(self)
    }

    pub fn hwkey(&self) -> HardwareKeySettings<'_> {
        HardwareKeySettings(self)
    }

    /// Builder override for max reverse-NAT flows in `MultiIdentityHub` (useful in tests).
    pub fn with_max_hub_nat_flows(mut self, cap: usize) -> Self {
        self.max_hub_nat_flows = cap.max(1);
        self
    }

    /// Builder override for reverse-NAT flow TTL in `MultiIdentityHub` (useful in tests).
    pub fn with_hub_nat_flow_ttl(mut self, ttl: Duration) -> Self {
        self.hub_nat_flow_ttl = ttl.max(Duration::from_millis(10));
        self
    }

    /// Builder override for max explicit `*.mesh` DNS name bindings (useful in tests).
    pub fn with_max_dns_bindings(mut self, cap: usize) -> Self {
        self.max_dns_bindings = cap.max(1);
        self
    }

    /// Builder override for max managed identities in `IdentityRegistry` (useful in tests).
    pub fn with_max_identities(mut self, cap: usize) -> Self {
        self.max_identities = cap.max(1);
        self
    }

    /// Builder override for PBKDF2-HMAC-SHA-384 iteration counts (useful in fast unit tests).
    pub fn with_backup_kdf_iterations(mut self, default_iters: u32, min_iters: u32) -> Self {
        let clamped_min = min_iters.clamp(1, 5_000_000);
        let clamped_default = default_iters.clamp(clamped_min, 5_000_000);
        self.backup_min_kdf_iterations = clamped_min;
        self.backup_kdf_iterations = clamped_default;
        self
    }

    /// Builder override for bounded diagnostic ping timeout (useful in deterministic tests).
    pub fn with_diag_ping_timeout(mut self, timeout: Duration) -> Self {
        self.diag_ping_timeout = timeout.max(Duration::from_millis(50));
        self
    }

    /// Builder override for bounded TX queue capacity (useful in deterministic tests).
    pub fn with_tx_queue_capacity(mut self, cap: usize) -> Self {
        self.tx_queue_capacity = cap.max(1);
        self
    }

    /// Builder override for bounded RX queue capacity (useful in deterministic tests).
    pub fn with_rx_queue_capacity(mut self, cap: usize) -> Self {
        self.rx_queue_capacity = cap.max(1);
        self
    }

    /// Builder override for max peer table capacity (useful in deterministic tests).
    pub fn with_max_peers(mut self, max_peers: usize) -> Self {
        self.max_peers = max_peers.max(1);
        self
    }

    /// Builder override for max revoked peer denylist capacity (useful in deterministic tests).
    pub fn with_max_revoked_peers(mut self, cap: usize) -> Self {
        self.max_revoked_peers = cap.max(1);
        self
    }

    /// Builder override for status polling interval (useful in deterministic tests).
    pub fn with_status_poll_interval(mut self, interval: Duration) -> Self {
        self.status_poll_interval = interval.max(Duration::from_millis(25));
        self
    }

    /// Builder override for background relay DNS refresh interval (useful in deterministic tests).
    pub fn with_dns_refresh_interval(mut self, interval: Duration) -> Self {
        self.dns_refresh_interval = interval.max(Duration::from_millis(50));
        self
    }

    /// Builder override for per-relay DNS lookup timeout (useful in deterministic tests).
    pub fn with_dns_lookup_timeout(mut self, timeout: Duration) -> Self {
        self.dns_lookup_timeout = timeout.max(Duration::from_millis(50));
        self
    }

    /// Builder override for per-relay reachability probe timeout (useful in deterministic tests).
    pub fn with_relay_probe_timeout(mut self, timeout: Duration) -> Self {
        self.relay_probe_timeout = timeout.max(Duration::from_millis(50));
        self
    }

    /// Builder override for maximum resolved IPs tracked per relay domain (useful in deterministic tests).
    pub fn with_max_relay_resolved_ips(mut self, cap: usize) -> Self {
        self.max_relay_resolved_ips = cap.max(1);
        self
    }

    /// Builder override for bounded per-peer RTT sample window length (useful in deterministic tests).
    pub fn with_rtt_sample_window_len(mut self, len: usize) -> Self {
        self.rtt_sample_window_len = len.max(1);
        self
    }

    /// Builder override for bounded in-flight diagnostic pong semaphore capacity (useful in deterministic tests).
    pub fn with_max_in_flight_diag_pongs(mut self, cap: usize) -> Self {
        self.max_in_flight_diag_pongs = cap.max(1);
        self
    }

    /// Builder override for max IPv6 extension headers walked per packet (useful in deterministic tests).
    pub fn with_max_ipv6_ext_headers(mut self, cap: usize) -> Self {
        self.max_ipv6_ext_headers = cap;
        self
    }

    /// Builder override for max host-route handoff payload bytes (useful in deterministic tests).
    pub fn with_max_handoff_cidrs_bytes(mut self, cap: usize) -> Self {
        self.max_handoff_cidrs_bytes = cap;
        self
    }

    /// Builder override for max host-route handoff line count (useful in deterministic tests).
    pub fn with_max_handoff_cidrs_lines(mut self, cap: usize) -> Self {
        self.max_handoff_cidrs_lines = cap;
        self
    }
}
