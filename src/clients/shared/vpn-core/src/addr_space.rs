//! Automatic conflict-free overlay address-space selection and host interface/route inspection.
//!
//! Pure CIDR types (`Ipv4Cidr`, `Ipv6Cidr`) and `select_address_space` have zero I/O or OS
//! dependencies and are deterministically testable. `probe_host_occupied_ranges` inspects live
//! host UP interfaces (`getifaddrs`) and, on macOS, the BSD kernel routing table (`sysctl`
//! `NET_RT_DUMP`) so `ncmesh-vpn-core` automatically shifts away from colliding VPNs or bridges
//! (such as Tailscale's `100.64.0.0/10` or local ULA prefixes) without adding external crates.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ncmesh::NodeId;

use crate::settings::VpnSettings;

/// Canonical IPv6 overlay network (`fd00::/16`), matching `ncmesh::NodeId::overlay_ipv6()`.
pub const CANONICAL_IPV6_NETWORK: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0);
pub const CANONICAL_IPV6_PREFIX_LEN: u8 = 16;

/// Canonical CGNAT IPv4 overlay network (`100.64.0.0/10`).
pub const CANONICAL_IPV4_NETWORK: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 0);
pub const CANONICAL_IPV4_PREFIX_LEN: u8 = 10;

/// Pure IPv4 CIDR block with canonical masked network address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv4Cidr {
    pub network: Ipv4Addr,
    pub prefix_len: u8,
}

impl Ipv4Cidr {
    /// Constructs a canonicalized IPv4 CIDR block, masking host bits in `addr`.
    pub const fn new(addr: Ipv4Addr, prefix_len: u8) -> Option<Self> {
        if prefix_len > 32 {
            return None;
        }
        let mask = Self::mask_for_len(prefix_len);
        let network = Ipv4Addr::from_bits(addr.to_bits() & mask);
        Some(Self {
            network,
            prefix_len,
        })
    }

    /// Parses `"a.b.c.d/len"` into a canonicalized [`Ipv4Cidr`].
    pub fn parse_cidr(s: &str) -> Option<Self> {
        let (addr_str, len_str) = s.trim().split_once('/')?;
        let addr: Ipv4Addr = addr_str.trim().parse().ok()?;
        let prefix_len: u8 = len_str.trim().parse().ok()?;
        Self::new(addr, prefix_len)
    }

    const fn mask_for_len(prefix_len: u8) -> u32 {
        if prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - prefix_len)
        }
    }

    /// Returns the 32-bit network bitmask (e.g. `0xffc0_0000` for `/10`).
    pub const fn mask_u32(&self) -> u32 {
        Self::mask_for_len(self.prefix_len)
    }

    /// Returns the dotted-quad subnet mask (e.g. `255.192.0.0` for `/10`).
    pub const fn subnet_mask(&self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.mask_u32())
    }

    /// Returns `true` if `ip` belongs to this CIDR block.
    pub const fn contains(&self, ip: Ipv4Addr) -> bool {
        (ip.to_bits() & self.mask_u32()) == self.network.to_bits()
    }

    /// Returns `true` if `self` and `other` share at least one IPv4 address.
    pub const fn overlaps(&self, other: Self) -> bool {
        let min_len = if self.prefix_len < other.prefix_len {
            self.prefix_len
        } else {
            other.prefix_len
        };
        let mask = Self::mask_for_len(min_len);
        (self.network.to_bits() & mask) == (other.network.to_bits() & mask)
    }

    /// Local split-DNS responder IPv4 address inside this subnet (`network | 53`).
    pub const fn dns_server_ip(&self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.network.to_bits() | 53)
    }

    /// Returns whether `ip` is a usable host address inside `self` (not `.0`, `.1`, `.53`, `.255`,
    /// nor subnet all-zeros or all-ones).
    const fn is_usable_host_ip(&self, ip: Ipv4Addr) -> bool {
        if !self.contains(ip) {
            return false;
        }
        let host_mask = !self.mask_u32();
        let host = ip.to_bits() & host_mask;
        if host == 0 || host == host_mask {
            return false;
        }
        let last = ip.octets()[3];
        !matches!(last, 0 | 1 | 53 | 255)
    }

    /// Computes a deterministic SHA-384 host address inside `self`, avoiding `.0`, `.1`, `.53`,
    /// `.255`, and host-all-zeros / host-all-ones.
    pub fn derive_host_ip(&self, node_id: &NodeId, settings: &VpnSettings) -> Ipv4Addr {
        let host_mask = !self.mask_u32();
        if host_mask <= 1 {
            return self.network;
        }
        let tun = settings.tunnel();
        let domain_sep = tun.cgnat_domain_sep();
        let mut input = Vec::with_capacity(domain_sep.len() + node_id.as_bytes().len());
        input.extend_from_slice(domain_sep);
        input.extend_from_slice(node_id.as_bytes());
        let digest = ncmesh::sha384(&input);

        let raw_host = u32::from_be_bytes([digest[3], digest[0], digest[1], digest[2]]) & host_mask;
        let candidate = Ipv4Addr::from_bits(self.network.to_bits() | raw_host);
        if self.is_usable_host_ip(candidate) {
            candidate
        } else {
            self.next_host_ip(candidate, tun.ipv4_host_probe_step_cap())
        }
    }

    /// Advances to the next usable host IPv4 inside `self` for deterministic collision probing.
    pub const fn next_host_ip(&self, ip: Ipv4Addr, step_cap: u32) -> Ipv4Addr {
        let host_mask = !self.mask_u32();
        if host_mask <= 1 {
            return self.network;
        }
        let net_bits = self.network.to_bits();
        let mut host = ip.to_bits() & host_mask;
        let max_steps = if host_mask < step_cap {
            host_mask
        } else {
            step_cap
        };
        let mut step = 0u32;
        while step < max_steps {
            host = host.wrapping_add(1) & host_mask;
            let candidate = Ipv4Addr::from_bits(net_bits | host);
            if self.is_usable_host_ip(candidate) {
                return candidate;
            }
            step += 1;
        }
        Ipv4Addr::from_bits(net_bits | 1)
    }
}

impl fmt::Display for Ipv4Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

/// Pure IPv6 CIDR block with canonical masked network address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv6Cidr {
    pub network: Ipv6Addr,
    pub prefix_len: u8,
}

impl Ipv6Cidr {
    /// Constructs a canonicalized IPv6 CIDR block, masking host bits in `addr`.
    pub const fn new(addr: Ipv6Addr, prefix_len: u8) -> Option<Self> {
        if prefix_len > 128 {
            return None;
        }
        let mask = Self::mask_for_len(prefix_len);
        let network = Ipv6Addr::from_bits(addr.to_bits() & mask);
        Some(Self {
            network,
            prefix_len,
        })
    }

    /// Parses `"addr/len"` into a canonicalized [`Ipv6Cidr`].
    pub fn parse_cidr(s: &str) -> Option<Self> {
        let (addr_str, len_str) = s.trim().split_once('/')?;
        let addr: Ipv6Addr = addr_str.trim().parse().ok()?;
        let prefix_len: u8 = len_str.trim().parse().ok()?;
        Self::new(addr, prefix_len)
    }

    const fn mask_for_len(prefix_len: u8) -> u128 {
        if prefix_len == 0 {
            0
        } else {
            u128::MAX << (128 - prefix_len)
        }
    }

    /// Returns the 128-bit network bitmask.
    pub const fn mask_u128(&self) -> u128 {
        Self::mask_for_len(self.prefix_len)
    }

    /// Returns `true` if `ip` belongs to this CIDR block.
    pub const fn contains(&self, ip: Ipv6Addr) -> bool {
        (ip.to_bits() & self.mask_u128()) == self.network.to_bits()
    }

    /// Returns `true` if `self` and `other` share at least one IPv6 address.
    pub const fn overlaps(&self, other: Self) -> bool {
        let min_len = if self.prefix_len < other.prefix_len {
            self.prefix_len
        } else {
            other.prefix_len
        };
        let mask = Self::mask_for_len(min_len);
        (self.network.to_bits() & mask) == (other.network.to_bits() & mask)
    }

    /// Local split-DNS responder IPv6 address inside this prefix (for `/16`, e.g. `fd00::53`, `fd6e::53`).
    pub const fn dns_server_ip(&self) -> Ipv6Addr {
        let net = self.network.octets();
        Ipv6Addr::from_bits(u128::from_be_bytes([
            net[0], net[1], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x53,
        ]))
    }

    /// Losslessly maps a canonical `fd00::/16` overlay IPv6 into this `/16` prefix by copying
    /// `self.network.octets()[0..2]` over `canonical.octets()[0..2]` while preserving `[2..16]`.
    pub const fn map_canonical_ipv6(&self, canonical: Ipv6Addr) -> Ipv6Addr {
        let net = self.network.octets();
        let mut out = canonical.octets();
        out[0] = net[0];
        out[1] = net[1];
        Ipv6Addr::from_bits(u128::from_be_bytes(out))
    }
}

impl fmt::Display for Ipv6Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

/// Provenance metadata describing how occupied host ranges were collected.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostProbeMetadata {
    pub sysctl_routes_readable: bool,
    pub host_handoff_routes_count: usize,
    pub probe_source_summary: String,
}

impl HostProbeMetadata {
    /// Builds a concise human-readable summary of the active host probing sources.
    pub fn build_summary(sysctl_routes_readable: bool, host_handoff_routes_count: usize) -> String {
        let unit = if host_handoff_routes_count == 1 {
            "route"
        } else {
            "routes"
        };
        #[cfg(target_os = "linux")]
        let kernel_source = "netlink(RTM_GETROUTE)";
        #[cfg(target_os = "windows")]
        let kernel_source = "iphlpapi(GetIpForwardTable2)";
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        let kernel_source = "sysctl(NET_RT_DUMP)";

        #[cfg(target_os = "windows")]
        let iface_source = "iphlpapi";
        #[cfg(not(target_os = "windows"))]
        let iface_source = "getifaddrs";

        match (sysctl_routes_readable, host_handoff_routes_count) {
            (true, n) if n > 0 => {
                format!("{iface_source} + {kernel_source} + host handoff ({n} {unit})")
            }
            (true, _) => format!("{iface_source} + {kernel_source}"),
            (false, n) if n > 0 => format!("{iface_source} + host handoff ({n} {unit})"),
            (false, _) => {
                #[cfg(target_os = "macos")]
                {
                    "getifaddrs only (sysctl EPERM)".to_string()
                }
                #[cfg(target_os = "linux")]
                {
                    "getifaddrs only (netlink unavailable)".to_string()
                }
                #[cfg(target_os = "windows")]
                {
                    "iphlpapi unicast only (route table unavailable)".to_string()
                }
                #[cfg(target_os = "android")]
                {
                    "getifaddrs only (Android route handoff)".to_string()
                }
                #[cfg(not(any(
                    target_os = "macos",
                    target_os = "linux",
                    target_os = "windows",
                    target_os = "android"
                )))]
                {
                    "getifaddrs only (sysctl unavailable)".to_string()
                }
            }
        }
    }
}

/// Snapshot of IPv4 and IPv6 ranges currently occupied on the local host (interfaces + routes).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostOccupiedRanges {
    pub ipv4: Vec<(String, Ipv4Cidr)>,
    pub ipv6: Vec<(String, Ipv6Cidr)>,
    pub sysctl_routes_readable: bool,
    pub host_handoff_routes_count: usize,
    pub probe_source_summary: String,
    pub ignored_ifaces: Vec<String>,
}

impl HostOccupiedRanges {
    /// Extracts the provenance metadata snapshot for these occupied host ranges.
    pub fn probe_metadata(&self) -> HostProbeMetadata {
        let summary = if self.probe_source_summary.is_empty() {
            HostProbeMetadata::build_summary(
                self.sysctl_routes_readable,
                self.host_handoff_routes_count,
            )
        } else {
            self.probe_source_summary.clone()
        };
        HostProbeMetadata {
            sysctl_routes_readable: self.sysctl_routes_readable,
            host_handoff_routes_count: self.host_handoff_routes_count,
            probe_source_summary: summary,
        }
    }
}

/// Active host-local overlay address-space plan chosen to avoid local host conflicts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressSpacePlan {
    pub ipv6_prefix: Ipv6Cidr,
    pub ipv6_dns_server: Ipv6Addr,
    pub ipv6_shifted: bool,
    pub ipv6_shift_reason: Option<String>,
    pub ipv4_prefix: Option<Ipv4Cidr>,
    pub ipv4_dns_server: Option<Ipv4Addr>,
    pub ipv4_shifted: bool,
    pub ipv4_shift_reason: Option<String>,
    pub sysctl_routes_readable: bool,
    pub host_handoff_routes_count: usize,
    pub probe_source_summary: String,
    pub detected_conflicts: Vec<String>,
}

impl AddressSpacePlan {
    /// Canonical `fd00::/16` CIDR used on the wire by `ncmesh::NodeId::overlay_ipv6()`.
    pub const fn canonical_ipv6_cidr() -> Ipv6Cidr {
        Ipv6Cidr {
            network: CANONICAL_IPV6_NETWORK,
            prefix_len: CANONICAL_IPV6_PREFIX_LEN,
        }
    }

    /// Canonical `100.64.0.0/10` CIDR used on the wire for CGNAT IPv4 packets.
    pub const fn canonical_ipv4_cidr() -> Ipv4Cidr {
        Ipv4Cidr {
            network: CANONICAL_IPV4_NETWORK,
            prefix_len: CANONICAL_IPV4_PREFIX_LEN,
        }
    }

    /// Unshifted canonical plan (`fd00::/16` + `100.64.0.0/10`).
    pub const fn canonical() -> Self {
        let v6 = Self::canonical_ipv6_cidr();
        let v4 = Self::canonical_ipv4_cidr();
        Self {
            ipv6_prefix: v6,
            ipv6_dns_server: v6.dns_server_ip(),
            ipv6_shifted: false,
            ipv6_shift_reason: None,
            ipv4_prefix: Some(v4),
            ipv4_dns_server: Some(v4.dns_server_ip()),
            ipv4_shifted: false,
            ipv4_shift_reason: None,
            sysctl_routes_readable: false,
            host_handoff_routes_count: 0,
            probe_source_summary: String::new(),
            detected_conflicts: Vec::new(),
        }
    }

    /// Constructs an explicit plan (useful for deterministic unit/integration tests).
    pub fn from_prefixes(
        ipv6_prefix: Ipv6Cidr,
        ipv4_prefix: Option<Ipv4Cidr>,
        ipv6_shift_reason: Option<String>,
        ipv4_shift_reason: Option<String>,
    ) -> Self {
        let ipv6_shifted = ipv6_prefix != Self::canonical_ipv6_cidr();
        let ipv4_shifted = ipv4_prefix != Some(Self::canonical_ipv4_cidr());
        Self {
            ipv6_prefix,
            ipv6_dns_server: ipv6_prefix.dns_server_ip(),
            ipv6_shifted,
            ipv6_shift_reason,
            ipv4_prefix,
            ipv4_dns_server: ipv4_prefix.map(|c| c.dns_server_ip()),
            ipv4_shifted,
            ipv4_shift_reason,
            sysctl_routes_readable: false,
            host_handoff_routes_count: 0,
            probe_source_summary: "static override".to_string(),
            detected_conflicts: Vec::new(),
        }
    }

    /// Extracts the provenance metadata snapshot for this selected address-space plan.
    pub fn probe_metadata(&self) -> HostProbeMetadata {
        HostProbeMetadata {
            sysctl_routes_readable: self.sysctl_routes_readable,
            host_handoff_routes_count: self.host_handoff_routes_count,
            probe_source_summary: self.probe_source_summary.clone(),
        }
    }

    /// Returns `true` when the active IPv6 overlay prefix is canonical `fd00::/16`.
    pub const fn is_canonical_ipv6(&self) -> bool {
        self.ipv6_prefix.prefix_len == CANONICAL_IPV6_PREFIX_LEN
            && self.ipv6_prefix.network.to_bits() == CANONICAL_IPV6_NETWORK.to_bits()
    }

    /// Returns `true` when the active IPv4 overlay prefix is canonical `100.64.0.0/10`.
    pub const fn is_canonical_ipv4(&self) -> bool {
        match self.ipv4_prefix {
            Some(c) => {
                c.prefix_len == CANONICAL_IPV4_PREFIX_LEN
                    && c.network.to_bits() == CANONICAL_IPV4_NETWORK.to_bits()
            }
            None => false,
        }
    }

    /// Returns `true` if `ip` matches either active local split-DNS server endpoint.
    pub const fn is_local_dns_server(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V6(v6) => v6.to_bits() == self.ipv6_dns_server.to_bits(),
            IpAddr::V4(v4) => match self.ipv4_dns_server {
                Some(dns4) => v4.to_bits() == dns4.to_bits(),
                None => false,
            },
        }
    }
}

impl Default for AddressSpacePlan {
    fn default() -> Self {
        Self::canonical()
    }
}

fn is_ignored_ipv4_occupied(cidr: Ipv4Cidr) -> bool {
    if cidr.prefix_len == 0 {
        return true;
    }
    let ip = cidr.network;
    if ip.is_unspecified() {
        return true;
    }
    let oct = ip.octets();
    // Loopback 127.0.0.0/8
    if cidr.prefix_len >= 8 && oct[0] == 127 {
        return true;
    }
    // Link-local 169.254.0.0/16
    if cidr.prefix_len >= 16 && oct[0] == 169 && oct[1] == 254 {
        return true;
    }
    // Multicast 224.0.0.0/4
    if cidr.prefix_len >= 4 && (oct[0] & 0xf0) == 224 {
        return true;
    }
    false
}

fn is_ignored_ipv6_occupied(cidr: Ipv6Cidr) -> bool {
    if cidr.prefix_len == 0 {
        return true;
    }
    let ip = cidr.network;
    if ip.is_unspecified() {
        return true;
    }
    // Loopback ::1/128
    if cidr.prefix_len == 128 && ip.is_loopback() {
        return true;
    }
    // Link-local fe80::/10
    if cidr.prefix_len >= 10 && (ip.segments()[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // Multicast ff00::/8
    if cidr.prefix_len >= 8 && ip.octets()[0] == 0xff {
        return true;
    }
    false
}

/// Pure address-space selection algorithm.
///
/// Picks the first IPv6 and IPv4 candidate from `settings.tunnel()` that does not overlap any
/// non-ignored host occupied range. If all IPv4 candidates conflict, returns `ipv4_prefix = None`
/// for graceful IPv6-only fallback.
pub fn select_address_space(
    occupied: &HostOccupiedRanges,
    settings: &VpnSettings,
) -> AddressSpacePlan {
    let tun = settings.tunnel();

    let relevant_v6: Vec<&(String, Ipv6Cidr)> = occupied
        .ipv6
        .iter()
        .filter(|(_, c)| !is_ignored_ipv6_occupied(*c))
        .collect();
    let relevant_v4: Vec<&(String, Ipv4Cidr)> = occupied
        .ipv4
        .iter()
        .filter(|(_, c)| !is_ignored_ipv4_occupied(*c))
        .collect();

    let mut detected_conflicts: Vec<String> = Vec::new();

    // Select IPv6 prefix
    let v6_candidates: Vec<Ipv6Cidr> = tun
        .ipv6_overlay_candidates()
        .iter()
        .filter_map(|s| Ipv6Cidr::parse_cidr(s))
        .collect();
    let primary_v6 = v6_candidates
        .first()
        .copied()
        .unwrap_or_else(AddressSpacePlan::canonical_ipv6_cidr);
    let primary_v6_conflict = relevant_v6
        .iter()
        .find(|(_, occ)| primary_v6.overlaps(*occ))
        .copied();

    let mut chosen_v6: Option<(usize, Ipv6Cidr)> = None;
    for (idx, &cand) in v6_candidates.iter().enumerate() {
        if let Some((iface, occ)) = relevant_v6
            .iter()
            .find(|(_, occ)| cand.overlaps(*occ))
            .copied()
        {
            detected_conflicts.push(format!("{cand} skipped — overlaps {iface} ({occ})"));
        } else {
            chosen_v6 = Some((idx, cand));
            break;
        }
    }

    let (ipv6_prefix, ipv6_shifted, ipv6_shift_reason) = match chosen_v6 {
        Some((0, cand)) => (cand, false, None),
        Some((_, cand)) => {
            let reason = match primary_v6_conflict {
                Some((iface, occ)) => {
                    format!("Shifted from {primary_v6} (overlaps {iface}: {occ})")
                }
                None => format!("Shifted from {primary_v6}"),
            };
            (cand, true, Some(reason))
        }
        None => {
            let reason = match primary_v6_conflict {
                Some((iface, occ)) => format!(
                    "All IPv6 overlay candidates conflicted; retained {primary_v6} (overlaps {iface}: {occ})"
                ),
                None => format!("All IPv6 overlay candidates conflicted; retained {primary_v6}"),
            };
            (primary_v6, false, Some(reason))
        }
    };

    // Select IPv4 prefix
    let v4_candidates: Vec<Ipv4Cidr> = tun
        .ipv4_overlay_candidates()
        .iter()
        .filter_map(|s| Ipv4Cidr::parse_cidr(s))
        .collect();
    let primary_v4 = v4_candidates
        .first()
        .copied()
        .unwrap_or_else(AddressSpacePlan::canonical_ipv4_cidr);
    let primary_v4_conflict = relevant_v4
        .iter()
        .find(|(_, occ)| primary_v4.overlaps(*occ))
        .copied();

    let mut chosen_v4: Option<(usize, Ipv4Cidr)> = None;
    for (idx, &cand) in v4_candidates.iter().enumerate() {
        if let Some((iface, occ)) = relevant_v4
            .iter()
            .find(|(_, occ)| cand.overlaps(*occ))
            .copied()
        {
            detected_conflicts.push(format!("{cand} skipped — overlaps {iface} ({occ})"));
        } else {
            chosen_v4 = Some((idx, cand));
            break;
        }
    }

    let (ipv4_prefix, ipv4_dns_server, ipv4_shifted, ipv4_shift_reason) = match chosen_v4 {
        Some((0, cand)) => (Some(cand), Some(cand.dns_server_ip()), false, None),
        Some((_, cand)) => {
            let reason = match primary_v4_conflict {
                Some((iface, occ)) => {
                    format!("Shifted from {primary_v4} (overlaps {iface}: {occ})")
                }
                None => format!("Shifted from {primary_v4}"),
            };
            (Some(cand), Some(cand.dns_server_ip()), true, Some(reason))
        }
        None => {
            let reason = match primary_v4_conflict {
                Some((iface, occ)) => format!(
                    "All IPv4 overlay candidates conflicted ({primary_v4} overlaps {iface}: {occ}); using IPv6-only overlay"
                ),
                None => {
                    "All IPv4 overlay candidates conflicted; using IPv6-only overlay".to_string()
                }
            };
            (None, None, true, Some(reason))
        }
    };

    let probe_source_summary = if occupied.probe_source_summary.is_empty() {
        HostProbeMetadata::build_summary(
            occupied.sysctl_routes_readable,
            occupied.host_handoff_routes_count,
        )
    } else {
        occupied.probe_source_summary.clone()
    };

    AddressSpacePlan {
        ipv6_prefix,
        ipv6_dns_server: ipv6_prefix.dns_server_ip(),
        ipv6_shifted,
        ipv6_shift_reason,
        ipv4_prefix,
        ipv4_dns_server,
        ipv4_shifted,
        ipv4_shift_reason,
        sysctl_routes_readable: occupied.sysctl_routes_readable,
        host_handoff_routes_count: occupied.host_handoff_routes_count,
        probe_source_summary,
        detected_conflicts,
    }
}

/// Sanitizes an interface token to a bounded single-line printable ASCII identifier.
fn sanitize_iface_token(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    for ch in raw.trim().chars() {
        if out.len() >= max_len {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | ':') {
            out.push(ch);
        }
    }
    if out.is_empty() {
        "route".to_string()
    } else {
        out
    }
}

fn is_shared_or_generic_iface(iface: &str) -> bool {
    iface == "route" || iface == "unknown" || iface == "lo" || iface == "lo0"
}

/// Serializes deduplicated non-ignored IPv4 and IPv6 host ranges into bounded
/// `"<iface>\t<cidr>\n"` lines for cross-process host-route handoff.
pub fn format_occupied_cidrs(occupied: &HostOccupiedRanges, settings: &VpnSettings) -> String {
    use std::collections::HashSet;
    use std::fmt::Write as _;

    let cfg = settings.addr_space();
    let max_bytes = cfg.max_handoff_cidrs_bytes();
    let max_lines = cfg.max_handoff_cidrs_lines();
    let max_iface_len = cfg.max_iface_name_len();

    if max_bytes == 0 || max_lines == 0 {
        return String::new();
    }

    let mut out = String::with_capacity(cfg.handoff_initial_capacity().min(max_bytes));
    let mut seen_v4: HashSet<(String, Ipv4Cidr)> = HashSet::new();
    let mut seen_v6: HashSet<(String, Ipv6Cidr)> = HashSet::new();
    let mut lines_written = 0usize;
    let mut line_buf = String::with_capacity(max_iface_len.saturating_add(64));

    for (raw_iface, cidr) in &occupied.ipv4 {
        if lines_written >= max_lines {
            return out;
        }
        if is_ignored_ipv4_occupied(*cidr) {
            continue;
        }
        let iface = sanitize_iface_token(raw_iface, max_iface_len);
        if !seen_v4.insert((iface.clone(), *cidr)) {
            continue;
        }
        line_buf.clear();
        let _ = writeln!(line_buf, "{iface}\t{cidr}");
        if out.len().saturating_add(line_buf.len()) > max_bytes {
            return out;
        }
        out.push_str(&line_buf);
        lines_written += 1;
    }

    for (raw_iface, cidr) in &occupied.ipv6 {
        if lines_written >= max_lines {
            return out;
        }
        if is_ignored_ipv6_occupied(*cidr) {
            continue;
        }
        let iface = sanitize_iface_token(raw_iface, max_iface_len);
        if !seen_v6.insert((iface.clone(), *cidr)) {
            continue;
        }
        line_buf.clear();
        let _ = writeln!(line_buf, "{iface}\t{cidr}");
        if out.len().saturating_add(line_buf.len()) > max_bytes {
            return out;
        }
        out.push_str(&line_buf);
        lines_written += 1;
    }

    out
}

/// Parses `"<iface>\t<cidr>"` lines safely into [`HostOccupiedRanges`], ignoring
/// malformed/empty/ignored lines and strictly enforcing byte and line caps.
pub fn parse_occupied_cidrs(raw: &str, settings: &VpnSettings) -> HostOccupiedRanges {
    use std::collections::HashSet;

    let cfg = settings.addr_space();
    let max_bytes = cfg.max_handoff_cidrs_bytes();
    let max_lines = cfg.max_handoff_cidrs_lines();
    let max_iface_len = cfg.max_iface_name_len();

    let mut out = HostOccupiedRanges::default();
    if raw.is_empty() || max_bytes == 0 || max_lines == 0 {
        out.probe_source_summary = HostProbeMetadata::build_summary(false, 0);
        return out;
    }

    let bounded = if raw.len() > max_bytes {
        let mut end = max_bytes;
        while end > 0 && !raw.is_char_boundary(end) {
            end -= 1;
        }
        // Avoid parsing a partially truncated trailing line (e.g. `/15` cut to `/1`).
        if raw.as_bytes().get(end) == Some(&b'\n') {
            &raw[..end]
        } else {
            match raw[..end].rfind('\n') {
                Some(nl) => &raw[..nl],
                None => "",
            }
        }
    } else {
        raw
    };

    let mut seen_v4: HashSet<(String, Ipv4Cidr)> = HashSet::new();
    let mut seen_v6: HashSet<(String, Ipv6Cidr)> = HashSet::new();

    for line in bounded.lines().take(max_lines) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((raw_iface, raw_cidr)) = trimmed.split_once('\t') else {
            continue;
        };
        if raw_iface.trim().is_empty() {
            continue;
        }
        let cidr_str = raw_cidr.trim();
        if cidr_str.is_empty() || cidr_str.chars().any(char::is_whitespace) {
            continue;
        }
        let iface = sanitize_iface_token(raw_iface, max_iface_len);
        if let Some(v4) = Ipv4Cidr::parse_cidr(cidr_str) {
            if !is_ignored_ipv4_occupied(v4) && seen_v4.insert((iface.clone(), v4)) {
                out.ipv4.push((iface, v4));
            }
        } else if let Some(v6) = Ipv6Cidr::parse_cidr(cidr_str)
            && !is_ignored_ipv6_occupied(v6)
            && seen_v6.insert((iface.clone(), v6))
        {
            out.ipv6.push((iface, v6));
        }
    }

    out.sysctl_routes_readable = false;
    out.host_handoff_routes_count = out.ipv4.len().saturating_add(out.ipv6.len());
    out.probe_source_summary =
        HostProbeMetadata::build_summary(false, out.host_handoff_routes_count);
    out
}

/// Merges `extra` host-handoff ranges into `base`, deduplicating and skipping any entry
/// whose interface carries `ignore_v4`/`ignore_v6` or whose host IP matches our own
/// candidate local IPs.
pub fn merge_occupied_ranges(
    base: &mut HostOccupiedRanges,
    extra: &HostOccupiedRanges,
    ignore_v4: &[Ipv4Addr],
    ignore_v6: &[Ipv6Addr],
) {
    use std::collections::HashSet;

    let mut ignored_ifaces: HashSet<String> = base.ignored_ifaces.iter().cloned().collect();
    for iface in &extra.ignored_ifaces {
        ignored_ifaces.insert(iface.clone());
    }

    if !ignore_v4.is_empty() {
        for (iface, cidr) in base.ipv4.iter().chain(extra.ipv4.iter()) {
            if cidr.prefix_len == 32
                && ignore_v4.contains(&cidr.network)
                && !is_shared_or_generic_iface(iface)
            {
                ignored_ifaces.insert(iface.clone());
            }
        }
    }
    if !ignore_v6.is_empty() {
        for (iface, cidr) in base.ipv6.iter().chain(extra.ipv6.iter()) {
            if cidr.prefix_len == 128
                && ignore_v6.contains(&cidr.network)
                && !is_shared_or_generic_iface(iface)
            {
                ignored_ifaces.insert(iface.clone());
            }
        }
    }

    let mut seen_base_v4: HashSet<(String, Ipv4Cidr)> = base.ipv4.iter().cloned().collect();
    let mut seen_base_v6: HashSet<(String, Ipv6Cidr)> = base.ipv6.iter().cloned().collect();
    let mut seen_extra_v4: HashSet<(String, Ipv4Cidr)> = HashSet::new();
    let mut seen_extra_v6: HashSet<(String, Ipv6Cidr)> = HashSet::new();
    let mut accepted_handoff = 0usize;

    for (iface, cidr) in &extra.ipv4 {
        if is_ignored_ipv4_occupied(*cidr) || ignored_ifaces.contains(iface) {
            continue;
        }
        if cidr.prefix_len == 32 && ignore_v4.contains(&cidr.network) {
            continue;
        }
        if seen_extra_v4.insert((iface.clone(), *cidr)) {
            accepted_handoff += 1;
            if seen_base_v4.insert((iface.clone(), *cidr)) {
                base.ipv4.push((iface.clone(), *cidr));
            }
        }
    }

    for (iface, cidr) in &extra.ipv6 {
        if is_ignored_ipv6_occupied(*cidr) || ignored_ifaces.contains(iface) {
            continue;
        }
        if cidr.prefix_len == 128 && ignore_v6.contains(&cidr.network) {
            continue;
        }
        if seen_extra_v6.insert((iface.clone(), *cidr)) {
            accepted_handoff += 1;
            if seen_base_v6.insert((iface.clone(), *cidr)) {
                base.ipv6.push((iface.clone(), *cidr));
            }
        }
    }

    if !ignored_ifaces.is_empty() {
        let mut sorted: Vec<String> = ignored_ifaces.into_iter().collect();
        sorted.sort();
        base.ignored_ifaces = sorted;
    }

    base.host_handoff_routes_count = base
        .host_handoff_routes_count
        .saturating_add(accepted_handoff);
    base.probe_source_summary = HostProbeMetadata::build_summary(
        base.sysctl_routes_readable,
        base.host_handoff_routes_count,
    );
}

/// Derives this node's candidate local IPv4 and IPv6 addresses across EVERY configured
/// overlay candidate prefix in `settings.tunnel()`.
///
/// Passing the resulting slices to [`probe_host_occupied_ranges`] ensures that reconnecting
/// or starting while our own `utun` interface is already up (on either canonical or shifted
/// prefixes) never triggers a self-conflict shift.
pub fn candidate_local_ips(
    node_id: &NodeId,
    settings: &VpnSettings,
) -> (Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
    let tun = settings.tunnel();
    let canonical_v6 = node_id.overlay_ipv6();
    let v4_ips: Vec<Ipv4Addr> = tun
        .ipv4_overlay_candidates()
        .iter()
        .filter_map(|s| Ipv4Cidr::parse_cidr(s))
        .map(|cidr| cidr.derive_host_ip(node_id, settings))
        .collect();
    let v6_ips: Vec<Ipv6Addr> = tun
        .ipv6_overlay_candidates()
        .iter()
        .filter_map(|s| Ipv6Cidr::parse_cidr(s))
        .map(|cidr| cidr.map_canonical_ipv6(canonical_v6))
        .collect();
    (v4_ips, v6_ips)
}

/// Pure helper that excludes every interface carrying any address in `ignore_v4` or `ignore_v6`
/// and produces deduplicated [`HostOccupiedRanges`].
#[cfg(test)]
pub(crate) fn filter_occupied_interfaces(
    v4_entries: &[(String, Ipv4Addr, u8)],
    v6_entries: &[(String, Ipv6Addr, u8)],
    ignore_v4: &[Ipv4Addr],
    ignore_v6: &[Ipv6Addr],
) -> HostOccupiedRanges {
    use std::collections::HashSet;

    let mut ignored_ifaces: HashSet<&str> = HashSet::new();
    if !ignore_v4.is_empty() {
        for (name, ip, _) in v4_entries {
            if ignore_v4.contains(ip) {
                ignored_ifaces.insert(name.as_str());
            }
        }
    }
    if !ignore_v6.is_empty() {
        for (name, ip, _) in v6_entries {
            if ignore_v6.contains(ip) {
                ignored_ifaces.insert(name.as_str());
            }
        }
    }

    let mut out = HostOccupiedRanges::default();
    let mut seen_v4: HashSet<(String, Ipv4Cidr)> = HashSet::new();
    let mut seen_v6: HashSet<(String, Ipv6Cidr)> = HashSet::new();

    for (name, ip, prefix_len) in v4_entries {
        if ignored_ifaces.contains(name.as_str()) {
            continue;
        }
        if let Some(cidr) = Ipv4Cidr::new(*ip, *prefix_len)
            && seen_v4.insert((name.clone(), cidr))
        {
            out.ipv4.push((name.clone(), cidr));
        }
    }
    for (name, ip, prefix_len) in v6_entries {
        if ignored_ifaces.contains(name.as_str()) {
            continue;
        }
        if let Some(cidr) = Ipv6Cidr::new(*ip, *prefix_len)
            && seen_v6.insert((name.clone(), cidr))
        {
            out.ipv6.push((name.clone(), cidr));
        }
    }
    out
}

/// Inspects live host UP interfaces (and macOS kernel routing table) for occupied IPv4/IPv6 ranges,
/// skipping any interface carrying an address in `ignore_v4` or `ignore_v6` (e.g. our own tunnel
/// interface across all candidate prefixes).
pub fn probe_host_occupied_ranges(
    ignore_v4: &[Ipv4Addr],
    ignore_v6: &[Ipv6Addr],
    settings: &VpnSettings,
) -> HostOccupiedRanges {
    #[cfg(unix)]
    {
        unix_probe::probe_host_occupied_ranges_unix(ignore_v4, ignore_v6, settings)
    }
    #[cfg(windows)]
    {
        windows_probe::probe_host_occupied_ranges_windows(ignore_v4, ignore_v6, settings)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (ignore_v4, ignore_v6, settings);
        HostOccupiedRanges::default()
    }
}

/// Pure-Rust aggregation helper for Windows IP Helper unicast + route table rows.
/// Kept cross-platform so filtering, deduplication, and self-interface exclusion
/// are verified by unit tests on all hosts.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WindowsRouteEntry {
    pub iface_name: String,
    pub iface_luid: u64,
    pub is_loopback: bool,
    pub prefix_len: u8,
    pub v4: Option<Ipv4Addr>,
    pub v6: Option<Ipv6Addr>,
}

#[allow(dead_code)]
pub(crate) fn collect_windows_occupied_ranges(
    unicast_rows: &[WindowsRouteEntry],
    route_rows: &[WindowsRouteEntry],
    routes_readable: bool,
    ignore_v4: &[Ipv4Addr],
    ignore_v6: &[Ipv6Addr],
    settings: &VpnSettings,
) -> HostOccupiedRanges {
    use std::collections::HashSet;

    let max_ifaddrs = settings.limits().max_ifaddrs_walk();
    let max_routes = settings.limits().max_route_entries();

    let mut ignored_luids: HashSet<u64> = HashSet::new();
    let mut ignored_ifaces: HashSet<String> = HashSet::new();
    if !ignore_v4.is_empty() || !ignore_v6.is_empty() {
        for row in unicast_rows.iter().take(max_ifaddrs) {
            let hit_v4 = row.v4.is_some_and(|ip| ignore_v4.contains(&ip));
            let hit_v6 = row.v6.is_some_and(|ip| ignore_v6.contains(&ip));
            if hit_v4 || hit_v6 {
                ignored_luids.insert(row.iface_luid);
                ignored_ifaces.insert(row.iface_name.clone());
            }
        }
    }

    let mut out = HostOccupiedRanges::default();
    let mut seen_v4: HashSet<(String, Ipv4Cidr)> = HashSet::new();
    let mut seen_v6: HashSet<(String, Ipv6Cidr)> = HashSet::new();

    for row in unicast_rows.iter().take(max_ifaddrs) {
        if ignored_luids.contains(&row.iface_luid) || ignored_ifaces.contains(&row.iface_name) {
            continue;
        }
        if let Some(ip4) = row.v4
            && let Some(cidr) = Ipv4Cidr::new(ip4, row.prefix_len)
            && seen_v4.insert((row.iface_name.clone(), cidr))
        {
            out.ipv4.push((row.iface_name.clone(), cidr));
        }
        if let Some(ip6) = row.v6
            && let Some(cidr) = Ipv6Cidr::new(ip6, row.prefix_len)
            && seen_v6.insert((row.iface_name.clone(), cidr))
        {
            out.ipv6.push((row.iface_name.clone(), cidr));
        }
    }

    for row in route_rows.iter().take(max_routes) {
        if row.is_loopback
            || row.prefix_len == 0
            || ignored_luids.contains(&row.iface_luid)
            || ignored_ifaces.contains(&row.iface_name)
        {
            continue;
        }
        if let Some(ip4) = row.v4 {
            if ip4.is_loopback() || ip4.is_multicast() || ip4.is_unspecified() {
                continue;
            }
            if row.prefix_len == 32 && ignore_v4.contains(&ip4) {
                continue;
            }
            if let Some(cidr) = Ipv4Cidr::new(ip4, row.prefix_len)
                && seen_v4.insert((row.iface_name.clone(), cidr))
            {
                out.ipv4.push((row.iface_name.clone(), cidr));
            }
        }
        if let Some(ip6) = row.v6 {
            if ip6.is_loopback()
                || ip6.is_multicast()
                || ip6.is_unspecified()
                || (ip6.segments()[0] & 0xffc0) == 0xfe80
            {
                continue;
            }
            if row.prefix_len == 128 && ignore_v6.contains(&ip6) {
                continue;
            }
            if let Some(cidr) = Ipv6Cidr::new(ip6, row.prefix_len)
                && seen_v6.insert((row.iface_name.clone(), cidr))
            {
                out.ipv6.push((row.iface_name.clone(), cidr));
            }
        }
    }

    let mut sorted_ignored: Vec<String> = ignored_ifaces.into_iter().collect();
    sorted_ignored.sort();
    out.ignored_ifaces = sorted_ignored;
    out.sysctl_routes_readable = routes_readable;
    out.host_handoff_routes_count = 0;
    out.probe_source_summary = HostProbeMetadata::build_summary(routes_readable, 0);
    out
}

#[cfg(windows)]
mod windows_probe {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceLuidToNameW, FreeMibTable, GetIpForwardTable2, GetUnicastIpAddressTable,
        MIB_IPFORWARD_TABLE2, MIB_UNICASTIPADDRESS_TABLE,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_INET};

    use super::{HostOccupiedRanges, WindowsRouteEntry, collect_windows_occupied_ranges};
    use crate::settings::VpnSettings;

    fn luid_to_name(luid: &NET_LUID_LH) -> String {
        let mut buf = [0u16; 257];
        let err = unsafe { ConvertInterfaceLuidToNameW(luid, buf.as_mut_ptr(), buf.len()) };
        if err == NO_ERROR {
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            let name = String::from_utf16_lossy(&buf[..len]);
            if !name.is_empty() {
                return name;
            }
        }
        format!("luid-{}", unsafe { luid.Value })
    }

    fn decode_sockaddr_inet(sa: &SOCKADDR_INET) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
        let family = unsafe { sa.si_family };
        if family == AF_INET {
            let s_addr = unsafe { sa.Ipv4.sin_addr.S_un.S_addr };
            (Some(Ipv4Addr::from(u32::from_be(s_addr))), None)
        } else if family == AF_INET6 {
            let bytes = unsafe { sa.Ipv6.sin6_addr.u.Byte };
            (None, Some(Ipv6Addr::from(bytes)))
        } else {
            (None, None)
        }
    }

    pub(super) fn probe_host_occupied_ranges_windows(
        ignore_v4: &[Ipv4Addr],
        ignore_v6: &[Ipv6Addr],
        settings: &VpnSettings,
    ) -> HostOccupiedRanges {
        let max_ifaddrs = settings.limits().max_ifaddrs_walk();
        let max_routes = settings.limits().max_route_entries();

        let mut unicast_rows = Vec::new();
        let mut unicast_ptr: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
        if unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut unicast_ptr) } == NO_ERROR
            && !unicast_ptr.is_null()
        {
            let count = (unsafe { (*unicast_ptr).NumEntries } as usize).min(max_ifaddrs);
            let rows = unsafe { std::slice::from_raw_parts((*unicast_ptr).Table.as_ptr(), count) };
            for row in rows {
                let (v4, v6) = decode_sockaddr_inet(&row.Address);
                if v4.is_none() && v6.is_none() {
                    continue;
                }
                unicast_rows.push(WindowsRouteEntry {
                    iface_name: luid_to_name(&row.InterfaceLuid),
                    iface_luid: unsafe { row.InterfaceLuid.Value },
                    is_loopback: false,
                    prefix_len: row.OnLinkPrefixLength,
                    v4,
                    v6,
                });
            }
            unsafe { FreeMibTable(unicast_ptr.cast()) };
        }

        let mut route_rows = Vec::new();
        let mut fwd_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        let routes_readable = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut fwd_ptr) } == NO_ERROR
            && !fwd_ptr.is_null();
        if routes_readable {
            let count = (unsafe { (*fwd_ptr).NumEntries } as usize).min(max_routes);
            let rows = unsafe { std::slice::from_raw_parts((*fwd_ptr).Table.as_ptr(), count) };
            for row in rows {
                let (v4, v6) = decode_sockaddr_inet(&row.DestinationPrefix.Prefix);
                if v4.is_none() && v6.is_none() {
                    continue;
                }
                route_rows.push(WindowsRouteEntry {
                    iface_name: luid_to_name(&row.InterfaceLuid),
                    iface_luid: unsafe { row.InterfaceLuid.Value },
                    is_loopback: row.Loopback,
                    prefix_len: row.DestinationPrefix.PrefixLength,
                    v4,
                    v6,
                });
            }
            unsafe { FreeMibTable(fwd_ptr.cast()) };
        }

        collect_windows_occupied_ranges(
            &unicast_rows,
            &route_rows,
            routes_readable,
            ignore_v4,
            ignore_v6,
            settings,
        )
    }
}

#[cfg(unix)]
mod unix_probe {
    use std::collections::HashSet;
    use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::{HostOccupiedRanges, HostProbeMetadata, Ipv4Cidr, Ipv6Cidr};
    use crate::settings::VpnSettings;

    const IFF_UP: u32 = 0x1;
    const AF_UNSPEC: u8 = 0;
    const AF_INET: u8 = 2;

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    pub(super) const AF_INET6: u8 = 30;
    #[cfg(target_os = "linux")]
    pub(super) const AF_INET6: u8 = 10;
    #[cfg(target_os = "freebsd")]
    pub(super) const AF_INET6: u8 = 28;
    #[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
    pub(super) const AF_INET6: u8 = 24;
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    pub(super) const AF_INET6: u8 = 10;

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    #[repr(C)]
    struct SockAddr {
        sa_len: u8,
        sa_family: u8,
        sa_data: [u8; 14],
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    #[repr(C)]
    struct SockAddr {
        sa_family: u16,
        sa_data: [u8; 14],
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    #[repr(C)]
    struct SockAddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: [u8; 4],
        sin_zero: [u8; 8],
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    #[repr(C)]
    struct SockAddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    #[repr(C)]
    struct IfAddrs {
        ifa_next: *mut IfAddrs,
        ifa_name: *const c_char,
        ifa_flags: c_uint,
        ifa_addr: *const SockAddr,
        ifa_netmask: *const SockAddr,
        ifa_dstaddr: *const SockAddr,
        ifa_data: *mut c_void,
    }

    unsafe extern "C" {
        fn getifaddrs(ifap: *mut *mut IfAddrs) -> c_int;
        fn freeifaddrs(ifa: *mut IfAddrs);
    }

    struct IfAddrsGuard(*mut IfAddrs);

    impl Drop for IfAddrsGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { freeifaddrs(self.0) };
            }
        }
    }

    /// Decodes an IPv4 address or BSD-truncated IPv4 netmask from a bounded `sockaddr` byte slice.
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    pub(super) fn decode_ipv4_from_sockaddr(sa: &[u8]) -> Ipv4Addr {
        let mut octets = [0u8; 4];
        if sa.len() > 4 {
            let copy_len = (sa.len() - 4).min(4);
            octets[..copy_len].copy_from_slice(&sa[4..4 + copy_len]);
        }
        Ipv4Addr::from(octets)
    }

    /// Decodes an IPv6 address or BSD-truncated IPv6 netmask from a bounded `sockaddr` byte slice.
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    pub(super) fn decode_ipv6_from_sockaddr(sa: &[u8], clear_kame_scope: bool) -> Ipv6Addr {
        let mut octets = [0u8; 16];
        if sa.len() > 8 {
            let copy_len = (sa.len() - 8).min(16);
            octets[..copy_len].copy_from_slice(&sa[8..8 + copy_len]);
        }
        // Clear KAME embedded interface scope ID in link-local addresses on BSD/macOS.
        if clear_kame_scope && octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80 {
            octets[2] = 0;
            octets[3] = 0;
        }
        Ipv6Addr::from(octets)
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    pub(super) fn decode_bsd_ipv4_addr(sa: &[u8]) -> Option<Ipv4Addr> {
        if sa.len() < 2 || sa[1] != AF_INET {
            return None;
        }
        Some(decode_ipv4_from_sockaddr(sa))
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    pub(super) fn decode_bsd_ipv4_netmask(sa: &[u8]) -> Option<Ipv4Addr> {
        let family = if sa.len() >= 2 { sa[1] } else { AF_UNSPEC };
        if family != AF_INET && family != AF_UNSPEC {
            return None;
        }
        Some(decode_ipv4_from_sockaddr(sa))
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    pub(super) fn decode_bsd_ipv6_addr(sa: &[u8]) -> Option<Ipv6Addr> {
        if sa.len() < 2 || sa[1] != AF_INET6 {
            return None;
        }
        Some(decode_ipv6_from_sockaddr(sa, true))
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    pub(super) fn decode_bsd_ipv6_netmask(sa: &[u8]) -> Option<Ipv6Addr> {
        let family = if sa.len() >= 2 { sa[1] } else { AF_UNSPEC };
        if family != AF_INET6 && family != AF_UNSPEC {
            return None;
        }
        Some(decode_ipv6_from_sockaddr(sa, false))
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    unsafe fn bsd_sockaddr_bytes<'a>(sa: *const SockAddr) -> Option<&'a [u8]> {
        if sa.is_null() {
            return None;
        }
        // Read `sa_len` byte-wise (align 1) first and clamp the slice strictly to `sa_len`
        // so BSD-truncated `ifa_netmask` sockaddrs never trigger OOB or unaligned reads.
        let ptr = sa.cast::<u8>();
        let sa_len = usize::from(unsafe { *ptr });
        Some(unsafe { std::slice::from_raw_parts(ptr, sa_len) })
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    unsafe fn read_ipv4_addr(sa: *const SockAddr) -> Option<Ipv4Addr> {
        let slice = unsafe { bsd_sockaddr_bytes(sa) }?;
        decode_bsd_ipv4_addr(slice)
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    unsafe fn read_ipv4_netmask(sa: *const SockAddr) -> Option<Ipv4Addr> {
        let slice = unsafe { bsd_sockaddr_bytes(sa) }?;
        decode_bsd_ipv4_netmask(slice)
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    unsafe fn read_ipv6_addr(sa: *const SockAddr) -> Option<Ipv6Addr> {
        let slice = unsafe { bsd_sockaddr_bytes(sa) }?;
        decode_bsd_ipv6_addr(slice)
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    unsafe fn read_ipv6_netmask(sa: *const SockAddr) -> Option<Ipv6Addr> {
        let slice = unsafe { bsd_sockaddr_bytes(sa) }?;
        decode_bsd_ipv6_netmask(slice)
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    unsafe fn sockaddr_family(sa: *const SockAddr) -> u16 {
        unsafe { std::ptr::read_unaligned(sa).sa_family }
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    unsafe fn read_ipv4_addr(sa: *const SockAddr) -> Option<Ipv4Addr> {
        if sa.is_null() || unsafe { sockaddr_family(sa) } != u16::from(AF_INET) {
            return None;
        }
        let sin = unsafe { std::ptr::read_unaligned(sa.cast::<SockAddrIn>()) };
        Some(Ipv4Addr::from(sin.sin_addr))
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    unsafe fn read_ipv4_netmask(sa: *const SockAddr) -> Option<Ipv4Addr> {
        if sa.is_null() {
            return None;
        }
        let fam = unsafe { sockaddr_family(sa) };
        if fam != u16::from(AF_INET) && fam != u16::from(AF_UNSPEC) {
            return None;
        }
        let sin = unsafe { std::ptr::read_unaligned(sa.cast::<SockAddrIn>()) };
        Some(Ipv4Addr::from(sin.sin_addr))
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    unsafe fn read_ipv6_addr(sa: *const SockAddr) -> Option<Ipv6Addr> {
        if sa.is_null() || unsafe { sockaddr_family(sa) } != u16::from(AF_INET6) {
            return None;
        }
        let sin6 = unsafe { std::ptr::read_unaligned(sa.cast::<SockAddrIn6>()) };
        Some(Ipv6Addr::from(sin6.sin6_addr))
    }

    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    unsafe fn read_ipv6_netmask(sa: *const SockAddr) -> Option<Ipv6Addr> {
        if sa.is_null() {
            return None;
        }
        let fam = unsafe { sockaddr_family(sa) };
        if fam != u16::from(AF_INET6) && fam != u16::from(AF_UNSPEC) {
            return None;
        }
        let sin6 = unsafe { std::ptr::read_unaligned(sa.cast::<SockAddrIn6>()) };
        Some(Ipv6Addr::from(sin6.sin6_addr))
    }

    fn iface_name_str(ptr: *const c_char) -> String {
        if ptr.is_null() {
            return "unknown".to_string();
        }
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned()
    }

    pub(super) fn probe_host_occupied_ranges_unix(
        ignore_v4: &[Ipv4Addr],
        ignore_v6: &[Ipv6Addr],
        settings: &VpnSettings,
    ) -> HostOccupiedRanges {
        let max_walk = settings.limits().max_ifaddrs_walk();
        let mut out = HostOccupiedRanges::default();
        let mut ignored_ifaces: HashSet<String> = HashSet::new();
        let mut seen_v4: HashSet<(String, Ipv4Cidr)> = HashSet::new();
        let mut seen_v6: HashSet<(String, Ipv6Cidr)> = HashSet::new();

        let mut head: *mut IfAddrs = std::ptr::null_mut();
        if unsafe { getifaddrs(&mut head) } == 0 && !head.is_null() {
            let _guard = IfAddrsGuard(head);

            // Pass 1: Identify interfaces carrying any of our candidate tunnel addresses so we skip them.
            if !ignore_v4.is_empty() || !ignore_v6.is_empty() {
                let mut cur = head;
                let mut steps = 0usize;
                while !cur.is_null() && steps < max_walk {
                    let ifa = unsafe { &*cur };
                    if (ifa.ifa_flags & IFF_UP) != 0 && !ifa.ifa_addr.is_null() {
                        let matched_v4 = !ignore_v4.is_empty()
                            && unsafe { read_ipv4_addr(ifa.ifa_addr) }
                                .is_some_and(|ip| ignore_v4.contains(&ip));
                        let matched_v6 = !ignore_v6.is_empty()
                            && unsafe { read_ipv6_addr(ifa.ifa_addr) }
                                .is_some_and(|ip| ignore_v6.contains(&ip));
                        if matched_v4 || matched_v6 {
                            ignored_ifaces.insert(iface_name_str(ifa.ifa_name));
                        }
                    }
                    cur = ifa.ifa_next;
                    steps += 1;
                }
            }

            // Pass 2: Collect all UP non-ignored interface CIDRs.
            let mut cur = head;
            let mut steps = 0usize;
            while !cur.is_null() && steps < max_walk {
                let ifa = unsafe { &*cur };
                if (ifa.ifa_flags & IFF_UP) != 0 && !ifa.ifa_addr.is_null() {
                    let name = iface_name_str(ifa.ifa_name);
                    if !ignored_ifaces.contains(&name) {
                        if let Some(ip4) = unsafe { read_ipv4_addr(ifa.ifa_addr) } {
                            let prefix_len = unsafe { read_ipv4_netmask(ifa.ifa_netmask) }
                                .map(|m| m.to_bits().leading_ones() as u8)
                                .unwrap_or(32);
                            if let Some(cidr) = Ipv4Cidr::new(ip4, prefix_len)
                                && seen_v4.insert((name.clone(), cidr))
                            {
                                out.ipv4.push((name, cidr));
                            }
                        } else if let Some(ip6) = unsafe { read_ipv6_addr(ifa.ifa_addr) } {
                            let prefix_len = unsafe { read_ipv6_netmask(ifa.ifa_netmask) }
                                .map(|m| m.to_bits().leading_ones() as u8)
                                .unwrap_or(128);
                            if let Some(cidr) = Ipv6Cidr::new(ip6, prefix_len)
                                && seen_v6.insert((name.clone(), cidr))
                            {
                                out.ipv6.push((name, cidr));
                            }
                        }
                    }
                }
                cur = ifa.ifa_next;
                steps += 1;
            }
        }

        #[cfg(any(target_os = "macos", target_os = "freebsd"))]
        let sysctl_ok = macos_routes::append_macos_kernel_routes(
            &ignored_ifaces,
            ignore_v4,
            ignore_v6,
            &mut seen_v4,
            &mut seen_v6,
            &mut out,
            settings,
        );
        #[cfg(target_os = "linux")]
        let sysctl_ok = linux_routes::append_linux_kernel_routes(
            &ignored_ifaces,
            ignore_v4,
            ignore_v6,
            &mut seen_v4,
            &mut seen_v6,
            &mut out,
            settings,
        );
        #[cfg(not(any(target_os = "macos", target_os = "freebsd", target_os = "linux")))]
        let sysctl_ok = false;

        let mut sorted_ignored: Vec<String> = ignored_ifaces.into_iter().collect();
        sorted_ignored.sort();
        out.ignored_ifaces = sorted_ignored;
        out.sysctl_routes_readable = sysctl_ok;
        out.host_handoff_routes_count = 0;
        out.probe_source_summary = HostProbeMetadata::build_summary(sysctl_ok, 0);

        out
    }

    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    mod macos_routes {
        use std::collections::HashSet;
        use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
        use std::io;

        use std::net::{Ipv4Addr, Ipv6Addr};

        use log::{debug, warn};

        use super::{AF_INET, AF_INET6, decode_ipv4_from_sockaddr, decode_ipv6_from_sockaddr};
        use crate::addr_space::{HostOccupiedRanges, Ipv4Cidr, Ipv6Cidr};
        use crate::settings::VpnSettings;

        const CTL_NET: c_int = 4;
        const PF_ROUTE: c_int = 17;
        const NET_RT_DUMP: c_int = 1;
        const RTM_VERSION: u8 = 5;
        const RTF_UP: i32 = 0x1;
        const RTF_HOST: i32 = 0x4;
        const RTF_REJECT: i32 = 0x8;
        const RTF_BLACKHOLE: i32 = 0x1000;
        const IF_NAMESIZE: usize = 16;
        const EPERM: i32 = 1;
        const ENOMEM: i32 = 12;

        // Verified against macOS SDK <net/route.h>: sizeof(struct rt_msghdr) == 92.
        #[cfg(target_os = "macos")]
        const RT_MSGHDR_LEN: usize = 92;
        // FreeBSD <net/route.h>: 32-byte fixed prefix + u_long rtm_inits + 14 u_long rt_metrics
        // (152 bytes on 64-bit FreeBSD, 92 bytes on 32-bit FreeBSD).
        #[cfg(target_os = "freebsd")]
        const RT_MSGHDR_LEN: usize = 32 + 15 * std::mem::size_of::<std::ffi::c_ulong>();

        unsafe extern "C" {
            fn sysctl(
                name: *const c_int,
                namelen: c_uint,
                oldp: *mut c_void,
                oldlenp: *mut usize,
                newp: *const c_void,
                newlen: usize,
            ) -> c_int;
            fn if_indextoname(ifindex: c_uint, ifname: *mut c_char) -> *mut c_char;
        }

        fn iface_name_from_index(idx: u16) -> String {
            if idx == 0 {
                return "route".to_string();
            }
            let mut buf = [0 as c_char; IF_NAMESIZE + 1];
            let res = unsafe { if_indextoname(u32::from(idx), buf.as_mut_ptr()) };
            if res.is_null() {
                format!("if{idx}")
            } else {
                unsafe { CStr::from_ptr(buf.as_ptr()) }
                    .to_string_lossy()
                    .into_owned()
            }
        }

        #[cfg(target_os = "macos")]
        fn roundup_bsd(sa_len: usize) -> usize {
            if sa_len == 0 { 4 } else { (sa_len + 3) & !3 }
        }

        #[cfg(target_os = "freebsd")]
        fn roundup_bsd(sa_len: usize) -> usize {
            let align = std::mem::size_of::<std::ffi::c_long>();
            if sa_len == 0 {
                align
            } else {
                (sa_len + align - 1) & !(align - 1)
            }
        }

        pub(super) fn append_macos_kernel_routes(
            ignored_ifaces: &HashSet<String>,
            ignore_v4: &[Ipv4Addr],
            ignore_v6: &[Ipv6Addr],
            seen_v4: &mut HashSet<(String, Ipv4Cidr)>,
            seen_v6: &mut HashSet<(String, Ipv6Cidr)>,
            out: &mut HostOccupiedRanges,
            settings: &VpnSettings,
        ) -> bool {
            let lim = settings.limits();
            let max_route_buf_bytes = lim.max_route_buf_bytes();
            let max_route_entries = lim.max_route_entries();
            let growth_slack = lim.route_buf_growth_slack();
            let max_retries = lim.max_route_sysctl_retries().max(1);

            let mib: [c_int; 6] = [CTL_NET, PF_ROUTE, 0, 0, NET_RT_DUMP, 0];
            let mut fetched: Option<(Vec<u8>, usize)> = None;

            for attempt in 0..max_retries {
                let mut needed: usize = 0;
                let rc = unsafe {
                    sysctl(
                        mib.as_ptr(),
                        mib.len() as c_uint,
                        std::ptr::null_mut(),
                        &mut needed,
                        std::ptr::null(),
                        0,
                    )
                };
                if rc != 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(EPERM) {
                        debug!("sysctl(NET_RT_DUMP) size query denied (EPERM/sandbox): {err}");
                    } else {
                        warn!("sysctl(NET_RT_DUMP) size query failed: {err}");
                    }
                    return false;
                }
                if needed == 0 || needed > max_route_buf_bytes {
                    return false;
                }

                let slack = growth_slack.saturating_mul(attempt + 1);
                let alloc_len = needed.saturating_add(slack).min(max_route_buf_bytes);
                let mut buf = vec![0u8; alloc_len];
                let mut actual_len = buf.len();
                let rc = unsafe {
                    sysctl(
                        mib.as_ptr(),
                        mib.len() as c_uint,
                        buf.as_mut_ptr().cast::<c_void>(),
                        &mut actual_len,
                        std::ptr::null(),
                        0,
                    )
                };
                if rc == 0 {
                    if actual_len > 0 {
                        fetched = Some((buf, actual_len));
                    }
                    break;
                }

                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(ENOMEM) && attempt + 1 < max_retries {
                    debug!(
                        "sysctl(NET_RT_DUMP) returned ENOMEM on attempt {}, retrying",
                        attempt + 1
                    );
                    continue;
                }
                if err.raw_os_error() == Some(EPERM) {
                    debug!("sysctl(NET_RT_DUMP) fetch denied (EPERM/sandbox): {err}");
                } else {
                    warn!(
                        "sysctl(NET_RT_DUMP) fetch failed after {} attempt(s): {err}",
                        attempt + 1
                    );
                }
                return false;
            }

            let Some((buf, actual_len)) = fetched else {
                return false;
            };
            let data = &buf[..actual_len.min(buf.len())];

            let mut offset = 0usize;
            let mut entries = 0usize;
            while offset + RT_MSGHDR_LEN <= data.len() && entries < max_route_entries {
                entries += 1;
                let hdr = &data[offset..offset + RT_MSGHDR_LEN];
                let msglen = usize::from(u16::from_ne_bytes([hdr[0], hdr[1]]));
                let version = hdr[2];
                let if_index = u16::from_ne_bytes([hdr[4], hdr[5]]);
                let flags = i32::from_ne_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
                let addrs = i32::from_ne_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);

                if msglen < RT_MSGHDR_LEN || offset + msglen > data.len() {
                    break;
                }
                let msg_end = offset + msglen;
                let next_offset = msg_end;

                if version != RTM_VERSION
                    || (flags & RTF_UP) == 0
                    || (flags & (RTF_REJECT | RTF_BLACKHOLE)) != 0
                {
                    offset = next_offset;
                    continue;
                }

                let iface_name = iface_name_from_index(if_index);
                if ignored_ifaces.contains(&iface_name) {
                    offset = next_offset;
                    continue;
                }

                let mut pos = offset + RT_MSGHDR_LEN;
                let mut dst: Option<(u8, &[u8])> = None;
                let mut netmask: Option<&[u8]> = None;

                // Walk RTAX_DST (0), RTAX_GATEWAY (1), RTAX_NETMASK (2) in bit order.
                for bit_idx in 0..=2 {
                    if (addrs & (1 << bit_idx)) == 0 {
                        continue;
                    }
                    if pos >= msg_end {
                        break;
                    }
                    let sa_len = usize::from(data[pos]);
                    let sa_family = if sa_len >= 2 && pos + 1 < msg_end {
                        data[pos + 1]
                    } else {
                        0
                    };
                    let sa_end = pos.saturating_add(sa_len).min(msg_end);
                    let sa_slice = &data[pos..sa_end];
                    match bit_idx {
                        0 => dst = Some((sa_family, sa_slice)),
                        2 => netmask = Some(sa_slice),
                        _ => {}
                    }
                    pos = pos.saturating_add(roundup_bsd(sa_len));
                }

                if let Some((family, dst_sa)) = dst {
                    match family {
                        AF_INET => {
                            let ip4 = decode_ipv4_from_sockaddr(dst_sa);
                            let prefix_len = if (flags & RTF_HOST) != 0 {
                                32
                            } else if let Some(nm) = netmask {
                                if nm.is_empty() {
                                    0
                                } else {
                                    decode_ipv4_from_sockaddr(nm).to_bits().leading_ones() as u8
                                }
                            } else {
                                32
                            };
                            if prefix_len == 32 && ignore_v4.contains(&ip4) {
                                offset = next_offset;
                                continue;
                            }
                            if let Some(cidr) = Ipv4Cidr::new(ip4, prefix_len)
                                && seen_v4.insert((iface_name.clone(), cidr))
                            {
                                out.ipv4.push((iface_name, cidr));
                            }
                        }
                        AF_INET6 => {
                            let ip6 = decode_ipv6_from_sockaddr(dst_sa, true);
                            let prefix_len = if (flags & RTF_HOST) != 0 {
                                128
                            } else if let Some(nm) = netmask {
                                if nm.is_empty() {
                                    0
                                } else {
                                    decode_ipv6_from_sockaddr(nm, false)
                                        .to_bits()
                                        .leading_ones() as u8
                                }
                            } else {
                                128
                            };
                            if prefix_len == 128 && ignore_v6.contains(&ip6) {
                                offset = next_offset;
                                continue;
                            }
                            if let Some(cidr) = Ipv6Cidr::new(ip6, prefix_len)
                                && seen_v6.insert((iface_name.clone(), cidr))
                            {
                                out.ipv6.push((iface_name, cidr));
                            }
                        }
                        _ => {}
                    }
                }

                offset = next_offset;
            }
            true
        }
    }

    #[cfg(any(target_os = "linux", test))]
    pub(super) struct LinuxRouteAccum<'a> {
        pub ignored_ifaces: &'a HashSet<String>,
        pub ignore_v4: &'a [Ipv4Addr],
        pub ignore_v6: &'a [Ipv6Addr],
        pub seen_v4: &'a mut HashSet<(String, Ipv4Cidr)>,
        pub seen_v6: &'a mut HashSet<(String, Ipv6Cidr)>,
        pub out: &'a mut HostOccupiedRanges,
        pub entries: usize,
        pub max_route_entries: usize,
    }

    /// Cross-platform pure parser for Linux `NETLINK_ROUTE` `RTM_NEWROUTE` dump buffers.
    ///
    /// Returns `(reached_done, saw_error)`.
    #[cfg(any(target_os = "linux", test))]
    pub(super) fn parse_linux_netlink_route_buffer<F>(
        data: &[u8],
        acc: &mut LinuxRouteAccum<'_>,
        mut resolve_iface: F,
    ) -> (bool, bool)
    where
        F: FnMut(u32) -> String,
    {
        const NLMSG_HDR_LEN: usize = 16;
        const RTMSG_LEN: usize = 12;
        const RTA_HDR_LEN: usize = 4;
        const NLMSG_NOOP: u16 = 1;
        const NLMSG_ERROR: u16 = 2;
        const NLMSG_DONE: u16 = 3;
        const RTM_NEWROUTE: u16 = 24;
        const RTN_UNICAST: u8 = 1;
        const RTA_DST: u16 = 1;
        const RTA_OIF: u16 = 4;
        const LINUX_AF_INET: u8 = 2;
        const LINUX_AF_INET6: u8 = 10;

        fn nlmsg_align(len: usize) -> usize {
            (len + 3) & !3
        }

        let mut offset = 0usize;
        while offset + NLMSG_HDR_LEN <= data.len() {
            let nlmsg_len = u32::from_ne_bytes([
                data[offset],
                data[offset + 1],
                data[offset + 2],
                data[offset + 3],
            ]) as usize;
            let nlmsg_type = u16::from_ne_bytes([data[offset + 4], data[offset + 5]]);

            if nlmsg_len < NLMSG_HDR_LEN || offset + nlmsg_len > data.len() {
                break;
            }
            let msg_end = offset + nlmsg_len;
            let next_offset = offset.saturating_add(nlmsg_align(nlmsg_len));

            match nlmsg_type {
                NLMSG_DONE => return (true, false),
                NLMSG_ERROR => {
                    if msg_end >= offset + NLMSG_HDR_LEN + 4 {
                        let code = i32::from_ne_bytes([
                            data[offset + NLMSG_HDR_LEN],
                            data[offset + NLMSG_HDR_LEN + 1],
                            data[offset + NLMSG_HDR_LEN + 2],
                            data[offset + NLMSG_HDR_LEN + 3],
                        ]);
                        if code != 0 {
                            return (true, true);
                        }
                    }
                    offset = next_offset;
                    continue;
                }
                NLMSG_NOOP => {
                    offset = next_offset;
                    continue;
                }
                RTM_NEWROUTE => {}
                _ => {
                    offset = next_offset;
                    continue;
                }
            }

            if acc.entries >= acc.max_route_entries {
                return (true, false);
            }
            acc.entries += 1;

            let rt_off = offset + NLMSG_HDR_LEN;
            if rt_off + RTMSG_LEN > msg_end {
                offset = next_offset;
                continue;
            }

            let rtm_family = data[rt_off];
            let rtm_dst_len = data[rt_off + 1];
            let rtm_type = data[rt_off + 6];

            // Keep only active unicast routes with an explicit non-default prefix.
            if rtm_type != RTN_UNICAST || rtm_dst_len == 0 {
                offset = next_offset;
                continue;
            }

            let mut attr_off = rt_off + RTMSG_LEN;
            let mut dst_bytes: Option<&[u8]> = None;
            let mut oif: Option<u32> = None;

            while attr_off + RTA_HDR_LEN <= msg_end {
                let rta_len = u16::from_ne_bytes([data[attr_off], data[attr_off + 1]]) as usize;
                let rta_type =
                    u16::from_ne_bytes([data[attr_off + 2], data[attr_off + 3]]) & 0x3fff;
                if rta_len < RTA_HDR_LEN || attr_off + rta_len > msg_end {
                    break;
                }
                let val = &data[attr_off + RTA_HDR_LEN..attr_off + rta_len];
                match rta_type {
                    RTA_DST => dst_bytes = Some(val),
                    RTA_OIF if val.len() >= 4 => {
                        oif = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
                    }
                    _ => {}
                }
                attr_off = attr_off.saturating_add(nlmsg_align(rta_len));
            }

            let iface_name = oif
                .map(&mut resolve_iface)
                .unwrap_or_else(|| "route".to_string());
            if acc.ignored_ifaces.contains(&iface_name) {
                offset = next_offset;
                continue;
            }

            if let Some(raw_dst) = dst_bytes {
                match rtm_family {
                    LINUX_AF_INET if raw_dst.len() >= 4 && rtm_dst_len <= 32 => {
                        let ip4 = Ipv4Addr::new(raw_dst[0], raw_dst[1], raw_dst[2], raw_dst[3]);
                        if rtm_dst_len == 32 && acc.ignore_v4.contains(&ip4) {
                            offset = next_offset;
                            continue;
                        }
                        if let Some(cidr) = Ipv4Cidr::new(ip4, rtm_dst_len)
                            && acc.seen_v4.insert((iface_name.clone(), cidr))
                        {
                            acc.out.ipv4.push((iface_name, cidr));
                        }
                    }
                    LINUX_AF_INET6 if raw_dst.len() >= 16 && rtm_dst_len <= 128 => {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(&raw_dst[..16]);
                        let ip6 = Ipv6Addr::from(octets);
                        if rtm_dst_len == 128 && acc.ignore_v6.contains(&ip6) {
                            offset = next_offset;
                            continue;
                        }
                        if let Some(cidr) = Ipv6Cidr::new(ip6, rtm_dst_len)
                            && acc.seen_v6.insert((iface_name.clone(), cidr))
                        {
                            acc.out.ipv6.push((iface_name, cidr));
                        }
                    }
                    _ => {}
                }
            }

            offset = next_offset;
        }
        (false, false)
    }

    #[cfg(target_os = "linux")]
    mod linux_routes {
        use std::collections::HashSet;
        use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
        use std::io;
        use std::net::{Ipv4Addr, Ipv6Addr};

        use log::{debug, warn};

        use super::{LinuxRouteAccum, parse_linux_netlink_route_buffer};
        use crate::addr_space::{HostOccupiedRanges, Ipv4Cidr, Ipv6Cidr};
        use crate::settings::VpnSettings;

        const AF_NETLINK: c_int = 16;
        const SOCK_DGRAM: c_int = 2;
        const SOCK_CLOEXEC: c_int = 0x80000;
        const NETLINK_ROUTE: c_int = 0;
        const SOL_SOCKET: c_int = 1;
        const SO_RCVTIMEO: c_int = 20;
        const NLM_F_REQUEST: u16 = 0x0001;
        const NLM_F_DUMP: u16 = 0x0300;
        const RTM_GETROUTE: u16 = 26;
        const AF_INET_U8: u8 = 2;
        const AF_INET6_U8: u8 = 10;
        const IF_NAMESIZE: usize = 16;
        const EINTR: i32 = 4;
        const EPERM: i32 = 1;
        const EACCES: i32 = 13;

        #[repr(C)]
        struct SockAddrNl {
            nl_family: u16,
            nl_pad: u16,
            nl_pid: u32,
            nl_groups: u32,
        }

        #[repr(C)]
        struct TimeVal {
            tv_sec: isize,
            tv_usec: isize,
        }

        unsafe extern "C" {
            fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
            fn bind(fd: c_int, addr: *const SockAddrNl, addrlen: u32) -> c_int;
            fn sendto(
                fd: c_int,
                buf: *const c_void,
                len: usize,
                flags: c_int,
                dest_addr: *const SockAddrNl,
                addrlen: u32,
            ) -> isize;
            fn recv(fd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
            fn setsockopt(
                fd: c_int,
                level: c_int,
                optname: c_int,
                optval: *const c_void,
                optlen: u32,
            ) -> c_int;
            fn close(fd: c_int) -> c_int;
            fn if_indextoname(ifindex: c_uint, ifname: *mut c_char) -> *mut c_char;
        }

        struct OwnedFd(c_int);
        impl Drop for OwnedFd {
            fn drop(&mut self) {
                unsafe {
                    close(self.0);
                }
            }
        }

        fn iface_name_from_index(idx: u32) -> String {
            if idx == 0 {
                return "route".to_string();
            }
            let mut buf = [0 as c_char; IF_NAMESIZE + 1];
            let res = unsafe { if_indextoname(idx as c_uint, buf.as_mut_ptr()) };
            if res.is_null() {
                format!("if{idx}")
            } else {
                unsafe { CStr::from_ptr(buf.as_ptr()) }
                    .to_string_lossy()
                    .into_owned()
            }
        }

        fn dump_family(
            fd: c_int,
            family: u8,
            seq: u32,
            acc: &mut LinuxRouteAccum<'_>,
            max_total_bytes: usize,
        ) -> bool {
            // 16-byte nlmsghdr + 12-byte rtmsg (all zero except rtm_family) = 28 bytes.
            let mut req = [0u8; 28];
            req[0..4].copy_from_slice(&28u32.to_ne_bytes());
            req[4..6].copy_from_slice(&RTM_GETROUTE.to_ne_bytes());
            req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
            req[8..12].copy_from_slice(&seq.to_ne_bytes());
            req[16] = family;

            let kernel_addr = SockAddrNl {
                nl_family: AF_NETLINK as u16,
                nl_pad: 0,
                nl_pid: 0,
                nl_groups: 0,
            };
            let sent = unsafe {
                sendto(
                    fd,
                    req.as_ptr().cast::<c_void>(),
                    req.len(),
                    0,
                    &kernel_addr,
                    std::mem::size_of::<SockAddrNl>() as u32,
                )
            };
            if sent < 0 {
                let err = io::Error::last_os_error();
                debug!("netlink RTM_GETROUTE sendto(af={family}) failed: {err}");
                return false;
            }

            let mut recv_buf = vec![0u8; 65_536];
            let mut total_read = 0usize;
            while total_read < max_total_bytes {
                let n = unsafe {
                    recv(
                        fd,
                        recv_buf.as_mut_ptr().cast::<c_void>(),
                        recv_buf.len(),
                        0,
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(EINTR) {
                        continue;
                    }
                    debug!("netlink RTM_GETROUTE recv(af={family}) failed: {err}");
                    return false;
                }
                if n == 0 {
                    break;
                }
                let n = n as usize;
                total_read = total_read.saturating_add(n);
                let (done, saw_err) =
                    parse_linux_netlink_route_buffer(&recv_buf[..n], acc, iface_name_from_index);
                if saw_err {
                    return false;
                }
                if done {
                    return true;
                }
            }
            true
        }

        pub(super) fn append_linux_kernel_routes(
            ignored_ifaces: &HashSet<String>,
            ignore_v4: &[Ipv4Addr],
            ignore_v6: &[Ipv6Addr],
            seen_v4: &mut HashSet<(String, Ipv4Cidr)>,
            seen_v6: &mut HashSet<(String, Ipv6Cidr)>,
            out: &mut HostOccupiedRanges,
            settings: &VpnSettings,
        ) -> bool {
            let raw_fd = unsafe { socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_ROUTE) };
            if raw_fd < 0 {
                let err = io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(EPERM | EACCES)) {
                    debug!("netlink socket denied: {err}");
                } else {
                    warn!("netlink socket creation failed: {err}");
                }
                return false;
            }
            let fd = OwnedFd(raw_fd);

            let tv = TimeVal {
                tv_sec: 2,
                tv_usec: 0,
            };
            unsafe {
                setsockopt(
                    fd.0,
                    SOL_SOCKET,
                    SO_RCVTIMEO,
                    (&raw const tv).cast::<c_void>(),
                    std::mem::size_of::<TimeVal>() as u32,
                );
            }

            let local_addr = SockAddrNl {
                nl_family: AF_NETLINK as u16,
                nl_pad: 0,
                nl_pid: 0,
                nl_groups: 0,
            };
            if unsafe { bind(fd.0, &local_addr, std::mem::size_of::<SockAddrNl>() as u32) } != 0 {
                let err = io::Error::last_os_error();
                debug!("netlink bind failed: {err}");
                return false;
            }

            let lim = settings.limits();
            let max_total_bytes = lim.max_route_buf_bytes();
            let mut acc = LinuxRouteAccum {
                ignored_ifaces,
                ignore_v4,
                ignore_v6,
                seen_v4,
                seen_v6,
                out,
                entries: 0,
                max_route_entries: lim.max_route_entries(),
            };
            let v4_ok = dump_family(fd.0, AF_INET_U8, 1, &mut acc, max_total_bytes);
            let v6_ok = dump_family(fd.0, AF_INET6_U8, 2, &mut acc, max_total_bytes);
            v4_ok || v6_ok
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_cidr_math_overlap_dns_and_host_derivation() {
        let cgnat = Ipv4Cidr::parse_cidr("100.64.0.0/10").unwrap();
        assert_eq!(cgnat.to_string(), "100.64.0.0/10");
        assert_eq!(cgnat.mask_u32(), 0xffc0_0000);
        assert_eq!(cgnat.subnet_mask(), Ipv4Addr::new(255, 192, 0, 0));
        assert_eq!(cgnat.dns_server_ip(), Ipv4Addr::new(100, 64, 0, 53));
        assert!(cgnat.contains(Ipv4Addr::new(100, 64, 0, 6)));
        assert!(cgnat.contains(Ipv4Addr::new(100, 127, 255, 254)));
        assert!(!cgnat.contains(Ipv4Addr::new(100, 128, 0, 1)));

        let bench = Ipv4Cidr::parse_cidr("198.18.0.0/15").unwrap();
        assert_eq!(bench.to_string(), "198.18.0.0/15");
        assert_eq!(bench.subnet_mask(), Ipv4Addr::new(255, 254, 0, 0));
        assert_eq!(bench.dns_server_ip(), Ipv4Addr::new(198, 18, 0, 53));
        assert!(!cgnat.overlaps(bench));

        let ts_host = Ipv4Cidr::parse_cidr("100.64.0.6/32").unwrap();
        assert!(cgnat.overlaps(ts_host));
        assert!(ts_host.overlaps(cgnat));
        assert!(!bench.overlaps(ts_host));

        // Ensure derive_host_ip never produces .0, .1, .53, .255 and is deterministic.
        let settings = VpnSettings::default();
        let step_cap = settings.tunnel().ipv4_host_probe_step_cap();
        for i in 0u8..128 {
            let nid = NodeId([i; 48]);
            let ip_cgnat = cgnat.derive_host_ip(&nid, &settings);
            assert!(cgnat.contains(ip_cgnat));
            assert!(!matches!(ip_cgnat.octets()[3], 0 | 1 | 53 | 255));
            assert_eq!(ip_cgnat, cgnat.derive_host_ip(&nid, &settings));

            let ip_bench = bench.derive_host_ip(&nid, &settings);
            assert!(bench.contains(ip_bench));
            assert!(!matches!(ip_bench.octets()[3], 0 | 1 | 53 | 255));
        }

        // next_host_ip skips .53 and .255/.0/.1 cleanly.
        assert_eq!(
            bench.next_host_ip(Ipv4Addr::new(198, 18, 0, 52), step_cap),
            Ipv4Addr::new(198, 18, 0, 54)
        );
        assert_eq!(
            bench.next_host_ip(Ipv4Addr::new(198, 18, 0, 254), step_cap),
            Ipv4Addr::new(198, 18, 1, 2)
        );
        assert_eq!(
            bench.next_host_ip(Ipv4Addr::new(198, 19, 255, 254), step_cap),
            Ipv4Addr::new(198, 18, 0, 2)
        );
    }

    #[test]
    fn ipv6_cidr_math_overlap_dns_and_canonical_mapping() {
        let fd00 = Ipv6Cidr::parse_cidr("fd00::/16").unwrap();
        let fd6e = Ipv6Cidr::parse_cidr("fd6e::/16").unwrap();
        let ts_v6 = Ipv6Cidr::parse_cidr("fd7a:115c:a1e0::6/48").unwrap();
        let vm_v6 = Ipv6Cidr::parse_cidr("fd6b:1234:5678::1/64").unwrap();

        assert_eq!(fd00.to_string(), "fd00::/16");
        assert_eq!(
            fd00.dns_server_ip(),
            "fd00::53".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(
            fd6e.dns_server_ip(),
            "fd6e::53".parse::<Ipv6Addr>().unwrap()
        );

        assert!(!fd00.overlaps(ts_v6));
        assert!(!fd00.overlaps(vm_v6));
        assert!(!fd00.overlaps(fd6e));
        assert!(fd00.overlaps(Ipv6Cidr::parse_cidr("fd00:1234::/64").unwrap()));

        let nid = NodeId([0x42; 48]);
        let canon = nid.overlay_ipv6();
        assert!(fd00.contains(canon));
        assert_eq!(fd00.map_canonical_ipv6(canon), canon);
        let mapped = fd6e.map_canonical_ipv6(canon);
        assert!(fd6e.contains(mapped));
        assert_eq!(&mapped.octets()[2..], &canon.octets()[2..]);
        assert_eq!(fd00.map_canonical_ipv6(mapped), canon);
    }

    #[test]
    fn select_address_space_tailscale_conflict_keeps_fd00_and_shifts_ipv4() {
        let settings = VpnSettings::default();
        let occupied = HostOccupiedRanges {
            ipv4: vec![
                ("lo0".into(), Ipv4Cidr::parse_cidr("127.0.0.1/8").unwrap()),
                ("en0".into(), Ipv4Cidr::parse_cidr("0.0.0.0/0").unwrap()),
                (
                    "utun4".into(),
                    Ipv4Cidr::parse_cidr("100.64.0.6/32").unwrap(),
                ),
            ],
            ipv6: vec![
                ("lo0".into(), Ipv6Cidr::parse_cidr("::1/128").unwrap()),
                ("en0".into(), Ipv6Cidr::parse_cidr("fe80::1/64").unwrap()),
                (
                    "utun4".into(),
                    Ipv6Cidr::parse_cidr("fd7a:115c:a1e0::6/48").unwrap(),
                ),
                (
                    "bridge100".into(),
                    Ipv6Cidr::parse_cidr("fd6b:aaaa:bbbb::1/64").unwrap(),
                ),
            ],
            ..HostOccupiedRanges::default()
        };

        let plan = select_address_space(&occupied, &settings);
        assert_eq!(plan.ipv6_prefix, Ipv6Cidr::parse_cidr("fd00::/16").unwrap());
        assert_eq!(
            plan.ipv6_dns_server,
            "fd00::53".parse::<Ipv6Addr>().unwrap()
        );
        assert!(!plan.ipv6_shifted);
        assert!(plan.ipv6_shift_reason.is_none());
        assert!(plan.is_canonical_ipv6());

        assert_eq!(
            plan.ipv4_prefix,
            Some(Ipv4Cidr::parse_cidr("198.18.0.0/15").unwrap())
        );
        assert_eq!(plan.ipv4_dns_server, Some(Ipv4Addr::new(198, 18, 0, 53)));
        assert!(plan.ipv4_shifted);
        assert!(!plan.is_canonical_ipv4());
        let reason = plan.ipv4_shift_reason.as_deref().unwrap();
        assert!(reason.contains("100.64.0.0/10"));
        assert!(reason.contains("utun4"));
        assert!(reason.contains("100.64.0.6/32"));
    }

    #[test]
    fn select_address_space_fd00_conflict_shifts_ipv6_to_fd6e() {
        let settings = VpnSettings::default();
        let occupied = HostOccupiedRanges {
            ipv4: vec![],
            ipv6: vec![(
                "utun9".into(),
                Ipv6Cidr::parse_cidr("fd00:1234::/64").unwrap(),
            )],
            ..HostOccupiedRanges::default()
        };

        let plan = select_address_space(&occupied, &settings);
        assert_eq!(plan.ipv6_prefix, Ipv6Cidr::parse_cidr("fd6e::/16").unwrap());
        assert_eq!(
            plan.ipv6_dns_server,
            "fd6e::53".parse::<Ipv6Addr>().unwrap()
        );
        assert!(plan.ipv6_shifted);
        assert!(!plan.is_canonical_ipv6());
        let reason = plan.ipv6_shift_reason.as_deref().unwrap();
        assert!(reason.contains("fd00::/16"));
        assert!(reason.contains("utun9"));

        assert_eq!(
            plan.ipv4_prefix,
            Some(Ipv4Cidr::parse_cidr("100.64.0.0/10").unwrap())
        );
        assert!(!plan.ipv4_shifted);
        assert!(plan.is_canonical_ipv4());
    }

    #[test]
    fn select_address_space_full_ipv4_exhaustion_falls_back_to_ipv6_only() {
        let settings = VpnSettings::default();
        let occupied = HostOccupiedRanges {
            ipv4: settings
                .tunnel()
                .ipv4_overlay_candidates()
                .iter()
                .enumerate()
                .map(|(i, s)| (format!("utun{i}"), Ipv4Cidr::parse_cidr(s).unwrap()))
                .collect(),
            ipv6: vec![],
            ..HostOccupiedRanges::default()
        };

        let plan = select_address_space(&occupied, &settings);
        assert!(plan.ipv4_prefix.is_none());
        assert!(plan.ipv4_dns_server.is_none());
        assert!(plan.ipv4_shifted);
        assert!(!plan.is_canonical_ipv4());
        assert!(
            plan.ipv4_shift_reason
                .as_deref()
                .is_some_and(|r| r.contains("IPv6-only"))
        );
        assert!(plan.is_canonical_ipv6());
    }

    #[test]
    fn probe_host_occupied_ranges_smoke_test() {
        let settings = VpnSettings::default();
        let occupied = probe_host_occupied_ranges(&[], &[], &settings);
        // Any live Unix/macOS host has at least one interface (e.g. lo0 / en0).
        #[cfg(unix)]
        assert!(
            !occupied.ipv4.is_empty() || !occupied.ipv6.is_empty(),
            "expected at least one interface/route entry on Unix host"
        );
        let plan = select_address_space(&occupied, &settings);
        // Selected IPv6 prefix must always be a /16 ULA block.
        assert_eq!(plan.ipv6_prefix.prefix_len, 16);
        assert_eq!(plan.ipv6_prefix.network.octets()[0], 0xfd);
    }

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    #[test]
    fn bsd_truncated_netmask_and_af_unspec_decode_safely() {
        use unix_probe::{
            decode_bsd_ipv4_addr, decode_bsd_ipv4_netmask, decode_bsd_ipv6_addr,
            decode_bsd_ipv6_netmask,
        };

        // macOS lo0 truncated IPv4 netmask: sa_len=5, sa_family=AF_INET(2), 1 mask byte (255) -> /8.
        let lo0_mask_inet = [5u8, 2, 0, 0, 255];
        let m8 = decode_bsd_ipv4_netmask(&lo0_mask_inet).expect("expected /8 mask");
        assert_eq!(m8, Ipv4Addr::new(255, 0, 0, 0));
        assert_eq!(m8.to_bits().leading_ones(), 8);

        // macOS en0 truncated IPv4 netmask: sa_len=7, sa_family=AF_INET(2), 3 mask bytes -> /24.
        let en0_mask_inet = [7u8, 2, 0, 0, 255, 255, 255];
        let m24 = decode_bsd_ipv4_netmask(&en0_mask_inet).expect("expected /24 mask");
        assert_eq!(m24, Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(m24.to_bits().leading_ones(), 24);

        // BSD ifa_netmask with sa_family=0 (AF_UNSPEC) MUST be accepted keyed off ifa_addr family!
        let lo0_mask_unspec = [5u8, 0, 0, 0, 255];
        assert_eq!(
            decode_bsd_ipv4_netmask(&lo0_mask_unspec),
            Some(Ipv4Addr::new(255, 0, 0, 0))
        );
        let en0_mask_unspec = [7u8, 0, 0, 0, 255, 255, 255];
        assert_eq!(
            decode_bsd_ipv4_netmask(&en0_mask_unspec),
            Some(Ipv4Addr::new(255, 255, 255, 0))
        );

        // sa_len=0 netmask represents /0 (0.0.0.0 / ::).
        assert_eq!(decode_bsd_ipv4_netmask(&[]), Some(Ipv4Addr::UNSPECIFIED));
        assert_eq!(decode_bsd_ipv6_netmask(&[]), Some(Ipv6Addr::UNSPECIFIED));

        // Truncated IPv6 netmask (sa_len=16, sa_family=0 AF_UNSPEC, 8 bytes of 0xff -> /64).
        let v6_mask_64 = [
            16u8, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ];
        let m64 = decode_bsd_ipv6_netmask(&v6_mask_64).expect("expected /64 IPv6 mask");
        assert_eq!(m64.to_bits().leading_ones(), 64);

        // Truncated IPv6 netmask (sa_len=10, sa_family=AF_INET6, 2 bytes of 0xff -> /16).
        let v6_mask_16 = [10u8, unix_probe::AF_INET6, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
        let m16 = decode_bsd_ipv6_netmask(&v6_mask_16).expect("expected /16 IPv6 mask");
        assert_eq!(m16.to_bits().leading_ones(), 16);

        // Unrelated family (e.g. AF_LINK = 18) is rejected for netmasks and addresses.
        let link_sa = [8u8, 18, 0, 0, 1, 2, 3, 4];
        assert_eq!(decode_bsd_ipv4_netmask(&link_sa), None);
        assert_eq!(decode_bsd_ipv6_netmask(&link_sa), None);
        assert_eq!(decode_bsd_ipv4_addr(&link_sa), None);
        assert_eq!(decode_bsd_ipv6_addr(&link_sa), None);

        // Address decoding rejects sa_family=0 (AF_UNSPEC) and sa_len < 2.
        assert_eq!(decode_bsd_ipv4_addr(&[5u8, 0, 0, 0, 10]), None);
        assert_eq!(decode_bsd_ipv4_addr(&[1u8]), None);
        assert_eq!(
            decode_bsd_ipv6_addr(&[16u8, 0, 0, 0, 0, 0, 0, 0, 0xfd, 0]),
            None
        );
    }

    #[test]
    fn self_interface_exclusion_covers_all_candidate_prefixes() {
        let settings = VpnSettings::default();
        let node_id = NodeId([0x5a; 48]);
        let (ignore_v4, ignore_v6) = candidate_local_ips(&node_id, &settings);

        assert_eq!(
            ignore_v4.len(),
            settings.tunnel().ipv4_overlay_candidates().len()
        );
        assert_eq!(
            ignore_v6.len(),
            settings.tunnel().ipv6_overlay_candidates().len()
        );

        // Case 1: Our own utun7 is already UP on canonical fd00::/16 + 100.64.0.0/10.
        // Self-exclusion must ignore utun7 so we NEVER self-conflict shift!
        let v4_canon = vec![("utun7".to_string(), ignore_v4[0], 10u8)];
        let v6_canon = vec![("utun7".to_string(), ignore_v6[0], 16u8)];
        let occ_canon = filter_occupied_interfaces(&v4_canon, &v6_canon, &ignore_v4, &ignore_v6);
        assert!(occ_canon.ipv4.is_empty());
        assert!(occ_canon.ipv6.is_empty());
        let plan_canon = select_address_space(&occ_canon, &settings);
        assert!(plan_canon.is_canonical_ipv6());
        assert!(plan_canon.is_canonical_ipv4());
        assert!(!plan_canon.ipv6_shifted);
        assert!(!plan_canon.ipv4_shifted);

        // Case 2: Tailscale occupies 100.64.0.6/32 on utun4 AND our own utun7 is already UP on
        // shifted candidate #2 (198.18.0.0/15 + fd6e::/16). Self-exclusion must drop utun7 while
        // keeping utun4, so we stay on 198.18.0.0/15 (NOT shifting further to 172.31.0.0/16) and
        // keep canonical fd00::/16!
        let v4_shifted = vec![
            ("utun4".to_string(), Ipv4Addr::new(100, 64, 0, 6), 32u8),
            ("utun7".to_string(), ignore_v4[1], 15u8),
        ];
        let v6_shifted = vec![("utun7".to_string(), ignore_v6[1], 16u8)];
        let occ_shifted =
            filter_occupied_interfaces(&v4_shifted, &v6_shifted, &ignore_v4, &ignore_v6);
        assert_eq!(occ_shifted.ipv4.len(), 1);
        assert_eq!(occ_shifted.ipv4[0].0, "utun4");
        assert!(occ_shifted.ipv6.is_empty());
        let plan_shifted = select_address_space(&occ_shifted, &settings);
        assert!(plan_shifted.is_canonical_ipv6());
        assert_eq!(
            plan_shifted.ipv4_prefix,
            Some(Ipv4Cidr::parse_cidr("198.18.0.0/15").unwrap())
        );
    }

    #[test]
    fn format_and_parse_occupied_cidrs_round_trip_and_bounds_truncation() {
        let settings = VpnSettings::default();
        let occupied = HostOccupiedRanges {
            ipv4: vec![
                ("lo0".into(), Ipv4Cidr::parse_cidr("127.0.0.1/8").unwrap()),
                ("en0".into(), Ipv4Cidr::parse_cidr("0.0.0.0/0").unwrap()),
                (
                    "utun4".into(),
                    Ipv4Cidr::parse_cidr("100.64.0.6/32").unwrap(),
                ),
                (
                    "utun4".into(),
                    Ipv4Cidr::parse_cidr("100.64.0.6/32").unwrap(),
                ),
                (
                    "en0\tbad\nline".into(),
                    Ipv4Cidr::parse_cidr("198.18.0.0/15").unwrap(),
                ),
                (
                    "en0".into(),
                    Ipv4Cidr::parse_cidr("169.254.1.2/16").unwrap(),
                ),
            ],
            ipv6: vec![
                ("lo0".into(), Ipv6Cidr::parse_cidr("::1/128").unwrap()),
                ("en0".into(), Ipv6Cidr::parse_cidr("fe80::1/64").unwrap()),
                (
                    "utun4".into(),
                    Ipv6Cidr::parse_cidr("fd7a:115c:a1e0::6/48").unwrap(),
                ),
                (
                    "utun4".into(),
                    Ipv6Cidr::parse_cidr("fd7a:115c:a1e0::6/48").unwrap(),
                ),
            ],
            ..HostOccupiedRanges::default()
        };

        let serialized = format_occupied_cidrs(&occupied, &settings);
        assert!(!serialized.contains("127.0.0.0/8"));
        assert!(!serialized.contains("0.0.0.0/0"));
        assert!(!serialized.contains("169.254.0.0/16"));
        assert!(!serialized.contains("::1/128"));
        assert!(!serialized.contains("fe80::/64"));
        assert_eq!(serialized.lines().count(), 3);

        let parsed = parse_occupied_cidrs(&serialized, &settings);
        assert_eq!(parsed.ipv4.len(), 2);
        assert_eq!(parsed.ipv6.len(), 1);
        assert_eq!(
            parsed.ipv4[0],
            (
                "utun4".into(),
                Ipv4Cidr::parse_cidr("100.64.0.6/32").unwrap()
            )
        );
        assert_eq!(
            parsed.ipv4[1],
            (
                "en0badline".into(),
                Ipv4Cidr::parse_cidr("198.18.0.0/15").unwrap()
            )
        );
        assert_eq!(
            parsed.ipv6[0],
            (
                "utun4".into(),
                Ipv6Cidr::parse_cidr("fd7a:115c:a1e0::/48").unwrap()
            )
        );
        assert_eq!(parsed.host_handoff_routes_count, 3);

        // Malformed lines, blank lines, garbage, and extra whitespace are ignored safely.
        let noisy = "\n   \nno_tab_here\n\t10.0.0.0/8\nen0\tnot_a_cidr\nen0\t10.1.0.0/16 extra\nen0\t198.18.0.0/15\r\n";
        let parsed_noisy = parse_occupied_cidrs(noisy, &settings);
        assert_eq!(parsed_noisy.ipv4.len(), 1);
        assert_eq!(
            parsed_noisy.ipv4[0],
            ("en0".into(), Ipv4Cidr::parse_cidr("198.18.0.0/15").unwrap())
        );
        assert!(parsed_noisy.ipv6.is_empty());

        // Byte-cap truncation must NEVER misparse a truncated prefix (e.g. "/15" cut to "/1").
        let two_lines = "utun4\t100.64.0.6/32\nen0\t198.18.0.0/15\n";
        let cut_mid_second = two_lines.len() - 2; // cuts right after "/1" before "5\n"
        let tight_bytes = VpnSettings::default().with_max_handoff_cidrs_bytes(cut_mid_second);
        let parsed_trunc = parse_occupied_cidrs(two_lines, &tight_bytes);
        assert_eq!(parsed_trunc.ipv4.len(), 1);
        assert_eq!(parsed_trunc.ipv4[0].0, "utun4");
        assert_eq!(
            parsed_trunc.ipv4[0].1,
            Ipv4Cidr::parse_cidr("100.64.0.6/32").unwrap()
        );

        // Formatter also obeys tight byte and line caps without emitting partial lines.
        let formatted_tight_bytes = format_occupied_cidrs(&occupied, &tight_bytes);
        assert!(formatted_tight_bytes.len() <= cut_mid_second);
        assert!(formatted_tight_bytes.ends_with('\n'));
        assert_eq!(formatted_tight_bytes.lines().count(), 1);

        let tight_lines = VpnSettings::default().with_max_handoff_cidrs_lines(2);
        let formatted_tight_lines = format_occupied_cidrs(&occupied, &tight_lines);
        assert_eq!(formatted_tight_lines.lines().count(), 2);
        let parsed_tight_lines = parse_occupied_cidrs(&serialized, &tight_lines);
        assert_eq!(
            parsed_tight_lines.ipv4.len() + parsed_tight_lines.ipv6.len(),
            2
        );
    }

    #[test]
    fn sandboxed_sysx_with_host_handoff_skips_cgnat_and_benchmark_to_172_31() {
        let settings = VpnSettings::default();
        // Simulated sandboxed SYSX: sysctl EPERM, getifaddrs only sees utun4 (Tailscale).
        let mut base = HostOccupiedRanges {
            ipv4: vec![(
                "utun4".into(),
                Ipv4Cidr::parse_cidr("100.64.0.6/32").unwrap(),
            )],
            ipv6: vec![(
                "utun4".into(),
                Ipv6Cidr::parse_cidr("fd7a:115c:a1e0::6/48").unwrap(),
            )],
            sysctl_routes_readable: false,
            host_handoff_routes_count: 0,
            probe_source_summary: HostProbeMetadata::build_summary(false, 0),
            ignored_ifaces: Vec::new(),
        };
        #[cfg(target_os = "macos")]
        assert_eq!(base.probe_source_summary, "getifaddrs only (sysctl EPERM)");

        // Unsandboxed GUI app hands off kernel route en0 -> 198.18.0.0/15, our own utun9,
        // AND macOS's loopback host route `lo0 -> <our_v6>/128` alongside another VPN's `lo0` route.
        let node_id = NodeId([0x77; 48]);
        let (ignore_v4, ignore_v6) = candidate_local_ips(&node_id, &settings);
        let handoff_raw = format!(
            "en0\t198.18.0.0/15\nutun9\t{}/32\nutun9\t172.31.0.0/16\nutun9\t{}/128\nlo0\t{}/128\nlo0\tfd7a:115c:a1e0::6/128\n",
            ignore_v4[2], ignore_v6[0], ignore_v6[0]
        );
        let extra = parse_occupied_cidrs(&handoff_raw, &settings);
        merge_occupied_ranges(&mut base, &extra, &ignore_v4, &ignore_v6);

        // utun9 and our own lo0 /128 host route must be excluded, keeping en0\t198.18.0.0/15
        // and the other VPN's lo0\tfd7a:115c:a1e0::6/128!
        assert_eq!(base.host_handoff_routes_count, 2);
        let expected_handoff = HostProbeMetadata::build_summary(false, 2);
        assert_eq!(base.probe_source_summary, expected_handoff);

        let plan = select_address_space(&base, &settings);
        assert_eq!(plan.ipv6_prefix, Ipv6Cidr::parse_cidr("fd00::/16").unwrap());
        assert!(!plan.ipv6_shifted);
        assert_eq!(
            plan.ipv4_prefix,
            Some(Ipv4Cidr::parse_cidr("172.31.0.0/16").unwrap())
        );
        assert_eq!(plan.ipv4_dns_server, Some(Ipv4Addr::new(172, 31, 0, 53)));
        assert!(plan.ipv4_shifted);
        assert_eq!(plan.probe_source_summary, expected_handoff);
        assert_eq!(plan.detected_conflicts.len(), 2);
        assert_eq!(
            plan.detected_conflicts[0],
            "100.64.0.0/10 skipped — overlaps utun4 (100.64.0.6/32)"
        );
        assert_eq!(
            plan.detected_conflicts[1],
            "198.18.0.0/15 skipped — overlaps en0 (198.18.0.0/15)"
        );
    }

    #[test]
    fn probe_source_summary_variants_and_ipv6_multi_conflict_recording() {
        #[cfg(target_os = "linux")]
        let expected_kernel = "netlink(RTM_GETROUTE)";
        #[cfg(target_os = "windows")]
        let expected_kernel = "iphlpapi(GetIpForwardTable2)";
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        let expected_kernel = "sysctl(NET_RT_DUMP)";

        #[cfg(target_os = "windows")]
        let expected_iface = "iphlpapi";
        #[cfg(not(target_os = "windows"))]
        let expected_iface = "getifaddrs";

        assert_eq!(
            HostProbeMetadata::build_summary(true, 0),
            format!("{expected_iface} + {expected_kernel}")
        );
        assert_eq!(
            HostProbeMetadata::build_summary(false, 42),
            format!("{expected_iface} + host handoff (42 routes)")
        );
        assert_eq!(
            HostProbeMetadata::build_summary(true, 42),
            format!("{expected_iface} + {expected_kernel} + host handoff (42 routes)")
        );

        let settings = VpnSettings::default();
        let occupied = HostOccupiedRanges {
            ipv4: vec![(
                "utun4".into(),
                Ipv4Cidr::parse_cidr("100.64.0.0/10").unwrap(),
            )],
            ipv6: vec![
                (
                    "utun5".into(),
                    Ipv6Cidr::parse_cidr("fd00:abcd::/64").unwrap(),
                ),
                (
                    "utun6".into(),
                    Ipv6Cidr::parse_cidr("fd6e:1234::/48").unwrap(),
                ),
            ],
            sysctl_routes_readable: true,
            host_handoff_routes_count: 3,
            probe_source_summary: HostProbeMetadata::build_summary(true, 3),
            ignored_ifaces: Vec::new(),
        };
        let plan = select_address_space(&occupied, &settings);
        assert_eq!(plan.ipv6_prefix, Ipv6Cidr::parse_cidr("fd6d::/16").unwrap());
        assert_eq!(
            plan.ipv4_prefix,
            Some(Ipv4Cidr::parse_cidr("198.18.0.0/15").unwrap())
        );
        assert_eq!(
            plan.detected_conflicts,
            vec![
                "fd00::/16 skipped — overlaps utun5 (fd00:abcd::/64)".to_string(),
                "fd6e::/16 skipped — overlaps utun6 (fd6e:1234::/48)".to_string(),
                "100.64.0.0/10 skipped — overlaps utun4 (100.64.0.0/10)".to_string(),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn linux_netlink_route_parser_handles_v4_v6_self_exclusion_and_filters() {
        use std::collections::HashSet;

        fn push_nl_route(
            buf: &mut Vec<u8>,
            family: u8,
            dst_len: u8,
            rtm_type: u8,
            dst: Option<&[u8]>,
            oif: Option<u32>,
        ) {
            let start = buf.len();
            // nlmsghdr (16 bytes) + rtmsg (12 bytes)
            buf.extend_from_slice(&[0u8; 28]);
            buf[start + 4..start + 6].copy_from_slice(&24u16.to_ne_bytes()); // RTM_NEWROUTE
            buf[start + 16] = family;
            buf[start + 17] = dst_len;
            buf[start + 22] = rtm_type;

            if let Some(d) = dst {
                let rta_len = (4 + d.len()) as u16;
                buf.extend_from_slice(&rta_len.to_ne_bytes());
                buf.extend_from_slice(&1u16.to_ne_bytes()); // RTA_DST
                buf.extend_from_slice(d);
                while !(buf.len() - start).is_multiple_of(4) {
                    buf.push(0);
                }
            }
            if let Some(idx) = oif {
                buf.extend_from_slice(&8u16.to_ne_bytes());
                buf.extend_from_slice(&4u16.to_ne_bytes()); // RTA_OIF
                buf.extend_from_slice(&idx.to_ne_bytes());
            }
            let total = (buf.len() - start) as u32;
            buf[start..start + 4].copy_from_slice(&total.to_ne_bytes());
        }

        let mut buf = Vec::new();
        // Default route (dst_len=0) -> skipped.
        push_nl_route(&mut buf, 2, 0, 1, None, Some(2));
        // Tailscale 100.64.0.0/10 on ifindex 3 (tailscale0) -> kept.
        push_nl_route(&mut buf, 2, 10, 1, Some(&[100, 64, 0, 0]), Some(3));
        // Blackhole route (RTN_BLACKHOLE=6) -> skipped.
        push_nl_route(&mut buf, 2, 15, 6, Some(&[198, 18, 0, 0]), Some(2));
        // Self-interface route on ifindex 9 (ncmesh0) -> skipped.
        push_nl_route(&mut buf, 2, 16, 1, Some(&[172, 31, 0, 0]), Some(9));
        // IPv6 route fd00::/16 on ifindex 4 (wg0) -> kept.
        let mut fd00 = [0u8; 16];
        fd00[0] = 0xfd;
        push_nl_route(&mut buf, 10, 16, 1, Some(&fd00), Some(4));
        // NLMSG_DONE
        let done_start = buf.len();
        buf.extend_from_slice(&[0u8; 16]);
        buf[done_start..done_start + 4].copy_from_slice(&16u32.to_ne_bytes());
        buf[done_start + 4..done_start + 6].copy_from_slice(&3u16.to_ne_bytes());

        let mut ignored = HashSet::new();
        ignored.insert("ncmesh0".to_string());
        let mut seen_v4 = HashSet::new();
        let mut seen_v6 = HashSet::new();
        let mut out = HostOccupiedRanges::default();
        let mut acc = unix_probe::LinuxRouteAccum {
            ignored_ifaces: &ignored,
            ignore_v4: &[],
            ignore_v6: &[],
            seen_v4: &mut seen_v4,
            seen_v6: &mut seen_v6,
            out: &mut out,
            entries: 0,
            max_route_entries: 1024,
        };
        let (done, saw_err) =
            unix_probe::parse_linux_netlink_route_buffer(&buf, &mut acc, |idx| match idx {
                2 => "eth0".to_string(),
                3 => "tailscale0".to_string(),
                4 => "wg0".to_string(),
                9 => "ncmesh0".to_string(),
                other => format!("if{other}"),
            });
        assert!(done);
        assert!(!saw_err);
        assert_eq!(
            out.ipv4,
            vec![(
                "tailscale0".to_string(),
                Ipv4Cidr::parse_cidr("100.64.0.0/10").unwrap()
            )]
        );
        assert_eq!(
            out.ipv6,
            vec![(
                "wg0".to_string(),
                Ipv6Cidr::parse_cidr("fd00::/16").unwrap()
            )]
        );
    }

    #[test]
    fn windows_iphelper_probe_collects_routes_skips_defaults_and_excludes_self_luid() {
        let settings = VpnSettings::default();
        let self_v4 = Ipv4Addr::new(100, 64, 0, 1);
        let self_v6: Ipv6Addr = "fd00::1".parse().unwrap();

        let unicast = vec![
            WindowsRouteEntry {
                iface_name: "ncmesh0".to_string(),
                iface_luid: 0x1001,
                is_loopback: false,
                prefix_len: 10,
                v4: Some(self_v4),
                v6: None,
            },
            WindowsRouteEntry {
                iface_name: "ethernet_1".to_string(),
                iface_luid: 0x2002,
                is_loopback: false,
                prefix_len: 24,
                v4: Some(Ipv4Addr::new(192, 168, 1, 50)),
                v6: None,
            },
        ];
        let routes = vec![
            // Default /0 route -> skipped.
            WindowsRouteEntry {
                iface_name: "ethernet_1".to_string(),
                iface_luid: 0x2002,
                is_loopback: false,
                prefix_len: 0,
                v4: Some(Ipv4Addr::UNSPECIFIED),
                v6: None,
            },
            // Self LUID route -> skipped even with different CIDR.
            WindowsRouteEntry {
                iface_name: "ncmesh0".to_string(),
                iface_luid: 0x1001,
                is_loopback: false,
                prefix_len: 16,
                v4: Some(Ipv4Addr::new(172, 31, 0, 0)),
                v6: None,
            },
            // Competing Tailscale CGNAT route -> kept.
            WindowsRouteEntry {
                iface_name: "tailscale".to_string(),
                iface_luid: 0x3003,
                is_loopback: false,
                prefix_len: 10,
                v4: Some(Ipv4Addr::new(100, 64, 0, 0)),
                v6: None,
            },
            // Loopback route -> skipped.
            WindowsRouteEntry {
                iface_name: "loopback".to_string(),
                iface_luid: 0x4004,
                is_loopback: true,
                prefix_len: 8,
                v4: Some(Ipv4Addr::new(127, 0, 0, 0)),
                v6: None,
            },
            // Competing ULA route -> kept.
            WindowsRouteEntry {
                iface_name: "wg_corp".to_string(),
                iface_luid: 0x5005,
                is_loopback: false,
                prefix_len: 16,
                v4: None,
                v6: Some("fd00::".parse().unwrap()),
            },
            // Link-local fe80::/64 -> skipped.
            WindowsRouteEntry {
                iface_name: "ethernet_1".to_string(),
                iface_luid: 0x2002,
                is_loopback: false,
                prefix_len: 64,
                v4: None,
                v6: Some("fe80::".parse().unwrap()),
            },
        ];

        let out = collect_windows_occupied_ranges(
            &unicast,
            &routes,
            true,
            &[self_v4],
            &[self_v6],
            &settings,
        );
        assert!(out.sysctl_routes_readable);
        assert_eq!(out.ignored_ifaces, vec!["ncmesh0".to_string()]);
        assert_eq!(
            out.ipv4,
            vec![
                (
                    "ethernet_1".to_string(),
                    Ipv4Cidr::parse_cidr("192.168.1.0/24").unwrap()
                ),
                (
                    "tailscale".to_string(),
                    Ipv4Cidr::parse_cidr("100.64.0.0/10").unwrap()
                ),
            ]
        );
        assert_eq!(
            out.ipv6,
            vec![(
                "wg_corp".to_string(),
                Ipv6Cidr::parse_cidr("fd00::/16").unwrap()
            )]
        );
    }
}
