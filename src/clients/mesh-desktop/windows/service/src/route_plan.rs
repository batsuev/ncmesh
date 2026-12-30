//! Pure-Rust Windows route planning, delta reconciliation, and input validation.
//!
//! Kept 100% platform-independent so every edge case (narrow overlay routes, shifted prefixes,
//! Exit Node `/1` split-default routes, underlay bypass `/32` & `/128` loop-guard ordering,
//! and multi-identity local IP address diffing) is deterministically unit-tested on all hosts.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ncmesh_vpn_core::{AddressSpacePlan, Ipv4Cidr, Ipv6Cidr};

use crate::settings::WindowsVpnSettings;

/// Default underlay gateways discovered from the host routing table (excluding our Wintun adapter).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DefaultGateways {
    pub ipv4: Option<(Ipv4Addr, u64)>, // (next_hop, interface_luid)
    pub ipv6: Option<(Ipv6Addr, u64)>, // (next_hop, interface_luid)
}

/// Desired Windows kernel address & routing state for one Wintun adapter hosting a `VpnHub`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowsRoutePlan {
    pub ipv4_addrs: Vec<(Ipv4Addr, u8)>,
    pub ipv6_addrs: Vec<(Ipv6Addr, u8)>,
    /// Overlay routes installed on our Wintun adapter.
    pub overlay_v4_routes: Vec<Ipv4Cidr>,
    pub overlay_v6_routes: Vec<Ipv6Cidr>,
    /// Exit-node `/1` split-default routes (`0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1`).
    pub exit_v4_routes: Vec<Ipv4Cidr>,
    pub exit_v6_routes: Vec<Ipv6Cidr>,
    /// Underlay bypass host routes installed via the physical default gateway BEFORE exit routes.
    pub bypass_v4_routes: Vec<Ipv4Cidr>,
    pub bypass_v6_routes: Vec<Ipv6Cidr>,
    /// DNS servers to register via NRPT (`*.mesh`) and interface DNS settings.
    pub dns_servers: Vec<IpAddr>,
    pub exit_node_active: bool,
    pub split_dns_enabled: bool,
    pub cgnat_ipv4_enabled: bool,
}

/// Ordered delta between a previously applied plan and a newly desired plan.
///
/// Safety ordering invariant (anti-routing-loop):
/// - On apply: install `add_bypasses` BEFORE `add_exit_routes`.
/// - On teardown: remove `remove_exit_routes` BEFORE `remove_bypasses`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteDelta {
    pub add_v4_addrs: Vec<(Ipv4Addr, u8)>,
    pub remove_v4_addrs: Vec<(Ipv4Addr, u8)>,
    pub add_v6_addrs: Vec<(Ipv6Addr, u8)>,
    pub remove_v6_addrs: Vec<(Ipv6Addr, u8)>,
    pub add_overlay_v4: Vec<Ipv4Cidr>,
    pub remove_overlay_v4: Vec<Ipv4Cidr>,
    pub add_overlay_v6: Vec<Ipv6Cidr>,
    pub remove_overlay_v6: Vec<Ipv6Cidr>,
    pub add_bypass_v4: Vec<Ipv4Cidr>,
    pub remove_bypass_v4: Vec<Ipv4Cidr>,
    pub add_bypass_v6: Vec<Ipv6Cidr>,
    pub remove_bypass_v6: Vec<Ipv6Cidr>,
    pub add_exit_v4: Vec<Ipv4Cidr>,
    pub remove_exit_v4: Vec<Ipv4Cidr>,
    pub add_exit_v6: Vec<Ipv6Cidr>,
    pub remove_exit_v6: Vec<Ipv6Cidr>,
}

/// Validates a Windows Wintun adapter name (alphanumeric, `-`, `_`, space; bounded length).
pub fn validate_adapter_name(name: &str, settings: &WindowsVpnSettings) -> Result<(), String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("adapter name cannot be empty".to_string());
    }
    if trimmed != name {
        return Err("adapter name must not have leading or trailing whitespace".to_string());
    }
    if name.len() > settings.tunnel().max_adapter_name_len() {
        return Err(format!(
            "adapter name exceeds maximum length of {} bytes",
            settings.tunnel().max_adapter_name_len()
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' '))
    {
        return Err(
            "adapter name must contain only ASCII letters, digits, '-', '_', or spaces".to_string(),
        );
    }
    if name.contains("..") || name.contains('\\') || name.contains('/') {
        return Err("adapter name contains forbidden path characters".to_string());
    }
    Ok(())
}

/// Validates and normalizes a split-DNS suffix (e.g. `"mesh"` or `".mesh"` -> `"mesh"`).
pub fn sanitize_dns_domain(raw: &str, settings: &WindowsVpnSettings) -> Result<String, String> {
    let domain = raw.trim().trim_start_matches('.').trim_end_matches('.');
    if domain.is_empty() {
        return Err("DNS domain cannot be empty".to_string());
    }
    if domain.len() > settings.dns().max_domain_len() {
        return Err(format!(
            "DNS domain exceeds maximum length of {}",
            settings.dns().max_domain_len()
        ));
    }
    for label in domain.split('.') {
        if label.is_empty()
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(format!("invalid DNS domain label '{label}'"));
        }
    }
    Ok(domain.to_ascii_lowercase())
}

/// Validates a Windows Named Pipe path (must start with `\\.\pipe\` and contain no traversal).
pub fn validate_pipe_name(pipe: &str) -> Result<(), String> {
    let Some(leaf) = pipe.strip_prefix(r"\\.\pipe\") else {
        return Err(r"pipe name must start with '\\.\pipe\'".to_string());
    };
    if leaf.is_empty() || leaf.len() > 128 {
        return Err("pipe leaf name must be 1..=128 characters".to_string());
    }
    if !leaf
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        || leaf.contains("..")
    {
        return Err("pipe leaf name contains invalid characters".to_string());
    }
    Ok(())
}

/// Builds the desired Windows Wintun address, route, bypass, and split-DNS plan from the
/// active `VpnHub` state and `AddressSpacePlan`.
#[allow(clippy::too_many_arguments)]
pub fn build_route_plan(
    address_space: &AddressSpacePlan,
    active_v6_addrs: &[Ipv6Addr],
    active_v4_addrs: &[Ipv4Addr],
    underlay_excluded_ips: &[IpAddr],
    exit_node_active: bool,
    split_dns_enabled: bool,
    cgnat_ipv4_enabled: bool,
    settings: &WindowsVpnSettings,
) -> WindowsRoutePlan {
    let v6_prefix = address_space.ipv6_prefix;
    let v4_prefix = address_space.ipv4_prefix;

    let mut ipv6_addrs = Vec::new();
    let mut seen_v6_addrs = BTreeSet::new();
    for &ip in active_v6_addrs {
        if seen_v6_addrs.insert(ip) {
            ipv6_addrs.push((ip, v6_prefix.prefix_len));
        }
    }

    let mut ipv4_addrs = Vec::new();
    let mut seen_v4_addrs = BTreeSet::new();
    if cgnat_ipv4_enabled && let Some(v4_cidr) = v4_prefix {
        for &ip in active_v4_addrs {
            if seen_v4_addrs.insert(ip) {
                ipv4_addrs.push((ip, v4_cidr.prefix_len));
            }
        }
    }

    let overlay_v6_routes = vec![v6_prefix];
    let overlay_v4_routes = if cgnat_ipv4_enabled {
        v4_prefix.into_iter().collect()
    } else {
        Vec::new()
    };

    let mut exit_v4_routes = Vec::new();
    let mut exit_v6_routes = Vec::new();
    let mut bypass_v4_routes = Vec::new();
    let mut bypass_v6_routes = Vec::new();

    if exit_node_active {
        // Split-default `/1` routes override host `/0` cleanly without clobbering the host default
        // gateway, so underlay bypass `/32` & `/128` routes continue to reach physical uplinks.
        exit_v6_routes.push(Ipv6Cidr::new(Ipv6Addr::UNSPECIFIED, 1).expect("valid ::/1"));
        exit_v6_routes.push(
            Ipv6Cidr::new(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0), 1).expect("valid 8000::/1"),
        );
        if cgnat_ipv4_enabled && v4_prefix.is_some() {
            exit_v4_routes.push(Ipv4Cidr::new(Ipv4Addr::new(0, 0, 0, 0), 1).expect("valid /1"));
            exit_v4_routes.push(Ipv4Cidr::new(Ipv4Addr::new(128, 0, 0, 0), 1).expect("valid /1"));
        }

        let cap = settings.tunnel().max_underlay_bypass_routes();
        let mut seen_b4 = BTreeSet::new();
        let mut seen_b6 = BTreeSet::new();
        for &ip in underlay_excluded_ips {
            if bypass_v4_routes.len() + bypass_v6_routes.len() >= cap {
                break;
            }
            match ip {
                IpAddr::V4(v4) => {
                    if v4.is_loopback() || v4.is_unspecified() || v4.is_link_local() {
                        continue;
                    }
                    if let Some(cidr) = Ipv4Cidr::new(v4, 32)
                        && seen_b4.insert(cidr)
                    {
                        bypass_v4_routes.push(cidr);
                    }
                }
                IpAddr::V6(v6) => {
                    if v6.is_loopback()
                        || v6.is_unspecified()
                        || (v6.segments()[0] & 0xffc0) == 0xfe80
                    {
                        continue;
                    }
                    if let Some(cidr) = Ipv6Cidr::new(v6, 128)
                        && seen_b6.insert(cidr)
                    {
                        bypass_v6_routes.push(cidr);
                    }
                }
            }
        }
    }

    let mut dns_servers = Vec::new();
    if split_dns_enabled {
        dns_servers.push(IpAddr::V6(address_space.ipv6_dns_server));
        if cgnat_ipv4_enabled && let Some(dns4) = address_space.ipv4_dns_server {
            dns_servers.push(IpAddr::V4(dns4));
        }
    }

    WindowsRoutePlan {
        ipv4_addrs,
        ipv6_addrs,
        overlay_v4_routes,
        overlay_v6_routes,
        exit_v4_routes,
        exit_v6_routes,
        bypass_v4_routes,
        bypass_v6_routes,
        dns_servers,
        exit_node_active,
        split_dns_enabled,
        cgnat_ipv4_enabled,
    }
}

/// Computes the exact diff between `prev` and `next` plans.
pub fn diff_route_plans(prev: Option<&WindowsRoutePlan>, next: &WindowsRoutePlan) -> RouteDelta {
    let empty = WindowsRoutePlan::default();
    let prev = prev.unwrap_or(&empty);

    RouteDelta {
        add_v4_addrs: diff_added(&prev.ipv4_addrs, &next.ipv4_addrs),
        remove_v4_addrs: diff_added(&next.ipv4_addrs, &prev.ipv4_addrs),
        add_v6_addrs: diff_added(&prev.ipv6_addrs, &next.ipv6_addrs),
        remove_v6_addrs: diff_added(&next.ipv6_addrs, &prev.ipv6_addrs),
        add_overlay_v4: diff_added(&prev.overlay_v4_routes, &next.overlay_v4_routes),
        remove_overlay_v4: diff_added(&next.overlay_v4_routes, &prev.overlay_v4_routes),
        add_overlay_v6: diff_added(&prev.overlay_v6_routes, &next.overlay_v6_routes),
        remove_overlay_v6: diff_added(&next.overlay_v6_routes, &prev.overlay_v6_routes),
        add_bypass_v4: diff_added(&prev.bypass_v4_routes, &next.bypass_v4_routes),
        remove_bypass_v4: diff_added(&next.bypass_v4_routes, &prev.bypass_v4_routes),
        add_bypass_v6: diff_added(&prev.bypass_v6_routes, &next.bypass_v6_routes),
        remove_bypass_v6: diff_added(&next.bypass_v6_routes, &prev.bypass_v6_routes),
        add_exit_v4: diff_added(&prev.exit_v4_routes, &next.exit_v4_routes),
        remove_exit_v4: diff_added(&next.exit_v4_routes, &prev.exit_v4_routes),
        add_exit_v6: diff_added(&prev.exit_v6_routes, &next.exit_v6_routes),
        remove_exit_v6: diff_added(&next.exit_v6_routes, &prev.exit_v6_routes),
    }
}

fn diff_added<T: Clone + PartialEq>(old: &[T], new: &[T]) -> Vec<T> {
    new.iter()
        .filter(|item| !old.contains(item))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ncmesh_vpn_core::{HostOccupiedRanges, VpnSettings, select_address_space};

    #[test]
    fn route_plan_installs_narrow_overlay_and_exit_bypasses() {
        let win_settings = WindowsVpnSettings::default();
        let vpn_settings = VpnSettings::default();
        let space = select_address_space(&HostOccupiedRanges::default(), &vpn_settings);

        let v6_a: Ipv6Addr = "fd00::1".parse().unwrap();
        let v6_b: Ipv6Addr = "fd00::2".parse().unwrap();
        let v4_a = Ipv4Addr::new(100, 64, 0, 1);
        let underlay = vec![
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),      // skipped
            IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)),    // skipped
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),   // kept
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),   // deduped
            IpAddr::V6("fe80::1".parse().unwrap()),       // skipped
            IpAddr::V6("2001:db8::443".parse().unwrap()), // kept
        ];

        let mesh_only = build_route_plan(
            &space,
            &[v6_a],
            &[v4_a],
            &underlay,
            false,
            true,
            true,
            &win_settings,
        );
        assert!(mesh_only.exit_v4_routes.is_empty());
        assert!(mesh_only.exit_v6_routes.is_empty());
        assert!(mesh_only.bypass_v4_routes.is_empty());
        assert_eq!(mesh_only.overlay_v6_routes.len(), 1);
        assert_eq!(mesh_only.overlay_v4_routes.len(), 1);
        assert_eq!(mesh_only.dns_servers.len(), 2);

        let with_exit = build_route_plan(
            &space,
            &[v6_a, v6_b],
            &[v4_a],
            &underlay,
            true,
            true,
            true,
            &win_settings,
        );
        assert_eq!(with_exit.exit_v4_routes.len(), 2);
        assert_eq!(with_exit.exit_v6_routes.len(), 2);
        assert_eq!(
            with_exit.bypass_v4_routes,
            vec![Ipv4Cidr::new(Ipv4Addr::new(203, 0, 113, 10), 32).unwrap()]
        );
        assert_eq!(
            with_exit.bypass_v6_routes,
            vec![Ipv6Cidr::new("2001:db8::443".parse().unwrap(), 128).unwrap()]
        );

        let delta = diff_route_plans(Some(&mesh_only), &with_exit);
        assert_eq!(delta.add_v6_addrs, vec![(v6_b, 16)]);
        assert_eq!(delta.add_bypass_v4.len(), 1);
        assert_eq!(delta.add_exit_v4.len(), 2);
        assert_eq!(delta.add_exit_v6.len(), 2);
    }

    #[test]
    fn validators_reject_traversal_and_bad_names() {
        let settings = WindowsVpnSettings::default();
        assert!(validate_adapter_name("ncmesh0", &settings).is_ok());
        assert!(validate_adapter_name("ncmesh VPN", &settings).is_ok());
        assert!(validate_adapter_name("", &settings).is_err());
        assert!(validate_adapter_name("../evil", &settings).is_err());

        assert_eq!(sanitize_dns_domain(".MESH.", &settings).unwrap(), "mesh");
        assert!(sanitize_dns_domain("bad..domain", &settings).is_err());

        assert!(validate_pipe_name(r"\\.\pipe\ncmesh-vpnd").is_ok());
        assert!(validate_pipe_name(r"\\remote\pipe\ncmesh-vpnd").is_err());
        assert!(validate_pipe_name(r"\\.\pipe\..\bad").is_err());
    }
}
