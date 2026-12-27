//! `ncmesh-vpn-linux`: Linux kernel TUN daemon (`ncmesh-vpnd`) and CLI controller
//! (`ncmesh-vpnctl`) reflecting the macOS `MeshTunnelExtension` architecture on Linux,
//! including multi-interface coexistence, Netlink route/address/path management,
//! `systemd-resolved` `~mesh` split DNS, and Unix-socket JSON IPC.

pub mod dns;
pub mod ephemeral;
pub mod exit_nat;
pub mod hwkey;
pub mod ipc;
pub mod manager;
pub mod netlink;
pub mod netlink_wire;
pub mod route_plan;
pub mod settings;
pub mod tun;

pub use ephemeral::{EphemeralStateDir, RamFsStatus, check_ramfs};
pub use exit_nat::{ExitNatHandle, ExitNatSpec};
pub use hwkey::{
    AttachedHardwareKey, EnrollSlotOptions, HardwareKeyDriver, HardwareKeyEnvelope,
    HardwareKeyMode, HardwareKeyPresenceState, HardwareKeySlot, LinuxHardwareKeyDriver,
    UnlockedHardwareKeySession,
};
pub use manager::{DaemonManager, TunnelSpec};
pub use route_plan::{
    LinuxDnsSpec, LinuxRoutePlan, RouteDelta, build_route_plan, partition_canonical_underlay_ips,
    sanitize_dns_domain, validate_interface_name,
};
pub use settings::LinuxVpnSettings;
