//! Windows privileged VPN daemon & CLI (`ncmesh-vpnd-win` / `ncmesh-vpnctl-win`).
//!
//! Coordinates `ncmesh-vpn-core`'s multi-identity `VpnHub` over a Wintun L3 adapter,
//! Win32 IP Helper routing/addresses, NRPT Split DNS, Windows Service Control Manager,
//! and a DACL-protected Windows Named Pipe IPC (`\\.\pipe\ncmesh-vpnd`).

pub mod dns;
pub mod dpapi;
pub mod ipc;
pub mod iphelper;
pub mod manager;
pub mod route_plan;
pub mod scm;
pub mod settings;
pub mod wintun;

pub use manager::{WindowsDaemonManager, WindowsTunnelSpec};
pub use settings::WindowsVpnSettings;
