pub mod checks;
pub mod dpi;
#[cfg(target_os = "linux")]
pub mod fault;
pub mod path;
#[cfg(target_os = "linux")]
pub mod proc;
#[cfg(target_os = "linux")]
pub mod scenario;
pub mod settings;
#[cfg(target_os = "linux")]
pub mod statefs;
#[cfg(target_os = "linux")]
pub mod vm;
#[cfg(target_os = "linux")]
pub mod webrtc_client;
#[cfg(target_os = "linux")]
pub mod world;

pub use checks::Checks;
pub use path::{Event, Path, Transport, parse_line};
#[cfg(target_os = "linux")]
pub use proc::{Flow, Node, NodeArgs, Relay, Steps};
#[cfg(target_os = "linux")]
pub use scenario::{Pair, Plan, lan_ip, watch_health};
pub use settings::{
    DEFAULT_SEND_INTERVAL_MS, DIRECT_RETURN, DIRECT_RETURN_TWO_RELAYS, DOZE_ASLEEP, DOZE_AWAKE,
    DOZE_CYCLES, DPI_CONNECT_FAIL_LIMIT, EXPECT_TIMEOUT, FREEZE_LONG, FREEZE_SHORT,
    HANDOVER_BLACKOUT, IDLE_DIRECT_MAX_PACKETS, IDLE_RELAY_MAX_PACKETS, IDLE_WINDOW, LAB_LINK_MTU,
    LOSS_MOVE, LOSS_RETURN, LOSSY_HANDSHAKE_LIMIT, MOBILE_LINK, OFFLINE_LONG, OFFLINE_SHORT,
    POLL_INTERVAL, RADIO_SPIKE, RADIO_SPIKE_MS, RECOVERY_DEFAULT, RECOVERY_FAST, REGION_DELAY_MS,
    RELAY_DELAY_MS, RELAY_RETURN, RELAY_TCP, RELAY_TCP_ALT, RELAY_UDP, RELAY_UDP_443, RELAY_WEBRTC,
    RESUME_LIMIT, SECOND, SETTLE_WINDOW, STALE_LOSS_SOAK, STATE_FS_KIB, STEADY_MIN_RATIO,
    WEBRTC_BLOCKED_TIMEOUT, WEBRTC_FORWARD_MAX_INNER, WEBRTC_HANDSHAKE_TIMEOUT, WEBRTC_IO_TIMEOUT,
    WEBRTC_LOSSY_HANDSHAKE_TIMEOUT, min_messages,
};
#[cfg(target_os = "linux")]
pub use statefs::StateFs;
#[cfg(target_os = "linux")]
pub use vm::{IdleVm, Vm, disk_file, disk_file_len, vm_enabled};
#[cfg(target_os = "linux")]
pub use world::{
    Kind, PairOpts, Regions, Site, SiteOpts, World, connect_pair, connect_pair_with, nat64,
};

#[cfg(target_os = "linux")]
pub fn enabled() -> bool {
    std::env::var("MESH_NETLAB").as_deref() == Ok("1")
}

#[cfg(target_os = "linux")]
pub fn init() {
    if !enabled() {
        return;
    }
    if let Err(err) = patchbay::init_userns() {
        panic!(
            "patchbay::init_userns() failed ({err}); ensure unprivileged user namespaces are enabled (sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0)"
        );
    }
}
