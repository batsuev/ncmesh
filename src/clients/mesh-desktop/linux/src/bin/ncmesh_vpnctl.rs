//! `ncmesh-vpnctl`: CLI controller for `ncmesh-vpnd` over its Unix domain socket.
//!
//! Mirrors macOS `ExtensionIPCClient` actions plus multi-interface `list` and `--interface`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use ncmesh_vpn_core::VpnSettings;
use ncmesh_vpn_core::identity_backup::{
    export_identity_backup, export_raw_seed, import_identity_backup,
};
use ncmesh_vpn_linux::LinuxVpnSettings;
use ncmesh_vpn_linux::hwkey::{
    EnrollSlotOptions, HardwareKeyDriver, HardwareKeyMode, LinuxHardwareKeyDriver,
    add_hardware_key_slot, enroll_hardware_key, list_hardware_key_slots, remove_hardware_key_slot,
    unseal_hardware_key_seed, verify_hardware_key_unlock,
};
use ncmesh_vpn_linux::ipc::{JsonValue, encode_object};
use serde_json::{Value, json};

#[derive(Debug, Parser)]
#[command(
    name = "ncmesh-vpnctl",
    version,
    about = "Control client for ncmesh-vpnd"
)]
struct Cli {
    /// Path to the `ncmesh-vpnd` Unix domain socket.
    #[arg(long)]
    socket: Option<PathBuf>,

    /// Target interface name when `ncmesh-vpnd` manages multiple tunnels.
    #[arg(short = 'i', long)]
    interface: Option<String>,

    /// Output raw JSON response from the daemon IPC socket (useful for scripts).
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// List all managed Linux TUN interfaces.
    List,
    /// Print full JSON state snapshot (matches macOS get_snapshot).
    Status,
    /// Print tunnel interface metadata (matches macOS get_tunnel_info).
    Info,
    /// Print redacted diagnostics bundle (matches macOS get_diagnostics).
    Diagnostics,
    /// Pair or connect to a peer using an ncmesh:// URI.
    Pair { uri: String },
    /// Print this node's shareable ncmesh:// URI.
    Share {
        /// Share public NodeId URI instead of permanent private address.
        #[arg(long)]
        public: bool,
        /// Omit configured operator relays from URI.
        #[arg(long)]
        no_relays: bool,
        /// Embed direct LAN hint (suppressed in relay-only mode).
        #[arg(long)]
        direct: bool,
    },
    /// Set or clear active Exit Node.
    Exit {
        /// Peer NodeId, short_id, or name (omit with --clear to disable Exit Node).
        peer: Option<String>,
        /// Clear the active Exit Node and return to mesh-only routing.
        #[arg(long)]
        clear: bool,
    },
    /// Allow or revoke Exit Node L3 anti-spoof authorization for a peer.
    AllowExit {
        peer: String,
        #[arg(action = clap::ArgAction::Set)]
        allowed: bool,
    },
    /// Toggle relay-only privacy mode.
    RelayOnly {
        #[arg(action = clap::ArgAction::Set)]
        enabled: bool,
    },
    /// Toggle opt-in community/volunteer edge relay discovery.
    CommunityRelays {
        #[arg(action = clap::ArgAction::Set)]
        enabled: bool,
    },
    /// Toggle *.mesh split DNS.
    SplitDns {
        #[arg(action = clap::ArgAction::Set)]
        enabled: bool,
    },
    /// Toggle IPv4 overlay mapping.
    CgnatIpv4 {
        #[arg(action = clap::ArgAction::Set)]
        enabled: bool,
    },
    /// Enable or disable accepting new inbound peer enrollments (false = paired-only).
    InboundPairing {
        #[arg(action = clap::ArgAction::Set)]
        allowed: bool,
    },
    /// Add a UDP or TCP/443 relay endpoint.
    AddRelay {
        endpoint: String,
        #[arg(long)]
        tcp: bool,
    },
    /// Remove a configured relay endpoint.
    RemoveRelay {
        endpoint: String,
        #[arg(long)]
        tcp: bool,
    },
    /// Restore default operator relays.
    RestoreRelays,
    /// Trigger path re-probe / reconnect for a peer.
    Reprobe { peer: String },
    /// Rename a peer (updates split DNS without restarting the tunnel).
    Rename { peer: String, new_name: String },
    /// Bind a custom *.mesh DNS name (e.g. "api" or "db.staging") to a paired peer.
    DnsBind { label: String, peer: String },
    /// Remove a custom *.mesh DNS name binding.
    DnsUnbind { label: String },
    /// List custom *.mesh DNS name bindings.
    DnsList,
    /// Disconnect an active peer session without removing or revoking the peer.
    Disconnect { peer: String },
    /// Unpair and remove a peer (preserving anti-replay .seq/.floor files).
    Remove { peer: String },
    /// Send an E2E diagnostic ping to a connected peer.
    Ping { peer: String },
    /// Trigger OS wake / underlay re-probe across the tunnel.
    Wake,
    /// Export this node's identity into a cross-OS encrypted .ncmesh-id backup (or raw .crypto_seed).
    ExportIdentity {
        /// Durable state directory (defaults to <default_state_dir>/<interface>, e.g. /var/lib/ncmesh/ncmesh0).
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Optional external .crypto_seed directory (defaults to --state-dir).
        #[arg(long)]
        seed_dir: Option<PathBuf>,
        /// Output file path (0600). Required for --raw-seed; prints ASCII armor to stdout if omitted.
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,
        /// Environment variable containing the backup passphrase (default: NCMESH_BACKUP_PASSPHRASE).
        #[arg(long)]
        passphrase_env: Option<String>,
        /// Read backup passphrase from a file (first line, trimmed of trailing newline).
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
        /// Export raw unencrypted 32-byte .crypto_seed (0600) for mesh-node/NormFS/Station interop.
        #[arg(long)]
        raw_seed: bool,
        /// Overwrite output file if it already exists.
        #[arg(long)]
        force: bool,
    },
    /// Verify, decrypt, and atomically restore a cross-OS encrypted .ncmesh-id backup.
    ImportIdentity {
        /// Path to encrypted .ncmesh-id backup file (or "-" to read from stdin).
        input: PathBuf,
        /// Target durable state directory (defaults to <default_state_dir>/<interface>, e.g. /var/lib/ncmesh/ncmesh0).
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Optional external .crypto_seed directory (defaults to --state-dir).
        #[arg(long)]
        seed_dir: Option<PathBuf>,
        /// Environment variable containing the backup passphrase (default: NCMESH_BACKUP_PASSPHRASE).
        #[arg(long)]
        passphrase_env: Option<String>,
        /// Read backup passphrase from a file (first line, trimmed of trailing newline).
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Manage hardware security keys (FIDO2 hmac-secret for YubiKey/Nitrokey/SoloKey/Titan/etc. or OTP ChalResp).
    #[command(name = "hwkey", alias = "yubikey")]
    HwKey {
        #[command(subcommand)]
        command: HwKeyCmd,
    },
}

#[derive(Debug, Subcommand)]
enum HwKeyCmd {
    /// Seal .crypto_seed into .crypto_seed.hwkey using a hardware security key and wipe plaintext seed.
    Enroll {
        /// Hardware key mode: 'fido2' (standard FIDO2 hmac-secret, default) or 'chalresp' (OTP HMAC-SHA1).
        #[arg(long, default_value = "fido2")]
        mode: String,
        /// OTP challenge-response slot (1 or 2; only used with --mode chalresp).
        #[arg(long, default_value_t = 2)]
        slot: u8,
        /// Friendly label for this key slot (default: "primary").
        #[arg(long)]
        label: Option<String>,
        /// Require FIDO2 PIN/UV when unlocking (--mode fido2).
        #[arg(long)]
        pin: bool,
        /// Optional explicit FIDO2 HID device node (e.g. /dev/hidraw3).
        #[arg(long)]
        device: Option<String>,
        /// Optional hardware key serial number when multiple keys are attached.
        #[arg(long)]
        serial: Option<String>,
        /// Mint a fresh 32-byte identity seed if .crypto_seed does not exist yet.
        #[arg(long)]
        generate: bool,
        /// Durable state directory (defaults to <default_state_dir>/<interface>).
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Optional external seed directory (defaults to --state-dir).
        #[arg(long)]
        seed_dir: Option<PathBuf>,
    },
    /// Enroll an additional (backup) hardware security key into an existing .crypto_seed.hwkey.
    Add {
        /// Hardware key mode: 'fido2' (standard FIDO2 hmac-secret, default) or 'chalresp' (OTP HMAC-SHA1).
        #[arg(long, default_value = "fido2")]
        mode: String,
        /// OTP challenge-response slot (1 or 2; only used with --mode chalresp).
        #[arg(long, default_value_t = 2)]
        slot: u8,
        /// Friendly label for this backup key slot (e.g. "backup-nitrokey").
        #[arg(long)]
        label: Option<String>,
        /// Require FIDO2 PIN/UV when unlocking (--mode fido2).
        #[arg(long)]
        pin: bool,
        /// Optional explicit FIDO2 HID device node (e.g. /dev/hidraw3).
        #[arg(long)]
        device: Option<String>,
        /// Optional hardware key serial number for the new key being enrolled.
        #[arg(long)]
        serial: Option<String>,
        /// Durable state directory (defaults to <default_state_dir>/<interface>).
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Optional external seed directory (defaults to --state-dir).
        #[arg(long)]
        seed_dir: Option<PathBuf>,
    },
    /// List enrolled hardware security key slots and attachment status.
    List {
        /// Durable state directory (defaults to <default_state_dir>/<interface>).
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Optional external seed directory (defaults to --state-dir).
        #[arg(long)]
        seed_dir: Option<PathBuf>,
    },
    /// Remove an enrolled hardware security key slot by id or label (refuses removing the last slot).
    Remove {
        /// Slot id (e.g. "key-2") or label (e.g. "backup-1").
        slot: String,
        /// Durable state directory (defaults to <default_state_dir>/<interface>).
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Optional external seed directory (defaults to --state-dir).
        #[arg(long)]
        seed_dir: Option<PathBuf>,
    },
    /// Verify that an attached hardware security key cleanly unlocks .crypto_seed.hwkey.
    Verify {
        /// Durable state directory (defaults to <default_state_dir>/<interface>).
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Optional external seed directory (defaults to --state-dir).
        #[arg(long)]
        seed_dir: Option<PathBuf>,
    },
    /// Decrypt .crypto_seed.hwkey back into a 0600 plaintext .crypto_seed on disk and remove the envelope.
    Unseal {
        /// Durable state directory (defaults to <default_state_dir>/<interface>).
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Optional external seed directory (defaults to --state-dir).
        #[arg(long)]
        seed_dir: Option<PathBuf>,
    },
}

fn build_request_json(cli: &Cli) -> Result<String, String> {
    let mut fields: Vec<(&str, JsonValue)> = Vec::new();
    if let Some(ref iface) = cli.interface {
        fields.push(("interface", JsonValue::String(iface.clone())));
    }

    match &cli.command {
        Cmd::List => fields.push(("action", JsonValue::String("list_tunnels".into()))),
        Cmd::Status => fields.push(("action", JsonValue::String("get_snapshot".into()))),
        Cmd::Info => fields.push(("action", JsonValue::String("get_tunnel_info".into()))),
        Cmd::Diagnostics => fields.push(("action", JsonValue::String("get_diagnostics".into()))),
        Cmd::Pair { uri } => {
            fields.push(("action", JsonValue::String("pair_uri".into())));
            fields.push(("uri", JsonValue::String(uri.clone())));
        }
        Cmd::Share {
            public,
            no_relays,
            direct,
        } => {
            fields.push(("action", JsonValue::String("share_uri".into())));
            fields.push(("permanent_private", JsonValue::Bool(!*public)));
            fields.push(("include_relays", JsonValue::Bool(!*no_relays)));
            fields.push(("include_direct", JsonValue::Bool(*direct)));
        }
        Cmd::Exit { peer, clear } => {
            fields.push(("action", JsonValue::String("set_exit_node".into())));
            let target = if *clear {
                None
            } else {
                match peer {
                    Some(p) if !p.is_empty() => Some(p.clone()),
                    _ => return Err("specify a peer ID/name or pass --clear".to_string()),
                }
            };
            fields.push((
                "peer_id",
                match target {
                    Some(p) => JsonValue::String(p),
                    None => JsonValue::Null,
                },
            ));
        }
        Cmd::AllowExit { peer, allowed } => {
            fields.push(("action", JsonValue::String("set_peer_exit_allowed".into())));
            fields.push(("peer_id", JsonValue::String(peer.clone())));
            fields.push(("allowed", JsonValue::Bool(*allowed)));
        }
        Cmd::RelayOnly { enabled } => {
            fields.push(("action", JsonValue::String("set_relay_only".into())));
            fields.push(("enabled", JsonValue::Bool(*enabled)));
        }
        Cmd::CommunityRelays { enabled } => {
            fields.push((
                "action",
                JsonValue::String("set_community_relays_enabled".into()),
            ));
            fields.push(("enabled", JsonValue::Bool(*enabled)));
        }
        Cmd::SplitDns { enabled } => {
            fields.push(("action", JsonValue::String("set_split_dns".into())));
            fields.push(("enabled", JsonValue::Bool(*enabled)));
        }
        Cmd::CgnatIpv4 { enabled } => {
            fields.push(("action", JsonValue::String("set_cgnat_ipv4".into())));
            fields.push(("enabled", JsonValue::Bool(*enabled)));
        }
        Cmd::InboundPairing { allowed } => {
            fields.push((
                "action",
                JsonValue::String("set_inbound_pairing_allowed".into()),
            ));
            fields.push(("allowed", JsonValue::Bool(*allowed)));
        }
        Cmd::AddRelay { endpoint, tcp } => {
            fields.push(("action", JsonValue::String("add_relay".into())));
            fields.push(("address", JsonValue::String(endpoint.clone())));
            fields.push(("is_tcp", JsonValue::Bool(*tcp)));
        }
        Cmd::RemoveRelay { endpoint, tcp } => {
            fields.push(("action", JsonValue::String("remove_relay".into())));
            fields.push(("address", JsonValue::String(endpoint.clone())));
            fields.push(("is_tcp", JsonValue::Bool(*tcp)));
        }
        Cmd::RestoreRelays => {
            fields.push(("action", JsonValue::String("restore_default_relays".into())));
        }
        Cmd::Reprobe { peer } => {
            fields.push(("action", JsonValue::String("reprobe_peer".into())));
            fields.push(("peer_id", JsonValue::String(peer.clone())));
        }
        Cmd::Rename { peer, new_name } => {
            fields.push(("action", JsonValue::String("rename_peer".into())));
            fields.push(("peer_id", JsonValue::String(peer.clone())));
            fields.push(("new_name", JsonValue::String(new_name.clone())));
        }
        Cmd::DnsBind { label, peer } => {
            fields.push(("action", JsonValue::String("bind_dns_name".into())));
            fields.push(("label", JsonValue::String(label.clone())));
            fields.push(("peer_id", JsonValue::String(peer.clone())));
        }
        Cmd::DnsUnbind { label } => {
            fields.push(("action", JsonValue::String("unbind_dns_name".into())));
            fields.push(("label", JsonValue::String(label.clone())));
        }
        Cmd::DnsList => {
            fields.push(("action", JsonValue::String("list_dns_bindings".into())));
        }
        Cmd::Disconnect { peer } => {
            fields.push(("action", JsonValue::String("disconnect_peer".into())));
            fields.push(("peer_id", JsonValue::String(peer.clone())));
        }
        Cmd::Remove { peer } => {
            fields.push(("action", JsonValue::String("remove_peer".into())));
            fields.push(("peer_id", JsonValue::String(peer.clone())));
        }
        Cmd::Ping { peer } => {
            fields.push(("action", JsonValue::String("ping_peer".into())));
            fields.push(("peer_id", JsonValue::String(peer.clone())));
        }
        Cmd::Wake => fields.push(("action", JsonValue::String("notify_wake".into()))),
        Cmd::ExportIdentity { .. } | Cmd::ImportIdentity { .. } | Cmd::HwKey { .. } => {
            return Err("local identity/hwkey commands run locally without daemon IPC".to_string());
        }
    }

    Ok(encode_object(&fields))
}

/// Formats an IPC daemon response for human CLI consumption (unless `--json` is set).
/// Returns `(stdout_or_stderr_text, is_error)`.
fn format_response(cmd: &Cmd, raw: &str, json_mode: bool) -> (String, bool) {
    if json_mode {
        let is_err = serde_json::from_str::<Value>(raw)
            .ok()
            .and_then(|v| v.get("ok").and_then(Value::as_bool))
            == Some(false);
        return (raw.to_string(), is_err);
    }

    // `diagnostics` returns plain text directly from the daemon.
    if matches!(cmd, Cmd::Diagnostics) && !raw.trim_start().starts_with('{') {
        return (raw.to_string(), false);
    }

    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return (raw.to_string(), false);
    };

    if val.get("ok").and_then(Value::as_bool) == Some(false) {
        let msg = val
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("request failed");
        return (format!("error: {msg}"), true);
    }

    match cmd {
        Cmd::Share { .. } => {
            if let Some(uri) = val.get("uri").and_then(Value::as_str) {
                (uri.to_string(), false)
            } else {
                (raw.to_string(), false)
            }
        }
        Cmd::List => {
            let Some(tunnels) = val.get("tunnels").and_then(Value::as_array) else {
                return (raw.to_string(), false);
            };
            if tunnels.is_empty() {
                return ("No tunnels running.".to_string(), false);
            }
            let mut lines = Vec::with_capacity(tunnels.len() + 1);
            lines.push(format!(
                "{:<12} {:<8} {:<22} {:<39} {:<16} {}",
                "INTERFACE", "STATUS", "MODE", "OVERLAY IPV6", "OVERLAY IPV4", "PREFIXES"
            ));
            for t in tunnels {
                let iface = t.get("interface").and_then(Value::as_str).unwrap_or("-");
                let status = if t.get("running").and_then(Value::as_bool).unwrap_or(false) {
                    "up"
                } else {
                    "down"
                };
                let is_exit_server = t
                    .get("exit_server")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let is_ephemeral = t.get("ephemeral").and_then(Value::as_bool).unwrap_or(false);
                let is_hwkey = t.get("hwkey").and_then(Value::as_bool).unwrap_or(false);
                let mut mode_parts = Vec::new();
                if is_exit_server {
                    mode_parts.push("exit-server");
                }
                if is_ephemeral {
                    mode_parts.push("ephemeral");
                }
                if is_hwkey {
                    mode_parts.push("hwkey");
                }
                let mode = if mode_parts.is_empty() {
                    "client".to_string()
                } else {
                    mode_parts.join(",")
                };
                let v6 = t
                    .get("local_overlay_ipv6")
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                let v4 = t
                    .get("local_cgnat_ipv4")
                    .and_then(Value::as_str)
                    .unwrap_or("none");
                let v6p = t
                    .get("overlay_ipv6_prefix")
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                let v4p = t
                    .get("cgnat_ipv4_prefix")
                    .and_then(Value::as_str)
                    .unwrap_or("IPv6-only");
                lines.push(format!(
                    "{iface:<12} {status:<8} {mode:<22} {v6:<39} {v4:<16} {v6p}, {v4p}"
                ));
            }
            (lines.join("\n"), false)
        }
        Cmd::Info => {
            let mut lines = Vec::new();
            let s = |k: &str| val.get(k).and_then(Value::as_str);
            if let Some(iface) = s("interface_name") {
                let ifx = val
                    .get("ifindex")
                    .and_then(Value::as_i64)
                    .map(|n| format!(" (ifindex {n})"))
                    .unwrap_or_default();
                lines.push(format!("Interface:   {iface}{ifx}"));
            }
            if let Some(v6) = s("local_overlay_ipv6").or_else(|| s("overlay_ipv6")) {
                let p = s("overlay_ipv6_prefix").unwrap_or("");
                lines.push(format!("Overlay v6:  {v6} ({p})"));
            }
            if let Some(v4) = s("local_cgnat_ipv4").or_else(|| s("cgnat_ipv4")) {
                let p = s("cgnat_ipv4_prefix").unwrap_or("IPv6-only");
                lines.push(format!("Overlay v4:  {v4} ({p})"));
            }
            if let Some(dom) = s("split_dns_domain") {
                let enabled = val
                    .get("split_dns_enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                lines.push(format!(
                    "Split DNS:   *.{dom} ({})",
                    if enabled { "enabled" } else { "disabled" }
                ));
            }
            if let Some(exit_srv) = val.get("exit_server").and_then(Value::as_bool) {
                if exit_srv {
                    let wan = s("exit_wan_interface")
                        .map(|w| format!(" (WAN: {w})"))
                        .unwrap_or_default();
                    lines.push(format!("Exit Server: enabled{wan}"));
                } else {
                    lines.push("Exit Server: disabled".to_string());
                }
            }
            if let Some(eph) = val.get("ephemeral").and_then(Value::as_bool) {
                let is_hwkey = val.get("hwkey").and_then(Value::as_bool).unwrap_or(false);
                let identity_desc = if eph {
                    "ephemeral (RAM-only)".to_string()
                } else if is_hwkey {
                    let slot = s("hwkey_slot")
                        .map(|sl| format!(" · slot: {sl}"))
                        .unwrap_or_default();
                    format!("hardware-key (RAM-only, lock on detach{slot})")
                } else {
                    "persistent".to_string()
                };
                lines.push(format!("Identity:    {identity_desc}"));
            }
            if let Some(exit) = s("exit_node_id") {
                lines.push(format!("Exit Node:   {exit}"));
            }
            if let Some(probe) = s("address_space_probe_source").or_else(|| s("probe_source")) {
                lines.push(format!("Route Probe: {probe}"));
            }
            if let Some(dir) = s("state_dir") {
                lines.push(format!("State Dir:   {dir}"));
            }
            if lines.is_empty() {
                (raw.to_string(), false)
            } else {
                (lines.join("\n"), false)
            }
        }
        Cmd::Status => {
            let mut lines = Vec::new();
            let status = val
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let version = val.get("version").and_then(Value::as_str).unwrap_or("");
            let local = val.get("local");
            let fqdn = local
                .and_then(|l| l.get("fqdn"))
                .and_then(Value::as_str)
                .unwrap_or("-");
            let v6 = local
                .and_then(|l| l.get("overlay_ipv6"))
                .and_then(Value::as_str)
                .unwrap_or("-");
            let v4 = local
                .and_then(|l| l.get("cgnat_ipv4"))
                .and_then(Value::as_str)
                .unwrap_or("-");
            let listen = local
                .and_then(|l| l.get("listen_addr"))
                .and_then(Value::as_str)
                .unwrap_or("-");
            let mtu = val.get("mtu").and_then(Value::as_u64).unwrap_or(1280);
            lines.push(format!(
                "Node:   {fqdn}  status={status}  version={version}  mtu={mtu}"
            ));
            lines.push(format!("Local:  v6={v6}  v4={v4}  listen={listen}"));

            if let Some(peers) = val.get("peers").and_then(Value::as_array) {
                lines.push(format!("\nPeers ({}):", peers.len()));
                if peers.is_empty() {
                    lines.push("  (none paired)".to_string());
                } else {
                    for p in peers {
                        let name = p.get("fqdn").and_then(Value::as_str).unwrap_or("-");
                        let st = p.get("status").and_then(Value::as_str).unwrap_or("-");
                        let tr = p
                            .get("transport_label")
                            .and_then(Value::as_str)
                            .unwrap_or("-");
                        let rtt = p
                            .get("rtt_ms")
                            .and_then(Value::as_u64)
                            .map(|m| format!("{m} ms"))
                            .unwrap_or_else(|| "-".to_string());
                        let pv6 = p.get("overlay_ipv6").and_then(Value::as_str).unwrap_or("-");
                        let pv4 = p.get("cgnat_ipv4").and_then(Value::as_str).unwrap_or("-");
                        lines.push(format!(
                            "  {name:<24} {st:<10} {tr:<16} {rtt:<8} {pv6}  {pv4}"
                        ));
                    }
                }
            }

            if let Some(relays) = val.get("relays").and_then(Value::as_array) {
                lines.push(format!("\nRelays ({}):", relays.len()));
                for r in relays {
                    let addr = r.get("addr").and_then(Value::as_str).unwrap_or("-");
                    let proto = r.get("proto").and_then(Value::as_str).unwrap_or("-");
                    let st = r.get("status").and_then(Value::as_str).unwrap_or("-");
                    let rtt = r
                        .get("rtt_ms")
                        .and_then(Value::as_u64)
                        .map(|m| format!("{m} ms"))
                        .unwrap_or_else(|| "-".to_string());
                    lines.push(format!("  {addr:<28} {proto:<4} {st:<10} {rtt}"));
                    if let Some(eps) = r.get("resolved_endpoints").and_then(Value::as_array) {
                        for ep in eps {
                            let ip = ep.get("ip").and_then(Value::as_str).unwrap_or("-");
                            let ep_st = ep.get("status").and_then(Value::as_str).unwrap_or("-");
                            let ep_rtt = ep
                                .get("rtt_ms")
                                .and_then(Value::as_u64)
                                .map(|m| format!("{m} ms"))
                                .unwrap_or_else(|| ep_st.to_string());
                            let live = if ep.get("live").and_then(Value::as_bool).unwrap_or(false) {
                                " [active]"
                            } else {
                                ""
                            };
                            lines.push(format!("    - {ip:<39} {ep_rtt}{live}"));
                        }
                    }
                }
            }

            if let Some(bindings) = val.get("dns_bindings").and_then(Value::as_array)
                && !bindings.is_empty()
            {
                lines.push(format!("\nDNS Bindings ({}):", bindings.len()));
                for b in bindings {
                    let fqdn = b.get("fqdn").and_then(Value::as_str).unwrap_or("-");
                    let bv6 = b.get("overlay_ipv6").and_then(Value::as_str).unwrap_or("-");
                    let bv4 = b.get("cgnat_ipv4").and_then(Value::as_str).unwrap_or("-");
                    let nid = b.get("node_id").and_then(Value::as_str).unwrap_or("-");
                    lines.push(format!("  {fqdn:<26} {bv6:<39} {bv4:<16} {nid}"));
                }
            }

            (lines.join("\n"), false)
        }
        Cmd::DnsBind { .. } => {
            if let Some(fqdn) = val.get("fqdn").and_then(Value::as_str) {
                let nid = val.get("node_id").and_then(Value::as_str).unwrap_or("-");
                let v6 = val
                    .get("overlay_ipv6")
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                let v4 = val.get("cgnat_ipv4").and_then(Value::as_str).unwrap_or("-");
                (format!("Bound {fqdn} -> {nid} (v6={v6}, v4={v4})"), false)
            } else {
                ("ok".to_string(), false)
            }
        }
        Cmd::DnsUnbind { label } => (format!("Unbound {label}"), false),
        Cmd::DnsList => {
            let Some(bindings) = val.get("dns_bindings").and_then(Value::as_array) else {
                return (raw.to_string(), false);
            };
            if bindings.is_empty() {
                return (
                    "No custom *.mesh DNS bindings configured.".to_string(),
                    false,
                );
            }
            let mut lines = Vec::with_capacity(bindings.len() + 1);
            lines.push(format!(
                "{:<20} {:<26} {:<39} {:<16} {}",
                "LABEL", "FQDN", "OVERLAY IPV6", "OVERLAY IPV4", "NODE ID"
            ));
            for b in bindings {
                let label = b.get("label").and_then(Value::as_str).unwrap_or("-");
                let fqdn = b.get("fqdn").and_then(Value::as_str).unwrap_or("-");
                let v6 = b.get("overlay_ipv6").and_then(Value::as_str).unwrap_or("-");
                let v4 = b.get("cgnat_ipv4").and_then(Value::as_str).unwrap_or("-");
                let nid = b.get("node_id").and_then(Value::as_str).unwrap_or("-");
                lines.push(format!("{label:<20} {fqdn:<26} {v6:<39} {v4:<16} {nid}"));
            }
            (lines.join("\n"), false)
        }
        Cmd::Diagnostics => (raw.to_string(), false),
        _ => ("ok".to_string(), false),
    }
}

#[cfg(unix)]
fn read_tty_passphrase(prompt: &str) -> Result<String, String> {
    use std::os::unix::io::AsRawFd;

    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| {
            "no interactive TTY available; provide --passphrase-env, --passphrase-file, or NCMESH_BACKUP_PASSPHRASE"
                .to_string()
        })?;
    let fd = tty.as_raw_fd();
    let mut orig: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
        return Err("failed to read terminal attributes for passphrase prompt".to_string());
    }
    let mut no_echo = orig;
    no_echo.c_lflag &= !libc::ECHO;
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &no_echo) } != 0 {
        return Err("failed to disable terminal echo for passphrase prompt".to_string());
    }

    let _ = write!(tty, "{prompt}");
    let _ = tty.flush();

    let mut reader = io::BufReader::new(&tty);
    let mut line = String::new();
    let read_res = reader.read_line(&mut line);

    let _ = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &orig) };
    let _ = writeln!(tty);

    read_res.map_err(|e| format!("failed reading passphrase from TTY: {e}"))?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

#[cfg(not(unix))]
fn read_tty_passphrase(_prompt: &str) -> Result<String, String> {
    Err("provide --passphrase-env, --passphrase-file, or NCMESH_BACKUP_PASSPHRASE".to_string())
}

fn resolve_passphrase(
    passphrase_env: Option<&str>,
    passphrase_file: Option<&Path>,
    confirm: bool,
    linux_settings: &LinuxVpnSettings,
    vpn_settings: &VpnSettings,
) -> Result<String, String> {
    if let Some(path) = passphrase_file {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("cannot read passphrase file {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err("passphrase file must be a regular non-symlink file".to_string());
        }
        let max_len = vpn_settings
            .identity_backup()
            .max_passphrase_bytes()
            .saturating_add(4);
        let mut raw = Vec::new();
        File::open(path)
            .map_err(|e| format!("cannot open passphrase file {}: {e}", path.display()))?
            .take((max_len as u64).saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|e| format!("failed reading passphrase file: {e}"))?;
        if raw.len() > max_len {
            return Err("passphrase file exceeds maximum allowed length".to_string());
        }
        let text =
            String::from_utf8(raw).map_err(|_| "passphrase file is not valid UTF-8".to_string())?;
        return Ok(text
            .lines()
            .next()
            .unwrap_or("")
            .trim_end_matches('\r')
            .to_string());
    }

    if let Some(var) = passphrase_env {
        return std::env::var(var).map_err(|_| format!("environment variable {var} is not set"));
    }

    let default_var = linux_settings.ipc().default_backup_passphrase_env();
    if let Ok(val) = std::env::var(default_var) {
        return Ok(val);
    }

    let first = read_tty_passphrase("Backup passphrase: ")?;
    if confirm {
        let second = read_tty_passphrase("Confirm passphrase: ")?;
        if first != second {
            return Err("passphrases do not match".to_string());
        }
    }
    Ok(first)
}

fn write_private_output_file(
    path: &Path,
    data: &[u8],
    force: bool,
    mode: u32,
) -> Result<(), String> {
    if !force && fs::symlink_metadata(path).is_ok() {
        return Err(format!(
            "destination already exists: {} (pass --force to overwrite)",
            path.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "refusing to overwrite symlink or non-regular file {}",
            path.display()
        ));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let tmp_name = format!(
        ".ncmesh-export-{}-{}.tmp",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let tmp_path = parent.join(tmp_name);
    let write_res = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res.map_err(|e| format!("failed writing {}: {e}", path.display()))
}

struct ExportIdentityOpts<'a> {
    interface: Option<&'a str>,
    state_dir: Option<&'a Path>,
    seed_dir: Option<&'a Path>,
    out: Option<&'a Path>,
    passphrase_env: Option<&'a str>,
    passphrase_file: Option<&'a Path>,
    raw_seed: bool,
    force: bool,
    json_mode: bool,
}

struct ImportIdentityOpts<'a> {
    input: &'a Path,
    interface: Option<&'a str>,
    state_dir: Option<&'a Path>,
    seed_dir: Option<&'a Path>,
    passphrase_env: Option<&'a str>,
    passphrase_file: Option<&'a Path>,
    json_mode: bool,
}

fn resolve_identity_state_dir(
    explicit: Option<&Path>,
    interface: Option<&str>,
    linux_settings: &LinuxVpnSettings,
) -> Result<PathBuf, String> {
    if let Some(dir) = explicit {
        return Ok(dir.to_path_buf());
    }
    let tunnel = linux_settings.tunnel();
    let iface = interface
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| tunnel.default_interface_name());
    ncmesh_vpn_linux::validate_interface_name(iface, linux_settings)?;
    Ok(PathBuf::from(linux_settings.ipc().default_state_dir()).join(iface))
}

fn run_export_identity(
    opts: &ExportIdentityOpts<'_>,
    linux_settings: &LinuxVpnSettings,
    vpn_settings: &VpnSettings,
) -> Result<String, String> {
    let resolved_state =
        resolve_identity_state_dir(opts.state_dir, opts.interface, linux_settings)?;
    let effective_state = resolved_state.as_path();
    let effective_seed = opts.seed_dir.unwrap_or(effective_state);

    if opts.raw_seed {
        let out_path = opts.out.ok_or_else(|| {
            "--raw-seed requires --out <path> so raw seed bytes are never printed to a terminal"
                .to_string()
        })?;
        let res = export_raw_seed(effective_seed, out_path, opts.force, vpn_settings)
            .map_err(|e| e.to_string())?;
        if opts.json_mode {
            return Ok(encode_object(&[
                ("ok", JsonValue::Bool(true)),
                ("mode", JsonValue::String("raw_seed".into())),
                ("node_id", JsonValue::String(res.node_id.to_string())),
                ("short_id", JsonValue::String(res.short_id)),
                ("out", JsonValue::String(res.out_path.display().to_string())),
            ]));
        }
        return Ok(format!(
            "Exported raw 32-byte .crypto_seed (0600) to {}\nNode ID:  {}\nShort ID: {}\nWarning:  Keep this file offline and never run the same identity simultaneously on two online nodes.",
            res.out_path.display(),
            res.node_id,
            res.short_id,
        ));
    }

    let passphrase = resolve_passphrase(
        opts.passphrase_env,
        opts.passphrase_file,
        true,
        linux_settings,
        vpn_settings,
    )?;
    let res = export_identity_backup(effective_state, opts.seed_dir, &passphrase, vpn_settings)
        .map_err(|e| e.to_string())?;

    if let Some(out_path) = opts.out {
        write_private_output_file(
            out_path,
            res.armored.as_bytes(),
            opts.force,
            linux_settings.ipc().backup_file_mode(),
        )?;
        if opts.json_mode {
            return Ok(encode_object(&[
                ("ok", JsonValue::Bool(true)),
                ("mode", JsonValue::String("encrypted".into())),
                ("node_id", JsonValue::String(res.node_id.to_string())),
                ("short_id", JsonValue::String(res.short_id)),
                ("peer_files", JsonValue::Int(res.peer_files as i64)),
                ("has_desktop_state", JsonValue::Bool(res.has_desktop_state)),
                ("out", JsonValue::String(out_path.display().to_string())),
            ]));
        }
        return Ok(format!(
            "Exported encrypted cross-OS identity backup (0600) to {}\nNode ID:       {}\nShort ID:      {}\nPeer files:    {}\nDesktop state: {}\nWarning:       Never run the same identity simultaneously on two online devices.",
            out_path.display(),
            res.node_id,
            res.short_id,
            res.peer_files,
            if res.has_desktop_state {
                "included"
            } else {
                "none"
            },
        ));
    }

    if opts.json_mode {
        Ok(res.to_ok_json())
    } else {
        Ok(res.armored)
    }
}

fn run_import_identity(
    opts: &ImportIdentityOpts<'_>,
    linux_settings: &LinuxVpnSettings,
    vpn_settings: &VpnSettings,
) -> Result<String, String> {
    let resolved_state =
        resolve_identity_state_dir(opts.state_dir, opts.interface, linux_settings)?;
    let effective_state = resolved_state.as_path();
    let max_armored = vpn_settings.identity_backup().max_armored_bytes();

    let mut raw = Vec::new();
    if opts.input == Path::new("-") {
        io::stdin()
            .take((max_armored as u64).saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|e| format!("failed reading backup from stdin: {e}"))?;
    } else {
        let meta = fs::symlink_metadata(opts.input)
            .map_err(|e| format!("cannot read backup file {}: {e}", opts.input.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err("backup file must be a regular non-symlink file".to_string());
        }
        File::open(opts.input)
            .map_err(|e| format!("cannot open backup file {}: {e}", opts.input.display()))?
            .take((max_armored as u64).saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|e| format!("failed reading backup file: {e}"))?;
    }
    if raw.len() > max_armored {
        return Err("backup file exceeds maximum allowed size".to_string());
    }
    let armored = String::from_utf8(raw)
        .map_err(|_| "backup file is not valid UTF-8 ASCII armor".to_string())?;

    let passphrase = resolve_passphrase(
        opts.passphrase_env,
        opts.passphrase_file,
        false,
        linux_settings,
        vpn_settings,
    )?;
    let res = import_identity_backup(
        effective_state,
        opts.seed_dir,
        &armored,
        &passphrase,
        vpn_settings,
    )
    .map_err(|e| e.to_string())?;

    if opts.json_mode {
        return Ok(res.to_ok_json());
    }
    Ok(format!(
        "Restored identity into {}\nNode ID:       {}\nShort ID:      {}\nPeer files:    {}\nDesktop state: {}\nSame identity: {}\nNext step:     Restart ncmesh-vpnd to load the restored identity.",
        effective_state.display(),
        res.node_id,
        res.short_id,
        res.peer_files,
        if res.restored_desktop_state {
            "restored"
        } else {
            "none"
        },
        if res.same_identity {
            "yes (monotonic counters preserved)"
        } else {
            "no (replaced previous identity)"
        },
    ))
}

fn run_hwkey_command(
    cmd: &HwKeyCmd,
    interface: Option<&str>,
    json_mode: bool,
    driver: &dyn HardwareKeyDriver,
    settings: &LinuxVpnSettings,
) -> Result<String, String> {
    match cmd {
        HwKeyCmd::Enroll {
            mode,
            slot,
            label,
            pin,
            device,
            serial,
            generate,
            state_dir,
            seed_dir,
        } => {
            let effective_state =
                resolve_identity_state_dir(state_dir.as_deref(), interface, settings)?;
            let parsed_mode = HardwareKeyMode::parse(mode)?;
            let mut opts = EnrollSlotOptions::new(parsed_mode, settings);
            opts.chalresp_slot = *slot;
            opts.label = label.clone();
            opts.pin_required = *pin;
            opts.target_device = device.clone();
            opts.target_serial = serial.clone();
            opts.generate_if_missing = *generate;

            let (env, enrolled) = enroll_hardware_key(
                &effective_state,
                seed_dir.as_deref(),
                &opts,
                driver,
                settings,
            )?;
            if json_mode {
                return Ok(json!({
                    "ok": true,
                    "node_id": env.node_id.to_string(),
                    "slot_id": enrolled.id,
                    "label": enrolled.label,
                    "mode": enrolled.mode.as_str(),
                    "vendor_id": enrolled.vendor_id,
                    "product_id": enrolled.product_id,
                    "serial": enrolled.serial,
                    "product": enrolled.product,
                    "slots_total": env.slots.len(),
                })
                .to_string());
            }
            Ok(format!(
                "Enrolled hardware key slot '{}' ({})\nNode ID: {}\nMode:    {}\nDevice:  {} (serial: {})\nPlaintext .crypto_seed wiped from disk; start daemon with `ncmesh-vpnd --hwkey`.",
                enrolled.id,
                enrolled.label,
                env.node_id,
                enrolled.mode,
                enrolled.product.as_deref().unwrap_or("USB Security Key"),
                enrolled.serial.as_deref().unwrap_or("n/a"),
            ))
        }
        HwKeyCmd::Add {
            mode,
            slot,
            label,
            pin,
            device,
            serial,
            state_dir,
            seed_dir,
        } => {
            let effective_state =
                resolve_identity_state_dir(state_dir.as_deref(), interface, settings)?;
            let parsed_mode = HardwareKeyMode::parse(mode)?;
            let mut opts = EnrollSlotOptions::new(parsed_mode, settings);
            opts.chalresp_slot = *slot;
            opts.label = label.clone();
            opts.pin_required = *pin;
            opts.target_device = device.clone();
            opts.target_serial = serial.clone();

            let (env, added) = add_hardware_key_slot(
                &effective_state,
                seed_dir.as_deref(),
                &opts,
                driver,
                settings,
            )?;
            if json_mode {
                return Ok(json!({
                    "ok": true,
                    "node_id": env.node_id.to_string(),
                    "slot_id": added.id,
                    "label": added.label,
                    "mode": added.mode.as_str(),
                    "vendor_id": added.vendor_id,
                    "product_id": added.product_id,
                    "serial": added.serial,
                    "product": added.product,
                    "slots_total": env.slots.len(),
                })
                .to_string());
            }
            Ok(format!(
                "Added backup hardware key slot '{}' ({})\nNode ID:     {}\nMode:        {}\nSlots total: {}",
                added.id,
                added.label,
                env.node_id,
                added.mode,
                env.slots.len(),
            ))
        }
        HwKeyCmd::List {
            state_dir,
            seed_dir,
        } => {
            let effective_state =
                resolve_identity_state_dir(state_dir.as_deref(), interface, settings)?;
            let st =
                list_hardware_key_slots(&effective_state, seed_dir.as_deref(), driver, settings)?;
            if json_mode {
                let slots_json: Vec<Value> = st
                    .slots
                    .iter()
                    .map(|s| {
                        json!({
                            "id": s.id,
                            "label": s.label,
                            "mode": s.mode.as_str(),
                            "vendor_id": s.vendor_id,
                            "product_id": s.product_id,
                            "serial": s.serial,
                            "product": s.product,
                            "chalresp_slot": s.chalresp_slot,
                            "pin_required": s.pin_required,
                            "attached": s.attached,
                        })
                    })
                    .collect();
                return Ok(json!({
                    "ok": true,
                    "envelope": st.envelope_path.display().to_string(),
                    "node_id": st.node_id.to_string(),
                    "plaintext_seed_present": st.plaintext_seed_present,
                    "slots": slots_json,
                })
                .to_string());
            }
            let mut lines = vec![
                format!("Envelope:  {}", st.envelope_path.display()),
                format!("Node ID:   {}", st.node_id),
                format!(
                    "Plaintext: {}",
                    if st.plaintext_seed_present {
                        "WARNING: .crypto_seed still present on disk!"
                    } else {
                        "absent (sealed)"
                    }
                ),
                String::new(),
                format!(
                    "{:<8} {:<18} {:<20} {:<12} {:<10} {}",
                    "SLOT", "LABEL", "MODE", "SERIAL", "ATTACHED", "DEVICE"
                ),
            ];
            for s in &st.slots {
                let vid_pid = match (&s.vendor_id, &s.product_id) {
                    (Some(v), Some(p)) => format!("{v}:{p}"),
                    _ => String::new(),
                };
                let dev = match (&s.product, vid_pid.is_empty()) {
                    (Some(prod), false) => format!("{prod} ({vid_pid})"),
                    (Some(prod), true) => prod.clone(),
                    (None, false) => vid_pid,
                    (None, true) => "-".to_string(),
                };
                lines.push(format!(
                    "{:<8} {:<18} {:<20} {:<12} {:<10} {}",
                    s.id,
                    s.label,
                    s.mode.as_str(),
                    s.serial.as_deref().unwrap_or("-"),
                    if s.attached { "yes" } else { "no" },
                    dev,
                ));
            }
            Ok(lines.join("\n"))
        }
        HwKeyCmd::Remove {
            slot,
            state_dir,
            seed_dir,
        } => {
            let effective_state =
                resolve_identity_state_dir(state_dir.as_deref(), interface, settings)?;
            let (env, removed) =
                remove_hardware_key_slot(&effective_state, seed_dir.as_deref(), slot, settings)?;
            if json_mode {
                return Ok(json!({
                    "ok": true,
                    "removed_slot_id": removed.id,
                    "removed_label": removed.label,
                    "slots_remaining": env.slots.len(),
                })
                .to_string());
            }
            Ok(format!(
                "Removed hardware key slot '{}' ({}); {} slot(s) remaining.",
                removed.id,
                removed.label,
                env.slots.len(),
            ))
        }
        HwKeyCmd::Verify {
            state_dir,
            seed_dir,
        } => {
            let effective_state =
                resolve_identity_state_dir(state_dir.as_deref(), interface, settings)?;
            let (node_id, slot, dev) = verify_hardware_key_unlock(
                &effective_state,
                seed_dir.as_deref(),
                driver,
                settings,
            )?;
            if json_mode {
                return Ok(json!({
                    "ok": true,
                    "node_id": node_id.to_string(),
                    "slot_id": slot.id,
                    "label": slot.label,
                    "mode": slot.mode.as_str(),
                    "serial": dev.serial,
                })
                .to_string());
            }
            Ok(format!(
                "Verified hardware key unlock\nNode ID: {}\nSlot:    {} ({}, {})\nSerial:  {}",
                node_id,
                slot.id,
                slot.label,
                slot.mode,
                dev.serial.as_deref().unwrap_or("n/a"),
            ))
        }
        HwKeyCmd::Unseal {
            state_dir,
            seed_dir,
        } => {
            let effective_state =
                resolve_identity_state_dir(state_dir.as_deref(), interface, settings)?;
            let (node_id, restored_path) =
                unseal_hardware_key_seed(&effective_state, seed_dir.as_deref(), driver, settings)?;
            if json_mode {
                return Ok(json!({
                    "ok": true,
                    "node_id": node_id.to_string(),
                    "restored_seed_path": restored_path.display().to_string(),
                })
                .to_string());
            }
            Ok(format!(
                "Unsealed identity back to {}\nNode ID: {}\nRemoved .crypto_seed.hwkey.",
                restored_path.display(),
                node_id,
            ))
        }
    }
}

#[cfg(unix)]
#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let settings = LinuxVpnSettings::default();
    let vpn_settings = VpnSettings::default();

    match &cli.command {
        Cmd::ExportIdentity {
            state_dir,
            seed_dir,
            out,
            passphrase_env,
            passphrase_file,
            raw_seed,
            force,
        } => {
            return match run_export_identity(
                &ExportIdentityOpts {
                    interface: cli.interface.as_deref(),
                    state_dir: state_dir.as_deref(),
                    seed_dir: seed_dir.as_deref(),
                    out: out.as_deref(),
                    passphrase_env: passphrase_env.as_deref(),
                    passphrase_file: passphrase_file.as_deref(),
                    raw_seed: *raw_seed,
                    force: *force,
                    json_mode: cli.json,
                },
                &settings,
                &vpn_settings,
            ) {
                Ok(out_text) => {
                    print!("{out_text}");
                    if !out_text.ends_with('\n') {
                        println!();
                    }
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            };
        }
        Cmd::ImportIdentity {
            input,
            state_dir,
            seed_dir,
            passphrase_env,
            passphrase_file,
        } => {
            return match run_import_identity(
                &ImportIdentityOpts {
                    input,
                    interface: cli.interface.as_deref(),
                    state_dir: state_dir.as_deref(),
                    seed_dir: seed_dir.as_deref(),
                    passphrase_env: passphrase_env.as_deref(),
                    passphrase_file: passphrase_file.as_deref(),
                    json_mode: cli.json,
                },
                &settings,
                &vpn_settings,
            ) {
                Ok(out_text) => {
                    println!("{out_text}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            };
        }
        Cmd::HwKey { command } => {
            let driver = LinuxHardwareKeyDriver;
            return match run_hwkey_command(
                command,
                cli.interface.as_deref(),
                cli.json,
                &driver,
                &settings,
            ) {
                Ok(out_text) => {
                    println!("{out_text}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    ExitCode::FAILURE
                }
            };
        }
        _ => {}
    }

    let req = match build_request_json(&cli) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };
    let sock = cli
        .socket
        .unwrap_or_else(|| PathBuf::from(settings.ipc().default_socket_path()));

    match ncmesh_vpn_linux::ipc::unix_socket::send_ipc_request(&sock, &req, &settings).await {
        Ok(resp) => {
            let (out, is_err) = format_response(&cli.command, &resp, cli.json);
            if is_err {
                eprintln!("{out}");
                ExitCode::FAILURE
            } else {
                println!("{out}");
                ExitCode::SUCCESS
            }
        }
        Err(err) => {
            eprintln!("error communicating with {}: {err}", sock.display());
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(unix))]
fn main() -> ExitCode {
    let _ = Cli::parse();
    eprintln!("ncmesh-vpnctl requires Unix domain sockets.");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_prints_raw_uri_by_default_and_json_when_requested() {
        let cmd = Cmd::Share {
            public: false,
            no_relays: false,
            direct: false,
        };
        let raw = r#"{"ok":true,"uri":"ncmesh://example?r=mesh.normacore.dev:443"}"#;
        let (plain, err) = format_response(&cmd, raw, false);
        assert!(!err);
        assert_eq!(plain, "ncmesh://example?r=mesh.normacore.dev:443");

        let (as_json, err_json) = format_response(&cmd, raw, true);
        assert!(!err_json);
        assert_eq!(as_json, raw);
    }

    #[test]
    fn error_response_sets_error_flag_and_formats_message() {
        let cmd = Cmd::Wake;
        let raw = r#"{"ok":false,"error":"unknown interface"}"#;
        let (msg, err) = format_response(&cmd, raw, false);
        assert!(err);
        assert_eq!(msg, "error: unknown interface");
    }

    #[test]
    fn info_and_list_display_exit_server_and_ephemeral_status() {
        let info_json = r#"{"ok":true,"interface_name":"ncmesh0","ifindex":4,"state_dir":"/run/ncmesh-ephemeral/ncmesh0-123-0001","split_dns_domain":"mesh","split_dns_enabled":true,"exit_server":true,"ephemeral":true,"exit_wan_interface":"eth0","overlay_ipv6":"fd00::1","overlay_ipv6_prefix":"fd00::/16","cgnat_ipv4":"100.64.0.2","cgnat_ipv4_prefix":"100.64.0.0/10","probe_source":"getifaddrs + netlink(RTM_GETROUTE)"}"#;
        let (info_out, info_err) = format_response(&Cmd::Info, info_json, false);
        assert!(!info_err);
        assert!(
            info_out.contains("Exit Server: enabled (WAN: eth0)"),
            "{info_out}"
        );
        assert!(
            info_out.contains("Identity:    ephemeral (RAM-only)"),
            "{info_out}"
        );
        assert!(
            info_out.contains("Overlay v6:  fd00::1 (fd00::/16)"),
            "{info_out}"
        );

        let list_json = r#"{"ok":true,"tunnels":[{"interface":"ncmesh0","ifindex":4,"state_dir":"/run/ncmesh-ephemeral/ncmesh0-123-0001","running":true,"local_overlay_ipv6":"fd00::1","local_cgnat_ipv4":"100.64.0.2","overlay_ipv6_prefix":"fd00::/16","cgnat_ipv4_prefix":"100.64.0.0/10","split_dns_enabled":true,"split_dns_domain":"mesh","exit_server":true,"ephemeral":true,"exit_node_id":null,"probe_source":"netlink"}]}"#;
        let (list_out, list_err) = format_response(&Cmd::List, list_json, false);
        assert!(!list_err);
        assert!(list_out.contains("MODE"), "{list_out}");
        assert!(list_out.contains("exit-server,ephemeral"), "{list_out}");
    }

    #[test]
    fn cli_export_and_import_identity_roundtrip_and_raw_seed() {
        let src_dir = tempfile::tempdir().unwrap();
        let dst_dir = tempfile::tempdir().unwrap();
        let out_dir = tempfile::tempdir().unwrap();

        // Create a real 32-byte .crypto_seed in src_dir.
        let seed_bytes = [0x42u8; 32];
        fs::write(src_dir.path().join(".crypto_seed"), seed_bytes).unwrap();
        fs::write(
            src_dir.path().join("vpn_desktop_state.tsv"),
            "version\t1\nsetting\trelay_only\t1\n",
        )
        .unwrap();

        let pass_file = out_dir.path().join("pass.txt");
        fs::write(&pass_file, "cli-strong-backup-pass\n").unwrap();
        let backup_file = out_dir.path().join("identity.ncmesh-id");

        let linux_settings = LinuxVpnSettings::default();
        let vpn_settings = VpnSettings::default().with_backup_kdf_iterations(128, 64);

        let export_out = run_export_identity(
            &ExportIdentityOpts {
                interface: None,
                state_dir: Some(src_dir.path()),
                seed_dir: None,
                out: Some(&backup_file),
                passphrase_env: None,
                passphrase_file: Some(&pass_file),
                raw_seed: false,
                force: false,
                json_mode: true,
            },
            &linux_settings,
            &vpn_settings,
        )
        .unwrap();
        let export_val: Value = serde_json::from_str(&export_out).unwrap();
        assert_eq!(export_val["ok"], true);
        assert_eq!(export_val["has_desktop_state"], true);

        let import_out = run_import_identity(
            &ImportIdentityOpts {
                input: &backup_file,
                interface: None,
                state_dir: Some(dst_dir.path()),
                seed_dir: None,
                passphrase_env: None,
                passphrase_file: Some(&pass_file),
                json_mode: true,
            },
            &linux_settings,
            &vpn_settings,
        )
        .unwrap();
        let import_val: Value = serde_json::from_str(&import_out).unwrap();
        assert_eq!(import_val["ok"], true);
        assert_eq!(import_val["node_id"], export_val["node_id"]);
        assert_eq!(import_val["restored_desktop_state"], true);
        assert_eq!(
            fs::read(dst_dir.path().join(".crypto_seed")).unwrap(),
            seed_bytes
        );

        // --raw-seed requires --out and copies exact 32 bytes.
        let raw_err = run_export_identity(
            &ExportIdentityOpts {
                interface: None,
                state_dir: Some(src_dir.path()),
                seed_dir: None,
                out: None,
                passphrase_env: None,
                passphrase_file: None,
                raw_seed: true,
                force: false,
                json_mode: false,
            },
            &linux_settings,
            &vpn_settings,
        )
        .unwrap_err();
        assert!(raw_err.contains("--out"), "{raw_err}");

        let raw_out_file = out_dir.path().join("raw.crypto_seed");
        let raw_out = run_export_identity(
            &ExportIdentityOpts {
                interface: None,
                state_dir: Some(src_dir.path()),
                seed_dir: None,
                out: Some(&raw_out_file),
                passphrase_env: None,
                passphrase_file: None,
                raw_seed: true,
                force: false,
                json_mode: true,
            },
            &linux_settings,
            &vpn_settings,
        )
        .unwrap();
        let raw_val: Value = serde_json::from_str(&raw_out).unwrap();
        assert_eq!(raw_val["ok"], true);
        assert_eq!(raw_val["node_id"], export_val["node_id"]);
        assert_eq!(fs::read(&raw_out_file).unwrap(), seed_bytes);
    }

    #[test]
    fn identity_backup_default_state_dir_matches_vpnd_interface_layout() {
        let settings = LinuxVpnSettings::default();
        let default_dir = resolve_identity_state_dir(None, None, &settings).unwrap();
        assert_eq!(
            default_dir,
            PathBuf::from(settings.ipc().default_state_dir())
                .join(settings.tunnel().default_interface_name())
        );

        let custom_iface = resolve_identity_state_dir(None, Some("ncmesh1"), &settings).unwrap();
        assert_eq!(
            custom_iface,
            PathBuf::from(settings.ipc().default_state_dir()).join("ncmesh1")
        );

        let explicit =
            resolve_identity_state_dir(Some(Path::new("/tmp/custom")), Some("ncmesh1"), &settings)
                .unwrap();
        assert_eq!(explicit, PathBuf::from("/tmp/custom"));

        assert!(resolve_identity_state_dir(None, Some("../etc"), &settings).is_err());
    }

    #[test]
    fn dns_binding_cli_builds_requests_and_formats_table_and_json() {
        let bind_cli = Cli::try_parse_from([
            "ncmesh-vpnctl",
            "-i",
            "ncmesh1",
            "dns-bind",
            "api.staging",
            "db-box",
        ])
        .expect("parse dns-bind");
        let bind_req_raw = build_request_json(&bind_cli).expect("encode dns-bind");
        let bind_req: Value = serde_json::from_str(&bind_req_raw).unwrap();
        assert_eq!(bind_req["action"], "bind_dns_name");
        assert_eq!(bind_req["interface"], "ncmesh1");
        assert_eq!(bind_req["label"], "api.staging");
        assert_eq!(bind_req["peer_id"], "db-box");

        let unbind_cli = Cli::try_parse_from(["ncmesh-vpnctl", "dns-unbind", "api.staging"])
            .expect("parse dns-unbind");
        let unbind_req_raw = build_request_json(&unbind_cli).expect("encode dns-unbind");
        let unbind_req: Value = serde_json::from_str(&unbind_req_raw).unwrap();
        assert_eq!(unbind_req["action"], "unbind_dns_name");
        assert_eq!(unbind_req["label"], "api.staging");

        let list_cli = Cli::try_parse_from(["ncmesh-vpnctl", "dns-list"]).expect("parse dns-list");
        let list_req_raw = build_request_json(&list_cli).expect("encode dns-list");
        let list_req: Value = serde_json::from_str(&list_req_raw).unwrap();
        assert_eq!(list_req["action"], "list_dns_bindings");

        let bind_resp = r#"{"ok":true,"label":"api.staging","fqdn":"api.staging.mesh","node_id":"abab","overlay_ipv6":"fd00:abab::2","cgnat_ipv4":"100.64.10.2"}"#;
        let (bind_human, bind_err) = format_response(&bind_cli.command, bind_resp, false);
        assert!(!bind_err);
        assert!(
            bind_human.contains("Bound api.staging.mesh -> abab"),
            "{bind_human}"
        );
        assert!(bind_human.contains("fd00:abab::2"), "{bind_human}");

        let (unbind_human, unbind_err) =
            format_response(&unbind_cli.command, r#"{"ok":true}"#, false);
        assert!(!unbind_err);
        assert_eq!(unbind_human, "Unbound api.staging");

        let (empty_out, empty_err) =
            format_response(&Cmd::DnsList, r#"{"ok":true,"dns_bindings":[]}"#, false);
        assert!(!empty_err);
        assert!(
            empty_out.contains("No custom *.mesh DNS bindings"),
            "{empty_out}"
        );

        let list_resp = r#"{"ok":true,"dns_bindings":[{"label":"api.staging","fqdn":"api.staging.mesh","node_id":"abab","overlay_ipv6":"fd00:abab::2","cgnat_ipv4":"100.64.10.2"}]}"#;
        let (table_out, table_err) = format_response(&Cmd::DnsList, list_resp, false);
        assert!(!table_err);
        assert!(table_out.contains("LABEL"), "{table_out}");
        assert!(table_out.contains("FQDN"), "{table_out}");
        assert!(table_out.contains("api.staging.mesh"), "{table_out}");
        assert!(table_out.contains("fd00:abab::2"), "{table_out}");
        assert!(table_out.contains("100.64.10.2"), "{table_out}");

        let (json_out, json_err) = format_response(&Cmd::DnsList, list_resp, true);
        assert!(!json_err);
        assert_eq!(json_out, list_resp);

        let (err_out, is_err) = format_response(
            &Cmd::DnsList,
            r#"{"ok":false,"error":"peer not found"}"#,
            false,
        );
        assert!(is_err);
        assert_eq!(err_out, "error: peer not found");
    }

    #[test]
    fn hwkey_cli_and_yubikey_alias_parse_and_format_info_cleanly() {
        let hw_enroll = Cli::parse_from([
            "ncmesh-vpnctl",
            "hwkey",
            "enroll",
            "--mode",
            "fido2",
            "--label",
            "nitrokey-1",
            "--pin",
            "--generate",
        ]);
        assert!(matches!(
            hw_enroll.command,
            Cmd::HwKey {
                command: HwKeyCmd::Enroll {
                    pin: true,
                    generate: true,
                    ..
                }
            }
        ));

        let yk_alias = Cli::parse_from([
            "ncmesh-vpnctl",
            "yubikey",
            "add",
            "--mode",
            "chalresp",
            "--slot",
            "2",
            "--label",
            "yk-backup",
        ]);
        assert!(matches!(
            yk_alias.command,
            Cmd::HwKey {
                command: HwKeyCmd::Add { slot: 2, .. }
            }
        ));

        let info_json = r#"{"ok":true,"interface_name":"ncmesh0","ephemeral":false,"hwkey":true,"hwkey_slot":"primary (fido2_hmac_secret)"}"#;
        let (info_text, is_err) = format_response(&Cmd::Info, info_json, false);
        assert!(!is_err);
        assert!(
            info_text.contains("hardware-key (RAM-only, lock on detach"),
            "{info_text}"
        );
        assert!(
            info_text.contains("primary (fido2_hmac_secret)"),
            "{info_text}"
        );

        let list_json = r#"{"ok":true,"tunnels":[{"interface":"ncmesh0","running":true,"exit_server":false,"ephemeral":false,"hwkey":true,"local_overlay_ipv6":"fd00::1","overlay_ipv6_prefix":"fd00::/16"}]}"#;
        let (list_text, list_err) = format_response(&Cmd::List, list_json, false);
        assert!(!list_err);
        assert!(list_text.contains("hwkey"), "{list_text}");
    }
}
