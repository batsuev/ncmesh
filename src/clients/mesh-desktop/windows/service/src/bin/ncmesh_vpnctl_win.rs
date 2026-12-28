//! `ncmesh-vpnctl-win` — CLI control client for `ncmesh-vpnd-win` over Windows Named Pipe IPC.

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use ncmesh_vpn_windows::WindowsVpnSettings;
use ncmesh_vpn_windows::ipc::{named_pipe::send_ipc_request, resolve_pipe_name};
use serde_json::{Map, Value, json};

#[derive(Debug, Parser)]
#[command(
    name = "ncmesh-vpnctl-win",
    version,
    about = "Control CLI for the Windows ncmesh-vpnd-win VPN service"
)]
struct Cli {
    /// Windows Named Pipe path (default: `\\.\pipe\ncmesh-vpnd`).
    #[arg(long)]
    pipe: Option<String>,

    /// Optional adapter name selector.
    #[arg(short = 'i', long)]
    interface: Option<String>,

    /// Optional identity slot (default: "default").
    #[arg(long)]
    identity: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// List active Wintun tunnels.
    Tunnels,
    /// Print full VPN snapshot JSON.
    Status,
    /// Print redacted diagnostics text.
    Diagnostics,
    /// List all managed identities in the hub.
    Identities,
    /// Create a derived child identity.
    IdentityCreate {
        id: String,
        #[arg(long)]
        ephemeral: bool,
        #[arg(long, default_value_t = true)]
        auto_start: bool,
    },
    /// Start an identity slot.
    IdentityStart { id: String },
    /// Stop an identity slot.
    IdentityStop { id: String },
    /// Delete a non-default identity slot.
    IdentityDelete { id: String },
    /// Pair or connect to a peer via `ncmesh://` URI.
    Pair { uri: String },
    /// Generate a shareable `ncmesh://` URI.
    Share {
        #[arg(long)]
        public: bool,
        #[arg(long)]
        no_relays: bool,
        #[arg(long)]
        direct: bool,
    },
    /// Set or clear (`none`) the active Exit Node.
    Exit { peer: String },
    /// Toggle relay-only privacy mode.
    RelayOnly { enabled: bool },
    /// Toggle community relay discovery.
    CommunityRelays { enabled: bool },
    /// Toggle Split DNS.
    SplitDns { enabled: bool },
    /// Toggle CGNAT IPv4 overlay.
    Ipv4 { enabled: bool },
    /// Toggle accepting unknown inbound peer enrollments.
    InboundPairing { allowed: bool },
    /// Send authenticated diagnostic ping to a peer.
    Ping { peer: String },
    /// Re-probe paths for a peer.
    Reprobe { peer: String },
    /// Rename a peer.
    Rename { peer: String, name: String },
    /// Disconnect a peer immediately.
    Disconnect { peer: String },
    /// Unpair and revoke a peer.
    Remove { peer: String },
    /// Bind a custom `*.mesh` DNS name to a peer.
    DnsBind { label: String, peer: String },
    /// Unbind a custom `*.mesh` DNS name.
    DnsUnbind { label: String },
    /// List custom `*.mesh` DNS bindings.
    DnsList,
    /// Notify the service of network/power wake.
    Wake,
}

fn build_request(cli: &Cli) -> Value {
    let mut obj = Map::new();
    if let Some(ref iface) = cli.interface {
        obj.insert("interface".into(), Value::String(iface.clone()));
    }
    if let Some(ref id) = cli.identity {
        obj.insert("identity_id".into(), Value::String(id.clone()));
    }

    match &cli.command {
        Command::Tunnels => {
            obj.insert("action".into(), json!("list_tunnels"));
        }
        Command::Status => {
            obj.insert("action".into(), json!("get_snapshot"));
        }
        Command::Diagnostics => {
            obj.insert("action".into(), json!("get_diagnostics"));
        }
        Command::Identities => {
            obj.insert("action".into(), json!("list_identities"));
        }
        Command::IdentityCreate {
            id,
            ephemeral,
            auto_start,
        } => {
            obj.insert("action".into(), json!("identity_create"));
            obj.insert("id".into(), json!(id));
            obj.insert("ephemeral".into(), json!(ephemeral));
            obj.insert("auto_start".into(), json!(auto_start));
        }
        Command::IdentityStart { id } => {
            obj.insert("action".into(), json!("identity_start"));
            obj.insert("id".into(), json!(id));
        }
        Command::IdentityStop { id } => {
            obj.insert("action".into(), json!("identity_stop"));
            obj.insert("id".into(), json!(id));
        }
        Command::IdentityDelete { id } => {
            obj.insert("action".into(), json!("identity_delete"));
            obj.insert("id".into(), json!(id));
        }
        Command::Pair { uri } => {
            obj.insert("action".into(), json!("pair_uri"));
            obj.insert("uri".into(), json!(uri));
        }
        Command::Share {
            public,
            no_relays,
            direct,
        } => {
            obj.insert("action".into(), json!("share_uri"));
            obj.insert("permanent_private".into(), json!(!public));
            obj.insert("include_relays".into(), json!(!no_relays));
            obj.insert("include_direct".into(), json!(direct));
        }
        Command::Exit { peer } => {
            obj.insert("action".into(), json!("set_exit_node"));
            if !peer.eq_ignore_ascii_case("none") && !peer.eq_ignore_ascii_case("off") {
                obj.insert("peer_id".into(), json!(peer));
            }
        }
        Command::RelayOnly { enabled } => {
            obj.insert("action".into(), json!("set_relay_only"));
            obj.insert("enabled".into(), json!(enabled));
        }
        Command::CommunityRelays { enabled } => {
            obj.insert("action".into(), json!("set_community_relays_enabled"));
            obj.insert("enabled".into(), json!(enabled));
        }
        Command::SplitDns { enabled } => {
            obj.insert("action".into(), json!("set_split_dns"));
            obj.insert("enabled".into(), json!(enabled));
        }
        Command::Ipv4 { enabled } => {
            obj.insert("action".into(), json!("set_cgnat_ipv4"));
            obj.insert("enabled".into(), json!(enabled));
        }
        Command::InboundPairing { allowed } => {
            obj.insert("action".into(), json!("set_inbound_pairing_allowed"));
            obj.insert("allowed".into(), json!(allowed));
        }
        Command::Ping { peer } => {
            obj.insert("action".into(), json!("ping_peer"));
            obj.insert("peer_id".into(), json!(peer));
        }
        Command::Reprobe { peer } => {
            obj.insert("action".into(), json!("reprobe_peer"));
            obj.insert("peer_id".into(), json!(peer));
        }
        Command::Rename { peer, name } => {
            obj.insert("action".into(), json!("rename_peer"));
            obj.insert("peer_id".into(), json!(peer));
            obj.insert("new_name".into(), json!(name));
        }
        Command::Disconnect { peer } => {
            obj.insert("action".into(), json!("disconnect_peer"));
            obj.insert("peer_id".into(), json!(peer));
        }
        Command::Remove { peer } => {
            obj.insert("action".into(), json!("remove_peer"));
            obj.insert("peer_id".into(), json!(peer));
        }
        Command::DnsBind { label, peer } => {
            obj.insert("action".into(), json!("bind_dns_name"));
            obj.insert("label".into(), json!(label));
            obj.insert("peer_id".into(), json!(peer));
        }
        Command::DnsUnbind { label } => {
            obj.insert("action".into(), json!("unbind_dns_name"));
            obj.insert("label".into(), json!(label));
        }
        Command::DnsList => {
            obj.insert("action".into(), json!("list_dns_bindings"));
        }
        Command::Wake => {
            obj.insert("action".into(), json!("notify_wake"));
        }
    }

    Value::Object(obj)
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let settings = WindowsVpnSettings::default();
    let pipe = match resolve_pipe_name(cli.pipe.as_deref(), &settings) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("invalid pipe name: {err}");
            return ExitCode::FAILURE;
        }
    };
    let req_json = build_request(&cli).to_string();

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("failed to initialize Tokio runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    match rt.block_on(send_ipc_request(&pipe, &req_json, &settings)) {
        Ok(reply) => {
            println!("{reply}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("IPC request to '{pipe}' failed: {err}");
            ExitCode::FAILURE
        }
    }
}
