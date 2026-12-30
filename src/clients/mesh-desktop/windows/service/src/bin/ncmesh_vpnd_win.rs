//! `ncmesh-vpnd-win` — Privileged Windows VPN service (Wintun + IP Helper + NRPT + Named Pipe IPC).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
#[cfg(windows)]
use std::sync::Arc;

use clap::{Parser, Subcommand};
use log::{error, info};
use ncmesh_vpn_windows::ipc::resolve_pipe_name;
use ncmesh_vpn_windows::scm::{
    format_service_command_line, install_service, run_as_service, uninstall_service,
};
use ncmesh_vpn_windows::{WindowsDaemonManager, WindowsTunnelSpec, WindowsVpnSettings};
use tokio::sync::{mpsc, watch};

#[derive(Debug, Parser)]
#[command(
    name = "ncmesh-vpnd-win",
    version,
    about = "ncmesh Windows VPN service (Wintun L3 TUN + NRPT Split DNS + Named Pipe IPC)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run in foreground console mode (Ctrl+C shuts down cleanly).
    Run(RunArgs),
    /// Run as a Windows Service under Service Control Manager (SCM).
    Service(RunArgs),
    /// Install `NcmeshVpnd` into Windows Service Control Manager (requires Administrator).
    Install(RunArgs),
    /// Stop and remove `NcmeshVpnd` from Windows Service Control Manager (requires Administrator).
    Uninstall,
}

#[derive(Debug, Clone, clap::Args)]
struct RunArgs {
    /// Wintun adapter name (default: ncmesh0).
    #[arg(long)]
    adapter: Option<String>,

    /// Durable state directory for default & derived identities.
    #[arg(long)]
    state_dir: Option<PathBuf>,

    /// Optional external directory for `.crypto_seed`.
    #[arg(long)]
    seed_dir: Option<PathBuf>,

    /// Optional human node label (without `.mesh`).
    #[arg(long)]
    node_name: Option<String>,

    /// UDP bind address for the mesh socket.
    #[arg(long, default_value = "[::]:0")]
    listen: SocketAddr,

    /// Path to `wintun.dll` (defaults to application directory / System32).
    #[arg(long)]
    wintun_dll: Option<PathBuf>,

    /// Windows Named Pipe path (default: `\\.\pipe\ncmesh-vpnd`).
    #[arg(long)]
    pipe: Option<String>,

    /// Optional SDDL string controlling Named Pipe access (defaults to SYSTEM + Admins + Authenticated Users).
    #[arg(long)]
    pipe_sddl: Option<String>,

    /// Restrict Named Pipe access to SYSTEM and Built-in Administrators only.
    #[arg(long)]
    admin_only_pipe: bool,

    /// Disable direct UDP probes and address hints (relay-only privacy mode).
    #[arg(long)]
    relay_only: bool,

    /// Enable opt-in pure-mesh community/volunteer edge relay discovery.
    #[arg(long)]
    community_relays: bool,

    /// Reject unknown inbound peer enrollments.
    #[arg(long)]
    paired_only: bool,

    /// Disable NRPT Split DNS management.
    #[arg(long)]
    no_dns: bool,

    /// Custom split-DNS domain suffix (default: mesh).
    #[arg(long)]
    dns_domain: Option<String>,

    /// Initial Exit Node peer ID or name.
    #[arg(long)]
    exit_node: Option<String>,
}

fn build_spec(args: &RunArgs, settings: &WindowsVpnSettings) -> WindowsTunnelSpec {
    let adapter = args
        .adapter
        .clone()
        .unwrap_or_else(|| settings.tunnel().default_adapter_name().to_string());
    let state_dir = args
        .state_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(settings.tunnel().default_state_dir()));
    let mut spec = WindowsTunnelSpec::new(adapter, state_dir);
    spec.seed_dir = args.seed_dir.clone();
    spec.node_name = args.node_name.clone();
    spec.listen_addr = args.listen;
    if let Some(ref dll) = args.wintun_dll {
        spec.wintun_dll = dll.clone();
    }
    spec.relay_only = args.relay_only;
    spec.community_relays_enabled = args.community_relays;
    spec.paired_only = args.paired_only;
    spec.manage_dns = !args.no_dns;
    spec.dns_domain = args.dns_domain.clone();
    spec.exit_node_id = args.exit_node.clone();
    spec
}

fn resolve_sddl(args: &RunArgs, settings: &WindowsVpnSettings) -> String {
    if let Some(ref custom) = args.pipe_sddl {
        return custom.clone();
    }
    if args.admin_only_pipe {
        settings.ipc().admin_only_pipe_sddl().to_string()
    } else {
        settings.ipc().default_pipe_sddl().to_string()
    }
}

fn run_daemon_blocking(
    args: RunArgs,
    settings: WindowsVpnSettings,
    shutdown_rx: watch::Receiver<bool>,
    wake_rx: Option<mpsc::Receiver<()>>,
) -> Result<(), String> {
    let pipe_name = resolve_pipe_name(args.pipe.as_deref(), &settings)?;
    let sddl = resolve_sddl(&args, &settings);
    let spec = build_spec(&args, &settings);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("failed to build Tokio runtime: {err}"))?;

    rt.block_on(async move {
        let manager = WindowsDaemonManager::start(spec, settings.clone(), wake_rx).await?;
        info!("ncmesh-vpnd-win listening on {pipe_name}");

        #[cfg(windows)]
        {
            let mgr_ipc = Arc::clone(&manager);
            let handler = Arc::new(move |req| {
                let mgr = Arc::clone(&mgr_ipc);
                async move { mgr.handle_ipc_request(req).await }
            });
            if let Err(err) = ncmesh_vpn_windows::ipc::named_pipe::serve_named_pipe(
                pipe_name,
                sddl,
                settings,
                shutdown_rx,
                handler,
            )
            .await
            {
                error!("Named pipe IPC server stopped with error: {err}");
            }
        }
        #[cfg(not(windows))]
        {
            let _ = (sddl, shutdown_rx);
            error!("Windows Named Pipe server requires target_os = \"windows\"");
        }

        manager.shutdown().await;
        Ok(())
    })
}

fn main() -> ExitCode {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let cli = Cli::parse();
    let settings = WindowsVpnSettings::default();

    let result = match cli.command {
        Command::Run(args) => {
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let ctrlc_handle = std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build();
                if let Ok(rt) = rt {
                    rt.block_on(async move {
                        let _ = tokio::signal::ctrl_c().await;
                        let _ = shutdown_tx.send(true);
                    });
                }
            });
            let res = run_daemon_blocking(args, settings, shutdown_rx, None);
            drop(ctrlc_handle);
            res
        }
        Command::Service(args) => {
            let cfg = settings.clone();
            run_as_service(&settings, move |shutdown_rx, wake_rx| {
                run_daemon_blocking(args, cfg, shutdown_rx, Some(wake_rx))
            })
        }
        Command::Install(args) => match std::env::current_exe() {
            Ok(exe) => match resolve_pipe_name(args.pipe.as_deref(), &settings) {
                Ok(pipe) => {
                    let adapter = args
                        .adapter
                        .as_deref()
                        .unwrap_or_else(|| settings.tunnel().default_adapter_name());
                    let state_dir = args
                        .state_dir
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| settings.tunnel().default_state_dir().to_string());
                    let dll = args.wintun_dll.as_ref().map(|p| p.display().to_string());
                    let cmd = format_service_command_line(
                        &exe.display().to_string(),
                        adapter,
                        &state_dir,
                        &pipe,
                        dll.as_deref(),
                    );
                    install_service(&cmd, &settings)
                }
                Err(err) => Err(err),
            },
            Err(err) => Err(format!(
                "failed to determine current executable path: {err}"
            )),
        },
        Command::Uninstall => uninstall_service(&settings),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("ncmesh-vpnd-win error: {err}");
            ExitCode::FAILURE
        }
    }
}
