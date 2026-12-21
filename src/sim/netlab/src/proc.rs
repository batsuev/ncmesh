#![cfg(target_os = "linux")]

use std::collections::{HashMap, VecDeque};
use std::ffi::OsStr;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path as FsPath, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, anyhow, bail};
use patchbay::Device;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

use crate::path::{Event, Path, Transport, parse_line};
use crate::settings::{
    DEFAULT_SEND_INTERVAL_MS, EXPECT_TIMEOUT, FAST_DIRECT_DEAD_MS, FAST_DIRECT_KEEPALIVE_MS,
    FAST_DISCOVERY_KEEPALIVE_MS, MAX_STORED_LINES, POLL_INTERVAL, REKEY_MIN_INTERVAL, RELAY_TCP,
    RELAY_UDP, SETTLE_WINDOW, TAIL_LINES,
};
use crate::statefs::StateFs;
use crate::vm::{Vm, VmSpec, launch};

fn find_binary(env_var: &str, name: &str) -> Result<PathBuf> {
    if let Some(raw) = std::env::var_os(env_var)
        && !raw.is_empty()
    {
        let p = PathBuf::from(raw);
        if p.is_file() {
            return Ok(p);
        }
        bail!(
            "{env_var} points to missing binary {}; build with: cargo build --release -p mesh-node -p mesh-relay",
            p.display()
        );
    }
    let exe = std::env::current_exe().context("resolve current test executable")?;
    let exe_dir = exe
        .parent()
        .ok_or_else(|| anyhow!("test executable has no parent directory"))?;
    let mut fallback_debug = None;
    for ancestor in exe_dir.ancestors().skip(1).take(6) {
        if ancestor.file_name() == Some(OsStr::new("debug"))
            && let Some(parent) = ancestor.parent()
        {
            let release_candidate = parent.join("release").join(name);
            if release_candidate.is_file() {
                return Ok(release_candidate);
            }
            let debug_candidate = ancestor.join(name);
            if debug_candidate.is_file() && fallback_debug.is_none() {
                fallback_debug = Some(debug_candidate);
            }
            continue;
        }
        let candidate = ancestor.join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    let direct = exe_dir.join("..").join(name);
    if direct.is_file() {
        return Ok(direct);
    }
    if let Some(debug_candidate) = fallback_debug {
        return Ok(debug_candidate);
    }
    bail!(
        "missing binary {name} near {}; build with: cargo build --release -p mesh-node -p mesh-relay",
        exe_dir.display()
    );
}

struct OwnedChild {
    child: Mutex<Child>,
    pid: u32,
}

impl OwnedChild {
    fn new(child: Child) -> Result<Self> {
        let pid = child
            .id()
            .ok_or_else(|| anyhow!("spawned child has no pid"))?;
        Ok(Self {
            child: Mutex::new(child),
            pid,
        })
    }

    fn pid(&self) -> u32 {
        self.pid
    }

    fn try_wait(&self) -> Result<Option<ExitStatus>> {
        let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
        Ok(guard.try_wait()?)
    }

    fn kill(&self) {
        let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
        let _ = guard.start_kill();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            match guard.try_wait() {
                Ok(Some(_)) | Err(_) => return,
                Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
    }

    async fn kill_async(&self) {
        {
            let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
            let _ = guard.start_kill();
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let done = {
                let mut guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
                matches!(guard.try_wait(), Ok(Some(_)) | Err(_))
            };
            if done {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn signal(&self, signal: rustix::process::Signal) -> Result<()> {
        let guard = self.child.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pid) = guard.id() else {
            return Ok(());
        };
        let raw = i32::try_from(pid).context("pid out of range")?;
        let pid = rustix::process::Pid::from_raw(raw).ok_or_else(|| anyhow!("invalid pid"))?;
        rustix::process::kill_process(pid, signal)?;
        Ok(())
    }

    fn signal_term(&self) -> Result<()> {
        self.signal(rustix::process::Signal::TERM)
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        self.kill();
    }
}

#[derive(Default)]
struct ProcState {
    lines: VecDeque<String>,
    address: Option<String>,
    node_id: Option<String>,
    shareable_uri: Option<String>,
    relay_ready: bool,
    transports: Vec<(Transport, Instant)>,
    connect_marks: Vec<usize>,
    connect_times: Vec<Instant>,
    connects: usize,
    peer_sessions: HashMap<String, (Transport, Instant, bool)>,
    messages: HashMap<String, Vec<(String, Instant)>>,
    closed: Vec<(String, String, Instant)>,
    problems: Vec<String>,
    problem_count: usize,
    errors: Vec<String>,
    error_count: usize,
    peers: Vec<(String, Vec<Transport>)>,
    parse_error: Option<String>,
    stdout_done: bool,
    stderr_done: bool,
    exit_status: Option<ExitStatus>,
}

impl ProcState {
    fn push_line(&mut self, line: String) {
        if self.lines.len() >= MAX_STORED_LINES {
            self.lines.pop_front();
        }
        self.lines.push_back(line);
    }

    fn record_meta(&mut self, line: &str) {
        if line.contains("mesh-relay listening on") {
            self.relay_ready = true;
        }
        if self.shareable_uri.is_none()
            && let Some(uri) = line
                .split_whitespace()
                .find_map(|token| token.strip_prefix("shareable="))
        {
            self.shareable_uri = Some(uri.to_string());
        }
        if self.node_id.is_none()
            && line.contains("shareable=")
            && let Some(id) = {
                let mut tokens = line.split_whitespace();
                tokens
                    .find(|token| *token == "mesh-node")
                    .and_then(|_| tokens.next())
            }
        {
            self.node_id = Some(id.to_string());
        }
    }

    fn tail(&self) -> String {
        let start = self.lines.len().saturating_sub(TAIL_LINES);
        self.lines
            .iter()
            .skip(start)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("\n")
    }
}

fn extract_peer(line: &str) -> Option<&str> {
    line.split_whitespace()
        .find_map(|token| token.strip_prefix("peer="))
}

fn record_peer(state: &mut ProcState, line: &str, transport: Transport) {
    let Some(peer) = extract_peer(line) else {
        return;
    };
    match state.peers.iter_mut().find(|(id, _)| id == peer) {
        Some((_, seen)) => seen.push(transport),
        None => state.peers.push((peer.to_string(), vec![transport])),
    }
}

impl ProcState {
    fn record_event(&mut self, line: &str, event: Event, now: Instant) -> bool {
        match event {
            Event::Address(uri) => {
                self.address = Some(uri);
            }
            Event::Connected(t) => {
                let peer = extract_peer(line).map(str::to_string);
                if let Some(peer_id) = peer.as_deref()
                    && let Some((prev_t, prev_at, is_open)) = self.peer_sessions.get_mut(peer_id)
                    && *is_open
                    && *prev_t == t
                    && now.duration_since(*prev_at) >= REKEY_MIN_INTERVAL
                {
                    *prev_at = now;
                    return true;
                }
                self.connects += 1;
                let mark = self.transports.len();
                self.connect_marks.push(mark);
                self.connect_times.push(now);
                self.transports.push((t, now));
                record_peer(self, line, t);
                if let Some(peer_id) = peer {
                    self.peer_sessions.insert(peer_id, (t, now, true));
                }
            }
            Event::Migrated(t) => {
                self.transports.push((t, now));
                record_peer(self, line, t);
                if let Some(peer_id) = extract_peer(line)
                    && let Some((prev_t, _, _)) = self.peer_sessions.get_mut(peer_id)
                {
                    *prev_t = t;
                }
            }
            Event::Message { peer, text } => {
                self.messages.entry(text).or_default().push((peer, now));
                return false;
            }
            Event::Closed { peer, reason } => {
                if let Some((_, _, is_open)) = self.peer_sessions.get_mut(&peer) {
                    *is_open = false;
                }
                self.closed.push((peer, reason, now));
            }
        }
        true
    }
}

fn log_level(line: &str) -> Option<&str> {
    let header = line.trim_start().strip_prefix('[')?.split_once(']')?.0;
    header.split_whitespace().nth(1)
}

fn is_error_log(line: &str) -> bool {
    matches!(log_level(line), Some("ERROR"))
        || line.contains("panicked at ")
        || line.starts_with("Error:")
}

fn is_problem_log(line: &str) -> bool {
    matches!(log_level(line), Some("WARN" | "ERROR")) || is_error_log(line)
}

fn spawn_readers(
    child: &mut Child,
    state: Arc<Mutex<ProcState>>,
    parse_stdout: bool,
) -> Vec<tokio::task::JoinHandle<()>> {
    let mut tasks = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        let st = Arc::clone(&state);
        tasks.push(tokio::spawn(async move {
            let mut reader = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                let mut guard = st.lock().unwrap_or_else(|e| e.into_inner());
                guard.record_meta(&line);
                let mut keep_line = true;
                if parse_stdout {
                    match parse_line(&line) {
                        Ok(Some(event)) => {
                            keep_line = guard.record_event(&line, event, Instant::now());
                        }
                        Ok(None) => {}
                        Err(raw) => {
                            if guard.parse_error.is_none() {
                                guard.parse_error = Some(raw);
                            }
                        }
                    }
                }
                if keep_line {
                    guard.push_line(line);
                }
            }
            let mut guard = st.lock().unwrap_or_else(|e| e.into_inner());
            guard.stdout_done = true;
        }));
    } else {
        state.lock().unwrap_or_else(|e| e.into_inner()).stdout_done = true;
    }

    if let Some(stderr) = child.stderr.take() {
        let st = Arc::clone(&state);
        tasks.push(tokio::spawn(async move {
            let mut reader = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                let mut guard = st.lock().unwrap_or_else(|e| e.into_inner());
                guard.record_meta(&line);
                if is_error_log(&line) {
                    guard.error_count += 1;
                    if guard.errors.len() < MAX_STORED_LINES {
                        guard.errors.push(line.clone());
                    }
                }
                if is_problem_log(&line) {
                    guard.problem_count += 1;
                    if guard.problems.len() < MAX_STORED_LINES {
                        guard.problems.push(line.clone());
                    }
                }
                guard.push_line(line);
            }
            let mut guard = st.lock().unwrap_or_else(|e| e.into_inner());
            guard.stderr_done = true;
        }));
    } else {
        state.lock().unwrap_or_else(|e| e.into_inner()).stderr_done = true;
    }

    tasks
}

async fn drain_output(state: &Arc<Mutex<ProcState>>) {
    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline {
        let done = {
            let guard = state.lock().unwrap_or_else(|e| e.into_inner());
            guard.stdout_done && guard.stderr_done
        };
        if done {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

pub struct Relay {
    pub dev: Device,
    udp_port: u16,
    tcp_port: u16,
    webrtc_port: Option<u16>,
    child: OwnedChild,
    state: Arc<Mutex<ProcState>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    killed: AtomicBool,
}

impl Drop for Relay {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Relay {
    pub(crate) async fn start(dev: Device, extra_args: &[&str]) -> Result<Self> {
        Self::start_on(dev, false, extra_args).await
    }

    pub(crate) async fn start_on(dev: Device, v6: bool, extra_args: &[&str]) -> Result<Self> {
        Self::start_with_ports(dev, v6, RELAY_UDP, RELAY_TCP, extra_args).await
    }

    pub(crate) async fn start_with_ports(
        dev: Device,
        v6: bool,
        udp_port: u16,
        tcp_port: u16,
        extra_args: &[&str],
    ) -> Result<Self> {
        Self::start_full(dev, v6, udp_port, tcp_port, None, extra_args).await
    }

    pub(crate) async fn start_with_webrtc(
        dev: Device,
        v6: bool,
        udp_port: u16,
        tcp_port: u16,
        webrtc_port: u16,
        extra_args: &[&str],
    ) -> Result<Self> {
        Self::start_full(dev, v6, udp_port, tcp_port, Some(webrtc_port), extra_args).await
    }

    async fn start_full(
        dev: Device,
        v6: bool,
        udp_port: u16,
        tcp_port: u16,
        webrtc_port: Option<u16>,
        extra_args: &[&str],
    ) -> Result<Self> {
        let any = if v6 { "[::]" } else { "0.0.0.0" };
        let bin = find_binary("MESH_RELAY_BIN", "mesh-relay")?;
        let mut cmd = Command::new(&bin);
        cmd.env("RUST_LOG", "info")
            .arg("--listen")
            .arg(format!("{any}:{udp_port}"))
            .arg("--tcp-listen")
            .arg(format!("{any}:{tcp_port}"));
        if let Some(port) = webrtc_port {
            cmd.arg("--webrtc-listen").arg(format!("{any}:{port}"));
        }
        if !extra_args
            .iter()
            .any(|arg| *arg == "--stats-interval-secs" || arg.starts_with("--stats-interval-secs="))
        {
            cmd.arg("--stats-interval-secs").arg("0");
        }
        cmd.args(extra_args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = dev
            .spawn_command(cmd)
            .with_context(|| format!("spawn {}", bin.display()))?;
        let state = Arc::new(Mutex::new(ProcState::default()));
        let tasks = spawn_readers(&mut child, Arc::clone(&state), false);
        let owned = OwnedChild::new(child)?;
        let relay = Self {
            dev,
            udp_port,
            tcp_port,
            webrtc_port,
            child: owned,
            state,
            tasks,
            killed: AtomicBool::new(false),
        };
        relay.wait_ready().await?;
        Ok(relay)
    }

    async fn wait_ready(&self) -> Result<()> {
        let deadline = Instant::now() + EXPECT_TIMEOUT;
        loop {
            if self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .relay_ready
            {
                return Ok(());
            }
            if let Some(status) = self.child.try_wait()? {
                self.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .exit_status = Some(status);
                drain_output(&self.state).await;
                let tail = self.output();
                bail!(
                    "mesh-relay ({}) exited early with {status}\n{tail}",
                    self.dev.name()
                );
            }
            if Instant::now() >= deadline {
                let tail = self.output();
                bail!(
                    "timed out waiting for mesh-relay ({}) to listen\n{tail}",
                    self.dev.name()
                );
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }

    pub fn udp_v6(&self) -> Result<SocketAddr> {
        let ip = self
            .dev
            .ip6()
            .ok_or_else(|| anyhow!("relay device has no IPv6 address"))?;
        Ok(SocketAddr::new(IpAddr::V6(ip), self.udp_port))
    }

    pub fn tcp_v6(&self) -> Result<SocketAddr> {
        let ip = self
            .dev
            .ip6()
            .ok_or_else(|| anyhow!("relay device has no IPv6 address"))?;
        Ok(SocketAddr::new(IpAddr::V6(ip), self.tcp_port))
    }

    pub fn udp(&self) -> SocketAddr {
        SocketAddr::new(
            IpAddr::V4(self.dev.ip().expect("relay device has no IPv4 address")),
            self.udp_port,
        )
    }

    pub fn tcp(&self) -> SocketAddr {
        SocketAddr::new(
            IpAddr::V4(self.dev.ip().expect("relay device has no IPv4 address")),
            self.tcp_port,
        )
    }

    pub fn webrtc(&self) -> Result<SocketAddr> {
        let port = self
            .webrtc_port
            .ok_or_else(|| anyhow!("relay {} has no WebRTC listener", self.dev.name()))?;
        let ip = self
            .dev
            .ip()
            .ok_or_else(|| anyhow!("relay device has no IPv4 address"))?;
        Ok(SocketAddr::new(IpAddr::V4(ip), port))
    }

    pub fn webrtc_v6(&self) -> Result<SocketAddr> {
        let port = self
            .webrtc_port
            .ok_or_else(|| anyhow!("relay {} has no WebRTC listener", self.dev.name()))?;
        let ip = self
            .dev
            .ip6()
            .ok_or_else(|| anyhow!("relay device has no IPv6 address"))?;
        Ok(SocketAddr::new(IpAddr::V6(ip), port))
    }

    pub fn pid(&self) -> u32 {
        self.child.pid()
    }

    pub fn kill(&self) {
        self.killed.store(true, Ordering::SeqCst);
        self.child.kill();
    }

    pub async fn check_health(&self) -> Result<()> {
        let exited = {
            let stored = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .exit_status;
            match stored {
                Some(status) => Some(status),
                None => {
                    let status = self.child.try_wait()?;
                    if let Some(s) = status {
                        self.state
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .exit_status = Some(s);
                    }
                    status
                }
            }
        };
        if let Some(status) = exited
            && !self.killed.load(Ordering::SeqCst)
        {
            drain_output(&self.state).await;
            bail!(
                "mesh-relay ({}) exited with {status}\n{}",
                self.dev.name(),
                self.output()
            );
        }
        let (first, count) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (guard.errors.first().cloned(), guard.error_count)
        };
        if let Some(first) = first {
            bail!(
                "mesh-relay ({}) logged {count} error line(s), first: {first}",
                self.dev.name()
            );
        }
        Ok(())
    }

    pub fn output(&self) -> String {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).tail()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Steps {
    pub downgrades: usize,
    pub churn: usize,
    pub tcp_relay: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Flow {
    pub count: usize,
    pub max_gap: Duration,
}

#[derive(Clone)]
pub struct NodeArgs {
    pub name: String,
    pub bin: Option<PathBuf>,
    pub relays: Vec<SocketAddr>,
    pub tcp_relays: Vec<SocketAddr>,
    pub connect: Option<String>,
    pub print_address: bool,
    pub message: String,
    pub send_interval_ms: u64,
    pub fast_keepalive: bool,
    pub no_direct_upgrade: bool,
    pub relay_only: bool,
    pub listen_v6: bool,
    pub also_connect: Vec<String>,
    pub peers: Vec<String>,
    pub vm: bool,
    pub vm_clock: Option<SystemTime>,
}

impl Default for NodeArgs {
    fn default() -> Self {
        Self {
            name: String::new(),
            bin: None,
            relays: Vec::new(),
            tcp_relays: Vec::new(),
            connect: None,
            print_address: false,
            message: String::new(),
            send_interval_ms: DEFAULT_SEND_INTERVAL_MS,
            fast_keepalive: false,
            no_direct_upgrade: false,
            relay_only: false,
            listen_v6: false,
            also_connect: Vec::new(),
            peers: Vec::new(),
            vm: false,
            vm_clock: None,
        }
    }
}

pub struct Node {
    pub dev: Device,
    args: NodeArgs,
    state_path: PathBuf,
    child: OwnedChild,
    state: Arc<Mutex<ProcState>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    state_fs: Option<StateFs>,
    vm: Option<Vm>,
    owned_state: Option<tempfile::TempDir>,
    started_at: Instant,
    stopped: AtomicBool,
}

impl Drop for Node {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Node {
    pub async fn keygen(dev: &Device, state: &FsPath, contact: &FsPath) -> Result<()> {
        let bin = find_binary("MESH_NODE_BIN", "mesh-node")?;
        let mut cmd = Command::new(&bin);
        cmd.arg("keygen")
            .arg("--state-dir")
            .arg(state)
            .arg("--out-contact")
            .arg(contact)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = dev
            .spawn_command(cmd)
            .with_context(|| format!("spawn {} keygen", bin.display()))?;
        let out = child.wait_with_output().await?;
        if !out.status.success() {
            bail!(
                "mesh-node keygen failed with {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Ok(())
    }

    fn argv(state_dir: &str, args: &NodeArgs) -> Vec<String> {
        let mut argv = vec![
            "run".to_string(),
            "--state-dir".to_string(),
            state_dir.to_string(),
            "--name".to_string(),
            args.name.clone(),
            "--listen".to_string(),
            if args.listen_v6 {
                "[::]:0".to_string()
            } else {
                "0.0.0.0:0".to_string()
            },
            "--send-message".to_string(),
            args.message.clone(),
            "--send-interval-ms".to_string(),
            args.send_interval_ms.to_string(),
        ];
        let mut flag = |name: &str, value: String| {
            argv.push(name.to_string());
            argv.push(value);
        };
        for relay in &args.relays {
            flag("--relay", relay.to_string());
        }
        for tcp_relay in &args.tcp_relays {
            flag("--tcp-relay", tcp_relay.to_string());
        }
        if let Some(uri) = &args.connect {
            flag("--connect", uri.clone());
        }
        for uri in &args.also_connect {
            flag("--connect", uri.clone());
        }
        for peer in &args.peers {
            flag("--peer", peer.clone());
        }
        if args.fast_keepalive {
            flag(
                "--direct-keepalive-ms",
                FAST_DIRECT_KEEPALIVE_MS.to_string(),
            );
            flag("--direct-dead-ms", FAST_DIRECT_DEAD_MS.to_string());
            flag(
                "--discovery-keepalive-ms",
                FAST_DISCOVERY_KEEPALIVE_MS.to_string(),
            );
        }
        if args.print_address {
            argv.push("--print-address".to_string());
        }
        if args.relay_only {
            argv.push("--relay-only".to_string());
        }
        if args.no_direct_upgrade {
            argv.push("--no-direct-upgrade".to_string());
        }
        argv
    }

    pub async fn start(dev: &Device, state: &FsPath, args: NodeArgs) -> Result<Self> {
        let (mut child, vm) = if args.vm {
            if !args.peers.is_empty() || args.listen_v6 {
                bail!("a guest node takes neither contact files nor an IPv6 listener");
            }
            let (vm, child) = launch(VmSpec {
                dev,
                state_dir: state,
                argv: Some(Self::argv("/state", &args)),
                clock: args.vm_clock,
            })
            .await?;
            (child, Some(vm))
        } else {
            let bin = match &args.bin {
                Some(path) => path.clone(),
                None => find_binary("MESH_NODE_BIN", "mesh-node")?,
            };
            let state_dir = state
                .to_str()
                .ok_or_else(|| anyhow!("state path is not UTF-8"))?;
            let mut cmd = Command::new(&bin);
            cmd.env("RUST_LOG", "info")
                .args(Self::argv(state_dir, &args))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let child = dev
                .spawn_command(cmd)
                .with_context(|| format!("spawn {} run", bin.display()))?;
            (child, None)
        };
        let proc_state = Arc::new(Mutex::new(ProcState::default()));
        let tasks = spawn_readers(&mut child, Arc::clone(&proc_state), true);
        let owned = OwnedChild::new(child)?;
        Ok(Self {
            dev: dev.clone(),
            args,
            state_path: state.to_path_buf(),
            child: owned,
            state: proc_state,
            tasks,
            state_fs: None,
            vm,
            owned_state: None,
            started_at: Instant::now(),
            stopped: AtomicBool::new(false),
        })
    }

    pub fn with_owned_state(mut self, dir: tempfile::TempDir) -> Self {
        self.owned_state = Some(dir);
        self
    }

    pub fn with_state_fs(mut self, fs: Option<StateFs>) -> Self {
        self.state_fs = fs;
        self
    }

    pub fn state_fs(&self) -> Option<&StateFs> {
        self.state_fs.as_ref()
    }

    pub fn vm(&self) -> Option<&Vm> {
        self.vm.as_ref()
    }

    pub fn state_path(&self) -> &FsPath {
        &self.state_path
    }

    pub fn exit_status(&self) -> Result<Option<ExitStatus>> {
        let stored = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .exit_status;
        match stored {
            Some(status) => Ok(Some(status)),
            None => self.child.try_wait(),
        }
    }

    pub async fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.child.kill_async().await;
    }

    pub fn check_parse_error(&self) -> Result<()> {
        let parse_error = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .parse_error
            .clone();
        if let Some(raw) = parse_error {
            let tail = self.output();
            bail!(
                "mesh-node ({}) printed unrecognised line: {raw}\n{tail}",
                self.dev.name()
            );
        }
        Ok(())
    }

    pub async fn check_health(&self) -> Result<()> {
        self.check_parse_error()?;
        let exited = {
            let stored = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .exit_status;
            match stored {
                Some(status) => Some(status),
                None => {
                    let status = self.child.try_wait()?;
                    if let Some(s) = status {
                        self.state
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .exit_status = Some(s);
                    }
                    status
                }
            }
        };
        if let Some(status) = exited
            && !self.stopped.load(Ordering::SeqCst)
        {
            drain_output(&self.state).await;
            let tail = self.output();
            bail!(
                "mesh-node ({}) exited early with {status}\n{tail}",
                self.dev.name()
            );
        }
        Ok(())
    }

    pub async fn private_address(&self) -> Result<String> {
        let deadline = Instant::now() + EXPECT_TIMEOUT;
        loop {
            if let Some(uri) = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .address
                .clone()
            {
                return Ok(uri);
            }
            self.check_health().await?;
            if Instant::now() >= deadline {
                let tail = self.output();
                bail!(
                    "timed out waiting for ADDRESS from {}\n{tail}",
                    self.dev.name()
                );
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }

    pub async fn wait_path(&self, want: Path, peer_lan_ip: Ipv4Addr) -> Result<()> {
        self.wait_path_within(want, peer_lan_ip, EXPECT_TIMEOUT)
            .await
    }

    pub fn current_path(&self, peer_lan_ip: Ipv4Addr) -> Option<Path> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .transports
            .last()
            .map(|(t, _)| t.path(peer_lan_ip))
    }

    pub async fn wait_path_within(
        &self,
        want: Path,
        peer_lan_ip: Ipv4Addr,
        timeout: Duration,
    ) -> Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            let current = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .transports
                .last()
                .map(|(t, _)| t.path(peer_lan_ip));
            if current == Some(want) {
                return Ok(());
            }
            self.check_health().await?;
            if Instant::now() >= deadline {
                let tail = self.output();
                bail!(
                    "{} did not reach path {want} within {timeout:?} (last={current:?}); transports={:?}\n{tail}",
                    self.dev.name(),
                    self.transports()
                );
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }

    pub async fn wait_new_path(
        &self,
        want: Path,
        peer_lan_ip: Ipv4Addr,
        since: Instant,
        timeout: Duration,
    ) -> Result<()> {
        let deadline = since + timeout;
        loop {
            self.check_health().await?;
            let latest = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .transports
                .last()
                .copied();
            if let Some((transport, at)) = latest
                && at >= since
                && transport.path(peer_lan_ip) == want
            {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!(
                    "{} did not move to a new {want} path within {timeout:?}; transports={:?}",
                    self.dev.name(),
                    self.transports()
                );
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }

    pub async fn wait_transport(&self, want: Transport) -> Result<()> {
        self.wait_transport_within(want, EXPECT_TIMEOUT).await
    }

    pub async fn wait_transport_within(&self, want: Transport, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            let current = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .transports
                .last()
                .map(|(t, _)| *t);
            if current == Some(want) {
                return Ok(());
            }
            self.check_health().await?;
            if Instant::now() >= deadline {
                let tail = self.output();
                bail!(
                    "timed out waiting for {} to reach transport {want:?} within {timeout:?} (last={current:?})\n{tail}",
                    self.dev.name()
                );
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }

    pub fn settled_path(&self, peer_lan_ip: Ipv4Addr) -> Result<Path> {
        let latest = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .transports
            .last()
            .copied();
        match latest {
            Some((transport, at)) if at.elapsed() >= SETTLE_WINDOW => {
                Ok(transport.path(peer_lan_ip))
            }
            _ => bail!("{} has not settled", self.dev.name()),
        }
    }

    pub fn transport_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .transports
            .len()
    }

    pub fn downgrades_since(
        &self,
        start: usize,
        peer_lan_ip: Ipv4Addr,
    ) -> Vec<(Transport, Transport)> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let history = guard.transports.get(start..).unwrap_or(&[]);
        history
            .windows(2)
            .filter(|pair| pair[1].0.path(peer_lan_ip).tier() > pair[0].0.path(peer_lan_ip).tier())
            .map(|pair| (pair[0].0, pair[1].0))
            .collect()
    }

    pub fn downgrades(&self, peer_lan_ip: Ipv4Addr) -> Vec<(Transport, Transport)> {
        self.downgrades_since(0, peer_lan_ip)
    }

    pub fn churn(&self, peer_lan_ip: Ipv4Addr) -> usize {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .transports
            .windows(2)
            .filter(|pair| pair[0].0.path(peer_lan_ip).tier() == pair[1].0.path(peer_lan_ip).tier())
            .count()
    }

    pub fn steps_since(&self, since: Instant, peer_lan_ip: Ipv4Addr) -> Steps {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut steps = Steps {
            downgrades: 0,
            churn: 0,
            tcp_relay: false,
        };
        for (index, (transport, at)) in guard.transports.iter().enumerate() {
            if *at < since {
                continue;
            }
            if matches!(transport, Transport::RelayedTcp(_)) {
                steps.tcp_relay = true;
            }
            let Some((previous, _)) = index.checked_sub(1).and_then(|i| guard.transports.get(i))
            else {
                continue;
            };
            let from = previous.path(peer_lan_ip).tier();
            let to = transport.path(peer_lan_ip).tier();
            if to > from {
                steps.downgrades += 1;
            } else if to == from && !guard.connect_marks.contains(&index) {
                steps.churn += 1;
            }
        }
        steps
    }

    pub fn node_id(&self) -> Result<String> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .node_id
            .clone()
            .ok_or_else(|| anyhow!("{} did not log its node id", self.dev.name()))
    }

    pub fn peer_history(&self, peer_id: &str) -> Vec<Transport> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .peers
            .iter()
            .find(|(id, _)| id == peer_id)
            .map(|(_, seen)| seen.clone())
            .unwrap_or_default()
    }

    pub fn assert_peer_stable(
        &self,
        peer_id: &str,
        peer_label: &str,
        want: Path,
        peer_lan_ip: Ipv4Addr,
    ) -> Result<()> {
        let seen = self.peer_history(peer_id);
        let tiers: Vec<u8> = seen.iter().map(|t| t.path(peer_lan_ip).tier()).collect();
        let last = seen.last().map(|t| t.path(peer_lan_ip));
        if last != Some(want) {
            bail!(
                "{}'s path to {peer_label} is {last:?}, expected {want}: {seen:?}",
                self.dev.name()
            );
        }
        let downgrades = tiers.windows(2).filter(|s| s[1] > s[0]).count();
        let churn = tiers.windows(2).filter(|s| s[1] == s[0]).count();
        if downgrades > 0 || churn > 0 {
            bail!(
                "{}'s path to {peer_label} had {downgrades} downgrade(s) and {churn} same-tier move(s) with no network change: {seen:?}",
                self.dev.name()
            );
        }
        Ok(())
    }

    pub fn connect_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .connects
    }

    pub fn connects_since(&self, since: Instant) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .connect_times
            .iter()
            .filter(|&&at| at >= since)
            .count()
    }

    pub fn closed(&self) -> Vec<String> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .closed
            .iter()
            .map(|(_, reason, _)| reason.clone())
            .collect()
    }

    pub fn closed_events(&self) -> Vec<(String, String, Instant)> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .closed
            .clone()
    }

    pub fn closed_since(&self, since: Instant) -> Vec<String> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .closed
            .iter()
            .filter(|(_, _, at)| *at >= since)
            .map(|(_, reason, _)| reason.clone())
            .collect()
    }

    pub fn closed_for(&self, peer_id: &str) -> Vec<String> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .closed
            .iter()
            .filter(|(peer, _, _)| peer == peer_id)
            .map(|(_, reason, _)| reason.clone())
            .collect()
    }

    pub fn problems(&self) -> Vec<String> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .problems
            .clone()
    }

    pub fn shareable_uri(&self) -> Result<String> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .shareable_uri
            .clone()
            .ok_or_else(|| anyhow!("{} did not log its shareable address", self.dev.name()))
    }

    pub fn kill(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.child.kill();
    }

    pub fn freeze(&self) -> Result<()> {
        if self.vm.is_some() {
            bail!("cannot freeze VM-backed node {}", self.dev.name());
        }
        self.child.signal(rustix::process::Signal::STOP)
    }

    pub fn thaw(&self) -> Result<()> {
        if self.vm.is_some() {
            bail!("cannot thaw VM-backed node {}", self.dev.name());
        }
        self.child.signal(rustix::process::Signal::CONT)
    }

    pub async fn kill_async(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.child.kill_async().await;
    }

    pub fn started_at(&self) -> Instant {
        self.started_at
    }

    pub fn errors(&self) -> Vec<String> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .errors
            .clone()
    }

    pub fn assert_no_errors(&self) -> Result<()> {
        let (first, count) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (guard.errors.first().cloned(), guard.error_count)
        };
        if let Some(first) = first {
            bail!(
                "{} logged {count} error line(s), first: {first}",
                self.dev.name()
            );
        }
        Ok(())
    }

    pub fn assert_no_tcp_relay(&self) -> Result<()> {
        let seen = self.transports();
        if seen.iter().any(|t| matches!(t, Transport::RelayedTcp(_))) {
            bail!(
                "{} used the TCP relay although its network does not block UDP; transports={seen:?}",
                self.dev.name()
            );
        }
        Ok(())
    }

    pub fn peer_transports(&self) -> Vec<Vec<Transport>> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .peers
            .iter()
            .map(|(_, seen)| seen.clone())
            .collect()
    }

    pub fn assert_clean_logs(&self) -> Result<()> {
        let (first, count) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            (guard.problems.first().cloned(), guard.problem_count)
        };
        if let Some(first) = first {
            bail!(
                "{} logged {count} warning/error line(s), first: {first}",
                self.dev.name()
            );
        }
        Ok(())
    }

    pub fn assert_single_session(&self) -> Result<()> {
        let connects = self.connect_count();
        let closed = self.closed();
        if connects > 1 || !closed.is_empty() {
            bail!(
                "{} re-established its session with no network change: connected {connects} time(s), closed={closed:?}",
                self.dev.name()
            );
        }
        Ok(())
    }

    pub fn assert_undisturbed(&self, peer_lan_ip: Ipv4Addr) -> Result<()> {
        self.assert_no_downgrades(peer_lan_ip)?;
        self.assert_no_churn(peer_lan_ip)?;
        self.assert_single_session()?;
        self.assert_clean_logs()
    }

    pub fn assert_no_churn(&self, peer_lan_ip: Ipv4Addr) -> Result<()> {
        let churn = self.churn(peer_lan_ip);
        if churn > 0 {
            bail!(
                "{} migrated {churn} time(s) within the same tier with no network change; transports={:?}",
                self.dev.name(),
                self.transports()
            );
        }
        Ok(())
    }

    pub fn assert_no_downgrades(&self, peer_lan_ip: Ipv4Addr) -> Result<()> {
        let downgrades = self.downgrades(peer_lan_ip);
        if let Some((from, to)) = downgrades.first() {
            bail!(
                "{} downgraded its path {} time(s) with no network change, first {from:?} -> {to:?}; transports={:?}",
                self.dev.name(),
                downgrades.len(),
                self.transports()
            );
        }
        Ok(())
    }

    pub async fn wait_stable(&self, want: Path, peer_lan_ip: Ipv4Addr) -> Result<()> {
        let deadline = Instant::now() + EXPECT_TIMEOUT + SETTLE_WINDOW;
        loop {
            self.assert_no_downgrades(peer_lan_ip)?;
            self.assert_single_session()?;
            let latest = self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .transports
                .last()
                .copied();
            if let Some((transport, at)) = latest
                && transport.path(peer_lan_ip) == want
                && at.elapsed() >= SETTLE_WINDOW
            {
                return Ok(());
            }
            self.check_health().await?;
            if Instant::now() >= deadline {
                bail!(
                    "{} did not hold path {want} for {SETTLE_WINDOW:?}; transports={:?}\n{}",
                    self.dev.name(),
                    self.transports(),
                    self.output()
                );
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }

    pub fn transports(&self) -> Vec<Transport> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .transports
            .iter()
            .map(|(t, _)| *t)
            .collect()
    }

    pub async fn wait_message(&self, text: &str) -> Result<()> {
        self.wait_message_count(text, 1).await
    }

    pub async fn wait_message_count(&self, text: &str, min_count: usize) -> Result<()> {
        let deadline = Instant::now() + EXPECT_TIMEOUT;
        loop {
            if self.message_count(text) >= min_count {
                return Ok(());
            }
            self.check_health().await?;
            if Instant::now() >= deadline {
                let tail = self.output();
                let shown: String = text.chars().take(32).collect();
                bail!(
                    "timed out waiting for {min_count} {shown:?} ({} bytes) messages on {} (got {})\n{tail}",
                    text.len(),
                    self.dev.name(),
                    self.message_count(text)
                );
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }

    pub fn message_count(&self, text: &str) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .messages
            .get(text)
            .map_or(0, Vec::len)
    }

    pub fn message_count_from(&self, peer_id: &str, text: &str) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .messages
            .get(text)
            .map_or(0, |entries| {
                entries.iter().filter(|(p, _)| p == peer_id).count()
            })
    }

    pub fn flow(&self, text: &str, from: Instant, to: Instant) -> Flow {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut count = 0;
        let mut max_gap = Duration::ZERO;
        let mut previous = from;
        for &(_, at) in guard.messages.get(text).map_or(&[][..], Vec::as_slice) {
            if at < from || at > to {
                continue;
            }
            count += 1;
            max_gap = max_gap.max(at.duration_since(previous));
            previous = at;
        }
        max_gap = max_gap.max(to.duration_since(previous));
        Flow { count, max_gap }
    }

    pub fn flow_from(&self, peer_id: &str, text: &str, from: Instant, to: Instant) -> Flow {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut count = 0;
        let mut max_gap = Duration::ZERO;
        let mut previous = from;
        for (peer, at) in guard.messages.get(text).map_or(&[][..], Vec::as_slice) {
            if peer != peer_id || *at < from || *at > to {
                continue;
            }
            count += 1;
            max_gap = max_gap.max(at.duration_since(previous));
            previous = *at;
        }
        max_gap = max_gap.max(to.duration_since(previous));
        Flow { count, max_gap }
    }

    pub async fn terminate(&self) -> Result<ExitStatus> {
        self.stopped.store(true, Ordering::SeqCst);
        let stored = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .exit_status;
        if let Some(status) = stored {
            drain_output(&self.state).await;
            return Ok(status);
        }
        match &self.vm {
            Some(vm) => {
                vm.guest_ok("kill -TERM \"$(cat /node.pid)\"").await?;
            }
            None => self.child.signal_term()?,
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = self.child.try_wait()? {
                self.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .exit_status = Some(status);
                drain_output(&self.state).await;
                return Ok(status);
            }
            if Instant::now() >= deadline {
                bail!(
                    "{} did not exit within 5s of SIGTERM\n{}",
                    self.dev.name(),
                    self.output()
                );
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }

    pub async fn restart(self) -> Result<Node> {
        self.restart_with(|_| {}).await
    }

    pub async fn restart_with(mut self, edit: impl FnOnce(&mut NodeArgs)) -> Result<Node> {
        self.stopped.store(true, Ordering::SeqCst);
        self.child.kill_async().await;
        tokio::time::sleep(Duration::from_millis(150)).await;
        let dev = self.dev.clone();
        let mut args = self.args.clone();
        edit(&mut args);
        let state_path = self.state_path.clone();
        let owned = self.owned_state.take();
        let state_fs = self.state_fs.take();
        drop(self);
        let node = Node::start(&dev, &state_path, args)
            .await?
            .with_state_fs(state_fs);
        Ok(match owned {
            Some(dir) => node.with_owned_state(dir),
            None => node,
        })
    }

    pub fn output(&self) -> String {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).tail()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use super::*;

    fn direct(port: u16) -> Transport {
        Transport::Direct(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 4)),
            port,
        ))
    }

    fn relay() -> Transport {
        Transport::Relayed(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            RELAY_UDP,
        ))
    }

    #[test]
    fn scheduled_rekey_on_same_transport_is_not_a_reconnect() {
        let mut state = ProcState::default();
        let t0 = Instant::now();
        let line = "CONNECTED peer=abc transport=Direct(203.0.113.4:5000)";
        state.record_event(line, Event::Connected(direct(5000)), t0);
        assert_eq!(state.connects, 1);
        assert_eq!(state.transports.len(), 1);

        // Healthy scheduled rekey at 120 s on the exact same transport.
        state.record_event(
            line,
            Event::Connected(direct(5000)),
            t0 + Duration::from_secs(120),
        );
        assert_eq!(state.connects, 1);
        assert_eq!(state.transports.len(), 1);
        assert_eq!(state.peers.len(), 1);
        assert_eq!(state.peers[0].1.len(), 1);
    }

    #[test]
    fn early_closed_or_moved_connected_still_counts_as_reconnect() {
        let mut state = ProcState::default();
        let t0 = Instant::now();
        let line = "CONNECTED peer=abc transport=Direct(203.0.113.4:5000)";
        state.record_event(line, Event::Connected(direct(5000)), t0);

        // Too early for a scheduled rekey (< REKEY_MIN_INTERVAL).
        state.record_event(
            line,
            Event::Connected(direct(5000)),
            t0 + Duration::from_secs(30),
        );
        assert_eq!(state.connects, 2);
        assert_eq!(state.transports.len(), 2);

        // Transport changed across CONNECTED.
        state.record_event(
            "CONNECTED peer=abc transport=Relayed { relay: 192.0.2.2:47620, circuit_id: 0 }",
            Event::Connected(relay()),
            t0 + Duration::from_secs(180),
        );
        assert_eq!(state.connects, 3);
        assert_eq!(state.transports.len(), 3);

        // Intervening CLOSED always makes the next CONNECTED a reconnect.
        state.record_event(
            "CLOSED peer=abc reason=0",
            Event::Closed {
                peer: "abc".to_string(),
                reason: "0".to_string(),
            },
            t0 + Duration::from_secs(185),
        );
        state.record_event(
            "CONNECTED peer=abc transport=Relayed { relay: 192.0.2.2:47620, circuit_id: 0 }",
            Event::Connected(relay()),
            t0 + Duration::from_secs(350),
        );
        assert_eq!(state.connects, 4);
        assert_eq!(state.transports.len(), 4);
    }

    #[test]
    fn log_level_matching_ignores_base64_payloads() {
        let info_with_warn_id = "[2026-12-18T15:39:54Z INFO  mesh_node] mesh-node abc listening on 0.0.0.0:1 shareable=ncmesh://abWARNcdERRORef#peer-a";
        assert!(!is_problem_log(info_with_warn_id));
        assert!(!is_error_log(info_with_warn_id));

        let warn_line = "[2026-12-18T15:39:54Z WARN  ncmesh::service] UDP receive failed";
        assert!(is_problem_log(warn_line));
        assert!(!is_error_log(warn_line));

        let err_line = "[2026-12-18T15:39:54Z ERROR mesh_node] fatal";
        assert!(is_problem_log(err_line));
        assert!(is_error_log(err_line));

        let panic_line = "thread 'main' panicked at src/main.rs:10:5:";
        assert!(is_problem_log(panic_line));
        assert!(is_error_log(panic_line));
    }
}
