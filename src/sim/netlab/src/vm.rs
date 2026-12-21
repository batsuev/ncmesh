#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use patchbay::Device;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::process::{Child, Command};

use crate::settings::{VM_BOOT_TIMEOUT, VM_DISK_MIB, VM_GUEST_TIMEOUT, VM_MEMORY_MIB};

const BRIDGE: &str = "vmbr0";
const TAP: &str = "vmtap0";
const PORT_MAC: &str = "02:00:00:00:00:01";
const DISK: &str = "disk.img";
const NET_CONF: &str = "net.conf";
const ARGS: &str = "args.bin";

pub fn vm_enabled() -> bool {
    crate::enabled() && std::env::var("MESH_NETLAB_VM").as_deref() == Ok("1")
}

fn env_path(name: &str) -> Result<PathBuf> {
    let path = PathBuf::from(
        std::env::var(name).with_context(|| format!("{name} is not set; run ci.sh vm-image"))?,
    );
    if !path.is_file() {
        bail!("{name} points at {}, which is not a file", path.display());
    }
    Ok(path)
}

fn in_dev(dev: &Device, program: &str, args: &[&str]) -> Result<String> {
    let mut cmd = std::process::Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = dev
        .spawn_command_sync(cmd)
        .with_context(|| format!("spawn {program}"))?
        .wait_with_output()?;
    if !out.status.success() {
        bail!(
            "{program} {} failed with {}: {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn word_after<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let mut words = text.split_whitespace();
    words.find(|word| *word == key)?;
    words.next()
}

#[derive(Clone)]
struct NetConf {
    addr: String,
    gateway: String,
    mac: String,
}

impl NetConf {
    fn load(state_dir: &Path) -> Result<Option<Self>> {
        let path = state_dir.join(NET_CONF);
        if !path.exists() {
            return Ok(None);
        }
        let text = std::fs::read_to_string(&path)?;
        let mut words = text.split_whitespace().map(str::to_string);
        match (words.next(), words.next(), words.next()) {
            (Some(addr), Some(gateway), Some(mac)) => Ok(Some(Self { addr, gateway, mac })),
            _ => bail!("{} is malformed", path.display()),
        }
    }

    fn save(&self, state_dir: &Path) -> Result<()> {
        std::fs::write(
            state_dir.join(NET_CONF),
            format!("{} {} {}\n", self.addr, self.gateway, self.mac),
        )?;
        Ok(())
    }
}

fn read_ipv4_and_gateway(dev: &Device) -> Result<(String, String, String)> {
    let iface = dev
        .default_iface()
        .ok_or_else(|| anyhow!("{} has no default interface", dev.name()))?;
    let port = iface.name().to_string();
    let addr_line = in_dev(dev, "ip", &["-o", "-4", "addr", "show", "dev", &port])?;
    let addr = word_after(&addr_line, "inet")
        .with_context(|| format!("{} has no IPv4 address on {port}", dev.name()))?
        .to_string();
    let route_line = in_dev(dev, "ip", &["-4", "route", "show", "default"])?;
    let gateway = word_after(&route_line, "via")
        .with_context(|| format!("{} has no default route", dev.name()))?
        .to_string();
    Ok((port, addr, gateway))
}

fn bridge_device(dev: &Device, state_dir: &Path) -> Result<NetConf> {
    if let Some(conf) = NetConf::load(state_dir)? {
        return Ok(conf);
    }
    let (port, addr, gateway) = read_ipv4_and_gateway(dev)?;
    let link_line = in_dev(dev, "ip", &["-o", "link", "show", "dev", &port])?;
    let mac = word_after(&link_line, "link/ether")
        .with_context(|| format!("{port} on {} has no MAC address", dev.name()))?
        .to_string();
    in_dev(dev, "ip", &["addr", "flush", "dev", &port])?;
    in_dev(
        dev,
        "ip",
        &["link", "set", "dev", &port, "address", PORT_MAC],
    )?;
    in_dev(dev, "ip", &["link", "add", BRIDGE, "type", "bridge"])?;
    in_dev(dev, "ip", &["tuntap", "add", "dev", TAP, "mode", "tap"])?;
    in_dev(dev, "ip", &["link", "set", &port, "master", BRIDGE])?;
    in_dev(dev, "ip", &["link", "set", TAP, "master", BRIDGE])?;
    for link in [port.as_str(), TAP, BRIDGE] {
        in_dev(dev, "ip", &["link", "set", link, "up"])?;
    }
    let conf = NetConf { addr, gateway, mac };
    conf.save(state_dir)?;
    Ok(conf)
}

fn ensure_disk(state_dir: &Path) -> Result<PathBuf> {
    let image = state_dir.join(DISK);
    if image.exists() {
        return Ok(image);
    }
    let file = std::fs::File::create(&image)?;
    file.set_len(u64::from(VM_DISK_MIB) * 1024 * 1024)?;
    drop(file);
    let out = std::process::Command::new("mkfs.ext4")
        .arg("-q")
        .arg("-F")
        .arg(&image)
        .stdin(Stdio::null())
        .output()
        .context("run mkfs.ext4")?;
    if !out.status.success() {
        bail!(
            "mkfs.ext4 failed with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(image)
}

/// Returns the contents of `name` at the root of the state disk image, if present.
///
/// Inspects a temporary copy so journal replay does not repair or mutate the raw image
/// before a subsequent guest boot.
pub fn disk_file(state_dir: &Path, name: &str) -> Result<Option<Vec<u8>>> {
    let image = state_dir.join(DISK);
    let scratch = tempfile::tempdir()?;
    let copy = scratch.path().join(DISK);
    std::fs::copy(&image, &copy).with_context(|| format!("copy {}", image.display()))?;
    let _ = std::process::Command::new("e2fsck")
        .arg("-fy")
        .arg(&copy)
        .stdin(Stdio::null())
        .output()
        .context("run e2fsck")?;
    let out = std::process::Command::new("debugfs")
        .arg("-R")
        .arg(format!("cat /{name}"))
        .arg(&copy)
        .stdin(Stdio::null())
        .output()
        .context("run debugfs")?;
    if String::from_utf8_lossy(&out.stderr).contains("File not found") {
        return Ok(None);
    }
    Ok(Some(out.stdout))
}

/// Returns the byte length of `name` at the root of the state disk image, if present.
pub fn disk_file_len(state_dir: &Path, name: &str) -> Result<Option<u64>> {
    Ok(disk_file(state_dir, name)?.map(|bytes| bytes.len() as u64))
}

fn rtc_base(at: SystemTime) -> Result<String> {
    let secs = i64::try_from(at.duration_since(UNIX_EPOCH)?.as_secs())?;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    ))
}

pub struct VmSpec<'a> {
    pub dev: &'a Device,
    pub state_dir: &'a Path,
    pub argv: Option<Vec<String>>,
    pub clock: Option<SystemTime>,
}

pub struct Vm {
    ctl: tokio::sync::Mutex<BufReader<UnixStream>>,
    qmp_path: PathBuf,
    gateway: String,
    _run_dir: tempfile::TempDir,
}

async fn connect_socket(path: &Path, deadline: Instant) -> Result<UnixStream> {
    loop {
        match UnixStream::connect(path).await {
            Ok(stream) => return Ok(stream),
            Err(err) if Instant::now() >= deadline => {
                return Err(anyhow!(err).context(format!("connect {}", path.display())));
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    }
}

pub(crate) async fn launch(spec: VmSpec<'_>) -> Result<(Vm, Child)> {
    let kernel = env_path("MESH_VM_KERNEL")?;
    let initrd = env_path("MESH_VM_INITRD")?;
    let net = bridge_device(spec.dev, spec.state_dir)?;
    let disk = ensure_disk(spec.state_dir)?;
    let run_dir = tempfile::tempdir()?;
    let ctl_path = run_dir.path().join("ctl.sock");
    let qmp_path = run_dir.path().join("qmp.sock");
    let mode = if spec.argv.is_some() { "run" } else { "idle" };
    let mut cmd = Command::new("qemu-system-x86_64");
    cmd.args(["-M", "q35", "-accel", "kvm", "-cpu", "host", "-m"])
        .arg(VM_MEMORY_MIB.to_string())
        .args(["-nodefaults", "-no-reboot", "-display", "none"])
        .args([
            "-chardev",
            "file,id=out,path=/dev/stdout",
            "-serial",
            "chardev:out",
        ])
        .args([
            "-chardev",
            "file,id=err,path=/dev/stderr",
            "-serial",
            "chardev:err",
        ])
        .arg("-chardev")
        .arg(format!(
            "socket,id=ctl,path={},server=on,wait=off",
            ctl_path.display()
        ))
        .args(["-serial", "chardev:ctl"])
        .arg("-qmp")
        .arg(format!("unix:{},server=on,wait=off", qmp_path.display()))
        .arg("-kernel")
        .arg(&kernel)
        .arg("-initrd")
        .arg(&initrd)
        .arg("-append")
        .arg(format!(
            "console=ttyS1 quiet loglevel=3 panic=-1 mesh.mode={mode} mesh.addr={} mesh.gw={}",
            net.addr, net.gateway
        ))
        .arg("-drive")
        .arg(format!(
            "file={},if=virtio,format=raw,cache=none",
            disk.display()
        ))
        .arg("-netdev")
        .arg(format!("tap,id=n0,ifname={TAP},script=no,downscript=no"))
        .arg("-device")
        .arg(format!("virtio-net-pci,netdev=n0,mac={}", net.mac));
    if let Some(argv) = &spec.argv {
        let mut bytes = argv.join("\n").into_bytes();
        bytes.push(b'\n');
        bytes.resize(bytes.len().div_ceil(512) * 512, 0);
        let args_path = run_dir.path().join(ARGS);
        std::fs::write(&args_path, bytes)?;
        cmd.arg("-drive").arg(format!(
            "file={},if=virtio,format=raw,readonly=on",
            args_path.display()
        ));
    }
    if let Some(clock) = spec.clock {
        cmd.arg("-rtc").arg(format!("base={}", rtc_base(clock)?));
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = spec
        .dev
        .spawn_command(cmd)
        .context("spawn qemu-system-x86_64")?;
    let deadline = Instant::now() + VM_BOOT_TIMEOUT;
    let stream = match connect_socket(&ctl_path, deadline).await {
        Ok(stream) => stream,
        Err(err) => {
            let _ = child.start_kill();
            let out = child.wait_with_output().await?;
            bail!(
                "{err:#}; qemu said: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
    };
    let mut ctl = BufReader::new(stream);
    let mut line = String::new();
    loop {
        line.clear();
        let read = tokio::time::timeout_at(deadline.into(), ctl.read_line(&mut line)).await;
        match read {
            Ok(Ok(n)) if n > 0 => {
                if line.trim() == "READY" {
                    break;
                }
            }
            _ => {
                let _ = child.start_kill();
                let out = child.wait_with_output().await?;
                bail!(
                    "guest on {} did not come up within {VM_BOOT_TIMEOUT:?}; it said: {}",
                    spec.dev.name(),
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
        }
    }
    Ok((
        Vm {
            ctl: tokio::sync::Mutex::new(ctl),
            qmp_path,
            gateway: net.gateway,
            _run_dir: run_dir,
        },
        child,
    ))
}

impl Vm {
    pub fn gateway(&self) -> &str {
        &self.gateway
    }

    async fn reply(ctl: &mut BufReader<UnixStream>, timeout: Duration) -> Result<(i32, String)> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut output = String::new();
        let mut line = String::new();
        loop {
            line.clear();
            let read = tokio::time::timeout_at(deadline, ctl.read_line(&mut line)).await;
            match read {
                Ok(Ok(n)) if n > 0 => {
                    if let Some(status) = line.trim().strip_prefix("OK ") {
                        return Ok((status.parse()?, output.trim().to_string()));
                    }
                    output.push_str(&line);
                }
                Ok(Ok(_)) => bail!("guest control channel closed; output so far: {output}"),
                Ok(Err(err)) => return Err(anyhow!(err).context("read guest control channel")),
                Err(_) => bail!("guest gave no reply within {timeout:?}; output so far: {output}"),
            }
        }
    }

    pub async fn guest(&self, command: &str) -> Result<(i32, String)> {
        let mut ctl = self.ctl.lock().await;
        ctl.get_mut()
            .write_all(format!("{command}\n").as_bytes())
            .await?;
        Self::reply(&mut ctl, VM_GUEST_TIMEOUT).await
    }

    pub async fn guest_ok(&self, command: &str) -> Result<String> {
        let (status, output) = self.guest(command).await?;
        if status != 0 {
            bail!("guest command {command:?} exited with {status}: {output}");
        }
        Ok(output)
    }

    async fn qmp(&self, command: &str) -> Result<String> {
        let stream = connect_socket(&self.qmp_path, Instant::now() + VM_GUEST_TIMEOUT).await?;
        let mut qmp = BufReader::new(stream);
        let mut line = String::new();
        qmp.read_line(&mut line).await?;
        for execute in ["qmp_capabilities", command] {
            qmp.get_mut()
                .write_all(format!("{{\"execute\":\"{execute}\"}}\n").as_bytes())
                .await?;
            loop {
                line.clear();
                let read =
                    tokio::time::timeout(VM_GUEST_TIMEOUT, qmp.read_line(&mut line)).await??;
                if read == 0 {
                    bail!("QMP closed during {execute}");
                }
                if line.contains("\"error\"") {
                    bail!("QMP {execute} failed: {}", line.trim());
                }
                if line.contains("\"return\"") {
                    break;
                }
            }
        }
        Ok(line)
    }

    pub async fn suspend_for(&self, duration: Duration) -> Result<()> {
        let mut ctl = self.ctl.lock().await;
        ctl.get_mut()
            .write_all(b"echo mem > /sys/power/state\n")
            .await?;
        let deadline = Instant::now() + VM_GUEST_TIMEOUT;
        loop {
            if self.qmp("query-status").await?.contains("\"suspended\"") {
                break;
            }
            if Instant::now() >= deadline {
                bail!("guest did not suspend within {VM_GUEST_TIMEOUT:?}");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(duration).await;
        self.qmp("system_wakeup").await?;
        let (status, output) = Self::reply(&mut ctl, VM_GUEST_TIMEOUT).await?;
        if status != 0 {
            bail!("guest suspend returned {status}: {output}");
        }
        Ok(())
    }

    /// Re-attaches a replugged default interface to the guest's bridge and updates
    /// the guest's IPv4 address and default route to match it.
    pub async fn renew_address(&self, dev: &Device) -> Result<()> {
        let (port, addr, gateway) = read_ipv4_and_gateway(dev)?;
        in_dev(dev, "ip", &["addr", "flush", "dev", &port])?;
        in_dev(
            dev,
            "ip",
            &["link", "set", "dev", &port, "address", PORT_MAC],
        )?;
        in_dev(dev, "ip", &["link", "set", &port, "master", BRIDGE])?;
        for link in [port.as_str(), BRIDGE] {
            in_dev(dev, "ip", &["link", "set", link, "up"])?;
        }
        self.guest_ok(&format!(
            "ip addr flush dev eth0 && ip addr add {addr} dev eth0 && ip route replace default via {gateway}"
        ))
        .await?;
        Ok(())
    }

    pub async fn set_clock(&self, at: SystemTime) -> Result<()> {
        let secs = at.duration_since(UNIX_EPOCH)?.as_secs();
        self.guest_ok(&format!("date -s @{secs}")).await?;
        Ok(())
    }

    pub async fn uptime(&self) -> Result<Duration> {
        let text = self.guest_ok("cut -d' ' -f1 /proc/uptime").await?;
        Ok(Duration::from_secs_f64(text.trim().parse()?))
    }
}

pub struct IdleVm {
    pub vm: Vm,
    child: Child,
}

impl IdleVm {
    pub async fn boot(dev: &Device, state_dir: &Path, clock: Option<SystemTime>) -> Result<Self> {
        let (vm, child) = launch(VmSpec {
            dev,
            state_dir,
            argv: None,
            clock,
        })
        .await?;
        Ok(Self { vm, child })
    }

    pub async fn power_cut(mut self) -> Result<()> {
        self.child.start_kill()?;
        self.child.wait().await?;
        Ok(())
    }
}
