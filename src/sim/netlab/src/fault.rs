#![cfg(target_os = "linux")]

use std::net::Ipv4Addr;
use std::process::Stdio;

use anyhow::{Result, bail};
use patchbay::{Device, Router};
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, Command};

fn nft_stdin() -> Command {
    let mut cmd = Command::new("nft");
    cmd.arg("-f")
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

async fn feed(mut child: Child, script: Option<&str>, what: &str) -> Result<()> {
    if let Some(mut stdin) = child.stdin.take()
        && let Some(script) = script
    {
        stdin.write_all(script.as_bytes()).await?;
    }
    let out = child.wait_with_output().await?;
    if !out.status.success() {
        bail!(
            "nft failed for {what} ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

/// Keeps the address of every bridge on `router` as it is now. A Linux bridge
/// with no address of its own takes the lowest one among its ports, so it
/// changes when a later site or device joins. The routers already there keep
/// sending to the old address until their neighbour entry expires, and
/// nothing they send arrives for up to a minute.
pub async fn pin_bridge_addresses(router: &Router) -> Result<()> {
    // Not from /sys: a command started in the router sees the host's.
    let script = "\
ip -o link show type bridge | while read -r _ name rest; do
    address=$(printf '%s' \"$rest\" | sed -n 's/.*link\\/ether \\([0-9a-f:]*\\).*/\\1/p')
    [ -n \"$address\" ] || exit 1
    ip link set dev \"${name%%[:@]*}\" address \"$address\" || exit 1
done
";
    let mut cmd = Command::new("sh");
    cmd.arg("-c")
        .arg(script)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = router
        .as_root()
        .spawn_command(cmd)?
        .wait_with_output()
        .await?;
    if !out.status.success() {
        bail!(
            "pinning the bridge address on {} failed ({}): {}",
            router.name(),
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

pub async fn install_host_firewall(dev: &Device) -> Result<()> {
    let script = "\
table inet hostfw {
    chain input {
        type filter hook input priority 0; policy drop;
        iif \"lo\" accept
        ct state established,related accept
    }
}
";
    let child = dev.as_root().spawn_command(nft_stdin())?;
    feed(child, Some(script), dev.name()).await
}

pub async fn install_udp_cut(router: &Router, target_ip: Ipv4Addr) -> Result<()> {
    let script = format!(
        "table ip cut {{\n    chain forward {{\n        type filter hook forward priority -10; policy accept;\n        ip daddr {target_ip} ip protocol udp drop\n        ip saddr {target_ip} ip protocol udp drop\n    }}\n}}\n"
    );
    let child = router.as_root().spawn_command(nft_stdin())?;
    feed(child, Some(&script), router.name()).await
}

pub async fn install_udp_loss(router: &Router, target_ip: Ipv4Addr, percent: u8) -> Result<()> {
    let script = format!(
        "table ip loss {{\n    chain forward {{\n        type filter hook forward priority -10; policy accept;\n        ip daddr {target_ip} ip protocol udp numgen random mod 100 < {percent} drop\n        ip saddr {target_ip} ip protocol udp numgen random mod 100 < {percent} drop\n    }}\n}}\n"
    );
    let child = router.as_root().spawn_command(nft_stdin())?;
    feed(child, Some(&script), router.name()).await
}

pub async fn remove_udp_loss(router: &Router) -> Result<()> {
    let mut cmd = Command::new("nft");
    cmd.args(["delete", "table", "ip", "loss"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = router.as_root().spawn_command(cmd)?;
    feed(child, None, router.name()).await
}

pub async fn install_pmtu_blackhole(router: &Router) -> Result<()> {
    let script = "table ip pmtu {\n    chain forward {\n        type filter hook forward priority -10; policy accept;\n        icmp type destination-unreachable icmp code 4 drop\n    }\n    chain output {\n        type filter hook output priority -10; policy accept;\n        icmp type destination-unreachable icmp code 4 drop\n    }\n}\n";
    let child = router.as_root().spawn_command(nft_stdin())?;
    feed(child, Some(script), router.name()).await
}

pub async fn remove_udp_cut(router: &Router) -> Result<()> {
    let mut cmd = Command::new("nft");
    cmd.args(["delete", "table", "ip", "cut"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = router.as_root().spawn_command(cmd)?;
    feed(child, None, router.name()).await
}

pub async fn install_udp_drop_from(router: &Router, source_ip: Ipv4Addr) -> Result<()> {
    let script = format!(
        "table ip oneway {{\n    chain forward {{\n        type filter hook forward priority -10; policy accept;\n        ip saddr {source_ip} ip protocol udp drop\n    }}\n}}\n"
    );
    let child = router.as_root().spawn_command(nft_stdin())?;
    feed(child, Some(&script), router.name()).await
}

pub async fn install_udp_block(router: &Router) -> Result<()> {
    let script = "\
table ip udpblock {
    chain forward {
        type filter hook forward priority -10; policy accept;
        ip protocol udp drop
    }
}
";
    let child = router.as_root().spawn_command(nft_stdin())?;
    feed(child, Some(script), router.name()).await
}

pub async fn remove_udp_block(router: &Router) -> Result<()> {
    let mut cmd = Command::new("nft");
    cmd.args(["delete", "table", "ip", "udpblock"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = router.as_root().spawn_command(cmd)?;
    feed(child, None, router.name()).await
}
