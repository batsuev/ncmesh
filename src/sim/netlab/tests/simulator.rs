#![cfg(target_os = "linux")]

use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::Stdio;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use mesh_netlab::fault::{
    egress_count, install_host_firewall, install_udp_block, install_udp_cut, install_udp_drop_from,
    install_udp_loss, remove_udp_block, remove_udp_cut, remove_udp_loss, set_offline, set_online,
};
use mesh_netlab::{
    Kind, POLL_INTERVAL, PairOpts, Plan, RECOVERY_FAST, REGION_DELAY_MS, RELAY_DELAY_MS, RELAY_UDP,
    SiteOpts, World, nat64,
};
use patchbay::{Device, IpSupport, LinkCondition, LinkDirection, Router, RouterPreset};
use tokio::io::AsyncWriteExt;
use tokio::process::Command as TokioCommand;

const REFLECT: u16 = 3478;

#[ctor::ctor(unsafe)]
fn init() {
    mesh_netlab::init();
}

fn any(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))
}

/// Retries a transient `AddrInUse` when a parallel test's `fork()` briefly
/// holds an inherited `SOCK_CLOEXEC` FD before `exec()` closes it.
fn bind_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        match UdpSocket::bind(addr) {
            Ok(sock) => return Ok(sock),
            Err(err)
                if err.kind() == ErrorKind::AddrInUse
                    && addr.port() != 0
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => return Err(err),
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn udp_blocked_site_blocks_udp_and_allows_tcp_443() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("sim_udp_blocked").await?;
    let blocked = world.add_site("site-blocked", Kind::UdpBlocked).await?;
    let easy = world.add_site("site-easy", Kind::Easy).await?;
    let dev_blocked = blocked.add_peer(&world, "peer-blocked").await?;
    let dev_easy = easy.add_peer(&world, "peer-easy").await?;
    let _reflector = world.relay.dev.spawn_reflector(any(REFLECT)).await?;
    let target = SocketAddr::new(world.relay.udp().ip(), REFLECT);
    dev_easy
        .probe_udp_mapping(target)
        .map_err(|err| anyhow!("UDP from an easy site must reach the relay host: {err}"))?;
    if let Ok(mapped) = dev_blocked.probe_udp_mapping(target) {
        bail!("UDP left the udp-blocked site (seen as {mapped})");
    }
    let host = world.add_dc_host("relay-port-host").await?;
    let _relay_port_reflector = host.spawn_reflector(any(RELAY_UDP)).await?;
    let host_ip = host.ip().ok_or_else(|| anyhow!("dc host has no ip"))?;
    let relay_port = SocketAddr::from((host_ip, RELAY_UDP));
    dev_easy
        .probe_udp_mapping(relay_port)
        .map_err(|err| anyhow!("UDP to the relay port must pass from an easy site: {err}"))?;
    if let Ok(mapped) = dev_blocked.probe_udp_mapping(relay_port) {
        bail!("UDP to the relay port left the udp-blocked site (seen as {mapped})");
    }
    let tcp = world.relay.tcp();
    dev_blocked
        .run_sync(move || Ok(TcpStream::connect_timeout(&tcp, Duration::from_secs(2))?))
        .map_err(|err| anyhow!("TCP 443 from the udp-blocked site must reach the relay: {err}"))?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn nat_mapping_matches_kind() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("sim_nat_mapping").await?;
    let second = world.add_relay("second", None, &[]).await?;
    let _reflector_1 = world.relay.dev.spawn_reflector(any(REFLECT)).await?;
    let _reflector_2 = second.dev.spawn_reflector(any(REFLECT)).await?;
    let target_1 = SocketAddr::new(world.relay.udp().ip(), REFLECT);
    let target_2 = SocketAddr::new(second.udp().ip(), REFLECT);
    let mut failures = Vec::new();
    for kind in Kind::ALL {
        if kind == Kind::UdpBlocked {
            continue;
        }
        let site = world
            .add_site(&format!("site-{}", kind.name()), kind)
            .await?;
        let dev = site
            .add_peer(&world, &format!("peer-{}", kind.name()))
            .await?;
        let own = dev.ip().ok_or_else(|| anyhow!("peer has no ip"))?;
        let seen_1 = dev.probe_udp_mapping(target_1)?;
        let seen_2 = dev.probe_udp_mapping(target_2)?;
        let stable = seen_1 == seen_2;
        let translated = seen_1.ip() != std::net::IpAddr::V4(own);
        let (want_stable, want_translated) = match kind {
            Kind::Public => (true, false),
            Kind::Hard | Kind::CgnatHard => (false, true),
            _ => (true, true),
        };
        if stable != want_stable || translated != want_translated {
            failures.push(format!(
                "{}: own {own}, seen as {seen_1} and {seen_2}; expected stable={want_stable} translated={want_translated}",
                kind.name()
            ));
        }
    }
    if !failures.is_empty() {
        bail!(
            "simulated NAT kinds do not behave as named:\n{}",
            failures.join("\n")
        );
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn easy_nat_drops_unsolicited_inbound() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("sim_filtering").await?;
    let easy = world.add_site("site-easy", Kind::Easy).await?;
    let public = world.add_site("site-public", Kind::Public).await?;
    let dev_easy = easy.add_peer(&world, "peer-easy").await?;
    let dev_public = public.add_peer(&world, "peer-public").await?;
    let _reflector_easy = dev_easy.spawn_reflector(any(REFLECT)).await?;
    let _reflector_public = dev_public.spawn_reflector(any(REFLECT)).await?;
    let wan = easy
        .router
        .uplink_ip()
        .ok_or_else(|| anyhow!("site-easy has no uplink ip"))?;
    // Cold unsolicited UDP (no mapping exists) must be dropped.
    if let Ok(mapped) = world
        .relay
        .dev
        .probe_udp_mapping(SocketAddr::from((wan, REFLECT)))
    {
        bail!("unsolicited UDP crossed the easy NAT (seen as {mapped})");
    }
    let public_ip = dev_public
        .ip()
        .ok_or_else(|| anyhow!("peer-public has no ip"))?;
    world
        .relay
        .dev
        .probe_udp_mapping(SocketAddr::from((public_ip, REFLECT)))
        .map_err(|err| anyhow!("a public peer must be reachable from outside: {err}"))?;
    // Filtering of an active mapping against other hosts is covered, with positive
    // controls, by the Kind::Easy row of nat_filtering_matches_kind.
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn private_lans_are_isolated() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("sim_isolation").await?;
    let site_a = world.add_site("site-a", Kind::Easy).await?;
    let site_b = world.add_site("site-b", Kind::Easy).await?;
    let dev_a = site_a.add_peer(&world, "peer-a").await?;
    let dev_a2 = site_a.add_peer(&world, "peer-a2").await?;
    let dev_b = site_b.add_peer(&world, "peer-b").await?;
    let _reflector_a2 = dev_a2.spawn_reflector(any(REFLECT)).await?;
    let _reflector_b = dev_b.spawn_reflector(any(REFLECT)).await?;
    let ip_a2 = dev_a2.ip().ok_or_else(|| anyhow!("peer-a2 has no ip"))?;
    let ip_b = dev_b.ip().ok_or_else(|| anyhow!("peer-b has no ip"))?;
    dev_a
        .probe_udp_mapping(SocketAddr::from((ip_a2, REFLECT)))
        .map_err(|err| anyhow!("peers on one LAN must reach each other: {err}"))?;
    if let Ok(mapped) = dev_a.probe_udp_mapping(SocketAddr::from((ip_b, REFLECT))) {
        bail!("peer-a reached peer-b's private address {ip_b} across sites (seen as {mapped})");
    }
    Ok(())
}

fn open_mapping(dev: &Device, port: u16, reflector: SocketAddr) -> Result<(UdpSocket, SocketAddr)> {
    dev.run_sync(move || {
        let sock = bind_udp(any(port))?;
        sock.set_read_timeout(Some(Duration::from_millis(500)))?;
        sock.send_to(b"PROBE", reflector)?;
        let mut buf = [0u8; 128];
        let (n, _) = sock.recv_from(&mut buf)?;
        let reply = std::str::from_utf8(&buf[..n])?;
        let observed = reply
            .strip_prefix("OBSERVED ")
            .ok_or_else(|| anyhow!("unexpected reflector reply {reply:?}"))?;
        Ok((sock, observed.parse()?))
    })
}

fn learn_mapping(dev: &Device, port: u16, reflector: SocketAddr) -> Result<SocketAddr> {
    Ok(open_mapping(dev, port, reflector)?.1)
}

fn punch(sock: UdpSocket, peer: SocketAddr) -> Result<bool> {
    sock.set_read_timeout(Some(Duration::from_millis(100)))?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut heard = false;
    let mut buf = [0u8; 16];
    while Instant::now() < deadline {
        sock.send_to(b"PUNCH", peer)?;
        if let Ok((n, _)) = sock.recv_from(&mut buf)
            && &buf[..n] == b"PUNCH"
        {
            heard = true;
            let _ = sock.send_to(b"PUNCH", peer);
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    Ok(heard)
}

#[tokio::test(flavor = "current_thread")]
async fn shared_carrier_nat_cannot_be_punched() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("sim_shared_carrier").await?;
    let isp = world.add_isp("isp").await?;
    let home_a = world.add_home_behind("home-a", &isp).await?;
    let home_b = world.add_home_behind("home-b", &isp).await?;
    let dev_a = home_a.add_peer(&world, "peer-a").await?;
    let dev_b = home_b.add_peer(&world, "peer-b").await?;
    let _reflector = world.relay.dev.spawn_reflector(any(REFLECT)).await?;
    let target = SocketAddr::new(world.relay.udp().ip(), REFLECT);
    let (sock_a, seen_a) = open_mapping(&dev_a, 0, target)?;
    let (sock_b, seen_b) = open_mapping(&dev_b, 0, target)?;
    if seen_a.ip() != seen_b.ip() {
        bail!("the two homes do not share one carrier address: {seen_a} and {seen_b}");
    }
    let task_a = tokio::task::spawn_blocking(move || punch(sock_a, seen_b));
    let task_b = tokio::task::spawn_blocking(move || punch(sock_b, seen_a));
    let heard = (task_a.await??, task_b.await??);
    if heard != (false, false) {
        bail!("hole punch crossed a carrier NAT that does not hairpin: heard {heard:?}");
    }
    Ok(())
}

fn send_from(dev: &Device, to: SocketAddr, payload: &'static [u8]) -> Result<()> {
    dev.run_sync(move || {
        let sock = UdpSocket::bind(any(0))?;
        for _ in 0..3 {
            sock.send_to(payload, to)?;
        }
        Ok(())
    })
}

fn listen_after_outbound(
    dev: Device,
    port: u16,
    contacted: SocketAddr,
    ready: mpsc::SyncSender<()>,
) -> Result<(bool, bool)> {
    dev.run_sync(move || {
        let sock = bind_udp(any(port))?;
        sock.set_read_timeout(Some(Duration::from_millis(100)))?;
        sock.send_to(b"PROBE", contacted)?;
        let _ = ready.send(());
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut seen = (false, false);
        let mut buf = [0u8; 128];
        while Instant::now() < deadline {
            if let Ok((n, _)) = sock.recv_from(&mut buf) {
                match &buf[..n] {
                    b"SAME" => seen.0 = true,
                    b"OTHER" => seen.1 = true,
                    _ => {}
                }
            }
        }
        Ok(seen)
    })
}

#[tokio::test(flavor = "current_thread")]
async fn nat_filtering_matches_kind() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("sim_nat_filtering").await?;
    let other = world.add_dc_host("other-host").await?;
    let _reflector = world.relay.dev.spawn_reflector(any(REFLECT)).await?;
    let contacted = SocketAddr::new(world.relay.udp().ip(), REFLECT);
    let mut failures = Vec::new();
    for (kind, want) in [
        (Kind::Open, (true, true)),
        (Kind::EasyAf, (true, false)),
        (Kind::Easy, (false, false)),
        (Kind::Hard, (false, false)),
    ] {
        let site = world
            .add_site(&format!("site-{}", kind.name()), kind)
            .await?;
        let dev = site
            .add_peer(&world, &format!("peer-{}", kind.name()))
            .await?;
        let mapped = learn_mapping(&dev, 41010, contacted)?;
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let listener = tokio::task::spawn_blocking(move || {
            listen_after_outbound(dev, 41010, contacted, ready_tx)
        });
        ready_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|err| anyhow!("listener did not bind before probing: {err}"))?;
        // Allow the outbound PROBE to cross the 20 ms DC link before probing back.
        tokio::time::sleep(Duration::from_millis(100)).await;
        send_from(&world.relay.dev, mapped, b"SAME")?;
        send_from(&other, mapped, b"OTHER")?;
        let got = listener.await??;
        if got != want {
            failures.push(format!(
                "{}: after one outbound packet, heard (another port on the contacted host, another host) = {got:?}, expected {want:?}",
                kind.name()
            ));
        }
    }
    if !failures.is_empty() {
        bail!(
            "simulated NAT filtering does not behave as named:\n{}",
            failures.join("\n")
        );
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn configured_udp_timeout_expires_mappings() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("sim_udp_timeout").await?;
    let _reflector = world.relay.dev.spawn_reflector(any(REFLECT)).await?;
    let target = SocketAddr::new(world.relay.udp().ip(), REFLECT);
    let short = world
        .add_site_with(
            "site-short",
            Kind::Hard,
            SiteOpts {
                udp_timeouts: Some((2, 4)),
                ..Default::default()
            },
        )
        .await?;
    let plain = world.add_site("site-plain", Kind::Hard).await?;
    let dev_short = short.add_peer(&world, "peer-short").await?;
    let dev_plain = plain.add_peer(&world, "peer-plain").await?;
    let short_first = learn_mapping(&dev_short, 41020, target)?;
    let short_again = learn_mapping(&dev_short, 41020, target)?;
    let plain_first = learn_mapping(&dev_plain, 41020, target)?;
    tokio::time::sleep(Duration::from_secs(7)).await;
    let short_later = learn_mapping(&dev_short, 41020, target)?;
    let plain_later = learn_mapping(&dev_plain, 41020, target)?;
    if short_first != short_again {
        bail!("a live mapping changed between two probes: {short_first} then {short_again}");
    }
    if short_later == short_first {
        bail!("a 4s UDP timeout did not expire the mapping {short_first} after 7s idle");
    }
    if plain_later != plain_first {
        bail!("a default-timeout mapping changed after 7s idle: {plain_first} then {plain_later}");
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn nat_flush_changes_hard_mapping() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("sim_nat_flush").await?;
    let _reflector = world.relay.dev.spawn_reflector(any(REFLECT)).await?;
    let target = SocketAddr::new(world.relay.udp().ip(), REFLECT);
    let site = world.add_site("site-hard", Kind::Hard).await?;
    let dev = site.add_peer(&world, "peer-hard").await?;
    let before = learn_mapping(&dev, 41030, target)?;
    site.router.flush_nat_state().await?;
    let after = learn_mapping(&dev, 41030, target)?;
    if before == after {
        bail!("flushing NAT state kept the mapping {before}, so a rebinding test proves nothing");
    }
    Ok(())
}

fn probe_rtt(dev: &Device, reflector: SocketAddr) -> Result<Duration> {
    dev.run_sync(move || {
        let sock = UdpSocket::bind(any(0))?;
        sock.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut best = Duration::MAX;
        let mut buf = [0u8; 128];
        for _ in 0..3 {
            let start = Instant::now();
            sock.send_to(b"PROBE", reflector)?;
            sock.recv_from(&mut buf)?;
            best = best.min(start.elapsed());
        }
        Ok(best)
    })
}

fn require_rtt(what: &str, rtt: Duration, low_ms: u64, high_ms: u64) -> Result<()> {
    let ms = rtt.as_millis() as u64;
    if ms < low_ms || ms > high_ms {
        bail!("{what}: round trip {ms}ms, expected {low_ms}..{high_ms}ms");
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn regions_add_latency_that_can_change() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::with_regions("sim_regions").await?;
    let regions = world
        .regions
        .as_ref()
        .ok_or_else(|| anyhow!("world has no regions"))?;
    let in_region = |region: &patchbay::Router| SiteOpts {
        region: Some(region.clone()),
        ..Default::default()
    };
    let near = world
        .add_site_with("site-asia", Kind::Easy, in_region(&regions.asia))
        .await?;
    let far = world
        .add_site_with("site-us", Kind::Easy, in_region(&regions.us))
        .await?;
    let dev_near = near.add_peer(&world, "peer-asia").await?;
    let dev_far = far.add_peer(&world, "peer-us").await?;
    let _reflector = world.relay.dev.spawn_reflector(any(REFLECT)).await?;
    let target = SocketAddr::new(world.relay.udp().ip(), REFLECT);
    let same = probe_rtt(&dev_near, target)?;
    let across = probe_rtt(&dev_far, target)?;
    let us_base = REGION_DELAY_MS[0];
    world.set_region_delay(&regions.us, us_base + 100).await?;
    let longer = probe_rtt(&dev_far, target)?;
    world.set_region_delay(&regions.us, us_base).await?;
    let restored = probe_rtt(&dev_far, target)?;
    eprintln!(
        "round trips: same={same:?} across={across:?} longer={longer:?} restored={restored:?}"
    );
    require_rtt("same region", same, 0, 30)?;
    require_rtt("us to asia", across, 80, 130)?;
    require_rtt("us to asia on a longer route", longer, 180, 240)?;
    require_rtt("us to asia restored", restored, 80, 130)?;
    Ok(())
}

fn count_sizes(
    dev: Device,
    port: u16,
    window: Duration,
    ready: mpsc::SyncSender<()>,
) -> Result<(usize, usize)> {
    dev.run_sync(move || {
        let sock = UdpSocket::bind(any(port))?;
        sock.set_read_timeout(Some(Duration::from_millis(100)))?;
        let _ = ready.send(());
        let deadline = Instant::now() + window;
        let mut seen = (0, 0);
        let mut buf = [0u8; 2048];
        while Instant::now() < deadline {
            if let Ok((n, _)) = sock.recv_from(&mut buf) {
                if n > 1000 {
                    seen.1 += 1;
                } else {
                    seen.0 += 1;
                }
            }
        }
        Ok(seen)
    })
}

fn send_sizes(dev: &Device, to: SocketAddr) -> Result<()> {
    dev.run_sync(move || {
        let sock = UdpSocket::bind(any(0))?;
        for _ in 0..5 {
            let _ = sock.send_to(&[1u8; 400], to);
            let _ = sock.send_to(&[2u8; 1150], to);
            std::thread::sleep(Duration::from_millis(150));
        }
        Ok(())
    })
}

async fn sizes_through(
    world: &World,
    name: &str,
    port: u16,
    opts: SiteOpts,
) -> Result<(usize, usize)> {
    let site = world.add_site_with(name, Kind::Easy, opts).await?;
    let dev = site.add_peer(world, &format!("peer-{name}")).await?;
    let host = world.add_dc_host(&format!("host-{name}")).await?;
    let host_ip = host.ip().ok_or_else(|| anyhow!("dc host has no ip"))?;
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let receiver =
        std::thread::spawn(move || count_sizes(host, port, Duration::from_secs(2), ready_tx));
    ready_rx
        .recv_timeout(Duration::from_secs(5))
        .map_err(|err| anyhow!("receiver did not bind: {err}"))?;
    let send_res = send_sizes(&dev, SocketAddr::from((host_ip, port)));
    let recv_res = receiver
        .join()
        .map_err(|_| anyhow!("receiver thread panicked"))?;
    send_res?;
    recv_res
}

#[tokio::test(flavor = "current_thread")]
async fn pmtu_blackhole_drops_large_datagrams_silently() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("sim_pmtu").await?;
    let blackhole = sizes_through(
        &world,
        "blackhole",
        41101,
        SiteOpts {
            transit_mtu: Some(1100),
            pmtu_blackhole: true,
            ..Default::default()
        },
    )
    .await?;
    let reported = sizes_through(
        &world,
        "reported",
        41102,
        SiteOpts {
            transit_mtu: Some(1100),
            ..Default::default()
        },
    )
    .await?;
    let wide = sizes_through(
        &world,
        "wide",
        41103,
        SiteOpts {
            transit_mtu: Some(1280),
            pmtu_blackhole: true,
            ..Default::default()
        },
    )
    .await?;
    eprintln!(
        "(small, large) received: blackhole={blackhole:?} reported={reported:?} wide={wide:?}"
    );
    if blackhole.0 == 0 || blackhole.1 != 0 {
        bail!(
            "a 1100 MTU hop with ICMP blocked must pass 400-byte and drop 1150-byte datagrams, got {blackhole:?}"
        );
    }
    if reported.0 == 0 || reported.1 == 0 {
        bail!(
            "a 1100 MTU hop that reports its MTU must let 1150-byte datagrams through after the first, got {reported:?}"
        );
    }
    if wide.0 == 0 || wide.1 == 0 {
        bail!("a 1280 MTU hop must pass 1150-byte datagrams, got {wide:?}");
    }
    Ok(())
}

async fn install_nft_table(router: &Router, script: &str) -> Result<()> {
    let mut cmd = TokioCommand::new("nft");
    cmd.args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = router.as_root().spawn_command(cmd)?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes()).await?;
    }
    let out = child.wait_with_output().await?;
    if !out.status.success() {
        bail!(
            "nft install failed on {} ({}): {}",
            router.name(),
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

async fn nft_counter_packets(
    router: &Router,
    family: &str,
    table: &str,
    comment: &str,
) -> Result<u64> {
    let mut cmd = TokioCommand::new("nft");
    cmd.args(["list", "table", family, table])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = router
        .as_root()
        .spawn_command(cmd)?
        .wait_with_output()
        .await?;
    if !out.status.success() {
        bail!(
            "nft list failed on {} ({}): {}",
            router.name(),
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let marker = format!("comment \"{comment}\"");
    let line = text
        .lines()
        .find(|line| line.contains(&marker))
        .ok_or_else(|| anyhow!("counter {comment} not found in:\n{text}"))?;
    let rest = line
        .split("packets ")
        .nth(1)
        .ok_or_else(|| anyhow!("missing packets count in: {line}"))?;
    let count = rest
        .split_whitespace()
        .next()
        .ok_or_else(|| anyhow!("empty packets count in: {line}"))?
        .parse::<u64>()?;
    Ok(count)
}

/// Opens `dev`'s NAT mapping to a dc host, then sends five 400 B and five
/// 1150 B datagrams back to it. Returns the (small, large) datagrams `dev`
/// received and the ICMP Fragmentation Needed the dc forwarded to the host.
async fn inbound_sizes(
    world: &World,
    dev: &Device,
    host: &Device,
    port: u16,
) -> Result<((usize, usize), u64)> {
    let host_ip = host.ip().ok_or_else(|| anyhow!("dc host has no ip"))?;
    let frag_before = nft_counter_packets(&world.dc, "ip", "pmtu_in_check", "frag_needed").await?;
    let (ready_tx, ready_rx) = mpsc::sync_channel::<()>(1);
    let (opened_tx, opened_rx) = mpsc::sync_channel::<SocketAddr>(1);
    let host_clone = host.clone();
    let sender = std::thread::spawn(move || -> Result<()> {
        host_clone.run_sync(move || {
            let sock = UdpSocket::bind(any(port))?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            let _ = ready_tx.send(());
            let mut buf = [0u8; 64];
            let (_, peer_mapped) = sock.recv_from(&mut buf)?;
            let _ = opened_tx.send(peer_mapped);
            for _ in 0..5 {
                let _ = sock.send_to(&[1u8; 400], peer_mapped);
                let _ = sock.send_to(&[2u8; 1150], peer_mapped);
                std::thread::sleep(Duration::from_millis(150));
            }
            Ok(())
        })
    });
    ready_rx
        .recv_timeout(Duration::from_secs(5))
        .map_err(|err| anyhow!("dc host did not bind: {err}"))?;
    let target = SocketAddr::from((host_ip, port));
    let seen = dev.run_sync(move || -> Result<(usize, usize)> {
        let sock = UdpSocket::bind(any(0))?;
        sock.set_read_timeout(Some(Duration::from_millis(100)))?;
        sock.send_to(b"open", target)?;
        let _ = opened_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|err| anyhow!("dc host did not receive open packet: {err}"))?;
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut buf = [0u8; 2048];
        let mut seen = (0usize, 0usize);
        while Instant::now() < deadline {
            if let Ok((len, _)) = sock.recv_from(&mut buf) {
                if len >= 1000 {
                    seen.1 += 1;
                } else {
                    seen.0 += 1;
                }
            }
        }
        Ok(seen)
    })?;
    sender
        .join()
        .map_err(|_| anyhow!("dc host sender thread panicked"))??;
    let frag_after = nft_counter_packets(&world.dc, "ip", "pmtu_in_check", "frag_needed").await?;
    Ok((seen, frag_after.saturating_sub(frag_before)))
}

/// Pins what a `transit_mtu` hop does to inbound traffic. As patchbay builds
/// it, packets over the MTU are dropped on receive with no ICMP, so the sender
/// never learns the path MTU. `Site::report_transit_mtu_inbound` makes the hop
/// report its MTU, which tests of inbound PMTU discovery depend on.
#[tokio::test(flavor = "current_thread")]
async fn inbound_transit_mtu_1100_drops_silently_until_reported() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("sim_pmtu_inbound").await?;
    let site = world
        .add_site_with(
            "reported-in",
            Kind::Easy,
            SiteOpts {
                transit_mtu: Some(1100),
                ..Default::default()
            },
        )
        .await?;
    let dev = site.add_peer(&world, "peer-in").await?;
    let host = world.add_dc_host("host-in").await?;
    let host_ip = host.ip().ok_or_else(|| anyhow!("dc host has no ip"))?;
    let dc_script = format!(
        "table ip pmtu_in_check {{\n    chain forward {{\n        type filter hook forward priority -10; policy accept;\n        ip daddr {host_ip} icmp type destination-unreachable icmp code 4 counter comment \"frag_needed\"\n    }}\n}}\n"
    );
    install_nft_table(&world.dc, &dc_script).await?;

    // 1. The hop as patchbay builds it: small datagrams cross, large ones vanish unreported.
    let (seen, frag_needed) = inbound_sizes(&world, &dev, &host, 41110).await?;
    eprintln!("inbound 1100 MTU, as built: (small, large)={seen:?} frag_needed={frag_needed}");
    if seen.0 == 0 {
        bail!("400-byte datagrams did not cross the transit_mtu=1100 hop: {seen:?}");
    }
    if seen.1 != 0 || frag_needed != 0 {
        bail!(
            "the transit_mtu=1100 hop now passes or reports inbound packets over 1100 B \
             ((small, large)={seen:?}, frag_needed={frag_needed}); check whether \
             Site::report_transit_mtu_inbound is still needed"
        );
    }

    // 2. Reporting its MTU, the hop sends ICMP Fragmentation Needed and, once the host
    // learned the path MTU, the large datagrams arrive in fragments.
    site.report_transit_mtu_inbound()?;
    let (seen, frag_needed) = inbound_sizes(&world, &dev, &host, 41111).await?;
    eprintln!("inbound 1100 MTU, reported: (small, large)={seen:?} frag_needed={frag_needed}");
    if frag_needed == 0 {
        bail!(
            "inbound > 1100 B packet through a reporting transit_mtu=1100 hop produced zero ICMP Fragmentation Needed"
        );
    }
    if seen.0 == 0 || seen.1 == 0 {
        bail!(
            "a reporting 1100 MTU hop must pass 400-byte and deliver 1150-byte datagrams after PMTU discovery, got {seen:?}"
        );
    }
    Ok(())
}

fn late_push_arrives(
    server: Device,
    client: &Device,
    addr: SocketAddr,
    idle: Duration,
) -> Result<bool> {
    let port = addr.port();
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let pusher = std::thread::spawn(move || {
        server.run_sync(move || {
            let listener = TcpListener::bind(any(port))?;
            listener.set_nonblocking(true)?;
            let _ = ready_tx.send(());
            let accept_deadline = Instant::now() + Duration::from_secs(4);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        if Instant::now() >= accept_deadline {
                            bail!("server timed out waiting for client connection");
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(err) => return Err(err.into()),
                }
            };
            stream.set_nonblocking(false)?;
            std::thread::sleep(idle);
            let _ = stream.write_all(b"late");
            std::thread::sleep(Duration::from_secs(2));
            Ok(())
        })
    });
    ready_rx
        .recv_timeout(Duration::from_secs(5))
        .map_err(|err| anyhow!("server did not bind TCP port {port}: {err}"))?;
    let client_res = client.run_sync(move || {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut stream = loop {
            match TcpStream::connect_timeout(&addr, Duration::from_secs(1)) {
                Ok(stream) => break stream,
                Err(err) if Instant::now() >= deadline => return Err(err.into()),
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        };
        stream.set_read_timeout(Some(idle + Duration::from_secs(2)))?;
        let mut buf = [0u8; 8];
        Ok(matches!(stream.read(&mut buf), Ok(n) if n > 0))
    });
    let server_res = pusher
        .join()
        .map_err(|_| anyhow!("server thread panicked"))?;
    let arrived = client_res?;
    server_res?;
    Ok(arrived)
}

#[tokio::test(flavor = "current_thread")]
async fn configured_tcp_timeout_expires_connections() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("sim_tcp_timeout").await?;
    let short = world
        .add_site_with(
            "site-short",
            Kind::UdpBlocked,
            SiteOpts {
                tcp_timeout: Some(4),
                ..Default::default()
            },
        )
        .await?;
    let plain = world.add_site("site-plain", Kind::UdpBlocked).await?;
    let dev_short = short.add_peer(&world, "peer-short").await?;
    let dev_plain = plain.add_peer(&world, "peer-plain").await?;
    let idle = Duration::from_secs(8);
    let host_short = world.add_dc_host("host-short").await?;
    let addr_short = SocketAddr::from((host_short.ip().ok_or_else(|| anyhow!("no ip"))?, 443));
    let host_plain = world.add_dc_host("host-plain").await?;
    let addr_plain = SocketAddr::from((host_plain.ip().ok_or_else(|| anyhow!("no ip"))?, 443));
    if late_push_arrives(host_short, &dev_short, addr_short, idle)? {
        bail!("data pushed after 8s idle crossed a NAT with a 4s TCP timeout");
    }
    if !late_push_arrives(host_plain, &dev_plain, addr_plain, idle)? {
        bail!("data pushed after 8s idle did not cross a NAT with the default TCP timeout");
    }
    Ok(())
}

fn count_bytes(
    dev: Device,
    port: u16,
    window: Duration,
    ready: mpsc::SyncSender<()>,
) -> Result<usize> {
    dev.run_sync(move || {
        let sock = UdpSocket::bind(any(port))?;
        sock.set_read_timeout(Some(Duration::from_millis(100)))?;
        let _ = ready.send(());
        let deadline = Instant::now() + window;
        let mut total = 0;
        let mut buf = [0u8; 2048];
        while Instant::now() < deadline {
            if let Ok((n, _)) = sock.recv_from(&mut buf) {
                total += n;
            }
        }
        Ok(total)
    })
}

async fn bytes_through(
    world: &World,
    name: &str,
    port: u16,
    cap_kbit: Option<u32>,
) -> Result<usize> {
    let site = world.add_site(name, Kind::Easy).await?;
    let dev = site.add_peer(world, &format!("peer-{name}")).await?;
    if let Some(kbit) = cap_kbit {
        dev.default_iface()
            .ok_or_else(|| anyhow!("no default iface"))?
            .set_condition(LinkCondition::new().rate_kbit(kbit), LinkDirection::Both)
            .await?;
    }
    let host = world.add_dc_host(&format!("host-{name}")).await?;
    let to = SocketAddr::from((host.ip().ok_or_else(|| anyhow!("no ip"))?, port));
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let receiver =
        std::thread::spawn(move || count_bytes(host, port, Duration::from_secs(4), ready_tx));
    ready_rx
        .recv_timeout(Duration::from_secs(5))
        .map_err(|err| anyhow!("receiver did not bind: {err}"))?;
    let send_res = dev.run_sync(move || {
        let sock = UdpSocket::bind(any(0))?;
        for _ in 0..300 {
            let _ = sock.send_to(&[7u8; 1000], to);
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(())
    });
    let recv_res = receiver
        .join()
        .map_err(|_| anyhow!("receiver thread panicked"))?;
    send_res?;
    recv_res
}

#[tokio::test(flavor = "current_thread")]
async fn rate_cap_limits_throughput() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("sim_rate").await?;
    let capped = bytes_through(&world, "capped", 41201, Some(256)).await?;
    let open = bytes_through(&world, "open", 41202, None).await?;
    eprintln!("of 300000 bytes sent in 1.5s: capped at 256 kbit={capped} uncapped={open}");
    if open < 280_000 {
        bail!("an uncapped link delivered only {open} of 300000 bytes");
    }
    if !(20_000..=180_000).contains(&capped) {
        bail!("a 256 kbit link delivered {capped} bytes in 4s, expected roughly 128000");
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn address_renewal_changes_the_lan_address() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("sim_renew").await?;
    let _reflector = world.relay.dev.spawn_reflector(any(REFLECT)).await?;
    let target = SocketAddr::new(world.relay.udp().ip(), REFLECT);
    let site = world.add_site("site", Kind::Easy).await?;
    let dev = site.add_peer(&world, "peer").await?;
    let old = dev.ip().ok_or_else(|| anyhow!("no ip"))?;
    learn_mapping(&dev, 41301, target)?;
    let new = dev
        .default_iface()
        .ok_or_else(|| anyhow!("no default iface"))?
        .renew_ip()
        .await?;
    if new == old || dev.ip() != Some(new) {
        bail!(
            "renewal left the address at {old} (returned {new}, device reports {:?})",
            dev.ip()
        );
    }
    learn_mapping(&dev, 41301, target).map_err(|err| {
        anyhow!("the device cannot reach the internet from its new address: {err}")
    })?;
    Ok(())
}

fn any6(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))
}

fn learn_mapping_v6(dev: &Device, port: u16, reflector: SocketAddr) -> Result<SocketAddr> {
    dev.run_sync(move || {
        let sock = bind_udp(any6(port))?;
        sock.set_read_timeout(Some(Duration::from_millis(800)))?;
        sock.send_to(b"PROBE", reflector)?;
        let mut buf = [0u8; 128];
        let (n, _) = sock.recv_from(&mut buf)?;
        let reply = std::str::from_utf8(&buf[..n])?;
        let observed = reply
            .strip_prefix("OBSERVED ")
            .ok_or_else(|| anyhow!("unexpected reflector reply {reply:?}"))?;
        Ok(observed.parse()?)
    })
}

fn punch_v6(dev: Device, port: u16, peer: SocketAddr, send: bool) -> Result<bool> {
    dev.run_sync(move || {
        let sock = bind_udp(any6(port))?;
        sock.set_read_timeout(Some(Duration::from_millis(100)))?;
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut heard = false;
        let mut buf = [0u8; 16];
        while Instant::now() < deadline {
            if send {
                let _ = sock.send_to(b"PUNCH", peer);
            }
            if let Ok((n, _)) = sock.recv_from(&mut buf)
                && &buf[..n] == b"PUNCH"
            {
                heard = true;
                if send {
                    for _ in 0..3 {
                        let _ = sock.send_to(b"PUNCH", peer);
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        Ok(heard)
    })
}

#[tokio::test(flavor = "current_thread")]
async fn ipv6_sites_route_filter_and_punch() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::dual_stack("sim_ipv6").await?;
    let home_a = world.add_v6_site("home-a", RouterPreset::Home).await?;
    let home_b = world.add_v6_site("home-b", RouterPreset::Home).await?;
    let mobile = world.add_v6_site("mobile", RouterPreset::IspV6).await?;
    let dev_a = home_a.add_peer(&world, "peer-a").await?;
    let dev_b = home_b.add_peer(&world, "peer-b").await?;
    let dev_m = mobile.add_peer(&world, "peer-m").await?;
    let relay6 = world
        .relay
        .dev
        .ip6()
        .ok_or_else(|| anyhow!("relay host has no IPv6 address"))?;
    let _reflector = world.relay.dev.spawn_reflector(any6(REFLECT)).await?;
    let target6 = SocketAddr::new(IpAddr::V6(relay6), REFLECT);
    let target4 = SocketAddr::new(world.relay.udp().ip(), REFLECT);
    let a6 = dev_a
        .ip6()
        .ok_or_else(|| anyhow!("home device has no IPv6 address"))?;
    let b6 = dev_b
        .ip6()
        .ok_or_else(|| anyhow!("home device has no IPv6 address"))?;
    let m6 = dev_m
        .ip6()
        .ok_or_else(|| anyhow!("mobile device has no IPv6 address"))?;
    if dev_a.ip().is_none() {
        bail!("a dual-stack home device has no IPv4 address");
    }
    if dev_m.ip().is_some() {
        bail!("an IPv6-only device has the IPv4 address {:?}", dev_m.ip());
    }
    let seen_a6 = learn_mapping_v6(&dev_a, 41401, target6)?;
    let seen_a4 = learn_mapping(&dev_a, 41402, target4)?;
    let seen_m6 = learn_mapping_v6(&dev_m, 41403, target6)?;
    eprintln!(
        "home-a v6 {a6} seen as {seen_a6}, v4 seen as {seen_a4}; mobile v6 {m6} seen as {seen_m6}"
    );
    if seen_a6.ip() != IpAddr::V6(a6) {
        bail!("home IPv6 traffic is translated: {a6} seen as {seen_a6}");
    }
    if seen_m6.ip() != IpAddr::V6(m6) {
        bail!("mobile IPv6 traffic is translated: {m6} seen as {seen_m6}");
    }
    let quiet = std::thread::spawn({
        let dev = dev_b.clone();
        move || punch_v6(dev, 41410, SocketAddr::new(IpAddr::V6(a6), 41410), false)
    });
    let knocked = punch_v6(
        dev_a.clone(),
        41410,
        SocketAddr::new(IpAddr::V6(b6), 41410),
        true,
    )?;
    let unsolicited = quiet.join().map_err(|_| anyhow!("thread panicked"))??;
    if unsolicited || knocked {
        bail!(
            "unsolicited inbound IPv6 UDP passed a home firewall (b heard={unsolicited}, a heard={knocked})"
        );
    }
    let other = std::thread::spawn({
        let dev = dev_b.clone();
        move || punch_v6(dev, 41420, SocketAddr::new(IpAddr::V6(a6), 41420), true)
    });
    let a_heard = punch_v6(
        dev_a.clone(),
        41420,
        SocketAddr::new(IpAddr::V6(b6), 41420),
        true,
    )?;
    let b_heard = other.join().map_err(|_| anyhow!("thread panicked"))??;
    if !a_heard || !b_heard {
        bail!(
            "simultaneous IPv6 sends did not open both home firewalls (a heard={a_heard}, b heard={b_heard})"
        );
    }
    let far = std::thread::spawn({
        let dev = dev_m.clone();
        move || punch_v6(dev, 41430, SocketAddr::new(IpAddr::V6(a6), 41430), true)
    });
    let a_heard = punch_v6(dev_a, 41430, SocketAddr::new(IpAddr::V6(m6), 41430), true)?;
    let m_heard = far.join().map_err(|_| anyhow!("thread panicked"))??;
    if !a_heard || !m_heard {
        bail!(
            "simultaneous IPv6 sends did not connect a home and a mobile device (a heard={a_heard}, mobile heard={m_heard})"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn relay_link_is_measurably_slower_than_direct() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("sim_relay_delay").await?;
    let site_a = world.add_site("site-a", Kind::Public).await?;
    let site_b = world.add_site("site-b", Kind::Public).await?;
    let dev_a = site_a.add_peer(&world, "peer-a").await?;
    let dev_b = site_b.add_peer(&world, "peer-b").await?;
    let _reflector_b = dev_b.spawn_reflector(any(REFLECT)).await?;
    let _reflector_r = world.relay.dev.spawn_reflector(any(REFLECT)).await?;
    let ip_b = dev_b.ip().ok_or_else(|| anyhow!("peer-b has no ip"))?;
    let direct = probe_rtt(&dev_a, SocketAddr::from((ip_b, REFLECT)))?;
    let relay = probe_rtt(&dev_a, SocketAddr::new(world.relay.udp().ip(), REFLECT))?;
    eprintln!("direct={direct:?} relay={relay:?} (RELAY_DELAY_MS={RELAY_DELAY_MS})");
    require_rtt("direct peer-to-peer", direct, 0, 15)?;
    require_rtt(
        "peer-to-relay",
        relay,
        u64::from(RELAY_DELAY_MS).saturating_sub(4),
        u64::from(RELAY_DELAY_MS) * 2 + 25,
    )?;
    if relay < direct + Duration::from_millis(u64::from(RELAY_DELAY_MS / 2)) {
        bail!(
            "relay RTT {relay:?} is not measurably slower than direct RTT {direct:?} (RELAY_DELAY_MS={RELAY_DELAY_MS})"
        );
    }
    Ok(())
}

fn count_packets(
    dev: Device,
    port: u16,
    window: Duration,
    ready: mpsc::SyncSender<()>,
) -> Result<usize> {
    dev.run_sync(move || {
        let sock = UdpSocket::bind(any(port))?;
        sock.set_read_timeout(Some(Duration::from_millis(100)))?;
        let _ = ready.send(());
        let deadline = Instant::now() + window;
        let mut count = 0;
        let mut buf = [0u8; 64];
        while Instant::now() < deadline {
            if sock.recv_from(&mut buf).is_ok() {
                count += 1;
            }
        }
        Ok(count)
    })
}

fn burst_packets(receiver: Device, sender: &Device, to: SocketAddr, n: usize) -> Result<usize> {
    let port = to.port();
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let handle =
        std::thread::spawn(move || count_packets(receiver, port, Duration::from_secs(2), ready_tx));
    ready_rx
        .recv_timeout(Duration::from_secs(5))
        .map_err(|err| anyhow!("receiver did not bind: {err}"))?;
    let send_res = sender.run_sync(move || {
        let sock = UdpSocket::bind(any(0))?;
        for _ in 0..n {
            let _ = sock.send_to(b"LOSS", to);
            std::thread::sleep(Duration::from_millis(3));
        }
        Ok(())
    });
    let recv_res = handle
        .join()
        .map_err(|_| anyhow!("receiver thread panicked"))?;
    send_res?;
    recv_res
}

#[tokio::test(flavor = "current_thread")]
async fn udp_loss_fault_drops_and_restores() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("sim_udp_loss").await?;
    let site_a = world.add_site("site-a", Kind::Public).await?;
    let site_b = world.add_site("site-b", Kind::Easy).await?;
    let dev_a = site_a.add_peer(&world, "peer-a").await?;
    let dev_b = site_b.add_peer(&world, "peer-b").await?;
    let ip_a = dev_a.ip().ok_or_else(|| anyhow!("peer-a has no ip"))?;
    let to = SocketAddr::from((ip_a, 41500));

    install_udp_loss(&site_b.router, ip_a, 50).await?;
    let under_loss = burst_packets(dev_a.clone(), &dev_b, to, 200)?;
    remove_udp_loss(&site_b.router).await?;
    let restored = burst_packets(dev_a, &dev_b, to, 200)?;
    eprintln!(
        "udp_loss_fault_drops_and_restores: under_loss={under_loss}/200 restored={restored}/200"
    );
    if !(30..=170).contains(&under_loss) {
        bail!("50% nftables UDP loss delivered {under_loss}/200 packets, expected roughly 100");
    }
    if restored < 195 {
        bail!("after removing UDP loss only {restored}/200 packets arrived");
    }
    Ok(())
}

/// The bridges of `router` as `name address` lines.
async fn bridges(router: &patchbay::Router) -> Result<Vec<String>> {
    let mut cmd = tokio::process::Command::new("sh");
    cmd.arg("-c")
        .arg(
            "ip -o link show type bridge | \
             sed -n 's/^[0-9]*: \\([^:@]*\\).*link\\/ether \\([0-9a-f:]*\\).*/\\1 \\2/p'",
        )
        .stdout(std::process::Stdio::piped());
    let out = router.spawn_command(cmd)?.wait_with_output().await?;
    let text = String::from_utf8(out.stdout)?;
    Ok(text.lines().map(str::to_owned).collect())
}

/// Gives every bridge of `router` a port with the lowest address there is.
/// A bridge without an address of its own would take it.
async fn join_low_port(router: &patchbay::Router, bridges: &[String]) -> Result<()> {
    for (index, line) in bridges.iter().enumerate() {
        let bridge = line.split(' ').next().unwrap_or_default();
        let mut cmd = tokio::process::Command::new("sh");
        cmd.arg("-c").arg(format!(
            "ip link add low{index} type dummy && \
             ip link set dev low{index} address 02:00:00:00:00:0{index} && \
             ip link set dev low{index} master {bridge} && ip link set dev low{index} up"
        ));
        let status = router.as_root().spawn_command(cmd)?.wait().await?;
        if !status.success() {
            bail!("no port for {bridge} on {}: {status}", router.name());
        }
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn a_router_keeps_its_address_when_ports_join() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("sim_bridge_address").await?;
    let isp = world.add_isp("isp").await?;
    let site = world.add_site("site", Kind::Easy).await?;
    for router in [&world.inet, &world.dc, &isp, &site.router] {
        let before = bridges(router).await?;
        if before.is_empty() {
            bail!("{} has no bridge", router.name());
        }
        join_low_port(router, &before).await?;
        let after = bridges(router).await?;
        if after != before {
            bail!(
                "{} changed its bridge address: {before:?} then {after:?}",
                router.name()
            );
        }
    }
    Ok(())
}

async fn run_nft(router: &patchbay::Router, script: &str) -> Result<()> {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;
    use tokio::process::Command;

    let mut cmd = Command::new("nft");
    cmd.args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = router.as_root().spawn_command(cmd)?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes()).await?;
    }
    let out = child.wait_with_output().await?;
    if !out.status.success() {
        bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(())
}

async fn run_cmd(router: &patchbay::Router, program: &str, args: &[&str]) -> Result<()> {
    use std::process::Stdio;
    use tokio::process::Command;

    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = router.as_root().spawn_command(cmd)?;
    let out = child.wait_with_output().await?;
    if !out.status.success() {
        bail!(
            "{program} {} failed ({}): {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn dpi_capability_probe() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    use patchbay::{IpSupport, Ipv4Net, Lab};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let lab = Lab::builder().label("dpi_capability_probe").build().await?;
    let inet = lab
        .add_router("inet")
        .preset(RouterPreset::PublicV4)
        .ip_support(IpSupport::V4Only)
        .downstream_cidr(Ipv4Net::new(Ipv4Addr::new(203, 0, 113, 0), 24)?)
        .build()
        .await?;
    let domestic = lab
        .add_router("domestic")
        .upstream(inet.id())
        .preset(RouterPreset::PublicV4)
        .ip_support(IpSupport::V4Only)
        .downstream_cidr(Ipv4Net::new(Ipv4Addr::new(198, 51, 110, 0), 24)?)
        .build()
        .await?;
    let border = lab
        .add_router("border")
        .upstream(inet.id())
        .preset(RouterPreset::PublicV4)
        .ip_support(IpSupport::V4Only)
        .downstream_cidr(Ipv4Net::new(Ipv4Addr::new(198, 51, 112, 0), 24)?)
        .build()
        .await?;
    let client = lab
        .add_device("client")
        .iface("eth0", domestic.id())
        .build()
        .await?;
    let server = lab
        .add_device("server")
        .iface("eth0", border.id())
        .build()
        .await?;
    let server_ip = server.ip().ok_or_else(|| anyhow!("server has no ip"))?;

    let mut report = Vec::new();
    let mut failures = Vec::new();
    let mut record = |name: &str, res: Result<String>| match res {
        Ok(detail) => report.push(format!("PASS {name}: {detail}")),
        Err(err) => {
            report.push(format!("FAIL {name}: {err}"));
            failures.push(format!("{name}: {err}"));
        }
    };

    // 1. nftables expression probes (each loaded and deleted independently).
    let nft_probes: &[(&str, &str)] = &[
        (
            "nft_raw_th",
            "table ip p1 {\n  chain f {\n    type filter hook forward priority -10; policy accept;\n    udp length 168 @th,64,40 0x129d010a20 counter drop\n  }\n}\n",
        ),
        (
            "nft_raw_ih_udp",
            "table ip p2 {\n  chain f {\n    type filter hook forward priority -10; policy accept;\n    udp length 139 @ih,0,40 0x5a80010a30 counter drop\n  }\n}\n",
        ),
        (
            "nft_raw_ih_tcp",
            "table ip p3 {\n  chain f {\n    type filter hook forward priority -10; policy accept;\n    tcp dport 443 @ih,0,16 0x1603 ct mark set 0x1 accept\n    tcp dport 443 tcp flags & (syn | fin | rst) == 0 @ih,0,8 0x00-0xff ct mark set 0xdead counter drop\n  }\n}\n",
        ),
        (
            "nft_ct_bytes_packets",
            "table ip p4 {\n  chain f {\n    type filter hook forward priority -10; policy accept;\n    meta l4proto tcp ct reply bytes > 16384 counter drop\n    meta l4proto udp ct packets > 25 counter drop\n  }\n}\n",
        ),
        (
            "nft_dynamic_timeout_set",
            "table ip p5 {\n  set resid {\n    type ipv4_addr . ipv4_addr\n    flags dynamic,timeout\n    timeout 10s\n    size 1024\n  }\n  chain f {\n    type filter hook forward priority -10; policy accept;\n    ip saddr . ip daddr @resid drop\n    meta l4proto udp update @resid { ip saddr . ip daddr timeout 10s } drop\n  }\n}\n",
        ),
        (
            "nft_quota_set",
            "table ip p6 {\n  set qflows {\n    type ipv4_addr . inet_service\n    flags dynamic,timeout\n    timeout 60s\n    size 1024\n  }\n  chain f {\n    type filter hook forward priority -10; policy accept;\n    tcp sport 443 add @qflows { ip daddr . tcp dport quota over 16 kbytes } counter drop\n  }\n}\n",
        ),
        (
            "nft_reject_tcp_reset",
            "table ip p7 {\n  chain f {\n    type filter hook forward priority -10; policy accept;\n    tcp dport 443 reject with tcp reset\n  }\n}\n",
        ),
        (
            "nft_numgen_random",
            "table ip p8 {\n  chain f {\n    type filter hook forward priority -10; policy accept;\n    meta l4proto udp numgen random mod 100 < 95 drop\n  }\n}\n",
        ),
        (
            "nft_queue_bypass",
            "table ip p9 {\n  chain f {\n    type filter hook forward priority -10; policy accept;\n    meta l4proto { tcp, udp } queue flags bypass to 5\n  }\n}\n",
        ),
    ];
    for (idx, (name, script)) in nft_probes.iter().enumerate() {
        let table = format!("p{}", idx + 1);
        let res = match run_nft(&border, script).await {
            Ok(()) => {
                let _ = run_cmd(&border, "nft", &["delete", "table", "ip", &table]).await;
                Ok("loaded".to_string())
            }
            Err(err) => Err(err),
        };
        record(name, res);
    }

    // 2. End-to-end NFQUEUE verdict test inside border.spawn_thread.
    let nfq_res: Result<String> = async {
        const PORT: u16 = 4433;
        const QNUM: u16 = 5;
        let script = format!(
            "table ip dpi_nfq {{\n    chain forward {{\n        type filter hook forward priority -10; policy accept;\n        udp dport {PORT} queue flags bypass to {QNUM}\n    }}\n}}\n"
        );
        run_nft(&border, &script).await?;
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<()>>(1);
        let stop_t = Arc::clone(&stop);
        let seen_t = Arc::clone(&seen);
        let dropped_t = Arc::clone(&dropped);
        let thread = border.spawn_thread(move || -> Result<()> {
            let mut q = match nfq::Queue::open() {
                Ok(q) => q,
                Err(err) => {
                    let _ = ready_tx.send(Err(anyhow!("Queue::open: {err}")));
                    return Err(err.into());
                }
            };
            if let Err(err) = q.bind(QNUM) {
                let _ = ready_tx.send(Err(anyhow!("Queue::bind({QNUM}): {err}")));
                return Err(err.into());
            }
            if let Err(err) = q.set_fail_open(QNUM, true) {
                let _ = ready_tx.send(Err(anyhow!("set_fail_open: {err}")));
                return Err(err.into());
            }
            q.set_nonblocking(true);
            let _ = ready_tx.send(Ok(()));
            while !stop_t.load(Ordering::Relaxed) {
                match q.recv() {
                    Ok(mut msg) => {
                        seen_t.fetch_add(1, Ordering::Relaxed);
                        let is_drop = msg
                            .get_payload()
                            .windows(b"DROP_ME".len())
                            .any(|w| w == b"DROP_ME");
                        if is_drop {
                            dropped_t.fetch_add(1, Ordering::Relaxed);
                            msg.set_verdict(nfq::Verdict::Drop);
                        } else {
                            msg.set_verdict(nfq::Verdict::Accept);
                        }
                        q.verdict(msg)?;
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            let _ = q.unbind(QNUM);
            Ok(())
        })?;
        ready_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|err| anyhow!("NFQUEUE thread did not start: {err}"))??;

        let target = SocketAddr::from((server_ip, PORT));
        let probe = |payload: &'static [u8]| -> Result<bool> {
            let (srv_ready_tx, srv_ready_rx) = mpsc::sync_channel(1);
            let srv = server.clone();
            let recv_handle = std::thread::spawn(move || -> Result<bool> {
                srv.run_sync(move || {
                    let sock = UdpSocket::bind(any(PORT))?;
                    sock.set_read_timeout(Some(Duration::from_millis(400)))?;
                    let _ = srv_ready_tx.send(());
                    let mut buf = [0u8; 64];
                    match sock.recv_from(&mut buf) {
                        Ok((n, _)) => Ok(&buf[..n] == payload),
                        Err(err)
                            if err.kind() == ErrorKind::WouldBlock
                                || err.kind() == ErrorKind::TimedOut =>
                        {
                            Ok(false)
                        }
                        Err(err) => Err(err.into()),
                    }
                })
            });
            srv_ready_rx
                .recv_timeout(Duration::from_secs(5))
                .map_err(|err| anyhow!("server socket did not bind: {err}"))?;
            client.run_sync(move || {
                let sock = UdpSocket::bind(any(0))?;
                sock.send_to(payload, target)?;
                Ok(())
            })?;
            recv_handle
                .join()
                .map_err(|_| anyhow!("server thread panicked"))?
        };

        let allowed = probe(b"ALLOW_ME")?;
        let blocked = probe(b"DROP_ME")?;
        stop.store(true, Ordering::Relaxed);
        thread
            .join()
            .map_err(|_| anyhow!("NFQUEUE thread panicked"))??;
        let bypassed = probe(b"DROP_ME")?;
        let _ = run_cmd(&border, "nft", &["delete", "table", "ip", "dpi_nfq"]).await;

        if !allowed || blocked || !bypassed {
            bail!(
                "unexpected verdicts: allowed={allowed} (want true), blocked={blocked} (want false), bypassed_after_stop={bypassed} (want true), seen={}, dropped={}",
                seen.load(Ordering::Relaxed),
                dropped.load(Ordering::Relaxed),
            );
        }
        Ok(format!(
            "seen={}, dropped={}, bypass_ok=true",
            seen.load(Ordering::Relaxed),
            dropped.load(Ordering::Relaxed)
        ))
    }
    .await;
    record("nfqueue_e2e_verdict", nfq_res);

    // 3. /dev/net/tun open inside border netns (fallback pump check).
    let tun_res = border.run_sync(|| {
        let _f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")?;
        Ok("opened /dev/net/tun".to_string())
    });
    record("tun_device_open", tun_res);

    // 4. Raw IPv4 socket inside border netns (for spoofed RST injection).
    let raw_res = border.run_sync(|| {
        use rustix::net::{AddressFamily, SocketType, ipproto, socket};
        let _fd = socket(AddressFamily::INET, SocketType::RAW, Some(ipproto::RAW))?;
        Ok("opened AF_INET SOCK_RAW".to_string())
    });
    record("raw_socket_open", raw_res);

    // 5. tc clsact + u32 + action police on a border router interface.
    let tc_res: Result<String> = async {
        use std::process::Stdio;
        use tokio::process::Command;

        let mut list = Command::new("ip");
        list.args(["-o", "link", "show"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let out = border
            .as_root()
            .spawn_command(list)?
            .wait_with_output()
            .await?;
        let text = String::from_utf8_lossy(&out.stdout);
        let iface = text
            .lines()
            .filter_map(|line| line.split(':').nth(1))
            .map(|name| name.trim().split('@').next().unwrap_or("").trim())
            .find(|name| !name.is_empty() && *name != "lo")
            .ok_or_else(|| anyhow!("no non-lo interface on border: {text}"))?
            .to_string();
        run_cmd(&border, "tc", &["qdisc", "add", "dev", &iface, "clsact"]).await?;
        let filter_res = run_cmd(
            &border,
            "tc",
            &[
                "filter",
                "add",
                "dev",
                &iface,
                "ingress",
                "protocol",
                "ip",
                "u32",
                "match",
                "ip",
                "dst",
                "198.51.112.0/24",
                "action",
                "police",
                "rate",
                "128kbit",
                "burst",
                "16k",
                "drop",
            ],
        )
        .await;
        let _ = run_cmd(&border, "tc", &["qdisc", "del", "dev", &iface, "clsact"]).await;
        filter_res?;
        Ok(format!("clsact + u32 + police loaded on {iface}"))
    }
    .await;
    record("tc_clsact_police", tc_res);

    eprintln!("=== DPI CAPABILITY PROBE ===\n{}", report.join("\n"));
    if !failures.is_empty() {
        bail!(
            "host lacks {} DPI capability(ies):\n{}",
            failures.len(),
            failures.join("\n")
        );
    }
    Ok(())
}

async fn dpi_lab(label: &str) -> Result<(patchbay::Lab, patchbay::Router, Device, Device, Device)> {
    use patchbay::{IpSupport, Ipv4Net, Lab};

    let lab = Lab::builder().label(label).build().await?;
    let inet = lab
        .add_router("inet")
        .preset(RouterPreset::PublicV4)
        .ip_support(IpSupport::V4Only)
        .downstream_cidr(Ipv4Net::new(Ipv4Addr::new(203, 0, 113, 0), 24)?)
        .build()
        .await?;
    let local_r = lab
        .add_router("local")
        .upstream(inet.id())
        .preset(RouterPreset::PublicV4)
        .ip_support(IpSupport::V4Only)
        .downstream_cidr(Ipv4Net::new(Ipv4Addr::new(198, 51, 110, 0), 24)?)
        .build()
        .await?;
    let border = lab
        .add_router("border")
        .upstream(inet.id())
        .preset(RouterPreset::PublicV4)
        .ip_support(IpSupport::V4Only)
        .downstream_cidr(Ipv4Net::new(Ipv4Addr::new(198, 51, 112, 0), 24)?)
        .build()
        .await?;
    let client = lab
        .add_device("client")
        .iface("eth0", local_r.id())
        .build()
        .await?;
    let local_srv = lab
        .add_device("local-srv")
        .iface("eth0", local_r.id())
        .build()
        .await?;
    let remote_srv = lab
        .add_device("remote-srv")
        .iface("eth0", border.id())
        .build()
        .await?;
    Ok((lab, border, client, local_srv, remote_srv))
}

/// Starts a single-connection TCP echo listener on `server:port`, connects from `client`,
/// writes `chunks` sequentially (with optional delay between chunks), and returns whether
/// all written bytes were echoed back within the read timeout.
fn tcp_echo_chunks(
    server: &Device,
    client: &Device,
    port: u16,
    chunks: Vec<Vec<u8>>,
    gap: Duration,
) -> Result<bool> {
    let server_ip = server.ip().ok_or_else(|| anyhow!("server has no ip"))?;
    let target = SocketAddr::from((server_ip, port));
    let expected_len: usize = chunks.iter().map(Vec::len).sum();
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let srv = server.clone();
    let handle = std::thread::spawn(move || -> Result<()> {
        srv.run_sync(move || {
            let listener = TcpListener::bind(any(port))?;
            listener.set_nonblocking(true)?;
            let _ = ready_tx.send(());
            let accept_deadline = Instant::now() + Duration::from_secs(3);
            let mut stream = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        if Instant::now() >= accept_deadline {
                            return Ok(());
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(err) => return Err(err.into()),
                }
            };
            stream.set_nonblocking(false)?;
            stream.set_read_timeout(Some(Duration::from_millis(800)))?;
            let mut buf = [0u8; 2048];
            let mut total = 0usize;
            while total < expected_len {
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let _ = stream.write_all(&buf[..n]);
                        total += n;
                    }
                    Err(err)
                        if err.kind() == ErrorKind::WouldBlock
                            || err.kind() == ErrorKind::TimedOut =>
                    {
                        break;
                    }
                    Err(_) => break,
                }
            }
            Ok(())
        })
    });
    ready_rx
        .recv_timeout(Duration::from_secs(5))
        .map_err(|err| anyhow!("TCP echo server did not bind: {err}"))?;

    let client_res = client.run_sync(move || -> Result<bool> {
        let mut stream = match TcpStream::connect_timeout(&target, Duration::from_secs(2)) {
            Ok(s) => s,
            Err(_) => return Ok(false),
        };
        let _ = stream.set_nodelay(true);
        stream.set_read_timeout(Some(Duration::from_millis(800)))?;
        for (idx, chunk) in chunks.iter().enumerate() {
            if idx > 0 && !gap.is_zero() {
                std::thread::sleep(gap);
            }
            if stream.write_all(chunk).is_err() {
                return Ok(false);
            }
        }
        let mut got = 0usize;
        let mut buf = [0u8; 2048];
        while got < expected_len {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(_) => break,
            }
        }
        Ok(got == expected_len)
    });
    let _ = handle.join();
    client_res
}

fn udp_send_sequence(
    server: &Device,
    client: &Device,
    port: u16,
    datagrams: Vec<Vec<u8>>,
) -> Result<usize> {
    let server_ip = server.ip().ok_or_else(|| anyhow!("server has no ip"))?;
    let target = SocketAddr::from((server_ip, port));
    let (ready_tx, ready_rx) = mpsc::sync_channel(1);
    let srv = server.clone();
    let handle = std::thread::spawn(move || -> Result<usize> {
        srv.run_sync(move || {
            let sock = UdpSocket::bind(any(port))?;
            sock.set_read_timeout(Some(Duration::from_millis(100)))?;
            let _ = ready_tx.send(());
            let deadline = Instant::now() + Duration::from_millis(900);
            let mut count = 0usize;
            let mut buf = [0u8; 2048];
            while Instant::now() < deadline {
                if sock.recv_from(&mut buf).is_ok() {
                    count += 1;
                }
            }
            Ok(count)
        })
    });
    ready_rx
        .recv_timeout(Duration::from_secs(5))
        .map_err(|err| anyhow!("UDP receiver did not bind: {err}"))?;
    client.run_sync(move || {
        let sock = UdpSocket::bind(any(0))?;
        for d in &datagrams {
            let _ = sock.send_to(d, target);
            std::thread::sleep(Duration::from_millis(25));
        }
        Ok(())
    })?;
    handle
        .join()
        .map_err(|_| anyhow!("UDP receiver thread panicked"))?
}

#[tokio::test(flavor = "current_thread")]
async fn dpi_non_tls_443_requires_real_tls_and_filters_sni() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    use mesh_netlab::dpi::signatures::sample_mesh_tcp_hello;
    use mesh_netlab::dpi::tls::build_tls_client_hello;
    use mesh_netlab::dpi::{DpiHandle, DpiPolicy};

    let (_lab, border, client, local_srv, remote_srv) = dpi_lab("sim_dpi_non_tls_443").await?;
    let policy = DpiPolicy::for_subnet(Ipv4Addr::new(198, 51, 112, 0), 24)
        .with_non_tls_443(vec!["blocked.example.test".to_string()], false);
    let dpi = DpiHandle::install(&border, policy).await?;

    // 1. Valid TLS ClientHello split across 2 TCP segments with allowed SNI -> passes
    let ok_tls = build_tls_client_hello("allowed.example.test", &["h2"]);
    let mid = ok_tls.len() / 2;
    let passed_split = tcp_echo_chunks(
        &remote_srv,
        &client,
        443,
        vec![ok_tls[..mid].to_vec(), ok_tls[mid..].to_vec()],
        Duration::from_millis(20),
    )?;
    if !passed_split {
        bail!("split valid TLS ClientHello with allowed SNI was blocked on :443");
    }

    // 2. Valid TLS ClientHello with blocked SNI -> dropped
    let bad_sni = build_tls_client_hello("blocked.example.test", &["h2"]);
    if tcp_echo_chunks(&remote_srv, &client, 443, vec![bad_sni], Duration::ZERO)? {
        bail!("blocked SNI TLS ClientHello passed on :443");
    }

    // 3. Fake `16 03 01` garbage -> dropped (proves real TLS parsing)
    let fake_tls = vec![0x16, 0x03, 0x01, 0x00, 0x20, 0xde, 0xad, 0xbe, 0xef];
    if tcp_echo_chunks(&remote_srv, &client, 443, vec![fake_tls], Duration::ZERO)? {
        bail!("fake 16 03 01 prefix passed real TLS-only-443 DPI");
    }

    // 4. Plaintext mesh TCP Hello on :443 -> dropped; on :8443 -> passes
    let mesh_tcp = sample_mesh_tcp_hello();
    if tcp_echo_chunks(
        &remote_srv,
        &client,
        443,
        vec![mesh_tcp.clone()],
        Duration::ZERO,
    )? {
        bail!("plaintext mesh TCP Hello passed on :443");
    }
    if !tcp_echo_chunks(
        &remote_srv,
        &client,
        8443,
        vec![mesh_tcp.clone()],
        Duration::ZERO,
    )? {
        bail!("plaintext mesh TCP Hello was blocked on non-443 port :8443");
    }

    // 5. Local-side :443 bypasses border completely -> passes
    if !tcp_echo_chunks(&local_srv, &client, 443, vec![mesh_tcp], Duration::ZERO)? {
        bail!("local-side :443 traffic was unexpectedly filtered");
    }

    let stats = dpi.stop().await?;
    if stats.tls_valid < 2 || stats.sni_blocked < 1 || stats.tls_rejected < 2 {
        bail!("unexpected non_tls_443 DPI stats: {stats:?}");
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn dpi_quic_only_443_decrypts_initial_and_filters_sni() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    use mesh_netlab::dpi::quic::build_quic_v1_initial;
    use mesh_netlab::dpi::signatures::sample_mesh_hello;
    use mesh_netlab::dpi::{DpiHandle, DpiPolicy};

    let (_lab, border, client, _local_srv, remote_srv) = dpi_lab("sim_dpi_quic_only_443").await?;
    let policy = DpiPolicy::for_subnet(Ipv4Addr::new(198, 51, 112, 0), 24)
        .with_quic_only_443(3, vec!["blocked.example.test".to_string()]);
    let dpi = DpiHandle::install(&border, policy).await?;

    // 1. Real RFC 9001 encrypted QUIC v1 Initial (allowed SNI) + 7 follow-ups -> 8/8
    let mut good_flow = vec![build_quic_v1_initial(
        &[1, 2, 3, 4, 5, 6, 7, 8],
        "allowed.example.test",
        &["h3"],
    )];
    good_flow.extend((0..7).map(|_| b"quic-short-header".to_vec()));
    let got_good = udp_send_sequence(&remote_srv, &client, 443, good_flow)?;
    if got_good != 8 {
        bail!("valid QUIC v1 Initial flow delivered {got_good}/8 datagrams, expected 8");
    }

    // 2. Real RFC 9001 encrypted QUIC v1 Initial (blocked SNI) + 5 follow-ups -> 0/6
    let mut blocked_flow = vec![build_quic_v1_initial(
        &[9, 8, 7, 6, 5, 4, 3, 2],
        "blocked.example.test",
        &["h3"],
    )];
    blocked_flow.extend((0..5).map(|_| b"quic-short-header".to_vec()));
    let got_blocked = udp_send_sequence(&remote_srv, &client, 443, blocked_flow)?;
    if got_blocked != 0 {
        bail!("blocked-SNI QUIC v1 Initial delivered {got_blocked}/6 datagrams, expected 0");
    }

    // 3. Fake `c3 00 00 00 01` + 1200 B garbage + 5 follow-ups -> exactly 3/6 (AEAD rejects fake)
    let mut fake_init = vec![0xaa; 1200];
    fake_init[..5].copy_from_slice(&[0xc3, 0x00, 0x00, 0x00, 0x01]);
    let mut fake_flow = vec![fake_init];
    fake_flow.extend((0..5).map(|_| b"follow-up".to_vec()));
    let got_fake = udp_send_sequence(&remote_srv, &client, 443, fake_flow)?;
    if got_fake != 3 {
        bail!("fake QUIC header delivered {got_fake}/6 datagrams, expected exactly 3");
    }

    // 4. Mesh UDP Hello on :443 -> exactly 3/6; on :47620 -> 6/6
    let hello_flow = vec![sample_mesh_hello(); 6];
    let got_443 = udp_send_sequence(&remote_srv, &client, 443, hello_flow.clone())?;
    if got_443 != 3 {
        bail!("mesh UDP Hello on :443 delivered {got_443}/6 datagrams, expected 3");
    }
    let got_alt = udp_send_sequence(&remote_srv, &client, 47620, hello_flow)?;
    if got_alt != 6 {
        bail!("mesh UDP Hello on :47620 delivered {got_alt}/6 datagrams, expected 6");
    }

    let stats = dpi.stop().await?;
    if stats.quic_valid < 2 || stats.sni_blocked < 1 || stats.quic_rejected < 2 {
        bail!("unexpected quic_only_443 DPI stats: {stats:?}");
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn dpi_flow_budget_udp_penalty_and_ip_ban_self_test() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    use mesh_netlab::dpi::{DpiHandle, DpiPolicy, FlowBudgetPolicy, IpBanMode};

    let (_lab, border, client, _local_srv, remote_srv) = dpi_lab("sim_dpi_stateful").await?;
    let remote_ip = remote_srv
        .ip()
        .ok_or_else(|| anyhow!("remote-srv has no ip"))?;
    let net = (Ipv4Addr::new(198, 51, 112, 0), 24);

    // 1. 16 KB TCP reply budget freezes flow silently, second connection gets fresh budget.
    let dpi = DpiHandle::install(
        &border,
        DpiPolicy::for_subnet(net.0, net.1).with_flow_budget(FlowBudgetPolicy {
            max_reply_bytes: Some(16_384),
            max_total_packets: None,
            apply_tcp: true,
            apply_udp: false,
            exempt_sni: vec![],
        }),
    )
    .await?;

    let pull_bytes = |port: u16| -> Result<usize> {
        let target = SocketAddr::from((remote_ip, port));
        let (ready_tx, ready_rx) = mpsc::sync_channel(1);
        let srv = remote_srv.clone();
        let h = std::thread::spawn(move || -> Result<()> {
            srv.run_sync(move || {
                let listener = TcpListener::bind(any(port))?;
                listener.set_nonblocking(true)?;
                let _ = ready_tx.send(());
                let accept_deadline = Instant::now() + Duration::from_secs(3);
                let mut stream = loop {
                    match listener.accept() {
                        Ok((s, _)) => break s,
                        Err(err) if err.kind() == ErrorKind::WouldBlock => {
                            if Instant::now() >= accept_deadline {
                                return Ok(());
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(err) => return Err(err.into()),
                    }
                };
                stream.set_nonblocking(false)?;
                let _ = stream.set_nodelay(true);
                let chunk = [0x55u8; 1000];
                for _ in 0..40 {
                    if stream.write_all(&chunk).is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                std::thread::sleep(Duration::from_millis(600));
                Ok(())
            })
        });
        ready_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|err| anyhow!("budget TCP server did not bind: {err}"))?;
        let res = client.run_sync(move || -> Result<usize> {
            let mut stream = TcpStream::connect_timeout(&target, Duration::from_secs(2))?;
            stream.set_read_timeout(Some(Duration::from_millis(600)))?;
            let mut total = 0usize;
            let mut buf = [0u8; 2048];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => total += n,
                    Err(err)
                        if err.kind() == ErrorKind::WouldBlock
                            || err.kind() == ErrorKind::TimedOut =>
                    {
                        break;
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            Ok(total)
        });
        let _ = h.join();
        res
    };

    let got1 = pull_bytes(4430)?;
    let got2 = pull_bytes(4431)?;
    if !(11_000..=16_384).contains(&got1) || !(11_000..=16_384).contains(&got2) {
        bail!("16 KB TCP budget delivered {got1} and {got2} bytes (expected 11000..=16384 each)");
    }

    // 2. UDP 5-packet budget freezes after 5 packets, second socket gets 5.
    dpi.set_policy(
        DpiPolicy::for_subnet(net.0, net.1).with_flow_budget(FlowBudgetPolicy {
            max_reply_bytes: None,
            max_total_packets: Some(5),
            apply_tcp: false,
            apply_udp: true,
            exempt_sni: vec![],
        }),
    );
    let pkts1 = udp_send_sequence(&remote_srv, &client, 4440, vec![b"pkt".to_vec(); 10])?;
    let pkts2 = udp_send_sequence(&remote_srv, &client, 4441, vec![b"pkt".to_vec(); 10])?;
    if pkts1 != 5 || pkts2 != 5 {
        bail!("5-packet UDP budget delivered {pkts1} and {pkts2} (expected 5 each)");
    }

    // 3. UDP penalty blocks TCP to the same IP, then recovers after silence.
    // The TCP attempt starts about 1 s after the datagram and gives up 2 s
    // later, with a second SYN in between. The penalty must outlast all of
    // that with room to spare, and be over after the wait that follows.
    dpi.set_policy(
        DpiPolicy::for_subnet(net.0, net.1).with_udp_penalty(Duration::from_secs(5), true),
    );
    let _ = udp_send_sequence(&remote_srv, &client, 4442, vec![b"trigger".to_vec()])?;
    if tcp_echo_chunks(
        &remote_srv,
        &client,
        4443,
        vec![b"during-penalty".to_vec()],
        Duration::ZERO,
    )? {
        bail!("TCP succeeded while UDP penalty was active");
    }
    tokio::time::sleep(Duration::from_millis(4300)).await;
    if !tcp_echo_chunks(
        &remote_srv,
        &client,
        4444,
        vec![b"after-penalty".to_vec()],
        Duration::ZERO,
    )? {
        bail!("TCP did not recover after UDP penalty expired");
    }

    // 4. Directional IP ban drops local->remote UDP while remote->local passes.
    dpi.set_policy(DpiPolicy::for_subnet(net.0, net.1).with_ip_ban(net, IpBanMode::All));
    let out_got = udp_send_sequence(&remote_srv, &client, 4445, vec![b"out".to_vec(); 3])?;
    let in_got = udp_send_sequence(&client, &remote_srv, 4446, vec![b"in".to_vec(); 3])?;
    if out_got != 0 || in_got != 3 {
        bail!(
            "directional ip_ban delivered outbound={out_got} (want 0), inbound={in_got} (want 3)"
        );
    }

    // 5. TcpOnly ban drops outbound TCP and passes outbound UDP to the same subnet.
    dpi.set_policy(DpiPolicy::for_subnet(net.0, net.1).with_ip_ban(net, IpBanMode::TcpOnly));
    let udp_got = udp_send_sequence(&remote_srv, &client, 4447, vec![b"udp".to_vec(); 3])?;
    if udp_got != 3 {
        bail!("TcpOnly ban delivered {udp_got} of 3 outbound UDP datagrams (want 3)");
    }
    if tcp_echo_chunks(
        &remote_srv,
        &client,
        4448,
        vec![b"tcp".to_vec()],
        Duration::ZERO,
    )? {
        bail!("TCP succeeded while a TcpOnly ban was active");
    }

    // 6. NewFlowsOnly ban keeps a flow that existed before it and drops one opened after.
    dpi.set_policy(DpiPolicy::for_subnet(net.0, net.1));
    let target = SocketAddr::from((remote_ip, 4449));
    let server = remote_srv.run_sync(|| -> Result<UdpSocket> {
        let sock = UdpSocket::bind(any(4449))?;
        sock.set_read_timeout(Some(Duration::from_millis(300)))?;
        Ok(sock)
    })?;
    let drain = |sock: &UdpSocket| -> Vec<Vec<u8>> {
        let mut got = Vec::new();
        let mut buf = [0u8; 64];
        while let Ok((n, _)) = sock.recv_from(&mut buf) {
            got.push(buf[..n].to_vec());
        }
        got
    };
    let old_flow = client.run_sync(|| -> Result<UdpSocket> { Ok(UdpSocket::bind(any(0))?) })?;
    old_flow.send_to(b"before-ban", target)?;
    let got = drain(&server);
    if got != [b"before-ban".to_vec()] {
        bail!("the flow opened before the NewFlowsOnly ban did not get through: {got:?}");
    }
    dpi.set_policy(DpiPolicy::for_subnet(net.0, net.1).with_ip_ban(net, IpBanMode::NewFlowsOnly));
    let new_flow = client.run_sync(|| -> Result<UdpSocket> { Ok(UdpSocket::bind(any(0))?) })?;
    old_flow.send_to(b"old-flow", target)?;
    new_flow.send_to(b"new-flow", target)?;
    let got = drain(&server);
    if got != [b"old-flow".to_vec()] {
        bail!("NewFlowsOnly ban delivered {got:?}, expected only the flow opened before the ban");
    }

    let _ = dpi.stop().await?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn host_firewall_drops_unsolicited_inbound_and_allows_established() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("sim_host_firewall").await?;
    let site_a = world.add_site("site-a", Kind::Public).await?;
    let site_b = world.add_site("site-b", Kind::Public).await?;
    let dev_a = site_a.add_peer(&world, "peer-a").await?;
    let dev_b = site_b.add_peer(&world, "peer-b").await?;
    let _ref_a = dev_a.spawn_reflector(any(REFLECT)).await?;
    let _ref_b = dev_b.spawn_reflector(any(REFLECT)).await?;
    let ip_a = dev_a.ip().ok_or_else(|| anyhow!("peer-a has no ip"))?;
    let ip_b = dev_b.ip().ok_or_else(|| anyhow!("peer-b has no ip"))?;

    dev_b.probe_udp_mapping(SocketAddr::from((ip_a, REFLECT)))?;
    if !tcp_echo_chunks(&dev_a, &dev_b, 4450, vec![b"pre".to_vec()], Duration::ZERO)? {
        bail!("TCP to peer-a failed before installing host firewall");
    }

    install_host_firewall(&dev_a).await?;

    if dev_b
        .probe_udp_mapping(SocketAddr::from((ip_a, REFLECT)))
        .is_ok()
    {
        bail!("unsolicited inbound UDP reached peer-a through host firewall");
    }
    if tcp_echo_chunks(
        &dev_a,
        &dev_b,
        4451,
        vec![b"blocked".to_vec()],
        Duration::ZERO,
    )? {
        bail!("unsolicited inbound TCP reached peer-a through host firewall");
    }
    dev_a
        .probe_udp_mapping(SocketAddr::from((ip_b, REFLECT)))
        .map_err(|err| anyhow!("outbound UDP + reply failed with host firewall: {err}"))?;
    if !tcp_echo_chunks(&dev_b, &dev_a, 4452, vec![b"ok".to_vec()], Duration::ZERO)? {
        bail!("outbound TCP + reply failed with host firewall");
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn udp_cut_blocks_target_and_restores_on_remove() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("sim_udp_cut").await?;
    let site_a = world.add_site("site-a", Kind::Public).await?;
    let site_b = world.add_site("site-b", Kind::Public).await?;
    let dev_a = site_a.add_peer(&world, "peer-a").await?;
    let dev_b = site_b.add_peer(&world, "peer-b").await?;
    let other = world.add_dc_host("other-host").await?;
    let _ref_other = other.spawn_reflector(any(REFLECT)).await?;
    let ip_b = dev_b.ip().ok_or_else(|| anyhow!("peer-b has no ip"))?;
    let ip_other = other.ip().ok_or_else(|| anyhow!("other-host has no ip"))?;
    // One-way counts: a datagram from peer-a to peer-b meets only the cut's `ip daddr`
    // rule on site-a, one from peer-b to peer-a only its `ip saddr` rule, so a missing
    // rule shows up in exactly one direction. A round trip would hide it.
    let one_way = |ports: (u16, u16)| -> Result<(usize, usize)> {
        let a2b = udp_send_sequence(&dev_b, &dev_a, ports.0, vec![b"a2b".to_vec(); 3])?;
        let b2a = udp_send_sequence(&dev_a, &dev_b, ports.1, vec![b"b2a".to_vec(); 3])?;
        Ok((a2b, b2a))
    };

    let before = one_way((4480, 4481))?;
    if before != (3, 3) {
        bail!("before the cut, (a->b, b->a) delivered {before:?} of (3, 3)");
    }
    install_udp_cut(&site_a.router, ip_b).await?;
    let (a2b, b2a) = one_way((4482, 4483))?;
    if a2b != 0 {
        bail!("the cut let {a2b} of 3 datagrams from peer-a to peer-b through (ip daddr rule)");
    }
    if b2a != 0 {
        bail!("the cut let {b2a} of 3 datagrams from peer-b to peer-a through (ip saddr rule)");
    }
    dev_a
        .probe_udp_mapping(SocketAddr::from((ip_other, REFLECT)))
        .map_err(|err| anyhow!("udp_cut blocked unrelated host {ip_other}: {err}"))?;

    remove_udp_cut(&site_a.router).await?;
    let after = one_way((4484, 4485))?;
    if after != (3, 3) {
        bail!("after remove_udp_cut, (a->b, b->a) delivered {after:?} of (3, 3)");
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn udp_drop_from_is_directional() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("sim_udp_drop_from").await?;
    let site_a = world.add_site("site-a", Kind::Public).await?;
    let site_b = world.add_site("site-b", Kind::Public).await?;
    let dev_a = site_a.add_peer(&world, "peer-a").await?;
    let dev_b = site_b.add_peer(&world, "peer-b").await?;
    let ip_a = dev_a.ip().ok_or_else(|| anyhow!("peer-a has no ip"))?;

    let out_before = udp_send_sequence(&dev_b, &dev_a, 4462, vec![b"a2b".to_vec(); 3])?;
    let in_before = udp_send_sequence(&dev_a, &dev_b, 4463, vec![b"b2a".to_vec(); 3])?;
    if out_before != 3 || in_before != 3 {
        bail!(
            "before udp_drop_from, outbound={out_before} and inbound={in_before} of 3 were delivered"
        );
    }
    install_udp_drop_from(&site_a.router, ip_a).await?;
    let out_got = udp_send_sequence(&dev_b, &dev_a, 4460, vec![b"a2b".to_vec(); 3])?;
    let in_got = udp_send_sequence(&dev_a, &dev_b, 4461, vec![b"b2a".to_vec(); 3])?;
    if out_got != 0 || in_got != 3 {
        bail!("udp_drop_from delivered outbound={out_got} (want 0), inbound={in_got} (want 3)");
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn udp_block_blocks_all_udp_and_restores_on_remove() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("sim_udp_block").await?;
    let site_a = world.add_site("site-a", Kind::Public).await?;
    let site_b = world.add_site("site-b", Kind::Public).await?;
    let dev_a = site_a.add_peer(&world, "peer-a").await?;
    let dev_b = site_b.add_peer(&world, "peer-b").await?;
    let other = world.add_dc_host("other-host").await?;
    let _ref_b = dev_b.spawn_reflector(any(REFLECT)).await?;
    let _ref_other = other.spawn_reflector(any(REFLECT)).await?;
    let ip_b = dev_b.ip().ok_or_else(|| anyhow!("peer-b has no ip"))?;
    let ip_other = other.ip().ok_or_else(|| anyhow!("other-host has no ip"))?;

    for (what, ip) in [("peer-b", ip_b), ("other-host", ip_other)] {
        dev_a
            .probe_udp_mapping(SocketAddr::from((ip, REFLECT)))
            .map_err(|err| anyhow!("UDP to {what} failed before udp_block: {err}"))?;
    }
    install_udp_block(&site_a.router).await?;
    if dev_a
        .probe_udp_mapping(SocketAddr::from((ip_b, REFLECT)))
        .is_ok()
    {
        bail!("UDP to peer-b succeeded while udp_block was active");
    }
    if dev_a
        .probe_udp_mapping(SocketAddr::from((ip_other, REFLECT)))
        .is_ok()
    {
        bail!("UDP to other-host succeeded while udp_block was active");
    }
    if !tcp_echo_chunks(
        &dev_b,
        &dev_a,
        4470,
        vec![b"tcp-ok".to_vec()],
        Duration::ZERO,
    )? {
        bail!("TCP was blocked while udp_block was active");
    }

    remove_udp_block(&site_a.router).await?;
    for (what, ip) in [("peer-b", ip_b), ("other-host", ip_other)] {
        dev_a
            .probe_udp_mapping(SocketAddr::from((ip, REFLECT)))
            .map_err(|err| {
                anyhow!("UDP to {what} did not recover after remove_udp_block: {err}")
            })?;
    }
    Ok(())
}

fn snmp_counter(text: &str, section: &str, field: &str) -> Result<u64> {
    let mut lines = text.lines();
    while let Some(header) = lines.next() {
        let Some(rest) = header.strip_prefix(section) else {
            continue;
        };
        let Some(values) = lines.next().and_then(|l| l.strip_prefix(section)) else {
            continue;
        };
        let idx = rest
            .split_whitespace()
            .position(|name| name == field)
            .ok_or_else(|| anyhow!("missing field {field} in /proc/net/snmp {section}"))?;
        let raw = values
            .split_whitespace()
            .nth(idx)
            .ok_or_else(|| anyhow!("missing value for {field} in /proc/net/snmp {section}"))?;
        return Ok(raw.parse()?);
    }
    bail!("missing section {section} in /proc/net/snmp")
}

fn snmp6_counter(text: &str, name: &str) -> Result<u64> {
    let line = text
        .lines()
        .find(|line| line.split_whitespace().next() == Some(name))
        .ok_or_else(|| anyhow!("missing counter {name} in /proc/net/snmp6"))?;
    let raw = line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow!("missing value for {name} in /proc/net/snmp6"))?;
    Ok(raw.parse()?)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProtoTx {
    ip4_out: u64,
    udp4_out: u64,
    tcp4_out: u64,
    ip6_out: u64,
    udp6_out: u64,
    ip6_mcast_octets: u64,
    icmp6_mldv2: u64,
    icmp6_rs: u64,
}

fn read_proto_tx(dev: &Device) -> Result<ProtoTx> {
    dev.run_sync(|| {
        let s4 = std::fs::read_to_string("/proc/net/snmp")?;
        let s6 = std::fs::read_to_string("/proc/net/snmp6")?;
        Ok(ProtoTx {
            ip4_out: snmp_counter(&s4, "Ip:", "OutTransmits")?,
            udp4_out: snmp_counter(&s4, "Udp:", "OutDatagrams")?,
            tcp4_out: snmp_counter(&s4, "Tcp:", "OutSegs")?,
            ip6_out: snmp6_counter(&s6, "Ip6OutTransmits")?,
            udp6_out: snmp6_counter(&s6, "Udp6OutDatagrams")?,
            ip6_mcast_octets: snmp6_counter(&s6, "Ip6OutMcastOctets")?,
            icmp6_mldv2: snmp6_counter(&s6, "Icmp6OutMLDv2Reports")?,
            icmp6_rs: snmp6_counter(&s6, "Icmp6OutRouterSolicits")?,
        })
    })
}

#[tokio::test(flavor = "current_thread")]
async fn frozen_node_sends_nothing_and_resumes() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let pair = Plan::new("sim_frozen", Kind::Public, Kind::Public)
        .await?
        .connect(PairOpts::default())
        .await?;
    pair.a.wait_message(&pair.msg_b).await?;
    pair.b.wait_message(&pair.msg_a).await?;

    pair.b.freeze()?;
    // Let any datagram queued in the kernel right before SIGSTOP arrive on peer-a.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let before_tx = egress_count(&pair.b.dev)?;
    let before_proto = read_proto_tx(&pair.b.dev)?;
    let before_rx = pair.a.message_count(&pair.msg_b);

    tokio::time::sleep(Duration::from_secs(3)).await;

    let after_tx = egress_count(&pair.b.dev)?;
    let after_proto = read_proto_tx(&pair.b.dev)?;
    let after_rx = pair.a.message_count(&pair.msg_b);

    // On a fresh veth, the kernel still emits unsolicited ICMPv6 MLDv2 reports
    // and router solicitations independently of the frozen process (14 B Ethernet header).
    let d_mldv2 = after_proto
        .icmp6_mldv2
        .saturating_sub(before_proto.icmp6_mldv2);
    let d_rs = after_proto.icmp6_rs.saturating_sub(before_proto.icmp6_rs);
    let kernel_v6_pkts = d_mldv2 + d_rs;
    let kernel_v6_bytes = after_proto
        .ip6_mcast_octets
        .saturating_sub(before_proto.ip6_mcast_octets)
        + 14 * kernel_v6_pkts;
    let d_tx_pkts = after_tx.packets.saturating_sub(before_tx.packets);
    let d_tx_bytes = after_tx.bytes.saturating_sub(before_tx.bytes);
    let process_tx = after_proto.ip4_out != before_proto.ip4_out
        || after_proto.udp4_out != before_proto.udp4_out
        || after_proto.tcp4_out != before_proto.tcp4_out
        || after_proto.udp6_out != before_proto.udp6_out
        || after_proto.ip6_out.saturating_sub(before_proto.ip6_out) != kernel_v6_pkts;

    if process_tx || d_tx_pkts != kernel_v6_pkts || d_tx_bytes != kernel_v6_bytes {
        let _ = pair.b.thaw();
        bail!(
            "frozen peer-b sent traffic: tx before={before_tx:?} after={after_tx:?} \
             proto before={before_proto:?} after={after_proto:?} \
             (kernel_v6_pkts={kernel_v6_pkts} kernel_v6_bytes={kernel_v6_bytes})"
        );
    }
    if after_rx != before_rx {
        let _ = pair.b.thaw();
        bail!(
            "peer-a received {} msg_b message(s) while peer-b was frozen",
            after_rx - before_rx
        );
    }

    pair.b.thaw()?;
    let deadline = Instant::now() + RECOVERY_FAST;
    loop {
        if pair.a.message_count(&pair.msg_b) > after_rx {
            return Ok(());
        }
        pair.a.check_health().await?;
        pair.b.check_health().await?;
        if Instant::now() >= deadline {
            bail!(
                "peer-a did not receive a new msg_b within {RECOVERY_FAST:?} after thawing peer-b"
            );
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn egress_count_follows_sent_packets() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("sim_egress_count").await?;
    let site = world.add_site("site-a", Kind::Public).await?;
    let dev = site.add_peer(&world, "peer-a").await?;
    let host = world.add_dc_host("host-a").await?;
    let payload_len = 200usize;
    let count = 20usize;

    let before = egress_count(&dev)?;
    let _ = udp_send_sequence(&host, &dev, 41600, vec![vec![0x42u8; payload_len]; count])?;
    let after = egress_count(&dev)?;

    let sent_packets = after.packets.saturating_sub(before.packets);
    let sent_bytes = after.bytes.saturating_sub(before.bytes);
    let min_bytes = (count * payload_len) as u64;
    if sent_packets < count as u64 || sent_bytes < min_bytes {
        bail!(
            "egress_count did not follow sent UDP datagrams: before={before:?} after={after:?} \
             delta_packets={sent_packets} (want >= {count}) delta_bytes={sent_bytes} (want >= {min_bytes})"
        );
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn offline_device_passes_nothing_and_returns() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("sim_offline").await?;
    let site = world.add_site("site-a", Kind::Easy).await?;
    let dev = site.add_peer(&world, "peer-a").await?;
    let _reflector = world.relay.dev.spawn_reflector(any(REFLECT)).await?;
    let target = SocketAddr::new(world.relay.udp().ip(), REFLECT);

    dev.probe_udp_mapping(target)
        .map_err(|err| anyhow!("probe before set_offline failed: {err}"))?;

    set_offline(&dev).await?;
    let answered = dev.run_sync(move || -> Result<bool> {
        let sock = UdpSocket::bind(any(0))?;
        sock.set_read_timeout(Some(Duration::from_secs(1)))?;
        if sock.send_to(b"PROBE", target).is_err() {
            return Ok(false);
        }
        let mut buf = [0u8; 128];
        Ok(sock.recv_from(&mut buf).is_ok())
    })?;
    if answered {
        bail!("offline device got a UDP reply from {target}");
    }

    set_online(&dev).await?;
    dev.probe_udp_mapping(target)
        .map_err(|err| anyhow!("probe after set_online failed: {err}"))?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn nat64_site_reaches_an_ipv4_host() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::dual_stack("sim_nat64").await?;
    let nat64_site = world.add_nat64_site("site-nat64").await?;
    let dev = nat64_site.add_peer(&world, "peer-nat64").await?;
    if dev.ip().is_some() {
        bail!("NAT64 device must have no IPv4 address, got {:?}", dev.ip());
    }
    let site_wan = nat64_site
        .router
        .uplink_ip()
        .ok_or_else(|| anyhow!("NAT64 site router has no IPv4 uplink address"))?;

    let v4_dc = world
        .lab
        .add_router("v4-dc")
        .preset(RouterPreset::PublicV4)
        .ip_support(IpSupport::V4Only)
        .build()
        .await?;
    let dc_host = world
        .lab
        .add_device("dc-host")
        .iface("eth0", v4_dc.id())
        .build()
        .await?;
    let dc_host_v4 = dc_host
        .ip()
        .ok_or_else(|| anyhow!("IPv4-only dc host has no IPv4 address"))?;
    if dc_host.ip6().is_some() {
        bail!(
            "IPv4-only dc host must have no IPv6 address, got {:?}",
            dc_host.ip6()
        );
    }

    let port = 41700u16;
    let plain_target = SocketAddr::new(IpAddr::V4(dc_host_v4), port);
    let plain_send = dev.run_sync(move || -> Result<std::io::Result<usize>> {
        let sock = UdpSocket::bind(any(0))?;
        Ok(sock.send_to(b"PLAIN", plain_target))
    })?;
    if let Ok(sent) = plain_send {
        bail!(
            "sending to plain IPv4 {plain_target} from IPv6-only NAT64 device succeeded ({sent} bytes)"
        );
    }

    let (ready_tx, ready_rx) = mpsc::sync_channel::<()>(1);
    let host_clone = dc_host.clone();
    let server = std::thread::spawn(move || -> Result<SocketAddr> {
        host_clone.run_sync(move || {
            let sock = UdpSocket::bind(any(port))?;
            sock.set_read_timeout(Some(Duration::from_secs(5)))?;
            let _ = ready_tx.send(());
            let mut buf = [0u8; 64];
            let (n, peer) = sock.recv_from(&mut buf)?;
            if &buf[..n] != b"PING64" {
                bail!("unexpected payload {:?}", &buf[..n]);
            }
            sock.send_to(b"PONG64", peer)?;
            Ok(peer)
        })
    });
    ready_rx
        .recv_timeout(Duration::from_secs(5))
        .map_err(|err| anyhow!("dc host did not bind UDP port {port}: {err}"))?;

    let nat64_target = SocketAddr::new(IpAddr::V6(nat64(dc_host_v4)), port);
    let reply = dev.run_sync(move || -> Result<Vec<u8>> {
        let sock = UdpSocket::bind(any6(0))?;
        sock.set_read_timeout(Some(Duration::from_secs(5)))?;
        sock.send_to(b"PING64", nat64_target)?;
        let mut buf = [0u8; 64];
        let (n, _) = sock.recv_from(&mut buf)?;
        Ok(buf[..n].to_vec())
    });
    let seen_src = server
        .join()
        .map_err(|_| anyhow!("dc host thread panicked"))??;
    let reply = reply?;

    if seen_src.ip() != IpAddr::V4(site_wan) {
        bail!("dc host saw NAT64 packet from {seen_src}, expected site uplink {site_wan}");
    }
    if reply != b"PONG64" {
        bail!("unexpected NAT64 reply {reply:?}");
    }
    Ok(())
}
