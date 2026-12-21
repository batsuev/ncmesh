//! Tier 3 network-namespace tests for `mesh-relay --webrtc-listen`:
//! outbound WebRTC relay connectivity across NAT kinds, lossy DTLS/SCTP handshakes
//! and unreliable data delivery, narrow MTU (1100 B & IPv6 1280 B), NAT rebinding,
//! and stateful/cryptographic border DPI interactions.
#![cfg(target_os = "linux")]

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use mesh_netlab::dpi::{DpiHandle, DpiPolicy, FlowBudgetPolicy, OpenerFilterPolicy};
use mesh_netlab::webrtc_client::{
    WebRtcClient, bind_cover_udp_in_device, bind_udp_in_device, connect_tcp_in_device,
    make_ready_record, make_sized_record, tcp_bind, tcp_recv_forward, tcp_send_forward, udp_bind,
    udp_recv_forward, udp_send_forward,
};
use mesh_netlab::{
    Kind, RELAY_TCP, RELAY_UDP, RELAY_UDP_443, RELAY_WEBRTC, SiteOpts, WEBRTC_BLOCKED_TIMEOUT,
    WEBRTC_FORWARD_MAX_INNER, WEBRTC_HANDSHAKE_TIMEOUT, WEBRTC_IO_TIMEOUT,
    WEBRTC_LOSSY_HANDSHAKE_TIMEOUT, World,
};
use ncmesh::{CircuitId, NodeId, RelayTrace, RelayTransport, UDP_CAP};
use patchbay::{LinkCondition, LinkDirection, Router, RouterPreset};
use tokio::io::AsyncWriteExt;
use tokio::process::Command as TokioCommand;

const REMOTE_DC_NET: (Ipv4Addr, u8) = (Ipv4Addr::new(192, 0, 2, 0), 24);

#[ctor::ctor(unsafe)]
fn init() {
    mesh_netlab::init();
}

async fn exchange_webrtc_udp(
    webrtc: &mut WebRtcClient,
    udp: &ncmesh::cover::Socket,
    udp_relay: std::net::SocketAddr,
    to_udp: CircuitId,
    to_webrtc: CircuitId,
    record: &[u8],
    wait: Duration,
) -> Result<(Vec<u8>, Vec<u8>)> {
    webrtc.send_forward(&to_udp, record).await?;
    let (src, inner, raw_at_udp) = udp_recv_forward(udp, wait).await?;
    if src != to_webrtc || inner != record {
        bail!(
            "WebRTC -> UDP forward mismatch (src={src:?}, len={})",
            inner.len()
        );
    }
    udp_send_forward(udp, udp_relay, &to_webrtc, record).await?;
    let (src, inner, raw_at_webrtc) = webrtc.recv_forward(wait).await?;
    if src != to_udp || inner != record {
        bail!(
            "UDP -> WebRTC forward mismatch (src={src:?}, len={})",
            inner.len()
        );
    }
    Ok((raw_at_udp, raw_at_webrtc))
}

#[tokio::test(flavor = "current_thread")]
async fn webrtc_nat_traversal_across_nat_kinds() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("webrtc_nat_traversal").await?;
    let relay = world
        .add_webrtc_relay("webrtc-relay", RELAY_UDP, RELAY_TCP, RELAY_WEBRTC, &[])
        .await?;
    let webrtc_addr = relay.webrtc()?;
    let udp_addr = relay.udp();
    let tcp_addr = relay.tcp();

    // Build all sites and devices up front before starting traffic so adding routers
    // mid-test cannot perturb existing flows in the lab topology.
    let hard_peer_site = world.add_site("site-peer-hard", Kind::Hard).await?;
    let hard_peer_dev = hard_peer_site.add_peer(&world, "peer-hard").await?;

    let mut nat_clients = Vec::new();
    for kind in [Kind::Easy, Kind::Hard, Kind::CgnatHard, Kind::DoubleNat] {
        let site = world
            .add_site(&format!("site-webrtc-{}", kind.name()), kind)
            .await?;
        let dev = site
            .add_peer(&world, &format!("webrtc-{}", kind.name()))
            .await?;
        nat_clients.push((kind, site, dev));
    }

    let blocked_site = world.add_site("site-peer-tcp", Kind::UdpBlocked).await?;
    let blocked_dev = blocked_site.add_peer(&world, "peer-tcp").await?;
    let webrtc_vs_tcp_site = world.add_site("site-webrtc-vs-tcp", Kind::Hard).await?;
    let webrtc_vs_tcp_dev = webrtc_vs_tcp_site.add_peer(&world, "webrtc-vs-tcp").await?;

    let udp_peer = bind_cover_udp_in_device(&hard_peer_dev, false)?;
    let udp_id = NodeId([0x20; 48]);

    // Verify outbound WebRTC relay connectivity, WAN address reporting, RelayTrace tags,
    // and full-size 1200 B UDP_CAP forwarding across Easy, Hard, CgnatHard, and DoubleNat.
    for (idx, (kind, _site, dev)) in nat_clients.iter().enumerate() {
        let lan_ip = dev.ip().ok_or_else(|| anyhow!("device has no IPv4"))?;
        let browser_id = NodeId([0x30 + idx as u8; 48]);

        let mut client = WebRtcClient::connect(dev, webrtc_addr, WEBRTC_HANDSHAKE_TIMEOUT).await?;
        let first = client.bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT).await?;
        assert_ne!(
            first.self_addr.ip(),
            IpAddr::V4(lan_ip),
            "{}: expected NAT-translated WAN address, got LAN {lan_ip}",
            kind.name()
        );
        let to_browser = udp_bind(&udp_peer, udp_addr, &udp_id, &browser_id, WEBRTC_IO_TIMEOUT)
            .await?
            .candidates
            .first()
            .ok_or_else(|| anyhow!("{}: UDP peer did not see WebRTC candidate", kind.name()))?
            .circuit_id;
        let to_udp = client
            .bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT)
            .await?
            .candidates
            .first()
            .ok_or_else(|| anyhow!("{}: WebRTC client did not see UDP candidate", kind.name()))?
            .circuit_id;

        let ready = make_ready_record();
        let (raw_at_udp, raw_at_webrtc) = exchange_webrtc_udp(
            &mut client,
            &udp_peer,
            udp_addr,
            to_udp,
            to_browser,
            &ready,
            WEBRTC_IO_TIMEOUT,
        )
        .await?;
        assert_eq!(
            RelayTrace::from_forward(&raw_at_udp)
                .ok_or_else(|| anyhow!("missing trace at UDP peer"))?
                .client_transport(),
            RelayTransport::WebRtc
        );
        assert_eq!(
            RelayTrace::from_forward(&raw_at_webrtc)
                .ok_or_else(|| anyhow!("missing trace at WebRTC client"))?
                .client_transport(),
            RelayTransport::Udp
        );

        let full = make_sized_record(WEBRTC_FORWARD_MAX_INNER, (idx + 1) as u64);
        assert_eq!(full.len(), WEBRTC_FORWARD_MAX_INNER);
        let (raw_full_udp, raw_full_webrtc) = exchange_webrtc_udp(
            &mut client,
            &udp_peer,
            udp_addr,
            to_udp,
            to_browser,
            &full,
            WEBRTC_IO_TIMEOUT,
        )
        .await?;
        assert_eq!(raw_full_udp.len(), UDP_CAP);
        assert_eq!(raw_full_webrtc.len(), UDP_CAP);
        client.close_gracefully().await;
    }

    // Also verify WebRTC (behind Hard NAT) <-> TCP-443 peer (behind UdpBlocked firewall).
    let mut tcp_peer = connect_tcp_in_device(&blocked_dev, tcp_addr, WEBRTC_IO_TIMEOUT).await?;
    let tcp_id = NodeId([0x40; 48]);
    let browser_id = NodeId([0x41; 48]);
    let mut client =
        WebRtcClient::connect(&webrtc_vs_tcp_dev, webrtc_addr, WEBRTC_HANDSHAKE_TIMEOUT).await?;
    client.bind(&browser_id, &tcp_id, WEBRTC_IO_TIMEOUT).await?;
    let to_browser = tcp_bind(&mut tcp_peer, &tcp_id, &browser_id, WEBRTC_IO_TIMEOUT)
        .await?
        .candidates
        .first()
        .ok_or_else(|| anyhow!("TCP peer did not see WebRTC candidate"))?
        .circuit_id;
    let to_tcp = client
        .bind(&browser_id, &tcp_id, WEBRTC_IO_TIMEOUT)
        .await?
        .candidates
        .first()
        .ok_or_else(|| anyhow!("WebRTC client did not see TCP candidate"))?
        .circuit_id;

    let ready = make_ready_record();
    client.send_forward(&to_tcp, &ready).await?;
    let (src, inner, raw_at_tcp) = tcp_recv_forward(&mut tcp_peer, WEBRTC_IO_TIMEOUT).await?;
    assert_eq!((src, inner.as_slice()), (to_browser, ready.as_slice()));
    assert_eq!(
        RelayTrace::from_forward(&raw_at_tcp)
            .ok_or_else(|| anyhow!("missing trace at TCP peer"))?
            .client_transport(),
        RelayTransport::WebRtc
    );
    tcp_send_forward(&mut tcp_peer, &to_browser, &ready).await?;
    let (src, inner, raw_at_webrtc) = client.recv_forward(WEBRTC_IO_TIMEOUT).await?;
    assert_eq!((src, inner.as_slice()), (to_tcp, ready.as_slice()));
    assert_eq!(
        RelayTrace::from_forward(&raw_at_webrtc)
            .ok_or_else(|| anyhow!("missing trace at WebRTC client"))?
            .client_transport(),
        RelayTransport::Tcp
    );
    client.close_gracefully().await;
    relay.check_health().await?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn webrtc_handshake_and_data_survive_loss_and_jitter() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("webrtc_loss_jitter").await?;
    let relay = world
        .add_webrtc_relay("webrtc-relay", RELAY_UDP, RELAY_TCP, RELAY_WEBRTC, &[])
        .await?;
    let webrtc_addr = relay.webrtc()?;
    let udp_addr = relay.udp();

    let relay_ip = relay.dev.ip().ok_or_else(|| anyhow!("relay has no IPv4"))?;
    let lossy_site = world.add_site("site-lossy", Kind::Hard).await?;
    let peer_site = world.add_site("site-clean", Kind::Easy).await?;
    let lossy_dev = lossy_site.add_peer(&world, "webrtc-lossy").await?;
    let peer_dev = peer_site.add_peer(&world, "peer-clean").await?;

    // Phase 1 (Handshake under deterministic loss + jitter): apply 15 ms +/- 5 ms jitter
    // and drop exactly one outbound DTLS packet and one inbound DTLS packet on
    // lossy_site.router, proving single-attempt DTLS handshake recovery without random
    // double-SCTP-drop flakes against the relay's 8 s handshake timeout.
    let jitter_only = LinkCondition::new().latency_ms(15).jitter_ms(5);
    let lossy_iface = lossy_dev
        .default_iface()
        .ok_or_else(|| anyhow!("lossy device has no default iface"))?;
    lossy_iface
        .set_condition(jitter_only, LinkDirection::Both)
        .await?;
    let hs_loss = format!(
        "table ip hs_loss {{\n    chain forward {{\n        type filter hook forward priority -10; policy accept;\n        ip daddr {relay_ip} udp dport {} @th,64,8 >= 20 limit rate 1/minute burst 1 packets counter drop comment \"drop_dtls_out\"\n        ip saddr {relay_ip} udp sport {} @th,64,8 >= 20 limit rate 1/minute burst 1 packets counter drop comment \"drop_dtls_in\"\n    }}\n}}\n",
        webrtc_addr.port(),
        webrtc_addr.port(),
    );
    install_nft_table(&lossy_site.router, &hs_loss).await?;

    let mut client =
        WebRtcClient::connect(&lossy_dev, webrtc_addr, WEBRTC_LOSSY_HANDSHAKE_TIMEOUT).await?;

    let dropped_out =
        nft_counter_packets(&lossy_site.router, "ip", "hs_loss", "drop_dtls_out").await?;
    let dropped_in =
        nft_counter_packets(&lossy_site.router, "ip", "hs_loss", "drop_dtls_in").await?;
    assert_eq!(
        (dropped_out, dropped_in),
        (1, 1),
        "expected exactly 1 dropped DTLS packet in each direction during handshake"
    );
    // Remove phase-1 hs_loss immediately so it can never drop a phase-2 packet on slow runs.
    delete_nft_table(&lossy_site.router, "ip", "hs_loss").await?;

    // Phase 2 (Sustained 5% bidirectional loss + jitter on bind & data channel):
    // send 25 distinct 800 B datagrams each way spaced 50 ms apart while driving the
    // WebRTC client continuously, then drain all arrivals into sets.
    let sustained_loss = LinkCondition::new()
        .loss_pct(5.0)
        .latency_ms(15)
        .jitter_ms(5);
    lossy_iface
        .set_condition(sustained_loss, LinkDirection::Both)
        .await?;

    let udp_peer = bind_cover_udp_in_device(&peer_dev, false)?;
    let (browser_id, udp_id) = (NodeId([0x51; 48]), NodeId([0x52; 48]));

    client
        .bind(&browser_id, &udp_id, WEBRTC_LOSSY_HANDSHAKE_TIMEOUT)
        .await?;
    let to_browser = udp_bind(
        &udp_peer,
        udp_addr,
        &udp_id,
        &browser_id,
        WEBRTC_LOSSY_HANDSHAKE_TIMEOUT,
    )
    .await?
    .candidates
    .first()
    .ok_or_else(|| anyhow!("UDP peer did not find WebRTC client"))?
    .circuit_id;
    let to_udp = client
        .bind(&browser_id, &udp_id, WEBRTC_LOSSY_HANDSHAKE_TIMEOUT)
        .await?
        .candidates
        .first()
        .ok_or_else(|| anyhow!("WebRTC client did not find UDP peer"))?
        .circuit_id;

    let phase2_watch = format!(
        "table ip phase2_watch {{\n    chain forward {{\n        type filter hook forward priority -10; policy accept;\n        ip daddr {relay_ip} udp dport {} counter comment \"p2_out\"\n        ip saddr {relay_ip} udp sport {} counter comment \"p2_in\"\n    }}\n}}\n",
        webrtc_addr.port(),
        webrtc_addr.port(),
    );
    install_nft_table(&lossy_site.router, &phase2_watch).await?;

    let sent: Vec<Vec<u8>> = (1..=25u64).map(|n| make_sized_record(800, n)).collect();
    let expected: HashSet<Vec<u8>> = sent.iter().cloned().collect();
    let mut got_at_udp: HashSet<Vec<u8>> = HashSet::new();
    let mut got_at_webrtc: HashSet<Vec<u8>> = HashSet::new();

    for rec in &sent {
        client.send_forward(&to_udp, rec).await?;
        udp_send_forward(&udp_peer, udp_addr, &to_browser, rec).await?;
        client.drive(Duration::from_millis(50)).await?;
        while let Ok((src, inner, _)) = udp_recv_forward(&udp_peer, Duration::from_millis(1)).await
        {
            assert_eq!(src, to_browser, "unexpected circuit at UDP peer");
            assert!(
                expected.contains(&inner),
                "corrupted/unexpected payload at UDP peer"
            );
            got_at_udp.insert(inner);
        }
    }

    // Drain remaining in-flight packets in both directions for up to 3 s (exits early once all 25 arrive).
    let drain_deadline = Instant::now() + Duration::from_millis(3000);
    while Instant::now() < drain_deadline
        && (got_at_udp.len() < sent.len() || got_at_webrtc.len() < sent.len())
    {
        client.drive(Duration::from_millis(50)).await?;
        while let Ok((src, inner, _)) = udp_recv_forward(&udp_peer, Duration::from_millis(1)).await
        {
            assert_eq!(src, to_browser, "unexpected circuit at UDP peer");
            assert!(
                expected.contains(&inner),
                "corrupted/unexpected payload at UDP peer"
            );
            got_at_udp.insert(inner);
        }
        while let Ok((src, inner, _)) = client.recv_forward(Duration::from_millis(1)).await {
            assert_eq!(src, to_udp, "unexpected circuit at WebRTC client");
            assert!(
                expected.contains(&inner),
                "corrupted/unexpected payload at WebRTC client"
            );
            got_at_webrtc.insert(inner);
        }
    }
    let p2_out = nft_counter_packets(&lossy_site.router, "ip", "phase2_watch", "p2_out").await?;
    let p2_in = nft_counter_packets(&lossy_site.router, "ip", "phase2_watch", "p2_in").await?;
    assert!(
        got_at_udp.len() >= 17 && got_at_webrtc.len() >= 17,
        "expected >= 17/25 bidirectional deliveries under 5% bidirectional loss, \
         got udp={}/25 webrtc={}/25 (router udp_out={p2_out}, udp_in={p2_in})",
        got_at_udp.len(),
        got_at_webrtc.len()
    );
    client.close_gracefully().await;
    relay.check_health().await?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn webrtc_narrow_mtu_1100_passes_small_frames() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("webrtc_mtu_1100").await?;
    let relay = world
        .add_webrtc_relay("webrtc-relay", RELAY_UDP, RELAY_TCP, RELAY_WEBRTC, &[])
        .await?;
    let webrtc_addr = relay.webrtc()?;
    let udp_addr = relay.udp();

    let narrow_site = world
        .add_site_with(
            "site-mtu-1100",
            Kind::Easy,
            SiteOpts {
                transit_mtu: Some(1100),
                ..Default::default()
            },
        )
        .await?;
    let clean_site = world.add_site("site-clean", Kind::Easy).await?;
    let narrow_dev = narrow_site.add_peer(&world, "webrtc-narrow").await?;
    let clean_dev = clean_site.add_peer(&world, "peer-clean").await?;

    let mut client =
        WebRtcClient::connect(&narrow_dev, webrtc_addr, WEBRTC_HANDSHAKE_TIMEOUT).await?;
    let udp_peer = bind_cover_udp_in_device(&clean_dev, false)?;
    let (browser_id, udp_id) = (NodeId([0x61; 48]), NodeId([0x62; 48]));

    client.bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT).await?;
    let to_browser = udp_bind(&udp_peer, udp_addr, &udp_id, &browser_id, WEBRTC_IO_TIMEOUT)
        .await?
        .candidates[0]
        .circuit_id;
    let to_udp = client
        .bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT)
        .await?
        .candidates[0]
        .circuit_id;

    // 900 B inner record fits cleanly inside 1100 B MTU even with DTLS + SCTP + IPv4 overhead.
    let small = make_sized_record(900, 1);
    exchange_webrtc_udp(
        &mut client,
        &udp_peer,
        udp_addr,
        to_udp,
        to_browser,
        &small,
        WEBRTC_IO_TIMEOUT,
    )
    .await?;
    client.close_gracefully().await;
    relay.check_health().await?;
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

async fn delete_nft_table(router: &Router, family: &str, table: &str) -> Result<()> {
    let mut cmd = TokioCommand::new("nft");
    cmd.args(["delete", "table", family, table])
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
            "nft delete table {family} {table} failed on {} ({}): {}",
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
    let child = router.as_root().spawn_command(cmd)?;
    let out = child.wait_with_output().await?;
    if !out.status.success() {
        bail!(
            "nft list failed on {} ({}): {}",
            router.name(),
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let needle = format!("comment \"{comment}\"");
    for line in stdout.lines() {
        if line.contains(&needle) {
            let mut tokens = line.split_whitespace();
            while let Some(tok) = tokens.next() {
                if tok == "counter"
                    && tokens.next() == Some("packets")
                    && let Some(val) = tokens.next()
                {
                    return Ok(val.parse()?);
                }
            }
        }
    }
    bail!("nft counter comment {comment:?} not found in {family} {table}:\n{stdout}");
}

#[tokio::test(flavor = "current_thread")]
async fn webrtc_narrow_mtu_1100_full_size_datagram() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("webrtc_mtu_1100_full").await?;
    let relay = world
        .add_webrtc_relay("webrtc-relay", RELAY_UDP, RELAY_TCP, RELAY_WEBRTC, &[])
        .await?;
    let webrtc_addr = relay.webrtc()?;
    let udp_addr = relay.udp();
    let relay_ip = relay.dev.ip().ok_or_else(|| anyhow!("relay has no IPv4"))?;

    let narrow_site = world
        .add_site_with(
            "site-mtu-1100-full",
            Kind::Easy,
            SiteOpts {
                transit_mtu: Some(1100),
                ..Default::default()
            },
        )
        .await?;
    let clean_site = world.add_site("site-clean-full", Kind::Easy).await?;
    let narrow_dev = narrow_site.add_peer(&world, "webrtc-narrow-full").await?;
    let clean_dev = clean_site.add_peer(&world, "peer-clean-full").await?;

    let mut client =
        WebRtcClient::connect(&narrow_dev, webrtc_addr, WEBRTC_HANDSHAKE_TIMEOUT).await?;
    let udp_peer = bind_cover_udp_in_device(&clean_dev, false)?;
    let (browser_id, udp_id) = (NodeId([0x65; 48]), NodeId([0x66; 48]));

    client.bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT).await?;
    let to_browser = udp_bind(&udp_peer, udp_addr, &udp_id, &browser_id, WEBRTC_IO_TIMEOUT)
        .await?
        .candidates[0]
        .circuit_id;
    let to_udp = client
        .bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT)
        .await?
        .candidates[0]
        .circuit_id;

    // Inbound packets over 1100 B must meet a hop that reports its MTU, so the relay
    // gets ICMP Fragmentation Needed instead of a silent drop.
    narrow_site.report_transit_mtu_inbound()?;
    let dc_script = format!(
        "table ip mtu1100_dc {{\n    chain forward {{\n        type filter hook forward priority -10; policy accept;\n        ip saddr {relay_ip} udp sport {} meta length > 1100 counter comment \"relay_oversize\"\n        ip daddr {relay_ip} icmp type destination-unreachable icmp code 4 counter comment \"dc_frag_needed\"\n    }}\n}}\n",
        webrtc_addr.port(),
    );
    install_nft_table(&world.dc, &dc_script).await?;

    // Send 5 full-size 1200 B UDP_CAP datagrams from UDP peer -> mesh-relay -> WebRTC client.
    // The first > 1100 B IPv4 packet triggers ICMP Fragmentation Needed from transit; after
    // PMTU discovery caches 1100 B at the relay, subsequent datagrams fragment and deliver.
    let mut received = 0usize;
    for n in 1..=5u64 {
        let full = make_sized_record(WEBRTC_FORWARD_MAX_INNER, n);
        assert_eq!(full.len(), WEBRTC_FORWARD_MAX_INNER);
        udp_send_forward(&udp_peer, udp_addr, &to_browser, &full).await?;
        if let Ok((src, inner, raw)) = client.recv_forward(Duration::from_millis(500)).await
            && src == to_udp
            && inner == full
            && raw.len() == UDP_CAP
        {
            received += 1;
        }
    }

    let relay_oversize =
        nft_counter_packets(&world.dc, "ip", "mtu1100_dc", "relay_oversize").await?;
    let dc_frag = nft_counter_packets(&world.dc, "ip", "mtu1100_dc", "dc_frag_needed").await?;

    assert!(
        relay_oversize >= 1 && dc_frag >= 1,
        "expected reported 1100 B MTU to reject an initial > 1100 B relay packet with ICMP Frag-Needed, \
         got relay_oversize={relay_oversize} dc_frag_needed={dc_frag}"
    );
    assert!(
        received >= 3,
        "expected >= 3/5 full-size 1200 B relay->WebRTC datagrams to deliver after 1100 B PMTU report, \
         got {received}/5 (relay_oversize={relay_oversize}, dc_frag_needed={dc_frag})"
    );

    client.close_gracefully().await;
    relay.check_health().await?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn webrtc_full_size_datagram_over_ipv6_mtu_1280() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::dual_stack("webrtc_ipv6_mtu_1280").await?;
    let relay = world
        .add_webrtc_relay("webrtc-v6-relay", RELAY_UDP, RELAY_TCP, RELAY_WEBRTC, &[])
        .await?;
    let webrtc_v6 = relay.webrtc_v6()?;
    let udp_v6 = relay.udp_v6()?;

    let site_a = world
        .add_v6_site_with_mtu("site-v6-a", RouterPreset::Home, 1280)
        .await?;
    let site_b = world.add_v6_site("site-v6-b", RouterPreset::Home).await?;
    let dev_a = site_a.add_peer(&world, "webrtc-v6").await?;
    let dev_b = site_b.add_peer(&world, "peer-v6").await?;

    // Install IPv6 MTU counters on site_a.router. Put v6_over_1280 in prerouting so it
    // observes oversized packets before the kernel rejects them for exceeding MTU 1280.
    let v6_watch = "table ip6 mtu1280_watch {\n    chain prerouting {\n        type filter hook prerouting priority -10; policy accept;\n        ip6 nexthdr udp meta length > 1280 counter comment \"v6_over_1280\"\n    }\n    chain output {\n        type filter hook output priority -10; policy accept;\n        icmpv6 type packet-too-big counter comment \"v6_ptb\"\n    }\n}\n";
    install_nft_table(&site_a.router, v6_watch).await?;
    // site_a's prerouting counter sees only what dev_a sends: an oversized packet towards
    // dev_a is dropped on site_a's narrow link before any hook. Count what the relay device
    // emits where it leaves the dc, before any narrow hop.
    let relay_ip = webrtc_v6.ip();
    let relay_watch = format!(
        "table ip6 relay1280_watch {{\n    chain forward {{\n        type filter hook forward priority -10; policy accept;\n        ip6 saddr {relay_ip} meta l4proto udp meta length > 1280 counter comment \"relay_over_1280\"\n    }}\n}}\n"
    );
    install_nft_table(&world.dc, &relay_watch).await?;

    // Positive control: open site_a's stateful IPv6 firewall from dev_a to relay.dev (the
    // exact path WebRTC traverses), verify a 1000 B reply arrives, then verify a 1250 B UDP
    // payload (1298 B IPv6 > 1280 B MTU) is dropped by site_a.router with ICMPv6 Packet Too Big.
    let probe_a = bind_udp_in_device(&dev_a, true)?;
    let probe_relay = bind_udp_in_device(&relay.dev, true)?;
    let addr_relay = probe_relay.local_addr()?;
    probe_a.send_to(b"open", addr_relay).await?;
    let mut probe_buf = [0u8; 2048];
    let (_, from_a) =
        tokio::time::timeout(WEBRTC_IO_TIMEOUT, probe_relay.recv_from(&mut probe_buf))
            .await
            .map_err(|_| anyhow!("IPv6 probe open timed out"))??;

    let fits = vec![0x42; 1000];
    probe_relay.send_to(&fits, from_a).await?;
    let (n, _) = tokio::time::timeout(WEBRTC_IO_TIMEOUT, probe_a.recv_from(&mut probe_buf))
        .await
        .map_err(|_| anyhow!("IPv6 1000 B positive-control reply timed out"))??;
    assert_eq!(n, fits.len());

    // Positive control for the relay-side counter: an oversized datagram from the relay
    // device must be counted where it leaves the dc, whatever happens to it later.
    let relay_oversized = vec![0x6b; 1250];
    let _ = probe_relay.send_to(&relay_oversized, from_a).await;
    let relay_over_after_probe =
        nft_counter_packets(&world.dc, "ip6", "relay1280_watch", "relay_over_1280").await?;
    assert!(
        relay_over_after_probe >= 1,
        "positive control failed: expected relay_over_1280 to count the relay's 1298 B probe, got {relay_over_after_probe}"
    );

    let oversized = vec![0x5a; 1250];
    let _ = probe_a.send_to(&oversized, addr_relay).await;
    let delivered = tokio::time::timeout(
        Duration::from_millis(400),
        probe_relay.recv_from(&mut probe_buf),
    )
    .await;
    assert!(
        delivered.is_err(),
        "positive control failed: 1298 B IPv6 UDP packet crossed a 1280 B MTU router"
    );
    let ptb = nft_counter_packets(&site_a.router, "ip6", "mtu1280_watch", "v6_ptb").await?;
    assert!(
        ptb >= 1,
        "positive control failed: expected ICMPv6 Packet Too Big from 1280 B router, got {ptb}"
    );
    let over_after_probe =
        nft_counter_packets(&site_a.router, "ip6", "mtu1280_watch", "v6_over_1280").await?;
    assert!(
        over_after_probe >= 1,
        "positive control failed: expected v6_over_1280 prerouting counter to see the 1298 B probe, got {over_after_probe}"
    );

    let mut client = WebRtcClient::connect(&dev_a, webrtc_v6, WEBRTC_HANDSHAKE_TIMEOUT).await?;
    let udp_peer = bind_cover_udp_in_device(&dev_b, true)?;
    let (browser_id, udp_id) = (NodeId([0x63; 48]), NodeId([0x64; 48]));

    client.bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT).await?;
    let to_browser = udp_bind(&udp_peer, udp_v6, &udp_id, &browser_id, WEBRTC_IO_TIMEOUT)
        .await?
        .candidates[0]
        .circuit_id;
    let to_udp = client
        .bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT)
        .await?
        .candidates[0]
        .circuit_id;

    // Small control/ready record works over IPv6 MTU 1280.
    let ready = make_ready_record();
    exchange_webrtc_udp(
        &mut client,
        &udp_peer,
        udp_v6,
        to_udp,
        to_browser,
        &ready,
        WEBRTC_IO_TIMEOUT,
    )
    .await?;

    // Full-size 1200 B UDP_CAP mesh datagram over the verified 1280 B IPv6 MTU path:
    // assert bidirectional delivery with zero IPv6 packets exceeding 1280 B.
    let full = make_sized_record(WEBRTC_FORWARD_MAX_INNER, 2);
    assert_eq!(full.len(), WEBRTC_FORWARD_MAX_INNER);
    let (raw_at_udp, raw_at_webrtc) = exchange_webrtc_udp(
        &mut client,
        &udp_peer,
        udp_v6,
        to_udp,
        to_browser,
        &full,
        WEBRTC_IO_TIMEOUT,
    )
    .await?;
    assert_eq!(raw_at_udp.len(), UDP_CAP);
    assert_eq!(raw_at_webrtc.len(), UDP_CAP);

    let over_after_webrtc =
        nft_counter_packets(&site_a.router, "ip6", "mtu1280_watch", "v6_over_1280").await?;
    assert_eq!(
        over_after_webrtc,
        over_after_probe,
        "the WebRTC client emitted {} IPv6 packet(s) larger than 1280 B (before={over_after_probe}, after={over_after_webrtc})",
        over_after_webrtc.saturating_sub(over_after_probe)
    );
    let relay_over_after_webrtc =
        nft_counter_packets(&world.dc, "ip6", "relay1280_watch", "relay_over_1280").await?;
    assert_eq!(
        relay_over_after_webrtc,
        relay_over_after_probe,
        "the relay emitted {} IPv6 UDP packet(s) larger than 1280 B (before={relay_over_after_probe}, after={relay_over_after_webrtc})",
        relay_over_after_webrtc.saturating_sub(relay_over_after_probe)
    );
    client.close_gracefully().await;
    relay.check_health().await?;
    Ok(())
}

/// Inspect `router`'s kernel conntrack table for the NAT-mapped external port of a UDP flow
/// from `(local_ip, local_port)` to `dport`.
fn nat_external_port(
    router: &Router,
    local_ip: Ipv4Addr,
    local_port: u16,
    dport: u16,
) -> Result<u16> {
    let src_tok = format!("src={local_ip}");
    let sport_tok = format!("sport={local_port}");
    let dport_tok = format!("dport={dport}");
    let output = router.run_sync(move || {
        let out = Command::new("conntrack")
            .args(["-L", "-p", "udp", "--dport", &dport.to_string()])
            .output()?;
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    })?;
    for line in output.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.contains(&src_tok.as_str())
            && tokens.contains(&sport_tok.as_str())
            && tokens.contains(&dport_tok.as_str())
        {
            let mut dports = tokens.iter().filter_map(|t| t.strip_prefix("dport="));
            let _orig = dports.next();
            if let Some(reply_dport) = dports.next() {
                return Ok(reply_dport.parse()?);
            }
        }
    }
    bail!("no conntrack entry for {local_ip}:{local_port} -> dport {dport}; table:\n{output}");
}

#[tokio::test(flavor = "current_thread")]
async fn webrtc_nat_rebinding_drops_pinned_port_and_recovers_on_reconnect() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("webrtc_nat_rebind").await?;
    let relay = world
        .add_webrtc_relay("webrtc-relay", RELAY_UDP, RELAY_TCP, RELAY_WEBRTC, &[])
        .await?;
    let webrtc_addr = relay.webrtc()?;
    let udp_addr = relay.udp();
    let relay_ip = relay.dev.ip().ok_or_else(|| anyhow!("relay has no IPv4"))?;

    // Hard NAT assigns random external ports, so flushing conntrack rebinds the client's
    // external port on the next outbound packet.
    let site_a = world.add_site("site-rebind-a", Kind::Hard).await?;
    let site_b = world.add_site("site-rebind-b", Kind::Easy).await?;
    let dev_a = site_a.add_peer(&world, "webrtc-a").await?;
    let dev_b = site_b.add_peer(&world, "peer-b").await?;
    let lan_ip_a = dev_a.ip().ok_or_else(|| anyhow!("dev_a has no IPv4"))?;

    let mut client = WebRtcClient::connect(&dev_a, webrtc_addr, WEBRTC_HANDSHAKE_TIMEOUT).await?;
    let udp_peer = bind_cover_udp_in_device(&dev_b, false)?;
    let (browser_id, udp_id) = (NodeId([0x71; 48]), NodeId([0x72; 48]));

    let before_peers = client.bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT).await?;
    let wan_ip_a = match before_peers.self_addr.ip() {
        IpAddr::V4(v4) => v4,
        other => bail!("expected IPv4 WAN address for site_a, got {other}"),
    };
    let before_ext_port = nat_external_port(
        &site_a.router,
        lan_ip_a,
        client.local_addr().port(),
        webrtc_addr.port(),
    )?;
    assert_eq!(
        before_ext_port,
        before_peers.self_addr.port(),
        "conntrack external port should match relay-observed WebRTC port before flush"
    );

    // Surgical counter on world.dc matching ONLY packets from site_a's WAN IP with a NEW
    // source port (!= before_ext_port) heading to the relay's WebRTC port.
    let rebind_watch = format!(
        "table ip rebind_watch {{\n    chain forward {{\n        type filter hook forward priority -10; policy accept;\n        ip saddr {wan_ip_a} ip daddr {relay_ip} udp sport != {before_ext_port} udp dport {} counter comment \"rebound_to_relay\"\n    }}\n}}\n",
        webrtc_addr.port(),
    );
    install_nft_table(&world.dc, &rebind_watch).await?;

    let to_browser = udp_bind(&udp_peer, udp_addr, &udp_id, &browser_id, WEBRTC_IO_TIMEOUT)
        .await?
        .candidates[0]
        .circuit_id;
    let to_udp = client
        .bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT)
        .await?
        .candidates[0]
        .circuit_id;

    let before_rec = make_sized_record(600, 1);
    exchange_webrtc_udp(
        &mut client,
        &udp_peer,
        udp_addr,
        to_udp,
        to_browser,
        &before_rec,
        WEBRTC_IO_TIMEOUT,
    )
    .await?;

    // Flush NAT conntrack on site_a: the old DTLS session's SAME local socket now gets
    // a new external UDP port, which reaches world.dc but is dropped by the relay's
    // pinned-address guard.
    assert_eq!(
        nft_counter_packets(&world.dc, "ip", "rebind_watch", "rebound_to_relay").await?,
        0,
        "unexpected rebound-port packets before NAT flush"
    );
    site_a.router.flush_nat_state().await?;
    let stale_rec = make_sized_record(600, 2);
    client.send_forward(&to_udp, &stale_rec).await?;
    client.drive(Duration::from_millis(200)).await?;

    let rebound_ext_port = nat_external_port(
        &site_a.router,
        lan_ip_a,
        client.local_addr().port(),
        webrtc_addr.port(),
    )?;
    assert_ne!(
        rebound_ext_port, before_ext_port,
        "conntrack flush did not rebind the existing socket's external port ({before_ext_port})"
    );
    let rebound_seen =
        nft_counter_packets(&world.dc, "ip", "rebind_watch", "rebound_to_relay").await?;
    assert!(
        rebound_seen >= 1,
        "stale post-flush DTLS packet from rebound port {rebound_ext_port} did not reach world.dc"
    );

    let stale_result = udp_recv_forward(&udp_peer, Duration::from_secs(2)).await;
    assert!(
        stale_result.is_err(),
        "relay forwarded a datagram from a rebound port on a pinned WebRTC session"
    );

    // Opening a fresh WebRTC connection from the same device succeeds immediately and
    // resumes bidirectional forwarding.
    let mut fresh = WebRtcClient::connect(&dev_a, webrtc_addr, WEBRTC_HANDSHAKE_TIMEOUT).await?;
    fresh.bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT).await?;
    let new_to_browser = udp_bind(&udp_peer, udp_addr, &udp_id, &browser_id, WEBRTC_IO_TIMEOUT)
        .await?
        .candidates
        .iter()
        .find(|c| c.circuit_id != to_browser)
        .map(|c| c.circuit_id)
        .unwrap_or(to_browser);
    let new_to_udp = fresh
        .bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT)
        .await?
        .candidates[0]
        .circuit_id;

    let recovered = make_sized_record(WEBRTC_FORWARD_MAX_INNER, 3);
    assert_eq!(recovered.len(), WEBRTC_FORWARD_MAX_INNER);
    exchange_webrtc_udp(
        &mut fresh,
        &udp_peer,
        udp_addr,
        new_to_udp,
        new_to_browser,
        &recovered,
        WEBRTC_IO_TIMEOUT,
    )
    .await?;
    fresh.close_gracefully().await;
    relay.check_health().await?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn webrtc_udp_blocked_fails_while_tcp_control_succeeds() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("webrtc_udp_blocked").await?;
    let relay = world
        .add_webrtc_relay("webrtc-relay", RELAY_UDP, RELAY_TCP, RELAY_WEBRTC, &[])
        .await?;
    let webrtc_addr = relay.webrtc()?;

    let blocked_site = world.add_site("site-blocked", Kind::UdpBlocked).await?;
    let dev = blocked_site.add_peer(&world, "webrtc-blocked").await?;

    // Positive control: the same relay is reachable over TCP 443 through the corporate firewall.
    let mut tcp_ctrl = connect_tcp_in_device(&dev, relay.tcp(), WEBRTC_IO_TIMEOUT).await?;
    let (ctrl_a, ctrl_b) = (NodeId([0x7a; 48]), NodeId([0x7b; 48]));
    tcp_bind(&mut tcp_ctrl, &ctrl_a, &ctrl_b, WEBRTC_IO_TIMEOUT).await?;

    let err = WebRtcClient::connect(&dev, webrtc_addr, WEBRTC_BLOCKED_TIMEOUT)
        .await
        .err()
        .ok_or_else(|| anyhow!("WebRTC over UDP must fail behind UdpBlocked"))?;
    assert!(
        err.to_string().contains("timed out"),
        "expected timeout behind UdpBlocked, got: {err}"
    );
    relay.check_health().await?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn webrtc_passes_plaintext_mesh_opener_dpi_filter() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("webrtc_opener_dpi").await?;
    let relay = world
        .add_webrtc_relay("webrtc-relay", RELAY_UDP, RELAY_TCP, RELAY_WEBRTC, &[])
        .await?;
    let webrtc_addr = relay.webrtc()?;
    let udp_addr = relay.udp();

    let site_a = world.add_site("site-dpi-a", Kind::Easy).await?;
    let site_b = world.add_site("site-dpi-b", Kind::Easy).await?;
    let dev_a = site_a.add_peer(&world, "client-a").await?;
    let dev_b = site_b.add_peer(&world, "peer-b").await?;

    let dpi = DpiHandle::install(
        &site_a.router,
        DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1).with_opener_filter(
            OpenerFilterPolicy {
                drop_udp_hello: true,
                drop_direct_probe: true,
                drop_tcp_hello: false,
                outbound_only: true,
                sliding_timeout: None,
            },
        ),
    )
    .await?;

    // Positive control: plaintext UDP relay HELLO from dev_a is blocked by the border DPI.
    let plain_udp = bind_cover_udp_in_device(&dev_a, false)?;
    let (browser_id, udp_id) = (NodeId([0x81; 48]), NodeId([0x82; 48]));
    let plain_res = udp_bind(
        &plain_udp,
        udp_addr,
        &browser_id,
        &udp_id,
        Duration::from_secs(2),
    )
    .await;
    assert!(
        plain_res.is_err(),
        "plaintext UDP HELLO should have been dropped by border opener DPI"
    );

    // WebRTC wraps relay HELLO/BIND inside DTLS, so it passes the plaintext opener DPI.
    let mut client = WebRtcClient::connect(&dev_a, webrtc_addr, WEBRTC_HANDSHAKE_TIMEOUT).await?;
    let peer_udp = bind_cover_udp_in_device(&dev_b, false)?;
    client.bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT).await?;
    let to_browser = udp_bind(&peer_udp, udp_addr, &udp_id, &browser_id, WEBRTC_IO_TIMEOUT)
        .await?
        .candidates[0]
        .circuit_id;
    let to_udp = client
        .bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT)
        .await?
        .candidates[0]
        .circuit_id;

    let full = make_sized_record(WEBRTC_FORWARD_MAX_INNER, 1);
    exchange_webrtc_udp(
        &mut client,
        &peer_udp,
        udp_addr,
        to_udp,
        to_browser,
        &full,
        WEBRTC_IO_TIMEOUT,
    )
    .await?;

    let stats = dpi.stats();
    assert!(
        stats.opener_blocked >= 1,
        "expected opener DPI to block at least one plaintext HELLO, got {stats:?}"
    );
    client.close_gracefully().await;
    dpi.stop().await?;
    relay.check_health().await?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn webrtc_flow_budget_recovers_on_rebind_and_second_relay() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("webrtc_flow_budget").await?;
    let relay_a = world
        .add_webrtc_relay("webrtc-relay-a", RELAY_UDP, RELAY_TCP, RELAY_WEBRTC, &[])
        .await?;
    let relay_b = world
        .add_webrtc_relay("webrtc-relay-b", RELAY_UDP, RELAY_TCP, RELAY_WEBRTC, &[])
        .await?;
    let relay_a_ip = relay_a
        .dev
        .ip()
        .ok_or_else(|| anyhow!("relay_a has no IPv4"))?;

    let site_a = world.add_site("site-budget-a", Kind::Easy).await?;
    let site_b = world.add_site("site-budget-b", Kind::Easy).await?;
    let dev_a = site_a.add_peer(&world, "client-a").await?;
    let dev_b = site_b.add_peer(&world, "peer-b").await?;

    // Per-flow UDP packet budget scoped only to relay_a's IP (24 total packets per 5-tuple).
    let dpi = DpiHandle::install(
        &site_a.router,
        DpiPolicy::for_host(relay_a_ip).with_flow_budget(FlowBudgetPolicy {
            max_reply_bytes: None,
            max_total_packets: Some(24),
            apply_tcp: false,
            apply_udp: true,
            exempt_sni: Vec::new(),
        }),
    )
    .await?;

    let peer_udp = bind_cover_udp_in_device(&dev_b, false)?;
    let (browser_id, udp_id) = (NodeId([0x91; 48]), NodeId([0x92; 48]));

    // 1. Open WebRTC to relay_a and send packets until the 24-packet flow budget freezes it.
    let mut budgeted =
        WebRtcClient::connect(&dev_a, relay_a.webrtc()?, WEBRTC_HANDSHAKE_TIMEOUT).await?;
    budgeted
        .bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT)
        .await?;
    let to_browser = udp_bind(
        &peer_udp,
        relay_a.udp(),
        &udp_id,
        &browser_id,
        WEBRTC_IO_TIMEOUT,
    )
    .await?
    .candidates[0]
        .circuit_id;
    let to_udp = budgeted
        .bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT)
        .await?
        .candidates[0]
        .circuit_id;

    let mut frozen = false;
    for n in 1..=30u64 {
        let rec = make_sized_record(400, n);
        if exchange_webrtc_udp(
            &mut budgeted,
            &peer_udp,
            relay_a.udp(),
            to_udp,
            to_browser,
            &rec,
            Duration::from_millis(600),
        )
        .await
        .is_err()
        {
            frozen = true;
            break;
        }
    }
    assert!(
        frozen,
        "expected 24-packet UDP flow budget to freeze relay_a flow"
    );
    let budget_stats = dpi.stats();
    assert!(
        budget_stats.budget_blocked >= 1,
        "expected flow-budget DPI rule to trigger, got {budget_stats:?}"
    );

    // 2. Rebinding a fresh UDP source port (new 5-tuple) to relay_a recovers immediately.
    let mut rebound =
        WebRtcClient::connect(&dev_a, relay_a.webrtc()?, WEBRTC_HANDSHAKE_TIMEOUT).await?;
    assert_ne!(rebound.local_addr(), budgeted.local_addr());
    let peers = rebound
        .bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT)
        .await?;
    assert!(!peers.candidates.is_empty());
    rebound.close_gracefully().await;

    // 3. Failing over to clean relay_b sustains > 30 packets uninterrupted.
    let mut clean =
        WebRtcClient::connect(&dev_a, relay_b.webrtc()?, WEBRTC_HANDSHAKE_TIMEOUT).await?;
    clean.bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT).await?;
    let to_b_clean = udp_bind(
        &peer_udp,
        relay_b.udp(),
        &udp_id,
        &browser_id,
        WEBRTC_IO_TIMEOUT,
    )
    .await?
    .candidates[0]
        .circuit_id;
    let to_u_clean = clean
        .bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT)
        .await?
        .candidates[0]
        .circuit_id;
    for n in 1..=20u64 {
        let rec = make_sized_record(600, n);
        exchange_webrtc_udp(
            &mut clean,
            &peer_udp,
            relay_b.udp(),
            to_u_clean,
            to_b_clean,
            &rec,
            WEBRTC_IO_TIMEOUT,
        )
        .await?;
    }
    clean.close_gracefully().await;
    dpi.stop().await?;
    relay_a.check_health().await?;
    relay_b.check_health().await?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn webrtc_on_udp_443_blocked_by_quic_only_443_dpi_falls_back_to_alt_port() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("webrtc_quic_only_443").await?;
    let relay_443 = world
        .add_webrtc_relay("webrtc-443", RELAY_UDP, RELAY_TCP, RELAY_UDP_443, &[])
        .await?;
    let relay_alt = world
        .add_webrtc_relay("webrtc-alt", RELAY_UDP, RELAY_TCP, RELAY_WEBRTC, &[])
        .await?;

    let site_a = world.add_site("site-quic-a", Kind::Easy).await?;
    let site_b = world.add_site("site-quic-b", Kind::Easy).await?;
    let dev_a = site_a.add_peer(&world, "client-a").await?;
    let dev_b = site_b.add_peer(&world, "peer-b").await?;

    let dpi = DpiHandle::install(
        &site_a.router,
        DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1).with_quic_only_443(2, Vec::new()),
    )
    .await?;

    // WebRTC (STUN + DTLS, not RFC 9001 QUIC v1) on UDP 443 is dropped after 2 grace packets.
    let blocked_err = WebRtcClient::connect(&dev_a, relay_443.webrtc()?, WEBRTC_BLOCKED_TIMEOUT)
        .await
        .err()
        .ok_or_else(|| anyhow!("WebRTC on UDP 443 should be rejected by QUIC-only-443 DPI"))?;
    assert!(
        blocked_err.to_string().contains("timed out"),
        "expected QUIC-only-443 drop timeout, got: {blocked_err}"
    );
    let quic_stats = dpi.stats();
    assert!(
        quic_stats.quic_rejected >= 1 && quic_stats.packets_dropped >= 1,
        "expected QUIC-only-443 DPI to reject and drop WebRTC on UDP 443, got {quic_stats:?}"
    );

    // WebRTC on default port 47621 passes the UDP-443-only QUIC filter.
    let mut client =
        WebRtcClient::connect(&dev_a, relay_alt.webrtc()?, WEBRTC_HANDSHAKE_TIMEOUT).await?;
    let peer_udp = bind_cover_udp_in_device(&dev_b, false)?;
    let (browser_id, udp_id) = (NodeId([0xa1; 48]), NodeId([0xa2; 48]));
    client.bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT).await?;
    let to_browser = udp_bind(
        &peer_udp,
        relay_alt.udp(),
        &udp_id,
        &browser_id,
        WEBRTC_IO_TIMEOUT,
    )
    .await?
    .candidates[0]
        .circuit_id;
    let to_udp = client
        .bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT)
        .await?
        .candidates[0]
        .circuit_id;

    let full = make_sized_record(WEBRTC_FORWARD_MAX_INNER, 1);
    exchange_webrtc_udp(
        &mut client,
        &peer_udp,
        relay_alt.udp(),
        to_udp,
        to_browser,
        &full,
        WEBRTC_IO_TIMEOUT,
    )
    .await?;

    client.close_gracefully().await;
    dpi.stop().await?;
    relay_443.check_health().await?;
    relay_alt.check_health().await?;
    Ok(())
}

/// Return the latest `webrtc_conns=<n>` value logged by `mesh-relay stats:`, if any.
fn latest_webrtc_conns(output: &str) -> Option<u64> {
    output.lines().rev().find_map(|line| {
        if !line.contains("mesh-relay stats:") {
            return None;
        }
        line.split_whitespace()
            .find_map(|tok| tok.strip_prefix("webrtc_conns="))
            .and_then(|v| v.parse().ok())
    })
}

#[tokio::test(flavor = "current_thread")]
async fn webrtc_roam_to_another_network_recovers_on_reconnect() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("webrtc_roam").await?;
    let relay = world
        .add_webrtc_relay(
            "webrtc-relay",
            RELAY_UDP,
            RELAY_TCP,
            RELAY_WEBRTC,
            &["--stats-interval-secs", "1"],
        )
        .await?;
    let webrtc_addr = relay.webrtc()?;
    let udp_addr = relay.udp();

    let site_a1 = world.add_site("site-roam-a1", Kind::Easy).await?;
    let site_a2 = world.add_site("site-roam-a2", Kind::Easy).await?;
    let site_b = world.add_site("site-roam-b", Kind::Easy).await?;
    let dev_a = site_a1.add_peer(&world, "webrtc-a").await?;
    let dev_b = site_b.add_peer(&world, "peer-b").await?;

    let wan_ip_a1 = site_a1
        .router
        .uplink_ip()
        .ok_or_else(|| anyhow!("site-roam-a1 has no uplink IPv4"))?;
    let wan_ip_a2 = site_a2
        .router
        .uplink_ip()
        .ok_or_else(|| anyhow!("site-roam-a2 has no uplink IPv4"))?;
    assert_ne!(
        wan_ip_a1, wan_ip_a2,
        "roam sites must have distinct uplinks"
    );

    let mut client = WebRtcClient::connect(&dev_a, webrtc_addr, WEBRTC_HANDSHAKE_TIMEOUT).await?;
    let udp_peer = bind_cover_udp_in_device(&dev_b, false)?;
    let (browser_id, udp_id) = (NodeId([0xb1; 48]), NodeId([0xb2; 48]));

    let before_peers = client.bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT).await?;
    assert_eq!(
        before_peers.self_addr.ip(),
        IpAddr::V4(wan_ip_a1),
        "expected relay to report site-roam-a1 uplink IP before roam"
    );
    let to_browser = udp_bind(&udp_peer, udp_addr, &udp_id, &browser_id, WEBRTC_IO_TIMEOUT)
        .await?
        .candidates
        .first()
        .ok_or_else(|| anyhow!("UDP peer did not see WebRTC candidate before roam"))?
        .circuit_id;
    let to_udp = client
        .bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT)
        .await?
        .candidates
        .first()
        .ok_or_else(|| anyhow!("WebRTC client did not see UDP candidate before roam"))?
        .circuit_id;

    let before_rec = make_sized_record(600, 1);
    exchange_webrtc_udp(
        &mut client,
        &udp_peer,
        udp_addr,
        to_udp,
        to_browser,
        &before_rec,
        WEBRTC_IO_TIMEOUT,
    )
    .await?;

    // Replug the client's interface to a second Easy-NAT site (simulating a Wi-Fi -> cellular roam).
    let iface_a = dev_a
        .default_iface()
        .ok_or_else(|| anyhow!("dev_a has no default iface"))?;
    iface_a.replug(site_a2.router.id()).await?;
    let roamed_at = Instant::now();

    // Sends on the old connection must get no answer within WEBRTC_BLOCKED_TIMEOUT.
    let stale_rec = make_sized_record(600, 2);
    let _ = client.send_forward(&to_udp, &stale_rec).await;
    let _ = client.drive(Duration::from_millis(100)).await;
    let stale_result = udp_recv_forward(&udp_peer, WEBRTC_BLOCKED_TIMEOUT).await;
    assert!(
        stale_result.is_err(),
        "relay forwarded a datagram from the old WebRTC connection after roaming to site-roam-a2"
    );
    drop(client);

    // Open a new WebRTC connection from the new network, bind with the same node ID,
    // and verify the relay reports site-roam-a2's uplink IP.
    let mut fresh = WebRtcClient::connect(&dev_a, webrtc_addr, WEBRTC_HANDSHAKE_TIMEOUT).await?;
    let after_peers = fresh.bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT).await?;
    assert_eq!(
        after_peers.self_addr.ip(),
        IpAddr::V4(wan_ip_a2),
        "expected relay to report site-roam-a2 uplink IP after roam"
    );
    let new_to_browser = udp_bind(&udp_peer, udp_addr, &udp_id, &browser_id, WEBRTC_IO_TIMEOUT)
        .await?
        .candidates
        .iter()
        .find(|c| c.circuit_id != to_browser)
        .map(|c| c.circuit_id)
        .unwrap_or(to_browser);
    let new_to_udp = fresh
        .bind(&browser_id, &udp_id, WEBRTC_IO_TIMEOUT)
        .await?
        .candidates
        .first()
        .ok_or_else(|| anyhow!("reconnected WebRTC client did not see UDP candidate"))?
        .circuit_id;

    let after_rec = make_sized_record(WEBRTC_FORWARD_MAX_INNER, 3);
    assert_eq!(after_rec.len(), WEBRTC_FORWARD_MAX_INNER);
    exchange_webrtc_udp(
        &mut fresh,
        &udp_peer,
        udp_addr,
        new_to_udp,
        new_to_browser,
        &after_rec,
        WEBRTC_IO_TIMEOUT,
    )
    .await?;

    // Confirm the relay actually holds both the stale old connection and the new one
    // before waiting for the stale one to age out, so a pre-reconnect stats line
    // (webrtc_conns=1) cannot satisfy the assertion below.
    let both_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        fresh.drive(Duration::from_millis(200)).await?;
        if latest_webrtc_conns(&relay.output()) == Some(2) {
            break;
        }
        if Instant::now() >= both_deadline {
            bail!(
                "expected relay webrtc_conns to reach 2 after reconnect (latest={:?})\n{}",
                latest_webrtc_conns(&relay.output()),
                relay.output()
            );
        }
    }

    // Open WebRTC connections are aged out by str0m's ice-lite agent after
    // RECENT_BINDING_REQUEST (15 s) without STUN checks, polled on a 3 s idle
    // timer (+ 2 s margin for stats logging at 1 s intervals).
    let stale_conn_deadline = roamed_at + Duration::from_secs(15 + 3 + 2);
    loop {
        fresh.drive(Duration::from_millis(200)).await?;
        if latest_webrtc_conns(&relay.output()) == Some(1) {
            break;
        }
        if Instant::now() >= stale_conn_deadline {
            bail!(
                "relay webrtc_conns did not return to 1 within 20 s after roam (latest={:?})\n{}",
                latest_webrtc_conns(&relay.output()),
                relay.output()
            );
        }
    }
    eprintln!(
        "webrtc_roam: relay webrtc_conns returned to 1 in {:?}",
        roamed_at.elapsed()
    );

    fresh.close_gracefully().await;
    relay.check_health().await?;
    Ok(())
}
