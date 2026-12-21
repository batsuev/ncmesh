#![cfg(target_os = "linux")]

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use mesh_netlab::dpi::{DpiHandle, DpiPolicy, FlowBudgetPolicy, IpBanMode, OpenerFilterPolicy};
use mesh_netlab::fault::install_udp_block;
use mesh_netlab::webrtc_client::connect_tcp_in_device;
use mesh_netlab::{
    Checks, DPI_CONNECT_FAIL_LIMIT, Kind, Node, NodeArgs, Pair, PairOpts, Path, Plan,
    RECOVERY_DEFAULT, RELAY_DELAY_MS, RELAY_RETURN, RELAY_TCP, RELAY_TCP_ALT, RELAY_UDP,
    RELAY_UDP_443, SECOND, SETTLE_WINDOW, STEADY_MIN_RATIO, SiteOpts, Transport, World,
    watch_health,
};
use patchbay::LinkDirection;

const REMOTE_DC_NET: (Ipv4Addr, u8) = (Ipv4Addr::new(192, 0, 2, 0), 24);
const SLOW_LOCAL_DC_MS: u32 = 60;

#[ctor::ctor(unsafe)]
fn init() {
    mesh_netlab::init();
}

fn fast_relay_only(udp: Vec<SocketAddr>, tcp: Vec<SocketAddr>) -> PairOpts {
    PairOpts {
        relays_a: Some(udp.clone()),
        tcp_relays_a: Some(tcp.clone()),
        relays_b: Some(udp),
        tcp_relays_b: Some(tcp),
        fast_keepalive: true,
        no_direct_upgrade: true,
        ..Default::default()
    }
}

/// Starts a pair with explicit relays and a bounded wait for the first bidirectional messages,
/// used by acceptance tests that are expected to time out when blocked.
async fn try_connect_pair_within(
    plan: &Plan,
    udp: Vec<SocketAddr>,
    tcp: Vec<SocketAddr>,
    fast_keepalive: bool,
    timeout: Duration,
) -> Result<(Node, Node)> {
    let dir_a = tempfile::tempdir()?;
    let dir_b = tempfile::tempdir()?;
    let node_a = Node::start(
        &plan.dev_a,
        dir_a.path(),
        NodeArgs {
            name: "peer-a".to_string(),
            relays: udp.clone(),
            tcp_relays: tcp.clone(),
            print_address: true,
            fast_keepalive,
            no_direct_upgrade: true,
            message: "from-a".to_string(),
            ..Default::default()
        },
    )
    .await?
    .with_owned_state(dir_a);
    let uri = node_a.private_address().await?;
    let node_b = Node::start(
        &plan.dev_b,
        dir_b.path(),
        NodeArgs {
            name: "peer-b".to_string(),
            relays: udp,
            tcp_relays: tcp,
            connect: Some(uri),
            fast_keepalive,
            no_direct_upgrade: true,
            message: "from-b".to_string(),
            ..Default::default()
        },
    )
    .await?
    .with_owned_state(dir_b);

    let deadline = Instant::now() + timeout;
    loop {
        if node_a.message_count("from-b") >= 1 && node_b.message_count("from-a") >= 1 {
            return Ok((node_a, node_b));
        }
        node_a.check_health().await?;
        node_b.check_health().await?;
        if Instant::now() >= deadline {
            bail!(
                "pair did not exchange messages within {timeout:?}\n--- peer-a ---\n{}\n--- peer-b ---\n{}",
                node_a.output(),
                node_b.output()
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn finish_with_dpi(pair: Pair, checks: Checks, dpi: DpiHandle) -> Result<()> {
    dpi.stop().await?;
    pair.finish(checks).await
}

// ============================================================================
// 1. non_tls_443: Real TLS ClientHello + SNI inspection on TCP 443
// ============================================================================

#[tokio::test(flavor = "current_thread")]
async fn non_tls_443_rejects_no_tcp_relay_next_to_an_alt_port() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    // Use Hard NAT + explicit UDP block (instead of Kind::UdpBlocked / Corporate firewall,
    // which only opens TCP 80/443) so non-443 TCP port 8443 is reachable.
    let plan = Plan::new(
        "non_tls_443_rejects_no_tcp_relay_next_to_an_alt_port",
        Kind::Hard,
        Kind::Hard,
    )
    .await?;
    install_udp_block(&plan.site_a.router).await?;
    install_udp_block(&plan.site_b.router).await?;
    let alt = plan
        .world
        .add_relay_with_ports(
            "alt-tcp",
            None,
            LinkDirection::Both,
            RELAY_UDP,
            RELAY_TCP_ALT,
            &[],
        )
        .await?;
    let policy =
        DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1).with_non_tls_443(vec![], false);
    let dpi = DpiHandle::install(&plan.world.dc, policy).await?;

    let main_tcp = plan.world.relay.tcp();
    let tcp_relays = vec![main_tcp, alt.tcp()];
    let pair = plan.connect(fast_relay_only(vec![], tcp_relays)).await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::RelayTcp, Path::RelayTcp)
        .await?;
    // A peer opens TCP with a TLS 1.3 ClientHello, so the rule has nothing
    // to reject and either relay will do.
    let offered = [
        Transport::RelayedTcp(main_tcp),
        Transport::RelayedTcp(alt.tcp()),
    ];
    for node in [&pair.a, &pair.b] {
        let seen = node.transports();
        checks.require(
            seen.last().is_some_and(|last| offered.contains(last)),
            || {
                format!(
                    "{} did not settle on an offered TCP relay: {seen:?}",
                    node.dev.name()
                )
            },
        );
    }
    let stats = dpi.stats();
    checks.require(stats.tls_valid >= 1 && stats.tls_rejected == 0, || {
        format!("expected non_tls_443 DPI to accept every TCP 443 flow, stats={stats:?}")
    });
    checks.check("alt relay", alt.check_health().await);
    finish_with_dpi(pair, checks, dpi).await
}

#[tokio::test(flavor = "current_thread")]
async fn tcp_relay_on_443_under_non_tls_rule() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new(
        "tcp_relay_on_443_under_non_tls_rule",
        Kind::UdpBlocked,
        Kind::UdpBlocked,
    )
    .await?;
    let policy =
        DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1).with_non_tls_443(vec![], false);
    let dpi = DpiHandle::install(&plan.world.dc, policy).await?;

    let res = try_connect_pair_within(
        &plan,
        vec![],
        vec![plan.world.relay.tcp()],
        true,
        DPI_CONNECT_FAIL_LIMIT,
    )
    .await;
    let stats = dpi.stop().await?;
    let (node_a, node_b) = res.map_err(|err| {
        anyhow!(
            "{err}\ndpi stats: packets_seen={}, tls_valid={}, tls_rejected={}, packets_dropped={}",
            stats.packets_seen,
            stats.tls_valid,
            stats.tls_rejected,
            stats.packets_dropped
        )
    })?;
    let mut checks = Checks::new();
    // Every TCP 443 flow here is the peers' own: each must pass as TLS. A rejected first
    // flight followed by a valid retry would mean the TLS cover is wrong.
    checks.require(stats.tls_valid >= 1 && stats.tls_rejected == 0, || {
        format!("expected non_tls_443 DPI to accept every TCP 443 flow, stats={stats:?}")
    });
    checks.check("peer-a session", node_a.assert_single_session());
    checks.check("peer-b session", node_b.assert_single_session());
    checks.check("peer-a errors", node_a.assert_no_errors());
    checks.check("peer-b errors", node_b.assert_no_errors());
    checks.finish()
}

// ============================================================================
// 2. quic_only_443: Real RFC 9001 QUIC v1 Initial decryption on UDP 443
// ============================================================================

#[tokio::test(flavor = "current_thread")]
async fn quic_only_443_keeps_udp_relay_on_443() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new(
        "quic_only_443_keeps_udp_relay_on_443",
        Kind::Hard,
        Kind::Hard,
    )
    .await?;
    let relay443 = plan
        .world
        .add_relay_with_ports(
            "relay-443",
            None,
            LinkDirection::Both,
            RELAY_UDP_443,
            RELAY_TCP,
            &[],
        )
        .await?;
    let policy =
        DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1).with_quic_only_443(3, vec![]);
    let dpi = DpiHandle::install(&plan.world.dc, policy).await?;

    let pair = plan
        .connect(fast_relay_only(vec![relay443.udp()], vec![relay443.tcp()]))
        .await?;
    let mut checks = Checks::new();
    // A peer opens each UDP flow with a QUIC v1 Initial that the rule can
    // decrypt, so both stay on UDP 443 and do not need the TCP relay.
    pair.settle_on(&mut checks, Path::Relay, Path::Relay)
        .await?;
    let want = Transport::Relayed(relay443.udp());
    for node in [&pair.a, &pair.b] {
        checks.require(node.transports().last().copied() == Some(want), || {
            format!(
                "{} did not settle on UDP 443: {:?}",
                node.dev.name(),
                node.transports()
            )
        });
    }
    let stats = dpi.stats();
    checks.require(
        stats.quic_valid >= 1 && stats.quic_rejected == 0 && stats.packets_dropped == 0,
        || format!("expected quic_only_443 DPI to accept every UDP 443 flow, stats={stats:?}"),
    );
    checks.check("relay-443 health", relay443.check_health().await);
    finish_with_dpi(pair, checks, dpi).await
}

#[tokio::test(flavor = "current_thread")]
async fn quic_only_443_rejects_no_udp_relay_next_to_an_alt_port() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new(
        "quic_only_443_rejects_no_udp_relay_next_to_an_alt_port",
        Kind::Hard,
        Kind::Hard,
    )
    .await?;
    let relay443 = plan
        .world
        .add_relay_with_ports(
            "relay-443",
            None,
            LinkDirection::Both,
            RELAY_UDP_443,
            RELAY_TCP,
            &[],
        )
        .await?;
    let policy =
        DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1).with_quic_only_443(3, vec![]);
    let dpi = DpiHandle::install(&plan.world.dc, policy).await?;

    // Offer UDP 443 (inspected) alongside default UDP 47620 (untouched). Both work.
    let alt_udp = plan.world.relay.udp();
    let udp_relays = vec![relay443.udp(), alt_udp];
    let pair = plan.connect(fast_relay_only(udp_relays, vec![])).await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Relay, Path::Relay)
        .await?;
    let offered = [
        Transport::Relayed(relay443.udp()),
        Transport::Relayed(alt_udp),
    ];
    for node in [&pair.a, &pair.b] {
        let seen = node.transports();
        checks.require(
            seen.last().is_some_and(|last| offered.contains(last)),
            || {
                format!(
                    "{} did not settle on an offered UDP relay: {seen:?}",
                    node.dev.name()
                )
            },
        );
    }
    let stats = dpi.stats();
    checks.require(
        stats.quic_valid >= 1 && stats.quic_rejected == 0 && stats.packets_dropped == 0,
        || format!("expected quic_only_443 DPI to accept every UDP 443 flow, stats={stats:?}"),
    );
    checks.check("relay-443 health", relay443.check_health().await);
    finish_with_dpi(pair, checks, dpi).await
}

#[tokio::test(flavor = "current_thread")]
async fn port_443_strict_dpi_rejects_no_relay() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new(
        "port_443_strict_dpi_rejects_no_relay",
        Kind::Hard,
        Kind::Hard,
    )
    .await?;
    let relay443 = plan
        .world
        .add_relay_with_ports(
            "relay-443",
            None,
            LinkDirection::Both,
            RELAY_UDP_443,
            RELAY_TCP,
            &[],
        )
        .await?;
    let relay_alt = plan
        .world
        .add_relay_with_ports(
            "relay-alt",
            None,
            LinkDirection::Both,
            RELAY_UDP,
            RELAY_TCP_ALT,
            &[],
        )
        .await?;
    // Both NonTls443 and QuicOnly443 active simultaneously on port 443.
    let policy = DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1)
        .with_non_tls_443(vec![], false)
        .with_quic_only_443(3, vec![]);
    let dpi = DpiHandle::install(&plan.world.dc, policy).await?;

    let pair = plan
        .connect(fast_relay_only(
            vec![relay443.udp(), relay_alt.udp()],
            vec![relay443.tcp(), relay_alt.tcp()],
        ))
        .await?;
    let mut checks = Checks::new();
    pair.hold_from(&mut checks, "on a UDP relay", SETTLE_WINDOW)
        .await;
    // UDP works on both relays, so neither peer needs a TCP relay.
    let offered = [
        Transport::Relayed(relay443.udp()),
        Transport::Relayed(relay_alt.udp()),
    ];
    for node in [&pair.a, &pair.b] {
        let seen = node.transports();
        checks.require(
            seen.last().is_some_and(|last| offered.contains(last)),
            || {
                format!(
                    "{} did not settle on an offered UDP relay: {seen:?}",
                    node.dev.name()
                )
            },
        );
    }
    let stats = dpi.stats();
    checks.require(
        stats.quic_valid >= 1 && stats.quic_rejected == 0 && stats.tls_rejected == 0,
        || format!("expected the strict 443 DPI to accept every flow, stats={stats:?}"),
    );
    checks.check("relay-443 health", relay443.check_health().await);
    checks.check("relay-alt health", relay_alt.check_health().await);
    finish_with_dpi(pair, checks, dpi).await
}

// ============================================================================
// 3. Directional IP ban & dynamic transitions
// ============================================================================

#[tokio::test(flavor = "current_thread")]
async fn banned_remote_relay_fails_over_to_local_relay() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new(
        "banned_remote_relay_fails_over_to_local_relay",
        Kind::Hard,
        Kind::Hard,
    )
    .await?;
    let local_dc = plan
        .world
        .add_local_dc("local-dc", SLOW_LOCAL_DC_MS)
        .await?;
    let local_relay = plan.world.add_relay_at("local-relay", &local_dc).await?;
    let remote_udp = plan.world.relay.udp();
    let local_udp = local_relay.udp();

    let pair = plan
        .connect(fast_relay_only(vec![remote_udp, local_udp], vec![]))
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Relay, Path::Relay)
        .await?;
    for node in [&pair.a, &pair.b] {
        checks.require(
            node.transports().last().copied() == Some(Transport::Relayed(remote_udp)),
            || {
                format!(
                    "{} did not start on faster remote relay: {:?}",
                    node.dev.name(),
                    node.transports()
                )
            },
        );
    }

    let policy = DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1)
        .with_ip_ban(REMOTE_DC_NET, IpBanMode::All);
    let dpi = DpiHandle::install(&pair.world.dc, policy).await?;
    let banned = Instant::now();
    let (res_a, res_b) = tokio::join!(
        pair.a
            .wait_transport_within(Transport::Relayed(local_udp), RECOVERY_DEFAULT),
        pair.b
            .wait_transport_within(Transport::Relayed(local_udp), RECOVERY_DEFAULT)
    );
    checks.check("peer-a fails over to local relay", res_a);
    checks.check("peer-b fails over to local relay", res_b);
    pair.observe(
        &mut checks,
        "after remote relay was one-way banned",
        banned,
        RECOVERY_DEFAULT + Duration::from_secs(5),
        0.0,
        RECOVERY_DEFAULT,
    )
    .await;
    pair.hold_from(&mut checks, "on local relay after ban", SETTLE_WINDOW)
        .await;
    pair.check_sessions(&mut checks, "session survives directional relay ban");
    let stats = dpi.stats();
    checks.require(stats.packets_dropped >= 1, || {
        format!("expected directional IP ban DPI to drop remote relay packets, stats={stats:?}")
    });
    checks.check("local relay health", local_relay.check_health().await);
    finish_with_dpi(pair, checks, dpi).await
}

#[tokio::test(flavor = "current_thread")]
async fn only_relay_banned_recovers_when_unbanned() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new(
        "only_relay_banned_recovers_when_unbanned",
        Kind::Hard,
        Kind::Hard,
    )
    .await?;
    let policy = DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1)
        .with_ip_ban(REMOTE_DC_NET, IpBanMode::All);
    let dpi = DpiHandle::install(&plan.world.dc, policy).await?;

    let dir_a = tempfile::tempdir()?;
    let dir_b = tempfile::tempdir()?;
    let node_a = Node::start(
        &plan.dev_a,
        dir_a.path(),
        NodeArgs {
            name: "peer-a".to_string(),
            relays: vec![plan.world.relay.udp()],
            tcp_relays: vec![],
            print_address: true,
            fast_keepalive: true,
            no_direct_upgrade: true,
            message: "from-a".to_string(),
            ..Default::default()
        },
    )
    .await?
    .with_owned_state(dir_a);
    let uri = node_a.private_address().await?;
    let node_b = Node::start(
        &plan.dev_b,
        dir_b.path(),
        NodeArgs {
            name: "peer-b".to_string(),
            relays: vec![plan.world.relay.udp()],
            tcp_relays: vec![],
            connect: Some(uri),
            fast_keepalive: true,
            no_direct_upgrade: true,
            message: "from-b".to_string(),
            ..Default::default()
        },
    )
    .await?
    .with_owned_state(dir_b);

    // Stay banned for 5 s: peers must not connect or panic/log errors.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let mut checks = Checks::new();
    checks.require(
        node_a.connect_count() == 0 && node_b.connect_count() == 0,
        || {
            format!(
                "peers connected despite relay ban: a={} b={}",
                node_a.connect_count(),
                node_b.connect_count()
            )
        },
    );
    checks.check("peer-a health during ban", node_a.check_health().await);
    checks.check("peer-b health during ban", node_b.check_health().await);

    let stats_banned = dpi.stats();
    checks.require(stats_banned.packets_dropped >= 1, || {
        format!("expected IP ban DPI to drop relay packets during ban, stats={stats_banned:?}")
    });

    // Remove ban: peers must connect cleanly within EXPECT_TIMEOUT.
    dpi.set_policy(DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1));
    checks.check(
        "peer-a receives from-b after unban",
        node_a.wait_message("from-b").await,
    );
    checks.check(
        "peer-b receives from-a after unban",
        node_b.wait_message("from-a").await,
    );
    let start = Instant::now();
    let end = watch_health(
        &[&node_a, &node_b],
        &[&plan.world.relay],
        &mut checks,
        start + SETTLE_WINDOW,
    )
    .await;
    for (node, text) in [(&node_a, "from-b"), (&node_b, "from-a")] {
        let flow = node.flow(text, start, end);
        checks.require(flow.count >= 30 && flow.max_gap <= SECOND, || {
            format!(
                "{} received {} {text:?} after unban, max_gap={:?}",
                node.dev.name(),
                flow.count,
                flow.max_gap
            )
        });
        checks.check("single session", node.assert_single_session());
        checks.check("no errors", node.assert_no_errors());
    }
    dpi.stop().await?;
    checks.finish()
}

#[tokio::test(flavor = "current_thread")]
async fn tcp_only_ban_does_not_disturb_udp_session() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new(
        "tcp_only_ban_does_not_disturb_udp_session",
        Kind::Hard,
        Kind::Hard,
    )
    .await?;
    let dpi = DpiHandle::install(
        &plan.world.dc,
        DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1),
    )
    .await?;

    let remote_udp = plan.world.relay.udp();
    let remote_tcp = plan.world.relay.tcp();
    // Offer the TCP relay too, so the ban below hits a relay the peers know and may hold
    // open, and settle on the UDP relay before banning TCP.
    let pair = plan
        .connect(fast_relay_only(vec![remote_udp], vec![remote_tcp]))
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Relay, Path::Relay)
        .await?;
    // Control: before the ban, the relay's TCP port answers from peer-a's network.
    connect_tcp_in_device(&pair.a.dev, remote_tcp, Duration::from_secs(2))
        .await
        .map_err(|err| anyhow!("TCP probe to {remote_tcp} failed before the ban: {err}"))?;

    // Apply the TCP-only ban on the live session.
    dpi.set_policy(
        DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1)
            .with_ip_ban(REMOTE_DC_NET, IpBanMode::TcpOnly),
    );
    // Probe TCP 443 on the banned relay IP to prove the DPI actually drops TCP.
    let tcp_probe = connect_tcp_in_device(&pair.a.dev, remote_tcp, Duration::from_secs(2)).await;
    checks.require(tcp_probe.is_err(), || {
        format!("expected TCP probe to {remote_tcp} to be blocked by TcpOnly ban")
    });
    // The probe's own drops end here: whatever the ban drops after this point is TCP
    // that the peers themselves sent to the relay.
    let after_probe = dpi.stats();

    pair.hold_from(&mut checks, "with TCP banned and UDP open", SETTLE_WINDOW)
        .await;
    pair.check_undisturbed(&mut checks, "UDP session undisturbed by TcpOnly ban");
    pair.check_sessions(&mut checks, "single session");
    let stats = dpi.stats();
    // Without peer TCP to drop, the hold would show nothing about a TCP ban.
    checks.require(stats.packets_dropped > after_probe.packets_dropped, || {
        format!(
            "expected the TcpOnly ban to drop the peers' own TCP to the relay during the hold, \
             after_probe={after_probe:?} after_hold={stats:?}"
        )
    });
    checks.require(
        stats.packets_accepted > after_probe.packets_accepted,
        || {
            format!(
                "expected the TcpOnly ban to accept UDP during the hold, \
                 after_probe={after_probe:?} after_hold={stats:?}"
            )
        },
    );
    finish_with_dpi(pair, checks, dpi).await
}

#[tokio::test(flavor = "current_thread")]
async fn mid_session_ban_onset_and_fail_open_leaves_no_stuck_state() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new(
        "mid_session_ban_onset_and_fail_open_leaves_no_stuck_state",
        Kind::Hard,
        Kind::Hard,
    )
    .await?;
    let local_dc = plan
        .world
        .add_local_dc("local-dc", SLOW_LOCAL_DC_MS)
        .await?;
    let local_relay = plan.world.add_relay_at("local-relay", &local_dc).await?;
    let remote_udp = plan.world.relay.udp();
    let local_udp = local_relay.udp();

    let dpi = DpiHandle::install(
        &plan.world.dc,
        DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1),
    )
    .await?;
    let pair = plan
        .connect(fast_relay_only(vec![remote_udp, local_udp], vec![]))
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Relay, Path::Relay)
        .await?;

    // 1. Onset: ban remote -> fail over to local.
    let stats_before_ban1 = dpi.stats();
    dpi.set_policy(
        DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1)
            .with_ip_ban(REMOTE_DC_NET, IpBanMode::All),
    );
    let (res_a, res_b) = tokio::join!(
        pair.a
            .wait_transport_within(Transport::Relayed(local_udp), RECOVERY_DEFAULT),
        pair.b
            .wait_transport_within(Transport::Relayed(local_udp), RECOVERY_DEFAULT)
    );
    checks.check("peer-a moves to local on first ban", res_a);
    checks.check("peer-b moves to local on first ban", res_b);
    pair.hold_from(&mut checks, "on local during first ban", SETTLE_WINDOW)
        .await;
    let stats_after_ban1 = dpi.stats();
    checks.require(
        stats_after_ban1.packets_dropped > stats_before_ban1.packets_dropped,
        || {
            format!(
                "expected DPI drops during first ban onset, before={stats_before_ban1:?} after={stats_after_ban1:?}"
            )
        },
    );

    // 2. Fail-open: lift ban -> traffic stays healthy and probes to remote are accepted again.
    let stats_before_lift = dpi.stats();
    dpi.set_policy(DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1));
    let lift_at = Instant::now();
    pair.observe(
        &mut checks,
        "after ban was lifted (fail-open)",
        lift_at,
        SETTLE_WINDOW,
        STEADY_MIN_RATIO,
        pair.gap_limit(),
    )
    .await;
    let stats_after_lift = dpi.stats();
    checks.require(
        stats_after_lift.packets_accepted > stats_before_lift.packets_accepted,
        || {
            format!(
                "expected DPI to accept remote relay packets after lifting ban, before={stats_before_lift:?} after={stats_after_lift:?}"
            )
        },
    );
    // The remote relay is the faster one again: both peers must go back to it, or step 3
    // would find them already on the local relay and exercise no second failover.
    let (back_a, back_b) = tokio::join!(
        pair.a
            .wait_transport_within(Transport::Relayed(remote_udp), RELAY_RETURN),
        pair.b
            .wait_transport_within(Transport::Relayed(remote_udp), RELAY_RETURN)
    );
    checks.check(
        "peer-a returns to the remote relay after the ban is lifted",
        back_a,
    );
    checks.check(
        "peer-b returns to the remote relay after the ban is lifted",
        back_b,
    );

    // 3. Re-install ban -> must end cleanly on local without dropping session.
    let stats_before_ban2 = dpi.stats();
    dpi.set_policy(
        DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1)
            .with_ip_ban(REMOTE_DC_NET, IpBanMode::All),
    );
    let (res_a2, res_b2) = tokio::join!(
        pair.a
            .wait_transport_within(Transport::Relayed(local_udp), RECOVERY_DEFAULT),
        pair.b
            .wait_transport_within(Transport::Relayed(local_udp), RECOVERY_DEFAULT)
    );
    checks.check("peer-a on local after re-ban", res_a2);
    checks.check("peer-b on local after re-ban", res_b2);
    pair.hold_from(&mut checks, "on local after re-ban", SETTLE_WINDOW)
        .await;
    let stats_after_ban2 = dpi.stats();
    checks.require(
        stats_after_ban2.packets_dropped > stats_before_ban2.packets_dropped,
        || {
            format!(
                "expected DPI drops after re-ban, before={stats_before_ban2:?} after={stats_after_ban2:?}"
            )
        },
    );
    pair.check_sessions(&mut checks, "single session across onset/fail-open/re-ban");
    checks.check("local relay health", local_relay.check_health().await);
    finish_with_dpi(pair, checks, dpi).await
}

// ============================================================================
// 4. Per-flow byte/packet budgets (16 KB TCP / 25-pkt UDP)
// ============================================================================

#[tokio::test(flavor = "current_thread")]
async fn tcp_relay_survives_16kb_flow_budget_without_stalls() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new(
        "tcp_relay_survives_16kb_flow_budget_without_stalls",
        Kind::UdpBlocked,
        Kind::UdpBlocked,
    )
    .await?;
    let policy = DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1).with_flow_budget(
        FlowBudgetPolicy {
            max_reply_bytes: Some(16_384),
            max_total_packets: None,
            apply_tcp: true,
            apply_udp: false,
            exempt_sni: vec![],
        },
    );
    let dpi = DpiHandle::install(&plan.world.dc, policy).await?;

    let remote_tcp = plan.world.relay.tcp();
    let pair = plan
        .connect(fast_relay_only(vec![], vec![remote_tcp]))
        .await?;
    let mut checks = Checks::new();
    // Phase 1: a peer cannot know a network's cap before meeting it once.
    // Allow each side one stall to hit the 16 KB cap, learn it, and hand over
    // its circuit onto a fresh TCP flow without losing the session.
    let learn_start = Instant::now();
    pair.observe(
        &mut checks,
        "learning 16 KB TCP flow budget",
        learn_start,
        Duration::from_secs(15),
        0.5,
        RECOVERY_DEFAULT,
    )
    .await;
    let stats_after_learn = dpi.stats();
    checks.require(stats_after_learn.budget_blocked >= 1, || {
        format!("16 KB TCP budget did not trigger during learn phase: stats={stats_after_learn:?}")
    });
    // Phase 2: once learned, 35 s of 250 ms messages crosses the 16 KB budget
    // multiple times per side via proactive make-before-break hand-over with
    // no stalls (> 1 s) and no further budget hits.
    let steady_start = Instant::now();
    pair.observe(
        &mut checks,
        "under learned 16 KB TCP flow budget",
        steady_start,
        Duration::from_secs(35),
        0.9,
        SECOND,
    )
    .await;
    pair.check_sessions(&mut checks, "session survives 16 KB TCP budget");
    let stats = dpi.stats();
    checks.require(stats.budget_blocked == stats_after_learn.budget_blocked, || {
        format!(
            "16 KB TCP budget triggered again after learning: before={stats_after_learn:?} after={stats:?}"
        )
    });
    finish_with_dpi(pair, checks, dpi).await
}

#[tokio::test(flavor = "current_thread")]
async fn tcp_relay_under_16kb_budget_moves_to_clean_relay() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new(
        "tcp_relay_under_16kb_budget_moves_to_clean_relay",
        Kind::UdpBlocked,
        Kind::UdpBlocked,
    )
    .await?;
    let local_dc = plan
        .world
        .add_local_dc("local-dc", SLOW_LOCAL_DC_MS)
        .await?;
    let local_relay = plan.world.add_relay_at("local-relay", &local_dc).await?;
    let remote_tcp = plan.world.relay.tcp();
    let local_tcp = local_relay.tcp();

    let pair = plan
        .connect(fast_relay_only(vec![], vec![remote_tcp, local_tcp]))
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::RelayTcp, Path::RelayTcp)
        .await?;

    let policy = DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1).with_flow_budget(
        FlowBudgetPolicy {
            max_reply_bytes: Some(16_384),
            max_total_packets: None,
            apply_tcp: true,
            apply_udp: false,
            exempt_sni: vec![],
        },
    );
    let dpi = DpiHandle::install(&pair.world.dc, policy).await?;
    let (res_a, res_b) = tokio::join!(
        pair.a
            .wait_transport_within(Transport::RelayedTcp(local_tcp), Duration::from_secs(45)),
        pair.b
            .wait_transport_within(Transport::RelayedTcp(local_tcp), Duration::from_secs(45))
    );
    checks.check("peer-a moves to unbudgeted local TCP relay", res_a);
    checks.check("peer-b moves to unbudgeted local TCP relay", res_b);
    pair.hold_from(&mut checks, "on unbudgeted local TCP relay", SETTLE_WINDOW)
        .await;
    pair.check_sessions(&mut checks, "single session");
    let stats = dpi.stats();
    checks.require(stats.budget_blocked >= 1, || {
        format!("expected 16 KB TCP flow budget to trigger, stats={stats:?}")
    });
    checks.check("local relay health", local_relay.check_health().await);
    finish_with_dpi(pair, checks, dpi).await
}

#[tokio::test(flavor = "current_thread")]
async fn udp_relay_under_25_packet_budget_moves_to_local_relay() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new(
        "udp_relay_under_25_packet_budget_moves_to_local_relay",
        Kind::Hard,
        Kind::Hard,
    )
    .await?;
    let local_dc = plan
        .world
        .add_local_dc("local-dc", SLOW_LOCAL_DC_MS)
        .await?;
    let local_relay = plan.world.add_relay_at("local-relay", &local_dc).await?;
    let remote_udp = plan.world.relay.udp();
    let local_udp = local_relay.udp();

    let pair = plan
        .connect(fast_relay_only(vec![remote_udp, local_udp], vec![]))
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Relay, Path::Relay)
        .await?;

    let policy = DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1).with_flow_budget(
        FlowBudgetPolicy {
            max_reply_bytes: None,
            max_total_packets: Some(25),
            apply_tcp: false,
            apply_udp: true,
            exempt_sni: vec![],
        },
    );
    let dpi = DpiHandle::install(&pair.world.dc, policy).await?;
    let (res_a, res_b) = tokio::join!(
        pair.a
            .wait_transport_within(Transport::Relayed(local_udp), Duration::from_secs(30)),
        pair.b
            .wait_transport_within(Transport::Relayed(local_udp), Duration::from_secs(30))
    );
    checks.check("peer-a fails over to unbudgeted local UDP relay", res_a);
    checks.check("peer-b fails over to unbudgeted local UDP relay", res_b);
    pair.hold_from(&mut checks, "on unbudgeted local UDP relay", SETTLE_WINDOW)
        .await;
    pair.check_sessions(&mut checks, "single session");
    let stats = dpi.stats();
    checks.require(stats.budget_blocked >= 1, || {
        format!("expected 25-packet UDP flow budget to trigger, stats={stats:?}")
    });
    checks.check("local relay health", local_relay.check_health().await);
    finish_with_dpi(pair, checks, dpi).await
}

#[tokio::test(flavor = "current_thread")]
async fn udp_flow_budget_recovers_by_rebinding() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new(
        "udp_flow_budget_recovers_by_rebinding",
        Kind::Hard,
        Kind::Hard,
    )
    .await?;
    let remote_udp = plan.world.relay.udp();
    let pair = plan
        .connect(fast_relay_only(vec![remote_udp], vec![]))
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Relay, Path::Relay)
        .await?;

    let policy = DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1).with_flow_budget(
        FlowBudgetPolicy {
            max_reply_bytes: None,
            max_total_packets: Some(25),
            apply_tcp: false,
            apply_udp: true,
            exempt_sni: vec![],
        },
    );
    let dpi = DpiHandle::install(&pair.world.dc, policy).await?;
    // Wait long enough for 25 packets to exhaust the single UDP 5-tuple and
    // for each peer to rebind, learn the packet cap, and switch proactively.
    tokio::time::sleep(Duration::from_secs(12)).await;
    let check_start = Instant::now();
    pair.observe(
        &mut checks,
        "after 25-packet UDP flow budget froze the original 5-tuple",
        check_start,
        Duration::from_secs(12),
        0.5,
        Duration::from_secs(5),
    )
    .await;
    pair.check_sessions(&mut checks, "session survives 25-packet UDP budget");
    let stats = dpi.stats();
    checks.require(stats.budget_blocked >= 1, || {
        format!("25-packet UDP budget did not trigger: stats={stats:?}")
    });
    finish_with_dpi(pair, checks, dpi).await
}

#[tokio::test(flavor = "current_thread")]
async fn direct_to_remote_peer_under_packet_budget_falls_back_to_relay() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("direct_to_remote_peer_under_packet_budget").await?;
    let local_dc = world.add_local_dc("local-dc", RELAY_DELAY_MS).await?;
    let local_relay = world.add_relay_at("local-relay", &local_dc).await?;
    let site_a = world.add_site("site-a", Kind::Easy).await?;
    // Place site-b behind world.dc (192.0.2.0/24) so direct traffic crosses the border.
    let site_b = world
        .add_site_with(
            "site-b",
            Kind::Easy,
            SiteOpts {
                region: Some(world.dc.clone()),
                ..Default::default()
            },
        )
        .await?;
    let dev_a = site_a.add_peer(&world, "peer-a").await?;
    let dev_b = site_b.add_peer(&world, "peer-b").await?;
    let plan = Plan {
        world,
        site_a,
        site_b,
        dev_a,
        dev_b,
    };
    let local_udp = local_relay.udp();
    let pair = plan
        .connect(PairOpts {
            relays_a: Some(vec![local_udp]),
            tcp_relays_a: Some(vec![]),
            relays_b: Some(vec![local_udp]),
            tcp_relays_b: Some(vec![]),
            fast_keepalive: true,
            ..Default::default()
        })
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Direct, Path::Direct)
        .await?;

    // Freeze only the direct UDP 5-tuple between site-a and site-b crossing world.dc after
    // 25 packets; site-b's traffic to local-relay (198.51.100.x) bypasses the rule.
    let a_wan = pair
        .site_a
        .router
        .uplink_ip()
        .ok_or_else(|| anyhow::anyhow!("site-a has no uplink IPv4"))?;
    let policy = DpiPolicy::for_host(a_wan).with_flow_budget(FlowBudgetPolicy {
        max_reply_bytes: None,
        max_total_packets: Some(25),
        apply_tcp: false,
        apply_udp: true,
        exempt_sni: vec![],
    });
    let dpi = DpiHandle::install(&pair.world.dc, policy).await?;
    checks.check(
        "both peers fall back to local relay when direct 5-tuple freezes",
        pair.reach_within(Path::Relay, Duration::from_secs(20))
            .await,
    );
    pair.hold_from(
        &mut checks,
        "on local relay after direct packet budget",
        SETTLE_WINDOW,
    )
    .await;
    pair.check_sessions(&mut checks, "single session");
    let stats = dpi.stats();
    checks.require(stats.budget_blocked >= 1, || {
        format!("expected direct 25-packet UDP flow budget to trigger, stats={stats:?}")
    });
    checks.check("local relay health", local_relay.check_health().await);
    finish_with_dpi(pair, checks, dpi).await
}

// ============================================================================
// 5. TCP accept-then-drop (W2), UDP starvation, UDP penalty & opener filter
// ============================================================================

#[tokio::test(flavor = "current_thread")]
async fn tcp_relay_accept_then_drop_is_treated_as_dead() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new(
        "tcp_relay_accept_then_drop_is_treated_as_dead",
        Kind::UdpBlocked,
        Kind::UdpBlocked,
    )
    .await?;
    let local_dc = plan
        .world
        .add_local_dc("local-dc", SLOW_LOCAL_DC_MS)
        .await?;
    let local_relay = plan.world.add_relay_at("local-relay", &local_dc).await?;
    let remote_tcp = plan.world.relay.tcp();
    let local_tcp = local_relay.tcp();

    // Default timers (not fast_keepalive) so a wedged TcpHealth hits the 13 s read_timeout.
    let pair = plan
        .connect(PairOpts {
            relays_a: Some(vec![]),
            tcp_relays_a: Some(vec![remote_tcp, local_tcp]),
            relays_b: Some(vec![]),
            tcp_relays_b: Some(vec![remote_tcp, local_tcp]),
            no_direct_upgrade: true,
            ..Default::default()
        })
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::RelayTcp, Path::RelayTcp)
        .await?;

    // Activate accept-then-drop on remote TCP 443 and drop the remote relay's active traffic.
    let policy = DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1)
        .with_tcp_accept_then_drop(RELAY_TCP);
    let dpi = DpiHandle::install(&pair.world.dc, policy).await?;
    let cut_at = Instant::now();
    let (res_a, res_b) = tokio::join!(
        pair.a
            .wait_transport_within(Transport::RelayedTcp(local_tcp), RECOVERY_DEFAULT),
        pair.b
            .wait_transport_within(Transport::RelayedTcp(local_tcp), RECOVERY_DEFAULT)
    );
    checks.check("peer-a moves off accept-then-drop TCP relay", res_a);
    checks.check("peer-b moves off accept-then-drop TCP relay", res_b);
    pair.observe(
        &mut checks,
        "after TCP 443 started silently dropping data",
        cut_at,
        RECOVERY_DEFAULT + Duration::from_secs(5),
        0.0,
        RECOVERY_DEFAULT,
    )
    .await;
    pair.hold_from(&mut checks, "on healthy local TCP relay", SETTLE_WINDOW)
        .await;
    pair.check_sessions(&mut checks, "single session");
    let stats = dpi.stats();
    checks.require(stats.packets_dropped >= 1, || {
        format!("expected TCP accept-then-drop DPI to drop data packets, stats={stats:?}")
    });
    checks.check("local relay health", local_relay.check_health().await);
    finish_with_dpi(pair, checks, dpi).await
}

#[tokio::test(flavor = "current_thread")]
async fn udp_starvation_95pct_stays_on_tcp_relay_without_flapping() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new(
        "udp_starvation_95pct_stays_on_tcp_relay_without_flapping",
        Kind::Hard,
        Kind::Hard,
    )
    .await?;
    let policy =
        DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1).with_udp_starvation(95, true);
    let dpi = DpiHandle::install(&plan.world.dc, policy).await?;

    let remote_udp = plan.world.relay.udp();
    let remote_tcp = plan.world.relay.tcp();
    let pair = plan
        .connect(fast_relay_only(vec![remote_udp], vec![remote_tcp]))
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::RelayTcp, Path::RelayTcp)
        .await?;
    pair.hold_from(&mut checks, "under 95% UDP starvation", SETTLE_WINDOW * 2)
        .await;
    pair.check_sessions(&mut checks, "single session under UDP starvation");
    let stats = dpi.stats();
    checks.require(stats.packets_dropped >= 1, || {
        format!("expected 95% UDP starvation DPI to drop UDP packets, stats={stats:?}")
    });
    finish_with_dpi(pair, checks, dpi).await
}

#[tokio::test(flavor = "current_thread")]
async fn udp_penalty_fails_over_to_second_relay_address() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new(
        "udp_penalty_fails_over_to_second_relay_address",
        Kind::Hard,
        Kind::Hard,
    )
    .await?;
    let local_dc = plan.world.add_local_dc("local-dc", RELAY_DELAY_MS).await?;
    let local_relay = plan.world.add_relay_at("local-relay", &local_dc).await?;
    let policy = DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1)
        .with_udp_penalty(Duration::from_secs(10), true);
    let dpi = DpiHandle::install(&plan.world.dc, policy).await?;

    let remote_udp = plan.world.relay.udp();
    let remote_tcp = plan.world.relay.tcp();
    let pair = plan
        .connect(fast_relay_only(
            vec![remote_udp, local_relay.udp()],
            vec![remote_tcp, local_relay.tcp()],
        ))
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Relay, Path::Relay)
        .await?;
    let want = Transport::Relayed(local_relay.udp());
    for node in [&pair.a, &pair.b] {
        checks.require(node.transports().last().copied() == Some(want), || {
            format!(
                "{} did not settle on clean second relay {want:?}: {:?}",
                node.dev.name(),
                node.transports()
            )
        });
    }
    let stats = dpi.stats();
    checks.require(stats.penalty_triggered >= 1, || {
        format!("expected UDP penalty DPI to trigger and drop packets, stats={stats:?}")
    });
    checks.check("local relay health", local_relay.check_health().await);
    finish_with_dpi(pair, checks, dpi).await
}

#[tokio::test(flavor = "current_thread")]
async fn udp_penalty_on_single_relay_recovers_after_udp_backoff() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new(
        "udp_penalty_on_single_relay_recovers_after_udp_backoff",
        Kind::Hard,
        Kind::Hard,
    )
    .await?;
    // Sliding 8 s penalty on the single relay IP: any UDP keepalive within 8 s keeps TCP blocked.
    let policy = DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1)
        .with_udp_penalty(Duration::from_secs(8), true);
    let dpi = DpiHandle::install(&plan.world.dc, policy).await?;

    let res = try_connect_pair_within(
        &plan,
        vec![plan.world.relay.udp()],
        vec![plan.world.relay.tcp()],
        true,
        Duration::from_secs(20),
    )
    .await;
    let stats = dpi.stop().await?;
    let (node_a, node_b) = res.map_err(|err| {
        anyhow!(
            "{err}\ndpi stats: packets_seen={}, penalty_triggered={}, packets_dropped={}",
            stats.packets_seen,
            stats.penalty_triggered,
            stats.packets_dropped
        )
    })?;
    let mut checks = Checks::new();
    checks.require(stats.penalty_triggered >= 1, || {
        format!("expected UDP penalty DPI to trigger and drop packets, stats={stats:?}")
    });
    checks.check("peer-a session", node_a.assert_single_session());
    checks.check("peer-b session", node_b.assert_single_session());
    checks.finish()
}

#[tokio::test(flavor = "current_thread")]
async fn udp_hello_signature_falls_back_to_tcp_relay() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new(
        "udp_hello_signature_falls_back_to_tcp_relay",
        Kind::Hard,
        Kind::Hard,
    )
    .await?;
    let policy = DpiPolicy::for_subnet(REMOTE_DC_NET.0, REMOTE_DC_NET.1).with_opener_filter(
        OpenerFilterPolicy {
            drop_udp_hello: true,
            drop_direct_probe: false,
            drop_tcp_hello: false,
            outbound_only: true,
            sliding_timeout: None,
        },
    );
    let dpi = DpiHandle::install(&plan.world.dc, policy).await?;

    let remote_udp = plan.world.relay.udp();
    let remote_tcp = plan.world.relay.tcp();
    let pair = plan
        .connect(fast_relay_only(vec![remote_udp], vec![remote_tcp]))
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::RelayTcp, Path::RelayTcp)
        .await?;
    let stats = dpi.stats();
    checks.require(stats.opener_blocked >= 1, || {
        format!("expected UDP Hello opener filter to match, stats={stats:?}")
    });
    finish_with_dpi(pair, checks, dpi).await
}

#[tokio::test(flavor = "current_thread")]
async fn direct_probe_signature_keeps_relay_path() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    // site-a is Public so peer-a advertises a directly reachable `?direct=` address;
    // peer-b immediately sends a bare direct EnrollProbe/Probe to site-a (0 ms vs 40 ms
    // relay RTT), which the DPI opener filter matches and kills for the sliding window.
    let plan = Plan::new(
        "direct_probe_signature_keeps_relay_path",
        Kind::Public,
        Kind::Easy,
    )
    .await?;
    let a_ip = plan.dev_a.ip().ok_or_else(|| anyhow!("peer-a has no ip"))?;
    let policy = DpiPolicy::for_host(a_ip).with_opener_filter(OpenerFilterPolicy {
        drop_udp_hello: false,
        drop_direct_probe: true,
        drop_tcp_hello: false,
        outbound_only: false,
        sliding_timeout: Some(Duration::from_secs(30)),
    });
    let dpi = DpiHandle::install(&plan.site_a.router, policy).await?;
    let remote_udp = plan.world.relay.udp();
    let pair = plan
        .connect(PairOpts {
            relays_a: Some(vec![remote_udp]),
            tcp_relays_a: Some(vec![]),
            relays_b: Some(vec![remote_udp]),
            tcp_relays_b: Some(vec![]),
            fast_keepalive: true,
            ..Default::default()
        })
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Relay, Path::Relay)
        .await?;
    pair.hold_from(
        &mut checks,
        "on relay while direct Probe flow is killed",
        SETTLE_WINDOW,
    )
    .await;
    pair.check_sessions(&mut checks, "single session");
    let stats = dpi.stats();
    checks.require(stats.opener_blocked >= 1, || {
        format!("expected direct Probe opener filter to match, stats={stats:?}")
    });
    finish_with_dpi(pair, checks, dpi).await
}
