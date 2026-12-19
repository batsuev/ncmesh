#![cfg(target_os = "linux")]

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use mesh_netlab::fault::install_host_firewall;
use mesh_netlab::{
    Checks, DEFAULT_SEND_INTERVAL_MS, Kind, Node, NodeArgs, PairOpts, Path, Plan, SECOND,
    STEADY_MIN_RATIO, SiteOpts, Transport, World, min_messages, watch_health,
};
use patchbay::Ipv4Net;

#[ctor::ctor(unsafe)]
fn init() {
    mesh_netlab::init();
}

async fn expect(plan: Plan, opts: PairOpts, want_a: Path, want_b: Path) -> Result<()> {
    let pair = plan.connect(opts).await?;
    pair.hold(want_a, want_b).await
}

async fn expect_kinds(label: &str, a: Kind, b: Kind, want_a: Path, want_b: Path) -> Result<()> {
    expect(
        Plan::new(label, a, b).await?,
        PairOpts::default(),
        want_a,
        want_b,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn easy_easy_direct() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    expect_kinds(
        "easy_easy_direct",
        Kind::Easy,
        Kind::Easy,
        Path::Direct,
        Path::Direct,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn same_lan_local() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    expect(
        Plan::same_lan("same_lan_local", Kind::Easy, SiteOpts::default()).await?,
        PairOpts::default(),
        Path::Local,
        Path::Local,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn same_lan_cgnat_range_local() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let cidr = Ipv4Net::new(Ipv4Addr::new(100, 64, 7, 0), 24)?;
    let plan = Plan::same_lan(
        "same_lan_cgnat_range_local",
        Kind::Easy,
        SiteOpts {
            downstream_cidr: Some(cidr),
            ..Default::default()
        },
    )
    .await?;
    for dev in [&plan.dev_a, &plan.dev_b] {
        let ip = dev
            .ip()
            .ok_or_else(|| anyhow!("{} has no ip", dev.name()))?;
        if !cidr.contains(&ip) {
            bail!(
                "{} got address {ip} outside requested CGNAT LAN {cidr}",
                dev.name()
            );
        }
    }
    expect(plan, PairOpts::default(), Path::Local, Path::Local).await
}

#[tokio::test(flavor = "current_thread")]
async fn hard_hard_relay() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    expect_kinds(
        "hard_hard_relay",
        Kind::Hard,
        Kind::Hard,
        Path::Relay,
        Path::Relay,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn easy_cgnat_hard_relay() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    expect_kinds(
        "easy_cgnat_hard_relay",
        Kind::Easy,
        Kind::CgnatHard,
        Path::Relay,
        Path::Relay,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn public_relay_peer_direct() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    expect_kinds(
        "public_relay_peer_direct",
        Kind::Public,
        Kind::Easy,
        Path::Direct,
        Path::Direct,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn cgnat_double_nat_direct_either_dialer() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let mut checks = Checks::new();
    checks.check(
        "cgnat listens, double-nat dials",
        expect_kinds(
            "cgnat_listens_double_nat_dials",
            Kind::Cgnat,
            Kind::DoubleNat,
            Path::Direct,
            Path::Direct,
        )
        .await,
    );
    checks.check(
        "double-nat listens, cgnat dials",
        expect_kinds(
            "double_nat_listens_cgnat_dials",
            Kind::DoubleNat,
            Kind::Cgnat,
            Path::Direct,
            Path::Direct,
        )
        .await,
    );
    checks.finish()
}

#[tokio::test(flavor = "current_thread")]
async fn udp_blocked_uses_tcp_relay() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    expect_kinds(
        "udp_blocked_uses_tcp_relay",
        Kind::UdpBlocked,
        Kind::CgnatHard,
        Path::RelayTcp,
        Path::Relay,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn udp_blocked_easy_af_partner() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    expect_kinds(
        "udp_blocked_easy_af_partner",
        Kind::UdpBlocked,
        Kind::EasyAf,
        Path::RelayTcp,
        Path::Relay,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn udp_blocked_double_nat_partner() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    expect_kinds(
        "udp_blocked_double_nat_partner",
        Kind::UdpBlocked,
        Kind::DoubleNat,
        Path::RelayTcp,
        Path::Relay,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn udp_blocked_dialer() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    expect_kinds(
        "udp_blocked_dialer",
        Kind::Easy,
        Kind::UdpBlocked,
        Path::Relay,
        Path::RelayTcp,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn udp_blocked_pair_tcp_relay() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    expect_kinds(
        "udp_blocked_pair_tcp_relay",
        Kind::UdpBlocked,
        Kind::UdpBlocked,
        Path::RelayTcp,
        Path::RelayTcp,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn no_direct_upgrade_stays_relayed() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    expect(
        Plan::new("no_direct_upgrade_stays_relayed", Kind::Easy, Kind::Easy).await?,
        PairOpts {
            no_direct_upgrade: true,
            ..Default::default()
        },
        Path::Relay,
        Path::Relay,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn no_direct_upgrade_same_lan_dials_local() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let pair = Plan::same_lan(
        "no_direct_upgrade_same_lan_dials_local",
        Kind::Easy,
        SiteOpts::default(),
    )
    .await?
    .connect(PairOpts {
        no_direct_upgrade: true,
        ..Default::default()
    })
    .await?;
    let mut checks = Checks::new();
    pair.check_held(&mut checks, Path::Local, Path::Local).await;
    for (node, peer_ip) in [(&pair.a, pair.ip_b), (&pair.b, pair.ip_a)] {
        let seen = node.transports();
        let first = seen.first().map(|t| t.path(peer_ip));
        checks.require(first == Some(Path::Local), || {
            format!(
                "{} did not dial locally on the first attempt with --no-direct-upgrade: {seen:?}",
                node.dev.name()
            )
        });
    }
    pair.finish(checks).await
}

#[tokio::test(flavor = "current_thread")]
async fn relay_only_stays_relayed() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    expect(
        Plan::new("relay_only_stays_relayed", Kind::Easy, Kind::Easy).await?,
        PairOpts {
            relay_only: true,
            ..Default::default()
        },
        Path::Relay,
        Path::Relay,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn relay_only_same_lan_stays_relayed() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    expect(
        Plan::same_lan(
            "relay_only_same_lan_stays_relayed",
            Kind::Easy,
            SiteOpts::default(),
        )
        .await?,
        PairOpts {
            relay_only: true,
            ..Default::default()
        },
        Path::Relay,
        Path::Relay,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn host_firewall_pair_direct() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new("host_firewall_pair_direct", Kind::Easy, Kind::Easy).await?;
    install_host_firewall(&plan.dev_a).await?;
    install_host_firewall(&plan.dev_b).await?;
    expect(plan, PairOpts::default(), Path::Direct, Path::Direct).await
}

#[tokio::test(flavor = "current_thread")]
async fn host_firewall_listener_direct() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new("host_firewall_listener_direct", Kind::Easy, Kind::Easy).await?;
    install_host_firewall(&plan.dev_a).await?;
    expect(plan, PairOpts::default(), Path::Direct, Path::Direct).await
}

#[tokio::test(flavor = "current_thread")]
async fn host_firewall_dialer_direct() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new("host_firewall_dialer_direct", Kind::Easy, Kind::Easy).await?;
    install_host_firewall(&plan.dev_b).await?;
    expect(plan, PairOpts::default(), Path::Direct, Path::Direct).await
}

#[tokio::test(flavor = "current_thread")]
async fn host_firewall_public_listener_direct() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new(
        "host_firewall_public_listener_direct",
        Kind::Public,
        Kind::Easy,
    )
    .await?;
    install_host_firewall(&plan.dev_a).await?;
    expect(plan, PairOpts::default(), Path::Direct, Path::Direct).await
}

#[tokio::test(flavor = "current_thread")]
async fn host_firewall_hard_nat_relay() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new("host_firewall_hard_nat_relay", Kind::Easy, Kind::Hard).await?;
    install_host_firewall(&plan.dev_a).await?;
    install_host_firewall(&plan.dev_b).await?;
    expect(plan, PairOpts::default(), Path::Relay, Path::Relay).await
}

#[tokio::test(flavor = "current_thread")]
async fn shared_cgnat_pair_relay() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    expect(
        Plan::shared_isp("shared_cgnat_pair_relay").await?,
        PairOpts::default(),
        Path::Relay,
        Path::Relay,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn contact_pairing_over_tcp_relay() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    expect(
        Plan::new(
            "contact_pairing_over_tcp_relay",
            Kind::UdpBlocked,
            Kind::UdpBlocked,
        )
        .await?,
        PairOpts {
            mutual: true,
            ..Default::default()
        },
        Path::RelayTcp,
        Path::RelayTcp,
    )
    .await
}

async fn large_messages(label: &str, a: Kind, b: Kind, want_a: Path, want_b: Path) -> Result<()> {
    let small = || SiteOpts {
        mtu: Some(1280),
        ..Default::default()
    };
    large_messages_through(label, a, small(), b, small(), want_a, want_b).await
}

async fn large_messages_through(
    label: &str,
    a: Kind,
    opts_a: SiteOpts,
    b: Kind,
    opts_b: SiteOpts,
    want_a: Path,
    want_b: Path,
) -> Result<()> {
    let plan = Plan::with_sites(label, a, opts_a, b, opts_b).await?;
    let pair = plan
        .connect(PairOpts {
            message_a: Some("a".repeat(8000)),
            message_b: Some("b".repeat(8000)),
            ..Default::default()
        })
        .await?;
    pair.hold(want_a, want_b).await
}

#[tokio::test(flavor = "current_thread")]
async fn large_messages_small_mtu_direct() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    large_messages(
        "large_messages_small_mtu_direct",
        Kind::Easy,
        Kind::Easy,
        Path::Direct,
        Path::Direct,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn large_messages_small_mtu_relay() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    large_messages(
        "large_messages_small_mtu_relay",
        Kind::Hard,
        Kind::Hard,
        Path::Relay,
        Path::Relay,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn large_messages_small_mtu_tcp_relay() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    large_messages(
        "large_messages_small_mtu_tcp_relay",
        Kind::UdpBlocked,
        Kind::UdpBlocked,
        Path::RelayTcp,
        Path::RelayTcp,
    )
    .await
}

async fn large_messages_narrow_hop(label: &str, mtu: u32, blackhole: bool) -> Result<()> {
    let narrow = || SiteOpts {
        transit_mtu: Some(mtu),
        pmtu_blackhole: blackhole,
        ..Default::default()
    };
    large_messages_through(
        label,
        Kind::Easy,
        narrow(),
        Kind::Easy,
        narrow(),
        Path::Direct,
        Path::Direct,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn large_messages_pmtu_blackhole_1280() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    large_messages_narrow_hop("large_messages_pmtu_blackhole_1280", 1280, true).await
}

#[tokio::test(flavor = "current_thread")]
async fn large_messages_reported_mtu_1100() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    large_messages_narrow_hop("large_messages_reported_mtu_1100", 1100, false).await
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires PLPMTUD below 1200 B MESH_UDP_CAP"]
async fn large_messages_pmtu_blackhole_1100() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    large_messages_narrow_hop("large_messages_pmtu_blackhole_1100", 1100, true).await
}

#[tokio::test(flavor = "current_thread")]
async fn steady_traffic_has_no_gaps() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let pair = Plan::new("steady_traffic_has_no_gaps", Kind::Easy, Kind::Easy)
        .await?
        .connect(PairOpts::default())
        .await?;
    let start = Instant::now();
    let mut checks = Checks::new();
    pair.observe(
        &mut checks,
        "undisturbed easy/easy pair",
        start,
        Duration::from_secs(40),
        0.95,
        Duration::from_secs(1),
    )
    .await;
    pair.check_paths(&mut checks, "after 40s", Path::Direct, Path::Direct);
    pair.check_undisturbed(&mut checks, "after 40s");
    checks.check("after 40s", pair.a.assert_no_tcp_relay());
    checks.check("after 40s", pair.b.assert_no_tcp_relay());
    pair.finish(checks).await
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "quarantined: with both relays offered a session can start on the TCP relay and stay there"]
async fn both_relays_offered_pair_goes_direct() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let pair = Plan::new(
        "both_relays_offered_pair_goes_direct",
        Kind::Easy,
        Kind::Easy,
    )
    .await?
    .connect_offering_tcp_relay(PairOpts::default())
    .await?;
    let mut checks = Checks::new();
    pair.check_held(&mut checks, Path::Direct, Path::Direct)
        .await;
    pair.finish(checks).await
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "quarantined: stale hole-punch loss carried across migration sends a fresh direct path back to the relay"]
async fn simultaneous_dial_makes_one_session() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let pair = Plan::new(
        "simultaneous_dial_makes_one_session",
        Kind::Easy,
        Kind::Easy,
    )
    .await?
    .connect(PairOpts {
        mutual: true,
        ..Default::default()
    })
    .await?;
    pair.hold(Path::Direct, Path::Direct).await
}

struct Trio {
    hub: Node,
    easy: Node,
    hard: Node,
    ip_hub: Ipv4Addr,
    world: World,
    _dirs: [tempfile::TempDir; 3],
}

impl Trio {
    async fn start(label: &str) -> Result<Self> {
        let world = World::new(label).await?;
        let site_hub = world.add_site("site-hub", Kind::Easy).await?;
        let site_easy = world.add_site("site-easy", Kind::Easy).await?;
        let site_hard = world.add_site("site-hard", Kind::Hard).await?;
        let dev_hub = site_hub.add_peer(&world, "peer-hub").await?;
        let dev_easy = site_easy.add_peer(&world, "peer-easy").await?;
        let dev_hard = site_hard.add_peer(&world, "peer-hard").await?;
        let ip_hub = dev_hub.ip().ok_or_else(|| anyhow!("peer-hub has no ip"))?;
        let args = |name: &str, connect: Option<String>| NodeArgs {
            name: name.to_string(),
            relays: vec![world.relay.udp()],
            print_address: connect.is_none(),
            connect,
            message: format!("from-{name}"),
            ..Default::default()
        };
        let dirs = [
            tempfile::tempdir()?,
            tempfile::tempdir()?,
            tempfile::tempdir()?,
        ];
        let hub = Node::start(&dev_hub, dirs[0].path(), args("hub", None)).await?;
        let uri = hub.private_address().await?;
        let easy = Node::start(&dev_easy, dirs[1].path(), args("easy", Some(uri.clone()))).await?;
        let hard = Node::start(&dev_hard, dirs[2].path(), args("hard", Some(uri))).await?;
        Ok(Self {
            hub,
            easy,
            hard,
            ip_hub,
            world,
            _dirs: dirs,
        })
    }

    async fn check_settled(&self, checks: &mut Checks) {
        let (res_easy, res_hard) = tokio::join!(
            self.easy.wait_stable(Path::Direct, self.ip_hub),
            self.hard.wait_stable(Path::Relay, self.ip_hub)
        );
        checks.check("peer-easy path", res_easy);
        checks.check("peer-hard path", res_hard);
        checks.require(
            self.easy.current_path(self.ip_hub) == Some(Path::Direct),
            || {
                format!(
                    "peer-easy left direct while peer-hard settled: {:?}",
                    self.easy.transports()
                )
            },
        );
        checks.require(
            self.hard.current_path(self.ip_hub) == Some(Path::Relay),
            || {
                format!(
                    "peer-hard left relay while peer-easy settled: {:?}",
                    self.hard.transports()
                )
            },
        );
        checks.check(
            "peer-easy downgrades",
            self.easy.assert_no_downgrades(self.ip_hub),
        );
        checks.check(
            "peer-hard downgrades",
            self.hard.assert_no_downgrades(self.ip_hub),
        );
        checks.check("peer-easy session", self.easy.assert_single_session());
        checks.check("peer-hard session", self.hard.assert_single_session());
        let (hub_easy, hub_hard, easy_hub, hard_hub) = tokio::join!(
            self.hub.wait_message("from-easy"),
            self.hub.wait_message("from-hard"),
            self.easy.wait_message("from-hub"),
            self.hard.wait_message("from-hub")
        );
        checks.check("hub hears easy", hub_easy);
        checks.check("hub hears hard", hub_hard);
        checks.check("easy hears hub", easy_hub);
        checks.check("hard hears hub", hard_hub);
        for (name, node, want) in [
            ("peer-easy", &self.easy, Path::Direct),
            ("peer-hard", &self.hard, Path::Relay),
        ] {
            match node.node_id() {
                Ok(id) => checks.check(
                    "hub path",
                    self.hub
                        .assert_peer_stable(&id, name, want, Ipv4Addr::UNSPECIFIED),
                ),
                Err(err) => checks.check("node id", Err(err)),
            }
        }
        for (what, node) in [
            ("peer-easy churn", &self.easy),
            ("peer-hard churn", &self.hard),
        ] {
            checks.check(what, node.assert_no_churn(self.ip_hub));
        }
        for node in [&self.hub, &self.easy, &self.hard] {
            checks.check("tcp relay", node.assert_no_tcp_relay());
        }
    }

    fn hub_history(&self, checks: &mut Checks, node: &Node) -> Vec<Transport> {
        match node.node_id() {
            Ok(id) => self.hub.peer_history(&id),
            Err(err) => {
                checks.check("node id", Err(err));
                Vec::new()
            }
        }
    }

    fn check_flow(
        &self,
        checks: &mut Checks,
        node: &Node,
        sender_id: &str,
        text: &str,
        from: Instant,
        to: Instant,
    ) {
        let flow = node.flow_from(sender_id, text, from, to);
        let interval = Duration::from_millis(DEFAULT_SEND_INTERVAL_MS);
        let window = to.duration_since(from);
        let expected = window.as_secs_f64() / interval.as_secs_f64();
        let min_count = min_messages(window, interval, STEADY_MIN_RATIO);
        checks.require(flow.count >= min_count && flow.max_gap <= SECOND, || {
            format!(
                "{} received {} of ~{expected:.0} {text:?} messages from {sender_id}, longest silence {:?}",
                node.dev.name(),
                flow.count,
                flow.max_gap
            )
        });
    }

    async fn finish(&self, mut checks: Checks, nodes: &[&Node]) -> Result<()> {
        for node in nodes {
            checks.check("health", node.check_health().await);
            checks.check("errors", node.assert_no_errors());
        }
        checks.check("health", self.world.relay.check_health().await);
        if let Err(err) = checks.finish() {
            bail!(
                "{err}\n--- hub {:?} ---\n{}\n--- easy {:?} ---\n{}\n--- hard {:?} ---\n{}",
                self.hub.peer_transports(),
                self.hub.output(),
                self.easy.transports(),
                self.easy.output(),
                self.hard.transports(),
                self.hard.output()
            );
        }
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn three_nodes_through_one_listener() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let trio = Trio::start("three_nodes_through_one_listener").await?;
    let mut checks = Checks::new();
    trio.check_settled(&mut checks).await;
    let hub_id = trio.hub.node_id()?;
    let easy_id = trio.easy.node_id()?;
    let hard_id = trio.hard.node_id()?;
    let moves_easy = trio.easy.transport_count();
    let moves_hard = trio.hard.transport_count();
    let hub_easy_before = trio.hub_history(&mut checks, &trio.easy);
    let hub_hard_before = trio.hub_history(&mut checks, &trio.hard);
    let start = Instant::now();
    let end = watch_health(
        &[&trio.hub, &trio.easy, &trio.hard],
        &[&trio.world.relay],
        &mut checks,
        start + Duration::from_secs(10),
    )
    .await;
    for (node, sender_id, text) in [
        (&trio.hub, easy_id.as_str(), "from-easy"),
        (&trio.hub, hard_id.as_str(), "from-hard"),
        (&trio.easy, hub_id.as_str(), "from-hub"),
        (&trio.hard, hub_id.as_str(), "from-hub"),
    ] {
        trio.check_flow(&mut checks, node, sender_id, text, start, end);
    }
    for (name, peer, before) in [
        ("peer-easy", &trio.easy, hub_easy_before),
        ("peer-hard", &trio.hard, hub_hard_before),
    ] {
        let after = trio.hub_history(&mut checks, peer);
        checks.require(after == before, || {
            format!(
                "hub changed its path to {name} during the 10s flow window: before={before:?} after={after:?}"
            )
        });
    }
    for (node, before, want) in [
        (&trio.easy, moves_easy, Path::Direct),
        (&trio.hard, moves_hard, Path::Relay),
    ] {
        let extra = node.transport_count().saturating_sub(before);
        checks.require(
            extra == 0 && node.current_path(trio.ip_hub) == Some(want),
            || {
                format!(
                    "{} changed path {extra} time(s) during the 10s flow window (want {want}): {:?}",
                    node.dev.name(),
                    node.transports()
                )
            },
        );
        checks.check("session", node.assert_single_session());
    }
    checks.require(
        trio.hub.connect_count() == 2 && trio.hub.closed().is_empty(),
        || {
            format!(
                "hub connected {} time(s) for 2 peers, closed={:?}",
                trio.hub.connect_count(),
                trio.hub.closed()
            )
        },
    );
    for node in [&trio.hub, &trio.easy, &trio.hard] {
        checks.check("logs", node.assert_clean_logs());
    }
    trio.finish(checks, &[&trio.hub, &trio.easy, &trio.hard])
        .await
}

#[tokio::test(flavor = "current_thread")]
async fn losing_one_peer_does_not_disturb_the_other() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let trio = Trio::start("losing_one_peer_does_not_disturb_the_other").await?;
    let mut checks = Checks::new();
    trio.check_settled(&mut checks).await;
    let hub_id = trio.hub.node_id()?;
    let easy_id = trio.easy.node_id()?;
    let hard_id = trio.hard.node_id()?;
    let moves = trio.easy.transport_count();
    let hub_before = trio.hub_history(&mut checks, &trio.easy);
    let sessions = trio.hub.connect_count();
    trio.hard.kill_async().await;
    let start = Instant::now();
    let end = watch_health(
        &[&trio.hub, &trio.easy],
        &[&trio.world.relay],
        &mut checks,
        start + Duration::from_secs(25),
    )
    .await;
    trio.check_flow(&mut checks, &trio.hub, &easy_id, "from-easy", start, end);
    trio.check_flow(&mut checks, &trio.easy, &hub_id, "from-hub", start, end);
    let hard_closed = trio.hub.closed_for(&hard_id);
    checks.require(hard_closed.len() == 1, || {
        format!(
            "hub should close the killed peer-hard session once within 25s, got {hard_closed:?}"
        )
    });
    let easy_closed = trio.hub.closed_for(&easy_id);
    checks.require(easy_closed.is_empty(), || {
        format!("hub closed peer-easy while peer-hard died: {easy_closed:?}")
    });
    let extra = trio.easy.transport_count().saturating_sub(moves);
    checks.require(extra == 0, || {
        format!(
            "peer-easy changed path {extra} time(s) after the other peer died; transports={:?}",
            trio.easy.transports()
        )
    });
    checks.check("peer-easy session", trio.easy.assert_single_session());
    let hub_after = trio.hub_history(&mut checks, &trio.easy);
    checks.require(hub_after == hub_before, || {
        format!(
            "hub changed its path to peer-easy after the other peer died: before={hub_before:?} after={hub_after:?}"
        )
    });
    checks.require(trio.hub.connect_count() == sessions, || {
        format!(
            "hub opened {} new session(s) after one peer died",
            trio.hub.connect_count().saturating_sub(sessions)
        )
    });
    for node in [&trio.hub, &trio.easy] {
        checks.check("tcp relay", node.assert_no_tcp_relay());
    }
    trio.finish(checks, &[&trio.hub, &trio.easy]).await
}
