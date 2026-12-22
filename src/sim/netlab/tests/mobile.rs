#![cfg(target_os = "linux")]

use std::net::{IpAddr, SocketAddr};
use std::process::Stdio;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use mesh_netlab::fault::{
    egress_count, install_udp_block, pin_bridge_addresses, remove_udp_block, set_offline,
    set_online,
};
use mesh_netlab::{
    Checks, DEFAULT_SEND_INTERVAL_MS, DIRECT_RETURN, DOZE_ASLEEP, DOZE_AWAKE, DOZE_CYCLES,
    EXPECT_TIMEOUT, FREEZE_LONG, FREEZE_SHORT, HANDOVER_BLACKOUT, IDLE_DIRECT_MAX_PACKETS,
    IDLE_RELAY_MAX_PACKETS, IDLE_WINDOW, Kind, MOBILE_LINK, Node, NodeArgs, OFFLINE_LONG,
    OFFLINE_SHORT, POLL_INTERVAL, Pair, PairOpts, Path, Plan, RADIO_SPIKE, RADIO_SPIKE_MS,
    RECOVERY_DEFAULT, RECOVERY_FAST, SETTLE_WINDOW, Site, SiteOpts, Transport, World, lan_ip,
    nat64, watch_health,
};
use patchbay::{Device, IpSupport, LinkCondition, LinkDirection, RouterPreset};
use tokio::process::Command;

#[ctor::ctor(unsafe)]
fn init() {
    mesh_netlab::init();
}

fn mobile_link() -> LinkCondition {
    let (latency_ms, jitter_ms, rate_kbit) = MOBILE_LINK;
    LinkCondition::new()
        .latency_ms(latency_ms)
        .jitter_ms(jitter_ms)
        .rate_kbit(rate_kbit)
}

async fn wait_heard(node: &Node, text: &str, since: Instant, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if node.flow(text, since, Instant::now()).count > 0 {
            return Ok(());
        }
        node.check_health().await?;
        if Instant::now() >= deadline {
            bail!(
                "{} heard no {text:?} within {timeout:?}\n{}",
                node.dev.name(),
                node.output()
            );
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn mobile_link_pair_goes_direct() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new("mobile_link_direct", Kind::Cgnat, Kind::Easy).await?;
    plan.dev_a
        .default_iface()
        .ok_or_else(|| anyhow!("peer-a has no default iface"))?
        .set_condition(mobile_link(), LinkDirection::Both)
        .await?;
    let pair = plan.connect(PairOpts::default()).await?;
    pair.hold(Path::Direct, Path::Direct).await
}

async fn short_freeze_case(label: &str, opts: PairOpts, want: Path) -> Result<()> {
    let pair = Plan::new(label, Kind::Easy, Kind::Easy)
        .await?
        .connect(opts)
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, want, want).await?;

    let frozen_at = Instant::now();
    pair.b.freeze()?;
    tokio::time::sleep(FREEZE_SHORT).await;
    pair.b.thaw()?;
    let thawed = Instant::now();

    pair.observe(
        &mut checks,
        &format!("{label}, after thaw"),
        thawed,
        RECOVERY_FAST + Duration::from_secs(5),
        0.0,
        RECOVERY_FAST,
    )
    .await;
    if want == Path::Direct {
        checks.check(
            &format!("{label}: both sides return to direct after short freeze"),
            pair.reach_within(Path::Direct, DIRECT_RETURN).await,
        );
    }
    pair.check_paths(&mut checks, &format!("{label}: settled path"), want, want);
    pair.hold_from(
        &mut checks,
        &format!("{label}: holding {want}"),
        SETTLE_WINDOW,
    )
    .await;
    for node in [&pair.a, &pair.b] {
        let connects = node.connects_since(frozen_at);
        checks.require(connects == 0, || {
            format!(
                "{label}: {} set up {connects} new session(s) across a {FREEZE_SHORT:?} freeze",
                node.dev.name()
            )
        });
        let closed = node.closed_since(frozen_at);
        checks.require(closed.is_empty(), || {
            format!(
                "{label}: {} closed its session across a {FREEZE_SHORT:?} freeze: {closed:?}",
                node.dev.name()
            )
        });
    }
    pair.finish(checks).await
}

#[tokio::test(flavor = "current_thread")]
async fn short_freeze_keeps_the_session() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    short_freeze_case("short_freeze_direct", PairOpts::default(), Path::Direct).await?;
    short_freeze_case(
        "short_freeze_relay",
        PairOpts {
            relay_only: true,
            ..Default::default()
        },
        Path::Relay,
    )
    .await
}

async fn long_freeze_recovers(label: &str, freeze_starter: bool) -> Result<()> {
    let tight = || SiteOpts {
        udp_timeouts: Some((20, 30)),
        ..Default::default()
    };
    let plan = Plan::with_sites(label, Kind::Easy, tight(), Kind::Easy, tight()).await?;
    let pair = plan.connect(PairOpts::default()).await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Direct, Path::Direct)
        .await?;

    let a_starts = pair.a.node_id()? < pair.b.node_id()?;
    let freeze_a = if freeze_starter { a_starts } else { !a_starts };
    let (frozen, frozen_msg, unfrozen, unfrozen_msg) = if freeze_a {
        (&pair.a, &pair.msg_a, &pair.b, &pair.msg_b)
    } else {
        (&pair.b, &pair.msg_b, &pair.a, &pair.msg_a)
    };
    let role = if freeze_starter {
        "starter"
    } else {
        "acceptor"
    };
    eprintln!(
        "{label}: freezing {} ({role}, id={})",
        frozen.dev.name(),
        frozen.node_id()?
    );

    let frozen_at = Instant::now();
    frozen.freeze()?;
    tokio::time::sleep(FREEZE_LONG).await;
    let closed_during_freeze = unfrozen.closed_since(frozen_at);
    frozen.thaw()?;
    let thawed = Instant::now();

    checks.require(!closed_during_freeze.is_empty(), || {
        format!(
            "{label}: unfrozen {} did not report CLOSED while {} ({role}) was frozen for {FREEZE_LONG:?}",
            unfrozen.dev.name(),
            frozen.dev.name()
        )
    });
    checks.check(
        &format!("{label}: unfrozen hears frozen after thaw"),
        wait_heard(unfrozen, frozen_msg, thawed, EXPECT_TIMEOUT).await,
    );
    let live = Instant::now();
    checks.check(
        &format!("{label}: frozen hears unfrozen after thaw"),
        wait_heard(frozen, unfrozen_msg, live, EXPECT_TIMEOUT).await,
    );
    for node in [&pair.a, &pair.b] {
        let connects = node.connects_since(thawed);
        checks.require(connects > 0, || {
            format!(
                "{label}: {} did not establish a new session after thaw (connects_since={connects})",
                node.dev.name()
            )
        });
    }
    checks.check(
        &format!("{label}: both sides reach direct after thaw"),
        pair.reach_within(Path::Direct, DIRECT_RETURN).await,
    );
    pair.finish(checks).await
}

#[tokio::test(flavor = "current_thread")]
async fn long_freeze_behind_a_short_nat_timeout_recovers() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    long_freeze_recovers("long_freeze_starter", true).await
}

#[tokio::test(flavor = "current_thread")]
async fn long_freeze_of_the_accepting_side_recovers() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    long_freeze_recovers("long_freeze_acceptor", false).await
}

#[tokio::test(flavor = "current_thread")]
async fn doze_cycles_keep_delivering_in_every_awake_window() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let label = "doze_cycles";
    let pair = Plan::new(label, Kind::Easy, Kind::Easy)
        .await?
        .connect(PairOpts {
            relay_only: true,
            ..Default::default()
        })
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Relay, Path::Relay)
        .await?;

    let mut timings = Vec::with_capacity(DOZE_CYCLES);
    for cycle in 1..=DOZE_CYCLES {
        pair.b.freeze()?;
        tokio::time::sleep(DOZE_ASLEEP).await;
        pair.b.thaw()?;
        let thawed = Instant::now();
        let deadline = thawed + DOZE_AWAKE;
        let mut first_a_to_b = None;
        let mut first_b_to_a = None;
        loop {
            let now = Instant::now();
            if first_a_to_b.is_none() && pair.b.flow(&pair.msg_a, thawed, now).count > 0 {
                first_a_to_b = Some(now.duration_since(thawed));
            }
            if first_b_to_a.is_none() && pair.a.flow(&pair.msg_b, thawed, now).count > 0 {
                first_b_to_a = Some(now.duration_since(thawed));
            }
            let mut health = Checks::new();
            pair.check_health(&mut health).await;
            if !health.is_clean() {
                for failure in health.failures() {
                    checks.require(false, || failure.clone());
                }
                break;
            }
            if now >= deadline {
                break;
            }
            tokio::time::sleep((deadline - now).min(POLL_INTERVAL)).await;
        }
        let end = Instant::now().min(deadline);
        let (to_b, to_a) = pair.flows(thawed, end);
        eprintln!(
            "{label}: cycle {cycle}/{DOZE_CYCLES}: a->b count={} first={first_a_to_b:?}, b->a count={} first={first_b_to_a:?}",
            to_b.count, to_a.count
        );
        timings.push(format!(
            "cycle {cycle}: a->b count={} first={first_a_to_b:?}, b->a count={} first={first_b_to_a:?}",
            to_b.count, to_a.count
        ));
        checks.require(to_b.count >= 1, || {
            format!(
                "{label}: cycle {cycle}/{DOZE_CYCLES}: peer-b received no msg_a during {DOZE_AWAKE:?} awake window ({})",
                timings.join("; ")
            )
        });
        checks.require(to_a.count >= 1, || {
            format!(
                "{label}: cycle {cycle}/{DOZE_CYCLES}: peer-a received no msg_b during {DOZE_AWAKE:?} awake window ({})",
                timings.join("; ")
            )
        });
    }

    pair.check_paths(
        &mut checks,
        &format!("{label}: after last cycle"),
        Path::Relay,
        Path::Relay,
    );
    pair.hold_from(
        &mut checks,
        &format!("{label}: holding relay"),
        SETTLE_WINDOW,
    )
    .await;
    pair.finish(checks).await
}

async fn wait_connected(node: &Node, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if node.connect_count() > 0 {
            return Ok(());
        }
        node.check_health().await?;
        if Instant::now() >= deadline {
            bail!(
                "{} did not report CONNECTED within {timeout:?}\n{}",
                node.dev.name(),
                node.output()
            );
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

const ROLE_ATTEMPTS: usize = 16;
/// The longest offline gap that must keep the session: under
/// `Liveness::peer_timeout()` (10 s), with a margin. This does not hold today:
/// the side that starts handshakes offers a new one about 7 s into the
/// silence, and it replaces the live session once the peer is back.
const OFFLINE_KEEP_LIMIT: Duration = Duration::from_secs(9);
/// An offline gap over `Liveness::peer_timeout()` (10 s): both peers must close
/// the session before coming back online. From about 9 to 11 s either outcome
/// is allowed, so no test covers that range.
const OFFLINE_CLOSE: Duration = Duration::from_secs(15);

/// The handshake role of peer-b, the peer that goes offline.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Role {
    Starts,
    Accepts,
}

/// Only the peer with the lower id starts handshakes.
fn role_of_b(pair: &Pair) -> Result<Role> {
    Ok(if pair.b.node_id()? < pair.a.node_id()? {
        Role::Starts
    } else {
        Role::Accepts
    })
}

/// A connected pair and a second site to move to. Ids are random, so a wanted
/// role for peer-b is found by building the pair again.
async fn offline_pair(label: &str, role: Option<Role>) -> Result<(Pair, Site)> {
    for _ in 0..ROLE_ATTEMPTS {
        let plan = Plan::new(label, Kind::Easy, Kind::Easy).await?;
        let site_z = plan.world.add_site("site-z", Kind::Easy).await?;
        let pair = plan.connect(PairOpts::default()).await?;
        let wanted = match role {
            Some(role) => role_of_b(&pair)? == role,
            None => true,
        };
        if wanted {
            return Ok((pair, site_z));
        }
    }
    bail!("{label}: no pair in {ROLE_ATTEMPTS} attempts gave peer-b the wanted handshake role")
}

async fn offline_gap_case(
    label: &str,
    gap: Duration,
    expect_close: bool,
    role: Option<Role>,
) -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let (pair, site_z) = offline_pair(label, role).await?;
    if let Some(role) = role {
        let found = role_of_b(&pair)?;
        anyhow::ensure!(found == role, "{label}: peer-b {found:?}, wanted {role:?}");
        eprintln!("{label}: peer-b {found:?} handshakes");
    }
    let new_wan = site_z
        .router
        .uplink_ip()
        .ok_or_else(|| anyhow!("site-z has no uplink ip"))?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Direct, Path::Direct)
        .await?;

    let iface_b = pair
        .b
        .dev
        .default_iface()
        .ok_or_else(|| anyhow!("peer-b has no default iface"))?;
    let offline_at = Instant::now();
    set_offline(&pair.b.dev).await?;
    tokio::time::sleep(gap).await;
    let closed_a = pair.a.closed_since(offline_at);
    let closed_b = pair.b.closed_since(offline_at);

    iface_b.replug(site_z.router.id()).await?;
    set_online(&pair.b.dev).await?;
    let online = Instant::now();

    if expect_close {
        checks.require(!closed_a.is_empty(), || {
            format!(
                "{label}: peer-a did not report CLOSED during {gap:?} offline gap (closed_a={closed_a:?})"
            )
        });
        checks.require(!closed_b.is_empty(), || {
            format!(
                "{label}: peer-b did not report CLOSED during {gap:?} offline gap (closed_b={closed_b:?})"
            )
        });
        checks.check(
            &format!("{label}: peer-a hears peer-b after coming online"),
            wait_heard(&pair.a, &pair.msg_b, online, EXPECT_TIMEOUT).await,
        );
        checks.check(
            &format!("{label}: peer-b hears peer-a after coming online"),
            wait_heard(&pair.b, &pair.msg_a, online, EXPECT_TIMEOUT).await,
        );
        for node in [&pair.a, &pair.b] {
            let connects = node.connects_since(online);
            checks.require(connects > 0, || {
                format!(
                    "{label}: {} did not establish a new session after coming online (connects_since={connects})",
                    node.dev.name()
                )
            });
        }
        checks.check(
            &format!("{label}: both sides reach direct on site-z"),
            pair.reach_within(Path::Direct, DIRECT_RETURN).await,
        );
        pair.check_peer_address(
            &mut checks,
            &format!("{label}: on site-z"),
            &pair.a,
            new_wan,
        );
    } else {
        let window = RECOVERY_DEFAULT + Duration::from_secs(5);
        pair.observe(
            &mut checks,
            &format!("{label}, after coming online"),
            online,
            window,
            0.0,
            RECOVERY_DEFAULT,
        )
        .await;
        let (to_b, to_a) = pair.flows(online, online + window);
        eprintln!(
            "{label}: longest silence after coming online a->b {:?}, b->a {:?}",
            to_b.max_gap, to_a.max_gap
        );
        checks.check(
            &format!("{label}: both sides reach direct on site-z"),
            pair.reach_within(Path::Direct, DIRECT_RETURN).await,
        );
        pair.check_peer_address(
            &mut checks,
            &format!("{label}: on site-z"),
            &pair.a,
            new_wan,
        );
        let peer_b = role.map_or_else(String::new, |role| format!(", peer-b {role:?}"));
        for node in [&pair.a, &pair.b] {
            let connects = node.connects_since(offline_at);
            let closed = node.closed_since(offline_at);
            checks.require(connects == 0 && closed.is_empty(), || {
                format!(
                    "{label}: offline gap {gap:?}{peer_b}: {} did not keep its session, although \
                     the gap was under the peer timeout: it was replaced or closed \
                     (new CONNECTED={connects}, CLOSED={closed:?})",
                    node.dev.name()
                )
            });
        }
        pair.check_sessions(
            &mut checks,
            &format!("{label}: session survives short offline gap"),
        );
    }

    pair.finish(checks).await
}

#[tokio::test(flavor = "current_thread")]
async fn offline_6s_starting_peer_keeps_the_session() -> Result<()> {
    offline_gap_case(
        "offline_6s_starting_peer_keeps_the_session",
        OFFLINE_SHORT,
        false,
        Some(Role::Starts),
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn offline_6s_accepting_peer_keeps_the_session() -> Result<()> {
    offline_gap_case(
        "offline_6s_accepting_peer_keeps_the_session",
        OFFLINE_SHORT,
        false,
        Some(Role::Accepts),
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn offline_9s_starting_peer_keeps_the_session() -> Result<()> {
    offline_gap_case(
        "offline_9s_starting_peer_keeps_the_session",
        OFFLINE_KEEP_LIMIT,
        false,
        Some(Role::Starts),
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn offline_9s_accepting_peer_keeps_the_session() -> Result<()> {
    offline_gap_case(
        "offline_9s_accepting_peer_keeps_the_session",
        OFFLINE_KEEP_LIMIT,
        false,
        Some(Role::Accepts),
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn offline_15s_closes_and_reconnects() -> Result<()> {
    offline_gap_case(
        "offline_15s_closes_and_reconnects",
        OFFLINE_CLOSE,
        true,
        None,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn offline_60s_closes_and_reconnects() -> Result<()> {
    offline_gap_case(
        "offline_60s_closes_and_reconnects",
        OFFLINE_LONG,
        true,
        None,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn both_peers_roam_at_once() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let label = "both_peers_roam_at_once";
    let plan = Plan::new(label, Kind::Easy, Kind::Easy).await?;
    let site_y = plan.world.add_site("site-y", Kind::Easy).await?;
    let site_z = plan.world.add_site("site-z", Kind::Easy).await?;
    let wan_y = site_y
        .router
        .uplink_ip()
        .ok_or_else(|| anyhow!("site-y has no uplink ip"))?;
    let wan_z = site_z
        .router
        .uplink_ip()
        .ok_or_else(|| anyhow!("site-z has no uplink ip"))?;
    let pair = plan.connect(PairOpts::default()).await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Direct, Path::Direct)
        .await?;

    let iface_a = pair
        .a
        .dev
        .default_iface()
        .ok_or_else(|| anyhow!("peer-a has no default iface"))?;
    let iface_b = pair
        .b
        .dev
        .default_iface()
        .ok_or_else(|| anyhow!("peer-b has no default iface"))?;
    let (res_a, res_b) = tokio::join!(
        iface_a.replug(site_y.router.id()),
        iface_b.replug(site_z.router.id()),
    );
    res_a?;
    res_b?;
    let roamed = Instant::now();

    let window = RECOVERY_DEFAULT + Duration::from_secs(5);
    pair.observe(
        &mut checks,
        "while both peers roam",
        roamed,
        window,
        0.0,
        RECOVERY_DEFAULT,
    )
    .await;
    let (to_b, to_a) = pair.flows(roamed, roamed + window);
    eprintln!(
        "{label}: longest silence after simultaneous roam a->b {:?}, b->a {:?}",
        to_b.max_gap, to_a.max_gap
    );
    pair.check_sessions(&mut checks, "session survives simultaneous roam");
    checks.check(
        "both sides return to direct after simultaneous roam",
        pair.reach_within(Path::Direct, DIRECT_RETURN).await,
    );
    pair.check_peer_address(&mut checks, "after simultaneous roam", &pair.a, wan_z);
    pair.check_peer_address(&mut checks, "after simultaneous roam", &pair.b, wan_y);
    pair.finish(checks).await
}

#[tokio::test(flavor = "current_thread")]
async fn roam_during_the_first_handshake() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let label = "roam_during_the_first_handshake";
    let plan = Plan::new(label, Kind::Easy, Kind::Easy).await?;
    let site_z = plan.world.add_site("site-z", Kind::Easy).await?;
    let new_wan = site_z
        .router
        .uplink_ip()
        .ok_or_else(|| anyhow!("site-z has no uplink ip"))?;
    let iface_b = plan
        .dev_b
        .default_iface()
        .ok_or_else(|| anyhow!("peer-b has no default iface"))?;
    iface_b
        .set_condition(LinkCondition::new().latency_ms(100), LinkDirection::Both)
        .await?;

    let ip_a = lan_ip(&plan.site_a, &plan.dev_a)?;
    let ip_b = lan_ip(&plan.site_b, &plan.dev_b)?;
    let dir_a = tempfile::tempdir()?;
    let dir_b = tempfile::tempdir()?;
    let relays = vec![plan.world.relay.udp()];
    let msg_a = "from-a".to_string();
    let msg_b = "from-b".to_string();

    let node_a = Node::start(
        &plan.dev_a,
        dir_a.path(),
        NodeArgs {
            name: plan.dev_a.name().to_string(),
            relays: relays.clone(),
            tcp_relays: Vec::new(),
            print_address: true,
            message: msg_a.clone(),
            send_interval_ms: DEFAULT_SEND_INTERVAL_MS,
            ..Default::default()
        },
    )
    .await?
    .with_owned_state(dir_a);
    let uri_a = node_a.private_address().await?;

    let before_b = egress_count(&plan.dev_b)?;
    let node_b = Node::start(
        &plan.dev_b,
        dir_b.path(),
        NodeArgs {
            name: plan.dev_b.name().to_string(),
            relays,
            tcp_relays: Vec::new(),
            connect: Some(uri_a),
            message: msg_b.clone(),
            send_interval_ms: DEFAULT_SEND_INTERVAL_MS,
            ..Default::default()
        },
    )
    .await?
    .with_owned_state(dir_b);

    let deadline = Instant::now() + EXPECT_TIMEOUT;
    loop {
        if node_a.connect_count() > 0 || node_b.connect_count() > 0 {
            bail!(
                "{label}: the handshake finished before the roam (connects a={}, b={})",
                node_a.connect_count(),
                node_b.connect_count()
            );
        }
        let now_b = egress_count(&plan.dev_b)?;
        if now_b.packets > before_b.packets {
            eprintln!(
                "{label}: roaming peer-b mid-handshake (egress packets {} -> {}, connects a={}, b={})",
                before_b.packets,
                now_b.packets,
                node_a.connect_count(),
                node_b.connect_count()
            );
            break;
        }
        node_a.check_health().await?;
        node_b.check_health().await?;
        if Instant::now() >= deadline {
            bail!("{label}: peer-b sent no packets before timeout");
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }

    iface_b.replug(site_z.router.id()).await?;
    iface_b
        .set_condition(LinkCondition::new(), LinkDirection::Both)
        .await?;

    let pair = Pair {
        a: node_a,
        b: node_b,
        ip_a,
        ip_b,
        msg_a,
        msg_b,
        interval: Duration::from_millis(DEFAULT_SEND_INTERVAL_MS),
        site_a: plan.site_a,
        site_b: plan.site_b,
        world: plan.world,
    };
    let mut checks = Checks::new();
    let (res_a, res_b) = tokio::join!(
        wait_connected(&pair.a, EXPECT_TIMEOUT),
        wait_connected(&pair.b, EXPECT_TIMEOUT),
    );
    checks.check("peer-a reaches CONNECTED after handshake roam", res_a);
    checks.check("peer-b reaches CONNECTED after handshake roam", res_b);
    pair.check_sessions(&mut checks, "single session after handshake roam");
    checks.check(
        "both sides reach direct after handshake roam",
        pair.reach_within(Path::Direct, DIRECT_RETURN).await,
    );
    pair.check_peer_address(&mut checks, "after handshake roam", &pair.a, new_wan);
    pair.finish(checks).await
}

#[tokio::test(flavor = "current_thread")]
async fn mobile_link_relayed_pair_roams() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let label = "mobile_link_relayed_pair_roams";
    let plan = Plan::new(label, Kind::CgnatHard, Kind::Easy).await?;
    let site_z = plan.world.add_site("site-z", Kind::CgnatHard).await?;
    let iface_a = plan
        .dev_a
        .default_iface()
        .ok_or_else(|| anyhow!("peer-a has no default iface"))?;
    iface_a
        .set_condition(mobile_link(), LinkDirection::Both)
        .await?;
    let pair = plan.connect(PairOpts::default()).await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Relay, Path::Relay)
        .await?;

    let iface_a = pair
        .a
        .dev
        .default_iface()
        .ok_or_else(|| anyhow!("peer-a has no default iface"))?;
    iface_a.replug(site_z.router.id()).await?;
    iface_a
        .set_condition(mobile_link(), LinkDirection::Both)
        .await?;
    let roamed = Instant::now();

    let window = RECOVERY_DEFAULT + Duration::from_secs(5);
    pair.observe(
        &mut checks,
        "while roaming on mobile link",
        roamed,
        window,
        0.0,
        RECOVERY_DEFAULT,
    )
    .await;
    let (to_b, to_a) = pair.flows(roamed, roamed + window);
    eprintln!(
        "{label}: longest silence after relayed roam a->b {:?}, b->a {:?}",
        to_b.max_gap, to_a.max_gap
    );
    pair.check_sessions(&mut checks, "session survives mobile relayed roam");
    pair.hold_from(&mut checks, "after mobile relayed roam", SETTLE_WINDOW)
        .await;
    pair.check_paths(
        &mut checks,
        "after mobile relayed roam",
        Path::Relay,
        Path::Relay,
    );
    checks.check("no TCP relay on peer-a", pair.a.assert_no_tcp_relay());
    checks.check("no TCP relay on peer-b", pair.b.assert_no_tcp_relay());
    pair.finish(checks).await
}

async fn run_tc(dev: &Device, args: &[&str]) -> Result<String> {
    let mut cmd = Command::new("tc");
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = dev.as_root().spawn_command(cmd)?.wait_with_output().await?;
    if !out.status.success() {
        bail!(
            "tc {} failed on {} ({}): {}",
            args.join(" "),
            dev.name(),
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

async fn delay_spike_case(label: &str, opts: PairOpts, want: Path) -> Result<()> {
    let pair = Plan::new(label, Kind::Easy, Kind::Easy)
        .await?
        .connect(opts)
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, want, want).await?;

    let iface_b = pair
        .b
        .dev
        .default_iface()
        .ok_or_else(|| anyhow!("peer-b has no default iface"))?;
    let spike = Instant::now();
    iface_b
        .set_condition(
            LinkCondition::new().latency_ms(RADIO_SPIKE_MS),
            LinkDirection::Both,
        )
        .await?;
    tokio::time::sleep(RADIO_SPIKE).await;
    iface_b
        .set_condition(LinkCondition::new(), LinkDirection::Both)
        .await?;
    let restored = Instant::now();

    pair.observe(
        &mut checks,
        &format!("{label}, after restore"),
        restored,
        RECOVERY_FAST + Duration::from_secs(5),
        0.0,
        RECOVERY_FAST,
    )
    .await;
    pair.check_sessions(
        &mut checks,
        &format!("{label}: session survives {RADIO_SPIKE:?} delay spike of {RADIO_SPIKE_MS} ms"),
    );
    if want == Path::Direct {
        checks.check(
            &format!("{label}: both sides return to direct"),
            pair.reach_within(Path::Direct, DIRECT_RETURN).await,
        );
        pair.check_paths(
            &mut checks,
            &format!("{label}: back on direct"),
            Path::Direct,
            Path::Direct,
        );
        pair.hold_from(
            &mut checks,
            &format!("{label}: holding direct"),
            SETTLE_WINDOW,
        )
        .await;
    } else {
        for (node, peer_ip) in [(&pair.a, pair.ip_b), (&pair.b, pair.ip_a)] {
            let steps = node.steps_since(spike, peer_ip);
            checks.require(steps.churn == 0, || {
                format!(
                    "{label}: {} had {} same-tier churn step(s) since spike; transports={:?}",
                    node.dev.name(),
                    steps.churn,
                    node.transports()
                )
            });
        }
        pair.check_paths(
            &mut checks,
            &format!("{label}: stayed on relay"),
            Path::Relay,
            Path::Relay,
        );
    }
    pair.finish(checks).await
}

#[tokio::test(flavor = "current_thread")]
async fn delay_spike_does_not_drop_the_session() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let direct = delay_spike_case("delay_spike_direct", PairOpts::default(), Path::Direct).await;
    let relay = delay_spike_case(
        "delay_spike_relay",
        PairOpts {
            relay_only: true,
            ..Default::default()
        },
        Path::Relay,
    )
    .await;
    let mut errors = Vec::new();
    if let Err(err) = direct {
        errors.push(format!("direct: {err}"));
    }
    if let Err(err) = relay {
        errors.push(format!("relay: {err}"));
    }
    if !errors.is_empty() {
        bail!("{}", errors.join("\n\n"));
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn handover_blackout_does_not_drop_the_session() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let label = "handover_blackout";
    let pair = Plan::new(label, Kind::Easy, Kind::Easy)
        .await?
        .connect(PairOpts::default())
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Direct, Path::Direct)
        .await?;

    install_udp_block(&pair.site_b.router).await?;
    tokio::time::sleep(HANDOVER_BLACKOUT).await;
    remove_udp_block(&pair.site_b.router).await?;
    let restored = Instant::now();

    pair.observe(
        &mut checks,
        &format!("{label}, after restore"),
        restored,
        RECOVERY_FAST + Duration::from_secs(5),
        0.0,
        RECOVERY_FAST,
    )
    .await;
    pair.check_sessions(
        &mut checks,
        &format!("{label}: session survives {HANDOVER_BLACKOUT:?} UDP blackout"),
    );
    checks.check(
        &format!("{label}: both sides return to direct"),
        pair.reach_within(Path::Direct, DIRECT_RETURN).await,
    );
    pair.check_paths(
        &mut checks,
        &format!("{label}: back on direct"),
        Path::Direct,
        Path::Direct,
    );
    pair.hold_from(
        &mut checks,
        &format!("{label}: holding direct"),
        SETTLE_WINDOW,
    )
    .await;
    pair.finish(checks).await
}

#[tokio::test(flavor = "current_thread")]
async fn first_packet_after_idle_is_late() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let label = "first_packet_after_idle_is_late";
    let pair = Plan::new(label, Kind::Easy, Kind::Easy)
        .await?
        .connect(PairOpts {
            send_interval_ms: Some(35_000),
            ..Default::default()
        })
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Direct, Path::Direct)
        .await?;

    watch_health(
        &[&pair.a, &pair.b],
        &[&pair.world.relay],
        &mut checks,
        Instant::now() + Duration::from_secs(20),
    )
    .await;

    let iface_b = pair
        .b
        .dev
        .default_iface()
        .ok_or_else(|| anyhow!("peer-b has no default iface"))?;
    iface_b
        .set_condition(LinkCondition::new().latency_ms(1500), LinkDirection::Both)
        .await?;
    tokio::time::sleep(Duration::from_secs(2)).await;
    iface_b
        .set_condition(LinkCondition::new(), LinkDirection::Both)
        .await?;

    watch_health(
        &[&pair.a, &pair.b],
        &[&pair.world.relay],
        &mut checks,
        Instant::now() + Duration::from_secs(40),
    )
    .await;

    pair.check_undisturbed(&mut checks, "after late packet following idle");
    pair.check_paths(
        &mut checks,
        "after late packet following idle",
        Path::Direct,
        Path::Direct,
    );
    pair.finish(checks).await
}

#[tokio::test(flavor = "current_thread")]
async fn deep_uplink_queue_keeps_the_session() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let label = "deep_uplink_queue_keeps_the_session";
    let pair = Plan::new(label, Kind::Easy, Kind::Easy)
        .await?
        .connect(PairOpts {
            message_b: Some("x".repeat(1024)),
            send_interval_ms: Some(20),
            ..Default::default()
        })
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Direct, Path::Direct)
        .await?;

    let iface_b = pair
        .b
        .dev
        .default_iface()
        .ok_or_else(|| anyhow!("peer-b has no default iface"))?;
    let ifname = iface_b.name().to_string();
    iface_b
        .set_condition(LinkCondition::new().rate_kbit(128), LinkDirection::Egress)
        .await?;
    let qdisc_before = run_tc(&pair.b.dev, &["qdisc", "show", "dev", &ifname]).await?;
    eprintln!(
        "{label}: qdisc after rate_kbit(128):\n{}",
        qdisc_before.trim()
    );
    run_tc(
        &pair.b.dev,
        &[
            "qdisc", "change", "dev", &ifname, "root", "handle", "1:", "netem", "limit", "200",
        ],
    )
    .await?;
    let qdisc_after = run_tc(&pair.b.dev, &["qdisc", "show", "dev", &ifname]).await?;
    eprintln!(
        "{label}: qdisc after netem limit 200:\n{}",
        qdisc_after.trim()
    );

    let start = Instant::now();
    let end = watch_health(
        &[&pair.a, &pair.b],
        &[&pair.world.relay],
        &mut checks,
        start + Duration::from_secs(30),
    )
    .await;
    let qdisc_stats = run_tc(&pair.b.dev, &["-s", "qdisc", "show", "dev", &ifname]).await?;
    eprintln!("{label}: qdisc stats after 30s:\n{}", qdisc_stats.trim());

    let from_b = pair.a.flow(&pair.msg_b, start, end);
    eprintln!(
        "{label}: peer-a received {} msg_b in {:?} (max_gap={:?}); transports a={:?} b={:?}",
        from_b.count,
        end.duration_since(start),
        from_b.max_gap,
        pair.a.transports(),
        pair.b.transports()
    );
    for node in [&pair.a, &pair.b] {
        let closed = node.closed();
        checks.require(closed.is_empty(), || {
            format!(
                "{label}: {} reported CLOSED during deep uplink queue: {closed:?}",
                node.dev.name()
            )
        });
    }
    checks.require(from_b.count >= 100, || {
        format!(
            "{label}: peer-a received only {} msg_b over 30 s (expected at least 100)",
            from_b.count
        )
    });

    iface_b
        .set_condition(LinkCondition::new(), LinkDirection::Egress)
        .await?;
    let qdisc_cleared = run_tc(&pair.b.dev, &["qdisc", "show", "dev", &ifname]).await?;
    eprintln!("{label}: qdisc after clear:\n{}", qdisc_cleared.trim());

    checks.check(
        &format!("{label}: both sides return to direct"),
        pair.reach_within(Path::Direct, DIRECT_RETURN).await,
    );
    pair.hold_from(
        &mut checks,
        &format!("{label}: holding direct after removing cap"),
        SETTLE_WINDOW,
    )
    .await;
    pair.finish(checks).await
}

#[tokio::test(flavor = "current_thread")]
async fn asymmetric_link_goes_direct() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = Plan::new("asymmetric_link_goes_direct", Kind::Easy, Kind::Easy).await?;
    let iface_b = plan
        .dev_b
        .default_iface()
        .ok_or_else(|| anyhow!("peer-b has no default iface"))?;
    iface_b
        .set_condition(
            LinkCondition::new().rate_kbit(128).latency_ms(60),
            LinkDirection::Egress,
        )
        .await?;
    iface_b
        .set_condition(
            LinkCondition::new().rate_kbit(4000).latency_ms(60),
            LinkDirection::Ingress,
        )
        .await?;
    let pair = plan.connect(PairOpts::default()).await?;
    pair.hold(Path::Direct, Path::Direct).await
}

async fn idle_budget_case(label: &str, opts: PairOpts, want: Path, max_packets: u64) -> Result<()> {
    let pair = Plan::new(label, Kind::Easy, Kind::Easy)
        .await?
        .connect(opts)
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, want, want).await?;

    watch_health(
        &[&pair.a, &pair.b],
        &[&pair.world.relay],
        &mut checks,
        Instant::now() + Duration::from_secs(15),
    )
    .await;

    let before_a = egress_count(&pair.a.dev)?;
    let before_b = egress_count(&pair.b.dev)?;
    watch_health(
        &[&pair.a, &pair.b],
        &[&pair.world.relay],
        &mut checks,
        Instant::now() + IDLE_WINDOW,
    )
    .await;
    let after_a = egress_count(&pair.a.dev)?;
    let after_b = egress_count(&pair.b.dev)?;

    let packets_a = after_a.packets.saturating_sub(before_a.packets);
    let bytes_a = after_a.bytes.saturating_sub(before_a.bytes);
    let packets_b = after_b.packets.saturating_sub(before_b.packets);
    let bytes_b = after_b.bytes.saturating_sub(before_b.bytes);
    eprintln!(
        "{label}: idle over {IDLE_WINDOW:?}: peer-a {packets_a} packets ({bytes_a} bytes), peer-b {packets_b} packets ({bytes_b} bytes), limit 1..={max_packets}"
    );

    for (name, packets, bytes) in [
        (pair.a.dev.name(), packets_a, bytes_a),
        (pair.b.dev.name(), packets_b, bytes_b),
    ] {
        checks.require(packets >= 1, || {
            format!("{label}: {name} sent 0 packets ({bytes} bytes) over {IDLE_WINDOW:?}")
        });
        checks.require(packets <= max_packets, || {
            format!(
                "{label}: {name} sent {packets} packets ({bytes} bytes) over {IDLE_WINDOW:?}, exceeding budget {max_packets}"
            )
        });
    }
    pair.finish(checks).await
}

#[tokio::test(flavor = "current_thread")]
async fn idle_session_stays_within_its_packet_budget() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let direct = idle_budget_case(
        "idle_budget_direct",
        PairOpts {
            send_interval_ms: Some(3_600_000),
            ..Default::default()
        },
        Path::Direct,
        IDLE_DIRECT_MAX_PACKETS,
    )
    .await;
    let relay = idle_budget_case(
        "idle_budget_relay",
        PairOpts {
            relay_only: true,
            send_interval_ms: Some(3_600_000),
            ..Default::default()
        },
        Path::Relay,
        IDLE_RELAY_MAX_PACKETS,
    )
    .await;
    let mut errors = Vec::new();
    if let Err(err) = direct {
        errors.push(format!("direct: {err}"));
    }
    if let Err(err) = relay {
        errors.push(format!("relay: {err}"));
    }
    if !errors.is_empty() {
        bail!("{}", errors.join("\n\n"));
    }
    Ok(())
}

async fn ipv4_home_site(world: &World, name: &str) -> Result<Site> {
    let router = world
        .lab
        .add_router(name)
        .preset(RouterPreset::Home)
        .ip_support(IpSupport::V4Only)
        .build()
        .await?;
    pin_bridge_addresses(&router).await?;
    Ok(Site {
        router,
        outer: None,
        udp_blocked: false,
    })
}

fn nat64_relay_addr(relay_v4: SocketAddr) -> Result<SocketAddr> {
    let IpAddr::V4(ip) = relay_v4.ip() else {
        bail!("expected IPv4 relay address, got {relay_v4}");
    };
    Ok(SocketAddr::new(IpAddr::V6(nat64(ip)), relay_v4.port()))
}

fn direct_family(pair: &Pair) -> Vec<Option<bool>> {
    [&pair.a, &pair.b]
        .iter()
        .map(|node| match node.transports().last() {
            Some(Transport::Direct(addr)) => Some(addr.is_ipv6()),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "current_thread")]
async fn nat64_phone_reaches_an_ipv4_peer_through_the_relay() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let label = "nat64_phone_ipv4_relay";
    let world = World::dual_stack(label).await?;
    let site_a = world.add_nat64_site("site-nat64").await?;
    let site_b = ipv4_home_site(&world, "site-v4").await?;
    let dev_a = site_a.add_peer(&world, "peer-a").await?;
    let dev_b = site_b.add_peer(&world, "peer-b").await?;
    let relay_v4 = world.relay.udp();
    let relay_64 = nat64_relay_addr(relay_v4)?;
    let plan = Plan {
        dev_a,
        dev_b,
        site_a,
        site_b,
        world,
    };
    let pair = plan
        .connect(PairOpts {
            listen_v6: true,
            relays_a: Some(vec![relay_64]),
            relays_b: Some(vec![relay_v4]),
            ..Default::default()
        })
        .await?;
    let mut checks = Checks::new();
    let (res_a, res_b) = tokio::join!(
        wait_connected(&pair.a, EXPECT_TIMEOUT),
        wait_connected(&pair.b, EXPECT_TIMEOUT),
    );
    checks.check("peer-a reaches CONNECTED", res_a);
    checks.check("peer-b reaches CONNECTED", res_b);
    let settled_at = Instant::now();
    pair.check_paths(
        &mut checks,
        "after connecting through NAT64",
        Path::Relay,
        Path::Relay,
    );
    pair.hold_from(&mut checks, "holding relay through NAT64", SETTLE_WINDOW)
        .await;
    for (node, peer_ip) in [(&pair.a, pair.ip_b), (&pair.b, pair.ip_a)] {
        let steps = node.steps_since(settled_at, peer_ip);
        checks.require(steps.churn == 0, || {
            format!(
                "{label}: {} had {} same-tier churn step(s) while holding relay; transports={:?}",
                node.dev.name(),
                steps.churn,
                node.transports()
            )
        });
    }
    pair.check_paths(
        &mut checks,
        "after holding relay through NAT64",
        Path::Relay,
        Path::Relay,
    );
    pair.finish(checks).await
}

#[tokio::test(flavor = "current_thread")]
async fn nat64_phone_goes_direct_to_a_dual_stack_peer() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let label = "nat64_phone_dual_stack_direct";
    let world = World::dual_stack(label).await?;
    let site_a = world.add_nat64_site("site-nat64").await?;
    let site_b = world.add_v6_site("site-dual", RouterPreset::Home).await?;
    let dev_a = site_a.add_peer(&world, "peer-a").await?;
    let dev_b = site_b.add_peer(&world, "peer-b").await?;
    let relay_v4 = world.relay.udp();
    let relay_64 = nat64_relay_addr(relay_v4)?;
    let plan = Plan {
        dev_a,
        dev_b,
        site_a,
        site_b,
        world,
    };
    let pair = plan
        .connect(PairOpts {
            listen_v6: true,
            relays_a: Some(vec![relay_64]),
            relays_b: Some(vec![relay_v4]),
            ..Default::default()
        })
        .await?;
    let mut checks = Checks::new();
    checks.check(
        "both sides reach direct over IPv6",
        pair.reach_within(Path::Direct, DIRECT_RETURN).await,
    );
    pair.hold_from(
        &mut checks,
        "holding direct from NAT64 to dual-stack",
        SETTLE_WINDOW,
    )
    .await;
    let family = direct_family(&pair);
    eprintln!("{label}: direct path over IPv6 per side: {family:?}");
    checks.require(family.iter().all(|side| *side == Some(true)), || {
        format!(
            "{label}: expected direct IPv6 path on both sides, got {family:?} (a={:?} b={:?})",
            pair.a.transports(),
            pair.b.transports()
        )
    });
    pair.finish(checks).await
}

#[tokio::test(flavor = "current_thread")]
async fn roam_from_ipv4_wifi_to_nat64_cellular() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let label = "roam_ipv4_wifi_to_nat64";
    let world = World::dual_stack(label).await?;
    let site_a = ipv4_home_site(&world, "site-wifi-v4").await?;
    let site_nat64 = world.add_nat64_site("site-cell-nat64").await?;
    let site_b = ipv4_home_site(&world, "site-peer-v4").await?;
    let dev_a = site_a.add_peer(&world, "peer-a").await?;
    let dev_b = site_b.add_peer(&world, "peer-b").await?;
    let relay_v4 = world.relay.udp();
    let relay_64 = nat64_relay_addr(relay_v4)?;
    let plan = Plan {
        dev_a,
        dev_b,
        site_a,
        site_b,
        world,
    };
    let pair = plan
        .connect(PairOpts {
            listen_v6: true,
            relays_a: Some(vec![relay_v4, relay_64]),
            relays_b: Some(vec![relay_v4]),
            ..Default::default()
        })
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Relay, Path::Relay)
        .await?;

    let iface_a = pair
        .a
        .dev
        .default_iface()
        .ok_or_else(|| anyhow!("peer-a has no default iface"))?;
    iface_a.replug(site_nat64.router.id()).await?;
    let roamed = Instant::now();

    let window = RECOVERY_DEFAULT + Duration::from_secs(5);
    pair.observe(
        &mut checks,
        "after roaming from IPv4 Wi-Fi to NAT64 cellular",
        roamed,
        window,
        0.0,
        RECOVERY_DEFAULT,
    )
    .await;
    let (to_b, to_a) = pair.flows(roamed, roamed + window);
    eprintln!(
        "{label}: longest silence after IPv4->NAT64 roam a->b {:?}, b->a {:?}; transports a={:?} b={:?}",
        to_b.max_gap,
        to_a.max_gap,
        pair.a.transports(),
        pair.b.transports()
    );
    pair.check_sessions(&mut checks, "session survives IPv4->NAT64 roam");
    pair.check_paths(
        &mut checks,
        "after IPv4->NAT64 roam",
        Path::Relay,
        Path::Relay,
    );
    pair.hold_from(
        &mut checks,
        "holding relay after IPv4->NAT64 roam",
        SETTLE_WINDOW,
    )
    .await;
    pair.finish(checks).await
}
