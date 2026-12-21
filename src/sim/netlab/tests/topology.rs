#![cfg(target_os = "linux")]

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use mesh_netlab::{
    Checks, DEFAULT_SEND_INTERVAL_MS, EXPECT_TIMEOUT, Kind, Node, NodeArgs, Pair, PairOpts, Path,
    Plan, REGION_DELAY_MS, SECOND, SETTLE_WINDOW, STEADY_MIN_RATIO, SiteOpts, Transport, World,
    min_messages, watch_health,
};
use patchbay::{Router, RouterPreset};

const LONGER_MS: u32 = 175;

#[ctor::ctor(unsafe)]
fn init() {
    mesh_netlab::init();
}

#[derive(Clone, Copy)]
enum Place {
    Us,
    Eu,
    Asia,
}

fn region(world: &World, place: Place) -> Result<Router> {
    let regions = world
        .regions
        .as_ref()
        .ok_or_else(|| anyhow!("world has no regions"))?;
    Ok(match place {
        Place::Us => regions.us.clone(),
        Place::Eu => regions.eu.clone(),
        Place::Asia => regions.asia.clone(),
    })
}

async fn region_plan(
    label: &str,
    kind_a: Kind,
    place_a: Place,
    kind_b: Kind,
    place_b: Place,
) -> Result<Plan> {
    let world = World::with_regions(label).await?;
    let opts = |place| -> Result<SiteOpts> {
        Ok(SiteOpts {
            region: Some(region(&world, place)?),
            ..Default::default()
        })
    };
    let site_a = world
        .add_site_with("site-a", kind_a, opts(place_a)?)
        .await?;
    let site_b = world
        .add_site_with("site-b", kind_b, opts(place_b)?)
        .await?;
    let dev_a = site_a.add_peer(&world, "peer-a").await?;
    let dev_b = site_b.add_peer(&world, "peer-b").await?;
    Ok(Plan {
        dev_a,
        dev_b,
        site_a,
        site_b,
        world,
    })
}

#[tokio::test(flavor = "current_thread")]
async fn cross_region_pair_direct() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = region_plan(
        "cross_region_pair_direct",
        Kind::Easy,
        Place::Us,
        Kind::Easy,
        Place::Eu,
    )
    .await?;
    let pair = plan.connect(PairOpts::default()).await?;
    pair.hold(Path::Direct, Path::Direct).await
}

#[tokio::test(flavor = "current_thread")]
async fn cross_region_pair_relayed() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = region_plan(
        "cross_region_pair_relayed",
        Kind::Hard,
        Place::Eu,
        Kind::Hard,
        Place::Asia,
    )
    .await?;
    let pair = plan.connect(PairOpts::default()).await?;
    pair.hold(Path::Relay, Path::Relay).await
}

async fn nearest_relay_with_order(label: &str, near_first: bool) -> Result<()> {
    let plan = region_plan(label, Kind::Hard, Place::Eu, Kind::Hard, Place::Eu).await?;
    let near = plan
        .world
        .add_relay_at("relay-eu", &region(&plan.world, Place::Eu)?)
        .await?;
    let far_addr = plan.world.relay.udp();
    let near_addr = near.udp();
    let relays = if near_first {
        vec![near_addr, far_addr]
    } else {
        vec![far_addr, near_addr]
    };
    let pair = plan
        .connect(PairOpts {
            relays_a: Some(relays.clone()),
            tcp_relays_a: Some(vec![]),
            relays_b: Some(relays),
            tcp_relays_b: Some(vec![]),
            ..Default::default()
        })
        .await?;
    let mut checks = Checks::new();
    let (res_a, res_b) = tokio::join!(
        pair.a.wait_transport(Transport::Relayed(near_addr)),
        pair.b.wait_transport(Transport::Relayed(near_addr))
    );
    checks.check("peer-a uses the relay in its own region", res_a);
    checks.check("peer-b uses the relay in its own region", res_b);
    pair.hold_from(&mut checks, "on the nearest relay", SETTLE_WINDOW)
        .await;
    pair.check_logs(&mut checks, "logs");
    let near_only = vec![Transport::Relayed(near_addr)];
    let far_then_near = vec![Transport::Relayed(far_addr), Transport::Relayed(near_addr)];
    for node in [&pair.a, &pair.b] {
        let seen = node.transports();
        checks.require(
            seen == near_only || seen == far_then_near,
            || {
                format!(
                    "{} should end on the relay in its region {near_addr} after at most one move, got {seen:?}",
                    node.dev.name()
                )
            },
        );
    }
    pair.check_sessions(&mut checks, "session while choosing a relay");
    checks.check("near relay", near.check_health().await);
    pair.finish(checks).await
}

#[tokio::test(flavor = "current_thread")]
async fn nearest_relay_is_chosen() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    nearest_relay_with_order("nearest_relay_is_chosen", false).await
}

#[tokio::test(flavor = "current_thread")]
async fn nearest_relay_is_chosen_near_first() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    nearest_relay_with_order("nearest_relay_is_chosen_near_first", true).await
}

#[tokio::test(flavor = "current_thread")]
async fn region_reroute_keeps_session() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let plan = region_plan(
        "region_reroute_keeps_session",
        Kind::Easy,
        Place::Us,
        Kind::Easy,
        Place::Eu,
    )
    .await?;
    let us = region(&plan.world, Place::Us)?;
    let pair = plan.connect(PairOpts::default()).await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Direct, Path::Direct)
        .await?;
    let before_longer = Instant::now();
    pair.world
        .set_region_delay(&us, REGION_DELAY_MS[0] + LONGER_MS)
        .await?;
    let rerouted = Instant::now();
    pair.observe(
        &mut checks,
        "after the route between the regions got longer",
        rerouted,
        Duration::from_secs(15),
        0.85,
        Duration::from_secs(2),
    )
    .await;
    pair.check_paths(
        &mut checks,
        "after the route between the regions got longer",
        Path::Direct,
        Path::Direct,
    );
    for (node, peer_ip) in [(&pair.a, pair.ip_b), (&pair.b, pair.ip_a)] {
        let steps = node.steps_since(before_longer, peer_ip);
        checks.require(
            steps.downgrades == 0 && steps.churn == 0 && !steps.tcp_relay,
            || {
                format!(
                    "{} changed path during the delay increase ({steps:?}): {:?}",
                    node.dev.name(),
                    node.transports()
                )
            },
        );
    }
    pair.hold_from(&mut checks, "on the longer route", SETTLE_WINDOW)
        .await;
    let before_restore = Instant::now();
    pair.world.set_region_delay(&us, REGION_DELAY_MS[0]).await?;
    let restored = Instant::now();
    pair.observe(
        &mut checks,
        "after the short route came back",
        restored,
        Duration::from_secs(15),
        0.85,
        Duration::from_secs(2),
    )
    .await;
    pair.check_paths(
        &mut checks,
        "after the short route came back",
        Path::Direct,
        Path::Direct,
    );
    for (node, peer_ip) in [(&pair.a, pair.ip_b), (&pair.b, pair.ip_a)] {
        let steps = node.steps_since(before_restore, peer_ip);
        checks.require(
            steps.downgrades == 0 && steps.churn == 0 && !steps.tcp_relay,
            || {
                format!(
                    "{} changed path while restoring the short route ({steps:?}): {:?}",
                    node.dev.name(),
                    node.transports()
                )
            },
        );
    }
    pair.hold_from(&mut checks, "on the short route again", SETTLE_WINDOW)
        .await;
    pair.check_sessions(&mut checks, "session survives a route change");
    pair.finish(checks).await
}

const MESH_SIZE: usize = 8;

#[tokio::test(flavor = "current_thread")]
async fn full_mesh_of_eight_nodes() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("full_mesh_of_eight_nodes").await?;
    let backup = world.add_relay("backup", None, &[]).await?;
    let relays = vec![world.relay.udp(), backup.udp()];
    let mut sites = Vec::with_capacity(MESH_SIZE);
    let mut devs = Vec::with_capacity(MESH_SIZE);
    for index in 0..MESH_SIZE {
        let name = format!("n{index}");
        let site = world.add_site(&format!("site-{name}"), Kind::Easy).await?;
        let dev = site.add_peer(&world, &format!("peer-{name}")).await?;
        sites.push(site);
        devs.push((name, dev));
    }
    let mut nodes: Vec<Node> = Vec::new();
    let mut uris: Vec<String> = Vec::new();
    for (name, dev) in &devs {
        let dir = tempfile::tempdir()?;
        let node = Node::start(
            dev,
            dir.path(),
            NodeArgs {
                name: name.clone(),
                relays: relays.clone(),
                connect: uris.first().cloned(),
                print_address: true,
                message: format!("from-{name}"),
                also_connect: uris.iter().skip(1).cloned().collect(),
                ..Default::default()
            },
        )
        .await?
        .with_owned_state(dir);
        uris.push(node.private_address().await?);
        nodes.push(node);
    }
    let _sites = sites;
    let mut checks = Checks::new();
    let refs: Vec<&Node> = nodes.iter().collect();
    let mut ids = Vec::new();
    let id_deadline = Instant::now() + Duration::from_secs(5);
    for node in &nodes {
        let id = loop {
            match node.node_id() {
                Ok(id) => break id,
                Err(err) if Instant::now() >= id_deadline => return Err(err),
                Err(_) => {
                    node.check_health().await?;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        };
        ids.push(id);
    }
    let all_direct = || {
        nodes.iter().enumerate().all(|(i, node)| {
            ids.iter().enumerate().all(|(j, id)| {
                i == j
                    || node
                        .peer_history(id)
                        .last()
                        .is_some_and(|t| t.path(Ipv4Addr::UNSPECIFIED) == Path::Direct)
            })
        })
    };
    let deadline = Instant::now() + EXPECT_TIMEOUT + EXPECT_TIMEOUT;
    let mut reached_all_direct = false;
    while Instant::now() < deadline {
        if all_direct() {
            reached_all_direct = true;
            break;
        }
        watch_health(
            &refs,
            &[&world.relay, &backup],
            &mut checks,
            Instant::now() + Duration::from_millis(250),
        )
        .await;
        if !checks.is_clean() {
            break;
        }
    }
    if !reached_all_direct {
        reached_all_direct = all_direct();
    }
    checks.require(reached_all_direct, || {
        "full mesh did not reach direct on all 28 pairs before the deadline".to_string()
    });
    let marks: Vec<usize> = nodes.iter().map(Node::transport_count).collect();
    let start = Instant::now();
    let end = watch_health(
        &refs,
        &[&world.relay, &backup],
        &mut checks,
        start + SETTLE_WINDOW,
    )
    .await;
    let interval = Duration::from_millis(DEFAULT_SEND_INTERVAL_MS);
    let window = end.duration_since(start);
    let expected = window.as_secs_f64() / interval.as_secs_f64();
    let min_count = min_messages(window, interval, STEADY_MIN_RATIO);
    for ((i, node), before) in nodes.iter().enumerate().zip(marks) {
        let extra = node.transport_count().saturating_sub(before);
        checks.require(extra == 0, || {
            format!(
                "n{i} changed path {extra} time(s) during the {SETTLE_WINDOW:?} direct hold: {:?}",
                node.peer_transports()
            )
        });
        for (j, id) in ids.iter().enumerate() {
            if i == j {
                continue;
            }
            checks.check(
                "mesh path",
                node.assert_peer_stable(id, &format!("n{j}"), Path::Direct, Ipv4Addr::UNSPECIFIED),
            );
            let text = format!("from-n{j}");
            let flow = node.flow_from(id, &text, start, end);
            checks.require(flow.count >= min_count && flow.max_gap <= SECOND, || {
                format!(
                    "n{i} heard {} of ~{expected:.0} {text:?} in {window:?}, longest silence {:?}",
                    flow.count, flow.max_gap
                )
            });
        }
        checks.require(
            node.connect_count() == MESH_SIZE - 1 && node.closed().is_empty(),
            || {
                format!(
                    "n{i} connected {} time(s) for {} peers, closed={:?}",
                    node.connect_count(),
                    MESH_SIZE - 1,
                    node.closed()
                )
            },
        );
        checks.check("tcp relay", node.assert_no_tcp_relay());
        checks.check("errors", node.assert_no_errors());
        checks.check("logs", node.assert_clean_logs());
    }
    mesh_report(checks, &nodes, &[&world.relay, &backup])
}

fn mesh_report(checks: Checks, nodes: &[Node], relays: &[&mesh_netlab::Relay]) -> Result<()> {
    if let Err(err) = checks.finish() {
        let mut report = err.to_string();
        for (i, node) in nodes.iter().enumerate() {
            report.push_str(&format!(
                "\n--- n{i} {:?} ---\n{}",
                node.peer_transports(),
                node.output()
            ));
        }
        for (i, relay) in relays.iter().enumerate() {
            report.push_str(&format!("\n--- relay{i} ---\n{}", relay.output()));
        }
        bail!("{report}");
    }
    Ok(())
}

async fn v6_plan(label: &str, preset_a: RouterPreset, preset_b: RouterPreset) -> Result<Plan> {
    let world = World::dual_stack(label).await?;
    let site_a = world.add_v6_site("site-a", preset_a).await?;
    let site_b = world.add_v6_site("site-b", preset_b).await?;
    let dev_a = site_a.add_peer(&world, "peer-a").await?;
    let dev_b = site_b.add_peer(&world, "peer-b").await?;
    Ok(Plan {
        dev_a,
        dev_b,
        site_a,
        site_b,
        world,
    })
}

fn v6_relays(world: &World, opts: PairOpts) -> Result<PairOpts> {
    let udp = vec![world.relay.udp_v6()?];
    Ok(PairOpts {
        relays_a: Some(udp.clone()),
        relays_b: Some(udp),
        ..opts
    })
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

async fn v6_pair(
    label: &str,
    preset_a: RouterPreset,
    preset_b: RouterPreset,
    relay_over_v6: bool,
    must_be_v6: bool,
) -> Result<()> {
    let plan = v6_plan(label, preset_a, preset_b).await?;
    let opts = PairOpts {
        listen_v6: true,
        ..Default::default()
    };
    let opts = if relay_over_v6 {
        v6_relays(&plan.world, opts)?
    } else {
        opts
    };
    let pair = plan.connect(opts).await?;
    let mut checks = Checks::new();
    pair.check_held(&mut checks, Path::Direct, Path::Direct)
        .await;
    let family = direct_family(&pair);
    eprintln!("{label}: direct path over IPv6 per side: {family:?}");
    if must_be_v6 {
        checks.require(family.iter().all(|side| *side == Some(true)), || {
            format!(
                "a pair that can only learn IPv6 addresses is not on a direct IPv6 path: a={:?} b={:?}",
                pair.a.transports(),
                pair.b.transports()
            )
        });
    }
    pair.finish(checks).await
}

#[tokio::test(flavor = "current_thread")]
async fn dual_stack_homes_direct() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    v6_pair(
        "dual_stack_homes_direct",
        RouterPreset::Home,
        RouterPreset::Home,
        false,
        true,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn dual_stack_homes_with_ipv6_relay_direct() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    v6_pair(
        "dual_stack_homes_with_ipv6_relay_direct",
        RouterPreset::Home,
        RouterPreset::Home,
        true,
        true,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn ipv6_only_node_and_dual_stack_home_direct() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    v6_pair(
        "ipv6_only_node_and_dual_stack_home_direct",
        RouterPreset::Home,
        RouterPreset::IspV6,
        true,
        true,
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn ipv6_only_pair_direct() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    v6_pair(
        "ipv6_only_pair_direct",
        RouterPreset::IspV6,
        RouterPreset::IspV6,
        true,
        true,
    )
    .await
}
