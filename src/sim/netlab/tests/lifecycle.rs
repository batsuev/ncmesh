#![cfg(target_os = "linux")]

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use mesh_netlab::{
    Checks, DEFAULT_SEND_INTERVAL_MS, EXPECT_TIMEOUT, Kind, Node, Pair, PairOpts, Path, Plan,
    RESUME_LIMIT, Relay, SECOND, SETTLE_WINDOW, STEADY_MIN_RATIO, World, min_messages,
    watch_health,
};

#[ctor::ctor(unsafe)]
fn init() {
    mesh_netlab::init();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Who {
    Dialer,
    Listener,
    Both,
    Each,
}

const ROLE_ATTEMPTS: usize = 16;

struct Case {
    label: &'static str,
    a: Kind,
    b: Kind,
    want: Path,
    who: Who,
    graceful: bool,
    relay_down: bool,
    contacts: bool,
    forget_private: bool,
    survivor_dials: bool,
}

impl Case {
    fn new(label: &'static str, a: Kind, b: Kind, want: Path, who: Who) -> Self {
        Self {
            label,
            a,
            b,
            want,
            who,
            graceful: false,
            relay_down: false,
            contacts: false,
            forget_private: false,
            survivor_dials: false,
        }
    }
}

struct Side<'a> {
    node: &'a Node,
    peer_ip: Ipv4Addr,
    hears: &'a str,
    restarted: bool,
}

async fn check_resumed(
    checks: &mut Checks,
    what: &str,
    sides: [Side<'_>; 2],
    relays: &[&Relay],
    since: Instant,
    want: Path,
) {
    let (res_0, res_1) = tokio::join!(
        sides[0]
            .node
            .wait_new_path(want, sides[0].peer_ip, since, EXPECT_TIMEOUT),
        sides[1]
            .node
            .wait_new_path(want, sides[1].peer_ip, since, EXPECT_TIMEOUT)
    );
    checks.check(what, res_0);
    checks.check(what, res_1);
    let marks = [
        sides[0].node.transport_count(),
        sides[1].node.transport_count(),
    ];
    let settle_start = Instant::now();
    let end = watch_health(
        &[sides[0].node, sides[1].node],
        relays,
        checks,
        settle_start + SETTLE_WINDOW,
    )
    .await;
    let interval = Duration::from_millis(DEFAULT_SEND_INTERVAL_MS);
    let settle_window = end.duration_since(settle_start);
    let min_steady = min_messages(settle_window, interval, STEADY_MIN_RATIO);
    let expected_steady = settle_window.as_secs_f64() / interval.as_secs_f64();
    for (side, mark) in sides.iter().zip(marks) {
        let name = side.node.dev.name();
        let first = side.node.flow(side.hears, since, since + RESUME_LIMIT);
        checks.require(first.count > 0, || {
            format!(
                "{what}: {name} heard no {:?} within {RESUME_LIMIT:?} of the restart",
                side.hears
            )
        });
        let steady = side.node.flow(side.hears, settle_start, end);
        checks.require(
            steady.count >= min_steady && steady.max_gap <= SECOND,
            || {
                format!(
                    "{what}: {name} heard {} of ~{expected_steady:.0} {:?} once reconnected, longest silence {:?}",
                    steady.count, side.hears, steady.max_gap
                )
            },
        );
        let moves = side.node.transport_count().saturating_sub(mark);
        checks.require(moves == 0, || {
            format!(
                "{what}: {name} changed path {moves} more time(s) after reconnecting; transports={:?}",
                side.node.transports()
            )
        });
        if side.restarted {
            checks.check(what, side.node.assert_single_session());
            checks.check(what, side.node.assert_no_downgrades(side.peer_ip));
            checks.check(what, side.node.assert_no_churn(side.peer_ip));
            if want != Path::RelayTcp {
                checks.check(what, side.node.assert_no_tcp_relay());
            }
        } else {
            let reconnects = side.node.connects_since(since);
            checks.require(reconnects == 1, || {
                format!(
                    "{what}: {name} opened {reconnects} session(s) after the restart (expected 1); closed={:?}",
                    side.node.closed_since(since)
                )
            });
            let closed_after_restart = side.node.closed_since(since);
            checks.require(closed_after_restart.len() <= 1, || {
                format!(
                    "{what}: {name} closed its session {} time(s) after the restart: {closed_after_restart:?}",
                    closed_after_restart.len()
                )
            });
            let settled_reconnects = side.node.connects_since(settle_start);
            let settled_closed = side.node.closed_since(settle_start);
            checks.require(settled_reconnects == 0 && settled_closed.is_empty(), || {
                format!(
                    "{what}: {name} churned sessions once settled (connects={settled_reconnects}, closed={settled_closed:?})"
                )
            });
            let steps = side.node.steps_since(since, side.peer_ip);
            checks.require(steps.downgrades <= 1, || {
                format!(
                    "{what}: {name} downgraded its path {} time(s) while its peer restarted (one fallback is expected); transports={:?}",
                    steps.downgrades,
                    side.node.transports()
                )
            });
            checks.require(steps.churn == 0, || {
                format!(
                    "{what}: {name} migrated {} time(s) within the same tier while its peer restarted; transports={:?}",
                    steps.churn,
                    side.node.transports()
                )
            });
            checks.require(want == Path::RelayTcp || !steps.tcp_relay, || {
                format!(
                    "{what}: {name} used the TCP relay while its peer restarted although its network does not block UDP; transports={:?}",
                    side.node.transports()
                )
            });
        }
        checks.check(what, side.node.check_health().await);
        checks.check(what, side.node.assert_no_errors());
    }
}

fn report(checks: Checks, a: &Node, b: &Node) -> Result<()> {
    if let Err(err) = checks.finish() {
        bail!(
            "{err}\n--- peer-a transports={:?} ---\n{}\n--- peer-b transports={:?} ---\n{}",
            a.transports(),
            a.output(),
            b.transports(),
            b.output()
        );
    }
    Ok(())
}

async fn stop_and_restart(
    node: Node,
    case: &Case,
    checks: &mut Checks,
    peer_public: &str,
) -> Result<Node> {
    if case.graceful {
        let name = node.dev.name().to_string();
        match node.terminate().await {
            Ok(status) => checks.require(status.success(), || {
                format!("{name} exited with {status} after SIGTERM")
            }),
            Err(err) => checks.check("stops on SIGTERM", Err(err)),
        }
        checks.check("pre-restart logs", node.assert_clean_logs());
    }
    checks.check("pre-restart output", node.check_parse_error());
    checks.check("pre-restart errors", node.assert_no_errors());
    if !case.forget_private {
        return node.restart().await;
    }
    let name = node.dev.name().to_string();
    let mut replaced = false;
    let node = node
        .restart_with(|args| {
            if let Some(uri) = &args.connect {
                replaced = uri != peer_public;
                args.connect = Some(peer_public.to_string());
            }
        })
        .await?;
    checks.require(replaced, || {
        format!("{name} did not dial a private address, so nothing was forgotten")
    });
    Ok(node)
}

async fn connected_pair(case: &Case) -> Result<Pair> {
    for _ in 0..ROLE_ATTEMPTS {
        let pair = Plan::new(case.label, case.a, case.b)
            .await?
            .connect(PairOpts {
                mutual: case.contacts,
                ..Default::default()
            })
            .await?;
        let ok = match (case.survivor_dials, case.who) {
            (false, _) | (true, Who::Both | Who::Each) => true,
            (true, Who::Dialer) => pair.a.node_id()? < pair.b.node_id()?,
            (true, Who::Listener) => pair.b.node_id()? < pair.a.node_id()?,
        };
        if ok {
            return Ok(pair);
        }
    }
    bail!(
        "{}: no pair in {ROLE_ATTEMPTS} attempts gave the surviving side the dialling role",
        case.label
    )
}

async fn restart_case(case: Case) -> Result<()> {
    let pair = connected_pair(&case).await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, case.want, case.want).await?;
    let Pair {
        mut a,
        mut b,
        ip_a,
        ip_b,
        site_a: _site_a,
        site_b: _site_b,
        world,
        ..
    } = pair;
    if case.relay_down {
        world.relay.kill();
    }
    let rounds: &[(bool, bool)] = match case.who {
        Who::Dialer => &[(false, true)],
        Who::Listener => &[(true, false)],
        Who::Both => &[(true, true)],
        Who::Each => &[(false, true), (true, false)],
    };
    let relays: [&Relay; 1] = [&world.relay];
    let watched_relays: &[&Relay] = if case.relay_down { &[] } else { &relays };
    for &(restart_a, restart_b) in rounds {
        let what = match (restart_a, restart_b) {
            (true, true) => format!("{}, both restarted", case.label),
            (true, false) => format!("{}, listener restarted", case.label),
            _ => format!("{}, dialer restarted", case.label),
        };
        let (public_a, public_b) = if case.forget_private {
            (a.shareable_uri()?, b.shareable_uri()?)
        } else {
            (String::new(), String::new())
        };
        // Stop both processes before starting either on a simultaneous restart,
        // so the first to boot cannot handshake with the still-dying peer.
        if restart_a && restart_b && !case.graceful {
            a.kill_async().await;
            b.kill_async().await;
        }
        if restart_a {
            a = stop_and_restart(a, &case, &mut checks, &public_b).await?;
        }
        if restart_b {
            b = stop_and_restart(b, &case, &mut checks, &public_a).await?;
        }
        let since = match (restart_a, restart_b) {
            (true, true) => a.started_at().max(b.started_at()),
            (true, false) => a.started_at(),
            _ => b.started_at(),
        };
        check_resumed(
            &mut checks,
            &what,
            [
                Side {
                    node: &a,
                    peer_ip: ip_b,
                    hears: "from-b",
                    restarted: restart_a,
                },
                Side {
                    node: &b,
                    peer_ip: ip_a,
                    hears: "from-a",
                    restarted: restart_b,
                },
            ],
            watched_relays,
            since,
            case.want,
        )
        .await;
    }
    finish(checks, &world, &a, &b).await
}

async fn finish(mut checks: Checks, world: &World, a: &Node, b: &Node) -> Result<()> {
    checks.check("relay", world.relay.check_health().await);
    report(checks, a, b)
}

#[tokio::test(flavor = "current_thread")]
async fn restart_dialer_reconnects() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    restart_case(Case {
        survivor_dials: true,
        ..Case::new(
            "restart_dialer_reconnects",
            Kind::Easy,
            Kind::Easy,
            Path::Direct,
            Who::Dialer,
        )
    })
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn restart_listener_reconnects() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    restart_case(Case {
        survivor_dials: true,
        ..Case::new(
            "restart_listener_reconnects",
            Kind::Easy,
            Kind::Easy,
            Path::Direct,
            Who::Listener,
        )
    })
    .await
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "quarantined: a late packet on the old path pulls the session back"]
async fn restart_both_reconnects() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    restart_case(Case::new(
        "restart_both_reconnects",
        Kind::Easy,
        Kind::Easy,
        Path::Direct,
        Who::Both,
    ))
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn restart_relayed_dialer_reconnects() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    restart_case(Case {
        survivor_dials: true,
        ..Case::new(
            "restart_relayed_dialer_reconnects",
            Kind::Hard,
            Kind::Hard,
            Path::Relay,
            Who::Dialer,
        )
    })
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn restart_dialer_with_relay_down_uses_known_address() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    restart_case(Case {
        relay_down: true,
        survivor_dials: true,
        ..Case::new(
            "restart_dialer_with_relay_down_uses_known_address",
            Kind::Public,
            Kind::Easy,
            Path::Direct,
            Who::Dialer,
        )
    })
    .await
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "quarantined: a late packet on the old path pulls the session back"]
async fn graceful_restart_reconnects() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    restart_case(Case {
        graceful: true,
        ..Case::new(
            "graceful_restart_reconnects",
            Kind::Easy,
            Kind::Easy,
            Path::Direct,
            Who::Dialer,
        )
    })
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn restart_of_contact_paired_node_reconnects() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    restart_case(Case {
        contacts: true,
        survivor_dials: true,
        ..Case::new(
            "restart_of_contact_paired_node_reconnects",
            Kind::Easy,
            Kind::Easy,
            Path::Direct,
            Who::Dialer,
        )
    })
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn restart_with_public_address_reconnects_from_stored_keys() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    restart_case(Case {
        forget_private: true,
        survivor_dials: true,
        ..Case::new(
            "restart_with_public_address_reconnects_from_stored_keys",
            Kind::Easy,
            Kind::Easy,
            Path::Direct,
            Who::Dialer,
        )
    })
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn restart_tcp_relayed_each_side_reconnects() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    restart_case(Case::new(
        "restart_tcp_relayed_each_side_reconnects",
        Kind::UdpBlocked,
        Kind::UdpBlocked,
        Path::RelayTcp,
        Who::Each,
    ))
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn graceful_shutdown_notifies_peer() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let pair = Plan::new("graceful_shutdown_notifies_peer", Kind::Easy, Kind::Easy)
        .await?
        .connect(PairOpts::default())
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Direct, Path::Direct)
        .await?;
    let sigterm_sent = Instant::now();
    match pair.b.terminate().await {
        Ok(status) => checks.require(status.success(), || {
            format!("peer-b exited with {status} after SIGTERM")
        }),
        Err(err) => checks.check("peer-b stops on SIGTERM", Err(err)),
    }
    let notice_limit = Duration::from_secs(2);
    let wait_deadline = sigterm_sent + Duration::from_secs(5);
    while pair.a.closed_events().is_empty() && Instant::now() < wait_deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let events = pair.a.closed_events();
    let reasons: Vec<&str> = events.iter().map(|(_, r, _)| r.as_str()).collect();
    checks.require(reasons == ["0"], || {
        format!(
            "peer-a should report exactly one CLOSED with reason 0 after peer-b shuts down cleanly, got {reasons:?}"
        )
    });
    if let Some((_, _, at)) = events.first() {
        let elapsed = at.saturating_duration_since(sigterm_sent);
        checks.require(elapsed <= notice_limit, || {
            format!(
                "peer-a received CLOSED after {elapsed:?} (limit {notice_limit:?}) following SIGTERM"
            )
        });
    }
    match pair.a.terminate().await {
        Ok(status) => checks.require(status.success(), || {
            format!("peer-a exited with {status} after SIGTERM")
        }),
        Err(err) => checks.check("peer-a stops on SIGTERM", Err(err)),
    }
    pair.finish(checks).await
}
