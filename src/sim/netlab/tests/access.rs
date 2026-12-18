#![cfg(target_os = "linux")]

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use anyhow::Result;
use mesh_netlab::{Checks, Kind, Node, NodeArgs, PairOpts, Path, Plan, SECOND};

#[ctor::ctor(unsafe)]
fn init() {
    mesh_netlab::init();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Attempt {
    PublicAddress,
    PrivateAddress,
}

async fn third_node(label: &str, attempt: Attempt) -> Result<()> {
    let pair = Plan::new(label, Kind::Easy, Kind::Easy)
        .await?
        .connect(PairOpts::default())
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Direct, Path::Direct)
        .await?;
    let private = pair.a.private_address().await?;
    let uri = match attempt {
        Attempt::PublicAddress => {
            let public = pair.a.shareable_uri()?;
            checks.require(public != private, || {
                "peer-a's public address equals its private address".to_string()
            });
            public
        }
        Attempt::PrivateAddress => private,
    };
    let site_c = pair.world.add_site("site-c", Kind::Easy).await?;
    let dev_c = site_c.add_peer(&pair.world, "peer-c").await?;
    let dir_c = tempfile::tempdir()?;
    let peer_b_id = pair.b.node_id()?;
    let a_to_b_before = pair.a.peer_history(&peer_b_id);
    let moves = (pair.a.transport_count(), pair.b.transport_count());
    let start = Instant::now();
    let node_c = Node::start(
        &dev_c,
        dir_c.path(),
        NodeArgs {
            name: "peer-c".to_string(),
            relays: vec![pair.world.relay.udp()],
            connect: Some(uri),
            message: "from-c".to_string(),
            ..Default::default()
        },
    )
    .await?;
    pair.observe(
        &mut checks,
        "enrolled pair while a third node dials the listener",
        start,
        Duration::from_secs(20),
        0.9,
        SECOND,
    )
    .await;
    let health = node_c.check_health().await;
    // PublicAddress is rejected locally by mesh-node on startup ("first pairing requires a
    // private address"); allow that expected exit while still checking for parse errors or panics.
    let refused = attempt == Attempt::PublicAddress
        && node_c
            .output()
            .contains("first pairing requires a private address");
    checks.check("third node output", node_c.check_parse_error());
    if refused {
        checks.require(!node_c.output().contains("panicked at "), || {
            format!(
                "the third node panicked while refusing:\n{}",
                node_c.output()
            )
        });
    } else {
        checks.check("third node", node_c.assert_no_errors());
        checks.check("third node keeps running", health);
    }
    if attempt == Attempt::PrivateAddress {
        let peer_a_id = pair.a.node_id()?;
        let peer_c_id = node_c.node_id()?;
        checks.check(
            "the third node reaches direct",
            node_c.wait_path(Path::Direct, Ipv4Addr::UNSPECIFIED).await,
        );
        checks.require(
            node_c.connect_count() == 1 && node_c.closed().is_empty(),
            || {
                format!(
                    "the third node connected {} time(s) with closed={:?}: {:?}\n{}",
                    node_c.connect_count(),
                    node_c.closed(),
                    node_c.transports(),
                    node_c.output()
                )
            },
        );
        checks.check(
            "peer-a path to peer-c",
            pair.a
                .assert_peer_stable(&peer_c_id, "peer-c", Path::Direct, Ipv4Addr::UNSPECIFIED),
        );
        checks.require(pair.a.message_count_from(&peer_c_id, "from-c") > 0, || {
            "peer-a heard nothing from the third node it accepted".to_string()
        });
        checks.require(node_c.message_count_from(&peer_a_id, "from-a") > 0, || {
            "the third node heard nothing from peer-a".to_string()
        });
        checks.require(
            pair.a.connect_count() == 2 && pair.a.closed().is_empty(),
            || {
                format!(
                    "peer-a connected {} time(s) for 2 peers, closed={:?}",
                    pair.a.connect_count(),
                    pair.a.closed()
                )
            },
        );
        let a_to_b_after = pair.a.peer_history(&peer_b_id);
        checks.require(a_to_b_after == a_to_b_before, || {
            format!(
                "peer-a changed its path to peer-b while admitting peer-c: before={a_to_b_before:?} after={a_to_b_after:?}"
            )
        });
        checks.require(pair.b.transport_count() == moves.1, || {
            format!(
                "peer-b changed path while peer-c joined: {:?}",
                pair.b.transports()
            )
        });
        checks.check("peer-b session", pair.b.assert_single_session());
    } else {
        checks.require(refused, || {
            format!(
                "the third node neither connected nor logged the private-address refusal:\n{}",
                node_c.output()
            )
        });
        checks.require(node_c.connect_count() == 0, || {
            format!(
                "the third node connected with only the public address: {:?}",
                node_c.transports()
            )
        });
        checks.require(pair.a.message_count("from-c") == 0, || {
            format!(
                "peer-a accepted {} message(s) from the third node",
                pair.a.message_count("from-c")
            )
        });
        checks.require(node_c.message_count("from-a") == 0, || {
            format!(
                "the third node received {} message(s) from peer-a",
                node_c.message_count("from-a")
            )
        });
        checks.require(
            (pair.a.transport_count(), pair.b.transport_count()) == moves,
            || {
                format!(
                    "the enrolled pair changed path while the third node dialled: a={:?} b={:?}",
                    pair.a.transports(),
                    pair.b.transports()
                )
            },
        );
        pair.check_sessions(&mut checks, "enrolled session is not disturbed");
    }
    pair.finish(checks).await
}

#[tokio::test(flavor = "current_thread")]
async fn public_address_alone_does_not_pair() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    third_node("public_address_alone_does_not_pair", Attempt::PublicAddress).await
}

#[tokio::test(flavor = "current_thread")]
async fn private_address_admits_another_peer() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    third_node(
        "private_address_admits_another_peer",
        Attempt::PrivateAddress,
    )
    .await
}
