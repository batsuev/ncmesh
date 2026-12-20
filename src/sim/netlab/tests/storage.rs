#![cfg(target_os = "linux")]

use std::io::ErrorKind;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use mesh_netlab::{
    Checks, EXPECT_TIMEOUT, Kind, Node, NodeArgs, POLL_INTERVAL, Pair, PairOpts, Path, Plan,
    STATE_FS_KIB, STEADY_MIN_RATIO, StateFs, World, watch_health,
};

const ROLE_ATTEMPTS: usize = 16;
const REFUSAL_WATCH: Duration = Duration::from_secs(20);
const SESSION_HEALTHY: Duration = Duration::from_secs(165);
const SESSION_GONE: Duration = Duration::from_secs(202);
const EXPIRED_TAIL: Duration = Duration::from_secs(12);
const FLOOR_WARNING: &str = "failed to persist sequence floor";

#[ctor::ctor(unsafe)]
fn init() {
    mesh_netlab::init();
}

async fn pair_with_roles(label: &str, blocked_side_accepts: bool) -> Result<Pair> {
    for _ in 0..ROLE_ATTEMPTS {
        let pair = Plan::new(label, Kind::Easy, Kind::Easy)
            .await?
            .connect(PairOpts {
                state_fs_b: true,
                ..Default::default()
            })
            .await?;
        let b_accepts = pair.a.node_id()? < pair.b.node_id()?;
        if b_accepts == blocked_side_accepts {
            return Ok(pair);
        }
    }
    bail!("{label}: no pair in {ROLE_ATTEMPTS} attempts gave peer-b the wanted handshake role")
}

fn state_fs(node: &Node) -> Result<&StateFs> {
    node.state_fs()
        .with_context(|| format!("{} has no private state filesystem", node.dev.name()))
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

fn finish(checks: Checks, a: &Node, b: &Node) -> Result<()> {
    if let Err(err) = checks.finish() {
        bail!(
            "{err}\n--- peer-a ---\n{}\n--- peer-b ---\n{}",
            a.output(),
            b.output()
        );
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn statefs_fill_and_free() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("statefs_fill_and_free").await?;
    let site = world.add_site("a", Kind::Public).await?;
    let dev = site.add_peer(&world, "peer-a").await?;
    let dir = tempfile::tempdir()?;
    let fs = StateFs::mount(&dev, dir.path(), STATE_FS_KIB).await?;
    assert!(fs.is_mounted().await?);
    assert_eq!(fs.probe_write().await?, None);
    fs.fill().await?;
    assert_eq!(fs.probe_write().await?, Some(ErrorKind::StorageFull));
    fs.free().await?;
    assert_eq!(fs.probe_write().await?, None);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn statefs_read_only_and_back() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("statefs_read_only_and_back").await?;
    let site = world.add_site("a", Kind::Public).await?;
    let dev = site.add_peer(&world, "peer-a").await?;
    let dir = tempfile::tempdir()?;
    let fs = StateFs::mount(&dev, dir.path(), STATE_FS_KIB).await?;
    fs.set_read_only(true).await?;
    assert_eq!(fs.probe_write().await?, Some(ErrorKind::ReadOnlyFilesystem));
    fs.set_read_only(false).await?;
    assert_eq!(fs.probe_write().await?, None);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn statefs_is_private_to_its_device() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("statefs_is_private_to_its_device").await?;
    let site = world.add_site("a", Kind::Public).await?;
    let dev_a = site.add_peer(&world, "peer-a").await?;
    let dev_b = site.add_peer(&world, "peer-b").await?;
    let dir_a = tempfile::tempdir()?;
    let dir_b = tempfile::tempdir()?;
    let fs_a = StateFs::mount(&dev_a, dir_a.path(), STATE_FS_KIB).await?;
    let fs_b = StateFs::mount(&dev_b, dir_b.path(), STATE_FS_KIB).await?;
    fs_a.fill().await?;
    fs_a.set_read_only(true).await?;
    assert_eq!(fs_b.probe_write().await?, None);
    assert_eq!(StateFs::probe_write_from(&dev_b, dir_a.path())?, None);
    assert_eq!(
        StateFs::probe_write_from(&dev_a, dir_a.path())?,
        Some(ErrorKind::ReadOnlyFilesystem)
    );
    assert_eq!(std::fs::read_dir(dir_a.path())?.count(), 0);
    std::fs::write(dir_a.path().join("host-file"), b"x")?;
    drop(fs_a);
    drop(fs_b);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn pair_with_state_fs_connects_and_keeps_identity_across_restart() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let pair = Plan::new("pair_with_state_fs", Kind::Easy, Kind::Easy)
        .await?
        .connect(PairOpts {
            state_fs_b: true,
            ..Default::default()
        })
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Direct, Path::Direct)
        .await?;
    let Pair {
        a,
        b,
        msg_a,
        site_a: _site_a,
        site_b: _site_b,
        world: _world,
        ..
    } = pair;
    assert!(a.state_fs().is_none());
    assert!(state_fs(&b)?.is_mounted().await?);
    let before = b.node_id()?;
    let b = b.restart().await?;
    b.wait_message(&msg_a).await?;
    assert_eq!(b.node_id()?, before);
    assert!(state_fs(&b)?.is_mounted().await?);
    finish(checks, &a, &b)
}

#[tokio::test(flavor = "current_thread")]
async fn accepting_node_with_full_disk_refuses_handshakes_until_space_returns() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let label = "accepting_full_disk";
    let pair = pair_with_roles(label, true).await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Direct, Path::Direct)
        .await?;
    let Pair {
        a,
        b,
        msg_a,
        msg_b,
        site_a: _site_a,
        site_b: _site_b,
        world,
        ..
    } = pair;
    let fs = state_fs(&b)?;
    fs.fill().await?;
    let since = Instant::now();
    let a = a.restart().await?;
    watch_health(
        &[&a, &b],
        &[&world.relay],
        &mut checks,
        since + REFUSAL_WATCH,
    )
    .await;
    checks.require(a.connect_count() == 0, || {
        format!(
            "{label}: restarted peer-a connected {} time(s) while peer-b could not save its sequence floor",
            a.connect_count()
        )
    });
    checks.require(b.connects_since(since) == 0, || {
        format!(
            "{label}: peer-b accepted {} session(s) while it could not save its sequence floor",
            b.connects_since(since)
        )
    });
    checks.require(
        b.problems().iter().any(|line| line.contains(FLOOR_WARNING)),
        || format!("{label}: peer-b never logged {FLOOR_WARNING:?}"),
    );
    checks.require(
        fs.probe_write().await? == Some(ErrorKind::StorageFull),
        || format!("{label}: peer-b's state directory became writable during the watch"),
    );
    fs.free().await?;
    let lifted = Instant::now();
    checks.check(label, wait_heard(&a, &msg_b, lifted, EXPECT_TIMEOUT).await);
    checks.check(label, wait_heard(&b, &msg_a, lifted, EXPECT_TIMEOUT).await);
    finish(checks, &a, &b)
}

#[tokio::test(flavor = "current_thread")]
async fn starting_node_with_full_disk_reconnects_from_its_reserved_numbers() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let label = "starting_full_disk";
    let pair = pair_with_roles(label, false).await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Direct, Path::Direct)
        .await?;
    let Pair {
        a,
        b,
        msg_a,
        msg_b,
        site_a: _site_a,
        site_b: _site_b,
        world: _world,
        ..
    } = pair;
    let fs = state_fs(&b)?;
    fs.fill().await?;
    let a = a.restart().await?;
    let since = Instant::now();
    checks.check(label, wait_heard(&a, &msg_b, since, EXPECT_TIMEOUT).await);
    checks.check(label, wait_heard(&b, &msg_a, since, EXPECT_TIMEOUT).await);
    checks.require(
        fs.probe_write().await? == Some(ErrorKind::StorageFull),
        || format!("{label}: peer-b's state directory was not full when the pair reconnected"),
    );
    finish(checks, &a, &b)
}

#[tokio::test(flavor = "current_thread")]
async fn full_disk_on_accepting_node_ends_the_session_at_its_limit_and_recovers() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let label = "full_disk_rekey";
    let pair = pair_with_roles(label, true).await?;
    let connected = Instant::now();
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Direct, Path::Direct)
        .await?;
    let fs = state_fs(&pair.b)?;
    fs.fill().await?;
    let since = Instant::now();
    let nodes = [&pair.a, &pair.b];
    let relays = [&pair.world.relay];
    let healthy_end = watch_health(&nodes, &relays, &mut checks, connected + SESSION_HEALTHY).await;
    pair.check_flows(
        &mut checks,
        "until the session limit",
        since,
        healthy_end,
        STEADY_MIN_RATIO,
        pair.gap_limit(),
    );
    let end = watch_health(&nodes, &relays, &mut checks, connected + SESSION_GONE).await;
    let (a_to_b, b_to_a) = pair.flows(end - EXPIRED_TAIL, end);
    checks.require(a_to_b.count == 0 && b_to_a.count == 0, || {
        format!(
            "{label}: the session outlived its 180 s limit with peer-b unable to save a sequence floor ({} and {} messages in the last {EXPIRED_TAIL:?})",
            a_to_b.count, b_to_a.count
        )
    });
    checks.require(
        pair.b
            .problems()
            .iter()
            .any(|line| line.contains(FLOOR_WARNING)),
        || format!("{label}: peer-b never logged {FLOOR_WARNING:?}"),
    );
    fs.free().await?;
    let freed = Instant::now();
    checks.check(
        label,
        wait_heard(&pair.a, &pair.msg_b, freed, EXPECT_TIMEOUT).await,
    );
    checks.check(
        label,
        wait_heard(&pair.b, &pair.msg_a, freed, EXPECT_TIMEOUT).await,
    );
    finish(checks, &pair.a, &pair.b)
}

#[tokio::test(flavor = "current_thread")]
async fn node_start_on_read_only_state_exits_with_a_clear_error() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let label = "read_only_start";
    let pair = Plan::new(label, Kind::Easy, Kind::Easy)
        .await?
        .connect(PairOpts {
            state_fs_b: true,
            ..Default::default()
        })
        .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Direct, Path::Direct)
        .await?;
    let Pair {
        a,
        b,
        site_a: _site_a,
        site_b: _site_b,
        world: _world,
        ..
    } = pair;
    b.stop().await;
    state_fs(&b)?.set_read_only(true).await?;
    let b = b.restart().await?;
    let deadline = Instant::now() + EXPECT_TIMEOUT;
    let status = loop {
        if let Some(status) = b.exit_status()? {
            break status;
        }
        if Instant::now() >= deadline {
            bail!(
                "{label}: peer-b was still running {EXPECT_TIMEOUT:?} after starting on a read-only state directory\n{}",
                b.output()
            );
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    let output = b.output();
    checks.require(!status.success(), || {
        format!("{label}: peer-b exited with success on a read-only state directory")
    });
    checks.require(output.contains("Read-only file system"), || {
        format!("{label}: peer-b did not name the read-only state directory as the cause")
    });
    checks.require(!output.contains("panicked at"), || {
        format!("{label}: peer-b panicked on a read-only state directory")
    });
    finish(checks, &a, &b)
}

#[tokio::test(flavor = "current_thread")]
async fn keygen_on_full_disk_fails_cleanly() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    let world = World::new("keygen_full_disk").await?;
    let site = world.add_site("a", Kind::Public).await?;
    let dev = site.add_peer(&world, "peer-a").await?;
    let dir = tempfile::tempdir()?;
    let outside = tempfile::tempdir()?;
    let contact = outside.path().join("own.contact");
    let fs = StateFs::mount(&dev, dir.path(), STATE_FS_KIB).await?;
    fs.fill().await?;
    let Err(err) = Node::keygen(&dev, dir.path(), &contact).await else {
        bail!("keygen succeeded on a full state directory");
    };
    let text = format!("{err:#}");
    if text.contains("panicked at") {
        bail!("keygen panicked on a full state directory: {text}");
    }
    fs.free().await?;
    Node::keygen(&dev, dir.path(), &contact).await?;
    if std::fs::metadata(&contact)?.len() == 0 {
        bail!("keygen wrote an empty contact after space returned");
    }
    let node = Node::start(
        &dev,
        dir.path(),
        NodeArgs {
            name: "peer-a".to_string(),
            relays: vec![world.relay.udp()],
            print_address: true,
            message: "from-a".to_string(),
            ..Default::default()
        },
    )
    .await?;
    node.private_address().await?;
    Ok(())
}
