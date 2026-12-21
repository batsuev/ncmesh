#![cfg(target_os = "linux")]

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail};
use mesh_netlab::{
    Checks, DIRECT_RETURN, EXPECT_TIMEOUT, IdleVm, Kind, Node, NodeArgs, POLL_INTERVAL, Pair,
    PairOpts, Path, Plan, SETTLE_WINDOW, Vm, World, disk_file, disk_file_len,
};
use ncmesh::PublicKey;
use patchbay::Device;

const ROLE_ATTEMPTS: usize = 16;
const CUT_OFFSETS_MS: [u64; 5] = [0, 50, 200, 1000, 3000];
const KEYGEN_CUT_STEP_MS: u64 = 3;
const KEYGEN_MAX_CUT_STEP_MS: u64 = 50;
const KEYGEN_CUTS: u64 = 20;
const KEYGEN_FILES: [&str; 3] = [".crypto_seed", "identity.pub", "own.contact"];
const KEYGEN_COMMAND: &str =
    "/bin/mesh-node keygen --state-dir /state --out-contact /state/own.contact";
const KEYGEN_BG_COMMAND: &str =
    "/bin/mesh-node keygen --state-dir /state --out-contact /state/own.contact >/dev/null 2>&1 &";
const STALE_FRAMES: Duration = Duration::from_secs(1);
const SHORT_SUSPEND_HOLD: Duration = Duration::from_secs(5);
const SHORT_SUSPEND: Duration = Duration::from_secs(5);
const LONG_SUSPEND: Duration = Duration::from_secs(30);
const REPLUG_DURING_SUSPEND: Duration = Duration::from_secs(2);
const EXPIRING_SUSPEND: Duration = Duration::from_secs(200);
const WAKE_RESUME: Duration = Duration::from_secs(2);
const DAY: Duration = Duration::from_secs(86_400);
const YEAR_2040: u64 = 2_208_988_800;
const YEAR_2001: u64 = 978_307_200;

#[ctor::ctor(unsafe)]
fn init() {
    mesh_netlab::init();
}

#[derive(Clone, Copy, PartialEq)]
enum Role {
    Starts,
    Accepts,
    Any,
}

async fn guest_pair(label: &str, role_of_a: Role, opts: fn() -> PairOpts) -> Result<Pair> {
    for _ in 0..ROLE_ATTEMPTS {
        let pair = Plan::new(label, Kind::Easy, Kind::Easy)
            .await?
            .connect(opts())
            .await?;
        let a_starts = pair.a.node_id()? < pair.b.node_id()?;
        let ok = match role_of_a {
            Role::Starts => a_starts,
            Role::Accepts => !a_starts,
            Role::Any => true,
        };
        if ok {
            return Ok(pair);
        }
    }
    bail!("{label}: no pair in {ROLE_ATTEMPTS} attempts gave peer-a the wanted handshake role")
}

fn guest(node: &Node) -> Result<&Vm> {
    node.vm()
        .with_context(|| format!("{} does not run in a guest", node.dev.name()))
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

async fn wait_connected(node: &Node) -> Result<String> {
    let deadline = Instant::now() + EXPECT_TIMEOUT;
    loop {
        if node.connect_count() > 0
            && let Ok(id) = node.node_id()
        {
            return Ok(id);
        }
        node.check_health().await?;
        if Instant::now() >= deadline {
            bail!(
                "{} did not connect within {EXPECT_TIMEOUT:?}\n{}",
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
async fn vm_pair_goes_direct() -> Result<()> {
    if !mesh_netlab::vm_enabled() {
        return Ok(());
    }
    let pair = guest_pair("vm_pair", Role::Any, || PairOpts {
        vm_a: true,
        vm_b: true,
        ..Default::default()
    })
    .await?;
    let mut checks = Checks::new();
    pair.check_held(&mut checks, Path::Direct, Path::Direct)
        .await;
    checks.check("output", pair.a.check_parse_error());
    checks.check("output", pair.b.check_parse_error());
    pair.finish(checks).await
}

#[tokio::test(flavor = "current_thread")]
async fn vm_node_and_process_node_go_direct() -> Result<()> {
    if !mesh_netlab::vm_enabled() {
        return Ok(());
    }
    let pair = guest_pair("vm_and_process", Role::Any, || PairOpts {
        vm_a: true,
        ..Default::default()
    })
    .await?;
    let mut checks = Checks::new();
    pair.check_held(&mut checks, Path::Direct, Path::Direct)
        .await;
    pair.finish(checks).await
}

async fn power_cut_rounds(label: &str, role_of_a: Role) -> Result<()> {
    let pair = guest_pair(label, role_of_a, || PairOpts {
        vm_a: true,
        ..Default::default()
    })
    .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Direct, Path::Direct)
        .await?;
    let Pair {
        mut a,
        b,
        msg_a,
        msg_b,
        site_a: _site_a,
        site_b: _site_b,
        world: _world,
        ..
    } = pair;
    let identity = a.node_id()?;
    a = a.restart().await?;
    for offset in CUT_OFFSETS_MS {
        let what = format!("{label}, cut {offset} ms after connecting");
        let id = match wait_connected(&a).await {
            Ok(id) => id,
            Err(err) => {
                checks.check(&what, Err(err));
                break;
            }
        };
        checks.require(id == identity, || {
            format!("{what}: peer-a came back as {id}, was {identity}")
        });
        tokio::time::sleep(Duration::from_millis(offset)).await;
        a = a.restart().await?;
    }
    let since = Instant::now();
    checks.check(label, wait_heard(&a, &msg_b, since, EXPECT_TIMEOUT).await);
    checks.check(label, wait_heard(&b, &msg_a, since, EXPECT_TIMEOUT).await);
    checks.require(
        a.node_id().ok().as_deref() == Some(identity.as_str()),
        || format!("{label}: peer-a's identity changed after the last cut"),
    );
    checks.require(!a.output().contains("panicked at"), || {
        format!("{label}: peer-a panicked after a power cut")
    });
    finish(checks, &a, &b)
}

#[tokio::test(flavor = "current_thread")]
async fn power_cut_after_connect_reconnects_with_same_identity() -> Result<()> {
    if !mesh_netlab::vm_enabled() {
        return Ok(());
    }
    power_cut_rounds("power_cut_starting", Role::Starts).await
}

#[tokio::test(flavor = "current_thread")]
async fn power_cut_on_accepting_node_reconnects() -> Result<()> {
    if !mesh_netlab::vm_enabled() {
        return Ok(());
    }
    power_cut_rounds("power_cut_accepting", Role::Accepts).await
}

#[tokio::test(flavor = "current_thread")]
async fn power_cut_during_keygen_leaves_a_usable_state() -> Result<()> {
    if !mesh_netlab::vm_enabled() {
        return Ok(());
    }
    let world = World::new("power_cut_keygen").await?;
    let site = world.add_site("a", Kind::Easy).await?;
    let control_dev = site.add_peer(&world, "keygen-control").await?;
    let control_dir = tempfile::tempdir()?;
    let control = IdleVm::boot(&control_dev, control_dir.path(), None).await?;
    let started = Instant::now();
    control
        .vm
        .guest_ok(KEYGEN_COMMAND)
        .await
        .context("control keygen run failed")?;
    let keygen_elapsed = started.elapsed();
    control
        .vm
        .guest_ok(
            "for f in .crypto_seed identity.pub own.contact; do test -s \"/state/$f\" || exit 1; done",
        )
        .await
        .context("control keygen run did not leave all three key files non-empty")?;
    control.power_cut().await?;
    let step_ms = KEYGEN_CUT_STEP_MS.max(
        (keygen_elapsed.as_millis().div_ceil(u128::from(KEYGEN_CUTS)))
            .min(u128::from(KEYGEN_MAX_CUT_STEP_MS)) as u64,
    );
    let mut landed = Vec::new();
    for index in 0..KEYGEN_CUTS {
        let offset = index * step_ms;
        let name = format!("peer-{index}");
        let dev = site.add_peer(&world, &name).await?;
        let dir = tempfile::tempdir()?;
        let keygen = IdleVm::boot(&dev, dir.path(), None).await?;
        keygen.vm.guest_ok(KEYGEN_BG_COMMAND).await?;
        tokio::time::sleep(Duration::from_millis(offset)).await;
        keygen.power_cut().await?;
        // Inspects a temporary copy so Node::start below boots on the raw crash image.
        let mut present = 0;
        for file in KEYGEN_FILES {
            if disk_file_len(dir.path(), file)?.is_some_and(|len| len > 0) {
                present += 1;
            }
        }
        landed.push((offset, present));
        let what = format!("keygen cut after {offset} ms, leaving {present} of 3 files");
        let kept_id = surviving_identity(dir.path(), &what)?;
        boot_on_keygen_state(&world, &dev, dir.path(), name, &what, kept_id).await?;
    }
    eprintln!(
        "keygen control finished in {keygen_elapsed:?} (step {step_ms} ms); \
         cuts (offset ms, files of 3 on disk): {landed:?}"
    );
    if !landed.iter().any(|&(_, present)| present > 0) {
        bail!("keygen never wrote any key file across {KEYGEN_CUTS} cuts: {landed:?}");
    }
    if !landed
        .iter()
        .any(|&(_, present)| present < KEYGEN_FILES.len())
    {
        bail!(
            "no cut landed before all {} key files were written: {landed:?}",
            KEYGEN_FILES.len()
        );
    }

    // Each key file is published atomically, in KEYGEN_FILES order, so a cut can only
    // leave a prefix of them. The timed cuts above may miss the torn prefixes, so build
    // each one on purpose and cut power on it: both run on every test run.
    for kept in 1..KEYGEN_FILES.len() {
        let name = format!("peer-torn-{kept}");
        let dev = site.add_peer(&world, &name).await?;
        let dir = tempfile::tempdir()?;
        let guest = IdleVm::boot(&dev, dir.path(), None).await?;
        guest.vm.guest_ok(KEYGEN_COMMAND).await?;
        let key_hex = guest
            .vm
            .guest_ok("od -An -v -tx1 /state/identity.pub")
            .await?;
        let key = key_hex
            .split_whitespace()
            .map(|byte| u8::from_str_radix(byte, 16))
            .collect::<Result<Vec<u8>, _>>()
            .context("parse the guest's identity.pub dump")?;
        let generated_id = PublicKey::try_from_slice(&key)?.node_id().to_string();
        let removed: Vec<String> = KEYGEN_FILES[kept..]
            .iter()
            .map(|file| format!("/state/{file}"))
            .collect();
        guest
            .vm
            .guest_ok(&format!("rm -f {} && sync", removed.join(" ")))
            .await?;
        guest.power_cut().await?;
        let what = format!("a power cut with only {:?} on disk", &KEYGEN_FILES[..kept]);
        for (index, file) in KEYGEN_FILES.iter().enumerate() {
            let on_disk = disk_file_len(dir.path(), file)?.is_some_and(|len| len > 0);
            if on_disk != (index < kept) {
                bail!(
                    "{what}: {file} is {} on disk",
                    if on_disk { "still" } else { "not" }
                );
            }
        }
        // The seed survived, so the node must keep the identity generated from it.
        boot_on_keygen_state(&world, &dev, dir.path(), name, &what, Some(generated_id)).await?;
    }
    Ok(())
}

/// The node ID of the `identity.pub` left on the state disk, if one survived.
fn surviving_identity(state_dir: &std::path::Path, what: &str) -> Result<Option<String>> {
    let Some(key) = disk_file(state_dir, "identity.pub")?.filter(|key| !key.is_empty()) else {
        return Ok(None);
    };
    let key = PublicKey::try_from_slice(&key)
        .with_context(|| format!("{what}: identity.pub on disk is torn ({} B)", key.len()))?;
    Ok(Some(key.node_id().to_string()))
}

/// Boots a node on the key state a power cut left in `state_dir`. It must come up
/// usable and without errors and, if a key survived, keep the identity of that key
/// instead of generating a new one.
async fn boot_on_keygen_state(
    world: &World,
    dev: &Device,
    state_dir: &std::path::Path,
    name: String,
    what: &str,
    kept_id: Option<String>,
) -> Result<()> {
    let node = Node::start(
        dev,
        state_dir,
        NodeArgs {
            name,
            relays: vec![world.relay.udp()],
            print_address: true,
            message: "from-a".to_string(),
            vm: true,
            ..Default::default()
        },
    )
    .await?;
    node.private_address()
        .await
        .with_context(|| format!("{what} left an unusable state"))?;
    let errors = node.errors();
    if !errors.is_empty() {
        bail!("node logged errors on the state left by {what}: {errors:?}");
    }
    if let Some(kept_id) = kept_id {
        let id = node.node_id()?;
        if id != kept_id {
            bail!("{what}: node came up as {id}, not as {kept_id} whose key survived on disk");
        }
    }
    Ok(())
}

async fn relayed_guest_pair(label: &str, role: Role) -> Result<Pair> {
    let pair = guest_pair(label, role, || PairOpts {
        vm_a: true,
        relay_only: true,
        ..Default::default()
    })
    .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Relay, Path::Relay)
        .await?;
    checks.finish()?;
    Ok(pair)
}

async fn direct_guest_pair(label: &str, role: Role) -> Result<Pair> {
    let pair = guest_pair(label, role, || PairOpts {
        vm_a: true,
        ..Default::default()
    })
    .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Direct, Path::Direct)
        .await?;
    checks.finish()?;
    Ok(pair)
}

#[tokio::test(flavor = "current_thread")]
async fn suspend_shorter_than_peer_timeout_keeps_session() -> Result<()> {
    if !mesh_netlab::vm_enabled() {
        return Ok(());
    }
    let label = "short_suspend";
    let pair = relayed_guest_pair(label, Role::Starts).await?;
    let mut checks = Checks::new();
    let since = Instant::now();
    guest(&pair.a)?.suspend_for(SHORT_SUSPEND).await?;
    let woke = Instant::now();
    checks.check(
        label,
        wait_heard(&pair.b, &pair.msg_a, woke, WAKE_RESUME).await,
    );
    checks.check(
        label,
        wait_heard(
            &pair.a,
            &pair.msg_b,
            woke + STALE_FRAMES,
            WAKE_RESUME + STALE_FRAMES,
        )
        .await,
    );
    tokio::time::sleep(SHORT_SUSPEND_HOLD).await;
    for node in [&pair.a, &pair.b] {
        let connects = node.connects_since(since);
        checks.require(connects == 0, || {
            format!(
                "{label}: {} set up {connects} new session(s) over a {SHORT_SUSPEND:?} suspend",
                node.dev.name()
            )
        });
        let closed = node.closed_since(since);
        checks.require(closed.is_empty(), || {
            format!(
                "{label}: {} closed its session over a {SHORT_SUSPEND:?} suspend: {closed:?}",
                node.dev.name()
            )
        });
    }
    finish(checks, &pair.a, &pair.b)
}

#[tokio::test(flavor = "current_thread")]
async fn short_suspend_on_a_direct_path_keeps_the_session() -> Result<()> {
    if !mesh_netlab::vm_enabled() {
        return Ok(());
    }
    let label = "short_suspend_direct";
    let pair = direct_guest_pair(label, Role::Starts).await?;
    let mut checks = Checks::new();
    let since = Instant::now();
    guest(&pair.a)?.suspend_for(SHORT_SUSPEND).await?;
    let woke = Instant::now();
    checks.check(
        label,
        wait_heard(&pair.b, &pair.msg_a, woke, WAKE_RESUME).await,
    );
    checks.check(
        label,
        wait_heard(
            &pair.a,
            &pair.msg_b,
            woke + STALE_FRAMES,
            WAKE_RESUME + STALE_FRAMES,
        )
        .await,
    );
    tokio::time::sleep(SHORT_SUSPEND_HOLD).await;
    for node in [&pair.a, &pair.b] {
        let connects = node.connects_since(since);
        checks.require(connects == 0, || {
            format!(
                "{label}: {} set up {connects} new session(s) over a {SHORT_SUSPEND:?} suspend",
                node.dev.name()
            )
        });
        let closed = node.closed_since(since);
        checks.require(closed.is_empty(), || {
            format!(
                "{label}: {} closed its session over a {SHORT_SUSPEND:?} suspend: {closed:?}",
                node.dev.name()
            )
        });
    }
    pair.check_paths(&mut checks, label, Path::Direct, Path::Direct);
    finish(checks, &pair.a, &pair.b)
}

async fn suspend_then_reconnect_pair(
    label: &str,
    pair: &Pair,
    suspend: Duration,
    expect_direct: bool,
) -> Result<()> {
    let mut checks = Checks::new();
    let since = Instant::now();
    guest(&pair.a)?.suspend_for(suspend).await?;
    let woke = Instant::now();
    checks.require(!pair.b.closed_since(since).is_empty(), || {
        format!("{label}: peer-b kept its session while peer-a was suspended for {suspend:?}")
    });
    checks.check(
        label,
        wait_heard(&pair.b, &pair.msg_a, woke, EXPECT_TIMEOUT).await,
    );
    checks.require(pair.b.connects_since(woke) > 0, || {
        format!("{label}: peer-b heard peer-a after the wake without a new session")
    });
    let live = Instant::now();
    checks.check(
        label,
        wait_heard(&pair.a, &pair.msg_b, live, EXPECT_TIMEOUT).await,
    );
    if expect_direct {
        checks.check(
            "both sides return to direct after wake",
            pair.reach_within(Path::Direct, DIRECT_RETURN).await,
        );
    }
    finish(checks, &pair.a, &pair.b)
}

async fn suspend_then_reconnect(label: &str, suspend: Duration) -> Result<()> {
    let pair = relayed_guest_pair(label, Role::Starts).await?;
    suspend_then_reconnect_pair(label, &pair, suspend, false).await
}

#[tokio::test(flavor = "current_thread")]
async fn suspend_longer_than_peer_timeout_reconnects() -> Result<()> {
    if !mesh_netlab::vm_enabled() {
        return Ok(());
    }
    suspend_then_reconnect("long_suspend", LONG_SUSPEND).await
}

#[tokio::test(flavor = "current_thread")]
async fn long_suspend_on_a_direct_path_reconnects() -> Result<()> {
    if !mesh_netlab::vm_enabled() {
        return Ok(());
    }
    let label = "long_suspend_direct";
    let pair = direct_guest_pair(label, Role::Starts).await?;
    suspend_then_reconnect_pair(label, &pair, LONG_SUSPEND, true).await
}

#[tokio::test(flavor = "current_thread")]
async fn long_suspend_of_the_accepting_node_reconnects() -> Result<()> {
    if !mesh_netlab::vm_enabled() {
        return Ok(());
    }
    let relayed = relayed_guest_pair("long_suspend_accepting_relay", Role::Accepts).await?;
    suspend_then_reconnect_pair(
        "long_suspend_accepting_relay",
        &relayed,
        LONG_SUSPEND,
        false,
    )
    .await?;
    drop(relayed);
    let direct = direct_guest_pair("long_suspend_accepting_direct", Role::Accepts).await?;
    suspend_then_reconnect_pair("long_suspend_accepting_direct", &direct, LONG_SUSPEND, true).await
}

#[tokio::test(flavor = "current_thread")]
async fn suspend_then_wake_on_another_network() -> Result<()> {
    if !mesh_netlab::vm_enabled() {
        return Ok(());
    }
    let label = "suspend_new_network";
    let pair = direct_guest_pair(label, Role::Starts).await?;
    let site_z = pair.world.add_site("site-z", Kind::Easy).await?;
    let iface_a = pair
        .a
        .dev
        .default_iface()
        .ok_or_else(|| anyhow!("peer-a has no default iface"))?;
    let vm_a = guest(&pair.a)?;
    let (suspend_res, replug_res) = tokio::join!(vm_a.suspend_for(LONG_SUSPEND), async {
        tokio::time::sleep(REPLUG_DURING_SUSPEND).await;
        iface_a.replug(site_z.router.id()).await
    });
    suspend_res?;
    replug_res?;
    let woke = Instant::now();
    vm_a.renew_address(&pair.a.dev).await?;
    let mut checks = Checks::new();
    checks.check(
        label,
        wait_heard(&pair.b, &pair.msg_a, woke, EXPECT_TIMEOUT).await,
    );
    checks.require(pair.b.connects_since(woke) > 0, || {
        format!("{label}: peer-b heard peer-a after the wake without a new session")
    });
    let live = Instant::now();
    checks.check(
        label,
        wait_heard(&pair.a, &pair.msg_b, live, EXPECT_TIMEOUT).await,
    );
    checks.check(
        "both sides are direct on the new network",
        pair.reach_within(Path::Direct, DIRECT_RETURN).await,
    );
    let new_wan = site_z
        .router
        .uplink_ip()
        .ok_or_else(|| anyhow!("site-z has no uplink ip"))?;
    pair.check_peer_address(
        &mut checks,
        "after wake on the new network",
        &pair.b,
        new_wan,
    );
    finish(checks, &pair.a, &pair.b)
}

#[tokio::test(flavor = "current_thread")]
async fn suspend_past_session_limit_reconnects() -> Result<()> {
    if !mesh_netlab::vm_enabled() {
        return Ok(());
    }
    suspend_then_reconnect("expiring_suspend", EXPIRING_SUSPEND).await
}

#[tokio::test(flavor = "current_thread")]
async fn wall_clock_step_does_not_disturb_session() -> Result<()> {
    if !mesh_netlab::vm_enabled() {
        return Ok(());
    }
    let label = "clock_step";
    let pair = guest_pair(label, Role::Any, || PairOpts {
        vm_a: true,
        ..Default::default()
    })
    .await?;
    let mut checks = Checks::new();
    pair.settle_on(&mut checks, Path::Direct, Path::Direct)
        .await?;
    let since = Instant::now();
    for (what, target) in [
        ("a day forward", SystemTime::now() + DAY),
        ("two days back", SystemTime::now() - DAY),
    ] {
        guest(&pair.a)?.set_clock(target).await?;
        let phase = format!("{label}, after the clock moved {what}");
        pair.hold_from(&mut checks, &phase, SETTLE_WINDOW * 2).await;
        pair.check_paths(&mut checks, &phase, Path::Direct, Path::Direct);
        for node in [&pair.a, &pair.b] {
            let closed = node.closed_since(since);
            checks.require(closed.is_empty(), || {
                format!(
                    "{label}: {} closed its session after the clock moved {what}: {closed:?}",
                    node.dev.name()
                )
            });
        }
    }
    // pair.finish checks ERROR lines only; a clock step must not cause warnings either.
    pair.check_logs(&mut checks, &format!("{label}, after both clock steps"));
    pair.finish(checks).await
}

#[tokio::test(flavor = "current_thread")]
async fn nodes_with_skewed_clocks_connect() -> Result<()> {
    if !mesh_netlab::vm_enabled() {
        return Ok(());
    }
    let pair = guest_pair("skewed_clocks", Role::Any, || PairOpts {
        vm_a: true,
        vm_b: true,
        vm_clock_a: Some(UNIX_EPOCH + Duration::from_secs(YEAR_2001)),
        vm_clock_b: Some(UNIX_EPOCH + Duration::from_secs(YEAR_2040)),
        ..Default::default()
    })
    .await?;
    let mut checks = Checks::new();
    pair.check_held(&mut checks, Path::Direct, Path::Direct)
        .await;
    pair.finish(checks).await
}
