#![cfg(target_os = "linux")]

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use mesh_netlab::{IdleVm, Kind, RELAY_TCP, World, disk_file_len};

const YEAR_2040: u64 = 2_208_988_800;
const YEAR_2001: u64 = 978_307_200;
const FILE_BYTES: u64 = 65_536;
const SUSPEND: Duration = Duration::from_secs(10);
const SLEEP_CLOCK_STEP: Duration = Duration::from_secs(1);

#[ctor::ctor(unsafe)]
fn init() {
    mesh_netlab::init();
}

fn at(unix: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(unix)
}

#[tokio::test(flavor = "current_thread")]
async fn vm_boots_and_reaches_the_lab_router_and_relay() -> Result<()> {
    if !mesh_netlab::vm_enabled() {
        return Ok(());
    }
    let world = World::new("vm_boots").await?;
    let site = world.add_site("a", Kind::Easy).await?;
    let dev = site.add_peer(&world, "peer-a").await?;
    let dir = tempfile::tempdir()?;
    let guest = IdleVm::boot(&dev, dir.path(), None).await?;
    let gateway = guest.vm.gateway().to_string();
    guest
        .vm
        .guest_ok(&format!("ping -c 1 -W 2 {gateway}"))
        .await?;
    let relay = world.relay.tcp().ip();
    guest
        .vm
        .guest_ok(&format!("nc -w 3 {relay} {RELAY_TCP} < /dev/null"))
        .await?;
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn vm_clock_is_set_at_boot_and_stepped_while_running() -> Result<()> {
    if !mesh_netlab::vm_enabled() {
        return Ok(());
    }
    let world = World::new("vm_clock").await?;
    let site = world.add_site("a", Kind::Easy).await?;
    let dev = site.add_peer(&world, "peer-a").await?;
    let dir = tempfile::tempdir()?;
    let guest = IdleVm::boot(&dev, dir.path(), Some(at(YEAR_2001))).await?;
    let booted = guest.vm.guest_ok("date -u +%Y").await?;
    if booted != "2001" {
        bail!("guest booted in year {booted}, wanted 2001");
    }
    guest.vm.set_clock(at(YEAR_2040)).await?;
    let stepped = guest.vm.guest_ok("date -u +%Y").await?;
    if stepped != "2040" {
        bail!("guest clock reads year {stepped} after the step, wanted 2040");
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn vm_power_cut_drops_unsynced_writes() -> Result<()> {
    if !mesh_netlab::vm_enabled() {
        return Ok(());
    }
    let world = World::new("vm_power_cut").await?;
    let site = world.add_site("a", Kind::Easy).await?;
    let dev = site.add_peer(&world, "peer-a").await?;
    let dir = tempfile::tempdir()?;
    let guest = IdleVm::boot(&dev, dir.path(), None).await?;
    guest
        .vm
        .guest_ok("dd if=/dev/urandom of=/state/a bs=4k count=16 2>/dev/null && sync")
        .await?;
    guest
        .vm
        .guest_ok("dd if=/dev/urandom of=/state/b bs=4k count=16 2>/dev/null")
        .await?;
    guest.power_cut().await?;
    let synced = disk_file_len(dir.path(), "a")?;
    let unsynced = disk_file_len(dir.path(), "b")?.unwrap_or(0);
    if synced != Some(FILE_BYTES) {
        bail!("the synced file holds {synced:?} bytes after the cut, wanted {FILE_BYTES}");
    }
    if unsynced >= FILE_BYTES {
        bail!("the unsynced file survived the cut intact, so the cut loses nothing");
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn vm_suspend_advances_guest_uptime() -> Result<()> {
    if !mesh_netlab::vm_enabled() {
        return Ok(());
    }
    let world = World::new("vm_suspend").await?;
    let site = world.add_site("a", Kind::Easy).await?;
    let dev = site.add_peer(&world, "peer-a").await?;
    let dir = tempfile::tempdir()?;
    let guest = IdleVm::boot(&dev, dir.path(), None).await?;
    let before = guest.vm.uptime().await?;
    guest.vm.suspend_for(SUSPEND).await?;
    let after = guest.vm.uptime().await?;
    if after + SLEEP_CLOCK_STEP < before + SUSPEND {
        bail!(
            "guest uptime grew {:?} over a {SUSPEND:?} suspend",
            after - before
        );
    }
    let gateway = guest.vm.gateway().to_string();
    guest
        .vm
        .guest_ok(&format!("ping -c 1 -W 2 {gateway}"))
        .await?;
    Ok(())
}
