#![cfg(target_os = "linux")]

use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;

use anyhow::{Result, bail};
use mesh_netlab::{Kind, Node, NodeArgs, Path, World};

#[ctor::ctor(unsafe)]
fn init() {
    mesh_netlab::init();
}

// Serialize script creation and spawn across tests in this binary: under
// NETLAB_THREADS>1, one test's fork() can transiently inherit another test's
// open write FD to `fake-mesh-node`, causing execve() to fail with ETXTBSY.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn assert_unrecognised(label: &str, line: &str, expected_substring: &str) -> Result<()> {
    let _guard = SERIAL.lock().await;
    let world = World::new(label).await?;
    let site = world.add_site("site", Kind::Public).await?;
    let dev = site.add_peer(&world, "peer").await?;
    let dir = tempfile::tempdir()?;
    let fake = dir.path().join("fake-mesh-node");
    std::fs::write(&fake, format!("#!/bin/sh\necho '{line}'\nexec sleep 30\n"))?;
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755))?;
    let node = Node::start(
        &dev,
        dir.path(),
        NodeArgs {
            name: "peer".to_string(),
            bin: Some(fake),
            print_address: true,
            message: "hi".to_string(),
            ..Default::default()
        },
    )
    .await?;
    match node.wait_path(Path::Direct, Ipv4Addr::UNSPECIFIED).await {
        Ok(()) => bail!("an unknown stdout line was accepted: {line}"),
        Err(err) => {
            let text = err.to_string();
            if !text.contains("unrecognised line") || !text.contains(expected_substring) {
                bail!("the failure does not name the unknown line: {text}");
            }
        }
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn unknown_transport_line_fails_the_wait_and_names_the_line() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    assert_unrecognised(
        "unknown_transport_line",
        "CONNECTED peer=abc transport=Teleport(192.0.2.1:9)",
        "Teleport(192.0.2.1:9)",
    )
    .await
}

#[tokio::test(flavor = "current_thread")]
async fn unknown_event_prefix_fails_the_wait_and_names_the_line() -> Result<()> {
    if !mesh_netlab::enabled() {
        return Ok(());
    }
    assert_unrecognised(
        "unknown_event_prefix",
        "DISCONNECTED peer=abc reason=timeout",
        "DISCONNECTED peer=abc reason=timeout",
    )
    .await
}
