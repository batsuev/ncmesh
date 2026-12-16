use std::net::UdpSocket;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

fn node() -> Command {
    let node = std::env::var_os("NCMESH_TEST_NODE")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_mesh-node").into());
    let mut cmd = Command::new(node);
    cmd.stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    cmd
}

#[tokio::test]
async fn receive_only_goal_exits_while_sender_keeps_sending() {
    let root = tempfile::tempdir().unwrap();
    let states = [root.path().join("receiver"), root.path().join("sender")];
    let sockets = [0, 1].map(|_| UdpSocket::bind("127.0.0.1:0").unwrap());
    let addresses = sockets.each_ref().map(|s| s.local_addr().unwrap());
    for state in &states {
        assert!(
            node()
                .args(["keygen", "--state-dir"])
                .arg(state)
                .arg("--out-contact")
                .arg(state.join("identity.contact"))
                .status()
                .await
                .unwrap()
                .success()
        );
    }
    let run = |i: usize| {
        let mut cmd = node();
        cmd.args(["run", "--state-dir"])
            .arg(&states[i])
            .arg("--listen")
            .arg(addresses[i].to_string())
            .arg("--peer")
            .arg(format!(
                "{}@{}",
                states[1 - i].join("identity.contact").display(),
                addresses[1 - i]
            ));
        cmd
    };
    drop(sockets);
    let mut receiver = run(0).args(["--exit-after-messages", "1"]).spawn().unwrap();
    let mut sender = run(1)
        .args(["--send-message", "ok", "--send-interval-ms", "20"])
        .spawn()
        .unwrap();
    let status = tokio::time::timeout(Duration::from_secs(8), receiver.wait())
        .await
        .expect("receiver did not honor the message deadline")
        .unwrap();
    assert!(status.success());
    assert!(sender.try_wait().unwrap().is_none());
    sender.kill().await.unwrap();
}
