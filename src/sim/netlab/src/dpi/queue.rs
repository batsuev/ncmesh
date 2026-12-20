use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use patchbay::Router;
use rustix::net::{AddressFamily, SendFlags, SocketAddrV4, SocketType, ipproto, sendto, socket};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::dpi::policy::DpiPolicy;
use crate::dpi::state::{Action, DpiEngine, DpiStats};
use crate::settings::{DPI_NFQUEUE_NUM, DPI_QUEUE_POLL_SLEEP};

static NEXT_QUEUE_NUM: AtomicU16 = AtomicU16::new(DPI_NFQUEUE_NUM);

fn next_queue_num() -> u16 {
    NEXT_QUEUE_NUM.fetch_add(1, Ordering::Relaxed)
}

async fn run_nft(router: &Router, script: &str) -> Result<()> {
    let mut cmd = Command::new("nft");
    cmd.args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = router.as_root().spawn_command(cmd)?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes()).await?;
    }
    let out = child.wait_with_output().await?;
    if !out.status.success() {
        bail!(
            "nft failed on {}: {}",
            router.name(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

async fn delete_table(router: &Router, table: &str) -> Result<()> {
    let mut cmd = Command::new("nft");
    cmd.args(["delete", "table", "ip", table])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = router
        .as_root()
        .spawn_command(cmd)?
        .wait_with_output()
        .await?;
    if !out.status.success() {
        bail!(
            "nft delete table ip {table} failed on {}: {}",
            router.name(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

/// Handle to a live stateful + cryptographic DPI thread running inside a patchbay router namespace.
pub struct DpiHandle {
    router: Router,
    table: String,
    engine: Arc<Mutex<DpiEngine>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<Result<()>>>,
}

impl DpiHandle {
    /// Installs an NFQUEUE hook on `router`'s forward chain and starts the DPI thread inside
    /// `router`'s network namespace.
    pub async fn install(router: &Router, policy: DpiPolicy) -> Result<Self> {
        let qnum = next_queue_num();
        let table = format!("dpi_nfq_{qnum}");
        let scope_rule = match policy.target_net {
            Some((net, prefix)) => {
                format!("        ip daddr != {net}/{prefix} ip saddr != {net}/{prefix} accept\n")
            }
            None => String::new(),
        };
        let script = format!(
            "table ip {table} {{\n    chain forward {{\n        type filter hook forward priority -10; policy accept;\n{scope_rule}        meta l4proto {{ tcp, udp }} queue flags bypass to {qnum}\n    }}\n}}\n"
        );
        run_nft(router, &script).await?;

        let engine = Arc::new(Mutex::new(DpiEngine::new(policy)));
        let stop = Arc::new(AtomicBool::new(false));
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<()>>(1);
        let engine_t = Arc::clone(&engine);
        let stop_t = Arc::clone(&stop);

        let thread = router.spawn_thread(move || -> Result<()> {
            let mut q = match nfq::Queue::open() {
                Ok(q) => q,
                Err(err) => {
                    let _ = ready_tx.send(Err(anyhow!("nfq::Queue::open: {err}")));
                    return Err(err.into());
                }
            };
            if let Err(err) = q.bind(qnum) {
                let _ = ready_tx.send(Err(anyhow!("nfq::Queue::bind({qnum}): {err}")));
                return Err(err.into());
            }
            if let Err(err) = q.set_fail_open(qnum, true) {
                let _ = ready_tx.send(Err(anyhow!("nfq::Queue::set_fail_open: {err}")));
                return Err(err.into());
            }
            q.set_nonblocking(true);

            // Best-effort raw socket for bidirectional TCP RST injection.
            // On Linux, IPPROTO_RAW implicitly enables IP_HDRINCL.
            let raw_sock = socket(AddressFamily::INET, SocketType::RAW, Some(ipproto::RAW)).ok();

            let _ = ready_tx.send(Ok(()));
            while !stop_t.load(Ordering::Relaxed) {
                match q.recv() {
                    Ok(mut msg) => {
                        let action = {
                            let mut guard = engine_t.lock().unwrap_or_else(|e| e.into_inner());
                            guard.inspect(Instant::now(), msg.get_payload())
                        };
                        match action {
                            Action::Accept => {
                                msg.set_verdict(nfq::Verdict::Accept);
                                q.verdict(msg)?;
                            }
                            Action::Drop => {
                                msg.set_verdict(nfq::Verdict::Drop);
                                q.verdict(msg)?;
                            }
                            Action::DropAndReset(rsts) => {
                                msg.set_verdict(nfq::Verdict::Drop);
                                q.verdict(msg)?;
                                if let Some(ref fd) = raw_sock {
                                    for rst in &rsts {
                                        let dst = Ipv4Addr::new(rst[16], rst[17], rst[18], rst[19]);
                                        let addr = SocketAddrV4::new(dst, 0);
                                        let _ = sendto(fd, rst, SendFlags::empty(), &addr);
                                    }
                                }
                            }
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(DPI_QUEUE_POLL_SLEEP);
                    }
                    Err(err) => return Err(err.into()),
                }
            }
            let _ = q.unbind(qnum);
            Ok(())
        })?;

        if let Err(err) = ready_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|err| anyhow!("DPI NFQUEUE thread did not start: {err}"))
            .and_then(|inner| inner)
        {
            stop.store(true, Ordering::Relaxed);
            let _ = thread.join();
            let _ = delete_table(router, &table).await;
            return Err(err);
        }

        Ok(Self {
            router: router.clone(),
            table,
            engine,
            stop,
            thread: Some(thread),
        })
    }

    /// Replaces the active policy on the live DPI thread without restarting NFQUEUE.
    pub fn set_policy(&self, policy: DpiPolicy) {
        let mut guard = self.engine.lock().unwrap_or_else(|e| e.into_inner());
        guard.set_policy(policy);
    }

    pub fn stats(&self) -> DpiStats {
        let guard = self.engine.lock().unwrap_or_else(|e| e.into_inner());
        guard.stats()
    }

    /// Stops the DPI thread, joins it, and removes the nftables table.
    pub async fn stop(mut self) -> Result<DpiStats> {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            handle
                .join()
                .map_err(|_| anyhow!("DPI NFQUEUE thread panicked"))??;
        }
        let _ = delete_table(&self.router, &self.table).await;
        Ok(self.stats())
    }
}

impl Drop for DpiHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}
