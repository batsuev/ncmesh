//! Relay connections of a browser peer. WebRTC data channels (`is_tcp = false`)
//! act as Tier-2 UDP relays and WebSockets (`is_tcp = true`) act as Tier-3 TCP
//! relays, so the service applies the exact same selection, dial grace, quality
//! sampling, failover and standby rules as on native peers.
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use tokio::sync::mpsc;
use wasm_bindgen::prelude::*;

use super::{HealthAction, InboundTcpRelayFrame, MeshServiceConfig, TcpHealth};
use crate::browser::{Host, RelayChannel};
use crate::settings::{TcpRelay, WebRtcRelay};
use crate::{NodeId, RELAY_HELLO_SIZE, UDP_CAP, random_bytes, relay_hello_encode, rt};

pub(super) fn check_config(config: &MeshServiceConfig) -> io::Result<()> {
    crate::layout::check();
    if !config.relay_only || config.use_default_relays || !config.relay_hosts.direct.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a browser peer needs relay_only and only WebRTC or WebSocket relays",
        ));
    }
    Ok(())
}

/// Closes the page's connection when the task ends or is aborted.
struct Channel(RelayChannel);

impl Drop for Channel {
    fn drop(&mut self) {
        self.0.close();
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_relay_connector(
    host: Host,
    relay: SocketAddr,
    is_tcp: bool,
    custom_url: Option<String>,
    mut outbound: mpsc::Receiver<Box<[u8]>>,
    inbound: mpsc::Sender<InboundTcpRelayFrame>,
    keepalive: Duration,
    local_id: NodeId,
    failing: Arc<AtomicBool>,
    stalls: Arc<AtomicU32>,
) -> rt::JoinHandle<()> {
    let url = custom_url.unwrap_or_else(|| {
        if is_tcp {
            format!("wss://{relay}")
        } else {
            format!("webrtc://{relay}")
        }
    });
    rt::spawn(async move {
        let mut delay = WebRtcRelay::reconnect_min();
        while !outbound.is_closed() {
            // The sender lives in the callback. Both go when this pass ends.
            let (close_tx, mut closed) = mpsc::channel::<()>(1);
            let (datagram_tx, mut datagrams) =
                mpsc::channel::<Vec<u8>>(WebRtcRelay::inbound_capacity());
            let on_datagram = Closure::<dyn FnMut(Vec<u8>)>::new(move |datagram: Vec<u8>| {
                // Like a UDP socket, drop what does not fit or does not belong.
                if (1..=UDP_CAP).contains(&datagram.len()) {
                    let _ = datagram_tx.try_send(datagram);
                }
            });
            let on_close = Closure::<dyn FnMut()>::new(move || {
                let _ = close_tx.try_send(());
            });
            let opened = host
                .open_relay(
                    &url,
                    on_datagram.as_ref().unchecked_ref(),
                    on_close.as_ref().unchecked_ref(),
                )
                .await;
            // Anything queued meanwhile belongs to the old registration.
            while outbound.try_recv().is_ok() {}
            let channel = match opened {
                Ok(channel) => {
                    failing.store(false, Ordering::Relaxed);
                    Channel(channel)
                }
                Err(error) => {
                    failing.store(true, Ordering::Relaxed);
                    log::debug!("WebRTC relay {relay} failed: {error:?}");
                    rt::sleep(delay).await;
                    delay = (delay * 2).min(WebRtcRelay::reconnect_max());
                    continue;
                }
            };
            // Have the service register now. Its earlier queries were dropped.
            if !deliver(&inbound, relay, is_tcp, &[]).await {
                return;
            }

            let health = TcpHealth::default();
            let mut timer = rt::interval(TcpRelay::health_interval());
            let read_timeout = TcpRelay::read_timeout(keepalive);
            let mut last_heard = rt::Instant::now();
            let mut pending_since: Option<rt::Instant> = None;
            loop {
                let packet = tokio::select! {
                    datagram = datagrams.recv() => {
                        let Some(datagram) = datagram else { break };
                        last_heard = rt::Instant::now();
                        pending_since = None;
                        // A relay may accept a channel only to close it.
                        delay = WebRtcRelay::reconnect_min();
                        health.received(&datagram);
                        if !deliver(&inbound, relay, is_tcp, &datagram).await {
                            return;
                        }
                        continue;
                    }
                    packet = outbound.recv() => match packet {
                        Some(packet) => packet,
                        None => return,
                    },
                    _ = timer.tick() => {
                        if pending_since.is_some_and(|since| since.elapsed() > read_timeout) {
                            stalls.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                        if pending_since.is_none() && last_heard.elapsed() > read_timeout {
                            // A throttled background tab can wake well past
                            // read_timeout on an idle, healthy channel; send
                            // one probe before declaring it dead.
                            health.arm_idle_probe();
                        }
                        match health.tick() {
                            HealthAction::Wait => continue,
                            HealthAction::Reconnect => {
                                stalls.fetch_add(1, Ordering::Relaxed);
                                break;
                            }
                            HealthAction::Probe => {
                                let mut nonce = [0; 16];
                                if random_bytes(&mut nonce).is_err() {
                                    continue;
                                }
                                let mut hello = [0; RELAY_HELLO_SIZE];
                                relay_hello_encode(&local_id, &nonce, &mut hello);
                                Box::<[u8]>::from(hello)
                            }
                        }
                    }
                    _ = closed.recv() => break,
                };
                health.sending(&packet);
                pending_since.get_or_insert_with(rt::Instant::now);
                if channel.0.send(&packet).is_err() {
                    break;
                }
            }
            drop(channel);
            rt::sleep(delay).await;
            delay = (delay * 2).min(WebRtcRelay::reconnect_max());
        }
    })
}

/// An empty datagram tells the service to register again.
async fn deliver(
    inbound: &mpsc::Sender<InboundTcpRelayFrame>,
    relay_addr: SocketAddr,
    is_tcp: bool,
    datagram: &[u8],
) -> bool {
    let mut buf = [0; UDP_CAP];
    buf[..datagram.len()].copy_from_slice(datagram);
    inbound
        .send(InboundTcpRelayFrame {
            relay_addr,
            is_tcp,
            len: datagram.len(),
            buf,
        })
        .await
        .is_ok()
}
