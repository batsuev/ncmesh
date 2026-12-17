//! Relay connections of a browser peer. Each is a WebRTC data channel that
//! carries one relay datagram per message. It takes the place of a TCP relay
//! connection, so the service handles both alike.
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::sync::mpsc;
use wasm_bindgen::prelude::*;

use super::{HealthAction, InboundTcpRelayFrame, MeshServiceConfig, TcpHealth};
use crate::browser::{Host, RelayChannel};
use crate::settings::{TcpRelay, WebRtcRelay};
use crate::{NodeId, RELAY_HELLO_SIZE, UDP_CAP, random_bytes, relay_hello_encode, rt};

pub(super) fn check_config(config: &MeshServiceConfig) -> io::Result<()> {
    crate::layout::check();
    if !config.relay_only
        || !config.relays.is_empty()
        || config.use_default_relays
        || !config.relay_hosts.udp.is_empty()
        || !config.relay_hosts.direct.is_empty()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a browser peer needs relay_only and only WebRTC relays",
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

pub(super) fn spawn_relay_connector(
    host: Host,
    relay: SocketAddr,
    mut outbound: mpsc::Receiver<Box<[u8]>>,
    inbound: mpsc::Sender<InboundTcpRelayFrame>,
    keepalive: Duration,
    local_id: NodeId,
) -> rt::JoinHandle<()> {
    let url = format!("webrtc://{relay}");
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
                Ok(channel) => Channel(channel),
                Err(error) => {
                    log::debug!("WebRTC relay {relay} failed: {error:?}");
                    rt::sleep(delay).await;
                    delay = (delay * 2).min(WebRtcRelay::reconnect_max());
                    continue;
                }
            };
            // Have the service register now. Its earlier queries were dropped.
            if !deliver(&inbound, relay, &[]).await {
                return;
            }

            let health = TcpHealth::default();
            let mut timer = rt::interval(TcpRelay::health_interval());
            let read_timeout = TcpRelay::read_timeout(keepalive);
            let mut last_heard = rt::Instant::now();
            loop {
                let packet = tokio::select! {
                    datagram = datagrams.recv() => {
                        let Some(datagram) = datagram else { break };
                        last_heard = rt::Instant::now();
                        // A relay may accept a channel only to close it.
                        delay = WebRtcRelay::reconnect_min();
                        health.received(&datagram);
                        if !deliver(&inbound, relay, &datagram).await {
                            return;
                        }
                        continue;
                    }
                    packet = outbound.recv() => match packet {
                        Some(packet) => packet,
                        None => return,
                    },
                    _ = timer.tick() => {
                        if last_heard.elapsed() > read_timeout {
                            break;
                        }
                        match health.tick() {
                            HealthAction::Wait => continue,
                            HealthAction::Reconnect => break,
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
    datagram: &[u8],
) -> bool {
    let mut buf = [0; UDP_CAP];
    buf[..datagram.len()].copy_from_slice(datagram);
    inbound
        .send(InboundTcpRelayFrame {
            relay_addr,
            len: datagram.len(),
            buf,
        })
        .await
        .is_ok()
}
