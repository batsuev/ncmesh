//! The mesh peer for browsers, behind `src/bindings/browser/peer.mjs`.
#![cfg(target_family = "wasm")]

use std::cell::{Cell, RefCell};
use std::fmt::Display;
use std::net::{IpAddr, SocketAddr};
use std::rc::Rc;
use std::time::Duration;

use js_sys::{Array, Object, Reflect, Uint8Array};
use ncmesh::browser::{Host, JoinHandle};
use ncmesh::dns::Hosts;
use ncmesh::service::{
    MeshEvent, MeshHandle, MeshService, MeshServiceConfig, PeerStatus, TransportKind,
};
use ncmesh::stream::{MeshStream, MeshStreamListener, MeshStreamMux};
use ncmesh::{MeshAddress, NodeId};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{Mutex, Notify, mpsc};
use wasm_bindgen::prelude::*;

/// The most one `read` returns.
const READ_SIZE: usize = 64 * 1024;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = console, js_name = error)]
    fn console_error(text: &str);
}

#[wasm_bindgen(start)]
fn start() {
    std::panic::set_hook(Box::new(|info| console_error(&info.to_string())));
}

fn error(e: impl Display) -> JsError {
    JsError::new(&e.to_string())
}

fn closed() -> JsError {
    JsError::new("closed")
}

fn timeout(ms: u32) -> Duration {
    Duration::from_millis(ms.into())
}

fn peer_id(id: &str) -> Result<NodeId, JsError> {
    let address = MeshAddress::parse(&format!("ncmesh://{id}")).map_err(error)?;
    Ok(address.node_id)
}

fn object<const N: usize>(fields: [(&str, JsValue); N]) -> JsValue {
    let object = Object::new();
    for (key, value) in fields {
        // Setting a property of a plain object cannot fail.
        let _ = Reflect::set(&object, &key.into(), &value);
    }
    object.into()
}

/// Ends calls that still wait when their object is closed.
#[derive(Default)]
struct Closer {
    closed: Cell<bool>,
    notify: Notify,
}

impl Closer {
    fn close(&self) {
        self.closed.set(true);
        self.notify.notify_waiters();
    }

    async fn wait(&self) {
        // One thread: nothing runs between this check and the first poll.
        if !self.closed.get() {
            self.notify.notified().await;
        }
    }
}

#[wasm_bindgen]
pub struct Peer {
    handle: MeshHandle,
    mux: MeshStreamMux,
    events: Mutex<mpsc::Receiver<MeshEvent>>,
    service: RefCell<Option<JoinHandle<()>>>,
}

#[wasm_bindgen]
impl Peer {
    /// `relays` are relay endpoints: bare `ip:port` / `hostname:port` or
    /// `webrtc://…` use Tier-2 WebRTC data channels (`is_tcp = false`), while
    /// `wss://…` uses Tier-3 WebSockets (`is_tcp = true`).
    pub async fn open(
        host: Host,
        relays: Vec<String>,
        name: Option<String>,
        community_relays: Option<bool>,
    ) -> Result<Peer, JsError> {
        let mut config = MeshServiceConfig::browser(host);
        config.node_name = name;
        config.enable_community_relays = community_relays.unwrap_or(false);
        let mut udp_specs = Vec::new();
        let mut tcp_specs = Vec::new();
        for entry in relays {
            if let Some(rest) = entry.strip_prefix("wss://") {
                tcp_specs.push(rest.to_owned());
            } else if let Some(rest) = entry.strip_prefix("webrtc://") {
                udp_specs.push(rest.to_owned());
            } else {
                udp_specs.push(entry);
            }
        }
        let (addresses, names) = Hosts::parse(&udp_specs, &tcp_specs, &[]).map_err(error)?;
        config.relays = addresses.udp;
        config.tcp_relays = addresses.tcp;
        config.relay_hosts = names;
        let (handle, events, service) = MeshService::start(config).await.map_err(error)?;
        let (mux, events) = MeshStreamMux::new(handle.clone(), events);
        Ok(Peer {
            handle,
            mux,
            events: Mutex::new(events),
            service: RefCell::new(Some(service)),
        })
    }

    #[wasm_bindgen(getter)]
    pub fn id(&self) -> String {
        self.handle.local_node_id().to_b64url()
    }

    #[wasm_bindgen(js_name = privateAddress)]
    pub async fn private_address(&self) -> Result<String, JsError> {
        let address = self.handle.private_address(false).await.map_err(error)?;
        Ok(address.to_uri())
    }

    /// Resolves to the peer's ID once a session is up.
    pub async fn connect(&self, address: String, timeout_ms: u32) -> Result<String, JsError> {
        let address = MeshAddress::parse(&address).map_err(error)?;
        let id = self.handle.connect_address(address).await.map_err(error)?;
        self.mux
            .wait_peer_connected(id, timeout(timeout_ms))
            .await
            .map_err(error)?;
        Ok(id.to_b64url())
    }

    #[wasm_bindgen(js_name = openStream)]
    pub async fn open_stream(
        &self,
        peer: String,
        port: u16,
        timeout_ms: u32,
    ) -> Result<Stream, JsError> {
        self.mux
            .connect_timeout(peer_id(&peer)?, port, timeout(timeout_ms))
            .await
            .map(Stream::new)
            .map_err(error)
    }

    pub async fn listen(&self, port: u16) -> Result<Listener, JsError> {
        let listener = self.mux.listen(port).await.map_err(error)?;
        Ok(Listener {
            listener: Mutex::new(Some(listener)),
            closer: Closer::default(),
        })
    }

    #[wasm_bindgen(js_name = sendMessage)]
    pub async fn send_message(&self, peer: String, message: Vec<u8>) -> Result<(), JsError> {
        self.handle
            .send_message(peer_id(&peer)?, message)
            .await
            .map_err(error)
    }

    #[wasm_bindgen(js_name = closePeer)]
    pub async fn close_peer(&self, peer: String, reason: u8) -> Result<(), JsError> {
        self.handle
            .close_peer(peer_id(&peer)?, reason)
            .await
            .map_err(error)
    }

    pub async fn peers(&self) -> Array {
        let statuses = self.handle.all_statuses().await;
        statuses.iter().map(status).collect()
    }

    /// The next event, or undefined after the peer closed.
    #[wasm_bindgen(js_name = nextEvent)]
    pub async fn next_event(&self) -> JsValue {
        let Some(e) = self.events.lock().await.recv().await else {
            return JsValue::UNDEFINED;
        };
        self.event(e).await
    }

    async fn format_endpoint(&self, addr: SocketAddr) -> String {
        if let IpAddr::V6(v6) = addr.ip() {
            let seg = v6.segments();
            if seg[0] == 0x2001 && seg[1] == 0x0db8 && seg[2] == 0x4d53 {
                if seg[3] == 0x0001
                    && let Some(url) = self.handle.display_relay_url(addr).await
                {
                    return url;
                }
                if seg[3] == 0x0000 || seg[3] == 0x0001 {
                    return format!("wss://{addr}");
                }
            }
        }
        format!("webrtc://{addr}")
    }

    async fn event(&self, event: MeshEvent) -> JsValue {
        let (kind, id, extra) = match event {
            MeshEvent::PeerConnected { peer_id, .. } => ("connect", peer_id, JsValue::UNDEFINED),
            MeshEvent::PeerMigrated { peer_id, .. } => ("migrate", peer_id, JsValue::UNDEFINED),
            MeshEvent::PeerClosed { peer_id, reason } => ("close", peer_id, reason.into()),
            MeshEvent::DuplicatePeerDetected {
                peer_id,
                active_endpoint,
                conflicting_endpoint,
            } => {
                let active = self.format_endpoint(active_endpoint).await;
                let conflicting = self.format_endpoint(conflicting_endpoint).await;
                (
                    "duplicate",
                    peer_id,
                    object([
                        ("active", active.into()),
                        ("conflicting", conflicting.into()),
                    ]),
                )
            }
            MeshEvent::PeerWaitingAuth {
                peer_id,
                next_request_at_ms,
                retry_after_ms,
            } => (
                "waiting_auth",
                peer_id,
                object([
                    ("nextRequestAtMs", (next_request_at_ms as f64).into()),
                    ("retryAfterMs", f64::from(retry_after_ms).into()),
                ]),
            ),
            MeshEvent::MessageReceived {
                peer_id, payload, ..
            } => (
                "message",
                peer_id,
                Uint8Array::from(payload.as_slice()).into(),
            ),
        };
        object([
            ("type", kind.into()),
            ("peer", id.to_b64url().into()),
            ("data", extra),
        ])
    }

    /// Tell connected peers, then stop.
    pub async fn close(&self) {
        let service = self.service.take();
        self.mux.shutdown().await;
        self.handle.shutdown().await;
        if let Some(service) = service {
            let _ = service.await;
        }
    }
}

fn status(s: &PeerStatus) -> JsValue {
    let relay = match &s.transport {
        Some(TransportKind::Relayed { relay, .. }) => format!("webrtc://{relay}").into(),
        Some(TransportKind::RelayedTcp { relay, .. }) => s
            .relay_url
            .as_deref()
            .map_or_else(|| format!("wss://{relay}"), str::to_owned)
            .into(),
        _ => JsValue::NULL,
    };
    let hops: Array = s
        .relay_trace
        .iter()
        .flat_map(|trace| trace.links())
        .map(|hop| {
            let incoming = hop.incoming.as_str();
            object([("id", hop.id_hex().into()), ("incoming", incoming.into())])
        })
        .collect();
    object([
        ("id", s.peer_id.to_b64url().into()),
        ("connected", s.connected.into()),
        ("state", s.state.as_str().into()),
        (
            "nextAuthRequestMs",
            s.next_auth_request_ms
                .map_or(JsValue::NULL, |v| (v as f64).into()),
        ),
        ("relay", relay),
        ("relayHops", hops.into()),
        (
            "rttMs",
            s.rtt_ms.map_or(JsValue::NULL, |v| (v as f64).into()),
        ),
        (
            "loss",
            s.loss_bp
                .map_or(JsValue::NULL, |v| (f64::from(v) / 10_000.0).into()),
        ),
    ])
}

#[wasm_bindgen]
pub struct Listener {
    listener: Mutex<Option<MeshStreamListener>>,
    closer: Closer,
}

#[wasm_bindgen]
impl Listener {
    /// The next incoming stream, or undefined once closed.
    pub async fn accept(&self) -> Option<Stream> {
        let mut guard = self.listener.lock().await;
        let accepted = tokio::select! {
            biased;
            () = self.closer.wait() => None,
            stream = async { guard.as_mut()?.accept().await } => stream,
        };
        if accepted.is_none() {
            // Frees the port.
            *guard = None;
        }
        accepted.map(|(_, stream)| Stream::new(stream))
    }

    pub fn close(&self) {
        self.closer.close();
        // Otherwise a waiting accept drops it.
        if let Ok(mut guard) = self.listener.try_lock() {
            *guard = None;
        }
    }
}

struct Halves {
    read: Mutex<ReadHalf<MeshStream>>,
    write: Mutex<WriteHalf<MeshStream>>,
}

#[wasm_bindgen]
pub struct Stream {
    peer: NodeId,
    port: u16,
    // The stream closes when the last call holding it ends.
    halves: RefCell<Option<Rc<Halves>>>,
    closer: Closer,
}

impl Stream {
    fn new(stream: MeshStream) -> Self {
        let (peer, port) = (stream.peer_id(), stream.port());
        let (read, write) = tokio::io::split(stream);
        Self {
            peer,
            port,
            halves: RefCell::new(Some(Rc::new(Halves {
                read: Mutex::new(read),
                write: Mutex::new(write),
            }))),
            closer: Closer::default(),
        }
    }

    fn halves(&self) -> Result<Rc<Halves>, JsError> {
        self.halves.borrow().clone().ok_or_else(closed)
    }
}

#[wasm_bindgen]
impl Stream {
    #[wasm_bindgen(getter)]
    pub fn peer(&self) -> String {
        self.peer.to_b64url()
    }

    #[wasm_bindgen(getter)]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The next bytes, or undefined at the end of the stream.
    pub async fn read(&self) -> Result<Option<Uint8Array>, JsError> {
        let halves = self.halves()?;
        let mut half = halves.read.lock().await;
        let mut buf = vec![0; READ_SIZE];
        let n = tokio::select! {
            biased;
            () = self.closer.wait() => return Err(closed()),
            n = half.read(&mut buf) => n.map_err(error)?,
        };
        Ok((n != 0).then(|| Uint8Array::from(&buf[..n])))
    }

    /// Resolves once every byte is queued, which limits a fast writer.
    pub async fn write(&self, data: Vec<u8>) -> Result<(), JsError> {
        let halves = self.halves()?;
        let mut half = halves.write.lock().await;
        tokio::select! {
            biased;
            () = self.closer.wait() => Err(closed()),
            written = half.write_all(&data) => written.map_err(error),
        }
    }

    /// Send the end of the stream. Resolves once the peer has all the data.
    #[wasm_bindgen(js_name = closeWrite)]
    pub async fn close_write(&self) -> Result<(), JsError> {
        let halves = self.halves()?;
        let mut half = halves.write.lock().await;
        tokio::select! {
            biased;
            () = self.closer.wait() => Err(closed()),
            done = half.shutdown() => done.map_err(error),
        }
    }

    pub fn close(&self) {
        self.halves.take();
        self.closer.close();
    }
}
