//! Reliable, ordered, flow-controlled multiplexed byte streams (`AsyncRead + AsyncWrite`)
//! over post-quantum `mesh` sessions.
//!
//! Gremlin decodes stream fields in the C11 core. The stream state machine
//! checks the flag grammar, role parity, sequence bounds and 64-slot window.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

#[cfg(not(target_family = "wasm"))]
use tokio::io::AsyncWriteExt;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, mpsc, oneshot};

use crate::rt;
use crate::service::{MeshEvent, MeshHandle};
use crate::settings;
use crate::{CHUNK_CAP, MeshError, NodeId, sys};

/// Well-known multiplexed stream service port for NormFS binary TCP protocol (`:8888`).
pub const PORT_NORMFS: u16 = 1;

/// Well-known multiplexed stream service port for Station HTTP + WebSocket UI (`:8889`).
pub const PORT_WEB: u16 = 2;

const SEG_HDR_LEN: usize = sys::MESH_STREAM_HEADER_SIZE;
const MAX_SEG_PAYLOAD: usize = sys::MESH_STREAM_MAX_PAYLOAD;

const FLAG_SYN: u8 = sys::MESH_STREAM_FLAG_SYN;
const FLAG_SYN_ACK: u8 = sys::MESH_STREAM_FLAG_SYN_ACK;
const FLAG_DATA: u8 = sys::MESH_STREAM_FLAG_DATA;
const FLAG_ACK: u8 = sys::MESH_STREAM_FLAG_ACK;
const FLAG_FIN: u8 = sys::MESH_STREAM_FLAG_FIN;
const FLAG_RST: u8 = sys::MESH_STREAM_FLAG_RST;
const FLAG_WIN_PROBE: u8 = sys::MESH_STREAM_FLAG_WIN_PROBE;

const MAX_WINDOW_SEGS: u32 = sys::MESH_STREAM_MAX_WINDOW; // 64
const MAX_STREAM_SEGS: u32 = sys::MESH_STREAM_MAX_SEGS; // 2^30

/// Checks the stream protocol identifier inside the protobuf message.
pub fn is_stream_packet(payload: &[u8]) -> bool {
    let Ok(len) = u32::try_from(payload.len()) else {
        return false;
    };
    if len == 0 {
        return false;
    }
    unsafe { sys::mesh_stream_has_protocol(payload.as_ptr(), len) == 1 }
}

#[derive(Clone, Debug)]
struct WireSegment {
    flags: u8,
    port: u16,
    stream_id: u64,
    seq: u32,
    ack_next: u32,
    sack_bits: u64,
    rwnd_segs: u32,
    payload: Vec<u8>,
}

impl WireSegment {
    fn try_encode(&self) -> Option<Vec<u8>> {
        let payload_len = u32::try_from(self.payload.len()).ok()?;
        let hdr = sys::mesh_stream_header {
            flags: self.flags,
            port: self.port,
            stream_id: self.stream_id,
            seq: self.seq,
            ack_next: self.ack_next,
            sack_bits: self.sack_bits,
            rwnd_segs: self.rwnd_segs,
            payload_len,
        };
        let mut out = vec![0u8; SEG_HDR_LEN + self.payload.len()];
        let n = unsafe { sys::mesh_stream_encode(out.as_mut_ptr(), &hdr, self.payload.as_ptr()) };
        if n == 0 {
            return None;
        }
        out.truncate(n as usize);
        debug_assert!(out.len() <= CHUNK_CAP);
        Some(out)
    }

    fn decode(raw: &[u8]) -> Option<Self> {
        let len = u32::try_from(raw.len()).ok()?;
        if len == 0 {
            return None;
        }
        let mut hdr = sys::mesh_stream_header::default();
        let mut offset = 0;
        let rc =
            unsafe { sys::mesh_stream_header_decode(raw.as_ptr(), len, &mut hdr, &mut offset) };
        if rc != sys::MESH_OK {
            return None;
        }
        let start = offset as usize;
        let payload = raw.get(start..start + hdr.payload_len as usize)?.to_vec();
        debug_assert_eq!(payload.len(), hdr.payload_len as usize);
        Some(Self {
            flags: hdr.flags,
            port: hdr.port,
            stream_id: hdr.stream_id,
            seq: hdr.seq,
            ack_next: hdr.ack_next,
            sack_bits: hdr.sack_bits,
            rwnd_segs: hdr.rwnd_segs,
            payload,
        })
    }
}

#[derive(Clone, Copy, Debug)]
struct PeerSynBucket {
    tokens: u32,
    last_ms: u64,
}

impl PeerSynBucket {
    fn new(now: u64) -> Self {
        Self {
            tokens: settings::Stream::max_syn_burst_per_peer(),
            last_ms: now,
        }
    }

    fn try_take(&mut self, now: u64) -> bool {
        if now > self.last_ms {
            let elapsed = now - self.last_ms;
            let added = elapsed / settings::Stream::syn_refill_interval_ms();
            if added > 0 {
                let added_u32 =
                    u32::try_from(added).unwrap_or(settings::Stream::max_syn_burst_per_peer());
                self.tokens = self
                    .tokens
                    .saturating_add(added_u32)
                    .min(settings::Stream::max_syn_burst_per_peer());
                self.last_ms = if self.tokens >= settings::Stream::max_syn_burst_per_peer() {
                    now
                } else {
                    self.last_ms.saturating_add(
                        added.saturating_mul(settings::Stream::syn_refill_interval_ms()),
                    )
                };
            }
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
}

struct SharedStreamIo {
    rx_buf: VecDeque<u8>,
    remote_eof: bool,
    reset_err: Option<io::ErrorKind>,
    rx_waker: Option<Waker>,
    tx_buf: VecDeque<u8>,
    writes_acked: bool,
    local_fin_requested: bool,
    local_fin_acked: bool,
    dropped: bool,
    tx_waker: Option<Waker>,
    zero_rwnd_advertised: bool,
}

impl SharedStreamIo {
    fn new() -> Self {
        Self {
            rx_buf: VecDeque::new(),
            remote_eof: false,
            reset_err: None,
            rx_waker: None,
            tx_buf: VecDeque::new(),
            writes_acked: true,
            local_fin_requested: false,
            local_fin_acked: false,
            dropped: false,
            tx_waker: None,
            zero_rwnd_advertised: false,
        }
    }

    fn current_rwnd_segs(&self, ooo_bytes: usize) -> u32 {
        if self.dropped {
            return MAX_WINDOW_SEGS;
        }
        let occupied = self.rx_buf.len().saturating_add(ooo_bytes);
        let free_bytes = settings::Stream::rx_buf_cap().saturating_sub(occupied);
        let segs = u32::try_from(free_bytes / MAX_SEG_PAYLOAD).unwrap_or(MAX_WINDOW_SEGS);
        segs.min(MAX_WINDOW_SEGS)
    }

    fn fail(&mut self, kind: io::ErrorKind) {
        if self.reset_err.is_none() {
            self.reset_err = Some(kind);
        }
        if let Some(w) = self.rx_waker.take() {
            w.wake();
        }
        if let Some(w) = self.tx_waker.take() {
            w.wake();
        }
    }
}

/// Multiplexed reliable byte stream implementing `tokio::io::AsyncRead` and `AsyncWrite`.
/// Flush waits for acknowledgement of earlier writes. Shutdown also waits
/// for the peer to acknowledge our FIN and leaves the read half open.
pub struct MeshStream {
    peer_id: NodeId,
    stream_id: u64,
    port: u16,
    shared: Arc<Mutex<SharedStreamIo>>,
    mux_notify: Arc<Notify>,
}

impl MeshStream {
    pub fn peer_id(&self) -> NodeId {
        self.peer_id
    }

    pub fn stream_id(&self) -> u64 {
        self.stream_id
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

impl AsyncRead for MeshStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut notify_mux = false;
        let poll = {
            let mut guard = self.shared.lock().unwrap();
            if !guard.rx_buf.is_empty() {
                let take = buf.remaining().min(guard.rx_buf.len());
                let (s1, s2) = guard.rx_buf.as_slices();
                if take <= s1.len() {
                    buf.put_slice(&s1[..take]);
                } else {
                    buf.put_slice(s1);
                    buf.put_slice(&s2[..take - s1.len()]);
                }
                guard.rx_buf.drain(..take);
                if guard.zero_rwnd_advertised && guard.current_rwnd_segs(0) > 0 {
                    notify_mux = true;
                }
                Poll::Ready(Ok(()))
            } else if guard.remote_eof {
                // A later peer disconnect cannot invalidate an orderly FIN.
                Poll::Ready(Ok(()))
            } else if let Some(kind) = guard.reset_err {
                Poll::Ready(Err(io::Error::from(kind)))
            } else {
                guard.rx_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        };
        if notify_mux {
            self.mux_notify.notify_one();
        }
        poll
    }
}

impl AsyncWrite for MeshStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let written = {
            let mut guard = self.shared.lock().unwrap();
            if let Some(kind) = guard.reset_err {
                return Poll::Ready(Err(io::Error::from(kind)));
            }
            if guard.local_fin_requested {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "stream write half already shut down",
                )));
            }
            let room = settings::Stream::tx_buf_cap().saturating_sub(guard.tx_buf.len());
            if room == 0 {
                guard.tx_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let n = data.len().min(room);
            guard.tx_buf.extend(&data[..n]);
            guard.writes_acked = false;
            n
        };
        self.mux_notify.notify_one();
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut io = self.shared.lock().unwrap();
        if let Some(kind) = io.reset_err {
            return Poll::Ready(Err(kind.into()));
        }
        if io.writes_acked {
            return Poll::Ready(Ok(()));
        }
        io.tx_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut io = self.shared.lock().unwrap();
        if io.local_fin_acked {
            return Poll::Ready(Ok(()));
        }
        if let Some(kind) = io.reset_err {
            return Poll::Ready(Err(kind.into()));
        }
        if !io.local_fin_requested {
            io.local_fin_requested = true;
            self.mux_notify.notify_one();
        }
        io.tx_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl Drop for MeshStream {
    fn drop(&mut self) {
        {
            let mut guard = self.shared.lock().unwrap();
            guard.dropped = true;
            guard.local_fin_requested = true;
            guard.rx_buf.clear();
            guard.rx_waker = None;
            guard.tx_waker = None;
        }
        self.mux_notify.notify_one();
    }
}

/// Incoming stream listener bound to a `port` on [`MeshStreamMux`].
pub struct MeshStreamListener {
    port: u16,
    rx: mpsc::Receiver<(NodeId, MeshStream)>,
}

impl MeshStreamListener {
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Accepts the next live incoming stream, automatically discarding any stream that was
    /// prematurely `RST` by the remote peer while queued in the listener backlog.
    pub async fn accept(&mut self) -> Option<(NodeId, MeshStream)> {
        while let Some((peer_id, stream)) = self.rx.recv().await {
            if stream.shared.lock().unwrap().reset_err.is_none() {
                return Some((peer_id, stream));
            }
        }
        None
    }
}

enum MuxCommand {
    Listen {
        port: u16,
        resp: oneshot::Sender<Result<MeshStreamListener, MeshError>>,
    },
    Connect {
        peer_id: NodeId,
        port: u16,
        resp: oneshot::Sender<Result<MeshStream, MeshError>>,
    },
    WaitPeerConnected {
        peer_id: NodeId,
        resp: oneshot::Sender<Result<(), MeshError>>,
    },
    DisconnectPeer {
        peer_id: NodeId,
        resp: oneshot::Sender<()>,
    },
    Shutdown {
        resp: oneshot::Sender<()>,
    },
}

/// Handle to the background reliable stream multiplexer wrapping a [`MeshHandle`].
#[derive(Clone)]
pub struct MeshStreamMux {
    handle: MeshHandle,
    cmd_tx: mpsc::Sender<MuxCommand>,
    mux_notify: Arc<Notify>,
}

impl MeshStreamMux {
    /// Wraps `(handle, event_rx)` with a reliable stream multiplexer and returns
    /// `(mux, passthrough_event_rx)`. The pass-through queue is best effort.
    /// To journal peer changes even if raw messages fill this queue, start
    /// the service with [`crate::service::MeshService::start_observed`].
    pub fn new(
        handle: MeshHandle,
        event_rx: mpsc::Receiver<MeshEvent>,
    ) -> (Self, mpsc::Receiver<MeshEvent>) {
        let (cmd_tx, cmd_rx) = mpsc::channel(256);
        let (pass_tx, pass_rx) = mpsc::channel(512);
        let mux_notify = Arc::new(Notify::new());
        let worker = MuxWorker::new(
            handle.clone(),
            event_rx,
            pass_tx,
            cmd_rx,
            Arc::clone(&mux_notify),
        );
        rt::spawn(worker.run());
        (
            Self {
                handle,
                cmd_tx,
                mux_notify,
            },
            pass_rx,
        )
    }

    pub fn handle(&self) -> &MeshHandle {
        &self.handle
    }

    pub async fn listen(&self, port: u16) -> Result<MeshStreamListener, MeshError> {
        if port == 0 {
            return Err(MeshError::InvalidArgument("stream port must be non-zero"));
        }
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(MuxCommand::Listen { port, resp: tx })
            .await
            .map_err(|_| MeshError::Rejected)?;
        rx.await.map_err(|_| MeshError::Rejected)?
    }

    pub async fn connect(&self, peer_id: NodeId, port: u16) -> Result<MeshStream, MeshError> {
        self.connect_timeout(peer_id, port, settings::Stream::default_connect_timeout())
            .await
    }

    pub async fn connect_timeout(
        &self,
        peer_id: NodeId,
        port: u16,
        timeout: Duration,
    ) -> Result<MeshStream, MeshError> {
        if port == 0 {
            return Err(MeshError::InvalidArgument("stream port must be non-zero"));
        }
        let fut = async {
            self.wait_peer_connected(peer_id, timeout).await?;
            let (tx, rx) = oneshot::channel();
            self.cmd_tx
                .send(MuxCommand::Connect {
                    peer_id,
                    port,
                    resp: tx,
                })
                .await
                .map_err(|_| MeshError::Rejected)?;
            let res = rx.await.map_err(|_| MeshError::Rejected)?;
            self.mux_notify.notify_one();
            res
        };
        rt::timeout(timeout, fut)
            .await
            .map_err(|_| MeshError::Timeout)?
    }

    /// Waits until `peer_id` has an active post-quantum R2 session.
    pub async fn wait_peer_connected(
        &self,
        peer_id: NodeId,
        timeout: Duration,
    ) -> Result<(), MeshError> {
        if let Some(st) = self.handle.peer_status(peer_id).await
            && st.connected
        {
            return Ok(());
        }
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(MuxCommand::WaitPeerConnected { peer_id, resp: tx })
            .await
            .map_err(|_| MeshError::Rejected)?;
        if let Some(st) = self.handle.peer_status(peer_id).await
            && st.connected
        {
            return Ok(());
        }
        rt::timeout(timeout, rx)
            .await
            .map_err(|_| MeshError::Timeout)?
            .map_err(|_| MeshError::Rejected)?
    }

    /// Breaks every active session, pending handshake, pending enrollment, open stream,
    /// and pending stream dial associated with `peer_id`.
    pub async fn disconnect_peer(&self, peer_id: NodeId, reason: u8) -> Result<(), MeshError> {
        self.handle.disconnect_peer(peer_id, reason).await?;
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(MuxCommand::DisconnectPeer { peer_id, resp: tx })
            .await
            .map_err(|_| MeshError::Rejected)?;
        self.mux_notify.notify_one();
        rx.await.map_err(|_| MeshError::Rejected)
    }

    pub async fn shutdown(&self) {
        let (tx, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(MuxCommand::Shutdown { resp: tx })
            .await
            .is_ok()
        {
            let _ = rx.await;
        }
    }
}

// Descriptor exhaustion is reported as an uncategorized OS error on
// some platforms. Only fail fast for a permanently unusable listener.
pub fn accept_retry_delay(error: io::Error, delay: Duration) -> io::Result<Duration> {
    #[cfg(unix)]
    if matches!(error.raw_os_error(), Some(libc::EBADF | libc::ENOTSOCK)) {
        return Err(error);
    }
    match error.kind() {
        io::ErrorKind::InvalidInput | io::ErrorKind::Unsupported | io::ErrorKind::NotConnected => {
            Err(error)
        }
        _ => Ok(crate::settings::accept_retry_delay(delay)),
    }
}

/// True when a UDP receive error concerns one datagram and not the socket. The
/// datagram is already consumed, so the caller reads the next one without a pause.
/// Only Windows reports such errors; elsewhere the answer is always false.
pub fn udp_datagram_error(error: &io::Error) -> bool {
    #[cfg(windows)]
    {
        matches!(
            error.raw_os_error(),
            Some(code) if crate::settings::UDP_DATAGRAM_ERRORS.contains(&code)
        )
    }
    #[cfg(not(windows))]
    {
        let _ = error;
        false
    }
}

/// Bridges an accepted local `TcpListener` (such as `127.0.0.1:8888` for NormFS TCP clients
/// or `127.0.0.1:8889` for Station HTTP + WebSocket UI) onto `remote_port` of `target_peer`
/// over `mux`, enforcing `max_connections` concurrent local sockets.
#[cfg(not(target_family = "wasm"))]
pub async fn proxy_tcp_listener(
    listener: tokio::net::TcpListener,
    mux: MeshStreamMux,
    target_peer: NodeId,
    remote_port: u16,
    max_connections: usize,
) -> io::Result<()> {
    let sem = Arc::new(tokio::sync::Semaphore::new(max_connections.max(1)));
    let mut connections = tokio::task::JoinSet::new();
    let mut delay = Duration::ZERO;
    loop {
        let accepted = tokio::select! {
            biased;
            Some(_) = connections.join_next(), if !connections.is_empty() => continue,
            result = listener.accept() => result,
        };
        let (mut tcp_stream, _) = match accepted {
            Ok(pair) => {
                delay = Duration::ZERO;
                pair
            }
            Err(err) => {
                log::warn!("proxy port {remote_port} accept failed: {err}");
                delay = accept_retry_delay(err, delay)?;
                tokio::time::sleep(delay).await;
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
            drop(tcp_stream);
            continue;
        };
        let _ = tcp_stream.set_nodelay(true);
        let mux_clone = mux.clone();
        connections.spawn(async move {
            let _permit = permit;
            if let Ok(mut mesh_stream) = mux_clone.connect(target_peer, remote_port).await {
                let _ = tokio::io::copy_bidirectional(&mut tcp_stream, &mut mesh_stream).await;
                let _ = tokio::time::timeout(
                    Duration::from_millis(settings::Stream::max_unacked_stall_ms()),
                    mesh_stream.shutdown(),
                )
                .await;
                let _ = tcp_stream.shutdown().await;
            }
        });
    }
}

struct InflightSeg {
    flags: u8,
    port: u16,
    payload: Vec<u8>,
    first_sent_ms: u64,
    last_sent_ms: u64,
    retransmits: u32,
    sacked: bool,
    needs_send: bool,
}

enum OutOfOrderItem {
    Data(Vec<u8>),
    Fin,
}

struct StreamEntry {
    peer_id: NodeId,
    stream_id: u64,
    port: u16,
    is_initiator: bool,
    shared: Arc<Mutex<SharedStreamIo>>,
    connect_waiter: Option<oneshot::Sender<Result<MeshStream, MeshError>>>,
    snd_una: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    peer_rwnd_segs: u32,
    window_order: Option<(u64, u64)>,
    cwnd_segs: u32,
    srtt_ms: u64,
    rto_ms: u64,
    local_fin_queued: bool,
    remote_fin_received: bool,
    ack_dirty: bool,
    force_win_probe_reply: bool,
    recovery_until: u32,
    last_win_probe_sent_ms: u64,
    probe_delay_ms: u64,
    /// The session was replaced. Probe until the peer answers on the new one:
    /// an ACK after a rekey, or RST if it restarted and lost this stream.
    confirm_peer: bool,
    stalled_since: Option<u64>,
    tx_inflight: BTreeMap<u32, InflightSeg>,
    ooo_rx: BTreeMap<u32, OutOfOrderItem>,
    ooo_bytes: usize,
}

impl StreamEntry {
    fn sack_bitmap(&self) -> u64 {
        let mut bits = 0u64;
        for &seq in self.ooo_rx.keys() {
            if seq > self.rcv_nxt {
                let delta = seq - self.rcv_nxt - 1;
                if delta < 64 {
                    bits |= 1u64 << delta;
                }
            }
        }
        bits
    }

    fn is_completely_done(&self) -> bool {
        self.remote_fin_received && self.local_fin_queued && self.tx_inflight.is_empty()
    }
}

#[derive(Clone, Copy)]
struct ClosedTombstone {
    last_rcv_nxt: u32,
    was_rst: bool,
    expires_ms: u64,
}

struct MuxWorker {
    handle: MeshHandle,
    local_id: NodeId,
    event_rx: mpsc::Receiver<MeshEvent>,
    pass_tx: mpsc::Sender<MeshEvent>,
    cmd_rx: mpsc::Receiver<MuxCommand>,
    mux_notify: Arc<Notify>,
    listeners: HashMap<u16, mpsc::Sender<(NodeId, MeshStream)>>,
    connected_peers: HashSet<NodeId>,
    peer_waiters: HashMap<NodeId, Vec<oneshot::Sender<Result<(), MeshError>>>>,
    syn_buckets: HashMap<NodeId, PeerSynBucket>,
    next_odd_id: u64,
    next_even_id: u64,
    streams: HashMap<(NodeId, u64), StreamEntry>,
    tombstones: HashMap<(NodeId, u64), ClosedTombstone>,
    immediate_ctrl: Vec<(NodeId, WireSegment)>,
}

impl MuxWorker {
    fn new(
        handle: MeshHandle,
        event_rx: mpsc::Receiver<MeshEvent>,
        pass_tx: mpsc::Sender<MeshEvent>,
        cmd_rx: mpsc::Receiver<MuxCommand>,
        mux_notify: Arc<Notify>,
    ) -> Self {
        let local_id = handle.local_node_id();
        // Keep the low bit for role parity and leave room for the counter.
        let first = (handle.stream_seed >> 2) << 1;
        Self {
            handle,
            local_id,
            event_rx,
            pass_tx,
            cmd_rx,
            mux_notify,
            listeners: HashMap::new(),
            connected_peers: HashSet::new(),
            peer_waiters: HashMap::new(),
            syn_buckets: HashMap::new(),
            next_odd_id: first + 1,
            next_even_id: first + 2,
            streams: HashMap::new(),
            tombstones: HashMap::new(),
            immediate_ctrl: Vec::new(),
        }
    }

    fn now_ms(&self) -> u64 {
        self.handle.clock().now_ms()
    }

    fn local_uses_odd_ids(&self, peer_id: NodeId) -> bool {
        self.local_id.as_bytes() < peer_id.as_bytes()
    }

    fn alloc_local_stream_id(&mut self, peer_id: NodeId) -> u64 {
        if self.local_uses_odd_ids(peer_id) {
            let id = self.next_odd_id;
            self.next_odd_id = self.next_odd_id.saturating_add(2);
            id
        } else {
            let id = self.next_even_id;
            self.next_even_id = self.next_even_id.saturating_add(2);
            id
        }
    }

    fn valid_remote_stream_id(&self, peer_id: NodeId, stream_id: u64) -> bool {
        unsafe {
            sys::mesh_stream_id_remote_ok(
                self.local_id.as_bytes().as_ptr(),
                peer_id.as_bytes().as_ptr(),
                stream_id,
            ) == 1
        }
    }

    fn count_peer_streams(&self, peer_id: NodeId) -> usize {
        self.streams
            .keys()
            .filter(|(pid, _)| *pid == peer_id)
            .count()
    }

    fn insert_tombstone(&mut self, peer_id: NodeId, stream_id: u64, tb: ClosedTombstone) {
        let peer_tb_count = self
            .tombstones
            .keys()
            .filter(|(pid, _)| *pid == peer_id)
            .count();
        if peer_tb_count >= settings::Stream::max_tombstones_per_peer()
            && let Some(oldest_key) = self
                .tombstones
                .iter()
                .filter(|((pid, _), _)| *pid == peer_id)
                .min_by_key(|(_, v)| v.expires_ms)
                .map(|(k, _)| *k)
        {
            self.tombstones.remove(&oldest_key);
        }
        self.tombstones.insert((peer_id, stream_id), tb);
    }

    async fn run(mut self) {
        let mut ticker = rt::interval(Duration::from_millis(settings::Stream::mux_tick_ms()));
        ticker.set_missed_tick_behavior(rt::MissedTickBehavior::Skip);

        loop {
            let continue_flush = tokio::select! {
                maybe_ev = self.event_rx.recv() => {
                    let Some(ev) = maybe_ev else {
                        self.abort_all_streams(io::ErrorKind::ConnectionAborted);
                        break;
                    };
                    self.on_mesh_event(ev);
                    for _ in 0..63 {
                        match self.event_rx.try_recv() {
                            Ok(next_ev) => self.on_mesh_event(next_ev),
                            Err(_) => break,
                        }
                    }
                    self.flush_all()
                }
                maybe_cmd = self.cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        self.abort_all_streams(io::ErrorKind::ConnectionAborted);
                        break;
                    };
                    if self.on_command(cmd) {
                        self.abort_all_streams(io::ErrorKind::ConnectionAborted);
                        break;
                    }
                    self.flush_all()
                }
                () = self.mux_notify.notified() => {
                    self.flush_all()
                }
                _ = ticker.tick() => {
                    self.on_tick();
                    self.flush_all()
                }
            };
            if continue_flush {
                tokio::task::yield_now().await;
                self.mux_notify.notify_one();
            }
        }
    }

    fn abort_all_streams(&mut self, kind: io::ErrorKind) {
        for (_, mut st) in self.streams.drain() {
            if let Some(waiter) = st.connect_waiter.take() {
                let _ = waiter.send(Err(MeshError::Rejected));
            }
            st.shared.lock().unwrap().fail(kind);
        }
        for (_, list) in self.peer_waiters.drain() {
            for w in list {
                let _ = w.send(Err(MeshError::Rejected));
            }
        }
    }

    fn abort_peer_streams(&mut self, peer_id: NodeId, kind: io::ErrorKind) {
        let keys: Vec<(NodeId, u64)> = self
            .streams
            .keys()
            .copied()
            .filter(|(pid, _)| *pid == peer_id)
            .collect();
        for key in keys {
            if let Some(mut st) = self.streams.remove(&key) {
                if let Some(waiter) = st.connect_waiter.take() {
                    let _ = waiter.send(Err(MeshError::Rejected));
                }
                st.shared.lock().unwrap().fail(kind);
            }
        }
        // A restarted process can reuse stream IDs immediately. Late FINs
        // from the closed session can no longer reach this mux.
        self.tombstones.retain(|(pid, _), _| *pid != peer_id);
        self.syn_buckets.remove(&peer_id);
    }

    fn on_command(&mut self, cmd: MuxCommand) -> bool {
        let now = self.now_ms();
        match cmd {
            MuxCommand::Listen { port, resp } => {
                if let Some(existing) = self.listeners.get(&port)
                    && !existing.is_closed()
                {
                    let _ = resp.send(Err(MeshError::Busy));
                    return false;
                }
                let (tx, rx) = mpsc::channel(64);
                self.listeners.insert(port, tx);
                let _ = resp.send(Ok(MeshStreamListener { port, rx }));
                false
            }
            MuxCommand::Connect {
                peer_id,
                port,
                resp,
            } => {
                if self.count_peer_streams(peer_id) >= settings::Stream::max_streams_per_peer() {
                    let _ = resp.send(Err(MeshError::Busy));
                    return false;
                }
                let stream_id = self.alloc_local_stream_id(peer_id);
                let shared = Arc::new(Mutex::new(SharedStreamIo::new()));
                let mut tx_inflight = BTreeMap::new();
                tx_inflight.insert(
                    0,
                    InflightSeg {
                        flags: FLAG_SYN,
                        port,
                        payload: Vec::new(),
                        first_sent_ms: now,
                        last_sent_ms: 0,
                        retransmits: 0,
                        sacked: false,
                        needs_send: true,
                    },
                );
                let entry = StreamEntry {
                    peer_id,
                    stream_id,
                    port,
                    is_initiator: true,
                    shared,
                    connect_waiter: Some(resp),
                    snd_una: 0,
                    snd_nxt: 1,
                    rcv_nxt: 0,
                    peer_rwnd_segs: MAX_WINDOW_SEGS,
                    window_order: None,
                    cwnd_segs: settings::Stream::initial_cwnd_segs(),
                    srtt_ms: 0,
                    rto_ms: settings::Stream::initial_rto_ms(),
                    local_fin_queued: false,
                    remote_fin_received: false,
                    ack_dirty: false,
                    force_win_probe_reply: false,
                    recovery_until: 0,
                    last_win_probe_sent_ms: 0,
                    probe_delay_ms: settings::Stream::win_probe_interval_ms(),
                    confirm_peer: false,
                    stalled_since: None,
                    tx_inflight,
                    ooo_rx: BTreeMap::new(),
                    ooo_bytes: 0,
                };
                self.streams.insert((peer_id, stream_id), entry);
                false
            }
            MuxCommand::WaitPeerConnected { peer_id, resp } => {
                if self.connected_peers.contains(&peer_id) {
                    let _ = resp.send(Ok(()));
                } else {
                    self.peer_waiters.entry(peer_id).or_default().push(resp);
                }
                false
            }
            MuxCommand::DisconnectPeer { peer_id, resp } => {
                self.connected_peers.remove(&peer_id);
                self.immediate_ctrl.retain(|(peer, _)| *peer != peer_id);
                self.abort_peer_streams(peer_id, io::ErrorKind::ConnectionReset);
                if let Some(waiters) = self.peer_waiters.remove(&peer_id) {
                    for w in waiters {
                        let _ = w.send(Err(MeshError::Rejected));
                    }
                }
                let _ = resp.send(());
                false
            }
            MuxCommand::Shutdown { resp } => {
                let _ = resp.send(());
                true
            }
        }
    }

    fn on_mesh_event(&mut self, ev: MeshEvent) {
        match &ev {
            MeshEvent::PeerConnected { peer_id, .. } => {
                self.connected_peers.insert(*peer_id);
                for st in self.streams.values_mut() {
                    // An unanswered SYN already has its own retransmission.
                    if st.peer_id == *peer_id && st.rcv_nxt >= 1 {
                        st.confirm_peer = true;
                        st.last_win_probe_sent_ms = 0;
                        st.probe_delay_ms = settings::Stream::win_probe_interval_ms();
                    }
                }
                if let Some(waiters) = self.peer_waiters.remove(peer_id) {
                    for w in waiters {
                        let _ = w.send(Ok(()));
                    }
                }
                let _ = self.pass_tx.try_send(ev);
            }
            MeshEvent::PeerMigrated { .. }
            | MeshEvent::DuplicatePeerDetected { .. }
            | MeshEvent::PeerWaitingAuth { .. } => {
                let _ = self.pass_tx.try_send(ev);
            }
            MeshEvent::PeerClosed { peer_id, .. } => {
                let pid = *peer_id;
                self.connected_peers.remove(&pid);
                self.immediate_ctrl.retain(|(peer, _)| *peer != pid);
                let _ = self.pass_tx.try_send(ev);
                self.abort_peer_streams(pid, io::ErrorKind::ConnectionReset);
            }
            MeshEvent::MessageReceived {
                peer_id,
                payload,
                record_order,
            } => {
                if is_stream_packet(payload) {
                    if let Some(seg) = WireSegment::decode(payload) {
                        self.on_wire_segment(*peer_id, seg, *record_order);
                    }
                } else {
                    let _ = self.pass_tx.try_send(ev);
                }
            }
        }
    }

    fn queue_rst(&mut self, peer_id: NodeId, stream_id: u64) {
        if stream_id == 0 {
            return;
        }
        // A terminal reset supersedes any queued probe or tombstone ACK.
        self.immediate_ctrl
            .retain(|(pid, seg)| (*pid, seg.stream_id) != (peer_id, stream_id));
        self.immediate_ctrl.push((
            peer_id,
            WireSegment {
                flags: FLAG_RST,
                port: 0,
                stream_id,
                seq: 0,
                ack_next: 0,
                sack_bits: 0,
                rwnd_segs: 0,
                payload: Vec::new(),
            },
        ));
    }

    fn on_wire_segment(
        &mut self,
        peer_id: NodeId,
        seg: WireSegment,
        record_order: Option<(u64, u64)>,
    ) {
        let now = self.now_ms();
        let key = (peer_id, seg.stream_id);

        if seg.flags == FLAG_RST {
            if let Some(mut st) = self.streams.remove(&key) {
                if let Some(waiter) = st.connect_waiter.take() {
                    let _ = waiter.send(Err(MeshError::Rejected));
                }
                st.shared
                    .lock()
                    .unwrap()
                    .fail(io::ErrorKind::ConnectionReset);
                self.insert_tombstone(
                    peer_id,
                    seg.stream_id,
                    ClosedTombstone {
                        last_rcv_nxt: st.rcv_nxt,
                        was_rst: true,
                        expires_ms: now.saturating_add(settings::Stream::tombstone_ttl_ms()),
                    },
                );
            }
            return;
        }

        if !self.streams.contains_key(&key) {
            if let Some(&tb) = self.tombstones.get(&key) {
                if !tb.was_rst
                    && (seg.flags & (FLAG_DATA | FLAG_FIN | FLAG_SYN | FLAG_SYN_ACK)) != 0
                {
                    self.immediate_ctrl.push((
                        peer_id,
                        WireSegment {
                            flags: FLAG_ACK,
                            port: 0,
                            stream_id: seg.stream_id,
                            seq: 0,
                            ack_next: tb.last_rcv_nxt,
                            sack_bits: 0,
                            rwnd_segs: MAX_WINDOW_SEGS,
                            payload: Vec::new(),
                        },
                    ));
                }
                return;
            }

            // Fresh inbound SYN (`flags == FLAG_SYN`, `seq == 0`, `port >= 1` guaranteed by C11).
            if seg.flags == FLAG_SYN && self.valid_remote_stream_id(peer_id, seg.stream_id) {
                if self.count_peer_streams(peer_id) >= settings::Stream::max_streams_per_peer() {
                    self.queue_rst(peer_id, seg.stream_id);
                    return;
                }
                let syn_allowed = self
                    .syn_buckets
                    .entry(peer_id)
                    .or_insert_with(|| PeerSynBucket::new(now))
                    .try_take(now);
                if !syn_allowed {
                    self.queue_rst(peer_id, seg.stream_id);
                    return;
                }
                let Some(listener_tx) = self.listeners.get(&seg.port) else {
                    self.queue_rst(peer_id, seg.stream_id);
                    return;
                };
                if listener_tx.is_closed() {
                    self.listeners.remove(&seg.port);
                    self.queue_rst(peer_id, seg.stream_id);
                    return;
                }

                let shared = Arc::new(Mutex::new(SharedStreamIo::new()));
                let stream_handle = MeshStream {
                    peer_id,
                    stream_id: seg.stream_id,
                    port: seg.port,
                    shared: Arc::clone(&shared),
                    mux_notify: Arc::clone(&self.mux_notify),
                };
                if listener_tx.try_send((peer_id, stream_handle)).is_err() {
                    self.queue_rst(peer_id, seg.stream_id);
                    return;
                }

                let mut tx_inflight = BTreeMap::new();
                tx_inflight.insert(
                    0,
                    InflightSeg {
                        flags: FLAG_SYN_ACK | FLAG_ACK,
                        port: seg.port,
                        payload: Vec::new(),
                        first_sent_ms: now,
                        last_sent_ms: 0,
                        retransmits: 0,
                        sacked: false,
                        needs_send: true,
                    },
                );
                let entry = StreamEntry {
                    peer_id,
                    stream_id: seg.stream_id,
                    port: seg.port,
                    is_initiator: false,
                    shared,
                    connect_waiter: None,
                    snd_una: 0,
                    snd_nxt: 1,
                    rcv_nxt: 1, // SYN consumed seq 0
                    peer_rwnd_segs: seg.rwnd_segs.min(MAX_WINDOW_SEGS),
                    window_order: record_order,
                    cwnd_segs: settings::Stream::initial_cwnd_segs(),
                    srtt_ms: 0,
                    rto_ms: settings::Stream::initial_rto_ms(),
                    local_fin_queued: false,
                    remote_fin_received: false,
                    ack_dirty: false,
                    force_win_probe_reply: false,
                    recovery_until: 0,
                    last_win_probe_sent_ms: 0,
                    probe_delay_ms: settings::Stream::win_probe_interval_ms(),
                    confirm_peer: false,
                    stalled_since: None,
                    tx_inflight,
                    ooo_rx: BTreeMap::new(),
                    ooo_bytes: 0,
                };
                self.streams.insert(key, entry);
                return;
            }

            self.queue_rst(peer_id, seg.stream_id);
            return;
        }

        let mut close_now = false;
        let mut abort_protocol_violation = false;
        let mut last_rcv_nxt = 0u32;

        if let Some(st) = self.streams.get_mut(&key) {
            // Strict role isolation on SYN and SYN_ACK:
            // - Responder streams (`!is_initiator`) never accept SYN_ACK.
            // - Initiator streams (`is_initiator`) never accept SYN, and require SYN_ACK (`rcv_nxt == 1`)
            //   before accepting any post-handshake DATA/FIN/ACK.
            if (seg.flags & FLAG_SYN_ACK) != 0 {
                if !st.is_initiator || st.port != seg.port {
                    abort_protocol_violation = true;
                } else if st.rcv_nxt == 0 {
                    st.rcv_nxt = 1;
                    st.ack_dirty = true;
                } else {
                    st.ack_dirty = true;
                }
            } else if seg.flags == FLAG_SYN {
                if st.is_initiator || st.port != seg.port {
                    abort_protocol_violation = true;
                } else if let Some(syn_ack) = st.tx_inflight.get_mut(&0) {
                    syn_ack.needs_send = true;
                } else {
                    st.ack_dirty = true;
                }
            } else if st.rcv_nxt == 0 {
                // Initiator received DATA/FIN/ACK before SYN_ACK: ignore until SYN_ACK completes handshake.
                return;
            }

            if !abort_protocol_violation {
                // Late records from the retired session carry no order.
                if record_order.is_some() {
                    st.confirm_peer = false;
                }
                // Equal ACKs can reopen a window without advancing the sequence.
                // A reordered DATA frame can still carry useful receive bytes.
                let current_ack =
                    seg.flags & FLAG_ACK != 0 && (st.snd_una..=st.snd_nxt).contains(&seg.ack_next);
                if current_ack && seg.ack_next > st.snd_una {
                    st.stalled_since = None;
                }
                // Compare within this stream. A late segment can acknowledge bytes
                // or fill a receive gap without superseding a newer advertisement.
                if current_ack && record_order > st.window_order {
                    st.window_order = record_order;
                    st.peer_rwnd_segs = seg.rwnd_segs.min(MAX_WINDOW_SEGS);
                    if st.peer_rwnd_segs > 0 {
                        st.stalled_since = None;
                        st.probe_delay_ms = settings::Stream::win_probe_interval_ms();
                    }
                }

                if (seg.flags & FLAG_WIN_PROBE) != 0 {
                    st.ack_dirty = true;
                    st.force_win_probe_reply = true;
                }

                // Process cumulative ACK & 64-bit SACK bitmap via proved C11 `mesh_stream_sack_seq`.
                if current_ack {
                    let ack = seg.ack_next;
                    if ack > st.snd_una {
                        let mut newly_acked = 0u32;
                        let mut rtt_sample = None;
                        while let Some((&first_seq, _)) = st.tx_inflight.first_key_value() {
                            if first_seq >= ack {
                                break;
                            }
                            if let Some(done) = st.tx_inflight.remove(&first_seq) {
                                newly_acked += 1;
                                if done.retransmits == 0 && done.last_sent_ms > 0 {
                                    rtt_sample =
                                        Some(now.saturating_sub(done.first_sent_ms).max(1));
                                }
                            }
                        }
                        st.snd_una = ack;
                        if newly_acked > 0 {
                            st.cwnd_segs = st
                                .cwnd_segs
                                .saturating_add(newly_acked)
                                .min(MAX_WINDOW_SEGS);
                        }
                        if let Some(sample) = rtt_sample {
                            st.srtt_ms = if st.srtt_ms == 0 {
                                sample
                            } else {
                                (st.srtt_ms * 7 + sample) / 8
                            };
                            st.rto_ms = (st.srtt_ms * 3).clamp(
                                settings::Stream::min_rto_ms(),
                                settings::Stream::max_rto_ms(),
                            );
                        }
                    }

                    if st.is_initiator
                        && st.snd_una >= 1
                        && st.rcv_nxt >= 1
                        && let Some(waiter) = st.connect_waiter.take()
                    {
                        let stream = MeshStream {
                            peer_id,
                            stream_id: st.stream_id,
                            port: st.port,
                            shared: Arc::clone(&st.shared),
                            mux_notify: Arc::clone(&self.mux_notify),
                        };
                        let _ = waiter.send(Ok(stream));
                    }

                    if seg.sack_bits != 0 {
                        let mut highest_sacked = ack;
                        for bit in 0..64u32 {
                            if (seg.sack_bits & (1u64 << bit)) != 0 {
                                let s_seq =
                                    unsafe { sys::mesh_stream_sack_seq(ack, bit, st.snd_nxt) };
                                if s_seq != 0
                                    && let Some(inf) = st.tx_inflight.get_mut(&s_seq)
                                {
                                    inf.sacked = true;
                                    highest_sacked = highest_sacked.max(s_seq);
                                }
                            }
                        }
                        let fast_thresh = (st.rto_ms / 2).max(10);
                        for (&s_seq, inf) in &mut st.tx_inflight {
                            if s_seq >= highest_sacked {
                                break;
                            }
                            if !inf.sacked
                                && !inf.needs_send
                                && highest_sacked >= s_seq.saturating_add(3)
                                && inf.last_sent_ms > 0
                                && now.saturating_sub(inf.last_sent_ms) >= fast_thresh
                            {
                                inf.needs_send = true;
                                if st.snd_una >= st.recovery_until {
                                    st.cwnd_segs =
                                        (st.cwnd_segs / 2).max(settings::Stream::min_cwnd_segs());
                                    st.recovery_until = st.snd_nxt;
                                }
                            }
                        }
                    }

                    if st.tx_inflight.is_empty() {
                        let mut guard = st.shared.lock().unwrap();
                        if guard.tx_buf.is_empty() {
                            guard.writes_acked = true;
                            guard.local_fin_acked = st.local_fin_queued;
                            if let Some(w) = guard.tx_waker.take() {
                                w.wake();
                            }
                        }
                    }
                }

                // Process incoming DATA or FIN (disjoint in proved C11 grammar; 1 packet == 1 seq).
                let has_data = (seg.flags & FLAG_DATA) != 0;
                let has_fin = (seg.flags & FLAG_FIN) != 0;
                if has_data || has_fin {
                    st.ack_dirty = true;
                    let in_win = unsafe { sys::mesh_stream_rx_in_window(st.rcv_nxt, seg.seq) == 1 };
                    // An out-of-order FIN sets the upper receive boundary
                    // before its gap closes. Do not SACK anything beyond it.
                    let past_fin = st.ooo_rx.last_key_value().is_some_and(|(&seq, item)| {
                        matches!(item, OutOfOrderItem::Fin) && seg.seq > seq
                    });
                    if !st.remote_fin_received
                        && !past_fin
                        && in_win
                        && !st.ooo_rx.contains_key(&seg.seq)
                    {
                        if has_data {
                            let room_ok = {
                                let guard = st.shared.lock().unwrap();
                                guard.dropped
                                    || guard
                                        .rx_buf
                                        .len()
                                        .saturating_add(st.ooo_bytes)
                                        .saturating_add(seg.payload.len())
                                        <= settings::Stream::max_total_rx_bytes()
                            };
                            if room_ok {
                                st.ooo_bytes = st.ooo_bytes.saturating_add(seg.payload.len());
                                st.ooo_rx.insert(seg.seq, OutOfOrderItem::Data(seg.payload));
                            }
                        } else {
                            for item in st.ooo_rx.split_off(&seg.seq).into_values() {
                                if let OutOfOrderItem::Data(bytes) = item {
                                    st.ooo_bytes -= bytes.len();
                                }
                            }
                            st.ooo_rx.insert(seg.seq, OutOfOrderItem::Fin);
                        }

                        // Drain contiguous segments starting at `st.rcv_nxt` (`< MAX_STREAM_SEGS`).
                        let mut wake_reader = false;
                        while let Some(item) = st.ooo_rx.remove(&st.rcv_nxt) {
                            st.rcv_nxt += 1;
                            match item {
                                OutOfOrderItem::Data(bytes) => {
                                    st.ooo_bytes = st.ooo_bytes.saturating_sub(bytes.len());
                                    let mut guard = st.shared.lock().unwrap();
                                    if !guard.dropped {
                                        guard.rx_buf.extend(&bytes);
                                        wake_reader = true;
                                    }
                                }
                                OutOfOrderItem::Fin => {
                                    st.remote_fin_received = true;
                                    st.ooo_rx.clear();
                                    st.ooo_bytes = 0;
                                    let mut guard = st.shared.lock().unwrap();
                                    guard.remote_eof = true;
                                    wake_reader = true;
                                    break;
                                }
                            }
                        }
                        if wake_reader && let Some(w) = st.shared.lock().unwrap().rx_waker.take() {
                            w.wake();
                        }
                    }
                }

                if st.is_completely_done() && !st.ack_dirty {
                    close_now = true;
                    last_rcv_nxt = st.rcv_nxt;
                }
            }
        }

        if abort_protocol_violation {
            if let Some(mut st) = self.streams.remove(&key) {
                if let Some(waiter) = st.connect_waiter.take() {
                    let _ = waiter.send(Err(MeshError::Rejected));
                }
                st.shared.lock().unwrap().fail(io::ErrorKind::InvalidData);
                self.insert_tombstone(
                    peer_id,
                    seg.stream_id,
                    ClosedTombstone {
                        last_rcv_nxt: st.rcv_nxt,
                        was_rst: true,
                        expires_ms: now.saturating_add(settings::Stream::tombstone_ttl_ms()),
                    },
                );
            }
            self.queue_rst(peer_id, seg.stream_id);
        } else if close_now {
            self.streams.remove(&key);
            self.insert_tombstone(
                peer_id,
                seg.stream_id,
                ClosedTombstone {
                    last_rcv_nxt,
                    was_rst: false,
                    expires_ms: now.saturating_add(settings::Stream::tombstone_ttl_ms()),
                },
            );
        }
    }

    fn on_tick(&mut self) {
        let now = self.now_ms();
        self.tombstones.retain(|_, tb| now < tb.expires_ms);
        self.peer_waiters.retain(|_, waiters| {
            waiters.retain(|w| !w.is_closed());
            !waiters.is_empty()
        });
        self.syn_buckets.retain(|pid, b| {
            self.connected_peers.contains(pid) || now.saturating_sub(b.last_ms) < 60_000
        });

        let mut timed_out_keys = Vec::new();
        for (&key, st) in &mut self.streams {
            let mut rto_fired = false;
            for inf in st.tx_inflight.values_mut() {
                if inf.retransmits >= crate::settings::Stream::min_stall_retransmits()
                    && now.saturating_sub(inf.first_sent_ms)
                        >= settings::Stream::max_unacked_stall_ms()
                {
                    timed_out_keys.push(key);
                    break;
                }
                if inf.sacked || inf.needs_send || inf.last_sent_ms == 0 {
                    continue;
                }
                let backoff_shift = inf.retransmits.min(4);
                let deadline = (st.rto_ms << backoff_shift).min(settings::Stream::max_rto_ms());
                if now.saturating_sub(inf.last_sent_ms) >= deadline {
                    inf.needs_send = true;
                    rto_fired = true;
                    break;
                }
            }
            if rto_fired {
                st.rto_ms = st
                    .rto_ms
                    .saturating_mul(2)
                    .min(settings::Stream::max_rto_ms());
                st.cwnd_segs = (st.cwnd_segs / 2).max(settings::Stream::min_cwnd_segs());
                st.recovery_until = st.snd_nxt;
            }

            let window_closed = st.peer_rwnd_segs == 0 && st.tx_inflight.is_empty();
            if (window_closed || st.confirm_peer)
                && st.rcv_nxt >= 1
                && now.saturating_sub(st.last_win_probe_sent_ms) >= st.probe_delay_ms
            {
                let (has_pending_tx, rwnd) = {
                    let guard = st.shared.lock().unwrap();
                    (
                        !guard.tx_buf.is_empty(),
                        guard.current_rwnd_segs(st.ooo_bytes),
                    )
                };
                let blocked = window_closed && has_pending_tx;
                if blocked {
                    // An unchanged zero window acknowledges no more bytes.
                    // Bound retained writes even if every probe gets a reply.
                    let since = *st.stalled_since.get_or_insert(now);
                    if now.saturating_sub(since) >= settings::Stream::max_unacked_stall_ms() {
                        timed_out_keys.push(key);
                        continue;
                    }
                }
                if blocked || st.confirm_peer {
                    st.last_win_probe_sent_ms = now;
                    st.probe_delay_ms = (st.probe_delay_ms * 2).min(settings::Stream::max_rto_ms());
                    self.immediate_ctrl.push((
                        st.peer_id,
                        WireSegment {
                            flags: FLAG_ACK | FLAG_WIN_PROBE,
                            port: 0,
                            stream_id: st.stream_id,
                            seq: st.snd_nxt.min(MAX_STREAM_SEGS),
                            ack_next: st.rcv_nxt,
                            sack_bits: st.sack_bitmap(),
                            rwnd_segs: rwnd,
                            payload: Vec::new(),
                        },
                    ));
                }
            }
        }

        for key in timed_out_keys {
            if let Some(mut st) = self.streams.remove(&key) {
                if let Some(waiter) = st.connect_waiter.take() {
                    let _ = waiter.send(Err(MeshError::Timeout));
                }
                st.shared.lock().unwrap().fail(io::ErrorKind::TimedOut);
                self.queue_rst(key.0, key.1);
            }
        }
    }

    fn flush_all(&mut self) -> bool {
        let now = self.now_ms().max(1);
        let mut by_peer = HashMap::new();
        let mut completed_keys = Vec::new();
        let mut ceiling_exceeded_keys = Vec::new();
        let mut active_tx_streams_by_peer: HashMap<NodeId, usize> = HashMap::new();

        // Phase 1: drain stream write buffers into `tx_inflight` up to each stream's window
        // and count active transmitting streams per peer for fair burst slicing.
        for (&key, st) in &mut self.streams {
            let handshake_ready = st.connect_waiter.is_none() && st.rcv_nxt >= 1;
            let eff_win = st.cwnd_segs.min(st.peer_rwnd_segs) as usize;

            if handshake_ready {
                let mut guard = st.shared.lock().unwrap();
                if guard.zero_rwnd_advertised && guard.current_rwnd_segs(st.ooo_bytes) > 0 {
                    st.ack_dirty = true;
                }
                let mut drained_any = false;
                while st.tx_inflight.len() < eff_win && !guard.tx_buf.is_empty() {
                    if st.snd_nxt >= MAX_STREAM_SEGS {
                        ceiling_exceeded_keys.push(key);
                        break;
                    }
                    let take = guard.tx_buf.len().min(settings::Stream::send_payload_cap());
                    let mut payload = Vec::with_capacity(take);
                    let (s1, s2) = guard.tx_buf.as_slices();
                    if take <= s1.len() {
                        payload.extend_from_slice(&s1[..take]);
                    } else {
                        payload.extend_from_slice(s1);
                        payload.extend_from_slice(&s2[..take - s1.len()]);
                    }
                    guard.tx_buf.drain(..take);
                    drained_any = true;

                    let seq = st.snd_nxt;
                    st.snd_nxt += 1;
                    st.tx_inflight.insert(
                        seq,
                        InflightSeg {
                            flags: FLAG_DATA | FLAG_ACK,
                            port: 0,
                            payload,
                            first_sent_ms: now,
                            last_sent_ms: 0,
                            retransmits: 0,
                            sacked: false,
                            needs_send: true,
                        },
                    );
                }

                if guard.local_fin_requested
                    && guard.tx_buf.is_empty()
                    && !st.local_fin_queued
                    && st.tx_inflight.len() < eff_win.max(1)
                {
                    if st.snd_nxt >= MAX_STREAM_SEGS {
                        ceiling_exceeded_keys.push(key);
                    } else {
                        let seq = st.snd_nxt;
                        st.snd_nxt += 1;
                        st.local_fin_queued = true;
                        st.tx_inflight.insert(
                            seq,
                            InflightSeg {
                                flags: FLAG_FIN | FLAG_ACK,
                                port: 0,
                                payload: Vec::new(),
                                first_sent_ms: now,
                                last_sent_ms: 0,
                                retransmits: 0,
                                sacked: false,
                                needs_send: true,
                            },
                        );
                    }
                }

                if drained_any && let Some(w) = guard.tx_waker.take() {
                    w.wake();
                }
            }

            if st.tx_inflight.values().any(|inf| inf.needs_send) {
                *active_tx_streams_by_peer.entry(st.peer_id).or_insert(0) += 1;
            }
        }

        for key in ceiling_exceeded_keys {
            if let Some(st) = self.streams.remove(&key) {
                st.shared.lock().unwrap().fail(io::ErrorKind::WriteZero);
                self.queue_rst(key.0, key.1);
            }
        }

        // Retain unsent control frames. Coalesce repeats and bound the backlog
        // per peer even if the command channel stays full.
        let mut pending = HashMap::<NodeId, HashSet<u64>>::new();
        let mut more_needs_send = false;
        self.immediate_ctrl.retain(|(pid, seg)| {
            let ids = pending.entry(*pid).or_default();
            if ids.len()
                >= settings::Stream::max_tombstones_per_peer()
                    + settings::Stream::max_streams_per_peer()
                || !ids.insert(seg.stream_id)
            {
                return false;
            }
            if !by_peer.contains_key(pid) {
                let Some(submit) = self.handle.reserve_stream_batch(*pid) else {
                    return true;
                };
                by_peer.insert(*pid, (submit, Vec::new()));
            }
            let queue = &mut by_peer.get_mut(pid).unwrap().1;
            if queue.len() >= settings::Stream::max_burst_per_flush() / 2 {
                more_needs_send = true;
                return true;
            }
            if let Some(enc) = seg.try_encode() {
                queue.push(enc);
            }
            false
        });

        // Phase 2: emit fair per-stream slices up to `settings::Stream::max_burst_per_flush()` data segments per peer,
        // and never starve pure ACKs behind data bursts.
        for (&key, st) in &mut self.streams {
            if !st.ack_dirty
                && !st.force_win_probe_reply
                && !st.tx_inflight.values().any(|inf| inf.needs_send)
            {
                continue;
            }
            let (_, peer_queue) = match by_peer.entry(st.peer_id) {
                std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    let Some(submit) = self.handle.reserve_stream_batch(st.peer_id) else {
                        continue;
                    };
                    e.insert((submit, Vec::new()))
                }
            };
            let rwnd_segs = st.shared.lock().unwrap().current_rwnd_segs(st.ooo_bytes);
            let sack_bits = st.sack_bitmap();
            let ack_next = st.rcv_nxt;

            let active_n = active_tx_streams_by_peer
                .get(&st.peer_id)
                .copied()
                .unwrap_or(1)
                .max(1);
            let stream_quota = (settings::Stream::max_burst_per_flush() / active_n).max(1);

            let mut sent_for_stream = 0usize;
            let mut sent_ack = false;
            for (&seq, inf) in &mut st.tx_inflight {
                if !inf.needs_send {
                    continue;
                }
                if sent_for_stream >= stream_quota
                    || peer_queue.len() >= settings::Stream::max_burst_per_flush()
                {
                    more_needs_send = true;
                    break;
                }
                let wire = if inf.flags == FLAG_SYN {
                    WireSegment {
                        flags: FLAG_SYN,
                        port: inf.port,
                        stream_id: st.stream_id,
                        seq: 0,
                        ack_next: 0,
                        sack_bits: 0,
                        rwnd_segs,
                        payload: Vec::new(),
                    }
                } else if inf.flags == (FLAG_SYN_ACK | FLAG_ACK) {
                    WireSegment {
                        flags: FLAG_SYN_ACK | FLAG_ACK,
                        port: inf.port,
                        stream_id: st.stream_id,
                        seq: 0,
                        ack_next: 1,
                        sack_bits: 0,
                        rwnd_segs,
                        payload: Vec::new(),
                    }
                } else {
                    WireSegment {
                        flags: inf.flags | FLAG_ACK,
                        port: 0,
                        stream_id: st.stream_id,
                        seq,
                        ack_next,
                        sack_bits,
                        rwnd_segs,
                        payload: inf.payload.clone(),
                    }
                };
                if let Some(enc) = wire.try_encode() {
                    let was_first_send = inf.last_sent_ms == 0;
                    peer_queue.push(enc);
                    inf.needs_send = false;
                    if was_first_send {
                        inf.first_sent_ms = now;
                    } else {
                        inf.retransmits = inf.retransmits.saturating_add(1);
                    }
                    inf.last_sent_ms = now;
                    sent_for_stream += 1;
                    sent_ack |= wire.flags & FLAG_ACK != 0;
                }
            }

            if (st.ack_dirty || st.force_win_probe_reply)
                && sent_for_stream == 0
                && peer_queue.len()
                    < settings::Stream::max_burst_per_flush()
                        + settings::Stream::max_streams_per_peer()
            {
                let wire = WireSegment {
                    flags: FLAG_ACK,
                    port: 0,
                    stream_id: st.stream_id,
                    seq: st.snd_nxt.min(MAX_STREAM_SEGS),
                    ack_next,
                    sack_bits,
                    rwnd_segs,
                    payload: Vec::new(),
                };
                if let Some(enc) = wire.try_encode() {
                    peer_queue.push(enc);
                    sent_ack = true;
                }
            }

            if sent_ack {
                st.ack_dirty = false;
                st.force_win_probe_reply = false;
                st.shared.lock().unwrap().zero_rwnd_advertised = rwnd_segs == 0;
            }
            if st.is_completely_done() && !st.ack_dirty {
                completed_keys.push((key, st.rcv_nxt));
            }
        }

        for (_, (submit, batch)) in by_peer {
            submit(batch);
        }
        for (key, last_rcv_nxt) in completed_keys {
            self.streams.remove(&key);
            self.insert_tombstone(
                key.0,
                key.1,
                ClosedTombstone {
                    last_rcv_nxt,
                    was_rst: false,
                    expires_ms: now.saturating_add(settings::Stream::tombstone_ttl_ms()),
                },
            );
        }
        more_needs_send
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::{MeshService, MeshServiceConfig, PeerConfig};
    use crate::store::DurableStore;
    use tokio::io::AsyncReadExt;

    #[test]
    fn accept_backoff_is_bounded_and_fatal_errors_propagate() {
        let mut delay = Duration::ZERO;
        for kind in [
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::Other,
        ] {
            delay = accept_retry_delay(kind.into(), delay).unwrap();
        }
        assert_eq!(delay, Duration::from_millis(200));
        for _ in 0..10 {
            delay = accept_retry_delay(io::ErrorKind::Other.into(), delay).unwrap();
        }
        assert_eq!(delay, Duration::from_secs(1));
        assert!(accept_retry_delay(io::ErrorKind::InvalidInput.into(), delay).is_err());
        #[cfg(unix)]
        for code in [libc::EBADF, libc::ENOTSOCK, libc::EMFILE, libc::ENFILE] {
            assert_eq!(
                accept_retry_delay(io::Error::from_raw_os_error(code), delay).is_err(),
                matches!(code, libc::EBADF | libc::ENOTSOCK)
            );
        }
    }

    fn make_ordered_pair_dirs(
        tag: &str,
    ) -> (
        std::path::PathBuf,
        crate::PublicKey,
        std::path::PathBuf,
        crate::PublicKey,
    ) {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir_1 = std::env::temp_dir().join(format!("mesh_stream_{tag}_1_{ts}"));
        let dir_2 = std::env::temp_dir().join(format!("mesh_stream_{tag}_2_{ts}"));
        let pk_1 = {
            let s = DurableStore::open(&dir_1).unwrap();
            s.load_or_generate_identity().unwrap().1
        };
        let pk_2 = {
            let s = DurableStore::open(&dir_2).unwrap();
            s.load_or_generate_identity().unwrap().1
        };
        if pk_1.node_id().as_bytes() < pk_2.node_id().as_bytes() {
            (dir_1, pk_1, dir_2, pk_2)
        } else {
            (dir_2, pk_2, dir_1, pk_1)
        }
    }

    fn pinned_peer(
        dir: &std::path::Path,
        remote: crate::PublicKey,
        addr: Option<std::net::SocketAddr>,
    ) -> MeshServiceConfig {
        let mut config = MeshServiceConfig::new(dir, "127.0.0.1:0".parse().unwrap());
        config.auto_connect = addr.is_some();
        config.peers.push(PeerConfig {
            public_key: remote,
            direct_addr: addr,
            name: None,
        });
        config
    }

    #[tokio::test]
    async fn expired_session_resets_idle_stream_before_same_peer_reconnects() {
        restart_peer(None).await;
    }

    #[tokio::test]
    async fn graceful_close_allows_immediate_stream_id_reuse() {
        restart_peer(Some(0)).await;
    }

    async fn restart_peer(peer_code: Option<u8>) {
        use crate::service::PeerEvent;

        let (dir_a, pk_a, dir_b, pk_b) = make_ordered_pair_dirs("restart");
        let b = pinned_peer(&dir_b, pk_a, None);
        let (server, events, mut changes, task) = MeshService::start_observed(b).await.unwrap();
        let server_id = server.local_node_id();
        let (mux, _raw) = MeshStreamMux::new(server.clone(), events);
        let mut listener = mux.listen(PORT_NORMFS).await.unwrap();

        let client = pinned_peer(&dir_a, pk_b, Some(server.local_addr()));
        let dial = async || {
            let (mut handle, events, task) = MeshService::start(client.clone()).await.unwrap();
            // Exercise a peer that always restarts its counter at one.
            handle.stream_seed = 0;
            let (mux, _raw) = MeshStreamMux::new(handle.clone(), events);
            let stream = mux.connect(server_id, PORT_NORMFS).await.unwrap();
            (handle, mux, stream, task)
        };

        tokio::time::timeout(Duration::from_secs(10), async {
            let (first, old_mux, mut outgoing, old_task) = dial().await;
            let (id, mut old) = listener.accept().await.unwrap();
            assert_eq!(id, first.local_node_id());
            assert!(matches!(changes.recv().await, Some(PeerEvent::Active(_))));

            let expected = if let Some(code) = peer_code {
                // Both FINs are acknowledged. A late segment could normally
                // still find a tombstone until its 15-second timeout.
                tokio::try_join!(outgoing.shutdown(), old.shutdown()).unwrap();
                first.close_peer(server_id, code).await.unwrap();
                first.shutdown().await;
                old_task.await.unwrap();
                io::ErrorKind::UnexpectedEof
            } else {
                // Disappear with no FIN or CLOSE. Wait until the peer has
                // acknowledged everything, including the SYN-ACK. Otherwise
                // the clock jump below can time out the stream first.
                old.write_u8(1).await.unwrap();
                old.flush().await.unwrap();
                assert_eq!(outgoing.read_u8().await.unwrap(), 1);
                old_task.abort();
                assert!(old_task.await.unwrap_err().is_cancelled());
                server.clock().advance_by_ms(181_000);
                io::ErrorKind::ConnectionReset
            };
            old_mux.shutdown().await;
            let error = tokio::time::timeout(Duration::from_secs(2), old.read_u8())
                .await
                .expect("session ended without waking the idle reader")
                .unwrap_err();
            assert_eq!(error.kind(), expected);
            assert_eq!(
                changes.recv().await,
                Some(PeerEvent::Closed {
                    peer_id: id,
                    peer_code
                })
            );
            assert!(!server.peer_status(id).await.unwrap().connected);

            // Restart with the same keys and allow the new process to reuse a stream ID.
            let (second, new_mux, mut fresh, new_task) = dial().await;
            assert_eq!(second.local_node_id(), id);
            assert_eq!(fresh.stream_id(), old.stream_id());
            let (peer, mut incoming) = listener.accept().await.unwrap();
            assert_eq!(peer, id);
            assert!(matches!(changes.recv().await, Some(PeerEvent::Active(_))));
            fresh.write_all(b"new").await.unwrap();
            let mut data = [0; 3];
            incoming.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"new");
            assert_eq!(old.read_u8().await.unwrap_err().kind(), expected);
            new_mux.shutdown().await;
            second.shutdown().await;
            new_task.await.unwrap();
        })
        .await
        .expect("same-identity reconnect stalled");

        mux.shutdown().await;
        server.shutdown().await;
        task.await.unwrap();
        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }

    #[tokio::test]
    async fn restarted_initiator_resets_old_stream_before_expiry() {
        fast_restart(make_ordered_pair_dirs("fast_restart_a")).await;
    }

    #[tokio::test]
    async fn restarted_responder_resets_old_stream_before_expiry() {
        let (dir_a, pk_a, dir_b, pk_b) = make_ordered_pair_dirs("fast_restart_b");
        fast_restart((dir_b, pk_b, dir_a, pk_a)).await;
    }

    /// The client restarts while the server still holds its session.
    async fn fast_restart(
        (dir_a, pk_a, dir_b, pk_b): (
            std::path::PathBuf,
            crate::PublicKey,
            std::path::PathBuf,
            crate::PublicKey,
        ),
    ) {
        // The server may be the dialer. Keep the port bound even while the
        // client's first service is gone so no concurrent test can take it.
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let client_addr = socket.local_addr().unwrap();
        let server_config = pinned_peer(&dir_b, pk_a, Some(client_addr));
        let (b, events, b_job) = MeshService::start(server_config).await.unwrap();
        let (server, mut raw) = MeshStreamMux::new(b.clone(), events);
        let mut listener = server.listen(PORT_NORMFS).await.unwrap();
        let mut config = pinned_peer(&dir_a, pk_b, Some(b.local_addr()));
        config.listen_addr = client_addr;
        config.bound_socket = Some(socket);
        tokio::time::timeout(Duration::from_secs(8), async {
            let (a, events, job) = MeshService::start(config.clone()).await.unwrap();
            assert_eq!(a.local_addr(), client_addr);
            let (mux, _) = MeshStreamMux::new(a, events);
            let mut first = mux.connect(b.local_node_id(), PORT_NORMFS).await.unwrap();
            let (_, mut old) = listener.accept().await.unwrap();
            assert!(matches!(
                raw.recv().await,
                Some(MeshEvent::PeerConnected { .. })
            ));
            first.write_all(b"a").await.unwrap();
            assert_eq!(old.read_u8().await.unwrap(), b'a');
            first.flush().await.unwrap();
            job.abort();
            assert!(job.await.unwrap_err().is_cancelled());
            mux.shutdown().await;
            let (a, events, job) = MeshService::start(config).await.unwrap();
            assert_eq!(a.local_addr(), client_addr);
            let (mux, _) = MeshStreamMux::new(a.clone(), events);
            if b.local_node_id().as_bytes() < a.local_node_id().as_bytes() {
                // Only this side can start a handshake. Do not wait for its
                // next scheduled rekey.
                b.rekey_peer(a.local_node_id()).await.unwrap();
            }
            tokio::time::timeout(Duration::from_secs(3), raw.recv())
                .await
                .expect("fresh session not connected")
                .unwrap();
            let mut stream = tokio::time::timeout(
                Duration::from_secs(4),
                mux.connect(b.local_node_id(), PORT_NORMFS),
            )
            .await
            .expect("new stream did not open")
            .unwrap();
            let (_, mut fresh) = listener.accept().await.unwrap();
            stream.write_all(b"b").await.unwrap();
            assert_eq!(fresh.read_u8().await.unwrap(), b'b');
            assert_eq!(
                old.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::ConnectionReset
            );
            mux.shutdown().await;
            a.shutdown().await;
            job.await.unwrap();
        })
        .await
        .expect("immediate restart stalled");
        server.shutdown().await;
        b.shutdown().await;
        b_job.await.unwrap();
        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }

    #[tokio::test]
    async fn rekey_preserves_stream_until_local_and_remote_close() {
        let (dir_a, pk_a, dir_b, pk_b) = make_ordered_pair_dirs("rekey_close");
        let b = pinned_peer(&dir_b, pk_a, None);
        let (h_b, ev_b, j_b) = MeshService::start(b).await.unwrap();
        let (mux_b, mut raw_b) = MeshStreamMux::new(h_b.clone(), ev_b);
        let mut listener = mux_b.listen(PORT_NORMFS).await.unwrap();
        let a = pinned_peer(&dir_a, pk_b, Some(h_b.local_addr()));
        let (h_a, ev_a, j_a) = MeshService::start(a).await.unwrap();
        let (mux_a, _raw_a) = MeshStreamMux::new(h_a.clone(), ev_a);
        let id_b = h_b.local_node_id();
        tokio::time::timeout(Duration::from_secs(8), async {
            let mut writer = mux_a.connect(id_b, PORT_NORMFS).await.unwrap();
            let (_, mut reader) = listener.accept().await.unwrap();
            assert!(matches!(
                raw_b.recv().await,
                Some(MeshEvent::PeerConnected { .. })
            ));
            writer.write_u8(1).await.unwrap();
            assert_eq!(reader.read_u8().await.unwrap(), 1);
            h_a.rekey_peer(id_b).await.unwrap();
            assert!(matches!(
                raw_b.recv().await,
                Some(MeshEvent::PeerConnected { .. })
            ));
            writer.write_u8(2).await.unwrap();
            assert_eq!(reader.read_u8().await.unwrap(), 2);

            writer.flush().await.unwrap();
            h_a.close_peer(id_b, 7).await.unwrap();
            assert_eq!(
                reader.read_u8().await.unwrap_err().kind(),
                io::ErrorKind::ConnectionReset
            );
            let local = tokio::time::timeout(Duration::from_secs(2), writer.read_u8())
                .await
                .expect("local close left a stream open");
            assert_eq!(local.unwrap_err().kind(), io::ErrorKind::ConnectionReset);
        })
        .await
        .expect("stream stopped working during rekey");
        mux_a.shutdown().await;
        mux_b.shutdown().await;
        h_a.shutdown().await;
        h_b.shutdown().await;
        j_a.await.unwrap();
        j_b.await.unwrap();
        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }

    #[tokio::test]
    async fn peer_events_survive_a_full_raw_message_queue() {
        use crate::service::PeerEvent;

        let (dir_a, pk_a, dir_b, pk_b) = make_ordered_pair_dirs("observed");
        let mut b = MeshServiceConfig::new(&dir_b, "127.0.0.1:0".parse().unwrap());
        b.peers.push(PeerConfig {
            public_key: pk_a,
            direct_addr: None,
            name: None,
        });
        let (h_b, ev_b, mut changes_b, j_b) = MeshService::start_observed(b).await.unwrap();
        let id_b = h_b.local_node_id();
        let (mux_b, raw) = MeshStreamMux::new(h_b.clone(), ev_b);
        let mut a = MeshServiceConfig::new(&dir_a, "127.0.0.1:0".parse().unwrap());
        a.peers.push(PeerConfig {
            public_key: pk_b,
            direct_addr: Some(h_b.local_addr()),
            name: None,
        });
        let (h_a, ev_a, mut changes_a, j_a) = MeshService::start_observed(a).await.unwrap();
        let id_a = h_a.local_node_id();
        let (mux_a, _pass_a) = MeshStreamMux::new(h_a.clone(), ev_a);

        tokio::time::timeout(Duration::from_secs(8), async {
            mux_a
                .wait_peer_connected(id_b, Duration::from_secs(4))
                .await
                .unwrap();
            // The application deliberately does not drain raw datagrams.
            // Delay reading both observations until the peer has closed.
            while raw.capacity() != 0 {
                h_a.send_message(id_b, vec![7]).await.unwrap();
            }
            h_a.close_peer(id_b, 0).await.unwrap();
            for (changes, source, code) in [
                (&mut changes_b, id_a, Some(0)),
                (&mut changes_a, id_b, None),
            ] {
                let Some(PeerEvent::Active(status)) = changes.recv().await else {
                    panic!("expected the original connection");
                };
                assert_eq!(status.peer_id, source);
                assert!(status.connected && status.transport.is_some());
                assert_eq!(
                    changes.recv().await,
                    Some(PeerEvent::Closed {
                        peer_id: source,
                        peer_code: code,
                    })
                );
            }
            assert_eq!(raw.capacity(), 0);
        })
        .await
        .unwrap();

        mux_a.shutdown().await;
        mux_b.shutdown().await;
        h_a.shutdown().await;
        h_b.shutdown().await;
        j_a.await.unwrap();
        j_b.await.unwrap();
        let _ = std::fs::remove_dir_all(dir_a);
        let _ = std::fs::remove_dir_all(dir_b);
    }

    #[tokio::test]
    async fn graceful_shutdown_delivers_tail_before_mux_stops() {
        let (dir_a, pk_a, dir_b, pk_b) = make_ordered_pair_dirs("drain");

        let mut cfg_b = MeshServiceConfig::new(&dir_b, "127.0.0.1:0".parse().unwrap());
        cfg_b.peers = vec![PeerConfig {
            public_key: pk_a,
            direct_addr: None,
            name: Some("client-a".into()),
        }];
        let (h_b, ev_b, j_b) = MeshService::start(cfg_b).await.unwrap();
        let addr_b = h_b.local_addr();
        let id_b = h_b.local_node_id();

        let mut cfg_a = MeshServiceConfig::new(&dir_a, "127.0.0.1:0".parse().unwrap());
        cfg_a.peers = vec![PeerConfig {
            public_key: pk_b,
            direct_addr: Some(addr_b),
            name: Some("server-b".into()),
        }];
        let (h_a, ev_a, j_a) = MeshService::start(cfg_a).await.unwrap();

        let (mux_b, _pass_b) = MeshStreamMux::new(h_b.clone(), ev_b);
        let (mux_a, _pass_a) = MeshStreamMux::new(h_a.clone(), ev_a);

        tokio::time::timeout(Duration::from_secs(8), async {
            let mut listener = mux_b.listen(PORT_WEB).await.unwrap();
            let mut client = mux_a.connect(id_b, PORT_WEB).await.unwrap();
            let (_, mut server) = listener.accept().await.unwrap();
            let data = vec![42; 65536];
            client.write_all(&data).await.unwrap();
            client.flush().await.unwrap();
            assert!(client.shared.lock().unwrap().tx_buf.is_empty());
            client.shutdown().await.unwrap();
            assert!(client.shared.lock().unwrap().local_fin_acked);
            mux_a.shutdown().await;
            h_a.shutdown().await;
            j_a.await.unwrap();
            let mut received = Vec::new();
            server.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, data);
        })
        .await
        .unwrap();
        mux_b.shutdown().await;
        h_b.shutdown().await;
        j_b.await.unwrap();
        std::fs::remove_dir_all(dir_a).unwrap();
        std::fs::remove_dir_all(dir_b).unwrap();
    }

    #[tokio::test]
    async fn multiplexed_large_streams_and_concurrent_ports_roundtrip() {
        let (dir_a, pk_a, dir_b, pk_b) = make_ordered_pair_dirs("large");

        let mut cfg_b = MeshServiceConfig::new(&dir_b, "127.0.0.1:0".parse().unwrap());
        cfg_b.peers = vec![PeerConfig {
            public_key: pk_a,
            direct_addr: None,
            name: Some("client-a".into()),
        }];
        let (h_b, ev_b, j_b) = MeshService::start(cfg_b).await.unwrap();
        let addr_b = h_b.local_addr();
        let id_b = h_b.local_node_id();

        let mut cfg_a = MeshServiceConfig::new(&dir_a, "127.0.0.1:0".parse().unwrap());
        cfg_a.peers = vec![PeerConfig {
            public_key: pk_b,
            direct_addr: Some(addr_b),
            name: Some("server-b".into()),
        }];
        let (h_a, ev_a, j_a) = MeshService::start(cfg_a).await.unwrap();

        let (mux_b, _pass_b) = MeshStreamMux::new(h_b.clone(), ev_b);
        let (mux_a, _pass_a) = MeshStreamMux::new(h_a.clone(), ev_a);

        let mut normfs_listener = mux_b.listen(PORT_NORMFS).await.unwrap();
        let mut web_listener = mux_b.listen(PORT_WEB).await.unwrap();

        let srv_normfs = tokio::spawn(async move {
            let (_peer, mut stream) = normfs_listener.accept().await.unwrap();
            let mut len_buf = [0u8; 8];
            stream.read_exact(&mut len_buf).await.unwrap();
            let total = usize::try_from(u64::from_le_bytes(len_buf)).unwrap();
            let mut payload = vec![0u8; total];
            stream.read_exact(&mut payload).await.unwrap();
            payload.reverse();
            stream.write_all(&len_buf).await.unwrap();
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();
        });

        let srv_web = tokio::spawn(async move {
            let (_peer, mut stream) = web_listener.accept().await.unwrap();
            let mut req = Vec::new();
            stream.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"GET / HTTP/1.1\r\n\r\n");
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        });

        let mut cli_normfs = mux_a.connect(id_b, PORT_NORMFS).await.unwrap();
        let mut cli_web = mux_a.connect(id_b, PORT_WEB).await.unwrap();

        let big_len: usize = 1_200_000;
        let big_data: Vec<u8> = (0..big_len).map(|i| ((i * 37 + 11) & 0xff) as u8).collect();
        let expected_rev: Vec<u8> = big_data.iter().copied().rev().collect();

        let t_normfs = tokio::spawn(async move {
            cli_normfs
                .write_all(&(big_len as u64).to_le_bytes())
                .await
                .unwrap();
            cli_normfs.write_all(&big_data).await.unwrap();

            let mut rlen = [0u8; 8];
            cli_normfs.read_exact(&mut rlen).await.unwrap();
            assert_eq!(u64::from_le_bytes(rlen), big_len as u64);
            let mut got = vec![0u8; big_len];
            cli_normfs.read_exact(&mut got).await.unwrap();
            assert_eq!(got, expected_rev);
        });

        let t_web = tokio::spawn(async move {
            cli_web.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
            cli_web.shutdown().await.unwrap();
            let mut resp = Vec::new();
            cli_web.read_to_end(&mut resp).await.unwrap();
            assert_eq!(resp, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        });

        t_normfs.await.unwrap();
        t_web.await.unwrap();
        srv_normfs.await.unwrap();
        srv_web.await.unwrap();

        assert!(mux_a.connect(id_b, 99).await.is_err());

        mux_a.shutdown().await;
        mux_b.shutdown().await;
        h_a.shutdown().await;
        h_b.shutdown().await;
        let _ = j_a.await;
        let _ = j_b.await;
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[tokio::test]
    async fn lossy_and_reordered_udp_link_recovers_200k_stream_via_sack_and_rto() {
        let (dir_a, pk_a, dir_b, pk_b) = make_ordered_pair_dirs("lossy");

        let mut cfg_b = MeshServiceConfig::new(&dir_b, "127.0.0.1:0".parse().unwrap());
        cfg_b.auto_upgrade_direct = false;
        cfg_b.peers = vec![PeerConfig {
            public_key: pk_a,
            direct_addr: None,
            name: Some("lossy-a".into()),
        }];
        let (h_b, ev_b, j_b) = MeshService::start(cfg_b).await.unwrap();
        let real_b_addr = h_b.local_addr();
        let id_b = h_b.local_node_id();

        // Spawn an impaired UDP middlebox dropping ~14% of post-handshake records and swapping
        // adjacent packets ~20% of the time!
        let proxy_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let proxy_addr = proxy_sock.local_addr().unwrap();
        let proxy_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let p_sock = Arc::clone(&proxy_sock);
        let p_stop = Arc::clone(&proxy_stop);
        let proxy_task = tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            let mut client_addr: Option<std::net::SocketAddr> = None;
            let mut held_to_b: Option<Vec<u8>> = None;
            let mut prng: u64 = 0x9e37_79b9_7f4a_7c15;
            let mut pkt_idx: u64 = 0;
            loop {
                if p_stop.load(std::sync::atomic::Ordering::Relaxed) {
                    break;
                }
                let Ok(Ok((n, src))) =
                    tokio::time::timeout(Duration::from_millis(25), p_sock.recv_from(&mut buf))
                        .await
                else {
                    if let Some(delayed) = held_to_b.take() {
                        let _ = p_sock.send_to(&delayed, real_b_addr).await;
                    }
                    continue;
                };
                pkt_idx += 1;
                prng ^= prng << 13;
                prng ^= prng >> 7;
                prng ^= prng << 17;
                // Let the initial 16 handshake packets pass cleanly, then impair encrypted data records!
                let impair = pkt_idx > 16;
                if src == real_b_addr {
                    if let Some(ca) = client_addr {
                        if impair && prng.is_multiple_of(7) {
                            continue; // ~14% drop B -> A
                        }
                        let _ = p_sock.send_to(&buf[..n], ca).await;
                    }
                } else {
                    client_addr = Some(src);
                    if impair && prng.is_multiple_of(7) {
                        continue; // ~14% drop A -> B
                    }
                    if impair && held_to_b.is_none() && prng.is_multiple_of(5) {
                        held_to_b = Some(buf[..n].to_vec());
                        continue; // hold 1 packet to deliver out-of-order behind the next packet!
                    }
                    let _ = p_sock.send_to(&buf[..n], real_b_addr).await;
                    if let Some(delayed) = held_to_b.take() {
                        let _ = p_sock.send_to(&delayed, real_b_addr).await;
                    }
                }
            }
        });

        let mut cfg_a = MeshServiceConfig::new(&dir_a, "127.0.0.1:0".parse().unwrap());
        cfg_a.auto_upgrade_direct = false;
        cfg_a.peers = vec![PeerConfig {
            public_key: pk_b,
            direct_addr: Some(proxy_addr),
            name: Some("lossy-b".into()),
        }];
        let (h_a, ev_a, j_a) = MeshService::start(cfg_a).await.unwrap();

        let (mux_b, _pass_b) = MeshStreamMux::new(h_b.clone(), ev_b);
        let (mux_a, _pass_a) = MeshStreamMux::new(h_a.clone(), ev_a);
        let mut listener = mux_b.listen(PORT_NORMFS).await.unwrap();

        let payload_len = 200_000usize;
        let tx_data: Vec<u8> = (0..payload_len)
            .map(|i| ((i * 73 + 19) & 0xff) as u8)
            .collect();
        let expected = tx_data.clone();

        let srv = tokio::spawn(async move {
            let (_pid, mut s) = listener.accept().await.unwrap();
            let mut rx = vec![0u8; payload_len];
            s.read_exact(&mut rx).await.unwrap();
            assert_eq!(rx, expected);
            s.write_all(&rx).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let mut cli = mux_a.connect(id_b, PORT_NORMFS).await.unwrap();
        cli.write_all(&tx_data).await.unwrap();
        cli.shutdown().await.unwrap();

        let mut echoed = vec![0u8; payload_len];
        cli.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, tx_data);
        srv.await.unwrap();

        proxy_stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = proxy_task.await;
        mux_a.shutdown().await;
        mux_b.shutdown().await;
        h_a.shutdown().await;
        h_b.shutdown().await;
        let _ = j_a.await;
        let _ = j_b.await;
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[tokio::test]
    async fn adversarial_fuzzed_segments_parity_and_syn_rst_churn_are_contained() {
        // 1. C11 stream decoder rejects all malformed flag combinations, invalid protobuf
        //    fields, zero stream_id, wrapped/overflowing seq >= 2^30, and oversize windows.
        let mut prng: u64 = 0x1234_5678_9abc_def0;
        let mut valid_count = 0usize;
        // Stream.protocol is field 1, encoded as fixed32.
        let protocol = [0x0d, 0x01, 0x53, 0x43, 0x4e];
        for _ in 0..5_000 {
            prng = prng.wrapping_mul(6364136223846793005).wrapping_add(1);
            let len = protocol.len() + ((prng as usize) % 96);
            let mut raw = vec![0u8; len];
            raw[..protocol.len()].copy_from_slice(&protocol);
            for b in &mut raw[protocol.len()..] {
                prng = prng.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (prng >> 32) as u8;
            }
            if let Some(seg) = WireSegment::decode(&raw) {
                valid_count += 1;
                // Every accepted random packet must re-encode identically!
                assert_eq!(seg.try_encode().as_deref(), Some(raw.as_slice()));
            }
        }
        assert_eq!(
            valid_count, 0,
            "random garbage headers must never pass strict 7-flag grammar"
        );

        // Explicit boundary rejections:
        let bad_cases = [
            // SYN | DATA with payload
            (
                FLAG_SYN | FLAG_DATA,
                1u16,
                1u64,
                0u32,
                0u32,
                0u64,
                16u32,
                vec![1u8],
            ),
            // SYN | RST
            (FLAG_SYN | FLAG_RST, 1, 1, 0, 0, 0, 0, vec![]),
            // SYN_ACK with ack_next == 0 (must be 1!)
            (FLAG_SYN_ACK | FLAG_ACK, 1, 1, 0, 0, 0, 16, vec![]),
            // DATA with seq == MAX_STREAM_SEGS (must be < 2^30!)
            (
                FLAG_DATA | FLAG_ACK,
                0,
                1,
                MAX_STREAM_SEGS,
                1,
                0,
                16,
                vec![0xaa],
            ),
            // ACK with rwnd_segs == MAX_WINDOW_SEGS + 1 (> MAX_WINDOW_SEGS)
            (FLAG_ACK, 0, 1, 1, 1, 0, MAX_WINDOW_SEGS + 1, vec![]),
            // stream_id == 0
            (FLAG_SYN, 1, 0, 0, 0, 0, 16, vec![]),
        ];
        for (flags, port, stream_id, seq, ack_next, sack_bits, rwnd_segs, payload) in bad_cases {
            let seg = WireSegment {
                flags,
                port,
                stream_id,
                seq,
                ack_next,
                sack_bits,
                rwnd_segs,
                payload,
            };
            assert!(
                seg.try_encode().is_none(),
                "illegal segment {seg:?} must be rejected by C11"
            );
        }

        // 2. Live SYN+RST flood + wrong-parity SYN injection against a real `MeshStreamMux`:
        //    - Wrong-parity SYN (`even` from Side A!) is rejected immediately.
        //    - Rapid burst of 120 SYN+RST pairs in <5 ms:
        //      * Per-peer `PeerSynBucket` (`settings::Stream::max_syn_burst_per_peer() = 32`) rejects SYNs #33..#120!
        //      * Pre-reset stream skipping in `listener.accept()` skips all 32 immediately-RSTed
        //        streams so the server application spawns ZERO tasks for the flood, and a genuine
        //        stream after the burst (`+60 ms` for 1 token refill) succeeds cleanly!
        let (dir_a, pk_a, dir_b, pk_b) = make_ordered_pair_dirs("dos");
        let mut cfg_b = MeshServiceConfig::new(&dir_b, "127.0.0.1:0".parse().unwrap());
        cfg_b.peers = vec![PeerConfig {
            public_key: pk_a,
            direct_addr: None,
            name: Some("attacker-a".into()),
        }];
        let (h_b, ev_b, j_b) = MeshService::start(cfg_b).await.unwrap();
        let addr_b = h_b.local_addr();
        let id_b = h_b.local_node_id();

        let mut cfg_a = MeshServiceConfig::new(&dir_a, "127.0.0.1:0".parse().unwrap());
        cfg_a.peers = vec![PeerConfig {
            public_key: pk_b,
            direct_addr: Some(addr_b),
            name: Some("victim-b".into()),
        }];
        let (h_a, ev_a, j_a) = MeshService::start(cfg_a).await.unwrap();

        let (mux_b, _pass_b) = MeshStreamMux::new(h_b.clone(), ev_b);
        let (mux_a, _pass_a) = MeshStreamMux::new(h_a.clone(), ev_a);
        let mut listener = mux_b.listen(PORT_NORMFS).await.unwrap();
        mux_a
            .wait_peer_connected(id_b, Duration::from_secs(3))
            .await
            .unwrap();

        // Inject wrong-parity SYN (Side A owns odd IDs, so even `stream_id = 2` from A is illegal!)
        // plus 120 rapid SYN+RST pairs (`stream_id = 1001, 1003, ...`).
        let mut evil_batch = Vec::new();
        evil_batch.push(
            WireSegment {
                flags: FLAG_SYN,
                port: PORT_NORMFS,
                stream_id: 2, // illegal even parity from Side A!
                seq: 0,
                ack_next: 0,
                sack_bits: 0,
                rwnd_segs: 64,
                payload: Vec::new(),
            }
            .try_encode()
            .unwrap(),
        );
        for k in 0..120u64 {
            let sid = 1001 + k * 2;
            evil_batch.push(
                WireSegment {
                    flags: FLAG_SYN,
                    port: PORT_NORMFS,
                    stream_id: sid,
                    seq: 0,
                    ack_next: 0,
                    sack_bits: 0,
                    rwnd_segs: 64,
                    payload: Vec::new(),
                }
                .try_encode()
                .unwrap(),
            );
            evil_batch.push(
                WireSegment {
                    flags: FLAG_RST,
                    port: 0,
                    stream_id: sid,
                    seq: 0,
                    ack_next: 0,
                    sack_bits: 0,
                    rwnd_segs: 0,
                    payload: Vec::new(),
                }
                .try_encode()
                .unwrap(),
            );
            if evil_batch.len() >= 24 {
                let chunk = std::mem::take(&mut evil_batch);
                let _ = h_a.try_send_batch(id_b, chunk);
                tokio::task::yield_now().await;
            }
        }
        if !evil_batch.is_empty() {
            let _ = h_a.try_send_batch(id_b, evil_batch);
        }

        tokio::time::sleep(Duration::from_millis(80)).await;

        // None of the 120 SYN+RST pairs should surface as a live stream from `accept()`,
        // while a legitimate `mux_a.connect` after 1 refill interval (`50 ms`) succeeds!
        let srv_task = tokio::spawn(async move {
            let (_pid, mut s) = listener.accept().await.unwrap();
            let mut msg = [0u8; 4];
            s.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg, b"ping");
            s.write_all(b"pong").await.unwrap();
            s.shutdown().await.unwrap();
        });

        let mut good = mux_a.connect(id_b, PORT_NORMFS).await.unwrap();
        good.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        good.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong");
        srv_task.await.unwrap();

        mux_a.shutdown().await;
        mux_b.shutdown().await;
        h_a.shutdown().await;
        h_b.shutdown().await;
        let _ = j_a.await;
        let _ = j_b.await;
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[tokio::test]
    async fn equal_ack_window_updates_follow_authenticated_record_order() {
        let dir = tempfile::tempdir().unwrap();
        let config =
            |name| MeshServiceConfig::new(dir.path().join(name), "127.0.0.1:0".parse().unwrap());
        let (sender, mut sent, sender_job) = MeshService::start(config("sender")).await.unwrap();
        let peer_id = sender.local_node_id();
        let cfg = config("receiver");
        let (h, events, job) = MeshService::start(cfg).await.unwrap();
        let mut m = MuxWorker::new(
            h.clone(),
            events,
            mpsc::channel(10).0,
            mpsc::channel(1).1,
            Arc::new(Notify::new()),
        );
        tokio::time::timeout(Duration::from_secs(8), async {
            sender
                .connect_address(
                    h.private_address(false)
                        .await
                        .unwrap()
                        .with_direct_addrs([h.local_addr()]),
                )
                .await
                .unwrap();
            assert!(matches!(
                sent.recv().await,
                Some(MeshEvent::PeerConnected { .. })
            ));
            let connected = m.event_rx.recv().await.unwrap();
            m.on_mesh_event(connected);
            let (resp, rx) = oneshot::channel();
            m.on_command(MuxCommand::Connect {
                peer_id,
                port: 1,
                resp,
            });
            let key = *m.streams.keys().next().unwrap();
            let mut segment = WireSegment {
                flags: FLAG_SYN_ACK | FLAG_ACK,
                port: 1,
                stream_id: key.1,
                seq: 0,
                ack_next: 1,
                sack_bits: 0,
                rwnd_segs: 64,
                payload: vec![],
            };
            sender
                .send_message(h.local_node_id(), segment.try_encode().unwrap())
                .await
                .unwrap();
            let handshake = m.event_rx.recv().await.unwrap();
            m.on_mesh_event(handshake);
            let mut stream = rx.await.unwrap().unwrap();
            segment.port = 0;
            // Deliver actual authenticated records to the mux in reverse order.
            // Older DATA must still arrive even if its window update is stale.
            for (seq, older, newer) in [(1, 0, 64), (2, 64, 0)] {
                segment.seq = seq;
                segment.flags = FLAG_DATA | FLAG_ACK;
                segment.payload = vec![seq as u8];
                segment.rwnd_segs = older;
                sender
                    .send_message(h.local_node_id(), segment.try_encode().unwrap())
                    .await
                    .unwrap();
                let delayed = m.event_rx.recv().await.unwrap();
                segment.flags = FLAG_ACK;
                segment.payload.clear();
                segment.rwnd_segs = newer;
                sender
                    .send_message(h.local_node_id(), segment.try_encode().unwrap())
                    .await
                    .unwrap();
                let latest = m.event_rx.recv().await.unwrap();
                m.on_mesh_event(latest);
                m.on_mesh_event(delayed);
                assert_eq!(stream.read_u8().await.unwrap(), seq as u8);
                assert_eq!(m.streams[&key].peer_rwnd_segs, newer);
            }
        })
        .await
        .expect("timed out while checking equal ACKs");
        sender.shutdown().await;
        h.shutdown().await;
        sender_job.await.unwrap();
        job.await.unwrap();
    }

    async fn connected_test_stream(
        rwnd_segs: u32,
    ) -> (
        tempfile::TempDir,
        tokio::task::JoinHandle<()>,
        MuxWorker,
        MeshStream,
        WireSegment,
    ) {
        let d = tempfile::tempdir().unwrap();
        let (h, events, task) = MeshService::start(MeshServiceConfig::new(
            d.path(),
            "127.0.0.1:0".parse().unwrap(),
        ))
        .await
        .unwrap();
        let mut m = MuxWorker::new(
            h,
            events,
            mpsc::channel(10).0,
            mpsc::channel(1).1,
            Arc::new(Notify::new()),
        );
        let peer_id = NodeId::ZERO;
        let (resp, mut rx) = oneshot::channel();
        m.on_command(MuxCommand::Connect {
            peer_id,
            port: 1,
            resp,
        });
        let key = *m.streams.keys().next().unwrap();
        let mut seg = WireSegment {
            flags: FLAG_SYN_ACK | FLAG_ACK,
            port: 1,
            stream_id: key.1,
            seq: 0,
            ack_next: 1,
            sack_bits: 0,
            rwnd_segs,
            payload: vec![],
        };
        m.on_wire_segment(peer_id, seg.clone(), Some((1, 0)));
        let writer = rx.try_recv().unwrap().unwrap();
        seg.flags = FLAG_ACK;
        seg.port = 0;
        seg.seq = 1;
        (d, task, m, writer, seg)
    }

    #[tokio::test]
    async fn retired_session_cannot_replace_the_new_stream_window() {
        let (_dir, task, mut m, writer, mut segment) = connected_test_stream(MAX_WINDOW_SEGS).await;
        let key = (writer.peer_id, writer.stream_id);
        let (generation, number) = m.streams[&key].window_order.unwrap();
        segment.rwnd_segs = 3;
        m.on_wire_segment(key.0, segment.clone(), Some((generation + 1, 0)));
        segment.rwnd_segs = 0;
        m.on_wire_segment(key.0, segment.clone(), Some((generation, number + 1)));
        m.on_wire_segment(key.0, segment, None);
        assert_eq!(m.streams[&key].peer_rwnd_segs, 3);
        m.handle.shutdown().await;
        task.await.unwrap();
    }

    #[tokio::test]
    async fn zero_window_replies_cannot_pin_shutdown_or_a_dropped_stream() {
        for cancel in [false, true] {
            let (_dir, task, mut m, mut writer, reply) = connected_test_stream(0).await;
            writer.write_all(&[1]).await.unwrap();
            let peer_id = writer.peer_id;
            let key = (peer_id, writer.stream_id);
            {
                let mut cx = Context::from_waker(Waker::noop());
                assert!(Pin::new(&mut writer).poll_flush(&mut cx).is_pending());
                assert!(Pin::new(&mut writer).poll_shutdown(&mut cx).is_pending());
            }
            let mut writer = Some(writer);
            if cancel {
                drop(writer.take());
            }
            m.flush_all();
            m.handle
                .clock()
                .advance_by_ms(settings::Stream::win_probe_interval_ms());
            m.on_tick();
            for number in 1..=2 {
                m.flush_all();
                m.handle
                    .clock()
                    .advance_by_ms(settings::Stream::max_unacked_stall_ms() / 2);
                m.on_wire_segment(peer_id, reply.clone(), Some((1, number)));
                m.on_tick();
                assert_eq!(m.streams.contains_key(&key), number == 1);
            }
            if let Some(mut writer) = writer {
                assert_eq!(
                    writer.shutdown().await.unwrap_err().kind(),
                    io::ErrorKind::TimedOut
                );
            }
            m.handle.shutdown().await;
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_reopened_window_resumes_the_pending_write() {
        let (_dir, task, mut m, mut writer, mut reply) = connected_test_stream(0).await;
        let peer_id = writer.peer_id;
        let key = (peer_id, writer.stream_id);
        writer.write_all(&[1]).await.unwrap();
        m.flush_all();
        m.handle
            .clock()
            .advance_by_ms(settings::Stream::win_probe_interval_ms());
        m.on_tick();
        assert!(m.streams[&key].stalled_since.is_some());
        m.flush_all();
        m.handle
            .clock()
            .advance_by_ms(settings::Stream::max_unacked_stall_ms() / 2);
        reply.rwnd_segs = 1;
        m.on_wire_segment(peer_id, reply.clone(), Some((1, 1)));
        assert!(m.streams[&key].stalled_since.is_none());
        m.flush_all();
        assert_eq!(m.streams[&key].tx_inflight[&1].payload, [1]);
        reply.ack_next = 2;
        m.on_wire_segment(peer_id, reply, Some((1, 2)));
        writer.flush().await.unwrap();
        m.handle
            .clock()
            .advance_by_ms(settings::Stream::max_unacked_stall_ms());
        m.on_tick();
        assert!(m.streams.contains_key(&key));
        m.handle.shutdown().await;
        task.await.unwrap();
    }

    #[tokio::test]
    async fn a_control_burst_leaves_room_for_pending_data() {
        let (_dir, task, mut m, mut writer, _) = connected_test_stream(MAX_WINDOW_SEGS).await;
        let key = (writer.peer_id, writer.stream_id);
        writer.write_all(&[1]).await.unwrap();
        for offset in 1..=settings::Stream::max_burst_per_flush() {
            m.queue_rst(key.0, key.1 + offset as u64);
        }
        m.flush_all();
        assert!(!m.streams[&key].tx_inflight[&1].needs_send);
        assert!(!m.immediate_ctrl.is_empty());
        m.flush_all();
        assert!(m.immediate_ctrl.is_empty());
        m.handle.shutdown().await;
        task.await.unwrap();
    }

    #[tokio::test]
    async fn timeout_and_sack_share_one_congestion_reduction() {
        let (_dir, task, mut m, mut writer, mut ack) = connected_test_stream(MAX_WINDOW_SEGS).await;
        let key = (writer.peer_id, writer.stream_id);
        writer
            .write_all(&vec![1; settings::Stream::send_payload_cap() * 6])
            .await
            .unwrap();
        m.flush_all();
        let initial = m.streams[&key].cwnd_segs;
        m.handle
            .clock()
            .advance_by_ms(settings::Stream::max_rto_ms());
        m.on_tick();
        let reduced = m.streams[&key].cwnd_segs;
        assert_eq!(reduced, initial / 2);
        m.flush_all();
        m.handle
            .clock()
            .advance_by_ms(settings::Stream::max_rto_ms());
        ack.sack_bits = 4;
        m.on_wire_segment(key.0, ack, Some((1, 1)));
        assert!(m.streams[&key].tx_inflight[&1].needs_send);
        assert_eq!(m.streams[&key].cwnd_segs, reduced);
        m.handle.shutdown().await;
        task.await.unwrap();
    }

    #[tokio::test]
    async fn mux_commits_once_per_accepted_batch_and_keeps_eof_final() {
        let (_dir, task, mut m, mut writer, mut seg) = connected_test_stream(MAX_WINDOW_SEGS).await;
        let h = m.handle.clone();
        let peer_id = writer.peer_id;
        let key = (peer_id, writer.stream_id);
        let (resp, rx) = oneshot::channel();
        m.on_command(MuxCommand::WaitPeerConnected { peer_id, resp });
        drop(rx);
        m.on_tick();
        assert!(m.peer_waiters.is_empty());
        let mut orders = (1..).map(|number| (1, number));
        writer
            .write_all(&vec![1; settings::Stream::send_payload_cap() * 6])
            .await
            .unwrap();
        m.flush_all();
        h.clock().advance_by_ms(settings::Stream::initial_rto_ms());
        seg.sack_bits = 4;
        for _ in 0..4 {
            m.on_wire_segment(peer_id, seg.clone(), orders.next());
        }
        let st = &m.streams[&key];
        assert_eq!(st.tx_inflight[&1].retransmits, 0);
        assert!(st.tx_inflight[&1].needs_send);
        assert_eq!(
            st.cwnd_segs,
            settings::Stream::initial_cwnd_segs().div_ceil(2)
        );
        m.flush_all();
        assert_eq!(m.streams[&key].tx_inflight[&1].retransmits, 1);
        seg.sack_bits = 0;
        seg.ack_next = 7;
        m.on_wire_segment(peer_id, seg.clone(), orders.next());
        seg.ack_next = 3;
        seg.rwnd_segs = 0;
        m.on_wire_segment(peer_id, seg.clone(), orders.next());
        assert_eq!(m.streams[&key].peer_rwnd_segs, MAX_WINDOW_SEGS);
        seg.ack_next = 7;
        m.on_wire_segment(peer_id, seg.clone(), orders.next());
        assert_eq!(m.streams[&key].peer_rwnd_segs, 0);
        seg.ack_next = 7;
        seg.rwnd_segs = MAX_WINDOW_SEGS;
        seg.flags = FLAG_DATA | FLAG_ACK;
        seg.seq = 4;
        seg.payload = vec![3];
        m.on_wire_segment(peer_id, seg.clone(), orders.next());
        assert_eq!(m.streams[&key].ooo_bytes, 1);
        seg.flags = FLAG_FIN | FLAG_ACK;
        seg.seq = 3;
        seg.payload.clear();
        m.on_wire_segment(peer_id, seg.clone(), orders.next());
        assert_eq!(m.streams[&key].ooo_bytes, 0);
        seg.seq = 1;
        m.on_wire_segment(peer_id, seg.clone(), orders.next());
        assert_eq!(writer.read(&mut [0; 1]).await.unwrap(), 0);
        seg.seq += 1;
        seg.flags = FLAG_DATA | FLAG_ACK;
        seg.payload = vec![1];
        m.on_wire_segment(peer_id, seg.clone(), orders.next());
        assert_eq!(writer.read(&mut [0; 1]).await.unwrap(), 0);
        assert_eq!(m.streams[&key].peer_rwnd_segs, MAX_WINDOW_SEGS);
        // No await while filling the command queue on this single-thread runtime.
        h.all_statuses().await;
        for _ in 0..256 {
            h.try_send_batch(peer_id, vec![vec![1]]).unwrap();
        }
        assert!(matches!(
            h.try_send_batch(peer_id, vec![vec![1]]),
            Err(MeshError::Busy)
        ));
        m.queue_rst(peer_id, 42);
        assert!(m.streams[&key].ack_dirty);
        m.flush_all();
        assert!(m.streams[&key].ack_dirty);
        assert_eq!(m.immediate_ctrl.len(), 1);
        h.all_statuses().await;
        m.flush_all();
        assert!(!m.streams[&key].ack_dirty && m.immediate_ctrl.is_empty());

        // The peer closed only its write half. A slow reader can still answer
        // window probes, even if it cannot accept our last byte yet.
        seg.flags = FLAG_ACK;
        seg.payload.clear();
        seg.rwnd_segs = 0;
        m.on_wire_segment(peer_id, seg.clone(), orders.next());
        writer.write_all(&[1]).await.unwrap();
        m.flush_all();
        assert!(m.streams[&key].tx_inflight.is_empty());
        h.clock()
            .advance_by_ms(settings::Stream::win_probe_interval_ms());
        m.on_tick();
        assert_eq!(m.immediate_ctrl[0].1.flags, FLAG_ACK | FLAG_WIN_PROBE);
        assert_eq!(
            m.streams[&key].probe_delay_ms,
            2 * settings::Stream::win_probe_interval_ms()
        );
        m.flush_all();
        h.clock()
            .advance_by_ms(settings::Stream::max_unacked_stall_ms() / 2);
        m.on_wire_segment(peer_id, seg.clone(), orders.next());
        m.on_tick();
        assert!(m.streams.contains_key(&key));
        // Leave the probe queued, as if the service were still busy.
        h.clock()
            .advance_by_ms(settings::Stream::max_unacked_stall_ms() / 2);
        m.on_wire_segment(peer_id, seg, orders.next());
        m.on_tick();
        assert!(!m.streams.contains_key(&key));
        assert_eq!(m.immediate_ctrl.len(), 1);
        assert_eq!(m.immediate_ctrl[0].1.flags, FLAG_RST);
        assert_eq!(
            writer.flush().await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        h.shutdown().await;
        task.await.unwrap();
    }

    #[tokio::test]
    async fn clock_jump_retries_inflight_segment_before_timing_out() {
        let (_dir, task, mut m, mut writer, mut reply) =
            connected_test_stream(MAX_WINDOW_SEGS).await;
        let peer_id = writer.peer_id;
        let key = (peer_id, writer.stream_id);
        writer.write_all(&[1]).await.unwrap();
        m.flush_all();
        assert_eq!(m.streams[&key].tx_inflight[&1].retransmits, 0);

        // Simulate a suspend right after sending, before the peer's ACK lands.
        m.handle
            .clock()
            .advance_by_ms(settings::Stream::max_unacked_stall_ms() * 2);
        m.on_tick();
        assert!(m.streams.contains_key(&key));
        assert!(m.streams[&key].tx_inflight[&1].needs_send);
        m.flush_all();
        assert_eq!(m.streams[&key].tx_inflight[&1].retransmits, 1);

        // Even another tick right away must wait for the retry to be answered.
        m.on_tick();
        assert!(m.streams.contains_key(&key));

        // When the peer's ACK arrives, the stream stays alive.
        reply.ack_next = 2;
        m.on_wire_segment(peer_id, reply, Some((1, 1)));
        writer.flush().await.unwrap();
        assert!(m.streams[&key].tx_inflight.is_empty());

        // A genuinely silent peer still times out once retries are exhausted.
        writer.write_all(&[2]).await.unwrap();
        m.flush_all();
        m.handle
            .clock()
            .advance_by_ms(settings::Stream::max_unacked_stall_ms());
        for attempt in 1..=crate::settings::Stream::min_stall_retransmits() {
            m.on_tick();
            assert!(m.streams.contains_key(&key));
            m.flush_all();
            assert_eq!(m.streams[&key].tx_inflight[&2].retransmits, attempt);
            m.handle
                .clock()
                .advance_by_ms(settings::Stream::max_rto_ms());
        }
        m.on_tick();
        assert!(!m.streams.contains_key(&key));
        assert_eq!(m.immediate_ctrl.last().unwrap().1.flags, FLAG_RST);
        assert_eq!(
            writer.flush().await.unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        m.handle.shutdown().await;
        task.await.unwrap();
    }

    #[tokio::test]
    async fn mux_disconnect_peer_aborts_all_streams_and_waiters() {
        let dir1 = tempfile::tempdir().unwrap();
        let dir2 = tempfile::tempdir().unwrap();
        let cfg1 = MeshServiceConfig::new(dir1.path(), "127.0.0.1:0".parse().unwrap());
        let cfg2 = MeshServiceConfig::new(dir2.path(), "127.0.0.1:0".parse().unwrap());
        let (h1, ev1, t1) = MeshService::start(cfg1).await.unwrap();
        let (h2, ev2, t2) = MeshService::start(cfg2).await.unwrap();
        let id1 = h1.local_node_id();
        let id2 = h2.local_node_id();

        let (mux1, _pass1) = MeshStreamMux::new(h1.clone(), ev1);
        let (mux2, _pass2) = MeshStreamMux::new(h2.clone(), ev2);

        let mut l2_a = mux2.listen(31).await.unwrap();
        let mut l2_b = mux2.listen(32).await.unwrap();

        let mut addr2 = h2.private_address(false).await.unwrap();
        addr2.direct_addrs.push(h2.local_addr());
        h1.connect_address(addr2).await.unwrap();

        let mut s1_a = mux1.connect(id2, 31).await.unwrap();
        let mut s2_a = l2_a.accept().await.unwrap().1;
        let mut s1_b = mux1.connect(id2, 32).await.unwrap();
        let mut s2_b = l2_b.accept().await.unwrap().1;

        s1_a.write_all(b"ping-a").await.unwrap();
        s1_a.flush().await.unwrap();
        s1_b.write_all(b"ping-b").await.unwrap();
        s1_b.flush().await.unwrap();
        let mut buf = [0u8; 6];
        s2_a.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping-a");
        s2_b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping-b");

        // Also register a waiter for a disconnected peer to verify disconnect_peer fails waiters.
        let never_connected = NodeId([0x77u8; crate::sys::MESH_ID_SIZE]);
        let mux2_wait = mux2.clone();
        let wait_task = tokio::spawn(async move {
            mux2_wait
                .wait_peer_connected(never_connected, Duration::from_secs(10))
                .await
        });
        tokio::task::yield_now().await;
        mux2.disconnect_peer(never_connected, 1).await.unwrap();
        assert!(matches!(wait_task.await.unwrap(), Err(MeshError::Rejected)));

        // Forbid id1 on node 2 and break all connections & streams with id1.
        h2.set_connect_hook(Some(Arc::new(move |pid| (pid != id1).into())))
            .await
            .unwrap();
        mux2.disconnect_peer(id1, 13).await.unwrap();

        let mut tmp = [0u8; 8];
        let err_a = tokio::time::timeout(Duration::from_secs(5), s2_a.read(&mut tmp))
            .await
            .unwrap()
            .unwrap_err();
        let err_b = tokio::time::timeout(Duration::from_secs(5), s2_b.read(&mut tmp))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(err_a.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(err_b.kind(), io::ErrorKind::ConnectionReset);

        // Remote peer also sees both streams broken when CLOSE arrives.
        let r_err_a = tokio::time::timeout(Duration::from_secs(5), s1_a.read(&mut tmp))
            .await
            .unwrap()
            .unwrap_err();
        let r_err_b = tokio::time::timeout(Duration::from_secs(5), s1_b.read(&mut tmp))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(r_err_a.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(r_err_b.kind(), io::ErrorKind::ConnectionReset);

        mux1.shutdown().await;
        mux2.shutdown().await;
        h1.shutdown().await;
        h2.shutdown().await;
        t1.await.unwrap();
        t2.await.unwrap();
    }

    #[tokio::test]
    async fn sends_trunk_sized_segments_and_backs_off_rto_on_timeout() {
        let (_dir, task, mut m, mut writer, mut seg) = connected_test_stream(MAX_WINDOW_SEGS).await;
        let peer_id = writer.peer_id;
        let key = (peer_id, writer.stream_id);
        let mut orders = (1..).map(|n| (1, n));

        // 1. Outbound writes chunk at send_payload_cap() (936 B) so every segment fits in
        //    one inter-relay trunk frame while the 64-segment window remains intact.
        let seg_cap = settings::Stream::send_payload_cap();
        assert_eq!(seg_cap, sys::MESH_STREAM_TRUNK_PAYLOAD);
        assert_eq!(MAX_WINDOW_SEGS, 64);
        writer
            .write_all(&vec![0xab; seg_cap * 3 + 17])
            .await
            .unwrap();
        while m.flush_all() {}
        let st = &m.streams[&key];
        assert_eq!(st.tx_inflight.len(), 4);
        for seq in 1..=3 {
            assert_eq!(st.tx_inflight[&seq].payload.len(), seg_cap);
        }
        assert_eq!(st.tx_inflight[&4].payload.len(), 17);

        // 2. RTO doubles on timeout (RFC 6298 section 5) so slow routes settle cleanly.
        let rto_before = st.rto_ms;
        m.handle.clock().advance_by_ms(rto_before);
        m.on_tick();
        assert_eq!(
            m.streams[&key].rto_ms,
            (rto_before * 2).min(settings::Stream::max_rto_ms())
        );

        // 3. Fresh un-retransmitted ACK resets srtt/rto cleanly.
        while m.flush_all() {}
        seg.flags = FLAG_ACK;
        seg.seq = 1;
        seg.ack_next = 5;
        seg.sack_bits = 0;
        seg.rwnd_segs = MAX_WINDOW_SEGS;
        seg.payload.clear();
        m.on_wire_segment(peer_id, seg, orders.next());
        assert!(m.streams[&key].tx_inflight.is_empty());

        m.handle.shutdown().await;
        task.await.unwrap();
    }
}
