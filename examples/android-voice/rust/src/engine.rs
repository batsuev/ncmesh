//! Native async voice & 1-to-1 ring engine built directly over `ncmesh`
//! (`MeshService` + `MeshStreamMux`), wire-compatible with `examples/browser-voice/`.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ncmesh::service::{MeshEvent, MeshHandle, MeshService, MeshServiceConfig};
use ncmesh::stream::{MeshStream, MeshStreamMux};
use ncmesh::{MeshAddress, NodeId};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncWriteExt, WriteHalf};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::protocol::{
    CallAddress, FLAG_DTX, FLAG_SPEAKING, RoomInvite, decode_call_address, decode_room_invite,
    encode_call_address, encode_media_packet, encode_room_invite, generate_random_token,
    parse_media_packet, read_control_frame, sanitize_display_name, sanitize_relay_urls,
    timing_safe_eq, write_control_frame,
};
use crate::rendezvous::{
    RendezvousHostHandle, compute_host_key_pin, generate_rendezvous_secret, parse_short_call_input,
    resolve_short_call_invite, spawn_rendezvous_host,
};
use crate::settings::VoiceCoreSettings;

pub type AudioCallback = Arc<dyn Fn(&str, u8, u8, u32, u8, &[u8]) + Send + Sync>;
pub type EventCallback = Arc<dyn Fn(&str) + Send + Sync>;

#[derive(Debug, Clone)]
pub struct VoiceEngineConfig {
    pub state_dir: PathBuf,
    pub seed_dir: Option<PathBuf>,
    pub display_name: String,
    pub listen_addr: SocketAddr,
    pub relays: Vec<String>,
    pub use_default_relays: bool,
    pub settings: VoiceCoreSettings,
}

#[derive(Debug, Clone, Serialize)]
pub struct ParticipantSnapshot {
    pub peer_id: String,
    pub name: String,
    pub is_self: bool,
    pub is_host: bool,
    pub muted: bool,
    pub slot: u16,
    pub join_seq: u32,
    pub speaking: bool,
    pub level: u8,
}

#[derive(Debug, Clone, Serialize)]
pub struct IncomingRingSnapshot {
    pub call_id: String,
    pub caller_peer_id: String,
    pub caller_name: String,
    pub room_name: String,
    pub raw_invite: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VoiceEventRecord {
    pub seq: u64,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct VoiceStatusSnapshot {
    pub state: String,
    pub running: bool,
    pub node_id: String,
    pub display_name: String,
    pub private_address: String,
    pub call_card: String,
    pub room_name: String,
    pub invite_token: String,
    pub short_call_url: String,
    pub is_host: bool,
    pub locked: bool,
    pub muted: bool,
    pub outgoing_target_name: String,
    pub outgoing_ring_status: String,
    pub incoming_ring: Option<IncomingRingSnapshot>,
    pub participants: Vec<ParticipantSnapshot>,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub forwarded_packets: u64,
    pub dropped_spoof: u64,
    pub events: Vec<VoiceEventRecord>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ControlMsg {
    #[serde(rename = "type")]
    msg_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    muted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    address: Option<String>,
    #[serde(default, rename = "roomName", skip_serializing_if = "Option::is_none")]
    room_name: Option<String>,
    #[serde(default, rename = "hostId", skip_serializing_if = "Option::is_none")]
    host_id: Option<String>,
    #[serde(
        default,
        rename = "hostAddress",
        skip_serializing_if = "Option::is_none"
    )]
    host_address: Option<String>,
    #[serde(default, rename = "yourSlot", skip_serializing_if = "Option::is_none")]
    your_slot: Option<u16>,
    #[serde(
        default,
        rename = "yourJoinSeq",
        skip_serializing_if = "Option::is_none"
    )]
    your_join_seq: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    roster: Option<Vec<WireRosterItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    member: Option<WireRosterItem>,
    #[serde(default, rename = "peerId", skip_serializing_if = "Option::is_none")]
    peer_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ts: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(default, rename = "newHostId", skip_serializing_if = "Option::is_none")]
    new_host_id: Option<String>,
    #[serde(
        default,
        rename = "newHostAddress",
        skip_serializing_if = "Option::is_none"
    )]
    new_host_address: Option<String>,
    #[serde(
        default,
        rename = "newHostName",
        skip_serializing_if = "Option::is_none"
    )]
    new_host_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WireRosterItem {
    #[serde(rename = "peerId")]
    peer_id: String,
    slot: u16,
    name: String,
    #[serde(default)]
    muted: bool,
    #[serde(default, rename = "joinSeq")]
    join_seq: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    address: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct RingMsg {
    #[serde(rename = "type")]
    msg_type: String,
    #[serde(default, rename = "callId", skip_serializing_if = "Option::is_none")]
    call_id: Option<String>,
    #[serde(
        default,
        rename = "callerName",
        skip_serializing_if = "Option::is_none"
    )]
    caller_name: Option<String>,
    #[serde(default, rename = "roomName", skip_serializing_if = "Option::is_none")]
    room_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    invite: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

struct MemberEntry {
    peer_id_str: String,
    node_id: NodeId,
    slot: u16,
    name: String,
    muted: bool,
    join_seq: u32,
    speaking: bool,
    level: u8,
    last_seen: Instant,
    tx: Option<mpsc::Sender<ControlMsg>>,
}

struct ActiveRoomState {
    room_name: String,
    room_token: String,
    relays: Vec<String>,
    is_host: bool,
    locked: bool,
    short_call_url: String,
    rendezvous_handle: Option<RendezvousHostHandle>,
    host_id: Option<NodeId>,
    host_address: String,
    local_slot: u16,
    local_join_seq: u32,
    next_join_seq: u32,
    members_by_id: HashMap<NodeId, MemberEntry>,
    slot_to_node: HashMap<u16, NodeId>,
    host_tx: Option<mpsc::Sender<ControlMsg>>,
    member_task: Option<JoinHandle<()>>,
    heartbeat_task: Option<JoinHandle<()>>,
}

enum RingDecision {
    Accept,
    Decline(String),
}

struct PendingIncomingRing {
    snapshot: IncomingRingSnapshot,
    parsed_invite: RoomInvite,
    decision_tx: Option<oneshot::Sender<RingDecision>>,
}

struct OutgoingRingHandle {
    cancel_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

struct SharedState {
    running: bool,
    node_id: String,
    display_name: String,
    private_address: String,
    advertised_relays: Vec<String>,
    muted: bool,
    outgoing_target_name: String,
    outgoing_ring_status: String,
    room: Option<ActiveRoomState>,
    incoming_ring: Option<PendingIncomingRing>,
    outgoing_ring: Option<OutgoingRingHandle>,
    events: VecDeque<VoiceEventRecord>,
    next_event_seq: u64,
}

struct OutboundAudioFrame {
    codec: u8,
    speaking: bool,
    dtx: bool,
    level: u8,
    payload: Vec<u8>,
}

struct Stats {
    tx_packets: AtomicU64,
    rx_packets: AtomicU64,
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    forwarded_packets: AtomicU64,
    dropped_spoof: AtomicU64,
    tx_seq: AtomicU32,
}

impl Default for Stats {
    fn default() -> Self {
        Self {
            tx_packets: AtomicU64::new(0),
            rx_packets: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            forwarded_packets: AtomicU64::new(0),
            dropped_spoof: AtomicU64::new(0),
            tx_seq: AtomicU32::new(0),
        }
    }
}

struct RunningMesh {
    handle: MeshHandle,
    mux: Arc<MeshStreamMux>,
    outbound_tx: mpsc::Sender<OutboundAudioFrame>,
    tasks: Vec<JoinHandle<()>>,
}

pub struct VoiceEngine {
    config: VoiceEngineConfig,
    rt: tokio::runtime::Runtime,
    shared: Arc<Mutex<SharedState>>,
    stats: Arc<Stats>,
    audio_cb: Arc<Mutex<Option<AudioCallback>>>,
    event_cb: Arc<Mutex<Option<EventCallback>>>,
    running: Mutex<Option<RunningMesh>>,
    closed: Arc<AtomicBool>,
}

impl VoiceEngine {
    pub fn new(config: VoiceEngineConfig) -> Result<Self, String> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("ncmesh-voice")
            .build()
            .map_err(|e| format!("failed to build tokio runtime: {e}"))?;

        let display_name = sanitize_display_name(
            &config.display_name,
            config.settings.max_display_name_chars(),
        );
        let advertised_relays = {
            let cleaned = sanitize_relay_urls(
                config.relays.iter().map(String::as_str),
                config.settings.max_relays(),
            );
            if cleaned.is_empty() {
                config.settings.default_relays().to_vec()
            } else {
                cleaned
            }
        };

        let shared = Arc::new(Mutex::new(SharedState {
            running: false,
            node_id: String::new(),
            display_name,
            private_address: String::new(),
            advertised_relays,
            muted: false,
            outgoing_target_name: String::new(),
            outgoing_ring_status: String::new(),
            room: None,
            incoming_ring: None,
            outgoing_ring: None,
            events: VecDeque::with_capacity(config.settings.max_events()),
            next_event_seq: 1,
        }));

        Ok(Self {
            config,
            rt,
            shared,
            stats: Arc::new(Stats::default()),
            audio_cb: Arc::new(Mutex::new(None)),
            event_cb: Arc::new(Mutex::new(None)),
            running: Mutex::new(None),
            closed: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn set_audio_callback(&self, cb: Option<AudioCallback>) {
        if let Ok(mut guard) = self.audio_cb.lock() {
            *guard = cb;
        }
    }

    pub fn set_event_callback(&self, cb: Option<EventCallback>) {
        if let Ok(mut guard) = self.event_cb.lock() {
            *guard = cb;
        }
    }

    pub fn start(&self) -> Result<(), String> {
        let mut run_guard = self
            .running
            .lock()
            .map_err(|_| "engine lock poisoned".to_string())?;
        if run_guard.is_some() {
            return Ok(());
        }
        self.closed.store(false, Ordering::Release);

        let mut mesh_cfg = MeshServiceConfig::new(&self.config.state_dir, self.config.listen_addr);
        mesh_cfg.root_seed_dir = self.config.seed_dir.clone();
        mesh_cfg.node_name = Some(
            self.shared
                .lock()
                .map(|s| s.display_name.clone())
                .unwrap_or_else(|_| "Android".to_string()),
        );
        mesh_cfg.use_default_relays = self.config.use_default_relays;

        let mut udp_specs = Vec::new();
        let mut tcp_specs = Vec::new();
        for entry in &self.config.relays {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("wss://") {
                tcp_specs.push(normalize_relay_host_port(rest, 443));
            } else if let Some(rest) = trimmed.strip_prefix("webrtc://") {
                udp_specs.push(normalize_relay_host_port(rest, 443));
            } else {
                udp_specs.push(normalize_relay_host_port(trimmed, 443));
            }
        }
        if !udp_specs.is_empty() || !tcp_specs.is_empty() {
            mesh_cfg
                .set_relays(&udp_specs, &tcp_specs)
                .map_err(|e| format!("invalid relay config: {e}"))?;
        }

        let settings = self.config.settings.clone();
        let shared = Arc::clone(&self.shared);
        let stats = Arc::clone(&self.stats);
        let audio_cb = Arc::clone(&self.audio_cb);
        let event_cb = Arc::clone(&self.event_cb);
        let closed = Arc::clone(&self.closed);

        let running_mesh = self.rt.block_on(async move {
            let (handle, events, service_task) = MeshService::start(mesh_cfg)
                .await
                .map_err(|e| format!("MeshService::start failed: {e}"))?;
            let (mux, mux_events) = MeshStreamMux::new(handle.clone(), events);
            let mux = Arc::new(mux);

            let node_id = handle.local_node_id().to_b64url();
            let private_addr = handle
                .private_address(false)
                .await
                .map_err(|e| format!("private_address failed: {e}"))?
                .to_uri();

            {
                let mut st = shared.lock().unwrap();
                st.running = true;
                st.node_id = node_id;
                st.private_address = private_addr;
            }
            push_log(
                &shared,
                &event_cb,
                &settings,
                "info",
                "ncmesh voice engine ready",
            );

            // Listen on control port 7400 (always on for room joins/redirects)
            let control_listener = mux
                .listen(settings.control_port())
                .await
                .map_err(|e| format!("listen({}) failed: {e}", settings.control_port()))?;

            // Listen on ring port 7401 (always on for incoming 1-to-1 calls)
            let ring_listener = mux
                .listen(settings.ring_port())
                .await
                .map_err(|e| format!("listen({}) failed: {e}", settings.ring_port()))?;

            let (outbound_tx, outbound_rx) =
                mpsc::channel::<OutboundAudioFrame>(settings.max_outbound_audio_queue());

            let t_events = tokio::spawn(run_mesh_event_loop(
                mux_events,
                handle.clone(),
                Arc::clone(&shared),
                Arc::clone(&stats),
                Arc::clone(&audio_cb),
                Arc::clone(&event_cb),
                settings.clone(),
                Arc::clone(&closed),
            ));

            let t_outbound = tokio::spawn(run_outbound_audio_loop(
                outbound_rx,
                handle.clone(),
                Arc::clone(&shared),
                Arc::clone(&stats),
                settings.clone(),
            ));

            let t_control = tokio::spawn(run_control_accept_loop(
                control_listener,
                handle.clone(),
                Arc::clone(&shared),
                Arc::clone(&event_cb),
                settings.clone(),
                Arc::clone(&closed),
            ));

            let t_ring = tokio::spawn(run_ring_accept_loop(
                ring_listener,
                Arc::clone(&shared),
                Arc::clone(&event_cb),
                settings.clone(),
                Arc::clone(&closed),
            ));

            emit_state_changed(&event_cb);

            Ok::<RunningMesh, String>(RunningMesh {
                handle,
                mux,
                outbound_tx,
                tasks: vec![service_task, t_events, t_outbound, t_control, t_ring],
            })
        })?;

        *run_guard = Some(running_mesh);
        Ok(())
    }

    pub fn stop(&self) {
        self.closed.store(true, Ordering::Release);
        let _ = self.leave_call();
        let taken = self.running.lock().ok().and_then(|mut g| g.take());
        if let Some(rm) = taken {
            self.rt.block_on(async move {
                rm.mux.shutdown().await;
                rm.handle.shutdown().await;
                for t in rm.tasks {
                    t.abort();
                }
            });
        }
        if let Ok(mut st) = self.shared.lock() {
            st.running = false;
            if let Some(mut ring) = st.incoming_ring.take()
                && let Some(tx) = ring.decision_tx.take()
            {
                let _ = tx.send(RingDecision::Decline("closed".to_string()));
            }
            if let Some(mut out) = st.outgoing_ring.take() {
                if let Some(tx) = out.cancel_tx.take() {
                    let _ = tx.send(());
                }
                out.task.abort();
            }
            st.outgoing_ring_status.clear();
            st.outgoing_target_name.clear();
        }
        emit_state_changed(&self.event_cb);
    }

    pub fn send_audio_frame(
        &self,
        codec: u8,
        speaking: bool,
        dtx: bool,
        level: u8,
        payload: &[u8],
    ) -> bool {
        if payload.is_empty() {
            return false;
        }
        let tx = self
            .running
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|rm| rm.outbound_tx.clone()));
        let Some(tx) = tx else {
            return false;
        };
        tx.try_send(OutboundAudioFrame {
            codec,
            speaking,
            dtx,
            level,
            payload: payload.to_vec(),
        })
        .is_ok()
    }

    pub fn set_display_name(&self, raw: &str) {
        let name = sanitize_display_name(raw, self.config.settings.max_display_name_chars());
        if let Ok(mut st) = self.shared.lock() {
            st.display_name = name;
        }
        emit_state_changed(&self.event_cb);
    }

    pub fn set_muted(&self, muted: bool) {
        let mut broadcast_txs: Vec<mpsc::Sender<ControlMsg>> = Vec::new();
        let mut host_tx: Option<mpsc::Sender<ControlMsg>> = None;
        let local_peer_id;
        let is_host;
        {
            let Ok(mut st) = self.shared.lock() else {
                return;
            };
            st.muted = muted;
            local_peer_id = st.node_id.clone();
            if let Some(room) = st.room.as_ref() {
                is_host = room.is_host;
                if is_host {
                    for m in room.members_by_id.values() {
                        if let Some(tx) = m.tx.as_ref() {
                            broadcast_txs.push(tx.clone());
                        }
                    }
                } else {
                    host_tx = room.host_tx.clone();
                }
            } else {
                is_host = false;
            }
        }

        if is_host {
            for tx in broadcast_txs {
                let _ = tx.try_send(ControlMsg {
                    msg_type: "mute".to_string(),
                    peer_id: Some(local_peer_id.clone()),
                    muted: Some(muted),
                    ..ControlMsg::empty("mute")
                });
            }
        } else if let Some(tx) = host_tx {
            let _ = tx.try_send(ControlMsg {
                msg_type: "mute".to_string(),
                muted: Some(muted),
                ..ControlMsg::empty("mute")
            });
        }
        emit_state_changed(&self.event_cb);
    }

    pub fn create_room(&self, room_name: &str) -> Result<String, String> {
        let (handle, _) = self.require_running()?;
        let _ = self.leave_call();

        let room_name = sanitize_display_name(
            if room_name.trim().is_empty() {
                "Voice Room"
            } else {
                room_name
            },
            self.config.settings.max_display_name_chars(),
        );
        let token = generate_random_token(self.config.settings.room_token_bytes)?;

        let (local_addr, relays) = {
            let st = self.shared.lock().unwrap();
            (st.private_address.clone(), st.advertised_relays.clone())
        };
        let invite = encode_room_invite(
            &RoomInvite {
                room_name: room_name.clone(),
                host_address: local_addr.clone(),
                room_token: token.clone(),
                relays: relays.clone(),
            },
            &self.config.settings,
        )?;

        let hb_task = self.rt.spawn(run_host_heartbeat_loop(
            handle.clone(),
            Arc::clone(&self.shared),
            Arc::clone(&self.event_cb),
            self.config.settings.clone(),
        ));

        let (short_call_url, rendezvous_handle) = self.start_room_rendezvous(&local_addr, &relays);

        {
            let mut st = self.shared.lock().unwrap();
            st.room = Some(ActiveRoomState {
                room_name: room_name.clone(),
                room_token: token,
                relays,
                is_host: true,
                locked: false,
                short_call_url,
                rendezvous_handle,
                host_id: Some(handle.local_node_id()),
                host_address: local_addr,
                local_slot: 0,
                local_join_seq: 0,
                next_join_seq: 1,
                members_by_id: HashMap::new(),
                slot_to_node: HashMap::new(),
                host_tx: None,
                member_task: None,
                heartbeat_task: Some(hb_task),
            });
        }
        push_log(
            &self.shared,
            &self.event_cb,
            &self.config.settings,
            "info",
            &format!("Hosting room \"{room_name}\""),
        );
        emit_state_changed(&self.event_cb);
        Ok(invite)
    }

    pub fn join_room(&self, raw_invite: &str) -> Result<(), String> {
        if let Some(parsed_short) = parse_short_call_input(raw_invite, &self.config.settings) {
            let settings = self.config.settings.clone();
            let (invite, _) = self
                .rt
                .block_on(resolve_short_call_invite(&parsed_short, &settings))?;
            return self.join_parsed_invite(invite);
        }
        let invite = decode_room_invite(raw_invite, &self.config.settings)?;
        self.join_parsed_invite(invite)
    }

    /// Locks or unlocks the active hosted room. Locking immediately stops the
    /// short-link rendezvous listener and rejects new join attempts; unlocking
    /// starts a fresh short-link rendezvous with a new 256-bit secret.
    pub fn set_room_locked(&self, locked: bool) -> Result<(), String> {
        let (local_addr, relays) = {
            let mut st = self.shared.lock().unwrap();
            let private_addr = st.private_address.clone();
            let Some(room) = st.room.as_mut() else {
                return Err("not in a room".to_string());
            };
            if !room.is_host {
                return Err("only the room host can lock or unlock the room".to_string());
            }
            if room.locked == locked {
                return Ok(());
            }
            room.locked = locked;
            if locked {
                if let Some(rv) = room.rendezvous_handle.take() {
                    rv.stop();
                }
                room.short_call_url.clear();
                (String::new(), Vec::new())
            } else {
                (private_addr, room.relays.clone())
            }
        };

        if locked {
            push_log(
                &self.shared,
                &self.event_cb,
                &self.config.settings,
                "info",
                "Room locked — shared links disabled",
            );
        } else {
            let (short_url, rv_handle) = self.start_room_rendezvous(&local_addr, &relays);
            {
                let mut st = self.shared.lock().unwrap();
                if let Some(room) = st.room.as_mut()
                    && room.is_host
                    && !room.locked
                {
                    room.short_call_url = short_url;
                    room.rendezvous_handle = rv_handle;
                }
            }
            push_log(
                &self.shared,
                &self.event_cb,
                &self.config.settings,
                "info",
                "Room unlocked — fresh call link ready",
            );
        }
        emit_state_changed(&self.event_cb);
        Ok(())
    }

    fn start_room_rendezvous(
        &self,
        local_addr: &str,
        relays: &[String],
    ) -> (String, Option<RendezvousHostHandle>) {
        let Ok(secret) = generate_rendezvous_secret() else {
            return (String::new(), None);
        };
        let pin = compute_host_key_pin(local_addr);
        let shared_c = Arc::clone(&self.shared);
        let settings_c = self.config.settings.clone();
        let get_invite = Arc::new(move || -> Option<String> {
            let st = shared_c.lock().ok()?;
            let room = st.room.as_ref()?;
            if !room.is_host || room.locked {
                return None;
            }
            encode_room_invite(
                &RoomInvite {
                    room_name: room.room_name.clone(),
                    host_address: st.private_address.clone(),
                    room_token: room.room_token.clone(),
                    relays: room.relays.clone(),
                },
                &settings_c,
            )
            .ok()
        });
        match spawn_rendezvous_host(
            &self.rt,
            secret,
            pin,
            relays.to_vec(),
            get_invite,
            self.config.settings.clone(),
        ) {
            Ok(handle) => {
                let url = handle.short_url().to_string();
                (url, Some(handle))
            }
            Err(err) => {
                push_log(
                    &self.shared,
                    &self.event_cb,
                    &self.config.settings,
                    "warn",
                    &format!("short-link listener unavailable: {err}"),
                );
                (String::new(), None)
            }
        }
    }

    fn join_parsed_invite(&self, invite: RoomInvite) -> Result<(), String> {
        let (handle, mux) = self.require_running()?;
        let _ = self.leave_call();

        let settings = self.config.settings.clone();
        let shared = Arc::clone(&self.shared);
        let event_cb = Arc::clone(&self.event_cb);
        let (display_name, local_addr, muted) = {
            let st = shared.lock().unwrap();
            (
                st.display_name.clone(),
                st.private_address.clone(),
                st.muted,
            )
        };

        self.rt.block_on(async move {
            let mut current_host_addr = invite.host_address.clone();
            let mut redirect_depth = 0u8;

            loop {
                if redirect_depth > 3 {
                    return Err("too many host redirects while joining room".to_string());
                }
                let parsed_addr = MeshAddress::parse(&current_host_addr)
                    .map_err(|e| format!("invalid host address: {e}"))?;
                let host_id = handle
                    .connect_address(parsed_addr)
                    .await
                    .map_err(|e| format!("connect to host failed: {e}"))?;
                mux.wait_peer_connected(host_id, settings.connect_timeout)
                    .await
                    .map_err(|e| format!("host session timeout: {e}"))?;

                let mut stream = match mux
                    .connect_timeout(host_id, settings.control_port(), settings.connect_timeout)
                    .await
                {
                    Ok(s) => s,
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        mux.connect_timeout(
                            host_id,
                            settings.control_port(),
                            settings.connect_timeout,
                        )
                        .await
                        .map_err(|e| format!("open control stream failed: {e}"))?
                    }
                };

                let join_msg = ControlMsg {
                    msg_type: "join".to_string(),
                    name: Some(display_name.clone()),
                    muted: Some(muted),
                    token: Some(invite.room_token.clone()),
                    address: Some(local_addr.clone()),
                    ..ControlMsg::empty("join")
                };
                write_control_frame(&mut stream, &join_msg, settings.max_control_line_bytes())
                    .await
                    .map_err(|e| format!("write join failed: {e}"))?;

                let first: ControlMsg = tokio::time::timeout(
                    settings.connect_timeout,
                    read_control_frame(&mut stream, settings.max_control_line_bytes()),
                )
                .await
                .map_err(|_| "timed out waiting for room welcome".to_string())?
                .map_err(|e| format!("read welcome failed: {e}"))?
                .ok_or_else(|| "host closed stream before welcome".to_string())?;

                if first.msg_type == "redirect"
                    && let Some(next_addr) = first.host_address
                    && next_addr.starts_with("ncmesh://")
                {
                    redirect_depth += 1;
                    current_host_addr = next_addr;
                    continue;
                }
                if first.msg_type == "error" {
                    return Err(first
                        .reason
                        .unwrap_or_else(|| "rejected by room host".to_string()));
                }
                if first.msg_type != "welcome" {
                    return Err(format!("unexpected control reply: {}", first.msg_type));
                }

                let (mut reader, mut writer) = tokio::io::split(stream);
                let (host_tx, mut host_rx) = mpsc::channel::<ControlMsg>(64);
                let max_bytes = settings.max_control_line_bytes();

                let mut members_by_id = HashMap::new();
                let mut slot_to_node = HashMap::new();
                let self_id_str = handle.local_node_id().to_b64url();
                let room_name = sanitize_display_name(
                    first.room_name.as_deref().unwrap_or(&invite.room_name),
                    settings.max_display_name_chars(),
                );
                let local_slot = first.your_slot.unwrap_or(1);
                let local_join_seq = first.your_join_seq.unwrap_or(1);

                for item in first.roster.unwrap_or_default() {
                    if item.peer_id == self_id_str {
                        continue;
                    }
                    if let Ok(addr) = MeshAddress::parse(&format!("ncmesh://{}", item.peer_id)) {
                        let nid = addr.node_id;
                        slot_to_node.insert(item.slot, nid);
                        members_by_id.insert(
                            nid,
                            MemberEntry {
                                peer_id_str: item.peer_id,
                                node_id: nid,
                                slot: item.slot,
                                name: sanitize_display_name(
                                    &item.name,
                                    settings.max_display_name_chars(),
                                ),
                                muted: item.muted,
                                join_seq: item.join_seq,
                                speaking: false,
                                level: 0,
                                last_seen: Instant::now(),
                                tx: None,
                            },
                        );
                    }
                }

                let shared_loop = Arc::clone(&shared);
                let event_cb_loop = Arc::clone(&event_cb);
                let settings_loop = settings.clone();
                let host_tx_pong = host_tx.clone();
                let member_task = tokio::spawn(async move {
                    let write_task = tokio::spawn(async move {
                        while let Some(msg) = host_rx.recv().await {
                            if write_control_frame(&mut writer, &msg, max_bytes)
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        let _ = writer.shutdown().await;
                    });

                    while let Ok(Some(msg)) =
                        read_control_frame::<_, ControlMsg>(&mut reader, max_bytes).await
                    {
                        handle_member_control_msg(
                            &shared_loop,
                            &event_cb_loop,
                            &settings_loop,
                            &host_tx_pong,
                            msg,
                        );
                    }
                    write_task.abort();
                    push_log(
                        &shared_loop,
                        &event_cb_loop,
                        &settings_loop,
                        "warn",
                        "Disconnected from room host",
                    );
                    if let Ok(mut st) = shared_loop.lock()
                        && let Some(r) = st.room.as_ref()
                        && !r.is_host
                    {
                        st.room = None;
                    }
                    emit_state_changed(&event_cb_loop);
                });

                {
                    let mut st = shared.lock().unwrap();
                    st.room = Some(ActiveRoomState {
                        room_name: room_name.clone(),
                        room_token: invite.room_token,
                        relays: invite.relays,
                        is_host: false,
                        locked: false,
                        short_call_url: String::new(),
                        rendezvous_handle: None,
                        host_id: Some(host_id),
                        host_address: current_host_addr,
                        local_slot,
                        local_join_seq,
                        next_join_seq: local_join_seq.saturating_add(1),
                        members_by_id,
                        slot_to_node,
                        host_tx: Some(host_tx),
                        member_task: Some(member_task),
                        heartbeat_task: None,
                    });
                }

                push_log(
                    &shared,
                    &event_cb,
                    &settings,
                    "info",
                    &format!("Joined room \"{room_name}\""),
                );
                emit_state_changed(&event_cb);
                return Ok(());
            }
        })
    }

    /// Hosts a room and dials a peer's `ncmesh-call:?v=1...` or `ncmesh://...` address on `ring_port` (7401).
    pub fn place_call(
        &self,
        raw_call_address: &str,
        room_name_opt: Option<&str>,
    ) -> Result<String, String> {
        let target: CallAddress = decode_call_address(raw_call_address, &self.config.settings)?;
        let room_name = room_name_opt
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("Call with {}", target.display_name));

        let invite = self.create_room(&room_name)?;
        let (handle, mux) = self.require_running()?;
        let call_id = generate_random_token(self.config.settings.call_id_bytes)?;
        let caller_name = self.shared.lock().unwrap().display_name.clone();
        let settings = self.config.settings.clone();
        let shared = Arc::clone(&self.shared);
        let event_cb = Arc::clone(&self.event_cb);

        let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();

        {
            let mut st = shared.lock().unwrap();
            st.outgoing_target_name = target.display_name.clone();
            st.outgoing_ring_status = "dialing".to_string();
        }
        emit_ring_status(&event_cb, &call_id, "dialing", &target.display_name);
        emit_state_changed(&event_cb);

        let call_id_task = call_id.clone();
        let target_name = target.display_name.clone();
        let task = self.rt.spawn(async move {
            let max_bytes = settings.max_control_line_bytes();
            let parsed = match MeshAddress::parse(&target.address) {
                Ok(a) => a,
                Err(e) => {
                    finish_outgoing_ring(
                        &shared,
                        &event_cb,
                        &call_id_task,
                        "error",
                        &format!("invalid address: {e}"),
                    );
                    return;
                }
            };

            let peer_id = match handle.connect_address(parsed).await {
                Ok(id) => id,
                Err(e) => {
                    finish_outgoing_ring(
                        &shared,
                        &event_cb,
                        &call_id_task,
                        "error",
                        &format!("dial failed: {e}"),
                    );
                    return;
                }
            };

            if let Err(e) = mux.wait_peer_connected(peer_id, settings.connect_timeout).await {
                finish_outgoing_ring(
                    &shared,
                    &event_cb,
                    &call_id_task,
                    "error",
                    &format!("peer unreachable: {e}"),
                );
                return;
            }

            let mut stream = match mux
                .connect_timeout(peer_id, settings.ring_port(), settings.connect_timeout)
                .await
            {
                Ok(s) => s,
                Err(e) => {
                    finish_outgoing_ring(
                        &shared,
                        &event_cb,
                        &call_id_task,
                        "error",
                        &format!("ring stream failed: {e}"),
                    );
                    return;
                }
            };

            let offer = RingMsg {
                msg_type: "ring".to_string(),
                call_id: Some(call_id_task.clone()),
                caller_name: Some(caller_name),
                room_name: Some(room_name),
                invite: Some(invite),
                reason: None,
            };
            if let Err(e) = write_control_frame(&mut stream, &offer, max_bytes).await {
                finish_outgoing_ring(
                    &shared,
                    &event_cb,
                    &call_id_task,
                    "error",
                    &format!("send ring failed: {e}"),
                );
                return;
            }

            let deadline = tokio::time::sleep(settings.ring_timeout);
            tokio::pin!(deadline);

            loop {
                tokio::select! {
                    _ = &mut cancel_rx => {
                        let cancel_msg = RingMsg {
                            msg_type: "cancel".to_string(),
                            call_id: Some(call_id_task.clone()),
                            caller_name: None,
                            room_name: None,
                            invite: None,
                            reason: None,
                        };
                        let _ = write_control_frame(&mut stream, &cancel_msg, max_bytes).await;
                        let _ = stream.shutdown().await;
                        finish_outgoing_ring(&shared, &event_cb, &call_id_task, "cancelled", "");
                        return;
                    }
                    _ = &mut deadline => {
                        let cancel_msg = RingMsg {
                            msg_type: "cancel".to_string(),
                            call_id: Some(call_id_task.clone()),
                            caller_name: None,
                            room_name: None,
                            invite: None,
                            reason: None,
                        };
                        let _ = write_control_frame(&mut stream, &cancel_msg, max_bytes).await;
                        let _ = stream.shutdown().await;
                        finish_outgoing_ring(&shared, &event_cb, &call_id_task, "timeout", "No answer");
                        return;
                    }
                    read_res = read_control_frame::<_, RingMsg>(&mut stream, max_bytes) => {
                        match read_res {
                            Ok(Some(msg)) => {
                                match msg.msg_type.as_str() {
                                    "ringing" => {
                                        if let Ok(mut st) = shared.lock() {
                                            st.outgoing_ring_status = "ringing".to_string();
                                        }
                                        emit_ring_status(&event_cb, &call_id_task, "ringing", &target_name);
                                        emit_state_changed(&event_cb);
                                    }
                                    "accept" => {
                                        finish_outgoing_ring(&shared, &event_cb, &call_id_task, "accepted", &target_name);
                                        return;
                                    }
                                    "decline" => {
                                        let reason = msg.reason.unwrap_or_else(|| "declined".to_string());
                                        finish_outgoing_ring(&shared, &event_cb, &call_id_task, "declined", &reason);
                                        return;
                                    }
                                    _ => {}
                                }
                            }
                            Ok(None) | Err(_) => {
                                finish_outgoing_ring(&shared, &event_cb, &call_id_task, "declined", "No answer");
                                return;
                            }
                        }
                    }
                }
            }
        });

        {
            let mut st = self.shared.lock().unwrap();
            if let Some(mut prev) = st.outgoing_ring.replace(OutgoingRingHandle {
                cancel_tx: Some(cancel_tx),
                task,
            }) {
                if let Some(tx) = prev.cancel_tx.take() {
                    let _ = tx.send(());
                }
                prev.task.abort();
            }
        }
        Ok(call_id)
    }

    pub fn cancel_outgoing_ring(&self) {
        if let Ok(mut st) = self.shared.lock() {
            if let Some(mut out) = st.outgoing_ring.take()
                && let Some(tx) = out.cancel_tx.take()
            {
                let _ = tx.send(());
            }
            st.outgoing_ring_status.clear();
            st.outgoing_target_name.clear();
        }
        emit_state_changed(&self.event_cb);
    }

    pub fn accept_incoming_call(&self, call_id: &str) -> Result<(), String> {
        let parsed_invite = {
            let mut st = self.shared.lock().unwrap();
            let Some(mut ring) = st.incoming_ring.take() else {
                return Err("no active incoming call".to_string());
            };
            if ring.snapshot.call_id != call_id {
                st.incoming_ring = Some(ring);
                return Err("incoming call_id mismatch".to_string());
            }
            if let Some(tx) = ring.decision_tx.take() {
                let _ = tx.send(RingDecision::Accept);
            }
            ring.parsed_invite
        };
        emit_state_changed(&self.event_cb);
        self.join_parsed_invite(parsed_invite)
    }

    pub fn decline_incoming_call(&self, call_id: &str, reason: &str) -> bool {
        let mut declined = false;
        if let Ok(mut st) = self.shared.lock()
            && let Some(ring) = st.incoming_ring.as_ref()
            && (call_id.is_empty() || ring.snapshot.call_id == call_id)
            && let Some(mut ring) = st.incoming_ring.take()
            && let Some(tx) = ring.decision_tx.take()
        {
            let _ = tx.send(RingDecision::Decline(if reason.is_empty() {
                "declined".to_string()
            } else {
                reason.to_string()
            }));
            declined = true;
        }
        if declined {
            emit_state_changed(&self.event_cb);
        }
        declined
    }

    pub fn leave_call(&self) -> Result<(), String> {
        self.cancel_outgoing_ring();
        let taken_room = {
            let mut st = self.shared.lock().unwrap();
            st.room.take()
        };
        if let Some(mut room) = taken_room {
            if let Some(rv) = room.rendezvous_handle.take() {
                rv.stop();
            }
            if let Some(hb) = room.heartbeat_task {
                hb.abort();
            }
            if let Some(mt) = room.member_task {
                mt.abort();
            }
            if let Some(tx) = room.host_tx {
                let _ = tx.try_send(ControlMsg::empty("leave"));
            }
            // Drop all member stream senders cleanly so peers see immediate stream EOF
            // without a detached background `disconnect_peer` racing a subsequent redial.
            drop(room.members_by_id);
            push_log(
                &self.shared,
                &self.event_cb,
                &self.config.settings,
                "info",
                "Left call",
            );
            emit_state_changed(&self.event_cb);
        }
        Ok(())
    }

    pub fn status_snapshot(&self) -> VoiceStatusSnapshot {
        let st = self.shared.lock().unwrap();
        let call_card = if st.running && st.private_address.starts_with("ncmesh://") {
            encode_call_address(
                &CallAddress {
                    display_name: st.display_name.clone(),
                    address: st.private_address.clone(),
                    relays: st.advertised_relays.clone(),
                },
                &self.config.settings,
            )
            .unwrap_or_default()
        } else {
            String::new()
        };

        let (state_str, room_name, invite_token, short_call_url, is_host, locked, participants) =
            if let Some(room) = st.room.as_ref() {
                let invite = if room.is_host && !room.locked {
                    encode_room_invite(
                        &RoomInvite {
                            room_name: room.room_name.clone(),
                            host_address: st.private_address.clone(),
                            room_token: room.room_token.clone(),
                            relays: room.relays.clone(),
                        },
                        &self.config.settings,
                    )
                    .unwrap_or_default()
                } else {
                    String::new()
                };
                let short_url = if room.is_host && !room.locked {
                    room.short_call_url.clone()
                } else {
                    String::new()
                };
                let mut list = Vec::with_capacity(1 + room.members_by_id.len());
                list.push(ParticipantSnapshot {
                    peer_id: st.node_id.clone(),
                    name: st.display_name.clone(),
                    is_self: true,
                    is_host: room.is_host,
                    muted: st.muted,
                    slot: room.local_slot,
                    join_seq: room.local_join_seq,
                    speaking: false,
                    level: 0,
                });
                for m in room.members_by_id.values() {
                    list.push(ParticipantSnapshot {
                        peer_id: m.peer_id_str.clone(),
                        name: m.name.clone(),
                        is_self: false,
                        is_host: room.host_id == Some(m.node_id),
                        muted: m.muted,
                        slot: m.slot,
                        join_seq: m.join_seq,
                        speaking: m.speaking,
                        level: m.level,
                    });
                }
                list.sort_by_key(|p| p.join_seq);

                let st_label = if !st.outgoing_ring_status.is_empty()
                    && (st.outgoing_ring_status == "dialing"
                        || st.outgoing_ring_status == "ringing")
                {
                    st.outgoing_ring_status.clone()
                } else {
                    "in_call".to_string()
                };
                (
                    st_label,
                    room.room_name.clone(),
                    invite,
                    short_url,
                    room.is_host,
                    room.locked,
                    list,
                )
            } else if st.incoming_ring.is_some() {
                (
                    "ringing".to_string(),
                    String::new(),
                    String::new(),
                    String::new(),
                    false,
                    false,
                    Vec::new(),
                )
            } else if st.running {
                (
                    "ready".to_string(),
                    String::new(),
                    String::new(),
                    String::new(),
                    false,
                    false,
                    Vec::new(),
                )
            } else {
                (
                    "offline".to_string(),
                    String::new(),
                    String::new(),
                    String::new(),
                    false,
                    false,
                    Vec::new(),
                )
            };

        VoiceStatusSnapshot {
            state: state_str,
            running: st.running,
            node_id: st.node_id.clone(),
            display_name: st.display_name.clone(),
            private_address: st.private_address.clone(),
            call_card,
            room_name,
            invite_token,
            short_call_url,
            is_host,
            locked,
            muted: st.muted,
            outgoing_target_name: st.outgoing_target_name.clone(),
            outgoing_ring_status: st.outgoing_ring_status.clone(),
            incoming_ring: st.incoming_ring.as_ref().map(|r| r.snapshot.clone()),
            participants,
            tx_packets: self.stats.tx_packets.load(Ordering::Relaxed),
            rx_packets: self.stats.rx_packets.load(Ordering::Relaxed),
            tx_bytes: self.stats.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.stats.rx_bytes.load(Ordering::Relaxed),
            forwarded_packets: self.stats.forwarded_packets.load(Ordering::Relaxed),
            dropped_spoof: self.stats.dropped_spoof.load(Ordering::Relaxed),
            events: st.events.iter().cloned().collect(),
        }
    }

    fn require_running(&self) -> Result<(MeshHandle, Arc<MeshStreamMux>), String> {
        let guard = self
            .running
            .lock()
            .map_err(|_| "engine lock poisoned".to_string())?;
        let Some(rm) = guard.as_ref() else {
            return Err("voice engine is not started".to_string());
        };
        Ok((rm.handle.clone(), Arc::clone(&rm.mux)))
    }
}

impl Drop for VoiceEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

impl ControlMsg {
    fn empty(msg_type: &str) -> Self {
        Self {
            msg_type: msg_type.to_string(),
            name: None,
            muted: None,
            token: None,
            address: None,
            room_name: None,
            host_id: None,
            host_address: None,
            your_slot: None,
            your_join_seq: None,
            roster: None,
            member: None,
            peer_id: None,
            ts: None,
            reason: None,
            new_host_id: None,
            new_host_address: None,
            new_host_name: None,
        }
    }
}

// --- Background Loops ---

async fn run_outbound_audio_loop(
    mut rx: mpsc::Receiver<OutboundAudioFrame>,
    handle: MeshHandle,
    shared: Arc<Mutex<SharedState>>,
    stats: Arc<Stats>,
    settings: VoiceCoreSettings,
) {
    while let Some(frame) = rx.recv().await {
        let (muted, local_slot, targets): (bool, u16, Vec<NodeId>) = {
            let Ok(st) = shared.lock() else {
                continue;
            };
            if st.muted {
                continue;
            }
            let Some(room) = st.room.as_ref() else {
                continue;
            };
            let dsts = if room.is_host {
                room.members_by_id.keys().copied().collect()
            } else if let Some(hid) = room.host_id {
                vec![hid]
            } else {
                Vec::new()
            };
            (st.muted, room.local_slot, dsts)
        };
        if muted || targets.is_empty() {
            continue;
        }
        let seq = stats.tx_seq.fetch_add(1, Ordering::Relaxed);
        let Ok(pkt) = encode_media_packet(
            frame.codec,
            frame.speaking,
            frame.dtx,
            local_slot,
            seq,
            frame.level,
            &frame.payload,
        ) else {
            continue;
        };
        if pkt.len() > settings.max_media_packet_bytes() {
            continue;
        }
        let pkt_len = pkt.len() as u64;
        for dst in targets {
            stats.tx_packets.fetch_add(1, Ordering::Relaxed);
            stats.tx_bytes.fetch_add(pkt_len, Ordering::Relaxed);
            let _ = handle.send_message(dst, pkt.clone()).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_mesh_event_loop(
    mut events: mpsc::Receiver<MeshEvent>,
    handle: MeshHandle,
    shared: Arc<Mutex<SharedState>>,
    stats: Arc<Stats>,
    audio_cb: Arc<Mutex<Option<AudioCallback>>>,
    event_cb: Arc<Mutex<Option<EventCallback>>>,
    settings: VoiceCoreSettings,
    closed: Arc<AtomicBool>,
) {
    while let Some(ev) = events.recv().await {
        if closed.load(Ordering::Acquire) {
            break;
        }
        match ev {
            MeshEvent::MessageReceived {
                peer_id, payload, ..
            } => {
                let Some(pkt) = parse_media_packet(&payload, settings.max_media_packet_bytes())
                else {
                    continue;
                };
                stats.rx_packets.fetch_add(1, Ordering::Relaxed);
                stats
                    .rx_bytes
                    .fetch_add(payload.len() as u64, Ordering::Relaxed);

                let mut forward_targets: Vec<NodeId> = Vec::new();
                let source_peer_str: Option<String>;

                {
                    let Ok(mut st) = shared.lock() else {
                        continue;
                    };
                    let Some(room) = st.room.as_mut() else {
                        continue;
                    };
                    if room.is_host {
                        let Some(sender) = room.members_by_id.get_mut(&peer_id) else {
                            stats.dropped_spoof.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };
                        if sender.slot != pkt.sender_slot {
                            stats.dropped_spoof.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        sender.last_seen = Instant::now();
                        sender.speaking = pkt.speaking;
                        sender.level = pkt.level;
                        source_peer_str = Some(sender.peer_id_str.clone());
                        for &other_id in room.members_by_id.keys() {
                            if other_id != peer_id {
                                forward_targets.push(other_id);
                            }
                        }
                    } else {
                        if room.host_id != Some(peer_id) {
                            stats.dropped_spoof.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        if let Some(&src_node) = room.slot_to_node.get(&pkt.sender_slot)
                            && let Some(member) = room.members_by_id.get_mut(&src_node)
                        {
                            member.speaking = pkt.speaking;
                            member.level = pkt.level;
                            source_peer_str = Some(member.peer_id_str.clone());
                        } else {
                            source_peer_str = Some(peer_id.to_b64url());
                        }
                    }
                }

                for dst in forward_targets {
                    stats.forwarded_packets.fetch_add(1, Ordering::Relaxed);
                    let _ = handle.send_message(dst, payload.clone()).await;
                }

                if let Some(src_str) = source_peer_str
                    && let Ok(cb_guard) = audio_cb.lock()
                    && let Some(cb) = cb_guard.as_ref()
                {
                    let mut flags = (pkt.codec & 0x03) << 2;
                    if pkt.speaking {
                        flags |= FLAG_SPEAKING;
                    }
                    if pkt.dtx {
                        flags |= FLAG_DTX;
                    }
                    cb(&src_str, pkt.codec, flags, pkt.seq, pkt.level, pkt.payload);
                }
            }
            MeshEvent::PeerClosed { peer_id, .. } => {
                remove_peer_on_disconnect(&shared, &event_cb, &settings, peer_id);
            }
            _ => {}
        }
    }
}

async fn run_control_accept_loop(
    mut listener: ncmesh::stream::MeshStreamListener,
    handle: MeshHandle,
    shared: Arc<Mutex<SharedState>>,
    event_cb: Arc<Mutex<Option<EventCallback>>>,
    settings: VoiceCoreSettings,
    closed: Arc<AtomicBool>,
) {
    while let Some((peer_id, stream)) = listener.accept().await {
        if closed.load(Ordering::Acquire) {
            break;
        }
        let handle_c = handle.clone();
        let shared_c = Arc::clone(&shared);
        let event_cb_c = Arc::clone(&event_cb);
        let settings_c = settings.clone();
        tokio::spawn(async move {
            handle_incoming_control_stream(
                peer_id, stream, handle_c, shared_c, event_cb_c, settings_c,
            )
            .await;
        });
    }
}

async fn handle_incoming_control_stream(
    peer_id: NodeId,
    stream: MeshStream,
    handle: MeshHandle,
    shared: Arc<Mutex<SharedState>>,
    event_cb: Arc<Mutex<Option<EventCallback>>>,
    settings: VoiceCoreSettings,
) {
    let max_bytes = settings.max_control_line_bytes();
    let (mut reader, mut writer) = tokio::io::split(stream);

    let first = match read_control_frame::<_, ControlMsg>(&mut reader, max_bytes).await {
        Ok(Some(msg)) => msg,
        _ => return,
    };

    if first.msg_type != "join" {
        let _ = write_error(&mut writer, "expected join first", max_bytes).await;
        return;
    }

    let (tx, mut rx) = mpsc::channel::<ControlMsg>(64);
    let peer_id_str = peer_id.to_b64url();

    enum JoinCheck {
        Accepted {
            welcome: Box<ControlMsg>,
            broadcast_join: Box<ControlMsg>,
            other_txs: Vec<mpsc::Sender<ControlMsg>>,
            member_name: String,
            total_count: usize,
        },
        Redirect(String),
        Reject(&'static str),
    }

    let decision = {
        let mut st = shared.lock().unwrap();
        let self_id_str = st.node_id.clone();
        let self_name = st.display_name.clone();
        let self_muted = st.muted;
        let self_addr = st.private_address.clone();

        if let Some(room) = st.room.as_mut() {
            // Check token & role
            let req_token = first.token.as_deref().unwrap_or("");
            if !timing_safe_eq(req_token, &room.room_token) {
                JoinCheck::Reject("invalid room token")
            } else if !room.is_host {
                if room.host_address.starts_with("ncmesh://") {
                    JoinCheck::Redirect(room.host_address.clone())
                } else {
                    JoinCheck::Reject("host temporarily unavailable")
                }
            } else if room.locked && !room.members_by_id.contains_key(&peer_id) {
                JoinCheck::Reject("room is locked")
            } else if 1 + room.members_by_id.len() >= settings.max_participants()
                && !room.members_by_id.contains_key(&peer_id)
            {
                JoinCheck::Reject("room is full")
            } else {
                let addr = first.address.unwrap_or_default();
                if !addr.starts_with("ncmesh://") {
                    JoinCheck::Reject("invalid failover address")
                } else {
                    let join_seq = if let Some(existing) = room.members_by_id.get(&peer_id) {
                        existing.join_seq
                    } else {
                        let s = room.next_join_seq;
                        room.next_join_seq = room.next_join_seq.saturating_add(1);
                        s
                    };
                    let slot = (join_seq & 0xffff) as u16;
                    let member_name = sanitize_display_name(
                        first.name.as_deref().unwrap_or("Guest"),
                        settings.max_display_name_chars(),
                    );
                    let muted = first.muted.unwrap_or(false);

                    room.slot_to_node.insert(slot, peer_id);
                    room.members_by_id.insert(
                        peer_id,
                        MemberEntry {
                            peer_id_str: peer_id_str.clone(),
                            node_id: peer_id,
                            slot,
                            name: member_name.clone(),
                            muted,
                            join_seq,
                            speaking: false,
                            level: 0,
                            last_seen: Instant::now(),
                            tx: Some(tx.clone()),
                        },
                    );

                    let mut roster = Vec::with_capacity(1 + room.members_by_id.len());
                    roster.push(WireRosterItem {
                        peer_id: self_id_str,
                        slot: room.local_slot,
                        name: self_name,
                        muted: self_muted,
                        join_seq: room.local_join_seq,
                        address: Some(self_addr),
                    });
                    for m in room.members_by_id.values() {
                        roster.push(WireRosterItem {
                            peer_id: m.peer_id_str.clone(),
                            slot: m.slot,
                            name: m.name.clone(),
                            muted: m.muted,
                            join_seq: m.join_seq,
                            address: None,
                        });
                    }

                    let welcome = ControlMsg {
                        msg_type: "welcome".to_string(),
                        room_name: Some(room.room_name.clone()),
                        host_id: Some(handle.local_node_id().to_b64url()),
                        your_slot: Some(slot),
                        your_join_seq: Some(join_seq),
                        roster: Some(roster),
                        ..ControlMsg::empty("welcome")
                    };

                    let broadcast_join = ControlMsg {
                        msg_type: "member_join".to_string(),
                        member: Some(WireRosterItem {
                            peer_id: peer_id_str.clone(),
                            slot,
                            name: member_name.clone(),
                            muted,
                            join_seq,
                            address: None,
                        }),
                        ..ControlMsg::empty("member_join")
                    };

                    let other_txs = room
                        .members_by_id
                        .iter()
                        .filter(|&(&id, _)| id != peer_id)
                        .filter_map(|(_, m)| m.tx.clone())
                        .collect();

                    JoinCheck::Accepted {
                        welcome: Box::new(welcome),
                        broadcast_join: Box::new(broadcast_join),
                        other_txs,
                        member_name,
                        total_count: 1 + room.members_by_id.len(),
                    }
                }
            }
        } else {
            JoinCheck::Reject("no active room")
        }
    };

    match decision {
        JoinCheck::Reject(reason) => {
            let _ = write_error(&mut writer, reason, max_bytes).await;
            return;
        }
        JoinCheck::Redirect(addr) => {
            let msg = ControlMsg {
                msg_type: "redirect".to_string(),
                host_address: Some(addr),
                ..ControlMsg::empty("redirect")
            };
            let _ = write_control_frame(&mut writer, &msg, max_bytes).await;
            return;
        }
        JoinCheck::Accepted {
            welcome,
            broadcast_join,
            other_txs,
            member_name,
            total_count,
        } => {
            if write_control_frame(&mut writer, &welcome, max_bytes)
                .await
                .is_err()
            {
                remove_peer_on_disconnect(&shared, &event_cb, &settings, peer_id);
                return;
            }
            for other in other_txs {
                let _ = other.try_send(ControlMsg {
                    msg_type: broadcast_join.msg_type.clone(),
                    member: broadcast_join.member.clone(),
                    ..ControlMsg::empty("member_join")
                });
            }
            push_log(
                &shared,
                &event_cb,
                &settings,
                "info",
                &format!("{member_name} joined ({total_count} in call)"),
            );
            emit_state_changed(&event_cb);
        }
    }

    let write_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if write_control_frame(&mut writer, &msg, max_bytes)
                .await
                .is_err()
            {
                break;
            }
        }
        let _ = writer.shutdown().await;
    });

    while let Ok(Some(msg)) = read_control_frame::<_, ControlMsg>(&mut reader, max_bytes).await {
        let should_break =
            handle_host_member_msg(&shared, &event_cb, &settings, peer_id, &peer_id_str, msg);
        if should_break {
            break;
        }
    }

    write_task.abort();
    remove_peer_on_disconnect(&shared, &event_cb, &settings, peer_id);
}

async fn write_error(writer: &mut WriteHalf<MeshStream>, reason: &str, max_bytes: usize) {
    let msg = ControlMsg {
        msg_type: "error".to_string(),
        reason: Some(reason.to_string()),
        ..ControlMsg::empty("error")
    };
    let _ = write_control_frame(writer, &msg, max_bytes).await;
    let _ = writer.shutdown().await;
}

fn handle_host_member_msg(
    shared: &Arc<Mutex<SharedState>>,
    event_cb: &Arc<Mutex<Option<EventCallback>>>,
    settings: &VoiceCoreSettings,
    peer_id: NodeId,
    peer_id_str: &str,
    msg: ControlMsg,
) -> bool {
    let mut mute_broadcasts: Vec<mpsc::Sender<ControlMsg>> = Vec::new();
    let mut muted_val = false;
    let mut should_leave = false;

    {
        let Ok(mut st) = shared.lock() else {
            return true;
        };
        let Some(room) = st.room.as_mut() else {
            return true;
        };
        let Some(member) = room.members_by_id.get_mut(&peer_id) else {
            return true;
        };
        member.last_seen = Instant::now();
        match msg.msg_type.as_str() {
            "pong" => {}
            "mute" => {
                muted_val = msg.muted.unwrap_or(false);
                member.muted = muted_val;
                if muted_val {
                    member.speaking = false;
                    member.level = 0;
                }
                for (&other_id, other) in &room.members_by_id {
                    if other_id != peer_id
                        && let Some(tx) = other.tx.as_ref()
                    {
                        mute_broadcasts.push(tx.clone());
                    }
                }
            }
            "leave" => {
                should_leave = true;
            }
            _ => {}
        }
    }

    if !mute_broadcasts.is_empty() {
        for tx in mute_broadcasts {
            let _ = tx.try_send(ControlMsg {
                msg_type: "mute".to_string(),
                peer_id: Some(peer_id_str.to_string()),
                muted: Some(muted_val),
                ..ControlMsg::empty("mute")
            });
        }
        emit_state_changed(event_cb);
    }
    if should_leave {
        remove_peer_on_disconnect(shared, event_cb, settings, peer_id);
        return true;
    }
    false
}

fn handle_member_control_msg(
    shared: &Arc<Mutex<SharedState>>,
    event_cb: &Arc<Mutex<Option<EventCallback>>>,
    settings: &VoiceCoreSettings,
    host_tx: &mpsc::Sender<ControlMsg>,
    msg: ControlMsg,
) {
    match msg.msg_type.as_str() {
        "ping" => {
            let _ = host_tx.try_send(ControlMsg {
                msg_type: "pong".to_string(),
                ts: msg.ts,
                ..ControlMsg::empty("pong")
            });
        }
        "member_join" => {
            if let Some(item) = msg.member {
                let mut joined_name = None;
                if let Ok(mut st) = shared.lock()
                    && item.peer_id != st.node_id
                    && let Ok(addr) = MeshAddress::parse(&format!("ncmesh://{}", item.peer_id))
                    && let Some(room) = st.room.as_mut()
                {
                    let name = sanitize_display_name(&item.name, settings.max_display_name_chars());
                    joined_name = Some(name.clone());
                    room.slot_to_node.insert(item.slot, addr.node_id);
                    room.members_by_id.insert(
                        addr.node_id,
                        MemberEntry {
                            peer_id_str: item.peer_id,
                            node_id: addr.node_id,
                            slot: item.slot,
                            name,
                            muted: item.muted,
                            join_seq: item.join_seq,
                            speaking: false,
                            level: 0,
                            last_seen: Instant::now(),
                            tx: None,
                        },
                    );
                }
                if let Some(name) = joined_name {
                    push_log(
                        shared,
                        event_cb,
                        settings,
                        "info",
                        &format!("{name} joined"),
                    );
                    emit_state_changed(event_cb);
                }
            }
        }
        "member_leave" => {
            if let Some(pid_str) = msg.peer_id
                && let Ok(addr) = MeshAddress::parse(&format!("ncmesh://{pid_str}"))
            {
                let mut left_name = None;
                if let Ok(mut st) = shared.lock()
                    && let Some(room) = st.room.as_mut()
                    && let Some(gone) = room.members_by_id.remove(&addr.node_id)
                {
                    room.slot_to_node.remove(&gone.slot);
                    left_name = Some(gone.name);
                }
                if let Some(name) = left_name {
                    emit_peer_left(event_cb, &pid_str);
                    push_log(shared, event_cb, settings, "info", &format!("{name} left"));
                    emit_state_changed(event_cb);
                }
            }
        }
        "mute" => {
            if let Some(pid_str) = msg.peer_id
                && let Ok(addr) = MeshAddress::parse(&format!("ncmesh://{pid_str}"))
                && let Ok(mut st) = shared.lock()
                && let Some(room) = st.room.as_mut()
                && let Some(m) = room.members_by_id.get_mut(&addr.node_id)
            {
                m.muted = msg.muted.unwrap_or(false);
                if m.muted {
                    m.speaking = false;
                    m.level = 0;
                }
                emit_state_changed(event_cb);
            }
        }
        _ => {}
    }
}

fn remove_peer_on_disconnect(
    shared: &Arc<Mutex<SharedState>>,
    event_cb: &Arc<Mutex<Option<EventCallback>>>,
    settings: &VoiceCoreSettings,
    peer_id: NodeId,
) {
    let mut left_info: Option<(String, String, Vec<mpsc::Sender<ControlMsg>>)> = None;
    {
        let Ok(mut st) = shared.lock() else {
            return;
        };
        let Some(room) = st.room.as_mut() else {
            return;
        };
        if room.is_host {
            if let Some(gone) = room.members_by_id.remove(&peer_id) {
                room.slot_to_node.remove(&gone.slot);
                let others = room
                    .members_by_id
                    .values()
                    .filter_map(|m| m.tx.clone())
                    .collect();
                left_info = Some((gone.peer_id_str, gone.name, others));
            }
        } else if room.host_id == Some(peer_id) {
            st.room = None;
            left_info = Some((peer_id.to_b64url(), "Host".to_string(), Vec::new()));
        }
    }

    if let Some((pid_str, name, others)) = left_info {
        for tx in others {
            let _ = tx.try_send(ControlMsg {
                msg_type: "member_leave".to_string(),
                peer_id: Some(pid_str.clone()),
                ..ControlMsg::empty("member_leave")
            });
        }
        emit_peer_left(event_cb, &pid_str);
        push_log(shared, event_cb, settings, "info", &format!("{name} left"));
        emit_state_changed(event_cb);
    }
}

async fn run_host_heartbeat_loop(
    handle: MeshHandle,
    shared: Arc<Mutex<SharedState>>,
    event_cb: Arc<Mutex<Option<EventCallback>>>,
    settings: VoiceCoreSettings,
) {
    let mut interval = tokio::time::interval(settings.heartbeat_interval);
    loop {
        interval.tick().await;
        let now = Instant::now();
        let mut stale = Vec::new();
        let mut pings = Vec::new();
        {
            let Ok(st) = shared.lock() else {
                break;
            };
            let Some(room) = st.room.as_ref() else {
                break;
            };
            if !room.is_host {
                break;
            }
            for (&pid, m) in &room.members_by_id {
                if now.duration_since(m.last_seen) > settings.member_timeout {
                    stale.push(pid);
                } else if let Some(tx) = m.tx.as_ref() {
                    pings.push(tx.clone());
                }
            }
        }
        for tx in pings {
            let _ = tx.try_send(ControlMsg {
                msg_type: "ping".to_string(),
                ts: Some(0),
                ..ControlMsg::empty("ping")
            });
        }
        for pid in stale {
            let _ = handle.disconnect_peer(pid, 0).await;
            remove_peer_on_disconnect(&shared, &event_cb, &settings, pid);
        }
    }
}

async fn run_ring_accept_loop(
    mut listener: ncmesh::stream::MeshStreamListener,
    shared: Arc<Mutex<SharedState>>,
    event_cb: Arc<Mutex<Option<EventCallback>>>,
    settings: VoiceCoreSettings,
    closed: Arc<AtomicBool>,
) {
    while let Some((peer_id, stream)) = listener.accept().await {
        if closed.load(Ordering::Acquire) {
            break;
        }
        let shared_c = Arc::clone(&shared);
        let event_cb_c = Arc::clone(&event_cb);
        let settings_c = settings.clone();
        tokio::spawn(async move {
            handle_incoming_ring_stream(peer_id, stream, shared_c, event_cb_c, settings_c).await;
        });
    }
}

async fn handle_incoming_ring_stream(
    peer_id: NodeId,
    mut stream: MeshStream,
    shared: Arc<Mutex<SharedState>>,
    event_cb: Arc<Mutex<Option<EventCallback>>>,
    settings: VoiceCoreSettings,
) {
    let max_bytes = settings.max_control_line_bytes();
    let offer = match read_control_frame::<_, RingMsg>(&mut stream, max_bytes).await {
        Ok(Some(msg)) => msg,
        _ => return,
    };

    if offer.msg_type != "ring" {
        let _ = write_control_frame(
            &mut stream,
            &RingMsg {
                msg_type: "decline".to_string(),
                call_id: offer.call_id,
                caller_name: None,
                room_name: None,
                invite: None,
                reason: Some("expected ring".to_string()),
            },
            max_bytes,
        )
        .await;
        return;
    }

    let call_id = offer
        .call_id
        .filter(|s| s.len() >= 4 && s.len() <= 64)
        .unwrap_or_else(|| {
            generate_random_token(settings.call_id_bytes).unwrap_or_else(|_| "call0001".to_string())
        });

    let raw_invite = offer.invite.unwrap_or_default();
    let parsed_invite = match decode_room_invite(&raw_invite, &settings) {
        Ok(inv) => inv,
        Err(_) => {
            let _ = write_control_frame(
                &mut stream,
                &RingMsg {
                    msg_type: "decline".to_string(),
                    call_id: Some(call_id),
                    caller_name: None,
                    room_name: None,
                    invite: None,
                    reason: Some("invalid invite".to_string()),
                },
                max_bytes,
            )
            .await;
            return;
        }
    };

    let caller_name = sanitize_display_name(
        offer.caller_name.as_deref().unwrap_or("Caller"),
        settings.max_display_name_chars(),
    );
    let room_name = sanitize_display_name(
        offer
            .room_name
            .as_deref()
            .unwrap_or(&parsed_invite.room_name),
        settings.max_display_name_chars(),
    );

    let (decision_tx, mut decision_rx) = oneshot::channel::<RingDecision>();
    let snapshot = IncomingRingSnapshot {
        call_id: call_id.clone(),
        caller_peer_id: peer_id.to_b64url(),
        caller_name: caller_name.clone(),
        room_name: room_name.clone(),
        raw_invite,
    };

    let busy = {
        let mut st = shared.lock().unwrap();
        if st.room.is_some() || st.incoming_ring.is_some() {
            true
        } else {
            st.incoming_ring = Some(PendingIncomingRing {
                snapshot: snapshot.clone(),
                parsed_invite,
                decision_tx: Some(decision_tx),
            });
            false
        }
    };

    if busy {
        let _ = write_control_frame(
            &mut stream,
            &RingMsg {
                msg_type: "decline".to_string(),
                call_id: Some(call_id),
                caller_name: None,
                room_name: None,
                invite: None,
                reason: Some("busy".to_string()),
            },
            max_bytes,
        )
        .await;
        return;
    }

    let _ = write_control_frame(
        &mut stream,
        &RingMsg {
            msg_type: "ringing".to_string(),
            call_id: Some(call_id.clone()),
            caller_name: None,
            room_name: None,
            invite: None,
            reason: None,
        },
        max_bytes,
    )
    .await;

    emit_incoming_call(&event_cb, &snapshot);
    push_log(
        &shared,
        &event_cb,
        &settings,
        "info",
        &format!("Incoming call from {caller_name}"),
    );
    emit_state_changed(&event_cb);

    let deadline = tokio::time::sleep(settings.ring_timeout);
    tokio::pin!(deadline);

    tokio::select! {
        decision = &mut decision_rx => {
            match decision {
                Ok(RingDecision::Accept) => {
                    let _ = write_control_frame(
                        &mut stream,
                        &RingMsg {
                            msg_type: "accept".to_string(),
                            call_id: Some(call_id.clone()),
                            caller_name: None,
                            room_name: None,
                            invite: None,
                            reason: None,
                        },
                        max_bytes,
                    ).await;
                }
                Ok(RingDecision::Decline(reason)) => {
                    let _ = write_control_frame(
                        &mut stream,
                        &RingMsg {
                            msg_type: "decline".to_string(),
                            call_id: Some(call_id.clone()),
                            caller_name: None,
                            room_name: None,
                            invite: None,
                            reason: Some(reason),
                        },
                        max_bytes,
                    ).await;
                }
                Err(_) => {}
            }
        }
        _ = &mut deadline => {
            clear_incoming_ring_if_matches(&shared, &call_id);
            let _ = write_control_frame(
                &mut stream,
                &RingMsg {
                    msg_type: "decline".to_string(),
                    call_id: Some(call_id.clone()),
                    caller_name: None,
                    room_name: None,
                    invite: None,
                    reason: Some("timeout".to_string()),
                },
                max_bytes,
            ).await;
            emit_call_cancelled(&event_cb, &call_id, "timeout");
            emit_state_changed(&event_cb);
        }
        read_res = read_control_frame::<_, RingMsg>(&mut stream, max_bytes) => {
            clear_incoming_ring_if_matches(&shared, &call_id);
            let reason = match read_res {
                Ok(Some(m)) if m.msg_type == "cancel" => "cancelled",
                _ => "disconnected",
            };
            emit_call_cancelled(&event_cb, &call_id, reason);
            emit_state_changed(&event_cb);
        }
    }
    let _ = stream.shutdown().await;
}

fn clear_incoming_ring_if_matches(shared: &Arc<Mutex<SharedState>>, call_id: &str) {
    if let Ok(mut st) = shared.lock()
        && st
            .incoming_ring
            .as_ref()
            .is_some_and(|r| r.snapshot.call_id == call_id)
    {
        st.incoming_ring = None;
    }
}

fn finish_outgoing_ring(
    shared: &Arc<Mutex<SharedState>>,
    event_cb: &Arc<Mutex<Option<EventCallback>>>,
    call_id: &str,
    status: &str,
    detail: &str,
) {
    if let Ok(mut st) = shared.lock() {
        st.outgoing_ring = None;
        st.outgoing_ring_status = status.to_string();
        if status == "accepted" || status == "cancelled" {
            st.outgoing_ring_status.clear();
            st.outgoing_target_name.clear();
        }
    }
    emit_ring_status(event_cb, call_id, status, detail);
    emit_state_changed(event_cb);
}

fn push_log(
    shared: &Arc<Mutex<SharedState>>,
    event_cb: &Arc<Mutex<Option<EventCallback>>>,
    settings: &VoiceCoreSettings,
    level: &str,
    message: &str,
) {
    let seq = if let Ok(mut st) = shared.lock() {
        let seq = st.next_event_seq;
        st.next_event_seq = st.next_event_seq.saturating_add(1);
        while st.events.len() >= settings.max_events() {
            st.events.pop_front();
        }
        st.events.push_back(VoiceEventRecord {
            seq,
            level: level.to_string(),
            message: message.to_string(),
        });
        seq
    } else {
        0
    };
    let payload = serde_json::json!({
        "type": "log",
        "seq": seq,
        "level": level,
        "message": message,
    });
    emit_event_json(event_cb, &payload);
}

fn emit_incoming_call(
    event_cb: &Arc<Mutex<Option<EventCallback>>>,
    snapshot: &IncomingRingSnapshot,
) {
    let payload = serde_json::json!({
        "type": "incoming_call",
        "call_id": snapshot.call_id,
        "caller_peer_id": snapshot.caller_peer_id,
        "caller_name": snapshot.caller_name,
        "room_name": snapshot.room_name,
        "raw_invite": snapshot.raw_invite,
    });
    emit_event_json(event_cb, &payload);
}

fn emit_call_cancelled(event_cb: &Arc<Mutex<Option<EventCallback>>>, call_id: &str, reason: &str) {
    let payload = serde_json::json!({
        "type": "call_cancelled",
        "call_id": call_id,
        "reason": reason,
    });
    emit_event_json(event_cb, &payload);
}

fn emit_ring_status(
    event_cb: &Arc<Mutex<Option<EventCallback>>>,
    call_id: &str,
    status: &str,
    detail: &str,
) {
    let payload = serde_json::json!({
        "type": "outgoing_ring_status",
        "call_id": call_id,
        "status": status,
        "detail": detail,
    });
    emit_event_json(event_cb, &payload);
}

fn emit_peer_left(event_cb: &Arc<Mutex<Option<EventCallback>>>, peer_id: &str) {
    let payload = serde_json::json!({
        "type": "peer_left",
        "peer_id": peer_id,
    });
    emit_event_json(event_cb, &payload);
}

fn emit_state_changed(event_cb: &Arc<Mutex<Option<EventCallback>>>) {
    let payload = serde_json::json!({ "type": "state_changed" });
    emit_event_json(event_cb, &payload);
}

fn emit_event_json(event_cb: &Arc<Mutex<Option<EventCallback>>>, payload: &serde_json::Value) {
    if let Ok(guard) = event_cb.lock()
        && let Some(cb) = guard.as_ref()
    {
        let text = payload.to_string();
        cb(&text);
    }
}

fn normalize_relay_host_port(raw: &str, default_port: u16) -> String {
    let authority = raw.trim().split('/').next().unwrap_or("").trim();
    if authority.is_empty() {
        return String::new();
    }
    if authority.starts_with('[') {
        if authority.contains("]:") {
            return authority.to_string();
        }
        return format!("{authority}:{default_port}");
    }
    if authority
        .rsplit_once(':')
        .is_some_and(|(_, port)| !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()))
    {
        return authority.to_string();
    }
    format!("{authority}:{default_port}")
}

#[cfg(test)]
mod tests {
    use super::normalize_relay_host_port;

    #[test]
    fn normalizes_browser_relay_authorities_with_default_port() {
        assert_eq!(
            normalize_relay_host_port("mesh.normacore.dev", 443),
            "mesh.normacore.dev:443"
        );
        assert_eq!(
            normalize_relay_host_port("mesh.normacore.dev/ws", 443),
            "mesh.normacore.dev:443"
        );
        assert_eq!(
            normalize_relay_host_port("127.0.0.1:47620", 443),
            "127.0.0.1:47620"
        );
        assert_eq!(normalize_relay_host_port("[::1]:443", 443), "[::1]:443");
        assert_eq!(
            normalize_relay_host_port("[2001:db8::1]", 443),
            "[2001:db8::1]:443"
        );
    }
}
