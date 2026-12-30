#![allow(non_camel_case_types)]

pub const MESH_OK: i32 = 0;
pub const MESH_REJECT: i32 = 1;

pub const MESH_UDP_CAP: usize = 1200;
pub const MESH_CHUNK: usize = 1024;
pub const MESH_MAX_FRAGMENTS: usize = 8;

pub const MESH_NONCE_SIZE: usize = 32;
pub const MESH_HASH_SIZE: usize = 48;
pub const MESH_SID_SIZE: usize = 48;
pub const MESH_ID_SIZE: usize = 48;
pub const MESH_ROOT_SIZE: usize = 48;
pub const MESH_KEY_SIZE: usize = 32;
pub const MESH_GENERATION_SIZE: usize = 8;
pub const MESH_AEAD_NONCE_SIZE: usize = 12;
pub const MESH_AEAD_TAG_SIZE: usize = 16;
pub const MESH_BOOT_ID_SIZE: usize = 32;
pub const MESH_PK_SIZE: usize = 1952;
pub const MESH_SIG_SIZE: usize = 3309;
pub const MESH_SEED_SIZE: usize = 32;
pub const MESH_KEM_EK_SIZE: usize = 1184;
pub const MESH_KEM_DK_SIZE: usize = 2400;
pub const MESH_KEM_CT_SIZE: usize = 1088;
pub const MESH_KEM_SS_SIZE: usize = 32;

pub const MESH_RECORD_OVERHEAD: usize = 85;
pub const MESH_RECORD_MAX_PLAINTEXT: usize = 1115;
pub const MESH_DATA_HEADER_SIZE: usize = 19;
pub const MESH_SESSION_RECORDS: u64 = 16_777_216;
pub const MESH_REPLAY_WIDTH: usize = 1024;

pub const MESH_M1_SIZE: usize = 3562;
pub const MESH_M2_SIZE: usize = 4537;
pub const MESH_M3_SIZE: usize = 3425;
pub const MESH_M4_SIZE: usize = 112;
pub const MESH_TRANSCRIPT_SIZE: usize = 11432;

pub const MESH_PATH_MAX_SIZE: usize = 168;
pub const MESH_RELAY_LABEL_MAX: usize = 64;
pub const MESH_NO_SLOT: u8 = 3;
pub const MESH_NO_LINK: u32 = 0xffff_ffff;
pub const MESH_NO_ENTRY: u32 = 0xffff_ffff;

pub const MESH_KIND_PROBE: u8 = 1;

pub const MESH_LINK_NONE: u8 = 0;
pub const MESH_LINK_DATA: u8 = 1;
pub const MESH_LINK_CONNECTED: u8 = 2;
pub const MESH_LINK_FLOOR: u8 = 3;
pub const MESH_LINK_MIGRATED: u8 = 4;
pub const MESH_LINK_CLOSED: u8 = 5;

pub const MESH_LINK_PHASE_IDLE: u8 = 0;
pub const MESH_LINK_PHASE_PROBING: u8 = 1;
pub const MESH_DEFAULT_COOKIE_CAP: u32 = 4096;
pub const MESH_DEFAULT_COOKIE_PER_MS: u32 = 50;

pub const MESH_RELAY_KIND_HELLO: u8 = 1;
pub const MESH_RELAY_KIND_CHALLENGE: u8 = 2;
pub const MESH_RELAY_KIND_BIND: u8 = 3;
pub const MESH_RELAY_KIND_PEERS: u8 = 4;
pub const MESH_RELAY_KIND_FORWARD: u8 = 5;
pub const MESH_RELAY_KIND_TRUNK_FORWARD: u8 = 6;

pub const MESH_RELAY_CIRCUIT_SIZE: usize = 16;
pub const MESH_RELAY_TOKEN_SIZE: usize = 16;
pub const MESH_RELAY_NONCE_SIZE: usize = 16;
pub const MESH_RELAY_HELLO_SIZE: usize = 131;
pub const MESH_RELAY_BIND_SIZE: usize = 181;
pub const MESH_RELAY_BIND_REPORT_SIZE: usize = 183;
pub const MESH_RELAY_BIND_TOKEN_SIZE: usize = 199;
pub const MESH_RELAY_BIND_MAX_SIZE: usize = 201;
pub const MESH_RELAY_MAX_CANDIDATES: usize = 4;
pub const MESH_RELAY_PEERS_MAX_SIZE: usize = 320;
pub const MESH_RELAY_FORWARD_HEADER_SIZE: usize = 26;
pub const MESH_RELAY_MAX_INNER: usize = 1174;
pub const MESH_RELAY_MAX_HOPS: u8 = 4;
pub const MESH_RELAY_SHORT_ID_SIZE: usize = 8;
pub const MESH_RELAY_TRUNK_HEADER_SIZE: usize = 37;
pub const MESH_RELAY_TRUNK_MAX_INNER: usize = 1163;
pub const MESH_RELAY_TTL_MS: u64 = 30_000;
pub const MESH_RELAY_MAX_SLOTS: u32 = 65_536;
pub const MESH_RELAY_PKT_COST: u32 = 1_000;

pub const MESH_ENROLL_KIND_PROBE: u8 = 1;
pub const MESH_ENROLL_KIND_COOKIE: u8 = 2;
pub const MESH_ENROLL_KIND_PUSH: u8 = 3;
pub const MESH_ENROLL_NONCE_SIZE: usize = 16;
pub const MESH_ENROLL_HELLO_SIZE: usize = 182;
pub const MESH_INTRO_SIZE: usize = 4240;
pub const MESH_INTRO_PARTS: usize = 5;
pub const MESH_INTRO_PART_SIZE: usize = MESH_INTRO_SIZE / MESH_INTRO_PARTS;
pub const MESH_INTRO_PUSH_SIZE: usize = 1035;
pub const MESH_INVITE_SECRET_SIZE: usize = 32;

pub const MESH_STREAM_HEADER_SIZE: usize = 40;
pub const MESH_STREAM_MAX_PAYLOAD: usize = 984;
pub const MESH_STREAM_TRUNK_PAYLOAD: usize = 936;
pub const MESH_STREAM_MAX_WINDOW: u32 = 64;
pub const MESH_STREAM_MAX_SEGS: u32 = 1_073_741_824;

pub const MESH_STREAM_FLAG_SYN: u8 = 0x01;
pub const MESH_STREAM_FLAG_SYN_ACK: u8 = 0x02;
pub const MESH_STREAM_FLAG_DATA: u8 = 0x04;
pub const MESH_STREAM_FLAG_ACK: u8 = 0x08;
pub const MESH_STREAM_FLAG_FIN: u8 = 0x10;
pub const MESH_STREAM_FLAG_RST: u8 = 0x20;
pub const MESH_STREAM_FLAG_WIN_PROBE: u8 = 0x40;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct mesh_stream_header {
    pub flags: u8,
    pub port: u16,
    pub stream_id: u64,
    pub seq: u32,
    pub ack_next: u32,
    pub sack_bits: u64,
    pub rwnd_segs: u32,
    pub payload_len: u32,
}

pub type mesh_status = i32;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_data {
    pub base: u64,
    pub total: u16,
    pub index: u8,
    pub count: u8,
    pub payload_len: u16,
    pub payload_offset: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_traffic {
    pub key: [[u8; MESH_KEY_SIZE]; 2],
    pub iv: [[u8; MESH_AEAD_NONCE_SIZE]; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_pair {
    pub association: [u8; MESH_ID_SIZE],
    pub a_id: [u8; MESH_ID_SIZE],
    pub b_id: [u8; MESH_ID_SIZE],
    pub local_is_a: u8,
    pub kem: [u8; 2400],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_initiator {
    pub state: u8,
    pub na: [u8; MESH_NONCE_SIZE],
    pub dk: [u8; 2400],
    pub ss: [u8; 32],
    pub sid: [u8; MESH_SID_SIZE],
    pub root: [u8; MESH_ROOT_SIZE],
    pub m1: [u8; MESH_M1_SIZE],
    pub m3: [u8; MESH_M3_SIZE],
    pub seen: [u8; MESH_HASH_SIZE],
    pub repeats: u8,
    pub transcript: [u8; MESH_TRANSCRIPT_SIZE],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_responder {
    pub state: u8,
    pub na: [u8; MESH_NONCE_SIZE],
    pub ss: [u8; 32],
    pub sid: [u8; MESH_SID_SIZE],
    pub root: [u8; MESH_ROOT_SIZE],
    pub m2: [u8; MESH_M2_SIZE],
    pub m4: [u8; MESH_M4_SIZE],
    pub seen: [u8; MESH_HASH_SIZE],
    pub repeats: u8,
    pub transcript: [u8; MESH_TRANSCRIPT_SIZE],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_replay {
    pub highest: u64,
    pub slot: [u64; MESH_REPLAY_WIDTH],
    pub nonempty: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_send {
    pub limit: u64,
    pub next: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_aggregate {
    pub limit: u64,
    pub attempts: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_verify {
    pub limit: u64,
    pub failed: u64,
    pub pending: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_retry {
    pub left: u8,
    pub next: u64,
    pub wait: u64,
    pub deadline: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_assembly {
    pub active: u8,
    pub complete: u8,
    pub flight: u8,
    pub count: u8,
    pub total: u16,
    pub have: [u8; MESH_MAX_FRAGMENTS],
    pub na: [u8; MESH_NONCE_SIZE],
    pub commitment: [u8; MESH_HASH_SIZE],
    pub deadline: u64,
    pub data: [u8; MESH_M2_SIZE],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_path {
    pub socket_id: [u8; 16],
    pub interface_index: u32,
    pub family: u8,
    pub local: [u8; 16],
    pub local_port: u16,
    pub remote: [u8; 16],
    pub remote_port: u16,
    pub label: [u8; MESH_RELAY_LABEL_MAX],
    pub label_len: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_cookie_keys {
    pub secret: [[u8; 32]; 2],
    pub generation: [[u8; MESH_GENERATION_SIZE]; 2],
    pub live: [u8; 2],
    pub expires: [u64; 2],
    pub born: u64,
    pub issued: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_bucket {
    pub capacity: u32,
    pub tokens: u32,
    pub interval_ms: u64,
    pub last: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_slot {
    pub sid: [u8; MESH_SID_SIZE],
    pub keys: mesh_traffic,
    pub send: mesh_send,
    pub replay: mesh_replay,
    pub verify: mesh_verify,
    pub created: u64,
    pub deadline: u64,
    pub seq: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_session {
    pub slot: [mesh_slot; 3],
    pub current: u8,
    pub candidate: u8,
    pub previous: u8,
    pub local_is_a: u8,
    pub ready_left: u8,
    pub ready_sent: u8,
    pub confirmed: u8,
    pub activated: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_node {
    pub node_id: [u8; MESH_ID_SIZE],
    pub boot_id: [u8; MESH_BOOT_ID_SIZE],
    pub cookies: mesh_cookie_keys,
    pub work: mesh_bucket,
    pub cookie_work: mesh_rate_bucket,
    pub failures: mesh_aggregate,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_link {
    pub pair: mesh_pair,
    pub local_is_a: u8,
    pub phase: u8,
    pub out_flight: u8,
    pub out_index: u8,
    pub out_count: u8,
    pub ack_due: u8,
    pub probing: u8,
    pub response_due: u8,
    pub tx_route: u8,
    pub rekey_requested: u8,
    pub rekey_req_active: u8,
    pub seed: [u8; MESH_SEED_SIZE],
    pub peer_pk: [u8; MESH_PK_SIZE],
    pub out_commitment: [u8; MESH_HASH_SIZE],
    pub generation: [u8; MESH_GENERATION_SIZE],
    pub tag: [u8; MESH_HASH_SIZE],
    pub path: [u8; MESH_PATH_MAX_SIZE],
    pub path_len: u32,
    pub cand_path: [u8; MESH_PATH_MAX_SIZE],
    pub cand_path_len: u32,
    pub active_path: [u8; MESH_PATH_MAX_SIZE],
    pub active_path_len: u32,
    pub probe_path: [u8; MESH_PATH_MAX_SIZE],
    pub probe_path_len: u32,
    pub probe_token: [u8; MESH_NONCE_SIZE],
    pub response_path: [u8; MESH_PATH_MAX_SIZE],
    pub response_path_len: u32,
    pub response_token: [u8; MESH_NONCE_SIZE],
    pub active_num: u64,
    pub seq: u64,
    pub floor: u64,
    pub started: u64,
    pub deadline: u64,
    pub timer: mesh_retry,
    pub ready: mesh_retry,
    pub probe: mesh_retry,
    pub rekey_req: mesh_retry,
    pub in_assembly: mesh_assembly,
    pub session: mesh_session,
    pub init: mesh_initiator,
    pub resp: mesh_responder,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_entry {
    pub a: mesh_assembly,
    pub path_len: u32,
    pub path: [u8; MESH_PATH_MAX_SIZE],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_relay_candidate {
    pub circuit_id: [u8; MESH_RELAY_CIRCUIT_SIZE],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_relay_peers {
    pub nonce: [u8; MESH_RELAY_NONCE_SIZE],
    pub self_circuit: [u8; MESH_RELAY_CIRCUIT_SIZE],
    pub self_token: [u8; MESH_RELAY_TOKEN_SIZE],
    pub self_family: u8,
    pub self_ip: [u8; 16],
    pub self_port: u16,
    pub peer_id: [u8; MESH_ID_SIZE],
    pub count: u8,
    pub candidates: [mesh_relay_candidate; MESH_RELAY_MAX_CANDIDATES],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_rate_bucket {
    pub capacity: u32,
    pub tokens: u32,
    pub refill_per_ms: u32,
    pub last: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_relay_slot {
    pub active: u8,
    pub family: u8,
    pub port: u16,
    pub path_len: u32,
    pub expires: u64,
    pub ip: [u8; 16],
    pub circuit_id: [u8; MESH_RELAY_CIRCUIT_SIZE],
    pub token: [u8; MESH_RELAY_TOKEN_SIZE],
    pub node_id: [u8; MESH_ID_SIZE],
    pub path: [u8; MESH_PATH_MAX_SIZE],
    pub fwd_pkts: mesh_rate_bucket,
    pub fwd_bytes: mesh_rate_bucket,
    pub report_path: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct mesh_relay_trunk {
    pub hop_ttl: u8,
    pub inner_len: u16,
    pub src_relay: [u8; MESH_RELAY_SHORT_ID_SIZE],
    pub dst_relay: [u8; MESH_RELAY_SHORT_ID_SIZE],
    pub src_slot: u16,
    pub dst_slot: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mesh_relay {
    pub boot_id: [u8; MESH_BOOT_ID_SIZE],
    pub cookies: mesh_cookie_keys,
    pub work: mesh_bucket,
    pub total_pkts: mesh_rate_bucket,
    pub total_bytes: mesh_rate_bucket,
    pub slot_pkt_cap: u32,
    pub slot_pkt_per_ms: u32,
    pub slot_byte_cap: u32,
    pub slot_byte_per_ms: u32,
    pub trace_id: [u8; MESH_RELAY_SHORT_ID_SIZE],
    pub trace_transport: u8,
}

unsafe extern "C" {
    #[cfg(any(test, target_family = "wasm"))]
    pub fn mesh_ffi_state_layout(index: usize) -> usize;
    pub fn mesh_ffi_control_layout(index: usize) -> usize;
    pub fn mesh_crypto_wipe(p: *mut u8, n: u32);
    pub fn mesh_crypto_equal(a: *const u8, b: *const u8, n: u32) -> i32;
    pub fn mesh_crypto_random(out: *mut u8, n: u32) -> mesh_status;
    pub fn mesh_crypto_sha384(out: *mut u8, data: *const u8, len: u32);
    pub fn mesh_crypto_hmac_sha384(
        out: *mut u8,
        key: *const u8,
        key_len: u32,
        data: *const u8,
        len: u32,
    );
    pub fn mesh_seed_derive(out_seed: *mut u8, root_seed: *const u8);
    pub fn mesh_cookie_keys_init(k: *mut mesh_cookie_keys);
    pub fn mesh_cookie_keys_refresh(k: *mut mesh_cookie_keys, now: u64) -> mesh_status;
    pub fn mesh_crypto_sign_public_key(pk: *mut u8, seed: *const u8) -> mesh_status;
    pub fn mesh_crypto_sign(sig: *mut u8, seed: *const u8, msg: *const u8, len: u32)
    -> mesh_status;
    pub fn mesh_crypto_verify(
        pk: *const u8,
        msg: *const u8,
        len: u32,
        sig: *const u8,
    ) -> mesh_status;
    pub fn mesh_crypto_kem_identity(ek: *mut u8, dk: *mut u8, root: *const u8) -> mesh_status;
    pub fn mesh_crypto_kem_keygen(ek: *mut u8, dk: *mut u8) -> mesh_status;
    pub fn mesh_crypto_kem_encaps(ct: *mut u8, ss: *mut u8, ek: *const u8) -> mesh_status;
    pub fn mesh_crypto_kem_decaps(ss: *mut u8, ct: *const u8, dk: *const u8) -> mesh_status;

    pub fn mesh_tcp_prefix(out: *mut u8, len: u32) -> u32;
    pub fn mesh_tcp_length(d: *const u8, n: u32) -> u32;
    pub fn mesh_ffi_data_payload_offset() -> usize;
    pub fn mesh_packet_kind(d: *const u8, len: u32) -> u32;
    pub fn mesh_relay_bind_nonce(d: *const u8, len: u32, nonce: *mut u8) -> mesh_status;
    pub fn mesh_relay_peers_nonce(d: *const u8, len: u32, nonce: *mut u8) -> mesh_status;
    pub fn mesh_enroll_peer(d: *const u8, len: u32, id: *mut u8) -> mesh_status;
    pub fn mesh_datagram_kind(d: *const u8, len: u32) -> u8;
    pub fn mesh_identity(out: *mut u8, pk: *const u8);

    pub fn mesh_data_encode(
        out: *mut u8,
        base: u64,
        message: *const u8,
        total: u32,
        index: u32,
        limit: u64,
    ) -> u32;
    pub fn mesh_single_chunk(pt: *const u8, len: u32, out: *mut mesh_data) -> mesh_status;
    pub fn mesh_record_meta(d: *const u8, len: u32, sid: *mut u8, number: *mut u64) -> mesh_status;
    pub fn mesh_data_decode(
        pt: *const u8,
        len: u32,
        packet_number: u64,
        limit: u64,
        mtu: u32,
        out: *mut mesh_data,
    ) -> mesh_status;

    pub fn mesh_path_loss_update(previous_bp: u32, received: u8) -> u32;
    pub fn mesh_path_score_ms(rtt_ms: u32, loss_bp: u32) -> u32;
    pub fn mesh_path_wins(active_ms: u32, alternate_ms: u32) -> u8;

    pub fn mesh_path_encode(
        out: *mut u8,
        written: *mut u32,
        socket_id: *const u8,
        interface_index: u32,
        family: u8,
        local: *const u8,
        local_port: u16,
        remote: *const u8,
        remote_port: u16,
        label: *const u8,
        label_len: u32,
    ) -> mesh_status;

    pub fn mesh_path_decode(d: *const u8, len: u32, out: *mut mesh_path) -> mesh_status;

    pub fn mesh_node_init(
        n: *mut mesh_node,
        local_pk: *const u8,
        boot_id: *const u8,
        work_capacity: u32,
        work_interval_ms: u64,
        failure_limit: u64,
        now: u64,
    );

    pub fn mesh_link_init(
        l: *mut mesh_link,
        seed: *const u8,
        local_pk: *const u8,
        peer_pk: *const u8,
        local_dk: *const u8,
        peer_ek: *const u8,
        floor: u64,
    ) -> mesh_status;

    pub fn mesh_link_wipe(l: *mut mesh_link);

    pub fn mesh_link_connect(
        l: *mut mesh_link,
        seq: u64,
        path: *const u8,
        path_len: u32,
        now: u64,
    ) -> mesh_status;

    pub fn mesh_link_connect_due(l: *const mesh_link, now: u64) -> i32;

    pub fn mesh_link_poll(
        l: *mut mesh_link,
        out: *mut u8,
        written: *mut u32,
        now: u64,
    ) -> mesh_status;

    pub fn mesh_link_poll_to(
        l: *mut mesh_link,
        out: *mut u8,
        written: *mut u32,
        path: *mut u8,
        path_len: *mut u32,
        now: u64,
    ) -> mesh_status;

    pub fn mesh_link_route(l: *const mesh_link, path: *mut u8, path_len: *mut u32) -> mesh_status;

    pub fn mesh_link_probe_path(
        l: *mut mesh_link,
        path: *const u8,
        path_len: u32,
        now: u64,
    ) -> mesh_status;

    pub fn mesh_link_receive(
        n: *mut mesh_node,
        l: *mut mesh_link,
        d: *const u8,
        len: u32,
        path: *const u8,
        path_len: u32,
        pt: *mut u8,
        cap: u32,
        pt_len: *mut u32,
        reply: *mut u8,
        reply_len: *mut u32,
        event: *mut u8,
        now: u64,
    ) -> mesh_status;

    pub fn mesh_relay_trace_record(record: *const u8, len: u32) -> i32;
    pub fn mesh_session_seal(
        session: *mut mesh_session,
        out: *mut u8,
        cap: u32,
        written: *mut u32,
        record_type: u8,
        pt: *const u8,
        pt_len: u32,
        now: u64,
    ) -> mesh_status;

    pub fn mesh_link_send(
        l: *mut mesh_link,
        out: *mut u8,
        cap: u32,
        written: *mut u32,
        pt: *const u8,
        pt_len: u32,
        now: u64,
    ) -> mesh_status;

    pub fn mesh_link_close(
        l: *mut mesh_link,
        reason: u8,
        out: *mut u8,
        cap: u32,
        written: *mut u32,
        now: u64,
    ) -> mesh_status;

    pub fn mesh_pool_init(pool: *mut mesh_entry, count: u32);

    pub fn mesh_hub_receive(
        n: *mut mesh_node,
        links: *mut mesh_link,
        count: u32,
        pool: *mut mesh_entry,
        pool_count: u32,
        per_path: u32,
        d: *const u8,
        len: u32,
        path: *const u8,
        path_len: u32,
        pt: *mut u8,
        cap: u32,
        pt_len: *mut u32,
        reply: *mut u8,
        reply_len: *mut u32,
        event: *mut u8,
        which: *mut u32,
        now: u64,
    ) -> mesh_status;

    pub fn mesh_relay_datagram_kind(d: *const u8, len: u32) -> u8;

    pub fn mesh_relay_hello_encode(out: *mut u8, node_id: *const u8, nonce: *const u8);
    pub fn mesh_relay_hello_check(d: *const u8, len: u32) -> mesh_status;

    pub fn mesh_relay_challenge_check(
        d: *const u8,
        len: u32,
        node_id: *const u8,
        nonce: *const u8,
    ) -> mesh_status;

    pub fn mesh_relay_bind_encode(
        out: *mut u8,
        challenge: *const u8,
        challenge_len: u32,
        node_id: *const u8,
        nonce: *const u8,
        peer_id: *const u8,
    ) -> mesh_status;

    pub fn mesh_relay_bind_request_reports(
        out: *mut u8,
        challenge: *const u8,
        challenge_len: u32,
        node_id: *const u8,
        nonce: *const u8,
        peer_id: *const u8,
    ) -> u32;

    pub fn mesh_relay_bind_handover(
        out: *mut u8,
        challenge: *const u8,
        challenge_len: u32,
        node_id: *const u8,
        nonce: *const u8,
        peer_id: *const u8,
        token: *const u8,
    ) -> u32;

    pub fn mesh_relay_peers_decode(
        d: *const u8,
        len: u32,
        expected_nonce: *const u8,
        out: *mut mesh_relay_peers,
    ) -> mesh_status;

    pub fn mesh_relay_peers_encode(
        out: *mut u8,
        written: *mut u32,
        msg: *const mesh_relay_peers,
    ) -> mesh_status;

    pub fn mesh_relay_forward_wrap_ttl(
        out: *mut u8,
        cap: u32,
        written: *mut u32,
        circuit_id: *const u8,
        hop_ttl: u8,
        inner: *const u8,
        inner_len: u32,
    ) -> mesh_status;

    pub fn mesh_relay_forward_wrap(
        out: *mut u8,
        cap: u32,
        written: *mut u32,
        circuit_id: *const u8,
        inner: *const u8,
        inner_len: u32,
    ) -> mesh_status;

    pub fn mesh_relay_forward_unwrap_ttl(
        d: *const u8,
        len: u32,
        circuit_id: *mut u8,
        hop_ttl: *mut u8,
        inner_off: *mut u32,
        inner_len: *mut u32,
    ) -> mesh_status;

    pub fn mesh_relay_forward_unwrap(
        d: *const u8,
        len: u32,
        circuit_id: *mut u8,
        inner_off: *mut u32,
        inner_len: *mut u32,
    ) -> mesh_status;

    pub fn mesh_relay_trunk_encode(
        out: *mut u8,
        cap: u32,
        written: *mut u32,
        hdr: *const mesh_relay_trunk,
        inner: *const u8,
        inner_len: u32,
    ) -> mesh_status;

    pub fn mesh_relay_trunk_decode(
        d: *const u8,
        len: u32,
        hdr: *mut mesh_relay_trunk,
        inner_off: *mut u32,
    ) -> mesh_status;

    pub fn mesh_relay_trunk_step(
        out: *mut u8,
        cap: u32,
        written: *mut u32,
        d: *const u8,
        len: u32,
        hdr: *mut mesh_relay_trunk,
    ) -> mesh_status;

    pub fn mesh_relay_init(
        r: *mut mesh_relay,
        boot_id: *const u8,
        work_cap: u32,
        work_interval_ms: u64,
        now: u64,
    );

    pub fn mesh_relay_set_limits(
        r: *mut mesh_relay,
        slot_pkt_cap: u32,
        slot_pkt_per_ms: u32,
        slot_byte_cap: u32,
        slot_byte_per_ms: u32,
        total_pkt_cap: u32,
        total_pkt_per_ms: u32,
        total_byte_cap: u32,
        total_byte_per_ms: u32,
        now: u64,
    );

    pub fn mesh_relay_slots_init(slots: *mut mesh_relay_slot, slot_count: u32);

    pub fn mesh_relay_receive(
        r: *mut mesh_relay,
        slots: *mut mesh_relay_slot,
        slot_count: u32,
        per_ip: u32,
        d: *const u8,
        len: u32,
        path: *const u8,
        path_len: u32,
        out: *mut u8,
        out_len: *mut u32,
        dst_path: *mut u8,
        dst_path_len: *mut u32,
        now: u64,
    ) -> mesh_status;

    pub fn mesh_rate_bucket_init(b: *mut mesh_rate_bucket, capacity: u32, refill: u32, now: u64);
    pub fn mesh_rate_bucket_take(b: *mut mesh_rate_bucket, cost: u32, now: u64) -> mesh_status;
    pub fn mesh_relay_charge_path(
        r: *mut mesh_relay,
        slots: *mut mesh_relay_slot,
        slot_count: u32,
        path: *const u8,
        path_len: u32,
        bytes: u32,
        out_slot_idx: *mut u32,
        now: u64,
    ) -> mesh_status;

    pub fn mesh_relay_release_path(
        slots: *mut mesh_relay_slot,
        slot_count: u32,
        path: *const u8,
        path_len: u32,
    ) -> u32;

    pub fn mesh_enroll_datagram_kind(d: *const u8, len: u32) -> u8;

    pub fn mesh_enroll_probe_encode(
        out: *mut u8,
        nonce: *const u8,
        sender_id: *const u8,
        target_id: *const u8,
    );

    pub fn mesh_enroll_cookie_issue(
        k: *const mesh_cookie_keys,
        out: *mut u8,
        probe: *const u8,
        len: u32,
        local_id: *const u8,
        boot_id: *const u8,
        path: *const u8,
        path_len: u32,
        now: u64,
    ) -> mesh_status;

    pub fn mesh_intro_seal(
        out: *mut u8,
        ek: *const u8,
        nonce: *const u8,
        sender: *const u8,
        target: *const u8,
        pk: *const u8,
    ) -> i32;
    pub fn mesh_intro_open(
        pk: *mut u8,
        dk: *const u8,
        nonce: *const u8,
        sender: *const u8,
        target: *const u8,
        sealed: *const u8,
    ) -> i32;
    pub fn mesh_intro_tag(
        tag: *mut u8,
        secret: *const u8,
        nonce: *const u8,
        sender: *const u8,
        target: *const u8,
        part: u8,
        chunk: *const u8,
    );
    pub fn mesh_intro_push(
        out: *mut u8,
        part: u8,
        cookie: *const u8,
        sender: *const u8,
        target: *const u8,
        nonce: *const u8,
        sealed: *const u8,
        secret: *const u8,
    ) -> i32;
    pub fn mesh_enroll_push_verify(
        k: *const mesh_cookie_keys,
        d: *const u8,
        len: u32,
        local_id: *const u8,
        boot_id: *const u8,
        path: *const u8,
        path_len: u32,
        now: u64,
        part_out: *mut u8,
        nonce_out: *mut u8,
        sender_id_out: *mut u8,
        invite_tag_out: *mut u8,
        chunk_out: *mut u8,
    ) -> mesh_status;

    pub fn mesh_enroll_key_check(
        pk: *const u8,
        expected_id: *const u8,
        local_id: *const u8,
    ) -> mesh_status;

    pub fn mesh_stream_has_protocol(d: *const u8, len: u32) -> i32;
    pub fn mesh_stream_header_check(h: *const mesh_stream_header) -> i32;
    pub fn mesh_stream_encode(
        out: *mut u8,
        h: *const mesh_stream_header,
        payload: *const u8,
    ) -> u32;
    pub fn mesh_stream_header_decode(
        d: *const u8,
        len: u32,
        h: *mut mesh_stream_header,
        offset: *mut u32,
    ) -> mesh_status;
    pub fn mesh_stream_id_remote_ok(local_id: *const u8, peer_id: *const u8, stream_id: u64)
    -> i32;
    pub fn mesh_stream_rx_in_window(rcv_nxt: u32, seq: u32) -> i32;
    pub fn mesh_stream_sack_seq(ack_next: u32, bit_index: u32, snd_nxt: u32) -> u32;

    pub fn mesh_ffi_sizeof_stream_header() -> usize;
    pub fn mesh_ffi_alignof_stream_header() -> usize;
    pub fn mesh_ffi_stream_header_offsets(out: *mut usize);

    pub fn mesh_ffi_sizeof_path() -> usize;
    pub fn mesh_ffi_alignof_path() -> usize;
    pub fn mesh_ffi_sizeof_data() -> usize;
    pub fn mesh_ffi_alignof_data() -> usize;
    pub fn mesh_ffi_sizeof_node() -> usize;
    pub fn mesh_ffi_alignof_node() -> usize;
    pub fn mesh_ffi_sizeof_link() -> usize;
    pub fn mesh_ffi_alignof_link() -> usize;
    pub fn mesh_ffi_sizeof_entry() -> usize;
    pub fn mesh_ffi_alignof_entry() -> usize;
    pub fn mesh_ffi_sizeof_relay_candidate() -> usize;
    pub fn mesh_ffi_alignof_relay_candidate() -> usize;
    pub fn mesh_ffi_sizeof_relay_peers() -> usize;
    pub fn mesh_ffi_alignof_relay_peers() -> usize;
    pub fn mesh_ffi_sizeof_relay_slot() -> usize;
    pub fn mesh_ffi_alignof_relay_slot() -> usize;
    pub fn mesh_ffi_sizeof_relay() -> usize;
    pub fn mesh_ffi_alignof_relay() -> usize;
    pub fn mesh_ffi_sizeof_relay_trunk() -> usize;
    pub fn mesh_ffi_alignof_relay_trunk() -> usize;
    pub fn mesh_ffi_node_offsets(out: *mut usize);
    pub fn mesh_ffi_link_offsets(out: *mut usize);
    pub fn mesh_ffi_relay_offsets(out: *mut usize);
    pub fn mesh_ffi_relay_slot_offsets(out: *mut usize);
    pub fn mesh_ffi_relay_trunk_offsets(out: *mut usize);
    pub fn mesh_node_set_cookie_limits(
        n: *mut mesh_node,
        capacity: u32,
        refill_per_ms: u32,
        now: u64,
    );
    pub fn mesh_ffi_node_wipe(n: *mut mesh_node);
    pub fn mesh_ffi_relay_wipe(r: *mut mesh_relay, slots: *mut mesh_relay_slot, slot_count: u32);
    pub fn mesh_ffi_link_abort_attempt(l: *mut mesh_link, restore_floor: u64);
    pub fn mesh_ffi_link_teardown(l: *mut mesh_link, restore_floor: u64);
    pub fn mesh_ffi_link_close_previous(
        l: *mut mesh_link,
        reason: u8,
        out: *mut u8,
        cap: u32,
        written: *mut u32,
        now: u64,
    ) -> mesh_status;
    pub fn mesh_ffi_continuous_ms(out_ms: *mut u64) -> i32;
    #[cfg(windows)]
    pub fn mesh_ffi_try_lock_handle(handle: *mut core::ffi::c_void) -> i32;
    #[cfg(unix)]
    pub fn mesh_ffi_try_lock_fd(fd: i32) -> i32;
    #[cfg(unix)]
    pub fn mesh_ffi_o_nofollow() -> i32;
}
