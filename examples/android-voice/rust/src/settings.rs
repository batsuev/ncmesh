//! Centralized settings for the native `ncmesh-voice-core` engine.
//! Mirrors `examples/browser-voice/settings.mjs` so browser and native Android
//! peers share identical ports, limits, timeouts, and codec bounds.

use std::time::Duration;

#[derive(Debug, Clone)]
pub struct VoiceCoreSettings {
    pub control_port: u16,
    pub ring_port: u16,
    pub max_participants: usize,
    pub room_token_bytes: usize,
    pub call_id_bytes: usize,
    pub max_control_line_bytes: usize,
    pub max_display_name_chars: usize,
    pub max_invite_length: usize,
    pub max_call_address_length: usize,
    pub max_media_packet_bytes: usize,
    pub max_relays: usize,
    pub max_events: usize,
    pub max_outbound_audio_queue: usize,
    pub heartbeat_interval: Duration,
    pub member_timeout: Duration,
    pub connect_timeout: Duration,
    pub ring_timeout: Duration,
    pub rendezvous_origin: String,
    pub rendezvous_bind_refresh: Duration,
    pub rendezvous_resolve_timeout: Duration,
    pub rendezvous_poll_interval: Duration,
    pub rendezvous_chunk_bytes: usize,
    pub rendezvous_max_chunks: usize,
    pub default_relays: Vec<String>,
}

impl Default for VoiceCoreSettings {
    fn default() -> Self {
        Self {
            control_port: 7400,
            ring_port: 7401,
            max_participants: 32,
            room_token_bytes: 24,
            call_id_bytes: 12,
            max_control_line_bytes: 65_536,
            max_display_name_chars: 32,
            max_invite_length: 8_192,
            max_call_address_length: 8_192,
            max_media_packet_bytes: 1_024,
            max_relays: 8,
            max_events: 80,
            max_outbound_audio_queue: 64,
            heartbeat_interval: Duration::from_millis(5_000),
            member_timeout: Duration::from_millis(15_000),
            connect_timeout: Duration::from_millis(20_000),
            ring_timeout: Duration::from_millis(45_000),
            rendezvous_origin: "https://mymesh.dev".to_string(),
            rendezvous_bind_refresh: Duration::from_millis(15_000),
            rendezvous_resolve_timeout: Duration::from_millis(8_000),
            rendezvous_poll_interval: Duration::from_millis(900),
            rendezvous_chunk_bytes: 768,
            rendezvous_max_chunks: 16,
            default_relays: vec![
                "webrtc://mesh.normacore.dev".to_string(),
                "wss://mesh.normacore.dev".to_string(),
            ],
        }
    }
}

impl VoiceCoreSettings {
    pub fn control_port(&self) -> u16 {
        self.control_port
    }

    pub fn ring_port(&self) -> u16 {
        self.ring_port
    }

    pub fn max_participants(&self) -> usize {
        self.max_participants
    }

    pub fn max_control_line_bytes(&self) -> usize {
        self.max_control_line_bytes
    }

    pub fn max_media_packet_bytes(&self) -> usize {
        self.max_media_packet_bytes
    }

    pub fn max_display_name_chars(&self) -> usize {
        self.max_display_name_chars
    }

    pub fn max_invite_length(&self) -> usize {
        self.max_invite_length
    }

    pub fn max_call_address_length(&self) -> usize {
        self.max_call_address_length
    }

    pub fn max_relays(&self) -> usize {
        self.max_relays
    }

    pub fn max_events(&self) -> usize {
        self.max_events
    }

    pub fn max_outbound_audio_queue(&self) -> usize {
        self.max_outbound_audio_queue
    }

    pub fn default_relays(&self) -> &[String] {
        &self.default_relays
    }

    pub fn rendezvous_origin(&self) -> &str {
        &self.rendezvous_origin
    }

    pub fn rendezvous_bind_refresh(&self) -> Duration {
        self.rendezvous_bind_refresh
    }

    pub fn rendezvous_resolve_timeout(&self) -> Duration {
        self.rendezvous_resolve_timeout
    }

    pub fn rendezvous_poll_interval(&self) -> Duration {
        self.rendezvous_poll_interval
    }

    pub fn rendezvous_chunk_bytes(&self) -> usize {
        self.rendezvous_chunk_bytes
    }

    pub fn rendezvous_max_chunks(&self) -> usize {
        self.rendezvous_max_chunks
    }
}
