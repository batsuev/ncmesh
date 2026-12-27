//! `ncmesh-vpn-core`: Shared L3 VPN packet routing, anti-spoof enforcement,
//! `*.mesh` split-DNS responder, async `MeshService` wrapper, and panic-safe C ABI.

pub mod addr_space;
pub mod diag_ping;
pub mod engine;
pub mod ffi;
pub mod hub;
pub mod hwkey;
pub mod identity_backup;
pub mod identity_keyring;
mod json;
pub mod packet;
pub(crate) mod persistence;
pub(crate) mod relay_probe;
pub mod router;
pub mod settings;
pub(crate) mod snapshot;
pub(crate) mod workers;

pub use addr_space::{
    AddressSpacePlan, HostOccupiedRanges, HostProbeMetadata, Ipv4Cidr, Ipv6Cidr,
    candidate_local_ips, format_occupied_cidrs, merge_occupied_ranges, parse_occupied_cidrs,
    probe_host_occupied_ranges, select_address_space,
};
pub use diag_ping::{
    DIAG_FRAME_LEN, DiagFrame, PING_PREFIX, PONG_PREFIX, decode_frame, encode_ping, encode_pong,
};
pub use engine::{InboundCallback, RouteSnapshot, VpnConfig, VpnEngine, VpnError};
pub use hub::{HubIdentitiesSnapshot, LocalIdentitySnapshot, MultiIdentityHub};
pub use hwkey::{
    HardwareKeyEnvelope, HardwareKeyMode, HardwareKeySlot, HardwareKeySlotMeta,
    hwkey_add_slot_json, hwkey_enroll_json, hwkey_generate_challenge_hex, hwkey_inspect_json,
    hwkey_remove_slot_json, hwkey_unseal_json, hwkey_unwrap_seed, hwkey_verify_json,
};
pub use identity_backup::{
    BackupError, ExportIdentityResult, ImportIdentityResult, RawSeedExportResult,
    export_identity_backup, export_raw_seed, import_identity_backup,
};
pub use identity_keyring::{
    HydratedSeed, IdentityKind, IdentityRecord, IdentityRegistry, KeyringError, ZeroizedSeed,
    derive_child_seed, unwrap_external_seed, validate_identity_id, wrap_external_seed,
};
pub use packet::{
    AntiSpoofVerdict, DnsLookup, IpVersion, PacketError, ParsedPacket, SplitDnsOutcome,
    build_ipv4_udp_packet, build_ipv6_udp_packet, is_valid_exit_ip, maybe_answer_mesh_dns,
    parse_ip_packet, translate_ipv4_packet, translate_ipv6_packet, validate_inbound_destination,
    validate_inbound_source,
};
pub use router::{
    DnsBinding, LocalIdentity, OutboundRoute, PeerEntry, Router, UriPreview,
    deterministic_cgnat_ipv4, parse_mesh_uri, redact_uri, sanitize_label, short_node_id,
    validate_dns_binding_label,
};
pub use settings::VpnSettings;
