//! Safe C ABI for Swift / macOS (`include/ncmesh_vpn.h`).
//!
//! Backed by [`MultiIdentityHub`] so all legacy `ncmesh_vpn_*` functions work 100%
//! identically against `"default"`, while `ncmesh_vpn_inject_outbound_packet`,
//! `ncmesh_vpn_set_inbound_callback`, and `ncmesh_vpn_notify_wake` automatically serve
//! ALL simultaneously running identities on a single `utun` interface.
//!
//! Every `extern "C"` entrypoint:
//! - Wraps execution in `std::panic::catch_unwind`.
//! - Validates pointers, lengths, and UTF-8 strings up front.
//! - Never leaks private keys, invite secrets, or `?query` values into logs/errors.

use std::ffi::{CStr, CString, c_char, c_void};
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::Arc;

use crate::addr_space::{format_occupied_cidrs, probe_host_occupied_ranges};
use crate::engine::{InboundCallback, VpnConfig, VpnError};
use crate::hub::MultiIdentityHub;
use crate::hwkey::{
    encode_error_json as hwkey_error_json, hwkey_add_slot_json, hwkey_enroll_json,
    hwkey_generate_challenge_hex, hwkey_inspect_json, hwkey_remove_slot_json, hwkey_unseal_json,
    hwkey_unwrap_seed, hwkey_verify_json,
};
use crate::identity_backup::{
    ExportIdentityResult, ImportIdentityResult, export_identity_backup, import_identity_backup,
};
use crate::router::UriPreview;
use crate::settings::VpnSettings;

/// Opaque C handle type matching `typedef struct NcmeshVpnHandle NcmeshVpnHandle;`.
pub struct NcmeshVpnHandle {
    hub: MultiIdentityHub,
}

/// C status codes matching `enum NcmeshVpnStatus` in `include/ncmesh_vpn.h`.
pub const NCMESH_VPN_OK: i32 = 0;
pub const NCMESH_VPN_ERR_INVALID_ARG: i32 = -1;
pub const NCMESH_VPN_ERR_NOT_STARTED: i32 = -2;
pub const NCMESH_VPN_ERR_ALREADY_STARTED: i32 = -3;
pub const NCMESH_VPN_ERR_BUSY: i32 = -4;
pub const NCMESH_VPN_ERR_NOT_FOUND: i32 = -5;
pub const NCMESH_VPN_ERR_IO: i32 = -6;
pub const NCMESH_VPN_ERR_INTERNAL: i32 = -7;
pub const NCMESH_VPN_ERR_PANIC: i32 = -8;

/// C callback signature matching `NcmeshInboundPacketCallback` in `include/ncmesh_vpn.h`.
pub type NcmeshInboundPacketCallback =
    Option<extern "C" fn(context: *mut c_void, packet: *const u8, len: usize, af: u8)>;

fn map_err(err: VpnError) -> i32 {
    match err {
        VpnError::InvalidArgument(_) => NCMESH_VPN_ERR_INVALID_ARG,
        VpnError::NotStarted => NCMESH_VPN_ERR_NOT_STARTED,
        VpnError::AlreadyStarted => NCMESH_VPN_ERR_ALREADY_STARTED,
        VpnError::Busy => NCMESH_VPN_ERR_BUSY,
        VpnError::NotFound => NCMESH_VPN_ERR_NOT_FOUND,
        VpnError::Io(_) => NCMESH_VPN_ERR_IO,
        VpnError::Internal(_) => NCMESH_VPN_ERR_INTERNAL,
    }
}

unsafe fn read_required_str<'a>(ptr: *const c_char, max_len: usize) -> Result<&'a str, i32> {
    if ptr.is_null() {
        return Err(NCMESH_VPN_ERR_INVALID_ARG);
    }
    let bytes = unsafe { CStr::from_ptr(ptr) }.to_bytes();
    if bytes.is_empty() || bytes.len() > max_len {
        return Err(NCMESH_VPN_ERR_INVALID_ARG);
    }
    std::str::from_utf8(bytes).map_err(|_| NCMESH_VPN_ERR_INVALID_ARG)
}

unsafe fn read_optional_str<'a>(
    ptr: *const c_char,
    max_len: usize,
) -> Result<Option<&'a str>, i32> {
    if ptr.is_null() {
        return Ok(None);
    }
    let bytes = unsafe { CStr::from_ptr(ptr) }.to_bytes();
    if bytes.is_empty() {
        return Ok(None);
    }
    if bytes.len() > max_len {
        return Err(NCMESH_VPN_ERR_INVALID_ARG);
    }
    std::str::from_utf8(bytes)
        .map(Some)
        .map_err(|_| NCMESH_VPN_ERR_INVALID_ARG)
}

unsafe fn read_identity_id<'a>(ptr: *const c_char, settings: &VpnSettings) -> Result<&'a str, i32> {
    let kcfg = settings.identity_keyring();
    match unsafe { read_optional_str(ptr, kcfg.max_identity_id_len()) }? {
        Some(id) => Ok(id),
        None => Ok(kcfg.default_identity_id()),
    }
}

/// Preserves pointer provenance for opaque C callback `context` across threads.
struct SendContextPtr(*mut c_void);

impl SendContextPtr {
    #[inline]
    fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

// SAFETY: `ncmesh_vpn.h` requires the caller's `context` pointer to remain valid and
// thread-safe for concurrent callback invocations until cleared or `ncmesh_vpn_stop` /
// `ncmesh_vpn_destroy` returns.
unsafe impl Send for SendContextPtr {}
unsafe impl Sync for SendContextPtr {}

fn wipe_bytes(bytes: &mut [u8]) {
    if bytes.is_empty() {
        return;
    }
    const MAX_CHUNK: usize = u32::MAX as usize;
    let mut offset = 0usize;
    while offset < bytes.len() {
        let chunk_len = (bytes.len() - offset).min(MAX_CHUNK);
        unsafe {
            ncmesh::sys::mesh_crypto_wipe(bytes.as_mut_ptr().add(offset), chunk_len as u32);
        }
        offset += chunk_len;
    }
}

fn into_c_string(s: String) -> *mut c_char {
    let mut src = s.into_bytes();
    // Allocate exact capacity (`non_nul_len + 1`) so `CString::from_vec_with_nul` converts
    // via `into_boxed_slice` without shrinking/reallocating an unwiped copy of secret URIs,
    // and wipe the original `String` heap buffer before freeing it.
    let non_nul_len = src.iter().filter(|&&b| b != 0).count();
    let mut exact = Vec::with_capacity(non_nul_len.saturating_add(1));
    for &b in &src {
        if b != 0 {
            exact.push(b);
        }
    }
    exact.push(0);
    wipe_bytes(&mut src);
    drop(src);

    match CString::from_vec_with_nul(exact) {
        Ok(cs) => cs.into_raw(),
        Err(err) => {
            let mut leftover = err.into_bytes();
            wipe_bytes(&mut leftover);
            std::ptr::null_mut()
        }
    }
}

unsafe fn handle_ref<'a>(handle: *mut NcmeshVpnHandle) -> Result<&'a MultiIdentityHub, i32> {
    if handle.is_null() {
        return Err(NCMESH_VPN_ERR_INVALID_ARG);
    }
    Ok(&unsafe { &*handle }.hub)
}

unsafe fn create_engine_handle(
    state_dir: *const c_char,
    seed_dir: *const c_char,
    node_name: *const c_char,
    listen_addr: *const c_char,
    use_default_relays: bool,
    relay_only: bool,
    extra_occupied_cidrs: *const c_char,
) -> *mut NcmeshVpnHandle {
    let settings = VpnSettings::default();
    let limits = settings.limits();

    let state_dir_str = match unsafe { read_required_str(state_dir, limits.max_ffi_path_len()) } {
        Ok(s) => s,
        Err(_) => return std::ptr::null_mut(),
    };
    let seed_dir_opt = match unsafe { read_optional_str(seed_dir, limits.max_ffi_path_len()) } {
        Ok(opt) => opt.map(PathBuf::from),
        Err(_) => return std::ptr::null_mut(),
    };
    let node_name_opt = match unsafe { read_optional_str(node_name, limits.max_name_len()) } {
        Ok(opt) => opt.map(str::to_string),
        Err(_) => return std::ptr::null_mut(),
    };
    let listen_str = match unsafe { read_optional_str(listen_addr, limits.max_ffi_ident_len()) } {
        Ok(Some(s)) => s,
        Ok(None) => settings.tunnel().default_listen_addr(),
        Err(_) => return std::ptr::null_mut(),
    };
    let parsed_listen: SocketAddr = match listen_str.parse() {
        Ok(addr) => addr,
        Err(_) => return std::ptr::null_mut(),
    };
    let extra_cidrs_opt = match unsafe {
        read_optional_str(
            extra_occupied_cidrs,
            settings.addr_space().max_handoff_cidrs_bytes(),
        )
    } {
        Ok(opt) => opt.map(str::to_string),
        Err(_) => return std::ptr::null_mut(),
    };

    let mut cfg = VpnConfig::new(PathBuf::from(state_dir_str), parsed_listen);
    cfg.seed_dir = seed_dir_opt;
    cfg.node_name = node_name_opt;
    cfg.use_default_relays = use_default_relays;
    cfg.relay_only = relay_only;
    cfg.extra_occupied_cidrs = extra_cidrs_opt;
    cfg.settings = settings;

    match MultiIdentityHub::new(cfg) {
        Ok(hub) => Box::into_raw(Box::new(NcmeshVpnHandle { hub })),
        Err(_) => std::ptr::null_mut(),
    }
}

/// Creates a new stopped VPN hub handle (managing `"default"` plus any persisted identities).
///
/// # Safety
/// Every non-null C string argument must point to a valid NUL-terminated UTF-8 string
/// for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_create(
    state_dir: *const c_char,
    seed_dir: *const c_char,
    node_name: *const c_char,
    listen_addr: *const c_char,
    use_default_relays: bool,
    relay_only: bool,
) -> *mut NcmeshVpnHandle {
    let result = catch_unwind(AssertUnwindSafe(|| unsafe {
        create_engine_handle(
            state_dir,
            seed_dir,
            node_name,
            listen_addr,
            use_default_relays,
            relay_only,
            std::ptr::null(),
        )
    }));

    result.unwrap_or(std::ptr::null_mut())
}

/// Probes live host interfaces and routing tables and returns a heap-allocated
/// `"<iface>\t<cidr>\n"` UTF-8 string; free with `ncmesh_vpn_free_string`.
#[unsafe(no_mangle)]
pub extern "C" fn ncmesh_vpn_probe_host_occupied_cidrs() -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let settings = VpnSettings::default();
        let occupied = probe_host_occupied_ranges(&[], &[], &settings);
        let serialized = format_occupied_cidrs(&occupied, &settings);
        into_c_string(serialized)
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Creates a new stopped VPN hub handle with an optional serialized host-route handoff.
///
/// # Safety
/// Every non-null C string argument must point to a valid NUL-terminated UTF-8 string
/// for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_create_with_host_routes(
    state_dir: *const c_char,
    seed_dir: *const c_char,
    node_name: *const c_char,
    listen_addr: *const c_char,
    use_default_relays: bool,
    relay_only: bool,
    extra_occupied_cidrs: *const c_char,
) -> *mut NcmeshVpnHandle {
    let result = catch_unwind(AssertUnwindSafe(|| unsafe {
        create_engine_handle(
            state_dir,
            seed_dir,
            node_name,
            listen_addr,
            use_default_relays,
            relay_only,
            extra_occupied_cidrs,
        )
    }));

    result.unwrap_or(std::ptr::null_mut())
}

/// Starts the `"default"` identity's underlying `ncmesh::MeshService`.
///
/// # Safety
/// `handle` must be null or a valid pointer returned by `ncmesh_vpn_create` and not yet destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_start(handle: *mut NcmeshVpnHandle) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        match hub.start_blocking() {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Gracefully stops ALL running identities in the hub (idempotent).
///
/// # Safety
/// `handle` must be null or a valid pointer returned by `ncmesh_vpn_create` and not yet destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_stop(handle: *mut NcmeshVpnHandle) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        match hub.stop_blocking() {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Stops all running identities and frees a VPN hub handle.
///
/// # Safety
/// `handle` must be null or a unique, live pointer returned by `ncmesh_vpn_create`
/// with no concurrent calls still using it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_destroy(handle: *mut NcmeshVpnHandle) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if handle.is_null() {
            return;
        }
        let boxed = unsafe { Box::from_raw(handle) };
        let _ = boxed.hub.stop_blocking();
        drop(boxed);
    }));
}

/// Injects an outbound raw IPv4/IPv6 packet from the single `utun` interface across ALL active identities.
///
/// # Safety
/// `handle` must be a valid live handle and `packet` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_inject_outbound_packet(
    handle: *mut NcmeshVpnHandle,
    packet: *const u8,
    len: usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        if packet.is_null() || len == 0 || len > hub.settings().tunnel().max_ip_packet_len() {
            return NCMESH_VPN_ERR_INVALID_ARG;
        }
        let slice = unsafe { std::slice::from_raw_parts(packet, len) };
        match hub.inject_outbound_packet(slice) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Registers or clears the single hub inbound L3 packet callback serving ALL active identities.
///
/// # Safety
/// `handle` must be a valid live handle, and `context` must remain valid until the callback
/// is cleared or the hub is stopped/destroyed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_set_inbound_callback(
    handle: *mut NcmeshVpnHandle,
    callback: NcmeshInboundPacketCallback,
    context: *mut c_void,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let wrapped: Option<InboundCallback> = callback.map(|cb_fn| {
            let ctx = SendContextPtr(context);
            let f: InboundCallback = Arc::new(move |packet: &[u8], af: u8| {
                if packet.is_empty() {
                    return;
                }
                let _ = catch_unwind(AssertUnwindSafe(|| {
                    cb_fn(ctx.as_ptr(), packet.as_ptr(), packet.len(), af);
                }));
            });
            f
        });
        hub.set_inbound_callback(wrapped);
        NCMESH_VPN_OK
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Returns a heap-allocated JSON snapshot string for `"default"` (including hub-aggregated
/// `active_local_ipv6_addrs`, `active_local_ipv4_addrs`, and unioned `underlay_excluded_ips`).
///
/// # Safety
/// `handle` must be null or a valid live pointer returned by `ncmesh_vpn_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_snapshot_json(handle: *mut NcmeshVpnHandle) -> *mut c_char {
    unsafe { ncmesh_vpn_identity_snapshot_json(handle, std::ptr::null()) }
}

/// Returns a heap-allocated redacted diagnostics bundle for `"default"`.
///
/// # Safety
/// `handle` must be null or a valid live pointer returned by `ncmesh_vpn_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_diagnostics_text(handle: *mut NcmeshVpnHandle) -> *mut c_char {
    unsafe { ncmesh_vpn_identity_diagnostics_text(handle, std::ptr::null()) }
}

/// Toggles relay-only privacy mode on `"default"`.
///
/// # Safety
/// `handle` must be null or a valid live pointer returned by `ncmesh_vpn_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_set_relay_only(
    handle: *mut NcmeshVpnHandle,
    relay_only: bool,
) -> i32 {
    unsafe { ncmesh_vpn_identity_set_relay_only(handle, std::ptr::null(), relay_only) }
}

/// Toggles opt-in community/volunteer edge relay discovery on `"default"`.
///
/// # Safety
/// `handle` must be null or a valid live pointer returned by `ncmesh_vpn_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_set_community_relays_enabled(
    handle: *mut NcmeshVpnHandle,
    enabled: bool,
) -> i32 {
    unsafe { ncmesh_vpn_identity_set_community_relays_enabled(handle, std::ptr::null(), enabled) }
}

/// Sets or clears the active Exit Node on `"default"`.
///
/// # Safety
/// `handle` must be a valid live handle; if non-null, `peer_id_or_name` must be a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_set_exit_node(
    handle: *mut NcmeshVpnHandle,
    peer_id_or_name: *const c_char,
) -> i32 {
    unsafe { ncmesh_vpn_identity_set_exit_node(handle, std::ptr::null(), peer_id_or_name) }
}

/// Grants or revokes exit-node anti-spoof authorization for a peer on `"default"`.
///
/// # Safety
/// `handle` must be a valid live handle and `peer_id_or_name` a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_set_peer_exit_allowed(
    handle: *mut NcmeshVpnHandle,
    peer_id_or_name: *const c_char,
    allowed: bool,
) -> i32 {
    unsafe {
        ncmesh_vpn_identity_set_peer_exit_allowed(
            handle,
            std::ptr::null(),
            peer_id_or_name,
            allowed,
        )
    }
}

/// Toggles local `*.mesh` split-DNS interception on `"default"`.
///
/// # Safety
/// `handle` must be null or a valid live pointer returned by `ncmesh_vpn_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_set_split_dns(
    handle: *mut NcmeshVpnHandle,
    enabled: bool,
) -> i32 {
    unsafe { ncmesh_vpn_identity_set_split_dns(handle, std::ptr::null(), enabled) }
}

/// Toggles deterministic `100.64.0.0/10` CGNAT IPv4 overlay mapping on `"default"`.
///
/// # Safety
/// `handle` must be null or a valid live pointer returned by `ncmesh_vpn_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_set_cgnat_ipv4(
    handle: *mut NcmeshVpnHandle,
    enabled: bool,
) -> i32 {
    unsafe { ncmesh_vpn_identity_set_cgnat_ipv4(handle, std::ptr::null(), enabled) }
}

/// Enables or disables accepting new inbound peer enrollments on `"default"`.
///
/// # Safety
/// `handle` must be null or a valid live pointer returned by `ncmesh_vpn_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_set_inbound_pairing_allowed(
    handle: *mut NcmeshVpnHandle,
    allowed: bool,
) -> i32 {
    unsafe { ncmesh_vpn_identity_set_inbound_pairing_allowed(handle, std::ptr::null(), allowed) }
}

/// Pairs/connects to a peer via an `ncmesh://` URI on `"default"`.
///
/// # Safety
/// `handle` must be a valid live handle and `uri` a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_pair_uri(
    handle: *mut NcmeshVpnHandle,
    uri: *const c_char,
) -> i32 {
    unsafe { ncmesh_vpn_identity_pair_uri(handle, std::ptr::null(), uri) }
}

/// Builds `"default"`'s shareable `ncmesh://` URI; free with `ncmesh_vpn_free_string`.
///
/// # Safety
/// `handle` must be null or a valid live pointer returned by `ncmesh_vpn_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_share_uri(
    handle: *mut NcmeshVpnHandle,
    permanent_private: bool,
    include_relays: bool,
    include_direct: bool,
) -> *mut c_char {
    unsafe {
        ncmesh_vpn_identity_share_uri(
            handle,
            std::ptr::null(),
            permanent_private,
            include_relays,
            include_direct,
        )
    }
}

/// Parses an `ncmesh://` URI into a redacted JSON preview; free with `ncmesh_vpn_free_string`.
///
/// # Safety
/// If non-null, `uri` must be a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_parse_uri_preview_json(uri: *const c_char) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        if uri.is_null() {
            return std::ptr::null_mut();
        }
        let settings = VpnSettings::default();
        let raw_bytes = unsafe { CStr::from_ptr(uri) }.to_bytes();
        let Ok(raw_str) = std::str::from_utf8(raw_bytes) else {
            let invalid = UriPreview {
                valid: false,
                peer_name: None,
                fqdn: None,
                node_id: None,
                short_id: None,
                overlay_ipv6: None,
                cgnat_ipv4: None,
                is_permanent_private: false,
                embedded_relay: None,
                has_query_params: false,
                redacted_uri: String::new(),
                error: Some("URI is not valid UTF-8".to_string()),
            };
            return into_c_string(invalid.to_json());
        };
        into_c_string(UriPreview::parse(raw_str, &settings).to_json())
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Adds a UDP or TCP/443 relay endpoint on `"default"`.
///
/// # Safety
/// `handle` must be a valid live handle and `endpoint` a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_add_relay(
    handle: *mut NcmeshVpnHandle,
    endpoint: *const c_char,
    is_tcp: bool,
) -> i32 {
    unsafe { ncmesh_vpn_identity_add_relay(handle, std::ptr::null(), endpoint, is_tcp) }
}

/// Removes a configured relay endpoint on `"default"`.
///
/// # Safety
/// `handle` must be a valid live handle and `endpoint` a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_remove_relay(
    handle: *mut NcmeshVpnHandle,
    endpoint: *const c_char,
    is_tcp: bool,
) -> i32 {
    unsafe { ncmesh_vpn_identity_remove_relay(handle, std::ptr::null(), endpoint, is_tcp) }
}

/// Restores default operator UDP/TCP relays on `"default"`.
///
/// # Safety
/// `handle` must be null or a valid live pointer returned by `ncmesh_vpn_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_restore_default_relays(handle: *mut NcmeshVpnHandle) -> i32 {
    unsafe { ncmesh_vpn_identity_restore_default_relays(handle, std::ptr::null()) }
}

/// Triggers a manual path re-probe for a peer on `"default"`.
///
/// # Safety
/// `handle` must be a valid live handle and `peer_id_or_name` a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_reprobe_peer(
    handle: *mut NcmeshVpnHandle,
    peer_id_or_name: *const c_char,
) -> i32 {
    unsafe { ncmesh_vpn_identity_reprobe_peer(handle, std::ptr::null(), peer_id_or_name) }
}

/// Renames a peer on `"default"`.
///
/// # Safety
/// `handle` must be a valid live handle; `peer_id_or_name` and `new_name` must be valid NUL-terminated C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_rename_peer(
    handle: *mut NcmeshVpnHandle,
    peer_id_or_name: *const c_char,
    new_name: *const c_char,
) -> i32 {
    unsafe { ncmesh_vpn_identity_rename_peer(handle, std::ptr::null(), peer_id_or_name, new_name) }
}

/// Binds a custom `*.mesh` DNS name to a paired peer on `"default"`.
///
/// # Safety
/// `handle` must be a valid live handle; `label` and `peer_id_or_name` must be valid NUL-terminated C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_bind_dns_name(
    handle: *mut NcmeshVpnHandle,
    label: *const c_char,
    peer_id_or_name: *const c_char,
) -> i32 {
    unsafe { ncmesh_vpn_identity_bind_dns_name(handle, std::ptr::null(), label, peer_id_or_name) }
}

/// Removes a custom `*.mesh` DNS name binding on `"default"`.
///
/// # Safety
/// `handle` must be a valid live handle and `label` a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_unbind_dns_name(
    handle: *mut NcmeshVpnHandle,
    label: *const c_char,
) -> i32 {
    unsafe { ncmesh_vpn_identity_unbind_dns_name(handle, std::ptr::null(), label) }
}

/// Immediately kicks/disconnects a peer on `"default"` without removing or revoking it.
///
/// # Safety
/// `handle` must be a valid live handle and `peer_node_id_hex` a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_disconnect_peer(
    handle: *mut NcmeshVpnHandle,
    peer_node_id_hex: *const c_char,
) -> i32 {
    unsafe { ncmesh_vpn_identity_disconnect_peer(handle, std::ptr::null(), peer_node_id_hex) }
}

/// Unpairs/removes a peer on `"default"`.
///
/// # Safety
/// `handle` must be a valid live handle and `peer_id_or_name` a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_remove_peer(
    handle: *mut NcmeshVpnHandle,
    peer_id_or_name: *const c_char,
) -> i32 {
    unsafe { ncmesh_vpn_identity_remove_peer(handle, std::ptr::null(), peer_id_or_name) }
}

/// Sends an authenticated E2E diagnostic ping frame to a connected peer on `"default"`.
///
/// # Safety
/// `handle` must be a valid live handle and `peer_id_or_name` a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_ping_peer(
    handle: *mut NcmeshVpnHandle,
    peer_id_or_name: *const c_char,
) -> i32 {
    unsafe { ncmesh_vpn_identity_ping_peer(handle, std::ptr::null(), peer_id_or_name) }
}

/// Notifies ALL active identities in the hub of OS wake or network interface change.
///
/// # Safety
/// `handle` must be null or a valid live pointer returned by `ncmesh_vpn_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_notify_wake(handle: *mut NcmeshVpnHandle) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        match hub.notify_wake_blocking() {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

// ============================================================================
// Simultaneous Multi-Identity Hub C ABI (`ncmesh_vpn_identity_*`)
// ============================================================================

/// Returns hub-level JSON summarizing all managed identities and active single-`utun` addresses.
/// Caller must release with `ncmesh_vpn_free_string`.
///
/// # Safety
/// `handle` must be null or a valid live pointer returned by `ncmesh_vpn_create`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identities_json(handle: *mut NcmeshVpnHandle) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(_) => return std::ptr::null_mut(),
        };
        into_c_string(hub.identities_json())
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Derives a new child local identity from the single master key (optionally starting it immediately).
///
/// # Safety
/// `handle` must be a valid live handle and `identity_id` a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_create(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
    ephemeral: bool,
    auto_start: bool,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let max_id = hub.settings().identity_keyring().max_identity_id_len();
        let id_str = match unsafe { read_required_str(identity_id, max_id) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match hub.create_identity_blocking(id_str, ephemeral, auto_start) {
            Ok(_) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Starts a specific local identity simultaneously alongside all other active identities.
/// Passing NULL or `""` for `identity_id` targets `"default"`.
///
/// # Safety
/// `handle` must be a valid live handle; if non-null, `identity_id` must be a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_start(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match hub.start_identity_blocking(id_str) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Stops ONLY a specific local identity without stopping sibling active identities.
/// Passing NULL or `""` for `identity_id` targets `"default"`.
///
/// # Safety
/// `handle` must be a valid live handle; if non-null, `identity_id` must be a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_stop(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match hub.stop_identity_blocking(id_str) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Permanently deletes a non-default local identity (stopping it first if running).
/// Refuses deleting `"default"` (`NCMESH_VPN_ERR_INVALID_ARG`).
///
/// # Safety
/// `handle` must be a valid live handle and `identity_id` a valid NUL-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_delete(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let max_id = hub.settings().identity_keyring().max_identity_id_len();
        let id_str = match unsafe { read_required_str(identity_id, max_id) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match hub.delete_identity_blocking(id_str) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Returns a heap-allocated JSON snapshot for `identity_id` (`NULL` / `""` => `"default"`).
///
/// # Safety
/// `handle` must be null or a valid live handle; if non-null, `identity_id` must be a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_snapshot_json(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(_) => return std::ptr::null_mut(),
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(_) => return std::ptr::null_mut(),
        };
        match hub.snapshot_json_for(id_str) {
            Ok(json) => into_c_string(json),
            Err(_) => std::ptr::null_mut(),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Returns a heap-allocated redacted diagnostics bundle for `identity_id` (`NULL` / `""` => `"default"`).
///
/// # Safety
/// `handle` must be null or a valid live handle; if non-null, `identity_id` must be a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_diagnostics_text(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(_) => return std::ptr::null_mut(),
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(_) => return std::ptr::null_mut(),
        };
        match hub.diagnostics_text_for(id_str) {
            Ok(text) => into_c_string(text),
            Err(_) => std::ptr::null_mut(),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Builds a shareable `ncmesh://` URI for `identity_id` (`NULL` / `""` => `"default"`).
///
/// # Safety
/// `handle` must be null or a valid live handle; if non-null, `identity_id` must be a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_share_uri(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
    permanent_private: bool,
    include_relays: bool,
    include_direct: bool,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(_) => return std::ptr::null_mut(),
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(_) => return std::ptr::null_mut(),
        };
        match hub.share_uri_for_blocking(id_str, permanent_private, include_relays, include_direct)
        {
            Ok(uri) => into_c_string(uri),
            Err(_) => std::ptr::null_mut(),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Pairs/connects to a peer via an `ncmesh://` URI on `identity_id` (`NULL` / `""` => `"default"`).
///
/// # Safety
/// `handle` must be a valid live handle; `uri` (and non-null `identity_id`) must be valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_pair_uri(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
    uri: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let uri_str =
            match unsafe { read_required_str(uri, hub.settings().limits().max_ffi_uri_len()) } {
                Ok(s) => s,
                Err(code) => return code,
            };
        match hub.pair_uri_for_blocking(id_str, uri_str) {
            Ok(_) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Adds a UDP or TCP/443 relay endpoint on `identity_id` (`NULL` / `""` => `"default"`).
///
/// # Safety
/// `handle` must be a valid live handle; `endpoint` (and non-null `identity_id`) must be valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_add_relay(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
    endpoint: *const c_char,
    is_tcp: bool,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let ep = match unsafe {
            read_required_str(endpoint, hub.settings().limits().max_ffi_ident_len())
        } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match hub.add_relay_for_blocking(id_str, ep, is_tcp) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Removes a configured relay endpoint on `identity_id` (`NULL` / `""` => `"default"`).
///
/// # Safety
/// `handle` must be a valid live handle; `endpoint` (and non-null `identity_id`) must be valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_remove_relay(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
    endpoint: *const c_char,
    is_tcp: bool,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let ep = match unsafe {
            read_required_str(endpoint, hub.settings().limits().max_ffi_ident_len())
        } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match hub.remove_relay_for_blocking(id_str, ep, is_tcp) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Restores default operator UDP/TCP relays on `identity_id` (`NULL` / `""` => `"default"`).
///
/// # Safety
/// `handle` must be a valid live handle; if non-null, `identity_id` must be a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_restore_default_relays(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match hub.restore_default_relays_for_blocking(id_str) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Toggles relay-only privacy mode on `identity_id` (`NULL` / `""` => `"default"`).
///
/// # Safety
/// `handle` must be a valid live handle; if non-null, `identity_id` must be a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_set_relay_only(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
    relay_only: bool,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match hub.set_relay_only_for_blocking(id_str, relay_only) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Toggles opt-in community/volunteer edge relay discovery on `identity_id`.
///
/// # Safety
/// `handle` must be a valid live handle; if non-null, `identity_id` must be a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_set_community_relays_enabled(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
    enabled: bool,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match hub.set_community_relays_enabled_for_blocking(id_str, enabled) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Sets or clears the active Exit Node on `identity_id` (`NULL` / `""` => `"default"`).
///
/// # Safety
/// `handle` must be a valid live handle; non-null C string args must be valid NUL-terminated UTF-8.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_set_exit_node(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
    peer_id_or_name: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let target = match unsafe {
            read_optional_str(peer_id_or_name, hub.settings().limits().max_ffi_ident_len())
        } {
            Ok(opt) => opt,
            Err(code) => return code,
        };
        match hub.set_exit_node_for(id_str, target) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Grants or revokes exit-node anti-spoof authorization for a peer on `identity_id`.
///
/// # Safety
/// `handle` must be a valid live handle; `peer_id_or_name` (and non-null `identity_id`) must be valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_set_peer_exit_allowed(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
    peer_id_or_name: *const c_char,
    allowed: bool,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let ident = match unsafe {
            read_required_str(peer_id_or_name, hub.settings().limits().max_ffi_ident_len())
        } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match hub.set_peer_exit_allowed_for(id_str, ident, allowed) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Toggles local `*.mesh` split-DNS interception on `identity_id`.
///
/// # Safety
/// `handle` must be a valid live handle; if non-null, `identity_id` must be a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_set_split_dns(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
    enabled: bool,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match hub.set_split_dns_for(id_str, enabled) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Toggles deterministic CGNAT IPv4 overlay mapping on `identity_id`.
///
/// # Safety
/// `handle` must be a valid live handle; if non-null, `identity_id` must be a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_set_cgnat_ipv4(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
    enabled: bool,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match hub.set_cgnat_ipv4_for(id_str, enabled) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Enables or disables accepting new inbound peer enrollments on `identity_id`
/// (`NULL` / `""` => `"default"`). Persisted atomically and takes effect immediately.
///
/// # Safety
/// `handle` must be a valid live handle; if non-null, `identity_id` must be a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_set_inbound_pairing_allowed(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
    allowed: bool,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match hub.set_inbound_pairing_allowed_for(id_str, allowed) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Triggers a manual path re-probe for a peer on `identity_id`.
///
/// # Safety
/// `handle` must be a valid live handle; `peer_id_or_name` (and non-null `identity_id`) must be valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_reprobe_peer(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
    peer_id_or_name: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let ident = match unsafe {
            read_required_str(peer_id_or_name, hub.settings().limits().max_ffi_ident_len())
        } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match hub.reprobe_peer_for_blocking(id_str, ident) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Renames a peer on `identity_id` without restart.
///
/// # Safety
/// `handle` must be a valid live handle; string args must be valid NUL-terminated C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_rename_peer(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
    peer_id_or_name: *const c_char,
    new_name: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let max_ident = hub.settings().limits().max_ffi_ident_len();
        let ident = match unsafe { read_required_str(peer_id_or_name, max_ident) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let name = match unsafe { read_required_str(new_name, max_ident) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match hub.rename_peer_for(id_str, ident, name) {
            Ok(_) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Immediately kicks/disconnects a peer on `identity_id` without removing or revoking it.
///
/// # Safety
/// `handle` must be a valid live handle; `peer_node_id_hex` (and non-null `identity_id`) must be valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_disconnect_peer(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
    peer_node_id_hex: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let ident = match unsafe {
            read_required_str(
                peer_node_id_hex,
                hub.settings().limits().max_ffi_ident_len(),
            )
        } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let peer_id = match hub.resolve_peer_id_for(id_str, ident) {
            Ok(pid) => pid,
            Err(err) => return map_err(err),
        };
        match hub.disconnect_peer_for_blocking(id_str, peer_id) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Unpairs/removes a peer on `identity_id` (preserving `.seq`/`.floor` anti-replay counters).
///
/// # Safety
/// `handle` must be a valid live handle; `peer_id_or_name` (and non-null `identity_id`) must be valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_remove_peer(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
    peer_id_or_name: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let ident = match unsafe {
            read_required_str(peer_id_or_name, hub.settings().limits().max_ffi_ident_len())
        } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match hub.remove_peer_for_blocking(id_str, ident) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Sends an authenticated E2E diagnostic ping frame to a connected peer on `identity_id`.
///
/// # Safety
/// `handle` must be a valid live handle; `peer_id_or_name` (and non-null `identity_id`) must be valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_ping_peer(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
    peer_id_or_name: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let ident = match unsafe {
            read_required_str(peer_id_or_name, hub.settings().limits().max_ffi_ident_len())
        } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match hub.ping_peer_for_blocking(id_str, ident) {
            Ok(_) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Binds a custom `*.mesh` DNS name to a paired peer on `identity_id` immediately with zero restart.
///
/// # Safety
/// `handle` must be a valid live handle; string args must be valid NUL-terminated C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_bind_dns_name(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
    label: *const c_char,
    peer_id_or_name: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let max_ident = hub.settings().limits().max_ffi_ident_len();
        let label_str = match unsafe { read_required_str(label, max_ident) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let peer_str = match unsafe { read_required_str(peer_id_or_name, max_ident) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match hub.bind_dns_name_for(id_str, label_str, peer_str) {
            Ok(_) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Removes a custom `*.mesh` DNS name binding on `identity_id` immediately with zero restart.
///
/// # Safety
/// `handle` must be a valid live handle; `label` (and non-null `identity_id`) must be valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_unbind_dns_name(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
    label: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        let max_ident = hub.settings().limits().max_ffi_ident_len();
        let label_str = match unsafe { read_required_str(label, max_ident) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match hub.unbind_dns_name_for(id_str, label_str) {
            Ok(()) => NCMESH_VPN_OK,
            Err(err) => map_err(err),
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Exports `identity_id` (`NULL` / `""` => `"default"`) from the hub into an encrypted `.ncmesh-id`
/// JSON result. Caller wipes & frees with `ncmesh_vpn_free_string`.
///
/// # Safety
/// `handle` must be a valid live handle; `passphrase` (and non-null `identity_id`) must be valid C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_export_backup_json(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
    passphrase: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(_) => {
                return into_c_string(ExportIdentityResult::error_json("invalid VPN hub handle"));
            }
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(_) => {
                return into_c_string(ExportIdentityResult::error_json("invalid identity_id"));
            }
        };
        let bcfg = hub.settings().identity_backup();
        let passphrase_str =
            match unsafe { read_required_str(passphrase, bcfg.max_passphrase_bytes()) } {
                Ok(s) => s,
                Err(_) => {
                    return into_c_string(ExportIdentityResult::error_json(
                        "passphrase is missing, empty, or exceeds maximum length",
                    ));
                }
            };
        match hub.export_identity_backup(id_str, passphrase_str) {
            Ok(res) => into_c_string(res.to_ok_json()),
            Err(err) => into_c_string(ExportIdentityResult::error_json(&err.to_string())),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Stops `identity_id` if running, verifies and imports an encrypted `.ncmesh-id` backup into
/// `identity_id` (wrapping non-default seeds under the single master key), and restarts `identity_id`
/// if it was running. Caller frees with `ncmesh_vpn_free_string`.
///
/// # Safety
/// `handle` must be a valid live handle; `armored_backup`, `passphrase`, and non-null `identity_id`
/// must be valid NUL-terminated UTF-8 C strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_identity_import_backup_json(
    handle: *mut NcmeshVpnHandle,
    identity_id: *const c_char,
    armored_backup: *const c_char,
    passphrase: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let hub = match unsafe { handle_ref(handle) } {
            Ok(h) => h,
            Err(_) => {
                return into_c_string(ImportIdentityResult::error_json("invalid VPN hub handle"));
            }
        };
        let id_str = match unsafe { read_identity_id(identity_id, hub.settings()) } {
            Ok(s) => s,
            Err(_) => {
                return into_c_string(ImportIdentityResult::error_json("invalid identity_id"));
            }
        };
        let bcfg = hub.settings().identity_backup();
        let armored_str =
            match unsafe { read_required_str(armored_backup, bcfg.max_armored_bytes()) } {
                Ok(s) => s,
                Err(_) => {
                    return into_c_string(ImportIdentityResult::error_json(
                        "backup payload is missing, empty, or exceeds maximum allowed size",
                    ));
                }
            };
        let passphrase_str =
            match unsafe { read_required_str(passphrase, bcfg.max_passphrase_bytes()) } {
                Ok(s) => s,
                Err(_) => {
                    return into_c_string(ImportIdentityResult::error_json(
                        "passphrase is missing, empty, or exceeds maximum length",
                    ));
                }
            };
        match hub.import_identity_backup_blocking(id_str, armored_str, passphrase_str) {
            Ok(res) => into_c_string(res.to_ok_json()),
            Err(err) => into_c_string(ImportIdentityResult::error_json(&err.to_string())),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

// ============================================================================
// Standalone Directory Backup Export / Import (Backward-Compatible)
// ============================================================================

/// Exports `<seed_dir>/.crypto_seed`, `<state_dir>/peers/*`, and optional desktop state
/// into an ASCII-armored, passphrase-encrypted `.ncmesh-id` JSON result.
///
/// # Safety
/// Every non-null C string argument must point to a valid NUL-terminated UTF-8 string
/// for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_export_identity_backup_json(
    state_dir: *const c_char,
    seed_dir: *const c_char,
    passphrase: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let settings = VpnSettings::default();
        let limits = settings.limits();
        let bcfg = settings.identity_backup();

        let state_dir_str = match unsafe { read_required_str(state_dir, limits.max_ffi_path_len()) }
        {
            Ok(s) => s,
            Err(_) => {
                return into_c_string(ExportIdentityResult::error_json(
                    "invalid or empty state_dir",
                ));
            }
        };
        let seed_dir_opt = match unsafe { read_optional_str(seed_dir, limits.max_ffi_path_len()) } {
            Ok(opt) => opt.map(PathBuf::from),
            Err(_) => {
                return into_c_string(ExportIdentityResult::error_json("invalid seed_dir"));
            }
        };
        let passphrase_str =
            match unsafe { read_required_str(passphrase, bcfg.max_passphrase_bytes()) } {
                Ok(s) => s,
                Err(_) => {
                    return into_c_string(ExportIdentityResult::error_json(
                        "passphrase is missing, empty, or exceeds maximum length",
                    ));
                }
            };

        match export_identity_backup(
            PathBuf::from(state_dir_str).as_path(),
            seed_dir_opt.as_deref(),
            passphrase_str,
            &settings,
        ) {
            Ok(res) => into_c_string(res.to_ok_json()),
            Err(err) => into_c_string(ExportIdentityResult::error_json(&err.to_string())),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Verifies, decrypts, and atomically restores an ASCII-armored `.ncmesh-id` backup
/// into `state_dir` / `seed_dir`, returning a structured JSON result.
///
/// # Safety
/// Every non-null C string argument must point to a valid NUL-terminated UTF-8 string
/// for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_import_identity_backup_json(
    state_dir: *const c_char,
    seed_dir: *const c_char,
    armored_backup: *const c_char,
    passphrase: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let settings = VpnSettings::default();
        let limits = settings.limits();
        let bcfg = settings.identity_backup();

        let state_dir_str = match unsafe { read_required_str(state_dir, limits.max_ffi_path_len()) }
        {
            Ok(s) => s,
            Err(_) => {
                return into_c_string(ImportIdentityResult::error_json(
                    "invalid or empty state_dir",
                ));
            }
        };
        let seed_dir_opt = match unsafe { read_optional_str(seed_dir, limits.max_ffi_path_len()) } {
            Ok(opt) => opt.map(PathBuf::from),
            Err(_) => {
                return into_c_string(ImportIdentityResult::error_json("invalid seed_dir"));
            }
        };
        let armored_str =
            match unsafe { read_required_str(armored_backup, bcfg.max_armored_bytes()) } {
                Ok(s) => s,
                Err(_) => {
                    return into_c_string(ImportIdentityResult::error_json(
                        "backup payload is missing, empty, or exceeds maximum allowed size",
                    ));
                }
            };
        let passphrase_str =
            match unsafe { read_required_str(passphrase, bcfg.max_passphrase_bytes()) } {
                Ok(s) => s,
                Err(_) => {
                    return into_c_string(ImportIdentityResult::error_json(
                        "passphrase is missing, empty, or exceeds maximum length",
                    ));
                }
            };

        match import_identity_backup(
            PathBuf::from(state_dir_str).as_path(),
            seed_dir_opt.as_deref(),
            armored_str,
            passphrase_str,
            &settings,
        ) {
            Ok(res) => into_c_string(res.to_ok_json()),
            Err(err) => into_c_string(ImportIdentityResult::error_json(&err.to_string())),
        }
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Wipes and frees a string returned by `ncmesh_vpn_*`.
///
/// # Safety
/// `ptr` must be null or a unique pointer previously returned by `ncmesh_vpn_*`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_free_string(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if ptr.is_null() {
            return;
        }
        let cstr = unsafe { CString::from_raw(ptr) };
        let mut bytes = cstr.into_bytes_with_nul();
        // Wipe freed buffers in case the caller held a private share URI.
        wipe_bytes(&mut bytes);
    }));
}

// ============================================================================
// Cross-Platform Hardware Security Key Custody (.crypto_seed.hwkey)
// ============================================================================

/// Securely overwrites `len` bytes at `buf` using `mesh_crypto_wipe`.
///
/// # Safety
/// If `len > 0`, `buf` must be a valid writable pointer to at least `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_wipe_bytes(buf: *mut u8, len: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if buf.is_null() || len == 0 {
            return;
        }
        let slice = unsafe { std::slice::from_raw_parts_mut(buf, len) };
        wipe_bytes(slice);
    }));
}

/// Generates a fresh 32-byte CSPRNG challenge/salt encoded as 64 lowercase hex characters.
///
/// # Safety
/// Caller must free the returned string with `ncmesh_vpn_free_string`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_hwkey_generate_challenge_hex() -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| match hwkey_generate_challenge_hex() {
        Ok(hex) => into_c_string(hex),
        Err(_) => std::ptr::null_mut(),
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Inspects `<seed_dir>` for `.crypto_seed.hwkey` and `.crypto_seed`, returning a JSON summary.
///
/// # Safety
/// Non-null string arguments must be valid NUL-terminated UTF-8.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_hwkey_inspect_json(
    state_dir: *const c_char,
    seed_dir: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let settings = VpnSettings::default();
        let limits = settings.limits();
        let state_dir_str = match unsafe { read_required_str(state_dir, limits.max_ffi_path_len()) }
        {
            Ok(s) => s,
            Err(_) => return into_c_string(hwkey_error_json("invalid or empty state_dir")),
        };
        let seed_dir_opt = match unsafe { read_optional_str(seed_dir, limits.max_ffi_path_len()) } {
            Ok(opt) => opt.map(PathBuf::from),
            Err(_) => return into_c_string(hwkey_error_json("invalid seed_dir")),
        };
        into_c_string(hwkey_inspect_json(
            PathBuf::from(state_dir_str).as_path(),
            seed_dir_opt.as_deref(),
            &settings,
        ))
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Seals `.crypto_seed` (or generates a new 32-byte seed) into `.crypto_seed.hwkey`.
///
/// # Safety
/// Non-null string arguments must be valid NUL-terminated UTF-8; `secret` must point to
/// `secret_len` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_hwkey_enroll_json(
    state_dir: *const c_char,
    seed_dir: *const c_char,
    slot_meta_json: *const c_char,
    secret: *const u8,
    secret_len: usize,
    generate_if_missing: bool,
    keep_plaintext: bool,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let settings = VpnSettings::default();
        let limits = settings.limits();
        let hcfg = settings.hwkey();
        let state_dir_str = match unsafe { read_required_str(state_dir, limits.max_ffi_path_len()) }
        {
            Ok(s) => s,
            Err(_) => return into_c_string(hwkey_error_json("invalid or empty state_dir")),
        };
        let seed_dir_opt = match unsafe { read_optional_str(seed_dir, limits.max_ffi_path_len()) } {
            Ok(opt) => opt.map(PathBuf::from),
            Err(_) => return into_c_string(hwkey_error_json("invalid seed_dir")),
        };
        let meta_str = match unsafe {
            read_required_str(slot_meta_json, hcfg.max_slot_meta_json_bytes())
        } {
            Ok(s) => s,
            Err(_) => return into_c_string(hwkey_error_json("invalid or empty slot_meta_json")),
        };
        if secret.is_null()
            || secret_len < hcfg.min_secret_len()
            || secret_len > hcfg.max_secret_len()
        {
            return into_c_string(hwkey_error_json("invalid hardware key secret buffer"));
        }
        let secret_slice = unsafe { std::slice::from_raw_parts(secret, secret_len) };
        into_c_string(hwkey_enroll_json(
            PathBuf::from(state_dir_str).as_path(),
            seed_dir_opt.as_deref(),
            meta_str,
            secret_slice,
            generate_if_missing,
            keep_plaintext,
            &settings,
        ))
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Unwraps `.crypto_seed.hwkey` with an enrolled slot and appends a backup hardware key slot.
///
/// # Safety
/// Non-null string arguments must be valid NUL-terminated UTF-8; secret pointers must be valid
/// for their respective lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_hwkey_add_slot_json(
    state_dir: *const c_char,
    seed_dir: *const c_char,
    unlock_slot_selector: *const c_char,
    unlock_secret: *const u8,
    unlock_secret_len: usize,
    new_slot_meta_json: *const c_char,
    new_secret: *const u8,
    new_secret_len: usize,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let settings = VpnSettings::default();
        let limits = settings.limits();
        let hcfg = settings.hwkey();
        let state_dir_str = match unsafe { read_required_str(state_dir, limits.max_ffi_path_len()) }
        {
            Ok(s) => s,
            Err(_) => return into_c_string(hwkey_error_json("invalid or empty state_dir")),
        };
        let seed_dir_opt = match unsafe { read_optional_str(seed_dir, limits.max_ffi_path_len()) } {
            Ok(opt) => opt.map(PathBuf::from),
            Err(_) => return into_c_string(hwkey_error_json("invalid seed_dir")),
        };
        let unlock_sel =
            match unsafe { read_required_str(unlock_slot_selector, hcfg.max_label_len()) } {
                Ok(s) => s,
                Err(_) => return into_c_string(hwkey_error_json("invalid unlock_slot_selector")),
            };
        let meta_str =
            match unsafe { read_required_str(new_slot_meta_json, hcfg.max_slot_meta_json_bytes()) }
            {
                Ok(s) => s,
                Err(_) => return into_c_string(hwkey_error_json("invalid new_slot_meta_json")),
            };
        if unlock_secret.is_null()
            || unlock_secret_len < hcfg.min_secret_len()
            || unlock_secret_len > hcfg.max_secret_len()
            || new_secret.is_null()
            || new_secret_len < hcfg.min_secret_len()
            || new_secret_len > hcfg.max_secret_len()
        {
            return into_c_string(hwkey_error_json("invalid hardware key secret buffer"));
        }
        let unlock_slice = unsafe { std::slice::from_raw_parts(unlock_secret, unlock_secret_len) };
        let new_slice = unsafe { std::slice::from_raw_parts(new_secret, new_secret_len) };
        into_c_string(hwkey_add_slot_json(
            PathBuf::from(state_dir_str).as_path(),
            seed_dir_opt.as_deref(),
            unlock_sel,
            unlock_slice,
            meta_str,
            new_slice,
            &settings,
        ))
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Verifies an enrolled slot + hardware secret against `.crypto_seed.hwkey`.
///
/// # Safety
/// Non-null string arguments must be valid NUL-terminated UTF-8; `secret` must be valid for `secret_len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_hwkey_verify_json(
    state_dir: *const c_char,
    seed_dir: *const c_char,
    slot_selector: *const c_char,
    secret: *const u8,
    secret_len: usize,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let settings = VpnSettings::default();
        let limits = settings.limits();
        let hcfg = settings.hwkey();
        let state_dir_str = match unsafe { read_required_str(state_dir, limits.max_ffi_path_len()) }
        {
            Ok(s) => s,
            Err(_) => return into_c_string(hwkey_error_json("invalid or empty state_dir")),
        };
        let seed_dir_opt = match unsafe { read_optional_str(seed_dir, limits.max_ffi_path_len()) } {
            Ok(opt) => opt.map(PathBuf::from),
            Err(_) => return into_c_string(hwkey_error_json("invalid seed_dir")),
        };
        let sel = match unsafe { read_required_str(slot_selector, hcfg.max_label_len()) } {
            Ok(s) => s,
            Err(_) => return into_c_string(hwkey_error_json("invalid slot_selector")),
        };
        if secret.is_null()
            || secret_len < hcfg.min_secret_len()
            || secret_len > hcfg.max_secret_len()
        {
            return into_c_string(hwkey_error_json("invalid hardware key secret buffer"));
        }
        let secret_slice = unsafe { std::slice::from_raw_parts(secret, secret_len) };
        into_c_string(hwkey_verify_json(
            PathBuf::from(state_dir_str).as_path(),
            seed_dir_opt.as_deref(),
            sel,
            secret_slice,
            &settings,
        ))
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Unwraps the 32-byte `.crypto_seed` from `.crypto_seed.hwkey` into `out_seed_32`.
/// Refuses if a plaintext `.crypto_seed` coexists on disk.
///
/// # Safety
/// Non-null string arguments must be valid NUL-terminated UTF-8; `secret` must point to
/// `secret_len` readable bytes; `out_seed_32` must point to 32 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_hwkey_unwrap_seed(
    state_dir: *const c_char,
    seed_dir: *const c_char,
    slot_selector: *const c_char,
    secret: *const u8,
    secret_len: usize,
    out_seed_32: *mut u8,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let settings = VpnSettings::default();
        let limits = settings.limits();
        let hcfg = settings.hwkey();
        if out_seed_32.is_null() {
            return NCMESH_VPN_ERR_INVALID_ARG;
        }
        let state_dir_str = match unsafe { read_required_str(state_dir, limits.max_ffi_path_len()) }
        {
            Ok(s) => s,
            Err(code) => return code,
        };
        let seed_dir_opt = match unsafe { read_optional_str(seed_dir, limits.max_ffi_path_len()) } {
            Ok(opt) => opt.map(PathBuf::from),
            Err(code) => return code,
        };
        let sel = match unsafe { read_required_str(slot_selector, hcfg.max_label_len()) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        if secret.is_null()
            || secret_len < hcfg.min_secret_len()
            || secret_len > hcfg.max_secret_len()
        {
            return NCMESH_VPN_ERR_INVALID_ARG;
        }
        let secret_slice = unsafe { std::slice::from_raw_parts(secret, secret_len) };
        match hwkey_unwrap_seed(
            PathBuf::from(state_dir_str).as_path(),
            seed_dir_opt.as_deref(),
            sel,
            secret_slice,
            &settings,
        ) {
            Ok(seed) => {
                let dst = unsafe { std::slice::from_raw_parts_mut(out_seed_32, 32) };
                dst.copy_from_slice(seed.as_bytes());
                NCMESH_VPN_OK
            }
            Err(_) => NCMESH_VPN_ERR_INTERNAL,
        }
    }))
    .unwrap_or(NCMESH_VPN_ERR_PANIC)
}

/// Removes an enrolled hardware key slot (refuses removing the last remaining slot).
///
/// # Safety
/// Non-null string arguments must be valid NUL-terminated UTF-8.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_hwkey_remove_slot_json(
    state_dir: *const c_char,
    seed_dir: *const c_char,
    slot_selector: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let settings = VpnSettings::default();
        let limits = settings.limits();
        let hcfg = settings.hwkey();
        let state_dir_str = match unsafe { read_required_str(state_dir, limits.max_ffi_path_len()) }
        {
            Ok(s) => s,
            Err(_) => return into_c_string(hwkey_error_json("invalid or empty state_dir")),
        };
        let seed_dir_opt = match unsafe { read_optional_str(seed_dir, limits.max_ffi_path_len()) } {
            Ok(opt) => opt.map(PathBuf::from),
            Err(_) => return into_c_string(hwkey_error_json("invalid seed_dir")),
        };
        let sel = match unsafe { read_required_str(slot_selector, hcfg.max_label_len()) } {
            Ok(s) => s,
            Err(_) => return into_c_string(hwkey_error_json("invalid slot_selector")),
        };
        into_c_string(hwkey_remove_slot_json(
            PathBuf::from(state_dir_str).as_path(),
            seed_dir_opt.as_deref(),
            sel,
            &settings,
        ))
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// Unseals `.crypto_seed.hwkey` back into a `0600` plaintext `.crypto_seed` on disk.
///
/// # Safety
/// Non-null string arguments must be valid NUL-terminated UTF-8; `secret` must be valid for `secret_len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ncmesh_vpn_hwkey_unseal_json(
    state_dir: *const c_char,
    seed_dir: *const c_char,
    slot_selector: *const c_char,
    secret: *const u8,
    secret_len: usize,
    keep_sealed: bool,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let settings = VpnSettings::default();
        let limits = settings.limits();
        let hcfg = settings.hwkey();
        let state_dir_str = match unsafe { read_required_str(state_dir, limits.max_ffi_path_len()) }
        {
            Ok(s) => s,
            Err(_) => return into_c_string(hwkey_error_json("invalid or empty state_dir")),
        };
        let seed_dir_opt = match unsafe { read_optional_str(seed_dir, limits.max_ffi_path_len()) } {
            Ok(opt) => opt.map(PathBuf::from),
            Err(_) => return into_c_string(hwkey_error_json("invalid seed_dir")),
        };
        let sel = match unsafe { read_required_str(slot_selector, hcfg.max_label_len()) } {
            Ok(s) => s,
            Err(_) => return into_c_string(hwkey_error_json("invalid slot_selector")),
        };
        if secret.is_null()
            || secret_len < hcfg.min_secret_len()
            || secret_len > hcfg.max_secret_len()
        {
            return into_c_string(hwkey_error_json("invalid hardware key secret buffer"));
        }
        let secret_slice = unsafe { std::slice::from_raw_parts(secret, secret_len) };
        into_c_string(hwkey_unseal_json(
            PathBuf::from(state_dir_str).as_path(),
            seed_dir_opt.as_deref(),
            sel,
            secret_slice,
            keep_sealed,
            &settings,
        ))
    }))
    .unwrap_or(std::ptr::null_mut())
}
