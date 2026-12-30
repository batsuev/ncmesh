//! Panic-safe C99 ABI over `VoiceEngine` for Android JNI (`ncmesh_voice_jni.c`).
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::ptr;
use std::slice;
use std::sync::Arc;

use crate::engine::{VoiceEngine, VoiceEngineConfig};
use crate::settings::VoiceCoreSettings;

#[repr(C)]
pub struct ncmesh_voice_engine {
    inner: VoiceEngine,
}

pub type NcmeshVoiceAudioCb = Option<
    unsafe extern "C" fn(
        peer_id: *const c_char,
        codec: u8,
        flags: u8,
        seq: u32,
        level: u8,
        payload: *const u8,
        payload_len: usize,
        ctx: *mut c_void,
    ),
>;

pub type NcmeshVoiceEventCb =
    Option<unsafe extern "C" fn(event_json: *const c_char, ctx: *mut c_void)>;

struct SendPtr(*mut c_void);
unsafe impl Send for SendPtr {}
unsafe impl Sync for SendPtr {}
impl SendPtr {
    fn as_ptr(&self) -> *mut c_void {
        self.0
    }
}

fn write_err(err_buf: *mut c_char, err_len: usize, msg: &str) {
    if err_buf.is_null() || err_len == 0 {
        return;
    }
    let bytes = msg.as_bytes();
    let copy_len = bytes.len().min(err_len - 1);
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), err_buf.cast::<u8>(), copy_len);
        *err_buf.add(copy_len) = 0;
    }
}

fn cstr_to_string(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let c = unsafe { CStr::from_ptr(ptr) };
    Some(c.to_string_lossy().into_owned())
}

fn into_c_string(s: String) -> *mut c_char {
    CString::new(s)
        .or_else(|_| CString::new("{\"error\":\"nul byte in string\"}"))
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn ncmesh_voice_engine_new(
    state_dir: *const c_char,
    seed_dir: *const c_char,
    display_name: *const c_char,
    listen_addr: *const c_char,
    relays_csv: *const c_char,
    use_default_relays: c_int,
    err_buf: *mut c_char,
    err_len: usize,
) -> *mut ncmesh_voice_engine {
    let res = catch_unwind(AssertUnwindSafe(|| {
        let Some(state_str) = cstr_to_string(state_dir).filter(|s| !s.is_empty()) else {
            return Err("state_dir is required".to_string());
        };
        let seed_path = cstr_to_string(seed_dir)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let name = cstr_to_string(display_name)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "Android".to_string());
        let listen_str = cstr_to_string(listen_addr)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "[::]:0".to_string());
        let listen: SocketAddr = listen_str
            .parse()
            .map_err(|e| format!("invalid listen_addr '{listen_str}': {e}"))?;
        let relays: Vec<String> = cstr_to_string(relays_csv)
            .unwrap_or_default()
            .split([',', '\n', ';'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();

        let cfg = VoiceEngineConfig {
            state_dir: PathBuf::from(state_str),
            seed_dir: seed_path,
            display_name: name,
            listen_addr: listen,
            relays,
            use_default_relays: use_default_relays != 0,
            settings: VoiceCoreSettings::default(),
        };
        let eng = VoiceEngine::new(cfg)?;
        Ok(Box::into_raw(Box::new(ncmesh_voice_engine { inner: eng })))
    }));

    match res {
        Ok(Ok(ptr)) => ptr,
        Ok(Err(e)) => {
            write_err(err_buf, err_len, &e);
            ptr::null_mut()
        }
        Err(_) => {
            write_err(err_buf, err_len, "panic in ncmesh_voice_engine_new");
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ncmesh_voice_engine_start(
    eng: *mut ncmesh_voice_engine,
    err_buf: *mut c_char,
    err_len: usize,
) -> c_int {
    if eng.is_null() {
        write_err(err_buf, err_len, "null engine");
        return -1;
    }
    let res = catch_unwind(AssertUnwindSafe(|| unsafe { (*eng).inner.start() }));
    match res {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            write_err(err_buf, err_len, &e);
            -1
        }
        Err(_) => {
            write_err(err_buf, err_len, "panic in ncmesh_voice_engine_start");
            -1
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ncmesh_voice_engine_stop(eng: *mut ncmesh_voice_engine) {
    if eng.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        (*eng).inner.stop();
    }));
}

#[unsafe(no_mangle)]
pub extern "C" fn ncmesh_voice_engine_free(eng: *mut ncmesh_voice_engine) {
    if eng.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        drop(Box::from_raw(eng));
    }));
}

#[unsafe(no_mangle)]
pub extern "C" fn ncmesh_voice_set_audio_callback(
    eng: *mut ncmesh_voice_engine,
    cb: NcmeshVoiceAudioCb,
    ctx: *mut c_void,
) {
    if eng.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let eng_ref = unsafe { &(*eng).inner };
        match cb {
            Some(func) => {
                let ctx_ptr = SendPtr(ctx);
                eng_ref.set_audio_callback(Some(Arc::new(
                    move |peer_id, codec, flags, seq, level, payload| {
                        let Ok(c_peer) = CString::new(peer_id) else {
                            return;
                        };
                        unsafe {
                            func(
                                c_peer.as_ptr(),
                                codec,
                                flags,
                                seq,
                                level,
                                payload.as_ptr(),
                                payload.len(),
                                ctx_ptr.as_ptr(),
                            );
                        }
                    },
                )));
            }
            None => eng_ref.set_audio_callback(None),
        }
    }));
}

#[unsafe(no_mangle)]
pub extern "C" fn ncmesh_voice_set_event_callback(
    eng: *mut ncmesh_voice_engine,
    cb: NcmeshVoiceEventCb,
    ctx: *mut c_void,
) {
    if eng.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let eng_ref = unsafe { &(*eng).inner };
        match cb {
            Some(func) => {
                let ctx_ptr = SendPtr(ctx);
                eng_ref.set_event_callback(Some(Arc::new(move |json| {
                    let Ok(c_json) = CString::new(json) else {
                        return;
                    };
                    unsafe {
                        func(c_json.as_ptr(), ctx_ptr.as_ptr());
                    }
                })));
            }
            None => eng_ref.set_event_callback(None),
        }
    }));
}

#[unsafe(no_mangle)]
pub extern "C" fn ncmesh_voice_send_audio_frame(
    eng: *mut ncmesh_voice_engine,
    codec: u8,
    speaking: c_int,
    dtx: c_int,
    level: u8,
    payload: *const u8,
    payload_len: usize,
) -> c_int {
    if eng.is_null() || payload.is_null() || payload_len == 0 {
        return -1;
    }
    let res = catch_unwind(AssertUnwindSafe(|| unsafe {
        let bytes = slice::from_raw_parts(payload, payload_len);
        (*eng)
            .inner
            .send_audio_frame(codec, speaking != 0, dtx != 0, level, bytes)
    }));
    match res {
        Ok(true) => 0,
        _ => -1,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ncmesh_voice_create_room(
    eng: *mut ncmesh_voice_engine,
    room_name: *const c_char,
    err_buf: *mut c_char,
    err_len: usize,
) -> *mut c_char {
    if eng.is_null() {
        write_err(err_buf, err_len, "null engine");
        return ptr::null_mut();
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let name = cstr_to_string(room_name).unwrap_or_default();
        unsafe { (*eng).inner.create_room(&name) }
    }));
    match res {
        Ok(Ok(invite)) => into_c_string(invite),
        Ok(Err(e)) => {
            write_err(err_buf, err_len, &e);
            ptr::null_mut()
        }
        Err(_) => {
            write_err(err_buf, err_len, "panic in ncmesh_voice_create_room");
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ncmesh_voice_join_room(
    eng: *mut ncmesh_voice_engine,
    invite_token: *const c_char,
    err_buf: *mut c_char,
    err_len: usize,
) -> c_int {
    if eng.is_null() {
        write_err(err_buf, err_len, "null engine");
        return -1;
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let Some(inv) = cstr_to_string(invite_token) else {
            return Err("missing invite token".to_string());
        };
        unsafe { (*eng).inner.join_room(&inv) }
    }));
    match res {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            write_err(err_buf, err_len, &e);
            -1
        }
        Err(_) => {
            write_err(err_buf, err_len, "panic in ncmesh_voice_join_room");
            -1
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ncmesh_voice_place_call(
    eng: *mut ncmesh_voice_engine,
    call_address: *const c_char,
    room_name: *const c_char,
    err_buf: *mut c_char,
    err_len: usize,
) -> *mut c_char {
    if eng.is_null() {
        write_err(err_buf, err_len, "null engine");
        return ptr::null_mut();
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let Some(addr) = cstr_to_string(call_address) else {
            return Err("missing call address".to_string());
        };
        let rname = cstr_to_string(room_name);
        unsafe { (*eng).inner.place_call(&addr, rname.as_deref()) }
    }));
    match res {
        Ok(Ok(call_id)) => into_c_string(call_id),
        Ok(Err(e)) => {
            write_err(err_buf, err_len, &e);
            ptr::null_mut()
        }
        Err(_) => {
            write_err(err_buf, err_len, "panic in ncmesh_voice_place_call");
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ncmesh_voice_cancel_outgoing_ring(eng: *mut ncmesh_voice_engine) -> c_int {
    if eng.is_null() {
        return -1;
    }
    let res = catch_unwind(AssertUnwindSafe(|| unsafe {
        (*eng).inner.cancel_outgoing_ring();
    }));
    if res.is_ok() { 0 } else { -1 }
}

#[unsafe(no_mangle)]
pub extern "C" fn ncmesh_voice_accept_incoming_call(
    eng: *mut ncmesh_voice_engine,
    call_id: *const c_char,
    err_buf: *mut c_char,
    err_len: usize,
) -> c_int {
    if eng.is_null() {
        write_err(err_buf, err_len, "null engine");
        return -1;
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let Some(cid) = cstr_to_string(call_id) else {
            return Err("missing call_id".to_string());
        };
        unsafe { (*eng).inner.accept_incoming_call(&cid) }
    }));
    match res {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            write_err(err_buf, err_len, &e);
            -1
        }
        Err(_) => {
            write_err(
                err_buf,
                err_len,
                "panic in ncmesh_voice_accept_incoming_call",
            );
            -1
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ncmesh_voice_decline_incoming_call(
    eng: *mut ncmesh_voice_engine,
    call_id: *const c_char,
    reason: *const c_char,
) -> c_int {
    if eng.is_null() {
        return -1;
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let cid = cstr_to_string(call_id).unwrap_or_default();
        let why = cstr_to_string(reason).unwrap_or_else(|| "declined".to_string());
        unsafe { (*eng).inner.decline_incoming_call(&cid, &why) }
    }));
    match res {
        Ok(true) => 0,
        _ => -1,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ncmesh_voice_leave_call(eng: *mut ncmesh_voice_engine) -> c_int {
    if eng.is_null() {
        return -1;
    }
    let res = catch_unwind(AssertUnwindSafe(|| unsafe { (*eng).inner.leave_call() }));
    match res {
        Ok(Ok(())) => 0,
        _ => -1,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ncmesh_voice_set_muted(eng: *mut ncmesh_voice_engine, muted: c_int) -> c_int {
    if eng.is_null() {
        return -1;
    }
    let res = catch_unwind(AssertUnwindSafe(|| unsafe {
        (*eng).inner.set_muted(muted != 0);
    }));
    if res.is_ok() { 0 } else { -1 }
}

#[unsafe(no_mangle)]
pub extern "C" fn ncmesh_voice_set_room_locked(
    eng: *mut ncmesh_voice_engine,
    locked: c_int,
    err_buf: *mut c_char,
    err_len: usize,
) -> c_int {
    if eng.is_null() {
        write_err(err_buf, err_len, "null engine");
        return -1;
    }
    let res = catch_unwind(AssertUnwindSafe(|| unsafe {
        (*eng).inner.set_room_locked(locked != 0)
    }));
    match res {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            write_err(err_buf, err_len, &e);
            -1
        }
        Err(_) => {
            write_err(err_buf, err_len, "panic in ncmesh_voice_set_room_locked");
            -1
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ncmesh_voice_set_display_name(
    eng: *mut ncmesh_voice_engine,
    display_name: *const c_char,
) -> c_int {
    if eng.is_null() {
        return -1;
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let name = cstr_to_string(display_name).unwrap_or_default();
        unsafe { (*eng).inner.set_display_name(&name) };
    }));
    if res.is_ok() { 0 } else { -1 }
}

#[unsafe(no_mangle)]
pub extern "C" fn ncmesh_voice_get_status_json(eng: *mut ncmesh_voice_engine) -> *mut c_char {
    if eng.is_null() {
        return ptr::null_mut();
    }
    let res = catch_unwind(AssertUnwindSafe(|| {
        let snap = unsafe { (*eng).inner.status_snapshot() };
        serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string())
    }));
    match res {
        Ok(json) => into_c_string(json),
        Err(_) => ptr::null_mut(),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn ncmesh_voice_free_str(ptr: *mut c_char) {
    if ptr.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        drop(CString::from_raw(ptr));
    }));
}
