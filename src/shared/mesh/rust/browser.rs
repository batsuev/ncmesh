//! What a page provides to a peer: relay connections, storage and randomness.
use wasm_bindgen::prelude::*;

pub use crate::rt::JoinHandle;

#[wasm_bindgen]
extern "C" {
    /// The object behind [`crate::service::MeshServiceConfig::host`].
    /// `src/bindings/browser/peer.mjs` implements it.
    #[derive(Clone)]
    pub type Host;

    /// Connect to `webrtc://ip:port`. Datagrams arrive through `on_datagram`
    /// and `on_close` runs at most once.
    #[wasm_bindgen(method, catch, js_name = openRelay)]
    pub(crate) async fn open_relay(
        this: &Host,
        url: &str,
        on_datagram: &js_sys::Function,
        on_close: &js_sys::Function,
    ) -> Result<RelayChannel, JsValue>;

    /// The IP addresses of a relay's hostname, as an array of strings.
    #[wasm_bindgen(method, catch)]
    pub(crate) async fn lookup(this: &Host, hostname: &str) -> Result<js_sys::Array, JsValue>;

    /// Every record the app stored, as an array of `[name, Uint8Array]`.
    #[wasm_bindgen(method, catch)]
    pub(crate) async fn load(this: &Host) -> Result<js_sys::Array, JsValue>;

    /// Store one record. Must resolve only once the record is durable.
    #[wasm_bindgen(method, catch)]
    pub(crate) async fn put(this: &Host, name: &str, value: Vec<u8>) -> Result<(), JsValue>;

    pub(crate) type RelayChannel;

    /// Copies the datagram. Returns false if it was dropped.
    #[wasm_bindgen(method, catch)]
    pub(crate) fn send(this: &RelayChannel, datagram: &[u8]) -> Result<bool, JsValue>;

    #[wasm_bindgen(method)]
    pub(crate) fn close(this: &RelayChannel);

    #[wasm_bindgen(js_namespace = crypto, js_name = getRandomValues, catch)]
    fn get_random_values(out: &mut [u8]) -> Result<(), JsValue>;
}

/// Called by src/backend_wasm.c for every random byte.
#[unsafe(no_mangle)]
unsafe extern "C" fn mesh_wasm_random(out: *mut u8, len: usize) -> i32 {
    // The limit of one getRandomValues call.
    const MAX: usize = 65_536;
    let out = unsafe { std::slice::from_raw_parts_mut(out, len) };
    i32::from(
        out.chunks_mut(MAX)
            .all(|chunk| get_random_values(chunk).is_ok()),
    )
}
