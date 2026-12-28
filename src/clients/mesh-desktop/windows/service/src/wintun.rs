//! Safe dynamic bindings for WireGuard's `wintun.dll` user-mode L3 TUN driver.
//!
//! Loads `wintun.dll` using `LoadLibraryExW` with `LOAD_LIBRARY_SEARCH_APPLICATION_DIR |
//! LOAD_LIBRARY_SEARCH_SYSTEM32` (or an explicit validated path) to prevent DLL search-order
//! hijacking, and enforces strict RAII teardown (`WintunEndSession` -> `WintunCloseAdapter`
//! -> `FreeLibrary`).

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::path::Path;
    use std::sync::Arc;

    use windows_sys::Win32::Foundation::{
        CloseHandle, FreeLibrary, HANDLE, HMODULE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
        LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForMultipleObjects};
    use windows_sys::core::{GUID, PCWSTR};

    type WintunAdapterHandle = *mut c_void;
    type WintunSessionHandle = *mut c_void;

    type FnCreateAdapter =
        unsafe extern "system" fn(PCWSTR, PCWSTR, *const GUID) -> WintunAdapterHandle;
    type FnOpenAdapter = unsafe extern "system" fn(PCWSTR) -> WintunAdapterHandle;
    type FnCloseAdapter = unsafe extern "system" fn(WintunAdapterHandle);
    type FnGetAdapterLuid = unsafe extern "system" fn(WintunAdapterHandle, *mut u64);
    type FnGetRunningDriverVersion = unsafe extern "system" fn() -> u32;
    type FnStartSession =
        unsafe extern "system" fn(WintunAdapterHandle, u32) -> WintunSessionHandle;
    type FnEndSession = unsafe extern "system" fn(WintunSessionHandle);
    type FnGetReadWaitEvent = unsafe extern "system" fn(WintunSessionHandle) -> HANDLE;
    type FnReceivePacket = unsafe extern "system" fn(WintunSessionHandle, *mut u32) -> *mut u8;
    type FnReleaseReceivePacket = unsafe extern "system" fn(WintunSessionHandle, *const u8);
    type FnAllocateSendPacket = unsafe extern "system" fn(WintunSessionHandle, u32) -> *mut u8;
    type FnSendPacket = unsafe extern "system" fn(WintunSessionHandle, *const u8);

    struct WintunVtable {
        module: HMODULE,
        create_adapter: FnCreateAdapter,
        open_adapter: FnOpenAdapter,
        close_adapter: FnCloseAdapter,
        get_adapter_luid: FnGetAdapterLuid,
        get_running_driver_version: FnGetRunningDriverVersion,
        start_session: FnStartSession,
        end_session: FnEndSession,
        get_read_wait_event: FnGetReadWaitEvent,
        receive_packet: FnReceivePacket,
        release_receive_packet: FnReleaseReceivePacket,
        allocate_send_packet: FnAllocateSendPacket,
        send_packet: FnSendPacket,
    }

    // SAFETY: Win32 module handle and Wintun function pointers are process-wide and thread-safe.
    unsafe impl Send for WintunVtable {}
    unsafe impl Sync for WintunVtable {}

    impl Drop for WintunVtable {
        fn drop(&mut self) {
            if !self.module.is_null() {
                unsafe {
                    FreeLibrary(self.module);
                }
            }
        }
    }

    /// Loaded `wintun.dll` instance.
    #[derive(Clone)]
    pub struct WintunLib {
        inner: Arc<WintunVtable>,
    }

    unsafe fn load_sym<T>(module: HMODULE, name: &[u8]) -> Result<T, String> {
        let ptr = unsafe { GetProcAddress(module, name.as_ptr()) }.ok_or_else(|| {
            let sym = String::from_utf8_lossy(&name[..name.len().saturating_sub(1)]);
            format!("wintun.dll missing required symbol '{sym}'")
        })?;
        Ok(unsafe { std::mem::transmute_copy(&ptr) })
    }

    impl WintunLib {
        /// Loads `wintun.dll` from an explicit path (if it has a parent directory) or from
        /// the safe application directory / System32 search order.
        pub fn load(dll_path: &Path) -> Result<Self, String> {
            let wide: Vec<u16> = dll_path
                .as_os_str()
                .to_string_lossy()
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let flags = if dll_path.is_absolute() {
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32
            } else {
                LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32
            };
            let module = unsafe { LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), flags) };
            if module.is_null() {
                let err = std::io::Error::last_os_error();
                return Err(format!(
                    "failed to load Wintun library '{}': {err}",
                    dll_path.display()
                ));
            }
            let vtable = unsafe {
                WintunVtable {
                    module,
                    create_adapter: load_sym(module, b"WintunCreateAdapter\0")?,
                    open_adapter: load_sym(module, b"WintunOpenAdapter\0")?,
                    close_adapter: load_sym(module, b"WintunCloseAdapter\0")?,
                    get_adapter_luid: load_sym(module, b"WintunGetAdapterLUID\0")?,
                    get_running_driver_version: load_sym(
                        module,
                        b"WintunGetRunningDriverVersion\0",
                    )?,
                    start_session: load_sym(module, b"WintunStartSession\0")?,
                    end_session: load_sym(module, b"WintunEndSession\0")?,
                    get_read_wait_event: load_sym(module, b"WintunGetReadWaitEvent\0")?,
                    receive_packet: load_sym(module, b"WintunReceivePacket\0")?,
                    release_receive_packet: load_sym(module, b"WintunReleaseReceivePacket\0")?,
                    allocate_send_packet: load_sym(module, b"WintunAllocateSendPacket\0")?,
                    send_packet: load_sym(module, b"WintunSendPacket\0")?,
                }
            };
            Ok(Self {
                inner: Arc::new(vtable),
            })
        }

        pub fn running_driver_version(&self) -> u32 {
            unsafe { (self.inner.get_running_driver_version)() }
        }

        /// Opens an existing Wintun adapter by name or creates a fresh one with a deterministic GUID.
        pub fn open_or_create_adapter(
            &self,
            name: &str,
            tunnel_type: &str,
        ) -> Result<WintunAdapter, String> {
            let name_w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            let type_w: Vec<u16> = tunnel_type
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();

            let mut handle = unsafe { (self.inner.open_adapter)(name_w.as_ptr()) };
            if handle.is_null() {
                let guid = deterministic_adapter_guid(name);
                handle =
                    unsafe { (self.inner.create_adapter)(name_w.as_ptr(), type_w.as_ptr(), &guid) };
            }
            if handle.is_null() {
                let err = std::io::Error::last_os_error();
                return Err(format!(
                    "WintunCreateAdapter('{name}') failed (requires Administrator/SYSTEM): {err}"
                ));
            }
            let mut luid = 0u64;
            unsafe { (self.inner.get_adapter_luid)(handle, &mut luid) };
            Ok(WintunAdapter {
                lib: Arc::clone(&self.inner),
                handle,
                luid,
                name: name.to_string(),
            })
        }
    }

    fn deterministic_adapter_guid(name: &str) -> GUID {
        // Stable FNV-1a 128-bit hash tagged as RFC 4122 v4-shaped GUID so Windows keeps
        // consistent firewall/network profile association for the same adapter name.
        let mut h: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
        for b in b"ncmesh-wintun-adapter:".iter().chain(name.as_bytes()) {
            h ^= u128::from(*b);
            h = h.wrapping_mul(0x0000_0000_0100_0000_0000_0000_0000_013b);
        }
        let mut bytes = h.to_be_bytes();
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        GUID {
            data1: u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            data2: u16::from_be_bytes([bytes[4], bytes[5]]),
            data3: u16::from_be_bytes([bytes[6], bytes[7]]),
            data4: [
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ],
        }
    }

    pub struct WintunAdapter {
        lib: Arc<WintunVtable>,
        handle: WintunAdapterHandle,
        luid: u64,
        name: String,
    }

    // SAFETY: Wintun adapter handles are safe to transfer across threads.
    unsafe impl Send for WintunAdapter {}
    unsafe impl Sync for WintunAdapter {}

    impl WintunAdapter {
        pub fn luid(&self) -> u64 {
            self.luid
        }

        pub fn name(&self) -> &str {
            &self.name
        }

        pub fn start_session(
            self: &Arc<Self>,
            ring_capacity: u32,
        ) -> Result<Arc<WintunSession>, String> {
            let session = unsafe { (self.lib.start_session)(self.handle, ring_capacity) };
            if session.is_null() {
                let err = std::io::Error::last_os_error();
                return Err(format!("WintunStartSession('{}') failed: {err}", self.name));
            }
            let read_event = unsafe { (self.lib.get_read_wait_event)(session) };
            let stop_event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
            if stop_event.is_null() {
                unsafe { (self.lib.end_session)(session) };
                return Err(format!(
                    "CreateEventW(stop) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(Arc::new(WintunSession {
                adapter: Arc::clone(self),
                session,
                read_event,
                stop_event,
            }))
        }
    }

    impl Drop for WintunAdapter {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    (self.lib.close_adapter)(self.handle);
                }
            }
        }
    }

    pub struct WintunSession {
        adapter: Arc<WintunAdapter>,
        session: WintunSessionHandle,
        read_event: HANDLE,
        stop_event: HANDLE,
    }

    // SAFETY: Wintun explicitly supports concurrent reader & writer threads on one session.
    unsafe impl Send for WintunSession {}
    unsafe impl Sync for WintunSession {}

    impl WintunSession {
        /// Signals the reader thread to exit `receive_blocking` immediately.
        pub fn signal_stop(&self) {
            unsafe {
                SetEvent(self.stop_event);
            }
        }

        /// Blocks until a packet arrives from the Windows IP stack or `signal_stop()` is called.
        /// Returns `Ok(None)` on stop signal, `Ok(Some(packet))` on received IP frame.
        pub fn receive_blocking(&self, poll_ms: u32) -> Result<Option<Vec<u8>>, String> {
            loop {
                let mut packet_size: u32 = 0;
                let ptr =
                    unsafe { (self.adapter.lib.receive_packet)(self.session, &mut packet_size) };
                if !ptr.is_null() {
                    let bytes =
                        unsafe { std::slice::from_raw_parts(ptr, packet_size as usize) }.to_vec();
                    unsafe {
                        (self.adapter.lib.release_receive_packet)(self.session, ptr);
                    }
                    return Ok(Some(bytes));
                }
                let err = std::io::Error::last_os_error();
                // ERROR_NO_MORE_ITEMS (259) means ring is empty; wait on read/stop events.
                if err.raw_os_error() != Some(259) {
                    return Err(format!("WintunReceivePacket failed: {err}"));
                }

                let handles = [self.stop_event, self.read_event];
                let wait = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, poll_ms) };
                if wait == WAIT_OBJECT_0 {
                    return Ok(None);
                }
            }
        }

        /// Sends a raw IPv4/IPv6 packet into the Windows IP stack via the Wintun ring buffer.
        pub fn send_packet(&self, packet: &[u8]) -> Result<(), String> {
            if packet.is_empty() || packet.len() > u32::MAX as usize {
                return Ok(());
            }
            let dst = unsafe {
                (self.adapter.lib.allocate_send_packet)(self.session, packet.len() as u32)
            };
            if dst.is_null() {
                let err = std::io::Error::last_os_error();
                return Err(format!("WintunAllocateSendPacket dropped frame: {err}"));
            }
            unsafe {
                std::ptr::copy_nonoverlapping(packet.as_ptr(), dst, packet.len());
                (self.adapter.lib.send_packet)(self.session, dst);
            }
            Ok(())
        }
    }

    impl Drop for WintunSession {
        fn drop(&mut self) {
            unsafe {
                SetEvent(self.stop_event);
                if !self.session.is_null() {
                    (self.adapter.lib.end_session)(self.session);
                }
                if !self.stop_event.is_null() {
                    CloseHandle(self.stop_event);
                }
            }
        }
    }
}

#[cfg(windows)]
pub use imp::{WintunAdapter, WintunLib, WintunSession};

#[cfg(not(windows))]
mod stub {
    use std::path::Path;
    use std::sync::Arc;

    #[derive(Clone)]
    pub struct WintunLib;
    pub struct WintunAdapter;
    pub struct WintunSession;

    impl WintunLib {
        pub fn load(_dll_path: &Path) -> Result<Self, String> {
            Err("Wintun driver requires target_os = \"windows\"".to_string())
        }

        pub fn running_driver_version(&self) -> u32 {
            0
        }

        pub fn open_or_create_adapter(
            &self,
            _name: &str,
            _tunnel_type: &str,
        ) -> Result<WintunAdapter, String> {
            Err("Wintun driver requires target_os = \"windows\"".to_string())
        }
    }

    impl WintunAdapter {
        pub fn luid(&self) -> u64 {
            0
        }

        pub fn name(&self) -> &str {
            ""
        }

        pub fn start_session(
            self: &Arc<Self>,
            _ring_capacity: u32,
        ) -> Result<Arc<WintunSession>, String> {
            Err("Wintun driver requires target_os = \"windows\"".to_string())
        }
    }

    impl WintunSession {
        pub fn signal_stop(&self) {}

        pub fn receive_blocking(&self, _poll_ms: u32) -> Result<Option<Vec<u8>>, String> {
            Ok(None)
        }

        pub fn send_packet(&self, _packet: &[u8]) -> Result<(), String> {
            Ok(())
        }
    }
}

#[cfg(not(windows))]
pub use stub::{WintunAdapter, WintunLib, WintunSession};
