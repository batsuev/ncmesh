//! Multi-slot hardware security key seed custody and continuous presence enforcement.
//!
//! Because `ncmesh` derives post-quantum ML-DSA-65 + ML-KEM-768 keys from a 32-byte
//! `.crypto_seed` (algorithms hardware tokens do not execute natively in silicon), hardware
//! key custody seals `.crypto_seed` into an authenticated multi-slot `.crypto_seed.hwkey`
//! envelope (`0600`) and only ever materializes plaintext `.crypto_seed` inside a `0700`
//! RAM-backed `tmpfs`/`ramfs` directory while an enrolled hardware key is physically attached.
//!
//! Supported open standards (vendor-agnostic; may be mixed across enrolled slots):
//! - **FIDO2 CTAP2 `hmac-secret`** (`fido2-token` / `fido2-cred` / `fido2-assert` from
//!   `libfido2`) — works with any compliant FIDO2 security key (YubiKey 5 / Security Key,
//!   Nitrokey 3 / FIDO2, SoloKey / Solo 2, Google Titan, Feitian, Token2, OnlyKey, etc.).
//! - **HMAC-SHA1 Challenge-Response** (`ykchalresp` / `ykinfo` on Slot 1 or Slot 2) — works
//!   with YubiKey and compatible OTP challenge-response tokens.
//!
//! Security & memory-hygiene invariants:
//! - Zero extra external Cargo dependencies: uses AWS-LC-backed `ncmesh::hmac_sha384`,
//!   `ncmesh::random_bytes`, `ncmesh::constant_time_eq`, and `ncmesh::sys::mesh_crypto_wipe`.
//! - Encrypt-then-MAC (`HMAC-SHA-384` PRF mask + 384-bit `HMAC-SHA-384` tag) verified in
//!   constant time before decryption, followed by `NodeId` verification against the envelope.
//! - Every seed, hardware secret, and subkey is wiped via `mesh_crypto_wipe` on drop.
//! - Refuses symlinks on `.crypto_seed` and `.crypto_seed.hwkey`, refuses coexisting plaintext
//!   `.crypto_seed` during hardware-key unlock, and refuses removing the last remaining slot.

use std::fmt::{self, Write as _};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use log::{info, warn};
use ncmesh::store::ROOT_CRYPTO_SEED_FILE;
use ncmesh::{NodeId, SigningSeed, constant_time_eq, hmac_sha384, random_bytes};
use serde_json::{Value, json};

use crate::ephemeral::EphemeralStateDir;
use crate::settings::LinuxVpnSettings;

const SEED_LEN: usize = 32;
const NONCE_LEN: usize = 32;
const CHALLENGE_LEN: usize = 32;
const MAC_LEN: usize = 48;
const ENC_KEY_DOMAIN: &[u8] = b"ncmesh-hwkey-v1-enc\0";
const MAC_KEY_DOMAIN: &[u8] = b"ncmesh-hwkey-v1-mac\0";
const MASK_DOMAIN: &[u8] = b"ncmesh-hwkey-v1-mask\0";
const TAG_DOMAIN: &[u8] = b"ncmesh-hwkey-v1-tag\0";

// ============================================================================
// Memory-Safe Secret Containers
// ============================================================================

fn wipe_bytes(buf: &mut [u8]) {
    for chunk in buf.chunks_mut(u32::MAX as usize) {
        // SAFETY: `chunk` is valid writable memory of length <= `u32::MAX`.
        unsafe {
            ncmesh::sys::mesh_crypto_wipe(chunk.as_mut_ptr(), chunk.len() as u32);
        }
    }
}

/// Fixed 32-byte secret wiped with `mesh_crypto_wipe` on drop.
pub(crate) struct ZeroizingSeed([u8; SEED_LEN]);

impl ZeroizingSeed {
    pub(crate) fn new(bytes: [u8; SEED_LEN]) -> Self {
        Self(bytes)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; SEED_LEN] {
        &self.0
    }
}

impl Drop for ZeroizingSeed {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

/// Variable-length secret buffer wiped with `mesh_crypto_wipe` on drop.
struct ZeroizingBytes(Vec<u8>);

impl ZeroizingBytes {
    fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

// ============================================================================
// Envelope & Hardware Models
// ============================================================================

/// Supported hardware security key custody mechanism for an enrolled slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareKeyMode {
    /// Standard FIDO2 CTAP2 `hmac-secret` extension (`fido2-cred` / `fido2-assert`).
    /// Vendor-agnostic: works with YubiKey, Nitrokey, SoloKey, Titan, Feitian, Token2, etc.
    Fido2HmacSecret,
    /// HMAC-SHA1 Challenge-Response on OTP Slot 1 or Slot 2 (`ykchalresp`).
    ChalRespHmacSha1,
}

impl HardwareKeyMode {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Fido2HmacSecret => "fido2_hmac_secret",
            Self::ChalRespHmacSha1 => "chalresp_hmac_sha1",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fido2" | "fido2_hmac_secret" | "fido2-hmac-secret" | "hmac-secret" | "ctap2" => {
                Ok(Self::Fido2HmacSecret)
            }
            "chalresp" | "chalresp_hmac_sha1" | "chalresp-hmac-sha1" | "hmac-sha1" | "otp" => {
                Ok(Self::ChalRespHmacSha1)
            }
            other => Err(format!(
                "unsupported hardware key mode '{other}' (expected 'fido2' or 'chalresp')"
            )),
        }
    }
}

impl fmt::Display for HardwareKeyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One physically attached USB/HID hardware token discovered via Linux sysfs / FIDO2 / `ykinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachedHardwareKey {
    /// Sysfs USB device directory name (e.g. `"1-2.3"`), stable until physical unplug.
    pub usb_devpath: String,
    /// Lowercase hex USB Vendor ID (e.g. `"1050"` Yubico, `"20a0"` Nitrokey, `"0483"` SoloKey).
    pub vendor_id: String,
    /// Lowercase hex USB Product ID (e.g. `"0407"`).
    pub product_id: String,
    /// Device serial number when exposed by sysfs or `ykinfo`.
    pub serial: Option<String>,
    /// Human-readable USB product description when available.
    pub product: Option<String>,
    /// Optional FIDO2 HID device node (e.g. `"/dev/hidraw3"`).
    pub fido2_device: Option<String>,
}

/// One enrolled hardware key slot inside `.crypto_seed.hwkey`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareKeySlot {
    /// Unique slot identifier (`"key-1"`, `"key-2"`, ...).
    pub id: String,
    /// User-friendly label (e.g. `"primary"`, `"nitrokey-backup"`).
    pub label: String,
    pub mode: HardwareKeyMode,
    /// USB Vendor ID captured at enrollment (used for matching & display).
    pub vendor_id: Option<String>,
    /// USB Product ID captured at enrollment (used for matching & display).
    pub product_id: Option<String>,
    /// Serial number captured at enrollment (used for targeted unlock & presence).
    pub serial: Option<String>,
    /// Product description captured at enrollment.
    pub product: Option<String>,
    /// FIDO2 relying party ID (`Fido2HmacSecret` only).
    pub rp_id: Option<String>,
    /// FIDO2 base64 credential ID (`Fido2HmacSecret` only).
    pub cred_id_b64: Option<String>,
    /// Whether FIDO2 PIN/UV was requested at enrollment (`Fido2HmacSecret` only).
    pub pin_required: bool,
    /// OTP challenge-response slot 1 or 2 (`ChalRespHmacSha1` only).
    pub chalresp_slot: Option<u8>,
    /// 32-byte CSPRNG salt (`Fido2HmacSecret`) or challenge (`ChalRespHmacSha1`).
    pub challenge: [u8; CHALLENGE_LEN],
    /// 32-byte CSPRNG nonce for PRF masking.
    pub nonce: [u8; NONCE_LEN],
    /// 32-byte masked `.crypto_seed`.
    pub ciphertext: [u8; SEED_LEN],
    /// 48-byte Encrypt-then-MAC `HMAC-SHA-384` tag.
    pub mac: [u8; MAC_LEN],
}

/// Multi-slot encrypted hardware-key seed envelope stored as `<seed_dir>/.crypto_seed.hwkey`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareKeyEnvelope {
    pub version: u32,
    pub node_id: NodeId,
    pub slots: Vec<HardwareKeySlot>,
}

/// Result of enrolling a fresh FIDO2 `hmac-secret` credential on an attached authenticator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fido2Enrollment {
    pub cred_id_b64: String,
    pub device: AttachedHardwareKey,
}

/// Summary of an enrolled slot returned by [`list_hardware_key_slots`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareKeySlotStatus {
    pub id: String,
    pub label: String,
    pub mode: HardwareKeyMode,
    pub vendor_id: Option<String>,
    pub product_id: Option<String>,
    pub serial: Option<String>,
    pub product: Option<String>,
    pub chalresp_slot: Option<u8>,
    pub pin_required: bool,
    pub attached: bool,
}

/// Full status report of a hardware-key-protected identity directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareKeyDirectoryStatus {
    pub envelope_path: PathBuf,
    pub node_id: NodeId,
    pub plaintext_seed_present: bool,
    pub attached_usb_devices: usize,
    pub slots: Vec<HardwareKeySlotStatus>,
}

/// Live RAM-backed unlocked hardware-key seed session held by `ncmesh-vpnd`.
///
/// Dropping this handle wipes and removes the `tmpfs`/`ramfs` `.crypto_seed` directory.
#[derive(Debug)]
pub struct UnlockedHardwareKeySession {
    pub ram_seed_dir: EphemeralStateDir,
    pub node_id: NodeId,
    pub slot_id: String,
    pub label: String,
    pub mode: HardwareKeyMode,
    pub attached_key: AttachedHardwareKey,
}

impl UnlockedHardwareKeySession {
    /// Path to the `0700` RAM-backed directory containing `.crypto_seed` (`0600`).
    pub fn seed_dir_path(&self) -> &Path {
        self.ram_seed_dir.path()
    }

    /// Explicitly overwrites and unlinks the RAM `.crypto_seed` immediately.
    pub fn wipe_and_cleanup(&mut self) {
        self.ram_seed_dir.cleanup();
    }
}

// ============================================================================
// Pluggable Hardware Driver Trait + Linux Implementation
// ============================================================================

/// Hardware abstraction for USB presence detection, FIDO2 `hmac-secret`, and HMAC-SHA1 ChalResp.
pub trait HardwareKeyDriver: Send + Sync {
    /// Enumerates currently attached USB devices (must be fast & non-blocking for presence polling).
    fn detect_attached(
        &self,
        settings: &LinuxVpnSettings,
    ) -> Result<Vec<AttachedHardwareKey>, String>;

    /// Enrolls a fresh non-resident FIDO2 `hmac-secret` credential on any attached FIDO2 key.
    fn fido2_enroll(
        &self,
        rp_id: &str,
        user_name: &str,
        pin_required: bool,
        target_device: Option<&str>,
        target_serial: Option<&str>,
        settings: &LinuxVpnSettings,
    ) -> Result<Fido2Enrollment, String>;

    /// Evaluates FIDO2 `hmac-secret` for `(rp_id, cred_id_b64, salt)` on an attached FIDO2 key.
    #[allow(clippy::too_many_arguments)]
    fn fido2_assert_hmac_secret(
        &self,
        rp_id: &str,
        cred_id_b64: &str,
        salt: &[u8; CHALLENGE_LEN],
        pin_required: bool,
        target_device: Option<&str>,
        target_serial: Option<&str>,
        target_vid_pid: Option<(&str, &str)>,
        settings: &LinuxVpnSettings,
    ) -> Result<(Vec<u8>, AttachedHardwareKey), String>;

    /// Evaluates OTP HMAC-SHA1 Challenge-Response on `slot` (1 or 2).
    fn chalresp_hmac_sha1(
        &self,
        slot: u8,
        challenge: &[u8; CHALLENGE_LEN],
        target_serial: Option<&str>,
        settings: &LinuxVpnSettings,
    ) -> Result<(Vec<u8>, AttachedHardwareKey), String>;
}

/// Production Linux hardware-key driver backed by vendor-agnostic sysfs USB presence,
/// `libfido2` (`fido2-token`/`fido2-cred`/`fido2-assert`), and `ykchalresp`/`ykinfo`.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxHardwareKeyDriver;

impl HardwareKeyDriver for LinuxHardwareKeyDriver {
    fn detect_attached(
        &self,
        settings: &LinuxVpnSettings,
    ) -> Result<Vec<AttachedHardwareKey>, String> {
        Ok(scan_sysfs_usb_devices(Path::new(
            settings.hwkey().sysfs_usb_devices_dir(),
        )))
    }

    fn fido2_enroll(
        &self,
        rp_id: &str,
        user_name: &str,
        pin_required: bool,
        target_device: Option<&str>,
        target_serial: Option<&str>,
        settings: &LinuxVpnSettings,
    ) -> Result<Fido2Enrollment, String> {
        let attached = self.detect_attached(settings)?;
        #[cfg(unix)]
        if let Some(lib) = libfido2_dl::LibFido2::load(settings) {
            return lib.enroll(
                rp_id,
                user_name,
                pin_required,
                target_device,
                target_serial,
                &attached,
                settings,
            );
        }
        let fido_dev =
            select_fido2_device(settings, &attached, target_device, target_serial, None)?;
        let fido_path = fido_dev.fido2_device.as_deref().ok_or_else(|| {
            "no FIDO2 HID device found; attach a FIDO2 security key and check udev hidraw permissions"
                .to_string()
        })?;

        let mut cdh = [0u8; 32];
        let mut user_id = [0u8; 16];
        random_bytes(&mut cdh).map_err(|_| "CSPRNG failed for FIDO2 clientDataHash".to_string())?;
        random_bytes(&mut user_id).map_err(|_| "CSPRNG failed for FIDO2 user_id".to_string())?;

        let stdin_payload = format!(
            "{}\n{}\n{}\n{}\n",
            b64_std_encode(&cdh),
            rp_id,
            user_name,
            b64_std_encode(&user_id),
        );

        let cred_bin = settings.hwkey().fido2_cred_bin();
        let mut make_args: Vec<&str> = vec!["-M", "-h"];
        if pin_required {
            make_args.push("-t");
            make_args.push("pin=true");
        }
        make_args.push(fido_path);

        eprintln!(
            "Touch your FIDO2 security key ({}) to enroll hmac-secret{}...",
            fido_dev.product.as_deref().unwrap_or(fido_path),
            if pin_required { " (PIN required)" } else { "" }
        );
        let cred_out = run_cmd_with_stdin_timeout(
            cred_bin,
            &make_args,
            stdin_payload.as_bytes(),
            settings.hwkey().hardware_op_timeout(),
            "fido2-tools (Debian/Ubuntu: apt install fido2-tools; Fedora: dnf install libfido2)",
        )?;

        let verify_args = vec!["-V", "-h"];
        let verified_out = run_cmd_with_stdin_timeout(
            cred_bin,
            &verify_args,
            &cred_out,
            settings.hwkey().hardware_op_timeout(),
            "fido2-tools (Debian/Ubuntu: apt install fido2-tools; Fedora: dnf install libfido2)",
        )?;

        let cred_id_b64 = parse_fido2_verified_cred_id(&verified_out)?;
        Ok(Fido2Enrollment {
            cred_id_b64,
            device: fido_dev,
        })
    }

    fn fido2_assert_hmac_secret(
        &self,
        rp_id: &str,
        cred_id_b64: &str,
        salt: &[u8; CHALLENGE_LEN],
        pin_required: bool,
        target_device: Option<&str>,
        target_serial: Option<&str>,
        target_vid_pid: Option<(&str, &str)>,
        settings: &LinuxVpnSettings,
    ) -> Result<(Vec<u8>, AttachedHardwareKey), String> {
        let attached = self.detect_attached(settings)?;
        #[cfg(unix)]
        if let Some(lib) = libfido2_dl::LibFido2::load(settings) {
            return lib.assert_hmac_secret(
                rp_id,
                cred_id_b64,
                salt,
                pin_required,
                target_device,
                target_serial,
                target_vid_pid,
                &attached,
                settings,
            );
        }
        let fido_dev = select_fido2_device(
            settings,
            &attached,
            target_device,
            target_serial,
            target_vid_pid,
        )?;
        let fido_path = fido_dev.fido2_device.as_deref().ok_or_else(|| {
            "no FIDO2 HID device found; attach enrolled security key and check udev hidraw permissions"
                .to_string()
        })?;

        let mut cdh = [0u8; 32];
        random_bytes(&mut cdh).map_err(|_| "CSPRNG failed for FIDO2 clientDataHash".to_string())?;
        let stdin_payload = format!(
            "{}\n{}\n{}\n{}\n",
            b64_std_encode(&cdh),
            rp_id,
            cred_id_b64,
            b64_std_encode(salt),
        );

        let assert_bin = settings.hwkey().fido2_assert_bin();
        let mut args: Vec<&str> = vec!["-G", "-h"];
        if pin_required {
            args.push("-t");
            args.push("pin=true");
        }
        args.push(fido_path);

        eprintln!(
            "Touch your FIDO2 security key ({}) to unlock ncmesh identity...",
            fido_dev.product.as_deref().unwrap_or(fido_path)
        );
        let raw_out = run_cmd_with_stdin_timeout(
            assert_bin,
            &args,
            stdin_payload.as_bytes(),
            settings.hwkey().hardware_op_timeout(),
            "fido2-tools (Debian/Ubuntu: apt install fido2-tools; Fedora: dnf install libfido2)",
        )?;
        let secret = parse_fido2_assert_hmac_secret(&raw_out)?;
        Ok((secret, fido_dev))
    }

    fn chalresp_hmac_sha1(
        &self,
        slot: u8,
        challenge: &[u8; CHALLENGE_LEN],
        target_serial: Option<&str>,
        settings: &LinuxVpnSettings,
    ) -> Result<(Vec<u8>, AttachedHardwareKey), String> {
        if slot != 1 && slot != 2 {
            return Err(format!(
                "invalid OTP challenge-response slot {slot} (expected 1 or 2)"
            ));
        }
        let attached = self.detect_attached(settings)?;
        let yubico_vid = settings.hwkey().yubico_usb_vid();
        let chalresp_devs: Vec<AttachedHardwareKey> = attached
            .iter()
            .filter(|d| d.vendor_id.eq_ignore_ascii_case(yubico_vid))
            .cloned()
            .collect();
        let (key_index, detected_serial) =
            resolve_chalresp_key_index(settings, target_serial, chalresp_devs.len())?;

        let slot_flag = if slot == 1 { "-1" } else { "-2" };
        let key_flag = format!("-n{key_index}");
        let args = vec![slot_flag, "-H", "-x", "-i-", key_flag.as_str()];
        let challenge_hex = format!("{}\n", hex_encode(challenge));

        eprintln!(
            "Touch your hardware key (OTP slot {slot}{}) if required...",
            detected_serial
                .as_deref()
                .map(|s| format!(", serial {s}"))
                .unwrap_or_default()
        );
        let raw_out = run_cmd_with_stdin_timeout(
            settings.hwkey().ykchalresp_bin(),
            &args,
            challenge_hex.as_bytes(),
            settings.hwkey().hardware_op_timeout(),
            "yubikey-personalization (Debian/Ubuntu: apt install yubikey-personalization)",
        )?;
        let resp_str = std::str::from_utf8(&raw_out)
            .map_err(|_| "ykchalresp returned non-UTF-8 output".to_string())?
            .trim();
        let resp_bytes = hex_decode(resp_str)
            .map_err(|err| format!("invalid hex response from ykchalresp: {err}"))?;
        if resp_bytes.len() != 20 {
            return Err(format!(
                "unexpected HMAC-SHA1 response length {} from ykchalresp (expected 20 bytes)",
                resp_bytes.len()
            ));
        }

        let mut matched_dev = match_attached_by_serial(&attached, detected_serial.as_deref())
            .or_else(|| chalresp_devs.get(key_index).cloned())
            .or_else(|| chalresp_devs.first().cloned())
            .unwrap_or_else(|| AttachedHardwareKey {
                usb_devpath: format!("otp-index-{key_index}"),
                vendor_id: yubico_vid.to_string(),
                product_id: String::new(),
                serial: detected_serial.clone(),
                product: Some("OTP Challenge-Response Key".to_string()),
                fido2_device: None,
            });
        if matched_dev.serial.is_none() {
            matched_dev.serial = detected_serial;
        }
        Ok((resp_bytes, matched_dev))
    }
}

// ============================================================================
// Runtime-Loaded libfido2.so.1 Backend (Zero Build-Time Dependency)
// ============================================================================

#[cfg(unix)]
mod libfido2_dl {
    use std::ffi::{CStr, CString, c_char, c_int, c_void};
    use std::fs::OpenOptions;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::io::AsRawFd;
    use std::path::Path;
    use std::sync::Once;

    use super::{
        AttachedHardwareKey, CHALLENGE_LEN, Fido2Enrollment, b64_std_decode, b64_std_encode,
        resolve_hidraw_usb_devpath, wipe_bytes,
    };
    use crate::settings::LinuxVpnSettings;
    use ncmesh::random_bytes;

    const FIDO_OK: c_int = 0;
    const FIDO_ERR_PIN_REQUIRED: c_int = 0x36;
    const FIDO_EXT_HMAC_SECRET: c_int = 0x01;
    const COSE_ES256: c_int = -7;
    const FIDO_OPT_OMIT: c_int = 0;
    const FIDO_OPT_FALSE: c_int = 1;
    const FIDO_OPT_TRUE: c_int = 2;
    const MAX_FIDO_DEVS: usize = 16;

    static FIDO_INIT_ONCE: Once = Once::new();

    type FnFidoInit = unsafe extern "C" fn(c_int);
    type FnFidoStrerr = unsafe extern "C" fn(c_int) -> *const c_char;
    type FnDevInfoNew = unsafe extern "C" fn(usize) -> *mut c_void;
    type FnDevInfoFree = unsafe extern "C" fn(*mut *mut c_void, usize);
    type FnDevInfoManifest = unsafe extern "C" fn(*mut c_void, usize, *mut usize) -> c_int;
    type FnDevInfoPtr = unsafe extern "C" fn(*const c_void, usize) -> *const c_void;
    type FnDevInfoPath = unsafe extern "C" fn(*const c_void) -> *const c_char;
    type FnDevInfoVendor = unsafe extern "C" fn(*const c_void) -> i16;
    type FnDevInfoProduct = unsafe extern "C" fn(*const c_void) -> i16;
    type FnDevInfoProductString = unsafe extern "C" fn(*const c_void) -> *const c_char;

    type FnDevNew = unsafe extern "C" fn() -> *mut c_void;
    type FnDevFree = unsafe extern "C" fn(*mut *mut c_void);
    type FnDevOpen = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
    type FnDevClose = unsafe extern "C" fn(*mut c_void) -> c_int;
    type FnDevMakeCred = unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char) -> c_int;
    type FnDevGetAssert = unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char) -> c_int;

    type FnCredNew = unsafe extern "C" fn() -> *mut c_void;
    type FnCredFree = unsafe extern "C" fn(*mut *mut c_void);
    type FnCredSetType = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
    type FnCredSetCdh = unsafe extern "C" fn(*mut c_void, *const u8, usize) -> c_int;
    type FnCredSetRp = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> c_int;
    type FnCredSetUser = unsafe extern "C" fn(
        *mut c_void,
        *const u8,
        usize,
        *const c_char,
        *const c_char,
        *const c_char,
    ) -> c_int;
    type FnCredSetExt = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
    type FnCredSetOpt = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
    type FnCredIdPtr = unsafe extern "C" fn(*const c_void) -> *const u8;
    type FnCredIdLen = unsafe extern "C" fn(*const c_void) -> usize;

    type FnAssertNew = unsafe extern "C" fn() -> *mut c_void;
    type FnAssertFree = unsafe extern "C" fn(*mut *mut c_void);
    type FnAssertSetCdh = unsafe extern "C" fn(*mut c_void, *const u8, usize) -> c_int;
    type FnAssertSetRp = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
    type FnAssertAllowCred = unsafe extern "C" fn(*mut c_void, *const u8, usize) -> c_int;
    type FnAssertSetExt = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
    type FnAssertSetHmacSalt = unsafe extern "C" fn(*mut c_void, *const u8, usize) -> c_int;
    type FnAssertSetOpt = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
    type FnAssertHmacPtr = unsafe extern "C" fn(*const c_void, usize) -> *const u8;
    type FnAssertHmacLen = unsafe extern "C" fn(*const c_void, usize) -> usize;

    pub(super) struct LibFido2 {
        handle: *mut c_void,
        fido_init: FnFidoInit,
        fido_strerr: FnFidoStrerr,
        dev_info_new: FnDevInfoNew,
        dev_info_free: FnDevInfoFree,
        dev_info_manifest: FnDevInfoManifest,
        dev_info_ptr: FnDevInfoPtr,
        dev_info_path: FnDevInfoPath,
        dev_info_vendor: FnDevInfoVendor,
        dev_info_product: FnDevInfoProduct,
        dev_info_product_string: FnDevInfoProductString,
        dev_new: FnDevNew,
        dev_free: FnDevFree,
        dev_open: FnDevOpen,
        dev_close: FnDevClose,
        dev_make_cred: FnDevMakeCred,
        dev_get_assert: FnDevGetAssert,
        cred_new: FnCredNew,
        cred_free: FnCredFree,
        cred_set_type: FnCredSetType,
        cred_set_cdh: FnCredSetCdh,
        cred_set_rp: FnCredSetRp,
        cred_set_user: FnCredSetUser,
        cred_set_ext: FnCredSetExt,
        cred_set_rk: FnCredSetOpt,
        cred_set_uv: FnCredSetOpt,
        cred_id_ptr: FnCredIdPtr,
        cred_id_len: FnCredIdLen,
        assert_new: FnAssertNew,
        assert_free: FnAssertFree,
        assert_set_cdh: FnAssertSetCdh,
        assert_set_rp: FnAssertSetRp,
        assert_allow_cred: FnAssertAllowCred,
        assert_set_ext: FnAssertSetExt,
        assert_set_hmac_salt: FnAssertSetHmacSalt,
        assert_set_up: FnAssertSetOpt,
        assert_set_uv: FnAssertSetOpt,
        assert_hmac_ptr: FnAssertHmacPtr,
        assert_hmac_len: FnAssertHmacLen,
    }

    impl Drop for LibFido2 {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    libc::dlclose(self.handle);
                }
            }
        }
    }

    unsafe fn sym<T: Copy>(handle: *mut c_void, name: &CStr) -> Option<T> {
        let ptr = unsafe { libc::dlsym(handle, name.as_ptr()) };
        if ptr.is_null() {
            return None;
        }
        Some(unsafe { std::mem::transmute_copy(&ptr) })
    }

    impl LibFido2 {
        pub(super) fn load(_settings: &LinuxVpnSettings) -> Option<Self> {
            let candidates = [c"libfido2.so.1", c"libfido2.so", c"libfido2.1.dylib"];
            let mut handle = std::ptr::null_mut();
            for lib_name in candidates {
                handle =
                    unsafe { libc::dlopen(lib_name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
                if !handle.is_null() {
                    break;
                }
            }
            if handle.is_null() {
                return None;
            }
            let loaded = unsafe {
                Some(Self {
                    handle,
                    fido_init: sym(handle, c"fido_init")?,
                    fido_strerr: sym(handle, c"fido_strerr")?,
                    dev_info_new: sym(handle, c"fido_dev_info_new")?,
                    dev_info_free: sym(handle, c"fido_dev_info_free")?,
                    dev_info_manifest: sym(handle, c"fido_dev_info_manifest")?,
                    dev_info_ptr: sym(handle, c"fido_dev_info_ptr")?,
                    dev_info_path: sym(handle, c"fido_dev_info_path")?,
                    dev_info_vendor: sym(handle, c"fido_dev_info_vendor")?,
                    dev_info_product: sym(handle, c"fido_dev_info_product")?,
                    dev_info_product_string: sym(handle, c"fido_dev_info_product_string")?,
                    dev_new: sym(handle, c"fido_dev_new")?,
                    dev_free: sym(handle, c"fido_dev_free")?,
                    dev_open: sym(handle, c"fido_dev_open")?,
                    dev_close: sym(handle, c"fido_dev_close")?,
                    dev_make_cred: sym(handle, c"fido_dev_make_cred")?,
                    dev_get_assert: sym(handle, c"fido_dev_get_assert")?,
                    cred_new: sym(handle, c"fido_cred_new")?,
                    cred_free: sym(handle, c"fido_cred_free")?,
                    cred_set_type: sym(handle, c"fido_cred_set_type")?,
                    cred_set_cdh: sym(handle, c"fido_cred_set_clientdata_hash")?,
                    cred_set_rp: sym(handle, c"fido_cred_set_rp")?,
                    cred_set_user: sym(handle, c"fido_cred_set_user")?,
                    cred_set_ext: sym(handle, c"fido_cred_set_extensions")?,
                    cred_set_rk: sym(handle, c"fido_cred_set_rk")?,
                    cred_set_uv: sym(handle, c"fido_cred_set_uv")?,
                    cred_id_ptr: sym(handle, c"fido_cred_id_ptr")?,
                    cred_id_len: sym(handle, c"fido_cred_id_len")?,
                    assert_new: sym(handle, c"fido_assert_new")?,
                    assert_free: sym(handle, c"fido_assert_free")?,
                    assert_set_cdh: sym(handle, c"fido_assert_set_clientdata_hash")?,
                    assert_set_rp: sym(handle, c"fido_assert_set_rp")?,
                    assert_allow_cred: sym(handle, c"fido_assert_allow_cred")?,
                    assert_set_ext: sym(handle, c"fido_assert_set_extensions")?,
                    assert_set_hmac_salt: sym(handle, c"fido_assert_set_hmac_salt")?,
                    assert_set_up: sym(handle, c"fido_assert_set_up")?,
                    assert_set_uv: sym(handle, c"fido_assert_set_uv")?,
                    assert_hmac_ptr: sym(handle, c"fido_assert_hmac_secret_ptr")?,
                    assert_hmac_len: sym(handle, c"fido_assert_hmac_secret_len")?,
                })
            };
            let Some(lib) = loaded else {
                unsafe {
                    libc::dlclose(handle);
                }
                return None;
            };
            let init_fn = lib.fido_init;
            FIDO_INIT_ONCE.call_once(|| unsafe {
                init_fn(0);
            });
            Some(lib)
        }

        fn err_str(&self, rc: c_int) -> String {
            let ptr = unsafe { (self.fido_strerr)(rc) };
            if ptr.is_null() {
                format!("FIDO2 error {rc}")
            } else {
                unsafe { CStr::from_ptr(ptr) }
                    .to_string_lossy()
                    .into_owned()
            }
        }

        fn list_devices(
            &self,
            attached_usb: &[AttachedHardwareKey],
            settings: &LinuxVpnSettings,
        ) -> Result<Vec<AttachedHardwareKey>, String> {
            let mut devlist = unsafe { (self.dev_info_new)(MAX_FIDO_DEVS) };
            if devlist.is_null() {
                return Err("libfido2: fido_dev_info_new failed".to_string());
            }
            let mut ndevs: usize = 0;
            let rc = unsafe { (self.dev_info_manifest)(devlist, MAX_FIDO_DEVS, &mut ndevs) };
            if rc != FIDO_OK {
                unsafe { (self.dev_info_free)(&mut devlist, MAX_FIDO_DEVS) };
                return Err(format!("libfido2 manifest failed: {}", self.err_str(rc)));
            }
            let hidraw_root = Path::new(settings.hwkey().sysfs_hidraw_dir());
            let mut out = Vec::with_capacity(ndevs);
            for i in 0..ndevs {
                let di = unsafe { (self.dev_info_ptr)(devlist, i) };
                if di.is_null() {
                    continue;
                }
                let path_ptr = unsafe { (self.dev_info_path)(di) };
                if path_ptr.is_null() {
                    continue;
                }
                let hid_path = unsafe { CStr::from_ptr(path_ptr) }
                    .to_string_lossy()
                    .into_owned();
                let vid = format!("{:04x}", unsafe { (self.dev_info_vendor)(di) } as u16);
                let pid = format!("{:04x}", unsafe { (self.dev_info_product)(di) } as u16);
                let prod_ptr = unsafe { (self.dev_info_product_string)(di) };
                let prod = if prod_ptr.is_null() {
                    String::new()
                } else {
                    unsafe { CStr::from_ptr(prod_ptr) }
                        .to_string_lossy()
                        .trim()
                        .to_string()
                };
                let resolved_usb = resolve_hidraw_usb_devpath(&hid_path, hidraw_root);
                let matched = resolved_usb
                    .as_deref()
                    .and_then(|dp| attached_usb.iter().find(|k| k.usb_devpath == dp))
                    .or_else(|| {
                        attached_usb.iter().find(|k| {
                            k.vendor_id.eq_ignore_ascii_case(&vid)
                                && k.product_id.eq_ignore_ascii_case(&pid)
                        })
                    });
                let mut key = matched.cloned().unwrap_or_else(|| AttachedHardwareKey {
                    usb_devpath: resolved_usb.unwrap_or_else(|| hid_path.clone()),
                    vendor_id: vid,
                    product_id: pid,
                    serial: None,
                    product: (!prod.is_empty()).then_some(prod.clone()),
                    fido2_device: None,
                });
                if key.product.is_none() && !prod.is_empty() {
                    key.product = Some(prod);
                }
                key.fido2_device = Some(hid_path);
                out.push(key);
            }
            unsafe { (self.dev_info_free)(&mut devlist, MAX_FIDO_DEVS) };
            Ok(out)
        }

        fn pick_device(
            &self,
            attached_usb: &[AttachedHardwareKey],
            target_device: Option<&str>,
            target_serial: Option<&str>,
            target_vid_pid: Option<(&str, &str)>,
            settings: &LinuxVpnSettings,
        ) -> Result<AttachedHardwareKey, String> {
            let mut candidates = self.list_devices(attached_usb, settings)?;
            if candidates.is_empty() {
                return Err(
                    "no FIDO2 security key found via libfido2; attach a FIDO2 key and check udev hidraw permissions"
                        .to_string(),
                );
            }
            if let Some(want_dev) = target_device {
                return candidates
                    .into_iter()
                    .find(|c| c.fido2_device.as_deref() == Some(want_dev))
                    .ok_or_else(|| {
                        format!("requested FIDO2 device '{want_dev}' is not currently attached")
                    });
            }
            if let Some(want_ser) = target_serial
                && let Some(found) = candidates
                    .iter()
                    .find(|c| c.serial.as_deref() == Some(want_ser))
                    .cloned()
            {
                return Ok(found);
            }
            if let Some((want_vid, want_pid)) = target_vid_pid
                && let Some(found) = candidates
                    .iter()
                    .find(|c| {
                        c.vendor_id.eq_ignore_ascii_case(want_vid)
                            && c.product_id.eq_ignore_ascii_case(want_pid)
                    })
                    .cloned()
            {
                return Ok(found);
            }
            Ok(candidates.remove(0))
        }

        #[allow(clippy::too_many_arguments)]
        pub(super) fn enroll(
            &self,
            rp_id: &str,
            user_name: &str,
            pin_required: bool,
            target_device: Option<&str>,
            target_serial: Option<&str>,
            attached_usb: &[AttachedHardwareKey],
            settings: &LinuxVpnSettings,
        ) -> Result<Fido2Enrollment, String> {
            let device =
                self.pick_device(attached_usb, target_device, target_serial, None, settings)?;
            let hid_path = device
                .fido2_device
                .as_deref()
                .ok_or_else(|| "missing FIDO2 device path".to_string())?;
            let c_path =
                CString::new(hid_path).map_err(|_| "invalid NUL in FIDO2 path".to_string())?;
            let c_rp = CString::new(rp_id).map_err(|_| "invalid NUL in rp_id".to_string())?;
            let c_user =
                CString::new(user_name).map_err(|_| "invalid NUL in user_name".to_string())?;

            let mut cdh = [0u8; 32];
            let mut user_id = [0u8; 16];
            random_bytes(&mut cdh).map_err(|_| "CSPRNG failed".to_string())?;
            random_bytes(&mut user_id).map_err(|_| "CSPRNG failed".to_string())?;

            let mut dev = unsafe { (self.dev_new)() };
            if dev.is_null() {
                return Err("libfido2: fido_dev_new failed".to_string());
            }
            let rc_open = unsafe { (self.dev_open)(dev, c_path.as_ptr()) };
            if rc_open != FIDO_OK {
                unsafe { (self.dev_free)(&mut dev) };
                return Err(format!(
                    "failed to open FIDO2 device '{hid_path}': {}",
                    self.err_str(rc_open)
                ));
            }

            let mut cred = unsafe { (self.cred_new)() };
            if cred.is_null() {
                unsafe {
                    (self.dev_close)(dev);
                    (self.dev_free)(&mut dev);
                }
                return Err("libfido2: fido_cred_new failed".to_string());
            }

            let setup_rc = unsafe {
                let mut rc = (self.cred_set_type)(cred, COSE_ES256);
                if rc == FIDO_OK {
                    rc = (self.cred_set_cdh)(cred, cdh.as_ptr(), cdh.len());
                }
                if rc == FIDO_OK {
                    rc = (self.cred_set_rp)(cred, c_rp.as_ptr(), c_rp.as_ptr());
                }
                if rc == FIDO_OK {
                    rc = (self.cred_set_user)(
                        cred,
                        user_id.as_ptr(),
                        user_id.len(),
                        c_user.as_ptr(),
                        c_user.as_ptr(),
                        std::ptr::null(),
                    );
                }
                if rc == FIDO_OK {
                    rc = (self.cred_set_ext)(cred, FIDO_EXT_HMAC_SECRET);
                }
                if rc == FIDO_OK {
                    rc = (self.cred_set_rk)(cred, FIDO_OPT_FALSE);
                }
                if rc == FIDO_OK {
                    rc = (self.cred_set_uv)(
                        cred,
                        if pin_required {
                            FIDO_OPT_TRUE
                        } else {
                            FIDO_OPT_OMIT
                        },
                    );
                }
                rc
            };

            let res = if setup_rc != FIDO_OK {
                Err(format!(
                    "libfido2 credential setup failed: {}",
                    self.err_str(setup_rc)
                ))
            } else {
                let label = device.product.as_deref().unwrap_or(hid_path);
                let mut pin_buf = if pin_required {
                    Some(prompt_fido2_pin(label)?)
                } else {
                    None
                };
                eprintln!("Touch your FIDO2 security key ({label}) to enroll hmac-secret...");
                let mut rc = make_cred_with_pin(self, dev, cred, pin_buf.as_deref());
                if rc == FIDO_ERR_PIN_REQUIRED && pin_buf.is_none() {
                    pin_buf = Some(prompt_fido2_pin(label)?);
                    eprintln!("Touch your FIDO2 security key ({label}) to confirm enrollment...");
                    rc = make_cred_with_pin(self, dev, cred, pin_buf.as_deref());
                }
                if let Some(ref mut p) = pin_buf {
                    wipe_bytes(p);
                }
                if rc != FIDO_OK {
                    Err(format!(
                        "FIDO2 credential enrollment failed on '{hid_path}': {}",
                        self.err_str(rc)
                    ))
                } else {
                    let id_ptr = unsafe { (self.cred_id_ptr)(cred) };
                    let id_len = unsafe { (self.cred_id_len)(cred) };
                    if id_ptr.is_null() || id_len == 0 {
                        Err("FIDO2 authenticator returned empty credential ID".to_string())
                    } else {
                        let id_bytes = unsafe { std::slice::from_raw_parts(id_ptr, id_len) };
                        Ok(Fido2Enrollment {
                            cred_id_b64: b64_std_encode(id_bytes),
                            device,
                        })
                    }
                }
            };

            unsafe {
                (self.cred_free)(&mut cred);
                (self.dev_close)(dev);
                (self.dev_free)(&mut dev);
            }
            res
        }

        #[allow(clippy::too_many_arguments)]
        pub(super) fn assert_hmac_secret(
            &self,
            rp_id: &str,
            cred_id_b64: &str,
            salt: &[u8; CHALLENGE_LEN],
            pin_required: bool,
            target_device: Option<&str>,
            target_serial: Option<&str>,
            target_vid_pid: Option<(&str, &str)>,
            attached_usb: &[AttachedHardwareKey],
            settings: &LinuxVpnSettings,
        ) -> Result<(Vec<u8>, AttachedHardwareKey), String> {
            let device = self.pick_device(
                attached_usb,
                target_device,
                target_serial,
                target_vid_pid,
                settings,
            )?;
            let hid_path = device
                .fido2_device
                .as_deref()
                .ok_or_else(|| "missing FIDO2 device path".to_string())?;
            let cred_id =
                b64_std_decode(cred_id_b64).map_err(|err| format!("invalid cred_id_b64: {err}"))?;
            let c_path =
                CString::new(hid_path).map_err(|_| "invalid NUL in FIDO2 path".to_string())?;
            let c_rp = CString::new(rp_id).map_err(|_| "invalid NUL in rp_id".to_string())?;

            let mut cdh = [0u8; 32];
            random_bytes(&mut cdh).map_err(|_| "CSPRNG failed".to_string())?;

            let mut dev = unsafe { (self.dev_new)() };
            if dev.is_null() {
                return Err("libfido2: fido_dev_new failed".to_string());
            }
            let rc_open = unsafe { (self.dev_open)(dev, c_path.as_ptr()) };
            if rc_open != FIDO_OK {
                unsafe { (self.dev_free)(&mut dev) };
                return Err(format!(
                    "failed to open FIDO2 device '{hid_path}': {}",
                    self.err_str(rc_open)
                ));
            }

            let mut assert = unsafe { (self.assert_new)() };
            if assert.is_null() {
                unsafe {
                    (self.dev_close)(dev);
                    (self.dev_free)(&mut dev);
                }
                return Err("libfido2: fido_assert_new failed".to_string());
            }

            let setup_rc = unsafe {
                let mut rc = (self.assert_set_cdh)(assert, cdh.as_ptr(), cdh.len());
                if rc == FIDO_OK {
                    rc = (self.assert_set_rp)(assert, c_rp.as_ptr());
                }
                if rc == FIDO_OK {
                    rc = (self.assert_allow_cred)(assert, cred_id.as_ptr(), cred_id.len());
                }
                if rc == FIDO_OK {
                    rc = (self.assert_set_ext)(assert, FIDO_EXT_HMAC_SECRET);
                }
                if rc == FIDO_OK {
                    rc = (self.assert_set_hmac_salt)(assert, salt.as_ptr(), salt.len());
                }
                if rc == FIDO_OK {
                    rc = (self.assert_set_up)(assert, FIDO_OPT_TRUE);
                }
                if rc == FIDO_OK {
                    rc = (self.assert_set_uv)(
                        assert,
                        if pin_required {
                            FIDO_OPT_TRUE
                        } else {
                            FIDO_OPT_OMIT
                        },
                    );
                }
                rc
            };

            let res = if setup_rc != FIDO_OK {
                Err(format!(
                    "libfido2 assertion setup failed: {}",
                    self.err_str(setup_rc)
                ))
            } else {
                let label = device.product.as_deref().unwrap_or(hid_path);
                let mut pin_buf = if pin_required {
                    Some(prompt_fido2_pin(label)?)
                } else {
                    None
                };
                eprintln!("Touch your FIDO2 security key ({label}) to unlock ncmesh identity...");
                let mut rc = get_assert_with_pin(self, dev, assert, pin_buf.as_deref());
                if rc == FIDO_ERR_PIN_REQUIRED && pin_buf.is_none() {
                    pin_buf = Some(prompt_fido2_pin(label)?);
                    eprintln!("Touch your FIDO2 security key ({label}) to confirm unlock...");
                    rc = get_assert_with_pin(self, dev, assert, pin_buf.as_deref());
                }
                if let Some(ref mut p) = pin_buf {
                    wipe_bytes(p);
                }
                if rc != FIDO_OK {
                    Err(format!(
                        "FIDO2 hmac-secret assertion failed on '{hid_path}': {}",
                        self.err_str(rc)
                    ))
                } else {
                    let ptr = unsafe { (self.assert_hmac_ptr)(assert, 0) };
                    let len = unsafe { (self.assert_hmac_len)(assert, 0) };
                    if ptr.is_null() || len != 32 {
                        Err(format!(
                            "FIDO2 authenticator returned invalid hmac-secret length {len} (expected 32)"
                        ))
                    } else {
                        let secret = unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec();
                        Ok((secret, device))
                    }
                }
            };

            unsafe {
                (self.assert_free)(&mut assert);
                (self.dev_close)(dev);
                (self.dev_free)(&mut dev);
            }
            res
        }
    }

    fn make_cred_with_pin(
        lib: &LibFido2,
        dev: *mut c_void,
        cred: *mut c_void,
        pin: Option<&[u8]>,
    ) -> c_int {
        match pin {
            Some(bytes) => {
                let Ok(c_pin) = CString::new(bytes) else {
                    return -1;
                };
                let rc = unsafe { (lib.dev_make_cred)(dev, cred, c_pin.as_ptr()) };
                let mut raw = c_pin.into_bytes_with_nul();
                wipe_bytes(&mut raw);
                rc
            }
            None => unsafe { (lib.dev_make_cred)(dev, cred, std::ptr::null()) },
        }
    }

    fn get_assert_with_pin(
        lib: &LibFido2,
        dev: *mut c_void,
        assert: *mut c_void,
        pin: Option<&[u8]>,
    ) -> c_int {
        match pin {
            Some(bytes) => {
                let Ok(c_pin) = CString::new(bytes) else {
                    return -1;
                };
                let rc = unsafe { (lib.dev_get_assert)(dev, assert, c_pin.as_ptr()) };
                let mut raw = c_pin.into_bytes_with_nul();
                wipe_bytes(&mut raw);
                rc
            }
            None => unsafe { (lib.dev_get_assert)(dev, assert, std::ptr::null()) },
        }
    }

    fn prompt_fido2_pin(label: &str) -> Result<Vec<u8>, String> {
        let tty = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(|err| {
                format!("FIDO2 PIN required for '{label}' but /dev/tty is unavailable: {err}")
            })?;
        let fd = tty.as_raw_fd();
        let mut orig: libc::termios = unsafe { std::mem::zeroed() };
        let have_termios = unsafe { libc::tcgetattr(fd, &mut orig) } == 0;
        if have_termios {
            let mut noecho = orig;
            noecho.c_lflag &= !libc::ECHO;
            let _ = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &noecho) };
        }
        let mut writer = &tty;
        let _ = write!(writer, "Enter FIDO2 PIN for {label}: ");
        let _ = writer.flush();

        let mut line = String::new();
        let read_res = BufReader::new(&tty).read_line(&mut line);

        if have_termios {
            let _ = unsafe { libc::tcsetattr(fd, libc::TCSANOW, &orig) };
        }
        let _ = writeln!(writer);

        read_res.map_err(|err| format!("failed reading FIDO2 PIN from /dev/tty: {err}"))?;
        let trimmed = line.trim_end_matches(['\r', '\n']).as_bytes().to_vec();
        let mut line_bytes = line.into_bytes();
        wipe_bytes(&mut line_bytes);
        if trimmed.is_empty() {
            return Err("empty FIDO2 PIN entered".to_string());
        }
        Ok(trimmed)
    }
}

// ============================================================================
// Vendor-Agnostic Linux Sysfs USB Scanner & Subprocess Parsers
// ============================================================================

/// Scans a Linux sysfs USB devices directory (e.g. `/sys/bus/usb/devices`) for all USB devices,
/// extracting `(usb_devpath, vendor_id, product_id, serial, product)` without spawning subprocesses.
pub fn scan_sysfs_usb_devices(usb_dir: &Path) -> Vec<AttachedHardwareKey> {
    let Ok(entries) = fs::read_dir(usb_dir) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(vid) = fs::read_to_string(path.join("idVendor")) else {
            continue;
        };
        let vid_trim = vid.trim().to_ascii_lowercase();
        if vid_trim.is_empty() {
            continue;
        }
        let pid = fs::read_to_string(path.join("idProduct"))
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let serial = fs::read_to_string(path.join("serial"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let product = fs::read_to_string(path.join("product"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let devpath = entry.file_name().to_string_lossy().into_owned();
        found.push(AttachedHardwareKey {
            usb_devpath: devpath,
            vendor_id: vid_trim,
            product_id: pid,
            serial,
            product,
            fido2_device: None,
        });
    }
    found.sort_by(|a, b| a.usb_devpath.cmp(&b.usb_devpath));
    found
}

/// Resolves a `/dev/hidrawN` path to its parent USB sysfs directory name (e.g. `"1-2.3"`)
/// by walking `/sys/class/hidraw/hidrawN/device` ancestors until `idVendor` is found.
fn resolve_hidraw_usb_devpath(hidraw_dev: &str, sysfs_hidraw_root: &Path) -> Option<String> {
    let name = Path::new(hidraw_dev).file_name()?.to_str()?;
    let start = fs::canonicalize(sysfs_hidraw_root.join(name).join("device")).ok()?;
    let mut cur: Option<&Path> = Some(start.as_path());
    for _ in 0..8 {
        let dir = cur?;
        if dir.join("idVendor").is_file() {
            return dir.file_name()?.to_str().map(str::to_string);
        }
        cur = dir.parent();
    }
    None
}

/// Parses `fido2-token -L` output lines into `(hidraw_path, vid_hex, pid_hex, product)` tuples
/// across ALL FIDO2 vendors.
pub(crate) fn parse_fido2_token_list(raw: &str) -> Vec<(String, String, String, String)> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((dev_path, rest)) = trimmed.split_once(':') else {
            continue;
        };
        let dev = dev_path.trim().to_string();
        let vid = extract_hex_kv(rest, "vendor=").unwrap_or_default();
        let pid = extract_hex_kv(rest, "product=").unwrap_or_default();
        let product = rest
            .find('(')
            .and_then(|start| rest.rfind(')').map(|end| rest[start + 1..end].trim()))
            .unwrap_or("")
            .to_string();
        out.push((dev, vid, pid, product));
    }
    out
}

fn extract_hex_kv(text: &str, key: &str) -> Option<String> {
    let start = text.find(key)? + key.len();
    let tail = &text[start..];
    let token = tail
        .split(|c: char| c.is_whitespace() || c == ',')
        .next()?
        .trim();
    let clean = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
        .unwrap_or(token);
    if clean.is_empty() || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(clean.to_ascii_lowercase())
}

fn select_fido2_device(
    settings: &LinuxVpnSettings,
    attached: &[AttachedHardwareKey],
    target_device: Option<&str>,
    target_serial: Option<&str>,
    target_vid_pid: Option<(&str, &str)>,
) -> Result<AttachedHardwareKey, String> {
    let raw = run_cmd_with_stdin_timeout(
        settings.hwkey().fido2_token_bin(),
        &["-L"],
        &[],
        settings.hwkey().hardware_op_timeout(),
        "fido2-tools (Debian/Ubuntu: apt install fido2-tools; Fedora: dnf install libfido2)",
    )?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| "fido2-token -L returned non-UTF-8 output".to_string())?;
    let tokens = parse_fido2_token_list(text);
    if tokens.is_empty() {
        return Err(
            "no FIDO2 security key found via fido2-token -L; attach a FIDO2 key and check udev hidraw permissions"
                .to_string(),
        );
    }

    let hidraw_root = Path::new(settings.hwkey().sysfs_hidraw_dir());
    let mut candidates: Vec<AttachedHardwareKey> = tokens
        .into_iter()
        .map(|(hid_path, vid, pid, prod)| {
            let resolved_usb = resolve_hidraw_usb_devpath(&hid_path, hidraw_root);
            let matched_sysfs = resolved_usb
                .as_deref()
                .and_then(|dp| attached.iter().find(|k| k.usb_devpath == dp))
                .or_else(|| {
                    attached.iter().find(|k| {
                        k.vendor_id.eq_ignore_ascii_case(&vid)
                            && k.product_id.eq_ignore_ascii_case(&pid)
                    })
                });
            let mut key = matched_sysfs
                .cloned()
                .unwrap_or_else(|| AttachedHardwareKey {
                    usb_devpath: resolved_usb.unwrap_or_else(|| hid_path.clone()),
                    vendor_id: vid.clone(),
                    product_id: pid.clone(),
                    serial: None,
                    product: if prod.is_empty() {
                        None
                    } else {
                        Some(prod.clone())
                    },
                    fido2_device: None,
                });
            if key.product.is_none() && !prod.is_empty() {
                key.product = Some(prod);
            }
            key.fido2_device = Some(hid_path);
            key
        })
        .collect();

    if let Some(want_dev) = target_device {
        if let Some(found) = candidates
            .iter()
            .find(|c| c.fido2_device.as_deref() == Some(want_dev))
            .cloned()
        {
            return Ok(found);
        }
        return Err(format!(
            "requested FIDO2 device '{want_dev}' is not currently attached"
        ));
    }

    if let Some(want_ser) = target_serial
        && let Some(found) = candidates
            .iter()
            .find(|c| c.serial.as_deref() == Some(want_ser))
            .cloned()
    {
        return Ok(found);
    }

    if let Some((want_vid, want_pid)) = target_vid_pid
        && let Some(found) = candidates
            .iter()
            .find(|c| {
                c.vendor_id.eq_ignore_ascii_case(want_vid)
                    && c.product_id.eq_ignore_ascii_case(want_pid)
            })
            .cloned()
    {
        return Ok(found);
    }

    Ok(candidates.remove(0))
}

fn resolve_chalresp_key_index(
    settings: &LinuxVpnSettings,
    target_serial: Option<&str>,
    attached_count: usize,
) -> Result<(usize, Option<String>), String> {
    let probe_limit = attached_count.max(1).min(settings.hwkey().max_slots());
    let mut first_serial: Option<String> = None;
    for idx in 0..probe_limit {
        let key_flag = format!("-n{idx}");
        let res = run_cmd_with_stdin_timeout(
            settings.hwkey().ykinfo_bin(),
            &[key_flag.as_str(), "-q", "-s"],
            &[],
            Duration::from_secs(3),
            "yubikey-personalization",
        );
        let Ok(out) = res else {
            break;
        };
        let serial = std::str::from_utf8(&out)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if idx == 0 {
            first_serial = serial.clone();
        }
        if let Some(want) = target_serial
            && serial.as_deref() == Some(want)
        {
            return Ok((idx, serial));
        }
    }
    if let Some(want) = target_serial {
        return Err(format!(
            "enrolled hardware key with serial {want} is not currently attached"
        ));
    }
    Ok((0, first_serial))
}

fn match_attached_by_serial(
    attached: &[AttachedHardwareKey],
    serial: Option<&str>,
) -> Option<AttachedHardwareKey> {
    let want = serial?;
    attached
        .iter()
        .find(|k| k.serial.as_deref() == Some(want))
        .cloned()
}

/// Parses line 1 (base64 credential ID) from `fido2-cred -V -h` stdout.
pub(crate) fn parse_fido2_verified_cred_id(raw: &[u8]) -> Result<String, String> {
    let text =
        std::str::from_utf8(raw).map_err(|_| "fido2-cred returned non-UTF-8 output".to_string())?;
    let cred_id = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .ok_or_else(|| "fido2-cred -V produced empty output".to_string())?;
    let decoded = b64_std_decode(cred_id)
        .map_err(|err| format!("invalid base64 credential ID from fido2-cred: {err}"))?;
    if decoded.is_empty() {
        return Err("fido2-cred returned an empty credential ID".to_string());
    }
    Ok(cred_id.to_string())
}

/// Parses line 5 (base64 32-byte `hmac-secret`) from `fido2-assert -G -h` stdout.
pub(crate) fn parse_fido2_assert_hmac_secret(raw: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| "fido2-assert returned non-UTF-8 output".to_string())?;
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() < 5 {
        return Err(format!(
            "fido2-assert -G -h returned {} line(s); expected 5 lines including hmac-secret",
            lines.len()
        ));
    }
    let secret = b64_std_decode(lines[4])
        .map_err(|err| format!("invalid base64 hmac-secret from fido2-assert: {err}"))?;
    if secret.len() != 32 {
        return Err(format!(
            "unexpected FIDO2 hmac-secret length {} (expected 32 bytes)",
            secret.len()
        ));
    }
    Ok(secret)
}

fn run_cmd_with_stdin_timeout(
    bin: &str,
    args: &[&str],
    stdin_bytes: &[u8],
    timeout: Duration,
    install_hint: &str,
) -> Result<Vec<u8>, String> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                format!("required hardware key tool '{bin}' not found ({install_hint})")
            } else {
                format!("failed to execute '{bin}': {err}")
            }
        })?;

    if !stdin_bytes.is_empty()
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin
            .write_all(stdin_bytes)
            .map_err(|err| format!("failed to write stdin to '{bin}': {err}"))?;
    } else {
        drop(child.stdin.take());
    }

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_status)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "timed out waiting for '{bin}' after {}s (touch your hardware key when prompted)",
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => {
                let _ = child.kill();
                return Err(format!("failed waiting for '{bin}': {err}"));
            }
        }
    }

    let output = child
        .wait_with_output()
        .map_err(|err| format!("failed collecting output from '{bin}': {err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(format!(
            "'{bin}' exited with {}{}",
            output.status,
            if stderr.is_empty() {
                String::new()
            } else {
                format!(": {stderr}")
            }
        ));
    }
    Ok(output.stdout)
}

// ============================================================================
// Cryptographic Seed Wrapping / Unwrapping (AWS-LC HMAC-SHA-384 EtM)
// ============================================================================

fn derive_slot_keys(
    hw_secret: &[u8],
    challenge: &[u8; CHALLENGE_LEN],
) -> (ZeroizingSeed, ZeroizingBytes) {
    let mut enc_in = Vec::with_capacity(ENC_KEY_DOMAIN.len() + CHALLENGE_LEN);
    enc_in.extend_from_slice(ENC_KEY_DOMAIN);
    enc_in.extend_from_slice(challenge);
    let enc_full = hmac_sha384(hw_secret, &enc_in);
    let mut enc_key = [0u8; 32];
    enc_key.copy_from_slice(&enc_full[..32]);

    let mut mac_in = Vec::with_capacity(MAC_KEY_DOMAIN.len() + CHALLENGE_LEN);
    mac_in.extend_from_slice(MAC_KEY_DOMAIN);
    mac_in.extend_from_slice(challenge);
    let mac_full = hmac_sha384(hw_secret, &mac_in);

    (
        ZeroizingSeed::new(enc_key),
        ZeroizingBytes::new(mac_full.to_vec()),
    )
}

fn compute_mask(enc_key: &[u8; 32], nonce: &[u8; NONCE_LEN]) -> ZeroizingSeed {
    let mut mask_in = Vec::with_capacity(MASK_DOMAIN.len() + NONCE_LEN);
    mask_in.extend_from_slice(MASK_DOMAIN);
    mask_in.extend_from_slice(nonce);
    let full = hmac_sha384(enc_key, &mask_in);
    let mut mask = [0u8; SEED_LEN];
    mask.copy_from_slice(&full[..SEED_LEN]);
    ZeroizingSeed::new(mask)
}

#[allow(clippy::too_many_arguments)]
fn compute_slot_mac(
    mac_key: &[u8],
    version: u32,
    node_id: &NodeId,
    slot_id: &str,
    mode: HardwareKeyMode,
    challenge: &[u8; CHALLENGE_LEN],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8; SEED_LEN],
) -> [u8; MAC_LEN] {
    let mut buf = Vec::with_capacity(
        TAG_DOMAIN.len()
            + 4
            + 48
            + slot_id.len()
            + mode.as_str().len()
            + CHALLENGE_LEN
            + NONCE_LEN
            + SEED_LEN
            + 4,
    );
    buf.extend_from_slice(TAG_DOMAIN);
    buf.extend_from_slice(&version.to_be_bytes());
    buf.extend_from_slice(&node_id.0);
    buf.extend_from_slice(&(slot_id.len() as u16).to_be_bytes());
    buf.extend_from_slice(slot_id.as_bytes());
    buf.extend_from_slice(&(mode.as_str().len() as u16).to_be_bytes());
    buf.extend_from_slice(mode.as_str().as_bytes());
    buf.extend_from_slice(challenge);
    buf.extend_from_slice(nonce);
    buf.extend_from_slice(ciphertext);
    hmac_sha384(mac_key, &buf)
}

#[allow(clippy::too_many_arguments)]
fn wrap_seed_for_slot(
    version: u32,
    node_id: NodeId,
    slot_id: String,
    label: String,
    mode: HardwareKeyMode,
    device: &AttachedHardwareKey,
    rp_id: Option<String>,
    cred_id_b64: Option<String>,
    pin_required: bool,
    chalresp_slot: Option<u8>,
    challenge: [u8; CHALLENGE_LEN],
    hw_secret: &[u8],
    seed: &ZeroizingSeed,
) -> Result<HardwareKeySlot, String> {
    let mut nonce = [0u8; NONCE_LEN];
    random_bytes(&mut nonce)
        .map_err(|_| "CSPRNG failed generating hardware-key nonce".to_string())?;
    let (enc_key, mac_key) = derive_slot_keys(hw_secret, &challenge);
    let mask = compute_mask(enc_key.as_bytes(), &nonce);

    let mut ciphertext = [0u8; SEED_LEN];
    for ((dst, &s), &m) in ciphertext
        .iter_mut()
        .zip(seed.as_bytes().iter())
        .zip(mask.as_bytes().iter())
    {
        *dst = s ^ m;
    }
    let mac = compute_slot_mac(
        mac_key.as_slice(),
        version,
        &node_id,
        &slot_id,
        mode,
        &challenge,
        &nonce,
        &ciphertext,
    );

    Ok(HardwareKeySlot {
        id: slot_id,
        label,
        mode,
        vendor_id: (!device.vendor_id.is_empty()).then(|| device.vendor_id.clone()),
        product_id: (!device.product_id.is_empty()).then(|| device.product_id.clone()),
        serial: device.serial.clone(),
        product: device.product.clone(),
        rp_id,
        cred_id_b64,
        pin_required,
        chalresp_slot,
        challenge,
        nonce,
        ciphertext,
        mac,
    })
}

fn unwrap_seed_from_slot(
    version: u32,
    expected_node_id: NodeId,
    slot: &HardwareKeySlot,
    hw_secret: &[u8],
) -> Result<ZeroizingSeed, String> {
    let (enc_key, mac_key) = derive_slot_keys(hw_secret, &slot.challenge);
    let expected_mac = compute_slot_mac(
        mac_key.as_slice(),
        version,
        &expected_node_id,
        &slot.id,
        slot.mode,
        &slot.challenge,
        &slot.nonce,
        &slot.ciphertext,
    );
    if !constant_time_eq(&expected_mac, &slot.mac) {
        return Err(format!(
            "hardware key slot '{}' authentication failed (wrong key or tampered envelope)",
            slot.id
        ));
    }

    let mask = compute_mask(enc_key.as_bytes(), &slot.nonce);
    let mut plain = [0u8; SEED_LEN];
    for ((dst, &c), &m) in plain
        .iter_mut()
        .zip(slot.ciphertext.iter())
        .zip(mask.as_bytes().iter())
    {
        *dst = c ^ m;
    }
    let seed = ZeroizingSeed::new(plain);
    wipe_bytes(&mut plain);

    let derived = derive_node_id(seed.as_bytes())?;
    if derived != expected_node_id {
        return Err(format!(
            "hardware key slot '{}' decrypted seed NodeId mismatch (envelope corrupted)",
            slot.id
        ));
    }
    Ok(seed)
}

fn derive_node_id(seed: &[u8; SEED_LEN]) -> Result<NodeId, String> {
    let signing = SigningSeed::derive_from_root(seed);
    let pk = signing
        .public_key()
        .map_err(|_| "failed to derive ML-DSA-65 public key from .crypto_seed".to_string())?;
    Ok(pk.node_id())
}

// ============================================================================
// Envelope Persistence & Path Helpers
// ============================================================================

/// Returns `<effective_seed_dir>/.crypto_seed.hwkey`.
pub fn hwkey_envelope_path(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    settings: &LinuxVpnSettings,
) -> PathBuf {
    seed_dir
        .unwrap_or(state_dir)
        .join(settings.hwkey().envelope_filename())
}

/// Returns `<effective_seed_dir>/.crypto_seed`.
pub fn plaintext_seed_path(state_dir: &Path, seed_dir: Option<&Path>) -> PathBuf {
    seed_dir.unwrap_or(state_dir).join(ROOT_CRYPTO_SEED_FILE)
}

/// Loads and validates `.crypto_seed.hwkey`, refusing symlinks and oversized files.
pub fn load_envelope(
    path: &Path,
    settings: &LinuxVpnSettings,
) -> Result<HardwareKeyEnvelope, String> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            format!(
                "hardware key envelope not found at '{}' (run `ncmesh-vpnctl hwkey enroll` first)",
                path.display()
            )
        } else {
            format!(
                "failed to stat hardware key envelope '{}': {err}",
                path.display()
            )
        }
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "refusing to read symlink or non-regular hardware key envelope '{}'",
            path.display()
        ));
    }
    let max_bytes = settings.hwkey().max_envelope_bytes();
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "hardware key envelope '{}' exceeds maximum size of {max_bytes} bytes",
            path.display()
        ));
    }
    let mut raw = Vec::new();
    File::open(path)
        .map_err(|err| format!("failed to open '{}': {err}", path.display()))?
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut raw)
        .map_err(|err| format!("failed to read '{}': {err}", path.display()))?;
    if raw.len() > max_bytes {
        return Err(format!(
            "hardware key envelope '{}' grew past {max_bytes} bytes",
            path.display()
        ));
    }
    let val: Value = serde_json::from_slice(&raw).map_err(|err| {
        format!(
            "invalid JSON in hardware key envelope '{}': {err}",
            path.display()
        )
    })?;
    parse_envelope_json(&val, settings)
}

/// Crash-atomically writes `.crypto_seed.hwkey` (`0600` temp -> `sync_all` -> `rename` + dir `sync_all`).
pub fn save_envelope(
    path: &Path,
    envelope: &HardwareKeyEnvelope,
    settings: &LinuxVpnSettings,
) -> Result<(), String> {
    if envelope.slots.is_empty() {
        return Err("cannot save hardware key envelope with zero enrolled slots".to_string());
    }
    if envelope.slots.len() > settings.hwkey().max_slots() {
        return Err(format!(
            "hardware key envelope exceeds maximum slot cap of {}",
            settings.hwkey().max_slots()
        ));
    }
    let json_val = serialize_envelope_json(envelope);
    let payload = serde_json::to_vec_pretty(&json_val)
        .map_err(|err| format!("failed to serialize hardware key envelope: {err}"))?;
    if payload.len() > settings.hwkey().max_envelope_bytes() {
        return Err("serialized hardware key envelope exceeds maximum allowed size".to_string());
    }
    atomic_write_0600(
        path,
        &payload,
        settings.hwkey().envelope_file_mode(),
        settings.ipc().state_dir_mode(),
    )
}

fn serialize_envelope_json(env: &HardwareKeyEnvelope) -> Value {
    let slots: Vec<Value> = env
        .slots
        .iter()
        .map(|s| {
            json!({
                "id": s.id,
                "label": s.label,
                "mode": s.mode.as_str(),
                "vendor_id": s.vendor_id,
                "product_id": s.product_id,
                "serial": s.serial,
                "product": s.product,
                "rp_id": s.rp_id,
                "cred_id_b64": s.cred_id_b64,
                "pin_required": s.pin_required,
                "chalresp_slot": s.chalresp_slot,
                "challenge_hex": hex_encode(&s.challenge),
                "nonce_hex": hex_encode(&s.nonce),
                "ciphertext_hex": hex_encode(&s.ciphertext),
                "mac_hex": hex_encode(&s.mac),
            })
        })
        .collect();
    json!({
        "version": env.version,
        "node_id": env.node_id.to_string(),
        "slots": slots,
    })
}

fn parse_envelope_json(
    val: &Value,
    settings: &LinuxVpnSettings,
) -> Result<HardwareKeyEnvelope, String> {
    let version = u32::try_from(
        val.get("version")
            .and_then(Value::as_u64)
            .ok_or_else(|| "missing hardware key envelope version".to_string())?,
    )
    .map_err(|_| "hardware key envelope version out of range".to_string())?;
    if version != settings.hwkey().envelope_version() {
        return Err(format!(
            "unsupported hardware key envelope version {version}"
        ));
    }
    let node_id_hex = val
        .get("node_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing node_id in hardware key envelope".to_string())?;
    let node_id = parse_node_id_hex(node_id_hex)?;
    let raw_slots = val
        .get("slots")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing slots array in hardware key envelope".to_string())?;
    if raw_slots.is_empty() {
        return Err("hardware key envelope contains zero slots".to_string());
    }
    if raw_slots.len() > settings.hwkey().max_slots() {
        return Err(format!(
            "hardware key envelope contains {} slots (max {})",
            raw_slots.len(),
            settings.hwkey().max_slots()
        ));
    }

    let mut slots = Vec::with_capacity(raw_slots.len());
    for item in raw_slots {
        let id = item
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing slot id in hardware key envelope".to_string())?
            .to_string();
        let label = item
            .get("label")
            .and_then(Value::as_str)
            .unwrap_or(&id)
            .to_string();
        let mode_raw = item
            .get("mode")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("missing mode for slot '{id}'"))?;
        let mode = HardwareKeyMode::parse(mode_raw)?;
        let opt_str = |k: &str| {
            item.get(k)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        let vendor_id = opt_str("vendor_id");
        let product_id = opt_str("product_id");
        let serial = opt_str("serial");
        let product = opt_str("product");
        let rp_id = opt_str("rp_id");
        let cred_id_b64 = opt_str("cred_id_b64");
        let pin_required = item
            .get("pin_required")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let chalresp_slot = item
            .get("chalresp_slot")
            .and_then(Value::as_u64)
            .map(u8::try_from)
            .transpose()
            .map_err(|_| format!("chalresp_slot out of range for slot '{id}'"))?;
        if mode == HardwareKeyMode::Fido2HmacSecret && (rp_id.is_none() || cred_id_b64.is_none()) {
            return Err(format!("FIDO2 slot '{id}' is missing rp_id or cred_id_b64"));
        }
        if mode == HardwareKeyMode::ChalRespHmacSha1 && !matches!(chalresp_slot, Some(1) | Some(2))
        {
            return Err(format!("ChalResp slot '{id}' has invalid OTP slot"));
        }
        let challenge = decode_fixed_hex::<CHALLENGE_LEN>(
            item.get("challenge_hex")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("missing challenge_hex for slot '{id}'"))?,
        )?;
        let nonce = decode_fixed_hex::<NONCE_LEN>(
            item.get("nonce_hex")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("missing nonce_hex for slot '{id}'"))?,
        )?;
        let ciphertext = decode_fixed_hex::<SEED_LEN>(
            item.get("ciphertext_hex")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("missing ciphertext_hex for slot '{id}'"))?,
        )?;
        let mac = decode_fixed_hex::<MAC_LEN>(
            item.get("mac_hex")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("missing mac_hex for slot '{id}'"))?,
        )?;
        slots.push(HardwareKeySlot {
            id,
            label,
            mode,
            vendor_id,
            product_id,
            serial,
            product,
            rp_id,
            cred_id_b64,
            pin_required,
            chalresp_slot,
            challenge,
            nonce,
            ciphertext,
            mac,
        });
    }
    Ok(HardwareKeyEnvelope {
        version,
        node_id,
        slots,
    })
}

fn atomic_write_0600(
    path: &Path,
    data: &[u8],
    file_mode: u32,
    dir_mode: u32,
) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("target path '{}' has no parent directory", path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|err| format!("failed to create directory '{}': {err}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(dir_mode));
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "refusing to overwrite symlink or non-regular file '{}'",
            path.display()
        ));
    }
    let mut rnd = [0u8; 8];
    random_bytes(&mut rnd).map_err(|_| "CSPRNG failed generating temp filename".to_string())?;
    let tmp_path = parent.join(format!(".hwkey.{}.tmp", hex_encode(&rnd)));
    let write_res = (|| -> io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(file_mode);
        }
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(file_mode))?;
        }
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        #[cfg(unix)]
        if let Ok(dir_file) = File::open(parent) {
            let _ = dir_file.sync_all();
        }
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "failed to atomically write '{}': {err}",
            path.display()
        ));
    }
    Ok(())
}

fn read_plaintext_seed(path: &Path) -> Result<ZeroizingSeed, String> {
    let meta = fs::symlink_metadata(path).map_err(|err| {
        if err.kind() == io::ErrorKind::NotFound {
            format!(
                "plaintext seed '{}' not found (pass --generate to mint a new identity)",
                path.display()
            )
        } else {
            format!("failed to stat '{}': {err}", path.display())
        }
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "refusing to read symlink or non-regular seed file '{}'",
            path.display()
        ));
    }
    if meta.len() != SEED_LEN as u64 {
        return Err(format!(
            "invalid .crypto_seed length {} at '{}' (expected {SEED_LEN} bytes)",
            meta.len(),
            path.display()
        ));
    }
    let mut raw = [0u8; SEED_LEN];
    File::open(path)
        .map_err(|err| format!("failed to open '{}': {err}", path.display()))?
        .read_exact(&mut raw)
        .map_err(|err| format!("failed to read '{}': {err}", path.display()))?;
    let seed = ZeroizingSeed::new(raw);
    wipe_bytes(&mut raw);
    Ok(seed)
}

fn secure_wipe_and_remove_file(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to wipe symlink '{}'", path.display()));
        }
        if meta.file_type().is_file()
            && let Ok(mut file) = OpenOptions::new().write(true).open(path)
        {
            let len = meta.len().min(4096) as usize;
            let zeros = vec![0u8; len];
            let _ = file.seek(SeekFrom::Start(0));
            let _ = file.write_all(&zeros);
            let _ = file.sync_all();
        }
        fs::remove_file(path)
            .map_err(|err| format!("failed to remove '{}': {err}", path.display()))?;
    }
    Ok(())
}

// ============================================================================
// High-Level Custody Workflows
// ============================================================================

/// Options for enrolling a hardware security key slot (`enroll` or `add`).
#[derive(Debug, Clone)]
pub struct EnrollSlotOptions {
    pub mode: HardwareKeyMode,
    pub chalresp_slot: u8,
    pub label: Option<String>,
    pub pin_required: bool,
    pub target_device: Option<String>,
    pub target_serial: Option<String>,
    pub generate_if_missing: bool,
}

impl EnrollSlotOptions {
    pub fn new(mode: HardwareKeyMode, settings: &LinuxVpnSettings) -> Self {
        Self {
            mode,
            chalresp_slot: settings.hwkey().default_chalresp_slot(),
            label: None,
            pin_required: false,
            target_device: None,
            target_serial: None,
            generate_if_missing: false,
        }
    }
}

fn sanitize_label(
    raw: Option<&str>,
    fallback: &str,
    settings: &LinuxVpnSettings,
) -> Result<String, String> {
    let Some(text) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(fallback.to_string());
    };
    let max_len = settings.hwkey().max_label_len();
    if text.len() > max_len {
        return Err(format!(
            "hardware key slot label exceeds maximum length of {max_len} bytes"
        ));
    }
    if !text
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(format!(
            "invalid hardware key slot label '{text}': use ASCII letters, digits, '-', '_', or '.'"
        ));
    }
    Ok(text.to_string())
}

fn slot_names(env: &HardwareKeyEnvelope) -> impl ExactSizeIterator<Item = (&str, &str)> + Clone {
    env.slots.iter().map(|s| (s.id.as_str(), s.label.as_str()))
}

#[allow(clippy::too_many_arguments)]
fn enroll_single_slot(
    version: u32,
    node_id: NodeId,
    slot_id: String,
    label: String,
    seed: &ZeroizingSeed,
    opts: &EnrollSlotOptions,
    driver: &dyn HardwareKeyDriver,
    settings: &LinuxVpnSettings,
) -> Result<HardwareKeySlot, String> {
    let mut challenge = [0u8; CHALLENGE_LEN];
    random_bytes(&mut challenge)
        .map_err(|_| "CSPRNG failed generating hardware key challenge".to_string())?;

    match opts.mode {
        HardwareKeyMode::Fido2HmacSecret => {
            let rp_id = settings.hwkey().default_fido2_rp_id().to_string();
            let short = &node_id.to_string()[..8];
            let user_name = format!("ncmesh-{short}-{slot_id}");
            let enrolled = driver.fido2_enroll(
                &rp_id,
                &user_name,
                opts.pin_required,
                opts.target_device.as_deref(),
                opts.target_serial.as_deref(),
                settings,
            )?;
            let vid_pid = (!enrolled.device.vendor_id.is_empty()
                && !enrolled.device.product_id.is_empty())
            .then_some((
                enrolled.device.vendor_id.as_str(),
                enrolled.device.product_id.as_str(),
            ));
            let (raw_secret, device) = driver.fido2_assert_hmac_secret(
                &rp_id,
                &enrolled.cred_id_b64,
                &challenge,
                opts.pin_required,
                enrolled
                    .device
                    .fido2_device
                    .as_deref()
                    .or(opts.target_device.as_deref()),
                enrolled
                    .device
                    .serial
                    .as_deref()
                    .or(opts.target_serial.as_deref()),
                vid_pid,
                settings,
            )?;
            let hw_secret = ZeroizingBytes::new(raw_secret);
            wrap_seed_for_slot(
                version,
                node_id,
                slot_id,
                label,
                HardwareKeyMode::Fido2HmacSecret,
                &device,
                Some(rp_id),
                Some(enrolled.cred_id_b64),
                opts.pin_required,
                None,
                challenge,
                hw_secret.as_slice(),
                seed,
            )
        }
        HardwareKeyMode::ChalRespHmacSha1 => {
            let (raw_secret, device) = driver.chalresp_hmac_sha1(
                opts.chalresp_slot,
                &challenge,
                opts.target_serial.as_deref(),
                settings,
            )?;
            let hw_secret = ZeroizingBytes::new(raw_secret);
            wrap_seed_for_slot(
                version,
                node_id,
                slot_id,
                label,
                HardwareKeyMode::ChalRespHmacSha1,
                &device,
                None,
                None,
                false,
                Some(opts.chalresp_slot),
                challenge,
                hw_secret.as_slice(),
                seed,
            )
        }
    }
}

/// Seals `<seed_dir>/.crypto_seed` (or generates a new 32-byte seed when
/// `opts.generate_if_missing` is true) into `.crypto_seed.hwkey`, verifies round-trip
/// serialization, and securely wipes plaintext `.crypto_seed` from persistent disk.
pub fn enroll_hardware_key(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    opts: &EnrollSlotOptions,
    driver: &dyn HardwareKeyDriver,
    settings: &LinuxVpnSettings,
) -> Result<(HardwareKeyEnvelope, HardwareKeySlot), String> {
    let env_path = hwkey_envelope_path(state_dir, seed_dir, settings);
    if env_path.exists() {
        return Err(format!(
            "hardware key envelope already exists at '{}' (use `ncmesh-vpnctl hwkey add` to enroll an additional backup key)",
            env_path.display()
        ));
    }

    let plain_path = plaintext_seed_path(state_dir, seed_dir);
    let (seed, had_plaintext_file) = if plain_path.exists() {
        (read_plaintext_seed(&plain_path)?, true)
    } else if opts.generate_if_missing {
        let mut raw = [0u8; SEED_LEN];
        random_bytes(&mut raw)
            .map_err(|_| "CSPRNG failed generating fresh identity seed".to_string())?;
        let s = ZeroizingSeed::new(raw);
        wipe_bytes(&mut raw);
        (s, false)
    } else {
        return Err(format!(
            "plaintext seed '{}' not found (pass --generate to mint a new hardware-key-protected identity)",
            plain_path.display()
        ));
    };

    let node_id = derive_node_id(seed.as_bytes())?;
    let slot_id = "key-1".to_string();
    let label = sanitize_label(opts.label.as_deref(), "primary", settings)?;
    let version = settings.hwkey().envelope_version();
    let slot = enroll_single_slot(
        version, node_id, slot_id, label, &seed, opts, driver, settings,
    )?;

    let envelope = HardwareKeyEnvelope {
        version,
        node_id,
        slots: vec![slot.clone()],
    };
    save_envelope(&env_path, &envelope, settings)?;

    let reloaded = load_envelope(&env_path, settings)?;
    if reloaded.node_id != node_id || reloaded.slots.len() != 1 {
        return Err(
            "post-save verification of .crypto_seed.hwkey failed; plaintext seed preserved"
                .to_string(),
        );
    }

    if had_plaintext_file {
        secure_wipe_and_remove_file(&plain_path)?;
    }

    Ok((envelope, slot))
}

fn slot_matches_attached_usb(slot: &HardwareKeySlot, attached: &[AttachedHardwareKey]) -> bool {
    if let Some(ref want_ser) = slot.serial {
        return attached
            .iter()
            .any(|k| k.serial.as_deref() == Some(want_ser.as_str()));
    }
    if let (Some(want_vid), Some(want_pid)) =
        (slot.vendor_id.as_deref(), slot.product_id.as_deref())
    {
        return attached.iter().any(|k| {
            k.vendor_id.eq_ignore_ascii_case(want_vid)
                && k.product_id.eq_ignore_ascii_case(want_pid)
        });
    }
    !attached.is_empty()
}

/// Unlocks `.crypto_seed.hwkey` using any currently attached enrolled hardware key.
pub(crate) fn unwrap_envelope_with_attached_key(
    envelope: &HardwareKeyEnvelope,
    driver: &dyn HardwareKeyDriver,
    settings: &LinuxVpnSettings,
) -> Result<(ZeroizingSeed, HardwareKeySlot, AttachedHardwareKey), String> {
    let attached = driver.detect_attached(settings)?;
    if attached.is_empty() {
        return Err(
            "no USB hardware key detected: attach an enrolled security key to unlock this ncmesh identity"
                .to_string(),
        );
    }

    // Prioritize slots matching an attached serial, then matching VID:PID, then remaining slots.
    let mut ordered_indices: Vec<usize> = (0..envelope.slots.len()).collect();
    ordered_indices.sort_by_key(|&idx| {
        let slot = &envelope.slots[idx];
        let serial_match = slot
            .serial
            .as_deref()
            .is_some_and(|s| attached.iter().any(|k| k.serial.as_deref() == Some(s)));
        if serial_match {
            0u8
        } else if slot_matches_attached_usb(slot, &attached) {
            1u8
        } else {
            2u8
        }
    });

    let mut errors = Vec::new();
    for idx in ordered_indices {
        let slot = &envelope.slots[idx];
        let attempt = match slot.mode {
            HardwareKeyMode::Fido2HmacSecret => {
                let rp_id = slot
                    .rp_id
                    .as_deref()
                    .unwrap_or_else(|| settings.hwkey().default_fido2_rp_id());
                let cred_id = slot.cred_id_b64.as_deref().unwrap_or("");
                let vid_pid = slot.vendor_id.as_deref().zip(slot.product_id.as_deref());
                driver.fido2_assert_hmac_secret(
                    rp_id,
                    cred_id,
                    &slot.challenge,
                    slot.pin_required,
                    None,
                    slot.serial.as_deref(),
                    vid_pid,
                    settings,
                )
            }
            HardwareKeyMode::ChalRespHmacSha1 => {
                let otp_slot = slot
                    .chalresp_slot
                    .unwrap_or_else(|| settings.hwkey().default_chalresp_slot());
                driver.chalresp_hmac_sha1(
                    otp_slot,
                    &slot.challenge,
                    slot.serial.as_deref(),
                    settings,
                )
            }
        };
        match attempt {
            Ok((raw_secret, device)) => {
                let hw_secret = ZeroizingBytes::new(raw_secret);
                match unwrap_seed_from_slot(
                    envelope.version,
                    envelope.node_id,
                    slot,
                    hw_secret.as_slice(),
                ) {
                    Ok(seed) => return Ok((seed, slot.clone(), device)),
                    Err(err) => errors.push(format!("{}: {err}", slot.id)),
                }
            }
            Err(err) => errors.push(format!("{}: {err}", slot.id)),
        }
    }

    Err(format!(
        "could not unlock hardware key envelope with any attached key ({})",
        errors.join("; ")
    ))
}

/// Enrolls an additional (backup) hardware key slot into an existing `.crypto_seed.hwkey`.
pub fn add_hardware_key_slot(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    opts: &EnrollSlotOptions,
    driver: &dyn HardwareKeyDriver,
    settings: &LinuxVpnSettings,
) -> Result<(HardwareKeyEnvelope, HardwareKeySlot), String> {
    let env_path = hwkey_envelope_path(state_dir, seed_dir, settings);
    let mut envelope = load_envelope(&env_path, settings)?;
    if envelope.slots.len() >= settings.hwkey().max_slots() {
        return Err(format!(
            "cannot add another hardware key slot: maximum of {} slots reached",
            settings.hwkey().max_slots()
        ));
    }

    let default_label = (1..=envelope.slots.len() + 1)
        .map(|n| format!("backup-{n}"))
        .find(|name| !slot_names(&envelope).any(|(_, label)| label.eq_ignore_ascii_case(name)))
        .ok_or_else(|| "no available backup label".to_string())?;
    let label = sanitize_label(opts.label.as_deref(), &default_label, settings)?;
    let slot_id = ncmesh_vpn_core::hwkey::next_slot_id(slot_names(&envelope), &label)?;
    let (seed, unlocked_slot, _) = unwrap_envelope_with_attached_key(&envelope, driver, settings)?;
    if let Some(ref want_serial) = opts.target_serial
        && unlocked_slot.serial.as_deref() == Some(want_serial.as_str())
    {
        info!(
            "enrolling additional slot on hardware key serial {want_serial} (unlocked via '{}')",
            unlocked_slot.id
        );
    }

    let new_slot = enroll_single_slot(
        envelope.version,
        envelope.node_id,
        slot_id,
        label,
        &seed,
        opts,
        driver,
        settings,
    )?;
    envelope.slots.push(new_slot.clone());
    save_envelope(&env_path, &envelope, settings)?;
    Ok((envelope, new_slot))
}

/// Removes an enrolled hardware key slot by `id` or `label`, refusing to remove the last slot.
pub fn remove_hardware_key_slot(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    id_or_label: &str,
    settings: &LinuxVpnSettings,
) -> Result<(HardwareKeyEnvelope, HardwareKeySlot), String> {
    let env_path = hwkey_envelope_path(state_dir, seed_dir, settings);
    let mut envelope = load_envelope(&env_path, settings)?;
    let pos = ncmesh_vpn_core::hwkey::resolve_slot_index(slot_names(&envelope), id_or_label)?;
    if envelope.slots.len() <= 1 {
        return Err(
            "refusing to remove the last remaining hardware key slot (use `ncmesh-vpnctl hwkey unseal` to decrypt back to disk)"
                .to_string(),
        );
    }
    let removed = envelope.slots.remove(pos);
    save_envelope(&env_path, &envelope, settings)?;
    Ok((envelope, removed))
}

/// Inspects `.crypto_seed.hwkey` and currently attached USB devices without prompting for touch.
pub fn list_hardware_key_slots(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    driver: &dyn HardwareKeyDriver,
    settings: &LinuxVpnSettings,
) -> Result<HardwareKeyDirectoryStatus, String> {
    let env_path = hwkey_envelope_path(state_dir, seed_dir, settings);
    let envelope = load_envelope(&env_path, settings)?;
    let attached_keys = driver.detect_attached(settings).unwrap_or_default();
    let plaintext_seed_present = plaintext_seed_path(state_dir, seed_dir).exists();

    let slots = envelope
        .slots
        .iter()
        .map(|s| HardwareKeySlotStatus {
            id: s.id.clone(),
            label: s.label.clone(),
            mode: s.mode,
            vendor_id: s.vendor_id.clone(),
            product_id: s.product_id.clone(),
            serial: s.serial.clone(),
            product: s.product.clone(),
            chalresp_slot: s.chalresp_slot,
            pin_required: s.pin_required,
            attached: slot_matches_attached_usb(s, &attached_keys),
        })
        .collect();

    Ok(HardwareKeyDirectoryStatus {
        envelope_path: env_path,
        node_id: envelope.node_id,
        plaintext_seed_present,
        attached_usb_devices: attached_keys.len(),
        slots,
    })
}

/// Verifies that an attached hardware key successfully unwraps `.crypto_seed.hwkey` and derives
/// the exact expected `NodeId`, immediately wiping the unwrapped seed from memory.
pub fn verify_hardware_key_unlock(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    driver: &dyn HardwareKeyDriver,
    settings: &LinuxVpnSettings,
) -> Result<(NodeId, HardwareKeySlot, AttachedHardwareKey), String> {
    let env_path = hwkey_envelope_path(state_dir, seed_dir, settings);
    let envelope = load_envelope(&env_path, settings)?;
    let (_seed, slot, device) = unwrap_envelope_with_attached_key(&envelope, driver, settings)?;
    Ok((envelope.node_id, slot, device))
}

/// Unseals `.crypto_seed.hwkey` back to a `0600` plaintext `.crypto_seed` file on disk
/// and removes `.crypto_seed.hwkey`.
pub fn unseal_hardware_key_seed(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    driver: &dyn HardwareKeyDriver,
    settings: &LinuxVpnSettings,
) -> Result<(NodeId, PathBuf), String> {
    let env_path = hwkey_envelope_path(state_dir, seed_dir, settings);
    let plain_path = plaintext_seed_path(state_dir, seed_dir);
    let envelope = load_envelope(&env_path, settings)?;
    let (seed, _slot, _dev) = unwrap_envelope_with_attached_key(&envelope, driver, settings)?;
    ncmesh_vpn_core::hwkey::restore_unsealed_seed(
        &plain_path,
        seed.as_bytes(),
        settings.hwkey().envelope_file_mode(),
        settings.ipc().state_dir_mode(),
    )?;
    fs::remove_file(&env_path).map_err(|err| {
        format!(
            "restored .crypto_seed but failed to remove '{}': {err}",
            env_path.display()
        )
    })?;
    Ok((envelope.node_id, plain_path))
}

/// Unlocks `.crypto_seed.hwkey` using an attached hardware key and materializes `.crypto_seed`
/// (`0600`) ONLY inside a `0700` RAM-backed `tmpfs`/`ramfs` [`EphemeralStateDir`].
///
/// Refuses to start if a plaintext `.crypto_seed` coexists alongside `.crypto_seed.hwkey`.
pub fn unlock_to_ram_seed_dir(
    state_dir: &Path,
    seed_dir: Option<&Path>,
    interface: &str,
    driver: &dyn HardwareKeyDriver,
    settings: &LinuxVpnSettings,
) -> Result<UnlockedHardwareKeySession, String> {
    let env_path = hwkey_envelope_path(state_dir, seed_dir, settings);
    let plain_path = plaintext_seed_path(state_dir, seed_dir);
    if plain_path.exists() {
        return Err(format!(
            "refusing hardware-key unlock while plaintext seed '{}' still exists alongside '{}'; remove/wipe the plaintext seed first",
            plain_path.display(),
            env_path.display()
        ));
    }

    let envelope = load_envelope(&env_path, settings)?;
    let (seed, slot, attached_key) =
        unwrap_envelope_with_attached_key(&envelope, driver, settings)?;

    let ram_base = PathBuf::from(settings.ephemeral().default_base_dir());
    let ram_dir = EphemeralStateDir::create(&ram_base, interface, settings)?;
    let ram_seed_path = ram_dir.path().join(ROOT_CRYPTO_SEED_FILE);
    if let Err(err) = atomic_write_0600(
        &ram_seed_path,
        seed.as_bytes(),
        settings.hwkey().envelope_file_mode(),
        settings.ephemeral().dir_mode(),
    ) {
        let mut dir = ram_dir;
        dir.cleanup();
        return Err(err);
    }

    Ok(UnlockedHardwareKeySession {
        ram_seed_dir: ram_dir,
        node_id: envelope.node_id,
        slot_id: slot.id,
        label: slot.label,
        mode: slot.mode,
        attached_key,
    })
}

/// Pure presence check: returns `true` iff the specific hardware key that unlocked `session`
/// is still physically present in `attached`.
///
/// Matching rules (vendor-agnostic):
/// 1. When `session_key.serial` is known, requires an attached USB device with that exact serial
///    (and matching `vendor_id` if present). Unplugging Key A while Backup Key B stays plugged in
///    immediately returns `false`.
/// 2. Otherwise (e.g. serial-less FIDO2 Security Key / Titan / SoloKey), requires the exact USB
///    sysfs device path (`usb_devpath`) and matching `(vendor_id, product_id)` captured at unlock.
pub fn is_session_key_present(
    session_key: &AttachedHardwareKey,
    attached: &[AttachedHardwareKey],
) -> bool {
    if let Some(ref want_serial) = session_key.serial {
        return attached.iter().any(|k| {
            k.serial.as_deref() == Some(want_serial.as_str())
                && (session_key.vendor_id.is_empty()
                    || k.vendor_id.eq_ignore_ascii_case(&session_key.vendor_id))
        });
    }
    attached.iter().any(|k| {
        k.usb_devpath == session_key.usb_devpath
            && k.vendor_id.eq_ignore_ascii_case(&session_key.vendor_id)
            && (session_key.product_id.is_empty()
                || k.product_id.eq_ignore_ascii_case(&session_key.product_id))
    })
}

/// Mutable presence-monitoring state tracked per hardware-key-protected tunnel in `DaemonManager`.
#[derive(Debug)]
pub struct HardwareKeyPresenceState {
    pub slot_id: String,
    pub label: String,
    pub mode: HardwareKeyMode,
    pub attached_key: AttachedHardwareKey,
    pub consecutive_misses: u8,
    pub locked: bool,
}

impl HardwareKeyPresenceState {
    pub fn from_session(session: &UnlockedHardwareKeySession) -> Self {
        Self {
            slot_id: session.slot_id.clone(),
            label: session.label.clone(),
            mode: session.mode,
            attached_key: session.attached_key.clone(),
            consecutive_misses: 0,
            locked: false,
        }
    }

    /// Evaluates one presence poll sample. Returns `true` on the transition into locked state
    /// when `consecutive_misses >= miss_threshold`.
    pub fn record_poll(&mut self, attached: &[AttachedHardwareKey], miss_threshold: u8) -> bool {
        if self.locked {
            return false;
        }
        if is_session_key_present(&self.attached_key, attached) {
            self.consecutive_misses = 0;
            false
        } else {
            self.consecutive_misses = self.consecutive_misses.saturating_add(1);
            if self.consecutive_misses >= miss_threshold.max(1) {
                self.locked = true;
                warn!(
                    "hardware key slot '{}' ({}) detached after {} consecutive missed poll(s)",
                    self.slot_id, self.label, self.consecutive_misses
                );
                true
            } else {
                false
            }
        }
    }
}

// ============================================================================
// Encoding Helpers (Hex + Standard Base64 — Zero External Dependencies)
// ============================================================================

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_decode(raw: &str) -> Result<Vec<u8>, String> {
    let s = raw.trim();
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".to_string());
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte 0x{b:02x}")),
    }
}

fn decode_fixed_hex<const N: usize>(raw: &str) -> Result<[u8; N], String> {
    let v = hex_decode(raw)?;
    if v.len() != N {
        return Err(format!("expected {N} bytes of hex, got {}", v.len()));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&v);
    Ok(out)
}

fn parse_node_id_hex(raw: &str) -> Result<NodeId, String> {
    let arr = decode_fixed_hex::<48>(raw)?;
    Ok(NodeId(arr))
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_std_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_STD[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_STD[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64_STD[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64_STD[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn b64_std_decode(raw: &str) -> Result<Vec<u8>, String> {
    let s: Vec<u8> = raw.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !s.len().is_multiple_of(4) {
        return Err("invalid base64 length".to_string());
    }
    let mut out = Vec::with_capacity((s.len() / 4) * 3);
    let (chunks, _) = s.as_chunks::<4>();
    for chunk in chunks {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (i, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                pad += 1;
                vals[i] = 0;
            } else {
                if pad > 0 {
                    return Err("misplaced base64 padding".to_string());
                }
                vals[i] = match b {
                    b'A'..=b'Z' => b - b'A',
                    b'a'..=b'z' => b - b'a' + 26,
                    b'0'..=b'9' => b - b'0' + 52,
                    b'+' | b'-' => 62,
                    b'/' | b'_' => 63,
                    _ => return Err(format!("invalid base64 byte 0x{b:02x}")),
                };
            }
        }
        if pad > 2 {
            return Err("excessive base64 padding".to_string());
        }
        let n = ((vals[0] as u32) << 18)
            | ((vals[1] as u32) << 12)
            | ((vals[2] as u32) << 6)
            | (vals[3] as u32);
        out.push(((n >> 16) & 0xff) as u8);
        if pad < 2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if pad == 0 {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

// ============================================================================
// Unit Tests (Multi-Vendor Mock Driver & Sysfs Scanner)
// ============================================================================

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use std::sync::Mutex;

    #[derive(Clone)]
    pub(crate) struct MockKey {
        pub(crate) device: AttachedHardwareKey,
        pub(crate) fido2_master: Option<[u8; 32]>,
        pub(crate) chalresp_slot2: Option<[u8; 20]>,
        pub(crate) attached: bool,
    }

    pub(crate) struct MockHardwareKeyDriver {
        pub(crate) keys: Mutex<Vec<MockKey>>,
    }

    impl MockHardwareKeyDriver {
        pub(crate) fn new(keys: Vec<MockKey>) -> Self {
            Self {
                keys: Mutex::new(keys),
            }
        }

        pub(crate) fn set_attached_by_devpath(&self, devpath: &str, attached: bool) {
            let mut guard = self.keys.lock().unwrap();
            for k in guard.iter_mut() {
                if k.device.usb_devpath == devpath {
                    k.attached = attached;
                }
            }
        }
    }

    impl HardwareKeyDriver for MockHardwareKeyDriver {
        fn detect_attached(
            &self,
            _settings: &LinuxVpnSettings,
        ) -> Result<Vec<AttachedHardwareKey>, String> {
            let guard = self.keys.lock().unwrap();
            Ok(guard
                .iter()
                .filter(|k| k.attached)
                .map(|k| k.device.clone())
                .collect())
        }

        fn fido2_enroll(
            &self,
            rp_id: &str,
            user_name: &str,
            _pin_required: bool,
            target_device: Option<&str>,
            target_serial: Option<&str>,
            _settings: &LinuxVpnSettings,
        ) -> Result<Fido2Enrollment, String> {
            let guard = self.keys.lock().unwrap();
            let key = guard
                .iter()
                .find(|k| {
                    k.attached
                        && k.fido2_master.is_some()
                        && target_device
                            .map(|d| k.device.fido2_device.as_deref() == Some(d))
                            .unwrap_or(true)
                        && target_serial
                            .map(|s| k.device.serial.as_deref() == Some(s))
                            .unwrap_or(true)
                })
                .ok_or_else(|| "no matching mock FIDO2 key attached".to_string())?;
            let cred_raw = hmac_sha384(
                &key.fido2_master.unwrap(),
                format!("{rp_id}:{user_name}").as_bytes(),
            );
            Ok(Fido2Enrollment {
                cred_id_b64: b64_std_encode(&cred_raw[..32]),
                device: key.device.clone(),
            })
        }

        fn fido2_assert_hmac_secret(
            &self,
            rp_id: &str,
            cred_id_b64: &str,
            salt: &[u8; CHALLENGE_LEN],
            _pin_required: bool,
            target_device: Option<&str>,
            target_serial: Option<&str>,
            target_vid_pid: Option<(&str, &str)>,
            _settings: &LinuxVpnSettings,
        ) -> Result<(Vec<u8>, AttachedHardwareKey), String> {
            let guard = self.keys.lock().unwrap();
            let key = guard
                .iter()
                .find(|k| {
                    k.attached
                        && k.fido2_master.is_some()
                        && target_device
                            .map(|d| k.device.fido2_device.as_deref() == Some(d))
                            .unwrap_or(true)
                        && target_serial
                            .map(|s| k.device.serial.as_deref() == Some(s))
                            .unwrap_or(true)
                        && target_vid_pid
                            .map(|(v, p)| {
                                k.device.vendor_id.eq_ignore_ascii_case(v)
                                    && k.device.product_id.eq_ignore_ascii_case(p)
                            })
                            .unwrap_or(true)
                })
                .ok_or_else(|| "no matching mock FIDO2 key attached".to_string())?;
            let mut msg = Vec::new();
            msg.extend_from_slice(rp_id.as_bytes());
            msg.extend_from_slice(cred_id_b64.as_bytes());
            msg.extend_from_slice(salt);
            let out = hmac_sha384(&key.fido2_master.unwrap(), &msg);
            Ok((out[..32].to_vec(), key.device.clone()))
        }

        fn chalresp_hmac_sha1(
            &self,
            slot: u8,
            challenge: &[u8; CHALLENGE_LEN],
            target_serial: Option<&str>,
            _settings: &LinuxVpnSettings,
        ) -> Result<(Vec<u8>, AttachedHardwareKey), String> {
            if slot != 1 && slot != 2 {
                return Err("bad slot".to_string());
            }
            let guard = self.keys.lock().unwrap();
            let key = guard
                .iter()
                .find(|k| {
                    k.attached
                        && k.chalresp_slot2.is_some()
                        && target_serial
                            .map(|s| k.device.serial.as_deref() == Some(s))
                            .unwrap_or(true)
                })
                .ok_or_else(|| "no matching mock ChalResp key attached".to_string())?;
            let mut msg = vec![slot];
            msg.extend_from_slice(challenge);
            let out = hmac_sha384(&key.chalresp_slot2.unwrap(), &msg);
            Ok((out[..20].to_vec(), key.device.clone()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{MockHardwareKeyDriver, MockKey};
    use super::*;

    fn mock_token(
        vid: &str,
        pid: &str,
        serial: Option<&str>,
        devpath: &str,
        product: &str,
        fido: Option<u8>,
        chal: Option<u8>,
    ) -> MockKey {
        MockKey {
            device: AttachedHardwareKey {
                usb_devpath: devpath.to_string(),
                vendor_id: vid.to_string(),
                product_id: pid.to_string(),
                serial: serial.map(str::to_string),
                product: Some(product.to_string()),
                fido2_device: fido.map(|_| format!("/dev/hidraw-{devpath}")),
            },
            fido2_master: fido.map(|b| [b; 32]),
            chalresp_slot2: chal.map(|b| [b; 20]),
            attached: true,
        }
    }

    #[test]
    fn multi_vendor_fido2_and_chalresp_enroll_add_verify_unlock_and_unseal() {
        let state_dir = tempfile::tempdir().unwrap();
        let ram_base = tempfile::tempdir().unwrap();
        let settings = LinuxVpnSettings::default()
            .with_require_ramfs(false)
            .with_ephemeral_base_dir(ram_base.path().to_string_lossy().to_string());

        let seed_bytes = [0x5au8; SEED_LEN];
        let plain_path = state_dir.path().join(ROOT_CRYPTO_SEED_FILE);
        fs::write(&plain_path, seed_bytes).unwrap();
        let expected_node_id = derive_node_id(&seed_bytes).unwrap();

        // Mix a serial-less Nitrokey 3 (FIDO2 hmac-secret, VID 20a0) with a YubiKey 5 (ChalResp, VID 1050)!
        let driver = MockHardwareKeyDriver::new(vec![
            mock_token(
                "20a0",
                "42b2",
                None,
                "1-1.4",
                "Nitrokey 3",
                Some(0xaa),
                None,
            ),
            mock_token(
                "1050",
                "0407",
                Some("22222222"),
                "1-2",
                "YubiKey 5",
                Some(0xbb),
                Some(0x22),
            ),
        ]);

        // 1. Enroll Primary Nitrokey 3 via FIDO2 hmac-secret; plaintext .crypto_seed must be wiped!
        let mut enroll_opts = EnrollSlotOptions::new(HardwareKeyMode::Fido2HmacSecret, &settings);
        enroll_opts.label = Some("nitrokey-primary".to_string());
        enroll_opts.target_device = Some("/dev/hidraw-1-1.4".to_string());
        enroll_opts.pin_required = true;
        let (env, slot1) =
            enroll_hardware_key(state_dir.path(), None, &enroll_opts, &driver, &settings).unwrap();
        assert_eq!(env.node_id, expected_node_id);
        assert_eq!(slot1.id, "key-1");
        assert_eq!(slot1.vendor_id.as_deref(), Some("20a0"));
        assert_eq!(slot1.mode, HardwareKeyMode::Fido2HmacSecret);
        assert!(
            !plain_path.exists(),
            "plaintext .crypto_seed must be wiped after sealing"
        );
        assert!(hwkey_envelope_path(state_dir.path(), None, &settings).exists());

        // 2. Add Backup YubiKey 5 via HMAC-SHA1 Challenge-Response Slot 2.
        let mut add_opts = EnrollSlotOptions::new(HardwareKeyMode::ChalRespHmacSha1, &settings);
        add_opts.label = Some("yubikey-backup".to_string());
        add_opts.target_serial = Some("22222222".to_string());
        let (env2, slot2) =
            add_hardware_key_slot(state_dir.path(), None, &add_opts, &driver, &settings).unwrap();
        assert_eq!(env2.slots.len(), 2);
        assert_eq!(slot2.id, "key-2");
        assert_eq!(slot2.vendor_id.as_deref(), Some("1050"));
        assert_eq!(slot2.mode, HardwareKeyMode::ChalRespHmacSha1);

        // 3. Unplug Nitrokey -> Backup YubiKey unlocks exact same NodeId into RAM!
        driver.set_attached_by_devpath("1-1.4", false);
        let mut session =
            unlock_to_ram_seed_dir(state_dir.path(), None, "ncmesh0", &driver, &settings).unwrap();
        assert_eq!(session.node_id, expected_node_id);
        assert_eq!(session.slot_id, "key-2");
        assert_eq!(session.attached_key.serial.as_deref(), Some("22222222"));
        let ram_seed_file = session.seed_dir_path().join(ROOT_CRYPTO_SEED_FILE);
        assert_eq!(fs::read(&ram_seed_file).unwrap(), seed_bytes);

        // Presence monitor: stays present while backup key is attached, locks when unplugged
        // (even if the other key is plugged in!).
        let mut guard = HardwareKeyPresenceState::from_session(&session);
        let attached_now = driver.detect_attached(&settings).unwrap();
        assert!(!guard.record_poll(&attached_now, 2));
        driver.set_attached_by_devpath("1-2", false);
        driver.set_attached_by_devpath("1-1.4", true);
        let attached_after_swap = driver.detect_attached(&settings).unwrap();
        assert!(!guard.record_poll(&attached_after_swap, 2)); // miss 1
        assert!(guard.record_poll(&attached_after_swap, 2)); // miss 2 -> locked!
        assert!(guard.locked);

        session.wipe_and_cleanup();
        assert!(!ram_seed_file.exists());

        // 4. Serial-less Nitrokey presence check matches exact usb_devpath + VID:PID!
        let mut nk_session =
            unlock_to_ram_seed_dir(state_dir.path(), None, "ncmesh0", &driver, &settings).unwrap();
        assert_eq!(nk_session.slot_id, "key-1");
        let mut nk_guard = HardwareKeyPresenceState::from_session(&nk_session);
        assert!(!nk_guard.record_poll(&driver.detect_attached(&settings).unwrap(), 1));
        driver.set_attached_by_devpath("1-1.4", false);
        assert!(nk_guard.record_poll(&driver.detect_attached(&settings).unwrap(), 1));
        nk_session.wipe_and_cleanup();
        driver.set_attached_by_devpath("1-1.4", true);

        // 5. Remove backup slot succeeds; removing last remaining slot is refused!
        let (env3, removed) =
            remove_hardware_key_slot(state_dir.path(), None, "yubikey-backup", &settings).unwrap();
        assert_eq!(removed.id, "key-2");
        assert_eq!(env3.slots.len(), 1);
        assert!(remove_hardware_key_slot(state_dir.path(), None, "key-1", &settings).is_err());

        // 6. Verify + Unseal restores exact original .crypto_seed and removes .crypto_seed.hwkey.
        let (verified_id, verified_slot, _) =
            verify_hardware_key_unlock(state_dir.path(), None, &driver, &settings).unwrap();
        assert_eq!(verified_id, expected_node_id);
        assert_eq!(verified_slot.id, "key-1");

        let (unsealed_id, restored_path) =
            unseal_hardware_key_seed(state_dir.path(), None, &driver, &settings).unwrap();
        assert_eq!(unsealed_id, expected_node_id);
        assert_eq!(fs::read(&restored_path).unwrap(), seed_bytes);
        assert!(!hwkey_envelope_path(state_dir.path(), None, &settings).exists());
    }

    #[test]
    fn unseal_preserves_a_different_plaintext_identity() {
        let dir = tempfile::tempdir().unwrap();
        let settings = LinuxVpnSettings::default();
        let driver = MockHardwareKeyDriver::new(vec![mock_token(
            "0483",
            "a2ca",
            None,
            "1-3",
            "Solo 2",
            Some(0x33),
            None,
        )]);
        let opts = EnrollSlotOptions::new(HardwareKeyMode::Fido2HmacSecret, &settings);
        let plain = plaintext_seed_path(dir.path(), None);
        let sealed = hwkey_envelope_path(dir.path(), None, &settings);
        fs::write(&plain, [1; SEED_LEN]).unwrap();
        enroll_hardware_key(dir.path(), None, &opts, &driver, &settings).unwrap();
        let original = fs::read(&sealed).unwrap();
        fs::write(&plain, [2; SEED_LEN]).unwrap();

        assert!(unseal_hardware_key_seed(dir.path(), None, &driver, &settings).is_err());
        assert_eq!(fs::read(&plain).unwrap(), [2; SEED_LEN]);
        assert_eq!(fs::read(&sealed).unwrap(), original);
    }

    #[test]
    fn tampered_envelope_and_coexisting_plaintext_seed_are_rejected() {
        let state_dir = tempfile::tempdir().unwrap();
        let ram_base = tempfile::tempdir().unwrap();
        let settings = LinuxVpnSettings::default()
            .with_require_ramfs(false)
            .with_ephemeral_base_dir(ram_base.path().to_string_lossy().to_string());

        let driver = MockHardwareKeyDriver::new(vec![mock_token(
            "0483",
            "a2ca",
            None,
            "1-3",
            "Solo 2",
            Some(0x33),
            None,
        )]);
        let mut opts = EnrollSlotOptions::new(HardwareKeyMode::Fido2HmacSecret, &settings);
        opts.generate_if_missing = true;
        let (mut env, _) =
            enroll_hardware_key(state_dir.path(), None, &opts, &driver, &settings).unwrap();

        let plain_path = state_dir.path().join(ROOT_CRYPTO_SEED_FILE);
        fs::write(&plain_path, [0x11u8; SEED_LEN]).unwrap();
        assert!(
            unlock_to_ram_seed_dir(state_dir.path(), None, "ncmesh0", &driver, &settings)
                .unwrap_err()
                .contains("plaintext seed")
        );
        fs::remove_file(&plain_path).unwrap();

        env.slots[0].ciphertext[0] ^= 0x01;
        let env_path = hwkey_envelope_path(state_dir.path(), None, &settings);
        save_envelope(&env_path, &env, &settings).unwrap();
        assert!(
            verify_hardware_key_unlock(state_dir.path(), None, &driver, &settings)
                .unwrap_err()
                .contains("authentication failed")
        );
    }

    #[test]
    fn both_clients_reject_truncated_versions_and_challenge_slots() {
        let dir = tempfile::tempdir().unwrap();
        let linux = LinuxVpnSettings::default();
        let core = ncmesh_vpn_core::VpnSettings::default();
        let path = hwkey_envelope_path(dir.path(), None, &linux);
        let enroll = |slot: u64| {
            let meta = json!({
                "mode": "chalresp", "label": "primary", "chalresp_slot": slot,
                "challenge_hex": "01".repeat(CHALLENGE_LEN),
            });
            ncmesh_vpn_core::hwkey_enroll_json(
                dir.path(),
                None,
                &meta.to_string(),
                &[0x33; 20],
                true,
                false,
                &core,
            )
        };
        assert!(enroll(258).contains(r#""ok":false"#));
        assert!(!path.exists());
        assert!(enroll(2).contains(r#""ok":true"#));
        let valid = serialize_envelope_json(&load_envelope(&path, &linux).unwrap());
        ncmesh_vpn_core::hwkey::load_envelope(&path, &core).unwrap();

        let mut bad_version = valid.clone();
        bad_version["version"] = json!((1u64 << 32) + linux.hwkey().envelope_version() as u64);
        let mut bad_slot = valid;
        bad_slot["slots"][0]["chalresp_slot"] = json!(258);
        for invalid in [bad_version, bad_slot] {
            fs::write(&path, invalid.to_string()).unwrap();
            assert!(load_envelope(&path, &linux).is_err());
            assert!(ncmesh_vpn_core::hwkey::load_envelope(&path, &core).is_err());
        }
    }

    #[test]
    fn sysfs_scanner_and_fido2_parsers_support_all_vendors() {
        let sysfs = tempfile::tempdir().unwrap();
        for (dp, vid, pid, ser, prod) in [
            ("1-2.3", "1050", "0407", Some("24681357"), "YubiKey 5"),
            ("1-4", "20a0", "42b2", None, "Nitrokey 3"),
            ("2-1", "18d1", "5026", None, "Google Titan Security Key"),
        ] {
            let d = sysfs.path().join(dp);
            fs::create_dir(&d).unwrap();
            fs::write(d.join("idVendor"), format!("{vid}\n")).unwrap();
            fs::write(d.join("idProduct"), format!("{pid}\n")).unwrap();
            if let Some(s) = ser {
                fs::write(d.join("serial"), format!("{s}\n")).unwrap();
            }
            fs::write(d.join("product"), format!("{prod}\n")).unwrap();
        }

        let found = scan_sysfs_usb_devices(sysfs.path());
        assert_eq!(found.len(), 3);
        assert_eq!(found[0].vendor_id, "1050");
        assert_eq!(found[1].vendor_id, "20a0");
        assert_eq!(found[2].vendor_id, "18d1");

        let fido_list = parse_fido2_token_list(
            "/dev/hidraw3: vendor=0x20a0, product=0x42b2 (Nitrokey Nitrokey 3)\n\
             /dev/hidraw4: vendor=0x1050, product=0x0407 (Yubico YubiKey OTP+FIDO+CCID)\n",
        );
        assert_eq!(fido_list.len(), 2);
        assert_eq!(fido_list[0].1, "20a0");
        assert_eq!(fido_list[1].1, "1050");

        let secret = [0x9cu8; 32];
        let assert_stdout = format!(
            "cdh\nncmesh.local\nauthdata\nsig\n{}\n",
            b64_std_encode(&secret)
        );
        assert_eq!(
            parse_fido2_assert_hmac_secret(assert_stdout.as_bytes()).unwrap(),
            secret
        );

        let cred_stdout = format!("{}\npubkey\n", b64_std_encode(&[0x77u8; 24]));
        assert_eq!(
            parse_fido2_verified_cred_id(cred_stdout.as_bytes()).unwrap(),
            b64_std_encode(&[0x77u8; 24])
        );
    }

    #[test]
    fn slot_ids_take_priority_over_legacy_labels_on_both_clients() {
        let dir = tempfile::tempdir().unwrap();
        let settings = LinuxVpnSettings::default();
        let core = ncmesh_vpn_core::VpnSettings::default();
        let driver = MockHardwareKeyDriver::new(vec![mock_token(
            "0483",
            "a2ca",
            None,
            "1-3",
            "Solo 2",
            Some(0x33),
            None,
        )]);
        let mut opts = EnrollSlotOptions::new(HardwareKeyMode::Fido2HmacSecret, &settings);
        opts.generate_if_missing = true;
        opts.label = Some("key-2".into());
        enroll_hardware_key(dir.path(), None, &opts, &driver, &settings).unwrap();
        opts.label = Some("backup".into());
        let (mut env, backup) =
            add_hardware_key_slot(dir.path(), None, &opts, &driver, &settings).unwrap();

        // Older versions allowed the first label to shadow the second ID.
        let path = hwkey_envelope_path(dir.path(), None, &settings);
        env.slots[0].label = backup.id.clone();
        save_envelope(&path, &env, &settings).unwrap();
        let (_, removed) =
            remove_hardware_key_slot(dir.path(), None, &backup.id, &settings).unwrap();
        assert_eq!(removed.id, backup.id);

        save_envelope(&path, &env, &settings).unwrap();
        let result = ncmesh_vpn_core::hwkey_remove_slot_json(dir.path(), None, &backup.id, &core);
        assert!(result.contains(r#""ok":true"#), "{result}");
        let remaining = load_envelope(&path, &settings).unwrap();
        assert_eq!(remaining.slots[0].id, "key-1");

        assert_ne!(backup.id, "key-2");
        opts.label = Some("KEY-1".into());
        assert!(add_hardware_key_slot(dir.path(), None, &opts, &driver, &settings).is_err());

        // Removing the first anonymous backup leaves backup-2 in use.
        opts.label = None;
        let add = || {
            add_hardware_key_slot(dir.path(), None, &opts, &driver, &settings)
                .unwrap()
                .1
        };
        let first = add();
        let second = add();
        remove_hardware_key_slot(dir.path(), None, &first.id, &settings).unwrap();
        let replacement = add();
        assert_ne!(replacement.label, second.label);
    }

    #[test]
    fn cross_platform_envelope_parity_with_vpn_core() {
        let dir = tempfile::tempdir().unwrap();
        let linux_settings = LinuxVpnSettings::default();
        let core_settings = ncmesh_vpn_core::VpnSettings::default();

        // Seal on Linux driver -> unwrap cleanly via vpn-core (macOS/FFI path).
        let driver = MockHardwareKeyDriver::new(vec![MockKey {
            device: AttachedHardwareKey {
                usb_devpath: "1-2".to_string(),
                vendor_id: "1050".to_string(),
                product_id: "0406".to_string(),
                serial: None,
                product: Some("YubiKey FIDO+CCID".to_string()),
                fido2_device: Some("/dev/hidraw7".to_string()),
            },
            fido2_master: Some([0x42u8; 32]),
            chalresp_slot2: None,
            attached: true,
        }]);
        let opts = EnrollSlotOptions {
            mode: HardwareKeyMode::Fido2HmacSecret,
            label: Some("shared-key".to_string()),
            chalresp_slot: 2,
            pin_required: false,
            target_device: None,
            target_serial: None,
            generate_if_missing: true,
        };
        let (env, slot) =
            enroll_hardware_key(dir.path(), None, &opts, &driver, &linux_settings).unwrap();

        let inspect = ncmesh_vpn_core::hwkey_inspect_json(dir.path(), None, &core_settings);
        assert!(inspect.contains("\"ok\":true"), "{inspect}");
        assert!(inspect.contains(&env.node_id.to_string()), "{inspect}");

        let (hw_secret, _) = driver
            .fido2_assert_hmac_secret(
                slot.rp_id.as_deref().unwrap(),
                slot.cred_id_b64.as_deref().unwrap(),
                &slot.challenge,
                slot.pin_required,
                None,
                None,
                None,
                &linux_settings,
            )
            .unwrap();
        let core_seed = ncmesh_vpn_core::hwkey_unwrap_seed(
            dir.path(),
            None,
            "shared-key",
            &hw_secret,
            &core_settings,
        )
        .unwrap();
        let linux_seed =
            unwrap_seed_from_slot(env.version, env.node_id, &slot, &hw_secret).unwrap();
        assert_eq!(core_seed.as_bytes(), linux_seed.as_bytes());
    }
}
