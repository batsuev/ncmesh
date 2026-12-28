//! Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) seed custody for `ncmesh-vpnd-win`.
//!
//! Lifecycle:
//! - Before `MultiIdentityHub::new`: hydrates `<state_dir>\seed.dpapi` into a transient
//!   `<state_dir>\.runtime-seed\.crypto_seed` (migrating and securely wiping any legacy
//!   plaintext `<state_dir>\.crypto_seed`).
//! - Immediately after `hub.start_async()` or `"default"` backup import: seals the 32-byte
//!   master `.crypto_seed` atomically into `<state_dir>\seed.dpapi`.
//! - On service shutdown: performs a final best-effort seal, then securely zero-overwrites
//!   and deletes `<state_dir>\.runtime-seed\.crypto_seed` so zero plaintext seed remains at rest.

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::settings::WindowsVpnSettings;

/// Honest reporting of the active master seed custody posture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeedCustodyPosture {
    ProtectedDpapiMachine,
    ExternalSeedDir,
    DiskOnlyFallback(String),
}

impl SeedCustodyPosture {
    pub fn is_dpapi_protected(&self) -> bool {
        matches!(self, Self::ProtectedDpapiMachine)
    }

    pub fn display_label(&self) -> String {
        match self {
            Self::ProtectedDpapiMachine => {
                "Windows DPAPI (LocalMachine, zero plaintext at rest)".to_string()
            }
            Self::ExternalSeedDir => "External --seed-dir".to_string(),
            Self::DiskOnlyFallback(reason) => format!("State directory ACL ({reason})"),
        }
    }
}

/// Prepared runtime seed directory passed to `VpnConfig::seed_dir`.
#[derive(Debug, Clone)]
pub struct PreparedServiceSeed {
    pub seed_dir: PathBuf,
    pub posture: SeedCustodyPosture,
    pub managed_transient_dir: bool,
}

/// Pluggable DPAPI cipher backend so unit tests can exercise the full lifecycle on all OSes
/// while Windows uses live Win32 `CryptProtectData` / `CryptUnprotectData`.
pub trait DpapiCipher: Send + Sync {
    fn protect(&self, plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String>;
    fn unprotect(&self, ciphertext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String>;
}

/// Platform DPAPI implementation (`CryptProtectData` on Windows, unavailable elsewhere).
#[derive(Debug, Default, Clone, Copy)]
pub struct Win32DpapiCipher;

impl DpapiCipher for Win32DpapiCipher {
    #[cfg(windows)]
    fn protect(&self, plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String> {
        win32_dpapi::protect_local_machine(plaintext, entropy)
    }

    #[cfg(windows)]
    fn unprotect(&self, ciphertext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String> {
        win32_dpapi::unprotect(ciphertext, entropy)
    }

    #[cfg(not(windows))]
    fn protect(&self, _plaintext: &[u8], _entropy: &[u8]) -> Result<Vec<u8>, String> {
        Err("Windows DPAPI unavailable on non-Windows host".to_string())
    }

    #[cfg(not(windows))]
    fn unprotect(&self, _ciphertext: &[u8], _entropy: &[u8]) -> Result<Vec<u8>, String> {
        Err("Windows DPAPI unavailable on non-Windows host".to_string())
    }
}

/// Manages DPAPI sealing, hydration, legacy migration, and at-rest zeroing of `.crypto_seed`.
pub struct DpapiSeedVault<C: DpapiCipher = Win32DpapiCipher> {
    settings: WindowsVpnSettings,
    cipher: C,
}

impl DpapiSeedVault<Win32DpapiCipher> {
    pub fn new(settings: WindowsVpnSettings) -> Self {
        Self {
            settings,
            cipher: Win32DpapiCipher,
        }
    }
}

impl<C: DpapiCipher> DpapiSeedVault<C> {
    pub fn with_cipher(settings: WindowsVpnSettings, cipher: C) -> Self {
        Self { settings, cipher }
    }

    pub fn prepare_runtime_seed_dir(&self, state_dir: &Path) -> PreparedServiceSeed {
        let sec = self.settings.security();
        let runtime_dir = state_dir.join(sec.runtime_seed_subdir());
        let legacy_seed = state_dir.join(sec.raw_seed_filename());
        let runtime_seed = runtime_dir.join(sec.raw_seed_filename());
        let vault_path = state_dir.join(sec.seed_vault_filename());

        let attempt = (|| -> Result<PreparedServiceSeed, String> {
            fs::create_dir_all(&runtime_dir)
                .map_err(|err| format!("failed to create runtime seed dir: {err}"))?;

            if vault_path.is_file() {
                let mut seed = self.load_protected_seed(state_dir)?;
                let write_res = write_file_atomically(&runtime_seed, &seed);
                zero_bytes(&mut seed);
                write_res?;
                if legacy_seed.is_file() {
                    secure_wipe_and_delete(&legacy_seed);
                }
                return Ok(PreparedServiceSeed {
                    seed_dir: runtime_dir.clone(),
                    posture: SeedCustodyPosture::ProtectedDpapiMachine,
                    managed_transient_dir: true,
                });
            }

            if legacy_seed.is_file() {
                let mut legacy = read_valid_seed(&legacy_seed, sec.seed_byte_len())?;
                let res = self
                    .save_protected_seed(state_dir, &legacy)
                    .and_then(|()| write_file_atomically(&runtime_seed, &legacy));
                zero_bytes(&mut legacy);
                res?;
                secure_wipe_and_delete(&legacy_seed);
                return Ok(PreparedServiceSeed {
                    seed_dir: runtime_dir.clone(),
                    posture: SeedCustodyPosture::ProtectedDpapiMachine,
                    managed_transient_dir: true,
                });
            }

            if runtime_seed.is_file()
                && let Ok(mut existing) = read_valid_seed(&runtime_seed, sec.seed_byte_len())
            {
                let res = self.save_protected_seed(state_dir, &existing);
                zero_bytes(&mut existing);
                res?;
                return Ok(PreparedServiceSeed {
                    seed_dir: runtime_dir.clone(),
                    posture: SeedCustodyPosture::ProtectedDpapiMachine,
                    managed_transient_dir: true,
                });
            }

            // Fresh install: verify DPAPI works before claiming DPAPI custody.
            let probe = vec![0u8; sec.seed_byte_len()];
            let sealed_probe = self.cipher.protect(&probe, sec.dpapi_entropy())?;
            let mut opened = self.cipher.unprotect(&sealed_probe, sec.dpapi_entropy())?;
            zero_bytes(&mut opened);

            Ok(PreparedServiceSeed {
                seed_dir: runtime_dir.clone(),
                posture: SeedCustodyPosture::ProtectedDpapiMachine,
                managed_transient_dir: true,
            })
        })();

        match attempt {
            Ok(prep) => prep,
            Err(reason) => {
                secure_wipe_and_delete(&runtime_seed);
                PreparedServiceSeed {
                    seed_dir: state_dir.to_path_buf(),
                    posture: SeedCustodyPosture::DiskOnlyFallback(truncate_reason(&reason)),
                    managed_transient_dir: false,
                }
            }
        }
    }

    pub fn seal_master_seed_from_runtime(
        &self,
        state_dir: &Path,
        seed_dir: &Path,
    ) -> SeedCustodyPosture {
        let sec = self.settings.security();
        let raw_path = seed_dir.join(sec.raw_seed_filename());
        let mut seed = match read_valid_seed(&raw_path, sec.seed_byte_len()) {
            Ok(bytes) => bytes,
            Err(err) => return SeedCustodyPosture::DiskOnlyFallback(truncate_reason(&err)),
        };
        let res = self.save_protected_seed(state_dir, &seed);
        zero_bytes(&mut seed);
        match res {
            Ok(()) => SeedCustodyPosture::ProtectedDpapiMachine,
            Err(err) => SeedCustodyPosture::DiskOnlyFallback(truncate_reason(&err)),
        }
    }

    pub fn wipe_runtime_seed(
        &self,
        state_dir: &Path,
        seed_dir: &Path,
        managed_transient_dir: bool,
    ) {
        if !managed_transient_dir {
            return;
        }
        let sec = self.settings.security();
        let raw_path = seed_dir.join(sec.raw_seed_filename());
        if raw_path.is_file() {
            let posture = self.seal_master_seed_from_runtime(state_dir, seed_dir);
            if posture.is_dpapi_protected() {
                secure_wipe_and_delete(&raw_path);
            }
        }
        if let Ok(mut entries) = fs::read_dir(seed_dir)
            && entries.next().is_none()
        {
            let _ = fs::remove_dir(seed_dir);
        }
    }

    pub fn save_protected_seed(
        &self,
        state_dir: &Path,
        plaintext_seed: &[u8],
    ) -> Result<(), String> {
        let sec = self.settings.security();
        if plaintext_seed.len() != sec.seed_byte_len() {
            return Err(format!(
                "seed must be exactly {} bytes",
                sec.seed_byte_len()
            ));
        }
        let blob = self.cipher.protect(plaintext_seed, sec.dpapi_entropy())?;
        let vault_path = state_dir.join(sec.seed_vault_filename());
        write_file_atomically(&vault_path, &blob)
    }

    pub fn load_protected_seed(&self, state_dir: &Path) -> Result<Vec<u8>, String> {
        let sec = self.settings.security();
        let vault_path = state_dir.join(sec.seed_vault_filename());
        let blob = fs::read(&vault_path)
            .map_err(|err| format!("failed to read '{}': {err}", vault_path.display()))?;
        let mut plain = self.cipher.unprotect(&blob, sec.dpapi_entropy())?;
        if plain.len() != sec.seed_byte_len() {
            zero_bytes(&mut plain);
            return Err("unprotected seed has unexpected length".to_string());
        }
        Ok(plain)
    }
}

fn read_valid_seed(path: &Path, expected_len: usize) -> Result<Vec<u8>, String> {
    let bytes =
        fs::read(path).map_err(|err| format!("failed to read '{}': {err}", path.display()))?;
    if bytes.len() != expected_len {
        return Err(format!(
            "expected {expected_len}-byte seed, got {} bytes",
            bytes.len()
        ));
    }
    Ok(bytes)
}

fn write_file_atomically(target: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create '{}': {err}", parent.display()))?;
    }
    let tmp = target.with_extension("tmp");
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|err| format!("failed to create '{}': {err}", tmp.display()))?;
        f.write_all(data)
            .map_err(|err| format!("failed to write '{}': {err}", tmp.display()))?;
        f.sync_all()
            .map_err(|err| format!("failed to fsync '{}': {err}", tmp.display()))?;
    }
    fs::rename(&tmp, target).map_err(|err| {
        format!(
            "failed to rename '{}' -> '{}': {err}",
            tmp.display(),
            target.display()
        )
    })
}

fn secure_wipe_and_delete(path: &Path) {
    if !path.is_file() {
        return;
    }
    if let Ok(meta) = fs::metadata(path) {
        let len = (meta.len() as usize).min(4096);
        if len > 0
            && let Ok(mut f) = OpenOptions::new().write(true).open(path)
        {
            let zeros = vec![0u8; len];
            let _ = f.seek(SeekFrom::Start(0));
            let _ = f.write_all(&zeros);
            let _ = f.sync_all();
        }
    }
    let _ = fs::remove_file(path);
}

fn zero_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to a byte inside `buf`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn truncate_reason(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= 64 {
        trimmed.to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

#[cfg(windows)]
mod win32_dpapi {
    use std::ptr;

    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
        CryptProtectData, CryptUnprotectData,
    };

    use super::zero_bytes;

    pub fn protect_local_machine(plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String> {
        let mut in_copy = plaintext.to_vec();
        let mut ent_copy = entropy.to_vec();
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(in_copy.len()).map_err(|_| "plaintext too large".to_string())?,
            pbData: in_copy.as_mut_ptr(),
        };
        let ent_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(ent_copy.len()).map_err(|_| "entropy too large".to_string())?,
            pbData: ent_copy.as_mut_ptr(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };

        // SAFETY: All pointers reference live buffers for the duration of CryptProtectData.
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                &ent_blob,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        zero_bytes(&mut in_copy);
        if ok == 0 {
            return Err("Win32 CryptProtectData failed".to_string());
        }
        if out_blob.pbData.is_null() || out_blob.cbData == 0 {
            return Err("Win32 CryptProtectData returned empty blob".to_string());
        }
        // SAFETY: `out_blob.pbData` is a valid LocalAlloc buffer of length `out_blob.cbData`.
        let result = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let out = slice.to_vec();
            let _ = LocalFree(out_blob.pbData.cast());
            out
        };
        Ok(result)
    }

    pub fn unprotect(ciphertext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String> {
        let mut in_copy = ciphertext.to_vec();
        let mut ent_copy = entropy.to_vec();
        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(in_copy.len()).map_err(|_| "ciphertext too large".to_string())?,
            pbData: in_copy.as_mut_ptr(),
        };
        let ent_blob = CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(ent_copy.len()).map_err(|_| "entropy too large".to_string())?,
            pbData: ent_copy.as_mut_ptr(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };

        // SAFETY: All pointers reference live buffers for the duration of CryptUnprotectData.
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                &ent_blob,
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 {
            return Err("Win32 CryptUnprotectData failed".to_string());
        }
        if out_blob.pbData.is_null() || out_blob.cbData == 0 {
            return Err("Win32 CryptUnprotectData returned empty blob".to_string());
        }
        // SAFETY: `out_blob.pbData` is a valid LocalAlloc buffer of length `out_blob.cbData`.
        let result = unsafe {
            let slice = std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
            let out = slice.to_vec();
            zero_bytes(slice);
            let _ = LocalFree(out_blob.pbData.cast());
            out
        };
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct XorTestCipher;

    impl DpapiCipher for XorTestCipher {
        fn protect(&self, plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String> {
            let mut out = Vec::with_capacity(plaintext.len() + 4);
            out.extend_from_slice(b"DPV1");
            for (i, &b) in plaintext.iter().enumerate() {
                out.push(b ^ entropy[i % entropy.len()] ^ 0x5A);
            }
            Ok(out)
        }

        fn unprotect(&self, ciphertext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String> {
            if ciphertext.len() < 4 || &ciphertext[..4] != b"DPV1" {
                return Err("corrupted test blob".to_string());
            }
            let mut out = Vec::with_capacity(ciphertext.len() - 4);
            for (i, &b) in ciphertext[4..].iter().enumerate() {
                out.push(b ^ entropy[i % entropy.len()] ^ 0x5A);
            }
            Ok(out)
        }
    }

    struct FailingCipher;

    impl DpapiCipher for FailingCipher {
        fn protect(&self, _plaintext: &[u8], _entropy: &[u8]) -> Result<Vec<u8>, String> {
            Err("simulated DPAPI failure".to_string())
        }

        fn unprotect(&self, _ciphertext: &[u8], _entropy: &[u8]) -> Result<Vec<u8>, String> {
            Err("simulated DPAPI failure".to_string())
        }
    }

    #[test]
    fn dpapi_vault_seals_wipes_plaintext_at_rest_and_migrates_legacy() {
        let dir = tempfile::tempdir().unwrap();
        let settings = WindowsVpnSettings::default();
        let vault = DpapiSeedVault::with_cipher(settings.clone(), XorTestCipher);

        // 1. Fresh install -> simulate vpn-core generating seed -> seal -> wipe -> rehydrate.
        let prep1 = vault.prepare_runtime_seed_dir(dir.path());
        assert!(prep1.managed_transient_dir);
        assert!(prep1.posture.is_dpapi_protected());

        let seed: Vec<u8> = (0u8..32)
            .map(|b| b.wrapping_mul(3).wrapping_add(1))
            .collect();
        fs::write(
            prep1.seed_dir.join(settings.security().raw_seed_filename()),
            &seed,
        )
        .unwrap();

        let sealed = vault.seal_master_seed_from_runtime(dir.path(), &prep1.seed_dir);
        assert!(sealed.is_dpapi_protected());

        vault.wipe_runtime_seed(dir.path(), &prep1.seed_dir, prep1.managed_transient_dir);
        assert!(
            !prep1
                .seed_dir
                .join(settings.security().raw_seed_filename())
                .exists()
        );
        assert!(
            !dir.path()
                .join(settings.security().raw_seed_filename())
                .exists()
        );
        assert!(
            dir.path()
                .join(settings.security().seed_vault_filename())
                .is_file()
        );

        let prep2 = vault.prepare_runtime_seed_dir(dir.path());
        assert!(prep2.posture.is_dpapi_protected());
        let restored =
            fs::read(prep2.seed_dir.join(settings.security().raw_seed_filename())).unwrap();
        assert_eq!(restored, seed);

        // 2. Legacy plaintext seed in state_dir is migrated and removed.
        let legacy_dir = tempfile::tempdir().unwrap();
        let legacy_file = legacy_dir
            .path()
            .join(settings.security().raw_seed_filename());
        fs::write(&legacy_file, &seed).unwrap();
        let prep_legacy = vault.prepare_runtime_seed_dir(legacy_dir.path());
        assert!(prep_legacy.posture.is_dpapi_protected());
        assert!(!legacy_file.exists());
        assert!(
            legacy_dir
                .path()
                .join(settings.security().seed_vault_filename())
                .is_file()
        );

        // 3. Failing cipher falls back honestly and NEVER claims DPAPI.
        let fail_dir = tempfile::tempdir().unwrap();
        let fail_vault = DpapiSeedVault::with_cipher(settings, FailingCipher);
        let fail_prep = fail_vault.prepare_runtime_seed_dir(fail_dir.path());
        assert!(!fail_prep.managed_transient_dir);
        assert!(!fail_prep.posture.is_dpapi_protected());
        assert!(!fail_prep.posture.display_label().contains("Windows DPAPI"));
    }

    #[cfg(windows)]
    #[test]
    fn win32_dpapi_protects_unprotects_and_rejects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let settings = WindowsVpnSettings::default();
        let vault = DpapiSeedVault::new(settings.clone());

        let seed: Vec<u8> = (0u8..32).map(|b| b ^ 0xA5).collect();
        vault.save_protected_seed(dir.path(), &seed).unwrap();
        let restored = vault.load_protected_seed(dir.path()).unwrap();
        assert_eq!(restored, seed);

        // Tamper with protected blob -> CryptUnprotectData must fail.
        let vault_path = dir.path().join(settings.security().seed_vault_filename());
        let mut raw = fs::read(&vault_path).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xFF;
        fs::write(&vault_path, raw).unwrap();
        assert!(vault.load_protected_seed(dir.path()).is_err());
    }
}
