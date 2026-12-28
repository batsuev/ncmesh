//! Windows Split DNS management via NRPT (Name Resolution Policy Table) registry policy
//! and per-interface DNS settings (`SetInterfaceDnsSettings`), with clean teardown.
//!
//! Creates a single dedicated NRPT subkey under:
//!   `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\ncmesh-<adapter>`
//! scoping ONLY `.<domain>` (e.g. `.mesh`) to the `ncmesh-vpn-core` in-process DNS responder,
//! so normal internet DNS queries never touch our tunnel unless an Exit Node is active.

use std::net::IpAddr;

use crate::settings::WindowsVpnSettings;

/// Pure-Rust representation of a Windows NRPT split-DNS policy rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NrptPolicySpec {
    pub subkey_path: String,
    pub namespace: String,
    pub servers_csv: String,
    pub version: u32,
    pub config_options: u32,
}

/// NRPT `ConfigOptions` bit for Generic DNS Servers (`DNS_CONFIG_GENERIC_DNS_SERVER`).
pub const NRPT_CONFIG_GENERIC_DNS_SERVERS: u32 = 0x8;
/// NRPT schema version 2 (Windows 8 / Server 2012 and newer).
pub const NRPT_POLICY_VERSION: u32 = 2;

/// Builds the exact NRPT registry specification for `adapter` and `domain` (e.g. `"mesh"`).
pub fn build_nrpt_policy(
    adapter: &str,
    domain: &str,
    dns_servers: &[IpAddr],
    settings: &WindowsVpnSettings,
) -> NrptPolicySpec {
    let safe_leaf: String = adapter
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let subkey_path = format!(
        "{}\\{}{}",
        settings.dns().nrpt_parent_subkey(),
        settings.dns().nrpt_key_prefix(),
        safe_leaf
    );
    let normalized_domain = domain
        .trim()
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let namespace = format!(".{normalized_domain}");
    let servers_csv = dns_servers
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(";");

    NrptPolicySpec {
        subkey_path,
        namespace,
        servers_csv,
        version: NRPT_POLICY_VERSION,
        config_options: NRPT_CONFIG_GENERIC_DNS_SERVERS,
    }
}

/// Encodes a slice of UTF-8 strings into a Windows `REG_MULTI_SZ` UTF-16LE byte buffer
/// (each string NUL-terminated, followed by a final NUL terminator).
pub fn encode_reg_multi_sz(values: &[&str]) -> Vec<u8> {
    let mut wide: Vec<u16> = Vec::new();
    for s in values {
        wide.extend(s.encode_utf16());
        wide.push(0);
    }
    wide.push(0);
    let mut bytes = Vec::with_capacity(wide.len() * 2);
    for unit in wide {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

/// Encodes a single UTF-8 string into a NUL-terminated Windows `REG_SZ` UTF-16LE byte buffer.
pub fn encode_reg_sz(value: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity((value.len() + 1) * 2);
    for unit in value.encode_utf16().chain(std::iter::once(0u16)) {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

/// Applies Windows NRPT Split DNS policy and flushes the Windows DNS resolver cache.
#[cfg(windows)]
pub fn apply_split_dns(
    adapter: &str,
    interface_luid: u64,
    domain: &str,
    dns_servers: &[IpAddr],
    exit_node_active: bool,
    settings: &WindowsVpnSettings,
) -> Result<(), String> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceLuidToGuid, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1,
        DNS_SETTING_DOMAIN, DNS_SETTING_NAMESERVER, DNS_SETTING_SEARCHLIST,
        SetInterfaceDnsSettings,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_WRITE, REG_DWORD, REG_MULTI_SZ, REG_OPTION_NON_VOLATILE,
        REG_SZ, RegCloseKey, RegCreateKeyExW, RegSetValueExW,
    };

    if dns_servers.is_empty() {
        return revert_split_dns(adapter, interface_luid, settings);
    }

    let spec = build_nrpt_policy(adapter, domain, dns_servers, settings);
    let subkey_w = to_wide_nul(&spec.subkey_path);
    let mut hkey: HKEY = std::ptr::null_mut();
    let mut disposition: u32 = 0;

    let rc = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            std::ptr::null(),
            &mut hkey,
            &mut disposition,
        )
    };
    if rc != NO_ERROR {
        return Err(format!(
            "RegCreateKeyExW({}) failed: Win32 error {rc}",
            spec.subkey_path
        ));
    }

    struct RegKeyGuard(HKEY);
    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    RegCloseKey(self.0);
                }
            }
        }
    }
    let _guard = RegKeyGuard(hkey);

    let set_dword = |name: &str, val: u32| -> Result<(), String> {
        let name_w = to_wide_nul(name);
        let bytes = val.to_le_bytes();
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                name_w.as_ptr(),
                0,
                REG_DWORD,
                bytes.as_ptr(),
                bytes.len() as u32,
            )
        };
        if rc != NO_ERROR {
            return Err(format!("RegSetValueExW({name}) failed: Win32 error {rc}"));
        }
        Ok(())
    };

    set_dword("Version", spec.version)?;
    set_dword("ConfigOptions", spec.config_options)?;

    let name_val_w = to_wide_nul("Name");
    let multi_sz = encode_reg_multi_sz(&[spec.namespace.as_str()]);
    let rc = unsafe {
        RegSetValueExW(
            hkey,
            name_val_w.as_ptr(),
            0,
            REG_MULTI_SZ,
            multi_sz.as_ptr(),
            multi_sz.len() as u32,
        )
    };
    if rc != NO_ERROR {
        return Err(format!("RegSetValueExW(Name) failed: Win32 error {rc}"));
    }

    let servers_val_w = to_wide_nul("GenericDNSServers");
    let servers_sz = encode_reg_sz(&spec.servers_csv);
    let rc = unsafe {
        RegSetValueExW(
            hkey,
            servers_val_w.as_ptr(),
            0,
            REG_SZ,
            servers_sz.as_ptr(),
            servers_sz.len() as u32,
        )
    };
    if rc != NO_ERROR {
        return Err(format!(
            "RegSetValueExW(GenericDNSServers) failed: Win32 error {rc}"
        ));
    }

    // Also configure interface DNS settings on the Wintun adapter itself.
    let luid = NET_LUID_LH {
        Value: interface_luid,
    };
    let mut guid = unsafe { std::mem::zeroed() };
    if unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) } == NO_ERROR {
        let comma_servers = dns_servers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let mut servers_w = to_wide_nul(&comma_servers);
        let mut domain_w = to_wide_nul(domain);
        let mut dns_cfg = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: u64::from(DNS_SETTING_NAMESERVER | DNS_SETTING_DOMAIN | DNS_SETTING_SEARCHLIST),
            Domain: domain_w.as_mut_ptr(),
            NameServer: servers_w.as_mut_ptr(),
            SearchList: domain_w.as_mut_ptr(),
            ..Default::default()
        };
        if !exit_node_active {
            // Keep per-interface nameservers scoped to the adapter's .mesh domain.
            dns_cfg.Flags = u64::from(DNS_SETTING_NAMESERVER | DNS_SETTING_DOMAIN);
        }
        let rc = unsafe { SetInterfaceDnsSettings(guid, &dns_cfg) };
        if rc != NO_ERROR {
            log::warn!(
                "SetInterfaceDnsSettings returned Win32 error {rc} (NRPT rule still active)"
            );
        }
    }

    flush_dns_resolver_cache();
    Ok(())
}

/// Removes the NRPT split-DNS subkey and clears adapter DNS settings cleanly on shutdown.
#[cfg(windows)]
pub fn revert_split_dns(
    adapter: &str,
    interface_luid: u64,
    settings: &WindowsVpnSettings,
) -> Result<(), String> {
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceLuidToGuid, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1,
        DNS_SETTING_DOMAIN, DNS_SETTING_NAMESERVER, DNS_SETTING_SEARCHLIST,
        SetInterfaceDnsSettings,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RegDeleteTreeW};

    let spec = build_nrpt_policy(adapter, settings.dns().default_domain(), &[], settings);
    let subkey_w = to_wide_nul(&spec.subkey_path);
    let rc = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, subkey_w.as_ptr()) };
    if rc != NO_ERROR && rc != ERROR_FILE_NOT_FOUND && rc != ERROR_NOT_FOUND {
        return Err(format!(
            "RegDeleteTreeW({}) failed: Win32 error {rc}",
            spec.subkey_path
        ));
    }

    let luid = NET_LUID_LH {
        Value: interface_luid,
    };
    let mut guid = unsafe { std::mem::zeroed() };
    if unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) } == NO_ERROR {
        let mut empty = [0u16; 1];
        let dns_cfg = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: u64::from(DNS_SETTING_NAMESERVER | DNS_SETTING_DOMAIN | DNS_SETTING_SEARCHLIST),
            Domain: empty.as_mut_ptr(),
            NameServer: empty.as_mut_ptr(),
            SearchList: empty.as_mut_ptr(),
            ..Default::default()
        };
        let _ = unsafe { SetInterfaceDnsSettings(guid, &dns_cfg) };
    }

    flush_dns_resolver_cache();
    Ok(())
}

#[cfg(windows)]
fn flush_dns_resolver_cache() {
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };

    let dll_w = to_wide_nul("dnsapi.dll");
    let module = unsafe {
        LoadLibraryExW(
            dll_w.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        return;
    }
    if let Some(proc_ptr) =
        unsafe { GetProcAddress(module, c"DnsFlushResolverCache".as_ptr().cast()) }
    {
        let flush: unsafe extern "system" fn() -> i32 = unsafe { std::mem::transmute(proc_ptr) };
        let _ = unsafe { flush() };
    }
    unsafe {
        FreeLibrary(module);
    }
}

#[cfg(windows)]
fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(not(windows))]
pub fn apply_split_dns(
    _adapter: &str,
    _interface_luid: u64,
    _domain: &str,
    _dns_servers: &[IpAddr],
    _exit_node_active: bool,
    _settings: &WindowsVpnSettings,
) -> Result<(), String> {
    Err("Windows NRPT Split DNS requires target_os = \"windows\"".to_string())
}

#[cfg(not(windows))]
pub fn revert_split_dns(
    _adapter: &str,
    _interface_luid: u64,
    _settings: &WindowsVpnSettings,
) -> Result<(), String> {
    Err("Windows NRPT Split DNS requires target_os = \"windows\"".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn nrpt_policy_and_utf16_multi_sz_encoding_are_exact() {
        let settings = WindowsVpnSettings::default();
        let dns = vec![
            IpAddr::V6("fd00::53".parse::<Ipv6Addr>().unwrap()),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 53)),
        ];
        let spec = build_nrpt_policy("ncmesh0", ".MESH.", &dns, &settings);
        assert_eq!(
            spec.subkey_path,
            r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\ncmesh-ncmesh0"
        );
        assert_eq!(spec.namespace, ".mesh");
        assert_eq!(spec.servers_csv, "fd00::53;100.64.0.53");
        assert_eq!(spec.version, 2);
        assert_eq!(spec.config_options, 0x8);

        let multi = encode_reg_multi_sz(&[".mesh"]);
        // ".mesh" (5 UTF-16 code units) + NUL + final NUL = 7 * 2 = 14 bytes.
        assert_eq!(multi.len(), 14);
        assert_eq!(&multi[10..14], &[0, 0, 0, 0]);

        let sz = encode_reg_sz("fd00::53");
        assert_eq!(sz.len(), ("fd00::53".len() + 1) * 2);
        assert_eq!(&sz[sz.len() - 2..], &[0, 0]);
    }
}
