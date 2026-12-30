//! Win32 IP Helper API wrappers for Wintun interface MTU, unicast IPv4/IPv6 addresses,
//! overlay/exit/bypass routes, default gateway detection, and live route-change monitoring.

#[cfg(not(windows))]
use std::collections::HashSet;
#[cfg(not(windows))]
use std::net::{Ipv4Addr, Ipv6Addr};

#[cfg(not(windows))]
use ncmesh_vpn_core::{Ipv4Cidr, Ipv6Cidr};

#[cfg(not(windows))]
use crate::route_plan::DefaultGateways;

#[cfg(windows)]
mod imp {
    use std::collections::HashSet;
    use std::ffi::c_void;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use ncmesh_vpn_core::{Ipv4Cidr, Ipv6Cidr};
    use tokio::sync::mpsc;
    use windows_sys::Win32::Foundation::{
        ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, HANDLE, NO_ERROR,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
        DeleteIpForwardEntry2, DeleteUnicastIpAddressEntry, FreeMibTable, GetIpForwardTable2,
        GetIpInterfaceEntry, InitializeIpForwardEntry, InitializeUnicastIpAddressEntry,
        MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
        MIB_UNICASTIPADDRESS_ROW, NotifyRouteChange2, SetIpInterfaceEntry,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_INET};

    use crate::route_plan::DefaultGateways;

    fn sockaddr_v4(ip: Ipv4Addr) -> SOCKADDR_INET {
        let mut sa = SOCKADDR_INET::default();
        sa.Ipv4.sin_family = AF_INET;
        sa.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
        sa
    }

    fn sockaddr_v6(ip: Ipv6Addr) -> SOCKADDR_INET {
        let mut sa = SOCKADDR_INET::default();
        sa.Ipv6.sin6_family = AF_INET6;
        sa.Ipv6.sin6_addr.u.Byte = ip.octets();
        sa
    }

    fn decode_v4(sa: &SOCKADDR_INET) -> Option<Ipv4Addr> {
        if unsafe { sa.si_family } == AF_INET {
            let raw = unsafe { sa.Ipv4.sin_addr.S_un.S_addr };
            Some(Ipv4Addr::from(u32::from_be(raw)))
        } else {
            None
        }
    }

    fn decode_v6(sa: &SOCKADDR_INET) -> Option<Ipv6Addr> {
        if unsafe { sa.si_family } == AF_INET6 {
            Some(Ipv6Addr::from(unsafe { sa.Ipv6.sin6_addr.u.Byte }))
        } else {
            None
        }
    }

    /// Configures interface MTU and disables automatic metric override on both IPv4 & IPv6.
    pub fn set_interface_mtu(interface_luid: u64, mtu: u32, metric: u32) -> Result<(), String> {
        for family in [AF_INET, AF_INET6] {
            let mut row = MIB_IPINTERFACE_ROW {
                Family: family,
                InterfaceLuid: NET_LUID_LH {
                    Value: interface_luid,
                },
                ..Default::default()
            };
            let rc = unsafe { GetIpInterfaceEntry(&mut row) };
            if rc != NO_ERROR {
                log::debug!("GetIpInterfaceEntry(af={family}) returned {rc}");
                continue;
            }
            row.NlMtu = mtu;
            row.UseAutomaticMetric = false;
            row.Metric = metric;
            row.SitePrefixLength = 0;
            let rc = unsafe { SetIpInterfaceEntry(&mut row) };
            if rc != NO_ERROR {
                log::warn!("SetIpInterfaceEntry(af={family}, mtu={mtu}) returned {rc}");
            }
        }
        Ok(())
    }

    pub fn add_unicast_ipv4(
        interface_luid: u64,
        ip: Ipv4Addr,
        prefix_len: u8,
    ) -> Result<(), String> {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        row.InterfaceLuid = NET_LUID_LH {
            Value: interface_luid,
        };
        row.Address = sockaddr_v4(ip);
        row.OnLinkPrefixLength = prefix_len;
        row.DadState = 4; // IpDadStatePreferred
        let rc = unsafe { CreateUnicastIpAddressEntry(&row) };
        if rc != NO_ERROR && rc != ERROR_OBJECT_ALREADY_EXISTS {
            return Err(format!(
                "CreateUnicastIpAddressEntry({ip}/{prefix_len}) failed: Win32 error {rc}"
            ));
        }
        Ok(())
    }

    pub fn delete_unicast_ipv4(interface_luid: u64, ip: Ipv4Addr, prefix_len: u8) {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        row.InterfaceLuid = NET_LUID_LH {
            Value: interface_luid,
        };
        row.Address = sockaddr_v4(ip);
        row.OnLinkPrefixLength = prefix_len;
        let rc = unsafe { DeleteUnicastIpAddressEntry(&row) };
        if rc != NO_ERROR && rc != ERROR_NOT_FOUND {
            log::debug!("DeleteUnicastIpAddressEntry({ip}/{prefix_len}) returned {rc}");
        }
    }

    pub fn add_unicast_ipv6(
        interface_luid: u64,
        ip: Ipv6Addr,
        prefix_len: u8,
    ) -> Result<(), String> {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        row.InterfaceLuid = NET_LUID_LH {
            Value: interface_luid,
        };
        row.Address = sockaddr_v6(ip);
        row.OnLinkPrefixLength = prefix_len;
        row.DadState = 4; // IpDadStatePreferred
        let rc = unsafe { CreateUnicastIpAddressEntry(&row) };
        if rc != NO_ERROR && rc != ERROR_OBJECT_ALREADY_EXISTS {
            return Err(format!(
                "CreateUnicastIpAddressEntry({ip}/{prefix_len}) failed: Win32 error {rc}"
            ));
        }
        Ok(())
    }

    pub fn delete_unicast_ipv6(interface_luid: u64, ip: Ipv6Addr, prefix_len: u8) {
        let mut row = MIB_UNICASTIPADDRESS_ROW::default();
        unsafe { InitializeUnicastIpAddressEntry(&mut row) };
        row.InterfaceLuid = NET_LUID_LH {
            Value: interface_luid,
        };
        row.Address = sockaddr_v6(ip);
        row.OnLinkPrefixLength = prefix_len;
        let rc = unsafe { DeleteUnicastIpAddressEntry(&row) };
        if rc != NO_ERROR && rc != ERROR_NOT_FOUND {
            log::debug!("DeleteUnicastIpAddressEntry({ip}/{prefix_len}) returned {rc}");
        }
    }

    pub fn add_route_v4(
        interface_luid: u64,
        cidr: Ipv4Cidr,
        next_hop: Option<Ipv4Addr>,
        metric: u32,
    ) -> Result<(), String> {
        let mut row = MIB_IPFORWARD_ROW2::default();
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid = NET_LUID_LH {
            Value: interface_luid,
        };
        row.DestinationPrefix.Prefix = sockaddr_v4(cidr.network);
        row.DestinationPrefix.PrefixLength = cidr.prefix_len;
        row.NextHop = sockaddr_v4(next_hop.unwrap_or(Ipv4Addr::UNSPECIFIED));
        row.Metric = metric;
        let rc = unsafe { CreateIpForwardEntry2(&row) };
        if rc != NO_ERROR && rc != ERROR_OBJECT_ALREADY_EXISTS {
            return Err(format!(
                "CreateIpForwardEntry2({cidr}) failed: Win32 error {rc}"
            ));
        }
        Ok(())
    }

    pub fn delete_route_v4(interface_luid: u64, cidr: Ipv4Cidr, next_hop: Option<Ipv4Addr>) {
        let mut row = MIB_IPFORWARD_ROW2::default();
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid = NET_LUID_LH {
            Value: interface_luid,
        };
        row.DestinationPrefix.Prefix = sockaddr_v4(cidr.network);
        row.DestinationPrefix.PrefixLength = cidr.prefix_len;
        row.NextHop = sockaddr_v4(next_hop.unwrap_or(Ipv4Addr::UNSPECIFIED));
        let rc = unsafe { DeleteIpForwardEntry2(&row) };
        if rc != NO_ERROR && rc != ERROR_NOT_FOUND {
            log::debug!("DeleteIpForwardEntry2({cidr}) returned {rc}");
        }
    }

    pub fn add_route_v6(
        interface_luid: u64,
        cidr: Ipv6Cidr,
        next_hop: Option<Ipv6Addr>,
        metric: u32,
    ) -> Result<(), String> {
        let mut row = MIB_IPFORWARD_ROW2::default();
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid = NET_LUID_LH {
            Value: interface_luid,
        };
        row.DestinationPrefix.Prefix = sockaddr_v6(cidr.network);
        row.DestinationPrefix.PrefixLength = cidr.prefix_len;
        row.NextHop = sockaddr_v6(next_hop.unwrap_or(Ipv6Addr::UNSPECIFIED));
        row.Metric = metric;
        let rc = unsafe { CreateIpForwardEntry2(&row) };
        if rc != NO_ERROR && rc != ERROR_OBJECT_ALREADY_EXISTS {
            return Err(format!(
                "CreateIpForwardEntry2({cidr}) failed: Win32 error {rc}"
            ));
        }
        Ok(())
    }

    pub fn delete_route_v6(interface_luid: u64, cidr: Ipv6Cidr, next_hop: Option<Ipv6Addr>) {
        let mut row = MIB_IPFORWARD_ROW2::default();
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid = NET_LUID_LH {
            Value: interface_luid,
        };
        row.DestinationPrefix.Prefix = sockaddr_v6(cidr.network);
        row.DestinationPrefix.PrefixLength = cidr.prefix_len;
        row.NextHop = sockaddr_v6(next_hop.unwrap_or(Ipv6Addr::UNSPECIFIED));
        let rc = unsafe { DeleteIpForwardEntry2(&row) };
        if rc != NO_ERROR && rc != ERROR_NOT_FOUND {
            log::debug!("DeleteIpForwardEntry2({cidr}) returned {rc}");
        }
    }

    /// Scans `GetIpForwardTable2` for the lowest-metric IPv4 & IPv6 default (`/0`) gateways
    /// excluding any LUIDs belonging to our own Wintun adapters.
    pub fn detect_default_gateways(own_luids: &HashSet<u64>) -> DefaultGateways {
        let mut out = DefaultGateways::default();
        let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        if unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table_ptr) } != NO_ERROR
            || table_ptr.is_null()
        {
            return out;
        }
        let count = unsafe { (*table_ptr).NumEntries } as usize;
        let rows = unsafe { std::slice::from_raw_parts((*table_ptr).Table.as_ptr(), count) };

        let mut best_v4_metric = u32::MAX;
        let mut best_v6_metric = u32::MAX;

        for row in rows {
            if row.Loopback || row.DestinationPrefix.PrefixLength != 0 {
                continue;
            }
            let luid = unsafe { row.InterfaceLuid.Value };
            if own_luids.contains(&luid) {
                continue;
            }
            if let Some(nh4) = decode_v4(&row.NextHop)
                && !nh4.is_unspecified()
                && row.Metric < best_v4_metric
            {
                best_v4_metric = row.Metric;
                out.ipv4 = Some((nh4, luid));
            } else if let Some(nh6) = decode_v6(&row.NextHop)
                && !nh6.is_unspecified()
                && row.Metric < best_v6_metric
            {
                best_v6_metric = row.Metric;
                out.ipv6 = Some((nh6, luid));
            }
        }
        unsafe { FreeMibTable(table_ptr.cast()) };
        out
    }

    /// Live Windows route-table change monitor backed by `NotifyRouteChange2`.
    pub struct RouteChangeMonitor {
        handle: HANDLE,
        ctx_ptr: *mut mpsc::Sender<()>,
    }

    // SAFETY: Notification handle and boxed channel sender are never mutated through `&self`
    // and are freed strictly on Drop after `CancelMibChangeNotify2` stops callbacks.
    unsafe impl Send for RouteChangeMonitor {}
    unsafe impl Sync for RouteChangeMonitor {}

    unsafe extern "system" fn on_route_change(
        caller_context: *const c_void,
        _row: *const MIB_IPFORWARD_ROW2,
        _notification_type: MIB_NOTIFICATION_TYPE,
    ) {
        if !caller_context.is_null() {
            let tx = unsafe { &*(caller_context.cast::<mpsc::Sender<()>>()) };
            let _ = tx.try_send(());
        }
    }

    impl RouteChangeMonitor {
        pub fn start() -> Result<(Self, mpsc::Receiver<()>), String> {
            let (tx, rx) = mpsc::channel(4);
            let ctx_ptr = Box::into_raw(Box::new(tx));
            let mut handle: HANDLE = std::ptr::null_mut();
            let rc = unsafe {
                NotifyRouteChange2(
                    AF_UNSPEC,
                    Some(on_route_change),
                    ctx_ptr.cast(),
                    false,
                    &mut handle,
                )
            };
            if rc != NO_ERROR {
                unsafe {
                    drop(Box::from_raw(ctx_ptr));
                }
                return Err(format!("NotifyRouteChange2 failed: Win32 error {rc}"));
            }
            Ok((Self { handle, ctx_ptr }, rx))
        }
    }

    impl Drop for RouteChangeMonitor {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                unsafe {
                    CancelMibChangeNotify2(self.handle);
                }
                self.handle = std::ptr::null_mut();
            }
            if !self.ctx_ptr.is_null() {
                unsafe {
                    drop(Box::from_raw(self.ctx_ptr));
                }
                self.ctx_ptr = std::ptr::null_mut();
            }
        }
    }
}

#[cfg(windows)]
pub use imp::{
    RouteChangeMonitor, add_route_v4, add_route_v6, add_unicast_ipv4, add_unicast_ipv6,
    delete_route_v4, delete_route_v6, delete_unicast_ipv4, delete_unicast_ipv6,
    detect_default_gateways, set_interface_mtu,
};

#[cfg(not(windows))]
pub fn set_interface_mtu(_interface_luid: u64, _mtu: u32, _metric: u32) -> Result<(), String> {
    Err("Windows IP Helper requires target_os = \"windows\"".to_string())
}

#[cfg(not(windows))]
pub fn add_unicast_ipv4(
    _interface_luid: u64,
    _ip: Ipv4Addr,
    _prefix_len: u8,
) -> Result<(), String> {
    Err("Windows IP Helper requires target_os = \"windows\"".to_string())
}

#[cfg(not(windows))]
pub fn delete_unicast_ipv4(_interface_luid: u64, _ip: Ipv4Addr, _prefix_len: u8) {}

#[cfg(not(windows))]
pub fn add_unicast_ipv6(
    _interface_luid: u64,
    _ip: Ipv6Addr,
    _prefix_len: u8,
) -> Result<(), String> {
    Err("Windows IP Helper requires target_os = \"windows\"".to_string())
}

#[cfg(not(windows))]
pub fn delete_unicast_ipv6(_interface_luid: u64, _ip: Ipv6Addr, _prefix_len: u8) {}

#[cfg(not(windows))]
pub fn add_route_v4(
    _interface_luid: u64,
    _cidr: Ipv4Cidr,
    _next_hop: Option<Ipv4Addr>,
    _metric: u32,
) -> Result<(), String> {
    Err("Windows IP Helper requires target_os = \"windows\"".to_string())
}

#[cfg(not(windows))]
pub fn delete_route_v4(_interface_luid: u64, _cidr: Ipv4Cidr, _next_hop: Option<Ipv4Addr>) {}

#[cfg(not(windows))]
pub fn add_route_v6(
    _interface_luid: u64,
    _cidr: Ipv6Cidr,
    _next_hop: Option<Ipv6Addr>,
    _metric: u32,
) -> Result<(), String> {
    Err("Windows IP Helper requires target_os = \"windows\"".to_string())
}

#[cfg(not(windows))]
pub fn delete_route_v6(_interface_luid: u64, _cidr: Ipv6Cidr, _next_hop: Option<Ipv6Addr>) {}

#[cfg(not(windows))]
pub fn detect_default_gateways(_own_luids: &HashSet<u64>) -> DefaultGateways {
    DefaultGateways::default()
}

#[cfg(not(windows))]
pub struct RouteChangeMonitor;

#[cfg(not(windows))]
impl RouteChangeMonitor {
    pub fn start() -> Result<(Self, tokio::sync::mpsc::Receiver<()>), String> {
        let (_tx, rx) = tokio::sync::mpsc::channel(1);
        Ok((Self, rx))
    }
}
