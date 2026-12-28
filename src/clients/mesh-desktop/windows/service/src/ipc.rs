//! Newline-delimited JSON IPC protocol and bounded Windows Named Pipe server/client.
//!
//! Mirrors Linux `ncmesh-vpnd` and macOS `PacketTunnelProvider.handleAppMessage` 1-to-1,
//! plus full multi-identity hub actions (`list_identities`, `identity_create`, etc.).

use serde_json::{Map, Value, json};

use crate::settings::WindowsVpnSettings;

/// Parsed JSON IPC request object.
#[derive(Debug, Clone)]
pub struct IpcRequest {
    pub action: String,
    pub interface: Option<String>,
    pub identity_id: Option<String>,
    pub fields: Map<String, Value>,
}

impl IpcRequest {
    pub fn parse(input: &str) -> Result<Self, String> {
        let value: Value =
            serde_json::from_str(input.trim()).map_err(|err| format!("invalid JSON: {err}"))?;
        let Value::Object(mut obj) = value else {
            return Err("IPC request must be a JSON object".to_string());
        };
        let action = match obj.remove("action") {
            Some(Value::String(s)) if !s.trim().is_empty() => s,
            _ => return Err("missing or invalid 'action' string".to_string()),
        };
        let interface = match obj.remove("interface") {
            Some(Value::String(s)) if !s.trim().is_empty() => Some(s),
            Some(Value::Null) | None => None,
            _ => return Err("invalid 'interface' field".to_string()),
        };
        let identity_id = match obj.remove("identity_id") {
            Some(Value::String(s)) if !s.trim().is_empty() => Some(s),
            Some(Value::Null) | None => None,
            _ => return Err("invalid 'identity_id' field".to_string()),
        };
        Ok(Self {
            action,
            interface,
            identity_id,
            fields: obj,
        })
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.fields.get(key).and_then(Value::as_str)
    }

    pub fn get_non_empty_str(&self, key: &str) -> Option<&str> {
        self.get_str(key).filter(|s| !s.is_empty())
    }

    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.fields.get(key).and_then(Value::as_bool)
    }
}

pub fn encode_ok() -> String {
    r#"{"ok":true}"#.to_string()
}

pub fn encode_error(msg: &str) -> String {
    json!({ "ok": false, "error": msg }).to_string()
}

/// Summary record for a managed Windows Wintun adapter returned by `list_tunnels`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelSummary {
    pub interface: String,
    pub interface_luid: u64,
    pub state_dir: String,
    pub running: bool,
    pub local_overlay_ipv6: String,
    pub local_cgnat_ipv4: Option<String>,
    pub overlay_ipv6_prefix: String,
    pub cgnat_ipv4_prefix: Option<String>,
    pub split_dns_enabled: bool,
    pub split_dns_domain: String,
    pub exit_node_id: Option<String>,
    pub probe_source: String,
    pub seed_custody: String,
}

pub fn encode_tunnel_list(tunnels: &[TunnelSummary]) -> String {
    let items: Vec<Value> = tunnels
        .iter()
        .map(|t| {
            json!({
                "interface": t.interface,
                "interface_luid": t.interface_luid,
                "state_dir": t.state_dir,
                "running": t.running,
                "local_overlay_ipv6": t.local_overlay_ipv6,
                "local_cgnat_ipv4": t.local_cgnat_ipv4,
                "overlay_ipv6_prefix": t.overlay_ipv6_prefix,
                "cgnat_ipv4_prefix": t.cgnat_ipv4_prefix,
                "split_dns_enabled": t.split_dns_enabled,
                "split_dns_domain": t.split_dns_domain,
                "exit_node_id": t.exit_node_id,
                "probe_source": t.probe_source,
                "seed_custody": t.seed_custody,
            })
        })
        .collect();
    json!({ "ok": true, "tunnels": items }).to_string()
}

pub fn encode_dns_bindings_list(bindings: &[ncmesh_vpn_core::DnsBinding]) -> String {
    let items: Vec<Value> = bindings
        .iter()
        .map(|b| {
            json!({
                "label": b.label,
                "fqdn": b.fqdn,
                "node_id": b.node_id.to_string(),
                "overlay_ipv6": b.overlay_ipv6.to_string(),
                "cgnat_ipv4": b.cgnat_ipv4.to_string(),
            })
        })
        .collect();
    json!({ "ok": true, "dns_bindings": items }).to_string()
}

#[cfg(windows)]
pub mod named_pipe {
    use std::future::Future;
    use std::io;
    use std::sync::Arc;

    use log::{debug, warn};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeServer};
    use tokio::sync::{Semaphore, watch};
    use windows_sys::Win32::Foundation::{ERROR_PIPE_BUSY, INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
        PIPE_UNLIMITED_INSTANCES,
    };

    use super::{IpcRequest, encode_error};
    use crate::route_plan::validate_pipe_name;
    use crate::settings::WindowsVpnSettings;

    fn create_pipe_instance(
        pipe_name: &str,
        sddl: &str,
        first: bool,
        settings: &WindowsVpnSettings,
    ) -> io::Result<NamedPipeServer> {
        let name_w: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
        let sddl_w: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();

        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl_w.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(io::Error::last_os_error());
        }

        struct SdGuard(PSECURITY_DESCRIPTOR);
        impl Drop for SdGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe {
                        LocalFree(self.0);
                    }
                }
            }
        }
        let _sd_guard = SdGuard(sd);

        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };

        let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_REJECT_REMOTE_CLIENTS;
        let out_buf = settings.ipc().max_response_bytes().min(64 * 1024) as u32;
        let in_buf = settings.ipc().max_request_bytes().min(64 * 1024) as u32;

        let handle = unsafe {
            CreateNamedPipeW(
                name_w.as_ptr(),
                open_mode,
                pipe_mode,
                PIPE_UNLIMITED_INSTANCES,
                out_buf,
                in_buf,
                0,
                &sa,
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: `handle` is a valid overlapped Named Pipe handle created above with exclusive ownership.
        unsafe { NamedPipeServer::from_raw_handle(handle) }
    }

    /// Serves newline-delimited JSON requests over a DACL-protected Windows Named Pipe
    /// until `shutdown_rx` turns `true`.
    pub async fn serve_named_pipe<F, Fut>(
        pipe_name: String,
        sddl: String,
        settings: WindowsVpnSettings,
        mut shutdown_rx: watch::Receiver<bool>,
        handler: Arc<F>,
    ) -> io::Result<()>
    where
        F: Fn(IpcRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = String> + Send + 'static,
    {
        validate_pipe_name(&pipe_name)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;

        let mut server = create_pipe_instance(&pipe_name, &sddl, true, &settings)?;
        let sem = Arc::new(Semaphore::new(settings.ipc().max_concurrent_clients()));

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                res = server.connect() => {
                    match res {
                        Ok(()) => {
                            let connected = server;
                            // Immediately create the next listening pipe instance so concurrent
                            // GUI + CLI callers never starve waiting for the previous request.
                            server = create_pipe_instance(&pipe_name, &sddl, false, &settings)?;
                            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                                debug!("IPC client rejected: concurrency cap reached");
                                continue;
                            };
                            let handler_clone = Arc::clone(&handler);
                            let cfg = settings.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                handle_client(connected, handler_clone, &cfg).await;
                            });
                        }
                        Err(err) => {
                            warn!("named pipe connect error on {pipe_name}: {err}");
                            tokio::time::sleep(settings.ipc().pipe_busy_retry_delay()).await;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    async fn handle_client<F, Fut>(
        pipe: NamedPipeServer,
        handler: Arc<F>,
        settings: &WindowsVpnSettings,
    ) where
        F: Fn(IpcRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = String> + Send + 'static,
    {
        let timeout = settings.ipc().io_timeout();
        let max_req = settings.ipc().max_request_bytes();
        let max_resp = settings.ipc().max_response_bytes();

        let mut reader = BufReader::new(pipe);
        let mut line = Vec::new();
        let read_res = tokio::time::timeout(
            timeout,
            (&mut reader)
                .take((max_req + 1) as u64)
                .read_until(b'\n', &mut line),
        )
        .await;

        let reply = match read_res {
            Err(_) => encode_error("IPC request read timed out"),
            Ok(Err(err)) => {
                debug!("IPC read failed: {err}");
                return;
            }
            Ok(Ok(0)) => return,
            Ok(Ok(_)) if line.len() > max_req => encode_error("IPC request exceeds byte limit"),
            Ok(Ok(_)) => match std::str::from_utf8(&line) {
                Ok(text) => match IpcRequest::parse(text) {
                    Ok(req) => handler(req).await,
                    Err(msg) => encode_error(&msg),
                },
                Err(_) => encode_error("IPC request must be valid UTF-8"),
            },
        };

        let mut out = if reply.len() > max_resp {
            encode_error("IPC response exceeds maximum byte cap")
        } else {
            reply
        };
        if !out.ends_with('\n') {
            out.push('\n');
        }

        let mut pipe = reader.into_inner();
        let _ = tokio::time::timeout(timeout, async {
            let _ = pipe.write_all(out.as_bytes()).await;
            let _ = pipe.flush().await;
            let _ = pipe.disconnect();
        })
        .await;
    }

    /// Sends one newline-delimited JSON request to `ncmesh-vpnd-win` over a Windows Named Pipe.
    pub async fn send_ipc_request(
        pipe_name: &str,
        req_json: &str,
        settings: &WindowsVpnSettings,
    ) -> io::Result<String> {
        validate_pipe_name(pipe_name)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;

        let timeout = settings.ipc().io_timeout();
        let max_resp = settings.ipc().max_response_bytes();

        let mut client = None;
        for attempt in 0..=settings.ipc().pipe_busy_max_retries() {
            match ClientOptions::new().open(pipe_name) {
                Ok(c) => {
                    client = Some(c);
                    break;
                }
                Err(err)
                    if err.raw_os_error() == Some(ERROR_PIPE_BUSY as i32)
                        && attempt < settings.ipc().pipe_busy_max_retries() =>
                {
                    tokio::time::sleep(settings.ipc().pipe_busy_retry_delay()).await;
                }
                Err(err) => return Err(err),
            }
        }
        let mut pipe = client.ok_or_else(|| {
            io::Error::new(io::ErrorKind::TimedOut, "Windows named pipe remained busy")
        })?;

        let mut wire = req_json.to_string();
        if !wire.ends_with('\n') {
            wire.push('\n');
        }

        tokio::time::timeout(timeout, async {
            pipe.write_all(wire.as_bytes()).await?;
            pipe.flush().await
        })
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IPC write timed out"))??;

        let mut resp = Vec::new();
        tokio::time::timeout(
            timeout,
            (&mut pipe)
                .take((max_resp + 1) as u64)
                .read_to_end(&mut resp),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IPC read timed out"))??;

        if resp.len() > max_resp {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "IPC response exceeds maximum byte cap",
            ));
        }

        String::from_utf8(resp)
            .map(|s| s.trim_end_matches(['\r', '\n']).to_string())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 IPC response"))
    }
}

#[cfg(not(windows))]
pub mod named_pipe {
    use std::io;

    use crate::settings::WindowsVpnSettings;

    pub async fn send_ipc_request(
        _pipe_name: &str,
        _req_json: &str,
        _settings: &WindowsVpnSettings,
    ) -> io::Result<String> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows Named Pipe IPC requires target_os = \"windows\"",
        ))
    }
}

/// Validates a pipe name and returns the default settings pipe if `custom` is `None`.
pub fn resolve_pipe_name(
    custom: Option<&str>,
    settings: &WindowsVpnSettings,
) -> Result<String, String> {
    let pipe = custom.unwrap_or_else(|| settings.ipc().default_pipe_name());
    crate::route_plan::validate_pipe_name(pipe)?;
    Ok(pipe.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_request_parse_and_encode_roundtrip() {
        let req = IpcRequest::parse(
            r#"{"action":"pair_uri","interface":"ncmesh0","identity_id":"work","uri":"ncmesh://abc"}"#,
        )
        .unwrap();
        assert_eq!(req.action, "pair_uri");
        assert_eq!(req.interface.as_deref(), Some("ncmesh0"));
        assert_eq!(req.identity_id.as_deref(), Some("work"));
        assert_eq!(req.get_non_empty_str("uri"), Some("ncmesh://abc"));

        assert!(IpcRequest::parse(r#"{"uri":"missing-action"}"#).is_err());
        assert_eq!(encode_ok(), r#"{"ok":true}"#);
        let err_json: Value = serde_json::from_str(&encode_error("boom")).unwrap();
        assert_eq!(err_json["ok"], false);
        assert_eq!(err_json["error"], "boom");
    }
}
