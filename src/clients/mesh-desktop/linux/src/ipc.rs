//! Zero-dependency JSON IPC protocol and bounded Unix domain socket server/client.
//!
//! Mirrors macOS `PacketTunnelProvider.handleAppMessage` 1-to-1 for every action, plus
//! multi-interface support via an optional `"interface"` selector and `"list_tunnels"`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Flat JSON primitive value accepted in IPC request objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    String(String),
    Bool(bool),
    Int(i64),
    Null,
}

/// Parsed JSON IPC request object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcRequest {
    pub action: String,
    pub interface: Option<String>,
    pub fields: BTreeMap<String, JsonValue>,
}

impl IpcRequest {
    pub fn parse(input: &str) -> Result<Self, String> {
        let mut p = JsonParser::new(input);
        let mut fields = p.parse_object()?;
        p.skip_ws();
        if !p.is_eof() {
            return Err("trailing characters after JSON object".to_string());
        }
        let action = match fields.remove("action") {
            Some(JsonValue::String(s)) if !s.trim().is_empty() => s,
            _ => return Err("missing or invalid 'action' string".to_string()),
        };
        let interface = match fields.remove("interface") {
            Some(JsonValue::String(s)) if !s.trim().is_empty() => Some(s),
            Some(JsonValue::Null) | None => None,
            _ => return Err("invalid 'interface' field".to_string()),
        };
        Ok(Self {
            action,
            interface,
            fields,
        })
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        match self.fields.get(key) {
            Some(JsonValue::String(s)) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn get_non_empty_str(&self, key: &str) -> Option<&str> {
        self.get_str(key).filter(|s| !s.is_empty())
    }

    pub fn get_bool(&self, key: &str) -> Option<bool> {
        match self.fields.get(key) {
            Some(JsonValue::Bool(b)) => Some(*b),
            _ => None,
        }
    }
}

/// Encodes a simple `{"ok": true}` response.
pub fn encode_ok() -> String {
    r#"{"ok":true}"#.to_string()
}

/// Encodes an `{"ok": false, "error": "..."}` response.
pub fn encode_error(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len() + 32);
    out.push_str(r#"{"ok":false,"error":"#);
    push_json_str(&mut out, msg);
    out.push('}');
    out
}

/// Encodes a flat JSON object from key/value pairs (for `ncmesh-vpnctl` requests and daemon replies).
pub fn encode_object(fields: &[(&str, JsonValue)]) -> String {
    let mut out = String::with_capacity(128);
    out.push('{');
    for (idx, (k, v)) in fields.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(&mut out, k);
        out.push(':');
        match v {
            JsonValue::String(s) => push_json_str(&mut out, s),
            JsonValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            JsonValue::Int(i) => {
                let _ = write!(out, "{i}");
            }
            JsonValue::Null => out.push_str("null"),
        }
    }
    out.push('}');
    out
}

/// Summary record for a single managed Linux TUN interface returned by `list_tunnels`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelSummary {
    pub interface: String,
    pub ifindex: u32,
    pub state_dir: String,
    pub running: bool,
    pub local_overlay_ipv6: String,
    pub local_cgnat_ipv4: Option<String>,
    pub overlay_ipv6_prefix: String,
    pub cgnat_ipv4_prefix: Option<String>,
    pub split_dns_enabled: bool,
    pub split_dns_domain: String,
    pub exit_server: bool,
    pub ephemeral: bool,
    pub hwkey: bool,
    pub hwkey_slot: Option<String>,
    pub exit_node_id: Option<String>,
    pub probe_source: String,
}

/// Encodes `{"ok":true,"tunnels":[...]}` JSON response.
pub fn encode_tunnel_list(tunnels: &[TunnelSummary]) -> String {
    let mut out = String::with_capacity(256 * tunnels.len().max(1));
    out.push_str(r#"{"ok":true,"tunnels":["#);
    for (i, t) in tunnels.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let mut fields: Vec<(&str, JsonValue)> = vec![
            ("interface", JsonValue::String(t.interface.clone())),
            ("ifindex", JsonValue::Int(i64::from(t.ifindex))),
            ("state_dir", JsonValue::String(t.state_dir.clone())),
            ("running", JsonValue::Bool(t.running)),
            (
                "local_overlay_ipv6",
                JsonValue::String(t.local_overlay_ipv6.clone()),
            ),
            (
                "local_cgnat_ipv4",
                match &t.local_cgnat_ipv4 {
                    Some(s) => JsonValue::String(s.clone()),
                    None => JsonValue::Null,
                },
            ),
            (
                "overlay_ipv6_prefix",
                JsonValue::String(t.overlay_ipv6_prefix.clone()),
            ),
            (
                "cgnat_ipv4_prefix",
                match &t.cgnat_ipv4_prefix {
                    Some(s) => JsonValue::String(s.clone()),
                    None => JsonValue::Null,
                },
            ),
            ("split_dns_enabled", JsonValue::Bool(t.split_dns_enabled)),
            (
                "split_dns_domain",
                JsonValue::String(t.split_dns_domain.clone()),
            ),
            ("exit_server", JsonValue::Bool(t.exit_server)),
            ("ephemeral", JsonValue::Bool(t.ephemeral)),
            ("hwkey", JsonValue::Bool(t.hwkey)),
            (
                "hwkey_slot",
                match &t.hwkey_slot {
                    Some(s) => JsonValue::String(s.clone()),
                    None => JsonValue::Null,
                },
            ),
            (
                "exit_node_id",
                match &t.exit_node_id {
                    Some(s) => JsonValue::String(s.clone()),
                    None => JsonValue::Null,
                },
            ),
            ("probe_source", JsonValue::String(t.probe_source.clone())),
        ];
        out.push_str(&encode_object(&fields));
        fields.clear();
    }
    out.push_str("]}");
    out
}

/// Encodes `{"ok":true,"dns_bindings":[...]}` JSON response.
pub fn encode_dns_bindings_list(bindings: &[ncmesh_vpn_core::DnsBinding]) -> String {
    let mut out = String::with_capacity(192 * bindings.len().max(1));
    out.push_str(r#"{"ok":true,"dns_bindings":["#);
    for (i, b) in bindings.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let fields = [
            ("label", JsonValue::String(b.label.clone())),
            ("fqdn", JsonValue::String(b.fqdn.clone())),
            ("node_id", JsonValue::String(b.node_id.to_string())),
            (
                "overlay_ipv6",
                JsonValue::String(b.overlay_ipv6.to_string()),
            ),
            ("cgnat_ipv4", JsonValue::String(b.cgnat_ipv4.to_string())),
        ];
        out.push_str(&encode_object(&fields));
    }
    out.push_str("]}");
    out
}

pub fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_object(&mut self) -> Result<BTreeMap<String, JsonValue>, String> {
        const MAX_FIELDS: usize = 64;
        self.skip_ws();
        if self.peek() != Some(b'{') {
            return Err("expected '{'".to_string());
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(map);
        }
        loop {
            if map.len() >= MAX_FIELDS {
                return Err("IPC object exceeds maximum field count".to_string());
            }
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':' after key".to_string());
            }
            self.pos += 1;
            self.skip_ws();
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(map);
                }
                _ => return Err("expected ',' or '}'".to_string()),
            }
        }
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        match self.peek() {
            Some(b'"') => Ok(JsonValue::String(self.parse_string()?)),
            Some(b't') => {
                self.expect_literal(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            Some(b'f') => {
                self.expect_literal(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            Some(b'n') => {
                self.expect_literal(b"null")?;
                Ok(JsonValue::Null)
            }
            Some(b'-' | b'0'..=b'9') => Ok(JsonValue::Int(self.parse_int()?)),
            _ => Err("unexpected JSON value".to_string()),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err("invalid JSON literal".to_string())
        }
    }

    fn parse_int(&mut self) -> Result<i64, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err("invalid integer".to_string());
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8".to_string())?;
        s.parse::<i64>().map_err(|_| "integer overflow".to_string())
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected '\"'".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.peek().ok_or("unterminated escape")?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .ok_or("truncated \\u escape")?;
                            self.pos += 4;
                            let hex_str = std::str::from_utf8(hex).map_err(|_| "invalid \\u")?;
                            let code =
                                u32::from_str_radix(hex_str, 16).map_err(|_| "invalid \\u hex")?;
                            let ch = char::from_u32(code).ok_or("invalid unicode scalar")?;
                            out.push(ch);
                        }
                        _ => return Err("unsupported escape sequence".to_string()),
                    }
                }
                c if c < 0x20 => return Err("unescaped control character in string".to_string()),
                _ => {
                    // Decode UTF-8 sequence starting at self.pos - 1.
                    let start = self.pos - 1;
                    let s = std::str::from_utf8(&self.bytes[start..])
                        .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                    let ch = s.chars().next().ok_or("unexpected EOF")?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err("unterminated JSON string".to_string())
    }
}

#[cfg(unix)]
pub mod unix_socket {
    use std::ffi::CString;
    use std::future::Future;
    use std::io;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use log::{debug, warn};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::{Semaphore, watch};

    use crate::ipc::{IpcRequest, encode_error};
    use crate::settings::LinuxVpnSettings;

    /// Resolves a POSIX group name or numeric GID using reentrant `getgrnam_r`.
    fn resolve_group_gid(spec: &str) -> io::Result<u32> {
        if let Ok(gid) = spec.parse::<u32>() {
            return Ok(gid);
        }
        let cname = CString::new(spec)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid group name"))?;
        let mut grp = std::mem::MaybeUninit::<libc::group>::uninit();
        let mut buf = vec![0u8; 4096];
        let mut result: *mut libc::group = std::ptr::null_mut();
        // SAFETY: `cname` is NUL-terminated; `grp`, `buf`, and `result` are valid writable buffers.
        let rc = unsafe {
            libc::getgrnam_r(
                cname.as_ptr(),
                grp.as_mut_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        if result.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("group '{spec}' not found"),
            ));
        }
        // SAFETY: `result` is non-null and points to initialized `grp`.
        Ok(unsafe { (*result).gr_gid })
    }

    /// Bound Unix domain socket IPC server with bounded concurrency, line cap, and timeout.
    pub struct UnixIpcServer {
        listener: UnixListener,
        socket_path: PathBuf,
        settings: LinuxVpnSettings,
    }

    impl UnixIpcServer {
        pub fn bind(socket_path: PathBuf, settings: LinuxVpnSettings) -> io::Result<Self> {
            if let Some(parent) = socket_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            if socket_path.exists() {
                // Only remove an existing stale socket file, never a regular file or directory.
                let meta = std::fs::symlink_metadata(&socket_path)?;
                if meta.file_type().is_file() || meta.file_type().is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "refusing to unlink non-socket path {}",
                            socket_path.display()
                        ),
                    ));
                }
                let _ = std::fs::remove_file(&socket_path);
            }

            let listener = UnixListener::bind(&socket_path)?;
            if let Some(group_spec) = settings.ipc().socket_group() {
                let gid = resolve_group_gid(group_spec)?;
                if let Some(parent) = socket_path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    let _ = std::os::unix::fs::chown(parent, None, Some(gid));
                    let _ =
                        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o750));
                }
                std::os::unix::fs::chown(&socket_path, None, Some(gid))?;
            }
            let perms = std::fs::Permissions::from_mode(settings.ipc().effective_socket_mode());
            std::fs::set_permissions(&socket_path, perms)?;

            Ok(Self {
                listener,
                socket_path,
                settings,
            })
        }

        pub fn socket_path(&self) -> &Path {
            &self.socket_path
        }

        /// Serves newline-delimited JSON requests until `shutdown_rx` signals `true`.
        pub async fn serve<F, Fut>(
            self,
            handler: Arc<F>,
            mut shutdown_rx: watch::Receiver<bool>,
        ) -> io::Result<()>
        where
            F: Fn(IpcRequest) -> Fut + Send + Sync + 'static,
            Fut: Future<Output = String> + Send + 'static,
        {
            let sem = Arc::new(Semaphore::new(self.settings.ipc().max_concurrent_clients()));
            let max_req = self.settings.ipc().max_request_bytes();
            let timeout = self.settings.timers().ipc_timeout();

            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = self.listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let Ok(permit) = sem.clone().try_acquire_owned() else {
                                    debug!("dropping IPC connection: max concurrent clients reached");
                                    continue;
                                };
                                let h = Arc::clone(&handler);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ = handle_client(stream, h, max_req, timeout).await;
                                });
                            }
                            Err(err) => {
                                warn!("IPC accept error: {err}");
                                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
            Ok(())
        }
    }

    impl Drop for UnixIpcServer {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }

    async fn handle_client<F, Fut>(
        stream: UnixStream,
        handler: Arc<F>,
        max_req_bytes: usize,
        timeout: std::time::Duration,
    ) -> io::Result<()>
    where
        F: Fn(IpcRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = String> + Send + 'static,
    {
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half.take((max_req_bytes + 1) as u64));
        let mut line = String::new();
        let read_res = tokio::time::timeout(timeout, reader.read_line(&mut line)).await;
        let response = match read_res {
            Err(_) => encode_error("IPC request read timed out"),
            Ok(Err(err)) => encode_error(&format!("IPC read error: {err}")),
            Ok(Ok(0)) => return Ok(()),
            Ok(Ok(n)) if n > max_req_bytes => encode_error("IPC request exceeds maximum size"),
            Ok(Ok(_)) => match IpcRequest::parse(line.trim()) {
                Ok(req) => match tokio::time::timeout(timeout, handler(req)).await {
                    Ok(resp) => resp,
                    Err(_) => encode_error("IPC handler timed out"),
                },
                Err(err) => encode_error(&format!("Invalid IPC request: {err}")),
            },
        };

        let mut payload = response;
        if !payload.ends_with('\n') {
            payload.push('\n');
        }
        let _ = tokio::time::timeout(timeout, write_half.write_all(payload.as_bytes())).await;
        let _ = write_half.shutdown().await;
        Ok(())
    }

    /// Sends one JSON IPC request to `socket_path` and returns the raw response string.
    pub async fn send_ipc_request(
        socket_path: &Path,
        request_json: &str,
        settings: &LinuxVpnSettings,
    ) -> io::Result<String> {
        let timeout = settings.timers().ipc_timeout();
        let max_resp = settings.ipc().max_response_bytes();
        let mut stream = tokio::time::timeout(timeout, UnixStream::connect(socket_path))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IPC connect timed out"))??;

        let mut payload = request_json.to_string();
        if !payload.ends_with('\n') {
            payload.push('\n');
        }
        tokio::time::timeout(timeout, stream.write_all(payload.as_bytes()))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IPC write timed out"))??;
        stream.shutdown().await?;

        let mut resp = Vec::new();
        tokio::time::timeout(
            timeout,
            stream.take((max_resp + 1) as u64).read_to_end(&mut resp),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "IPC response timed out"))??;

        if resp.len() > max_resp {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "IPC response exceeds maximum size",
            ));
        }
        String::from_utf8(resp)
            .map(|s| s.trim_end_matches('\n').to_string())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 IPC response"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_encode_ipc_requests_and_escapes() {
        let raw = encode_object(&[
            ("action", JsonValue::String("pair_uri".to_string())),
            ("interface", JsonValue::String("ncmesh1".to_string())),
            (
                "uri",
                JsonValue::String("ncmesh://peer?k=\"quoted\"\\x".to_string()),
            ),
            ("enabled", JsonValue::Bool(true)),
        ]);
        let req = IpcRequest::parse(&raw).expect("valid request");
        assert_eq!(req.action, "pair_uri");
        assert_eq!(req.interface.as_deref(), Some("ncmesh1"));
        assert_eq!(req.get_str("uri"), Some("ncmesh://peer?k=\"quoted\"\\x"));
        assert_eq!(req.get_bool("enabled"), Some(true));
    }

    #[test]
    fn rejects_missing_action_and_trailing_garbage() {
        assert!(IpcRequest::parse(r#"{"enabled":true}"#).is_err());
        assert!(IpcRequest::parse(r#"{"action":"get_snapshot"} trailing"#).is_err());
    }

    #[test]
    fn encodes_tunnel_summary_list() {
        let json = encode_tunnel_list(&[TunnelSummary {
            interface: "ncmesh0".to_string(),
            ifindex: 5,
            state_dir: "/var/lib/ncmesh/ncmesh0".to_string(),
            running: true,
            local_overlay_ipv6: "fd00::1".to_string(),
            local_cgnat_ipv4: Some("100.64.0.2".to_string()),
            overlay_ipv6_prefix: "fd00::/16".to_string(),
            cgnat_ipv4_prefix: Some("100.64.0.0/10".to_string()),
            split_dns_enabled: true,
            split_dns_domain: "mesh".to_string(),
            exit_server: true,
            ephemeral: true,
            hwkey: false,
            hwkey_slot: None,
            exit_node_id: None,
            probe_source: "getifaddrs + netlink(RTM_GETROUTE)".to_string(),
        }]);
        assert!(json.contains(r#""ok":true"#));
        assert!(json.contains(r#""interface":"ncmesh0""#));
        assert!(json.contains(r#""ifindex":5"#));
        assert!(json.contains(r#""exit_server":true"#));
        assert!(json.contains(r#""ephemeral":true"#));
    }

    #[test]
    fn encodes_and_parses_dns_binding_ipc_messages() {
        let req_raw = encode_object(&[
            ("action", JsonValue::String("bind_dns_name".to_string())),
            ("label", JsonValue::String("api.staging".to_string())),
            ("peer_id", JsonValue::String("peer-1".to_string())),
        ]);
        let req = IpcRequest::parse(&req_raw).expect("valid bind_dns_name request");
        assert_eq!(req.action, "bind_dns_name");
        assert_eq!(req.get_str("label"), Some("api.staging"));
        assert_eq!(req.get_str("peer_id"), Some("peer-1"));

        let unbind_raw = encode_object(&[
            ("action", JsonValue::String("unbind_dns_name".to_string())),
            ("label", JsonValue::String("api.staging".to_string())),
        ]);
        let unbind_req = IpcRequest::parse(&unbind_raw).expect("valid unbind_dns_name request");
        assert_eq!(unbind_req.action, "unbind_dns_name");
        assert_eq!(unbind_req.get_str("label"), Some("api.staging"));

        let list_raw =
            encode_object(&[("action", JsonValue::String("list_dns_bindings".to_string()))]);
        let list_req = IpcRequest::parse(&list_raw).expect("valid list_dns_bindings request");
        assert_eq!(list_req.action, "list_dns_bindings");

        let dir = tempfile::tempdir().unwrap();
        let mut cfg = ncmesh_vpn_core::VpnConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        cfg.use_default_relays = false;
        let engine = ncmesh_vpn_core::VpnEngine::new(cfg).expect("engine");
        let node_id = engine.local_identity().expect("local identity").node_id;
        let node_id_str = node_id.to_string();

        let binding = ncmesh_vpn_core::DnsBinding {
            label: "api.staging".to_string(),
            fqdn: "api.staging.mesh".to_string(),
            node_id,
            overlay_ipv6: "fd00:abab::2".parse().unwrap(),
            cgnat_ipv4: "100.64.10.2".parse().unwrap(),
        };
        let list_json = encode_dns_bindings_list(&[binding]);
        assert!(list_json.contains(r#""ok":true"#));
        assert!(list_json.contains(r#""dns_bindings":["#));
        assert!(list_json.contains(r#""label":"api.staging""#));
        assert!(list_json.contains(r#""fqdn":"api.staging.mesh""#));
        assert!(list_json.contains(&format!(r#""node_id":"{node_id_str}""#)));
        assert!(list_json.contains(r#""overlay_ipv6":"fd00:abab::2""#));
        assert!(list_json.contains(r#""cgnat_ipv4":"100.64.10.2""#));
    }
}
