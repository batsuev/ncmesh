//! Optional Unix domain socket passthrough to a running Linux/BSD `ncmesh-vpnd`.
//!
//! When configured with `--vpnd-socket <path>`, MCP tools targeting identity `"vpnd"`
//! forward supported control, pairing, status, diagnostics, and DNS binding requests
//! to `ncmesh-vpnd`'s newline-delimited JSON IPC protocol.

use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::settings::McpSettings;

/// Client wrapping an optional `ncmesh-vpnd` Unix IPC socket path.
#[derive(Debug, Clone)]
pub struct VpndClient {
    socket_path: Option<PathBuf>,
    settings: McpSettings,
}

impl VpndClient {
    pub fn new(socket_path: Option<PathBuf>, settings: McpSettings) -> Self {
        Self {
            socket_path,
            settings,
        }
    }

    pub fn is_configured(&self) -> bool {
        self.socket_path.is_some()
    }

    pub fn socket_path(&self) -> Option<&Path> {
        self.socket_path.as_deref()
    }

    /// Returns `true` if `identity` targets the reserved `"vpnd"` passthrough name.
    pub fn is_vpnd_target(&self, identity: &str) -> bool {
        identity.eq_ignore_ascii_case(self.settings.vpnd().target_name())
    }

    /// Sends a JSON object request to `ncmesh-vpnd` and returns the raw UTF-8 reply.
    pub async fn request_raw(&self, payload: &Value) -> Result<String, String> {
        let Some(path) = self.socket_path.as_deref() else {
            return Err(
                "vpnd passthrough is not configured (start ncmesh-mcp with --vpnd-socket <path>)"
                    .to_string(),
            );
        };
        #[cfg(unix)]
        {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            use tokio::net::UnixStream;

            let timeout = self.settings.vpnd().ipc_timeout();
            let max_resp = self.settings.vpnd().max_response_bytes();

            let mut stream = tokio::time::timeout(timeout, UnixStream::connect(path))
                .await
                .map_err(|_| "vpnd IPC connect timed out".to_string())?
                .map_err(|err| format!("failed to connect to vpnd socket: {err}"))?;

            let mut wire = serde_json::to_string(payload)
                .map_err(|err| format!("failed to encode vpnd request: {err}"))?;
            wire.push('\n');

            tokio::time::timeout(timeout, stream.write_all(wire.as_bytes()))
                .await
                .map_err(|_| "vpnd IPC write timed out".to_string())?
                .map_err(|err| format!("vpnd IPC write failed: {err}"))?;
            let _ = stream.shutdown().await;

            let mut resp = Vec::new();
            tokio::time::timeout(
                timeout,
                stream.take((max_resp + 1) as u64).read_to_end(&mut resp),
            )
            .await
            .map_err(|_| "vpnd IPC read timed out".to_string())?
            .map_err(|err| format!("vpnd IPC read failed: {err}"))?;

            if resp.len() > max_resp {
                return Err("vpnd IPC response exceeds maximum byte cap".to_string());
            }
            String::from_utf8(resp)
                .map(|s| s.trim_end_matches('\n').to_string())
                .map_err(|_| "vpnd returned non-UTF-8 IPC response".to_string())
        }
        #[cfg(windows)]
        {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            use tokio::net::windows::named_pipe::ClientOptions;

            let timeout = self.settings.vpnd().ipc_timeout();
            let max_resp = self.settings.vpnd().max_response_bytes();
            let pipe_name = path.to_string_lossy().into_owned();

            let mut pipe = ClientOptions::new().open(&pipe_name).map_err(|err| {
                format!("failed to connect to vpnd named pipe '{pipe_name}': {err}")
            })?;

            let mut wire = serde_json::to_string(payload)
                .map_err(|err| format!("failed to encode vpnd request: {err}"))?;
            wire.push('\n');

            tokio::time::timeout(timeout, async {
                pipe.write_all(wire.as_bytes()).await?;
                pipe.flush().await
            })
            .await
            .map_err(|_| "vpnd IPC write timed out".to_string())?
            .map_err(|err| format!("vpnd IPC write failed: {err}"))?;

            let mut resp = Vec::new();
            tokio::time::timeout(
                timeout,
                pipe.take((max_resp + 1) as u64).read_to_end(&mut resp),
            )
            .await
            .map_err(|_| "vpnd IPC read timed out".to_string())?
            .map_err(|err| format!("vpnd IPC read failed: {err}"))?;

            if resp.len() > max_resp {
                return Err("vpnd IPC response exceeds maximum byte cap".to_string());
            }
            String::from_utf8(resp)
                .map(|s| s.trim_end_matches(['\r', '\n']).to_string())
                .map_err(|_| "vpnd returned non-UTF-8 IPC response".to_string())
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (path, payload);
            Err("vpnd IPC passthrough is only supported on Unix and Windows platforms".to_string())
        }
    }

    /// Sends a JSON request and parses the JSON response, surfacing `{"ok":false,"error":...}`.
    pub async fn request_json(&self, payload: &Value) -> Result<Value, String> {
        let raw = self.request_raw(payload).await?;
        let val: Value =
            serde_json::from_str(&raw).map_err(|err| format!("invalid JSON from vpnd: {err}"))?;
        if val.get("ok").and_then(Value::as_bool) == Some(false) {
            let msg = val
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("vpnd rejected request");
            return Err(msg.to_string());
        }
        Ok(val)
    }

    pub async fn status(&self) -> Result<Value, String> {
        self.request_json(&json!({ "action": "get_snapshot" }))
            .await
    }

    pub async fn diagnostics(&self) -> Result<String, String> {
        let mut text = self
            .request_raw(&json!({ "action": "get_diagnostics" }))
            .await?;
        let max = self.settings.mcp().max_diagnostics_bytes();
        if text.len() > max {
            let cut = text.floor_char_boundary(max);
            text.truncate(cut);
        }
        Ok(text)
    }

    pub async fn pair_uri(&self, uri: &str) -> Result<Value, String> {
        self.request_json(&json!({ "action": "pair_uri", "uri": uri }))
            .await
    }

    pub async fn share_uri(&self, include_relays: bool, permanent: bool) -> Result<Value, String> {
        self.request_json(&json!({
            "action": "share_uri",
            "include_relays": include_relays,
            "permanent_private": permanent
        }))
        .await
    }

    pub async fn unpair(&self, peer: &str) -> Result<Value, String> {
        self.request_json(&json!({ "action": "remove_peer", "peer_id": peer }))
            .await
    }

    pub async fn ping(&self, peer: &str) -> Result<Value, String> {
        self.request_json(&json!({ "action": "ping_peer", "peer_id": peer }))
            .await
    }

    pub async fn set_relay_only(&self, enabled: bool) -> Result<Value, String> {
        self.request_json(&json!({ "action": "set_relay_only", "enabled": enabled }))
            .await
    }

    pub async fn set_community_relays_enabled(&self, enabled: bool) -> Result<Value, String> {
        self.request_json(&json!({ "action": "set_community_relays_enabled", "enabled": enabled }))
            .await
    }

    pub async fn dns_bind(&self, label: &str, peer_id: &str) -> Result<Value, String> {
        self.request_json(&json!({
            "action": "bind_dns_name",
            "label": label,
            "peer_id": peer_id
        }))
        .await
    }

    pub async fn dns_unbind(&self, label: &str) -> Result<Value, String> {
        self.request_json(&json!({
            "action": "unbind_dns_name",
            "label": label
        }))
        .await
    }

    pub async fn dns_list(&self) -> Result<Value, String> {
        self.request_json(&json!({ "action": "list_dns_bindings" }))
            .await
    }
}
