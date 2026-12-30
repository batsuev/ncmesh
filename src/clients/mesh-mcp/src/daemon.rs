//! `0600` Unix domain socket daemon server and client proxy for `ncmesh-mcp`.
//!
//! Allows identities and PQ TCP tunnels to persist across AI agent restarts and be
//! safely shared across multiple MCP clients and `ncmesh-mcp ctl` terminal commands.

use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::sync::Arc;

use serde_json::{Value, json};

use crate::mcp::{BoxFuture, McpBackend, ResourceContent, ResourceDescriptor};
use crate::settings::McpSettings;

/// Unix socket client implementing [`McpBackend`] for `ncmesh-mcp --socket` and `ncmesh-mcp ctl`.
#[derive(Debug, Clone)]
pub struct DaemonClient {
    socket_path: PathBuf,
    #[cfg_attr(not(unix), allow(dead_code))]
    settings: McpSettings,
}

impl DaemonClient {
    pub fn new(socket_path: impl Into<PathBuf>, settings: McpSettings) -> Self {
        Self {
            socket_path: socket_path.into(),
            settings,
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    async fn rpc(&self, req: &Value) -> Result<Value, String> {
        #[cfg(unix)]
        {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            use tokio::net::UnixStream;

            let timeout = self.settings.daemon().ipc_timeout();
            let max_resp = self.settings.daemon().max_ipc_response_bytes();

            let mut stream = tokio::time::timeout(timeout, UnixStream::connect(&self.socket_path))
                .await
                .map_err(|_| "ncmesh-mcp daemon IPC connect timed out".to_string())?
                .map_err(|err| {
                    format!(
                        "failed to connect to ncmesh-mcp daemon at {}: {err}",
                        self.socket_path.display()
                    )
                })?;

            let mut wire = serde_json::to_string(req)
                .map_err(|err| format!("failed to encode daemon IPC request: {err}"))?;
            wire.push('\n');

            tokio::time::timeout(timeout, stream.write_all(wire.as_bytes()))
                .await
                .map_err(|_| "ncmesh-mcp daemon IPC write timed out".to_string())?
                .map_err(|err| format!("ncmesh-mcp daemon IPC write failed: {err}"))?;
            let _ = stream.shutdown().await;

            let mut raw = Vec::new();
            tokio::time::timeout(
                timeout,
                stream.take((max_resp + 1) as u64).read_to_end(&mut raw),
            )
            .await
            .map_err(|_| "ncmesh-mcp daemon IPC read timed out".to_string())?
            .map_err(|err| format!("ncmesh-mcp daemon IPC read failed: {err}"))?;

            if raw.len() > max_resp {
                return Err("ncmesh-mcp daemon response exceeds max byte cap".to_string());
            }
            let text = String::from_utf8(raw)
                .map_err(|_| "ncmesh-mcp daemon returned non-UTF-8 response".to_string())?;
            let parsed: Value = serde_json::from_str(text.trim())
                .map_err(|err| format!("invalid JSON from ncmesh-mcp daemon: {err}"))?;
            if parsed.get("ok").and_then(Value::as_bool) == Some(true) {
                Ok(parsed.get("result").cloned().unwrap_or(Value::Null))
            } else {
                let err = parsed
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("daemon request failed");
                Err(err.to_string())
            }
        }
        #[cfg(not(unix))]
        {
            let _ = req;
            Err("daemon Unix socket IPC is only supported on Unix platforms".to_string())
        }
    }
}

impl McpBackend for DaemonClient {
    fn call_tool<'a>(
        &'a self,
        name: &'a str,
        arguments: Value,
    ) -> BoxFuture<'a, Result<Value, String>> {
        Box::pin(async move {
            self.rpc(&json!({
                "op": "call_tool",
                "name": name,
                "arguments": arguments
            }))
            .await
        })
    }

    fn list_resources<'a>(&'a self) -> BoxFuture<'a, Result<Vec<ResourceDescriptor>, String>> {
        Box::pin(async move {
            let val = self.rpc(&json!({ "op": "list_resources" })).await?;
            let arr = val
                .as_array()
                .ok_or_else(|| "invalid resources list from daemon".to_string())?;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(ResourceDescriptor {
                    uri: item
                        .get("uri")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    name: item
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    description: item
                        .get("description")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    mime_type: item
                        .get("mimeType")
                        .and_then(Value::as_str)
                        .unwrap_or("application/json")
                        .to_string(),
                });
            }
            Ok(out)
        })
    }

    fn read_resource<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<ResourceContent, String>> {
        Box::pin(async move {
            let val = self
                .rpc(&json!({
                    "op": "read_resource",
                    "uri": uri
                }))
                .await?;
            Ok(ResourceContent {
                uri: val
                    .get("uri")
                    .and_then(Value::as_str)
                    .unwrap_or(uri)
                    .to_string(),
                mime_type: val
                    .get("mimeType")
                    .and_then(Value::as_str)
                    .unwrap_or("application/json")
                    .to_string(),
                text: val
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
            })
        })
    }
}

#[cfg(unix)]
pub struct DaemonServer {
    socket_path: PathBuf,
    listener: tokio::net::UnixListener,
    settings: McpSettings,
}

#[cfg(unix)]
impl DaemonServer {
    /// Binds a `0600` owner-only Unix domain socket at `socket_path`.
    pub fn bind(socket_path: impl Into<PathBuf>, settings: McpSettings) -> std::io::Result<Self> {
        use std::fs;
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};

        let socket_path = socket_path.into();
        if let Some(parent) = socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
            let _ = fs::set_permissions(
                parent,
                fs::Permissions::from_mode(settings.daemon().state_dir_mode()),
            );
        }

        match fs::symlink_metadata(&socket_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!(
                            "refusing to overwrite non-socket path {}",
                            socket_path.display()
                        ),
                    ));
                }
                fs::remove_file(&socket_path)?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }

        let listener = tokio::net::UnixListener::bind(&socket_path)?;
        fs::set_permissions(
            &socket_path,
            fs::Permissions::from_mode(settings.daemon().socket_mode()),
        )?;

        Ok(Self {
            socket_path,
            listener,
            settings,
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Serves IPC requests until `shutdown` resolves.
    pub async fn run<B, S>(self, backend: Arc<B>, shutdown: S) -> std::io::Result<()>
    where
        B: McpBackend + 'static,
        S: std::future::Future<Output = ()>,
    {
        use log::{debug, warn};
        use tokio::sync::Semaphore;

        let sem = Arc::new(Semaphore::new(
            self.settings.daemon().max_concurrent_clients().max(1),
        ));
        let max_req = self.settings.daemon().max_ipc_request_bytes();
        let timeout = self.settings.daemon().ipc_timeout();
        let retry_delay = self.settings.daemon().accept_retry_delay();

        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    break;
                }
                accepted = self.listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                                debug!("dropping daemon IPC client: max concurrent clients reached");
                                continue;
                            };
                            let backend_clone = Arc::clone(&backend);
                            tokio::spawn(async move {
                                let _permit = permit;
                                let _ = handle_daemon_client(stream, backend_clone, max_req, timeout).await;
                            });
                        }
                        Err(err) => {
                            warn!("ncmesh-mcp daemon accept error: {err}");
                            tokio::time::sleep(retry_delay).await;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for DaemonServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

#[cfg(unix)]
async fn handle_daemon_client<B: McpBackend + ?Sized>(
    stream: tokio::net::UnixStream,
    backend: Arc<B>,
    max_req_bytes: usize,
    timeout: std::time::Duration,
) -> std::io::Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half.take((max_req_bytes + 1) as u64));
    let mut line = String::new();

    let response = match tokio::time::timeout(timeout, reader.read_line(&mut line)).await {
        Err(_) => json!({ "ok": false, "error": "daemon IPC request timed out" }),
        Ok(Err(err)) => json!({ "ok": false, "error": format!("daemon IPC read error: {err}") }),
        Ok(Ok(0)) => return Ok(()),
        Ok(Ok(n)) if n > max_req_bytes => {
            json!({ "ok": false, "error": "daemon IPC request exceeds max size" })
        }
        Ok(Ok(_)) => match serde_json::from_str::<Value>(line.trim()) {
            Ok(req) => {
                match tokio::time::timeout(timeout, dispatch_daemon_req(&req, backend.as_ref()))
                    .await
                {
                    Ok(Ok(result)) => json!({ "ok": true, "result": result }),
                    Ok(Err(err)) => json!({ "ok": false, "error": err }),
                    Err(_) => json!({ "ok": false, "error": "daemon request timed out" }),
                }
            }
            Err(err) => json!({ "ok": false, "error": format!("invalid daemon JSON: {err}") }),
        },
    };

    let mut payload = serde_json::to_string(&response)
        .unwrap_or_else(|_| r#"{"ok":false,"error":"serialization error"}"#.to_string());
    payload.push('\n');
    let _ = tokio::time::timeout(timeout, write_half.write_all(payload.as_bytes())).await;
    let _ = write_half.shutdown().await;
    Ok(())
}

#[cfg(unix)]
async fn dispatch_daemon_req<B: McpBackend + ?Sized>(
    req: &Value,
    backend: &B,
) -> Result<Value, String> {
    let op = req
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing 'op' field".to_string())?;
    match op {
        "call_tool" => {
            let name = req
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing 'name' field".to_string())?;
            let arguments = req.get("arguments").cloned().unwrap_or_else(|| json!({}));
            backend.call_tool(name, arguments).await
        }
        "list_resources" => {
            let list = backend.list_resources().await?;
            Ok(Value::Array(
                list.iter().map(ResourceDescriptor::to_json).collect(),
            ))
        }
        "read_resource" => {
            let uri = req
                .get("uri")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing 'uri' field".to_string())?;
            let content = backend.read_resource(uri).await?;
            Ok(content.to_json())
        }
        other => Err(format!("unknown daemon op '{other}'")),
    }
}
