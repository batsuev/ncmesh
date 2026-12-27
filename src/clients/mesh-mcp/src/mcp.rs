//! Native Rust stdio JSON-RPC 2.0 MCP server (protocol `2024-11-05` / `2025-03-26`).
//!
//! Implements:
//! - `initialize`, `notifications/initialized`, `ping`
//! - `tools/list`, `tools/call`
//! - `resources/list`, `resources/read`
//!
//! Strictly writes only newline-delimited JSON-RPC responses to the output stream
//! (never logs to stdout) and delegates all operations through [`McpBackend`] so
//! both standalone in-process pools and Unix-socket daemon proxies share identical
//! protocol handling.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;

use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

use crate::settings::McpSettings;

/// Read-only MCP resource descriptor returned by `resources/list`.
#[derive(Debug, Clone)]
pub struct ResourceDescriptor {
    pub uri: String,
    pub name: String,
    pub description: String,
    pub mime_type: String,
}

impl ResourceDescriptor {
    pub fn to_json(&self) -> Value {
        json!({
            "uri": self.uri,
            "name": self.name,
            "description": self.description,
            "mimeType": self.mime_type,
        })
    }
}

/// Content returned by `resources/read`.
#[derive(Debug, Clone)]
pub struct ResourceContent {
    pub uri: String,
    pub mime_type: String,
    pub text: String,
}

impl ResourceContent {
    pub fn to_json(&self) -> Value {
        json!({
            "uri": self.uri,
            "mimeType": self.mime_type,
            "text": self.text,
        })
    }
}

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Backend abstraction shared by in-process [`crate::pool::IdentityPool`] and
/// Unix-socket [`crate::daemon::DaemonClient`].
pub trait McpBackend: Send + Sync {
    fn call_tool<'a>(
        &'a self,
        name: &'a str,
        arguments: Value,
    ) -> BoxFuture<'a, Result<Value, String>>;

    fn list_resources<'a>(&'a self) -> BoxFuture<'a, Result<Vec<ResourceDescriptor>, String>>;

    fn read_resource<'a>(&'a self, uri: &'a str) -> BoxFuture<'a, Result<ResourceContent, String>>;
}

/// Returns the complete catalog of MCP tools exposed by `ncmesh-mcp`.
pub fn tool_definitions() -> Value {
    json!([
        {
            "name": "identity_create",
            "description": "Create a new isolated local ncmesh identity derived from the single master seed (or ephemeral RAM-backed temp identity wiped on stop/delete).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string", "description": "Unique lowercase DNS-safe identity name (e.g. 'agent-a')." },
                    "ephemeral": { "type": "boolean", "default": false, "description": "If true, identity lives in a private temp dir securely wiped on stop/delete." },
                    "auto_start": { "type": "boolean", "default": true, "description": "Start MeshService + MeshStreamMux immediately." },
                    "relay_only": { "type": "boolean", "default": false },
                    "community_relays": { "type": "boolean", "default": false, "description": "Opt in to pure-mesh community/volunteer edge relay discovery." },
                    "use_default_relays": { "type": "boolean", "description": "Override whether default public relays are enabled." }
                },
                "required": ["name"],
                "additionalProperties": false
            }
        },
        {
            "name": "identity_list",
            "description": "List all managed local identities (and optional vpnd target) with running state, NodeId, and overlay addresses.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        },
        {
            "name": "identity_status",
            "description": "Return detailed status for one identity (or 'vpnd' if --vpnd-socket is configured): peers, transport paths, relays, DNS bindings, and active tunnels.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" }
                },
                "required": ["identity"],
                "additionalProperties": false
            }
        },
        {
            "name": "identity_start",
            "description": "Start a stopped local identity's MeshService and MeshStreamMux.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" }
                },
                "required": ["identity"],
                "additionalProperties": false
            }
        },
        {
            "name": "identity_stop",
            "description": "Stop a running local identity, closing all active tunnels. Ephemeral identities are securely wiped on stop.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" }
                },
                "required": ["identity"],
                "additionalProperties": false
            }
        },
        {
            "name": "identity_delete",
            "description": "Stop and permanently delete a non-default local identity (securely wiping its seed material).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" }
                },
                "required": ["identity"],
                "additionalProperties": false
            }
        },
        {
            "name": "mesh_pair_local",
            "description": "Mutually pair two local identities inside the pool without ever exposing private ncmesh:// URIs in tool output or logs.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "a": { "type": "string", "description": "First local identity name." },
                    "b": { "type": "string", "description": "Second local identity name." },
                    "wait_connected": { "type": "boolean", "default": true, "description": "Wait for the post-quantum session handshake to complete." }
                },
                "required": ["a", "b"],
                "additionalProperties": false
            }
        },
        {
            "name": "mesh_pair_uri",
            "description": "Pair an identity (or 'vpnd') with a remote peer using its ncmesh:// URI.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" },
                    "uri": { "type": "string" }
                },
                "required": ["identity", "uri"],
                "additionalProperties": false
            }
        },
        {
            "name": "mesh_share_uri",
            "description": "Generate an ncmesh:// URI for an identity (or 'vpnd') to share with an external peer.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" },
                    "include_relays": { "type": "boolean", "default": true },
                    "permanent": { "type": "boolean", "default": false, "description": "If true, returns the permanent private pairing URI containing both public keys." }
                },
                "required": ["identity"],
                "additionalProperties": false
            }
        },
        {
            "name": "mesh_unpair",
            "description": "Unpair, revoke, close forward tunnels, and tear down the active session with a peer (preserving anti-replay .seq/.floor files).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" },
                    "peer": { "type": "string", "description": "Peer name, short ID, or full hex NodeId." }
                },
                "required": ["identity", "peer"],
                "additionalProperties": false
            }
        },
        {
            "name": "mesh_disconnect_peer",
            "description": "Immediately tear down an active peer session, handshakes, and open streams via MeshStreamMux::disconnect_peer without unpairing or revoking the peer.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" },
                    "peer": { "type": "string", "description": "Peer name, short ID, or full hex NodeId." }
                },
                "required": ["identity", "peer"],
                "additionalProperties": false
            }
        },
        {
            "name": "mesh_set_inbound_pairing_allowed",
            "description": "Toggle whether unknown peers are allowed to initiate inbound pairing/connections (false enables Lock Pairing / paired-only mode).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" },
                    "allowed": { "type": "boolean" }
                },
                "required": ["identity", "allowed"],
                "additionalProperties": false
            }
        },
        {
            "name": "mesh_ping",
            "description": "Send an authenticated diagnostic ping over the PQ session to a paired peer and measure RTT in milliseconds.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" },
                    "peer": { "type": "string" }
                },
                "required": ["identity", "peer"],
                "additionalProperties": false
            }
        },
        {
            "name": "mesh_set_relays",
            "description": "Update configured UDP/TCP relays for an identity.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" },
                    "udp_relays": { "type": "array", "items": { "type": "string" } },
                    "tcp_relays": { "type": "array", "items": { "type": "string" } },
                    "use_default_relays": { "type": "boolean" }
                },
                "required": ["identity"],
                "additionalProperties": false
            }
        },
        {
            "name": "mesh_set_relay_only",
            "description": "Toggle relay-only privacy mode for an identity (or 'vpnd').",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" },
                    "relay_only": { "type": "boolean" }
                },
                "required": ["identity", "relay_only"],
                "additionalProperties": false
            }
        },
        {
            "name": "mesh_set_community_relays_enabled",
            "description": "Toggle opt-in pure-mesh community/volunteer edge relay discovery for an identity (or 'vpnd').",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" },
                    "enabled": { "type": "boolean" }
                },
                "required": ["identity", "enabled"],
                "additionalProperties": false
            }
        },
        {
            "name": "tunnel_forward_tcp",
            "description": "Bind a local TCP listener (127.0.0.1 by default) and forward accepted connections over PQ-encrypted MeshStreamMux to peer:remote_port.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" },
                    "peer": { "type": "string" },
                    "remote_port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "local_bind": { "type": "string", "description": "Optional bind address (defaults to 127.0.0.1:0; non-loopback rejected unless --allow-non-loopback-bind)." }
                },
                "required": ["identity", "peer", "remote_port"],
                "additionalProperties": false
            }
        },
        {
            "name": "tunnel_expose_tcp",
            "description": "Expose a local TCP service on mesh_port to paired peers of this identity. DENY BY DEFAULT unless local_target matches --allow-expose.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" },
                    "mesh_port": { "type": "integer", "minimum": 1, "maximum": 65535 },
                    "local_target": { "type": "string", "description": "Local TCP target '<host>:<port>' matching an explicit --allow-expose rule." }
                },
                "required": ["identity", "mesh_port", "local_target"],
                "additionalProperties": false
            }
        },
        {
            "name": "tunnel_list",
            "description": "List active PQ-encrypted TCP tunnels across all identities or a single identity.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "tunnel_close",
            "description": "Close an active TCP tunnel by tunnel_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" },
                    "tunnel_id": { "type": "string" }
                },
                "required": ["identity", "tunnel_id"],
                "additionalProperties": false
            }
        },
        {
            "name": "mesh_send_message",
            "description": "Send an authenticated UTF-8 text message to a paired peer over the PQ mesh session.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" },
                    "peer": { "type": "string" },
                    "text": { "type": "string" }
                },
                "required": ["identity", "peer", "text"],
                "additionalProperties": false
            }
        },
        {
            "name": "mesh_read_messages",
            "description": "Read received authenticated messages from an identity's bounded inbox ring buffer.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 256 },
                    "clear": { "type": "boolean", "default": false }
                },
                "required": ["identity"],
                "additionalProperties": false
            }
        },
        {
            "name": "dns_bind",
            "description": "Bind a custom *.mesh DNS name (e.g. 'api' -> 'api.mesh') to a paired peer of an identity (or 'vpnd').",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" },
                    "label": { "type": "string" },
                    "peer": { "type": "string" }
                },
                "required": ["identity", "label", "peer"],
                "additionalProperties": false
            }
        },
        {
            "name": "dns_unbind",
            "description": "Remove a custom *.mesh DNS name binding from an identity (or 'vpnd').",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" },
                    "label": { "type": "string" }
                },
                "required": ["identity", "label"],
                "additionalProperties": false
            }
        },
        {
            "name": "dns_list",
            "description": "List active *.mesh DNS name bindings for an identity (or 'vpnd').",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" }
                },
                "required": ["identity"],
                "additionalProperties": false
            }
        },
        {
            "name": "identity_export_backup",
            "description": "Export a portable passphrase-encrypted .ncmesh-id backup file. Passphrase MUST be provided via environment variable name (passphrase_env), never as a raw argument.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "identity": { "type": "string" },
                    "out_path": { "type": "string" },
                    "passphrase_env": { "type": "string", "description": "Name of an environment variable holding the encryption passphrase." }
                },
                "required": ["identity", "out_path", "passphrase_env"],
                "additionalProperties": false
            }
        },
        {
            "name": "identity_import_backup",
            "description": "Import a portable passphrase-encrypted .ncmesh-id backup file into a named identity slot wrapped by the single master key. Passphrase MUST be provided via passphrase_env, never as a raw argument.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "name": { "type": "string" },
                    "in_path": { "type": "string" },
                    "passphrase_env": { "type": "string", "description": "Name of an environment variable holding the decryption passphrase." },
                    "auto_start": { "type": "boolean", "default": false }
                },
                "required": ["name", "in_path", "passphrase_env"],
                "additionalProperties": false
            }
        }
    ])
}

/// Processes a single JSON-RPC 2.0 request/notification line and returns `Some(response)`
/// for requests (messages carrying an `"id"`) or `None` for notifications.
pub async fn handle_jsonrpc_message<B: McpBackend + ?Sized>(
    raw: &str,
    backend: &B,
    settings: &McpSettings,
) -> Option<Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let msg: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(err) => {
            return Some(jsonrpc_error(
                Value::Null,
                -32700,
                &format!("Parse error: {err}"),
            ));
        }
    };

    let Some(obj) = msg.as_object() else {
        return Some(jsonrpc_error(
            Value::Null,
            -32600,
            "Invalid Request: expected JSON object",
        ));
    };

    let id = obj.get("id").cloned();
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(jsonrpc_error(
            id.unwrap_or(Value::Null),
            -32600,
            "Invalid Request: 'jsonrpc' must be \"2.0\"",
        ));
    }
    let method = match obj.get("method").and_then(Value::as_str) {
        Some(m) => m,
        None => {
            return id
                .map(|req_id| jsonrpc_error(req_id, -32600, "Invalid Request: missing 'method'"));
        }
    };
    let params = obj.get("params").cloned().unwrap_or_else(|| json!({}));

    // Notifications carry no `id` and must not emit a response per JSON-RPC 2.0.
    let req_id = id?;

    match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(settings.mcp().default_protocol_version());
            let negotiated = if settings.mcp().supported_versions().contains(&requested) {
                requested
            } else {
                settings.mcp().default_protocol_version()
            };
            Some(jsonrpc_ok(
                req_id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {},
                        "resources": {}
                    },
                    "serverInfo": {
                        "name": settings.mcp().server_name(),
                        "version": settings.mcp().server_version()
                    }
                }),
            ))
        }
        "ping" => Some(jsonrpc_ok(req_id, json!({}))),
        "tools/list" => Some(jsonrpc_ok(
            req_id,
            json!({
                "tools": tool_definitions()
            }),
        )),
        "tools/call" => {
            let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                return Some(jsonrpc_error(
                    req_id,
                    -32602,
                    "Invalid params: missing tool 'name'",
                ));
            };
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if !arguments.is_object() {
                return Some(jsonrpc_error(
                    req_id,
                    -32602,
                    "Invalid params: 'arguments' must be a JSON object",
                ));
            }
            match backend.call_tool(tool_name, arguments).await {
                Ok(result) => {
                    let text = serde_json::to_string_pretty(&result)
                        .unwrap_or_else(|_| result.to_string());
                    Some(jsonrpc_ok(
                        req_id,
                        json!({
                            "content": [{ "type": "text", "text": text }],
                            "isError": false
                        }),
                    ))
                }
                Err(err) => Some(jsonrpc_ok(
                    req_id,
                    json!({
                        "content": [{ "type": "text", "text": err }],
                        "isError": true
                    }),
                )),
            }
        }
        "resources/list" => match backend.list_resources().await {
            Ok(list) => {
                let resources: Vec<Value> = list.iter().map(ResourceDescriptor::to_json).collect();
                Some(jsonrpc_ok(req_id, json!({ "resources": resources })))
            }
            Err(err) => Some(jsonrpc_error(req_id, -32603, &err)),
        },
        "resources/read" => {
            let Some(uri) = params.get("uri").and_then(Value::as_str) else {
                return Some(jsonrpc_error(
                    req_id,
                    -32602,
                    "Invalid params: missing resource 'uri'",
                ));
            };
            match backend.read_resource(uri).await {
                Ok(content) => Some(jsonrpc_ok(
                    req_id,
                    json!({ "contents": [content.to_json()] }),
                )),
                Err(err) => Some(jsonrpc_error(req_id, -32002, &err)),
            }
        }
        other => Some(jsonrpc_error(
            req_id,
            -32601,
            &format!("Method not found: {other}"),
        )),
    }
}

/// Runs the stdio JSON-RPC 2.0 MCP server loop over arbitrary async reader/writer streams.
pub async fn serve_stdio<R, W, B>(
    mut reader: R,
    mut writer: W,
    backend: Arc<B>,
    settings: McpSettings,
) -> io::Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
    B: McpBackend + ?Sized,
{
    let max_line = settings.mcp().max_line_bytes();
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let n = read_bounded_line(&mut reader, &mut buf, max_line).await?;
        if n == 0 {
            break;
        }
        if buf.len() > max_line {
            let resp = jsonrpc_error(
                Value::Null,
                -32600,
                "Invalid Request: JSON-RPC line exceeds maximum size",
            );
            write_json_line(&mut writer, &resp).await?;
            continue;
        }
        let line = match String::from_utf8(buf.clone()) {
            Ok(s) => s,
            Err(_) => {
                let resp = jsonrpc_error(Value::Null, -32700, "Parse error: invalid UTF-8");
                write_json_line(&mut writer, &resp).await?;
                continue;
            }
        };
        if let Some(resp) = handle_jsonrpc_message(&line, backend.as_ref(), &settings).await {
            write_json_line(&mut writer, &resp).await?;
        }
    }
    Ok(())
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> io::Result<usize> {
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if out.len() <= max_bytes {
                let copy_len = take.min(max_bytes.saturating_add(1).saturating_sub(out.len()));
                out.extend_from_slice(&available[..copy_len]);
            }
            reader.consume(take);
            total = total.saturating_add(take);
            return Ok(total);
        }
        let len = available.len();
        if out.len() <= max_bytes {
            let copy_len = len.min(max_bytes.saturating_add(1).saturating_sub(out.len()));
            out.extend_from_slice(&available[..copy_len]);
        }
        reader.consume(len);
        total = total.saturating_add(len);
    }
}

async fn write_json_line<W: AsyncWrite + Unpin>(writer: &mut W, value: &Value) -> io::Result<()> {
    let mut encoded = serde_json::to_string(value)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    encoded.push('\n');
    writer.write_all(encoded.as_bytes()).await?;
    writer.flush().await
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyBackend;

    impl McpBackend for DummyBackend {
        fn call_tool<'a>(
            &'a self,
            name: &'a str,
            arguments: Value,
        ) -> BoxFuture<'a, Result<Value, String>> {
            Box::pin(async move {
                Ok(json!({
                    "tool": name,
                    "args": arguments
                }))
            })
        }

        fn list_resources<'a>(&'a self) -> BoxFuture<'a, Result<Vec<ResourceDescriptor>, String>> {
            Box::pin(async move {
                Ok(vec![ResourceDescriptor {
                    uri: "ncmesh://identities".to_string(),
                    name: "identities".to_string(),
                    description: "All identities".to_string(),
                    mime_type: "application/json".to_string(),
                }])
            })
        }

        fn read_resource<'a>(
            &'a self,
            uri: &'a str,
        ) -> BoxFuture<'a, Result<ResourceContent, String>> {
            Box::pin(async move {
                if uri == "ncmesh://identities" {
                    Ok(ResourceContent {
                        uri: uri.to_string(),
                        mime_type: "application/json".to_string(),
                        text: r#"{"identities":[]}"#.to_string(),
                    })
                } else {
                    Err("unknown resource".to_string())
                }
            })
        }
    }

    #[tokio::test]
    async fn mcp_stdio_handles_initialize_ping_tools_and_resources() {
        let settings = McpSettings::default();
        let backend = Arc::new(DummyBackend);
        let input = concat!(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
            "\n",
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":4,"method":"resources/list"}"#,
            "\n",
            r#"{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"ncmesh://identities"}}"#,
            "\n"
        );
        let mut output = Vec::new();
        serve_stdio(
            tokio::io::BufReader::new(input.as_bytes()),
            &mut output,
            backend,
            settings,
        )
        .await
        .unwrap();

        let text = String::from_utf8(output).unwrap();
        let lines: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        // Notification produced zero response; 5 requests -> 5 responses.
        assert_eq!(lines.len(), 5);
        assert_eq!(lines[0]["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(lines[1]["id"], 2);
        assert!(lines[2]["result"]["tools"].as_array().unwrap().len() >= 20);
        assert_eq!(
            lines[3]["result"]["resources"][0]["uri"],
            "ncmesh://identities"
        );
        assert_eq!(
            lines[4]["result"]["contents"][0]["text"],
            r#"{"identities":[]}"#
        );
    }

    #[tokio::test]
    async fn validates_jsonrpc_version_and_returns_32002_on_missing_resource() {
        let settings = McpSettings::default();
        let backend = DummyBackend;

        // Missing jsonrpc version -> -32600
        let missing_ver =
            handle_jsonrpc_message(r#"{"id":1,"method":"ping"}"#, &backend, &settings)
                .await
                .unwrap();
        assert_eq!(missing_ver["id"], 1);
        assert_eq!(missing_ver["error"]["code"], -32600);

        // Wrong jsonrpc version -> -32600
        let wrong_ver = handle_jsonrpc_message(
            r#"{"jsonrpc":"1.0","id":2,"method":"ping"}"#,
            &backend,
            &settings,
        )
        .await
        .unwrap();
        assert_eq!(wrong_ver["id"], 2);
        assert_eq!(wrong_ver["error"]["code"], -32600);

        // Missing resource URI -> -32002
        let not_found = handle_jsonrpc_message(
            r#"{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"ncmesh://does-not-exist"}}"#,
            &backend,
            &settings,
        )
        .await
        .unwrap();
        assert_eq!(not_found["id"], 3);
        assert_eq!(not_found["error"]["code"], -32002);
    }
}
