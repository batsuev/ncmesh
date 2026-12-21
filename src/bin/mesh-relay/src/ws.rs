//! Real TLS 1.3 + RFC 6455 WebSocket termination for sharing `--tcp-listen`
//! (port 443) between native cover TCP clients and browser `wss://` clients.
//!
//! Any incoming `ClientHello` that does not carry the native cover tag is
//! replayed into `tokio-rustls` via [`PrefixedStream`]. Valid WebSocket upgrade
//! requests on the configured path carry `5..=1200` B relay datagrams as binary
//! messages; ordinary HTTPS requests receive `404 Not Found`.

use std::fmt;
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use ncmesh::UDP_CAP;
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio::io::{
    AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, BufWriter,
    ReadBuf, ReadHalf, WriteHalf,
};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::{TlsAcceptor, server::TlsStream};

use crate::settings;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MIN_RELAY_FRAME: usize = 5;

const OP_CONT: u8 = 0x0;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

/// PEM-encoded TLS certificate chain and private key enabling real TLS 1.3 +
/// WebSocket (`wss://`) multiplexing alongside native cover TCP on `--tcp-listen`.
#[derive(Clone)]
pub struct TlsConfig {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    /// HTTP request path accepted for WebSocket upgrade (default `"/"`).
    pub ws_path: String,
}

impl TlsConfig {
    pub fn from_files(cert_path: &Path, key_path: &Path, ws_path: String) -> Result<Self> {
        let cert_pem = std::fs::read(cert_path)
            .with_context(|| format!("failed to read TLS certificate {}", cert_path.display()))?;
        let key_pem = std::fs::read(key_path)
            .with_context(|| format!("failed to read TLS private key {}", key_path.display()))?;
        Ok(Self {
            cert_pem,
            key_pem,
            ws_path,
        })
    }

    pub fn validate(&self) -> Result<()> {
        if !self.ws_path.starts_with('/') || self.ws_path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            bail!("--ws-path must start with '/' and contain no whitespace or control characters");
        }
        if self.cert_pem.is_empty() || self.key_pem.is_empty() {
            bail!("TLS certificate and private key must be non-empty");
        }
        Ok(())
    }
}

impl fmt::Debug for TlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConfig")
            .field("cert_pem_len", &self.cert_pem.len())
            .field("key_pem", &"<redacted>")
            .field("ws_path", &self.ws_path)
            .finish()
    }
}

impl Drop for TlsConfig {
    fn drop(&mut self) {
        for b in &mut self.key_pem {
            // SAFETY: volatile write prevents dead-store elimination of key bytes.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
    }
}

/// Prepared real-TLS + WebSocket acceptor shared across TCP worker tasks.
#[derive(Clone)]
pub(crate) struct WsServer {
    acceptor: TlsAcceptor,
    ws_path: Arc<str>,
}

impl WsServer {
    pub(crate) fn new(cfg: &TlsConfig) -> Result<Self> {
        cfg.validate()?;
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cfg.cert_pem)
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("failed to parse PEM certificate chain")?;
        if certs.is_empty() {
            bail!("TLS certificate PEM contained no certificates");
        }
        let key = PrivateKeyDer::from_pem_slice(&cfg.key_pem)
            .context("failed to parse PEM private key")?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .context("failed to configure TLS protocol versions")?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("failed to configure TLS certificate and private key")?;
        // RFC 6455 WebSocket runs over HTTP/1.1.
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
            ws_path: Arc::from(cfg.ws_path.as_str()),
        })
    }
}

/// Replays already-read `ClientHello` bytes before reading from the underlying stream.
pub(crate) struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub(crate) fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            self.offset += n;
            if self.offset == self.prefix.len() {
                self.prefix.clear();
                self.prefix.shrink_to_fit();
                self.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub(crate) type WsReader = BufReader<ReadHalf<TlsStream<PrefixedStream<TcpStream>>>>;
pub(crate) type WsWriter = WriteHalf<TlsStream<PrefixedStream<TcpStream>>>;

/// Completes real TLS 1.3 and HTTP/1.1 WebSocket upgrade on a connection whose
/// initial `ClientHello` did not carry the native cover tag.
///
/// Returns `Ok(Some((reader, writer)))` for an upgraded WebSocket connection,
/// or `Ok(None)` after replying `404 Not Found` to an ordinary HTTPS request.
pub(crate) async fn accept_websocket(
    stream: TcpStream,
    client_hello_raw: Vec<u8>,
    server: &WsServer,
) -> io::Result<Option<(WsReader, WsWriter)>> {
    let tls = server
        .acceptor
        .accept(PrefixedStream::new(client_hello_raw, stream))
        .await?;
    let (read_half, mut write_half) = tokio::io::split(tls);
    let mut reader =
        BufReader::with_capacity(settings::WebSocket::max_http_header_bytes(), read_half);

    let Some(ws_key) = read_http_upgrade(&mut reader, &server.ws_path).await? else {
        let _ = write_half
            .write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        let _ = write_half.flush().await;
        let _ = write_half.shutdown().await;
        return Ok(None);
    };

    let accept = websocket_accept_key(&ws_key);
    let response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    write_half.write_all(response.as_bytes()).await?;
    write_half.flush().await?;
    Ok(Some((reader, write_half)))
}

async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    remaining: &mut usize,
    out: &mut String,
) -> io::Result<bool> {
    out.clear();
    let mut raw = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(false);
        }
        let newline = available.iter().position(|&b| b == b'\n');
        let take = newline.map_or(available.len(), |i| i + 1);
        if take > *remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP header block too large",
            ));
        }
        raw.extend_from_slice(&available[..take]);
        reader.consume(take);
        *remaining -= take;
        if newline.is_some() {
            break;
        }
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 HTTP header"))?;
    out.push_str(text.trim_end_matches(['\r', '\n']));
    Ok(true)
}

async fn read_http_upgrade<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    expected_path: &str,
) -> io::Result<Option<String>> {
    let mut remaining = settings::WebSocket::max_http_header_bytes();
    let mut line = String::new();
    if !read_bounded_line(reader, &mut remaining, &mut line).await? {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "EOF before HTTP request line",
        ));
    }
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed HTTP request line",
        ));
    };
    if !version.starts_with("HTTP/1.") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported HTTP version",
        ));
    }
    let is_get = method == "GET";
    let path_matches = target.split('?').next().unwrap_or(target) == expected_path;

    let mut has_upgrade = false;
    let mut has_connection_upgrade = false;
    let mut has_version_13 = false;
    let mut ws_key: Option<String> = None;

    loop {
        if !read_bounded_line(reader, &mut remaining, &mut line).await? {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF inside HTTP headers",
            ));
        }
        if line.is_empty() {
            break;
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed HTTP header",
            ));
        };
        let name = name.trim();
        let val = val.trim();
        if name.eq_ignore_ascii_case("upgrade") {
            has_upgrade = val
                .split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("websocket"));
        } else if name.eq_ignore_ascii_case("connection") {
            has_connection_upgrade = val
                .split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
        } else if name.eq_ignore_ascii_case("sec-websocket-version") {
            has_version_13 = val == "13";
        } else if name.eq_ignore_ascii_case("sec-websocket-key") {
            ws_key = Some(val.to_owned());
        }
    }

    if is_get
        && path_matches
        && has_upgrade
        && has_connection_upgrade
        && has_version_13
        && let Some(key) = ws_key
        && is_valid_ws_key(&key)
    {
        return Ok(Some(key));
    }
    Ok(None)
}

fn is_valid_ws_key(key: &str) -> bool {
    // 16 random bytes base64-encoded = 24 chars ending with "==".
    let bytes = key.as_bytes();
    bytes.len() == 24
        && bytes[22] == b'='
        && bytes[23] == b'='
        && bytes[..22]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/')
}

fn websocket_accept_key(key: &str) -> String {
    let mut input = Vec::with_capacity(key.len() + WS_GUID.len());
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let sum = digest(&SHA1_FOR_LEGACY_USE_ONLY, &input);
    base64_encode(sum.as_ref())
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Reads the next binary WebSocket message (`5..=1200` B) from a client,
/// answering Ping control frames via `pong_tx`.
pub(crate) async fn read_ws_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    buf: &mut [u8; UDP_CAP],
    pong_tx: &mpsc::Sender<Vec<u8>>,
) -> io::Result<Option<usize>> {
    let mut in_fragment = false;
    let mut fragments = 0usize;
    let mut total = 0usize;

    loop {
        let mut head = [0u8; 2];
        match reader.read_exact(&mut head).await {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof && !in_fragment => {
                return Ok(None);
            }
            Err(err) => return Err(err),
        }

        let fin = (head[0] & 0x80) != 0;
        let rsv = head[0] & 0x70;
        let opcode = head[0] & 0x0f;
        let masked = (head[1] & 0x80) != 0;
        let len_code = head[1] & 0x7f;

        if rsv != 0 || !masked {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid WebSocket frame flags",
            ));
        }

        let payload_len = match len_code {
            0..=125 => usize::from(len_code),
            126 => {
                let mut ext = [0u8; 2];
                reader.read_exact(&mut ext).await?;
                let n = usize::from(u16::from_be_bytes(ext));
                if n < 126 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "non-canonical WebSocket length",
                    ));
                }
                n
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "WebSocket frame exceeds relay MTU",
                ));
            }
        };

        let mut mask = [0u8; 4];
        reader.read_exact(&mut mask).await?;

        if opcode >= 0x8 {
            if !fin || payload_len > settings::WebSocket::max_control_payload() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid WebSocket control frame",
                ));
            }
            let mut ctrl = vec![0u8; payload_len];
            if payload_len > 0 {
                reader.read_exact(&mut ctrl).await?;
                for (i, b) in ctrl.iter_mut().enumerate() {
                    *b ^= mask[i & 3];
                }
            }
            match opcode {
                OP_CLOSE => return Ok(None),
                OP_PING => {
                    let _ = pong_tx.try_send(ctrl);
                }
                OP_PONG => {}
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unknown WebSocket control opcode",
                    ));
                }
            }
            continue;
        }

        match (opcode, in_fragment) {
            (OP_BINARY, false) => {
                in_fragment = !fin;
                fragments = 1;
                total = 0;
            }
            (OP_CONT, true) => {
                fragments += 1;
                if fragments > settings::WebSocket::max_fragments() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "too many WebSocket fragments",
                    ));
                }
                in_fragment = !fin;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected WebSocket data opcode",
                ));
            }
        }

        if total.saturating_add(payload_len) > UDP_CAP {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket message exceeds relay MTU",
            ));
        }
        if payload_len > 0 {
            let slice = &mut buf[total..total + payload_len];
            reader.read_exact(slice).await?;
            for (i, b) in slice.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
            total += payload_len;
        }

        if fin {
            if !(MIN_RELAY_FRAME..=UDP_CAP).contains(&total) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "WebSocket relay frame must be 5..=1200 bytes",
                ));
            }
            return Ok(Some(total));
        }
    }
}

pub(crate) async fn write_ws_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
) -> io::Result<()> {
    if payload.len() > UDP_CAP {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "WebSocket frame exceeds relay MTU",
        ));
    }
    let mut out = [0u8; 4 + UDP_CAP];
    out[0] = 0x80 | (opcode & 0x0f);
    let hdr_len = if payload.len() <= 125 {
        out[1] = payload.len() as u8;
        2
    } else {
        out[1] = 126;
        let len = (payload.len() as u16).to_be_bytes();
        out[2] = len[0];
        out[3] = len[1];
        4
    };
    out[hdr_len..hdr_len + payload.len()].copy_from_slice(payload);
    writer.write_all(&out[..hdr_len + payload.len()]).await
}

pub(crate) async fn write_ws_packets(
    writer: WsWriter,
    out_rx: &mut mpsc::Receiver<Box<[u8]>>,
    pong_rx: &mut mpsc::Receiver<Vec<u8>>,
    write_timeout: Duration,
) -> io::Result<()> {
    let mut writer = BufWriter::with_capacity(settings::WebSocket::write_buffer_bytes(), writer);
    loop {
        tokio::select! {
            biased;
            maybe_pong = pong_rx.recv() => {
                let Some(pong) = maybe_pong else { break };
                tokio::time::timeout(write_timeout, async {
                    write_ws_frame(&mut writer, OP_PONG, &pong).await?;
                    writer.flush().await
                })
                .await??;
            }
            maybe_pkt = out_rx.recv() => {
                let Some(first) = maybe_pkt else { break };
                tokio::time::timeout(write_timeout, async {
                    write_ws_frame(&mut writer, OP_BINARY, &first).await?;
                    for _ in 1..settings::WebSocket::write_batch() {
                        let Ok(more) = out_rx.try_recv() else { break };
                        write_ws_frame(&mut writer, OP_BINARY, &more).await?;
                    }
                    writer.flush().await
                })
                .await??;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_accept_key_vector() {
        // RFC 6455 Section 1.3 example vector.
        assert_eq!(
            websocket_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        assert!(is_valid_ws_key("dGhlIHNhbXBsZSBub25jZQ=="));
        assert!(!is_valid_ws_key("too-short"));
        assert!(!is_valid_ws_key("dGhlIHNhbXBsZSBub25jZQ!!"));
    }

    #[tokio::test]
    async fn ws_frame_reader_handles_fragmentation_ping_and_rejects_unmasked() {
        let (mut client, mut server) = tokio::io::duplex(8 * 1024);
        let (pong_tx, mut pong_rx) = mpsc::channel(4);

        let send_masked = |opcode: u8, fin: bool, payload: &[u8]| -> Vec<u8> {
            let mask = [0x37, 0xfa, 0x21, 0x3d];
            let mut out = Vec::new();
            out.push((if fin { 0x80 } else { 0 }) | opcode);
            if payload.len() <= 125 {
                out.push(0x80 | payload.len() as u8);
            } else {
                out.push(0x80 | 126);
                out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            }
            out.extend_from_slice(&mask);
            for (i, &b) in payload.iter().enumerate() {
                out.push(b ^ mask[i & 3]);
            }
            out
        };

        // Ping interleaved inside a 2-fragment binary message.
        client
            .write_all(&send_masked(OP_BINARY, false, b"hel"))
            .await
            .unwrap();
        client
            .write_all(&send_masked(OP_PING, true, b"hi"))
            .await
            .unwrap();
        client
            .write_all(&send_masked(OP_CONT, true, b"lo!"))
            .await
            .unwrap();
        client
            .write_all(&send_masked(OP_CLOSE, true, &[]))
            .await
            .unwrap();

        let mut buf = [0u8; UDP_CAP];
        let n = read_ws_frame(&mut server, &mut buf, &pong_tx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"hello!");
        assert_eq!(pong_rx.try_recv().unwrap(), b"hi");
        assert!(
            read_ws_frame(&mut server, &mut buf, &pong_tx)
                .await
                .unwrap()
                .is_none()
        );

        // Unmasked client frame is rejected per RFC 6455.
        let (mut client, mut server) = tokio::io::duplex(1024);
        client.write_all(&[0x82, 5, 1, 2, 3, 4, 5]).await.unwrap();
        assert!(
            read_ws_frame(&mut server, &mut buf, &pong_tx)
                .await
                .is_err()
        );

        // Excess zero-byte continuation fragments are rejected to prevent spin.
        let (mut client, mut server) = tokio::io::duplex(4096);
        client
            .write_all(&send_masked(OP_BINARY, false, &[]))
            .await
            .unwrap();
        for _ in 0..settings::WebSocket::max_fragments() {
            client
                .write_all(&send_masked(OP_CONT, false, &[]))
                .await
                .unwrap();
        }
        assert!(
            read_ws_frame(&mut server, &mut buf, &pong_tx)
                .await
                .is_err()
        );
    }
}
