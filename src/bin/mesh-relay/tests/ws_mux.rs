use std::sync::Arc;
use std::time::Duration;

use mesh_relay::{RelayConfig, RelayServer, TlsConfig};
use ncmesh::cover;
use ncmesh::{
    NodeId, RELAY_BIND_SIZE, RELAY_HELLO_SIZE, RelayPeers, UDP_CAP, random_bytes,
    relay_bind_encode, relay_challenge_check, relay_forward_unwrap, relay_forward_wrap,
    relay_hello_encode, relay_peers_decode,
};
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, ServerName, pem::PemObject};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio_rustls::TlsConnector;

fn der_to_pem(label: &str, der: &[u8]) -> Vec<u8> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    for chunk in der.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let t = (b0 << 16) | (b1 << 8) | b2;
        b64.push(TABLE[((t >> 18) & 0x3f) as usize] as char);
        b64.push(TABLE[((t >> 12) & 0x3f) as usize] as char);
        b64.push(if chunk.len() > 1 {
            TABLE[((t >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        b64.push(if chunk.len() > 2 {
            TABLE[(t & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out.into_bytes()
}

fn generate_test_tls(ws_path: &str) -> (TlsConfig, Arc<ClientConfig>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap();
    let cert_pem = der_to_pem("CERTIFICATE", cert.cert.der());
    let key_pem = der_to_pem("PRIVATE KEY", &cert.signing_key.serialize_der());

    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(&cert_pem) {
        roots.add(c.unwrap()).unwrap();
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut client_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    (
        TlsConfig {
            cert_pem,
            key_pem,
            ws_path: ws_path.to_owned(),
        },
        Arc::new(client_cfg),
    )
}

async fn write_client_ws_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
) {
    let mask = [0x12, 0x34, 0x56, 0x78];
    let mut out = Vec::with_capacity(8 + payload.len());
    out.push(0x80 | opcode);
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
    writer.write_all(&out).await.unwrap();
    writer.flush().await.unwrap();
}

async fn read_server_ws_frame<R: AsyncReadExt + Unpin>(reader: &mut R) -> (u8, Vec<u8>) {
    let mut head = [0u8; 2];
    reader.read_exact(&mut head).await.unwrap();
    assert_eq!(head[0] & 0x80, 0x80, "expected FIN=1");
    assert_eq!(head[1] & 0x80, 0, "server frames must be unmasked");
    let opcode = head[0] & 0x0f;
    let len = match head[1] & 0x7f {
        n @ 0..=125 => usize::from(n),
        126 => {
            let mut ext = [0u8; 2];
            reader.read_exact(&mut ext).await.unwrap();
            usize::from(u16::from_be_bytes(ext))
        }
        other => panic!("unexpected server WS len code {other}"),
    };
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await.unwrap();
    (opcode, payload)
}

async fn read_http_response<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> Vec<String> {
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.unwrap();
        assert!(n > 0, "unexpected EOF in HTTP response");
        let trimmed = line.trim_end_matches(['\r', '\n']).to_owned();
        if trimmed.is_empty() {
            break;
        }
        lines.push(trimmed);
    }
    lines
}

async fn bind_over_cover_tcp(
    stream: &mut TcpStream,
    self_id: &NodeId,
    peer_id: &NodeId,
) -> RelayPeers {
    let mut nonce = [0u8; 16];
    random_bytes(&mut nonce).unwrap();
    let mut hello = [0u8; RELAY_HELLO_SIZE];
    relay_hello_encode(self_id, &nonce, &mut hello);
    cover::write_tls_frame(stream, &hello).await.unwrap();

    let mut rx = [0u8; UDP_CAP];
    let clen = tokio::time::timeout(
        Duration::from_secs(2),
        cover::read_tls_frame(stream, &mut rx),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    relay_challenge_check(&rx[..clen], self_id, &nonce).unwrap();

    let mut bind = [0u8; RELAY_BIND_SIZE];
    relay_bind_encode(&rx[..clen], self_id, &nonce, peer_id, &mut bind).unwrap();
    cover::write_tls_frame(stream, &bind).await.unwrap();

    let plen = tokio::time::timeout(
        Duration::from_secs(2),
        cover::read_tls_frame(stream, &mut rx),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    relay_peers_decode(&rx[..plen], &nonce).unwrap()
}

async fn bind_over_wss<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    self_id: &NodeId,
    peer_id: &NodeId,
) -> RelayPeers {
    let mut nonce = [0u8; 16];
    random_bytes(&mut nonce).unwrap();
    let mut hello = [0u8; RELAY_HELLO_SIZE];
    relay_hello_encode(self_id, &nonce, &mut hello);
    write_client_ws_frame(stream, 0x2, &hello).await;

    let (op, challenge) =
        tokio::time::timeout(Duration::from_secs(2), read_server_ws_frame(stream))
            .await
            .unwrap();
    assert_eq!(op, 0x2);
    relay_challenge_check(&challenge, self_id, &nonce).unwrap();

    let mut bind = [0u8; RELAY_BIND_SIZE];
    relay_bind_encode(&challenge, self_id, &nonce, peer_id, &mut bind).unwrap();
    write_client_ws_frame(stream, 0x2, &bind).await;

    let (op, peers_raw) =
        tokio::time::timeout(Duration::from_secs(2), read_server_ws_frame(stream))
            .await
            .unwrap();
    assert_eq!(op, 0x2);
    relay_peers_decode(&peers_raw, &nonce).unwrap()
}

#[tokio::test]
async fn single_tcp_port_serves_native_cover_wss_and_https_probe() {
    let (tls_cfg, tls_client_cfg) = generate_test_tls("/ws");
    let server = RelayServer::bind(RelayConfig {
        listen_addrs: Vec::new(),
        tcp_listen_addrs: vec!["127.0.0.1:0".parse().unwrap()],
        webrtc_listen_addrs: Vec::new(),
        stats_interval: Duration::ZERO,
        tls: Some(tls_cfg),
        ..RelayConfig::default()
    })
    .await
    .unwrap();
    let addr = server.tcp_local_addrs()[0];
    let stats = server.stats();
    let (stop_tx, stop_rx) = oneshot::channel();
    let task = tokio::spawn(server.run(async move {
        let _ = stop_rx.await;
    }));

    let id_native = NodeId([0x11; 48]);
    let id_wss = NodeId([0x22; 48]);

    // 1. Native cover TCP client connects on the shared port.
    let mut native = cover::connect(addr, cover::server_name()).await.unwrap();
    let _ = bind_over_cover_tcp(&mut native, &id_native, &id_wss).await;

    // 2. Real TLS 1.3 + WebSocket (`wss://`) client connects on the SAME port.
    let connector = TlsConnector::from(Arc::clone(&tls_client_cfg));
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let mut wss = BufReader::new(tls);
    wss.get_mut()
        .write_all(
            b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
    wss.get_mut().flush().await.unwrap();
    let headers = read_http_response(&mut wss).await;
    assert_eq!(headers[0], "HTTP/1.1 101 Switching Protocols");
    assert!(
        headers
            .iter()
            .any(|h| h == "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
    );

    // WebSocket Ping/Pong works alongside relay frames.
    write_client_ws_frame(wss.get_mut(), 0x9, b"ping-1").await;
    let (op, pong) = tokio::time::timeout(Duration::from_secs(2), read_server_ws_frame(&mut wss))
        .await
        .unwrap();
    assert_eq!(op, 0xA);
    assert_eq!(pong, b"ping-1");

    // WebSocket client binds and discovers the native cover client on the same port.
    let peers_for_wss = bind_over_wss(&mut wss, &id_wss, &id_native).await;
    let peers_for_native = bind_over_cover_tcp(&mut native, &id_native, &id_wss).await;
    assert_eq!(peers_for_wss.candidates.len(), 1);
    assert_eq!(peers_for_native.candidates.len(), 1);
    let cid_native = peers_for_wss.candidates[0].circuit_id;
    let cid_wss = peers_for_native.candidates[0].circuit_id;

    // Bidirectional FORWARD between native cover TCP and wss:// on port 443!
    let mut probe_a = [0u8; ncmesh::ENROLL_HELLO_SIZE];
    ncmesh::enroll_probe_encode(&[0xaa; 16], &id_wss, &id_native, &mut probe_a);
    let mut fwd = [0u8; UDP_CAP];
    let flen = relay_forward_wrap(&cid_native, &probe_a, &mut fwd).unwrap();
    write_client_ws_frame(wss.get_mut(), 0x2, &fwd[..flen]).await;

    let mut rx = [0u8; UDP_CAP];
    let n = tokio::time::timeout(
        Duration::from_secs(2),
        cover::read_tls_frame(&mut native, &mut rx),
    )
    .await
    .unwrap()
    .unwrap()
    .unwrap();
    let (from_cid, inner) = relay_forward_unwrap(&rx[..n]).unwrap();
    assert_eq!(from_cid, cid_wss);
    assert_eq!(inner, &probe_a[..]);

    let mut probe_b = [0u8; ncmesh::ENROLL_HELLO_SIZE];
    ncmesh::enroll_probe_encode(&[0xbb; 16], &id_native, &id_wss, &mut probe_b);
    let flen2 = relay_forward_wrap(&cid_wss, &probe_b, &mut fwd).unwrap();
    cover::write_tls_frame(&mut native, &fwd[..flen2])
        .await
        .unwrap();

    let (op, back) = tokio::time::timeout(Duration::from_secs(2), read_server_ws_frame(&mut wss))
        .await
        .unwrap();
    assert_eq!(op, 0x2);
    let (from_cid2, inner2) = relay_forward_unwrap(&back).unwrap();
    assert_eq!(from_cid2, cid_native);
    assert_eq!(inner2, &probe_b[..]);

    // 3. Federation packets sent over WebSocket are rejected.
    let rejected_before = stats.snapshot().rejected;
    write_client_ws_frame(wss.get_mut(), 0x2, b"NMRF\x01federation-payload").await;
    // Send a Ping after it to synchronize processing order.
    write_client_ws_frame(wss.get_mut(), 0x9, b"sync").await;
    let (op, pong) = tokio::time::timeout(Duration::from_secs(2), read_server_ws_frame(&mut wss))
        .await
        .unwrap();
    assert_eq!(op, 0xA);
    assert_eq!(pong, b"sync");
    assert!(
        stats.snapshot().rejected > rejected_before,
        "federation packet over WebSocket must be rejected"
    );

    // 4. Plain HTTPS probe (non-WebSocket GET) receives clean 404 over real TLS.
    let tcp_probe = TcpStream::connect(addr).await.unwrap();
    let tls_probe = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp_probe)
        .await
        .unwrap();
    let mut probe = BufReader::new(tls_probe);
    probe
        .get_mut()
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    probe.get_mut().flush().await.unwrap();
    let resp = read_http_response(&mut probe).await;
    assert_eq!(resp[0], "HTTP/1.1 404 Not Found");

    // 5. WebSocket upgrade on the wrong path also gets 404.
    let tcp_wrong = TcpStream::connect(addr).await.unwrap();
    let tls_wrong = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp_wrong)
        .await
        .unwrap();
    let mut wrong = BufReader::new(tls_wrong);
    wrong
        .get_mut()
        .write_all(
            b"GET /wrong HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await
        .unwrap();
    wrong.get_mut().flush().await.unwrap();
    let resp = read_http_response(&mut wrong).await;
    assert_eq!(resp[0], "HTTP/1.1 404 Not Found");

    // 6. Text opcode carrying a valid RELAY_HELLO, undersized (4 B), and oversized
    //    (UDP_CAP + 1 = 1201 B) binary frames are rejected and close cleanly without replying.
    let mut text_hello = [0u8; RELAY_HELLO_SIZE];
    let mut text_nonce = [0u8; 16];
    random_bytes(&mut text_nonce).unwrap();
    relay_hello_encode(&NodeId([0x33; 48]), &text_nonce, &mut text_hello);
    let oversized = vec![0u8; UDP_CAP + 1];
    for (label, opcode, payload) in [
        ("text HELLO", 0x1_u8, text_hello.as_slice()),
        ("undersized 4 B binary", 0x2_u8, &[1, 2, 3, 4][..]),
        ("oversized UDP_CAP+1 binary", 0x2_u8, oversized.as_slice()),
    ] {
        let tcp_bad = TcpStream::connect(addr).await.unwrap();
        let tls_bad = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp_bad)
            .await
            .unwrap();
        let mut bad = BufReader::new(tls_bad);
        bad.get_mut()
            .write_all(
                b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            )
            .await
            .unwrap();
        bad.get_mut().flush().await.unwrap();
        let resp = read_http_response(&mut bad).await;
        assert_eq!(resp[0], "HTTP/1.1 101 Switching Protocols", "{label}");

        write_client_ws_frame(bad.get_mut(), opcode, payload).await;
        let mut sink = [0u8; 64];
        let closed = tokio::time::timeout(Duration::from_secs(2), bad.read(&mut sink))
            .await
            .expect("relay did not close bad WebSocket client");
        match closed {
            Ok(0) | Err(_) => {}
            Ok(n) => panic!("{label}: expected EOF/error, got {n} bytes from relay"),
        }
    }

    drop(native);
    drop(wss);
    tokio::time::timeout(Duration::from_secs(2), async {
        while stats.snapshot().active_tcp_conns != 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("relay did not release active TCP/WSS connections after close");
    let _ = stop_tx.send(());
    task.await.unwrap().unwrap();
}
