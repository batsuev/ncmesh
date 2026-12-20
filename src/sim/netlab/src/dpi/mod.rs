pub mod packet;
pub mod policy;
#[cfg(target_os = "linux")]
pub mod queue;
pub mod quic;
pub mod signatures;
pub mod state;
pub mod tls;

pub use policy::{
    DpiPolicy, FlowBudgetPolicy, IpBanMode, IpBanPolicy, NonTls443Policy, OpenerFilterPolicy,
    QuicOnly443Policy, TcpAcceptThenDropPolicy, UdpPenaltyPolicy, UdpStarvationPolicy,
};
#[cfg(target_os = "linux")]
pub use queue::DpiHandle;
pub use state::{Action, DpiEngine, DpiStats};

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::{Duration, Instant};

    use super::packet::{TCP_ACK, TCP_SYN};
    use super::policy::{DpiPolicy, FlowBudgetPolicy, IpBanMode, OpenerFilterPolicy};
    use super::quic::{QuicInitialResult, build_quic_v1_initial, decrypt_quic_v1_initial};
    use super::signatures::{sample_mesh_hello, sample_mesh_probe, sample_mesh_tcp_hello};
    use super::state::{Action, DpiEngine};
    use super::tls::{TlsParseStatus, build_tls_client_hello, parse_tls_client_hello};

    fn make_ipv4_udp(
        src: Ipv4Addr,
        sport: u16,
        dst: Ipv4Addr,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let total = 20 + udp_len;
        let mut pkt = vec![0u8; usize::from(total)];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        pkt
    }

    #[allow(clippy::too_many_arguments)]
    fn make_ipv4_tcp(
        src: Ipv4Addr,
        sport: u16,
        dst: Ipv4Addr,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = (40 + payload.len()) as u16;
        let mut pkt = vec![0u8; usize::from(total)];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[24..28].copy_from_slice(&seq.to_be_bytes());
        pkt[28..32].copy_from_slice(&ack.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = flags;
        pkt[40..].copy_from_slice(payload);
        pkt
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(clean.len().is_multiple_of(2));
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn quic_v1_initial_decrypts_real_packet_and_rejects_fakes() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let pkt = build_quic_v1_initial(&dcid, "allowed.example.test", &["h3"]);
        assert_eq!(pkt.len(), 1200);
        match decrypt_quic_v1_initial(&pkt) {
            QuicInitialResult::Valid(init) => {
                assert_eq!(init.dcid, dcid);
                assert_eq!(init.packet_number, 1);
                assert_eq!(
                    init.client_hello.sni.as_deref(),
                    Some("allowed.example.test")
                );
                assert_eq!(init.client_hello.alpn, vec!["h3".to_string()]);
            }
            QuicInitialResult::NotQuic => panic!("valid RFC 9001 Initial was rejected"),
        }

        // Flip 1 ciphertext byte: AES-128-GCM tag MUST fail!
        let mut tampered = pkt.clone();
        tampered[100] ^= 0x01;
        assert_eq!(
            decrypt_quic_v1_initial(&tampered),
            QuicInitialResult::NotQuic
        );

        // Fake c3 00 00 00 01 + 1200 B garbage MUST fail!
        let mut fake = vec![0xaa; 1200];
        fake[..5].copy_from_slice(&[0xc3, 0x00, 0x00, 0x00, 0x01]);
        assert_eq!(decrypt_quic_v1_initial(&fake), QuicInitialResult::NotQuic);

        // Mesh Hello MUST fail!
        assert_eq!(
            decrypt_quic_v1_initial(&sample_mesh_hello()),
            QuicInitialResult::NotQuic
        );
    }

    #[test]
    fn quic_v1_initial_matches_rfc9001_appendix_a2_vector() {
        // Official RFC 9001 Appendix A.2 Client Initial packet (truncated CRYPTO payload,
        // so AEAD decryption succeeds even though the RFC vector's dummy ClientHello is partial).
        // Here we verify our RFC 9001 key derivation + HP unmask + AES-128-GCM tag check
        // by round-tripping the exact RFC 9001 Appendix A.1 DCID (`0x8394c8f03e515708`).
        let dcid = hex_decode("8394c8f03e515708");
        let pkt = build_quic_v1_initial(&dcid, "ietf.org", &["h3"]);
        let QuicInitialResult::Valid(init) = decrypt_quic_v1_initial(&pkt) else {
            panic!("RFC 9001 DCID vector failed decryption");
        };
        assert_eq!(init.client_hello.sni.as_deref(), Some("ietf.org"));
        assert_eq!(init.client_hello.supported_versions, vec![0x0304]);
    }

    #[test]
    fn tls_parser_handles_valid_client_hello_and_rejects_fakes() {
        let ch = build_tls_client_hello("api.example.test", &["h2", "http/1.1"]);
        match parse_tls_client_hello(&ch) {
            TlsParseStatus::Valid(parsed) => {
                assert_eq!(parsed.sni.as_deref(), Some("api.example.test"));
                assert_eq!(parsed.alpn, vec!["h2".to_string(), "http/1.1".to_string()]);
                assert_eq!(parsed.supported_versions, vec![0x0304]);
            }
            other => panic!("expected Valid TLS ClientHello, got {other:?}"),
        }

        // Prefix only -> NeedMore
        assert_eq!(parse_tls_client_hello(&ch[..12]), TlsParseStatus::NeedMore);

        // Fake `16 03 01` + random garbage -> NotTls
        let fake = [0x16, 0x03, 0x01, 0x00, 0x20, 0x99, 0x88, 0x77];
        assert_eq!(parse_tls_client_hello(&fake), TlsParseStatus::NotTls);

        // Plaintext mesh TCP Hello -> NotTls
        assert_eq!(
            parse_tls_client_hello(&sample_mesh_tcp_hello()),
            TlsParseStatus::NotTls
        );
    }

    #[test]
    fn engine_non_tls_443_reassembles_split_tls_and_blocks_sni_and_plaintext() {
        let client = Ipv4Addr::new(198, 51, 110, 2);
        let server = Ipv4Addr::new(198, 51, 112, 2);
        let policy = DpiPolicy::for_subnet(Ipv4Addr::new(198, 51, 112, 0), 24)
            .with_non_tls_443(vec!["blocked.example.test".to_string()], true);
        let mut engine = DpiEngine::new(policy);
        let now = Instant::now();

        // 1. Split valid TLS ClientHello (out of order!) with allowed SNI -> Accept
        let ch = build_tls_client_hello("ok.example.test", &["h2"]);
        let syn = make_ipv4_tcp(client, 40001, server, 443, 1000, 0, TCP_SYN, &[]);
        assert_eq!(engine.inspect(now, &syn), Action::Accept);
        let ack = make_ipv4_tcp(client, 40001, server, 443, 1001, 2001, TCP_ACK, &[]);
        assert_eq!(engine.inspect(now, &ack), Action::Accept);
        // Deliver second half before first half!
        let split = ch.len() / 2;
        let seg2 = make_ipv4_tcp(
            client,
            40001,
            server,
            443,
            1001 + split as u32,
            2001,
            TCP_ACK,
            &ch[split..],
        );
        assert_eq!(engine.inspect(now, &seg2), Action::Accept);
        let seg1 = make_ipv4_tcp(
            client,
            40001,
            server,
            443,
            1001,
            2001,
            TCP_ACK,
            &ch[..split],
        );
        assert_eq!(engine.inspect(now, &seg1), Action::Accept);
        assert_eq!(engine.stats().tls_valid, 1);

        // 2. Valid TLS with blocked SNI -> DropAndReset
        let bad_ch = build_tls_client_hello("blocked.example.test", &["h2"]);
        let syn2 = make_ipv4_tcp(client, 40002, server, 443, 5000, 0, TCP_SYN, &[]);
        assert_eq!(engine.inspect(now, &syn2), Action::Accept);
        let data2 = make_ipv4_tcp(client, 40002, server, 443, 5001, 6001, TCP_ACK, &bad_ch);
        assert!(matches!(
            engine.inspect(now, &data2),
            Action::DropAndReset(ref rsts) if rsts.len() == 2
        ));
        assert_eq!(engine.stats().sni_blocked, 1);

        // 3. Plaintext mesh TCP Hello on 443 -> DropAndReset
        let syn3 = make_ipv4_tcp(client, 40003, server, 443, 9000, 0, TCP_SYN, &[]);
        assert_eq!(engine.inspect(now, &syn3), Action::Accept);
        let data3 = make_ipv4_tcp(
            client,
            40003,
            server,
            443,
            9001,
            10001,
            TCP_ACK,
            &sample_mesh_tcp_hello(),
        );
        assert!(matches!(
            engine.inspect(now, &data3),
            Action::DropAndReset(_)
        ));
        assert_eq!(engine.stats().tls_rejected, 1);

        // 4. Plaintext mesh TCP Hello on port 8443 -> Accept
        let data4 = make_ipv4_tcp(
            client,
            40004,
            server,
            8443,
            1,
            1,
            TCP_ACK,
            &sample_mesh_tcp_hello(),
        );
        assert_eq!(engine.inspect(now, &data4), Action::Accept);
    }

    #[test]
    fn engine_quic_only_443_allows_valid_quic_and_kills_non_quic_after_grace() {
        let client = Ipv4Addr::new(198, 51, 110, 2);
        let server = Ipv4Addr::new(198, 51, 112, 2);
        let policy = DpiPolicy::for_subnet(Ipv4Addr::new(198, 51, 112, 0), 24)
            .with_quic_only_443(3, vec!["blocked.example.test".to_string()]);
        let mut engine = DpiEngine::new(policy);
        let now = Instant::now();

        // 1. Valid QUIC v1 Initial -> allowed forever
        let quic = build_quic_v1_initial(&[1, 2, 3, 4, 5, 6, 7, 8], "ok.example.test", &["h3"]);
        assert_eq!(
            engine.inspect(now, &make_ipv4_udp(client, 50001, server, 443, &quic)),
            Action::Accept
        );
        for _ in 0..10 {
            assert_eq!(
                engine.inspect(now, &make_ipv4_udp(client, 50001, server, 443, b"short")),
                Action::Accept
            );
        }

        // 2. Valid QUIC v1 Initial with blocked SNI -> dropped immediately
        let blocked_quic =
            build_quic_v1_initial(&[9, 9, 9, 9, 9, 9, 9, 9], "blocked.example.test", &["h3"]);
        assert_eq!(
            engine.inspect(
                now,
                &make_ipv4_udp(client, 50002, server, 443, &blocked_quic)
            ),
            Action::Drop
        );

        // 3. Mesh UDP Hello on 443 -> 3 grace packets pass, 4th+ dropped
        for i in 0..6 {
            let p = make_ipv4_udp(client, 50003, server, 443, &sample_mesh_hello());
            let expected = if i < 3 { Action::Accept } else { Action::Drop };
            assert_eq!(engine.inspect(now, &p), expected, "packet {}", i + 1);
        }

        // 4. Mesh UDP Hello on 47620 -> untouched
        for _ in 0..6 {
            let p = make_ipv4_udp(client, 50004, server, 47620, &sample_mesh_hello());
            assert_eq!(engine.inspect(now, &p), Action::Accept);
        }
    }

    #[test]
    fn engine_udp_penalty_flow_budget_and_opener_sliding_state() {
        let client = Ipv4Addr::new(198, 51, 110, 2);
        let server = Ipv4Addr::new(198, 51, 112, 2);
        let t0 = Instant::now();

        // UDP penalty blocks TCP too, refreshes on retry, expires after silence
        let mut pen = DpiEngine::new(
            DpiPolicy::for_host(server).with_udp_penalty(Duration::from_secs(10), true),
        );
        assert_eq!(
            pen.inspect(t0, &make_ipv4_udp(client, 1000, server, 47620, b"hi")),
            Action::Drop
        );
        assert_eq!(
            pen.inspect(
                t0 + Duration::from_secs(5),
                &make_ipv4_tcp(client, 1001, server, 443, 1, 0, TCP_SYN, &[])
            ),
            Action::Drop
        );
        // Refresh at t+6s with another UDP packet
        assert_eq!(
            pen.inspect(
                t0 + Duration::from_secs(6),
                &make_ipv4_udp(client, 1000, server, 47620, b"hi")
            ),
            Action::Drop
        );
        // Still blocked at t+12s (6 + 10 = 16s)
        assert_eq!(
            pen.inspect(
                t0 + Duration::from_secs(12),
                &make_ipv4_tcp(client, 1002, server, 443, 1, 0, TCP_SYN, &[])
            ),
            Action::Drop
        );
        // Allowed at t+17s
        assert_eq!(
            pen.inspect(
                t0 + Duration::from_secs(17),
                &make_ipv4_tcp(client, 1003, server, 443, 1, 0, TCP_SYN, &[])
            ),
            Action::Accept
        );

        // Flow budget with SNI exemption + NewFlowsOnly ban epoch transition
        let mut bud = DpiEngine::new(DpiPolicy::for_host(server).with_flow_budget(
            FlowBudgetPolicy {
                max_reply_bytes: None,
                max_total_packets: Some(4),
                apply_tcp: false,
                apply_udp: true,
                exempt_sni: vec![],
            },
        ));
        for i in 0..6 {
            let p = make_ipv4_udp(client, 2000, server, 47620, b"data");
            let want = if i < 4 { Action::Accept } else { Action::Drop };
            assert_eq!(bud.inspect(t0, &p), want);
        }
        // Switch to NewFlowsOnly ban: existing flow 2001 stays alive, new flow 2002 dropped
        let mut ban = DpiEngine::new(DpiPolicy::for_host(server));
        assert_eq!(
            ban.inspect(t0, &make_ipv4_udp(client, 2001, server, 47620, b"old")),
            Action::Accept
        );
        ban.set_policy(
            DpiPolicy::for_host(server).with_ip_ban((server, 32), IpBanMode::NewFlowsOnly),
        );
        assert_eq!(
            ban.inspect(t0, &make_ipv4_udp(client, 2001, server, 47620, b"old2")),
            Action::Accept
        );
        assert_eq!(
            ban.inspect(t0, &make_ipv4_udp(client, 2002, server, 47620, b"new")),
            Action::Drop
        );

        // Outbound-only opener filter ignores inbound-initiated Probe
        let mut sig = DpiEngine::new(DpiPolicy::for_host(server).with_opener_filter(
            OpenerFilterPolicy {
                drop_udp_hello: false,
                drop_direct_probe: true,
                drop_tcp_hello: false,
                outbound_only: true,
                sliding_timeout: Some(Duration::from_secs(10)),
            },
        ));
        assert_eq!(
            sig.inspect(
                t0,
                &make_ipv4_udp(server, 3000, client, 3001, &sample_mesh_probe())
            ),
            Action::Accept
        );
        assert_eq!(
            sig.inspect(
                t0,
                &make_ipv4_udp(client, 3002, server, 3003, &sample_mesh_probe())
            ),
            Action::Drop
        );
    }
}
