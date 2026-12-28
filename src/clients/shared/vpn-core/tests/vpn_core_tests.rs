use std::ffi::{CStr, CString, c_void};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ncmesh::{MeshAddress, NodeId, SigningSeed};
use ncmesh_vpn_core::ffi::*;
use ncmesh_vpn_core::{
    AddressSpacePlan, AntiSpoofVerdict, IdentityKind, IdentityRegistry, IpVersion, Ipv4Cidr,
    Ipv6Cidr, KeyringError, LocalIdentity, MultiIdentityHub, OutboundRoute, PacketError, Router,
    SplitDnsOutcome, UriPreview, VpnConfig, VpnEngine, VpnError, VpnSettings,
    build_ipv4_udp_packet, build_ipv6_udp_packet, deterministic_cgnat_ipv4, export_identity_backup,
    is_valid_exit_ip, maybe_answer_mesh_dns, parse_ip_packet, redact_uri,
    validate_dns_binding_label, validate_inbound_destination, validate_inbound_source,
};
use tempfile::tempdir;

fn build_dns_query(txid: u16, fqdn: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1 standard query
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    for label in fqdn.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // IN
    out
}

#[test]
fn settings_expose_centralized_defaults_and_overrides() {
    let s = VpnSettings::default();
    assert_eq!(s.tunnel().mtu(), 1280);
    assert_eq!(s.tunnel().default_listen_addr(), "[::]:0");
    assert_eq!(s.tunnel().default_udp_relay_port(), 443);
    assert_eq!(s.tunnel().default_tcp_relay_port(), 443);
    assert_eq!(s.tunnel().overlay_ipv6_prefix(), "fd00::/16");
    assert_eq!(s.tunnel().cgnat_ipv4_prefix(), "100.64.0.0/10");
    assert_eq!(s.tunnel().ipv6_overlay_candidates()[0], "fd00::/16");
    assert!(s.tunnel().ipv6_overlay_candidates().contains(&"fd6e::/16"));
    assert_eq!(s.tunnel().ipv4_overlay_candidates()[0], "100.64.0.0/10");
    assert!(
        s.tunnel()
            .ipv4_overlay_candidates()
            .contains(&"198.18.0.0/15")
    );
    assert_eq!(s.dns().port(), 53);
    assert_eq!(s.dns().ttl_secs(), 60);
    assert_eq!(s.limits().max_peers(), 128);
    assert_eq!(s.limits().max_dynamic_tcp_trunks(), 16);
    assert_eq!(s.limits().max_in_flight_queries(), 4096);
    assert_eq!(s.limits().per_peer_udp_relay_cap(), 4);
    assert_eq!(s.limits().per_peer_tcp_relay_cap(), 2);
    assert_eq!(s.limits().max_dns_concurrent_lookups(), 8);
    assert_eq!(s.limits().max_relay_resolved_ips(), 16);
    assert_eq!(s.timers().dns_refresh_interval(), Duration::from_secs(60));
    assert_eq!(s.timers().dns_lookup_timeout(), Duration::from_secs(2));
    assert_eq!(s.timers().relay_probe_timeout(), Duration::from_secs(2));
    assert_eq!(s.persistence().state_filename(), "vpn_desktop_state.tsv");
    assert_eq!(s.persistence().file_mode(), 0o600);
    assert_eq!(s.queues().rtt_sample_window_len(), 64);

    let custom = s
        .with_tx_queue_capacity(8)
        .with_rx_queue_capacity(16)
        .with_max_peers(4)
        .with_rtt_sample_window_len(12)
        .with_dns_refresh_interval(Duration::from_secs(15))
        .with_dns_lookup_timeout(Duration::from_millis(500))
        .with_relay_probe_timeout(Duration::from_millis(400));
    assert_eq!(custom.queues().tx_capacity(), 8);
    assert_eq!(custom.queues().rx_capacity(), 16);
    assert_eq!(custom.queues().rtt_sample_window_len(), 12);
    assert_eq!(custom.limits().max_peers(), 4);
    assert_eq!(custom.timers().dns_refresh_interval_secs(), 15);
    assert_eq!(
        custom.timers().dns_lookup_timeout(),
        Duration::from_millis(500)
    );
    assert_eq!(
        custom.timers().relay_probe_timeout(),
        Duration::from_millis(400)
    );
}

#[test]
fn packet_parser_validates_ipv6_and_ipv4_bounds() {
    let settings = VpnSettings::default();

    assert_eq!(parse_ip_packet(&[], &settings), Err(PacketError::Empty));
    assert_eq!(
        parse_ip_packet(
            &vec![0x60; settings.tunnel().max_ip_packet_len() + 1],
            &settings
        ),
        Err(PacketError::TooLarge)
    );
    assert_eq!(
        parse_ip_packet(&[0x50; 40], &settings),
        Err(PacketError::UnsupportedVersion(5))
    );

    // Valid IPv6 UDP packet
    let src6: Ipv6Addr = "fd00:1111::1".parse().unwrap();
    let dst6: Ipv6Addr = "fd00:2222::2".parse().unwrap();
    let pkt6 = build_ipv6_udp_packet(src6, dst6, 12345, 53, b"abc");
    let parsed6 = parse_ip_packet(&pkt6, &settings).unwrap();
    assert_eq!(parsed6.version, IpVersion::V6);
    assert_eq!(parsed6.src_ip, IpAddr::V6(src6));
    assert_eq!(parsed6.dst_ip, IpAddr::V6(dst6));
    assert_eq!(parsed6.protocol, 17);
    assert_eq!(parsed6.payload_offset, 40);
    assert_eq!(parsed6.total_len, pkt6.len());

    // Truncated IPv6 packet fails
    assert_eq!(
        parse_ip_packet(&pkt6[..pkt6.len() - 1], &settings),
        Err(PacketError::LengthMismatch)
    );
    assert_eq!(
        parse_ip_packet(&pkt6[..20], &settings),
        Err(PacketError::TruncatedHeader)
    );

    // Valid IPv4 UDP packet
    let src4 = Ipv4Addr::new(100, 64, 1, 2);
    let dst4 = Ipv4Addr::new(100, 64, 2, 3);
    let pkt4 = build_ipv4_udp_packet(src4, dst4, 4000, 53, b"xyz");
    let parsed4 = parse_ip_packet(&pkt4, &settings).unwrap();
    assert_eq!(parsed4.version, IpVersion::V4);
    assert_eq!(parsed4.src_ip, IpAddr::V4(src4));
    assert_eq!(parsed4.dst_ip, IpAddr::V4(dst4));
    assert_eq!(parsed4.payload_offset, 20);
    assert_eq!(parsed4.total_len, pkt4.len());

    // Invalid IHL < 5
    let mut bad_ihl = pkt4.clone();
    bad_ihl[0] = 0x43;
    assert_eq!(
        parse_ip_packet(&bad_ihl, &settings),
        Err(PacketError::InvalidHeaderLength)
    );

    // Declared total_len > buffer length
    let mut bad_len = pkt4.clone();
    bad_len[2] = 0x0f;
    bad_len[3] = 0xff;
    assert_eq!(
        parse_ip_packet(&bad_len, &settings),
        Err(PacketError::LengthMismatch)
    );
}

#[test]
fn anti_spoof_enforces_strict_peer_source_and_exit_node_rules() {
    let settings = VpnSettings::default();
    let plan = AddressSpacePlan::canonical();
    let peer_id = NodeId([0x42; 48]);
    let peer_v6 = peer_id.overlay_ipv6();
    let peer_v4 = deterministic_cgnat_ipv4(&peer_id, &settings);
    let dst_v6: Ipv6Addr = "fd00:aaaa::1".parse().unwrap();
    let dst_v4 = Ipv4Addr::new(100, 64, 9, 9);

    // Matching overlay IPv6 -> Allow
    let ok6 = build_ipv6_udp_packet(peer_v6, dst_v6, 1000, 2000, b"ok");
    let p_ok6 = parse_ip_packet(&ok6, &settings).unwrap();
    assert_eq!(
        validate_inbound_source(&p_ok6, peer_v6, Some(peer_v4), false, &plan, &settings),
        AntiSpoofVerdict::Allow
    );

    // Spoofed overlay IPv6 from non-exit peer -> Drop
    let spoof6 = build_ipv6_udp_packet(
        "fd00:dead:beef::1".parse().unwrap(),
        dst_v6,
        1000,
        2000,
        b"bad",
    );
    let p_spoof6 = parse_ip_packet(&spoof6, &settings).unwrap();
    assert_eq!(
        validate_inbound_source(&p_spoof6, peer_v6, Some(peer_v4), false, &plan, &settings),
        AntiSpoofVerdict::DropSpoofed
    );

    // Matching CGNAT IPv4 -> Allow when enabled, Drop when disabled
    let ok4 = build_ipv4_udp_packet(peer_v4, dst_v4, 1000, 2000, b"ok4");
    let p_ok4 = parse_ip_packet(&ok4, &settings).unwrap();
    assert_eq!(
        validate_inbound_source(&p_ok4, peer_v6, Some(peer_v4), false, &plan, &settings),
        AntiSpoofVerdict::Allow
    );
    assert_eq!(
        validate_inbound_source(&p_ok4, peer_v6, None, false, &plan, &settings),
        AntiSpoofVerdict::DropSpoofed
    );

    // Internet src_ip -> Drop unless peer is active authorized Exit Node
    let wan4 = build_ipv4_udp_packet(Ipv4Addr::new(1, 1, 1, 1), dst_v4, 443, 50000, b"tls");
    let p_wan4 = parse_ip_packet(&wan4, &settings).unwrap();
    assert_eq!(
        validate_inbound_source(&p_wan4, peer_v6, Some(peer_v4), false, &plan, &settings),
        AntiSpoofVerdict::DropSpoofed
    );
    assert_eq!(
        validate_inbound_source(&p_wan4, peer_v6, Some(peer_v4), true, &plan, &settings),
        AntiSpoofVerdict::Allow
    );

    // Even an active authorized Exit Node must NEVER spoof loopback, unspecified, link-local,
    // overlay prefixes (canonical or shifted), or local split-DNS server IPs!
    let shifted_plan = AddressSpacePlan::from_prefixes(
        Ipv6Cidr::parse_cidr("fd6e::/16").unwrap(),
        Some(Ipv4Cidr::parse_cidr("198.18.0.0/15").unwrap()),
        Some("test shift v6".to_string()),
        Some("test shift v4".to_string()),
    );
    for forbidden_v4 in [
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::new(169, 254, 1, 1),
        Ipv4Addr::new(224, 0, 0, 1),
        Ipv4Addr::new(100, 64, 0, 53),  // canonical split-DNS server
        Ipv4Addr::new(100, 64, 12, 34), // another peer's canonical CGNAT IP
        Ipv4Addr::new(198, 18, 0, 53),  // shifted split-DNS server
        Ipv4Addr::new(198, 19, 42, 42), // another peer's shifted overlay IP
    ] {
        let pkt = build_ipv4_udp_packet(forbidden_v4, dst_v4, 80, 50000, b"x");
        let parsed = parse_ip_packet(&pkt, &settings).unwrap();
        assert_eq!(
            validate_inbound_source(
                &parsed,
                peer_v6,
                Some(peer_v4),
                true,
                &shifted_plan,
                &settings
            ),
            AntiSpoofVerdict::DropSpoofed,
            "Exit Node MUST NOT spoof IPv4 {forbidden_v4}"
        );
    }
    for forbidden_v6 in [
        Ipv6Addr::LOCALHOST,
        Ipv6Addr::UNSPECIFIED,
        "fe80::1".parse::<Ipv6Addr>().unwrap(),
        "ff02::1".parse::<Ipv6Addr>().unwrap(),
        "fd00::53".parse::<Ipv6Addr>().unwrap(), // canonical split-DNS server
        "fd00:dead:beef::1".parse::<Ipv6Addr>().unwrap(), // another peer's canonical overlay IP
        "fd6e::53".parse::<Ipv6Addr>().unwrap(), // shifted split-DNS server
        "fd6e:dead:beef::1".parse::<Ipv6Addr>().unwrap(), // another peer's shifted overlay IP
    ] {
        let pkt = build_ipv6_udp_packet(forbidden_v6, dst_v6, 80, 50000, b"x");
        let parsed = parse_ip_packet(&pkt, &settings).unwrap();
        assert_eq!(
            validate_inbound_source(
                &parsed,
                peer_v6,
                Some(peer_v4),
                true,
                &shifted_plan,
                &settings
            ),
            AntiSpoofVerdict::DropSpoofed,
            "Exit Node MUST NOT spoof IPv6 {forbidden_v6}"
        );
    }
    // Exit Node's OWN canonical peer_v6 / peer_v4 and public WAN IPv6 remain allowed.
    assert_eq!(
        validate_inbound_source(
            &p_ok6,
            peer_v6,
            Some(peer_v4),
            true,
            &shifted_plan,
            &settings
        ),
        AntiSpoofVerdict::Allow
    );
    assert_eq!(
        validate_inbound_source(
            &p_ok4,
            peer_v6,
            Some(peer_v4),
            true,
            &shifted_plan,
            &settings
        ),
        AntiSpoofVerdict::Allow
    );
    let wan6 = build_ipv6_udp_packet(
        "2606:4700:4700::1111".parse().unwrap(),
        dst_v6,
        443,
        50000,
        b"tls6",
    );
    let p_wan6 = parse_ip_packet(&wan6, &settings).unwrap();
    assert_eq!(
        validate_inbound_source(
            &p_wan6,
            peer_v6,
            Some(peer_v4),
            true,
            &shifted_plan,
            &settings
        ),
        AntiSpoofVerdict::Allow
    );
}

#[test]
fn router_routing_exit_policy_and_uri_redaction() {
    let settings = VpnSettings::default();
    let local_id = NodeId([0x11; 48]);
    let peer_id = NodeId([0x22; 48]);
    let local = LocalIdentity::from_node_id(
        local_id,
        Some("macbook-ds"),
        "127.0.0.1:51820".parse().unwrap(),
        &settings,
    );
    let mut router = Router::new(local.clone(), settings.clone());
    assert!(settings.tunnel().is_overlay_ipv6(local.overlay_ipv6));
    assert!(settings.tunnel().is_cgnat_ipv4(local.cgnat_ipv4));

    let entry = router
        .upsert_peer(peer_id, Some("studio-mac"), None)
        .unwrap();
    let peer_v6 = entry.overlay_ipv6;
    let peer_v4 = entry.cgnat_ipv4;
    assert_ne!(peer_v6, local.overlay_ipv6);
    assert_ne!(peer_v4, local.cgnat_ipv4);

    assert_eq!(
        router.resolve_outbound(IpAddr::V6(peer_v6), true),
        OutboundRoute::Peer(peer_id)
    );
    assert_eq!(
        router.resolve_outbound(IpAddr::V4(peer_v4), true),
        OutboundRoute::Peer(peer_id)
    );
    assert_eq!(
        router.resolve_outbound(IpAddr::V4(peer_v4), false),
        OutboundRoute::Drop
    );
    assert_eq!(
        router.resolve_outbound(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), true),
        OutboundRoute::Drop
    );

    // Exit node requires explicit authorization first
    assert!(router.set_active_exit_node(Some(peer_id)).is_err());
    assert!(router.set_peer_exit_allowed(peer_id, true));
    assert!(router.set_active_exit_node(Some(peer_id)).is_ok());
    assert_eq!(
        router.resolve_outbound(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), true),
        OutboundRoute::ExitNode(peer_id)
    );

    // Revoking exit permission immediately clears active exit node
    assert!(router.set_peer_exit_allowed(peer_id, false));
    assert_eq!(router.active_exit_node(), None);
    assert_eq!(
        router.resolve_outbound(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), true),
        OutboundRoute::Drop
    );

    // Permanent private 0.1.5 URI parsing and secret redaction
    let seed = SigningSeed::derive_from_root(&[7u8; 32]);
    let pk = seed.public_key().unwrap();
    let private_uri = format!(
        "ncmesh://{}@127.0.0.1:47620?tcp=127.0.0.1:443&direct=192.168.1.99:51820#build-box",
        pk.node_id().to_b64url()
    );
    let redacted = redact_uri(&private_uri, &settings);
    assert!(redacted.contains("?[REDACTED]"));
    assert!(!redacted.contains("192.168.1.99"));
    assert!(!redacted.contains("tcp="));
    assert!(redacted.ends_with("#build-box"));

    let preview = UriPreview::parse(&private_uri, &settings);
    assert!(preview.valid);
    assert_eq!(preview.peer_name.as_deref(), Some("build-box"));
    assert_eq!(preview.fqdn.as_deref(), Some("build-box.mesh"));
    assert!(preview.has_query_params);
    assert!(preview.redacted_uri.contains("?[REDACTED]"));
    let preview_json = preview.to_json();
    assert!(preview_json.contains("\"valid\":true"));
    assert!(!preview_json.contains("192.168.1.99"));

    // Real 0.1.5 permanent private token redaction check
    let synthetic_priv = format!(
        "ncmesh://{}@relay.example:47620?secret=supersecret#lab",
        "A".repeat(4196)
    );
    let redacted_priv = redact_uri(&synthetic_priv, &settings);
    assert!(!redacted_priv.contains(&"A".repeat(32)));
    assert!(!redacted_priv.contains("supersecret"));
    assert!(redacted_priv.contains("?[REDACTED]"));
}

#[test]
fn split_dns_answers_aaaa_a_nodata_nxdomain_and_ignores_non_mesh() {
    let settings = VpnSettings::default();
    let local_id = NodeId([0x10; 48]);
    let peer_id = NodeId([0x20; 48]);
    let local = LocalIdentity::from_node_id(
        local_id,
        Some("macbook-ds"),
        "127.0.0.1:51820".parse().unwrap(),
        &settings,
    );
    let mut router = Router::new(local.clone(), settings.clone());
    let peer = router
        .upsert_peer(peer_id, Some("studio-mac"), None)
        .unwrap();
    let peer_v6 = peer.overlay_ipv6;
    let peer_v4 = peer.cgnat_ipv4;

    let dns_v6 = settings.dns().server_ipv6();
    let dns_v4 = Some(settings.dns().server_ipv4());

    // 1. AAAA over IPv6 UDP/53
    let q_aaaa = build_dns_query(0x1234, "studio-mac.mesh", 28);
    let pkt6 = build_ipv6_udp_packet(
        local.overlay_ipv6,
        "fd00::53".parse().unwrap(),
        55555,
        53,
        &q_aaaa,
    );
    let parsed6 = parse_ip_packet(&pkt6, &settings).unwrap();
    let SplitDnsOutcome::Reply { packet: rep6, af } =
        maybe_answer_mesh_dns(&pkt6, &parsed6, &router, true, dns_v6, dns_v4, &settings)
    else {
        panic!("expected AAAA reply");
    };
    assert_eq!(af, 6);
    let rep_parsed = parse_ip_packet(&rep6, &settings).unwrap();
    assert_eq!(rep_parsed.dst_ip, IpAddr::V6(local.overlay_ipv6));
    let dns6 = &rep6[rep_parsed.payload_offset + 8..];
    assert_eq!(&dns6[0..2], &[0x12, 0x34]); // txid preserved
    assert_eq!(u16::from_be_bytes([dns6[6], dns6[7]]), 1); // ANCOUNT=1
    assert_eq!(&dns6[dns6.len() - 16..], &peer_v6.octets());

    // 2. A over IPv4 UDP/53
    let q_a = build_dns_query(0x5678, "studio-mac.mesh", 1);
    let pkt4 = build_ipv4_udp_packet(
        local.cgnat_ipv4,
        Ipv4Addr::new(100, 64, 0, 1),
        44444,
        53,
        &q_a,
    );
    let parsed4 = parse_ip_packet(&pkt4, &settings).unwrap();
    let SplitDnsOutcome::Reply {
        packet: rep4,
        af: af4,
    } = maybe_answer_mesh_dns(&pkt4, &parsed4, &router, true, dns_v6, dns_v4, &settings)
    else {
        panic!("expected A reply");
    };
    assert_eq!(af4, 4);
    let rep4_parsed = parse_ip_packet(&rep4, &settings).unwrap();
    let dns4 = &rep4[rep4_parsed.payload_offset + 8..];
    assert_eq!(&dns4[0..2], &[0x56, 0x78]);
    assert_eq!(u16::from_be_bytes([dns4[6], dns4[7]]), 1);
    assert_eq!(&dns4[dns4.len() - 4..], &peer_v4.octets());

    // 3. Unknown *.mesh -> NXDOMAIN (RCODE=3, ANCOUNT=0)
    let q_nx = build_dns_query(0x9999, "missing-peer.mesh", 28);
    let pkt_nx = build_ipv6_udp_packet(
        local.overlay_ipv6,
        "fd00::53".parse().unwrap(),
        55556,
        53,
        &q_nx,
    );
    let parsed_nx = parse_ip_packet(&pkt_nx, &settings).unwrap();
    let SplitDnsOutcome::Reply { packet: rep_nx, .. } = maybe_answer_mesh_dns(
        &pkt_nx, &parsed_nx, &router, true, dns_v6, dns_v4, &settings,
    ) else {
        panic!("expected NXDOMAIN reply");
    };
    let dns_nx = &rep_nx[48..];
    assert_eq!(u16::from_be_bytes([dns_nx[2], dns_nx[3]]) & 0x000f, 3);
    assert_eq!(u16::from_be_bytes([dns_nx[6], dns_nx[7]]), 0);

    // 4. Subdomain `api.studio-mac.mesh` falls back to rightmost label before `.mesh` (`studio-mac`).
    let q_sub = build_dns_query(0x7777, "api.v2.studio-mac.mesh", 28);
    let pkt_sub = build_ipv6_udp_packet(
        local.overlay_ipv6,
        settings.dns().server_ipv6(),
        55556,
        53,
        &q_sub,
    );
    let parsed_sub = parse_ip_packet(&pkt_sub, &settings).unwrap();
    let SplitDnsOutcome::Reply {
        packet: rep_sub,
        af: af_sub,
    } = maybe_answer_mesh_dns(
        &pkt_sub,
        &parsed_sub,
        &router,
        true,
        dns_v6,
        dns_v4,
        &settings,
    )
    else {
        panic!("expected subdomain AAAA reply");
    };
    assert_eq!(af_sub, 6);
    let dns_sub = &rep_sub[48..];
    assert_eq!(u16::from_be_bytes([dns_sub[2], dns_sub[3]]) & 0x000f, 0); // NOERROR
    assert_eq!(u16::from_be_bytes([dns_sub[6], dns_sub[7]]), 1); // ANCOUNT=1
    assert_eq!(&dns_sub[dns_sub.len() - 16..], &peer_v6.octets());

    // 5. Non-mesh query sent directly to local split-DNS server (fd00::53 / 100.64.0.53) -> REFUSED (RCODE=5)
    let q_ext = build_dns_query(0xaaaa, "example.com", 28);
    let pkt_ext_v6 = build_ipv6_udp_packet(
        local.overlay_ipv6,
        settings.dns().server_ipv6(),
        55557,
        53,
        &q_ext,
    );
    let parsed_ext_v6 = parse_ip_packet(&pkt_ext_v6, &settings).unwrap();
    let SplitDnsOutcome::Reply {
        packet: rep_refused_v6,
        af: af_ref_v6,
    } = maybe_answer_mesh_dns(
        &pkt_ext_v6,
        &parsed_ext_v6,
        &router,
        true,
        dns_v6,
        dns_v4,
        &settings,
    )
    else {
        panic!("expected REFUSED reply for non-.mesh query to fd00::53");
    };
    assert_eq!(af_ref_v6, 6);
    let dns_ref_v6 = &rep_refused_v6[48..];
    assert_eq!(
        u16::from_be_bytes([dns_ref_v6[2], dns_ref_v6[3]]) & 0x000f,
        5
    ); // REFUSED
    assert_eq!(u16::from_be_bytes([dns_ref_v6[6], dns_ref_v6[7]]), 0);

    let pkt_ext_v4 = build_ipv4_udp_packet(
        local.cgnat_ipv4,
        settings.dns().server_ipv4(),
        55558,
        53,
        &q_ext,
    );
    let parsed_ext_v4 = parse_ip_packet(&pkt_ext_v4, &settings).unwrap();
    let SplitDnsOutcome::Reply {
        packet: rep_refused_v4,
        af: af_ref_v4,
    } = maybe_answer_mesh_dns(
        &pkt_ext_v4,
        &parsed_ext_v4,
        &router,
        true,
        dns_v6,
        dns_v4,
        &settings,
    )
    else {
        panic!("expected REFUSED reply for non-.mesh query to 100.64.0.53");
    };
    assert_eq!(af_ref_v4, 4);
    let dns_ref_v4 = &rep_refused_v4[28..];
    assert_eq!(
        u16::from_be_bytes([dns_ref_v4[2], dns_ref_v4[3]]) & 0x000f,
        5
    ); // REFUSED
    assert_eq!(u16::from_be_bytes([dns_ref_v4[6], dns_ref_v4[7]]), 0);

    // 6. Non-mesh query sent to an external DNS server (e.g. 1.1.1.1) -> NotMeshDns
    let pkt_wan_dns = build_ipv4_udp_packet(
        local.cgnat_ipv4,
        Ipv4Addr::new(1, 1, 1, 1),
        55559,
        53,
        &q_ext,
    );
    let parsed_wan_dns = parse_ip_packet(&pkt_wan_dns, &settings).unwrap();
    assert_eq!(
        maybe_answer_mesh_dns(
            &pkt_wan_dns,
            &parsed_wan_dns,
            &router,
            true,
            dns_v6,
            dns_v4,
            &settings,
        ),
        SplitDnsOutcome::NotMeshDns
    );
}

#[tokio::test]
async fn two_node_loopback_l3_ipv6_dns_and_anti_spoof() {
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();

    let mut cfg_a = VpnConfig::new(dir_a.path(), "127.0.0.1:0".parse::<SocketAddr>().unwrap());
    cfg_a.node_name = Some("alpha".to_string());
    cfg_a.settings = VpnSettings::default().with_status_poll_interval(Duration::from_millis(50));

    let mut cfg_b = VpnConfig::new(dir_b.path(), "127.0.0.1:0".parse::<SocketAddr>().unwrap());
    cfg_b.node_name = Some("beta".to_string());
    cfg_b.settings = VpnSettings::default().with_status_poll_interval(Duration::from_millis(50));

    let eng_a = VpnEngine::new(cfg_a).unwrap();
    let eng_b = VpnEngine::new(cfg_b).unwrap();

    let (tx_a_in, mut rx_a_in) = tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, u8)>();
    let (tx_b_in, mut rx_b_in) = tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, u8)>();

    eng_a.set_inbound_callback(Some(Arc::new(move |pkt, af| {
        let _ = tx_a_in.send((pkt.to_vec(), af));
    })));
    eng_b.set_inbound_callback(Some(Arc::new(move |pkt, af| {
        let _ = tx_b_in.send((pkt.to_vec(), af));
    })));

    eng_a.start_async().await.unwrap();
    eng_b.start_async().await.unwrap();

    let id_a = eng_a.local_identity().unwrap();
    let id_b = eng_b.local_identity().unwrap();

    // Node B exports a 0.1.5 permanent private URI with direct loopback hint
    let uri_b = eng_b.share_uri_async(true, false, true).await.unwrap();
    assert!(uri_b.starts_with("ncmesh://"));
    assert!(uri_b.contains("direct="));
    let parsed_uri_b = MeshAddress::parse(&uri_b).unwrap();
    assert!(parsed_uri_b.invite.is_some());
    assert_eq!(parsed_uri_b.node_id, id_b.node_id);

    // Node A pairs Node B via its permanent private URI
    let paired_id = eng_a.pair_uri_async(&uri_b).await.unwrap();
    assert_eq!(paired_id, id_b.node_id);

    // Wait for mutual authenticated connection over direct loopback UDP
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let snap_a = eng_a.snapshot_json();
        let snap_b = eng_b.snapshot_json();
        if snap_a.contains("\"peers_online\":1") && snap_b.contains("\"peers_online\":1") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "nodes failed to connect in loopback:\nA={snap_a}\nB={snap_b}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 1. Local *.mesh split-DNS query on Node A resolves beta.mesh -> id_b.overlay_ipv6
    let dns_q = build_dns_query(0x4242, "beta.mesh", 28);
    let dns_pkt = build_ipv6_udp_packet(
        id_a.overlay_ipv6,
        "fd00::53".parse().unwrap(),
        54321,
        53,
        &dns_q,
    );
    eng_a.inject_outbound_packet(&dns_pkt).unwrap();
    let (dns_rep, dns_af) = tokio::time::timeout(Duration::from_secs(2), rx_a_in.recv())
        .await
        .expect("dns reply timeout")
        .expect("dns channel closed");
    assert_eq!(dns_af, 6);
    assert_eq!(&dns_rep[dns_rep.len() - 16..], &id_b.overlay_ipv6.octets());

    // 2. Authentic L3 IPv6 datagram from A -> B
    let payload_ab = b"hello-ncmesh-vpn-l3-ipv6";
    let pkt_ab = build_ipv6_udp_packet(
        id_a.overlay_ipv6,
        id_b.overlay_ipv6,
        40000,
        40001,
        payload_ab,
    );
    eng_a.inject_outbound_packet(&pkt_ab).unwrap();

    let (got_b, af_b) = tokio::time::timeout(Duration::from_secs(3), rx_b_in.recv())
        .await
        .expect("B did not receive A's IPv6 packet")
        .expect("B inbound channel closed");
    assert_eq!(af_b, 6);
    assert_eq!(got_b, pkt_ab);

    // 3. Spoofed L3 IPv6 datagram from A (wrong src_ip) -> MUST be dropped by B's anti-spoof filter
    let spoofed_src: Ipv6Addr = "fd00:dead:beef::9999".parse().unwrap();
    let spoof_pkt = build_ipv6_udp_packet(spoofed_src, id_b.overlay_ipv6, 40002, 40003, b"spoofed");
    eng_a.inject_outbound_packet(&spoof_pkt).unwrap();

    // Send a follow-up authentic packet so we have a deterministic barrier proving the spoofed packet arrived & was dropped
    let sentinel = build_ipv6_udp_packet(
        id_a.overlay_ipv6,
        id_b.overlay_ipv6,
        40004,
        40005,
        b"sentinel",
    );
    eng_a.inject_outbound_packet(&sentinel).unwrap();

    let (got_sentinel, _) = tokio::time::timeout(Duration::from_secs(3), rx_b_in.recv())
        .await
        .expect("B did not receive sentinel packet")
        .expect("B inbound channel closed");
    assert_eq!(
        got_sentinel, sentinel,
        "spoofed packet must never reach inbound callback!"
    );

    let diag_b = eng_b.diagnostics_text();
    assert!(
        diag_b.contains("spoof_drops=1"),
        "expected spoof drop in diagnostics:\n{diag_b}"
    );

    // 4. Diagnostics redaction check on Node A: never contains raw private share or ?direct= query
    let diag_a = eng_a.diagnostics_text();
    assert!(diag_a.contains("seed: [PRIVATE 0600 — omitted]"));
    assert!(diag_a.contains("?[REDACTED]"));
    assert!(!diag_a.contains("direct="));
    // Extract the raw authority token from uri_b and ensure it never appears in diag_a
    let raw_token = uri_b
        .strip_prefix("ncmesh://")
        .unwrap()
        .split(['@', '?', '#'])
        .next()
        .unwrap();
    assert!(raw_token.len() > 100);
    assert!(
        !diag_a.contains(raw_token),
        "private share leaked into diagnostics!"
    );

    // 5. Exit-node authorization over the wire:
    //    Send a non-overlay internet IPv6 packet (src=2001:db8::99) from A -> B.
    //    Before exit authorization on B, it must be dropped.
    let wan_src: Ipv6Addr = "2001:db8::99".parse().unwrap();
    let exit_pkt = build_ipv6_udp_packet(wan_src, id_b.overlay_ipv6, 443, 55000, b"exit-reply");
    eng_a.inject_outbound_packet(&exit_pkt).unwrap();
    let barrier = build_ipv6_udp_packet(
        id_a.overlay_ipv6,
        id_b.overlay_ipv6,
        40006,
        40007,
        b"barrier",
    );
    eng_a.inject_outbound_packet(&barrier).unwrap();
    let (got_barrier, _) = tokio::time::timeout(Duration::from_secs(3), rx_b_in.recv())
        .await
        .expect("B did not receive barrier packet")
        .expect("B inbound channel closed");
    assert_eq!(
        got_barrier, barrier,
        "unauthorized exit packet must be dropped!"
    );

    // Grant exit authorization & activate A as B's exit node, then re-send!
    eng_b
        .set_peer_exit_allowed(&id_a.node_id.to_string(), true)
        .unwrap();
    eng_b
        .set_exit_node(Some(&id_a.node_id.to_string()))
        .unwrap();

    let exit_pkt_allowed =
        build_ipv6_udp_packet(wan_src, id_b.overlay_ipv6, 443, 55001, b"exit-allowed");
    eng_a.inject_outbound_packet(&exit_pkt_allowed).unwrap();

    let (got_exit, af_exit) = tokio::time::timeout(Duration::from_secs(3), rx_b_in.recv())
        .await
        .expect("B did not receive authorized exit-node packet")
        .expect("B inbound channel closed");
    assert_eq!(af_exit, 6);
    assert_eq!(got_exit, exit_pkt_allowed);

    // Revoke exit authorization and verify active exit node clears
    eng_b
        .set_peer_exit_allowed(&id_a.node_id.to_string(), false)
        .unwrap();
    let snap_b_after = eng_b.snapshot_json();
    assert!(snap_b_after.contains("\"exit_node_id\":null"));

    eng_a.stop_async().await.unwrap();
    eng_b.stop_async().await.unwrap();
}

#[tokio::test]
async fn bounded_tx_queue_drops_at_edge_without_blocking() {
    let dir = tempdir().unwrap();
    let mut cfg = VpnConfig::new(dir.path(), "127.0.0.1:0".parse::<SocketAddr>().unwrap());
    cfg.node_name = Some("bounded".to_string());
    cfg.settings = VpnSettings::default().with_tx_queue_capacity(1);

    let eng = VpnEngine::new(cfg).unwrap();
    eng.start_async().await.unwrap();

    let local = eng.local_identity().unwrap();
    let remote_id = NodeId([0x77; 48]);
    let remote_uri = format!("ncmesh://{}#remote", remote_id.to_b64url());
    // Note: pairing a public-only URI records the peer in Router even though first-time
    // MeshService enrollment requires a permanent private address; ignore MeshService error
    // if any, or use a valid permanent private address from a generated seed.
    let _ = remote_uri;

    let remote_dir = tempdir().unwrap();
    let remote_eng = VpnEngine::new(VpnConfig::new(
        remote_dir.path(),
        "127.0.0.1:0".parse().unwrap(),
    ))
    .unwrap();
    remote_eng.start_async().await.unwrap();
    let remote_priv = remote_eng
        .share_uri_async(true, false, false)
        .await
        .unwrap();
    let remote_v6 = remote_eng.local_identity().unwrap().overlay_ipv6;
    remote_eng.stop_async().await.unwrap();

    eng.pair_uri_async(&remote_priv).await.unwrap();

    let pkt = build_ipv6_udp_packet(local.overlay_ipv6, remote_v6, 1234, 5678, b"burst");
    // Flood rapidly; must never hang or panic, and returns Ok or VpnError::Busy.
    for _ in 0..64 {
        let res = eng.inject_outbound_packet(&pkt);
        assert!(
            matches!(res, Ok(()) | Err(ncmesh_vpn_core::VpnError::Busy)),
            "unexpected inject error: {res:?}"
        );
    }

    eng.stop_async().await.unwrap();
}

#[test]
fn c_ffi_round_trip_and_null_safety() {
    // Null / invalid safety on all entrypoints (must never crash or panic)
    unsafe {
        assert!(
            ncmesh_vpn_create(
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                false,
                false
            )
            .is_null()
        );
        assert_eq!(
            ncmesh_vpn_start(std::ptr::null_mut()),
            NCMESH_VPN_ERR_INVALID_ARG
        );
        assert_eq!(
            ncmesh_vpn_stop(std::ptr::null_mut()),
            NCMESH_VPN_ERR_INVALID_ARG
        );
        ncmesh_vpn_destroy(std::ptr::null_mut());
        assert_eq!(
            ncmesh_vpn_inject_outbound_packet(std::ptr::null_mut(), std::ptr::null(), 0),
            NCMESH_VPN_ERR_INVALID_ARG
        );
        assert_eq!(
            ncmesh_vpn_set_inbound_callback(std::ptr::null_mut(), None, std::ptr::null_mut()),
            NCMESH_VPN_ERR_INVALID_ARG
        );
        assert!(ncmesh_vpn_snapshot_json(std::ptr::null_mut()).is_null());
        assert!(ncmesh_vpn_diagnostics_text(std::ptr::null_mut()).is_null());
        assert_eq!(
            ncmesh_vpn_set_relay_only(std::ptr::null_mut(), true),
            NCMESH_VPN_ERR_INVALID_ARG
        );
        assert_eq!(
            ncmesh_vpn_set_exit_node(std::ptr::null_mut(), std::ptr::null()),
            NCMESH_VPN_ERR_INVALID_ARG
        );
        assert_eq!(
            ncmesh_vpn_set_peer_exit_allowed(std::ptr::null_mut(), std::ptr::null(), true),
            NCMESH_VPN_ERR_INVALID_ARG
        );
        assert_eq!(
            ncmesh_vpn_pair_uri(std::ptr::null_mut(), std::ptr::null()),
            NCMESH_VPN_ERR_INVALID_ARG
        );
        assert!(ncmesh_vpn_share_uri(std::ptr::null_mut(), true, false, false).is_null());
        assert!(ncmesh_vpn_parse_uri_preview_json(std::ptr::null()).is_null());
        assert_eq!(
            ncmesh_vpn_add_relay(std::ptr::null_mut(), std::ptr::null(), false),
            NCMESH_VPN_ERR_INVALID_ARG
        );
        assert_eq!(
            ncmesh_vpn_remove_relay(std::ptr::null_mut(), std::ptr::null(), false),
            NCMESH_VPN_ERR_INVALID_ARG
        );
        assert_eq!(
            ncmesh_vpn_reprobe_peer(std::ptr::null_mut(), std::ptr::null()),
            NCMESH_VPN_ERR_INVALID_ARG
        );
        assert_eq!(
            ncmesh_vpn_notify_wake(std::ptr::null_mut()),
            NCMESH_VPN_ERR_INVALID_ARG
        );
        ncmesh_vpn_free_string(std::ptr::null_mut());
    }

    // Full C FFI lifecycle + callback + DNS + controls round-trip
    let dir = tempdir().unwrap();
    let c_state = CString::new(dir.path().to_str().unwrap()).unwrap();
    let c_name = CString::new("ffi-mac").unwrap();
    let c_listen = CString::new("127.0.0.1:0").unwrap();

    struct Capture {
        packets: Mutex<Vec<(Vec<u8>, u8)>>,
    }
    extern "C" fn on_inbound(ctx: *mut c_void, pkt: *const u8, len: usize, af: u8) {
        let cap = unsafe { &*(ctx as *const Capture) };
        let bytes = unsafe { std::slice::from_raw_parts(pkt, len) }.to_vec();
        cap.packets.lock().unwrap().push((bytes, af));
    }

    let capture = Box::new(Capture {
        packets: Mutex::new(Vec::new()),
    });
    let capture_ptr = (&*capture as *const Capture) as *mut c_void;

    unsafe {
        let handle = ncmesh_vpn_create(
            c_state.as_ptr(),
            std::ptr::null(),
            c_name.as_ptr(),
            c_listen.as_ptr(),
            false,
            false,
        );
        assert!(!handle.is_null());
        assert_eq!(
            ncmesh_vpn_set_inbound_callback(handle, Some(on_inbound), capture_ptr),
            NCMESH_VPN_OK
        );
        assert_eq!(ncmesh_vpn_start(handle), NCMESH_VPN_OK);
        assert_eq!(ncmesh_vpn_start(handle), NCMESH_VPN_ERR_ALREADY_STARTED);

        // Share permanent private URI & preview-parse it via FFI
        let share_ptr = ncmesh_vpn_share_uri(handle, true, false, true);
        assert!(!share_ptr.is_null());
        let share_str = CStr::from_ptr(share_ptr).to_str().unwrap().to_string();
        assert!(share_str.starts_with("ncmesh://"));
        ncmesh_vpn_free_string(share_ptr);

        let c_share = CString::new(share_str).unwrap();
        let preview_ptr = ncmesh_vpn_parse_uri_preview_json(c_share.as_ptr());
        assert!(!preview_ptr.is_null());
        let preview_str = CStr::from_ptr(preview_ptr).to_str().unwrap().to_string();
        assert!(preview_str.contains("\"valid\":true"));
        assert!(preview_str.contains("\"is_permanent_private\":true"));
        assert!(preview_str.contains("?[REDACTED]"));
        ncmesh_vpn_free_string(preview_ptr);

        // Local DNS query via C FFI inject_outbound_packet -> invokes C callback!
        let snap_ptr = ncmesh_vpn_snapshot_json(handle);
        assert!(!snap_ptr.is_null());
        let snap_str = CStr::from_ptr(snap_ptr).to_str().unwrap().to_string();
        assert!(snap_str.contains("\"running\":true"));
        assert!(snap_str.contains("\"status\":\"connected\""));
        assert!(snap_str.contains("\"fqdn\":\"ffi-mac.mesh\""));
        assert!(!snap_str.to_ascii_lowercase().contains("protected"));
        ncmesh_vpn_free_string(snap_ptr);

        let dns_q = build_dns_query(0x7777, "ffi-mac.mesh", 28);
        let dns_pkt = build_ipv6_udp_packet(
            "fd00::1".parse().unwrap(),
            "fd00::53".parse().unwrap(),
            50000,
            53,
            &dns_q,
        );
        assert_eq!(
            ncmesh_vpn_inject_outbound_packet(handle, dns_pkt.as_ptr(), dns_pkt.len()),
            NCMESH_VPN_OK
        );

        let deadline = Instant::now() + Duration::from_secs(2);
        while capture.packets.lock().unwrap().is_empty() {
            assert!(
                Instant::now() < deadline,
                "C inbound callback did not receive DNS reply"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(capture.packets.lock().unwrap()[0].1, 6);

        // Relay add / remove, relay-only toggle, split-DNS/CGNAT toggles, wake hook
        let c_relay = CString::new("127.0.0.1:47620").unwrap();
        assert_eq!(
            ncmesh_vpn_add_relay(handle, c_relay.as_ptr(), false),
            NCMESH_VPN_OK
        );
        assert_eq!(
            ncmesh_vpn_remove_relay(handle, c_relay.as_ptr(), false),
            NCMESH_VPN_OK
        );
        assert_eq!(ncmesh_vpn_set_relay_only(handle, true), NCMESH_VPN_OK);
        assert_eq!(ncmesh_vpn_set_split_dns(handle, false), NCMESH_VPN_OK);
        assert_eq!(ncmesh_vpn_set_cgnat_ipv4(handle, false), NCMESH_VPN_OK);
        assert_eq!(ncmesh_vpn_notify_wake(handle), NCMESH_VPN_OK);

        // Diagnostics text check
        let diag_ptr = ncmesh_vpn_diagnostics_text(handle);
        assert!(!diag_ptr.is_null());
        let diag_str = CStr::from_ptr(diag_ptr).to_str().unwrap().to_string();
        assert!(diag_str.contains("seed: [PRIVATE 0600 — omitted]"));
        ncmesh_vpn_free_string(diag_ptr);

        // Clear callback before freeing capture & destroying handle
        assert_eq!(
            ncmesh_vpn_set_inbound_callback(handle, None, std::ptr::null_mut()),
            NCMESH_VPN_OK
        );
        assert_eq!(ncmesh_vpn_stop(handle), NCMESH_VPN_OK);
        assert_eq!(ncmesh_vpn_stop(handle), NCMESH_VPN_OK); // idempotent
        ncmesh_vpn_destroy(handle);
    }
}

#[test]
fn peer_rename_cannot_hijack_existing_peer_or_local_dns_name() {
    use ncmesh_vpn_core::DnsLookup;

    let settings = VpnSettings::default();
    let local_id = NodeId([0x01; 48]);
    let peer_a = NodeId([0xaa; 48]);
    let peer_b = NodeId([0xbb; 48]);
    let local = LocalIdentity::from_node_id(
        local_id,
        Some("macbook-ds"),
        "127.0.0.1:51820".parse().unwrap(),
        &settings,
    );
    let mut router = Router::new(local.clone(), settings);
    router
        .upsert_peer(peer_a, Some("studio-mac"), None)
        .unwrap();
    router.upsert_peer(peer_b, Some("other-box"), None).unwrap();

    // Attempt to rename peer_b to peer_a's name
    router
        .upsert_peer(peer_b, Some("studio-mac"), None)
        .unwrap();
    assert_eq!(
        router.lookup_mesh_host("studio-mac").map(|(v6, _)| v6),
        Some(peer_a.overlay_ipv6()),
        "peer A's DNS name must not be hijacked by peer B rename"
    );
    let b_name = router.peer(&peer_b).unwrap().name.clone();
    assert!(b_name.starts_with("studio-mac-"));
    assert_eq!(
        router.lookup_mesh_host(&b_name).map(|(v6, _)| v6),
        Some(peer_b.overlay_ipv6())
    );

    // Attempt to rename peer_b to local node's name
    router
        .upsert_peer(peer_b, Some("macbook-ds"), None)
        .unwrap();
    assert_eq!(
        router.lookup_mesh_host("macbook-ds").map(|(v6, _)| v6),
        Some(local.overlay_ipv6),
        "local node's DNS name must not be hijacked by peer rename"
    );
    let b_name_2 = router.peer(&peer_b).unwrap().name.clone();
    assert!(b_name_2.starts_with("macbook-ds-"));
}

#[test]
fn inbound_callback_clear_waits_for_inflight_callback_completion() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = tempdir().unwrap();
    let mut cfg = VpnConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
    cfg.node_name = Some("cb-sync".to_string());
    let eng = Arc::new(VpnEngine::new(cfg).unwrap());
    eng.start_blocking().unwrap();

    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    let cb_finished = Arc::new(AtomicBool::new(false));
    let cb_finished_clone = Arc::clone(&cb_finished);

    eng.set_inbound_callback(Some(Arc::new(move |_pkt, _af| {
        let _ = entered_tx.send(());
        let _ = release_rx.lock().unwrap().recv();
        cb_finished_clone.store(true, Ordering::SeqCst);
    })));

    // Trigger inbound callback via local *.mesh split-DNS query
    let dns_q = build_dns_query(0x3131, "cb-sync.mesh", 28);
    let dns_pkt = build_ipv6_udp_packet(
        "fd00::1".parse().unwrap(),
        "fd00::53".parse().unwrap(),
        51234,
        53,
        &dns_q,
    );
    eng.inject_outbound_packet(&dns_pkt).unwrap();

    // Wait deterministically until the worker thread is inside the callback
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("callback did not start");

    let clear_returned = Arc::new(AtomicBool::new(false));
    let clear_returned_clone = Arc::clone(&clear_returned);
    let eng_clone = Arc::clone(&eng);
    let clearer = std::thread::spawn(move || {
        eng_clone.set_inbound_callback(None);
        clear_returned_clone.store(true, Ordering::SeqCst);
    });

    // Release the callback and join the clearer; clearer must not have returned before callback finished.
    // Give clearer a brief scheduling slice first to contend on the mutex.
    std::thread::sleep(Duration::from_millis(25));
    assert!(
        !clear_returned.load(Ordering::SeqCst),
        "set_inbound_callback(None) returned while previous callback was still in flight!"
    );

    release_tx.send(()).unwrap();
    clearer.join().unwrap();
    assert!(cb_finished.load(Ordering::SeqCst));
    assert!(clear_returned.load(Ordering::SeqCst));

    eng.stop_blocking().unwrap();
}

#[tokio::test]
async fn concurrent_start_stop_and_relay_only_lifecycle_is_serialized() {
    let dir = tempdir().unwrap();
    let mut cfg = VpnConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
    cfg.node_name = Some("lifecycle".to_string());
    let eng = Arc::new(VpnEngine::new(cfg).unwrap());

    eng.start_async().await.unwrap();

    let e1 = Arc::clone(&eng);
    let e2 = Arc::clone(&eng);
    let e3 = Arc::clone(&eng);
    let e4 = Arc::clone(&eng);

    let (r1, r2, r3, r4) = tokio::join!(
        async move { e1.set_relay_only_async(true).await },
        async move { e2.set_relay_only_async(false).await },
        async move { e3.add_relay_async("127.0.0.1:47620", false).await },
        async move { e4.stop_async().await },
    );
    assert!(r1.is_ok(), "r1={r1:?}");
    assert!(r2.is_ok(), "r2={r2:?}");
    assert!(r3.is_ok(), "r3={r3:?}");
    assert!(r4.is_ok(), "r4={r4:?}");

    // Final stop guarantees engine is completely stopped with zero leaked services
    eng.stop_async().await.unwrap();
    let snap = eng.snapshot_json();
    assert!(
        snap.contains("\"running\":false"),
        "expected stopped snapshot: {snap}"
    );
}

#[tokio::test]
async fn desktop_state_persists_atomically_across_restart_without_secrets() {
    let dir = tempdir().unwrap();
    let remote_dir = tempdir().unwrap();

    // Generate a real 0.1.5 permanent private URI with ?direct= query params and #studio-mac fragment
    let mut remote_cfg = VpnConfig::new(remote_dir.path(), "127.0.0.1:0".parse().unwrap());
    remote_cfg.node_name = Some("studio-mac".to_string());
    let remote_eng = VpnEngine::new(remote_cfg).unwrap();
    remote_eng.start_async().await.unwrap();
    let remote_id = remote_eng.local_identity().unwrap().node_id;
    let remote_uri = remote_eng.share_uri_async(true, false, true).await.unwrap();
    remote_eng.stop_async().await.unwrap();
    drop(remote_eng);

    let raw_private_token = remote_uri
        .strip_prefix("ncmesh://")
        .unwrap()
        .split(['@', '?', '#'])
        .next()
        .unwrap()
        .to_string();
    assert!(raw_private_token.len() > 100);
    assert!(remote_uri.contains('?'));

    let removed_default_udp = ncmesh::DEFAULT_RELAY_HOSTS[0];
    let kept_default_tcp = ncmesh::DEFAULT_TCP_RELAY_HOSTS[0];
    let local_node_id_first;

    {
        let mut cfg = VpnConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
        cfg.node_name = Some("macbook-pro".to_string());
        cfg.use_default_relays = true;
        cfg.relay_only = false;
        cfg.settings = VpnSettings::default()
            .with_dns_lookup_timeout(Duration::from_millis(150))
            .with_relay_probe_timeout(Duration::from_millis(150));

        let eng = VpnEngine::new(cfg).unwrap();
        eng.start_async().await.unwrap();
        local_node_id_first = eng.local_identity().unwrap().node_id;

        let paired = eng.pair_uri_async(&remote_uri).await.unwrap();
        assert_eq!(paired, remote_id);
        eng.set_peer_exit_allowed("studio-mac", true).unwrap();
        eng.set_exit_node(Some("studio-mac")).unwrap();
        eng.set_relay_only_async(true).await.unwrap();
        eng.set_split_dns(false).unwrap();
        eng.set_cgnat_ipv4(false).unwrap();
        eng.add_relay_async("127.0.0.1:47620", false).await.unwrap();
        eng.add_relay_async("127.0.0.1:4443", true).await.unwrap();
        eng.remove_relay_async(removed_default_udp, false)
            .await
            .unwrap();

        eng.stop_async().await.unwrap();
    }

    // Verify crash-atomic 0600 file on disk with zero temp leftovers and zero secrets
    let state_file = dir.path().join("vpn_desktop_state.tsv");
    let meta = std::fs::symlink_metadata(&state_file).expect("state file must exist");
    assert!(meta.file_type().is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            meta.permissions().mode() & 0o777,
            0o600,
            "persisted desktop state must have 0600 permissions"
        );
    }
    let tmp_leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".vpn_desktop_state.")
        })
        .collect();
    assert!(
        tmp_leftovers.is_empty(),
        "leftover staging temp files: {tmp_leftovers:?}"
    );

    let disk_contents = std::fs::read_to_string(&state_file).unwrap();
    assert!(
        !disk_contents.contains(&raw_private_token),
        "raw private share token leaked into persisted state!"
    );
    assert!(
        !disk_contents.contains('?'),
        "URI query params must never be persisted!"
    );
    assert!(
        !disk_contents.contains("direct="),
        "URI query values must never be persisted!"
    );
    assert!(
        !disk_contents.contains("ncmesh://"),
        "raw URIs must never be persisted!"
    );
    assert!(disk_contents.contains(&remote_id.to_string()));
    assert!(disk_contents.contains("studio-mac"));
    assert!(disk_contents.contains("127.0.0.1:47620"));
    assert!(disk_contents.contains("127.0.0.1:4443"));

    // Recreate engine on the same state_dir with default startup flags and verify full restore
    let mut cfg2 = VpnConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
    cfg2.node_name = Some("macbook-pro".to_string());
    cfg2.use_default_relays = true;
    cfg2.relay_only = false;
    cfg2.settings = VpnSettings::default()
        .with_dns_lookup_timeout(Duration::from_millis(150))
        .with_relay_probe_timeout(Duration::from_millis(150));

    let eng2 = VpnEngine::new(cfg2).unwrap();
    let snap_before_start = eng2.snapshot_json();
    assert!(snap_before_start.contains(&local_node_id_first.to_string()));
    assert!(snap_before_start.contains("\"relay_only\":true"));
    assert!(snap_before_start.contains("\"split_dns_enabled\":false"));
    assert!(snap_before_start.contains("\"cgnat_ipv4_enabled\":false"));
    assert!(snap_before_start.contains(&format!("\"exit_node_id\":\"{remote_id}\"")));
    assert!(snap_before_start.contains("\"name\":\"studio-mac\""));
    assert!(snap_before_start.contains("\"can_exit\":true"));
    assert!(snap_before_start.contains("\"is_active_exit\":true"));
    assert!(snap_before_start.contains("\"addr\":\"127.0.0.1:47620\""));
    assert!(snap_before_start.contains("\"addr\":\"127.0.0.1:4443\""));
    assert!(
        !snap_before_start.contains(&format!(
            "\"addr\":\"{removed_default_udp}\",\"proto\":\"UDP\""
        )),
        "removed default UDP relay must stay removed across restart:\n{snap_before_start}"
    );
    assert!(
        snap_before_start.contains(&format!(
            "\"addr\":\"{kept_default_tcp}\",\"proto\":\"TCP\""
        )),
        "non-removed default TCP relay must still be present:\n{snap_before_start}"
    );

    // Start eng2 and confirm restored peer metadata survives MeshService sync
    eng2.start_async().await.unwrap();
    let snap_after_start = eng2.snapshot_json();
    assert!(snap_after_start.contains("\"name\":\"studio-mac\""));
    assert!(snap_after_start.contains("\"can_exit\":true"));
    assert!(snap_after_start.contains(&format!("\"exit_node_id\":\"{remote_id}\"")));
    assert!(snap_after_start.contains("\"relay_only\":true"));
    eng2.stop_async().await.unwrap();
}

#[test]
fn persisted_state_rejects_symlinks_and_corrupt_files_gracefully() {
    // 1. Corrupt / future schema version file is ignored cleanly without failing VpnEngine::new
    let corrupt_dir = tempdir().unwrap();
    std::fs::write(
        corrupt_dir.path().join("vpn_desktop_state.tsv"),
        "version\t999\nsetting\trelay_only\t1\n",
    )
    .unwrap();
    let cfg = VpnConfig::new(corrupt_dir.path(), "127.0.0.1:0".parse().unwrap());
    let eng = VpnEngine::new(cfg).unwrap();
    let snap = eng.snapshot_json();
    assert!(snap.contains("\"relay_only\":false"));

    // 2. Symlink at vpn_desktop_state.tsv is refused for both reads and writes
    #[cfg(unix)]
    {
        let sym_dir = tempdir().unwrap();
        let target_dir = tempdir().unwrap();
        let target_file = target_dir.path().join("untouched.txt");
        std::fs::write(&target_file, "DO_NOT_OVERWRITE").unwrap();
        std::os::unix::fs::symlink(&target_file, sym_dir.path().join("vpn_desktop_state.tsv"))
            .unwrap();

        let cfg_sym = VpnConfig::new(sym_dir.path(), "127.0.0.1:0".parse().unwrap());
        let eng_sym = VpnEngine::new(cfg_sym).unwrap();
        eng_sym.set_split_dns(false).unwrap();
        assert_eq!(
            std::fs::read_to_string(&target_file).unwrap(),
            "DO_NOT_OVERWRITE",
            "symlink target must never be overwritten"
        );
    }
}

#[tokio::test]
async fn background_relay_dns_resolves_hosts_probes_tcp_and_never_blocks_start() {
    let dir = tempdir().unwrap();

    // Local TCP listener acting as a reachable relay on localhost:<port>
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = listener.local_addr().unwrap().port();
    let accept_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            drop(stream);
        }
    });

    let mut cfg = VpnConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
    cfg.node_name = Some("dns-probe".to_string());
    cfg.use_default_relays = false;
    cfg.settings = VpnSettings::default()
        .with_dns_refresh_interval(Duration::from_secs(30))
        .with_dns_lookup_timeout(Duration::from_millis(500))
        .with_relay_probe_timeout(Duration::from_millis(500));

    let eng = VpnEngine::new(cfg).unwrap();
    let tcp_host = format!("localhost:{tcp_port}");
    let bad_host = "nonexistent-relay.invalid:443";

    eng.add_relay_async(&tcp_host, true).await.unwrap();
    eng.add_relay_async(bad_host, false).await.unwrap();

    // start_async() must return promptly and never block on DNS resolution
    let start_t0 = Instant::now();
    eng.start_async().await.unwrap();
    assert!(
        start_t0.elapsed() < Duration::from_secs(2),
        "start_async() must not block on relay DNS"
    );

    // Wait for background DNS/probe task to resolve both relays
    let deadline = Instant::now() + Duration::from_secs(5);
    let final_snap = loop {
        let snap = eng.snapshot_json();
        let still_resolving = snap.contains("\"ips\":\"Resolving…\"");
        let saw_localhost_ip = snap.contains("127.0.0.1") || snap.contains("::1");
        let saw_bad_unresolvable =
            snap.contains("\"ips\":\"Unresolvable\"") || snap.contains("\"ips\":\"DNS timeout\"");
        if !still_resolving && saw_localhost_ip && saw_bad_unresolvable {
            break snap;
        }
        assert!(
            Instant::now() < deadline,
            "background relay DNS task did not complete in time:\n{snap}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };

    assert!(
        !final_snap.contains("\"ips\":\"DNS\""),
        "relay ips must not stay static 'DNS':\n{final_snap}"
    );
    assert!(
        final_snap.contains("Operator · DNS Pool ("),
        "resolved hostname relay should report resolved IP count:\n{final_snap}"
    );
    assert!(
        final_snap.contains("\"status\":\"healthy\""),
        "reachable localhost TCP relay should report healthy:\n{final_snap}"
    );
    assert!(
        final_snap.contains("\"status\":\"degraded\""),
        "unresolvable relay should report degraded:\n{final_snap}"
    );
    assert!(
        final_snap.contains("\"in_flight_queries\":0"),
        "in_flight_queries should return to 0 after pass:\n{final_snap}"
    );

    let diag = eng.diagnostics_text();
    assert!(
        diag.contains(&tcp_host),
        "diagnostics missing TCP relay:\n{diag}"
    );
    assert!(
        diag.contains(bad_host),
        "diagnostics missing bad relay:\n{diag}"
    );

    eng.stop_async().await.unwrap();
    accept_task.abort();
}

#[tokio::test]
async fn add_relay_normalizes_bare_hosts_schemes_and_restores_defaults_via_engine_and_ffi() {
    let dir = tempdir().unwrap();
    let mut cfg = VpnConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
    cfg.node_name = Some("relay-norm".to_string());
    cfg.use_default_relays = true;
    cfg.settings = VpnSettings::default()
        .with_dns_lookup_timeout(Duration::from_millis(100))
        .with_relay_probe_timeout(Duration::from_millis(100));

    let eng = VpnEngine::new(cfg).unwrap();

    // 1. Bare hostname defaults to :443 for both UDP and TCP in ncmesh 0.1.5.
    eng.add_relay_async("  relay-custom.normacore.dev ", false)
        .await
        .unwrap();
    eng.add_relay_async("relay-custom.normacore.dev", true)
        .await
        .unwrap();

    // 2. Explicit tcp:// and udp:// schemes override the is_tcp dropdown cleanly.
    eng.add_relay_async("tcp://edge.normacore.dev", false)
        .await
        .unwrap();
    eng.add_relay_async("udp://edge.normacore.dev", true)
        .await
        .unwrap();

    // 3. Bare IPv4 and IPv6 literals get default ports (IPv6 TCP works on IPv4 UDP listener).
    eng.add_relay_async("157.230.241.17", false).await.unwrap();
    eng.add_relay_async("2001:db8::1", true).await.unwrap();

    // 4. Malformed endpoints still return InvalidArgument.
    assert!(matches!(
        eng.add_relay_async("http://mesh.normacore.dev", false)
            .await,
        Err(ncmesh_vpn_core::VpnError::InvalidArgument(_))
    ));
    assert!(matches!(
        eng.add_relay_async("mesh.normacore.dev:0", false).await,
        Err(ncmesh_vpn_core::VpnError::InvalidArgument(_))
    ));

    let snap = eng.snapshot_json();
    assert!(
        snap.contains("\"addr\":\"relay-custom.normacore.dev:443\",\"proto\":\"UDP\""),
        "expected bare UDP host normalized to :443:\n{snap}"
    );
    assert!(
        snap.contains("\"addr\":\"relay-custom.normacore.dev:443\",\"proto\":\"TCP\""),
        "expected bare TCP host normalized to :443:\n{snap}"
    );
    assert!(
        snap.contains("\"addr\":\"edge.normacore.dev:443\",\"proto\":\"TCP\""),
        "expected tcp:// scheme to add TCP :443:\n{snap}"
    );
    assert!(
        snap.contains("\"addr\":\"edge.normacore.dev:443\",\"proto\":\"UDP\""),
        "expected udp:// scheme to add UDP :443:\n{snap}"
    );
    assert!(
        snap.contains("\"addr\":\"157.230.241.17:443\",\"proto\":\"UDP\""),
        "expected bare IPv4 normalized to :443:\n{snap}"
    );
    assert!(
        snap.contains("\"addr\":\"[2001:db8::1]:443\",\"proto\":\"TCP\""),
        "expected bare IPv6 normalized to [ip]:443:\n{snap}"
    );

    // 5. Remove all default relays, then restore defaults and verify persistence across restart.
    for &h in ncmesh::DEFAULT_RELAY_HOSTS {
        eng.remove_relay_async(h, false).await.unwrap();
    }
    for &h in ncmesh::DEFAULT_TCP_RELAY_HOSTS {
        eng.remove_relay_async(h, true).await.unwrap();
    }
    let after_remove = eng.snapshot_json();
    for &h in ncmesh::DEFAULT_RELAY_HOSTS {
        assert!(
            !after_remove.contains(&format!("\"addr\":\"{h}\",\"proto\":\"UDP\"")),
            "default UDP relay {h} should be removed:\n{after_remove}"
        );
    }
    for &h in ncmesh::DEFAULT_TCP_RELAY_HOSTS {
        assert!(
            !after_remove.contains(&format!("\"addr\":\"{h}\",\"proto\":\"TCP\"")),
            "default TCP relay {h} should be removed:\n{after_remove}"
        );
    }

    eng.restore_default_relays_async().await.unwrap();
    let after_restore = eng.snapshot_json();
    for &h in ncmesh::DEFAULT_RELAY_HOSTS {
        assert!(
            after_restore.contains(&format!("\"addr\":\"{h}\",\"proto\":\"UDP\"")),
            "default UDP relay {h} should be restored:\n{after_restore}"
        );
    }
    for &h in ncmesh::DEFAULT_TCP_RELAY_HOSTS {
        assert!(
            after_restore.contains(&format!("\"addr\":\"{h}\",\"proto\":\"TCP\"")),
            "default TCP relay {h} should be restored:\n{after_restore}"
        );
    }
    // Custom relays are preserved alongside restored defaults.
    assert!(after_restore.contains("\"addr\":\"relay-custom.normacore.dev:443\""));
}

#[test]
fn c_ffi_bare_relay_normalization_and_restore_default_relays() {
    use ncmesh_vpn_core::ffi;

    let dir = tempdir().unwrap();
    let state_dir_c = CString::new(dir.path().to_str().unwrap()).unwrap();
    let listen_c = CString::new("127.0.0.1:0").unwrap();
    let handle = unsafe {
        ffi::ncmesh_vpn_create(
            state_dir_c.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            listen_c.as_ptr(),
            true,
            false,
        )
    };
    assert!(!handle.is_null());

    // Bare hostname and scheme override via FFI.
    let bare_c = CString::new("custom.normacore.dev").unwrap();
    assert_eq!(
        unsafe { ffi::ncmesh_vpn_add_relay(handle, bare_c.as_ptr(), false) },
        ffi::NCMESH_VPN_OK
    );
    let tcp_scheme_c = CString::new("tcp://custom.normacore.dev").unwrap();
    assert_eq!(
        unsafe { ffi::ncmesh_vpn_add_relay(handle, tcp_scheme_c.as_ptr(), false) },
        ffi::NCMESH_VPN_OK
    );

    // Remove a default relay via FFI, then restore via ncmesh_vpn_restore_default_relays.
    let first_default_c = CString::new(ncmesh::DEFAULT_RELAY_HOSTS[0]).unwrap();
    assert_eq!(
        unsafe { ffi::ncmesh_vpn_remove_relay(handle, first_default_c.as_ptr(), false) },
        ffi::NCMESH_VPN_OK
    );
    assert_eq!(
        unsafe { ffi::ncmesh_vpn_restore_default_relays(handle) },
        ffi::NCMESH_VPN_OK
    );
    assert_eq!(
        unsafe { ffi::ncmesh_vpn_restore_default_relays(std::ptr::null_mut()) },
        ffi::NCMESH_VPN_ERR_INVALID_ARG
    );

    let snap_ptr = unsafe { ffi::ncmesh_vpn_snapshot_json(handle) };
    assert!(!snap_ptr.is_null());
    let ffi_snap = unsafe { std::ffi::CStr::from_ptr(snap_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { ffi::ncmesh_vpn_free_string(snap_ptr) };

    assert!(ffi_snap.contains("\"addr\":\"custom.normacore.dev:443\",\"proto\":\"UDP\""));
    assert!(ffi_snap.contains("\"addr\":\"custom.normacore.dev:443\",\"proto\":\"TCP\""));
    assert!(ffi_snap.contains(&format!(
        "\"addr\":\"{}\",\"proto\":\"UDP\"",
        ncmesh::DEFAULT_RELAY_HOSTS[0]
    )));
    assert!(ffi_snap.contains(&format!(
        "\"addr\":\"{}\",\"proto\":\"TCP\"",
        ncmesh::DEFAULT_TCP_RELAY_HOSTS[0]
    )));

    unsafe { ffi::ncmesh_vpn_destroy(handle) };
}

#[tokio::test]
async fn dual_stack_listener_accepts_ipv4_and_ipv6_udp_relays_and_ignores_obsolete_removed_defaults()
 {
    let dir = tempdir().unwrap();

    // Seed an obsolete 0.1.3 removed_default_relays entry on disk to verify 0.1.5 migration ignores it.
    std::fs::write(
        dir.path().join("vpn_desktop_state.tsv"),
        "version\t1\nrelay_removed\tudp\trelay1.mesh.normacore.dev:47610\nrelay_removed\tudp\trelay2.mesh.normacore.dev:47610\n",
    )
    .unwrap();

    let mut cfg = VpnConfig::new(dir.path(), "[::]:0".parse().unwrap());
    cfg.use_default_relays = true;
    let eng = VpnEngine::new(cfg).unwrap();

    // Dual-stack `[::]:0` must accept BOTH IPv4 and IPv6 literal UDP relays.
    eng.add_relay_async("157.230.241.17:443", false)
        .await
        .unwrap();
    eng.add_relay_async("[2001:db8::1]:443", false)
        .await
        .unwrap();

    let snap = eng.snapshot_json();
    assert!(snap.contains("\"addr\":\"mesh.normacore.dev:443\",\"proto\":\"UDP\""));
    assert!(snap.contains("\"addr\":\"mesh.normacore.dev:443\",\"proto\":\"TCP\""));
    assert!(snap.contains("\"addr\":\"157.230.241.17:443\",\"proto\":\"UDP\""));
    assert!(snap.contains("\"addr\":\"[2001:db8::1]:443\",\"proto\":\"UDP\""));

    // Obsolete 0.1.3 relay1/relay2 entries must not be carried over after saving state.
    let disk = std::fs::read_to_string(dir.path().join("vpn_desktop_state.tsv")).unwrap();
    assert!(!disk.contains("relay1.mesh.normacore.dev"));
    assert!(!disk.contains("relay2.mesh.normacore.dev"));
}

#[tokio::test]
async fn non_ip_application_payload_drops_safely_without_counting_as_spoof() {
    use ncmesh::service::{MeshService, MeshServiceConfig};

    let dir_vpn = tempdir().unwrap();
    let dir_app = tempdir().unwrap();

    let mut vpn_cfg = VpnConfig::new(dir_vpn.path(), "127.0.0.1:0".parse().unwrap());
    vpn_cfg.node_name = Some("vpn-host".to_string());
    vpn_cfg.settings = VpnSettings::default().with_status_poll_interval(Duration::from_millis(50));
    vpn_cfg.address_space_override = Some(AddressSpacePlan::canonical());
    let vpn = VpnEngine::new(vpn_cfg).unwrap();

    let (rx_tx, mut rx_rx) = tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, u8)>();
    vpn.set_inbound_callback(Some(Arc::new(move |pkt, af| {
        let _ = rx_tx.send((pkt.to_vec(), af));
    })));
    vpn.start_async().await.unwrap();

    let vpn_id = vpn.local_identity().unwrap();
    let vpn_uri = vpn.share_uri_async(true, false, true).await.unwrap();
    let vpn_mesh_addr = MeshAddress::parse(&vpn_uri).unwrap();

    // Start a raw ncmesh MeshService peer (simulating a browser WebRTC / chat peer sending non-IP datagrams).
    let mut app_cfg = MeshServiceConfig::new(dir_app.path(), "127.0.0.1:0".parse().unwrap());
    app_cfg.node_name = Some("browser-chat".to_string());
    app_cfg.peer_addresses = vec![vpn_mesh_addr];
    let (app_handle, mut app_events, app_task) = MeshService::start(app_cfg).await.unwrap();
    let app_id = app_handle.local_node_id();

    // Wait for mutual connection on both VPN and raw peer sides.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut app_connected = false;
    loop {
        while let Ok(ev) = app_events.try_recv() {
            if matches!(
                ev,
                ncmesh::service::MeshEvent::PeerConnected { peer_id, .. } if peer_id == vpn_id.node_id
            ) {
                app_connected = true;
            }
        }
        if app_connected && vpn.snapshot_json().contains("\"peers_online\":1") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "raw peer failed to connect to VpnEngine (app_connected={app_connected})"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 1. Send non-IP chat payloads: "hello" (first byte 0x68 -> nibble 6, truncated) and "ping" (nibble 7).
    app_handle
        .send_message(vpn_id.node_id, b"hello".to_vec())
        .await
        .unwrap();
    app_handle
        .send_message(vpn_id.node_id, b"ping".to_vec())
        .await
        .unwrap();

    // 2. Send an authentic L3 IPv6 packet as a barrier proving the earlier datagrams were processed & dropped.
    let valid_pkt = build_ipv6_udp_packet(
        app_id.overlay_ipv6(),
        vpn_id.overlay_ipv6,
        40000,
        40001,
        b"ok-l3",
    );
    app_handle
        .send_message(vpn_id.node_id, valid_pkt.clone())
        .await
        .unwrap();

    let (got, af) = tokio::time::timeout(Duration::from_secs(3), rx_rx.recv())
        .await
        .expect("VPN did not receive authentic L3 barrier packet")
        .expect("inbound channel closed");
    assert_eq!(af, 6);
    assert_eq!(
        got, valid_pkt,
        "non-IP payloads must never reach the L3 tunnel callback"
    );

    let snap_after_chat = vpn.snapshot_json();
    assert!(
        snap_after_chat.contains("\"spoof_drops_total\":0"),
        "non-IP datagrams must NOT increment spoof_drops_total:\n{snap_after_chat}"
    );
    let diag_after_chat = vpn.diagnostics_text();
    assert!(
        diag_after_chat.contains("non_ip_drops=2"),
        "expected non_ip_drops=2 in diagnostics:\n{diag_after_chat}"
    );
    assert!(
        diag_after_chat.contains("Ignored non-IP datagram"),
        "expected single non-IP notice in diagnostics:\n{diag_after_chat}"
    );

    // 3. Now send an actual spoofed IPv6 packet (wrong src_ip) and verify strict anti-spoof STILL drops & counts it!
    let spoof_pkt = build_ipv6_udp_packet(
        "fd00:dead:beef::1".parse().unwrap(),
        vpn_id.overlay_ipv6,
        40002,
        40003,
        b"spoof",
    );
    app_handle
        .send_message(vpn_id.node_id, spoof_pkt)
        .await
        .unwrap();
    let barrier2 = build_ipv6_udp_packet(
        app_id.overlay_ipv6(),
        vpn_id.overlay_ipv6,
        40004,
        40005,
        b"ok-l3-2",
    );
    app_handle
        .send_message(vpn_id.node_id, barrier2.clone())
        .await
        .unwrap();

    let (got2, _) = tokio::time::timeout(Duration::from_secs(3), rx_rx.recv())
        .await
        .expect("VPN did not receive 2nd L3 barrier packet")
        .expect("inbound channel closed");
    assert_eq!(
        got2, barrier2,
        "spoofed IPv6 packet must never reach tunnel callback"
    );

    let snap_after_spoof = vpn.snapshot_json();
    assert!(
        snap_after_spoof.contains("\"spoof_drops_total\":1"),
        "spoofed IPv6 packet MUST increment spoof_drops_total to 1:\n{snap_after_spoof}"
    );

    drop(app_events);
    app_handle.shutdown().await;
    let _ = app_task.await;
    vpn.stop_async().await.unwrap();
}

#[tokio::test]
async fn live_loopback_tracks_per_peer_counters_records_tx_drops_and_diagnostics() {
    use ncmesh::service::{MeshEvent, MeshService, MeshServiceConfig};

    let dir_vpn = tempdir().unwrap();
    let dir_app = tempdir().unwrap();

    let mut vpn_cfg = VpnConfig::new(dir_vpn.path(), "127.0.0.1:0".parse().unwrap());
    vpn_cfg.node_name = Some("stats-vpn".to_string());
    vpn_cfg.settings = VpnSettings::default()
        .with_status_poll_interval(Duration::from_millis(50))
        .with_tx_queue_capacity(1);
    vpn_cfg.address_space_override = Some(AddressSpacePlan::canonical());
    let vpn = VpnEngine::new(vpn_cfg).unwrap();

    let (rx_tx, mut rx_rx) = tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, u8)>();
    vpn.set_inbound_callback(Some(Arc::new(move |pkt, af| {
        let _ = rx_tx.send((pkt.to_vec(), af));
    })));
    vpn.start_async().await.unwrap();

    let vpn_id = vpn.local_identity().unwrap();
    let vpn_uri = vpn.share_uri_async(true, false, true).await.unwrap();
    let vpn_mesh_addr = MeshAddress::parse(&vpn_uri).unwrap();

    let mut app_cfg = MeshServiceConfig::new(dir_app.path(), "127.0.0.1:0".parse().unwrap());
    app_cfg.node_name = Some("stats-peer".to_string());
    app_cfg.peer_addresses = vec![vpn_mesh_addr];
    let (app_handle, mut app_events, app_task) = MeshService::start(app_cfg).await.unwrap();
    let app_id = app_handle.local_node_id();

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut app_connected = false;
    loop {
        while let Ok(ev) = app_events.try_recv() {
            if matches!(
                ev,
                ncmesh::service::MeshEvent::PeerConnected { peer_id, .. } if peer_id == vpn_id.node_id
            ) {
                app_connected = true;
            }
        }
        let snap = vpn.snapshot_json();
        if app_connected
            && snap.contains("\"peers_online\":1")
            && snap.contains("\"reconnects_total\":1")
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "peer failed to connect in loopback (app_connected={app_connected}):\n{snap}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 1. Send 2 non-IP browser-style payloads, 1 spoofed IPv6, and 1 valid L3 IPv6 barrier.
    let chat_a = b"hello".to_vec();
    let chat_b = vec![b'E'; 1024];
    let spoof_pkt = build_ipv6_udp_packet(
        "fd00:dead:beef::1".parse().unwrap(),
        vpn_id.overlay_ipv6,
        41000,
        41001,
        b"spoof",
    );
    let valid_rx_pkt = build_ipv6_udp_packet(
        app_id.overlay_ipv6(),
        vpn_id.overlay_ipv6,
        41002,
        41003,
        b"valid-l3-rx",
    );

    app_handle
        .send_message(vpn_id.node_id, chat_a.clone())
        .await
        .unwrap();
    app_handle
        .send_message(vpn_id.node_id, chat_b.clone())
        .await
        .unwrap();
    app_handle
        .send_message(vpn_id.node_id, spoof_pkt.clone())
        .await
        .unwrap();
    app_handle
        .send_message(vpn_id.node_id, valid_rx_pkt.clone())
        .await
        .unwrap();

    let (got_in, got_af) = tokio::time::timeout(Duration::from_secs(3), rx_rx.recv())
        .await
        .expect("timed out waiting for valid L3 inbound packet")
        .expect("inbound channel closed");
    assert_eq!(got_af, 6);
    assert_eq!(got_in, valid_rx_pkt);

    // 2. Send 1 valid L3 IPv6 packet outbound from vpn -> app and wait for delivery on app_events.
    let valid_tx_pkt = build_ipv6_udp_packet(
        vpn_id.overlay_ipv6,
        app_id.overlay_ipv6(),
        42000,
        42001,
        b"valid-l3-tx",
    );
    vpn.inject_outbound_packet(&valid_tx_pkt).unwrap();

    let tx_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let remaining = tx_deadline.saturating_duration_since(Instant::now());
        assert!(
            !remaining.is_zero(),
            "app did not receive outbound L3 packet"
        );
        match tokio::time::timeout(remaining, app_events.recv()).await {
            Ok(Some(MeshEvent::MessageReceived { payload, .. })) if payload == valid_tx_pkt => {
                break;
            }
            Ok(Some(_)) => continue,
            other => panic!("unexpected app_events result: {other:?}"),
        }
    }

    let expected_raw_bytes =
        (chat_a.len() + chat_b.len() + spoof_pkt.len() + valid_rx_pkt.len()) as u64;
    let snap = vpn.snapshot_json();
    for expected in [
        "\"rx_messages\":4",
        &format!("\"rx_raw_bytes\":{expected_raw_bytes}"),
        "\"rx_packets\":1",
        &format!("\"rx_bytes\":{}", valid_rx_pkt.len()),
        "\"tx_packets\":1",
        &format!("\"tx_bytes\":{}", valid_tx_pkt.len()),
        "\"non_ip_drops\":2",
        "\"spoof_drops\":1",
        "\"tx_drops\":0",
        "\"reconnects_total\":1",
        "\"hop_count\":0",
        "\"client_transport\":\"direct\"",
    ] {
        assert!(
            snap.contains(expected),
            "expected `{expected}` in live loopback snapshot:\n{snap}"
        );
    }
    assert!(
        !snap.contains("\"last_rx_age_sec\":null"),
        "last_rx_age_sec must be non-null after rx:\n{snap}"
    );
    assert!(
        !snap.contains("\"last_tx_age_sec\":null"),
        "last_tx_age_sec must be non-null after tx:\n{snap}"
    );
    assert!(
        !snap.contains("\"last_record_seq\":null") && !snap.contains("\"last_record_num\":null"),
        "last_record_seq/num must be populated from live MeshEvent::MessageReceived:\n{snap}"
    );

    let diag = vpn.diagnostics_text();
    for expected in [
        "rx_pkts=1",
        "tx_pkts=1",
        "rx_msgs=4",
        "migrations=0",
        "rekeys=",
        "spoof_drops=1",
        "non_ip_drops=2",
    ] {
        assert!(
            diag.contains(expected),
            "expected `{expected}` in diagnostics:\n{diag}"
        );
    }

    // 3. Pair an offline unreachable peer and send packets to verify per-peer tx_drops increments.
    let offline_dir = tempdir().unwrap();
    let mut offline_cfg = VpnConfig::new(offline_dir.path(), "127.0.0.1:0".parse().unwrap());
    offline_cfg.address_space_override = Some(AddressSpacePlan::canonical());
    let offline_eng = VpnEngine::new(offline_cfg).unwrap();
    offline_eng.start_async().await.unwrap();
    let offline_uri = offline_eng
        .share_uri_async(true, false, false)
        .await
        .unwrap();
    let offline_v6 = offline_eng.local_identity().unwrap().overlay_ipv6;
    offline_eng.stop_async().await.unwrap();

    vpn.pair_uri_async(&offline_uri).await.unwrap();
    let drop_pkt = build_ipv6_udp_packet(vpn_id.overlay_ipv6, offline_v6, 43000, 43001, b"drop-me");
    for _ in 0..8 {
        let _ = vpn.inject_outbound_packet(&drop_pkt);
    }
    let drop_deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let s = vpn.snapshot_json();
        if !s.contains("\"tx_drops\":0,\"session_uptime_sec\":0,\"last_rx_age_sec\":null,\"last_tx_age_sec\":null")
            && s.contains("\"tx_drops\":")
        {
            // Confirm at least one peer has non-zero tx_drops.
            let has_nonzero_tx_drop = s
                .split("\"tx_drops\":")
                .skip(1)
                .any(|rest| rest.chars().next().is_some_and(|c| c != '0'));
            if has_nonzero_tx_drop {
                break;
            }
        }
        assert!(
            Instant::now() < drop_deadline,
            "expected per-peer tx_drops > 0 for unreachable peer:\n{s}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 4. Stopping resets session_uptime_sec to 0.
    vpn.stop_async().await.unwrap();
    let stopped_snap = vpn.snapshot_json();
    assert!(
        stopped_snap.contains("\"session_uptime_sec\":0"),
        "expected session_uptime_sec=0 when stopped:\n{stopped_snap}"
    );

    drop(app_events);
    app_handle.shutdown().await;
    let _ = app_task.await;
}

#[test]
fn exit_node_routing_never_leaks_overlay_ipv6_or_cgnat_ipv4_destinations() {
    let settings = VpnSettings::default();
    let local_id = NodeId([0x11; 48]);
    let exit_id = NodeId([0x22; 48]);
    let local = LocalIdentity::from_node_id(
        local_id,
        Some("client-mac"),
        "127.0.0.1:51820".parse().unwrap(),
        &settings,
    );
    let mut router = Router::new(local, settings.clone());
    router.upsert_peer(exit_id, Some("exit-box"), None).unwrap();
    assert!(router.set_peer_exit_allowed(exit_id, true));
    router.set_active_exit_node(Some(exit_id)).unwrap();

    // Public Internet IPs route through the authorized Exit Node.
    assert_eq!(
        router.resolve_outbound(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), true),
        OutboundRoute::ExitNode(exit_id)
    );
    assert_eq!(
        router.resolve_outbound(IpAddr::V6("2606:4700:4700::1111".parse().unwrap()), true),
        OutboundRoute::ExitNode(exit_id)
    );

    // Unknown overlay fd00::/8 and 100.64.0.0/10 (including local split-DNS servers) MUST Drop!
    for forbidden_dst in [
        IpAddr::V6(settings.dns().server_ipv6()),
        IpAddr::V6("fd00:dead:beef::99".parse().unwrap()),
        IpAddr::V4(settings.dns().server_ipv4()),
        IpAddr::V4(Ipv4Addr::new(100, 64, 99, 99)),
        IpAddr::V4(Ipv4Addr::new(100, 127, 255, 254)),
    ] {
        assert_eq!(
            router.resolve_outbound(forbidden_dst, true),
            OutboundRoute::Drop,
            "overlay destination {forbidden_dst} must NEVER leak to exit node"
        );
        assert_eq!(
            router.resolve_outbound(forbidden_dst, false),
            OutboundRoute::Drop,
            "overlay destination {forbidden_dst} must NEVER leak to exit node when CGNAT disabled"
        );
    }
}

#[test]
fn router_rename_and_remove_peer_enforce_uniqueness_and_cleanup_all_indices() {
    let settings = VpnSettings::default();
    let local = LocalIdentity::from_node_id(
        NodeId([0x01; 48]),
        Some("macbook"),
        "127.0.0.1:51820".parse().unwrap(),
        &settings,
    );
    let mut router = Router::new(local, settings.clone());
    let id_a = NodeId([0x0a; 48]);
    let id_b = NodeId([0x0b; 48]);
    let a_v6 = id_a.overlay_ipv6();
    let a_v4 = router
        .upsert_peer(id_a, Some("alpha"), None)
        .unwrap()
        .cgnat_ipv4;
    router.upsert_peer(id_b, Some("beta"), None).unwrap();

    // Rename alpha -> studio (clean)
    let (nid, old_name, new_name) = router.rename_peer("alpha", "  Studio.mesh ").unwrap();
    assert_eq!(nid, id_a);
    assert_eq!(old_name, "alpha");
    assert_eq!(new_name, "studio");
    assert_eq!(router.find_peer_id("alpha"), None);
    assert_eq!(router.find_peer_id("studio"), Some(id_a));

    // Rename beta -> studio collides with id_a -> deterministic suffix with short_id
    let (_, _, disambiguated) = router.rename_peer("beta", "studio").unwrap();
    assert!(
        disambiguated.starts_with("studio-"),
        "expected collision-safe disambiguated name, got {disambiguated}"
    );
    assert_eq!(router.find_peer_id(&disambiguated), Some(id_b));

    // Rename to empty/punctuation-only rejected
    assert!(router.rename_peer("studio", "   ---   ").is_err());

    // Authorize id_a as active exit, then remove it -> active_exit_node & all indices cleared
    assert!(router.set_peer_exit_allowed(id_a, true));
    router.set_active_exit_node(Some(id_a)).unwrap();
    let removed = router.remove_peer("studio").expect("expected removed peer");
    assert_eq!(removed.node_id, id_a);
    assert_eq!(router.active_exit_node(), None);
    assert!(router.peer(&id_a).is_none());
    assert_eq!(router.find_peer_id("studio"), None);
    assert_eq!(
        router.resolve_outbound(IpAddr::V6(a_v6), true),
        OutboundRoute::Drop
    );
    assert_eq!(
        router.resolve_outbound(IpAddr::V4(a_v4), true),
        OutboundRoute::Drop
    );
    assert_eq!(router.peer_count(), 1);
}

#[tokio::test]
async fn live_two_node_ping_rename_remove_preserves_seq_floor_and_hydrates_saved_names() {
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();

    let mut cfg_a = VpnConfig::new(dir_a.path(), "127.0.0.1:0".parse().unwrap());
    cfg_a.node_name = Some("ping-alpha".to_string());
    cfg_a.settings = VpnSettings::default().with_status_poll_interval(Duration::from_millis(50));

    let mut cfg_b = VpnConfig::new(dir_b.path(), "127.0.0.1:0".parse().unwrap());
    cfg_b.node_name = Some("ping-beta".to_string());
    cfg_b.settings = VpnSettings::default().with_status_poll_interval(Duration::from_millis(50));

    let eng_a = VpnEngine::new(cfg_a.clone()).unwrap();
    let eng_b = VpnEngine::new(cfg_b).unwrap();

    eng_a.start_async().await.unwrap();
    eng_b.start_async().await.unwrap();

    let b_id = eng_b.local_identity().unwrap().node_id;
    let b_uri = eng_b.share_uri_async(true, false, true).await.unwrap();
    eng_a.pair_uri_async(&b_uri).await.unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if eng_a.snapshot_json().contains("\"peers_online\":1")
            && eng_b.snapshot_json().contains("\"peers_online\":1")
        {
            break;
        }
        assert!(Instant::now() < deadline, "peers failed to connect");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // 1. Authenticated E2E live ping -> auto-pong populates last_ping_rtt_ms with 0 spoof/non-IP drops!
    let _nonce = eng_a.ping_peer_async(&b_id.to_string()).await.unwrap();
    let ping_deadline = Instant::now() + Duration::from_secs(5);
    let snap_after_ping = loop {
        let s = eng_a.snapshot_json();
        if !s.contains("\"last_ping_rtt_ms\":null") && s.contains("Ping reply (") {
            break s;
        }
        assert!(
            Instant::now() < ping_deadline,
            "did not observe live diagnostic pong RTT in snapshot:\n{s}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    };
    assert!(snap_after_ping.contains("\"spoof_drops_total\":0"));
    assert!(snap_after_ping.contains("\"non_ip_drops_total\":0"));
    assert!(snap_after_ping.contains("\"rekey_in_sec\":null"));
    assert!(snap_after_ping.contains("\"underlay_excluded_ips\":["));

    // Also confirm responder B did NOT count A's ping as a spoof or non-IP drop.
    let snap_b = eng_b.snapshot_json();
    assert!(snap_b.contains("\"spoof_drops_total\":0"));
    assert!(snap_b.contains("\"non_ip_drops_total\":0"));

    // 2. Rename peer live without restart, verify snapshot & persisted TSV.
    let new_name = eng_a.rename_peer(&b_id.to_string(), "studio-east").unwrap();
    assert_eq!(new_name, "studio-east");
    let snap_renamed = eng_a.snapshot_json();
    assert!(snap_renamed.contains("\"name\":\"studio-east\""));
    assert!(snap_renamed.contains("\"fqdn\":\"studio-east.mesh\""));

    // 3. Seed synthetic .seq and .floor markers if not already created, verify remove_peer deletes
    // ONLY .contact and .meta while strictly preserving .seq and .floor!
    let peers_dir = dir_a.path().join("peers");
    let pid_hex = b_id.to_string();
    let contact_path = peers_dir.join(format!("{pid_hex}.contact"));
    let meta_path = peers_dir.join(format!("{pid_hex}.meta"));
    let seq_path = peers_dir.join(format!("{pid_hex}.seq"));
    let floor_path = peers_dir.join(format!("{pid_hex}.floor"));
    assert!(contact_path.exists(), "expected DurableStore .contact file");
    // Depending on NodeId tie-break, eng_a may be initiator (.seq) or responder (.floor).
    // Ensure both exist on disk so we assert remove_peer preserves BOTH .seq and .floor.
    if !seq_path.exists() {
        std::fs::write(&seq_path, 7u64.to_be_bytes()).unwrap();
    }
    if !floor_path.exists() {
        std::fs::write(&floor_path, 42u64.to_be_bytes()).unwrap();
    }

    eng_a.remove_peer_async("studio-east").await.unwrap();
    assert!(
        !contact_path.exists(),
        ".contact must be deleted on remove_peer"
    );
    assert!(!meta_path.exists(), ".meta must be deleted on remove_peer");
    assert!(
        seq_path.exists(),
        ".seq MUST be preserved for anti-replay safety"
    );
    assert!(
        floor_path.exists(),
        ".floor MUST be preserved for anti-replay safety"
    );

    let snap_removed = eng_a.snapshot_json();
    assert!(snap_removed.contains("\"running\":true"));
    assert!(snap_removed.contains("\"peers_total\":0"));

    // 4. Test DurableStore::inspect_saved_peers name hydration on fresh engine without vpn_desktop_state.tsv.
    eng_a.stop_async().await.unwrap();
    eng_b.stop_async().await.unwrap();

    // Remove vpn_desktop_state.tsv from dir_b and write a .meta name via DurableStore if needed,
    // then open a brand-new VpnEngine on dir_b and verify peer name hydration!
    let tsv_b = dir_b.path().join("vpn_desktop_state.tsv");
    let _ = std::fs::remove_file(&tsv_b);
    {
        let store_b = ncmesh::store::DurableStore::open(dir_b.path()).unwrap();
        let a_pk = ncmesh::store::DurableStore::read_only_identity(dir_a.path(), None)
            .unwrap()
            .unwrap();
        store_b
            .save_peer(&a_pk, Some("hydrated-alpha"), &[], &[], &[])
            .unwrap();
    }
    let eng_b2 =
        VpnEngine::new(VpnConfig::new(dir_b.path(), "127.0.0.1:0".parse().unwrap())).unwrap();
    let hydrated_snap = eng_b2.snapshot_json();
    assert!(
        hydrated_snap.contains("\"name\":\"hydrated-alpha\""),
        "expected DurableStore saved peer name hydration on startup:\n{hydrated_snap}"
    );
}

#[test]
fn c_ffi_rename_remove_and_ping_peer_validate_args_and_operate_cleanly() {
    use ncmesh_vpn_core::ffi;

    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();

    let state_a_c = CString::new(dir_a.path().to_str().unwrap()).unwrap();
    let state_b_c = CString::new(dir_b.path().to_str().unwrap()).unwrap();
    let listen_c = CString::new("127.0.0.1:0").unwrap();
    let name_a_c = CString::new("ffi-a").unwrap();
    let name_b_c = CString::new("ffi-b").unwrap();

    let ha = unsafe {
        ffi::ncmesh_vpn_create(
            state_a_c.as_ptr(),
            std::ptr::null(),
            name_a_c.as_ptr(),
            listen_c.as_ptr(),
            false,
            false,
        )
    };
    let hb = unsafe {
        ffi::ncmesh_vpn_create(
            state_b_c.as_ptr(),
            std::ptr::null(),
            name_b_c.as_ptr(),
            listen_c.as_ptr(),
            false,
            false,
        )
    };
    assert!(!ha.is_null() && !hb.is_null());

    // Null / invalid args return ERR_INVALID_ARG
    let dummy_c = CString::new("peer").unwrap();
    assert_eq!(
        unsafe {
            ffi::ncmesh_vpn_rename_peer(std::ptr::null_mut(), dummy_c.as_ptr(), dummy_c.as_ptr())
        },
        ffi::NCMESH_VPN_ERR_INVALID_ARG
    );
    assert_eq!(
        unsafe { ffi::ncmesh_vpn_remove_peer(std::ptr::null_mut(), dummy_c.as_ptr()) },
        ffi::NCMESH_VPN_ERR_INVALID_ARG
    );
    assert_eq!(
        unsafe { ffi::ncmesh_vpn_ping_peer(ha, dummy_c.as_ptr()) },
        ffi::NCMESH_VPN_ERR_NOT_STARTED
    );

    assert_eq!(unsafe { ffi::ncmesh_vpn_start(ha) }, ffi::NCMESH_VPN_OK);
    assert_eq!(unsafe { ffi::ncmesh_vpn_start(hb) }, ffi::NCMESH_VPN_OK);

    let uri_ptr = unsafe { ffi::ncmesh_vpn_share_uri(hb, true, false, true) };
    assert!(!uri_ptr.is_null());
    assert_eq!(
        unsafe { ffi::ncmesh_vpn_pair_uri(ha, uri_ptr) },
        ffi::NCMESH_VPN_OK
    );
    unsafe { ffi::ncmesh_vpn_free_string(uri_ptr) };

    // Wait for connection
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let p = unsafe { ffi::ncmesh_vpn_snapshot_json(ha) };
        let snap = unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned();
        unsafe { ffi::ncmesh_vpn_free_string(p) };
        if snap.contains("\"peers_online\":1") {
            break;
        }
        assert!(Instant::now() < deadline, "FFI peers failed to connect");
        std::thread::sleep(Duration::from_millis(25));
    }

    // Rename via FFI
    let old_c = CString::new("ffi-b").unwrap();
    let renamed_c = CString::new("ffi-renamed").unwrap();
    assert_eq!(
        unsafe { ffi::ncmesh_vpn_rename_peer(ha, old_c.as_ptr(), renamed_c.as_ptr()) },
        ffi::NCMESH_VPN_OK
    );

    // Ping via FFI using the new name
    assert_eq!(
        unsafe { ffi::ncmesh_vpn_ping_peer(ha, renamed_c.as_ptr()) },
        ffi::NCMESH_VPN_OK
    );

    // Remove via FFI
    assert_eq!(
        unsafe { ffi::ncmesh_vpn_remove_peer(ha, renamed_c.as_ptr()) },
        ffi::NCMESH_VPN_OK
    );
    assert_eq!(
        unsafe { ffi::ncmesh_vpn_remove_peer(ha, renamed_c.as_ptr()) },
        ffi::NCMESH_VPN_ERR_NOT_FOUND
    );

    unsafe {
        ffi::ncmesh_vpn_destroy(ha);
        ffi::ncmesh_vpn_destroy(hb);
    }
}

#[tokio::test]
async fn live_hostname_add_relay_and_restore_defaults_do_not_restart_service() {
    let dir = tempdir().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = listener.local_addr().unwrap().port();
    let accept_task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            drop(stream);
        }
    });

    let mut cfg = VpnConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
    cfg.use_default_relays = false;
    cfg.settings = VpnSettings::default()
        .with_dns_lookup_timeout(Duration::from_millis(200))
        .with_relay_probe_timeout(Duration::from_millis(200));

    let eng = VpnEngine::new(cfg).unwrap();
    eng.start_async().await.unwrap();

    // Ephemeral port chosen by OS on first bind; a MeshService restart would rebind a different port.
    let initial_listen = eng.local_identity().unwrap().listen_addr;

    // Adding a hostname relay while running must NOT restart MeshService.
    let tcp_host = format!("localhost:{tcp_port}");
    eng.add_relay_async(&tcp_host, true).await.unwrap();
    assert_eq!(
        eng.local_identity().unwrap().listen_addr,
        initial_listen,
        "add_relay_async(hostname) must hot-register via DNS task without restarting MeshService"
    );

    // Wait for background DNS resolution + probe to mark localhost TCP relay healthy.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let snap = eng.snapshot_json();
        if snap.contains("\"healthy_relays\":1") && !snap.contains("\"ips\":\"Resolving…\"") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "hostname relay was not resolved/probed live:\n{snap}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Restoring default relays while running must also NOT restart MeshService.
    eng.restore_default_relays_async().await.unwrap();
    assert_eq!(
        eng.local_identity().unwrap().listen_addr,
        initial_listen,
        "restore_default_relays_async must not restart MeshService"
    );

    eng.stop_async().await.unwrap();
    accept_task.abort();
}

fn verify_ipv4_udp_checksums(pkt: &[u8]) {
    fn acc(mut sum: u32, data: &[u8]) -> u32 {
        let mut i = 0;
        while i + 1 < data.len() {
            sum = sum.wrapping_add(u32::from(u16::from_be_bytes([data[i], data[i + 1]])));
            i += 2;
        }
        if i < data.len() {
            sum = sum.wrapping_add(u32::from(data[i]) << 8);
        }
        sum
    }
    fn fin(mut sum: u32) -> u16 {
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    assert_eq!(fin(acc(0, &pkt[..ihl])), 0, "invalid IPv4 header checksum");
    let udp_len = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]);
    let mut sum = 0u32;
    sum = acc(sum, &pkt[12..16]);
    sum = acc(sum, &pkt[16..20]);
    sum = acc(sum, &[0, 17]);
    sum = acc(sum, &udp_len.to_be_bytes());
    sum = acc(sum, &pkt[ihl..ihl + usize::from(udp_len)]);
    assert_eq!(fin(sum), 0, "invalid IPv4 UDP checksum");
}

fn verify_ipv6_udp_checksum(pkt: &[u8]) {
    fn acc(mut sum: u32, data: &[u8]) -> u32 {
        let mut i = 0;
        while i + 1 < data.len() {
            sum = sum.wrapping_add(u32::from(u16::from_be_bytes([data[i], data[i + 1]])));
            i += 2;
        }
        if i < data.len() {
            sum = sum.wrapping_add(u32::from(data[i]) << 8);
        }
        sum
    }
    fn fin(mut sum: u32) -> u16 {
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }
    let payload_len = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
    let mut sum = 0u32;
    sum = acc(sum, &pkt[8..24]);
    sum = acc(sum, &pkt[24..40]);
    sum = acc(sum, &(payload_len as u32).to_be_bytes());
    sum = acc(sum, &[0, 0, 0, 17]);
    sum = acc(sum, &pkt[40..40 + payload_len]);
    assert_eq!(fin(sum), 0, "invalid IPv6 UDP checksum");
}

#[tokio::test]
async fn two_node_canonical_to_shifted_ipv4_and_ipv6_translation_with_anti_spoof() {
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();

    let shifted_v6 = Ipv6Cidr::parse_cidr("fd6e::/16").unwrap();
    let shifted_v4 = Ipv4Cidr::parse_cidr("198.18.0.0/15").unwrap();
    let shifted_plan = AddressSpacePlan::from_prefixes(
        shifted_v6,
        Some(shifted_v4),
        Some("Shifted from fd00::/16 (overlaps utun9: fd00:1234::/64)".to_string()),
        Some("Shifted from 100.64.0.0/10 (overlaps utun4: 100.64.0.6/32)".to_string()),
    );

    let mut cfg_a = VpnConfig::new(dir_a.path(), "127.0.0.1:0".parse::<SocketAddr>().unwrap());
    cfg_a.node_name = Some("alpha".to_string());
    cfg_a.address_space_override = Some(AddressSpacePlan::canonical());
    cfg_a.settings = VpnSettings::default().with_status_poll_interval(Duration::from_millis(50));

    let mut cfg_b = VpnConfig::new(dir_b.path(), "127.0.0.1:0".parse::<SocketAddr>().unwrap());
    cfg_b.node_name = Some("beta".to_string());
    cfg_b.address_space_override = Some(shifted_plan);
    cfg_b.settings = VpnSettings::default().with_status_poll_interval(Duration::from_millis(50));

    let eng_a = VpnEngine::new(cfg_a).unwrap();
    let eng_b = VpnEngine::new(cfg_b).unwrap();

    let (tx_a_in, mut rx_a_in) = tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, u8)>();
    let (tx_b_in, mut rx_b_in) = tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, u8)>();
    eng_a.set_inbound_callback(Some(Arc::new(move |pkt, af| {
        let _ = tx_a_in.send((pkt.to_vec(), af));
    })));
    eng_b.set_inbound_callback(Some(Arc::new(move |pkt, af| {
        let _ = tx_b_in.send((pkt.to_vec(), af));
    })));

    eng_a.start_async().await.unwrap();
    eng_b.start_async().await.unwrap();

    let id_a = eng_a.local_identity().unwrap();
    let id_b = eng_b.local_identity().unwrap();

    // Node A is canonical (`fd00::/16` + `100.64.0.0/10`), Node B is shifted (`fd6e::/16` + `198.18.0.0/15`).
    assert!(AddressSpacePlan::canonical_ipv6_cidr().contains(id_a.overlay_ipv6));
    assert!(AddressSpacePlan::canonical_ipv4_cidr().contains(id_a.cgnat_ipv4));
    assert!(shifted_v6.contains(id_b.overlay_ipv6));
    assert!(shifted_v4.contains(id_b.cgnat_ipv4));
    assert_eq!(id_b.canonical_ipv6, id_b.node_id.overlay_ipv6());

    let uri_b = eng_b.share_uri_async(true, false, true).await.unwrap();
    eng_a.pair_uri_async(&uri_b).await.unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let snap_a = eng_a.snapshot_json();
        let snap_b = eng_b.snapshot_json();
        if snap_a.contains("\"peers_online\":1") && snap_b.contains("\"peers_online\":1") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "canonical <-> shifted nodes failed to connect:\nA={snap_a}\nB={snap_b}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Verify snapshot & diagnostics expose shifted address-space metadata on Node B.
    let snap_b = eng_b.snapshot_json();
    for expected in [
        "\"overlay_ipv6_prefix\":\"fd6e::/16\"",
        "\"cgnat_ipv4_prefix\":\"198.18.0.0/15\"",
        "\"overlay_ipv6_dns\":\"fd6e::53\"",
        "\"cgnat_ipv4_dns\":\"198.18.0.53\"",
        "\"overlay_ipv6_shifted\":true",
        "\"cgnat_ipv4_shifted\":true",
        "overlaps utun4: 100.64.0.6/32",
        "overlaps utun9: fd00:1234::/64",
    ] {
        assert!(
            snap_b.contains(expected),
            "missing `{expected}` in Node B snapshot:\n{snap_b}"
        );
    }
    let diag_b = eng_b.diagnostics_text();
    assert!(diag_b.contains("overlay=fd6e::/16"));
    assert!(diag_b.contains("cgnat=198.18.0.0/15"));
    assert!(diag_b.contains("ipv4_shift:"));
    assert!(diag_b.contains("ipv6_shift:"));

    // Compute what each side sees for its peer in its own host address space:
    let default_settings = VpnSettings::default();
    let a_seen_by_b_v6 = shifted_v6.map_canonical_ipv6(id_a.canonical_ipv6);
    let a_seen_by_b_v4 = shifted_v4.derive_host_ip(&id_a.node_id, &default_settings);
    let b_seen_by_a_v6 = id_b.canonical_ipv6;
    let b_seen_by_a_v4 = id_b.canonical_ipv4;

    // 1. Shifted split-DNS REFUSED on Node B (`fd6e::53` and `198.18.0.53`).
    let q_ext = build_dns_query(0x1111, "example.com", 1);
    let dns_v4_pkt = build_ipv4_udp_packet(
        id_b.cgnat_ipv4,
        Ipv4Addr::new(198, 18, 0, 53),
        51000,
        53,
        &q_ext,
    );
    eng_b.inject_outbound_packet(&dns_v4_pkt).unwrap();
    let (dns_rep4, af4) = tokio::time::timeout(Duration::from_secs(2), rx_b_in.recv())
        .await
        .expect("shifted v4 DNS REFUSED timeout")
        .unwrap();
    assert_eq!(af4, 4);
    assert_eq!(u16::from_be_bytes([dns_rep4[30], dns_rep4[31]]) & 0x000f, 5);

    // 2. IPv4 UDP: Node A (canonical 100.64/10) -> Node B (shifted 198.18/15)
    let payload_v4_ab = b"canonical-to-shifted-ipv4-payload";
    let pkt_v4_ab =
        build_ipv4_udp_packet(id_a.cgnat_ipv4, b_seen_by_a_v4, 41000, 41001, payload_v4_ab);
    eng_a.inject_outbound_packet(&pkt_v4_ab).unwrap();
    let (got_b_v4, af_b_v4) = tokio::time::timeout(Duration::from_secs(3), rx_b_in.recv())
        .await
        .expect("B did not receive translated IPv4 packet")
        .unwrap();
    assert_eq!(af_b_v4, 4);
    verify_ipv4_udp_checksums(&got_b_v4);
    let parsed_b_v4 = parse_ip_packet(&got_b_v4, &VpnSettings::default()).unwrap();
    assert_eq!(parsed_b_v4.src_ip, IpAddr::V4(a_seen_by_b_v4));
    assert_eq!(parsed_b_v4.dst_ip, IpAddr::V4(id_b.cgnat_ipv4));
    assert_eq!(&got_b_v4[parsed_b_v4.payload_offset + 8..], payload_v4_ab);

    // 3. IPv4 UDP: Node B (shifted 198.18/15) -> Node A (canonical 100.64/10)
    let payload_v4_ba = b"shifted-to-canonical-ipv4-reply";
    let pkt_v4_ba =
        build_ipv4_udp_packet(id_b.cgnat_ipv4, a_seen_by_b_v4, 41001, 41000, payload_v4_ba);
    eng_b.inject_outbound_packet(&pkt_v4_ba).unwrap();
    let (got_a_v4, af_a_v4) = tokio::time::timeout(Duration::from_secs(3), rx_a_in.recv())
        .await
        .expect("A did not receive translated IPv4 reply")
        .unwrap();
    assert_eq!(af_a_v4, 4);
    verify_ipv4_udp_checksums(&got_a_v4);
    let parsed_a_v4 = parse_ip_packet(&got_a_v4, &VpnSettings::default()).unwrap();
    assert_eq!(parsed_a_v4.src_ip, IpAddr::V4(b_seen_by_a_v4));
    assert_eq!(parsed_a_v4.dst_ip, IpAddr::V4(id_a.cgnat_ipv4));
    assert_eq!(&got_a_v4[parsed_a_v4.payload_offset + 8..], payload_v4_ba);

    // 4. IPv6 UDP: Node A (canonical fd00::/16) -> Node B (shifted fd6e::/16)
    let payload_v6_ab = b"canonical-to-shifted-ipv6-payload";
    let pkt_v6_ab = build_ipv6_udp_packet(
        id_a.overlay_ipv6,
        b_seen_by_a_v6,
        42000,
        42001,
        payload_v6_ab,
    );
    eng_a.inject_outbound_packet(&pkt_v6_ab).unwrap();
    let (got_b_v6, af_b_v6) = tokio::time::timeout(Duration::from_secs(3), rx_b_in.recv())
        .await
        .expect("B did not receive translated IPv6 packet")
        .unwrap();
    assert_eq!(af_b_v6, 6);
    verify_ipv6_udp_checksum(&got_b_v6);
    let parsed_b_v6 = parse_ip_packet(&got_b_v6, &VpnSettings::default()).unwrap();
    assert_eq!(parsed_b_v6.src_ip, IpAddr::V6(a_seen_by_b_v6));
    assert_eq!(parsed_b_v6.dst_ip, IpAddr::V6(id_b.overlay_ipv6));
    assert_eq!(&got_b_v6[parsed_b_v6.payload_offset + 8..], payload_v6_ab);

    // 5. IPv6 UDP: Node B (shifted fd6e::/16) -> Node A (canonical fd00::/16)
    let payload_v6_ba = b"shifted-to-canonical-ipv6-reply";
    let pkt_v6_ba = build_ipv6_udp_packet(
        id_b.overlay_ipv6,
        a_seen_by_b_v6,
        42001,
        42000,
        payload_v6_ba,
    );
    eng_b.inject_outbound_packet(&pkt_v6_ba).unwrap();
    let (got_a_v6, af_a_v6) = tokio::time::timeout(Duration::from_secs(3), rx_a_in.recv())
        .await
        .expect("A did not receive translated IPv6 reply")
        .unwrap();
    assert_eq!(af_a_v6, 6);
    verify_ipv6_udp_checksum(&got_a_v6);
    let parsed_a_v6 = parse_ip_packet(&got_a_v6, &VpnSettings::default()).unwrap();
    assert_eq!(parsed_a_v6.src_ip, IpAddr::V6(b_seen_by_a_v6));
    assert_eq!(parsed_a_v6.dst_ip, IpAddr::V6(id_a.overlay_ipv6));
    assert_eq!(&got_a_v6[parsed_a_v6.payload_offset + 8..], payload_v6_ba);

    // 6. Strict anti-spoof still holds on BOTH sides across shifted <-> canonical boundaries!
    let spoof_a_v4 = build_ipv4_udp_packet(
        Ipv4Addr::new(100, 64, 99, 99),
        b_seen_by_a_v4,
        43000,
        43001,
        b"spoof4",
    );
    let spoof_a_v6 = build_ipv6_udp_packet(
        "fd00:dead::99".parse().unwrap(),
        b_seen_by_a_v6,
        43002,
        43003,
        b"spoof6",
    );
    let sentinel_b = build_ipv6_udp_packet(
        id_a.overlay_ipv6,
        b_seen_by_a_v6,
        43004,
        43005,
        b"sentinel-b",
    );
    eng_a.inject_outbound_packet(&spoof_a_v4).unwrap();
    eng_a.inject_outbound_packet(&spoof_a_v6).unwrap();
    eng_a.inject_outbound_packet(&sentinel_b).unwrap();
    let (got_sb, _) = tokio::time::timeout(Duration::from_secs(3), rx_b_in.recv())
        .await
        .expect("B did not receive sentinel")
        .unwrap();
    assert_eq!(&got_sb[48..], b"sentinel-b");
    assert!(eng_b.diagnostics_text().contains("spoof_drops=2"));

    let spoof_b_v4 = build_ipv4_udp_packet(
        Ipv4Addr::new(198, 18, 99, 99),
        a_seen_by_b_v4,
        44000,
        44001,
        b"spoof4b",
    );
    let spoof_b_v6 = build_ipv6_udp_packet(
        "fd6e:dead::99".parse().unwrap(),
        a_seen_by_b_v6,
        44002,
        44003,
        b"spoof6b",
    );
    let sentinel_a = build_ipv6_udp_packet(
        id_b.overlay_ipv6,
        a_seen_by_b_v6,
        44004,
        44005,
        b"sentinel-a",
    );
    eng_b.inject_outbound_packet(&spoof_b_v4).unwrap();
    eng_b.inject_outbound_packet(&spoof_b_v6).unwrap();
    eng_b.inject_outbound_packet(&sentinel_a).unwrap();
    let (got_sa, _) = tokio::time::timeout(Duration::from_secs(3), rx_a_in.recv())
        .await
        .expect("A did not receive sentinel")
        .unwrap();
    assert_eq!(&got_sa[48..], b"sentinel-a");
    assert!(eng_a.diagnostics_text().contains("spoof_drops=2"));

    eng_a.stop_async().await.unwrap();
    eng_b.stop_async().await.unwrap();
}

#[test]
fn ipv4_exhaustion_auto_disables_cgnat_and_exposes_unavailable_in_snapshot() {
    let dir = tempdir().unwrap();
    let mut cfg = VpnConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
    cfg.address_space_override = Some(AddressSpacePlan::from_prefixes(
        AddressSpacePlan::canonical_ipv6_cidr(),
        None,
        None,
        Some("All IPv4 overlay candidates conflicted; using IPv6-only overlay".to_string()),
    ));
    let eng = VpnEngine::new(cfg).unwrap();

    let snap = eng.snapshot_json();
    assert!(snap.contains("\"cgnat_ipv4_enabled\":false"), "{snap}");
    assert!(
        snap.contains("\"cgnat_ipv4_prefix\":\"unavailable\""),
        "{snap}"
    );
    assert!(snap.contains("\"cgnat_ipv4_dns\":null"), "{snap}");
    assert!(snap.contains("\"cgnat_ipv4_shifted\":true"), "{snap}");
    assert!(snap.contains("IPv6-only"), "{snap}");

    // Attempting to re-enable CGNAT IPv4 when unavailable must stay disabled safely.
    eng.set_cgnat_ipv4(true).unwrap();
    let snap2 = eng.snapshot_json();
    assert!(snap2.contains("\"cgnat_ipv4_enabled\":false"), "{snap2}");
}

#[test]
fn shifted_exit_node_routing_never_leaks_canonical_or_active_overlay_prefixes() {
    let settings = VpnSettings::default();
    let shifted_plan = AddressSpacePlan::from_prefixes(
        Ipv6Cidr::parse_cidr("fd6e::/16").unwrap(),
        Some(Ipv4Cidr::parse_cidr("198.18.0.0/15").unwrap()),
        Some("test v6 shift".to_string()),
        Some("test v4 shift".to_string()),
    );
    let local_id = NodeId([0x11; 48]);
    let exit_id = NodeId([0x22; 48]);
    let local = LocalIdentity::from_node_id_with_plan(
        local_id,
        Some("client-mac"),
        "127.0.0.1:51820".parse().unwrap(),
        &shifted_plan,
        &settings,
    );
    let mut router = Router::with_address_space(local, shifted_plan, settings);
    router.upsert_peer(exit_id, Some("exit-box"), None).unwrap();
    assert!(router.set_peer_exit_allowed(exit_id, true));
    router.set_active_exit_node(Some(exit_id)).unwrap();

    // Public internet destinations still route via Exit Node
    assert_eq!(
        router.resolve_outbound(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), true),
        OutboundRoute::ExitNode(exit_id)
    );
    assert_eq!(
        router.resolve_outbound(IpAddr::V6("2606:4700:4700::1111".parse().unwrap()), true),
        OutboundRoute::ExitNode(exit_id)
    );

    // BOTH canonical and active shifted overlay prefixes MUST Drop (never leak to Exit Node!)
    for forbidden in [
        IpAddr::V6("fd00::53".parse().unwrap()),
        IpAddr::V6("fd00:dead::1".parse().unwrap()),
        IpAddr::V6("fd6e::53".parse().unwrap()),
        IpAddr::V6("fd6e:dead::1".parse().unwrap()),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 53)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 9, 9)),
        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 53)),
        IpAddr::V4(Ipv4Addr::new(198, 19, 42, 42)),
    ] {
        assert_eq!(
            router.resolve_outbound(forbidden, true),
            OutboundRoute::Drop,
            "overlay destination {forbidden} must NEVER leak to exit node"
        );
    }
}

#[test]
fn subdomain_dns_does_not_collapse_dots_into_subhost_peer() {
    use ncmesh_vpn_core::DnsLookup;
    let settings = VpnSettings::default();
    let local = LocalIdentity::from_node_id(
        NodeId([0x01; 48]),
        Some("macbook"),
        "127.0.0.1:51820".parse().unwrap(),
        &settings,
    );
    let mut router = Router::new(local.clone(), settings.clone());
    let subhost_id = NodeId([0x22; 48]);
    let host_id = NodeId([0x33; 48]);

    // Case 1: Only `subhost` exists (NO peer named `host`).
    // Querying `sub.host.mesh` MUST return NXDOMAIN (rcode 3), NOT resolve to `subhost`!
    router
        .upsert_peer(subhost_id, Some("subhost"), None)
        .unwrap();
    let q_sub_host = build_dns_query(0x7777, "sub.host.mesh", 28);
    let pkt = build_ipv6_udp_packet(
        local.overlay_ipv6,
        settings.dns().server_ipv6(),
        53000,
        53,
        &q_sub_host,
    );
    let parsed = parse_ip_packet(&pkt, &settings).unwrap();
    let SplitDnsOutcome::Reply { packet: rep, af } = maybe_answer_mesh_dns(
        &pkt,
        &parsed,
        &router,
        true,
        settings.dns().server_ipv6(),
        Some(settings.dns().server_ipv4()),
        &settings,
    ) else {
        panic!("expected DNS reply for sub.host.mesh");
    };
    assert_eq!(af, 6);
    assert_eq!(
        u16::from_be_bytes([rep[50], rep[51]]) & 0x000f,
        3,
        "sub.host.mesh must return NXDOMAIN when only `subhost` exists"
    );
    assert_eq!(router.lookup_mesh_host("sub.host"), None);

    // Case 2: Add `host` alongside `subhost`. `sub.host.mesh` MUST resolve strictly to `host`!
    router.upsert_peer(host_id, Some("host"), None).unwrap();
    let host_v6 = router.peer(&host_id).unwrap().overlay_ipv6;
    let subhost_v6 = router.peer(&subhost_id).unwrap().overlay_ipv6;
    assert_ne!(host_v6, subhost_v6);

    let SplitDnsOutcome::Reply { packet: rep2, .. } = maybe_answer_mesh_dns(
        &pkt,
        &parsed,
        &router,
        true,
        settings.dns().server_ipv6(),
        Some(settings.dns().server_ipv4()),
        &settings,
    ) else {
        panic!("expected DNS reply for sub.host.mesh");
    };
    assert_eq!(u16::from_be_bytes([rep2[50], rep2[51]]) & 0x000f, 0);
    let ans_v6_bytes: [u8; 16] = rep2[rep2.len() - 16..].try_into().unwrap();
    assert_eq!(Ipv6Addr::from(ans_v6_bytes), host_v6);
    assert_eq!(
        router.lookup_mesh_host("sub.host").map(|(v6, _)| v6),
        Some(host_v6)
    );
    assert_eq!(
        router.lookup_mesh_host("subhost").map(|(v6, _)| v6),
        Some(subhost_v6)
    );
}

#[test]
fn uri_preview_fast_fails_oversized_input_before_redaction() {
    let settings = VpnSettings::default();
    let max_len = settings.limits().max_ffi_uri_len();
    let oversized = format!(
        "ncmesh://priv_{}@relay.example.com:443?secret=topsecret",
        "a".repeat(max_len + 1024)
    );
    assert!(oversized.len() > max_len);

    let preview = UriPreview::parse(&oversized, &settings);
    assert!(!preview.valid);
    assert_eq!(
        preview.error.as_deref(),
        Some("URI exceeds maximum allowed length")
    );
    assert!(
        preview.redacted_uri.is_empty(),
        "oversized URI must fail before calling redact_uri"
    );
    assert!(!preview.has_query_params);
}

#[tokio::test]
async fn sandboxed_sysx_handoff_exports_probe_source_conflicts_and_route_event() {
    use ncmesh_vpn_core::{
        HostOccupiedRanges, HostProbeMetadata, merge_occupied_ranges, parse_occupied_cidrs,
        select_address_space,
    };

    let settings = VpnSettings::default();
    let mut base = HostOccupiedRanges {
        ipv4: vec![(
            "utun4".into(),
            Ipv4Cidr::parse_cidr("100.64.0.6/32").unwrap(),
        )],
        ipv6: vec![],
        sysctl_routes_readable: false,
        host_handoff_routes_count: 0,
        probe_source_summary: HostProbeMetadata::build_summary(false, 0),
        ..HostOccupiedRanges::default()
    };
    let handoff = parse_occupied_cidrs("en0\t198.18.0.0/15\n", &settings);
    merge_occupied_ranges(&mut base, &handoff, &[], &[]);
    let plan = select_address_space(&base, &settings);
    assert_eq!(
        plan.ipv4_prefix,
        Some(Ipv4Cidr::parse_cidr("172.31.0.0/16").unwrap())
    );
    assert_eq!(plan.detected_conflicts.len(), 2);

    let dir = tempdir().unwrap();
    let mut cfg = VpnConfig::new(dir.path(), "127.0.0.1:0".parse().unwrap());
    cfg.address_space_override = Some(plan);
    let eng = VpnEngine::new(cfg).unwrap();
    eng.start_async().await.unwrap();

    let snap = eng.snapshot_json();
    assert!(
        snap.contains("\"overlay_ipv6_prefix\":\"fd00::/16\""),
        "{snap}"
    );
    assert!(
        snap.contains("\"cgnat_ipv4_prefix\":\"172.31.0.0/16\""),
        "{snap}"
    );
    let expected_probe = format!(
        "\"address_space_probe_source\":\"{}\"",
        ncmesh_vpn_core::HostProbeMetadata::build_summary(false, 1)
    );
    assert!(snap.contains(&expected_probe), "{snap}");
    assert!(
        snap.contains("100.64.0.0/10 skipped — overlaps utun4 (100.64.0.6/32)"),
        "{snap}"
    );
    assert!(
        snap.contains("198.18.0.0/15 skipped — overlaps en0 (198.18.0.0/15)"),
        "{snap}"
    );
    assert!(
        snap.contains("Address space: fd00::/16 · 172.31.0.0/16"),
        "{snap}"
    );
    assert!(
        snap.contains("Probe: getifaddrs + host handoff (1 route)"),
        "{snap}"
    );

    let diag = eng.diagnostics_text();
    assert!(
        diag.contains("address_space_probe_source: getifaddrs + host handoff (1 route)"),
        "{diag}"
    );
    assert!(
        diag.contains(
            "address_space_conflict: 100.64.0.0/10 skipped — overlaps utun4 (100.64.0.6/32)"
        ),
        "{diag}"
    );
    assert!(
        diag.contains(
            "address_space_conflict: 198.18.0.0/15 skipped — overlaps en0 (198.18.0.0/15)"
        ),
        "{diag}"
    );

    eng.stop_async().await.unwrap();
}

#[test]
fn ffi_probe_host_occupied_cidrs_and_create_with_host_routes() {
    use std::ffi::{CStr, CString};

    use ncmesh_vpn_core::ffi::{
        ncmesh_vpn_create_with_host_routes, ncmesh_vpn_destroy, ncmesh_vpn_free_string,
        ncmesh_vpn_probe_host_occupied_cidrs, ncmesh_vpn_snapshot_json,
    };
    use ncmesh_vpn_core::parse_occupied_cidrs;

    // 1. Live smoke test of host route probing C ABI.
    let raw_ptr = ncmesh_vpn_probe_host_occupied_cidrs();
    assert!(
        !raw_ptr.is_null(),
        "probe_host_occupied_cidrs returned NULL"
    );
    let probed = unsafe { CStr::from_ptr(raw_ptr) }
        .to_str()
        .unwrap()
        .to_string();
    unsafe { ncmesh_vpn_free_string(raw_ptr) };

    let settings = VpnSettings::default();
    assert!(probed.len() <= settings.addr_space().max_handoff_cidrs_bytes());
    let parsed = parse_occupied_cidrs(&probed, &settings);
    #[cfg(any(unix, windows))]
    assert!(
        !parsed.ipv4.is_empty() || !parsed.ipv6.is_empty(),
        "expected non-empty host routes from live probe, got: {probed:?}"
    );

    // 2. Passing synthetic handoff routes via ncmesh_vpn_create_with_host_routes skips both 100.64 & 198.18.
    let dir = tempdir().unwrap();
    let state_dir_c = CString::new(dir.path().to_str().unwrap()).unwrap();
    let node_name_c = CString::new("handoff-mac").unwrap();
    let listen_c = CString::new("127.0.0.1:0").unwrap();
    let extra_c = CString::new("utun4\t100.64.0.6/32\nen0\t198.18.0.0/15\n").unwrap();

    let handle = unsafe {
        ncmesh_vpn_create_with_host_routes(
            state_dir_c.as_ptr(),
            std::ptr::null(),
            node_name_c.as_ptr(),
            listen_c.as_ptr(),
            false,
            false,
            extra_c.as_ptr(),
        )
    };
    assert!(!handle.is_null(), "create_with_host_routes returned NULL");

    let snap_ptr = unsafe { ncmesh_vpn_snapshot_json(handle) };
    assert!(!snap_ptr.is_null());
    let snap = unsafe { CStr::from_ptr(snap_ptr) }
        .to_str()
        .unwrap()
        .to_string();
    unsafe { ncmesh_vpn_free_string(snap_ptr) };
    unsafe { ncmesh_vpn_destroy(handle) };

    assert!(snap.contains("\"address_space_probe_source\":"), "{snap}");
    assert!(snap.contains("host handoff (2 routes)"), "{snap}");
    assert!(snap.contains("\"address_space_conflicts\":["), "{snap}");
    assert!(snap.contains("100.64.0.0/10 skipped"), "{snap}");
    assert!(snap.contains("198.18.0.0/15 skipped"), "{snap}");
    assert!(
        !snap.contains("\"cgnat_ipv4_prefix\":\"100.64.0.0/10\""),
        "{snap}"
    );
    assert!(
        !snap.contains("\"cgnat_ipv4_prefix\":\"198.18.0.0/15\""),
        "{snap}"
    );

    // 3. Oversized extra_occupied_cidrs is safely rejected with NULL at the FFI boundary.
    let oversized_len = settings.addr_space().max_handoff_cidrs_bytes() + 16;
    let oversized_c = CString::new("a".repeat(oversized_len)).unwrap();
    let rejected = unsafe {
        ncmesh_vpn_create_with_host_routes(
            state_dir_c.as_ptr(),
            std::ptr::null(),
            node_name_c.as_ptr(),
            listen_c.as_ptr(),
            false,
            false,
            oversized_c.as_ptr(),
        )
    };
    assert!(
        rejected.is_null(),
        "oversized extra_occupied_cidrs must be rejected"
    );
}

#[test]
fn exit_server_destination_validation_and_router_policy_enforce_anti_spoof() {
    let settings = VpnSettings::default();
    assert!(!settings.exit_server().default_enabled());

    let shifted_plan = AddressSpacePlan::from_prefixes(
        Ipv6Cidr::parse_cidr("fd6e::/16").unwrap(),
        Some(Ipv4Cidr::parse_cidr("198.18.0.0/15").unwrap()),
        Some("test shift v6".to_string()),
        Some("test shift v4".to_string()),
    );

    let local_id = NodeId([0x11; 48]);
    let peer_auth_id = NodeId([0x22; 48]);
    let peer_unauth_id = NodeId([0x33; 48]);

    let local = LocalIdentity::from_node_id_with_plan(
        local_id,
        Some("exit-srv"),
        "127.0.0.1:0".parse().unwrap(),
        &shifted_plan,
        &settings,
    );
    let mut router =
        Router::with_address_space(local.clone(), shifted_plan.clone(), settings.clone());
    assert!(!router.exit_server());
    router.set_exit_server(true);
    assert!(router.exit_server());

    let auth_v6 = router
        .upsert_peer(peer_auth_id, Some("alice"), None)
        .unwrap()
        .overlay_ipv6;
    let auth_v4 = router.peer(&peer_auth_id).unwrap().cgnat_ipv4;
    let unauth_v6 = router
        .upsert_peer(peer_unauth_id, Some("bob"), None)
        .unwrap()
        .overlay_ipv6;
    let unauth_v4 = router.peer(&peer_unauth_id).unwrap().cgnat_ipv4;
    router.set_peer_exit_allowed(peer_auth_id, true);

    assert!(router.is_authorized_exit_client(&peer_auth_id));
    assert!(!router.is_authorized_exit_client(&peer_unauth_id));

    // 1. validate_inbound_destination: external dst allowed ONLY when exit_server && peer authorized.
    let ext4 = build_ipv4_udp_packet(
        router.peer(&peer_auth_id).unwrap().canonical_ipv4,
        Ipv4Addr::new(1, 1, 1, 1),
        50000,
        443,
        b"hi",
    );
    let p_ext4 = parse_ip_packet(&ext4, &settings).unwrap();
    assert_eq!(
        validate_inbound_destination(
            &p_ext4,
            local.canonical_ipv6,
            Some(local.canonical_ipv4),
            false,
            false,
            false,
            &shifted_plan,
            &settings,
        ),
        AntiSpoofVerdict::DropSpoofed,
        "client mode must reject inbound packets destined for external IPs"
    );
    assert_eq!(
        validate_inbound_destination(
            &p_ext4,
            local.canonical_ipv6,
            Some(local.canonical_ipv4),
            false,
            true,
            false,
            &shifted_plan,
            &settings,
        ),
        AntiSpoofVerdict::DropSpoofed,
        "exit server must reject external dst from unauthorized peer"
    );
    assert_eq!(
        validate_inbound_destination(
            &p_ext4,
            local.canonical_ipv6,
            Some(local.canonical_ipv4),
            false,
            true,
            true,
            &shifted_plan,
            &settings,
        ),
        AntiSpoofVerdict::Allow,
        "exit server must allow external IPv4 dst from authorized peer"
    );

    let ext6 = build_ipv6_udp_packet(
        router.peer(&peer_auth_id).unwrap().canonical_ipv6,
        "2606:4700:4700::1111".parse().unwrap(),
        50000,
        443,
        b"hi6",
    );
    let p_ext6 = parse_ip_packet(&ext6, &settings).unwrap();
    assert_eq!(
        validate_inbound_destination(
            &p_ext6,
            local.canonical_ipv6,
            Some(local.canonical_ipv4),
            false,
            true,
            true,
            &shifted_plan,
            &settings,
        ),
        AntiSpoofVerdict::Allow,
        "exit server must allow external IPv6 dst from authorized peer"
    );

    // Forbidden destinations must ALWAYS be rejected even for authorized exit clients.
    for forbidden_v4 in [
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::BROADCAST,
        Ipv4Addr::new(169, 254, 169, 254),
        Ipv4Addr::new(224, 0, 0, 1),
        Ipv4Addr::new(100, 64, 0, 53),
        Ipv4Addr::new(198, 18, 0, 53),
        router.peer(&peer_unauth_id).unwrap().canonical_ipv4,
        unauth_v4,
    ] {
        let pkt = build_ipv4_udp_packet(
            router.peer(&peer_auth_id).unwrap().canonical_ipv4,
            forbidden_v4,
            40000,
            53,
            b"bad",
        );
        let parsed = parse_ip_packet(&pkt, &settings).unwrap();
        assert_eq!(
            validate_inbound_destination(
                &parsed,
                local.canonical_ipv6,
                Some(local.canonical_ipv4),
                false,
                true,
                true,
                &shifted_plan,
                &settings,
            ),
            AntiSpoofVerdict::DropSpoofed,
            "exit server MUST reject forbidden IPv4 dst {forbidden_v4}"
        );
    }
    for forbidden_v6 in [
        Ipv6Addr::LOCALHOST,
        Ipv6Addr::UNSPECIFIED,
        "fe80::1".parse::<Ipv6Addr>().unwrap(),
        "ff02::1".parse::<Ipv6Addr>().unwrap(),
        "fd00::53".parse::<Ipv6Addr>().unwrap(),
        "fd6e::53".parse::<Ipv6Addr>().unwrap(),
        "::ffff:127.0.0.1".parse::<Ipv6Addr>().unwrap(),
        "::ffff:1.1.1.1".parse::<Ipv6Addr>().unwrap(),
        router.peer(&peer_unauth_id).unwrap().canonical_ipv6,
        unauth_v6,
    ] {
        assert!(!is_valid_exit_ip(
            IpAddr::V6(forbidden_v6),
            &shifted_plan,
            &settings
        ));
        let pkt = build_ipv6_udp_packet(
            router.peer(&peer_auth_id).unwrap().canonical_ipv6,
            forbidden_v6,
            40000,
            53,
            b"bad6",
        );
        let parsed = parse_ip_packet(&pkt, &settings).unwrap();
        assert_eq!(
            validate_inbound_destination(
                &parsed,
                local.canonical_ipv6,
                Some(local.canonical_ipv4),
                false,
                true,
                true,
                &shifted_plan,
                &settings,
            ),
            AntiSpoofVerdict::DropSpoofed,
            "exit server MUST reject forbidden IPv6 dst {forbidden_v6}"
        );
    }

    // 2. Router::resolve_outbound_with_src on exit server:
    // Local host -> any known peer (authorized or not) is allowed.
    assert_eq!(
        router.resolve_outbound_with_src(IpAddr::V4(local.cgnat_ipv4), IpAddr::V4(unauth_v4), true),
        OutboundRoute::Peer(peer_unauth_id)
    );
    assert_eq!(
        router.resolve_outbound_with_src(
            IpAddr::V6(local.overlay_ipv6),
            IpAddr::V6(unauth_v6),
            true
        ),
        OutboundRoute::Peer(peer_unauth_id)
    );

    // External public return packet -> authorized peer is allowed; unauthorized or unknown peer dropped.
    assert_eq!(
        router.resolve_outbound_with_src(
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(auth_v4),
            true
        ),
        OutboundRoute::Peer(peer_auth_id)
    );
    assert_eq!(
        router.resolve_outbound_with_src(
            IpAddr::V6("2606:4700:4700::1111".parse().unwrap()),
            IpAddr::V6(auth_v6),
            true
        ),
        OutboundRoute::Peer(peer_auth_id)
    );
    assert_eq!(
        router.resolve_outbound_with_src(
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(unauth_v4),
            true
        ),
        OutboundRoute::Drop
    );
    assert_eq!(
        router.resolve_outbound_with_src(
            IpAddr::V6("2606:4700:4700::1111".parse().unwrap()),
            IpAddr::V6(unauth_v6),
            true
        ),
        OutboundRoute::Drop
    );
    assert_eq!(
        router.resolve_outbound_with_src(
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 18, 99, 99)),
            true
        ),
        OutboundRoute::Drop
    );

    // Lateral peer-to-peer or loopback/link-local/DNS return src_ip -> ALWAYS dropped.
    for bad_src in [
        IpAddr::V4(unauth_v4),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(198, 18, 0, 53)),
        IpAddr::V6(unauth_v6),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6("fe80::1".parse().unwrap()),
        IpAddr::V6("fd6e::53".parse().unwrap()),
    ] {
        let dst = match bad_src {
            IpAddr::V4(_) => IpAddr::V4(auth_v4),
            IpAddr::V6(_) => IpAddr::V6(auth_v6),
        };
        assert_eq!(
            router.resolve_outbound_with_src(bad_src, dst, true),
            OutboundRoute::Drop,
            "exit server must drop non-external return src {bad_src}"
        );
    }
}

#[tokio::test]
async fn live_exit_server_dataplane_with_shifted_prefixes_and_anti_spoof() {
    let dir_client = tempdir().unwrap();
    let dir_server = tempdir().unwrap();

    // Client runs on canonical prefixes; Exit Server runs on shifted prefixes to verify
    // bidirectional RFC 1624 edge translation for exit egress + external return traffic!
    let mut cfg_client = VpnConfig::new(dir_client.path(), "127.0.0.1:0".parse().unwrap());
    cfg_client.node_name = Some("client-laptop".to_string());
    cfg_client.address_space_override = Some(AddressSpacePlan::canonical());

    let shifted_plan = AddressSpacePlan::from_prefixes(
        Ipv6Cidr::parse_cidr("fd6e::/16").unwrap(),
        Some(Ipv4Cidr::parse_cidr("198.18.0.0/15").unwrap()),
        Some("simulated exit-server v6 conflict".to_string()),
        Some("simulated exit-server v4 conflict".to_string()),
    );
    let mut cfg_server = VpnConfig::new(dir_server.path(), "127.0.0.1:0".parse().unwrap());
    cfg_server.node_name = Some("exit-gw".to_string());
    cfg_server.exit_server = true;
    cfg_server.address_space_override = Some(shifted_plan.clone());

    let client = VpnEngine::new(cfg_client).unwrap();
    let server = VpnEngine::new(cfg_server).unwrap();
    assert!(!client.is_exit_server());
    assert!(server.is_exit_server());

    let (tx_client_in, mut rx_client_in) = tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, u8)>();
    let (tx_server_in, mut rx_server_in) = tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, u8)>();
    client.set_inbound_callback(Some(Arc::new(move |pkt, af| {
        let _ = tx_client_in.send((pkt.to_vec(), af));
    })));
    server.set_inbound_callback(Some(Arc::new(move |pkt, af| {
        let _ = tx_server_in.send((pkt.to_vec(), af));
    })));

    client.start_async().await.unwrap();
    server.start_async().await.unwrap();

    let id_client = client.local_identity().unwrap();
    let id_server = server.local_identity().unwrap();
    let server_uri = server.share_uri_async(true, false, true).await.unwrap();
    client.pair_uri_async(&server_uri).await.unwrap();

    // Wait for live encrypted mesh session to connect.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if client.snapshot_json().contains("\"peers_online\":1")
            && server.snapshot_json().contains("\"peers_online\":1")
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "client <-> exit-server handshake timed out"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Client authorizes server as its Exit Node.
    client
        .set_peer_exit_allowed(&id_server.node_id.to_string(), true)
        .unwrap();
    client
        .set_exit_node(Some(&id_server.node_id.to_string()))
        .unwrap();

    let settings = VpnSettings::default();
    let client_host_v4_on_server = shifted_plan
        .ipv4_prefix
        .unwrap()
        .derive_host_ip(&id_client.node_id, &settings);
    let client_host_v6_on_server = shifted_plan
        .ipv6_prefix
        .map_canonical_ipv6(id_client.canonical_ipv6);

    // 1. BEFORE server authorizes client (`can_exit == false`):
    //    External egress from client MUST be dropped by server!
    let unauth_egress = build_ipv4_udp_packet(
        id_client.cgnat_ipv4,
        Ipv4Addr::new(1, 1, 1, 1),
        51000,
        53,
        b"unauth-exit",
    );
    client.inject_outbound_packet(&unauth_egress).unwrap();
    let mesh_sentinel = build_ipv6_udp_packet(
        id_client.overlay_ipv6,
        id_server.canonical_ipv6,
        51001,
        51002,
        b"sentinel-before-auth",
    );
    client.inject_outbound_packet(&mesh_sentinel).unwrap();
    let (got_sentinel, af_s) = tokio::time::timeout(Duration::from_secs(3), rx_server_in.recv())
        .await
        .expect("server did not receive sentinel")
        .unwrap();
    assert_eq!(af_s, 6);
    assert_eq!(&got_sentinel[48..], b"sentinel-before-auth");
    assert!(
        server.diagnostics_text().contains("spoof_drops=1"),
        "unauthorized exit egress must increment spoof_drops:\n{}",
        server.diagnostics_text()
    );

    //    Return packet on server addressed to unauthorized client MUST NOT be forwarded!
    let unauth_return = build_ipv4_udp_packet(
        Ipv4Addr::new(1, 1, 1, 1),
        client_host_v4_on_server,
        53,
        51000,
        b"unauth-return",
    );
    server.inject_outbound_packet(&unauth_return).unwrap();
    let server_to_client_sentinel = build_ipv6_udp_packet(
        id_server.overlay_ipv6,
        client_host_v6_on_server,
        51003,
        51004,
        b"server-sentinel",
    );
    server
        .inject_outbound_packet(&server_to_client_sentinel)
        .unwrap();
    let (got_cs, _) = tokio::time::timeout(Duration::from_secs(3), rx_client_in.recv())
        .await
        .expect("client did not receive server sentinel")
        .unwrap();
    assert_eq!(&got_cs[48..], b"server-sentinel");

    // 2. Grant exit authorization for client on Exit Server.
    server
        .set_peer_exit_allowed(&id_client.node_id.to_string(), true)
        .unwrap();

    // 3. IPv4 egress: Client -> Exit Server TUN (src translated to server's shifted 198.18/15, dst 1.1.1.1 intact).
    let egress_v4 = build_ipv4_udp_packet(
        id_client.cgnat_ipv4,
        Ipv4Addr::new(1, 1, 1, 1),
        52000,
        443,
        b"egress-v4-payload",
    );
    client.inject_outbound_packet(&egress_v4).unwrap();
    let (got_egress_v4, af_e4) = tokio::time::timeout(Duration::from_secs(3), rx_server_in.recv())
        .await
        .expect("server did not receive authorized IPv4 exit packet")
        .unwrap();
    assert_eq!(af_e4, 4);
    verify_ipv4_udp_checksums(&got_egress_v4);
    let parsed_e4 = parse_ip_packet(&got_egress_v4, &settings).unwrap();
    assert_eq!(parsed_e4.src_ip, IpAddr::V4(client_host_v4_on_server));
    assert_eq!(parsed_e4.dst_ip, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    assert_eq!(
        &got_egress_v4[parsed_e4.payload_offset + 8..],
        b"egress-v4-payload"
    );

    // 4. IPv6 egress: Client -> Exit Server TUN (src translated to fd6e::/16, dst 2606:4700:4700::1111 intact).
    let wan_v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
    let egress_v6 = build_ipv6_udp_packet(
        id_client.overlay_ipv6,
        wan_v6,
        52001,
        443,
        b"egress-v6-payload",
    );
    client.inject_outbound_packet(&egress_v6).unwrap();
    let (got_egress_v6, af_e6) = tokio::time::timeout(Duration::from_secs(3), rx_server_in.recv())
        .await
        .expect("server did not receive authorized IPv6 exit packet")
        .unwrap();
    assert_eq!(af_e6, 6);
    verify_ipv6_udp_checksum(&got_egress_v6);
    let parsed_e6 = parse_ip_packet(&got_egress_v6, &settings).unwrap();
    assert_eq!(parsed_e6.src_ip, IpAddr::V6(client_host_v6_on_server));
    assert_eq!(parsed_e6.dst_ip, IpAddr::V6(wan_v6));
    assert_eq!(
        &got_egress_v6[parsed_e6.payload_offset + 8..],
        b"egress-v6-payload"
    );

    // 5. External IPv4 return: Exit Server TUN -> Client (dst translated back to canonical 100.64/10, src 1.1.1.1 intact).
    let return_v4 = build_ipv4_udp_packet(
        Ipv4Addr::new(1, 1, 1, 1),
        client_host_v4_on_server,
        443,
        52000,
        b"return-v4-payload",
    );
    server.inject_outbound_packet(&return_v4).unwrap();
    let (got_ret_v4, af_r4) = tokio::time::timeout(Duration::from_secs(3), rx_client_in.recv())
        .await
        .expect("client did not receive IPv4 exit return packet")
        .unwrap();
    assert_eq!(af_r4, 4);
    verify_ipv4_udp_checksums(&got_ret_v4);
    let parsed_r4 = parse_ip_packet(&got_ret_v4, &settings).unwrap();
    assert_eq!(parsed_r4.src_ip, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    assert_eq!(parsed_r4.dst_ip, IpAddr::V4(id_client.cgnat_ipv4));
    assert_eq!(
        &got_ret_v4[parsed_r4.payload_offset + 8..],
        b"return-v4-payload"
    );

    // 6. External IPv6 return: Exit Server TUN -> Client (dst translated back to canonical fd00::/16).
    let return_v6 = build_ipv6_udp_packet(
        wan_v6,
        client_host_v6_on_server,
        443,
        52001,
        b"return-v6-payload",
    );
    server.inject_outbound_packet(&return_v6).unwrap();
    let (got_ret_v6, af_r6) = tokio::time::timeout(Duration::from_secs(3), rx_client_in.recv())
        .await
        .expect("client did not receive IPv6 exit return packet")
        .unwrap();
    assert_eq!(af_r6, 6);
    verify_ipv6_udp_checksum(&got_ret_v6);
    let parsed_r6 = parse_ip_packet(&got_ret_v6, &settings).unwrap();
    assert_eq!(parsed_r6.src_ip, IpAddr::V6(wan_v6));
    assert_eq!(parsed_r6.dst_ip, IpAddr::V6(id_client.overlay_ipv6));
    assert_eq!(
        &got_ret_v6[parsed_r6.payload_offset + 8..],
        b"return-v6-payload"
    );

    // 7. Anti-spoof on Exit Server STILL blocks spoofed src_ip over the wire even for an
    //    authorized exit client, AND blocks loopback/link-local return packets injected on server!
    let spoof_src = build_ipv4_udp_packet(
        Ipv4Addr::new(100, 64, 88, 88),
        Ipv4Addr::new(1, 1, 1, 1),
        52010,
        443,
        b"spoof-src",
    );
    let final_sentinel = build_ipv4_udp_packet(
        id_client.cgnat_ipv4,
        Ipv4Addr::new(8, 8, 8, 8),
        52014,
        53,
        b"final-sentinel",
    );
    client.inject_outbound_packet(&spoof_src).unwrap();
    client.inject_outbound_packet(&final_sentinel).unwrap();

    let (got_final, _) = tokio::time::timeout(Duration::from_secs(3), rx_server_in.recv())
        .await
        .expect("server did not receive final sentinel")
        .unwrap();
    assert_eq!(&got_final[28..], b"final-sentinel");

    // Loopback return src_ip on server must NOT be forwarded to client.
    let bad_return = build_ipv4_udp_packet(
        Ipv4Addr::LOCALHOST,
        client_host_v4_on_server,
        80,
        52015,
        b"loopback-return",
    );
    server.inject_outbound_packet(&bad_return).unwrap();
    let ok_return_sentinel = build_ipv4_udp_packet(
        Ipv4Addr::new(8, 8, 8, 8),
        client_host_v4_on_server,
        53,
        52014,
        b"return-sentinel",
    );
    server.inject_outbound_packet(&ok_return_sentinel).unwrap();
    let (got_ret_sentinel, _) = tokio::time::timeout(Duration::from_secs(3), rx_client_in.recv())
        .await
        .expect("client did not receive return sentinel")
        .unwrap();
    assert_eq!(&got_ret_sentinel[28..], b"return-sentinel");

    // 1 initial unauthorized egress + 1 spoofed src_ip = 2 spoof drops total!
    let srv_snap = server.snapshot_json();
    let srv_diag = server.diagnostics_text();
    assert!(srv_snap.contains("\"exit_server\":true"), "{srv_snap}");
    assert!(srv_snap.contains("\"spoof_drops\":2"), "{srv_snap}");
    assert!(srv_diag.contains("exit_server=true"), "{srv_diag}");
    assert!(srv_diag.contains("spoof_drops=2"), "{srv_diag}");

    client.stop_async().await.unwrap();
    server.stop_async().await.unwrap();
}

#[tokio::test]
async fn live_identity_backup_export_restore_and_reconnect_via_ffi() {
    use ncmesh_vpn_core::ffi;
    use std::ffi::{CStr, CString};

    let dir_a = tempdir().unwrap();
    let dir_a_restored = tempdir().unwrap();
    let dir_b = tempdir().unwrap();

    let mut cfg_a = VpnConfig::new(dir_a.path(), "127.0.0.1:0".parse().unwrap());
    cfg_a.node_name = Some("alpha".into());
    cfg_a.use_default_relays = false;
    let mut cfg_b = VpnConfig::new(dir_b.path(), "127.0.0.1:0".parse().unwrap());
    cfg_b.node_name = Some("beta".into());
    cfg_b.use_default_relays = false;

    let eng_a = VpnEngine::new(cfg_a).unwrap();
    let eng_b = VpnEngine::new(cfg_b).unwrap();
    eng_a.start_async().await.unwrap();
    eng_b.start_async().await.unwrap();

    let orig_a_id = eng_a.local_identity().unwrap().node_id;
    let orig_a_listen = eng_a.local_identity().unwrap().listen_addr;
    let uri_b = eng_b.share_uri_async(true, false, true).await.unwrap();
    eng_a.pair_uri_async(&uri_b).await.unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if eng_a.snapshot_json().contains("\"peers_online\":1")
            && eng_b.snapshot_json().contains("\"peers_online\":1")
        {
            break;
        }
        assert!(Instant::now() < deadline, "initial pairing timed out");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Stop node A cleanly before exporting its durable identity & peer counters.
    eng_a.stop_async().await.unwrap();

    // Export via C FFI (uses production 210,000 PBKDF2 iterations) and verify JSON envelope.
    let src_c = CString::new(dir_a.path().to_str().unwrap()).unwrap();
    let dst_c = CString::new(dir_a_restored.path().to_str().unwrap()).unwrap();
    let pass_c = CString::new("cross-os-backup-passphrase").unwrap();
    let bad_pass_c = CString::new("wrong-backup-passphrase").unwrap();

    let export_ptr = unsafe {
        ffi::ncmesh_vpn_export_identity_backup_json(
            src_c.as_ptr(),
            std::ptr::null(),
            pass_c.as_ptr(),
        )
    };
    assert!(!export_ptr.is_null());
    let export_json = unsafe { CStr::from_ptr(export_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { ffi::ncmesh_vpn_free_string(export_ptr) };
    assert!(export_json.contains("\"ok\":true"), "{export_json}");
    assert!(
        export_json.contains(&format!("\"node_id\":\"{orig_a_id}\"")),
        "{export_json}"
    );

    // Extract the escaped "armored" string value from the JSON response.
    let marker = "\"armored\":\"";
    let start = export_json.find(marker).unwrap() + marker.len();
    let end = export_json[start..].find("\",\"error\"").unwrap() + start;
    let armored = export_json[start..end].replace("\\n", "\n");
    let armored_c = CString::new(armored).unwrap();

    // Wrong passphrase must fail via FFI cleanly.
    let bad_ptr = unsafe {
        ffi::ncmesh_vpn_import_identity_backup_json(
            dst_c.as_ptr(),
            std::ptr::null(),
            armored_c.as_ptr(),
            bad_pass_c.as_ptr(),
        )
    };
    assert!(!bad_ptr.is_null());
    let bad_json = unsafe { CStr::from_ptr(bad_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { ffi::ncmesh_vpn_free_string(bad_ptr) };
    assert!(bad_json.contains("\"ok\":false"), "{bad_json}");

    // Correct passphrase restores full identity + peers + seq/floor into a brand-new dir.
    let import_ptr = unsafe {
        ffi::ncmesh_vpn_import_identity_backup_json(
            dst_c.as_ptr(),
            std::ptr::null(),
            armored_c.as_ptr(),
            pass_c.as_ptr(),
        )
    };
    assert!(!import_ptr.is_null());
    let import_json = unsafe { CStr::from_ptr(import_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { ffi::ncmesh_vpn_free_string(import_ptr) };
    assert!(import_json.contains("\"ok\":true"), "{import_json}");
    assert!(
        import_json.contains(&format!("\"node_id\":\"{orig_a_id}\"")),
        "{import_json}"
    );

    // Start a fresh engine on the restored directory (rebinding the same direct loopback port
    // since this test runs with no relays, so beta can reach alpha-restored even when beta is
    // the deterministic Initiator) and verify it derives the exact same NodeId and reconnects
    // without re-pairing!
    let mut cfg_a_restored = VpnConfig::new(dir_a_restored.path(), orig_a_listen.parse().unwrap());
    cfg_a_restored.node_name = Some("alpha-restored".into());
    cfg_a_restored.use_default_relays = false;
    let eng_a2 = VpnEngine::new(cfg_a_restored).unwrap();
    eng_a2.start_async().await.unwrap();
    assert_eq!(eng_a2.local_identity().unwrap().node_id, orig_a_id);
    let _ = eng_a2.reprobe_peer_async("beta").await;
    let _ = eng_b.reprobe_peer_async(&orig_a_id.to_string()).await;

    let reconnect_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if eng_a2.snapshot_json().contains("\"peers_online\":1") {
            break;
        }
        assert!(
            Instant::now() < reconnect_deadline,
            "restored identity failed to reconnect to beta without re-pairing: {}",
            eng_a2.snapshot_json()
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    eng_a2.stop_async().await.unwrap();
    eng_b.stop_async().await.unwrap();
}

#[test]
fn dns_bindings_validation_collisions_resolution_and_peer_removal() {
    let settings = VpnSettings::default().with_max_dns_bindings(3);
    let local = LocalIdentity::from_node_id(
        NodeId([0x01; 48]),
        Some("macbook"),
        "127.0.0.1:51820".parse().unwrap(),
        &settings,
    );
    let mut router = Router::new(local.clone(), settings.clone());

    let peer_a = NodeId([0x11; 48]);
    let peer_b = NodeId([0x22; 48]);
    router.upsert_peer(peer_a, Some("alpha"), None).unwrap();
    router.upsert_peer(peer_b, Some("beta"), None).unwrap();
    let (a_v6, a_v4) = {
        let p = router.peer(&peer_a).unwrap();
        (p.overlay_ipv6, p.cgnat_ipv4)
    };
    let (b_v6, b_v4) = {
        let p = router.peer(&peer_b).unwrap();
        (p.overlay_ipv6, p.cgnat_ipv4)
    };

    // Valid RFC 1035 labels (with/without trailing .mesh, mixed case, multi-label).
    assert_eq!(validate_dns_binding_label("api", &settings).unwrap(), "api");
    assert_eq!(
        validate_dns_binding_label("API.MESH", &settings).unwrap(),
        "api"
    );
    assert_eq!(
        validate_dns_binding_label("db.staging.mesh.", &settings).unwrap(),
        "db.staging"
    );

    // Invalid RFC 1035 labels strictly rejected.
    let overlong_label = "a".repeat(64);
    let too_many_sublabels = "a.b.c.d.e.f.g.h.i";
    for bad in [
        "",
        "   ",
        ".mesh",
        "-leading",
        "trailing-",
        "under_score",
        "a..b",
        ".leading-dot",
        "trailing-dot.",
        "has space",
        "café",
        overlong_label.as_str(),
        too_many_sublabels,
    ] {
        assert!(
            matches!(
                validate_dns_binding_label(bad, &settings),
                Err(VpnError::InvalidArgument(_))
            ),
            "expected InvalidArgument for {bad:?}"
        );
    }

    // Reject collisions with local hostname, local short_id, and another peer's primary hostname.
    assert!(matches!(
        router.bind_dns_name("macbook", "alpha"),
        Err(VpnError::InvalidArgument(_))
    ));
    assert!(matches!(
        router.bind_dns_name(&local.short_id, "alpha"),
        Err(VpnError::InvalidArgument(_))
    ));
    assert!(matches!(
        router.bind_dns_name("beta", "alpha"),
        Err(VpnError::InvalidArgument(_))
    ));
    assert!(matches!(
        router.bind_dns_name("api", "nonexistent-peer"),
        Err(VpnError::NotFound)
    ));

    // Bind single-label `api` and multi-label `db.staging` to alpha.
    let b1 = router.bind_dns_name("API.mesh", "alpha").unwrap();
    assert_eq!(b1.label, "api");
    assert_eq!(b1.fqdn, "api.mesh");
    assert_eq!(b1.node_id, peer_a);
    assert_eq!(b1.overlay_ipv6, a_v6);
    assert_eq!(b1.cgnat_ipv4, a_v4);

    let b2 = router
        .bind_dns_name("db.staging", &peer_a.to_string())
        .unwrap();
    assert_eq!(b2.label, "db.staging");
    assert_eq!(b2.fqdn, "db.staging.mesh");
    assert_eq!(b2.node_id, peer_a);

    // Resolve both via Router::resolve_dns and maybe_answer_mesh_dns (AAAA & A).
    assert_eq!(router.resolve_dns("api.mesh"), Some((a_v6, a_v4)));
    assert_eq!(router.resolve_dns("db.staging.mesh"), Some((a_v6, a_v4)));
    assert_eq!(router.resolve_dns("staging.mesh"), None);

    let dns_v6 = settings.dns().server_ipv6();
    let dns_v4_ip = settings.dns().server_ipv4();
    let dns_v4 = Some(dns_v4_ip);

    let q_aaaa = build_dns_query(0x3131, "db.staging.mesh", 28);
    let pkt6 = build_ipv6_udp_packet(local.overlay_ipv6, dns_v6, 51000, 53, &q_aaaa);
    let parsed6 = parse_ip_packet(&pkt6, &settings).unwrap();
    let SplitDnsOutcome::Reply { packet: rep6, af } =
        maybe_answer_mesh_dns(&pkt6, &parsed6, &router, true, dns_v6, dns_v4, &settings)
    else {
        panic!("expected AAAA reply for db.staging.mesh");
    };
    assert_eq!(af, 6);
    assert_eq!(&rep6[rep6.len() - 16..], &a_v6.octets());

    let q_a = build_dns_query(0x3232, "api.mesh", 1);
    let pkt4 = build_ipv4_udp_packet(local.cgnat_ipv4, dns_v4_ip, 51001, 53, &q_a);
    let parsed4 = parse_ip_packet(&pkt4, &settings).unwrap();
    let SplitDnsOutcome::Reply {
        packet: rep4,
        af: af4,
    } = maybe_answer_mesh_dns(&pkt4, &parsed4, &router, true, dns_v6, dns_v4, &settings)
    else {
        panic!("expected A reply for api.mesh");
    };
    assert_eq!(af4, 4);
    assert_eq!(&rep4[rep4.len() - 4..], &a_v4.octets());

    // Replacing an existing alias moves it cleanly to peer B without hitting capacity.
    let replaced = router.bind_dns_name("api", "beta").unwrap();
    assert_eq!(replaced.node_id, peer_b);
    assert_eq!(router.resolve_dns("api.mesh"), Some((b_v6, b_v4)));

    // Enforce max_dns_bindings = 3.
    router.bind_dns_name("cache", "beta").unwrap();
    assert!(matches!(
        router.bind_dns_name("overflow", "beta"),
        Err(VpnError::Busy)
    ));

    // Removing peer_a cleans up `db.staging`, while peer_b's `api` and `cache` stay intact.
    assert!(router.remove_peer("alpha").is_some());
    assert_eq!(router.resolve_dns("db.staging.mesh"), None);
    assert_eq!(router.resolve_dns("api.mesh"), Some((b_v6, b_v4)));
    assert_eq!(router.list_dns_bindings().len(), 2);

    // Unbind existing & missing.
    assert_eq!(router.unbind_dns_name("API.mesh").unwrap(), "api");
    assert_eq!(router.resolve_dns("api.mesh"), None);
    assert!(matches!(
        router.unbind_dns_name("api"),
        Err(VpnError::NotFound)
    ));
}

#[tokio::test]
async fn dns_bindings_live_engine_zero_restart_persistence_and_ffi_roundtrip() {
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();

    let mut cfg_b = VpnConfig::new(dir_b.path(), "127.0.0.1:0".parse().unwrap());
    cfg_b.node_name = Some("backend".into());
    cfg_b.address_space_override = Some(AddressSpacePlan::canonical());
    let eng_b = VpnEngine::new(cfg_b).unwrap();
    eng_b.start_async().await.unwrap();
    let uri_b = eng_b.share_uri_async(true, false, true).await.unwrap();
    let peer_b_id = eng_b.local_identity().unwrap().node_id;

    let mut cfg_a = VpnConfig::new(dir_a.path(), "127.0.0.1:0".parse().unwrap());
    cfg_a.node_name = Some("gateway".into());
    cfg_a.address_space_override = Some(AddressSpacePlan::canonical());
    let eng_a = VpnEngine::new(cfg_a).unwrap();
    eng_a.start_async().await.unwrap();
    eng_a.pair_uri_async(&uri_b).await.unwrap();

    // Capture inbound synthesized DNS packets via callback while engine is live.
    type CapturedPackets = Arc<Mutex<Vec<(Vec<u8>, u8)>>>;
    let captured: CapturedPackets = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);
    eng_a.set_inbound_callback(Some(Arc::new(move |pkt, af| {
        cap_clone.lock().unwrap().push((pkt.to_vec(), af));
    })));

    // Bind custom names while engine is running — ZERO restart!
    let binding = eng_a.bind_dns_name("db.staging.mesh", "backend").unwrap();
    assert_eq!(binding.label, "db.staging");
    assert_eq!(binding.fqdn, "db.staging.mesh");
    assert_eq!(binding.node_id, peer_b_id);

    let snap = eng_a.snapshot_json();
    assert!(snap.contains("\"dns_bindings\":[{"), "{snap}");
    assert!(snap.contains("\"label\":\"db.staging\""), "{snap}");
    assert!(snap.contains("\"fqdn\":\"db.staging.mesh\""), "{snap}");
    assert!(
        snap.contains(&format!("\"node_id\":\"{peer_b_id}\"")),
        "{snap}"
    );
    assert!(
        snap.contains(&format!("\"overlay_ipv6\":\"{}\"", binding.overlay_ipv6)),
        "{snap}"
    );
    assert!(
        snap.contains(&format!("\"cgnat_ipv4\":\"{}\"", binding.cgnat_ipv4)),
        "{snap}"
    );

    // Inject a live AAAA query for `db.staging.mesh` and verify immediate reply.
    let local_a = eng_a.local_identity().unwrap();
    let dns_v6 = eng_a.address_space().unwrap().ipv6_dns_server;
    let query = build_dns_query(0x4567, "db.staging.mesh", 28);
    let pkt = build_ipv6_udp_packet(local_a.overlay_ipv6, dns_v6, 54321, 53, &query);
    eng_a.inject_outbound_packet(&pkt).unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if !captured.lock().unwrap().is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for split-DNS reply"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (reply_pkt, reply_af) = captured.lock().unwrap().remove(0);
    assert_eq!(reply_af, 6);
    assert_eq!(
        &reply_pkt[reply_pkt.len() - 16..],
        &binding.overlay_ipv6.octets()
    );

    // Verify atomic persistence in vpn_desktop_state.tsv (`dns_alias\t<label>\t<node_id>`).
    let tsv = std::fs::read_to_string(dir_a.path().join("vpn_desktop_state.tsv")).unwrap();
    assert!(
        tsv.contains(&format!("dns_alias\tdb.staging\t{peer_b_id}")),
        "missing dns_alias line in:\n{tsv}"
    );

    eng_a.stop_async().await.unwrap();

    // Restart engine on same state_dir and verify binding is restored automatically.
    let mut cfg_a2 = VpnConfig::new(dir_a.path(), "127.0.0.1:0".parse().unwrap());
    cfg_a2.node_name = Some("gateway".into());
    cfg_a2.address_space_override = Some(AddressSpacePlan::canonical());
    let eng_a2 = VpnEngine::new(cfg_a2).unwrap();
    let restored_bindings = eng_a2.list_dns_bindings();
    assert_eq!(restored_bindings.len(), 1);
    assert_eq!(restored_bindings[0].label, "db.staging");
    assert_eq!(restored_bindings[0].node_id, peer_b_id);

    // Verify C ABI round-trip on the same state directory (bind, snapshot, unbind, remove_peer).
    // Run on a blocking thread because `ncmesh_vpn_remove_peer` calls `block_on` on the FFI handle's runtime.
    drop(eng_a2);
    let dir_a_path = dir_a.path().to_path_buf();
    tokio::task::spawn_blocking(move || {
        let state_c = CString::new(dir_a_path.to_str().unwrap()).unwrap();
        let node_c = CString::new("gateway").unwrap();
        let listen_c = CString::new("127.0.0.1:0").unwrap();
        let handle = unsafe {
            ncmesh_vpn_create(
                state_c.as_ptr(),
                std::ptr::null(),
                node_c.as_ptr(),
                listen_c.as_ptr(),
                false,
                false,
            )
        };
        assert!(!handle.is_null());

        let api_c = CString::new("api.mesh").unwrap();
        let peer_c = CString::new(peer_b_id.to_string()).unwrap();
        let bad_label_c = CString::new("bad_label!").unwrap();
        let missing_c = CString::new("does-not-exist").unwrap();

        assert_eq!(
            unsafe { ncmesh_vpn_bind_dns_name(handle, api_c.as_ptr(), peer_c.as_ptr()) },
            NCMESH_VPN_OK
        );
        assert_eq!(
            unsafe { ncmesh_vpn_bind_dns_name(handle, bad_label_c.as_ptr(), peer_c.as_ptr()) },
            NCMESH_VPN_ERR_INVALID_ARG
        );
        assert_eq!(
            unsafe {
                ncmesh_vpn_bind_dns_name(std::ptr::null_mut(), api_c.as_ptr(), peer_c.as_ptr())
            },
            NCMESH_VPN_ERR_INVALID_ARG
        );

        let snap_ptr = unsafe { ncmesh_vpn_snapshot_json(handle) };
        assert!(!snap_ptr.is_null());
        let ffi_snap = unsafe { CStr::from_ptr(snap_ptr) }
            .to_string_lossy()
            .into_owned();
        unsafe { ncmesh_vpn_free_string(snap_ptr) };
        assert!(ffi_snap.contains("\"label\":\"api\""), "{ffi_snap}");
        assert!(ffi_snap.contains("\"label\":\"db.staging\""), "{ffi_snap}");

        assert_eq!(
            unsafe { ncmesh_vpn_unbind_dns_name(handle, api_c.as_ptr()) },
            NCMESH_VPN_OK
        );
        assert_eq!(
            unsafe { ncmesh_vpn_unbind_dns_name(handle, missing_c.as_ptr()) },
            NCMESH_VPN_ERR_NOT_FOUND
        );

        // Removing the peer via C ABI must also purge its remaining DNS bindings (`db.staging`).
        assert_eq!(
            unsafe { ncmesh_vpn_remove_peer(handle, peer_c.as_ptr()) },
            NCMESH_VPN_OK
        );
        let snap_after_ptr = unsafe { ncmesh_vpn_snapshot_json(handle) };
        let snap_after = unsafe { CStr::from_ptr(snap_after_ptr) }
            .to_string_lossy()
            .into_owned();
        unsafe { ncmesh_vpn_free_string(snap_after_ptr) };
        assert!(
            snap_after.contains("\"dns_bindings\":[]"),
            "removing peer must remove its DNS bindings: {snap_after}"
        );

        unsafe { ncmesh_vpn_destroy(handle) };
    })
    .await
    .unwrap();
    eng_b.stop_async().await.unwrap();
}

#[tokio::test]
async fn identity_keyring_single_master_multi_engine_loopback_and_backup_import() {
    let settings = VpnSettings::default()
        .with_backup_kdf_iterations(128, 64)
        .with_status_poll_interval(Duration::from_millis(50));
    let root = tempdir().unwrap();
    let external_dir = tempdir().unwrap();

    // Prepare an external .ncmesh-id backup from an independent identity.
    let (ext_node_id, armored_backup) = {
        let mut ext_cfg = VpnConfig::new(external_dir.path(), "127.0.0.1:0".parse().unwrap());
        ext_cfg.node_name = Some("external-node".into());
        ext_cfg.settings = settings.clone();
        let ext_eng = VpnEngine::new(ext_cfg).unwrap();
        ext_eng.start_async().await.unwrap();
        let nid = ext_eng.local_identity().unwrap().node_id;
        ext_eng.stop_async().await.unwrap();
        let exp = export_identity_backup(
            external_dir.path(),
            None,
            "keyring-import-passphrase",
            &settings,
        )
        .unwrap();
        (nid, exp.armored)
    };

    let ephem_dir: std::path::PathBuf;
    {
        let mut registry = IdentityRegistry::open(root.path(), settings.clone()).unwrap();
        let default_nid = registry.ensure_master_seed().unwrap();

        let agent_a = registry.create_derived_identity("agent-a", false).unwrap();
        let ephem_b = registry.create_derived_identity("ephem-b", true).unwrap();
        let imported_c = registry
            .import_identity("ext-c", &armored_backup, "keyring-import-passphrase")
            .unwrap();
        ephem_dir = ephem_b.state_dir.clone();

        assert_eq!(imported_c.node_id, ext_node_id);
        assert_eq!(imported_c.kind, IdentityKind::Imported);
        assert_ne!(agent_a.node_id, default_nid);
        assert_ne!(ephem_b.node_id, agent_a.node_id);
        assert!(matches!(
            registry.delete_identity("default"),
            Err(KeyringError::CannotDeleteDefault)
        ));

        // Hydrate agent-a and ephem-b and run TWO simultaneous VpnEngines from one master seed!
        let hyd_a = registry.hydrate_seed("agent-a").unwrap();
        let hyd_b = registry.hydrate_seed("ephem-b").unwrap();

        let mut cfg_a = VpnConfig::new(hyd_a.state_dir(), "127.0.0.1:0".parse().unwrap());
        cfg_a.seed_dir = Some(hyd_a.seed_dir().to_path_buf());
        cfg_a.node_name = Some("agent-a".into());
        cfg_a.settings = settings.clone();
        let eng_a = VpnEngine::new(cfg_a).unwrap();

        let mut cfg_b = VpnConfig::new(hyd_b.state_dir(), "127.0.0.1:0".parse().unwrap());
        cfg_b.seed_dir = Some(hyd_b.seed_dir().to_path_buf());
        cfg_b.node_name = Some("ephem-b".into());
        cfg_b.settings = settings.clone();
        let eng_b = VpnEngine::new(cfg_b).unwrap();

        eng_a.start_async().await.unwrap();
        eng_b.start_async().await.unwrap();
        assert_eq!(eng_a.local_identity().unwrap().node_id, agent_a.node_id);
        assert_eq!(eng_b.local_identity().unwrap().node_id, ephem_b.node_id);

        // Pair them over loopback and verify live PQ session establishment.
        let uri_b = eng_b.share_uri_async(true, false, true).await.unwrap();
        eng_a.pair_uri_async(&uri_b).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if eng_a.snapshot_json().contains("\"peers_online\":1")
                && eng_b.snapshot_json().contains("\"peers_online\":1")
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "child identity loopback pairing timed out"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        eng_a.stop_async().await.unwrap();
        eng_b.stop_async().await.unwrap();
        drop(hyd_a);
        drop(hyd_b);

        // Zero plaintext child .crypto_seed files remain at rest once HydratedSeed guards drop!
        assert!(root.path().join(".crypto_seed").exists());
        assert!(!agent_a.seed_dir.join(".crypto_seed").exists());
        assert!(!ephem_b.seed_dir.join(".crypto_seed").exists());
        assert!(!imported_c.seed_dir.join(".crypto_seed").exists());
        assert!(root.path().join("identities/ext-c/.wrapped_seed").exists());
    }

    // Ephemeral temp dir is completely removed when IdentityRegistry drops.
    assert!(!ephem_dir.exists());
}

#[tokio::test]
async fn multi_identity_hub_simultaneous_sessions_nat_direct_dns_and_stop_isolation() {
    let settings = VpnSettings::default()
        .with_status_poll_interval(Duration::from_millis(50))
        .with_max_hub_nat_flows(64)
        .with_hub_nat_flow_ttl(Duration::from_secs(60));

    let hub_dir = tempdir().unwrap();
    let peer_a_dir = tempdir().unwrap();
    let peer_b_dir = tempdir().unwrap();

    let mut hub_cfg = VpnConfig::new(hub_dir.path(), "127.0.0.1:0".parse().unwrap());
    hub_cfg.node_name = Some("laptop".into());
    hub_cfg.address_space_override = Some(AddressSpacePlan::canonical());
    hub_cfg.settings = settings.clone();

    let mut cfg_a = VpnConfig::new(peer_a_dir.path(), "127.0.0.1:0".parse().unwrap());
    cfg_a.node_name = Some("peer-a".into());
    cfg_a.address_space_override = Some(AddressSpacePlan::canonical());
    cfg_a.settings = settings.clone();

    let mut cfg_b = VpnConfig::new(peer_b_dir.path(), "127.0.0.1:0".parse().unwrap());
    cfg_b.node_name = Some("peer-b".into());
    cfg_b.address_space_override = Some(AddressSpacePlan::canonical());
    cfg_b.settings = settings.clone();

    let hub = MultiIdentityHub::new(hub_cfg).unwrap();
    let peer_a = VpnEngine::new(cfg_a).unwrap();
    let peer_b = VpnEngine::new(cfg_b).unwrap();

    // Capture inbound packets on the hub's single utun callback and on both remote peers.
    let (hub_in_tx, mut hub_in_rx) = tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, u8)>();
    hub.set_inbound_callback(Some(Arc::new(move |pkt, af| {
        let _ = hub_in_tx.send((pkt.to_vec(), af));
    })));
    let (pa_in_tx, mut pa_in_rx) = tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, u8)>();
    peer_a.set_inbound_callback(Some(Arc::new(move |pkt, af| {
        let _ = pa_in_tx.send((pkt.to_vec(), af));
    })));
    let (pb_in_tx, mut pb_in_rx) = tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, u8)>();
    peer_b.set_inbound_callback(Some(Arc::new(move |pkt, af| {
        let _ = pb_in_tx.send((pkt.to_vec(), af));
    })));

    // Start remote peers + hub's "default" AND derived "work" simultaneously!
    peer_a.start_async().await.unwrap();
    peer_b.start_async().await.unwrap();
    hub.start_async().await.unwrap();
    let work_rec = hub
        .create_identity_async("work", false, true)
        .await
        .unwrap();

    let id_default = hub.local_identity_for("default").unwrap();
    let id_work = hub.local_identity_for("work").unwrap();
    let id_pa = peer_a.local_identity().unwrap();
    let id_pb = peer_b.local_identity().unwrap();

    assert_eq!(id_work.node_id, work_rec.node_id);
    assert_ne!(id_default.node_id, id_work.node_id);
    assert_ne!(id_default.overlay_ipv6, id_work.overlay_ipv6);

    // Pair peer_a ONLY with "default", and peer_b ONLY with "work".
    let uri_pa = peer_a.share_uri_async(true, false, true).await.unwrap();
    let uri_pb = peer_b.share_uri_async(true, false, true).await.unwrap();
    hub.pair_uri_for_async("default", &uri_pa).await.unwrap();
    hub.pair_uri_for_async("work", &uri_pb).await.unwrap();

    // Wait for BOTH simultaneous encrypted PQ sessions to come online.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let def_ok = hub
            .snapshot_json_for("default")
            .unwrap()
            .contains("\"peers_online\":1");
        let work_ok = hub
            .snapshot_json_for("work")
            .unwrap()
            .contains("\"peers_online\":1");
        let pa_ok = peer_a.snapshot_json().contains("\"peers_online\":1");
        let pb_ok = peer_b.snapshot_json().contains("\"peers_online\":1");
        if def_ok && work_ok && pa_ok && pb_ok {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "simultaneous multi-identity pairing timed out"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Verify identities_json() & snapshot_json() list "default" first in active_local_ipv6/ipv4_addrs.
    let ids_json = hub.identities_json();
    let expected_v6_pair = format!(
        "\"active_local_ipv6_addrs\":[\"{}\",\"{}\"]",
        id_default.overlay_ipv6, id_work.overlay_ipv6
    );
    let expected_v4_pair = format!(
        "\"active_local_ipv4_addrs\":[\"{}\",\"{}\"]",
        id_default.cgnat_ipv4, id_work.cgnat_ipv4
    );
    assert!(ids_json.contains(&expected_v6_pair), "{ids_json}");
    assert!(ids_json.contains(&expected_v4_pair), "{ids_json}");
    assert!(
        hub.snapshot_json().contains(&expected_v6_pair),
        "{}",
        hub.snapshot_json()
    );

    // 1. Default-source auto-translation (IPv6):
    //    OS stamps utun addresses[0] (`default.overlay_ipv6`) targeting `peer_b` (on `work`).
    let pkt_nat_v6 = build_ipv6_udp_packet(
        id_default.overlay_ipv6,
        id_pb.overlay_ipv6,
        42001,
        8080,
        b"nat-v6-hello",
    );
    hub.inject_outbound_packet(&pkt_nat_v6).unwrap();

    let (got_pb_v6, af_pb6) = tokio::time::timeout(Duration::from_secs(3), pb_in_rx.recv())
        .await
        .expect("peer_b did not receive auto-translated IPv6 packet")
        .unwrap();
    assert_eq!(af_pb6, 6);
    verify_ipv6_udp_checksum(&got_pb_v6);
    let parsed_pb6 = parse_ip_packet(&got_pb_v6, &settings).unwrap();
    assert_eq!(
        parsed_pb6.src_ip,
        IpAddr::V6(id_work.overlay_ipv6),
        "peer_b must receive packet translated to work's IPv6"
    );
    assert_eq!(parsed_pb6.dst_ip, IpAddr::V6(id_pb.overlay_ipv6));
    assert_eq!(&got_pb_v6[48..], b"nat-v6-hello");

    //    peer_b replies to `work.overlay_ipv6` -> hub restores `dst_ip = default.overlay_ipv6`!
    let reply_pb_v6 = build_ipv6_udp_packet(
        id_pb.overlay_ipv6,
        id_work.overlay_ipv6,
        8080,
        42001,
        b"nat-v6-reply",
    );
    peer_b.inject_outbound_packet(&reply_pb_v6).unwrap();

    let (got_hub_v6, af_h6) = tokio::time::timeout(Duration::from_secs(3), hub_in_rx.recv())
        .await
        .expect("hub did not receive reverse-NAT IPv6 reply")
        .unwrap();
    assert_eq!(af_h6, 6);
    verify_ipv6_udp_checksum(&got_hub_v6);
    let parsed_h6 = parse_ip_packet(&got_hub_v6, &settings).unwrap();
    assert_eq!(parsed_h6.src_ip, IpAddr::V6(id_pb.overlay_ipv6));
    assert_eq!(
        parsed_h6.dst_ip,
        IpAddr::V6(id_default.overlay_ipv6),
        "reverse NAT must restore dst_ip back to default's IPv6"
    );
    assert_eq!(&got_hub_v6[48..], b"nat-v6-reply");

    // 2. Default-source auto-translation (IPv4 CGNAT):
    let pkt_nat_v4 = build_ipv4_udp_packet(
        id_default.cgnat_ipv4,
        id_pb.cgnat_ipv4,
        42002,
        9090,
        b"nat-v4-hello",
    );
    hub.inject_outbound_packet(&pkt_nat_v4).unwrap();

    let (got_pb_v4, af_pb4) = tokio::time::timeout(Duration::from_secs(3), pb_in_rx.recv())
        .await
        .expect("peer_b did not receive auto-translated IPv4 packet")
        .unwrap();
    assert_eq!(af_pb4, 4);
    verify_ipv4_udp_checksums(&got_pb_v4);
    let parsed_pb4 = parse_ip_packet(&got_pb_v4, &settings).unwrap();
    assert_eq!(parsed_pb4.src_ip, IpAddr::V4(id_work.cgnat_ipv4));
    assert_eq!(parsed_pb4.dst_ip, IpAddr::V4(id_pb.cgnat_ipv4));
    assert_eq!(&got_pb_v4[28..], b"nat-v4-hello");

    let reply_pb_v4 = build_ipv4_udp_packet(
        id_pb.cgnat_ipv4,
        id_work.cgnat_ipv4,
        9090,
        42002,
        b"nat-v4-reply",
    );
    peer_b.inject_outbound_packet(&reply_pb_v4).unwrap();

    let (got_hub_v4, af_h4) = tokio::time::timeout(Duration::from_secs(3), hub_in_rx.recv())
        .await
        .expect("hub did not receive reverse-NAT IPv4 reply")
        .unwrap();
    assert_eq!(af_h4, 4);
    verify_ipv4_udp_checksums(&got_hub_v4);
    let parsed_h4 = parse_ip_packet(&got_hub_v4, &settings).unwrap();
    assert_eq!(parsed_h4.src_ip, IpAddr::V4(id_pb.cgnat_ipv4));
    assert_eq!(parsed_h4.dst_ip, IpAddr::V4(id_default.cgnat_ipv4));
    assert_eq!(&got_hub_v4[28..], b"nat-v4-reply");

    // 3. Direct source match (`src_ip == work.overlay_ipv6`): zero translation on outbound AND inbound!
    let pkt_direct_work = build_ipv6_udp_packet(
        id_work.overlay_ipv6,
        id_pb.overlay_ipv6,
        43001,
        7070,
        b"direct-work-msg",
    );
    hub.inject_outbound_packet(&pkt_direct_work).unwrap();
    let (got_dw, _) = tokio::time::timeout(Duration::from_secs(3), pb_in_rx.recv())
        .await
        .expect("peer_b did not receive direct-source work packet")
        .unwrap();
    assert_eq!(got_dw, pkt_direct_work);

    let reply_dw = build_ipv6_udp_packet(
        id_pb.overlay_ipv6,
        id_work.overlay_ipv6,
        7070,
        43001,
        b"direct-work-ack",
    );
    peer_b.inject_outbound_packet(&reply_dw).unwrap();
    let (got_hub_dw, _) = tokio::time::timeout(Duration::from_secs(3), hub_in_rx.recv())
        .await
        .expect("hub did not receive direct-source work reply")
        .unwrap();
    assert_eq!(
        got_hub_dw, reply_dw,
        "direct-source reply must arrive untouched with dst_ip == work.overlay_ipv6"
    );

    // 4. Direct source match on `default` -> `peer_a` simultaneously!
    let pkt_def_a = build_ipv6_udp_packet(
        id_default.overlay_ipv6,
        id_pa.overlay_ipv6,
        44001,
        6060,
        b"direct-default-msg",
    );
    hub.inject_outbound_packet(&pkt_def_a).unwrap();
    let (got_pa, _) = tokio::time::timeout(Duration::from_secs(3), pa_in_rx.recv())
        .await
        .expect("peer_a did not receive default packet")
        .unwrap();
    assert_eq!(got_pa, pkt_def_a);

    // 5. Unified Split-DNS across active identities:
    //    - `<peer>.<identity>.mesh` (`peer-b.work.mesh` and `peer-a.default.mesh`)
    //    - `<alias>.mesh` bound on `work` (`billing.mesh`)
    //    - unique `<peer>.mesh` (`peer-b.mesh`)
    //    - `<unknown>.<identity>.mesh` (`missing.work.mesh`) -> NXDOMAIN (RCODE=3), NOT `work`'s IP!
    hub.bind_dns_name_for("work", "billing", "peer-b").unwrap();
    let dns_v6 = hub.address_space().ipv6_dns_server;

    for (txid, fqdn, expected_v6) in [
        (0x1001, "peer-b.work.mesh", Some(id_pb.overlay_ipv6)),
        (0x1002, "peer-a.default.mesh", Some(id_pa.overlay_ipv6)),
        (0x1003, "billing.mesh", Some(id_pb.overlay_ipv6)),
        (0x1004, "peer-b.mesh", Some(id_pb.overlay_ipv6)),
        (0x1005, "missing.work.mesh", None),
    ] {
        let q = build_dns_query(txid, fqdn, 28);
        let q_pkt = build_ipv6_udp_packet(id_default.overlay_ipv6, dns_v6, 55000 + txid, 53, &q);
        hub.inject_outbound_packet(&q_pkt).unwrap();
        let (rep, af) = tokio::time::timeout(Duration::from_secs(3), hub_in_rx.recv())
            .await
            .unwrap_or_else(|_| panic!("DNS reply timed out for {fqdn}"))
            .unwrap();
        assert_eq!(af, 6);
        let dns_body = &rep[48..];
        let rcode = u16::from_be_bytes([dns_body[2], dns_body[3]]) & 0x000f;
        let ancount = u16::from_be_bytes([dns_body[6], dns_body[7]]);
        match expected_v6 {
            Some(want_v6) => {
                assert_eq!(rcode, 0, "expected NOERROR for {fqdn}");
                assert_eq!(ancount, 1, "expected 1 AAAA answer for {fqdn}");
                assert_eq!(&rep[rep.len() - 16..], &want_v6.octets());
            }
            None => {
                assert_eq!(rcode, 3, "expected NXDOMAIN for {fqdn}");
                assert_eq!(ancount, 0, "expected 0 answers for {fqdn}");
            }
        }
    }

    // 6. Stopping ONLY "work" leaves "default" running, removes "work" from active_local_ipv6_addrs,
    //    and securely wipes "work"'s transient hydrated .crypto_seed!
    hub.stop_identity_async("work").await.unwrap();
    let after_stop = hub.identities_json();
    assert!(
        after_stop.contains(&format!(
            "\"active_local_ipv6_addrs\":[\"{}\"]",
            id_default.overlay_ipv6
        )),
        "{after_stop}"
    );
    assert!(
        !work_rec.seed_dir.join(".crypto_seed").exists(),
        "stopping work must securely wipe its transient hydrated .crypto_seed"
    );
    assert!(hub_dir.path().join(".crypto_seed").exists());

    hub.stop_all_async().await.unwrap();
    peer_a.stop_async().await.unwrap();
    peer_b.stop_async().await.unwrap();
}

#[tokio::test]
async fn multi_identity_hub_drops_ambiguous_peer_without_leaking_and_disambiguates_dns() {
    let settings = VpnSettings::default().with_status_poll_interval(Duration::from_millis(50));
    let hub_dir = tempdir().unwrap();
    let shared_peer_dir = tempdir().unwrap();

    let mut hub_cfg = VpnConfig::new(hub_dir.path(), "127.0.0.1:0".parse().unwrap());
    hub_cfg.node_name = Some("host".into());
    hub_cfg.address_space_override = Some(AddressSpacePlan::canonical());
    hub_cfg.settings = settings.clone();

    let mut peer_cfg = VpnConfig::new(shared_peer_dir.path(), "127.0.0.1:0".parse().unwrap());
    peer_cfg.node_name = Some("db".into());
    peer_cfg.address_space_override = Some(AddressSpacePlan::canonical());
    peer_cfg.settings = settings.clone();

    let hub = MultiIdentityHub::new(hub_cfg).unwrap();
    let shared_peer = VpnEngine::new(peer_cfg).unwrap();

    let (hub_in_tx, mut hub_in_rx) = tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, u8)>();
    hub.set_inbound_callback(Some(Arc::new(move |pkt, af| {
        let _ = hub_in_tx.send((pkt.to_vec(), af));
    })));
    let (sp_in_tx, mut sp_in_rx) = tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, u8)>();
    shared_peer.set_inbound_callback(Some(Arc::new(move |pkt, af| {
        let _ = sp_in_tx.send((pkt.to_vec(), af));
    })));

    shared_peer.start_async().await.unwrap();
    hub.start_async().await.unwrap();
    hub.create_identity_async("work", false, true)
        .await
        .unwrap();
    hub.create_identity_async("personal", false, true)
        .await
        .unwrap();

    let uri_shared = shared_peer
        .share_uri_async(true, false, true)
        .await
        .unwrap();
    hub.pair_uri_for_async("work", &uri_shared).await.unwrap();
    hub.pair_uri_for_async("personal", &uri_shared)
        .await
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if hub
            .snapshot_json_for("work")
            .unwrap()
            .contains("\"peers_online\":1")
            && hub
                .snapshot_json_for("personal")
                .unwrap()
                .contains("\"peers_online\":1")
            && shared_peer.snapshot_json().contains("\"peers_online\":2")
        {
            break;
        }
        assert!(Instant::now() < deadline, "shared peer pairing timed out");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let id_default = hub.local_identity_for("default").unwrap();
    let id_work = hub.local_identity_for("work").unwrap();
    let id_shared = shared_peer.local_identity().unwrap();

    // 1. Outbound from `default`'s IP to `shared_peer` (paired on BOTH `work` & `personal`)
    //    MUST be dropped cleanly and logged — NEVER leaked under either identity!
    let ambiguous_pkt = build_ipv6_udp_packet(
        id_default.overlay_ipv6,
        id_shared.overlay_ipv6,
        45001,
        5432,
        b"must-drop-ambiguous",
    );
    hub.inject_outbound_packet(&ambiguous_pkt).unwrap();

    // 2. Immediately follow with an explicit `src_ip == work.overlay_ipv6` sentinel packet:
    //    `shared_peer` MUST receive ONLY the explicit work sentinel!
    let explicit_work_pkt = build_ipv6_udp_packet(
        id_work.overlay_ipv6,
        id_shared.overlay_ipv6,
        45002,
        5432,
        b"explicit-work-sentinel",
    );
    hub.inject_outbound_packet(&explicit_work_pkt).unwrap();

    let (got, _) = tokio::time::timeout(Duration::from_secs(3), sp_in_rx.recv())
        .await
        .expect("shared_peer did not receive explicit work sentinel")
        .unwrap();
    assert_eq!(
        got, explicit_work_pkt,
        "ambiguous packet must have been dropped; only explicit work packet may arrive"
    );
    assert!(
        hub.snapshot_json_for("default")
            .unwrap()
            .contains("Dropped ambiguous multi-identity packet"),
        "default event log must record ambiguous drop: {}",
        hub.snapshot_json_for("default").unwrap()
    );

    // 3. DNS disambiguation: `db.mesh` is ambiguous across `work` and `personal` -> NXDOMAIN,
    //    while `db.work.mesh` and `db.personal.mesh` resolve cleanly!
    let dns_v6 = hub.address_space().ipv6_dns_server;
    for (txid, fqdn, expect_found) in [
        (0x2001, "db.mesh", false),
        (0x2002, "db.work.mesh", true),
        (0x2003, "db.personal.mesh", true),
    ] {
        let q = build_dns_query(txid, fqdn, 28);
        let q_pkt = build_ipv6_udp_packet(id_default.overlay_ipv6, dns_v6, 56000 + txid, 53, &q);
        hub.inject_outbound_packet(&q_pkt).unwrap();
        let (rep, _) = tokio::time::timeout(Duration::from_secs(3), hub_in_rx.recv())
            .await
            .unwrap_or_else(|_| panic!("DNS reply timed out for {fqdn}"))
            .unwrap();
        let dns_body = &rep[48..];
        let rcode = u16::from_be_bytes([dns_body[2], dns_body[3]]) & 0x000f;
        if expect_found {
            assert_eq!(rcode, 0, "expected NOERROR for {fqdn}");
            assert_eq!(&rep[rep.len() - 16..], &id_shared.overlay_ipv6.octets());
        } else {
            assert_eq!(rcode, 3, "expected NXDOMAIN for ambiguous {fqdn}");
        }
    }

    hub.stop_all_async().await.unwrap();
    shared_peer.stop_async().await.unwrap();
}

#[test]
fn ffi_multi_identity_lifecycle_separate_seed_dir_dns_and_backup_roundtrip() {
    let state_dir = tempdir().unwrap();
    let seed_dir = tempdir().unwrap();

    let state_c = CString::new(state_dir.path().to_str().unwrap()).unwrap();
    let seed_c = CString::new(seed_dir.path().to_str().unwrap()).unwrap();
    let node_c = CString::new("mac-studio").unwrap();
    let listen_c = CString::new("127.0.0.1:0").unwrap();

    let handle = unsafe {
        ncmesh_vpn_create(
            state_c.as_ptr(),
            seed_c.as_ptr(),
            node_c.as_ptr(),
            listen_c.as_ptr(),
            false,
            false,
        )
    };
    assert!(!handle.is_null());

    // Start "default" via legacy C ABI.
    assert_eq!(unsafe { ncmesh_vpn_start(handle) }, NCMESH_VPN_OK);

    // Create persistent "work" and ephemeral "scratch", both auto-started simultaneously!
    let work_c = CString::new("work").unwrap();
    let scratch_c = CString::new("scratch").unwrap();
    let default_c = CString::new("default").unwrap();
    let restored_c = CString::new("restored").unwrap();
    assert_eq!(
        unsafe { ncmesh_vpn_identity_create(handle, work_c.as_ptr(), false, true) },
        NCMESH_VPN_OK
    );
    assert_eq!(
        unsafe { ncmesh_vpn_identity_create(handle, scratch_c.as_ptr(), true, true) },
        NCMESH_VPN_OK
    );
    // Duplicate creation rejected.
    assert_eq!(
        unsafe { ncmesh_vpn_identity_create(handle, work_c.as_ptr(), false, false) },
        NCMESH_VPN_ERR_INVALID_ARG
    );
    // Single master key stays strictly in `seed_dir`, NEVER duplicated into `state_dir`!
    assert!(seed_dir.path().join(".crypto_seed").exists());
    assert!(!state_dir.path().join(".crypto_seed").exists());

    // Inspect identities_json(): all 3 running simultaneously.
    let ids_ptr = unsafe { ncmesh_vpn_identities_json(handle) };
    assert!(!ids_ptr.is_null());
    let ids_json = unsafe { CStr::from_ptr(ids_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { ncmesh_vpn_free_string(ids_ptr) };
    for expected in [
        "\"id\":\"default\",\"kind\":\"default\",\"generation\":0,\"ephemeral\":false,\"running\":true",
        "\"id\":\"work\",\"kind\":\"derived\",\"generation\":1,\"ephemeral\":false,\"running\":true",
        "\"id\":\"scratch\",\"kind\":\"derived\",\"generation\":2,\"ephemeral\":true,\"running\":true",
    ] {
        assert!(
            ids_json.contains(expected),
            "missing `{expected}` in {ids_json}"
        );
    }

    // Per-identity share URI (both public and permanent private), snapshot, diagnostics, relay, DNS binding, and wake.
    let work_pub_uri_ptr =
        unsafe { ncmesh_vpn_identity_share_uri(handle, work_c.as_ptr(), false, false, true) };
    assert!(!work_pub_uri_ptr.is_null());
    let work_pub_uri = unsafe { CStr::from_ptr(work_pub_uri_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { ncmesh_vpn_free_string(work_pub_uri_ptr) };
    assert!(work_pub_uri.starts_with("ncmesh://"), "{work_pub_uri}");

    let work_uri_ptr =
        unsafe { ncmesh_vpn_identity_share_uri(handle, work_c.as_ptr(), true, false, true) };
    assert!(!work_uri_ptr.is_null());
    let work_uri = unsafe { CStr::from_ptr(work_uri_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { ncmesh_vpn_free_string(work_uri_ptr) };
    assert!(work_uri.starts_with("ncmesh://"), "{work_uri}");

    // Pair "work"'s URI onto "default" and bind a custom DNS alias on "default".
    let work_uri_c = CString::new(work_uri).unwrap();
    assert_eq!(
        unsafe { ncmesh_vpn_identity_pair_uri(handle, std::ptr::null(), work_uri_c.as_ptr()) },
        NCMESH_VPN_OK
    );
    let alias_c = CString::new("work-box").unwrap();
    let target_c = CString::new("work").unwrap();
    assert_eq!(
        unsafe {
            ncmesh_vpn_identity_bind_dns_name(
                handle,
                default_c.as_ptr(),
                alias_c.as_ptr(),
                target_c.as_ptr(),
            )
        },
        NCMESH_VPN_OK
    );
    let def_snap_ptr = unsafe { ncmesh_vpn_identity_snapshot_json(handle, default_c.as_ptr()) };
    let def_snap = unsafe { CStr::from_ptr(def_snap_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { ncmesh_vpn_free_string(def_snap_ptr) };
    assert!(def_snap.contains("\"label\":\"work-box\""), "{def_snap}");
    assert!(
        def_snap.contains("\"active_local_ipv6_addrs\":["),
        "{def_snap}"
    );
    assert_eq!(
        unsafe {
            ncmesh_vpn_identity_unbind_dns_name(handle, default_c.as_ptr(), alias_c.as_ptr())
        },
        NCMESH_VPN_OK
    );
    assert_eq!(unsafe { ncmesh_vpn_notify_wake(handle) }, NCMESH_VPN_OK);

    // Export "work" via hub FFI and import into a new slot "restored" wrapped under the SAME master key!
    let pass_c = CString::new("ffi-multi-id-passphrase").unwrap();
    let exp_ptr =
        unsafe { ncmesh_vpn_identity_export_backup_json(handle, work_c.as_ptr(), pass_c.as_ptr()) };
    assert!(!exp_ptr.is_null());
    let exp_json = unsafe { CStr::from_ptr(exp_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { ncmesh_vpn_free_string(exp_ptr) };
    assert!(exp_json.contains("\"ok\":true"), "{exp_json}");

    let marker = "\"armored\":\"";
    let start = exp_json.find(marker).unwrap() + marker.len();
    let end = exp_json[start..].find("\",\"error\"").unwrap() + start;
    let armored = exp_json[start..end].replace("\\n", "\n");
    let armored_c = CString::new(armored).unwrap();

    // Extract work's node_id to verify "restored" gets the exact same NodeId.
    let nid_marker = "\"node_id\":\"";
    let nid_start = exp_json.find(nid_marker).unwrap() + nid_marker.len();
    let nid_end = exp_json[nid_start..].find('"').unwrap() + nid_start;
    let work_node_id = exp_json[nid_start..nid_end].to_string();

    // Importing into a running ephemeral identity ("scratch") MUST fail cleanly AND leave "scratch" running!
    let ephem_imp_ptr = unsafe {
        ncmesh_vpn_identity_import_backup_json(
            handle,
            scratch_c.as_ptr(),
            armored_c.as_ptr(),
            pass_c.as_ptr(),
        )
    };
    assert!(!ephem_imp_ptr.is_null());
    let ephem_imp_json = unsafe { CStr::from_ptr(ephem_imp_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { ncmesh_vpn_free_string(ephem_imp_ptr) };
    assert!(ephem_imp_json.contains("\"ok\":false"), "{ephem_imp_json}");
    let ids_after_ephem_err_ptr = unsafe { ncmesh_vpn_identities_json(handle) };
    let ids_after_ephem_err = unsafe { CStr::from_ptr(ids_after_ephem_err_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { ncmesh_vpn_free_string(ids_after_ephem_err_ptr) };
    assert!(
        ids_after_ephem_err.contains(
            "\"id\":\"scratch\",\"kind\":\"derived\",\"generation\":2,\"ephemeral\":true,\"running\":true"
        ),
        "failed import into ephemeral slot must leave scratch running: {ids_after_ephem_err}"
    );

    let imp_ptr = unsafe {
        ncmesh_vpn_identity_import_backup_json(
            handle,
            restored_c.as_ptr(),
            armored_c.as_ptr(),
            pass_c.as_ptr(),
        )
    };
    assert!(!imp_ptr.is_null());
    let imp_json = unsafe { CStr::from_ptr(imp_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { ncmesh_vpn_free_string(imp_ptr) };
    assert!(imp_json.contains("\"ok\":true"), "{imp_json}");
    assert!(
        imp_json.contains(&format!("\"node_id\":\"{work_node_id}\"")),
        "{imp_json}"
    );
    assert!(
        state_dir
            .path()
            .join("identities/restored/.wrapped_seed")
            .exists()
    );
    // Start "restored" and verify it runs with the imported NodeId.
    assert_eq!(
        unsafe { ncmesh_vpn_identity_start(handle, restored_c.as_ptr()) },
        NCMESH_VPN_OK
    );

    // Refuses deleting "default".
    assert_eq!(
        unsafe { ncmesh_vpn_identity_delete(handle, default_c.as_ptr()) },
        NCMESH_VPN_ERR_INVALID_ARG
    );

    // Stop ONLY "work" -> "default", "scratch", and "restored" remain running!
    assert_eq!(
        unsafe { ncmesh_vpn_identity_stop(handle, work_c.as_ptr()) },
        NCMESH_VPN_OK
    );
    let ids_after_stop_ptr = unsafe { ncmesh_vpn_identities_json(handle) };
    let ids_after_stop = unsafe { CStr::from_ptr(ids_after_stop_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { ncmesh_vpn_free_string(ids_after_stop_ptr) };
    assert!(
        ids_after_stop.contains("\"id\":\"work\",\"kind\":\"derived\",\"generation\":1,\"ephemeral\":false,\"running\":false"),
        "{ids_after_stop}"
    );
    assert!(
        ids_after_stop.contains("\"id\":\"restored\",\"kind\":\"imported\",\"generation\":0,\"ephemeral\":false,\"running\":true"),
        "{ids_after_stop}"
    );

    // Delete "work" & "scratch" cleanly.
    assert_eq!(
        unsafe { ncmesh_vpn_identity_delete(handle, work_c.as_ptr()) },
        NCMESH_VPN_OK
    );
    assert_eq!(
        unsafe { ncmesh_vpn_identity_delete(handle, scratch_c.as_ptr()) },
        NCMESH_VPN_OK
    );

    assert_eq!(unsafe { ncmesh_vpn_stop(handle) }, NCMESH_VPN_OK);
    // Zero plaintext child .crypto_seed remains at rest after stop!
    assert!(
        !state_dir
            .path()
            .join("identities/restored/seed/.crypto_seed")
            .exists()
    );
    unsafe { ncmesh_vpn_destroy(handle) };
}

#[tokio::test]
async fn revoked_peer_is_blocked_from_reenrolling_and_explicit_repair_unrevokes_and_persists() {
    let settings = VpnSettings::default().with_status_poll_interval(Duration::from_millis(50));
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();
    let dir_c = tempdir().unwrap();

    let mut cfg_a = VpnConfig::new(dir_a.path(), "127.0.0.1:0".parse().unwrap());
    cfg_a.node_name = Some("alpha".into());
    cfg_a.address_space_override = Some(AddressSpacePlan::canonical());
    cfg_a.settings = settings.clone();

    let mut cfg_b = VpnConfig::new(dir_b.path(), "127.0.0.1:0".parse().unwrap());
    cfg_b.node_name = Some("bravo".into());
    cfg_b.address_space_override = Some(AddressSpacePlan::canonical());
    cfg_b.settings = settings.clone();

    let mut cfg_c = VpnConfig::new(dir_c.path(), "127.0.0.1:0".parse().unwrap());
    cfg_c.node_name = Some("charlie".into());
    cfg_c.address_space_override = Some(AddressSpacePlan::canonical());
    cfg_c.settings = settings.clone();

    let eng_a = VpnEngine::new(cfg_a.clone()).unwrap();
    let eng_b = VpnEngine::new(cfg_b.clone()).unwrap();
    let eng_c = VpnEngine::new(cfg_c).unwrap();

    eng_a.start_async().await.unwrap();
    eng_b.start_async().await.unwrap();
    eng_c.start_async().await.unwrap();

    let uri_a = eng_a.share_uri_async(true, false, true).await.unwrap();
    let uri_b = eng_b.share_uri_async(true, false, true).await.unwrap();
    let uri_c = eng_c.share_uri_async(true, false, true).await.unwrap();
    let id_b = eng_b.local_identity().unwrap().node_id;

    // Pair both B and C onto A.
    eng_a.pair_uri_async(&uri_b).await.unwrap();
    eng_a.pair_uri_async(&uri_c).await.unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let snap_a = eng_a.snapshot_json();
        if snap_a.contains("\"peers_online\":2")
            && eng_b.snapshot_json().contains("\"peers_online\":1")
            && eng_c.snapshot_json().contains("\"peers_online\":1")
        {
            break;
        }
        assert!(Instant::now() < deadline, "initial pairing timed out");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Remove B from A:
    // - Revokes B immediately via connect_hook + handle.disconnect_peer(id_b, 1).
    // - Does NOT restart MeshService (C stays online with zero drop!).
    // - Deletes B's .contact on disk while preserving .seq/.floor.
    eng_a.remove_peer_async("bravo").await.unwrap();
    let contact_b = dir_a.path().join("peers").join(format!("{id_b}.contact"));
    assert!(
        !contact_b.exists(),
        "removed peer .contact must be deleted on disk"
    );

    let snap_after_remove = eng_a.snapshot_json();
    assert!(
        snap_after_remove.contains("\"revoked_peers_count\":1"),
        "{snap_after_remove}"
    );
    assert!(
        snap_after_remove.contains("\"peers_total\":1"),
        "{snap_after_remove}"
    );
    assert!(
        snap_after_remove.contains("\"peers_online\":1"),
        "removing B must leave C online without restarting MeshService: {snap_after_remove}"
    );

    // Wait past several status_poll_interval ticks and have B repeatedly try to re-enroll
    // using A's permanent private URI -> MUST stay blocked & never resurrected in A's Router!
    let _ = eng_b.pair_uri_async(&uri_a).await;
    tokio::time::sleep(Duration::from_millis(450)).await;
    let snap_still_blocked = eng_a.snapshot_json();
    assert!(
        snap_still_blocked.contains("\"peers_total\":1"),
        "revoked peer B must NEVER re-enroll or be resurrected by status poll: {snap_still_blocked}"
    );
    assert!(
        snap_still_blocked.contains("\"revoked_peers_count\":1"),
        "{snap_still_blocked}"
    );
    assert!(
        !snap_still_blocked.contains(&id_b.to_string()),
        "revoked peer B must not appear in snapshot: {snap_still_blocked}"
    );

    // Explicit re-pair of B on A in the SAME run MUST unrevoke B, reconnect, AND recreate
    // `<state_dir>/peers/<id_b>.contact` on disk so it survives subsequent restarts!
    // Allow up to 20s because if B won the initiator tie-break, B's blocked handshake attempt
    // may sit in `HANDSHAKE_TIMEOUT_MS` (~10s) before retrying on A's fresh enrollment path.
    eng_a.pair_uri_async(&uri_b).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let snap_a = eng_a.snapshot_json();
        if snap_a.contains("\"peers_online\":2")
            && snap_a.contains("\"revoked_peers_count\":0")
            && contact_b.exists()
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "explicit re-pair of previously revoked peer timed out (contact_exists={}): {}",
            contact_b.exists(),
            snap_a
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Verify B persists cleanly across a full restart of A!
    eng_a.stop_async().await.unwrap();
    drop(eng_a);

    let eng_a2 = VpnEngine::new(cfg_a).unwrap();
    eng_a2.start_async().await.unwrap();
    let snap_restarted = eng_a2.snapshot_json();
    assert!(
        snap_restarted.contains(&id_b.to_string()),
        "re-paired peer B must survive restart via recreated .contact: {snap_restarted}"
    );
    assert!(
        snap_restarted.contains("\"revoked_peers_count\":0"),
        "{snap_restarted}"
    );

    eng_a2.stop_async().await.unwrap();
    eng_b.stop_async().await.unwrap();
    eng_c.stop_async().await.unwrap();
}

#[tokio::test]
async fn inbound_pairing_lock_blocks_unknown_peers_and_persists_across_restart() {
    let settings = VpnSettings::default().with_status_poll_interval(Duration::from_millis(50));
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();

    let mut cfg_a = VpnConfig::new(dir_a.path(), "127.0.0.1:0".parse().unwrap());
    cfg_a.node_name = Some("locked-host".into());
    cfg_a.address_space_override = Some(AddressSpacePlan::canonical());
    cfg_a.settings = settings.clone();

    let mut cfg_b = VpnConfig::new(dir_b.path(), "127.0.0.1:0".parse().unwrap());
    cfg_b.node_name = Some("stranger".into());
    cfg_b.address_space_override = Some(AddressSpacePlan::canonical());
    cfg_b.settings = settings.clone();

    let eng_a = VpnEngine::new(cfg_a.clone()).unwrap();
    let eng_b = VpnEngine::new(cfg_b).unwrap();

    eng_a.start_async().await.unwrap();
    eng_b.start_async().await.unwrap();

    // Default is inbound_pairing_allowed = true.
    assert!(
        eng_a
            .snapshot_json()
            .contains("\"inbound_pairing_allowed\":true")
    );

    // Lock inbound pairing on A live (no restart).
    eng_a.set_inbound_pairing_allowed(false).unwrap();
    assert!(
        eng_a
            .snapshot_json()
            .contains("\"inbound_pairing_allowed\":false")
    );

    // Unknown peer B tries to enroll inbound using A's permanent private URI -> MUST be blocked!
    let uri_a = eng_a.share_uri_async(true, false, true).await.unwrap();
    eng_b.pair_uri_async(&uri_a).await.unwrap();
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert!(
        eng_a.snapshot_json().contains("\"peers_total\":0"),
        "locked host must reject unknown inbound peer: {}",
        eng_a.snapshot_json()
    );
    assert!(
        eng_b.snapshot_json().contains("\"peers_online\":0"),
        "stranger must not establish session against locked host: {}",
        eng_b.snapshot_json()
    );

    // Verify `inbound_pairing_allowed = false` persists across restart.
    eng_a.stop_async().await.unwrap();
    drop(eng_a);
    let eng_a2 = VpnEngine::new(cfg_a).unwrap();
    assert!(
        eng_a2
            .snapshot_json()
            .contains("\"inbound_pairing_allowed\":false")
    );
    eng_a2.start_async().await.unwrap();

    // Unlocking inbound pairing allows B (using fresh URI for A2's port) to pair inbound!
    eng_a2.set_inbound_pairing_allowed(true).unwrap();
    let uri_a2 = eng_a2.share_uri_async(true, false, true).await.unwrap();
    eng_b.pair_uri_async(&uri_a2).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if eng_a2.snapshot_json().contains("\"peers_online\":1")
            && eng_b.snapshot_json().contains("\"peers_online\":1")
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "unlocking inbound pairing should allow peer to connect"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    eng_a2.stop_async().await.unwrap();
    eng_b.stop_async().await.unwrap();
}

#[tokio::test]
async fn failed_pair_uri_rolls_back_cleanly_without_ghost_peers() {
    let settings = VpnSettings::default().with_status_poll_interval(Duration::from_millis(50));
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();

    let mut cfg_a = VpnConfig::new(dir_a.path(), "127.0.0.1:0".parse().unwrap());
    cfg_a.node_name = Some("node-a".into());
    cfg_a.settings = settings.clone();

    let mut cfg_b = VpnConfig::new(dir_b.path(), "127.0.0.1:0".parse().unwrap());
    cfg_b.node_name = Some("node-b".into());
    cfg_b.settings = settings.clone();

    let eng_a = VpnEngine::new(cfg_a).unwrap();
    let eng_b = VpnEngine::new(cfg_b).unwrap();
    eng_a.start_async().await.unwrap();
    eng_b.start_async().await.unwrap();

    // 1. Pairing with own URI MUST fail before mutating Router or writing desktop state.
    let self_uri = eng_a.share_uri_async(true, false, true).await.unwrap();
    let self_err = eng_a.pair_uri_async(&self_uri).await.unwrap_err();
    assert!(
        matches!(self_err, VpnError::InvalidArgument(_)),
        "{self_err}"
    );
    assert!(eng_a.snapshot_json().contains("\"peers_total\":0"));

    // 2. Pairing with a public-only URI (no invite) for an unknown peer fails in `connect_address`
    //    and MUST roll back cleanly without leaving any ghost peer in Router or on disk!
    let pub_uri_b = eng_b.share_uri_async(false, false, false).await.unwrap();
    let id_b = eng_b.local_identity().unwrap().node_id;
    assert!(eng_a.pair_uri_async(&pub_uri_b).await.is_err());

    let snap_a = eng_a.snapshot_json();
    assert!(
        snap_a.contains("\"peers_total\":0"),
        "failed pair_uri must roll back without ghost peer: {snap_a}"
    );
    assert!(!snap_a.contains(&id_b.to_string()), "{snap_a}");
    let tsv_path = dir_a.path().join("vpn_desktop_state.tsv");
    if tsv_path.exists() {
        let tsv = std::fs::read_to_string(&tsv_path).unwrap();
        assert!(
            !tsv.contains(&id_b.to_string()),
            "failed pair_uri must not persist ghost peer to disk: {tsv}"
        );
    }

    eng_a.stop_async().await.unwrap();
    eng_b.stop_async().await.unwrap();
}

#[tokio::test]
async fn hub_default_backup_import_guard_protects_persistent_children() {
    let settings = VpnSettings::default()
        .with_status_poll_interval(Duration::from_millis(50))
        .with_backup_kdf_iterations(128, 64);

    let hub_dir = tempdir().unwrap();
    let ext_dir = tempdir().unwrap();

    let mut hub_cfg = VpnConfig::new(hub_dir.path(), "127.0.0.1:0".parse().unwrap());
    hub_cfg.node_name = Some("main-host".into());
    hub_cfg.address_space_override = Some(AddressSpacePlan::canonical());
    hub_cfg.settings = settings.clone();

    let hub = MultiIdentityHub::new(hub_cfg).unwrap();
    hub.start_async().await.unwrap();
    hub.create_identity_async("work", false, false)
        .await
        .unwrap();
    hub.create_identity_async("scratch", true, false)
        .await
        .unwrap();

    // Create an external backup with a DIFFERENT NodeId.
    std::fs::write(ext_dir.path().join(".crypto_seed"), [0x77u8; 32]).unwrap();
    let ext_backup =
        export_identity_backup(ext_dir.path(), None, "guard-test-pass", &settings).unwrap();

    // 1. Importing a DIFFERENT identity into "default" while persistent child "work" exists
    //    MUST be refused AND leave "default" running undisturbed!
    let err = hub
        .import_identity_backup_async("default", &ext_backup.armored, "guard-test-pass")
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("work") && msg.contains("persistent child"),
        "expected clear error mentioning persistent child 'work', got: {msg}"
    );
    assert!(
        hub.snapshot_json().contains("\"running\":true"),
        "refused default import must not stop running default tunnel"
    );

    // 2. Importing a backup of the SAME "default" identity MUST succeed even with "work" present.
    let same_backup =
        export_identity_backup(hub_dir.path(), None, "guard-test-pass", &settings).unwrap();
    let same_res = hub
        .import_identity_backup_async("default", &same_backup.armored, "guard-test-pass")
        .await
        .unwrap();
    assert!(same_res.same_identity);

    // 3. After deleting persistent child "work" (only ephemeral "scratch" remains), importing
    //    the different external backup into "default" is allowed!
    hub.delete_identity_async("work").await.unwrap();
    let replaced = hub
        .import_identity_backup_async("default", &ext_backup.armored, "guard-test-pass")
        .await
        .unwrap();
    assert!(!replaced.same_identity);
    assert_eq!(replaced.node_id, ext_backup.node_id);

    hub.stop_all_async().await.unwrap();
}

#[test]
fn ffi_disconnect_peer_and_inbound_pairing_allowed_roundtrip() {
    let dir_a = tempdir().unwrap();
    let dir_b = tempdir().unwrap();
    let dir_a_c = CString::new(dir_a.path().to_str().unwrap()).unwrap();
    let dir_b_c = CString::new(dir_b.path().to_str().unwrap()).unwrap();
    let listen_c = CString::new("127.0.0.1:0").unwrap();
    let name_a_c = CString::new("ffi-a").unwrap();
    let name_b_c = CString::new("ffi-b").unwrap();
    let work_c = CString::new("work").unwrap();
    let bad_hex_c = CString::new("not-a-valid-node-id").unwrap();

    // Null / invalid argument checks.
    assert_eq!(
        unsafe { ncmesh_vpn_set_inbound_pairing_allowed(std::ptr::null_mut(), false) },
        NCMESH_VPN_ERR_INVALID_ARG
    );
    assert_eq!(
        unsafe {
            ncmesh_vpn_identity_set_inbound_pairing_allowed(
                std::ptr::null_mut(),
                work_c.as_ptr(),
                false,
            )
        },
        NCMESH_VPN_ERR_INVALID_ARG
    );
    assert_eq!(
        unsafe { ncmesh_vpn_disconnect_peer(std::ptr::null_mut(), bad_hex_c.as_ptr()) },
        NCMESH_VPN_ERR_INVALID_ARG
    );
    assert_eq!(
        unsafe {
            ncmesh_vpn_identity_disconnect_peer(
                std::ptr::null_mut(),
                work_c.as_ptr(),
                bad_hex_c.as_ptr(),
            )
        },
        NCMESH_VPN_ERR_INVALID_ARG
    );

    let ha = unsafe {
        ncmesh_vpn_create(
            dir_a_c.as_ptr(),
            std::ptr::null(),
            name_a_c.as_ptr(),
            listen_c.as_ptr(),
            false,
            false,
        )
    };
    let hb = unsafe {
        ncmesh_vpn_create(
            dir_b_c.as_ptr(),
            std::ptr::null(),
            name_b_c.as_ptr(),
            listen_c.as_ptr(),
            false,
            false,
        )
    };
    assert!(!ha.is_null());
    assert!(!hb.is_null());

    assert_eq!(unsafe { ncmesh_vpn_start(ha) }, NCMESH_VPN_OK);
    assert_eq!(unsafe { ncmesh_vpn_start(hb) }, NCMESH_VPN_OK);
    assert_eq!(
        unsafe { ncmesh_vpn_identity_create(ha, work_c.as_ptr(), false, true) },
        NCMESH_VPN_OK
    );

    // Invalid peer hex rejected cleanly.
    assert_eq!(
        unsafe { ncmesh_vpn_disconnect_peer(ha, bad_hex_c.as_ptr()) },
        NCMESH_VPN_ERR_INVALID_ARG
    );

    // Toggle inbound_pairing_allowed on "default" and "work" via C FFI, and verify BOTH
    // `snapshot_json` AND `identities_json` expose `split_dns_enabled` and `inbound_pairing_allowed`.
    assert_eq!(
        unsafe { ncmesh_vpn_set_inbound_pairing_allowed(ha, false) },
        NCMESH_VPN_OK
    );
    assert_eq!(
        unsafe { ncmesh_vpn_identity_set_inbound_pairing_allowed(ha, work_c.as_ptr(), false) },
        NCMESH_VPN_OK
    );
    assert_eq!(
        unsafe { ncmesh_vpn_identity_set_split_dns(ha, work_c.as_ptr(), false) },
        NCMESH_VPN_OK
    );

    let ids_ptr = unsafe { ncmesh_vpn_identities_json(ha) };
    let ids_json = unsafe { CStr::from_ptr(ids_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { ncmesh_vpn_free_string(ids_ptr) };
    assert!(
        ids_json.contains("\"split_dns_enabled\":true,\"inbound_pairing_allowed\":false"),
        "default identity should expose split_dns_enabled=true & inbound_pairing_allowed=false: {ids_json}"
    );
    assert!(
        ids_json.contains("\"split_dns_enabled\":false,\"inbound_pairing_allowed\":false"),
        "work identity should expose split_dns_enabled=false & inbound_pairing_allowed=false: {ids_json}"
    );

    // Re-enable inbound pairing on "default" and pair B onto "default" and "work".
    assert_eq!(
        unsafe { ncmesh_vpn_set_inbound_pairing_allowed(ha, true) },
        NCMESH_VPN_OK
    );
    let uri_b_ptr = unsafe { ncmesh_vpn_share_uri(hb, true, false, true) };
    assert!(!uri_b_ptr.is_null());
    assert_eq!(unsafe { ncmesh_vpn_pair_uri(ha, uri_b_ptr) }, NCMESH_VPN_OK);
    assert_eq!(
        unsafe { ncmesh_vpn_identity_pair_uri(ha, work_c.as_ptr(), uri_b_ptr) },
        NCMESH_VPN_OK
    );
    unsafe { ncmesh_vpn_free_string(uri_b_ptr) };

    // Wait for B to connect to default on ha.
    let deadline = Instant::now() + Duration::from_secs(10);
    let peer_b_hex = loop {
        let snap_ptr = unsafe { ncmesh_vpn_snapshot_json(ha) };
        let snap = unsafe { CStr::from_ptr(snap_ptr) }
            .to_string_lossy()
            .into_owned();
        unsafe { ncmesh_vpn_free_string(snap_ptr) };
        if snap.contains("\"peers_online\":1") {
            let marker = "\"peers\":[{\"id\":\"";
            let start = snap.find(marker).unwrap() + marker.len();
            let end = snap[start..].find('"').unwrap() + start;
            break snap[start..end].to_string();
        }
        assert!(Instant::now() < deadline, "FFI pairing timed out: {snap}");
        std::thread::sleep(Duration::from_millis(25));
    };
    let peer_b_c = CString::new(peer_b_hex).unwrap();

    // Kick B via `ncmesh_vpn_disconnect_peer` and `ncmesh_vpn_identity_disconnect_peer`:
    // MUST succeed and keep B paired (NOT removed, NOT revoked).
    assert_eq!(
        unsafe { ncmesh_vpn_disconnect_peer(ha, peer_b_c.as_ptr()) },
        NCMESH_VPN_OK
    );
    assert_eq!(
        unsafe { ncmesh_vpn_identity_disconnect_peer(ha, work_c.as_ptr(), peer_b_c.as_ptr()) },
        NCMESH_VPN_OK
    );

    let snap_after_kick_ptr = unsafe { ncmesh_vpn_snapshot_json(ha) };
    let snap_after_kick = unsafe { CStr::from_ptr(snap_after_kick_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { ncmesh_vpn_free_string(snap_after_kick_ptr) };
    assert!(
        snap_after_kick.contains("\"peers_total\":1"),
        "disconnect_peer must NOT remove peer: {snap_after_kick}"
    );
    assert!(
        snap_after_kick.contains("\"revoked_peers_count\":0"),
        "disconnect_peer must NOT revoke peer: {snap_after_kick}"
    );

    assert_eq!(unsafe { ncmesh_vpn_stop(ha) }, NCMESH_VPN_OK);
    assert_eq!(unsafe { ncmesh_vpn_stop(hb) }, NCMESH_VPN_OK);
    unsafe { ncmesh_vpn_destroy(ha) };
    unsafe { ncmesh_vpn_destroy(hb) };
}
