/// Parsed fields from a structurally valid TLS 1.2 / 1.3 ClientHello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientHello {
    pub legacy_version: u16,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub supported_versions: Vec<u16>,
    pub cipher_suites: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsParseStatus {
    /// Prefix looks like TLS, but more bytes are required to finish the ClientHello.
    NeedMore,
    /// Structurally valid TLS ClientHello parsed.
    Valid(TlsClientHello),
    /// Bytes cannot be a valid TLS ClientHello.
    NotTls,
}

fn read_u16(data: &[u8], pos: &mut usize) -> Option<u16> {
    if *pos + 2 > data.len() {
        return None;
    }
    let v = u16::from_be_bytes([data[*pos], data[*pos + 1]]);
    *pos += 2;
    Some(v)
}

fn read_u24(data: &[u8], pos: &mut usize) -> Option<usize> {
    if *pos + 3 > data.len() {
        return None;
    }
    let v = ((data[*pos] as usize) << 16)
        | ((data[*pos + 1] as usize) << 8)
        | (data[*pos + 2] as usize);
    *pos += 3;
    Some(v)
}

/// Parses a TCP TLS record stream starting at byte 0 (reassembling across
/// multiple TLS Handshake records if the ClientHello spans records).
pub fn parse_tls_client_hello(stream: &[u8]) -> TlsParseStatus {
    if stream.is_empty() {
        return TlsParseStatus::NeedMore;
    }
    // First byte must be TLS Handshake record (0x16).
    if stream[0] != 0x16 {
        return TlsParseStatus::NotTls;
    }
    if stream.len() < 5 {
        if stream.len() >= 2 && stream[1] != 0x03 {
            return TlsParseStatus::NotTls;
        }
        return TlsParseStatus::NeedMore;
    }

    let mut handshake = Vec::new();
    let mut off = 0usize;
    let mut expected_hs_total: Option<usize> = None;

    while off < stream.len() {
        if stream.len() - off < 5 {
            return TlsParseStatus::NeedMore;
        }
        let rec_type = stream[off];
        let major = stream[off + 1];
        let minor = stream[off + 2];
        let rec_len = usize::from(u16::from_be_bytes([stream[off + 3], stream[off + 4]]));
        if rec_type != 0x16 || major != 0x03 || minor > 0x04 || rec_len == 0 || rec_len > 16384 {
            return TlsParseStatus::NotTls;
        }
        off += 5;
        if stream.len() - off < rec_len {
            // Check handshake header early if we already have >= 4 bytes of handshake data.
            let avail = stream.len() - off;
            if handshake.is_empty() && avail >= 1 && stream[off] != 0x01 {
                return TlsParseStatus::NotTls;
            }
            return TlsParseStatus::NeedMore;
        }
        handshake.extend_from_slice(&stream[off..off + rec_len]);
        off += rec_len;

        if expected_hs_total.is_none() && handshake.len() >= 4 {
            if handshake[0] != 0x01 {
                return TlsParseStatus::NotTls;
            }
            let hs_len = ((handshake[1] as usize) << 16)
                | ((handshake[2] as usize) << 8)
                | (handshake[3] as usize);
            if !(38..=16384).contains(&hs_len) {
                return TlsParseStatus::NotTls;
            }
            expected_hs_total = Some(4 + hs_len);
        }
        if let Some(total) = expected_hs_total
            && handshake.len() >= total
        {
            return parse_tls_handshake_client_hello(&handshake[..total]);
        }
    }

    TlsParseStatus::NeedMore
}

/// Parses a bare TLS Handshake message (`0x01 || len(3) || ClientHelloBody`),
/// used directly for QUIC CRYPTO frames and after record reassembly for TCP.
pub fn parse_tls_handshake_client_hello(hs: &[u8]) -> TlsParseStatus {
    if hs.is_empty() {
        return TlsParseStatus::NeedMore;
    }
    if hs[0] != 0x01 {
        return TlsParseStatus::NotTls;
    }
    if hs.len() < 4 {
        return TlsParseStatus::NeedMore;
    }
    let mut pos = 1usize;
    let Some(body_len) = read_u24(hs, &mut pos) else {
        return TlsParseStatus::NeedMore;
    };
    if !(38..=16384).contains(&body_len) {
        return TlsParseStatus::NotTls;
    }
    if hs.len() < 4 + body_len {
        return TlsParseStatus::NeedMore;
    }
    let body = &hs[4..4 + body_len];
    let mut p = 0usize;

    let Some(legacy_version) = read_u16(body, &mut p) else {
        return TlsParseStatus::NotTls;
    };
    if (legacy_version >> 8) != 0x03 || (legacy_version & 0xff) > 0x04 {
        return TlsParseStatus::NotTls;
    }
    // 32-byte random
    if p + 32 > body.len() {
        return TlsParseStatus::NotTls;
    }
    p += 32;

    // Session ID (0..=32 bytes)
    if p >= body.len() {
        return TlsParseStatus::NotTls;
    }
    let sid_len = usize::from(body[p]);
    p += 1;
    if sid_len > 32 || p + sid_len > body.len() {
        return TlsParseStatus::NotTls;
    }
    p += sid_len;

    // Cipher suites (even, >= 2 bytes)
    let Some(cs_len) = read_u16(body, &mut p).map(usize::from) else {
        return TlsParseStatus::NotTls;
    };
    if cs_len < 2 || !cs_len.is_multiple_of(2) || p + cs_len > body.len() {
        return TlsParseStatus::NotTls;
    }
    let mut cipher_suites = Vec::with_capacity(cs_len / 2);
    for chunk in body[p..p + cs_len].as_chunks::<2>().0 {
        cipher_suites.push(u16::from_be_bytes(*chunk));
    }
    p += cs_len;

    // Compression methods (>= 1 byte)
    if p >= body.len() {
        return TlsParseStatus::NotTls;
    }
    let comp_len = usize::from(body[p]);
    p += 1;
    if comp_len == 0 || p + comp_len > body.len() {
        return TlsParseStatus::NotTls;
    }
    p += comp_len;

    let mut sni = None;
    let mut alpn = Vec::new();
    let mut supported_versions = Vec::new();

    if p == body.len() {
        return TlsParseStatus::Valid(TlsClientHello {
            legacy_version,
            sni,
            alpn,
            supported_versions,
            cipher_suites,
        });
    }

    let Some(ext_total) = read_u16(body, &mut p).map(usize::from) else {
        return TlsParseStatus::NotTls;
    };
    if p + ext_total != body.len() {
        return TlsParseStatus::NotTls;
    }
    let ext_end = p + ext_total;
    while p < ext_end {
        let Some(ext_type) = read_u16(body, &mut p) else {
            return TlsParseStatus::NotTls;
        };
        let Some(ext_len) = read_u16(body, &mut p).map(usize::from) else {
            return TlsParseStatus::NotTls;
        };
        if p + ext_len > ext_end {
            return TlsParseStatus::NotTls;
        }
        let ext = &body[p..p + ext_len];
        p += ext_len;
        match ext_type {
            0x0000 => {
                // server_name (RFC 6066)
                if ext.len() >= 2 {
                    let list_len = usize::from(u16::from_be_bytes([ext[0], ext[1]]));
                    if 2 + list_len <= ext.len() {
                        let mut ep = 2usize;
                        let list_end = 2 + list_len;
                        while ep + 3 <= list_end {
                            let name_type = ext[ep];
                            let name_len =
                                usize::from(u16::from_be_bytes([ext[ep + 1], ext[ep + 2]]));
                            ep += 3;
                            if ep + name_len > list_end {
                                return TlsParseStatus::NotTls;
                            }
                            if name_type == 0x00
                                && let Ok(host) = std::str::from_utf8(&ext[ep..ep + name_len])
                            {
                                sni = Some(host.to_ascii_lowercase());
                            }
                            ep += name_len;
                        }
                    }
                }
            }
            0x0010 => {
                // application_layer_protocol_negotiation (RFC 7301)
                if ext.len() >= 2 {
                    let list_len = usize::from(u16::from_be_bytes([ext[0], ext[1]]));
                    if 2 + list_len <= ext.len() {
                        let mut ep = 2usize;
                        let list_end = 2 + list_len;
                        while ep < list_end {
                            let proto_len = usize::from(ext[ep]);
                            ep += 1;
                            if proto_len == 0 || ep + proto_len > list_end {
                                return TlsParseStatus::NotTls;
                            }
                            if let Ok(proto) = std::str::from_utf8(&ext[ep..ep + proto_len]) {
                                alpn.push(proto.to_string());
                            }
                            ep += proto_len;
                        }
                    }
                }
            }
            0x002b if !ext.is_empty() => {
                // supported_versions (RFC 8446)
                let list_len = usize::from(ext[0]);
                if list_len.is_multiple_of(2) && list_len < ext.len() {
                    for chunk in ext[1..1 + list_len].as_chunks::<2>().0 {
                        supported_versions.push(u16::from_be_bytes(*chunk));
                    }
                }
            }
            _ => {}
        }
    }

    TlsParseStatus::Valid(TlsClientHello {
        legacy_version,
        sni,
        alpn,
        supported_versions,
        cipher_suites,
    })
}

/// Builds a structurally valid TLS 1.3 ClientHello handshake message (without TLS record framing),
/// suitable for QUIC CRYPTO frames and unit/simulator tests.
pub fn build_tls_client_hello_handshake(sni: &str, alpn: &[&str]) -> Vec<u8> {
    let mut body = Vec::with_capacity(160);
    // legacy_version = TLS 1.2 (0x0303)
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    // 32-byte random
    body.extend_from_slice(&[0x42u8; 32]);
    // legacy_session_id = empty
    body.push(0);
    // cipher_suites: TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256
    body.extend_from_slice(&4u16.to_be_bytes());
    body.extend_from_slice(&0x1301u16.to_be_bytes());
    body.extend_from_slice(&0x1303u16.to_be_bytes());
    // legacy_compression_methods: [null]
    body.push(1);
    body.push(0);

    let mut exts = Vec::new();
    // SNI extension (0x0000)
    if !sni.is_empty() {
        let name = sni.as_bytes();
        let entry_len = 1 + 2 + name.len();
        let ext_len = 2 + entry_len;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(ext_len as u16).to_be_bytes());
        exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(name.len() as u16).to_be_bytes());
        exts.extend_from_slice(name);
    }
    // ALPN extension (0x0010)
    if !alpn.is_empty() {
        let mut proto_list = Vec::new();
        for p in alpn {
            let b = p.as_bytes();
            proto_list.push(b.len() as u8);
            proto_list.extend_from_slice(b);
        }
        exts.extend_from_slice(&0x0010u16.to_be_bytes());
        exts.extend_from_slice(&((2 + proto_list.len()) as u16).to_be_bytes());
        exts.extend_from_slice(&(proto_list.len() as u16).to_be_bytes());
        exts.extend_from_slice(&proto_list);
    }
    // supported_versions (0x002b): TLS 1.3 (0x0304)
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&3u16.to_be_bytes());
    exts.push(2);
    exts.extend_from_slice(&0x0304u16.to_be_bytes());

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01); // ClientHello
    let len = body.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}

/// Builds a TLS record-framed ClientHello for TCP tests.
pub fn build_tls_client_hello(sni: &str, alpn: &[&str]) -> Vec<u8> {
    let hs = build_tls_client_hello_handshake(sni, alpn);
    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.push(0x16); // Handshake
    rec.extend_from_slice(&0x0301u16.to_be_bytes()); // record legacy version TLS 1.0
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}
