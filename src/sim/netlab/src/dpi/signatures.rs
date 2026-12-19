use crate::settings::{DPI_MESH_SHORT_HEADER, DPI_TLS_RECORD_HEADER};

/// Verified ncmesh wire opener signatures (see protobufs/mesh/{packet,session,relay}.proto
/// and src/shared/mesh/include/mesh/mesh.h).
pub const MESH_PROBE_LEN: usize = 160;
pub const MESH_PROBE_PREFIX: [u8; 5] = [0x12, 0x9d, 0x01, 0x0a, 0x20];

pub const MESH_HELLO_LEN: usize = 131;
pub const MESH_HELLO_PREFIX: [u8; 5] = [0x5a, 0x80, 0x01, 0x0a, 0x30];

pub const MESH_ENROLL_PROBE_LEN: usize = 182;
pub const MESH_ENROLL_PROBE_PREFIX: [u8; 2] = [0xaa, 0x01];

/// First 7 bytes of an ncmesh plaintext TCP relay stream: varint(131) = `83 01` + Hello prefix.
pub const MESH_TCP_HELLO_PREFIX: [u8; 7] = [0x83, 0x01, 0x5a, 0x80, 0x01, 0x0a, 0x30];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeshOpener {
    DirectProbe,
    RelayHello,
    EnrollProbe,
    TcpRelayHello,
}

/// The mesh packet in a datagram. A peer sends it under a QUIC short header,
/// which a filter that knows the mesh skips.
fn mesh_packet(datagram: &[u8]) -> &[u8] {
    match datagram.first() {
        Some(first) if first & 0xc0 == 0x40 && datagram.len() > DPI_MESH_SHORT_HEADER => {
            &datagram[DPI_MESH_SHORT_HEADER..]
        }
        _ => datagram,
    }
}

/// Whether a data record of a TLS stream opens with `prefix`. The mesh frames
/// of a peer follow its handshake records, one run of frames to a record.
fn tls_data_opens_with(mut stream: &[u8], prefix: &[u8]) -> bool {
    const DATA: u8 = 0x17;
    while let (Some(header), Some(body)) = (
        stream.get(..DPI_TLS_RECORD_HEADER),
        stream.get(DPI_TLS_RECORD_HEADER..),
    ) {
        if header[0] == DATA && body.starts_with(prefix) {
            return true;
        }
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let Some(rest) = body.get(len..) else {
            break;
        };
        stream = rest;
    }
    false
}

pub fn classify_udp_opener(datagram: &[u8]) -> Option<MeshOpener> {
    let payload = mesh_packet(datagram);
    if payload.len() == MESH_PROBE_LEN && payload.starts_with(&MESH_PROBE_PREFIX) {
        return Some(MeshOpener::DirectProbe);
    }
    if payload.len() == MESH_HELLO_LEN && payload.starts_with(&MESH_HELLO_PREFIX) {
        return Some(MeshOpener::RelayHello);
    }
    if payload.len() == MESH_ENROLL_PROBE_LEN && payload.starts_with(&MESH_ENROLL_PROBE_PREFIX) {
        return Some(MeshOpener::EnrollProbe);
    }
    None
}

pub fn classify_tcp_opener(stream: &[u8]) -> Option<MeshOpener> {
    if tls_data_opens_with(stream, &MESH_TCP_HELLO_PREFIX) {
        return Some(MeshOpener::TcpRelayHello);
    }
    if stream.len() >= MESH_TCP_HELLO_PREFIX.len() && stream.starts_with(&MESH_TCP_HELLO_PREFIX) {
        return Some(MeshOpener::TcpRelayHello);
    }
    None
}

/// Sample 160-byte Probe datagram matching the exact ncmesh wire layout.
pub fn sample_mesh_probe() -> Vec<u8> {
    let mut out = vec![0u8; MESH_PROBE_LEN];
    out[..5].copy_from_slice(&MESH_PROBE_PREFIX);
    out[5..37].fill(0x11);
    out[37] = 0x12;
    out[38] = 0x30;
    out[39..87].fill(0x22);
    out[87] = 0x1a;
    out[88] = 0x47;
    out
}

/// Sample 131-byte Hello datagram matching the exact ncmesh wire layout.
pub fn sample_mesh_hello() -> Vec<u8> {
    let mut out = vec![0u8; MESH_HELLO_LEN];
    out[..5].copy_from_slice(&MESH_HELLO_PREFIX);
    out[5..53].fill(0x33);
    out[53] = 0x12;
    out[54] = 0x10;
    out[55..71].fill(0x44);
    out[71] = 0x1a;
    out[72] = 0x3a;
    out
}

/// Sample length-prefixed TCP relay Hello matching the exact ncmesh wire layout.
pub fn sample_mesh_tcp_hello() -> Vec<u8> {
    let hello = sample_mesh_hello();
    let mut out = Vec::with_capacity(2 + hello.len());
    out.push(0x83);
    out.push(0x01);
    out.extend_from_slice(&hello);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![kind, 3, 3];
        out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn openers_are_found_under_the_short_header_and_in_tls_records() {
        let under = |packet: &[u8]| [&[0x41, 1, 2, 3, 4, 5, 6, 7, 8][..], packet].concat();
        assert_eq!(
            classify_udp_opener(&under(&sample_mesh_hello())),
            Some(MeshOpener::RelayHello)
        );
        assert_eq!(
            classify_udp_opener(&under(&sample_mesh_probe())),
            Some(MeshOpener::DirectProbe)
        );
        // Another packet of the same length under the header is no opener,
        // and neither is a header with nothing behind it.
        assert_eq!(classify_udp_opener(&under(&[0; MESH_HELLO_LEN])), None);
        assert_eq!(classify_udp_opener(&[0x41; DPI_MESH_SHORT_HEADER]), None);

        // A handshake, the stand-in for Finished, then the Hello frame.
        let mut stream = record(0x16, &[1; 300]);
        stream.extend(record(0x14, &[1]));
        stream.extend(record(0x17, &[7; 40]));
        assert_eq!(classify_tcp_opener(&stream), None);
        let whole = [stream.clone(), record(0x17, &sample_mesh_tcp_hello())].concat();
        assert_eq!(classify_tcp_opener(&whole), Some(MeshOpener::TcpRelayHello));
        // A record cut short by the end of the buffer ends the search.
        assert_eq!(classify_tcp_opener(&whole[..stream.len() + 3]), None);
        assert_eq!(classify_tcp_opener(&whole[..40]), None);
    }
}
