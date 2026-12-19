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

pub fn classify_udp_opener(payload: &[u8]) -> Option<MeshOpener> {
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
