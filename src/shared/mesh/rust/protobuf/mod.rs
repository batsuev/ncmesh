//! Gremlin control messages. Borrowed fields always point into the caller's
//! original slice. No C string conversion or packet ownership crosses the ABI.
use std::net::{IpAddr, SocketAddr};

#[repr(C)]
#[derive(Default, Copy, Clone)]
struct Span {
    data: *const u8,
    len: usize,
}
impl From<&[u8]> for Span {
    fn from(value: &[u8]) -> Self {
        Self {
            // The C writer may call memcpy even for an empty repeated field.
            data: if value.is_empty() {
                c"".as_ptr().cast()
            } else {
                value.as_ptr()
            },
            len: value.len(),
        }
    }
}
impl Span {
    fn borrow(self, input: &[u8]) -> Option<&[u8]> {
        if self.len == 0 {
            return Some(&[]);
        }
        let start = (self.data as usize).checked_sub(input.as_ptr() as usize)?;
        input.get(start..start.checked_add(self.len)?)
    }
}

const MAX_SPANS: usize = 24;

// Leave room for the packet envelope and every tag, length and scalar
// in the largest repeated message, even on a 32-bit target.
fn check_byte_lengths(mut sizes: impl Iterator<Item = usize>) -> Result<(), crate::MeshError> {
    sizes
        .try_fold(isize::MAX as usize - 4096, usize::checked_sub)
        .map(|_| ())
        .ok_or(crate::MeshError::InvalidArgument(
            "encoded message too large",
        ))
}

#[repr(C)]
#[derive(Default)]
struct Spans {
    items: [Span; MAX_SPANS],
    count: usize,
}
impl Spans {
    fn from_slices(v: &[&[u8]]) -> Self {
        let mut result = Self {
            count: v.len(),
            ..Self::default()
        };
        for (dst, src) in result.items.iter_mut().zip(v) {
            *dst = (*src).into();
        }
        result
    }
    fn borrow<'a>(&self, input: &'a [u8]) -> Option<Vec<&'a [u8]>> {
        self.items
            .get(..self.count)?
            .iter()
            .map(|s| s.borrow(input))
            .collect()
    }
}

fn write_message<T>(
    raw: &mut T,
    encode: unsafe extern "C" fn(*mut T, *mut u8, usize) -> usize,
) -> Vec<u8> {
    let n = unsafe { encode(raw, std::ptr::null_mut(), 0) };
    let mut dst = vec![0; n];
    if n != 0 {
        assert_eq!(unsafe { encode(raw, dst.as_mut_ptr(), n) }, n);
    }
    dst
}

include!("generated.rs");

impl Authenticated<'_> {
    /// Size of the complete Packet, including both protobuf length prefixes.
    pub fn encoded_len(&self) -> usize {
        let mut raw = RawAuthenticated {
            message: self.message.into(),
            mac: self.mac.into(),
        };
        // SAFETY: the borrowed spans outlive the call. A null output with
        // zero capacity selects the same sizing pass used by write_message.
        unsafe { mesh_pb_write_Authenticated(&mut raw, std::ptr::null_mut(), 0) }
    }
}

pub fn encode_endpoint(addr: Option<SocketAddr>) -> Vec<u8> {
    let Some(a) = addr else { return Vec::new() };
    let port = u32::from(a.port());
    match a.ip() {
        IpAddr::V4(ip) => Endpoint {
            ip: &ip.octets(),
            port,
        }
        .encode(),
        IpAddr::V6(ip) => Endpoint {
            ip: &ip.octets(),
            port,
        }
        .encode(),
    }
}

pub fn decode_endpoint(input: &[u8]) -> Option<Option<SocketAddr>> {
    if input.is_empty() {
        return Some(None);
    }
    let e = Endpoint::read(input)?;
    let port = u16::try_from(e.port).ok()?;
    if port == 0 {
        return None;
    }
    let ip = match e.ip.len() {
        4 => IpAddr::from(<[u8; 4]>::try_from(e.ip).ok()?),
        16 => IpAddr::from(<[u8; 16]>::try_from(e.ip).ok()?),
        _ => return None,
    };
    Some(Some(SocketAddr::new(ip, port)))
}

pub fn packet_kind(d: &[u8]) -> u32 {
    if d.len() > crate::UDP_CAP {
        return 0;
    }
    unsafe { crate::sys::mesh_packet_kind(d.as_ptr(), d.len() as u32) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{UDP_CAP, chunk, read_relay_tcp_frame, write_relay_tcp_frame};

    #[test]
    fn repeated_lengths_reject_overflow_and_accept_empty_entries() {
        assert!(
            check_byte_lengths([isize::MAX as usize / 2, isize::MAX as usize / 2].into_iter())
                .is_err()
        );
        let msg = Gossip {
            entries: vec![&[], b"x", &[]],
        };
        let encoded = msg.try_encode().unwrap();
        assert_eq!(Gossip::read(&encoded).unwrap().entries, msg.entries);
    }

    #[test]
    fn chunk_wire_vector_and_unknown_fields() {
        // Independent wire.Chunk vector with a little-endian fixed64 base.
        let expected = b"\x08\x01\x11\x05\0\0\0\0\0\0\0\x18\x06\x2a\x06packet";
        let mut out = [0; crate::DATA_HEADER_SIZE + crate::CHUNK_CAP];
        let n = chunk::encode_message_chunk(5, b"packet", 0, &mut out).unwrap();
        assert_eq!(&out[..n], expected);
        let mut extended = expected.to_vec();
        extended.extend_from_slice(&[0xa0, 0x06, 0x01]); // unknown field 100
        let payload = crate::extract_single_chunk_message(&extended).unwrap();
        assert_eq!(payload, b"packet");
        assert_eq!(payload.as_ptr(), extended[15..].as_ptr());
        let reader = Chunk::read(&extended).unwrap();
        assert_eq!(reader.payload.as_ptr(), payload.as_ptr());
        for truncated in [&expected[..14], &expected[..20], &extended[..n + 2]] {
            assert!(Chunk::read(truncated).is_none());
        }
    }

    #[test]
    fn packet_defaults_to_version_zero_and_rejects_other_versions() {
        let wire = Hello {
            node: &[2; 48],
            nonce: &[3; 16],
            padding: &[0; 58],
        }
        .encode();
        assert_eq!(wire.len(), crate::RELAY_HELLO_SIZE);
        assert_eq!(wire[0], (PACKET_HELLO as u8) << 3 | 2);
        let explicit = [&[8, 0][..], &wire].concat();
        for bytes in [&wire, &explicit] {
            assert_eq!(packet_kind(bytes), PACKET_HELLO);
            assert_eq!(Hello::read(bytes).unwrap().nonce, &[3; 16]);
        }
        for prefix in [&[8, 1][..], &[8, 0, 8, 0], &[8, 1, 8, 0], &[8, 0x80, 0]] {
            let bytes = [prefix, &wire].concat();
            assert_eq!(packet_kind(&bytes), 0);
            assert!(Hello::read(&bytes).is_none());
        }
    }

    fn probe_packet() -> Vec<u8> {
        Probe {
            nonce: &[1; 32],
            commitment: &[2; 48],
            padding: &[0; 71],
        }
        .encode()
    }

    #[test]
    fn trunk_child_writer_matches_general_packet_and_borrows_the_payload() {
        let probe = probe_packet();
        for slot in [0, 127, 128, 16_383, 16_384, u16::MAX] {
            let hdr = crate::RelayTrunkHeader {
                hop_ttl: 3,
                src_relay: [1; 8],
                dst_relay: [2; 8],
                src_slot: slot,
                dst_slot: slot,
            };
            let mut out = [0; crate::UDP_CAP];
            let n = crate::relay_trunk_encode(&hdr, &probe, &mut out).unwrap();
            let mut generic = Trunk {
                ttl: 3,
                source: &hdr.src_relay,
                destination: &hdr.dst_relay,
                source_slot: slot.into(),
                destination_slot: slot.into(),
                inner: &probe,
                ..Default::default()
            };
            assert_eq!(generic.encode(), &out[..n]);
            let (decoded, inner) = crate::relay_trunk_decode(&out[..n]).unwrap();
            assert_eq!(decoded, hdr);
            assert_eq!(
                inner.as_ptr(),
                Trunk::read(&out[..n]).unwrap().inner.as_ptr()
            );
            generic.source = &[];
            assert!(crate::relay_trunk_decode(&generic.encode()).is_err());
            generic.source = &hdr.src_relay;
            generic.inner = &[];
            assert!(crate::relay_trunk_decode(&generic.encode()).is_err());
        }
    }

    #[test]
    fn forward_borrows_inner_and_rejects_out_of_range_fields() {
        let probe = probe_packet();
        let mut f = Forward {
            ttl: 4,
            circuit: &[7; 16],
            inner: &probe,
            ..Default::default()
        };
        let wire = f.encode();
        let (_, ttl, inner) = crate::relay_forward_unwrap_ttl(&wire).unwrap();
        assert_eq!(ttl, 4);
        assert_eq!(inner, probe);
        assert_eq!(inner.as_ptr(), Forward::read(&wire).unwrap().inner.as_ptr());
        f.ttl = 260;
        assert!(crate::relay_forward_unwrap_ttl(&f.encode()).is_err());
    }

    #[test]
    fn packet_rejects_malformed_protobuf_and_ambiguous_payloads() {
        let probe = probe_packet();
        let forward = Forward {
            ttl: 4,
            circuit: &[7; 16],
            inner: &probe,
            ..Default::default()
        }
        .encode();
        let duplicate = [forward.as_slice(), forward.as_slice()].concat();
        let mixed = [probe.as_slice(), forward.as_slice()].concat();
        for bad in [
            &[][..],
            &[0x7a, 0],          // Empty Forward.
            &[0x12, 0],          // Empty Probe.
            &[0x12, 2, 1],       // Truncated Probe.
            &[0xa2, 0x06, 1, 1], // Unknown payload field 100.
            &duplicate,
            &mixed,
        ] {
            assert_eq!(packet_kind(bad), 0);
            assert!(Probe::read(bad).is_none());
            assert!(Forward::read(bad).is_none());
        }
    }

    #[test]
    fn oversized_repeated_fields_fail_before_encoding() {
        let mut hints = Hints {
            direct: vec![b"a"; MAX_SPANS],
            ..Default::default()
        };
        assert!(!hints.try_encode().unwrap().is_empty());
        hints.direct.push(b"a");
        assert!(hints.try_encode().is_err());
    }

    #[test]
    fn repeated_views_are_bounded_and_borrow_the_input() {
        let bytes = Hints {
            channel: 2,
            direct: vec![b"a", b"bc"],
            ..Default::default()
        }
        .encode();
        let parsed = Hints::read(&bytes).unwrap();
        assert_eq!(parsed.direct, [b"a".as_slice(), b"bc".as_slice()]);
        assert!(bytes.as_ptr_range().contains(&parsed.direct[1].as_ptr()));
        assert!(Hints::read(&[0x1a, 1, 1].repeat(25)).is_none());
    }

    #[tokio::test]
    async fn tcp_uses_bounded_canonical_varints() {
        let mut buf = [0; UDP_CAP];
        for (len, prefix) in [
            (5, &[5u8][..]),
            (127, &[127][..]),
            (128, &[128, 1][..]),
            (1200, &[176, 9][..]),
        ] {
            let frame = vec![42; len];
            let mut wire = Vec::new();
            write_relay_tcp_frame(&mut wire, &frame).await.unwrap();
            assert!(wire.starts_with(prefix));
            let mut src = wire.as_slice();
            assert_eq!(
                read_relay_tcp_frame(&mut src, &mut buf).await.unwrap(),
                Some(len)
            );
            assert_eq!(&buf[..len], frame);
            assert!(
                read_relay_tcp_frame(&mut src, &mut buf)
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        for mut src in [
            &[0x85, 0][..],
            &[0x80],
            &[0xff, 0xff],
            &[0xb1, 9],
            &[4],
            &[5, 1],
        ] {
            assert!(read_relay_tcp_frame(&mut src, &mut buf).await.is_err());
        }
    }
}
