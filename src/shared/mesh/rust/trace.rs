//! Observations of the last authenticated inbound route. The trace itself
//! is outside the AEAD and can never authorize a peer or a path.
use crate::{
    RELAY_MAX_HOPS, RELAY_SHORT_ID_SIZE, UDP_CAP,
    protobuf::{Forward, Trunk},
};
use std::fmt;

const LIMIT: usize = RELAY_MAX_HOPS as usize;

/// Incoming link reported by a relay. Only the first hop can be WebRTC.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum RelayTransport {
    /// A missing first-hop report can mean either UDP or WebRTC.
    #[default]
    Unknown = crate::protobuf::CLIENT_TRANSPORT_UNSPECIFIED as u8,
    Udp = crate::protobuf::CLIENT_TRANSPORT_UDP as u8,
    Tcp = crate::protobuf::CLIENT_TRANSPORT_TCP as u8,
    WebRtc = crate::protobuf::CLIENT_TRANSPORT_WEBRTC as u8,
}

impl RelayTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::WebRtc => "webrtc",
        }
    }

    fn from_report(raw: u32, tcp: bool) -> Option<Self> {
        use crate::protobuf::*;
        let transport = match raw {
            CLIENT_TRANSPORT_UDP => Self::Udp,
            CLIENT_TRANSPORT_TCP => Self::Tcp,
            CLIENT_TRANSPORT_WEBRTC => Self::WebRtc,
            CLIENT_TRANSPORT_UNSPECIFIED if tcp => Self::Tcp,
            _ => Self::Unknown,
        };
        (tcp == (transport == Self::Tcp)).then_some(transport)
    }
}

/// A relay's routing ID and the link observed at its listener.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayLink {
    pub id: [u8; RELAY_SHORT_ID_SIZE],
    pub incoming: RelayTransport,
}

impl RelayLink {
    pub fn id_hex(&self) -> String {
        format!("{:016x}", u64::from_be_bytes(self.id))
    }
}

/// A TCP flag alone cannot distinguish UDP from WebRTC. Use
/// [RelayTrace::links] to inspect the incoming transport.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayHop {
    pub id: [u8; RELAY_SHORT_ID_SIZE],
    pub tcp: bool,
}

impl RelayHop {
    /// An embedded, non-federated relay has no persistent signing identity.
    /// Give that listener a distinct label for its lifetime.
    pub fn ephemeral_udp() -> Result<Self, crate::MeshError> {
        let mut hop = Self::default();
        crate::random_bytes(&mut hop.id)?;
        Ok(hop)
    }

    pub fn id_hex(&self) -> String {
        RelayLink::from(*self).id_hex()
    }

    pub fn report(
        self,
        previous: Option<(&[u8], [u8; RELAY_SHORT_ID_SIZE])>,
        packet: &mut [u8; UDP_CAP],
        len: usize,
    ) -> usize {
        RelayLink::from(self).report(previous, packet, len)
    }
}

impl From<RelayHop> for RelayLink {
    fn from(hop: RelayHop) -> Self {
        Self {
            id: hop.id,
            incoming: if hop.tcp {
                RelayTransport::Tcp
            } else {
                RelayTransport::Udp
            },
        }
    }
}

/// A complete prefix, ordered from the remote peer towards this receiver.
/// The last hop's address and the final link are in PeerStatus.transport.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RelayTrace {
    ids: [[u8; RELAY_SHORT_ID_SIZE]; LIMIT],
    mask: u32,
    client_transport: RelayTransport,
    count: usize,
}

impl fmt::Debug for RelayTrace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.links()).finish()
    }
}

impl RelayTrace {
    /// The same wire check is used for one-hop delivery and trunk forwarding.
    /// Even the smallest application and stream ACK records are excluded.
    pub fn eligible(inner: &[u8]) -> bool {
        inner.len() <= UDP_CAP
            && unsafe {
                crate::sys::mesh_relay_trace_record(inner.as_ptr(), inner.len() as u32) != 0
            }
    }

    /// Links from the remote peer to each relay. The last relay's link to
    /// this peer is available separately in PeerStatus.transport.
    pub fn links(&self) -> impl ExactSizeIterator<Item = RelayLink> + '_ {
        self.hops().enumerate().map(|(i, hop)| {
            if i == 0 {
                RelayLink {
                    id: hop.id,
                    incoming: self.client_transport,
                }
            } else {
                hop.into()
            }
        })
    }

    pub fn client_transport(&self) -> RelayTransport {
        self.client_transport
    }

    pub fn hops(&self) -> impl ExactSizeIterator<Item = RelayHop> + '_ {
        self.ids[..self.count]
            .iter()
            .enumerate()
            .map(|(i, &id)| RelayHop {
                id,
                tcp: self.mask & (1 << i) != 0,
            })
    }

    fn empty() -> Self {
        Self {
            ids: [[0; RELAY_SHORT_ID_SIZE]; LIMIT],
            mask: 0,
            client_transport: RelayTransport::Unknown,
            count: 0,
        }
    }

    fn push(&mut self, hop: RelayLink) -> Option<()> {
        if hop.id == [0; RELAY_SHORT_ID_SIZE] || self.ids[..self.count].contains(&hop.id) {
            return None;
        }
        *self.ids.get_mut(self.count)? = hop.id;
        if self.count == 0 {
            self.client_transport = hop.incoming;
        } else if !matches!(hop.incoming, RelayTransport::Tcp | RelayTransport::Udp) {
            return None;
        }
        self.mask |= u32::from(hop.incoming == RelayTransport::Tcp) << self.count;
        self.count += 1;
        Some(())
    }

    fn read(ttl: u32, via: &[u8], mask: u32, client_transport: u32) -> Option<Self> {
        let n = LIMIT.checked_sub(ttl as usize)?;
        if n == 0 || via.len() != n * RELAY_SHORT_ID_SIZE || mask >> n != 0 {
            return None;
        }
        let mut path = Self::empty();
        for (i, id) in via.as_chunks::<RELAY_SHORT_ID_SIZE>().0.iter().enumerate() {
            let tcp = mask & (1 << i) != 0;
            let incoming = if i == 0 {
                RelayTransport::from_report(client_transport, tcp)?
            } else if tcp {
                RelayTransport::Tcp
            } else {
                RelayTransport::Udp
            };
            path.push(RelayLink { id: *id, incoming })?;
        }
        Some(path)
    }

    /// Parse only the optional diagnostics. Missing or partial reports
    /// leave the enclosing packet and its forwarding decision intact.
    pub fn from_forward(raw: &[u8]) -> Option<Self> {
        let f = Forward::read(raw)?;
        if !Self::eligible(f.inner) {
            return None;
        }
        Self::read(f.ttl, f.via, f.tcp_mask, f.client_transport)
    }
}

impl RelayLink {
    /// Add this relay to the control record emitted by the C forwarding
    /// engine. Only a trunk from the authenticated previous relay can
    /// contribute a prefix. A client starts with an empty prefix.
    pub fn report(
        self,
        previous: Option<(&[u8], [u8; RELAY_SHORT_ID_SIZE])>,
        packet: &mut [u8; UDP_CAP],
        len: usize,
    ) -> usize {
        let Some(out) = packet.get(..len) else {
            return 0;
        };
        if len > 256 + crate::RELAY_TRUNK_HEADER_SIZE {
            return len;
        }
        let Some(encoded) = self.stamp(previous, out) else {
            return len;
        };
        if encoded.is_empty() || encoded.len() > UDP_CAP {
            return len;
        }
        packet[..encoded.len()].copy_from_slice(&encoded);
        encoded.len()
    }

    fn stamp(
        self,
        previous: Option<(&[u8], [u8; RELAY_SHORT_ID_SIZE])>,
        out: &[u8],
    ) -> Option<Vec<u8>> {
        let mut path = match previous {
            None => RelayTrace::empty(),
            Some((raw, neighbor)) => {
                let t = Trunk::read(raw)?;
                let p = RelayTrace::read(t.ttl, t.via, t.tcp_mask, t.client_transport)?;
                if p.ids[0] != t.source || p.ids[p.count - 1] != neighbor {
                    return None;
                }
                p
            }
        };
        path.push(self)?;
        let via = path.ids[..path.count].as_flattened();
        let ttl = (LIMIT - path.count) as u32;
        if let Some(t) = Trunk::read(out) {
            if ttl != t.ttl || !RelayTrace::eligible(t.inner) {
                return None;
            }
            return Some(
                Trunk {
                    via,
                    tcp_mask: path.mask,
                    client_transport: path.client_transport as u32,
                    ..t
                }
                .encode(),
            );
        }
        let f = Forward::read(out)?;
        if ttl != f.ttl || !RelayTrace::eligible(f.inner) {
            return None;
        }
        Some(
            Forward {
                via,
                tcp_mask: path.mask,
                client_transport: path.client_transport as u32,
                ..f
            }
            .encode(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protobuf::{self, Record};
    use crate::{CircuitId, relay_forward_unwrap_ttl};

    #[test]
    fn report_request_respects_the_offer_and_preserves_the_cookie() {
        let node = crate::NodeId([1; 48]);
        let peer = crate::NodeId([2; 48]);
        let nonce = [4; 16];
        let mut buf = [0; crate::RELAY_BIND_REPORT_SIZE];
        for (generation, expected) in [
            (1, protobuf::RELAY_REPORTS_NONE),
            ((1u64 << 63) | 9, protobuf::RELAY_REPORTS_PATH),
        ] {
            let generation = generation.to_be_bytes();
            let challenge = protobuf::Challenge {
                node: &node.0,
                nonce: &nonce,
                generation: &generation,
                tag: &[6; 48],
            }
            .encode();
            assert_eq!(challenge.len(), crate::RELAY_HELLO_SIZE);
            let bind =
                crate::relay_bind_request_reports(&challenge, &node, &nonce, &peer, &mut buf)
                    .unwrap();
            let packet = protobuf::Bind::read(bind).unwrap();
            assert_eq!(packet.encode(), bind);
            assert_eq!(packet.reports, expected);
            assert_eq!(packet.generation, generation);
            assert_eq!(packet.tag, [6; 48]);
            if expected == protobuf::RELAY_REPORTS_NONE {
                let mut fixed = [0; crate::RELAY_BIND_SIZE];
                crate::relay_bind_encode(&challenge, &node, &nonce, &peer, &mut fixed).unwrap();
                assert_eq!(bind, fixed);
            } else {
                assert_eq!(bind.len(), crate::RELAY_BIND_REPORT_SIZE);
            }
            assert!(
                crate::relay_bind_request_reports(&challenge, &node, &[8; 16], &peer, &mut buf)
                    .is_err()
            );
        }
    }

    #[test]
    fn forward_matches_the_packet_writer_across_length_boundaries() {
        let circuit = CircuitId([9; 16]);
        let sealed = [42; crate::RELAY_MAX_INNER];
        let mut out = [0; UDP_CAP];
        let mut largest = 0;
        for len in 16..=sealed.len() {
            let inner = Record {
                record_type: protobuf::RECORD_DATA,
                sender: 1,
                session: &[7; 48],
                number: 123,
                sealed: &sealed[..len],
            }
            .encode();
            if inner.len() > crate::RELAY_MAX_INNER {
                assert!(crate::relay_forward_wrap(&circuit, &inner, &mut out).is_err());
                break;
            }
            for ttl in 0..=crate::RELAY_MAX_HOPS {
                let frame = Forward {
                    ttl: u32::from(ttl),
                    circuit: &circuit.0,
                    inner: &inner,
                    ..Default::default()
                }
                .encode();
                let n = crate::relay_forward_wrap_ttl(&circuit, ttl, &inner, &mut out).unwrap();
                assert_eq!(&out[..n], frame);
                largest = largest.max(n);
            }
        }
        assert_eq!(largest, UDP_CAP);
    }

    #[test]
    fn reports_follow_the_receiving_circuit_and_reset_on_renewal() {
        use crate::{EncodedPath, NodeId, RelayState};
        let mut relay = RelayState::new(2, 2, 20, 1, 1).unwrap();
        let hop = RelayHop {
            id: [5; 8],
            tcp: true,
        };
        relay.set_trace_hop(hop);
        let path = |port: u16| {
            EncodedPath::from_sockets(
                &[0x11; 16],
                1,
                "127.0.0.1:47620".parse().unwrap(),
                ([127, 0, 0, 1], port).into(),
                &[],
            )
            .unwrap()
        };
        let (a, b) = (path(50001), path(50002));
        let bind = |relay: &mut RelayState, path: &EncodedPath, id, ask: bool, now: u64| {
            let node = NodeId([id; 48]);
            let nonce = [now as u8; 16];
            let mut hello = [0; crate::RELAY_HELLO_SIZE];
            crate::relay_hello_encode(&node, &nonce, &mut hello);
            let mut challenge = [0; UDP_CAP];
            let (len, _) = relay.receive(&hello, path, &mut challenge, now).unwrap();
            let mut fixed = [0; crate::RELAY_BIND_SIZE];
            let mut report = [0; crate::RELAY_BIND_REPORT_SIZE];
            let request = if ask {
                crate::relay_bind_request_reports(
                    &challenge[..len],
                    &node,
                    &nonce,
                    &NodeId::ZERO,
                    &mut report,
                )
                .unwrap()
            } else {
                crate::relay_bind_encode(
                    &challenge[..len],
                    &node,
                    &nonce,
                    &NodeId::ZERO,
                    &mut fixed,
                )
                .unwrap();
                &fixed[..]
            };
            let mut reply = [0; UDP_CAP];
            let (n, _) = relay.receive(request, path, &mut reply, now).unwrap();
            let slot = relay.find_slot_by_path(path, now).unwrap();
            assert_eq!(slot.report_path, ask);
            assert_eq!(
                slot.circuit_id,
                crate::relay_peers_decode(&reply[..n], &nonce)
                    .unwrap()
                    .self_circuit
            );
            slot.circuit_id
        };
        let ca = bind(&mut relay, &a, 1, false, 1);
        let cb = bind(&mut relay, &b, 2, true, 2);
        let check = |relay: &mut RelayState,
                     src: &EncodedPath,
                     dst: CircuitId,
                     sender: CircuitId,
                     want: bool| {
            let inner = Record {
                record_type: protobuf::RECORD_READY,
                sender: 1,
                session: &[7; 48],
                number: 123,
                sealed: &[42; 16],
            }
            .encode();
            // Never forward a sender-supplied path, even if it looks complete.
            let request = Forward {
                ttl: 4,
                circuit: &dst.0,
                inner: &inner,
                via: &[9; 8],
                tcp_mask: 0,
                client_transport: protobuf::CLIENT_TRANSPORT_WEBRTC,
            }
            .encode();
            let mut reply = [0; UDP_CAP];
            let (n, _) = relay.receive(&request, src, &mut reply, 8).unwrap();
            let mut expected = Forward {
                ttl: 3,
                circuit: &sender.0,
                inner: &inner,
                ..Default::default()
            };
            if want {
                expected.via = &hop.id;
                expected.tcp_mask = 1;
                expected.client_transport = protobuf::CLIENT_TRANSPORT_TCP;
            }
            assert_eq!(&reply[..n], expected.encode());
        };
        check(&mut relay, &a, cb, ca, true);
        check(&mut relay, &b, ca, cb, false);
        assert_eq!(bind(&mut relay, &b, 2, false, 8), cb);
        assert_eq!(bind(&mut relay, &a, 1, true, 8), ca);
        check(&mut relay, &a, cb, ca, false);
        check(&mut relay, &b, ca, cb, true);
    }

    #[test]
    fn small_data_and_stream_acks_never_receive_hops() {
        let hop = RelayHop {
            id: [1; 8],
            tcp: true,
        };
        for (kind, sealed_len, trace) in [
            (protobuf::RECORD_READY, 16, true),
            (protobuf::RECORD_READY_ACK, 16, true),
            (protobuf::RECORD_PATH_CHALLENGE, 50, true),
            (protobuf::RECORD_PATH_RESPONSE, 50, true),
            (protobuf::RECORD_DATA, 17, false),
            (protobuf::RECORD_DATA, 50, false),
            (protobuf::RECORD_DATA, 160, false),
            (protobuf::RECORD_REKEY_REQUEST, 16, false),
            (protobuf::RECORD_CLOSE, 19, false),
        ] {
            let inner = Record {
                record_type: kind,
                sender: 1,
                session: &[7; 48],
                number: 123,
                sealed: &vec![42; sealed_len],
            }
            .encode();
            assert!(inner.len() <= 256);
            for raw in [
                Forward {
                    ttl: 3,
                    circuit: &[8; 16],
                    inner: &inner,
                    ..Default::default()
                }
                .encode(),
                Trunk {
                    ttl: 3,
                    source: &hop.id,
                    destination: &[2; 8],
                    inner: &inner,
                    ..Default::default()
                }
                .encode(),
            ] {
                let mut packet = [0; UDP_CAP];
                packet[..raw.len()].copy_from_slice(&raw);
                let len = hop.report(None, &mut packet, raw.len());
                if trace {
                    assert!(len > raw.len());
                } else {
                    assert_eq!(&packet[..len], raw);
                }
            }
        }
    }

    #[test]
    fn a_missing_client_transport_does_not_turn_webrtc_into_udp() {
        let inner = Record {
            record_type: protobuf::RECORD_READY_ACK,
            sender: 1,
            session: &[7; 48],
            number: 1,
            sealed: &[42; 16],
        }
        .encode();
        for (raw, mask, expected) in [
            (0, 0, Some(RelayTransport::Unknown)),
            (0, 1, Some(RelayTransport::Tcp)),
            (1234, 0, Some(RelayTransport::Unknown)),
            (protobuf::CLIENT_TRANSPORT_TCP, 1, Some(RelayTransport::Tcp)),
            (protobuf::CLIENT_TRANSPORT_UDP, 1, None),
            (protobuf::CLIENT_TRANSPORT_TCP, 0, None),
            (protobuf::CLIENT_TRANSPORT_WEBRTC, 1, None),
        ] {
            let frame = Forward {
                ttl: 3,
                circuit: &[8; 16],
                inner: &inner,
                via: &[9; 8],
                tcp_mask: mask,
                client_transport: raw,
            }
            .encode();
            assert_eq!(
                RelayTrace::from_forward(&frame).map(|p| p.client_transport()),
                expected
            );
            assert_eq!(relay_forward_unwrap_ttl(&frame).unwrap().2, inner);
        }
    }

    #[test]
    fn only_a_complete_report_is_visible_and_a_bad_report_cannot_break_delivery() {
        let inner = Record {
            record_type: protobuf::RECORD_PATH_RESPONSE,
            sender: 1,
            session: &[7; 48],
            number: 123,
            sealed: &[42; 50],
        }
        .encode();
        let via: Vec<u8> = (1..=4).flat_map(|i| [i; 8]).collect();
        let mut f = Forward {
            ttl: 0,
            circuit: &[8; 16],
            inner: &inner,
            via: &via,
            tcp_mask: 10,
            client_transport: protobuf::CLIENT_TRANSPORT_UDP,
        };
        let report = RelayTrace::from_forward(&f.encode()).unwrap();
        assert_eq!(
            report.hops().map(|h| (h.id[0], h.tcp)).collect::<Vec<_>>(),
            [(1, false), (2, true), (3, false), (4, true)]
        );
        for (ttl, ids, mask) in [
            (0, &via[..24], 0),
            (3, &via[..8], 2),
            (3, &[0; 8][..], 0),
            (3, &via[..9], 0),
            (2, &[1; 16][..], 0),
            (1, &[][..], 0),
            (4, &via[..], 0),
        ] {
            f.ttl = ttl;
            f.via = ids;
            f.tcp_mask = mask;
            let bytes = f.encode();
            assert!(RelayTrace::from_forward(&bytes).is_none());
            assert_eq!(
                relay_forward_unwrap_ttl(&bytes).unwrap(),
                (CircuitId([8; 16]), ttl as u8, inner.as_slice())
            );
        }
    }

    #[test]
    fn a_gap_or_wrong_neighbor_cannot_turn_into_a_shorter_trace() {
        let inner = Record {
            record_type: protobuf::RECORD_READY,
            sender: 1,
            session: &[2; 48],
            sealed: &[1; 16],
            ..Default::default()
        }
        .encode();
        let mut t = Trunk {
            ttl: 3,
            source: &[1; 8],
            destination: &[2; 8],
            inner: &inner,
            ..Default::default()
        };
        let f = Forward {
            ttl: 2,
            circuit: &[1; 16],
            inner: &inner,
            ..Default::default()
        }
        .encode();
        let hop = RelayLink {
            id: [2; 8],
            incoming: RelayTransport::Udp,
        };
        assert!(hop.stamp(Some((&t.encode(), [1; 8])), &f).is_none());
        t.via = &[1; 8];
        assert!(hop.stamp(Some((&t.encode(), [9; 8])), &f).is_none());
        assert!(hop.stamp(Some((&t.encode(), [1; 8])), &f).is_some());
        let mut packet = [42; UDP_CAP];
        assert_eq!(hop.report(None, &mut packet, UDP_CAP), UDP_CAP);
        assert_eq!(packet, [42; UDP_CAP]);
    }
}
