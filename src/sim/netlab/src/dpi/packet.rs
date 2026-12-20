use std::net::Ipv4Addr;

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_ACK: u8 = 0x10;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum L4Proto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy)]
pub struct ParsedPacket<'a> {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub proto: L4Proto,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
    pub tcp_seq: u32,
    pub tcp_ack: u32,
    pub payload: &'a [u8],
    pub ip_len: usize,
}

/// Parses an IPv4 TCP or UDP packet without allocations.
pub fn parse_ipv4(pkt: &[u8]) -> Option<ParsedPacket<'_>> {
    if pkt.len() < 20 {
        return None;
    }
    let version = pkt[0] >> 4;
    if version != 4 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0f) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]])).min(pkt.len());
    if total_len < ihl {
        return None;
    }
    let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let l4 = &pkt[ihl..total_len];
    match pkt[9] {
        6 => {
            if l4.len() < 20 {
                return None;
            }
            let data_off = usize::from(l4[12] >> 4) * 4;
            if data_off < 20 || l4.len() < data_off {
                return None;
            }
            Some(ParsedPacket {
                src,
                dst,
                proto: L4Proto::Tcp,
                src_port: u16::from_be_bytes([l4[0], l4[1]]),
                dst_port: u16::from_be_bytes([l4[2], l4[3]]),
                tcp_seq: u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]),
                tcp_ack: u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]),
                tcp_flags: l4[13],
                payload: &l4[data_off..],
                ip_len: total_len,
            })
        }
        17 => {
            if l4.len() < 8 {
                return None;
            }
            let udp_len = usize::from(u16::from_be_bytes([l4[4], l4[5]]));
            if udp_len < 8 || udp_len > l4.len() {
                return None;
            }
            Some(ParsedPacket {
                src,
                dst,
                proto: L4Proto::Udp,
                src_port: u16::from_be_bytes([l4[0], l4[1]]),
                dst_port: u16::from_be_bytes([l4[2], l4[3]]),
                tcp_flags: 0,
                tcp_seq: 0,
                tcp_ack: 0,
                payload: &l4[8..udp_len],
                ip_len: total_len,
            })
        }
        _ => None,
    }
}

fn checksum_sum(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let (chunks, rem) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&last) = rem.first() {
        sum += u32::from(last) << 8;
    }
    sum
}

fn finish_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a complete 40-byte IPv4 + TCP RST packet with valid checksums.
pub fn build_tcp_rst(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    seq: u32,
) -> [u8; 40] {
    let mut pkt = [0u8; 40];
    // IPv4 header
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
    pkt[6] = 0x40; // DF
    pkt[8] = 64; // TTL
    pkt[9] = 6; // TCP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());
    let ip_cksum = finish_checksum(checksum_sum(&pkt[..20]));
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    // TCP header (20 bytes)
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..28].copy_from_slice(&seq.to_be_bytes());
    pkt[32] = 0x50; // data offset = 5 words
    pkt[33] = TCP_RST;

    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src_ip.octets());
    pseudo[4..8].copy_from_slice(&dst_ip.octets());
    pseudo[9] = 6;
    pseudo[10..12].copy_from_slice(&20u16.to_be_bytes());
    let tcp_cksum = finish_checksum(checksum_sum(&pseudo) + checksum_sum(&pkt[20..40]));
    pkt[36..38].copy_from_slice(&tcp_cksum.to_be_bytes());
    pkt
}
