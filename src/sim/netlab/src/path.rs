use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Path {
    Local,
    Direct,
    Relay,
    RelayTcp,
}

impl Path {
    pub fn tier(self) -> u8 {
        match self {
            Path::Local => 0,
            Path::Direct => 1,
            Path::Relay => 2,
            Path::RelayTcp => 3,
        }
    }
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Path::Local => f.write_str("local"),
            Path::Direct => f.write_str("direct"),
            Path::Relay => f.write_str("relay"),
            Path::RelayTcp => f.write_str("relay-tcp"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Direct(SocketAddr),
    Relayed(SocketAddr),
    RelayedTcp(SocketAddr),
}

impl Transport {
    pub fn path(&self, peer_lan_ip: Ipv4Addr) -> Path {
        match self {
            Transport::Direct(addr) => {
                if addr.ip() == IpAddr::V4(peer_lan_ip) {
                    Path::Local
                } else {
                    Path::Direct
                }
            }
            Transport::Relayed(_) => Path::Relay,
            Transport::RelayedTcp(_) => Path::RelayTcp,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Address(String),
    Connected(Transport),
    Migrated(Transport),
    Message { peer: String, text: String },
    Closed { peer: String, reason: String },
}

fn extract_relay_addr(body: &str) -> Option<SocketAddr> {
    for part in body.split(',') {
        let trimmed = part.trim();
        if let Some(addr_str) = trimmed.strip_prefix("relay:") {
            return addr_str.trim().parse().ok();
        }
    }
    None
}

fn parse_transport(raw: &str) -> Option<Transport> {
    let raw = raw.trim();
    if let Some(inner) = raw
        .strip_prefix("Direct(")
        .and_then(|s| s.strip_suffix(')'))
    {
        return inner.trim().parse().ok().map(Transport::Direct);
    }
    if let Some(body) = raw
        .strip_prefix("RelayedTcp {")
        .and_then(|s| s.strip_suffix('}'))
    {
        return extract_relay_addr(body).map(Transport::RelayedTcp);
    }
    if let Some(body) = raw
        .strip_prefix("Relayed {")
        .and_then(|s| s.strip_suffix('}'))
    {
        return extract_relay_addr(body).map(Transport::Relayed);
    }
    None
}

fn parse_quoted(raw: &str) -> Option<String> {
    let inner = raw.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next()? {
                '"' => out.push('"'),
                '\'' => out.push('\''),
                '\\' => out.push('\\'),
                '0' => out.push('\0'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    if chars.next()? != '{' {
                        return None;
                    }
                    let mut hex = String::new();
                    loop {
                        match chars.next()? {
                            '}' => break,
                            h if h.is_ascii_hexdigit() && hex.len() < 6 => hex.push(h),
                            _ => return None,
                        }
                    }
                    if hex.is_empty() {
                        return None;
                    }
                    let code = u32::from_str_radix(&hex, 16).ok()?;
                    out.push(char::from_u32(code)?);
                }
                other => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

pub fn parse_line(line: &str) -> Result<Option<Event>, String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if let Some(uri) = trimmed.strip_prefix("ADDRESS ") {
        let uri = uri.trim();
        if uri.is_empty() {
            return Err(line.to_string());
        }
        return Ok(Some(Event::Address(uri.to_string())));
    }
    if let Some(rest) = trimmed.strip_prefix("CONNECTED ") {
        let (_, transport_str) = rest
            .split_once("transport=")
            .ok_or_else(|| line.to_string())?;
        let transport = parse_transport(transport_str).ok_or_else(|| line.to_string())?;
        return Ok(Some(Event::Connected(transport)));
    }
    if let Some(rest) = trimmed.strip_prefix("MIGRATED ") {
        let (_, transport_str) = rest
            .split_once("transport=")
            .ok_or_else(|| line.to_string())?;
        let transport = parse_transport(transport_str).ok_or_else(|| line.to_string())?;
        return Ok(Some(Event::Migrated(transport)));
    }
    if let Some(rest) = trimmed.strip_prefix("MESSAGE ") {
        let (head, text_str) = rest.split_once("text=").ok_or_else(|| line.to_string())?;
        let peer = head
            .split_whitespace()
            .find_map(|token| token.strip_prefix("peer="))
            .filter(|p| !p.is_empty())
            .ok_or_else(|| line.to_string())?;
        let text = parse_quoted(text_str).ok_or_else(|| line.to_string())?;
        return Ok(Some(Event::Message {
            peer: peer.to_string(),
            text,
        }));
    }
    if let Some(rest) = trimmed.strip_prefix("CLOSED ") {
        let peer = rest
            .split_whitespace()
            .find_map(|token| token.strip_prefix("peer="))
            .filter(|p| !p.is_empty())
            .ok_or_else(|| line.to_string())?;
        let (_, reason) = rest.split_once("reason=").ok_or_else(|| line.to_string())?;
        let reason = reason.trim();
        if reason.is_empty() {
            return Err(line.to_string());
        }
        return Ok(Some(Event::Closed {
            peer: peer.to_string(),
            reason: reason.to_string(),
        }));
    }
    Err(line.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_transport_lines_and_paths() {
        assert_eq!(
            parse_line("CONNECTED peer=ab transport=Direct(10.0.1.5:4000)"),
            Ok(Some(Event::Connected(Transport::Direct(
                "10.0.1.5:4000".parse().unwrap()
            ))))
        );
        assert_eq!(
            parse_line(
                "MIGRATED peer=ab transport=Relayed { relay: 172.28.0.10:47620, circuit_id: CircuitId(0102030405060708090a0b0c0d0e0f10) }"
            ),
            Ok(Some(Event::Migrated(Transport::Relayed(
                "172.28.0.10:47620".parse().unwrap()
            ))))
        );
        assert_eq!(
            parse_line(
                "CONNECTED peer=ab transport=RelayedTcp { relay: 172.28.0.10:443, circuit_id: CircuitId(0102030405060708090a0b0c0d0e0f10) }"
            ),
            Ok(Some(Event::Connected(Transport::RelayedTcp(
                "172.28.0.10:443".parse().unwrap()
            ))))
        );
        assert_eq!(
            parse_line("MESSAGE peer=ab len=4 text=\"ping\""),
            Ok(Some(Event::Message {
                peer: "ab".into(),
                text: "ping".into(),
            }))
        );
        assert_eq!(
            parse_line("MESSAGE peer=ab len=7 text=\"hi\\u{1f600}\\n\""),
            Ok(Some(Event::Message {
                peer: "ab".into(),
                text: "hi😀\n".into(),
            }))
        );
        assert!(parse_line("MESSAGE len=4 text=\"ping\"").is_err());
        assert!(parse_line("MESSAGE peer=ab len=4 text=\"\\u{xyz}\"").is_err());
        assert_eq!(
            parse_line("ADDRESS ncmesh://x?relay=y"),
            Ok(Some(Event::Address("ncmesh://x?relay=y".into())))
        );
        assert_eq!(
            parse_line("CLOSED peer=ab reason=0"),
            Ok(Some(Event::Closed {
                peer: "ab".into(),
                reason: "0".into(),
            }))
        );
        assert!(parse_line("CLOSED reason=0").is_err());
        assert!(parse_line("CLOSED peer=ab reason=").is_err());
        assert_eq!(parse_line(""), Ok(None));
        assert_eq!(parse_line("   "), Ok(None));
        assert!(parse_line("DISCONNECTED peer=ab").is_err());
        assert!(parse_line("some log noise").is_err());
        assert!(Path::Local.tier() < Path::Direct.tier());
        assert!(Path::Direct.tier() < Path::Relay.tier());
        assert!(Path::Relay.tier() < Path::RelayTcp.tier());
        assert!(parse_line("MIGRATED peer=ab transport=Teleport(1)").is_err());
        assert_eq!(
            Transport::Direct("10.0.1.5:4000".parse().unwrap()).path("10.0.1.5".parse().unwrap()),
            Path::Local
        );
        assert_eq!(
            Transport::Direct("203.0.113.7:4000".parse().unwrap())
                .path("10.0.1.5".parse().unwrap()),
            Path::Direct
        );
    }
}
