//! DNS state for configured endpoints. Only hostnames cross the persistence
//! boundary. All IP answers live in the service that requested them.
use std::collections::{BTreeMap, BTreeSet};
use std::io;
#[cfg(target_family = "wasm")]
use std::net::IpAddr;
use std::net::SocketAddr;
#[cfg(not(target_family = "wasm"))]
use std::time::Duration;
#[cfg(not(target_family = "wasm"))]
use tokio::task::JoinSet;

use crate::rt::{TimerInstant as Instant, sleep_until, timeout};
#[cfg(target_family = "wasm")]
use crate::{browser::Host, rt, settings::Lookup};

use crate::{canonicalize_socket_addr, socket_reaches};

#[cfg(not(target_family = "wasm"))]
const REFRESH: Duration = Duration::from_secs(60);
#[cfg(not(target_family = "wasm"))]
const TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(not(target_family = "wasm"))]
const PARALLEL: usize = 8;

/// Hostnames remain separate from literal addresses and peer-provided wire hints.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hosts {
    pub udp: Vec<String>,
    pub tcp: Vec<String>,
    pub direct: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Endpoints {
    pub udp: Vec<SocketAddr>,
    pub tcp: Vec<SocketAddr>,
    pub direct: Vec<SocketAddr>,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "expected a hostname or IP with a nonzero port",
    )
}

/// Split without blocking the caller, including when parsing URIs on the JS thread.
pub(crate) fn add_endpoint(
    raw: &str,
    ips: &mut Vec<SocketAddr>,
    names: &mut Vec<String>,
) -> io::Result<()> {
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        let addr = canonicalize_socket_addr(addr);
        if addr.ip().is_unspecified() || addr.port() == 0 {
            return Err(invalid());
        }
        if !ips.contains(&addr) {
            ips.push(addr);
        }
        return Ok(());
    }
    let (name, port) = raw.rsplit_once(':').ok_or_else(invalid)?;
    let port = port.parse::<u16>().map_err(|_| invalid())?;
    if port == 0
        || name.len() > 254
        || name.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || name
            .strip_suffix('.')
            .unwrap_or(name)
            .split('.')
            .any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    {
        return Err(invalid());
    }
    let canonical = format!("{}:{port}", name.to_ascii_lowercase());
    if !names.contains(&canonical) {
        names.push(canonical);
    }
    Ok(())
}

/// Validates and canonicalizes a `wss://` endpoint spec (`host:port` or literal
/// `ip:port` / `[ipv6]:port`, without scheme or path) in `O(1)` without DNS.
/// Returns canonical lowercase `"host:port"` (or canonical `SocketAddr` string).
pub fn parse_wss_host_port(raw: &[u8]) -> Option<String> {
    if raw.is_empty() || raw.len() > 259 {
        return None;
    }
    let s = std::str::from_utf8(raw).ok()?;
    if s.bytes().any(|b| {
        b.is_ascii_whitespace() || matches!(b, b'/' | b'@' | b'?' | b'#' | b'\\' | b'%' | 0..=0x1f)
    }) {
        return None;
    }
    let (name, port_str) = s.rsplit_once(':')?;
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    if let Ok(addr) = s.parse::<SocketAddr>() {
        let canon = canonicalize_socket_addr(addr);
        if canon.ip().is_unspecified() || canon.port() == 0 {
            return None;
        }
        return Some(canon.to_string());
    }
    let port = port_str.parse::<u16>().ok()?;
    if port == 0
        || name.is_empty()
        || name.len() > 253
        || name.ends_with('.')
        || name.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    Some(format!("{}:{port}", name.to_ascii_lowercase()))
}

impl Hosts {
    pub fn parse(
        udp: &[String],
        tcp: &[String],
        direct: &[String],
    ) -> io::Result<(Endpoints, Self)> {
        let mut ips = Endpoints::default();
        let mut names = Self::default();
        for spec in udp {
            let raw = spec.trim();
            if let Some(value) = raw.strip_prefix("tcp://") {
                add_endpoint(value, &mut ips.tcp, &mut names.tcp)?;
            } else {
                add_endpoint(
                    raw.strip_prefix("udp://").unwrap_or(raw),
                    &mut ips.udp,
                    &mut names.udp,
                )?;
            }
        }
        for spec in tcp {
            let raw = spec.trim();
            add_endpoint(
                raw.strip_prefix("tcp://").unwrap_or(raw),
                &mut ips.tcp,
                &mut names.tcp,
            )?;
        }
        for spec in direct {
            add_endpoint(spec.trim(), &mut ips.direct, &mut names.direct)?;
        }
        Ok((ips, names))
    }

    fn all(&self) -> impl Iterator<Item = &String> {
        self.udp.iter().chain(&self.tcp).chain(&self.direct)
    }

    pub fn is_empty(&self) -> bool {
        self.all().next().is_none()
    }
}

type Answers = BTreeMap<String, Vec<SocketAddr>>;

/// One resolver per service. Call `refresh` from the service's select loop.
/// Dropping the service also drops the lookup tasks. No detached timer.
#[derive(Default)]
pub struct Dns {
    records: Answers,
    next: Option<Instant>,
    #[cfg(not(target_family = "wasm"))]
    jobs: JoinSet<(String, Vec<SocketAddr>)>,
    #[cfg(not(target_family = "wasm"))]
    pending: Vec<String>,
    batch: Answers,
    #[cfg(target_family = "wasm")]
    host: Option<Host>,
    #[cfg(target_family = "wasm")]
    lookups: Vec<(String, rt::JoinHandle<Vec<SocketAddr>>)>,
}

impl Dns {
    /// Share a lookup among all users of a name. Remove unreferenced names.
    pub fn track<'a>(&mut self, hosts: impl IntoIterator<Item = &'a Hosts>) {
        let keys: BTreeSet<_> = hosts.into_iter().flat_map(Hosts::all).cloned().collect();
        if self.records.keys().eq(keys.iter()) {
            return;
        }
        self.records.retain(|name, _| keys.contains(name));
        for key in keys {
            self.records.entry(key).or_default();
        }
        self.next = Some(Instant::now());
    }

    pub fn endpoints(&self, hosts: &Hosts, family: Option<SocketAddr>) -> Endpoints {
        let collect = |names: &[String], local: Option<SocketAddr>| {
            names
                .iter()
                .filter_map(|name| self.records.get(name))
                .flatten()
                .copied()
                .filter(|addr| local.is_none_or(|local| socket_reaches(local, *addr)))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        };
        Endpoints {
            udp: collect(&hosts.udp, family),
            tcp: collect(&hosts.tcp, None),
            direct: collect(&hosts.direct, family),
        }
    }

    pub(crate) fn apply(&mut self, batch: Answers) -> bool {
        let mut changed = false;
        for (name, mut addrs) in batch {
            let Some(current) = self.records.get_mut(&name) else {
                continue;
            };
            addrs.retain(|a| !a.ip().is_unspecified() && a.port() != 0);
            addrs.sort_unstable();
            addrs.dedup();
            if addrs.is_empty() {
                log::warn!(
                    "No usable DNS answer for {name}, retaining {} previous addresses",
                    current.len()
                );
            } else if *current != addrs {
                *current = addrs;
                changed = true;
            }
        }
        changed
    }

    #[cfg(target_family = "wasm")]
    pub(crate) fn new(host: Host) -> Self {
        Self {
            host: Some(host),
            ..Self::default()
        }
    }

    /// A page cannot look up names, so the app does. Cancellation-safe: the
    /// lookups run as tasks and a finished one is removed without waiting.
    #[cfg(target_family = "wasm")]
    pub async fn refresh(&mut self) -> bool {
        let Some(host) = self.host.clone().filter(|_| !self.records.is_empty()) else {
            return std::future::pending().await;
        };
        if self.lookups.is_empty() {
            if let Some(next) = self.next {
                sleep_until(next).await;
            }
            for name in self.records.keys() {
                let task = rt::spawn(lookup(host.clone(), name.clone()));
                self.lookups.push((name.clone(), task));
            }
        }
        // Every task ends within the timeout. Publish one set per pass.
        while let Some((name, task)) = self.lookups.last_mut() {
            let addrs = task.await.unwrap_or_default();
            self.batch.insert(std::mem::take(name), addrs);
            self.lookups.pop();
        }
        let batch = std::mem::take(&mut self.batch);
        let changed = self.apply(batch);
        // Without any address for a name the page may be offline. Retry soon.
        let wait = if self.records.values().any(Vec::is_empty) {
            Lookup::retry()
        } else {
            Lookup::refresh()
        };
        self.next = Some(Instant::now() + wait);
        changed
    }

    /// Cancellation-safe. A slow name cannot block packet handling or replace
    /// another name's last good answers. Publish one coherent set per pass.
    #[cfg(not(target_family = "wasm"))]
    pub async fn refresh(&mut self) -> bool {
        if self.jobs.is_empty() && self.pending.is_empty() {
            if self.records.is_empty() {
                return std::future::pending().await;
            }
            if let Some(next) = self.next {
                sleep_until(next).await;
            }
            self.next = None;
            self.pending.extend(self.records.keys().cloned());
        }
        loop {
            while self.jobs.len() < PARALLEL {
                let Some(name) = self.pending.pop() else {
                    break;
                };
                self.jobs.spawn(async move {
                    let addrs = match timeout(TIMEOUT, tokio::net::lookup_host(&name)).await {
                        Ok(Ok(iter)) => iter.map(canonicalize_socket_addr).collect(),
                        _ => Vec::new(),
                    };
                    (name, addrs)
                });
            }
            match self.jobs.join_next().await {
                Some(Ok((name, addrs))) => {
                    self.batch.insert(name, addrs);
                }
                Some(Err(error)) => log::warn!("DNS task failed: {error}"),
                None => break,
            }
        }
        self.next.get_or_insert_with(|| Instant::now() + REFRESH);
        let batch = std::mem::take(&mut self.batch);
        self.apply(batch)
    }
}

/// Ask the app for the addresses of `name`, which ends in a port.
#[cfg(target_family = "wasm")]
async fn lookup(host: Host, name: String) -> Vec<SocketAddr> {
    let Some((hostname, port)) = name.rsplit_once(':') else {
        return Vec::new();
    };
    let Ok(port) = port.parse() else {
        return Vec::new();
    };
    match timeout(Lookup::timeout(), host.lookup(hostname)).await {
        Ok(Ok(ips)) => ips
            .iter()
            .filter_map(|ip| ip.as_string()?.parse::<IpAddr>().ok())
            .map(|ip| canonicalize_socket_addr(SocketAddr::new(ip, port)))
            .take(Lookup::max_addresses())
            .collect(),
        Ok(Err(error)) => {
            log::warn!("looking up {hostname} failed: {error:?}");
            Vec::new()
        }
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_answers_are_kept_per_name_and_refreshed_as_sets() {
        let (_, hosts) = Hosts::parse(
            &["one.example:90".into(), "two.example:90".into()],
            &["one.example:90".into()],
            &[],
        )
        .unwrap();
        let mut dns = Dns::default();
        dns.track([&hosts]);
        let a = hosts.udp[0].clone();
        let b = hosts.udp[1].clone();
        let mut many: Vec<_> = (1..=64)
            .map(|i| SocketAddr::from(([192, 0, 2, i], 90)))
            .collect();
        let v6 = "[2001:db8::1]:90".parse().unwrap();
        many.extend([v6, many[0]]);
        let other = "203.0.113.1:90".parse().unwrap();
        assert!(dns.apply([(a.clone(), many.clone()), (b.clone(), vec![many[1], other])].into()));
        let endpoints = dns.endpoints(&hosts, Some(many[0]));
        assert_eq!(endpoints.udp.len(), 65);
        assert_eq!(endpoints.tcp.len(), 65);
        assert_eq!(dns.endpoints(&hosts, Some(v6)).udp, [v6]);
        many.reverse();
        assert!(!dns.apply([(a.clone(), many), (b.clone(), vec![])].into()));
        assert!(dns.apply([(a, vec![other]), (b, vec![])].into()));
        assert_eq!(
            dns.endpoints(&hosts, None).udp,
            ["192.0.2.2:90".parse().unwrap(), other]
        );
        assert_eq!(dns.endpoints(&hosts, None).tcp, [other]);
        dns.track([]);
        assert!(dns.records.is_empty());
    }

    #[tokio::test]
    async fn periodic_refresh_uses_the_system_resolver_and_replaces_old_answers() {
        let (_, hosts) = Hosts::parse(&["localhost:3456".into()], &[], &[]).unwrap();
        let mut dns = Dns::default();
        dns.track([&hosts]);
        assert!(dns.refresh().await);
        assert!(dns.next.unwrap() > Instant::now());
        let initial = dns.endpoints(&hosts, None);
        assert!(initial.udp.iter().any(|a| a.ip().is_loopback()));
        dns.apply(
            [(
                "localhost:3456".into(),
                vec!["192.0.2.1:3456".parse().unwrap()],
            )]
            .into(),
        );
        dns.next = Some(Instant::now());
        assert!(dns.refresh().await);
        assert_eq!(dns.endpoints(&hosts, None), initial);
    }

    #[test]
    fn reject_invalid_specs_without_dns() {
        for s in [
            "bad:0",
            "missing-port",
            "0.0.0.0:99",
            "bad@relay:90",
            "a..b:8",
            "host:99999",
            "[::]:80",
            "1.2.3.400:9",
        ] {
            assert!(Hosts::parse(&[s.into()], &[], &[]).is_err(), "{s}");
        }
    }

    #[test]
    fn parse_wss_host_port_canonicalizes_and_rejects_malformed() {
        assert_eq!(
            parse_wss_host_port(b"Edge-1.Example.COM:443").as_deref(),
            Some("edge-1.example.com:443")
        );
        assert_eq!(
            parse_wss_host_port(b"127.0.0.1:8443").as_deref(),
            Some("127.0.0.1:8443")
        );
        assert_eq!(
            parse_wss_host_port(b"[2001:db8::1]:443").as_deref(),
            Some("[2001:db8::1]:443")
        );
        for bad in [
            b"".as_slice(),
            b"wss://relay.example.com:443",
            b"relay.example.com:443/ws",
            b"relay.example.com:0",
            b"relay.example.com:0443",
            b"127.0.0.1:0443",
            b"[2001:db8::1]:0443",
            b"relay.example.com.:443",
            b"relay.example.com",
            b"0.0.0.0:443",
            b"[::]:443",
            b"user@relay.example.com:443",
            b"relay.example.com:443?x=1",
            b"-bad.example.com:443",
            b"1.2.3.400:443",
            b"relay.example.com:443 ",
        ] {
            assert_eq!(
                parse_wss_host_port(bad),
                None,
                "should reject {:?}",
                std::str::from_utf8(bad)
            );
        }
    }
}
