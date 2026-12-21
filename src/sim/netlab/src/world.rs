#![cfg(target_os = "linux")]

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::SystemTime;

use anyhow::{Result, anyhow, bail};
use patchbay::{
    Device, Firewall, IpSupport, Ipv4Net, Lab, LinkCondition, LinkDirection, Nat, NatConfig,
    NatFiltering, NatMapping, Router, RouterBuilder, RouterPreset,
};

use crate::proc::{Node, NodeArgs, Relay};
use crate::settings::{
    DEFAULT_SEND_INTERVAL_MS, LAB_LINK_MTU, PUBLIC_BLOCKS, REGION_DELAY_MS, RELAY_DELAY_MS,
    STATE_FS_KIB,
};
use crate::statefs::StateFs;

/// Embeds an IPv4 address in the well-known NAT64 prefix (`64:ff9b::/96`, RFC 6052).
pub fn nat64(addr: Ipv4Addr) -> Ipv6Addr {
    let o = addr.octets();
    Ipv6Addr::new(
        0x0064,
        0xff9b,
        0,
        0,
        0,
        0,
        u16::from_be_bytes([o[0], o[1]]),
        u16::from_be_bytes([o[2], o[3]]),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    Public,
    Open,
    Easy,
    EasyAf,
    Hard,
    Cgnat,
    CgnatHard,
    DoubleNat,
    UdpBlocked,
}

impl Kind {
    pub const ALL: [Kind; 9] = [
        Kind::Public,
        Kind::Open,
        Kind::Easy,
        Kind::EasyAf,
        Kind::Hard,
        Kind::Cgnat,
        Kind::CgnatHard,
        Kind::DoubleNat,
        Kind::UdpBlocked,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Kind::Public => "public",
            Kind::Open => "open",
            Kind::Easy => "easy",
            Kind::EasyAf => "easy-af",
            Kind::Hard => "hard",
            Kind::Cgnat => "cgnat",
            Kind::CgnatHard => "cgnat-hard",
            Kind::DoubleNat => "double-nat",
            Kind::UdpBlocked => "udp-blocked",
        }
    }
}

fn net(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> Result<Ipv4Net> {
    Ok(Ipv4Net::new(Ipv4Addr::new(a, b, c, d), prefix)?)
}

/// Every router of the lab goes through here: see `pin_bridge_addresses`.
async fn pinned(router: Router) -> Result<Router> {
    crate::fault::pin_bridge_addresses(&router).await?;
    Ok(router)
}

fn delay(ms: u32) -> LinkCondition {
    LinkCondition::new().latency_ms(ms)
}

#[derive(Clone)]
pub struct Regions {
    pub us: Router,
    pub eu: Router,
    pub asia: Router,
}

pub struct World {
    pub relay: Relay,
    pub dc: Router,
    pub inet: Router,
    pub lab: Lab,
    pub regions: Option<Regions>,
    flat: bool,
    next_block: AtomicU8,
}

impl World {
    pub async fn new(label: &str) -> Result<Self> {
        Self::build(label, false, false).await
    }

    pub async fn with_regions(label: &str) -> Result<Self> {
        Self::build(label, true, false).await
    }

    pub async fn dual_stack(label: &str) -> Result<Self> {
        Self::build(label, false, true).await
    }

    fn public(&self, name: &str) -> RouterBuilder {
        self.lab
            .add_router(name)
            .upstream(self.inet.id())
            .preset(RouterPreset::PublicV4)
            .ip_support(IpSupport::V4Only)
    }

    fn next_public_block(&self) -> Result<Ipv4Net> {
        let index = self.next_block.fetch_add(1, Ordering::SeqCst);
        if index >= PUBLIC_BLOCKS {
            bail!("the lab has only {PUBLIC_BLOCKS} public blocks");
        }
        net(198, 51, 100 + index, 0, 24)
    }

    async fn build(label: &str, regions: bool, v6: bool) -> Result<Self> {
        let lab = Lab::builder().label(label).build().await?;
        if v6 {
            let dc = pinned(
                lab.add_router("dc")
                    .preset(RouterPreset::Public)
                    .downlink_condition(delay(RELAY_DELAY_MS))
                    .build()
                    .await?,
            )
            .await?;
            let relay_dev = lab
                .add_device("relay")
                .iface("eth0", dc.id())
                .build()
                .await?;
            let relay = Relay::start_on(relay_dev, true, &[]).await?;
            return Ok(Self {
                relay,
                inet: dc.clone(),
                dc,
                lab,
                regions: None,
                flat: true,
                next_block: AtomicU8::new(0),
            });
        }
        let inet = pinned(
            lab.add_router("inet")
                .preset(RouterPreset::PublicV4)
                .ip_support(IpSupport::V4Only)
                .downstream_cidr(net(203, 0, 113, 0, 24)?)
                .build()
                .await?,
        )
        .await?;
        let region = async |name: &str, third: u8, ms: u32| -> Result<Router> {
            pinned(
                lab.add_router(name)
                    .preset(RouterPreset::PublicV4)
                    .ip_support(IpSupport::V4Only)
                    .upstream(inet.id())
                    .downstream_cidr(net(198, 51, third, 0, 24)?)
                    .downlink_condition(delay(ms))
                    .build()
                    .await?,
            )
            .await
        };
        let regions = if regions {
            Some(Regions {
                us: region("us", 110, REGION_DELAY_MS[0]).await?,
                eu: region("eu", 111, REGION_DELAY_MS[1]).await?,
                asia: region("asia", 112, REGION_DELAY_MS[2]).await?,
            })
        } else {
            None
        };
        let dc = match &regions {
            Some(regions) => regions.asia.clone(),
            None => {
                pinned(
                    lab.add_router("dc")
                        .upstream(inet.id())
                        .preset(RouterPreset::PublicV4)
                        .ip_support(IpSupport::V4Only)
                        .downstream_cidr(net(192, 0, 2, 0, 24)?)
                        .downlink_condition(delay(RELAY_DELAY_MS))
                        .build()
                        .await?,
                )
                .await?
            }
        };
        let relay_dev = lab
            .add_device("relay")
            .iface("eth0", dc.id())
            .build()
            .await?;
        let relay = Relay::start_on(relay_dev, false, &[]).await?;
        Ok(Self {
            relay,
            dc,
            inet,
            lab,
            regions,
            flat: false,
            next_block: AtomicU8::new(0),
        })
    }

    pub async fn set_region_delay(&self, region: &Router, ms: u32) -> Result<()> {
        region.set_downlink_condition(Some(delay(ms))).await
    }

    pub async fn add_relay_at(&self, name: &str, dc: &Router) -> Result<Relay> {
        let dev = self
            .lab
            .add_device(name)
            .iface("eth0", dc.id())
            .build()
            .await?;
        Relay::start(dev, &[]).await
    }

    pub async fn add_relay_at_with_ports(
        &self,
        name: &str,
        dc: &Router,
        udp_port: u16,
        tcp_port: u16,
        extra_args: &[&str],
    ) -> Result<Relay> {
        let dev = self
            .lab
            .add_device(name)
            .iface("eth0", dc.id())
            .build()
            .await?;
        Relay::start_with_ports(dev, false, udp_port, tcp_port, extra_args).await
    }

    /// Creates a separate data-centre router on an unfiltered `/24` block attached to `inet`,
    /// so relays placed on it bypass filters installed on `world.dc`.
    pub async fn add_local_dc(&self, name: &str, delay_ms: u32) -> Result<Router> {
        let mut builder = self.public(name).downstream_cidr(self.next_public_block()?);
        if delay_ms > 0 {
            builder = builder.downlink_condition(delay(delay_ms));
        }
        builder.build().await
    }

    /// Creates an IPv6-only site with NAT64 (`64:ff9b::/96`) in a dual-stack world.
    ///
    /// Uses `patchbay` 0.8.0's `RouterPreset::IspV6`, which creates a `nat64` TUN
    /// device inside the router namespace, routes `64:ff9b::/96` and its IPv4
    /// pool address through it, masquerades translated IPv4 traffic to the
    /// router's IPv4 uplink, and runs an RFC 6145/6146 SIIT translator loop.
    pub async fn add_nat64_site(&self, name: &str) -> Result<Site> {
        self.add_v6_site(name, RouterPreset::IspV6).await
    }

    pub async fn add_v6_site(&self, name: &str, preset: RouterPreset) -> Result<Site> {
        if !self.flat {
            bail!("IPv6 sites need a dual-stack world");
        }
        let router = pinned(self.lab.add_router(name).preset(preset).build().await?).await?;
        Ok(Site {
            router,
            outer: None,
            udp_blocked: false,
        })
    }

    pub async fn add_v6_site_with_mtu(
        &self,
        name: &str,
        preset: RouterPreset,
        mtu: u32,
    ) -> Result<Site> {
        if !self.flat {
            bail!("IPv6 sites need a dual-stack world");
        }
        let router = self
            .lab
            .add_router(name)
            .preset(preset)
            .mtu(mtu)
            .build()
            .await?;
        Ok(Site {
            router,
            outer: None,
            udp_blocked: false,
        })
    }

    pub async fn add_site(&self, name: &str, kind: Kind) -> Result<Site> {
        self.add_site_with(name, kind, SiteOpts::default()).await
    }

    pub async fn add_site_with(&self, name: &str, kind: Kind, opts: SiteOpts) -> Result<Site> {
        if self.flat {
            bail!("a dual-stack world takes only IPv6 sites");
        }
        if kind == Kind::DoubleNat && (opts.transit_mtu.is_some() || opts.region.is_some()) {
            bail!("transit_mtu and region are not supported for double-nat sites");
        }
        if opts.region.is_some() && (opts.transit_mtu.is_some() || kind == Kind::Public) {
            bail!("a region takes neither a transit hop nor a public site");
        }
        let outer = if kind == Kind::DoubleNat {
            Some(self.add_isp(&format!("{name}-outer")).await?)
        } else if let Some(mtu) = opts.transit_mtu {
            Some(
                pinned(
                    self.public(&format!("{name}-transit"))
                        .downstream_cidr(self.next_public_block()?)
                        .mtu(mtu)
                        .build()
                        .await?,
                )
                .await?,
            )
        } else {
            None
        };
        let builder = self.lab.add_router(name);
        if opts.tcp_timeout.is_some() && kind != Kind::UdpBlocked {
            bail!("tcp_timeout is only supported for udp-blocked sites");
        }
        let mut builder = match (kind, opts.udp_timeouts) {
            (Kind::UdpBlocked, None) if opts.tcp_timeout.is_some() => builder
                .nat(
                    NatConfig::builder()
                        .mapping(NatMapping::EndpointIndependent)
                        .filtering(NatFiltering::AddressAndPortDependent)
                        .tcp_established_timeout(opts.tcp_timeout.unwrap_or_default())
                        .build()?,
                )
                .firewall(Firewall::Corporate),
            (Kind::Easy | Kind::Hard, Some((single, stream))) => builder.nat(
                NatConfig::builder()
                    .mapping(if kind == Kind::Easy {
                        NatMapping::EndpointIndependent
                    } else {
                        NatMapping::EndpointDependent
                    })
                    .filtering(NatFiltering::AddressAndPortDependent)
                    .udp_timeout(single)
                    .udp_stream_timeout(stream)
                    .build()?,
            ),
            (_, Some(_)) => bail!("udp_timeouts is only supported for easy and hard sites"),
            (_, None) => self.plain_site(builder, kind)?,
        };
        builder = builder.upstream(match (&outer, &opts.region) {
            (Some(outer), _) => outer.id(),
            (None, Some(region)) => region.id(),
            (None, None) => self.inet.id(),
        });
        if kind == Kind::Public && opts.downstream_cidr.is_none() {
            builder = builder.downstream_cidr(self.next_public_block()?);
        }
        if let Some(mtu) = opts.mtu {
            builder = builder.mtu(mtu);
        }
        if let Some(cidr) = opts.downstream_cidr {
            builder = builder.downstream_cidr(cidr);
        }
        if opts.pmtu_blackhole {
            builder = builder.block_icmp_frag_needed();
        }
        let router = pinned(builder.ip_support(IpSupport::V4Only).build().await?).await?;
        if opts.pmtu_blackhole {
            crate::fault::install_pmtu_blackhole(&router).await?;
            if let Some(outer) = &outer {
                crate::fault::install_pmtu_blackhole(outer).await?;
            }
        }
        Ok(Site {
            router,
            outer,
            udp_blocked: kind == Kind::UdpBlocked,
        })
    }

    fn plain_site(&self, builder: RouterBuilder, kind: Kind) -> Result<RouterBuilder> {
        Ok(match kind {
            Kind::Public => builder.preset(RouterPreset::PublicV4),
            Kind::Open => builder.nat(Nat::Open),
            Kind::Easy => builder.nat(Nat::Moderate),
            Kind::EasyAf => builder.nat(
                NatConfig::builder()
                    .mapping(NatMapping::EndpointIndependent)
                    .filtering(NatFiltering::AddressDependent)
                    .build()?,
            ),
            Kind::Hard => builder.nat(Nat::Strict),
            Kind::Cgnat => builder.preset(RouterPreset::IspCgnat),
            Kind::CgnatHard => builder.preset(RouterPreset::IspCgnatSymmetric),
            Kind::DoubleNat => builder.nat(Nat::Moderate),
            Kind::UdpBlocked => builder.nat(Nat::Moderate).firewall(Firewall::Corporate),
        })
    }

    pub async fn add_isp(&self, name: &str) -> Result<Router> {
        pinned(
            self.lab
                .add_router(name)
                .preset(RouterPreset::IspCgnat)
                .upstream(self.inet.id())
                .ip_support(IpSupport::V4Only)
                .build()
                .await?,
        )
        .await
    }

    pub async fn add_home_behind(&self, name: &str, isp: &Router) -> Result<Site> {
        let router = pinned(
            self.lab
                .add_router(name)
                .nat(Nat::Moderate)
                .upstream(isp.id())
                .ip_support(IpSupport::V4Only)
                .build()
                .await?,
        )
        .await?;
        Ok(Site {
            router,
            outer: None,
            udp_blocked: false,
        })
    }

    pub async fn add_dc_host(&self, name: &str) -> Result<Device> {
        self.lab
            .add_device(name)
            .iface("eth0", self.dc.id())
            .build()
            .await
    }

    pub async fn add_relay(
        &self,
        name: &str,
        link: Option<LinkCondition>,
        extra_args: &[&str],
    ) -> Result<Relay> {
        self.add_relay_with(name, link, LinkDirection::Egress, extra_args)
            .await
    }

    pub async fn add_relay_with(
        &self,
        name: &str,
        link: Option<LinkCondition>,
        direction: LinkDirection,
        extra_args: &[&str],
    ) -> Result<Relay> {
        let dev = self
            .lab
            .add_device(name)
            .iface("eth0", self.dc.id())
            .build()
            .await?;
        if let Some(cond) = link {
            dev.default_iface()
                .ok_or_else(|| anyhow!("relay {name} has no default interface"))?
                .set_condition(cond, direction)
                .await?;
        }
        Relay::start(dev, extra_args).await
    }

    pub async fn add_relay_with_ports(
        &self,
        name: &str,
        link: Option<LinkCondition>,
        direction: LinkDirection,
        udp_port: u16,
        tcp_port: u16,
        extra_args: &[&str],
    ) -> Result<Relay> {
        let dev = self
            .lab
            .add_device(name)
            .iface("eth0", self.dc.id())
            .build()
            .await?;
        if let Some(cond) = link {
            dev.default_iface()
                .ok_or_else(|| anyhow!("relay {name} has no default interface"))?
                .set_condition(cond, direction)
                .await?;
        }
        Relay::start_with_ports(dev, false, udp_port, tcp_port, extra_args).await
    }

    pub async fn add_webrtc_relay(
        &self,
        name: &str,
        udp_port: u16,
        tcp_port: u16,
        webrtc_port: u16,
        extra_args: &[&str],
    ) -> Result<Relay> {
        let dev = self
            .lab
            .add_device(name)
            .iface("eth0", self.dc.id())
            .build()
            .await?;
        Relay::start_with_webrtc(dev, self.flat, udp_port, tcp_port, webrtc_port, extra_args).await
    }
}

#[derive(Default)]
pub struct SiteOpts {
    pub mtu: Option<u32>,
    pub downstream_cidr: Option<Ipv4Net>,
    pub udp_timeouts: Option<(u32, u32)>,
    pub tcp_timeout: Option<u32>,
    pub pmtu_blackhole: bool,
    pub transit_mtu: Option<u32>,
    pub region: Option<Router>,
}

#[derive(Clone)]
pub struct Site {
    pub router: Router,
    pub outer: Option<Router>,
    pub udp_blocked: bool,
}

impl Site {
    pub async fn add_peer(&self, world: &World, name: &str) -> Result<Device> {
        world
            .lab
            .add_device(name)
            .iface("eth0", self.router.id())
            .build()
            .await
    }

    /// Makes a `transit_mtu` hop report its MTU to inbound traffic, as a real
    /// narrow hop does. patchbay 0.8.0 lowers only the transit router's own
    /// end of its uplink veth; the parent's end stays at `LAB_LINK_MTU`, so an
    /// inbound packet over the transit MTU is dropped on receive with no ICMP.
    /// Widening the transit uplink lets such a packet reach the transit
    /// router's IP layer, which then sends ICMP Fragmentation Needed for its
    /// narrow downlink bridge. Outbound traffic is unaffected.
    pub fn report_transit_mtu_inbound(&self) -> Result<()> {
        let transit = self
            .outer
            .as_ref()
            .ok_or_else(|| anyhow!("{} has no transit hop", self.router.name()))?;
        transit.run_sync(|| {
            let status = std::process::Command::new("ip")
                .args([
                    "link",
                    "set",
                    "dev",
                    "wan",
                    "mtu",
                    &LAB_LINK_MTU.to_string(),
                ])
                .status()?;
            if !status.success() {
                bail!("ip link set dev wan mtu {LAB_LINK_MTU} failed: {status}");
            }
            Ok(())
        })
    }
}

#[derive(Default)]
pub struct PairOpts {
    pub relays_a: Option<Vec<SocketAddr>>,
    pub tcp_relays_a: Option<Vec<SocketAddr>>,
    pub relays_b: Option<Vec<SocketAddr>>,
    pub tcp_relays_b: Option<Vec<SocketAddr>>,
    pub fast_keepalive: bool,
    pub no_direct_upgrade: bool,
    pub relay_only: bool,
    pub mutual: bool,
    pub listen_v6: bool,
    pub send_interval_ms: Option<u64>,
    pub message_a: Option<String>,
    pub message_b: Option<String>,
    pub state_fs_a: bool,
    pub state_fs_b: bool,
    pub vm_a: bool,
    pub vm_b: bool,
    pub vm_clock_a: Option<SystemTime>,
    pub vm_clock_b: Option<SystemTime>,
}

pub async fn connect_pair(world: &World, a: &Device, b: &Device) -> Result<(Node, Node)> {
    connect_pair_with(world, a, b, PairOpts::default()).await
}

pub async fn connect_pair_with(
    world: &World,
    a: &Device,
    b: &Device,
    opts: PairOpts,
) -> Result<(Node, Node)> {
    let dir_a = tempfile::tempdir()?;
    let dir_b = tempfile::tempdir()?;
    if opts.mutual && (opts.state_fs_a || opts.state_fs_b) {
        bail!("a private state filesystem hides contact files from the other node");
    }
    if (opts.vm_a || opts.vm_b) && (opts.mutual || opts.listen_v6) {
        bail!("a guest node takes neither contact files nor an IPv6 listener");
    }
    if (opts.vm_a && opts.state_fs_a) || (opts.vm_b && opts.state_fs_b) {
        bail!("a guest node keeps its state on its own disk");
    }
    let fs_a = if opts.state_fs_a {
        Some(StateFs::mount(a, dir_a.path(), STATE_FS_KIB).await?)
    } else {
        None
    };
    let fs_b = if opts.state_fs_b {
        Some(StateFs::mount(b, dir_b.path(), STATE_FS_KIB).await?)
    } else {
        None
    };
    let relays_a = opts.relays_a.unwrap_or_else(|| vec![world.relay.udp()]);
    let tcp_relays_a = opts.tcp_relays_a.unwrap_or_else(|| vec![world.relay.tcp()]);
    let relays_b = opts.relays_b.unwrap_or_else(|| vec![world.relay.udp()]);
    let tcp_relays_b = opts.tcp_relays_b.unwrap_or_else(|| vec![world.relay.tcp()]);
    let message_a = opts.message_a.unwrap_or_else(|| "from-a".to_string());
    let message_b = opts.message_b.unwrap_or_else(|| "from-b".to_string());
    let send_interval_ms = opts.send_interval_ms.unwrap_or(DEFAULT_SEND_INTERVAL_MS);
    let (contact_a, contact_b) = if opts.mutual {
        let contact_a = dir_a.path().join("own.contact");
        let contact_b = dir_b.path().join("own.contact");
        Node::keygen(a, dir_a.path(), &contact_a).await?;
        Node::keygen(b, dir_b.path(), &contact_b).await?;
        (
            vec![contact_a.display().to_string()],
            vec![contact_b.display().to_string()],
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let node_a = Node::start(
        a,
        dir_a.path(),
        NodeArgs {
            name: a.name().to_string(),
            relays: relays_a,
            tcp_relays: tcp_relays_a,
            print_address: !opts.mutual,
            message: message_a.clone(),
            send_interval_ms,
            fast_keepalive: opts.fast_keepalive,
            no_direct_upgrade: opts.no_direct_upgrade,
            relay_only: opts.relay_only,
            listen_v6: opts.listen_v6,
            peers: contact_b,
            vm: opts.vm_a,
            vm_clock: opts.vm_clock_a,
            ..Default::default()
        },
    )
    .await?
    .with_owned_state(dir_a)
    .with_state_fs(fs_a);
    let uri_a = if opts.mutual {
        None
    } else {
        Some(node_a.private_address().await?)
    };
    let node_b = Node::start(
        b,
        dir_b.path(),
        NodeArgs {
            name: b.name().to_string(),
            relays: relays_b,
            tcp_relays: tcp_relays_b,
            connect: uri_a,
            message: message_b.clone(),
            send_interval_ms,
            fast_keepalive: opts.fast_keepalive,
            no_direct_upgrade: opts.no_direct_upgrade,
            relay_only: opts.relay_only,
            listen_v6: opts.listen_v6,
            peers: contact_a,
            vm: opts.vm_b,
            vm_clock: opts.vm_clock_b,
            ..Default::default()
        },
    )
    .await?
    .with_owned_state(dir_b)
    .with_state_fs(fs_b);
    node_a.wait_message(&message_b).await?;
    node_b.wait_message(&message_a).await?;
    Ok((node_a, node_b))
}
