//! The link-state databases of the twin from the OSPF configs of its routers
//! (RFC 2328 sections 9.4 and 12.4, RFC 5340 for OSPFv3, RFC 3101 for the
//! NSSA).
//!
//! - 2 up, non-passive numbered OSPF interfaces of 2 processes are neighbours when
//!   they are in one subnet, one VRF, one version, one area with one area
//!   type, and have one network type. A broadcast segment keeps eligible
//!   incumbents and fills vacancies by priority, then by router ID.
//!   Priority 0 is never elected.
//! - An unnumbered OSPFv2 interface is a neighbour of the unnumbered
//!   interface of the far port of its link (`RouterInput::far_ports`). Its
//!   point-to-point link states its interface index as the link data, and
//!   it has no stub link (RFC 2328 12.4.1.1). The neighbour address is the
//!   source address of the far interface. A reciprocal link binds the
//!   ends independently of local VRF names. Both ends check the
//!   advertised MTU on database exchange.
//! - The flooding scope of an area is a connected component of the
//!   adjacencies in that area. The AS of a process is the connected
//!   component of the adjacencies in all areas.
//! - An area border router originates the summary LSAs of the intra-area
//!   routes of each attached area into its other areas, and the summary LSAs
//!   of its inter-area routes of the backbone into its other areas. It
//!   computes these routes with [`compute`] on the LSAs of one area.
//! - An ASBR in an NSSA that originates no AS-external LSA sets the P bit
//!   of its NSSA LSAs and gives them a forwarding address (RFC 3101 2.3 and
//!   2.4). The translator of an NSSA is the NSSA border router with the
//!   highest router ID that the NSSA calculation of each other router of the
//!   NSSA reaches (RFC 3101 3.1). It translates the NSSA LSAs of its routes
//!   with the P bit into AS-external LSAs with the same forwarding address,
//!   except the default route outside the FRR OSPFv2 profile.
//!   A left-out border router, a
//!   border router that a gap hides, or an NSSA with no reached border
//!   router gives a gap of the AS-external LSAs of the AS.
//! - `redistribute bgp` gives the external LSAs of the installed BGP routes
//!   of the VRF of the round before, other than a default route. An iBGP
//!   route is redistributed only when the BGP profile of the platform
//!   offers the iBGP routes. An unknown BGP route gives a gap of its prefix.
//!   With no BGP routes of the VRF, the redistribution is not evaluated.
//! - The process with an unhandled line, or with an active interface with no
//!   address of its version, originates no LSA, so the calculation of each
//!   neighbour sees a gap. Each area of the process has a gap of its
//!   interface prefixes and its redistributed prefixes. The AS has a gap of
//!   AS-external LSAs when the process redistributes from a source that is
//!   not evaluated or has `default-information originate`.
//! - An interface of `RouterInput::added_links` is a neighbour only of its
//!   far interface (RFC 2328 10.5). The pair forms no adjacency when an end
//!   is passive or a loopback, when both ends are on one device (RFC 2328
//!   8.2), when the ends differ in the area or the area type, or when an
//!   end with no `mtu-ignore` has a smaller IP MTU than the other end (RFC
//!   2328 10.6). The IP MTU of an end is the MTU of its config, else the
//!   collected MTU (`RouterInput::mtus`). The adjacency of a pair that
//!   differs in the network type or the subnet, with an end whose cost is
//!   not known, or with an MTU that is not known and needed for the check,
//!   is not settled. It is a gap of the router LSAs of both ends
//!   (`GapReach::Adjacency`), and the end with no cost has a gap of its
//!   prefix. The process of such an end is not left out.
//! - An interface of `RouterInput::undecided` forms no adjacency. Each of
//!   its reasons is a gap of the router LSAs of the routers of its segment
//!   with the same area, area type and network type
//!   (`GapReach::Adjacency`). The other adjacencies of the segment stay.
//! - An adjacency on an interface of `RouterInput::direct` with a neighbour
//!   on another device than the far end of the link of its port is a gap
//!   of the router LSAs of both ends that reaches each route of the area
//!   instance.
//! - A gap of a process in an area where the process has no neighbour is a
//!   gap of each area instance with that area ID in the VRF and the version.
//! - An area border router carries the gaps of the prefixes of a left-out
//!   router in an area into its summary LSAs of the other areas.
//! - LSAs that the builder leaves out are gaps of each database of their
//!   flooding scope (`Database::gaps`): the AS for an AS-external LSA, the
//!   area for a summary or an NSSA LSA. In the database of the router that
//!   leaves them out, they are in `Database::own_gaps`.
//! - The LSAs have no sequence number and no age.

use std::cell::Cell;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use rsim_core::{Prefix, SourceSpan};

use super::config::{Area, NetworkType, OspfInterface, Process, RouterConfig, Source};
use super::{
    AreaId, AreaType, BACKBONE, Body, ConnectedRule, Database, ForwardingRule, Gap, GapReach,
    Interface, LinkKind, Lsa, LsaKey, LsaType, Neighbor, Note, OspfProfile, PathType, Reference,
    RouterId, RouterLink, SharedLsas, Version, compute,
};
use crate::platform::Platform;

/// The key of a database: the device, the VRF, the version and the process.
pub type ProcessKey = (String, String, Version, String);

/// An IPv4 address of a router for the router ID rule of its platform.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub interface: String,
    pub address: Ipv4Addr,
    pub loopback: bool,
    /// True if the interface is up.
    pub up: bool,
}

/// The first effective clause of an NX-OS default origination map.
/// A missing map or an unsupported action leaves the decision unevaluated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefaultMap {
    pub permit: bool,
    pub metric: Option<u32>,
    pub metric_type: Option<ExternalType>,
    pub tag: Option<u32>,
    pub span: SourceSpan,
}

/// The OSPF config of one router and the facts of the router that the
/// builder needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouterInput {
    pub config: RouterConfig,
    pub default_maps: BTreeMap<String, DefaultMap>,
    pub platform: Platform,
    /// Explicit (HelloInterval, RouterDeadInterval) pairs in seconds.
    pub timers: BTreeMap<(Version, String), (u16, u16)>,
    /// By VRF: the prefixes of the connected routes for redistribution.
    pub connected: BTreeMap<String, Vec<Prefix>>,
    /// By VRF: the prefixes of the static routes for redistribution.
    pub statics: BTreeMap<String, Vec<Prefix>>,
    /// By VRF: the gateways of each static route.
    pub static_gateways: BTreeMap<String, BTreeMap<Prefix, BTreeSet<IpAddr>>>,
    /// By VRF: the prefixes of the static routes whose install is not
    /// known. Their redistribution is a gap.
    pub static_gaps: BTreeMap<String, Vec<Prefix>>,
    /// By VRF: the installed BGP routes for redistribution. A VRF with no
    /// entry has BGP routes that are not known.
    pub bgp: BTreeMap<String, BgpRoutes>,
    /// The VRFs and OSPF versions whose route table has a default route
    /// that is not from OSPF.
    pub default_route: BTreeSet<(String, Version)>,
    /// The VRFs and OSPF versions whose route table is not read in full. A
    /// key of this set that is not in `default_route` has a default route
    /// that is not known.
    pub default_route_unknown: BTreeSet<(String, Version)>,
    /// By VRF: the IPv4 addresses of the interfaces for the router ID rule.
    /// The rule also reads the addresses of the OSPF interfaces.
    pub addresses: BTreeMap<String, Vec<Address>>,
    /// By interface name: the collected bandwidth in kbit/s, or `None` if
    /// the device reports that the speed is not known.
    pub bandwidths: BTreeMap<String, Option<u64>>,
    /// By VRF, version and process: the router IDs of the collected
    /// neighbours in the state FULL or 2WAY. A process with no entry has no
    /// collected neighbour table.
    pub neighbors: BTreeMap<(String, Version, String), BTreeSet<RouterId>>,
    /// Confirmed neighbor IDs by version and interface from the snapshot.
    /// These distinguish segments that reuse a prefix in later scenarios.
    pub interface_peers: BTreeMap<(Version, String), BTreeSet<RouterId>>,
    /// By interface name: the device at the far end of the link of the
    /// port of the interface, when the link join links the port to exactly
    /// 1 routed port of another router. That device is then the only other
    /// router on the segment of the interface.
    pub direct: BTreeMap<String, String>,
    /// By interface name: the device and the port at the far end of the
    /// link of the port of the interface, when the link join links the
    /// port to exactly 1 routed port of another router. An unnumbered
    /// interface forms an adjacency only with the interface of that port.
    pub far_ports: BTreeMap<String, (String, String)>,
    /// By interface name: the far device of a link that a scenario layer
    /// adds to the port of the interface, and the interface of the far port
    /// in the same VLAN, or `None` if the far port has no interface in that
    /// VLAN. The far interface is the only router of the segment of the
    /// interface.
    pub added_links: BTreeMap<String, (String, Option<String>)>,
    /// By interface name: the collected IP MTU in bytes.
    pub mtus: BTreeMap<String, u32>,
    /// By version and interface name: the reasons that the adjacencies of
    /// the interface are not known.
    pub undecided: BTreeMap<(Version, String), Vec<String>>,
    /// By version and interface, the VLAN and first bridge of an island
    /// after a validated split of a broadcast domain.
    pub bridge_islands: BTreeMap<(Version, String), (u16, String)>,
    /// By interface name: the IPv6 link-local address for OSPFv3.
    pub link_local: BTreeMap<String, Ipv6Addr>,
    pub link_local_spans: BTreeMap<String, SourceSpan>,
    /// By VRF, version and process: the router ID and the interface costs
    /// of the collected database.
    pub collected: BTreeMap<(String, Version, String), CollectedProcess>,
}

/// The router ID, the interface costs and the default route of a collected
/// OSPF process.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CollectedProcess {
    pub router_id: Option<RouterId>,
    /// OSPFv2 elections by area and local interface address.
    pub elections: BTreeMap<(AreaId, Ipv4Addr), Election>,
    /// By interface name.
    pub costs: BTreeMap<String, u32>,
    /// The metric and the metric type of the AS-external LSA of the default
    /// route that the process originates in the collected database.
    pub default_originate: Option<(u32, ExternalType)>,
    /// External tag of that default. Zero is a reported tag. An unread
    /// or disputed tag leaves the metric and external type usable.
    pub default_originate_tag: Option<u32>,
    /// The reports used to project a live default, including peer copies.
    pub default_originate_spans: Vec<SourceSpan>,
    /// Distinct admissible tags when every surviving report supplied one.
    pub default_tag_choices: Option<Arc<[u32]>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Election {
    pub designated: BTreeSet<RouterId>,
    pub backup: BTreeSet<RouterId>,
    pub members: BTreeSet<RouterId>,
    pub spans: Vec<SourceSpan>,
}

impl CollectedProcess {
    /// A live network LSA identifies the DR. Bind it through this router's
    /// own transit link so an overlapping segment cannot lend its election.
    pub fn retain_elections(&mut self, db: &Database) {
        let Some(own) = db.router_id.filter(|_| db.version == Version::V2) else {
            return;
        };
        let mut networks = BTreeMap::<_, Vec<_>>::new();
        for lsa in db.iter_lsas().filter(|l| !l.expired()) {
            if let (Some(area), Body::Network { attached, .. }) = (lsa.area, &lsa.body)
                && attached.contains(&own)
                && attached.contains(&lsa.adv_router)
            {
                networks
                    .entry((area, lsa.lsid))
                    .or_default()
                    .push((lsa, attached));
            }
        }
        let mut neighbors = BTreeMap::<_, Vec<_>>::new();
        for neighbor in &db.neighbors {
            if let Some(name) = &neighbor.interface {
                neighbors.entry(name).or_default().push(neighbor);
            }
        }
        let mut by_address = BTreeMap::<_, Vec<_>>::new();
        for interface in &db.interfaces {
            if let (Some(area), Some((IpAddr::V4(address), _))) =
                (interface.area, interface.address)
                && let Some(reports) = neighbors.get(&interface.name)
            {
                by_address
                    .entry((area, address))
                    .or_default()
                    .extend(reports.iter().copied());
            }
        }
        for own_lsa in db
            .iter_lsas()
            .filter(|l| !l.expired() && l.adv_router == own)
        {
            let (Some(area), Body::Router { links }) = (own_lsa.area, &own_lsa.body) else {
                continue;
            };
            for link in links.iter().filter(|link| link.kind == LinkKind::Transit) {
                let Some(address) = link.data else { continue };
                let election = self.elections.entry((area, address)).or_default();
                election.spans.push(own_lsa.span.clone());
                for &(network, attached) in networks.get(&(area, link.id)).into_iter().flatten() {
                    election.designated.insert(network.adv_router);
                    election.members.extend(attached);
                    election.spans.push(network.span.clone());
                }
                for neighbor in by_address.get(&(area, address)).into_iter().flatten() {
                    let Some((state, role)) =
                        neighbor.state.as_deref().and_then(|s| s.split_once('/'))
                    else {
                        continue;
                    };
                    if !state.trim().eq_ignore_ascii_case("full") {
                        continue;
                    }
                    if role.trim().eq_ignore_ascii_case("BDR") {
                        election.backup.insert(neighbor.router_id);
                    } else if role.trim().eq_ignore_ascii_case("DR") {
                        election.designated.insert(neighbor.router_id);
                    } else {
                        continue;
                    }
                    election.spans.push(neighbor.span.clone());
                }
            }
        }
    }
}

/// The metric type of an AS-external LSA, the E bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalType {
    E1,
    E2,
}

impl ExternalType {
    /// The type for the metric type 1 or 2 of an LSA body.
    pub fn of(metric_type: u8) -> Option<ExternalType> {
        match metric_type {
            1 => Some(ExternalType::E1),
            2 => Some(ExternalType::E2),
            _ => None,
        }
    }

    /// The metric type 1 or 2.
    pub fn number(self) -> u8 {
        match self {
            ExternalType::E1 => 1,
            ExternalType::E2 => 2,
        }
    }
}

impl RouterInput {
    pub fn new(config: RouterConfig, platform: Platform) -> RouterInput {
        RouterInput {
            config,
            default_maps: BTreeMap::new(),
            platform,
            connected: BTreeMap::new(),
            timers: BTreeMap::new(),
            statics: BTreeMap::new(),
            static_gateways: BTreeMap::new(),
            static_gaps: BTreeMap::new(),
            bgp: BTreeMap::new(),
            default_route: BTreeSet::new(),
            default_route_unknown: BTreeSet::new(),
            addresses: BTreeMap::new(),
            link_local: BTreeMap::new(),
            link_local_spans: BTreeMap::new(),
            bandwidths: BTreeMap::new(),
            neighbors: BTreeMap::new(),
            interface_peers: BTreeMap::new(),
            direct: BTreeMap::new(),
            far_ports: BTreeMap::new(),
            added_links: BTreeMap::new(),
            mtus: BTreeMap::new(),
            undecided: BTreeMap::new(),
            bridge_islands: BTreeMap::new(),
            collected: BTreeMap::new(),
        }
    }
}

/// The installed BGP routes of a VRF for a redistribution of BGP.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct BgpRoutes {
    /// Remote ASN when all installed eBGP paths agree on the source AS.
    pub remote_as: BTreeMap<Prefix, u32>,
    pub imports: std::sync::Arc<[super::ImportRange]>,
    /// The prefix of each installed BGP route, with true for a route from
    /// an iBGP or a confederation session.
    pub routes: BTreeMap<Prefix, bool>,
    /// The prefixes of the unknown BGP routes.
    pub unknown: BTreeSet<Prefix>,
    /// The next hops of each installed BGP route.
    pub next_hops: BTreeMap<Prefix, BTreeSet<IpAddr>>,
}

/// The databases of the twin and the notes of the build.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Built {
    /// By device, VRF, version and process.
    pub databases: BTreeMap<ProcessKey, Database>,
    /// The notes by device.
    pub notes: Vec<(String, Note)>,
    /// The processes that the check of the collected neighbours leaves out.
    pub contradicted: BTreeSet<ProcessKey>,
}

/// The router ID of a process with no configured router ID and no
/// collected router ID, or `None` when the rule of the platform does not
/// decide it.
///
/// - IOS-XE: the highest address of a loopback, else the highest address of
///   the router (IOS-XE OSPF configuration guide, "Area Parameters").
/// - NX-OS: the address of `loopback0`, else of the first loopback, else of
///   the first interface of the config (Nexus 9000 unicast routing
///   configuration guide 10.5(x)). The order of the interfaces is not known,
///   so only `loopback0`, 1 loopback or 1 address decide it.
/// - IOS-XR: the router ID of the checkpoint database or of ITAL, which the
///   twin does not hold (Cisco IOS-XR OSPF command reference,
///   `router-id (OSPF)`).
/// - FRR: the highest address of a loopback, else the highest address of the
///   other interfaces (`zebra/router-id.c` `router_id_get`).
pub fn default_router_id(platform: Platform, addresses: &[Address]) -> Option<RouterId> {
    let usable: Vec<&Address> = addresses
        .iter()
        .filter(|a| a.up && !a.address.is_unspecified() && !a.address.is_loopback())
        .collect();
    let highest = usable.iter().map(|a| a.address).max();
    let loopbacks: BTreeSet<Ipv4Addr> = usable
        .iter()
        .filter(|a| a.loopback)
        .map(|a| a.address)
        .collect();
    match platform {
        Platform::Iosxe | Platform::FrrTraditional | Platform::FrrDatacenter => {
            loopbacks.last().copied().or(highest)
        }
        Platform::Nxos => {
            let zero: BTreeSet<Ipv4Addr> = usable
                .iter()
                .filter(|a| a.interface.eq_ignore_ascii_case("loopback0"))
                .map(|a| a.address)
                .collect();
            let one =
                |set: &BTreeSet<Ipv4Addr>| (set.len() == 1).then(|| set.first().copied()).flatten();
            let all: BTreeSet<Ipv4Addr> = usable.iter().map(|a| a.address).collect();
            if !zero.is_empty() {
                one(&zero)
            } else if !loopbacks.is_empty() {
                one(&loopbacks)
            } else {
                one(&all)
            }
        }
        Platform::Iosxr => None,
    }
}

/// The metric of a redistributed route with no metric in the statement, or
/// `None` when it is not known.
///
/// - IOS-XE: 1 for BGP, else 20 (IOS-XE command reference, `redistribute
///   (IP)`).
/// - IOS-XR: 1 for BGP, else 20 (ASR 9000 routing configuration guide,
///   "Redistribute Routes into OSPF").
/// - FRR: 20 for each source (`ospfd/ospf_lsa.h` `DEFAULT_DEFAULT_METRIC`).
/// - NX-OS: 1 for BGP, else 20, with the type 2 (Cisco Nexus 9000 Series
///   NX-OS Unicast Routing Configuration Guide, "Configuring OSPFv2", "Route
///   Redistribution").
pub fn redistribute_metric(platform: Platform, source: &Source) -> Option<u32> {
    match (platform, source) {
        (Platform::Iosxe | Platform::Iosxr | Platform::Nxos, Source::Bgp) => Some(1),
        _ => Some(20),
    }
}

/// An interface of a process and the interface index in its process.
type Ref = (usize, usize);

#[derive(Clone, Debug)]
enum Link {
    Stub,
    PointToPoint(Ref),
    Transit {
        dr: Ref,
        backup: Option<Ref>,
        members: Vec<Ref>,
    },
}

struct If<'a> {
    cfg: &'a OspfInterface,
    /// The OSPFv3 interface ID and the interface index of an unnumbered
    /// OSPFv2 interface: 1 plus the position of the interface in the name
    /// order of the interfaces of the process.
    id: u32,
    cost: u32,
    /// A positive minimum used only to bound an uncertain adjacency.
    cost_bound: bool,
    /// The address of the family of the version. OSPFv3 takes the global
    /// address.
    addr: Option<IpAddr>,
    /// The subnet, the host prefix for a loopback.
    prefix: Option<Prefix>,
    link: Link,
}

struct Proc<'a> {
    key: ProcessKey,
    input: &'a RouterInput,
    cfg: &'a Process,
    profile: OspfProfile,
    rid: Option<RouterId>,
    /// True if the process has an unhandled line.
    left_out: bool,
    /// The up interfaces.
    ifs: Vec<If<'a>>,
    /// The area, the prefix and the detail of each passive interface and
    /// each interface of `RouterInput::added_links` whose cost is not known.
    unknown_stubs: Vec<(AreaId, Prefix, String)>,
    /// The up interfaces of `RouterInput::added_links` that are not passive
    /// and whose cost is not known.
    uncosted: Vec<&'a OspfInterface>,
}

/// An adjacency that the configs do not settle.
struct Unsettled {
    /// The process, the router ID and the cost of the link of each end, 1
    /// for a cost that is not known.
    ends: Vec<(usize, RouterId, u32)>,
    area: AreaId,
    detail: String,
}

impl Proc<'_> {
    fn version(&self) -> Version {
        self.key.2
    }

    fn subject(&self) -> String {
        format!(
            "{}/{}/{}",
            self.cfg.vrf,
            self.version().name(),
            self.cfg.process
        )
    }

    fn originates(&self) -> bool {
        self.rid.is_some() && !self.left_out
    }

    // FRR counts an up OSPFv2 interface even when we cannot compute
    // its cost. Passive interfaces without bandwidth are absent from ifs.
    fn frr_attachments(&self) -> impl Iterator<Item = AreaId> + '_ {
        self.cfg
            .interfaces
            .iter()
            .filter(|f| f.up && matches!(f.address, Some((IpAddr::V4(_), 0..=32))))
            .map(|f| f.area)
    }

    fn areas(&self) -> BTreeSet<AreaId> {
        if self.rid.is_none() {
            return BTreeSet::new();
        }
        let mut areas: BTreeSet<_> = self.ifs.iter().map(|f| f.cfg.area).collect();
        if self.profile.frr_ospfd(self.version()) && !self.unknown_stubs.is_empty() {
            areas.extend(self.frr_attachments());
        }
        areas
    }

    fn area(&self, area: AreaId) -> Option<&Area> {
        self.cfg.areas.get(&area)
    }

    fn area_type(&self, area: AreaId) -> AreaType {
        self.area(area).map_or(AreaType::Normal, |a| a.kind)
    }

    fn no_summary(&self, area: AreaId) -> bool {
        self.area(area).is_some_and(|a| a.no_summary)
    }

    /// FRR 9.1 ospf_abr_announce_stub_defaults includes every NSSA.
    fn default_summary(&self, area: AreaId) -> bool {
        match self.area_type(area) {
            AreaType::Stub => true,
            AreaType::Nssa => self.no_summary(area) || self.profile.frr_ospfd(self.version()),
            AreaType::Normal => false,
        }
    }

    fn active_backbone(&self) -> bool {
        self.ifs
            .iter()
            .any(|f| f.cfg.area == BACKBONE && !matches!(f.link, Link::Stub))
    }

    /// A border router can originate intra-area summaries without a
    /// full backbone adjacency.
    fn abr(&self) -> bool {
        if !self.originates() {
            return false;
        }
        // FRR 9.1 ospf_check_abr_status counts loopbacks and passive
        // interfaces toward area->act_ints even without a Full neighbour.
        if self.profile.frr_ospfd(self.version()) {
            return self.frr_attachments().any(|a| a == BACKBONE)
                && self.frr_attachments().any(|a| a != BACKBONE);
        }
        self.ifs.iter().any(|f| {
            f.cfg.area == BACKBONE
                && !f.cfg.passive
                && !f.cfg.loopback
                && f.cfg.network != NetworkType::Loopback
        }) && self.ifs.iter().any(|f| f.cfg.area != BACKBONE)
    }
}

struct UnionFind {
    parent: Vec<Cell<usize>>,
    rank: Vec<u8>,
}

impl UnionFind {
    fn new() -> UnionFind {
        UnionFind {
            parent: Vec::new(),
            rank: Vec::new(),
        }
    }

    fn add(&mut self) -> usize {
        let id = self.parent.len();
        self.parent.push(Cell::new(id));
        self.rank.push(0);
        id
    }

    fn find(&self, mut x: usize) -> usize {
        let mut root = x;
        while self.parent[root].get() != root {
            root = self.parent[root].get();
        }
        while self.parent[x].get() != root {
            let next = self.parent[x].get();
            self.parent[x].set(root);
            x = next;
        }
        root
    }

    fn union(&mut self, a: usize, b: usize) {
        let (a, b) = (self.find(a), self.find(b));
        if a == b {
            return;
        }
        let (keep, drop) = match self.rank[a].cmp(&self.rank[b]) {
            std::cmp::Ordering::Greater => (a, b),
            std::cmp::Ordering::Less => (b, a),
            std::cmp::Ordering::Equal => {
                let lo = a.min(b);
                let hi = a.max(b);
                self.rank[lo] = self.rank[lo].saturating_add(1);
                (lo, hi)
            }
        };
        self.parent[drop].set(keep);
    }
}

/// One external route of an ASBR.
#[derive(Clone, Debug)]
struct Ext {
    default: Option<super::DefaultEvidence>,
    tag: Option<u32>,
    metric: u32,
    metric_type: u8,
    /// True for a connected route. The next hop of a static route or of the
    /// default route is not known, and the forwarding address of its NSSA
    /// LSA is not known.
    connected: bool,
    /// The forwarding address of the AS-external LSA.
    forwarding: Option<IpAddr>,
    /// The gateways of a static or BGP route.
    gateways: BTreeSet<IpAddr>,
    span: SourceSpan,
}

/// The routes of an area border router in each attached area.
#[derive(Default)]
struct AbrView {
    intra: BTreeMap<AreaId, BTreeMap<Prefix, u32>>,
    asbrs: BTreeMap<AreaId, BTreeMap<RouterId, u32>>,
    /// The areas whose intra-area routes depend on a gap of the database.
    incomplete: BTreeSet<AreaId>,
    /// By area: the prefixes of the router gaps with a list of prefixes.
    left: BTreeMap<AreaId, BTreeSet<Prefix>>,
}

type Store = BTreeMap<LsaKey, Lsa>;

struct Builder<'a> {
    procs: Vec<Proc<'a>>,
    proc_keys: BTreeSet<ProcessKey>,
    notes: Vec<Vec<Note>>,
    global: Vec<(String, Note)>,
    uf: UnionFind,
    /// The node of each process and area.
    nodes: BTreeMap<(usize, AreaId), usize>,
    /// The node of the AS of each process.
    as_nodes: BTreeMap<usize, usize>,
    area_store: BTreeMap<usize, SharedLsas>,
    as_store: BTreeMap<usize, SharedLsas>,
    defaults: BTreeMap<usize, Arc<BTreeMap<RouterId, super::DefaultEvidence>>>,
    /// Next OSPFv3 link-state ID per `(scope_id, area, lsa_type, adv_router)`.
    v3_lsid: BTreeMap<(usize, Option<AreaId>, LsaType, RouterId), u32>,
    link_store: BTreeMap<Ref, Lsa>,
    asbrs: BTreeSet<usize>,
    /// The gaps of each area instance and of each AS.
    area_gaps: BTreeMap<usize, Vec<Gap>>,
    /// A duplicate identity or absent peer affects even the originating router.
    area_conflicts: BTreeMap<usize, Vec<Gap>>,
    rejected_peers: BTreeSet<(usize, usize)>,
    as_gaps: BTreeMap<usize, Vec<Gap>>,
    /// The gaps of each AS that stay in the database of each router of the
    /// AS, also of the router of the link-state ID of the gap.
    as_wide_gaps: BTreeMap<usize, Vec<Gap>>,
    /// The adjacencies of the added links that the configs do not settle.
    unsettled: Vec<Unsettled>,
    /// The area and the processes of the ends of each adjacency of
    /// `unsettled`.
    unsettled_ends: Vec<(AreaId, Vec<usize>)>,
}

/// The subnet of the address of an interface of the family of `version`.
fn subnet(version: Version, cfg: &OspfInterface) -> Option<Prefix> {
    match cfg.address {
        Some((a, len)) if family_ok(version, a) && len <= max_len(a) => Some(Prefix::new(a, len)),
        _ => None,
    }
}

fn secondary_prefixes(version: Version, cfg: &OspfInterface) -> Vec<Prefix> {
    let loopback = cfg.network == NetworkType::Loopback;
    cfg.secondaries
        .iter()
        .filter(|(a, l)| family_ok(version, *a) && *l <= max_len(*a))
        .map(|(a, l)| {
            if loopback {
                Prefix::host(*a)
            } else {
                Prefix::new(*a, *l)
            }
        })
        .collect()
}

fn family_ok(version: Version, a: IpAddr) -> bool {
    match (version, a) {
        (Version::V2, IpAddr::V4(_)) => true,
        (Version::V3, IpAddr::V6(v6)) => !link_local(v6),
        _ => false,
    }
}

fn link_local(a: Ipv6Addr) -> bool {
    a.segments()[0] & 0xffc0 == 0xfe80
}

fn mask(len: u8) -> Ipv4Addr {
    Ipv4Addr::from(u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0))
}

fn v4(a: IpAddr) -> Option<Ipv4Addr> {
    match a {
        IpAddr::V4(a) => Some(a),
        IpAddr::V6(_) => None,
    }
}

fn default_prefix(version: Version) -> Prefix {
    match version {
        Version::V2 => Prefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        Version::V3 => Prefix::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    }
}

fn prefix_of(body: &Body) -> Option<Prefix> {
    match body {
        Body::Summary { prefix, .. } | Body::External { prefix, .. } => Some(*prefix),
        _ => None,
    }
}

fn new_lsa(
    lsa_type: LsaType,
    area: Option<AreaId>,
    lsid: Ipv4Addr,
    adv_router: RouterId,
    body: Body,
    span: SourceSpan,
) -> Lsa {
    Lsa {
        lsa_type,
        area,
        lsid,
        adv_router,
        seq: None,
        checksum: None,
        generated: true,
        virtual_link_endpoint: false,
        age: None,
        body,
        span,
    }
}

/// Adds a summary, an ASBR-summary or an external LSA. The OSPFv2
/// link-state ID of a prefix is its network address, with the host bits
/// set on the less specific prefix when 2 prefixes of the router share that
/// network address (RFC 2328 appendix E). The OSPFv3 link-state ID of a
/// prefix is the count of the LSAs of that type of the router in the scope.
/// Returns false when the link-state ID is taken.
fn add_prefix_lsa(
    store: &mut Store,
    v3_lsid: &mut BTreeMap<(usize, Option<AreaId>, LsaType, RouterId), u32>,
    scope_id: usize,
    version: Version,
    mut lsa: Lsa,
) -> bool {
    let key_of = |lsid: Ipv4Addr, l: &Lsa| LsaKey {
        no_area: l.area.is_none(),
        area: l.area.unwrap_or(BACKBONE),
        lsa_type: l.lsa_type,
        lsid,
        adv_router: l.adv_router,
    };
    let same = |s: &Store, lsid: Ipv4Addr, l: &Lsa| s.contains_key(&key_of(lsid, l));
    if let Some(prefix) = prefix_of(&lsa.body) {
        match version {
            Version::V2 => {
                let net = v4(prefix.addr()).unwrap_or(Ipv4Addr::UNSPECIFIED);
                let host = Ipv4Addr::from(u32::from(net) | !u32::from(mask(prefix.len())));
                if !same(store, net, &lsa) {
                    lsa.lsid = net;
                } else {
                    let net_key = key_of(net, &lsa);
                    let displace = store.get(&net_key).and_then(|held| {
                        let old_p = prefix_of(&held.body)?;
                        if old_p.len() < prefix.len() {
                            let old_net = v4(old_p.addr()).unwrap_or(Ipv4Addr::UNSPECIFIED);
                            let old_host =
                                Ipv4Addr::from(u32::from(old_net) | !u32::from(mask(old_p.len())));
                            (!same(store, old_host, held)).then_some(old_host)
                        } else {
                            None
                        }
                    });
                    if let Some(old_host) = displace {
                        let mut held = store.remove(&net_key).expect("key exists");
                        held.lsid = old_host;
                        store.insert(held.key(), held);
                        lsa.lsid = net;
                    } else if !same(store, host, &lsa) {
                        lsa.lsid = host;
                    } else {
                        return false;
                    }
                }
            }
            Version::V3 => {
                let counter = v3_lsid
                    .entry((scope_id, lsa.area, lsa.lsa_type, lsa.adv_router))
                    .or_insert(0);
                lsa.lsid = Ipv4Addr::from(*counter);
                *counter += 1;
            }
        }
    }
    if same(store, lsa.lsid, &lsa) {
        return false;
    }
    store.insert(lsa.key(), lsa);
    true
}

impl<'a> Builder<'a> {
    fn new(routers: &'a BTreeMap<String, RouterInput>) -> Builder<'a> {
        let mut b = Builder {
            procs: Vec::new(),
            proc_keys: BTreeSet::new(),
            notes: Vec::new(),
            global: Vec::new(),
            uf: UnionFind::new(),
            nodes: BTreeMap::new(),
            as_nodes: BTreeMap::new(),
            area_store: BTreeMap::new(),
            as_store: BTreeMap::new(),
            defaults: BTreeMap::new(),
            v3_lsid: BTreeMap::new(),
            link_store: BTreeMap::new(),
            asbrs: BTreeSet::new(),
            area_gaps: BTreeMap::new(),
            area_conflicts: BTreeMap::new(),
            rejected_peers: BTreeSet::new(),
            as_gaps: BTreeMap::new(),
            as_wide_gaps: BTreeMap::new(),
            unsettled: Vec::new(),
            unsettled_ends: Vec::new(),
        };
        for (device, input) in routers {
            for cfg in &input.config.processes {
                b.add_process(device, input, cfg);
            }
        }
        b
    }

    fn note(&mut self, pi: usize, kind: &str, detail: String) {
        let subject = self.procs[pi].subject();
        self.notes[pi].push(Note::new(kind, subject, detail));
    }

    fn stated(
        &self,
        pi: usize,
        lsa_type: LsaType,
        area: Option<AreaId>,
        reach: GapReach,
        detail: String,
    ) -> Gap {
        Gap {
            lsa_type,
            lsid: self.procs[pi].rid.unwrap_or(Ipv4Addr::UNSPECIFIED),
            area,
            detail,
            reach,
        }
    }

    /// Adds a gap to the area instance of a process in `area`.
    fn area_gap(
        &mut self,
        pi: usize,
        area: AreaId,
        lsa_type: LsaType,
        reach: GapReach,
        detail: String,
    ) {
        let Some(inst) = self.inst(pi, area) else {
            return;
        };
        let gap = self.stated(pi, lsa_type, Some(area), reach, detail);
        self.area_gaps.entry(inst).or_default().push(gap);
    }

    /// The processes whose area instance of `area` gets a gap of the process
    /// that process and, when an eligible interface lacks a known
    /// neighbour, other processes in the same VRF, version and area.
    /// Passive interfaces and loopbacks cannot form an adjacency.
    fn gap_procs(&self, pi: usize, area: AreaId) -> BTreeSet<usize> {
        let p = &self.procs[pi];
        let linked = p
            .ifs
            .iter()
            .any(|f| f.cfg.area == area && !matches!(f.link, Link::Stub));
        let mut out = BTreeSet::from([pi]);
        let eligible = p.cfg.interfaces.iter().any(|f| {
            f.area == area
                && f.up
                && !f.passive
                && !f.loopback
                && f.network != NetworkType::Loopback
        });
        if !linked && eligible {
            out.extend(
                self.nodes
                    .keys()
                    .filter(|&&(q, a)| {
                        a == area
                            && self.procs[q].cfg.vrf == p.cfg.vrf
                            && self.procs[q].version() == p.version()
                    })
                    .map(|&(q, _)| q),
            );
        }
        out
    }

    /// Adds a gap of the process `pi` to each area instance of `gap_procs`.
    fn spread_gap(
        &mut self,
        pi: usize,
        area: AreaId,
        lsa_type: LsaType,
        reach: GapReach,
        detail: String,
    ) {
        let gap = self.stated(pi, lsa_type, Some(area), reach, detail);
        let insts: BTreeSet<usize> = self
            .gap_procs(pi, area)
            .into_iter()
            .filter_map(|q| self.inst(q, area))
            .collect();
        for inst in insts {
            self.area_gaps.entry(inst).or_default().push(gap.clone());
        }
    }

    /// The gap of a process with no known router ID in the area instances
    /// of the processes with an interface on a segment of an interface of
    /// the process that is not passive. The gap reaches each route.
    fn no_router_id_gaps(&mut self) {
        let segment = |f: &If| -> Option<Prefix> {
            if f.cfg.passive || f.cfg.loopback || f.cfg.network == NetworkType::Loopback {
                return None;
            }
            f.prefix
        };
        for pi in 0..self.procs.len() {
            let p = &self.procs[pi];
            if p.rid.is_some() {
                continue;
            }
            let mine: BTreeSet<(AreaId, Prefix)> = p
                .ifs
                .iter()
                .filter_map(|f| Some((f.cfg.area, segment(f)?)))
                .collect();
            if mine.is_empty() {
                continue;
            }
            let detail = format!(
                "the process {} of {} has no known router ID, and its LSAs are not known",
                p.subject(),
                p.key.0
            );
            let mut insts: BTreeMap<usize, AreaId> = BTreeMap::new();
            for (qi, q) in self.procs.iter().enumerate() {
                if qi == pi
                    || q.rid.is_none()
                    || q.cfg.vrf != p.cfg.vrf
                    || q.version() != p.version()
                {
                    continue;
                }
                for f in &q.ifs {
                    let Some(s) = segment(f) else { continue };
                    if mine.contains(&(f.cfg.area, s))
                        && let Some(inst) = self.inst(qi, f.cfg.area)
                    {
                        insts.insert(inst, f.cfg.area);
                    }
                }
            }
            for (inst, area) in insts {
                let gap = self.stated(
                    pi,
                    LsaType::Router,
                    Some(area),
                    GapReach::All,
                    detail.clone(),
                );
                self.area_gaps.entry(inst).or_default().push(gap);
            }
        }
    }

    /// The area gap of the prefix of each passive interface whose cost is
    /// not known.
    fn unknown_stub_gaps(&mut self) {
        for pi in 0..self.procs.len() {
            if self.procs[pi].rid.is_none() {
                continue;
            }
            for (area, prefix, detail) in self.procs[pi].unknown_stubs.clone() {
                let reach = GapReach::Prefixes(vec![prefix]);
                let p = &self.procs[pi];
                if p.profile.frr_ospfd(p.version())
                    && p.cfg
                        .interfaces
                        .iter()
                        .filter(|f| f.up && f.area == area)
                        .all(|f| f.passive)
                {
                    // A purely passive attachment cannot flood into a
                    // disconnected instance with the same area number.
                    self.area_gap(pi, area, LsaType::Router, reach, detail);
                } else {
                    self.spread_gap(pi, area, LsaType::Router, reach, detail);
                }
            }
        }
    }

    /// The router IDs of the neighbours of each adjacency of the process
    /// `pi`.
    fn built_neighbors(&self, pi: usize) -> BTreeSet<(RouterId, usize)> {
        let mut out = BTreeSet::new();
        for f in &self.procs[pi].ifs {
            let refs: Vec<Ref> = match &f.link {
                Link::Stub => Vec::new(),
                Link::PointToPoint(r) => vec![*r],
                Link::Transit { members, .. } => members.clone(),
            };
            for r in refs.into_iter().filter(|r| r.0 != pi) {
                if let Some(rid) = self.procs[r.0].rid {
                    out.insert((rid, r.0));
                }
            }
        }
        out
    }

    /// Leaves out each process with an adjacency that the collected
    /// neighbours of its router contradict, and the process at the other
    /// end. A built adjacency with no collected neighbour, and a collected
    /// neighbour of a process of the twin with no built adjacency, are
    /// contradictions.
    fn check_neighbors(&mut self) -> BTreeSet<ProcessKey> {
        let mut by_rid: BTreeMap<(Version, RouterId), Vec<usize>> = BTreeMap::new();
        for (pi, p) in self.procs.iter().enumerate() {
            if let Some(rid) = p.rid {
                by_rid.entry((p.version(), rid)).or_default().push(pi);
            }
        }
        let mut outside = Vec::new();
        let mut hits: Vec<(usize, usize, String)> = Vec::new();
        for (pi, p) in self.procs.iter().enumerate() {
            let Some(rid) = p.rid else { continue };
            let vrf = &p.cfg.vrf;
            let Some(seen) =
                p.input
                    .neighbors
                    .get(&(vrf.clone(), p.version(), p.cfg.process.clone()))
            else {
                continue;
            };
            let built = self.built_neighbors(pi);
            for (peer, q) in &built {
                if !seen.contains(peer) {
                    hits.push((
                        pi,
                        *q,
                        format!(
                            "the twin makes {peer} a neighbour of {rid}, and the collected OSPF neighbours of {rid} do not hold it"
                        ),
                    ));
                }
            }
            for peer in seen {
                if built.iter().any(|(r, _)| r == peer) {
                    continue;
                }
                let candidates: Vec<usize> = by_rid
                    .get(&(p.version(), *peer))
                    .into_iter()
                    .flatten()
                    .copied()
                    .collect();
                let same_vrf: Vec<usize> = candidates
                    .iter()
                    .copied()
                    .filter(|q| self.procs[*q].cfg.vrf == *vrf)
                    .collect();
                let targets = if same_vrf.is_empty() {
                    candidates
                } else {
                    same_vrf
                };
                if targets.is_empty() {
                    let mut areas = BTreeMap::<AreaId, u32>::new();
                    let known = p.ifs.iter().any(|f| {
                        p.input
                            .interface_peers
                            .get(&(p.version(), f.cfg.name.clone()))
                            .is_some_and(|peers| peers.contains(peer))
                    });
                    for f in p.ifs.iter().filter(|f| !f.cfg.passive && !f.cfg.loopback) {
                        if known
                            && !p
                                .input
                                .interface_peers
                                .get(&(p.version(), f.cfg.name.clone()))
                                .is_some_and(|peers| peers.contains(peer))
                        {
                            continue;
                        }
                        areas
                            .entry(f.cfg.area)
                            .and_modify(|cost| *cost = (*cost).min(f.cost))
                            .or_insert(f.cost);
                    }
                    outside.push((pi, *peer, areas));
                }
                for q in targets {
                    hits.push((
                        pi,
                        q,
                        format!(
                            "the collected OSPF neighbours of {rid} hold {peer}, and the twin makes no adjacency between them"
                        ),
                    ));
                }
            }
        }
        for (pi, peer, areas) in outside {
            let detail =
                format!("collected OSPF neighbour {peer} has no router process in the twin");
            self.note(pi, "ospf-neighbour-outside", detail.clone());
            for (area, cost) in areas {
                if let Some(inst) = self.inst(pi, area) {
                    self.area_conflicts.entry(inst).or_default().push(Gap {
                        area: Some(area),
                        lsa_type: LsaType::Router,
                        lsid: peer,
                        reach: GapReach::FromCost(cost),
                        detail: detail.clone(),
                    });
                }
            }
        }
        let mut out = BTreeSet::new();
        for (pi, q, detail) in hits {
            self.rejected_peers.extend([(pi, q), (q, pi)]);
            for x in [pi, q] {
                self.procs[x].left_out = true;
                out.insert(self.procs[x].key.clone());
                self.note(
                    x,
                    "ospf-adjacency-contradicted",
                    format!("{detail}, and each LSA of the process is left out"),
                );
            }
        }
        out
    }

    /// The gap of the router LSAs of both ends of each adjacency that the
    /// link join contradicts, in the area instance of the adjacency. An
    /// interface of `RouterInput::direct` has the device of the link as the
    /// only other router on its segment, so a built neighbour on another
    /// device is a contradiction. The gap reaches each route of the area
    /// instance. An interface with no entry gives no gap.
    fn link_gaps(&mut self) {
        let mut hits: BTreeSet<(usize, AreaId, String)> = BTreeSet::new();
        for (pi, p) in self.procs.iter().enumerate() {
            let Some(rid) = p.rid else { continue };
            for f in &p.ifs {
                let Some(far) = p.input.direct.get(&f.cfg.name) else {
                    continue;
                };
                let refs: Vec<Ref> = match &f.link {
                    Link::Stub => continue,
                    Link::PointToPoint(r) => vec![*r],
                    Link::Transit { members, .. } => members.clone(),
                };
                for r in refs.into_iter().filter(|r| r.0 != pi) {
                    let q = &self.procs[r.0];
                    if &q.key.0 == far {
                        continue;
                    }
                    let peer = q.rid.unwrap_or(Ipv4Addr::UNSPECIFIED);
                    let detail = format!(
                        "the twin makes {peer} of {} a neighbour of {rid} on {}, and the link join links {} of {} only to {far}",
                        q.key.0, f.cfg.name, f.cfg.name, p.key.0
                    );
                    hits.insert((pi, f.cfg.area, detail.clone()));
                    hits.insert((r.0, f.cfg.area, detail));
                }
            }
        }
        for (pi, area, detail) in hits {
            self.note(
                pi,
                "ospf-adjacency-contradicted-by-link",
                format!("{detail}, and each route of the area is not known"),
            );
            self.area_gap(pi, area, LsaType::Router, GapReach::All, detail);
        }
    }

    /// Adds a gap of AS-external LSAs to the AS of a process.
    fn as_gap(&mut self, pi: usize, reach: GapReach, detail: String) {
        let gap = self.stated(pi, LsaType::External, None, reach, detail);
        let as_id = self.as_of(pi);
        self.as_gaps.entry(as_id).or_default().push(gap);
    }

    /// Adds a gap of AS-external LSAs to the AS of a process that is also a
    /// gap of the database of the process.
    fn as_wide_gap(&mut self, pi: usize, reach: GapReach, detail: String) {
        let gap = self.stated(pi, LsaType::External, None, reach, detail);
        let as_id = self.as_of(pi);
        self.as_wide_gaps.entry(as_id).or_default().push(gap);
    }

    fn add_process(&mut self, device: &str, input: &'a RouterInput, cfg: &'a Process) {
        let key = (
            device.to_string(),
            cfg.vrf.clone(),
            cfg.version,
            cfg.process.clone(),
        );
        if !self.proc_keys.insert(key.clone()) {
            self.global.push((
                device.to_string(),
                Note::new(
                    "ospf-duplicate-process",
                    format!("{}/{}/{}", cfg.vrf, cfg.version.name(), cfg.process),
                    "the config has 2 processes with this VRF, version and name, and the second is left out",
                ),
            ));
            return;
        }
        let mut profile = OspfProfile::of(input.platform);
        if let Some(r) = cfg.reference_bandwidth_mbps {
            profile.reference_bandwidth_mbps = r;
        }
        let version = cfg.version;
        let mut notes = Vec::new();
        let subject = format!("{}/{}/{}", cfg.vrf, version.name(), cfg.process);
        let mut order: Vec<&OspfInterface> = cfg.interfaces.iter().collect();
        order.sort_by(|a, b| a.name.cmp(&b.name));
        let mut ifs = Vec::new();
        let mut no_address = Vec::new();
        let mut no_cost = Vec::new();
        let mut unknown_stubs = Vec::new();
        let mut uncosted = Vec::new();
        let collected = input
            .collected
            .get(&(cfg.vrf.clone(), version, cfg.process.clone()));
        for (i, f) in order.iter().copied().enumerate() {
            if !f.up {
                continue;
            }
            let loopback = f.network == NetworkType::Loopback;
            let (addr, prefix) = match f.address {
                Some((a, len))
                    if f.unnumbered
                        && version == Version::V2
                        && family_ok(version, a)
                        && len <= max_len(a) =>
                {
                    (Some(a), None)
                }
                Some((a, len)) if family_ok(version, a) && len <= max_len(a) => {
                    let p = if loopback {
                        Prefix::host(a)
                    } else {
                        Prefix::new(a, len)
                    };
                    (Some(a), Some(p))
                }
                _ => (None, None),
            };
            // OSPFv3 uses the link-local address on an identified link
            // (RFC 5340 section 2.5). No global prefix is required.
            let link_only = version == Version::V3
                && (input.far_ports.contains_key(&f.name)
                    || input.added_links.contains_key(&f.name));
            if addr.is_none() && !loopback && !f.passive && !link_only {
                no_address.push(f.name.clone());
            }
            let bandwidth = f
                .bandwidth_kbps
                .or_else(|| match input.bandwidths.get(&f.name) {
                    Some(Some(b)) => Some(*b),
                    Some(None) => profile.unknown_speed_kbps,
                    None => None,
                });
            let mut cost_bound = false;
            let cost = if loopback || f.loopback {
                let collected = collected.and_then(|c| c.costs.get(&f.name)).copied();
                match OspfProfile::of(input.platform).loopback_cost(version, f.cost, collected) {
                    Some(c) => c,
                    None => {
                        for p in prefix.into_iter().chain(secondary_prefixes(version, f)) {
                            unknown_stubs.push((
                                f.area,
                                p,
                                format!(
                                    "the loopback {} has the configured cost {} and the collected cost {}, and its cost is not known",
                                    f.name,
                                    f.cost.map_or("none".to_string(), |c| c.to_string()),
                                    collected.map_or("none".to_string(), |c| c.to_string())
                                ),
                            ));
                        }
                        continue;
                    }
                }
            } else if let Some(c) = f.cost {
                c
            } else if let Some(bw) = bandwidth {
                profile.interface_cost(bw)
            } else if f.passive {
                if let Some(p) = prefix {
                    unknown_stubs.push((
                        f.area,
                        p,
                        format!(
                            "the passive interface {} has no configured cost and no known bandwidth, and its stub link is left out",
                            f.name
                        ),
                    ));
                }
                continue;
            } else if input.added_links.contains_key(&f.name) {
                if let Some(p) = prefix {
                    unknown_stubs.push((
                        f.area,
                        p,
                        format!(
                            "the interface {} of an added link has no configured cost and no known bandwidth, and its stub link is left out",
                            f.name
                        ),
                    ));
                }
                uncosted.push(f);
                continue;
            } else if version == Version::V2
                && f.network == NetworkType::PointToPoint
                && !f.unnumbered
                && input
                    .undecided
                    .get(&(version, f.name.clone()))
                    .is_some_and(|v| !v.is_empty())
            {
                // A reduced bundle has no known automatic cost. The
                // unresolved adjacency is absent in the normal SPF. In
                // the alternate SPF, give it the cheapest legal metric.
                // A path that wins in both is independent of the cost.
                for net in prefix.into_iter().chain(secondary_prefixes(version, f)) {
                    unknown_stubs.push((
                        f.area,
                        net,
                        format!("cost of the point-to-point interface {} is unknown", f.name),
                    ));
                }
                cost_bound = true;
                1
            } else {
                no_cost.push(f.name.clone());
                super::MAX_LINK_COST
            };
            ifs.push(If {
                cfg: f,
                id: i as u32 + 1,
                cost,
                cost_bound,
                addr,
                prefix,
                link: Link::Stub,
            });
        }
        let rid = cfg
            .router_id
            .or(collected.and_then(|c| c.router_id))
            .or_else(|| {
                let mut addresses = input.addresses.get(&cfg.vrf).cloned().unwrap_or_default();
                addresses.extend(cfg.interfaces.iter().filter_map(|f| {
                    let (a, _) = f.address?;
                    Some(Address {
                        interface: f.name.clone(),
                        address: v4(a)?,
                        loopback: f.network == NetworkType::Loopback,
                        up: f.up,
                    })
                }));
                default_router_id(input.platform, &addresses)
            });
        if rid.is_none() {
            notes.push(Note::new(
                "ospf-no-router-id",
                subject.clone(),
                "the process has no known router ID, and its LSAs are not known",
            ));
        }
        for (line, span) in &cfg.unhandled {
            notes.push(Note::new(
                "ospf-unhandled-line",
                subject.clone(),
                format!(
                    "the line `{line}` at {} line {} is not handled, and each LSA of the process is left out",
                    span.file, span.first_line
                ),
            ));
        }
        let family = match version {
            Version::V2 => "IPv4 address",
            Version::V3 => "global IPv6 address",
        };
        for name in &no_cost {
            notes.push(Note::new(
                "ospf-cost-unknown",
                subject.clone(),
                format!(
                    "the active interface {name} has no configured cost and no known bandwidth, and each LSA of the process is left out"
                ),
            ));
        }
        for name in &no_address {
            notes.push(Note::new(
                "ospf-no-address",
                subject.clone(),
                format!(
                    "the active interface {name} has no {family}, its neighbours are not known, and each LSA of the process is left out"
                ),
            ));
        }
        self.procs.push(Proc {
            key,
            input,
            cfg,
            profile,
            rid,
            left_out: !cfg.unhandled.is_empty() || !no_address.is_empty() || !no_cost.is_empty(),
            ifs,
            unknown_stubs,
            uncosted,
        });
        self.notes.push(notes);
    }

    fn rid(&self, r: Ref) -> RouterId {
        self.procs[r.0].rid.unwrap_or(Ipv4Addr::UNSPECIFIED)
    }

    fn iface(&self, r: Ref) -> &If<'a> {
        &self.procs[r.0].ifs[r.1]
    }

    /// The pairs of interfaces of the added links that form a segment of
    /// their own, the adjacencies of the added links that the configs do
    /// not settle, and the notes of the pairs that the MTU check refuses. A
    /// pair is an interface of `RouterInput::added_links` and its far
    /// interface, both in a process of one version with a router ID. A pair
    /// forms no adjacency when an end is passive or a loopback, or when both
    /// ends are on one device. A pair in 2 areas or 2 area types is a
    /// segment where the ends form no adjacency. An end refuses the
    /// Database Description packets of the other end when the MTU of the
    /// other end is larger than its own MTU and the end has no
    /// `mtu-ignore` (RFC 2328 10.6). Such a pair forms no adjacency.
    #[allow(clippy::type_complexity)]
    fn added_link_pairs(&self) -> (Vec<[Ref; 2]>, Vec<Unsettled>, Vec<(usize, String)>) {
        let mut ends = BTreeMap::new();
        for (pi, p) in self.procs.iter().enumerate() {
            if p.rid.is_none() {
                continue;
            }
            let (device, version) = (p.key.0.as_str(), p.version());
            for (ii, f) in p.ifs.iter().enumerate() {
                if p.input.added_links.contains_key(&f.cfg.name) {
                    ends.insert(
                        (device, version, f.cfg.name.as_str()),
                        (pi, Some(ii), f.cfg),
                    );
                }
            }
            for f in p.uncosted.iter().copied() {
                ends.insert((device, version, f.name.as_str()), (pi, None, f));
            }
        }
        let mut pairs = Vec::new();
        let mut unsettled = Vec::new();
        let mut refused = Vec::new();
        for (&(device, version, name), &(pi, ii, a)) in &ends {
            let Some((far_device, Some(far_name))) = self.procs[pi].input.added_links.get(name)
            else {
                continue;
            };
            if (device, name) >= (far_device.as_str(), far_name.as_str()) {
                continue;
            }
            let Some(&(qi, qj, b)) = ends.get(&(far_device.as_str(), version, far_name.as_str()))
            else {
                continue;
            };
            let quiet =
                |f: &OspfInterface| f.passive || f.loopback || f.network == NetworkType::Loopback;
            if device == far_device.as_str() || quiet(a) || quiet(b) {
                continue;
            }
            let (p, q) = (&self.procs[pi], &self.procs[qi]);
            if a.area != b.area || p.area_type(a.area) != q.area_type(b.area) {
                if let (Some(ii), Some(qj)) = (ii, qj) {
                    pairs.push([(pi, ii), (qi, qj)]);
                }
                continue;
            }
            let (ma, mb) = (self.mtu(pi, a), self.mtu(qi, b));
            let refusal = [
                (Self::refuses_dbd(a, ma, mb), device, name),
                (
                    Self::refuses_dbd(b, mb, ma),
                    far_device.as_str(),
                    far_name.as_str(),
                ),
            ];
            if let Some((_, d, n)) = refusal.iter().find(|r| r.0 == Some(true)) {
                let detail = format!(
                    "the MTU {} of {device} {name} and the MTU {} of {far_device} {far_name} differ, {d} {n} has no mtu-ignore, and the added link has no adjacency",
                    ma.unwrap_or_default(),
                    mb.unwrap_or_default()
                );
                refused.push((pi, detail.clone()));
                refused.push((qi, detail));
                continue;
            }
            let mut why: Vec<String> = Vec::new();
            if refusal.iter().any(|r| r.0.is_none()) {
                for (f, d, m) in [(a, device, ma), (b, far_device.as_str(), mb)] {
                    if m.is_none() {
                        why.push(format!("the MTU of {d} {} is not known", f.name));
                    }
                }
            }
            if a.network != b.network {
                why.push("the network types differ".to_string());
            }
            if version == Version::V2 {
                match (subnet(version, a), subnet(version, b)) {
                    (Some(x), Some(y)) if x == y => {}
                    _ => why.push("the ends are not in one subnet".to_string()),
                }
            }
            for (i, f, d) in [(ii, a, device), (qj, b, far_device.as_str())] {
                if i.is_none() {
                    why.push(format!("the cost of {d} {} is not known", f.name));
                }
            }
            let (Some(rp), Some(rq)) = (p.rid, q.rid) else {
                continue;
            };
            match (why.is_empty(), ii, qj) {
                (true, Some(ii), Some(qj)) => pairs.push([(pi, ii), (qi, qj)]),
                _ => {
                    let cost =
                        |pi: usize, i: Option<usize>| i.map_or(1, |i| self.procs[pi].ifs[i].cost);
                    unsettled.push(Unsettled {
                        ends: vec![(pi, rp, cost(pi, ii)), (qi, rq, cost(qi, qj))],
                        area: a.area,
                        detail: format!(
                            "{} on the added link of {device} {name} and {far_device} {far_name}, and the adjacency is not known",
                            why.join(" and ")
                        ),
                    });
                }
            }
        }
        (pairs, unsettled, refused)
    }

    /// The IP MTU of the interface `f` of the process `pi`: the MTU of the
    /// config, else the collected MTU.
    fn mtu(&self, pi: usize, f: &OspfInterface) -> Option<u32> {
        if f.mtu.is_some() {
            return f.mtu;
        }
        let collected = self.procs[pi].input.mtus.get(&f.name).copied()?;
        match f.mtu_cap {
            Some(cap) => (cap <= collected).then_some(cap),
            None => Some(collected),
        }
    }

    /// RFC 2328 section 10.6 checks the advertised MTU at the receiver.
    fn refuses_dbd(
        receiver: &OspfInterface,
        own: Option<u32>,
        advertised: Option<u32>,
    ) -> Option<bool> {
        if receiver.mtu_ignore {
            return Some(false);
        }
        Some(advertised? > own?)
    }

    fn exchange_mismatch(&self, a: Ref, b: Ref) -> Option<String> {
        let (fa, fb) = (self.iface(a).cfg, self.iface(b).cfg);
        let (ma, mb) = (self.mtu(a.0, fa)?, self.mtu(b.0, fb)?);
        if Self::refuses_dbd(fa, Some(ma), Some(mb))? || Self::refuses_dbd(fb, Some(mb), Some(ma))?
        {
            Some(format!(
                "The MTU {ma} of {} {} and the MTU {mb} of {} {} differ. The smaller interface rejects the database description.",
                self.procs[a.0].key.0, fa.name, self.procs[b.0].key.0, fb.name
            ))
        } else {
            None
        }
    }

    fn timers(&self, r: Ref) -> (u16, u16) {
        let p = &self.procs[r.0];
        p.input
            .timers
            .get(&(p.version(), self.iface(r).cfg.name.clone()))
            .copied()
            .unwrap_or((10, 40))
    }

    /// The reasons that the adjacencies of the interface `r` are not known.
    fn undecided(&self, r: Ref) -> &[String] {
        let p = &self.procs[r.0];
        p.input
            .undecided
            .get(&(p.version(), self.iface(r).cfg.name.clone()))
            .map_or(&[], Vec::as_slice)
    }

    /// The gap of the router LSAs of both ends of each adjacency of an
    /// added link that the configs do not settle, in the area instances of
    /// both ends.
    fn adjacency_gaps(&mut self) {
        for u in std::mem::take(&mut self.unsettled) {
            self.unsettled_ends
                .push((u.area, u.ends.iter().map(|&(pi, ..)| pi).collect()));
            let reach = GapReach::Adjacency(u.ends.iter().map(|&(_, rid, c)| (rid, c)).collect());
            let insts: BTreeSet<usize> = u
                .ends
                .iter()
                .filter_map(|&(pi, ..)| self.inst(pi, u.area))
                .collect();
            for &(pi, ..) in &u.ends {
                let gap = self.stated(
                    pi,
                    LsaType::Router,
                    Some(u.area),
                    reach.clone(),
                    u.detail.clone(),
                );
                for inst in &insts {
                    self.area_gaps.entry(*inst).or_default().push(gap.clone());
                }
                self.note(pi, "ospf-adjacency-not-known", u.detail.clone());
            }
        }
    }

    /// On a reused prefix, complete neighbor tables can identify disjoint
    /// LANs even without discovery. Each group must agree on every member.
    /// Leave inconsistent reports for the contradiction check.
    fn observed_segments(&self, members: &[Ref]) -> Option<Vec<Vec<Ref>>> {
        if members.len() < 3 {
            return None;
        }
        let ids: BTreeSet<_> = members.iter().map(|r| self.rid(*r)).collect();
        if ids.len() != members.len() {
            return None;
        }
        let mut groups = BTreeMap::<BTreeSet<RouterId>, Vec<Ref>>::new();
        for &r in members {
            let p = &self.procs[r.0];
            let seen = p
                .input
                .interface_peers
                .get(&(p.version(), self.iface(r).cfg.name.clone()))
                .or_else(|| {
                    p.input
                        .neighbors
                        .get(&(p.cfg.vrf.clone(), p.version(), p.cfg.process.clone()))
                })?;
            let mut segment: BTreeSet<_> = seen.intersection(&ids).copied().collect();
            segment.insert(self.rid(r));
            groups.entry(segment).or_default().push(r);
        }
        if groups.len() < 2 || groups.iter().any(|(ids, rows)| ids.len() != rows.len()) {
            return None;
        }
        Some(groups.into_values().collect())
    }

    /// RFC 2328 section 9.4. A joining router cannot displace an eligible
    /// incumbent. Promote the surviving BDR when the DR leaves.
    fn election(&self, refs: &[Ref]) -> Result<Option<(Ref, Option<Ref>)>, &'static str> {
        let mut drs = BTreeSet::new();
        let mut backups = BTreeSet::new();
        let mut members = BTreeSet::new();
        let mut prior = false;
        for &r in refs {
            let p = &self.procs[r.0];
            let f = self.iface(r);
            if let Some(address) = f.addr.and_then(v4)
                && let Some(c) =
                    p.input
                        .collected
                        .get(&(p.cfg.vrf.clone(), p.version(), p.cfg.process.clone()))
                && c.router_id == p.rid
                && let Some(e) = c.elections.get(&(f.cfg.area, address))
            {
                prior = true;
                drs.extend(e.designated.iter().copied());
                backups.extend(e.backup.iter().copied());
                members.extend(e.members.iter().copied());
            }
        }
        let eligible = || {
            refs.iter()
                .copied()
                .filter(|r| self.iface(*r).cfg.priority > 0)
        };
        let rank = |r: &Ref| (self.iface(*r).cfg.priority, self.rid(*r));
        let claimed = |claims: &BTreeSet<RouterId>| {
            eligible()
                .filter(|r| claims.contains(&self.rid(*r)))
                .max_by_key(rank)
        };
        // The only other eligible member of a two-router network was
        // the backup unless a specific observation contradicts that.
        if backups.is_empty() && drs.len() == 1 && members.len() == 2 {
            backups.extend(members.difference(&drs).copied());
        }
        let dr = claimed(&drs);
        let backup = claimed(&backups);
        if prior
            && (drs.len() != 1 || (dr.is_none() && backups.len() != 1))
            && eligible().any(|a| {
                refs.iter()
                    .any(|&b| a != b && self.exchange_mismatch(a, b).is_some())
            })
        {
            return Err(
                "The previous OSPF election is unresolved and the MTU mismatch can change network membership.",
            );
        }
        let Some(dr) = dr.or(backup).or_else(|| eligible().max_by_key(rank)) else {
            return Ok(None);
        };
        let backup = backup
            .filter(|r| *r != dr)
            .or_else(|| eligible().filter(|r| *r != dr).max_by_key(rank));
        Ok(Some((dr, backup)))
    }

    /// The neighbours of each interface and the designated routers.
    fn adjacencies(&mut self) {
        let (pairs, unsettled, refused) = self.added_link_pairs();
        self.unsettled = unsettled;
        for (pi, detail) in refused {
            self.note(pi, "ospf-mtu-mismatch", detail);
        }
        // Direct L2 links (`far_ports`) pair 2 routed interfaces even when
        // their local VRF names differ (P2-20261218-50) or, for OSPFv3, when
        // their global IPv6 prefixes differ (RFC 5340 section 2.1, P2-20261218-60).
        let mut by_port: BTreeMap<(String, String, Version), Ref> = BTreeMap::new();
        for (pi, p) in self.procs.iter().enumerate() {
            if p.rid.is_none() {
                continue;
            }
            for (ii, f) in p.ifs.iter().enumerate() {
                if f.cfg.passive
                    || f.cfg.loopback
                    || f.cfg.network == NetworkType::Loopback
                    || p.input.added_links.contains_key(&f.cfg.name)
                {
                    continue;
                }
                by_port.insert((p.key.0.clone(), f.cfg.name.clone(), p.version()), (pi, ii));
            }
        }
        let mut direct_used: BTreeSet<Ref> = BTreeSet::new();
        let mut direct_pairs: Vec<[Ref; 2]> = Vec::new();
        for (&(_, ref name, ver), &a) in &by_port {
            if direct_used.contains(&a) {
                continue;
            }
            let Some((far_dev, far_name)) = self.procs[a.0].input.far_ports.get(name) else {
                continue;
            };
            let Some(&b) = by_port.get(&(far_dev.clone(), far_name.clone(), ver)) else {
                continue;
            };
            if a.0 == b.0 || direct_used.contains(&b) {
                continue;
            }
            // For OSPFv2, require matching IPv4 subnets (unless unnumbered).
            if ver == Version::V2 {
                let (pa, pb) = (self.iface(a).prefix, self.iface(b).prefix);
                if pa.is_some() && pb.is_some() && pa != pb {
                    continue;
                }
            }
            // A proven routed cable defines a segment even when another
            // site configures the very same transit prefix and VRF name.
            if !self.iface(a).cfg.unnumbered && !self.iface(b).cfg.unnumbered {
                direct_used.insert(a);
                direct_used.insert(b);
                direct_pairs.push([a, b]);
            }
        }
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
        enum Segment {
            Subnet,
            Direct(usize),
            Island(u16, String),
        }
        let mut segments: BTreeMap<(String, Version, Prefix, Segment), Vec<Ref>> = BTreeMap::new();
        for (pi, p) in self.procs.iter().enumerate() {
            if p.rid.is_none() {
                continue;
            }
            for (ii, f) in p.ifs.iter().enumerate() {
                if f.cfg.passive
                    || f.cfg.loopback
                    || f.cfg.network == NetworkType::Loopback
                    || p.input.added_links.contains_key(&f.cfg.name)
                    || direct_used.contains(&(pi, ii))
                {
                    continue;
                }
                let Some(prefix) = f.prefix else { continue };
                let segment = if p.input.bridge_islands.is_empty() {
                    Segment::Subnet
                } else {
                    p.input
                        .bridge_islands
                        .get(&(p.version(), f.cfg.name.clone()))
                        .map_or(Segment::Subnet, |(v, d)| Segment::Island(*v, d.clone()))
                };
                let vrf = if matches!(segment, Segment::Island(..)) {
                    // A VRF label has local significance only.
                    String::new()
                } else {
                    p.cfg.vrf.clone()
                };
                segments
                    .entry((vrf, p.version(), prefix, segment))
                    .or_default()
                    .push((pi, ii));
            }
        }
        // An unplaced interface might share any of the validated islands.
        // Preserve existing adjacencies and model one possible join per island.
        // An unmapped port cannot directly join two disjoint islands.
        let mut mixed = BTreeMap::<_, BTreeMap<_, Vec<Ref>>>::new();
        for ((_, version, prefix, segment), members) in &segments {
            if matches!(segment, Segment::Island(..)) {
                for &r in members {
                    mixed
                        .entry((self.procs[r.0].cfg.vrf.clone(), *version, *prefix))
                        .or_default()
                        .entry(segment.clone())
                        .or_default()
                        .push(r);
                }
            }
        }
        let mut uncertain = Vec::new();
        for ((vrf, version, prefix), islands) in mixed {
            let Some(unplaced) = segments.remove(&(vrf, version, prefix, Segment::Subnet)) else {
                continue;
            };
            // Several islands can have no compatible placed endpoint
            // for the same pair of unplaced ports. Emit that gap once.
            let mut reported = BTreeSet::new();
            for placed in islands.values() {
                let mut possible = BTreeMap::new();
                for &r in placed.iter().chain(&unplaced) {
                    let f = self.iface(r);
                    let key = (
                        f.cfg.area,
                        f.cfg.network,
                        self.procs[r.0].area_type(f.cfg.area),
                    );
                    possible.entry(key).or_insert_with(Vec::new).push(r);
                }
                for ((area, _, _), refs) in possible {
                    if refs.len() > 1
                        && refs.iter().any(|r| unplaced.contains(r))
                        && reported.insert(refs.clone())
                    {
                        uncertain.push(Unsettled {
                            ends: refs
                                .into_iter()
                                .filter_map(|r| {
                                    Some((r.0, self.procs[r.0].rid?, self.iface(r).cost))
                                })
                                .collect(),
                            area,
                            detail: format!(
                                "no proven bridge path for an unmapped interface in {prefix}"
                            ),
                        });
                    }
                }
            }
        }
        self.unsettled.extend(uncertain);
        let mut next_seg = 0usize;
        for pair in direct_pairs {
            let p = &self.procs[pair[0].0];
            let prefix = self
                .iface(pair[0])
                .prefix
                .or_else(|| self.iface(pair[1]).prefix)
                .unwrap_or_else(|| default_prefix(p.version()));
            segments
                .entry((
                    p.cfg.vrf.clone(),
                    p.version(),
                    prefix,
                    Segment::Direct(next_seg),
                ))
                .or_default()
                .extend(pair);
            next_seg += 1;
        }
        for pair in pairs {
            let p = &self.procs[pair[0].0];
            let prefix = self
                .iface(pair[0])
                .prefix
                .or_else(|| self.iface(pair[1]).prefix)
                .unwrap_or_else(|| default_prefix(p.version()));
            segments
                .entry((
                    p.cfg.vrf.clone(),
                    p.version(),
                    prefix,
                    Segment::Direct(next_seg),
                ))
                .or_default()
                .extend(pair);
            next_seg += 1;
        }
        for ((_, _, prefix, segment), members) in segments {
            let mut parts: BTreeMap<_, Vec<Ref>> = BTreeMap::new();
            for r in members {
                let f = self.iface(r);
                let key = (
                    f.cfg.area,
                    f.cfg.network,
                    self.procs[r.0].area_type(f.cfg.area),
                    self.timers(r),
                );
                let part = parts.entry(key).or_default();
                if part.iter().any(|m| m.0 == r.0) {
                    let name = f.cfg.name.clone();
                    self.note(
                        r.0,
                        "ospf-same-subnet",
                        format!(
                            "interface {name} is in {prefix} with another interface of the process, and it has no neighbour"
                        ),
                    );
                    continue;
                }
                part.push(r);
            }
            if parts.len() > 1 {
                let all: Vec<Ref> = parts.values().flatten().copied().collect();
                for r in all {
                    let name = self.iface(r).cfg.name.clone();
                    self.note(
                        r.0,
                        "ospf-adjacency-mismatch",
                        format!(
                            "the OSPF interfaces in {prefix} differ in the area, area type, network type or hello/dead timers, and interface {name} has neighbours only with the same values"
                        ),
                    );
                }
            }
            let parts = parts
                .into_iter()
                .flat_map(|(key, refs)| {
                    let split = matches!(segment, Segment::Subnet)
                        .then(|| self.observed_segments(&refs))
                        .flatten();
                    split
                        .unwrap_or_else(|| vec![refs])
                        .into_iter()
                        .map(move |part| (key, part))
                })
                .collect::<Vec<_>>();
            for ((area, network, _, _), refs) in parts {
                if refs.len() < 2 {
                    continue;
                }
                let (open, refs): (Vec<Ref>, Vec<Ref>) = refs
                    .into_iter()
                    .partition(|r| !self.undecided(*r).is_empty());
                let all: Vec<(usize, RouterId, u32)> = open
                    .iter()
                    .chain(&refs)
                    .filter_map(|r| Some((r.0, self.procs[r.0].rid?, self.iface(*r).cost)))
                    .collect();
                for r in &open {
                    for detail in self.undecided(*r).to_vec() {
                        self.unsettled.push(Unsettled {
                            ends: all.clone(),
                            area,
                            detail,
                        });
                    }
                }
                if refs.len() < 2 {
                    continue;
                }
                match network {
                    NetworkType::PointToPoint if refs.len() == 2 => {
                        let (r0, r1) = (refs[0], refs[1]);
                        if let Some(detail) = self.exchange_mismatch(r0, r1) {
                            self.note(r0.0, "ospf-mtu-mismatch", detail.clone());
                            self.note(r1.0, "ospf-mtu-mismatch", detail);
                        } else {
                            self.procs[r0.0].ifs[r0.1].link = Link::PointToPoint(r1);
                            self.procs[r1.0].ifs[r1.1].link = Link::PointToPoint(r0);
                        }
                    }
                    NetworkType::PointToPoint => {
                        for r in refs {
                            let name = self.iface(r).cfg.name.clone();
                            self.note(
                                r.0,
                                "ospf-point-to-point-ambiguous",
                                format!(
                                    "the point-to-point interface {name} has more than one router in {prefix}, and it has no neighbour"
                                ),
                            );
                        }
                    }
                    NetworkType::Broadcast => match self.election(&refs) {
                        Err(detail) => self.unsettled.push(Unsettled {
                            ends: all,
                            area,
                            detail: detail.into(),
                        }),
                        Ok(Some((dr, backup))) => {
                            let mut eligible = vec![dr];
                            let mut mismatches = Vec::new();
                            for &r in &refs {
                                if r == dr {
                                    continue;
                                }
                                if let Some(detail) = self.exchange_mismatch(dr, r) {
                                    mismatches.push((dr.0, r.0, detail));
                                } else {
                                    eligible.push(r);
                                }
                            }
                            for (p0, p1, detail) in mismatches {
                                self.note(p0, "ospf-mtu-mismatch", detail.clone());
                                self.note(p1, "ospf-mtu-mismatch", detail);
                            }
                            if eligible.len() >= 2 {
                                for &r in &eligible {
                                    self.procs[r.0].ifs[r.1].link = Link::Transit {
                                        dr,
                                        backup,
                                        members: eligible.clone(),
                                    };
                                }
                            }
                        }
                        Ok(None) => {
                            for r in refs {
                                let name = self.iface(r).cfg.name.clone();
                                self.note(
                                        r.0,
                                        "ospf-no-designated-router",
                                        format!(
                                            "each router in {prefix} has priority 0, and interface {name} has no neighbour"
                                        ),
                                    );
                            }
                        }
                    },
                    NetworkType::Loopback => {}
                }
            }
        }
        self.unnumbered_adjacencies();
    }

    /// The reciprocal cable identifies the remote process. Each router
    /// resolves the borrowed address in its own local VRF.
    fn unnumbered_adjacencies(&mut self) {
        let mut ends: BTreeMap<(&str, Version, &str), Vec<Ref>> = BTreeMap::new();
        for (pi, p) in self.procs.iter().enumerate() {
            if p.rid.is_none() {
                continue;
            }
            for (ii, f) in p.ifs.iter().enumerate() {
                if f.cfg.unnumbered && f.addr.is_some() && !f.cfg.passive {
                    ends.entry((p.key.0.as_str(), p.version(), f.cfg.name.as_str()))
                        .or_default()
                        .push((pi, ii));
                }
            }
        }
        let mut links = Vec::new();
        let mut notes = Vec::new();
        for (&(device, version, name), local) in &ends {
            let &[a] = local.as_slice() else {
                for &(pi, _) in local {
                    notes.push((
                        pi,
                        "ospf-point-to-point-ambiguous",
                        format!("Several OSPF processes use {name}."),
                    ));
                }
                continue;
            };
            let far = self.procs[a.0].input.far_ports.get(name);
            let b = far
                .filter(|(fd, _)| fd != device)
                .and_then(|(fd, fp)| ends.get(&(fd.as_str(), version, fp.as_str())))
                .and_then(|ports| match ports.as_slice() {
                    [b] => Some(b),
                    _ => None,
                });
            let back = b.and_then(|b| {
                let q = &self.procs[b.0];
                q.input.far_ports.get(&q.ifs[b.1].cfg.name)
            });
            let (Some(&b), Some((bd, bp))) = (b, back) else {
                notes.push((
                    a.0,
                    "ospf-unnumbered-no-neighbour",
                    format!(
                        "the unnumbered interface {name} has no link to an unnumbered OSPF interface of another router, and it has no neighbour"
                    ),
                ));
                continue;
            };
            if (bd.as_str(), bp.as_str()) != (device, name) {
                notes.push((
                    a.0,
                    "ospf-unnumbered-no-neighbour",
                    format!(
                        "the far port of the unnumbered interface {name} links to another port, and {name} has no neighbour"
                    ),
                ));
                continue;
            }
            if a > b {
                continue;
            }
            let (fa, fb) = (self.iface(a).cfg, self.iface(b).cfg);
            let same = fa.area == fb.area
                && self.timers(a) == self.timers(b)
                && self.procs[a.0].area_type(fa.area) == self.procs[b.0].area_type(fb.area)
                && fa.network == NetworkType::PointToPoint
                && fb.network == NetworkType::PointToPoint;
            if !same {
                for (r, f) in [(a, fa), (b, fb)] {
                    notes.push((
                        r.0,
                        "ospf-adjacency-mismatch",
                        format!(
                            "The area, area type, network type or timers prevent an adjacency on {}.",
                            f.name
                        ),
                    ));
                }
                continue;
            }
            if let Some(detail) = self.exchange_mismatch(a, b) {
                notes.push((a.0, "ospf-mtu-mismatch", detail.clone()));
                notes.push((b.0, "ospf-mtu-mismatch", detail));
                continue;
            }
            let (ua, ub) = (self.undecided(a).to_vec(), self.undecided(b).to_vec());
            if !ua.is_empty() || !ub.is_empty() {
                let all: Vec<(usize, RouterId, u32)> = [a, b]
                    .iter()
                    .filter_map(|r| Some((r.0, self.procs[r.0].rid?, self.iface(*r).cost)))
                    .collect();
                for detail in ua.into_iter().chain(ub) {
                    self.unsettled.push(Unsettled {
                        ends: all.clone(),
                        area: fa.area,
                        detail,
                    });
                }
                continue;
            }
            links.push((a, b));
        }
        for (pi, kind, detail) in notes {
            self.note(pi, kind, detail);
        }
        for (a, b) in links {
            self.procs[a.0].ifs[a.1].link = Link::PointToPoint(b);
            self.procs[b.0].ifs[b.1].link = Link::PointToPoint(a);
        }
    }

    /// The area instances and the AS of each process.
    fn scopes(&mut self) {
        for pi in 0..self.procs.len() {
            let n = self.uf.add();
            self.as_nodes.insert(pi, n);
            for a in self.procs[pi].areas() {
                let n = self.uf.add();
                self.nodes.insert((pi, a), n);
            }
        }
        let mut pairs = Vec::new();
        for (pi, p) in self.procs.iter().enumerate() {
            for f in &p.ifs {
                let other = match &f.link {
                    Link::Stub => continue,
                    Link::PointToPoint(r) => *r,
                    Link::Transit { dr, .. } => *dr,
                };
                pairs.push((pi, other.0, f.cfg.area));
            }
        }
        for (a, b, area) in pairs {
            self.uf.union(self.as_nodes[&a], self.as_nodes[&b]);
            if let (Some(x), Some(y)) = (self.nodes.get(&(a, area)), self.nodes.get(&(b, area))) {
                self.uf.union(*x, *y);
            }
        }
    }

    fn inst(&self, pi: usize, area: AreaId) -> Option<usize> {
        self.nodes.get(&(pi, area)).map(|n| self.uf.find(*n))
    }

    fn as_of(&self, pi: usize) -> usize {
        self.uf.find(self.as_nodes[&pi])
    }

    fn put(&mut self, pi: usize, area: AreaId, lsa: Lsa) {
        let Some(inst) = self.inst(pi, area) else {
            return;
        };
        let store = self.area_store.entry(inst).or_default().lsas_mut();
        let key = lsa.key();
        if store.contains_key(&key) {
            let detail = format!(
                "{} is also originated by another process, and the second is left out",
                lsa.describe(self.procs[pi].version())
            );
            let reach = match &lsa.body {
                Body::Summary { prefix, .. } => GapReach::Prefixes(vec![*prefix]),
                _ => GapReach::All,
            };
            self.area_conflicts.entry(inst).or_default().push(Gap {
                lsa_type: lsa.lsa_type,
                lsid: lsa.lsid,
                area: Some(area),
                reach,
                detail: detail.clone(),
            });
            self.note(pi, "ospf-duplicate-lsa", detail);
            return;
        }
        store.insert(key, lsa);
    }

    /// The router, network, link and intra-area-prefix LSAs.
    fn originate_intra(&mut self) {
        for pi in 0..self.procs.len() {
            if !self.procs[pi].originates() {
                continue;
            }
            for area in self.procs[pi].areas() {
                self.originate_area(pi, area);
            }
        }
    }

    fn originate_area(&mut self, pi: usize, area: AreaId) {
        let p = &self.procs[pi];
        let rid = p.rid.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let version = p.version();
        let mut links = Vec::new();
        let mut prefixes: Vec<(Prefix, u32)> = Vec::new();
        let mut lsas = Vec::new();
        let mut missing_link_local = Vec::new();
        for (ii, f) in p.ifs.iter().enumerate() {
            if f.cfg.area != area || f.cost_bound {
                continue;
            }
            let own = f.addr.and_then(v4);
            let loopback = f.cfg.network == NetworkType::Loopback;
            let stub = |prefix: Prefix, metric: u32| RouterLink {
                kind: LinkKind::Stub,
                id: v4(prefix.addr()).unwrap_or(Ipv4Addr::UNSPECIFIED),
                data: Some(mask(prefix.len())),
                metric,
                interface_id: None,
                neighbor_interface_id: None,
            };
            match (version, &f.link) {
                (Version::V2, Link::Stub) => {
                    if let Some(prefix) = f.prefix {
                        links.push(stub(prefix, f.cost));
                    }
                }
                (Version::V2, Link::PointToPoint(r)) => {
                    // An unnumbered interface states its interface index
                    // (RFC 2328 12.4.1.1).
                    let data = if f.cfg.unnumbered {
                        Some(Ipv4Addr::from(f.id))
                    } else {
                        own
                    };
                    links.push(RouterLink {
                        kind: LinkKind::PointToPoint,
                        id: self.rid(*r),
                        data,
                        metric: f.cost,
                        interface_id: None,
                        neighbor_interface_id: None,
                    });
                    if let Some(prefix) = f.prefix {
                        links.push(stub(prefix, f.cost));
                    }
                }
                (Version::V2, Link::Transit { dr, .. }) => {
                    links.push(RouterLink {
                        kind: LinkKind::Transit,
                        id: self
                            .iface(*dr)
                            .addr
                            .and_then(v4)
                            .unwrap_or(Ipv4Addr::UNSPECIFIED),
                        data: own,
                        metric: f.cost,
                        interface_id: None,
                        neighbor_interface_id: None,
                    });
                }
                (Version::V3, Link::Stub) => {
                    if let Some(prefix) = f.prefix {
                        prefixes.push((prefix, f.cost));
                    }
                }
                (Version::V3, Link::PointToPoint(r)) => {
                    links.push(RouterLink {
                        kind: LinkKind::PointToPoint,
                        id: self.rid(*r),
                        data: None,
                        metric: f.cost,
                        interface_id: Some(f.id),
                        neighbor_interface_id: Some(self.iface(*r).id),
                    });
                    if let Some(prefix) = f.prefix {
                        prefixes.push((prefix, f.cost));
                    }
                }
                (Version::V3, Link::Transit { dr, .. }) => {
                    links.push(RouterLink {
                        kind: LinkKind::Transit,
                        id: self.rid(*dr),
                        data: None,
                        metric: f.cost,
                        interface_id: Some(f.id),
                        neighbor_interface_id: Some(self.iface(*dr).id),
                    });
                }
            }
            for p in secondary_prefixes(version, f.cfg) {
                match (version, &f.link) {
                    (Version::V2, _) => links.push(stub(p, f.cost)),
                    (Version::V3, Link::Transit { .. }) => {}
                    (Version::V3, Link::Stub | Link::PointToPoint(_)) => {
                        prefixes.push((p, f.cost));
                    }
                }
            }
            if let Link::Transit { dr, members, .. } = &f.link
                && *dr == (pi, ii)
            {
                let mut attached: Vec<RouterId> = members.iter().map(|m| self.rid(*m)).collect();
                attached.sort();
                attached.dedup();
                match version {
                    Version::V2 => {
                        lsas.push(new_lsa(
                            LsaType::Network,
                            Some(area),
                            own.unwrap_or(Ipv4Addr::UNSPECIFIED),
                            rid,
                            Body::Network {
                                mask: f.prefix.map(|p| mask(p.len())),
                                attached,
                            },
                            f.cfg.span.clone(),
                        ));
                    }
                    Version::V3 => {
                        let lsid = Ipv4Addr::from(f.id);
                        lsas.push(new_lsa(
                            LsaType::Network,
                            Some(area),
                            lsid,
                            rid,
                            Body::Network {
                                mask: None,
                                attached,
                            },
                            f.cfg.span.clone(),
                        ));
                        let mut on_link: Vec<(Prefix, u32)> = members
                            .iter()
                            .flat_map(|m| {
                                let x = self.iface(*m);
                                x.prefix
                                    .into_iter()
                                    .chain(secondary_prefixes(version, x.cfg))
                            })
                            .map(|p| (p, 0))
                            .collect();
                        on_link.sort();
                        on_link.dedup();
                        lsas.push(new_lsa(
                            LsaType::IntraAreaPrefix,
                            Some(area),
                            lsid,
                            rid,
                            Body::IntraAreaPrefix {
                                reference: Reference::Network(f.id),
                                router: rid,
                                prefixes: on_link,
                            },
                            f.cfg.span.clone(),
                        ));
                    }
                }
            }
            if version == Version::V3 && !loopback {
                let address = p.input.link_local.get(&f.cfg.name).copied();
                if address.is_none() {
                    missing_link_local.push(f.cfg.name.clone());
                }
                self.link_store.insert(
                    (pi, ii),
                    new_lsa(
                        LsaType::Link,
                        Some(area),
                        Ipv4Addr::from(f.id),
                        rid,
                        Body::Link {
                            address,
                            prefixes: f
                                .prefix
                                .into_iter()
                                .chain(secondary_prefixes(version, f.cfg))
                                .collect(),
                            interface: None,
                        },
                        p.input
                            .link_local_spans
                            .get(&f.cfg.name)
                            .unwrap_or(&f.cfg.span)
                            .clone(),
                    ),
                );
            }
        }
        let span = p.cfg.span.clone();
        let router_lsid = match version {
            Version::V2 => rid,
            Version::V3 => Ipv4Addr::UNSPECIFIED,
        };
        lsas.insert(
            0,
            new_lsa(
                LsaType::Router,
                Some(area),
                router_lsid,
                rid,
                Body::Router { links },
                span.clone(),
            ),
        );
        if version == Version::V3 && !prefixes.is_empty() {
            prefixes.sort();
            prefixes.dedup_by(|b, a| a.0 == b.0);
            lsas.push(new_lsa(
                LsaType::IntraAreaPrefix,
                Some(area),
                Ipv4Addr::UNSPECIFIED,
                rid,
                Body::IntraAreaPrefix {
                    reference: Reference::Router,
                    router: rid,
                    prefixes,
                },
                span,
            ));
        }
        for name in missing_link_local {
            self.note(
                pi,
                "ospf-no-link-local",
                format!(
                    "interface {name} has no link-local address, and its link LSA has no address"
                ),
            );
        }
        for lsa in lsas {
            self.put(pi, area, lsa);
        }
    }

    /// The external routes of a process by prefix, and the reach and the
    /// text of each gap of the external LSAs that the process leaves out.
    fn externals(&mut self, pi: usize) -> (BTreeMap<Prefix, Ext>, Vec<(GapReach, String)>) {
        let p = &self.procs[pi];
        let version = p.version();
        let vrf = &p.cfg.vrf;
        let platform = p.input.platform;
        let rid = p.rid.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let connected_rule = OspfProfile::of(platform).connected_rule(version);
        let addresses = |f: &OspfInterface| -> Vec<(IpAddr, u8)> {
            f.address
                .into_iter()
                .chain(f.secondaries.iter().copied())
                .filter(|(a, len)| family_ok(version, *a) && *len <= max_len(*a))
                .collect()
        };
        let up_loopbacks = || {
            p.cfg
                .interfaces
                .iter()
                .filter(|f| f.up && f.network == NetworkType::Loopback)
                .flat_map(addresses)
        };
        // The connected routes that a redistribution of the connected
        // routes leaves out.
        let own: BTreeSet<Prefix> = match connected_rule {
            ConnectedRule::NoRoute => BTreeSet::new(),
            ConnectedRule::InterfaceSubnet => p
                .cfg
                .interfaces
                .iter()
                .filter(|f| f.up)
                .flat_map(addresses)
                .map(|(a, len)| Prefix::new(a, len))
                .collect(),
            ConnectedRule::NotKnown => p
                .cfg
                .interfaces
                .iter()
                .filter(|f| f.up)
                .flat_map(addresses)
                .map(|(a, len)| Prefix::new(a, len))
                .chain(up_loopbacks().map(|(a, _)| Prefix::host(a)))
                .collect(),
        };
        // The subnets of the up loopbacks with a prefix length shorter than
        // a host route, whose redistribution is not known.
        let unsure: BTreeSet<Prefix> = match connected_rule {
            ConnectedRule::NotKnown => up_loopbacks()
                .filter(|(a, len)| *len < max_len(*a))
                .map(|(a, len)| Prefix::new(a, len))
                .collect(),
            ConnectedRule::NoRoute | ConnectedRule::InterfaceSubnet => BTreeSet::new(),
        };
        let usable = |prefix: &Prefix| family_ok(version, prefix.addr()) && prefix.len() > 0;
        // The subnets of the up OSPF interfaces, each with true if the rule
        // of the profile takes a gateway in it as the forwarding address.
        let rule = OspfProfile::of(platform).forwarding_address;
        let ospf_nets: Vec<(Prefix, bool)> = p
            .cfg
            .interfaces
            .iter()
            .filter(|f| f.up && f.network != NetworkType::Loopback)
            .flat_map(|f| {
                let sets = match rule {
                    ForwardingRule::BroadcastNotPassive => {
                        !f.passive && f.network == NetworkType::Broadcast
                    }
                    ForwardingRule::AnyInterface => true,
                    ForwardingRule::Zero => false,
                };
                f.address
                    .into_iter()
                    .chain(f.secondaries.iter().copied())
                    .map(move |a| (a, sets))
            })
            .filter(|((a, len), _)| family_ok(version, *a) && *len <= max_len(*a))
            .map(|((a, len), sets)| (Prefix::new(a, len), sets))
            .collect();
        let mut out: BTreeMap<Prefix, Ext> = BTreeMap::new();
        let mut notes = Vec::new();
        let mut left = Vec::new();
        let ibgp = crate::bgp::BgpProfile::of(platform)
            .redistribute
            .ibgp_into_igp;
        for r in &p.cfg.redistribute {
            let bgp = match &r.source {
                Source::Bgp => p.input.bgp.get(vrf),
                _ => None,
            };
            let bgp_list: Option<Vec<Prefix>> = bgp.map(|b| {
                b.routes
                    .iter()
                    .filter(|(_, internal)| ibgp || !**internal)
                    .map(|(x, _)| *x)
                    .collect()
            });
            let list = match &r.source {
                Source::Connected => p.input.connected.get(vrf),
                Source::Static => p.input.statics.get(vrf),
                Source::Bgp if bgp_list.is_some() => bgp_list.as_ref(),
                Source::Bgp | Source::Other(_) => {
                    let word = match &r.source {
                        Source::Other(w) => w.as_str(),
                        _ => "bgp",
                    };
                    notes.push((
                        "ospf-redistribute-unknown",
                        format!(
                            "the redistribution of {word} is not evaluated, and its external LSAs are left out"
                        ),
                    ));
                    left.push((
                        GapReach::External,
                        format!("the external LSAs of the redistribution of {word} by {rid} are left out"),
                    ));
                    continue;
                }
            };
            let connected = r.source == Source::Connected;
            let prefixes: Vec<Prefix> = list
                .map(|l| {
                    l.iter()
                        .copied()
                        .filter(usable)
                        .filter(|x| !connected || !own.contains(x))
                        .collect()
                })
                .unwrap_or_default();
            if connected {
                let subnets: Vec<Prefix> = list
                    .into_iter()
                    .flatten()
                    .copied()
                    .filter(|x| unsure.contains(x))
                    .collect();
                if !subnets.is_empty() {
                    left.push((
                        GapReach::Prefixes(subnets),
                        format!(
                            "the external LSAs of the connected subnets of the loopbacks of {rid} are not known"
                        ),
                    ));
                }
            }
            if r.source == Source::Static {
                let unknown: Vec<Prefix> = p
                    .input
                    .static_gaps
                    .get(vrf)
                    .into_iter()
                    .flatten()
                    .copied()
                    .filter(usable)
                    .collect();
                if !unknown.is_empty() {
                    left.push((
                        GapReach::Prefixes(unknown),
                        format!(
                            "the external LSAs of the static routes of {rid} whose install is not known are left out"
                        ),
                    ));
                }
            }
            if let Some(b) = bgp {
                for range in b
                    .imports
                    .iter()
                    .filter(|g| family_ok(version, g.prefix.addr()) && g.max_len > 0)
                {
                    let mut external = range.clone();
                    external.min_len = external.min_len.max(1);
                    left.push((GapReach::Import(external), range.reason.to_string()));
                }
                let unknown: Vec<Prefix> = b.unknown.iter().copied().filter(usable).collect();
                if !unknown.is_empty() {
                    left.push((
                        GapReach::Prefixes(unknown),
                        format!(
                            "the external LSAs of the unknown bgp routes of {rid} are left out"
                        ),
                    ));
                }
            }
            if let Some(map) = &r.route_map {
                let word = match r.source {
                    Source::Connected => "connected",
                    Source::Bgp => "bgp",
                    _ => "static",
                };
                let text: Vec<String> = prefixes.iter().map(|x| x.to_string()).collect();
                notes.push((
                    "ospf-redistribute-unknown",
                    format!(
                        "the redistribution of {word} with the route-map {map} is not evaluated, and the external LSAs of the prefixes {} are left out",
                        text.join(", ")
                    ),
                ));
                if !prefixes.is_empty() {
                    left.push((
                        GapReach::Prefixes(prefixes),
                        format!(
                            "the external LSAs of the redistribution of {word} with the route-map {map} by {rid} are left out"
                        ),
                    ));
                }
                continue;
            }
            let Some(metric) = r
                .metric
                .or_else(|| redistribute_metric(platform, &r.source))
            else {
                let word = match r.source {
                    Source::Connected => "connected",
                    Source::Bgp => "bgp",
                    _ => "static",
                };
                let text: Vec<String> = prefixes.iter().map(|x| x.to_string()).collect();
                notes.push((
                    "ospf-redistribute-unknown",
                    format!(
                        "the redistribution of {word} has no metric and the default metric of the platform is not known, and the external LSAs of the prefixes {} are left out",
                        text.join(", ")
                    ),
                ));
                if !prefixes.is_empty() {
                    left.push((
                        GapReach::Prefixes(prefixes),
                        format!(
                            "the external LSAs of the redistribution of {word} with no metric by {rid} are left out"
                        ),
                    ));
                }
                continue;
            };
            // A gateway in the subnet of an up OSPF interface that is not a
            // loopback can be the forwarding address of the LSA.
            let gateways = |prefix: &Prefix| -> Option<&BTreeSet<IpAddr>> {
                match r.source {
                    Source::Static => p.input.static_gateways.get(vrf)?.get(prefix),
                    Source::Bgp => bgp?.next_hops.get(prefix),
                    _ => None,
                }
            };
            // The forwarding address of each prefix: `Ok(None)` for none,
            // `Ok(Some(_))` for the one gateway that the rule takes, and
            // `Err(())` when the address is not known.
            let forwarding = |prefix: &Prefix| -> Result<Option<IpAddr>, ()> {
                let Some(g) = gateways(prefix) else {
                    return Ok(None);
                };
                let on: Vec<(IpAddr, bool)> = g
                    .iter()
                    .filter_map(|a| {
                        let nets: Vec<bool> = ospf_nets
                            .iter()
                            .filter(|(n, _)| n.contains(*a))
                            .map(|(_, sets)| *sets)
                            .collect();
                        (!nets.is_empty()).then(|| (*a, nets.iter().all(|x| *x)))
                    })
                    .collect();
                match on.as_slice() {
                    [] => Ok(None),
                    _ if on.iter().all(|(_, sets)| !sets) => Ok(None),
                    [(a, true)] if g.len() == 1 => Ok(Some(*a)),
                    _ => Err(()),
                }
            };
            let mut with_fa: Vec<(Prefix, Option<IpAddr>)> = Vec::new();
            let mut no_fa: Vec<Prefix> = Vec::new();
            for prefix in prefixes {
                match forwarding(&prefix) {
                    Ok(fa) => with_fa.push((prefix, fa)),
                    Err(()) => no_fa.push(prefix),
                }
            }
            if !no_fa.is_empty() {
                let word = match r.source {
                    Source::Bgp => "bgp",
                    _ => "static",
                };
                left.push((
                    GapReach::Prefixes(no_fa),
                    format!(
                        "the external LSAs of the {word} routes of {rid} with a forwarding address that is not known are left out"
                    ),
                ));
            }
            for (prefix, forwarding) in with_fa {
                let gateways = gateways(&prefix).cloned().unwrap_or_default();
                out.entry(prefix).or_insert(Ext {
                    default: None,
                    tag: r.tag.or_else(|| {
                        if platform == Platform::Iosxe && r.source == Source::Bgp {
                            bgp?.remote_as.get(&prefix).copied()
                        } else {
                            Some(0)
                        }
                    }),
                    metric,
                    metric_type: r.metric_type.unwrap_or(2),
                    connected: r.source == Source::Connected,
                    forwarding,
                    gateways,
                    span: r.span.clone(),
                });
            }
        }
        let collected_default = p
            .input
            .collected
            .get(&(vrf.clone(), version, p.cfg.process.clone()))
            .filter(|c| c.router_id.is_none_or(|id| id == rid))
            .and_then(|c| {
                let (metric, kind) = c.default_originate?;
                Some((metric, kind, c))
            });
        if let Some(d) = &p.cfg.default_originate {
            let configured = d
                .route_map
                .as_ref()
                .filter(|_| platform == Platform::Nxos)
                .and_then(|name| p.input.default_maps.get(name));
            let key = (vrf.clone(), version);
            let prefix = default_prefix(version);
            let bgp = p.input.bgp.get(vrf);
            let active = d.always
                || p.input.default_route.contains(&key)
                || bgp.is_some_and(|b| b.routes.contains_key(&prefix));
            if configured.is_some_and(|map| !map.permit) {
                // A denied default stays absent even if the RIB is incomplete.
            } else if !active
                && (p.input.default_route_unknown.contains(&key)
                    || bgp.is_some_and(|b| {
                        b.unknown.contains(&prefix)
                            || b.imports.iter().any(|range| range.includes(prefix))
                    }))
            {
                notes.push((
                    "ospf-default-unknown",
                    "the default route of the route table is not known, and its external LSA is left out".to_string(),
                ));
                left.push((GapReach::Prefixes(vec![default_prefix(version)]), {
                    let cause = if p.input.default_route_unknown.contains(&key) {
                        "the route table is incomplete"
                    } else if bgp.is_some_and(|b| b.unknown.contains(&prefix)) {
                        "the BGP default route is unknown"
                    } else {
                        bgp.and_then(|b| b.imports.iter().find(|range| range.includes(prefix)))
                            .map_or("the BGP import is unknown", |range| range.reason.as_ref())
                    };
                    format!(
                        "the external LSA of the default route by {rid} is left out because {cause}"
                    )
                }));
            } else if let (None, Some(_), Platform::Nxos, true, Some((metric, kind, c))) = (
                configured,
                &d.route_map,
                platform,
                active,
                collected_default,
            ) {
                out.insert(
                    default_prefix(version),
                    Ext {
                        default: Some(super::DefaultEvidence {
                            borrowed: true,
                            spans: c.default_originate_spans.clone(),
                            tag_choices: c.default_tag_choices.clone(),
                        }),
                        metric,
                        tag: c.default_originate_tag,
                        metric_type: kind.number(),
                        connected: false,
                        forwarding: None,
                        gateways: BTreeSet::new(),
                        span: d.span.clone(),
                    },
                );
            } else if let Some(map) = &d.route_map
                && configured.is_none()
            {
                notes.push((
                    "ospf-default-unknown",
                    format!(
                        "the default route with the route-map {map} is not evaluated, and its external LSA is left out"
                    ),
                ));
                left.push((
                    GapReach::Prefixes(vec![default_prefix(version)]),
                    format!(
                        "the external LSA of the default route with the route-map {map} by {rid} is left out"
                    ),
                ));
            } else if active {
                match configured
                    .and_then(|m| m.metric)
                    .or(d.metric)
                    .or_else(|| OspfProfile::of(platform).default_originate_metric(d.always))
                {
                    Some(metric) => {
                        out.insert(
                            default_prefix(version),
                            Ext {
                                default: configured.map(|m| super::DefaultEvidence {
                                    borrowed: false,
                                    spans: vec![m.span.clone()],
                                    tag_choices: None,
                                }),
                                metric,
                                tag: Some(configured.and_then(|m| m.tag).unwrap_or(0)),
                                metric_type: configured
                                    .and_then(|m| m.metric_type)
                                    .map(ExternalType::number)
                                    .or(d.metric_type)
                                    .unwrap_or(2),
                                connected: false,
                                forwarding: None,
                                gateways: BTreeSet::new(),
                                span: d.span.clone(),
                            },
                        );
                    }
                    None => {
                        notes.push((
                            "ospf-default-unknown",
                            "the default route has no metric and the default metric of the platform is not known, and its external LSA is left out".to_string(),
                        ));
                        left.push((
                            GapReach::Prefixes(vec![default_prefix(version)]),
                            format!(
                                "the external LSA of the default route with no metric by {rid} is left out"
                            ),
                        ));
                    }
                }
            }
        }
        for (kind, detail) in notes {
            self.note(pi, kind, detail);
        }
        (out, left)
    }

    /// The forwarding address of the NSSA LSAs with the P bit of a process
    /// in an NSSA (RFC 3101 2.3), or `None` when it is not known.
    ///
    /// - IOS-XE and NX-OS (Cisco documents 200066 and 200979) and IOS-XR
    ///   (RFC 3101 2.3): the address of a loopback in the area, else of an
    ///   interface. Only 1 loopback, or with no loopback 1 interface, decides
    ///   it.
    /// - FRR: the address of the first interface in the area
    ///   (`ospfd/ospf_lsa.c` `ospf_get_nssa_ip`). Only 1 interface decides
    ///   it.
    fn nssa_forwarding_address(&self, pi: usize, area: AreaId) -> Option<IpAddr> {
        let p = &self.procs[pi];
        let addrs = |loopback: Option<bool>| -> BTreeSet<IpAddr> {
            p.ifs
                .iter()
                .filter(|f| f.cfg.area == area)
                .filter(|f| {
                    loopback.is_none_or(|l| {
                        (f.cfg.network == NetworkType::Loopback || f.cfg.loopback) == l
                    })
                })
                .filter_map(|f| f.addr)
                .collect()
        };
        let one = |set: BTreeSet<IpAddr>| (set.len() == 1).then(|| set.first().copied()).flatten();
        match p.input.platform {
            Platform::Iosxe | Platform::Iosxr | Platform::Nxos => {
                let loopbacks = addrs(Some(true));
                if loopbacks.is_empty() {
                    one(addrs(Some(false)))
                } else {
                    one(loopbacks)
                }
            }
            Platform::FrrTraditional | Platform::FrrDatacenter => one(addrs(None)),
        }
    }

    /// The gaps of each left-out process with a router ID: a gap of its
    /// interface prefixes and its redistributed prefixes in each of its
    /// areas, and a gap of AS-external LSAs when it redistributes from a
    /// source that is not evaluated or has `default-information originate`.
    fn left_out_gaps(&mut self) {
        for pi in 0..self.procs.len() {
            let p = &self.procs[pi];
            let Some(rid) = p.rid else { continue };
            if !p.left_out {
                continue;
            }
            let version = p.version();
            let vrf = &p.cfg.vrf;
            let mut prefixes: BTreeSet<Prefix> = p
                .ifs
                .iter()
                .flat_map(|f| {
                    f.prefix
                        .into_iter()
                        .chain(secondary_prefixes(version, f.cfg))
                })
                .collect();
            let mut external = p.cfg.default_originate.is_some();
            for r in &p.cfg.redistribute {
                let list = match &r.source {
                    Source::Connected => p.input.connected.get(vrf),
                    Source::Static => {
                        external |= p
                            .input
                            .static_gaps
                            .get(vrf)
                            .into_iter()
                            .flatten()
                            .any(|x| family_ok(version, x.addr()) && x.len() > 0);
                        p.input.statics.get(vrf)
                    }
                    Source::Bgp | Source::Other(_) => {
                        external = true;
                        continue;
                    }
                };
                prefixes.extend(
                    list.into_iter()
                        .flatten()
                        .copied()
                        .filter(|x| family_ok(version, x.addr()) && x.len() > 0),
                );
            }
            let areas = p.areas();
            // The NSSAs of the process. Its type 7 LSAs of the sources that
            // are not known are gaps of each NSSA, because the routers of an
            // NSSA do not read the gaps of the AS.
            let nssas: BTreeSet<AreaId> = areas
                .iter()
                .copied()
                .filter(|a| p.cfg.areas.get(a).is_some_and(|x| x.kind == AreaType::Nssa))
                .collect();
            let mut procs = BTreeSet::from([pi]);
            for a in areas {
                procs.extend(self.gap_procs(pi, a));
                if external && nssas.contains(&a) {
                    self.spread_gap(
                        pi,
                        a,
                        LsaType::NssaExternal,
                        GapReach::External,
                        format!(
                            "the process of {rid} is left out, and its NSSA LSAs are not known"
                        ),
                    );
                }
                if !prefixes.is_empty() {
                    self.spread_gap(
                        pi,
                        a,
                        LsaType::Router,
                        GapReach::Prefixes(prefixes.iter().copied().collect()),
                        format!(
                            "the process of {rid} is left out, and the routes of its interface prefixes and its redistributed prefixes are not known"
                        ),
                    );
                }
            }
            if external {
                let gap = self.stated(
                    pi,
                    LsaType::External,
                    None,
                    GapReach::External,
                    format!(
                        "the process of {rid} is left out, and its AS-external LSAs are not known"
                    ),
                );
                let ases: BTreeSet<usize> = procs.iter().map(|q| self.as_of(*q)).collect();
                for as_id in ases {
                    self.as_gaps.entry(as_id).or_default().push(gap.clone());
                }
            }
        }
    }

    /// The AS-external LSAs and the NSSA LSAs, and the gaps of the external
    /// LSAs that the processes leave out.
    fn originate_externals(&mut self) {
        for pi in 0..self.procs.len() {
            if !self.procs[pi].originates() {
                continue;
            }
            let (exts, left) = self.externals(pi);
            if exts.is_empty() && left.is_empty() {
                continue;
            }
            let p = &self.procs[pi];
            let rid = p.rid.unwrap_or(Ipv4Addr::UNSPECIFIED);
            let version = p.version();
            let frr_ospfd = p.profile.frr_ospfd(version);
            let areas = p.areas();
            let normal = areas.iter().any(|a| p.area_type(*a) == AreaType::Normal);
            let nssas: Vec<AreaId> = areas
                .iter()
                .copied()
                .filter(|a| p.area_type(*a) == AreaType::Nssa)
                .collect();
            if !normal && nssas.is_empty() {
                self.note(
                    pi,
                    "ospf-external-not-flooded",
                    "the process redistributes routes and attaches to no normal area and no NSSA, and it originates no external LSA".to_string(),
                );
                continue;
            }
            let lsa = |lsa_type,
                       area,
                       prefix: Prefix,
                       e: &Ext,
                       forwarding: Option<IpAddr>,
                       p_bit: bool| {
                new_lsa(
                    lsa_type,
                    area,
                    Ipv4Addr::UNSPECIFIED,
                    rid,
                    Body::External {
                        prefix,
                        metric: e.metric,
                        metric_type: Some(e.metric_type),
                        forwarding,
                        tag: e.tag,
                        p_bit,
                    },
                    e.span.clone(),
                )
            };
            let mut ordered_exts: Vec<(Prefix, &Ext)> =
                exts.iter().map(|(prefix, e)| (*prefix, e)).collect();
            if version == Version::V2 {
                ordered_exts.sort_by_key(|(prefix, _)| (Reverse(prefix.len()), *prefix));
            }
            let mut lost = Vec::new();
            if normal {
                self.asbrs.insert(pi);
                let as_id = self.as_of(pi);
                let store = self.as_store.entry(as_id).or_default().lsas_mut();
                let mut as_lost = Vec::new();
                for &(prefix, e) in &ordered_exts {
                    if !add_prefix_lsa(
                        store,
                        &mut self.v3_lsid,
                        as_id,
                        version,
                        lsa(LsaType::External, None, prefix, e, e.forwarding, false),
                    ) {
                        as_lost.push(prefix);
                    } else if let Some(evidence) = &e.default {
                        Arc::make_mut(self.defaults.entry(as_id).or_default())
                            .insert(rid, evidence.clone());
                    }
                }
                if !as_lost.is_empty() {
                    self.as_gap(
                        pi,
                        GapReach::Prefixes(as_lost.clone()),
                        format!(
                            "the external LSAs of {rid} with a taken link-state ID are left out"
                        ),
                    );
                }
                lost.extend(as_lost);
                for (reach, detail) in &left {
                    self.as_gap(pi, reach.clone(), detail.clone());
                }
            }
            for a in nssas {
                let Some(inst) = self.inst(pi, a) else {
                    continue;
                };
                let p_bit = !normal;
                let forwarding = if p_bit {
                    self.nssa_forwarding_address(pi, a)
                } else {
                    None
                };
                if p_bit && forwarding.is_none() {
                    self.note(
                        pi,
                        "ospf-nssa-no-forwarding-address",
                        format!("the process has no known forwarding address in the NSSA {a}, and it originates no NSSA LSA into it"),
                    );
                    if !exts.is_empty() {
                        self.spread_gap(
                            pi,
                            a,
                            LsaType::NssaExternal,
                            GapReach::Prefixes(exts.keys().copied().collect()),
                            format!(
                                "the process of {rid} has no known forwarding address in the NSSA {a}, and its NSSA LSAs are left out"
                            ),
                        );
                    }
                    for (reach, detail) in &left {
                        self.spread_gap(
                            pi,
                            a,
                            LsaType::NssaExternal,
                            reach.clone(),
                            detail.clone(),
                        );
                    }
                    continue;
                }
                let nssa_nets: Vec<Prefix> = self.procs[pi]
                    .cfg
                    .interfaces
                    .iter()
                    .filter(|f| f.up && f.area == a && f.network != NetworkType::Loopback)
                    .flat_map(|f| f.address.into_iter().chain(f.secondaries.iter().copied()))
                    .filter(|(x, len)| family_ok(version, *x) && *len <= max_len(*x))
                    .map(|(x, len)| Prefix::new(x, len))
                    .collect();
                let store = self.area_store.entry(inst).or_default().lsas_mut();
                let mut area_lost = Vec::new();
                let mut fa_unknown = Vec::new();
                let mut gateway_fa = Vec::new();
                for &(prefix, e) in &ordered_exts {
                    let is_default = prefix.len() == 0;
                    // FRR 9.1 ospf_install_flood_nssa also sets the P bit
                    // and forwarding address on an internal ASBR's default.
                    let (fa, pb) = if is_default && !frr_ospfd {
                        (None, false)
                    } else {
                        (forwarding, p_bit)
                    };
                    if !add_prefix_lsa(
                        store,
                        &mut self.v3_lsid,
                        inst,
                        version,
                        lsa(LsaType::NssaExternal, Some(a), prefix, e, fa, pb),
                    ) {
                        area_lost.push(prefix);
                        continue;
                    }
                    let on_nssa = e
                        .gateways
                        .iter()
                        .any(|g| nssa_nets.iter().any(|n| n.contains(*g)));
                    if !is_default && p_bit && !e.connected {
                        fa_unknown.push(prefix);
                    }
                    if !is_default && !p_bit && on_nssa {
                        gateway_fa.push(prefix);
                    }
                }
                if !gateway_fa.is_empty() {
                    self.area_gap(
                        pi,
                        a,
                        LsaType::NssaExternal,
                        GapReach::Prefixes(gateway_fa),
                        format!(
                            "the routes of {rid} have a gateway in the NSSA {a}, and the forwarding addresses of their NSSA LSAs are not known"
                        ),
                    );
                }
                if !area_lost.is_empty() {
                    self.area_gap(
                        pi,
                        a,
                        LsaType::NssaExternal,
                        GapReach::Prefixes(area_lost.clone()),
                        format!("the NSSA LSAs of {rid} with a taken link-state ID are left out"),
                    );
                }
                lost.extend(area_lost);
                if !fa_unknown.is_empty() {
                    self.area_gap(
                        pi,
                        a,
                        LsaType::NssaExternal,
                        GapReach::Prefixes(fa_unknown),
                        format!(
                            "the forwarding addresses of the NSSA LSAs for non-connected routes of {rid} are not known"
                        ),
                    );
                }
                for (reach, detail) in &left {
                    self.area_gap(pi, a, LsaType::NssaExternal, reach.clone(), detail.clone());
                }
            }
            self.lsid_notes(pi, lost);
        }
    }

    /// RFC 3101 3.1 and 3.2: the translator of each NSSA is the NSSA border
    /// router with the highest router ID that the NSSA calculation of each
    /// other originating router of the NSSA reaches. It translates the NSSA
    /// LSAs of its routes with the P bit, including the default on FRR
    /// OSPFv2 (ospf_abr_translate_nssa), into
    /// AS-external LSAs. It does not translate a prefix that an ASBR also
    /// originates in an AS-external LSA, and that prefix is a gap. The gaps
    /// of the NSSA in the calculation of the translator are gaps of the AS.
    /// The AS has a gap of AS-external LSAs, and no LSA is translated, when a
    /// border router with a higher router ID than the translator is left out
    /// or is not reached by a calculation with a gap, or when no border
    /// router is reached.
    fn translate_nssa(&mut self) {
        let mut borders: BTreeMap<usize, Vec<(RouterId, usize, AreaId)>> = BTreeMap::new();
        for (pi, p) in self.procs.iter().enumerate() {
            let Some(rid) = p.rid else { continue };
            let areas = p.areas();
            if !p.active_backbone() || areas.len() < 2 {
                continue;
            }
            for a in areas {
                if p.area_type(a) != AreaType::Nssa {
                    continue;
                }
                if let Some(inst) = self.inst(pi, a) {
                    borders.entry(inst).or_default().push((rid, pi, a));
                }
            }
        }
        let mut originated: BTreeSet<(usize, Prefix)> = self
            .as_store
            .iter()
            .flat_map(|(as_id, store)| {
                let as_id = *as_id;
                store
                    .lsas()
                    .values()
                    .filter_map(|l| prefix_of(&l.body))
                    .map(move |x| (as_id, x))
            })
            .collect();
        for (inst, mut list) in borders {
            list.sort_by(|x, y| y.cmp(x));
            let Some(&(_, first, a)) = list.first() else {
                continue;
            };
            let members: Vec<usize> = self
                .nodes
                .keys()
                .filter(|&&(q, x)| {
                    x == a && self.procs[q].originates() && self.inst(q, a) == Some(inst)
                })
                .map(|&(q, _)| q)
                .collect();
            let area_version = self.procs[first].version();
            let (comp_of, comp_dangling) = nssa_reachability(
                self.area_store.get(&inst).map(|s| s.lsas()),
                a,
                area_version,
            );
            let wide_gap_lsids: Vec<Ipv4Addr> = self
                .area_gaps
                .get(&inst)
                .into_iter()
                .flatten()
                .filter(|g| {
                    matches!(
                        g.reach,
                        GapReach::All | GapReach::FromCost(_) | GapReach::Adjacency(_)
                    )
                })
                .map(|g| g.lsid)
                .collect();
            let mut elected = None;
            let mut unknown = None;
            for &(rid, pi, _) in &list {
                if self.procs[pi].left_out {
                    unknown = Some((
                        pi,
                        format!(
                            "the NSSA border router {rid} of area {a} is left out, and the NSSA translator of area {a} and its AS-external LSAs are not known"
                        ),
                    ));
                    break;
                }
                let abr_comp = comp_of.get(&rid).copied();
                let mut missed = false;
                let mut any_hidden = false;
                for &q in &members {
                    if q == pi {
                        continue;
                    }
                    let q_rid = self.procs[q].rid.unwrap_or(Ipv4Addr::UNSPECIFIED);
                    let reached = abr_comp.is_some() && comp_of.get(&q_rid).copied() == abr_comp;
                    if !reached {
                        missed = true;
                        let hidden = comp_of.get(&q_rid).is_none_or(|&c| comp_dangling[c])
                            || wide_gap_lsids.iter().any(|&id| id != q_rid);
                        if hidden {
                            any_hidden = true;
                        }
                    }
                }
                if !missed {
                    elected = Some((rid, pi));
                    break;
                }
                if any_hidden {
                    unknown = Some((
                        pi,
                        format!(
                            "the NSSA border router {rid} of area {a} is not reached past a gap of the database, and the NSSA translator of area {a} and its AS-external LSAs are not known"
                        ),
                    ));
                    break;
                }
            }
            let Some((rid, pi)) = elected else {
                let (gp, detail) = unknown.unwrap_or_else(|| {
                    (
                        first,
                        format!(
                            "no NSSA border router of area {a} is reached in the NSSA, and the NSSA translator of area {a} and its AS-external LSAs are not known"
                        ),
                    )
                });
                self.as_wide_gap(gp, GapReach::External, detail);
                continue;
            };
            let version = self.procs[pi].version();
            let db = self.assemble(pi, &BTreeSet::from([a]), false);
            let calc = compute(&db, rid, &self.procs[pi].profile);
            let as_id = self.as_of(pi);
            let mut wide = false;
            let mut prefixes: BTreeSet<Prefix> = BTreeSet::new();
            for g in &calc.gaps {
                match &g.reach {
                    GapReach::Prefixes(p) => prefixes.extend(p.iter().copied()),
                    GapReach::Import(_) => self.as_gap(pi, g.reach.clone(), g.detail.clone()),
                    _ => wide = true,
                }
            }
            let mut lsas = Vec::new();
            for r in &calc.routes {
                if r.lsa_type != Some(LsaType::NssaExternal)
                    || r.unknown.is_some()
                    || (r.prefix.len() == 0 && !self.procs[pi].profile.frr_ospfd(version))
                {
                    continue;
                }
                let tied: BTreeSet<RouterId> = calc
                    .external_advertisers
                    .get(&r.prefix)
                    .into_iter()
                    .flatten()
                    .copied()
                    .chain(r.advertising_router)
                    .collect();
                let Some(source) = self.area_store.get(&inst).and_then(|s| {
                    s.lsas()
                        .values()
                        .filter(|l| {
                            l.lsa_type == LsaType::NssaExternal
                                && tied.contains(&l.adv_router)
                                && matches!(
                                    l.body,
                                    Body::External {
                                        prefix,
                                        p_bit: true,
                                        forwarding: Some(fa),
                                        ..
                                    } if prefix == r.prefix && !fa.is_unspecified()
                                )
                        })
                        .max_by_key(|l| l.adv_router)
                }) else {
                    continue;
                };
                if originated.contains(&(as_id, r.prefix)) {
                    prefixes.insert(r.prefix);
                    continue;
                }
                let mut body = source.body.clone();
                if let Body::External { prefix, p_bit, .. } = &mut body {
                    *prefix = r.prefix;
                    *p_bit = false;
                }
                lsas.push(new_lsa(
                    LsaType::External,
                    None,
                    Ipv4Addr::UNSPECIFIED,
                    rid,
                    body,
                    source.span.clone(),
                ));
            }
            if version == Version::V2 {
                lsas.sort_by_key(|l| {
                    let p = prefix_of(&l.body);
                    (Reverse(p.map_or(0, |x| x.len())), p)
                });
            }
            let mut lost = Vec::new();
            if !lsas.is_empty() {
                self.asbrs.insert(pi);
                let store = self.as_store.entry(as_id).or_default().lsas_mut();
                for l in lsas {
                    let prefix = prefix_of(&l.body);
                    if add_prefix_lsa(store, &mut self.v3_lsid, as_id, version, l) {
                        if let Some(prefix) = prefix {
                            originated.insert((as_id, prefix));
                        }
                    } else if let Some(prefix) = prefix {
                        lost.push(prefix);
                    }
                }
            }
            prefixes.extend(lost.iter().copied());
            prefixes.retain(|x| x.len() > 0);
            self.lsid_notes(pi, lost);
            if wide {
                self.as_gap(
                    pi,
                    GapReach::External,
                    format!(
                        "the routes of the NSSA LSAs of area {a} at the translator {rid} depend on a gap of the database, and its AS-external LSAs are not known"
                    ),
                );
            }
            if !prefixes.is_empty() {
                self.as_gap(
                    pi,
                    GapReach::Prefixes(prefixes.into_iter().collect()),
                    format!(
                        "the translation of the NSSA LSAs of area {a} by {rid} is not known for these prefixes"
                    ),
                );
            }
        }
    }

    fn lsid_notes(&mut self, pi: usize, lost: Vec<Prefix>) {
        for prefix in lost {
            self.note(
                pi,
                "ospf-lsid-collision",
                format!("the link-state ID of {prefix} is taken, and its LSA is left out"),
            );
        }
    }

    /// The database of a process over the LSAs of `areas`, with the
    /// AS-external LSAs when `externals` is true.
    fn assemble(&self, pi: usize, areas: &BTreeSet<AreaId>, externals: bool) -> Database {
        let p = &self.procs[pi];
        let version = p.version();
        let mut db = Database::new(version, &p.cfg.vrf, &p.cfg.process);
        db.max_paths = p.cfg.max_paths;
        db.own_stubs = p
            .unknown_stubs
            .iter()
            .filter(|(a, ..)| areas.contains(a))
            .map(|(_, prefix, _)| *prefix)
            .collect();
        db.router_id = p.rid;
        db.area_types = p.cfg.areas.iter().map(|(a, x)| (*a, x.kind)).collect();
        db.no_summary = db
            .area_types
            .keys()
            .copied()
            .filter(|a| p.no_summary(*a))
            .collect();
        for a in p.areas() {
            db.area_types.entry(a).or_insert(AreaType::Normal);
        }
        let link_local = |r: Ref| -> Option<Ipv6Addr> {
            let q = &self.procs[r.0];
            q.input.link_local.get(&q.ifs[r.1].cfg.name).copied()
        };
        for (ii, f) in p.ifs.iter().enumerate() {
            let address = match version {
                Version::V2 if f.cfg.unnumbered => None,
                Version::V2 => f
                    .cfg
                    .address
                    .filter(|(a, _)| a.is_ipv4())
                    .map(|(a, l)| (a, Some(l))),
                Version::V3 => link_local((pi, ii)).map(|a| (IpAddr::V6(a), None)),
            };
            let mut prefixes = Vec::new();
            if let Some(prefix) = f.prefix {
                prefixes.push(prefix);
            }
            prefixes.extend(secondary_prefixes(version, f.cfg));
            let mut extra_addresses = Vec::new();
            match version {
                Version::V2 => {
                    for &(a, _) in &f.cfg.secondaries {
                        if a.is_ipv4() {
                            extra_addresses.push(a);
                        }
                    }
                }
                Version::V3 => {
                    for (a, _) in f.cfg.address.iter().chain(f.cfg.secondaries.iter()) {
                        if let IpAddr::V6(v6) = *a
                            && v6.segments()[0] & 0xffc0 != 0xfe80
                        {
                            extra_addresses.push(*a);
                        }
                    }
                }
            }
            db.interfaces.push(Interface {
                name: f.cfg.name.clone(),
                area: Some(f.cfg.area),
                address,
                prefixes,
                extra_addresses,
                interface_id: (version == Version::V3 || f.cfg.unnumbered).then_some(f.id),
                cost: (!f.cost_bound).then_some(f.cost),
                span: f.cfg.span.clone(),
            });
            if p.rid.is_none() {
                continue;
            }
            let (others, dr, bdr) = match &f.link {
                Link::Stub => (Vec::new(), None, None),
                Link::PointToPoint(r) => (vec![*r], None, None),
                Link::Transit {
                    dr,
                    backup,
                    members,
                } => (members.clone(), Some(*dr), *backup),
            };
            let elected = |r: Ref| Some(r) == dr || Some(r) == bdr;
            for r in others.iter().copied().filter(|r| *r != (pi, ii)) {
                let remote = &self.procs[r.0];
                if remote.rid == p.rid
                    || self.rejected_peers.contains(&(pi, r.0))
                    || p.input
                        .direct
                        .get(&f.cfg.name)
                        .is_some_and(|d| d != &remote.key.0)
                    || remote
                        .input
                        .direct
                        .get(&self.iface(r).cfg.name)
                        .is_some_and(|d| d != &p.key.0)
                {
                    continue;
                }
                let full = dr.is_none()
                    || ((elected(r) || elected((pi, ii)))
                        && self.exchange_mismatch((pi, ii), r).is_none());
                let address = match version {
                    Version::V2 => self.iface(r).addr,
                    Version::V3 => link_local(r).map(IpAddr::V6),
                };
                db.neighbors.push(Neighbor {
                    router_id: self.rid(r),
                    address,
                    interface: Some(f.cfg.name.clone()),
                    state: Some(if full { "FULL" } else { "2WAY" }.to_string()),
                    span: f.cfg.span.clone(),
                });
            }
            if version == Version::V3 && areas.contains(&f.cfg.area) {
                let mut on_link = others;
                on_link.push((pi, ii));
                on_link.sort();
                on_link.dedup();
                for r in on_link {
                    if let Some(l) = self.link_store.get(&r) {
                        let mut l = l.clone();
                        if let Body::Link { interface, .. } = &mut l.body {
                            *interface = Some(f.cfg.name.clone());
                        }
                        db.insert(l);
                    }
                }
            }
        }
        if p.rid.is_none() {
            return db;
        }
        for a in areas {
            if let Some(store) = self.inst(pi, *a).and_then(|i| self.area_store.get(&i)) {
                db.shared.push(store.clone());
            }
        }
        let normal = areas.iter().any(|a| p.area_type(*a) == AreaType::Normal);
        if externals
            && normal
            && let Some(store) = self.as_store.get(&self.as_of(pi))
        {
            db.shared.push(store.clone());
            if let Some(defaults) = self.defaults.get(&self.as_of(pi)) {
                db.defaults = defaults.clone();
            }
        }
        for a in areas {
            if let Some(gaps) = self.inst(pi, *a).and_then(|i| self.area_gaps.get(&i)) {
                db.gaps.extend(gaps.iter().cloned());
            }
        }
        if externals
            && normal
            && let Some(gaps) = self.as_gaps.get(&self.as_of(pi))
        {
            db.gaps.extend(gaps.iter().cloned());
        }
        let mut far_insts = BTreeSet::new();
        let mut far_as = BTreeSet::new();
        for (area, ends) in &self.unsettled_ends {
            let Some(own) = areas.contains(area).then(|| self.inst(pi, *area)).flatten() else {
                continue;
            };
            if !ends.iter().any(|q| self.inst(*q, *area) == Some(own)) {
                continue;
            }
            for q in ends {
                if let Some(i) = self.inst(*q, *area).filter(|i| *i != own) {
                    far_insts.insert(i);
                }
                if externals && normal && self.as_of(*q) != self.as_of(pi) {
                    far_as.insert(self.as_of(*q));
                }
            }
        }
        for i in far_insts {
            db.beyond.extend(self.area_store.get(&i).cloned());
            db.beyond_gaps
                .extend(self.area_gaps.get(&i).into_iter().flatten().cloned());
        }
        for a in far_as {
            db.beyond.extend(self.as_store.get(&a).cloned());
            for gaps in [self.as_gaps.get(&a), self.as_wide_gaps.get(&a)] {
                db.beyond_gaps.extend(gaps.into_iter().flatten().cloned());
            }
        }
        db.beyond_gaps.sort();
        db.beyond_gaps.dedup();
        let (own, others): (Vec<Gap>, Vec<Gap>) =
            db.gaps.drain(..).partition(|g| Some(g.lsid) == p.rid);
        db.gaps = others;
        db.own_gaps = own;
        for area in areas {
            if let Some(gaps) = self
                .inst(pi, *area)
                .and_then(|i| self.area_conflicts.get(&i))
            {
                db.gaps.extend(gaps.iter().cloned());
            }
        }
        if externals
            && normal
            && let Some(gaps) = self.as_wide_gaps.get(&self.as_of(pi))
        {
            db.gaps.extend(gaps.iter().cloned());
        }
        for list in [&mut db.gaps, &mut db.own_gaps] {
            list.sort();
            list.dedup();
        }
        db
    }

    /// The routes of an area border router in each attached area, from the
    /// router and network LSAs.
    fn abr_view(&mut self, pi: usize) -> AbrView {
        let mut view = AbrView::default();
        let p = &self.procs[pi];
        let rid = p.rid.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let profile = p.profile;
        let as_id = self.as_of(pi);
        let asbr_ids: BTreeSet<RouterId> = self
            .asbrs
            .iter()
            .filter(|q| self.as_of(**q) == as_id)
            .filter_map(|q| self.procs[*q].rid)
            .collect();
        let mut notes = Vec::new();
        for area in p.areas() {
            let db = self.assemble(pi, &BTreeSet::from([area]), false);
            let calc = compute(&db, rid, &profile);
            // SPF excludes our own missing stubs because we reach them
            // directly. Other areas still depend on their summary costs.
            if profile.frr_ospfd(p.version()) && !db.own_stubs.is_empty() {
                view.left
                    .entry(area)
                    .or_default()
                    .extend(db.own_stubs.iter().copied());
            }
            if calc
                .gaps
                .iter()
                .any(|g| matches!(g.reach, GapReach::All | GapReach::FromCost(_)))
            {
                view.incomplete.insert(area);
                notes.push((
                    "ospf-summary-incomplete",
                    format!(
                        "the intra-area routes of area {area} depend on a gap of the database, and the summary LSAs of the routes behind the gap are missing"
                    ),
                ));
            }
            for g in &calc.gaps {
                if g.lsa_type == LsaType::Router
                    && let GapReach::Prefixes(x) = &g.reach
                {
                    view.left.entry(area).or_default().extend(x.iter().copied());
                }
            }
            let intra = view.intra.entry(area).or_default();
            for r in &calc.routes {
                if r.path_type != PathType::IntraArea {
                    continue;
                }
                if r.unknown.is_some() {
                    notes.push((
                        "ospf-summary-unknown",
                        format!(
                            "the intra-area route of {} in area {area} is unknown, and its summary LSA is left out",
                            r.prefix
                        ),
                    ));
                    continue;
                }
                intra.insert(r.prefix, r.metric);
            }
            for f in p.ifs.iter().filter(|f| f.cfg.area == area && !f.cost_bound) {
                for prefix in f
                    .prefix
                    .into_iter()
                    .chain(secondary_prefixes(p.version(), f.cfg))
                {
                    let c = intra.entry(prefix).or_insert(f.cost);
                    *c = (*c).min(f.cost);
                }
            }
            if p.area_type(area) == AreaType::Normal {
                let asbrs = view.asbrs.entry(area).or_default();
                for ((a, r), c) in &calc.router_costs {
                    if *a == area && asbr_ids.contains(r) {
                        asbrs.insert(*r, *c);
                    }
                }
            }
        }
        for (kind, detail) in notes {
            self.note(pi, kind, detail);
        }
        view
    }

    fn summary(
        &self,
        pi: usize,
        area: AreaId,
        prefix: Prefix,
        metric: u32,
        span: SourceSpan,
    ) -> Lsa {
        new_lsa(
            LsaType::Summary,
            Some(area),
            Ipv4Addr::UNSPECIFIED,
            self.procs[pi].rid.unwrap_or(Ipv4Addr::UNSPECIFIED),
            Body::Summary { prefix, metric },
            span,
        )
    }

    fn asbr_summary(&self, pi: usize, area: AreaId, router: RouterId, metric: u32) -> Lsa {
        new_lsa(
            LsaType::AsbrSummary,
            Some(area),
            router,
            self.procs[pi].rid.unwrap_or(Ipv4Addr::UNSPECIFIED),
            Body::AsbrSummary { router, metric },
            self.procs[pi].cfg.span.clone(),
        )
    }

    fn add_summaries(&mut self, pi: usize, area: AreaId, mut lsas: Vec<Lsa>) {
        let Some(inst) = self.inst(pi, area) else {
            return;
        };
        let version = self.procs[pi].version();
        if version == Version::V2 {
            lsas.sort_by_key(|l| {
                let p = prefix_of(&l.body);
                (Reverse(p.map_or(0, |x| x.len())), p)
            });
        }
        let store = self.area_store.entry(inst).or_default().lsas_mut();
        let mut lost = Vec::new();
        for l in lsas {
            let prefix = prefix_of(&l.body);
            if !add_prefix_lsa(store, &mut self.v3_lsid, inst, version, l)
                && let Some(prefix) = prefix
            {
                lost.push(prefix);
            }
        }
        if !lost.is_empty() {
            let rid = self.procs[pi].rid.unwrap_or(Ipv4Addr::UNSPECIFIED);
            self.area_gap(
                pi,
                area,
                LsaType::Summary,
                GapReach::Prefixes(lost.clone()),
                format!("the summary LSAs of {rid} with a taken link-state ID are left out"),
            );
        }
        self.lsid_notes(pi, lost);
    }

    /// RFC 2328 12.4.3: the summary and ASBR-summary LSAs of each area
    /// border router.
    fn originate_summaries(&mut self) {
        let abrs: Vec<usize> = (0..self.procs.len())
            .filter(|pi| self.procs[*pi].abr())
            .collect();
        let views: BTreeMap<usize, AbrView> =
            abrs.iter().map(|pi| (*pi, self.abr_view(*pi))).collect();
        for (pi, view) in &views {
            let pi = *pi;
            let p = &self.procs[pi];
            let span = p.cfg.span.clone();
            let mut out: Vec<(AreaId, Vec<Lsa>)> = Vec::new();
            let mut incomplete = Vec::new();
            let mut carried = Vec::new();
            for b in p.areas() {
                let kind = p.area_type(b);
                let mut prefixes: BTreeMap<Prefix, (u32, SourceSpan)> = BTreeMap::new();
                if (kind == AreaType::Normal || !p.no_summary(b))
                    && view.incomplete.iter().any(|a| *a != b)
                {
                    incomplete.push(b);
                }
                if kind == AreaType::Normal || !p.no_summary(b) {
                    let left: BTreeSet<Prefix> = view
                        .left
                        .iter()
                        .filter(|(a, _)| **a != b)
                        .flat_map(|(_, x)| x.iter().copied())
                        .collect();
                    if !left.is_empty() {
                        carried.push((b, left));
                    }
                }
                if kind == AreaType::Normal || !p.no_summary(b) {
                    for (a, routes) in &view.intra {
                        if *a == b {
                            continue;
                        }
                        for (prefix, c) in routes {
                            let e = prefixes.entry(*prefix).or_insert((*c, span.clone()));
                            e.0 = e.0.min(*c);
                        }
                    }
                }
                if p.default_summary(b) {
                    let area = p.area(b);
                    prefixes.insert(
                        default_prefix(p.version()),
                        (
                            area.and_then(|x| x.default_cost).unwrap_or(1),
                            area.map_or(span.clone(), |x| x.span.clone()),
                        ),
                    );
                }
                let mut lsas: Vec<Lsa> = prefixes
                    .into_iter()
                    .map(|(prefix, (c, s))| self.summary(pi, b, prefix, c, s))
                    .collect();
                if kind == AreaType::Normal {
                    let mut routers: BTreeMap<RouterId, u32> = BTreeMap::new();
                    let in_b = view.asbrs.get(&b);
                    for (a, m) in &view.asbrs {
                        if *a == b || p.area_type(*a) != AreaType::Normal {
                            continue;
                        }
                        for (r, c) in m {
                            if in_b.is_some_and(|x| x.contains_key(r)) {
                                continue;
                            }
                            let e = routers.entry(*r).or_insert(*c);
                            *e = (*e).min(*c);
                        }
                    }
                    lsas.extend(
                        routers
                            .into_iter()
                            .map(|(r, c)| self.asbr_summary(pi, b, r, c)),
                    );
                }
                out.push((b, lsas));
            }
            for (b, lsas) in out {
                self.add_summaries(pi, b, lsas);
            }
            let rid = self.procs[pi].rid.unwrap_or(Ipv4Addr::UNSPECIFIED);
            for b in incomplete {
                self.area_gap(
                    pi,
                    b,
                    LsaType::Summary,
                    GapReach::InterArea,
                    format!(
                        "the summary LSAs of {rid} into area {b} of the routes behind a gap of the database are left out"
                    ),
                );
            }
            for (b, left) in carried {
                self.area_gap(
                    pi,
                    b,
                    LsaType::Summary,
                    GapReach::Prefixes(left.into_iter().collect()),
                    format!(
                        "the summary LSAs of {rid} into area {b} of the prefixes of a left-out router are not known"
                    ),
                );
            }
        }
        // RFC 3509 section 2.2 item 3: an ABR originates inter-area summaries
        // only when it has an active backbone attachment.
        for (pi, view) in &views {
            if self.procs[*pi].active_backbone() {
                self.inter_area_summaries(*pi, view);
            }
        }
    }

    /// The summary LSAs of the inter-area routes of the backbone into the
    /// other attached areas.
    fn inter_area_summaries(&mut self, pi: usize, view: &AbrView) {
        let p = &self.procs[pi];
        let rid = p.rid.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let db = self.assemble(pi, &BTreeSet::from([BACKBONE]), false);
        let calc = compute(&db, rid, &p.profile);
        let intra: BTreeSet<Prefix> = view
            .intra
            .values()
            .flat_map(|m| m.keys().copied())
            .collect();
        let reached: BTreeSet<RouterId> = view
            .asbrs
            .values()
            .flat_map(|m| m.keys().copied())
            .collect();
        let as_id = self.as_of(pi);
        let asbr_ids: BTreeSet<RouterId> = self
            .asbrs
            .iter()
            .filter(|q| self.as_of(**q) == as_id)
            .filter_map(|q| self.procs[*q].rid)
            .collect();
        let mut wide = false;
        let mut gap_prefixes: BTreeSet<Prefix> = BTreeSet::new();
        for g in &calc.gaps {
            match &g.reach {
                GapReach::Prefixes(x) => gap_prefixes.extend(x.iter().copied()),
                GapReach::External | GapReach::Import(_) => {}
                GapReach::All
                | GapReach::FromCost(_)
                | GapReach::InterArea
                | GapReach::Adjacency(_) => wide = true,
            }
        }
        let mut notes = Vec::new();
        let mut routes: Vec<(Prefix, u32)> = Vec::new();
        for r in &calc.routes {
            if r.path_type != PathType::InterArea || intra.contains(&r.prefix) {
                continue;
            }
            if r.unknown.is_some() {
                notes.push(format!(
                    "the inter-area route of {} is unknown, and its summary LSA is left out",
                    r.prefix
                ));
                continue;
            }
            routes.push((r.prefix, r.metric));
        }
        let routers: Vec<(RouterId, u32)> = calc
            .router_costs
            .iter()
            .filter(|((a, r), _)| {
                *a == BACKBONE && asbr_ids.contains(r) && !reached.contains(r) && *r != rid
            })
            .map(|((_, r), c)| (*r, *c))
            .collect();
        let span = p.cfg.span.clone();
        let mut out = Vec::new();
        let mut gap_areas = Vec::new();
        for b in p.areas() {
            if b == BACKBONE {
                continue;
            }
            let kind = p.area_type(b);
            if kind != AreaType::Normal && p.no_summary(b) {
                continue;
            }
            gap_areas.push(b);
            let mut lsas: Vec<Lsa> = routes
                .iter()
                .filter(|(prefix, _)| !(p.default_summary(b) && prefix.len() == 0))
                .map(|(prefix, c)| self.summary(pi, b, *prefix, *c, span.clone()))
                .collect();
            if kind == AreaType::Normal {
                lsas.extend(
                    routers
                        .iter()
                        .map(|(r, c)| self.asbr_summary(pi, b, *r, *c)),
                );
            }
            out.push((b, lsas));
        }
        for (b, lsas) in out {
            self.add_summaries(pi, b, lsas);
        }
        for b in gap_areas {
            if wide {
                self.area_gap(
                    pi,
                    b,
                    LsaType::Summary,
                    GapReach::InterArea,
                    format!(
                        "the inter-area routes of the backbone at {rid} depend on a gap of the database, and its summary LSAs into area {b} are not known"
                    ),
                );
            }
            if !gap_prefixes.is_empty() {
                self.area_gap(
                    pi,
                    b,
                    LsaType::Summary,
                    GapReach::Prefixes(gap_prefixes.iter().copied().collect()),
                    format!(
                        "the summary LSAs of {rid} into area {b} of these prefixes are not known"
                    ),
                );
            }
        }
        for detail in notes {
            self.note(pi, "ospf-summary-unknown", detail);
        }
    }

    fn finish(self) -> Built {
        let mut built = Built {
            databases: BTreeMap::new(),
            notes: self.global.clone(),
            contradicted: BTreeSet::new(),
        };
        for (pi, p) in self.procs.iter().enumerate() {
            let mut db = self.assemble(pi, &p.areas(), true);
            db.notes = self.notes[pi].clone();
            for n in &self.notes[pi] {
                built.notes.push((p.key.0.clone(), n.clone()));
            }
            built.databases.insert(p.key.clone(), db);
        }
        built
    }
}

fn max_len(a: IpAddr) -> u8 {
    if a.is_ipv4() { 32 } else { 128 }
}

/// Connected components of the bidirectional intra-area router/network graph
/// in `store` for `area`, paired with a flag per component that is true when
/// any router in the component links to a missing Router or Network LSA.
fn nssa_reachability(
    store: Option<&Store>,
    area: AreaId,
    version: Version,
) -> (BTreeMap<RouterId, usize>, Vec<bool>) {
    let Some(store) = store else {
        return (BTreeMap::new(), Vec::new());
    };
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum NetKey {
        V2(Ipv4Addr),
        V3(RouterId, u32),
    }
    let mut routers: BTreeMap<RouterId, Vec<&RouterLink>> = BTreeMap::new();
    let mut networks: BTreeMap<NetKey, &Vec<RouterId>> = BTreeMap::new();
    for lsa in store.values() {
        if lsa.area != Some(area) || lsa.expired() {
            continue;
        }
        match (&lsa.body, lsa.lsa_type) {
            (Body::Router { links }, LsaType::Router) => {
                routers
                    .entry(lsa.adv_router)
                    .or_default()
                    .extend(links.iter());
            }
            (Body::Network { attached, .. }, LsaType::Network) => {
                let key = match version {
                    Version::V2 => NetKey::V2(lsa.lsid),
                    Version::V3 => NetKey::V3(lsa.adv_router, u32::from(lsa.lsid)),
                };
                networks.insert(key, attached);
            }
            _ => {}
        }
    }
    let net_key = |l: &RouterLink| -> Option<NetKey> {
        match version {
            Version::V2 => Some(NetKey::V2(l.id)),
            Version::V3 => l.neighbor_interface_id.map(|id| NetKey::V3(l.id, id)),
        }
    };
    let mut adj: BTreeMap<RouterId, Vec<RouterId>> = BTreeMap::new();
    let mut dangling: BTreeSet<RouterId> = BTreeSet::new();
    for (&u, links) in &routers {
        for l in links {
            match l.kind {
                LinkKind::PointToPoint => {
                    let v = l.id;
                    let Some(v_links) = routers.get(&v) else {
                        dangling.insert(u);
                        continue;
                    };
                    if v_links
                        .iter()
                        .any(|vl| vl.kind == LinkKind::PointToPoint && vl.id == u)
                    {
                        adj.entry(u).or_default().push(v);
                    }
                }
                LinkKind::Transit => {
                    let Some(nk) = net_key(l) else { continue };
                    let Some(attached) = networks.get(&nk) else {
                        dangling.insert(u);
                        continue;
                    };
                    if !attached.contains(&u) {
                        continue;
                    }
                    for &v in *attached {
                        if v == u {
                            continue;
                        }
                        let Some(v_links) = routers.get(&v) else {
                            dangling.insert(u);
                            continue;
                        };
                        if v_links
                            .iter()
                            .any(|vl| vl.kind == LinkKind::Transit && net_key(vl) == Some(nk))
                        {
                            adj.entry(u).or_default().push(v);
                        }
                    }
                }
                LinkKind::Stub | LinkKind::Virtual => {}
            }
        }
    }
    let mut comp_of: BTreeMap<RouterId, usize> = BTreeMap::new();
    let mut comp_dangling: Vec<bool> = Vec::new();
    let mut queue: VecDeque<RouterId> = VecDeque::new();
    for &start in routers.keys() {
        if comp_of.contains_key(&start) {
            continue;
        }
        let cid = comp_dangling.len();
        let mut has_dangling = false;
        comp_of.insert(start, cid);
        queue.push_back(start);
        while let Some(u) = queue.pop_front() {
            if dangling.contains(&u) {
                has_dangling = true;
            }
            if let Some(ns) = adj.get(&u) {
                for &v in ns {
                    if comp_of.insert(v, cid).is_none() {
                        queue.push_back(v);
                    }
                }
            }
        }
        comp_dangling.push(has_dangling);
    }
    (comp_of, comp_dangling)
}

/// The link-state database of each OSPF process of the routers, by device,
/// VRF, version and process, and the notes of the build.
pub fn build(routers: &BTreeMap<String, RouterInput>) -> Built {
    let mut b = Builder::new(routers);
    b.adjacencies();
    b.scopes();
    let contradicted = b.check_neighbors();
    b.link_gaps();
    b.adjacency_gaps();
    b.originate_intra();
    b.originate_externals();
    b.left_out_gaps();
    b.no_router_id_gaps();
    b.unknown_stub_gaps();
    b.translate_nssa();
    b.originate_summaries();
    let mut built = b.finish();
    built.contradicted = contradicted;
    built
}

/// The processes that receive the same area or AS advertisements.
pub fn flooding_domains(
    routers: &BTreeMap<String, RouterInput>,
) -> Vec<(Option<AreaId>, Vec<ProcessKey>)> {
    let mut b = Builder::new(routers);
    b.adjacencies();
    b.scopes();
    b.check_neighbors();
    let mut groups = BTreeMap::new();
    for (pi, p) in b.procs.iter().enumerate() {
        groups
            .entry((None, b.as_of(pi)))
            .or_insert_with(Vec::new)
            .push(p.key.clone());
    }
    for (&(pi, area), &node) in &b.nodes {
        groups
            .entry((Some(area), b.uf.find(node)))
            .or_default()
            .push(b.procs[pi].key.clone());
    }
    groups
        .into_iter()
        .map(|((area, _), members)| (area, members))
        .collect()
}

/// The OSPF domain of each process of the routers: the least key of the
/// processes that the adjacencies of the routers join to it, the process
/// included. A process with no router ID forms no adjacency.
pub fn domains(routers: &BTreeMap<String, RouterInput>) -> BTreeMap<ProcessKey, ProcessKey> {
    let mut b = Builder::new(routers);
    b.adjacencies();
    b.scopes();
    let mut least: BTreeMap<usize, &ProcessKey> = BTreeMap::new();
    for (pi, p) in b.procs.iter().enumerate() {
        let e = least.entry(b.as_of(pi)).or_insert(&p.key);
        if p.key < **e {
            *e = &p.key;
        }
    }
    b.procs
        .iter()
        .enumerate()
        .filter_map(|(pi, p)| Some((p.key.clone(), (*least.get(&b.as_of(pi))?).clone())))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ospf::config::Redistribute;

    fn v4(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn iface(
        name: &str,
        area: AreaId,
        addr: &str,
        len: u8,
        network: NetworkType,
        passive: bool,
        up: bool,
    ) -> OspfInterface {
        OspfInterface {
            name: name.to_string(),
            area,
            address: Some((IpAddr::V4(v4(addr)), len)),
            unnumbered: false,
            secondaries: Vec::new(),
            cost: Some(10),
            bandwidth_kbps: None,
            network,
            loopback: network == NetworkType::Loopback,
            passive,
            priority: 1,
            mtu: None,
            mtu_ignore: false,
            mtu_cap: None,
            up,
            span: SourceSpan::line("cfg", 1),
        }
    }

    fn make_proc(
        rid: &str,
        areas: BTreeMap<AreaId, Area>,
        interfaces: Vec<OspfInterface>,
    ) -> Process {
        Process {
            version: Version::V2,
            vrf: "default".to_string(),
            process: "1".to_string(),
            router_id: Some(v4(rid)),
            reference_bandwidth_mbps: None,
            max_paths: None,
            areas,
            interfaces,
            redistribute: Vec::new(),
            default_originate: None,
            passive_default: false,
            unhandled: Vec::new(),
            span: SourceSpan::line("cfg", 1),
        }
    }

    fn area_cfg(kind: AreaType, default_cost: Option<u32>) -> Area {
        Area {
            kind,
            no_summary: false,
            default_cost,
            span: SourceSpan::line("cfg", 1),
        }
    }

    fn key(dev: &str) -> ProcessKey {
        (
            dev.to_string(),
            "default".to_string(),
            Version::V2,
            "1".to_string(),
        )
    }

    #[test]
    fn inter_area_summaries_does_not_duplicate_stub_default_lsa() {
        let area0 = BACKBONE;
        let area1 = v4("0.0.0.1");
        let area2 = v4("0.0.0.2");

        let r_src = make_proc(
            "10.0.0.1",
            BTreeMap::new(),
            vec![
                iface(
                    "eth0",
                    area2,
                    "192.0.2.1",
                    30,
                    NetworkType::PointToPoint,
                    false,
                    true,
                ),
                iface(
                    "eth1",
                    area2,
                    "0.0.0.0",
                    0,
                    NetworkType::Broadcast,
                    true,
                    true,
                ),
            ],
        );
        let abr2 = make_proc(
            "10.0.0.2",
            BTreeMap::new(),
            vec![
                iface(
                    "eth0",
                    area2,
                    "192.0.2.2",
                    30,
                    NetworkType::PointToPoint,
                    false,
                    true,
                ),
                iface(
                    "eth1",
                    area0,
                    "192.0.2.5",
                    30,
                    NetworkType::PointToPoint,
                    false,
                    true,
                ),
            ],
        );
        let abr1 = make_proc(
            "10.0.0.3",
            BTreeMap::from([(area1, area_cfg(AreaType::Stub, Some(15)))]),
            vec![
                iface(
                    "eth0",
                    area0,
                    "192.0.2.6",
                    30,
                    NetworkType::PointToPoint,
                    false,
                    true,
                ),
                iface(
                    "eth1",
                    area1,
                    "192.0.2.9",
                    30,
                    NetworkType::PointToPoint,
                    false,
                    true,
                ),
            ],
        );
        let r_stub = make_proc(
            "10.0.0.4",
            BTreeMap::from([(area1, area_cfg(AreaType::Stub, None))]),
            vec![iface(
                "eth0",
                area1,
                "192.0.2.10",
                30,
                NetworkType::PointToPoint,
                false,
                true,
            )],
        );

        let routers = BTreeMap::from([
            (
                "r_src".to_string(),
                RouterInput::new(
                    RouterConfig {
                        processes: vec![r_src],
                    },
                    Platform::Iosxe,
                ),
            ),
            (
                "abr2".to_string(),
                RouterInput::new(
                    RouterConfig {
                        processes: vec![abr2],
                    },
                    Platform::Iosxe,
                ),
            ),
            (
                "abr1".to_string(),
                RouterInput::new(
                    RouterConfig {
                        processes: vec![abr1],
                    },
                    Platform::Iosxe,
                ),
            ),
            (
                "r_stub".to_string(),
                RouterInput::new(
                    RouterConfig {
                        processes: vec![r_stub],
                    },
                    Platform::Iosxe,
                ),
            ),
        ]);

        let built = build(&routers);
        assert!(
            built
                .notes
                .iter()
                .all(|(_, n)| n.kind != "ospf-lsid-collision"),
            "{:?}",
            built.notes
        );
        let stub_db = &built.databases[&key("r_stub")];
        let defaults: Vec<&Lsa> = stub_db
            .iter_lsas()
            .filter(|l| {
                l.lsa_type == LsaType::Summary
                    && l.area == Some(area1)
                    && matches!(l.body, Body::Summary { prefix, .. } if prefix.len() == 0)
            })
            .collect();
        assert_eq!(defaults.len(), 1);
        assert!(matches!(defaults[0].body, Body::Summary { metric: 15, .. }));
    }

    #[test]
    fn translate_nssa_updates_originated_across_two_nssas_on_same_abr() {
        let area0 = BACKBONE;
        let area1 = v4("0.0.0.1");
        let area2 = v4("0.0.0.2");
        let ext_pfx: Prefix = "203.0.113.0/24".parse().unwrap();

        let abr = make_proc(
            "10.0.0.1",
            BTreeMap::from([
                (area1, area_cfg(AreaType::Nssa, None)),
                (area2, area_cfg(AreaType::Nssa, None)),
            ]),
            vec![
                iface(
                    "eth2",
                    area0,
                    "192.0.2.9",
                    30,
                    NetworkType::PointToPoint,
                    false,
                    true,
                ),
                iface(
                    "eth0",
                    area1,
                    "192.0.2.1",
                    30,
                    NetworkType::PointToPoint,
                    false,
                    true,
                ),
                iface(
                    "eth1",
                    area2,
                    "192.0.2.5",
                    30,
                    NetworkType::PointToPoint,
                    false,
                    true,
                ),
            ],
        );
        let bb = make_proc(
            "10.0.0.4",
            BTreeMap::new(),
            vec![iface(
                "eth0",
                area0,
                "192.0.2.10",
                30,
                NetworkType::PointToPoint,
                false,
                true,
            )],
        );
        let mut asbr1 = make_proc(
            "10.0.0.2",
            BTreeMap::from([(area1, area_cfg(AreaType::Nssa, None))]),
            vec![iface(
                "eth0",
                area1,
                "192.0.2.2",
                30,
                NetworkType::PointToPoint,
                false,
                true,
            )],
        );
        asbr1.redistribute.push(Redistribute {
            tag: None,
            source: Source::Connected,
            metric: Some(20),
            metric_type: Some(2),
            route_map: None,
            span: SourceSpan::line("cfg", 1),
        });
        let mut asbr2 = make_proc(
            "10.0.0.3",
            BTreeMap::from([(area2, area_cfg(AreaType::Nssa, None))]),
            vec![iface(
                "eth0",
                area2,
                "192.0.2.6",
                30,
                NetworkType::PointToPoint,
                false,
                true,
            )],
        );
        asbr2.redistribute.push(Redistribute {
            tag: None,
            source: Source::Connected,
            metric: Some(20),
            metric_type: Some(2),
            route_map: None,
            span: SourceSpan::line("cfg", 1),
        });

        let mut in1 = RouterInput::new(
            RouterConfig {
                processes: vec![asbr1],
            },
            Platform::Iosxe,
        );
        in1.connected.insert("default".to_string(), vec![ext_pfx]);
        let mut in2 = RouterInput::new(
            RouterConfig {
                processes: vec![asbr2],
            },
            Platform::Iosxe,
        );
        in2.connected.insert("default".to_string(), vec![ext_pfx]);

        let routers = BTreeMap::from([
            (
                "abr".to_string(),
                RouterInput::new(
                    RouterConfig {
                        processes: vec![abr],
                    },
                    Platform::Iosxe,
                ),
            ),
            (
                "bb".to_string(),
                RouterInput::new(
                    RouterConfig {
                        processes: vec![bb],
                    },
                    Platform::Iosxe,
                ),
            ),
            ("asbr1".to_string(), in1),
            ("asbr2".to_string(), in2),
        ]);

        let built = build(&routers);
        assert!(
            built
                .notes
                .iter()
                .all(|(_, n)| n.kind != "ospf-lsid-collision"),
            "{:?}",
            built.notes
        );
        let abr_db = &built.databases[&key("abr")];
        let ext_lsas: Vec<&Lsa> = abr_db
            .iter_lsas()
            .filter(|l| {
                l.lsa_type == LsaType::External
                    && matches!(l.body, Body::External { prefix, .. } if prefix == ext_pfx)
            })
            .collect();
        assert_eq!(ext_lsas.len(), 1);
        assert!(
            abr_db
                .own_gaps
                .iter()
                .chain(abr_db.gaps.iter())
                .any(|g| matches!(&g.reach, GapReach::Prefixes(ps) if ps.contains(&ext_pfx)))
        );

        let body = |address: &str, bit| Body::External {
            prefix: ext_pfx,
            metric: 20,
            metric_type: Some(2),
            forwarding: Some(IpAddr::V4(v4(address))),
            tag: Some(0),
            p_bit: bit,
        };
        for (area, origin, addr) in [
            (area1, "10.0.0.2", "192.0.2.2"),
            (area2, "10.0.0.3", "192.0.2.6"),
        ] {
            let rows = abr_db
                .iter_lsas()
                .filter(|l| {
                    l.lsa_type == LsaType::NssaExternal
                        && l.area == Some(area)
                        && l.adv_router == v4(origin)
                })
                .collect::<Vec<_>>();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].body, body(addr, true));
        }
        assert_eq!(ext_lsas[0].adv_router, v4("10.0.0.1"));
        assert_eq!(ext_lsas[0].body, body("192.0.2.2", false));
        let [g] = abr_db.own_gaps.as_slice() else {
            panic!("{:?}", abr_db.own_gaps)
        };
        assert_eq!(
            (g.lsa_type, g.lsid, g.area, &g.reach),
            (
                LsaType::External,
                v4("10.0.0.1"),
                None,
                &GapReach::Prefixes(vec![ext_pfx])
            )
        );
        assert!(g.detail.contains("translation") && g.detail.contains("0.0.0.2"));
        for (withdrawn, remaining) in [("asbr1", "192.0.2.6"), ("asbr2", "192.0.2.2")] {
            let mut retry = routers.clone();
            retry.get_mut(withdrawn).unwrap().connected.clear();
            let healthy = build(&retry);
            let d = &healthy.databases[&key("abr")];
            assert!(
                d.own_gaps.is_empty() && d.gaps.is_empty(),
                "{:?} {:?}",
                d.own_gaps,
                d.gaps
            );
            assert_eq!(
                d.iter_lsas()
                    .filter(|l| l.lsa_type == LsaType::External)
                    .map(|l| l.body.clone())
                    .collect::<Vec<_>>(),
                [body(remaining, false)]
            );
        }
    }

    #[test]
    fn externals_does_not_exclude_subnet_of_admin_down_ospf_interface() {
        let pfx: Prefix = "198.51.100.0/24".parse().unwrap();
        let mut r1 = make_proc(
            "10.0.0.1",
            BTreeMap::new(),
            vec![
                iface(
                    "eth0",
                    BACKBONE,
                    "192.0.2.1",
                    30,
                    NetworkType::PointToPoint,
                    false,
                    true,
                ),
                iface(
                    "eth1",
                    BACKBONE,
                    "198.51.100.1",
                    24,
                    NetworkType::Broadcast,
                    true,
                    false,
                ),
            ],
        );
        r1.redistribute.push(Redistribute {
            tag: None,
            source: Source::Static,
            metric: Some(20),
            metric_type: Some(2),
            route_map: None,
            span: SourceSpan::line("cfg", 1),
        });
        let mut in1 = RouterInput::new(
            RouterConfig {
                processes: vec![r1],
            },
            Platform::Iosxe,
        );
        in1.statics.insert("default".to_string(), vec![pfx]);

        let routers = BTreeMap::from([("r1".to_string(), in1)]);
        let built = build(&routers);
        let db = &built.databases[&key("r1")];
        assert!(db.iter_lsas().any(|l| {
            l.lsa_type == LsaType::External
                && matches!(l.body, Body::External { prefix, .. } if prefix == pfx)
        }));

        assert_eq!(
            db.iter_lsas()
                .filter(|l| l.lsa_type == LsaType::External)
                .map(|l| l.body.clone())
                .collect::<Vec<_>>(),
            [Body::External {
                prefix: pfx,
                metric: 20,
                metric_type: Some(2),
                tag: Some(0),
                forwarding: None,
                p_bit: false
            }]
        );
        // The connected route wins installation once the interface comes up.
        let mut live = routers;
        let input = live.get_mut("r1").unwrap();
        input.config.processes[0].interfaces[1].up = true;
        input.statics.clear();
        input.connected.insert("default".into(), vec![pfx]);
        let mut connected = input.config.processes[0].redistribute[0].clone();
        connected.source = Source::Connected;
        input.config.processes[0].redistribute.push(connected);
        let control = build(&live);
        let d = &control.databases[&key("r1")];
        assert!(!d.iter_lsas().any(|l| l.lsa_type == LsaType::External));
        assert!(d.iter_lsas().any(|l|matches!(&l.body,Body::Router{links} if links.iter().any(|link|link.kind==LinkKind::Stub&&link.id==v4("198.51.100.0")))));
    }

    /// 2 routers r1 and r2 with a point-to-point adjacency on `eth0`, with
    /// the far device of the link of `eth0` of r1 in `direct`.
    fn linked_pair(direct: Option<&str>) -> Built {
        let input = |rid: &str, addr: &str| {
            let mut p = make_proc(
                rid,
                BTreeMap::new(),
                vec![iface(
                    "eth0",
                    BACKBONE,
                    addr,
                    30,
                    NetworkType::PointToPoint,
                    false,
                    true,
                )],
            );
            p.interfaces.push(iface(
                "lo0",
                BACKBONE,
                rid,
                32,
                NetworkType::Loopback,
                false,
                true,
            ));
            RouterInput::new(RouterConfig { processes: vec![p] }, Platform::Iosxe)
        };
        let mut r1 = input("203.0.113.1", "192.0.2.1");
        if let Some(far) = direct {
            r1.direct.insert("eth0".to_string(), far.to_string());
        }
        let r2 = input("203.0.113.2", "192.0.2.2");
        let independent = |id, addr| {
            let mut x = input(id, addr);
            for link in &mut x.config.processes[0].interfaces {
                link.area = v4("0.0.0.1");
            }
            x
        };
        build(&BTreeMap::from([
            ("r4".to_string(), independent("203.0.113.4", "192.0.2.9")),
            ("r5".to_string(), independent("203.0.113.5", "192.0.2.10")),
            ("r1".to_string(), r1),
            ("r2".to_string(), r2),
        ]))
    }

    #[test]
    fn the_databases_of_an_area_share_one_area_index_and_a_changed_store_gets_its_own() {
        use std::sync::Arc;

        let built = linked_pair(None);
        let index = |dev: &str| {
            let db = &built.databases[&key(dev)];
            let found: Vec<Arc<crate::ospf::AreaIndex>> = db
                .shared
                .iter()
                .filter_map(|s| s.index(Version::V2).area(BACKBONE).cloned())
                .collect();
            assert_eq!(found.len(), 1, "{dev}");
            found[0].clone()
        };
        assert!(Arc::ptr_eq(&index("r1"), &index("r2")));

        let held = built.databases[&key("r1")].shared[0].clone();
        let mut changed = held.clone();
        let first = changed.lsas().keys().next().copied().unwrap();
        changed.lsas_mut().remove(&first);
        let area = |s: &SharedLsas| s.index(Version::V2).area(BACKBONE).cloned().unwrap();
        assert!(!Arc::ptr_eq(&area(&held), &area(&changed)));
        assert!(Arc::ptr_eq(&area(&held), &index("r2")));

        assert_eq!(first.lsa_type, LsaType::Router);
        assert!(area(&changed).router_vertex(first.adv_router).is_none());
        assert!(index("r2").router_vertex(first.adv_router).is_some());
        assert!(held.lsas().contains_key(&first) && !changed.lsas().contains_key(&first));
    }

    #[test]
    fn router_lsas_of_an_area_in_2_stores_give_the_routes_of_one_store() {
        let built = linked_pair(None);
        let mut db = built.databases[&key("r1")].clone();
        let mut extra = db
            .iter_lsas()
            .find(|l| l.lsa_type == LsaType::Router && l.adv_router == v4("203.0.113.2"))
            .cloned()
            .unwrap();
        let edge = |kind, id, data, metric| RouterLink {
            kind,
            id: v4(id),
            data: Some(v4(data)),
            metric,
            interface_id: None,
            neighbor_interface_id: None,
        };
        let Body::Router { links } =
            &mut db.shared[0].lsas_mut().get_mut(&extra.key()).unwrap().body
        else {
            unreachable!()
        };
        links.extend([
            edge(LinkKind::PointToPoint, "203.0.113.3", "192.0.2.5", 10),
            edge(LinkKind::Stub, "192.0.2.4", "255.255.255.252", 10),
        ]);
        extra.body = Body::Router {
            links: vec![
                edge(LinkKind::PointToPoint, "203.0.113.2", "192.0.2.6", 10),
                edge(LinkKind::Stub, "192.0.2.4", "255.255.255.252", 10),
                edge(LinkKind::Stub, "203.0.113.3", "255.255.255.255", 1),
            ],
        };
        extra.lsid = v4("203.0.113.3");
        extra.adv_router = v4("203.0.113.3");
        db.insert(extra);
        let mut materialized = db.clone();
        materialized.materialize_lsas();
        assert!(materialized.shared.is_empty());
        let rid = v4("203.0.113.1");
        let profile = OspfProfile::of(Platform::Iosxe);
        assert_eq!(
            compute(&db, rid, &profile),
            compute(&materialized, rid, &profile)
        );

        let store = &built.databases[&key("r1")].shared[0];
        assert_eq!(store.index(Version::V2).version(), Version::V2);
        assert_eq!(store.index(Version::V3).version(), Version::V3);

        for d in [&db, &materialized] {
            let result = compute(d, rid, &profile);
            let r = result.route("203.0.113.3/32".parse().unwrap()).unwrap();
            assert_eq!(r.known_metric(), Some(21));
            assert_eq!(r.next_hops.len(), 1);
            assert_eq!(r.next_hops[0].gateway, IpAddr::V4(v4("192.0.2.2")));
        }
    }

    #[test]
    fn an_adjacency_to_another_device_than_the_far_end_of_the_link_is_a_router_gap_of_both_ends() {
        crate::cases::check!(
        an_adjacency_to_another_device_than_the_far_end_of_the_link_is_a_router_gap_of_both_ends_case,
        an_adjacency_to_the_far_end_of_the_link_or_on_a_port_with_no_link_is_no_gap,
        );
    }

    fn an_adjacency_to_another_device_than_the_far_end_of_the_link_is_a_router_gap_of_both_ends_case()
     {
        let built = linked_pair(Some("r3"));
        let all = |gaps: &[Gap]| -> Vec<Ipv4Addr> {
            gaps.iter()
                .filter(|g| g.lsa_type == LsaType::Router && g.reach == GapReach::All)
                .map(|g| g.lsid)
                .collect()
        };
        for (dev, own, other) in [
            ("r1", "203.0.113.1", "203.0.113.2"),
            ("r2", "203.0.113.2", "203.0.113.1"),
        ] {
            let db = &built.databases[&key(dev)];
            assert_eq!(all(&db.gaps), [v4(other)], "{dev}");
            assert_eq!(all(&db.own_gaps), [v4(own)], "{dev}");
            assert!(
                db.gaps
                    .iter()
                    .chain(&db.own_gaps)
                    .all(|g| g.area == Some(BACKBONE))
            );
            assert!(
                db.iter_lsas().any(|l| l.lsa_type == LsaType::Router),
                "{dev}: the router LSAs stay"
            );
        }
        let identities = ["203.0.113.2", "203.0.113.1", "eth0", "r1", "r2", "r3"];
        for dev in ["r1", "r2"] {
            assert!(
                built.notes.iter().any(|(d, n)| d == dev
                    && n.kind == "ospf-adjacency-contradicted-by-link"
                    && identities.iter().all(|word| n.detail.contains(word))),
                "{dev}: {:#?}",
                built.notes
            );
        }

        let outside = compute(
            &built.databases[&key("r4")],
            v4("203.0.113.4"),
            &OspfProfile::of(Platform::Iosxe),
        );
        assert!(outside.gaps.is_empty());
        assert_eq!(
            outside
                .route("203.0.113.5/32".parse().unwrap())
                .unwrap()
                .known_metric(),
            Some(20)
        );
    }

    fn an_adjacency_to_the_far_end_of_the_link_or_on_a_port_with_no_link_is_no_gap() {
        for built in [linked_pair(Some("r2")), linked_pair(None)] {
            for dev in ["r1", "r2"] {
                let db = &built.databases[&key(dev)];
                assert!(db.gaps.is_empty(), "{dev}: {:#?}", db.gaps);
                assert!(db.own_gaps.is_empty(), "{dev}: {:#?}", db.own_gaps);
                let (own, peer, addr) = if dev == "r1" {
                    ("203.0.113.1", "203.0.113.2", "192.0.2.2")
                } else {
                    ("203.0.113.2", "203.0.113.1", "192.0.2.1")
                };
                for (a, b) in [(own, peer), (peer, own)] {
                    assert!(db.iter_lsas().any(|l|l.adv_router==v4(a)&&matches!(&l.body,Body::Router{links} if links.iter().any(|link|link.kind==LinkKind::PointToPoint&&link.id==v4(b)))));
                }
                let c = compute(db, v4(own), &OspfProfile::of(Platform::Iosxe));
                let r = c.route(format!("{peer}/32").parse().unwrap()).unwrap();
                assert_eq!(r.known_metric(), Some(20));
                assert_eq!(r.next_hops.len(), 1);
                assert_eq!(r.next_hops[0].gateway, IpAddr::V4(v4(addr)));
            }
            assert!(
                !built
                    .notes
                    .iter()
                    .any(|(_, n)| n.kind == "ospf-adjacency-contradicted-by-link")
            );
        }
    }

    #[test]
    fn a_static_route_whose_install_is_not_known_is_a_gap_with_no_external_lsa() {
        let pfx: Prefix = "203.0.113.0/24".parse().unwrap();
        let mut r1 = make_proc(
            "10.0.0.1",
            BTreeMap::new(),
            vec![iface(
                "eth0",
                BACKBONE,
                "192.0.2.1",
                30,
                NetworkType::PointToPoint,
                false,
                true,
            )],
        );
        r1.redistribute.push(Redistribute {
            tag: None,
            source: Source::Static,
            metric: Some(20),
            metric_type: Some(2),
            route_map: None,
            span: SourceSpan::line("cfg", 1),
        });
        let mut in1 = RouterInput::new(
            RouterConfig {
                processes: vec![r1],
            },
            Platform::Iosxe,
        );
        in1.static_gaps.insert("default".to_string(), vec![pfx]);
        let built = build(&BTreeMap::from([("r1".to_string(), in1.clone())]));
        let db = &built.databases[&key("r1")];
        assert!(!db.iter_lsas().any(|l| l.lsa_type == LsaType::External));
        assert!(
            db.own_gaps
                .iter()
                .any(|g| g.reach == GapReach::Prefixes(vec![pfx])),
            "{:#?}",
            db.own_gaps
        );

        assert_eq!(db.own_gaps.len(), 1);
        let g = &db.own_gaps[0];
        assert_eq!(
            (g.lsa_type, g.lsid, g.area),
            (LsaType::External, v4("10.0.0.1"), None)
        );
        assert!(g.detail.contains("static") && g.detail.contains("install"));
        let other = "198.51.100.0/24".parse().unwrap();
        for fixed in [false, true] {
            let installed = if fixed {
                in1.static_gaps.clear();
                vec![other, pfx]
            } else {
                vec![other]
            };
            in1.statics.insert("default".into(), installed.clone());
            let b = build(&BTreeMap::from([("r1".to_string(), in1.clone())]));
            let d = &b.databases[&key("r1")];
            assert_eq!(d.own_gaps.len(), usize::from(!fixed));
            let rows = d
                .iter_lsas()
                .filter(|l| l.lsa_type == LsaType::External)
                .map(|l| l.body.clone())
                .collect::<Vec<_>>();
            assert_eq!(rows.len(), installed.len());
            for prefix in installed {
                assert!(rows.contains(&Body::External {
                    prefix,
                    metric: 20,
                    metric_type: Some(2),
                    forwarding: None,
                    tag: Some(0),
                    p_bit: false
                }));
            }
        }
    }
}
