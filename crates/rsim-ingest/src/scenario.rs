//! The what-if layers of a scenario, and the forwarding table of each
//! device and VRF of a scenario: the collected table plus the difference
//! between the computed table of the scenario and the computed table of the
//! base.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use rsim_core::{NetFunction, Prefix, RibGuardFlag, SourceSpan};
use rsim_functions::{Fib, Route, RouteKind, RouteLookup, RouteProtocol};
use rsim_guard::{Category, Class, CollectedRoute, Row, View};
use rsim_routing::ospf::config::RouterConfig;

pub use crate::guard::SEED_DISTANCE_NOT_KNOWN;

pub mod fhrp;
mod layer;
pub mod patch;
pub mod preview;
pub(crate) mod withdrawal;

pub use layer::{
    Adjacency, CONFIG, ExternalRoute, Layer, LinkAttribute, Macro, OSPF_COST_MAX, RouteAttributes,
    RouteChange, SemanticPatch, SourcePatch, StateOp,
};
pub use patch::{LineRule, MergeRules, StanzaOp, Step};
pub use preview::{ImpactDomain, ImpactTable, Preview, UnhandledLine};

/// The reason of a collected route of a protocol that the engine does not
/// compute, in a scenario.
pub const NOT_RECOMPUTED: &str = "routing not recomputed";

/// The start of the reason of a collected BGP route that the calculation of
/// the base does not give, in a scenario. The reason of the base follows it.
pub const BGP_NOT_COMPUTED: &str = "bgp route not computed";

/// The reason of a route that a scenario changes or keeps through a down
/// interface, where the computed table of the base does not agree with the
/// collected table.
pub const GUARD_MISMATCH: &str = "route table guard mismatch";

/// The reason of an OSPF route of a scenario in an area whose built database
/// of the base differs from the collected database.
pub const OSPF_DATABASE_DIFFERS: &str =
    "ospf database of the base differs from the collected database";

/// The reason of a seeded route of a scenario with a gateway that is not
/// on a connected subnet of the interface of its next hop, or with a
/// collected path that has a gateway and no interface.
pub const SEED_GATEWAY_NOT_CONNECTED: &str =
    "gateway of the seeded route not on a connected subnet";

/// The reason of a route with a next hop on a port channel with a member
/// that a layer takes down and a member that stays up.
pub const CHANNEL_NOT_KNOWN: &str = "port channel state not known after a member link down";

/// The base process and flooding scope affected by a database difference.
/// An unqualified area applies to every process of the VRF.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct OspfScope {
    pub process: Option<(rsim_routing::ospf::Version, String)>,
    pub area: Option<rsim_routing::ospf::AreaId>,
    /// Prefixes from a differing area that an ABR can advertise into
    /// another area of this flooding domain.
    pub summary_prefixes: Arc<BTreeSet<Prefix>>,
    pub costs: Arc<crate::ospf::routes::CostGuard>,
}

impl std::str::FromStr for OspfScope {
    type Err = std::net::AddrParseError;
    fn from_str(area: &str) -> Result<Self, Self::Err> {
        Ok(Self {
            process: None,
            area: Some(area.parse()?),
            summary_prefixes: Arc::default(),
            costs: Arc::default(),
        })
    }
}

pub type OspfDiffers = BTreeSet<(String, Option<OspfScope>)>;

/// The reason of a flood copy to a port that does not forward in a VLAN of
/// a port that a layer takes down.
pub const STP_AFTER_LINK_DOWN: &str = "spanning tree state not known after link down";

/// The reason of a flood copy to a bridge-facing port in a VLAN where a
/// layer adds a bridge link or changes layer 2 topology.
pub const STP_AFTER_TOPOLOGY_CHANGE: &str = "spanning tree state not known after topology change";

/// The VLANs whose spanning tree the layers of a scenario change.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StpChange {
    /// Layers affecting this switch by VLAN. None covers every VLAN.
    layers: BTreeMap<Option<u16>, BTreeSet<usize>>,
    /// VLANs with a link addition or a topology edit.
    topology: BTreeSet<Option<u16>>,
    /// Only affected switches need port data. Lowering passes share it.
    ports: Option<Arc<StpPorts>>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StpPorts {
    /// Includes logical cuts and source edits, but excludes cost changes
    /// caused only by a surviving channel losing a member.
    structural: BTreeSet<Option<u16>>,
    pub(crate) trees: BTreeMap<u16, crate::stp::ResultTree>,
    /// Surviving ports toward another bridge, including newly linked access ports.
    pub(crate) transit: BTreeSet<String>,
    /// A member loss makes the observed automatic cost obsolete.
    pub(crate) reduced: BTreeSet<String>,
    /// Validated bridge links which disappeared from the new component.
    pub(crate) removed: BTreeSet<(u16, String)>,
    /// VLANs where a validated cost change left the logical tree intact.
    pub(crate) retained: BTreeSet<u16>,
    /// SVIs whose only potential forwarding ports have unresolved state.
    pub(crate) carriers: BTreeMap<String, SviCarrier>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SviCarrier {
    pub(crate) reasons: Vec<String>,
    pub(crate) spans: Vec<SourceSpan>,
    /// Old designated and alternate roles can both change in a new tree.
    pub(crate) alternates: Vec<SviAlternative>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SviAlternative {
    pub(crate) port: String,
    /// A forwarding role alone cannot establish LACP or VLAN membership.
    pub(crate) eligible: bool,
    /// The group is the only unresolved eligibility predicate on this port.
    pub(crate) eligible_if_active: bool,
    pub(crate) observed: Option<bool>,
    pub(crate) independent: bool,
}

impl StpChange {
    pub(crate) fn carriers(&self) -> impl Iterator<Item = (&String, &SviCarrier)> {
        self.ports.iter().flat_map(|p| &p.carriers)
    }

    pub(crate) fn ports_mut(&mut self) -> &mut StpPorts {
        Arc::make_mut(self.ports.get_or_insert_with(Default::default))
    }

    pub(crate) fn reduced(&self, port: &str) -> bool {
        self.ports
            .as_ref()
            .is_some_and(|p| p.reduced.contains(port))
    }

    pub(crate) fn tree(&self, vlan: u16) -> Option<&crate::stp::ResultTree> {
        self.ports.as_ref()?.trees.get(&vlan)
    }

    /// The VLAN and first participating bridge identify a validated component.
    pub(crate) fn island(&self, vlan: u16) -> Option<(u16, String)> {
        let tree = self.tree(vlan)?.as_ref().ok()?;
        Some((vlan, tree.costs.keys().next()?.clone()))
    }

    pub fn has(&self, vlan: u16) -> bool {
        self.layers.contains_key(&None) || self.layers.contains_key(&Some(vlan))
    }

    pub(crate) fn flushes(&self, port: &str, vlan: u16) -> bool {
        self.has(vlan)
            && self.ports.as_ref().is_some_and(|p| {
                !p.retained.contains(&vlan)
                    && (p.transit.contains(port)
                        || !p.removed.is_empty() && p.removed.contains(&(vlan, port.to_owned())))
            })
    }

    pub(crate) fn cost_only(&self, vlan: u16) -> bool {
        self.has(vlan)
            && self.ports.as_ref().is_none_or(|p| {
                !p.structural.contains(&None) && !p.structural.contains(&Some(vlan))
            })
    }

    pub(crate) fn causes(&self, vlan: u16) -> impl Iterator<Item = usize> + '_ {
        [None, Some(vlan)]
            .into_iter()
            .filter_map(|v| self.layers.get(&v))
            .flatten()
            .copied()
    }

    pub(crate) fn any_topology(&self) -> bool {
        !self.topology.is_empty()
    }

    pub fn has_topology(&self, vlan: u16) -> bool {
        self.topology.contains(&None) || self.topology.contains(&Some(vlan))
    }

    pub fn is_empty(&self) -> bool {
        self.layers.is_empty()
    }
}

pub(crate) type SwitchPort = (String, String);
pub(crate) type Membership = Option<BTreeSet<u16>>;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum StpCause {
    Cut,
    Topology,
    ChannelCost,
}

/// Each edge lists the VLANs present at both ends of a bridge link.
/// A missing membership leaves the VLANs unrestricted at that end.
#[derive(Clone, Default)]
pub(crate) struct StpScope {
    seeds: Vec<(String, StpCause, Option<u16>, usize)>,
    channels: Vec<(SwitchPort, Membership, usize)>,
    sources: BTreeMap<String, BTreeSet<usize>>,
    links: BTreeMap<String, Vec<(String, Membership)>>,
}

impl StpScope {
    pub(crate) fn is_empty(&self) -> bool {
        self.seeds.is_empty() && self.channels.is_empty()
    }

    pub fn change(&mut self, device: &str, vlans: &Membership, topology: bool, layer: usize) {
        self.seed(
            device,
            vlans,
            if topology {
                StpCause::Topology
            } else {
                StpCause::Cut
            },
            layer,
        );
    }

    pub fn member_loss(&mut self, port: &SwitchPort, vlans: Membership, layer: usize) {
        if vlans.as_ref().is_none_or(|vs| !vs.is_empty()) {
            self.channels.push((port.clone(), vlans, layer));
        }
    }

    /// Resolve the member count and rate before propagating a cost change
    /// across the VLAN. Other edits on the same VLAN remain independent.
    pub fn price_channels(&mut self, network: &crate::stp::Network) {
        for (port, mut vlans, layer) in std::mem::take(&mut self.channels) {
            if let Some(vs) = &mut vlans {
                vs.retain(|&vlan| !network.preserves_cost(&port, vlan));
            }
            self.seed(&port.0, &vlans, StpCause::ChannelCost, layer);
        }
    }

    fn seed(&mut self, device: &str, vlans: &Membership, cause: StpCause, layer: usize) {
        if let Some(vlans) = vlans {
            self.seeds.extend(
                vlans
                    .iter()
                    .map(|&v| (device.to_owned(), cause, Some(v), layer)),
            );
        } else {
            self.seeds.push((device.to_owned(), cause, None, layer));
        }
    }

    pub fn source(&mut self, device: &str, layer: usize) {
        self.sources.entry(device.into()).or_default().insert(layer);
        self.change(device, &None, true, layer);
    }

    pub fn routed_peer(&mut self, device: &str, far: &str) {
        if let Some(layers) = self.sources.get(device) {
            self.seeds.extend(
                layers
                    .iter()
                    .map(|&layer| (far.to_owned(), StpCause::Topology, None, layer)),
            );
        }
    }

    pub fn link(&mut self, a: &str, b: &str, left: &Membership, right: &Membership) {
        if self.is_empty() || a == b {
            return;
        }
        let vlans = match (left, right) {
            (Some(x), Some(y)) => Some(x.intersection(y).copied().collect()),
            (x, None) | (None, x) => x.clone(),
        };
        if vlans.as_ref().is_some_and(BTreeSet::is_empty) {
            return;
        }
        self.links
            .entry(a.into())
            .or_default()
            .push((b.into(), vlans.clone()));
        self.links
            .entry(b.into())
            .or_default()
            .push((a.into(), vlans));
    }

    /// Propagate each kind of change independently over the union of the
    /// base and scenario links. A known link restricts an all-VLAN change.
    pub fn resolve(self, devices: &mut BTreeMap<String, DeviceScenario>) {
        let mut pending = self.seeds;
        let mut seen = BTreeSet::new();
        while let Some((device, cause, vlan, layer)) = pending.pop() {
            if !seen.insert((device.clone(), cause, vlan, layer)) {
                continue;
            }
            if let Some(d) = devices.get_mut(&device) {
                d.stp.layers.entry(vlan).or_default().insert(layer);
                if cause != StpCause::Cut {
                    d.stp.topology.insert(vlan);
                }
                if cause != StpCause::ChannelCost {
                    d.stp.ports_mut().structural.insert(vlan);
                }
            }
            for (far, link) in self.links.get(&device).into_iter().flatten() {
                match (vlan, link) {
                    (None, Some(vlans)) => {
                        pending.extend(vlans.iter().map(|&v| (far.clone(), cause, Some(v), layer)))
                    }
                    (Some(v), Some(vlans)) if !vlans.contains(&v) => {}
                    _ => pending.push((far.clone(), cause, vlan, layer)),
                }
            }
        }
    }
}

/// Assumption text recorded when a trace traverses a synthesized neighbour
/// entry for an added link.
pub const ADDED_LINK_ARP_ASSUMPTION: &str = "added link uses synthetic neighbor resolution";

/// Assumption text recorded when a trace traverses a synthesized neighbour
/// entry of a sub-interface whose MAC, or the MAC of its far sub-interface,
/// is the MAC of its port with no collected row.
pub const ADDED_SUB_INTERFACE_MAC_ASSUMPTION: &str =
    "added link sub-interface uses the MAC of its port";

/// Assumption text recorded when a trace traverses a synthesized neighbour
/// entry for an added device (whose admin state and MACs are synthesized).
pub const ADDED_DEVICE_ASSUMPTION: &str =
    "added device uses configured admin state and synthetic MAC";

/// Deterministic locally-administered unicast MAC synthesized for an interface
/// of a device added by an `add-device` layer.
pub fn synthetic_mac(device: &str, interface: &str) -> rsim_core::Mac {
    let hash = blake3::hash(format!("rsim-added-mac:{device}:{interface}").as_bytes());
    let b = hash.as_bytes();
    rsim_core::Mac([(b[0] & 0xfe) | 0x02, b[1], b[2], b[3], b[4], b[5]])
}

/// The vendors whose routers and switches have route calculation.
pub const VENDORS: &[&str] = &["vyos", "nxos", "iosxr", "iosxe"];

/// The pass of the lowering of a router or a switch.
#[derive(Clone, Debug, Default)]
pub enum Pass {
    /// A snapshot twin. Each VRF forwards on its collected table.
    #[default]
    Snapshot,
    /// The base of a scenario. It forwards as a snapshot twin, and the
    /// lowering keeps the tables of each VRF with a guard.
    Base,
    /// A scenario. Each VRF with a guard forwards on the table of
    /// [`forward`].
    Scenario(DeviceScenario),
}

/// The inputs of the forwarding tables of one device in a scenario.
#[derive(Clone, Debug, Default)]
pub struct DeviceScenario {
    /// The tables of the base of each VRF with a guard.
    pub base: std::sync::Arc<BTreeMap<String, BaseVrf>>,
    /// The interfaces of the device that a layer takes down.
    pub down: BTreeSet<String>,
    /// The interfaces of `down` that a layer on a sub-interface of another
    /// device takes down at the far end of its link. The config of the
    /// device need not have them.
    pub far: BTreeSet<String>,
    /// The spans of the layers of the scenario.
    pub spans: Vec<SourceSpan>,
    /// The interfaces whose OSPF cost depends on a channel with fewer members.
    pub uncertain: BTreeSet<String>,
    /// The VLANs whose spanning tree the layers change.
    pub stp: StpChange,
    /// True if this device was added by an `add-device` layer (so it has no
    /// collected state and uses configured admin state and synthetic MACs).
    pub added_device: bool,
    /// True when the effective edits can change routing, including a
    /// filter that can disrupt a session or change routing policy.
    pub routing: bool,
    /// The VRFs and areas of the database guard of the base, of each device,
    /// with an LSA that differs.
    pub ospf_differs: Arc<OspfDiffers>,
    /// A lower cost changed the winner only under observed link metrics.
    pub ospf_cost_conflicts: Arc<BTreeMap<String, BTreeSet<Prefix>>>,
    /// For a fully replayed VRF, the prefixes still disputed after the cut.
    pub ospf_cut_conflicts: Arc<BTreeMap<String, BTreeSet<Prefix>>>,
    /// Evidence that an observed route survives an isolated edit.
    pub exits: Option<Arc<ExitEvidence>>,
}

/// Typed dependencies for one router and edit. A base disagreement
/// remains visible on a route with this evidence.
#[derive(Clone, Debug)]
pub struct ExitEvidence(Proof);

#[derive(Clone, Debug)]
enum Proof {
    Ospf(OspfExits),
    Bgp(withdrawal::Exit),
    Outside(withdrawal::Outside),
}

impl ExitEvidence {
    pub(crate) fn ospf(change: OspfExits) -> Arc<Self> {
        Arc::new(Self(Proof::Ospf(change)))
    }
}

/// A monotone change to one OSPF process. Keep the original interface evidence
/// separate from the layer spans and the observed route.
#[derive(Clone, Debug)]
pub(crate) struct OspfExits {
    vrf: String,
    version: rsim_routing::ospf::Version,
    process: String,
    changed: BTreeMap<String, SourceSpan>,
    /// Removed stub networks and the corresponding far interfaces.
    cables: Vec<(Prefix, SourceSpan)>,
}

impl OspfExits {
    pub(crate) fn of(cfg: &RouterConfig, costs: BTreeMap<&str, u32>) -> Option<Self> {
        use rsim_routing::ospf::config::NetworkType;
        let mut affected = cfg.processes.iter().filter(|p| {
            p.interfaces
                .iter()
                .any(|i| costs.contains_key(i.name.as_str()))
        });
        let p = affected.next()?;
        if affected.next().is_some()
            || p.areas.len() != 1
            || !p.unhandled.is_empty()
            || !p.redistribute.is_empty()
        {
            return None;
        }
        let mut changed = BTreeMap::new();
        for (port, cost) in costs {
            let interface = p.interfaces.iter().find(|i| i.name == port)?;
            let old = interface.cost?;
            if !interface.up
                || interface.loopback
                || interface.passive
                || interface.network != NetworkType::PointToPoint
                || old == 0
                || cost < old
            {
                return None;
            }
            if cost > old {
                changed.insert(port.to_string(), interface.span.clone());
            }
        }
        Some(Self {
            vrf: p.vrf.clone(),
            version: p.version,
            process: p.process.clone(),
            changed,
            cables: Vec::new(),
        })
    }

    /// Each pair connects the same two routers, ordered by device name.
    pub(crate) fn cables(
        left: &RouterConfig,
        right: &RouterConfig,
        pairs: &[[SwitchPort; 2]],
    ) -> Option<[Self; 2]> {
        use rsim_routing::ospf::config::{NetworkType, Process};
        let ([left], [right]) = (left.processes.as_slice(), right.processes.as_slice()) else {
            return None;
        };
        if left.version != right.version || pairs.is_empty() {
            return None;
        }
        let root = |p: &Process| {
            if p.areas.len() != 1
                || !p.unhandled.is_empty()
                || !p.redistribute.is_empty()
                || p.default_originate.is_some()
            {
                return None;
            }
            Some(Self {
                vrf: p.vrf.clone(),
                version: p.version,
                process: p.process.clone(),
                changed: BTreeMap::new(),
                cables: Vec::new(),
            })
        };
        let endpoint = |p: &Process, port: &str| {
            let i = p.interfaces.iter().find(|i| i.name == port)?;
            if p.interfaces.iter().any(|other| {
                other
                    .name
                    .strip_prefix(port)
                    .is_some_and(|s| s.starts_with('.'))
            }) || !i.up
                || i.loopback
                || i.passive
                || i.unnumbered
                || !i.secondaries.is_empty()
                || i.network != NetworkType::PointToPoint
            {
                return None;
            }
            let (address, len) = i.address?;
            Some((address, Prefix::new(address, len), i.area, i.span.clone()))
        };
        let (mut first, mut second) = (root(left)?, root(right)?);
        for [near, far] in pairs {
            let (a, network, area, here) = endpoint(left, &near.1)?;
            let (b, other, peer_area, there) = endpoint(right, &far.1)?;
            if a == b || network != other || area != peer_area {
                return None;
            }
            first.changed.insert(near.1.clone(), here.clone());
            second.changed.insert(far.1.clone(), there.clone());
            first.cables.push((network, there));
            second.cables.push((network, here));
        }
        Some([first, second])
    }

    fn applies(&self, down: &BTreeSet<String>, unchanged: bool) -> bool {
        if !self.cables.is_empty() {
            down.len() == self.changed.len() && self.changed.keys().all(|i| down.contains(i))
        } else {
            down.is_empty() && (!self.changed.is_empty() || unchanged)
        }
    }

    /// The shortest path cannot return through its own root (RFC 2328
    /// section 16.1). Raising costs on unused exits or removing them and
    /// their return edges cannot displace an observed winner. Exclude
    /// every removed stub. The edited model must independently
    /// agree on every next hop, including the resolved physical handoff.
    fn retain(
        &self,
        base: &BaseVrf,
        ospf: &crate::ospf::routes::OspfRoutes,
        row: &Row,
        observed: &Route,
        predicted: &Route,
    ) -> Option<Route> {
        let prefix = row.prefix;
        let kind = RouteKind::Learned(RouteProtocol::Ospf);
        if row.category != Category::Differ
            || row
                .fields
                .iter()
                .any(|f| !matches!(*f, "next_hops" | "metric"))
            || self
                .cables
                .iter()
                .any(|(stub, _)| stub.contains(prefix.addr()) || prefix.contains(stub.addr()))
            || row.vrf != self.vrf
            || base.backups.contains_key(&prefix)
            || !base.ospf.intra_area(prefix, self.version, &self.process)
            || !ospf.intra_area(prefix, self.version, &self.process)
            || [observed, predicted].iter().any(|route| {
                route.kind != kind
                    || route.selection().is_some()
                    || route.has_discard()
                    || route.unknown_reason().is_some()
                    || route.next_hops().is_empty()
            })
            || observed
                .next_hops()
                .iter()
                .any(|h| h.gateway.is_none() || self.changed.contains_key(h.interface.as_str()))
            || (!self.changed.is_empty() && observed.next_hops() != predicted.next_hops())
        {
            return None;
        }
        let original = base.collected.get(&prefix)?;
        if original.next_hops() != observed.next_hops() || original.kind != kind {
            return None;
        }
        let mut kept = observed.clone();
        for span in row
            .spans
            .iter()
            .chain(&predicted.spans)
            .chain(self.changed.values())
            .chain(self.cables.iter().map(|(_, span)| span))
        {
            if !kept.spans.contains(span) {
                kept.spans.push(span.clone());
            }
        }
        Some(kept)
    }
}

impl Pass {
    /// A source edit can remove the last configured static in a family.
    /// The selected rows still belong to the snapshot.
    pub(crate) fn seed_static(&self, vrf: &str, prefix: Prefix, no_config: bool) -> bool {
        no_config
            && match self {
                Pass::Scenario(sc) => sc
                    .base
                    .get(vrf)
                    .and_then(|b| b.routes.get(&prefix))
                    .is_some_and(|r| r.class == Class::Seeded),
                _ => true,
            }
    }

    /// Reconsider changed, guard-matched routes before the final resolution
    /// of recursive gateways. A backup can be the only route to a gateway.
    pub(crate) fn recursive_backups(
        &self,
        vrf: &str,
        computed: &Fib,
        sides: &rsim_guard::Sides,
    ) -> Vec<rsim_routing::Candidate> {
        let Pass::Scenario(s) = self else {
            return Vec::new();
        };
        let Some(base) = s.base.get(vrf) else {
            return Vec::new();
        };
        let mut candidates = Vec::new();
        if base.backups.is_empty() || !s.routing {
            return candidates;
        }
        for row in &base.rows {
            let p = row.prefix;
            let Some(list) = base.backups.get(&p) else {
                continue;
            };
            if row.category != Category::Match
                || base.unchanged(
                    p,
                    base.computed.get(&p).as_ref(),
                    computed.get(&p).as_ref(),
                    sides,
                )
            {
                continue;
            }
            for b in list {
                if b.not_computed && b.eligible(&s.down) {
                    candidates.push(rsim_routing::Candidate::new(
                        p,
                        b.distance,
                        unknown(&b.route, NOT_RECOMPUTED, &[]),
                    ));
                }
            }
        }
        candidates
    }

    /// The rules of the device for a next hop whose longest match is a
    /// default route that the collected route table shows: the rules of the
    /// base in a scenario pass, each `NotKnown` with no VRF in the base, and
    /// else `observed`.
    pub(crate) fn observed_rules(
        &self,
        observed: impl FnOnce() -> rsim_routing::DefaultRules,
    ) -> rsim_routing::DefaultRules {
        match self {
            Pass::Scenario(s) => s
                .base
                .values()
                .next()
                .map_or(rsim_routing::ThroughDefault::NotKnown.into(), |b| {
                    b.observed_rules
                }),
            Pass::Snapshot | Pass::Base => observed(),
        }
    }
}

/// A non-selected collected route that may compete after a withdrawal.
#[derive(Clone, Debug, PartialEq)]
pub struct BackupRoute {
    /// Lowest possible distance. Without an observation no winner can
    /// exclude this route by distance alone.
    pub distance: u8,
    pub route: Route,
    /// True if the route belongs to a protocol that rsim does not recompute
    /// (e.g. RIP, EIGRP, IS-IS).
    pub not_computed: bool,
}

impl BackupRoute {
    fn eligible(&self, down: &BTreeSet<String>) -> bool {
        let hops = self.route.next_hops();
        hops.is_empty() || hops.iter().any(|h| !is_down(down, h.interface.as_str()))
    }
}

/// Non-selected collected route rows of `vrf` kept as backup candidates for
/// protocols that rsim does not recompute (such as `kernel` routes or
/// uncomputed dynamic protocols like RIP/EIGRP/IS-IS).
pub(crate) fn collect_backups(
    col: &crate::collected::Collected,
    vrf: &str,
    hop: impl Fn(&str, Option<IpAddr>) -> rsim_functions::RouteNextHop,
) -> BTreeMap<Prefix, Vec<BackupRoute>> {
    use crate::collected::{RouteProtocol as ColProto, Typed};
    let mut out: BTreeMap<Prefix, Vec<BackupRoute>> = BTreeMap::new();
    for r in col
        .routes
        .iter()
        .filter(|r| !r.selected && *r.vrf == *vrf && r.active != Some(false))
    {
        let Some(p) = r.prefix.value() else {
            continue;
        };
        let proto = r.protocol.as_str();
        // Computed protocols are already recomputed by the scenario engine.
        let computed = matches!(
            r.protocol,
            ColProto::Connected
                | ColProto::Direct
                | ColProto::Local
                | ColProto::Static
                | ColProto::Ospf
                | ColProto::Ospf6
                | ColProto::Bgp
                | ColProto::Hsrp
                | ColProto::Vrrp
        ) || proto.starts_with("ospf")
            || proto.starts_with("bgp")
            || proto == "static"
            || proto == "direct"
            || proto == "local";
        if computed {
            continue;
        }
        // Only a selected route can have the access seed proof. A
        // discard next hop says nothing about a backup's survival.
        let kind = match r.protocol {
            ColProto::Kernel => RouteKind::Static,
            ColProto::Rip | ColProto::Ripng => RouteKind::Learned(RouteProtocol::Rip),
            ColProto::Isis => RouteKind::Learned(RouteProtocol::Isis),
            ColProto::Eigrp => RouteKind::Learned(RouteProtocol::Eigrp),
            _ => RouteKind::Learned(RouteProtocol::Other),
        };
        let discard = r.kind.as_deref().is_some_and(|k| {
            matches!(
                k,
                "blackhole" | "reject" | "unreachable" | "prohibit" | "null"
            )
        }) || r
            .interface
            .as_deref()
            .is_some_and(|i| i.eq_ignore_ascii_case("null0"));
        let route = if discard {
            Route::new(RouteKind::Null, Vec::new(), vec![r.span.clone()])
        } else {
            let hops = r
                .interface
                .as_deref()
                .map(|i| hop(i, r.next_hop.as_ref().and_then(Typed::value)))
                .into_iter()
                .collect();
            Route::new(kind, hops, vec![r.span.clone()])
        };
        out.entry(p).or_default().push(BackupRoute {
            distance: r.distance.unwrap_or(0),
            route,
            not_computed: true,
        });
    }
    for list in out.values_mut() {
        list.sort_by_key(|b| b.distance);
    }
    out
}

/// The tables of one VRF of the base with a guard.
#[derive(Clone)]
pub struct BaseVrf {
    pub computed: Fib,
    /// The collected table with the guard results.
    pub collected: Fib,
    pub rows: Vec<Row>,
    /// The collected route of each prefix with its class.
    pub routes: BTreeMap<Prefix, CollectedRoute>,
    /// The OSPF calculations of the VRF in the base.
    pub ospf: crate::ospf::routes::OspfRoutes,
    /// The prefixes of [`Class::Seeded`] whose collected route has a path
    /// with a gateway and no interface, or with a gateway outside each
    /// connected subnet of its interface.
    pub recursive_seeded: BTreeSet<Prefix>,
    /// The rules of the device for a next hop whose longest match is a
    /// default route that the collected route table of the base shows.
    pub observed_rules: rsim_routing::DefaultRules,
    /// Non-selected collected backup routes of non-computed protocols, sorted
    /// by administrative distance per prefix.
    pub backups: BTreeMap<Prefix, Vec<BackupRoute>>,
}

impl BaseVrf {
    fn unchanged(
        &self,
        p: Prefix,
        before: Option<&Route>,
        after: Option<&Route>,
        sides: &rsim_guard::Sides,
    ) -> bool {
        // A rank or dependency edit can let a backup win even if both
        // forwarding actions still discard or name the same next hop.
        if self.backups.contains_key(&p)
            && let Some(route) = self.routes.get(&p)
            && route.class == Class::Compared
        {
            if before.map(|r| &r.spans) != after.map(|r| &r.spans) {
                return false;
            }
            if let Some(attrs) = sides.computed.get(&p) {
                if let Some(old) = route.distance
                    && attrs.distance != rsim_guard::Value::One(u64::from(old))
                {
                    return false;
                }
                if let Some(observed) = sides.collected.get(&p)
                    && observed.metric.differs(&attrs.metric)
                {
                    return false;
                }
            }
        }
        before.map(View::of) == after.map(View::of)
            && before.and_then(Route::selection) == after.and_then(Route::selection)
    }
}

impl std::fmt::Debug for BaseVrf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BaseVrf")
            .field("computed", &self.computed)
            .field("collected", &self.collected)
            .field("rows", &self.rows)
            .field("routes", &self.routes)
            .field("recursive_seeded", &self.recursive_seeded)
            .finish_non_exhaustive()
    }
}

/// Whether each table of the lowering of a device in a base pass stays the
/// table of a scenario pass on the same input with no down interface on the
/// device, by the value of [`DeviceScenario::routing`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Steady([bool; 2]);

impl Default for Steady {
    fn default() -> Steady {
        Steady([true; 2])
    }
}

impl Steady {
    /// True if each table stays with `routing` as [`DeviceScenario::routing`].
    pub fn holds(&self, routing: bool) -> bool {
        self.0[usize::from(routing)]
    }

    /// Marks the device as not steady.
    pub(crate) fn never(&mut self) {
        self.0 = [false; 2];
    }

    /// Adds the VRF with the collected table `t` with the guard results of
    /// the base and the tables `base`: [`forward`] with the computed table
    /// of the base and no down interface gives `t`, with no prefix and with
    /// each prefix as an OSPF prefix in doubt. A route that [`forward`]
    /// changes has the spans of the layers, and a span stands for them.
    fn add(&mut self, t: &Fib, base: &BaseVrf) {
        let spans = [SourceSpan::line("layer", 1)];
        let down = BTreeSet::new();
        let none = BTreeSet::new();
        let all: BTreeSet<Prefix> = t
            .entries()
            .into_iter()
            .chain(base.computed.entries())
            .map(|(p, _)| p)
            .collect();
        let keeps = |routing: bool| {
            [&none, &all].into_iter().all(|doubt| {
                forward(t, base, &base.computed, &down, &spans, routing, doubt).same_routes(t)
            })
        };
        // A table that stays with `routing` stays with no `routing`.
        let routed = self.0[1] && keeps(true);
        let fixed = self.0[0] && (routed || keeps(false));
        self.0 = [fixed, routed];
    }
}

/// True if the interface `name` is down: a layer names it or the interface
/// of which it is a sub-interface.
pub fn is_down(down: &BTreeSet<String>, name: &str) -> bool {
    down.contains(name)
        || name
            .match_indices('.')
            .any(|(i, _)| down.contains(&name[..i]))
}

/// Sets each OSPF interface of the config that is down to not up.
pub fn down_ospf(cfg: &mut RouterConfig, down: &BTreeSet<String>) {
    for p in &mut cfg.processes {
        for i in &mut p.interfaces {
            if is_down(down, &i.name) {
                i.up = false;
            }
        }
    }
}

/// Sets the passive state of each OSPF interface `interface` of the config.
/// Gives true if such an interface was passive, and `None` with no such
/// interface.
pub fn set_passive(cfg: &mut RouterConfig, interface: &str, passive: bool) -> Option<bool> {
    let mut was = None;
    for p in &mut cfg.processes {
        for i in p.interfaces.iter_mut().filter(|i| i.name == interface) {
            was = Some(was.unwrap_or(false) || i.passive);
            i.passive = passive;
        }
    }
    was
}

/// Sets the cost of each OSPF interface `interface` of the config. Gives
/// true if the config has such an interface.
pub fn set_cost(cfg: &mut RouterConfig, interface: &str, cost: u32) -> bool {
    let mut found = false;
    for p in &mut cfg.processes {
        for i in p.interfaces.iter_mut().filter(|i| i.name == interface) {
            i.cost = Some(cost);
            found = true;
        }
    }
    found
}

/// The selected table and the configured host routes to install after comparison.
pub(crate) struct ForwardingTable<'a> {
    pub selected: &'a mut Fib,
    pub locals: Vec<(Prefix, Route)>,
    pub backups: BTreeMap<Prefix, Vec<BackupRoute>>,
}

impl<'a> From<&'a mut Fib> for ForwardingTable<'a> {
    fn from(selected: &'a mut Fib) -> Self {
        Self {
            selected,
            locals: Vec::new(),
            backups: BTreeMap::new(),
        }
    }
}

/// The end of the RIB guard of a VRF, with the computed table `computed`,
/// the collected route of each prefix in `routes` and the distances and
/// metrics of both tables in `sides`, and the rules `observed_rules` of the
/// device that the collected route table shows for a next hop through a
/// default route. A snapshot pass
/// marks the collected table `t` with the guard rows and adds the rows to
/// `rows`. A base pass also adds the tables and the collected routes of the
/// VRF to `tables`. A scenario pass marks `t` with the rows of the base.
/// It then replaces `t` with the table of [`forward`], or of [`fallback`]
/// for a VRF with no tables in the base, if that table differs from `t` in
/// a route or in a guard result. The OSPF prefixes in doubt of [`forward`]
/// are the prefixes of the OSPF routes of the scenario and of the base in
/// an area of [`DeviceScenario::ospf_differs`]. In that table, each route
/// with a next hop on a port channel of [`DeviceScenario::uncertain`] is
/// unknown with the reason [`CHANNEL_NOT_KNOWN`]. A base pass adds the VRF
/// to `steady`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn finish<'a>(
    pass: &Pass,
    vrf: &str,
    table: impl Into<ForwardingTable<'a>>,
    routes: &BTreeMap<Prefix, CollectedRoute>,
    computed: Fib,
    sides: &rsim_guard::Sides,
    ospf: &crate::ospf::routes::OspfRoutes,
    recursive_seeded: &BTreeSet<Prefix>,
    observed_rules: rsim_routing::DefaultRules,
    rows: &mut Vec<Row>,
    tables: &mut Vec<(String, BaseVrf)>,
    steady: &mut Steady,
) {
    let ForwardingTable {
        selected: t,
        locals,
        backups,
    } = table.into();
    let overlay = |table: &mut Fib| {
        for (prefix, route) in locals {
            table.insert(prefix, route);
        }
    };
    match pass {
        Pass::Snapshot | Pass::Base => {
            let r = rsim_guard::compare_with(vrf, &computed, t, routes, sides);
            overlay(t);
            rsim_guard::mark(t, &r);
            if matches!(pass, Pass::Base) {
                let mut computed = computed;
                computed.shrink_to_fit();
                // A matched disposition can have no observed distance. Keep
                // the installed base distance to detect edits that change
                // the ranking against a non-selected candidate.
                let mut ranked = routes.clone();
                for p in backups.keys() {
                    if let Some(route) = ranked.get_mut(p)
                        && route.class == Class::Compared
                        && route.distance.is_none()
                        && let Some(attrs) = sides.computed.get(p)
                        && let rsim_guard::Value::One(distance) = attrs.distance
                    {
                        route.distance = u8::try_from(distance).ok();
                    }
                }
                let base = BaseVrf {
                    computed,
                    collected: t.clone(),
                    rows: r.clone(),
                    routes: ranked,
                    ospf: ospf.clone(),
                    recursive_seeded: recursive_seeded.clone(),
                    observed_rules,
                    backups,
                };
                steady.add(t, &base);
                tables.push((vrf.to_string(), base));
            }
            rows.extend(r);
        }
        Pass::Scenario(s) => {
            overlay(t);
            let new = match s.base.get(vrf) {
                Some(b) => {
                    rsim_guard::mark(t, &b.rows);
                    let mut computed = computed;
                    for (prefix, why, spans) in ospf.wide_missing() {
                        if b.ospf.knows_lsdb_prefix(prefix) || b.collected.get(&prefix).is_some() {
                            continue;
                        }
                        let covered_by_local = computed.get(&prefix).is_some_and(|r| {
                            matches!(
                                r.kind,
                                RouteKind::Connected
                                    | RouteKind::Local
                                    | RouteKind::Static
                                    | RouteKind::Null
                            )
                        });
                        if !covered_by_local {
                            computed.insert(
                                prefix,
                                Route::unknown(
                                    RouteKind::Learned(RouteProtocol::Ospf),
                                    why.to_string(),
                                    spans.to_vec(),
                                ),
                            );
                        }
                    }
                    let mut doubt = ospf.in_areas(&s.ospf_differs, vrf);
                    doubt.extend(b.ospf.in_areas(&s.ospf_differs, vrf));
                    if let Some(conflicts) = s.ospf_cut_conflicts.get(vrf) {
                        doubt.retain(|prefix| conflicts.contains(prefix));
                    }
                    forward_with_attributes(
                        t,
                        b,
                        &computed,
                        &s.down,
                        &s.spans,
                        s.routing,
                        &doubt,
                        s.ospf_cost_conflicts.get(vrf),
                        s.exits.as_deref().map(|edit| (&edit.0, ospf)),
                        sides,
                    )
                }
                None => fallback_for(t, &s.down, &s.spans, s.routing),
            };
            // Bundle lowering still has both candidate tables. Let it
            // resolve SVI autostate before losing the active route.
            let unresolved: BTreeSet<_> = s
                .uncertain
                .iter()
                .filter(|name| !s.stp.carriers().any(|(svi, _)| svi == *name))
                .cloned()
                .collect();
            let new = if unresolved.is_empty() {
                new
            } else {
                through_uncertain(&new, &unresolved, &s.spans)
            };
            if !new.same_routes(t) {
                *t = new;
            }
        }
    }
}

/// Apply pending BGP coverage after resolving the scenario's guard.
pub(crate) fn finish_imports(
    pass: &Pass,
    bgp: Option<&crate::bgp_build::VrfBgp>,
    t: &mut Fib,
    sides: &rsim_guard::Sides,
    platform: rsim_routing::Platform,
) {
    if let Pass::Scenario(s) = pass
        && let Some(b) = bgp.filter(|b| !b.unseen.is_empty())
    {
        let best = platform.distance(rsim_routing::Origin::Ebgp);
        apply_scoped_imports(t, &b.unseen, &s.spans, &b.import_sources, |p| {
            sides.computed.get(p).is_some_and(
                |attrs| matches!(attrs.distance,rsim_guard::Value::One(d) if d<u64::from(best)),
            )
        });
    }
}

/// Represent unenumerated imports in the forwarding table only. A
/// possible longer route can also change the result inside an existing
/// route. A winner longer than every possible import remains decisive.
#[cfg(test)]
fn apply_import_gaps(
    t: &mut Fib,
    gaps: &BTreeMap<Prefix, crate::bgp_build::ImportGap>,
    spans: &[SourceSpan],
) {
    apply_scoped_imports(t, gaps, spans, &BTreeMap::new(), |_| false);
}

fn apply_scoped_imports(
    t: &mut Fib,
    gaps: &BTreeMap<Prefix, crate::bgp_build::ImportGap>,
    spans: &[SourceSpan],
    sources: &BTreeMap<Prefix, Arc<[SourceSpan]>>,
    beats_bgp: impl Fn(&Prefix) -> bool,
) {
    let evidence = |root: &Prefix| sources.get(root).map_or(spans, |s| s.as_ref());
    let mut missing: BTreeSet<_> = gaps.keys().copied().collect();
    for (prefix, route) in t.entries() {
        missing.remove(&prefix);
        if matches!(route.kind, RouteKind::Local) {
            continue;
        }
        let gap = (0..=prefix.len()).rev().find_map(|len| {
            let root = Prefix::new(prefix.addr(), len);
            let g = gaps.get(&root)?;
            (g.max_len > prefix.len()
                || (g.max_len == prefix.len()
                    && route.kind != RouteKind::Connected
                    && !beats_bgp(&prefix)))
            .then_some((root, g))
        });
        if let Some((root, g)) = gap {
            t.insert(prefix, unknown(&route, &g.reason, evidence(&root)));
        }
    }
    for prefix in missing {
        t.insert(
            prefix,
            Route::unknown(
                RouteKind::Learned(RouteProtocol::Bgp),
                gaps[&prefix].reason.to_string(),
                evidence(&prefix).to_vec(),
            ),
        );
    }
}

/// A route with the spans of the layers added.
fn with_layers(r: &Route, spans: &[SourceSpan]) -> Route {
    let mut r = r.clone();
    r.spans.extend(spans.iter().cloned());
    r
}

/// An unknown route of the kind of `from`, with its spans and the spans of
/// the layers.
fn unknown(from: &Route, why: &str, spans: &[SourceSpan]) -> Route {
    if from
        .unknown_code()
        .is_some_and(|(code, _)| code.is_routing_failure())
    {
        return with_layers(from, spans);
    }
    let mut all = from.spans.clone();
    all.extend(spans.iter().cloned());
    Route::unknown(from.kind, why, all)
}

/// The table `t` with each route with a next hop on an interface of
/// `uncertain`, or on a sub-interface of one, unknown with the reason
/// [`CHANNEL_NOT_KNOWN`].
fn through_uncertain(t: &Fib, uncertain: &BTreeSet<String>, spans: &[SourceSpan]) -> Fib {
    let mut out = Fib::new();
    for (p, r) in t.entries() {
        let r = if through_down(&r, uncertain) {
            unknown(&r, CHANNEL_NOT_KNOWN, spans)
        } else {
            r
        };
        out.insert(p, r);
        if let Some(f) = t.guard(&p) {
            out.set_guard(&p, f);
        }
    }
    out
}

/// True if a next hop of the route leaves on a down interface.
fn through_down(r: &Route, down: &BTreeSet<String>) -> bool {
    r.next_hops()
        .iter()
        .any(|h| is_down(down, h.interface.as_str()))
}

/// True if the gateway of each next hop of `r` is an IPv6 link-local
/// address, or if the longest route of `table` that holds the gateway is a
/// known connected route with a next hop on the interface of the next hop.
/// A next hop with no gateway holds.
fn gateways_connected(r: &Route, table: &BTreeMap<Prefix, Route>) -> bool {
    r.next_hops().iter().all(|h| {
        let Some(g) = h.gateway else {
            return true;
        };
        if matches!(g, IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80) {
            return true;
        }
        let max: u8 = if g.is_ipv4() { 32 } else { 128 };
        let longest = (0..=max)
            .rev()
            .find_map(|len| table.get(&Prefix::new(g, len)));
        longest.is_some_and(|c| {
            c.kind == RouteKind::Connected
                && View::of(c).unknown.is_none()
                && c.next_hops().iter().any(|x| x.interface == h.interface)
        })
    })
}

/// A known replacement excludes backups only when it wins on distance
/// or on the install stage's order of kinds at the same distance.
fn select_backup(
    prefix: Prefix,
    list: &[BackupRoute],
    replacement: Option<&Route>,
    attrs: Option<&rsim_guard::Attrs>,
    now: &BTreeMap<Prefix, Route>,
    down: &BTreeSet<String>,
    spans: &[SourceSpan],
) -> Option<Route> {
    use rsim_routing::Candidate;

    if replacement.is_some_and(|r| r.unknown_code().is_some()) {
        return None;
    }
    let distance = replacement.and_then(|_| match &attrs?.distance {
        rsim_guard::Value::One(d) => u8::try_from(*d).ok(),
        _ => None,
    });
    let mut eligible = Vec::new();
    let mut limit = distance.unwrap_or(u8::MAX);
    for b in list {
        if b.distance > limit {
            break;
        }
        let hops = b.route.next_hops();
        if !b.eligible(down) {
            continue;
        }
        let route = if b.not_computed {
            unknown(&b.route, NOT_RECOMPUTED, &[])
        } else if b.route.kind == RouteKind::Null {
            b.route.clone()
        } else {
            let kept = hops
                .iter()
                .filter(|h| !is_down(down, h.interface.as_str()))
                .cloned()
                .collect();
            let candidate = Route::new(b.route.kind, kept, b.route.spans.clone());
            if candidate.next_hops().is_empty() || !gateways_connected(&candidate, now) {
                continue;
            }
            candidate
        };
        limit = b.distance;
        eligible.push(Candidate::new(prefix, b.distance, route));
    }
    if eligible.is_empty() {
        return None;
    }
    if let Some(r) = replacement
        && distance == Some(limit)
    {
        eligible.push(Candidate::new(prefix, limit, r.clone()));
    }
    let mut route = if eligible.len() == 1 {
        eligible.pop()?.route
    } else {
        // The hops have already resolved. No gateway needs a default route.
        rsim_routing::install(eligible, false).get(&prefix)?
    };
    if let Some(r) = replacement {
        route.unknown_code()?;
        for span in &r.spans {
            if !route.spans.contains(span) {
                route.spans.push(span.clone());
            }
        }
    }
    Some(with_layers(&route, spans))
}

/// A collected route that the scenario keeps: unknown with the reason
/// [`GUARD_MISMATCH`] if a next hop leaves on a down interface.
fn kept(
    r: &Route,
    flag: RibGuardFlag,
    down: &BTreeSet<String>,
    spans: &[SourceSpan],
) -> (Route, RibGuardFlag) {
    if through_down(r, down) {
        (
            unknown(r, GUARD_MISMATCH, spans),
            RibGuardFlag::DiffersFromCollected,
        )
    } else {
        (r.clone(), flag)
    }
}

/// The forwarding table of a VRF in a scenario. `t` is the collected table
/// with the guard results of the base, `base` the tables of the base with
/// the class of each collected route, and `computed` the computed table of
/// the scenario. For each prefix in order:
///
/// - An unaffected collected route with a usable egress keeps its guard
///   when the calculation does not cover its protocol.
/// - A collected BGP route that the calculation of the base does not give
///   is unknown with the reason [`BGP_NOT_COMPUTED`] and the reason of the
///   base.
/// - A collected route of another protocol that is not computed is unknown
///   with the reason [`NOT_RECOMPUTED`].
/// - A seeded route other than a BGP route stays when the computed route of
///   its prefix is the same in the base and in the scenario. When `routing`
///   is true, a prefix of [`BaseVrf::recursive_seeded`] is unknown with the
///   reason [`SEED_GATEWAY_NOT_CONNECTED`], and a gateway of another seeded
///   route must be on a connected subnet of the scenario by
///   `gateways_connected`, else the route is unknown with the same reason.
///   When `routing` is true and the computed route of the scenario is
///   unknown, the seeded route is unknown with the reason
///   [`SEED_DISTANCE_NOT_KNOWN`]. A seeded route
///   whose computed route changes is unknown with the reason
///   [`GUARD_MISMATCH`].
/// - A prefix whose computed route is the same and known in the base and in
///   the scenario keeps its collected route. When `routing` is true, the
///   guard of the base must also match for the prefix, except for unchanged
///   connected IPv6 link-local routes that the guard excludes.
/// - A prefix of `doubt` whose computed route changes is unknown with the
///   reason [`OSPF_DATABASE_DIFFERS`], unless the scenario computes a
///   connected or a local route of it.
/// - A prefix with no route in the base that the scenario computes gets the
///   computed route of the scenario.
/// - When the guard matches, a replacement must also beat any surviving
///   uncomputed backup. Without installed distances this cannot be proved.
///   A prefix with no replacement or backup is removed. A guard mismatch
///   gives the reason [`GUARD_MISMATCH`].
/// - A kept route with a next hop on a down interface is unknown with the
///   reason [`GUARD_MISMATCH`].
///
/// The guard of the base matches for a prefix when its guard row is a
/// match. For a seeded BGP route and for a prefix with no guard row, it
/// matches when the collected route of the base and the computed route of
/// the base are the same and known, or both absent. Each route that the
/// scenario changes gets the spans of the layers.
pub fn forward(
    t: &Fib,
    base: &BaseVrf,
    computed: &Fib,
    down: &BTreeSet<String>,
    spans: &[SourceSpan],
    routing: bool,
    doubt: &BTreeSet<Prefix>,
) -> Fib {
    forward_with_attributes(
        t,
        base,
        computed,
        down,
        spans,
        routing,
        doubt,
        None,
        None,
        &rsim_guard::Sides::default(),
    )
}

/// Guard the inactive completion of a membership decision against the
/// same pinned observation as the active completion.
pub(crate) fn without_links(
    change: &DeviceScenario,
    base: &BaseVrf,
    vrf: &str,
    lost: &BTreeSet<String>,
    computed: &Fib,
    sides: &rsim_guard::Sides,
) -> Fib {
    let mut down = change.down.clone();
    down.extend(lost.iter().cloned());
    forward_with_attributes(
        &base.collected,
        base,
        computed,
        &down,
        &change.spans,
        true,
        &base.ospf.in_areas(&change.ospf_differs, vrf),
        change.ospf_cost_conflicts.get(vrf),
        None,
        sides,
    )
}

#[allow(clippy::too_many_arguments)]
fn forward_with_attributes(
    t: &Fib,
    base: &BaseVrf,
    computed: &Fib,
    down: &BTreeSet<String>,
    spans: &[SourceSpan],
    routing: bool,
    doubt: &BTreeSet<Prefix>,
    cost_conflicts: Option<&BTreeSet<Prefix>>,
    proof: Option<(&Proof, &crate::ospf::routes::OspfRoutes)>,
    sides: &rsim_guard::Sides,
) -> Fib {
    const BGP: RouteKind = RouteKind::Learned(RouteProtocol::Bgp);
    const OSPF: RouteKind = RouteKind::Learned(RouteProtocol::Ospf);
    let rows: BTreeMap<Prefix, &Row> = base.rows.iter().map(|r| (r.prefix, r)).collect();
    let mine: BTreeMap<Prefix, Route> = t.entries().into_iter().collect();
    let was: BTreeMap<Prefix, Route> = base.computed.entries().into_iter().collect();
    let now: BTreeMap<Prefix, Route> = computed.entries().into_iter().collect();
    let prefixes: BTreeSet<Prefix> = mine
        .keys()
        .chain(was.keys())
        .chain(now.keys())
        .copied()
        .collect();
    let view = |r: Option<&Route>| r.map(View::of);
    let known = |r: Option<&Route>| r.is_none_or(|r| View::of(r).unknown.is_none());
    // True if the guard of the base matches for the prefix, or if the
    // collected table has an entry of the lowering with no collected route
    // and the base computes no route of the prefix.
    let matches = |p: Prefix| {
        let b = was.get(&p);
        if b.is_none() && !base.routes.contains_key(&p) {
            return true;
        }
        let collected_base = base.collected.get(&p);
        let same = || view(collected_base.as_ref()) == view(b) && known(b);
        match rows.get(&p).map(|row| row.category) {
            Some(Category::Match) => true,
            Some(Category::Seeded) => {
                collected_base.as_ref().is_some_and(|c| c.kind == BGP) && same()
            }
            Some(_) => false,
            None => same(),
        }
    };
    // The computed route of the scenario for a prefix that takes it: unknown
    // for an OSPF route of `doubt`.
    let taken = |p: Prefix, r: &Route| {
        if r.kind == OSPF && doubt.contains(&p) {
            unknown(r, OSPF_DATABASE_DIFFERS, spans)
        } else {
            with_layers(r, spans)
        }
    };
    let replace = |p: Prefix, route: Option<&Route>| {
        base.backups
            .get(&p)
            .and_then(|list| {
                select_backup(p, list, route, sides.computed.get(&p), &now, down, spans)
            })
            .or_else(|| route.map(|r| taken(p, r)))
            .map(|r| (r, RibGuardFlag::NotChecked))
    };
    let mut out = Fib::new();
    for p in prefixes {
        let col = mine.get(&p);
        let (b, s) = (was.get(&p), now.get(&p));
        // A cost edit can change the winner without changing the model's
        // next hop when a competing path has a different advertised cost.
        // Compare metrics before reusing the guard of the snapshot.
        let metric_changed = routing
            && b.is_some_and(|r| r.kind == OSPF)
            && s.is_some_and(|r| r.kind == OSPF)
            && matches!(
                (base.ospf.metric(p), sides.computed.get(&p).map(|a| &a.metric)),
                (Some(old), Some(rsim_guard::Value::One(new))) if u64::from(old) != *new
            );
        let competing = b.is_some_and(|r| r.kind == OSPF)
            && cost_conflicts.is_some_and(|affected| affected.contains(&p));
        let unchanged = !competing && !metric_changed && base.unchanged(p, b, s, sides);
        let flag = t.guard(&p).unwrap_or(RibGuardFlag::NotChecked);
        let class = base.routes.get(&p).map(|c| &c.class);
        let result: Option<(Route, RibGuardFlag)> = match (class, col) {
            (Some(Class::NotComputed(_)), Some(c))
                if !routing
                    && unchanged
                    && known(col)
                    && !c.next_hops().is_empty()
                    && view(base.collected.get(&p).as_ref()) == view(col) =>
            {
                Some(kept(c, flag, down, spans))
            }
            // A guard mismatch or floating backup cannot resolve a failed calculation.
            _ if let Some(route) = s
                && route
                    .unknown_code()
                    .is_some_and(|(code, _)| code.is_routing_failure()) =>
            {
                Some((with_layers(route, spans), RibGuardFlag::NotChecked))
            }
            (Some(Class::NotComputed(_)), Some(c))
                if c.kind == BGP
                    && down.is_empty()
                    && known(col)
                    && view(base.collected.get(&p).as_ref()) == view(col)
                    && !c.next_hops().is_empty()
                    && gateways_connected(c, &now)
                    && let Some((Proof::Outside(exit), _)) = proof
                    && rows.get(&p).is_some_and(|row| exit.independent(row))
                    && unchanged =>
            {
                Some(kept(c, flag, down, spans))
            }
            (Some(Class::NotComputed(_)), Some(c))
                if down.is_empty()
                    && !base.backups.contains_key(&p)
                    && !b
                        .and_then(Route::unknown_code)
                        .is_some_and(|(code, _)| code.is_routing_failure())
                    && let Some((Proof::Outside(exit), _)) = proof
                    && let Some(predicted) = s
                    && gateways_connected(predicted, &now)
                    && let Some(route) = rows
                        .get(&p)
                        .and_then(|row| exit.replacement(row, c, predicted)) =>
            {
                Some((with_layers(&route, spans), RibGuardFlag::NotChecked))
            }
            (Some(Class::NotComputed(why)), Some(c)) if c.kind == BGP => Some((
                unknown(c, &format!("{BGP_NOT_COMPUTED}: {why}"), spans),
                flag,
            )),
            (Some(Class::NotComputed(why)), Some(c)) if c.kind == OSPF => {
                Some((unknown(c, why, spans), flag))
            }
            (Some(Class::NotComputed(_)), Some(c)) => {
                Some((unknown(c, NOT_RECOMPUTED, spans), flag))
            }
            (Some(Class::Seeded), Some(c))
                if c.kind != BGP
                    && !c.next_hops().is_empty()
                    && c.next_hops()
                        .iter()
                        .all(|h| is_down(down, h.interface.as_str())) =>
            {
                replace(p, s.filter(|r| !through_down(r, down)))
            }
            (Some(Class::Seeded), Some(c)) if c.kind != BGP && unchanged => {
                if routing
                    && (base.recursive_seeded.contains(&p)
                        || (!through_down(c, down) && !gateways_connected(c, &now)))
                {
                    Some((unknown(c, SEED_GATEWAY_NOT_CONNECTED, spans), flag))
                } else if routing && !known(s) {
                    Some((unknown(c, SEED_DISTANCE_NOT_KNOWN, spans), flag))
                } else {
                    Some(kept(c, flag, down, spans))
                }
            }
            (Some(Class::Seeded), Some(c))
                if c.kind != BGP
                    && let Some(route) = s
                    && route.unknown_reason() == Some(SEED_DISTANCE_NOT_KNOWN) =>
            {
                Some((with_layers(route, spans), flag))
            }
            (Some(Class::Seeded), Some(c)) if c.kind != BGP => Some((
                unknown(c, GUARD_MISMATCH, spans),
                RibGuardFlag::DiffersFromCollected,
            )),
            // The guard excludes IPv6 link-local prefixes. The collected
            // interface can differ from the computed set of interfaces
            // sharing the prefix. Still check the egress for link loss.
            (Some(Class::Compared), Some(c))
                if unchanged
                    && p.len() >= 10
                    && matches!(p.addr(), IpAddr::V6(a) if a.is_unicast_link_local())
                    && !rows.contains_key(&p)
                    && c.kind == RouteKind::Connected
                    && b.is_none_or(|r| r.kind == RouteKind::Connected)
                    && known(b)
                    && known(col)
                    && view(base.collected.get(&p).as_ref()) == view(col) =>
            {
                Some(kept(c, flag, down, spans))
            }
            _ if unchanged && known(b) && (!routing || matches(p)) => {
                col.map(|c| kept(c, flag, down, spans))
            }
            _ if (competing || doubt.contains(&p))
                && !unchanged
                && !s
                    .is_some_and(|r| matches!(r.kind, RouteKind::Connected | RouteKind::Local)) =>
            {
                s.or(b).or(col).map(|r| {
                    (
                        unknown(r, OSPF_DATABASE_DIFFERS, spans),
                        RibGuardFlag::NotChecked,
                    )
                })
            }
            _ if b.is_none() && base.collected.get(&p).is_none() && col.is_none() => {
                s.map(|r| (taken(p, r), RibGuardFlag::NotChecked))
            }
            _ => {
                let collected_base = base.collected.get(&p);
                let retained = || {
                    let row = rows.get(&p)?;
                    if !matches!(class, Some(Class::Compared)) {
                        return None;
                    }
                    match proof? {
                        (Proof::Ospf(exits), ospf)
                            if exits.applies(down, unchanged)
                                && !competing
                                && !doubt.contains(&p) =>
                        {
                            exits.retain(base, ospf, row, col?, s?)
                        }
                        (Proof::Bgp(exit), _) if down.is_empty() => {
                            exit.retain(base, sides, row, col?, s?)
                        }
                        _ => None,
                    }
                };
                if matches(p) {
                    replace(p, s)
                } else if let Some(route) = retained() {
                    Some((
                        with_layers(&route, spans),
                        RibGuardFlag::DiffersFromCollected,
                    ))
                } else {
                    let from = col.or(b).or(s).or(collected_base.as_ref());
                    from.map(|r| {
                        (
                            unknown(r, GUARD_MISMATCH, spans),
                            RibGuardFlag::DiffersFromCollected,
                        )
                    })
                }
            }
        };
        if let Some((r, f)) = result {
            out.insert(p, r);
            out.set_guard(&p, f);
        }
    }
    out
}

/// The forwarding table of a collected table in a scenario with no computed
/// table: each learned route is unknown with the reason [`NOT_RECOMPUTED`],
/// and each other route with a next hop on a down interface is unknown with
/// the reason [`GUARD_MISMATCH`].
pub fn fallback(t: &Fib, down: &BTreeSet<String>, spans: &[SourceSpan]) -> Fib {
    fallback_for(t, down, spans, true)
}

fn fallback_for(t: &Fib, down: &BTreeSet<String>, spans: &[SourceSpan], routing: bool) -> Fib {
    let mut out = Fib::new();
    for (p, r) in t.entries() {
        let flag = t.guard(&p).unwrap_or(RibGuardFlag::NotChecked);
        let (r, f) = if matches!(r.kind, RouteKind::Learned(_))
            && (routing || r.next_hops().is_empty() && r.unknown_reason().is_none())
        {
            (unknown(&r, NOT_RECOMPUTED, spans), flag)
        } else {
            kept(&r, flag, down, spans)
        };
        out.insert(p, r);
        out.set_guard(&p, f);
    }
    out
}

/// A function of a device whose vendor has no route calculation, in a
/// scenario: a route lookup gets the tables of [`fallback`] with `down`.
/// Each other function stays.
pub(crate) fn not_recomputed(
    f: Arc<dyn NetFunction>,
    down: &BTreeSet<String>,
    uncertain: &BTreeSet<String>,
    spans: &[SourceSpan],
    routing: bool,
) -> Arc<dyn NetFunction> {
    let lookup = {
        let any: &dyn std::any::Any = f.as_ref();
        any.downcast_ref::<RouteLookup>().cloned()
    };
    match lookup {
        Some(mut r) => {
            for t in r.tables.values_mut() {
                let mut new = fallback_for(t, down, spans, routing);
                if !uncertain.is_empty() {
                    new = through_uncertain(&new, uncertain, spans);
                }
                if !new.same_routes(t) {
                    *t = new;
                }
            }
            Arc::new(r)
        }
        None => f,
    }
}

#[cfg(test)]
mod tests;
