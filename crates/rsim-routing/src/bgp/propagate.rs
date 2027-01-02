//! The propagation: the input of the BGP calculation, the local
//! originations, and the candidates and the selection of each route at each
//! process for a given best path at each other process.
//!
//! A variable is one route key at one process. An EVPN key has a variable
//! only at a process of the default VRF with a neighbour that activates the
//! EVPN family, an EVPN MAC/IP advertisement route or a leak, in the component over the
//! sessions of these processes that holds the device of the route
//! distinguisher of the key. A unicast key has a variable only at a process
//! of a VRF other than the default VRF, or at a process with a neighbour
//! whose families are not known or hold a unicast family, an origination, a
//! redistribution, a seed or a leak into it. The candidates of a variable
//! are its `network` path or its EVPN MAC/IP advertisement path, its aggregate path, its redistributed paths, its
//! seeds, the accepted paths of each session to the process, the seeds and
//! the sessions by the neighbour address, and the paths of each leak to the
//! process from another process of the device. When the best path depends
//! on the order of receipt, each path that is the best path in some order
//! is a tied path of the selection.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, OnceLock};

use rsim_core::{Prefix, SourceSpan};

use super::decision::{Decision, decide, multipath_for, order_winners};
use super::leak::{LeakKind, evpn_export, evpn_import, vrf_leak};
use super::policy::{Direction, PolicyContext, PolicyResult, evaluate_with, policy_reads};
use super::process::{Aggregate, BgpProcess, MacIp, Network};
use super::profile::{BgpProfile, UndefinedPolicy};
use super::redistribute::{IgpRoute, redistribute_offer};
use super::session::{Offer, Session, export, families_carry, receive};
use super::stage::{ObjectRef, RoutingStage};
use super::{
    AsPath, AsSegment, Asn, BgpOrigin, BgpPath, DEFAULT_VRF, ExtCommunity, Family, LocalOrigin,
    Peer, Reason, RouteDistinguisher, RouteKey, SegmentKind, SessionKind, Unknown,
};

/// The resolution of a next hop in the route table of a process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolution {
    Resolved {
        cost: u32,
    },
    Unresolved,
    /// The route table does not settle the resolution, with the reason.
    Unknown(String),
}

/// The route table that the BGP calculation reads: the resolution of the
/// next hops and the routes of the `network` statements.
///
/// A next hop that resolves only through a BGP route with no known cost
/// gives `Resolution::Unknown`. `Resolution::Unresolved` removes the path as
/// a candidate.
pub trait IgpView: Sync {
    fn resolve(&self, device: &str, vrf: &str, next_hop: IpAddr) -> Resolution;

    /// The route of `prefix` exactly in the route table, for a `network`
    /// statement.
    fn network_route(&self, device: &str, vrf: &str, prefix: Prefix) -> NetworkRoute;

    /// True if `addr` is an address of `device` in `vrf`. The default holds
    /// no address.
    fn owns(&self, _device: &str, _vrf: &str, _addr: IpAddr) -> bool {
        false
    }
}

/// The route of the prefix of a `network` statement in the route table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NetworkRoute {
    /// The route with its IGP metric, `None` when the metric is not known.
    Present {
        metric: Option<u32>,
    },
    /// A specific IGP next hop of the originating route.
    Via {
        metric: Option<u32>,
        gateway: IpAddr,
    },
    Absent,
    /// It is not known whether the table holds the route.
    Unknown,
}

/// A path that a process receives from a peer outside the twin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seed {
    pub device: String,
    pub vrf: String,
    /// The neighbour of the process that sends the path.
    pub neighbor: IpAddr,
    pub key: RouteKey,
    /// The path as the peer sends it. `peer.router_id` is the router ID of
    /// the peer.
    pub path: BgpPath,
    /// True for a path of the received table: the receipt checks and the
    /// import policy run on it. False for an accepted path, which is a
    /// candidate as it is.
    pub received: bool,
}

/// The input of the BGP calculation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BgpInput {
    pub processes: Vec<BgpProcess>,
    /// The sessions with both ends in the twin.
    pub sessions: Vec<Session>,
    pub seeds: Vec<Seed>,
    /// The installed routes other than BGP routes that the `redistribute`
    /// statements read. A route of a VRF with no process is not read.
    pub igp_routes: Vec<IgpRoute>,
    /// The collected selection of a key at a process. A tie of the
    /// selection gives the tied path that [`Observed`] marks, when it marks
    /// exactly 1 tied path.
    pub observed: Vec<Observed>,
}

/// The collected selection of `key` at the process of `device` and `vrf`.
/// A path is marked when its neighbour address is in `peers`, or, with no
/// peer, when its next hop is in `next_hops`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observed {
    pub device: String,
    pub vrf: String,
    pub key: RouteKey,
    /// The neighbours whose collected table marks the path of the key as
    /// the best path.
    pub peers: BTreeSet<IpAddr>,
    /// Complete observed BGP next-hop set, empty when unavailable.
    pub next_hops: BTreeSet<IpAddr>,
}

impl Observed {
    /// True if the collected selection marks `p`.
    pub fn marks(&self, p: &BgpPath) -> bool {
        if self.peers.is_empty() {
            p.next_hop.is_some_and(|h| self.next_hops.contains(&h))
        } else {
            p.peer.address.is_some_and(|a| self.peers.contains(&a))
        }
    }
}

/// An input that the calculation cannot read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InputError {
    InvalidMacIp,
    InvalidRouteKey(RouteKey),
    IndexLimit,
    TableAllocation,
    ResultLimit,
    DuplicateProcess {
        device: String,
        vrf: String,
    },
    MissingProcess {
        device: String,
        vrf: String,
    },
    MissingNeighbor {
        device: String,
        vrf: String,
        neighbor: IpAddr,
    },
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InputError::InvalidMacIp => f.write_str("invalid EVPN MAC/IP route key"),
            InputError::InvalidRouteKey(key) => {
                write!(f, "invalid {:?} route key for {}", key.family, key.prefix)
            }
            InputError::ResultLimit => f.write_str("BGP result storage limit exceeded"),
            InputError::TableAllocation => f.write_str("cannot allocate a BGP route table"),
            InputError::IndexLimit => f.write_str("BGP route index capacity exceeded"),
            InputError::DuplicateProcess { device, vrf } => {
                write!(f, "more than one bgp process at {device} {vrf}")
            }
            InputError::MissingProcess { device, vrf } => {
                write!(f, "no bgp process at {device} {vrf}")
            }
            InputError::MissingNeighbor {
                device,
                vrf,
                neighbor,
            } => write!(f, "no neighbor {neighbor} at {device} {vrf}"),
        }
    }
}

impl std::error::Error for InputError {}

/// A local MAC/IP record supplies the MAC separately. At the point
/// where keys enter the solver every supported NLRI must be complete.
fn validate_key(key: RouteKey) -> Result<(), InputError> {
    let valid = match key.family {
        Family::Ipv4Unicast | Family::Ipv6Unicast => key == RouteKey::unicast(key.prefix),
        Family::EvpnIpPrefix => key.rd.is_some() && key.binding.is_none(),
        Family::EvpnMacIp => {
            if key.rd.is_none()
                || key.binding.is_none()
                || key.prefix != Prefix::host(key.prefix.addr())
            {
                return Err(InputError::InvalidMacIp);
            }
            true
        }
    };
    if valid {
        Ok(())
    } else {
        Err(InputError::InvalidRouteKey(key))
    }
}

/// The best path of a route at a process.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[allow(
    clippy::large_enum_variant,
    reason = "the path variant is the common value, and a box adds an allocation to each copy"
)]
pub enum BestPath {
    None,
    Path(BgpPath),
    Unknown(Unknown),
}

/// The best path and the other eligible multipath paths. The routes of a [`super::BgpResult`] share
/// 1 `BgpPath` of each value.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Selection {
    pub best: Arc<BgpPath>,
    /// The paths of the multipath other than `best`, in the order of the
    /// multipath.
    pub others: Vec<Arc<BgpPath>>,
    /// The platform may install fewer paths than the eligible set.
    pub capacity_unknown: bool,
}

impl Selection {
    /// A local network or redistributed path advertises a route from
    /// another source. It contributes no new route to this VRF.
    pub fn advertises_only(&self) -> bool {
        self.multipath().all(|p| {
            p.leaked.is_none()
                && matches!(
                    p.peer.kind,
                    SessionKind::Local(LocalOrigin::Network | LocalOrigin::Redistribute)
                )
        })
    }

    /// True when installing every next hop in the context of the best
    /// path would change the resolution VRF or tunnel encapsulation.
    pub fn mixed_resolution(&self) -> bool {
        self.others.iter().any(|p| p.leaked != self.best.leaked)
    }

    /// Compare BGP next-hop addresses before recursive resolution. The
    /// forwarding guard compares resolved gateways and interfaces separately.
    pub fn matches_next_hops(&self, observed: &BTreeSet<IpAddr>) -> bool {
        !self.capacity_unknown
            && !observed.is_empty()
            // Multipath removes duplicates within a resolution context.
            // One address cannot confirm both a gateway and a tunnel end.
            && (!self.mixed_resolution() || observed.len() == self.others.len() + 1)
            && self
                .multipath()
                .map(|p| p.next_hop)
                .collect::<Option<BTreeSet<_>>>()
                .as_ref()
                == Some(observed)
    }

    /// The effective MED when all installed paths prove the same value.
    pub fn common_metric(&self) -> Option<u32> {
        let effective =
            |path: &BgpPath| path.scalars().med.resolved().then(|| path.med.unwrap_or(0));
        let metric = effective(&self.best)?;
        self.multipath()
            .all(|path| effective(path) == Some(metric))
            .then_some(metric)
    }

    /// Eligible paths in decision order, the best path first.
    pub fn multipath(&self) -> Multipath<'_> {
        Multipath {
            best: Some(&*self.best),
            others: self.others.iter(),
        }
    }
}

/// The paths of a [`Selection`], the best path first.
#[derive(Clone, Debug)]
pub struct Multipath<'s> {
    best: Option<&'s BgpPath>,
    others: std::slice::Iter<'s, Arc<BgpPath>>,
}

impl<'s> Iterator for Multipath<'s> {
    type Item = &'s BgpPath;

    fn next(&mut self) -> Option<&'s BgpPath> {
        self.best
            .take()
            .or_else(|| self.others.next().map(|p| &**p))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let n = usize::from(self.best.is_some()) + self.others.len();
        (n, Some(n))
    }
}

impl ExactSizeIterator for Multipath<'_> {}

fn local_peer(p: &BgpProcess, origin: LocalOrigin) -> Peer {
    Peer {
        address: None,
        router_id: p.router_id,
        asn: p.asn,
        kind: SessionKind::Local(origin),
    }
}

fn local_path(p: &BgpProcess, origin: LocalOrigin, spans: &[SourceSpan]) -> BgpPath {
    let mut path = BgpPath::new(local_peer(p, origin), None, AsPath::default());
    path.weight = p.profile().map_or(0, |pr| pr.local_weight);
    path.spans = spans.to_vec();
    path
}

/// The path of the `network` statement `n` of `process`. `route` is the
/// route of the prefix in the route table. With the option
/// `network_import_check` `Some(false)`, the statement originates the path
/// with no route, with the IGP metric 0. The MED of the path follows
/// `BgpProfile::network_med`. The route-map of the statement runs on the
/// path.
pub fn network_offer(process: &BgpProcess, n: &Network, route: NetworkRoute) -> Offer {
    let Some(profile) = process.profile() else {
        return Offer::Unknown(Unknown::new(Reason::NoBgpProfile, process.device.clone()));
    };
    let not_known = |what: &str| {
        Offer::Unknown(Unknown::new(
            Reason::OriginationNotKnown,
            format!(
                "{what}network {} at {} {}",
                n.key.prefix, process.device, process.vrf
            ),
        ))
    };
    let unchecked = process.options.network_import_check == Some(false);
    let metric = match route {
        NetworkRoute::Present { metric } | NetworkRoute::Via { metric, .. } => metric,
        NetworkRoute::Absent if unchecked => Some(0),
        NetworkRoute::Absent => return Offer::None,
        NetworkRoute::Unknown if unchecked => None,
        NetworkRoute::Unknown => return not_known(""),
    };
    let mut path = local_path(process, LocalOrigin::Network, &n.spans);
    if profile.keep_network_gateway()
        && let NetworkRoute::Via { gateway, .. } = route
    {
        path.next_hop = Some(gateway);
    }
    path.med = match (profile.network_med, metric) {
        (super::profile::NetworkMed::Fixed(m), _) => Some(m),
        (super::profile::NetworkMed::FromIgp, Some(m)) => Some(m),
        (super::profile::NetworkMed::FromIgp, None) => {
            return not_known("the IGP metric of the route of ");
        }
    };
    let Some(name) = &n.policy else {
        return Offer::Path(path);
    };
    let Some(policy) = process.policy.policies.get(name) else {
        return match profile.undefined_policy {
            UndefinedPolicy::Deny => Offer::None,
            UndefinedPolicy::NoPolicy => Offer::Path(path),
        };
    };
    let ctx = PolicyContext {
        set: &process.policy,
        direction: Direction::Import,
        local_address: None,
        peer_address: None,
        default_local_pref: profile.default_local_pref(&process.options),
        match_reads: profile.match_reads,
    };
    match evaluate_with(policy, &n.key, &path, &ctx, Some(&profile)).0 {
        PolicyResult::Permit(p) => Offer::Path(p),
        PolicyResult::Deny => Offer::None,
        PolicyResult::Unknown(u) => Offer::Unknown(u),
    }
}

/// The path of the EVPN MAC/IP advertisement route `m` of `process`: a
/// local path with the local weight, the next hop of `m`, its route targets
/// and its router MAC.
pub fn mac_ip_offer(process: &BgpProcess, m: &MacIp) -> Offer {
    if process.profile().is_none() {
        return Offer::Unknown(Unknown::new(Reason::NoBgpProfile, process.device.clone()));
    }
    if let Some(cause) = process.uncertain_attachments.get(&m.nlri()) {
        return Offer::Unknown(Unknown::new(
            Reason::AttachmentNotKnown,
            format!(
                "{} in vni {} at {}, {cause}",
                m.key.prefix, m.vni, process.device
            ),
        ));
    }
    let Some(next_hop) = m.next_hop else {
        return Offer::Unknown(Unknown::new(
            Reason::TunnelEndNotKnown,
            format!("vni {} at {}", m.vni, process.device),
        ));
    };
    let mut path = local_path(process, LocalOrigin::Network, &m.spans);
    path.next_hop = Some(next_hop);
    path.mac_vni = Some(m.vni);
    path.ext_communities.extend(
        m.route_targets
            .iter()
            .map(|t| ExtCommunity::RouteTarget(*t)),
    );
    if let Some(mac) = m.router_mac {
        path.ext_communities.insert(ExtCommunity::router_mac(mac));
    }
    Offer::Path(path)
}

/// The same NLRI can occur in more than one observation. Without
/// mobility evidence no input order can resolve conflicting ownership.
fn local_mac_offer<'a>(
    process: &BgpProcess,
    first: &MacIp,
    mut rest: impl Iterator<Item = &'a MacIp>,
) -> Offer {
    let mut offer = mac_ip_offer(process, first);
    let Some(second) = rest.next() else {
        return offer;
    };
    for row in std::iter::once(second).chain(rest) {
        if row.vni != first.vni
            || row.next_hop != first.next_hop
            || row.router_mac != first.router_mac
            || row.route_targets != first.route_targets
        {
            return Offer::Unknown(Unknown::new(
                Reason::AttachmentNotKnown,
                format!(
                    "conflicting MAC/IP observations for {} at {}",
                    first.key.prefix, process.device
                ),
            ));
        }
        if let Offer::Path(path) = &mut offer {
            path.spans.extend_from_slice(&row.spans);
        }
    }
    if let Offer::Path(path) = &mut offer {
        path.spans.sort_unstable();
        path.spans.dedup();
    }
    offer
}

fn origin_rank(o: BgpOrigin) -> u8 {
    match o {
        BgpOrigin::Igp => 0,
        BgpOrigin::Egp => 1,
        BgpOrigin::Incomplete => 2,
    }
}

/// The path of the aggregate `a` of `process` from the best paths of the
/// routes inside it at the process. The aggregate is active when one of
/// them has a path. Without `as_set` the path has the empty AS path and the
/// origin IGP. With `as_set` it has the worst origin and the union of the
/// communities of these paths, and the AS path of [`aggregate_as_path`].
pub fn aggregate_offer(process: &BgpProcess, a: &Aggregate, contributors: &[BestPath]) -> Offer {
    aggregate_from(process, a, contributors.iter())
}

pub(super) fn aggregate_from<'a>(
    process: &BgpProcess,
    a: &Aggregate,
    mut contributors: impl Iterator<Item = &'a BestPath> + Clone,
) -> Offer {
    let paths: Vec<&BgpPath> = contributors
        .clone()
        .filter_map(|b| match b {
            BestPath::Path(p) => Some(p),
            _ => None,
        })
        .collect();
    let unknown = contributors.find_map(|b| match b {
        BestPath::Unknown(u) => Some(u),
        _ => None,
    });
    let inherit_origin = a.as_set
        || matches!(
            process.platform,
            Some(crate::Platform::FrrTraditional | crate::Platform::FrrDatacenter)
        );
    if let Some(u) = unknown
        && (paths.is_empty() || inherit_origin)
    {
        return Offer::Unknown(u.clone());
    }
    if paths.is_empty() {
        return Offer::None;
    }
    let mut path = local_path(process, LocalOrigin::Aggregate, &a.spans);
    if inherit_origin {
        path.origin = paths
            .iter()
            .map(|p| p.origin)
            .max_by_key(|o| origin_rank(*o))
            .unwrap_or(BgpOrigin::Igp);
        // Incomplete already has the worst possible rank, regardless of
        // other contributors whose origin was not collected.
        let worst = paths
            .iter()
            .filter(|p| p.origin == BgpOrigin::Incomplete)
            .map(|p| p.scalars().origin)
            .filter(|e| e.resolved())
            .min();
        let origin = worst.unwrap_or_else(|| {
            paths
                .iter()
                .map(|p| p.scalars().origin)
                .max()
                .unwrap_or_default()
        });
        path.set_scalars(super::ScalarEvidence {
            origin,
            ..Default::default()
        });
    }
    if a.as_set {
        // An unread contributor cannot establish a leading sequence.
        // The ASes of the other contributors are still present in the
        // aggregate, even when their exact order is unknown.
        let empty = AsPath::default();
        let as_paths: Vec<&AsPath> = paths
            .iter()
            .map(|p| {
                if p.has_as_membership_evidence() {
                    &p.as_path
                } else {
                    &empty
                }
            })
            .collect();
        path.as_path = aggregate_as_path(&as_paths);
        path.as_path_known = paths.iter().all(|p| p.as_path_known);
        path.as_path_subset = !path.as_path_known && !path.as_path.segments.is_empty();
        path.communities_known = paths.iter().all(|p| p.communities_known);
        path.attributes_collected = paths.iter().all(|p| p.attributes_collected);
        // RFC 4360 section 6 and RFC 8092 section 4. A partially read
        // contributor cannot prove the union complete in that family.
        let mut evidence = super::CommunityEvidence::default();
        for p in &paths {
            let current = p.community_evidence();
            evidence.extended = evidence.extended.max(current.extended);
            evidence.large = evidence.large.max(current.large);
            path.communities.extend(p.communities.iter().copied());
            path.ext_communities
                .extend(p.ext_communities.iter().copied());
            path.large_communities
                .extend(p.large_communities.iter().copied());
        }
        path.set_community_evidence(evidence);
    }
    Offer::Path(path)
}

/// The AS path of an as-set aggregate of the paths `as_paths`
/// (RFC 4271 9.2.2.2 and appendix F.6): an AS_CONFED_SET of the ASs of
/// the confederation segments, the longest ordered sequence that each
/// path starts with after its confederation segments, and an AS_SET of
/// the other ASs that the sequence does not hold. An empty segment is left
/// out.
pub fn aggregate_as_path(as_paths: &[&AsPath]) -> AsPath {
    let confed =
        |s: &AsSegment| matches!(s.kind, SegmentKind::ConfedSequence | SegmentKind::ConfedSet);
    // The 255-AS wire boundary is not a transition to unordered history.
    // A later contributor can only shorten this prefix. Any AS dropped
    // from it then goes into the set unless still in the shorter prefix.
    fn leading(p: &AsPath) -> impl Iterator<Item = &Asn> {
        p.segments
            .iter()
            .skip_while(|s| matches!(s.kind, SegmentKind::ConfedSequence | SegmentKind::ConfedSet))
            .take_while(|s| s.kind == SegmentKind::Sequence)
            .flat_map(|s| &s.asns)
    }
    let mut common: Vec<Asn> = match as_paths.first() {
        Some(p) => leading(p).copied().collect(),
        None => Vec::new(),
    };
    for p in as_paths.iter().skip(1) {
        let n = common
            .iter()
            .zip(leading(p))
            .take_while(|(a, b)| a == b)
            .count();
        common.truncate(n);
    }
    let mut confed_asns = BTreeSet::new();
    let mut rest = BTreeSet::new();
    for p in as_paths {
        let mut skip = common.len();
        for s in &p.segments {
            if confed(s) {
                confed_asns.extend(s.asns.iter().copied());
                continue;
            }
            let from = if s.kind == SegmentKind::Sequence {
                skip.min(s.asns.len())
            } else {
                0
            };
            skip -= from;
            rest.extend(s.asns[from..].iter().copied());
        }
    }
    for a in &common {
        rest.remove(a);
    }
    let mut segments = Vec::new();
    for (kind, asns) in [
        (SegmentKind::ConfedSet, confed_asns.into_iter().collect()),
        (SegmentKind::Sequence, common),
        (SegmentKind::Set, rest.into_iter().collect()),
    ] {
        if kind == SegmentKind::Sequence && asns.len() > u8::MAX as usize {
            segments.extend(asns.chunks(u8::MAX as usize).map(|part| AsSegment {
                kind,
                asns: part.to_vec(),
            }));
        } else if !asns.is_empty() {
            segments.push(AsSegment { kind, asns });
        }
    }
    AsPath { segments }
}

/// True if `inner` is a more specific route of `outer`: the same family and
/// route distinguisher, and a longer prefix inside it.
pub(crate) fn inside(inner: &RouteKey, outer: &RouteKey) -> bool {
    inner.family == outer.family
        && inner.rd == outer.rd
        && inner.prefix.len() > outer.prefix.len()
        && outer.prefix.contains(inner.prefix.addr())
}

/// The input of [`OriginateStage`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginateInput {
    /// The route of the prefix of the key in the route table.
    pub route_present: NetworkRoute,
    /// The best paths of the routes inside the key at the process.
    pub contributors: Vec<BestPath>,
}

/// The origination stage of one route at one process: the paths of its
/// `network` statements and of its aggregates.
pub struct OriginateStage<'a> {
    pub process: &'a BgpProcess,
    pub key: RouteKey,
}

impl RoutingStage for OriginateStage<'_> {
    type Input = OriginateInput;
    type Output = Vec<Offer>;

    fn name(&self) -> &'static str {
        "bgp originate"
    }

    /// The profile, the process, the route-maps of the `network`
    /// statements, the route table entry of the prefix and the selections
    /// of the routes inside it.
    fn reads(&self) -> BTreeSet<ObjectRef> {
        let p = self.process;
        let mut out = BTreeSet::from([
            ObjectRef::Profile(p.platform),
            ObjectRef::Process {
                device: p.device.clone(),
                vrf: p.vrf.clone(),
            },
            ObjectRef::IgpRoute {
                device: p.device.clone(),
                vrf: p.vrf.clone(),
                prefix: self.key.prefix,
            },
            ObjectRef::Contributors {
                device: p.device.clone(),
                vrf: p.vrf.clone(),
                key: self.key,
            },
        ]);
        for n in p.networks.iter().filter(|n| n.key == self.key) {
            if let Some(name) = &n.policy {
                policy_reads(&p.policy, name, &p.device, &p.vrf, &mut out);
            }
        }
        out
    }

    fn run(&self, input: &OriginateInput) -> Vec<Offer> {
        let p = self.process;
        let mut out: Vec<Offer> = p
            .networks
            .iter()
            .filter(|n| n.key == self.key)
            .map(|n| network_offer(p, n, input.route_present))
            .collect();
        out.extend(
            p.aggregates
                .iter()
                .filter(|a| a.key == self.key)
                .map(|a| aggregate_offer(p, a, &input.contributors)),
        );
        out
    }
}

/// One direction of a session between 2 processes, by index.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Link {
    pub to: usize,
    /// The neighbour address at the receiver: the address of the sender.
    pub to_neighbor: IpAddr,
    pub from: usize,
    /// The neighbour address at the sender: the address of the receiver.
    pub from_neighbor: IpAddr,
    export_denied: bool,
    import_denied: bool,
}

/// A transfer between 2 processes of one device, by index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct LeakLink {
    pub from: usize,
    pub to: usize,
    pub kind: LeakKind,
}

/// A possible binding after receipt, before a missing tunnel resolution
/// can replace the path with an unknown cause.
pub(crate) struct MacSource {
    pub vni: u32,
    pub targets: BTreeSet<super::AdminValue>,
    pub spans: Vec<SourceSpan>,
}

/// Sources of a seeded key at unresolved receivers, by process index.
pub(crate) type MacSources = BTreeMap<(u32, BTreeSet<super::AdminValue>), BTreeSet<SourceSpan>>;
type ReceivedMacs = OnceLock<BTreeMap<usize, MacSources>>;

/// The checked input with the processes in the order of device and VRF.
pub(crate) struct Net<'a> {
    pub procs: Vec<&'a BgpProcess>,
    pub links: Vec<Link>,
    /// Indices into `links` where `link.to == i`, per process `i`.
    pub links_in: Vec<Vec<usize>>,
    /// Indices into `links` where `link.from == i`, per process `i`.
    pub links_out: Vec<Vec<usize>>,
    /// The seeds in the order of device, VRF, neighbour and key.
    pub seeds: Vec<&'a Seed>,
    /// Only Type-2 seeds need a binding when selection is unknown.
    /// The group evaluating a seed records it at most once.
    pub mac_sources: BTreeMap<usize, OnceLock<MacSource>>,
    pub received_macs: BTreeMap<RouteKey, ReceivedMacs>,
    pub uncovered: BTreeMap<rsim_core::Prefix, Vec<usize>>,
    /// Indices into `seeds` grouped by `(proc_index, key)`.
    pub seeds_by_proc_key: BTreeMap<(usize, RouteKey), Vec<usize>>,
    /// True if process `i` has at least one seed.
    pub has_seed: Vec<bool>,
    /// The leaks in the order of the processes.
    pub leaks: Vec<LeakLink>,
    /// Indices into `leaks` where `leak.to == i`, per process `i`.
    pub leaks_in: Vec<Vec<usize>>,
    /// Indices into `leaks` where `leak.from == i`, per process `i`.
    pub leaks_out: Vec<Vec<usize>>,
    /// The installed route of each process and prefix.
    pub igp_routes: BTreeMap<(usize, rsim_core::Prefix), &'a IgpRoute>,
    /// Additional installed-route records for a process and prefix where
    /// the records disagree. Identical repetitions need no extra storage.
    pub igp_conflicts: BTreeMap<(usize, Prefix), BTreeSet<&'a IgpRoute>>,
    /// Prefixes of `igp_routes` per process `i`.
    pub igp_prefixes: Vec<Vec<rsim_core::Prefix>>,
    /// Process indices with an `igp_route` for each prefix, in ascending order.
    pub igp_by_prefix: BTreeMap<rsim_core::Prefix, Vec<usize>>,
    /// `(proc_index, network_index)` for each `network` statement prefix.
    pub networks_by_prefix: BTreeMap<rsim_core::Prefix, Vec<(usize, usize)>>,
    /// `(proc_index, mac_ip_index)` for each prefix of an EVPN MAC/IP
    /// advertisement route.
    pub mac_ips_by_prefix: BTreeMap<rsim_core::Prefix, Vec<(usize, usize)>>,
    /// Seed indices for each prefix, in ascending order.
    pub seeds_by_prefix: BTreeMap<rsim_core::Prefix, Vec<usize>>,
    /// Prefixes that have at least one `aggregate` statement.
    pub aggregate_prefixes: BTreeSet<rsim_core::Prefix>,
    /// The process and the key of each collected selection of each prefix.
    pub observed_by_prefix: BTreeMap<rsim_core::Prefix, Vec<(usize, RouteKey)>>,
    /// Process indices in each EVPN component, in ascending order.
    pub evpn_components: BTreeMap<usize, Vec<usize>>,
    /// All process indices with `evpn[i].is_some()`, in ascending order.
    pub evpn_procs: Vec<usize>,
    /// EVPN components with an export or seed for this RD and unicast family.
    pub rd_component: BTreeMap<(RouteDistinguisher, Family), BTreeSet<usize>>,
    /// The EVPN export targets per distinguisher and unicast family, or
    /// `None` if an uncollected EVPN seed can carry arbitrary route targets.
    pub rd_targets: BTreeMap<(RouteDistinguisher, Family), Option<BTreeSet<super::AdminValue>>>,
    /// Processes that can originate each RD in this unicast family.
    pub rd_originators: BTreeMap<(RouteDistinguisher, Family), BTreeSet<usize>>,
    /// True if any policy in the input can add a route target or has an
    /// unhandled set action.
    pub evpn_policy_adds_rt: bool,
    /// Possible targets of unicast seeds and VRF leak exports by family.
    /// A present entry with no set records missing target evidence.
    pub unicast_seed_rts: BTreeMap<Family, Option<BTreeSet<super::AdminValue>>>,
    /// Process indices that hold unicast keys, in ascending order.
    pub unicast_procs: Vec<usize>,
    /// The collected selection of each process and key of
    /// [`BgpInput::observed`].
    pub observed: BTreeMap<(usize, RouteKey), &'a Observed>,
    pub igp: &'a dyn IgpView,
    /// The sorted keys. Open exports are added after admission.
    pub key_list: Vec<RouteKey>,
}

/// Verify both the index range and the byte size before allocating a
/// contiguous table. The highest u32 is reserved for an absent index.
pub(super) fn check_table_size<T>(len: usize) -> Result<(), InputError> {
    u32::try_from(len).map_err(|_| InputError::IndexLimit)?;
    std::alloc::Layout::array::<T>(len).map_err(|_| InputError::IndexLimit)?;
    Ok(())
}

/// Type 5 exports of each unicast family. The same RD can occur on
/// several devices and explicit announcements can overlap a generated key.
#[derive(Default)]
pub(super) struct Exports {
    v4: BTreeSet<RouteDistinguisher>,
    v6: BTreeSet<RouteDistinguisher>,
}

impl Exports {
    pub fn rds(&self, prefix: Prefix) -> &BTreeSet<RouteDistinguisher> {
        if prefix.is_ipv4() { &self.v4 } else { &self.v6 }
    }

    pub fn count(&self, keys: &BTreeSet<RouteKey>) -> Result<usize, InputError> {
        let mut count = keys.len();
        for k in keys {
            if !k.family.is_evpn() {
                count = count
                    .checked_add(self.rds(k.prefix).len())
                    .ok_or(InputError::IndexLimit)?;
            } else if k.family == Family::EvpnIpPrefix
                && k.rd.is_some_and(|rd| self.rds(k.prefix).contains(&rd))
                && keys.contains(&RouteKey::unicast(k.prefix))
            {
                count -= 1;
            }
        }
        Ok(count)
    }

    pub fn expand<'a>(
        &'a self,
        keys: &'a BTreeSet<RouteKey>,
    ) -> impl Iterator<Item = RouteKey> + 'a {
        keys.iter().copied().chain(
            keys.iter()
                .filter(|k| !k.family.is_evpn())
                .flat_map(|k| {
                    self.rds(k.prefix)
                        .iter()
                        .map(move |&rd| RouteKey::evpn_ip_prefix(rd, k.prefix))
                })
                .filter(|key| !keys.contains(key)),
        )
    }
}

impl<'a> Net<'a> {
    /// The index lists statements in process and declaration order.
    /// Preserve the first exact key if a process repeats a statement.
    fn network_at(&self, i: usize, key: RouteKey) -> Option<&'a Network> {
        let process = self.procs[i];
        let networks = &process.networks;
        if networks.is_empty() {
            return None;
        }
        let entries = self.networks_by_prefix.get(&key.prefix)?;
        let first = entries.partition_point(|&(pi, _)| pi < i);
        entries[first..]
            .iter()
            .take_while(|&&(pi, _)| pi == i)
            .map(|&(_, ni)| &networks[ni])
            .find(|n| n.key == key)
    }

    pub fn new(input: &'a BgpInput, igp: &'a dyn IgpView) -> Result<Net<'a>, InputError> {
        let (mut net, exports) = Self::sparse(input, igp)?;
        let explicit = std::mem::take(&mut net.key_list).into_iter().collect();
        let count = exports.count(&explicit)?;
        net.reserve_keys(count)?;
        net.key_list.extend(exports.expand(&explicit));
        net.key_list.sort_unstable();
        Ok(net)
    }

    pub(super) fn reserve_keys(&mut self, count: usize) -> Result<(), InputError> {
        check_table_size::<RouteKey>(count)?;
        // The public result needs a contiguous, complete key index.
        if count > (128 * 1024 * 1024) / size_of::<RouteKey>() {
            return Err(InputError::ResultLimit);
        }
        self.key_list.clear();
        self.key_list
            .try_reserve_exact(count)
            .map_err(|_| InputError::TableAllocation)
    }

    pub(super) fn sparse(
        input: &'a BgpInput,
        igp: &'a dyn IgpView,
    ) -> Result<(Net<'a>, Exports), InputError> {
        check_table_size::<&BgpProcess>(input.processes.len())?;
        let mut procs = Vec::new();
        procs
            .try_reserve_exact(input.processes.len())
            .map_err(|_| InputError::TableAllocation)?;
        procs.extend(input.processes.iter());
        procs.sort_by(|a, b| (&a.device, &a.vrf).cmp(&(&b.device, &b.vrf)));
        for w in procs.windows(2) {
            if (&w[0].device, &w[0].vrf) == (&w[1].device, &w[1].vrf) {
                return Err(InputError::DuplicateProcess {
                    device: w[0].device.clone(),
                    vrf: w[0].vrf.clone(),
                });
            }
        }
        let find = |device: &str, vrf: &str, neighbor: IpAddr| -> Result<usize, InputError> {
            let i = procs
                .binary_search_by(|p| (p.device.as_str(), p.vrf.as_str()).cmp(&(device, vrf)))
                .map_err(|_| InputError::MissingProcess {
                    device: device.to_string(),
                    vrf: vrf.to_string(),
                })?;
            if !procs[i].neighbors.contains_key(&neighbor) {
                return Err(InputError::MissingNeighbor {
                    device: device.to_string(),
                    vrf: vrf.to_string(),
                    neighbor,
                });
            }
            Ok(i)
        };
        let mut links = BTreeSet::new();
        let link = |from: usize, from_neighbor: IpAddr, to: usize, to_neighbor: IpAddr| {
            let sender = procs[from];
            let receiver = procs[to];
            Link {
                from,
                from_neighbor,
                to,
                to_neighbor,
                export_denied: super::policy::denies_all(
                    sender,
                    sender.neighbors[&from_neighbor].export_policy.as_deref(),
                ),
                import_denied: super::policy::denies_all(
                    receiver,
                    receiver.neighbors[&to_neighbor].import_policy.as_deref(),
                ),
            }
        };
        for s in &input.sessions {
            let a = find(&s.a.device, &s.a.vrf, s.a.neighbor)?;
            let b = find(&s.b.device, &s.b.vrf, s.b.neighbor)?;
            links.insert(link(a, s.a.neighbor, b, s.b.neighbor));
            links.insert(link(b, s.b.neighbor, a, s.a.neighbor));
        }
        let mut seeds: Vec<&Seed> = input.seeds.iter().collect();
        for s in &seeds {
            find(&s.device, &s.vrf, s.neighbor)?;
        }
        seeds.sort_by(|a, b| {
            (&a.device, &a.vrf, a.neighbor, a.key, &a.path, a.received)
                .cmp(&(&b.device, &b.vrf, b.neighbor, b.key, &b.path, b.received))
        });
        let index_of = |device: &str, vrf: &str| {
            procs
                .binary_search_by(|p| (p.device.as_str(), p.vrf.as_str()).cmp(&(device, vrf)))
                .ok()
        };
        let mut leaks = BTreeSet::new();
        let mut dev_start = 0;
        while dev_start < procs.len() {
            let dev = procs[dev_start].device.as_str();
            let mut dev_end = dev_start + 1;
            while dev_end < procs.len() && procs[dev_end].device == dev {
                dev_end += 1;
            }
            let default_idx = (dev_start..dev_end).find(|&idx| procs[idx].vrf == DEFAULT_VRF);
            for i in dev_start..dev_end {
                let p = procs[i];
                if p.vrf != DEFAULT_VRF
                    && let Some(d) = default_idx
                {
                    if p.targets.advertise_evpn && p.targets.rd.is_some() {
                        leaks.insert(LeakLink {
                            from: i,
                            to: d,
                            kind: LeakKind::EvpnExport,
                        });
                    }
                    if p.targets.imports_evpn() {
                        leaks.insert(LeakLink {
                            from: d,
                            to: i,
                            kind: LeakKind::EvpnImport,
                        });
                    }
                }
                if !p.targets.export.is_empty()
                    || !p.targets.export_for(Family::Ipv6Unicast).is_empty()
                {
                    for (j, q) in procs.iter().enumerate().take(dev_end).skip(dev_start) {
                        if i != j && p.targets.leaks_to(&q.targets) {
                            leaks.insert(LeakLink {
                                from: i,
                                to: j,
                                kind: LeakKind::Vrf,
                            });
                        }
                    }
                }
            }
            dev_start = dev_end;
        }
        let leaks: Vec<LeakLink> = leaks.into_iter().collect();
        let mut leaks_in: Vec<Vec<usize>> = vec![Vec::new(); procs.len()];
        let mut leaks_out: Vec<Vec<usize>> = vec![Vec::new(); procs.len()];
        for (li, l) in leaks.iter().enumerate() {
            leaks_out[l.from].push(li);
            leaks_in[l.to].push(li);
        }
        let mut igp_routes = BTreeMap::new();
        let mut igp_conflicts: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
        let mut igp_prefixes: Vec<Vec<rsim_core::Prefix>> = vec![Vec::new(); procs.len()];
        let mut igp_by_prefix: BTreeMap<rsim_core::Prefix, Vec<usize>> = BTreeMap::new();
        for r in &input.igp_routes {
            let Some(i) = index_of(&r.device, &r.vrf) else {
                continue;
            };
            if let Some(prev) = igp_routes.insert((i, r.prefix), r) {
                if prev != r {
                    igp_conflicts.entry((i, r.prefix)).or_default().insert(prev);
                }
            } else {
                igp_prefixes[i].push(r.prefix);
                igp_by_prefix.entry(r.prefix).or_default().push(i);
            }
        }
        for ps in igp_by_prefix.values_mut() {
            ps.sort_unstable();
        }
        let mut networks_by_prefix: BTreeMap<rsim_core::Prefix, Vec<(usize, usize)>> =
            BTreeMap::new();
        let mut mac_ips_by_prefix: BTreeMap<rsim_core::Prefix, Vec<(usize, usize)>> =
            BTreeMap::new();
        let mut aggregate_prefixes: BTreeSet<rsim_core::Prefix> = BTreeSet::new();
        for (i, p) in procs.iter().enumerate() {
            for (ni, n) in p.networks.iter().enumerate() {
                networks_by_prefix
                    .entry(n.key.prefix)
                    .or_default()
                    .push((i, ni));
            }
            for (mi, m) in p.mac_ips.iter().enumerate() {
                if m.key.family != Family::EvpnMacIp
                    || m.key.rd.is_none()
                    || m.key.prefix != rsim_core::Prefix::host(m.key.prefix.addr())
                    || m.key.binding.is_some_and(|(_, mac)| mac != m.mac)
                {
                    return Err(InputError::InvalidMacIp);
                }
                mac_ips_by_prefix
                    .entry(m.key.prefix)
                    .or_default()
                    .push((i, mi));
            }
            for a in &p.aggregates {
                aggregate_prefixes.insert(a.key.prefix);
            }
        }
        let holds: Vec<bool> = procs
            .iter()
            .enumerate()
            .map(|(i, p)| {
                p.vrf == DEFAULT_VRF
                    && (p
                        .neighbors
                        .values()
                        .any(|n| n.activated.contains(&Family::EvpnIpPrefix))
                        || !p.mac_ips.is_empty()
                        || !leaks_in[i].is_empty()
                        || !leaks_out[i].is_empty())
            })
            .collect();
        let links: Vec<Link> = links.into_iter().collect();
        let mut links_in: Vec<Vec<usize>> = vec![Vec::new(); procs.len()];
        let mut links_out: Vec<Vec<usize>> = vec![Vec::new(); procs.len()];
        for (l, link) in links.iter().enumerate() {
            links_out[link.from].push(l);
            links_in[link.to].push(l);
        }
        let mut seeds_by_proc_key: BTreeMap<(usize, RouteKey), Vec<usize>> = BTreeMap::new();
        let mut seeds_by_prefix: BTreeMap<rsim_core::Prefix, Vec<usize>> = BTreeMap::new();
        let mut has_seed = vec![false; procs.len()];
        let mut mac_sources = BTreeMap::new();
        // A locally originated Type 2 can be stripped or rewritten on
        // the way to a peer just like a seeded advertisement.
        let mut received_macs = BTreeMap::new();
        for p in &procs {
            for m in &p.mac_ips {
                received_macs.entry(m.nlri()).or_default();
            }
        }
        let mut uncovered: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for (i, p) in procs.iter().enumerate() {
            for &prefix in p.uncovered.keys() {
                uncovered.entry(prefix).or_default().push(i);
                has_seed[i] = true;
            }
        }
        for (si, s) in seeds.iter().enumerate() {
            if let Some(i) = index_of(&s.device, &s.vrf) {
                has_seed[i] = true;
                seeds_by_proc_key.entry((i, s.key)).or_default().push(si);
                seeds_by_prefix.entry(s.key.prefix).or_default().push(si);
                if s.key.family == Family::EvpnMacIp {
                    mac_sources.insert(si, OnceLock::new());
                    received_macs.entry(s.key).or_default();
                }
            }
        }
        let mut parent: Vec<usize> = (0..procs.len()).collect();
        fn root(parent: &mut [usize], mut i: usize) -> usize {
            while parent[i] != i {
                parent[i] = parent[parent[i]];
                i = parent[i];
            }
            i
        }
        for l in links.iter().filter(|l| holds[l.from] && holds[l.to]) {
            let (a, b) = (root(&mut parent, l.from), root(&mut parent, l.to));
            if a != b {
                parent[a.max(b)] = a.min(b);
            }
        }
        let evpn: Vec<Option<usize>> = (0..procs.len())
            .map(|i| holds[i].then(|| root(&mut parent, i)))
            .collect();
        let mut evpn_components: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        let mut evpn_procs = Vec::new();
        for (i, c) in evpn.iter().enumerate() {
            if let Some(c) = *c {
                evpn_components.entry(c).or_default().push(i);
                evpn_procs.push(i);
            }
        }
        let mut rd_component: BTreeMap<_, BTreeSet<usize>> = BTreeMap::new();
        let mut rd_targets: BTreeMap<
            (RouteDistinguisher, Family),
            Option<BTreeSet<super::AdminValue>>,
        > = BTreeMap::new();
        let mut rd_originators: BTreeMap<_, BTreeSet<usize>> = BTreeMap::new();
        for l in leaks.iter().filter(|l| l.kind == LeakKind::EvpnExport) {
            if let (Some(rd), Some(c)) = (procs[l.from].targets.rd, evpn[l.to]) {
                let targets = &procs[l.from].targets;
                for family in [Family::Ipv4Unicast, Family::Ipv6Unicast] {
                    if !targets.advertises(family) {
                        continue;
                    }
                    rd_component.entry((rd, family)).or_default().insert(c);
                    rd_originators
                        .entry((rd, family))
                        .or_default()
                        .insert(l.from);
                    if let Some(set) = rd_targets
                        .entry((rd, family))
                        .or_insert_with(|| Some(BTreeSet::new()))
                    {
                        set.extend(targets.evpn_export_for(family).iter().copied());
                    }
                }
            }
        }
        for (i, p) in procs.iter().enumerate() {
            let Some(c) = evpn[i] else {
                continue;
            };
            for m in &p.mac_ips {
                let Some(rd) = m.key.rd else {
                    continue;
                };
                let scope = (rd, RouteKey::unicast(m.key.prefix).family);
                rd_component.entry(scope).or_default().insert(c);
                rd_originators.entry(scope).or_default().insert(i);
                if let Some(set) = rd_targets
                    .entry(scope)
                    .or_insert_with(|| Some(BTreeSet::new()))
                {
                    set.extend(m.route_targets.iter().copied());
                }
            }
        }
        let mut unicast_seed_rts: BTreeMap<Family, Option<BTreeSet<super::AdminValue>>> =
            BTreeMap::new();
        for &prefix in uncovered.keys() {
            unicast_seed_rts.insert(RouteKey::unicast(prefix).family, None);
        }
        for l in leaks.iter().filter(|l| l.kind == LeakKind::Vrf) {
            for f in [Family::Ipv4Unicast, Family::Ipv6Unicast] {
                if let Some(targets) = unicast_seed_rts
                    .entry(f)
                    .or_insert_with(|| Some(BTreeSet::new()))
                {
                    targets.extend(procs[l.from].targets.export_for(f).iter().copied());
                }
            }
        }
        for s in &seeds {
            if s.key.family.is_evpn()
                && let (Some(rd), Some(i)) = (s.key.rd, index_of(&s.device, &s.vrf))
                && let Some(c) = evpn[i]
            {
                let scope = (rd, RouteKey::unicast(s.key.prefix).family);
                rd_component.entry(scope).or_default().insert(c);
                rd_originators.entry(scope).or_default().insert(i);
                if !s.path.community_evidence().extended.resolved() {
                    rd_targets.insert(scope, None);
                } else if let Some(set) = rd_targets
                    .entry(scope)
                    .or_insert_with(|| Some(BTreeSet::new()))
                {
                    set.extend(s.path.route_targets());
                }
            } else if !s.key.family.is_evpn() {
                if !s.path.community_evidence().extended.resolved() {
                    unicast_seed_rts.insert(s.key.family, None);
                } else if let Some(targets) = unicast_seed_rts
                    .entry(s.key.family)
                    .or_insert_with(|| Some(BTreeSet::new()))
                {
                    targets.extend(s.path.route_targets());
                }
            }
        }
        let evpn_policy_adds_rt = {
            use super::policy::{PolicyBody, SetAction, Statement};
            fn has_rt_set(stmts: &[Statement]) -> bool {
                // This metadata scan runs before the interpreter's depth
                // checks. Nested guards must not consume call stack.
                let mut pending = vec![stmts];
                while let Some(body) = pending.pop() {
                    for statement in body {
                        match statement {
                            Statement::Set(
                                SetAction::RouteTargetAdd(_) | SetAction::Unhandled(_),
                            )
                            | Statement::Unhandled(_) => return true,
                            Statement::If {
                                branches,
                                otherwise,
                            } => {
                                pending.push(otherwise);
                                pending.extend(branches.iter().map(|(_, b)| b.as_slice()));
                            }
                            _ => (),
                        }
                    }
                }
                false
            }
            procs.iter().any(|p| {
                p.policy.policies.values().any(|pol| match &pol.body {
                    PolicyBody::RouteMap(clauses) => clauses.iter().any(|c| {
                        c.sets.iter().any(|a| {
                            matches!(a, SetAction::RouteTargetAdd(_) | SetAction::Unhandled(_))
                        })
                    }),
                    PolicyBody::Rpl(stmts) => has_rt_set(stmts),
                })
            })
        };
        let unicast_procs: Vec<usize> = procs
            .iter()
            .enumerate()
            .filter_map(|(i, p)| {
                let has = p.vrf != DEFAULT_VRF
                    || p.neighbors.values().any(|n| {
                        p.families(n)
                            .is_none_or(|f| f.iter().any(|x| *x != Family::EvpnIpPrefix))
                    })
                    || !p.networks.is_empty()
                    || !p.aggregates.is_empty()
                    || !p.redistributions.is_empty()
                    || has_seed[i]
                    || leaks_in[i]
                        .iter()
                        .any(|&li| leaks[li].kind != LeakKind::EvpnExport);
                has.then_some(i)
            })
            .collect();
        let mut observed = BTreeMap::new();
        let mut conflicting = BTreeSet::new();
        for o in &input.observed {
            if let Some(i) = index_of(&o.device, &o.vrf)
                && let Some(previous) = observed.insert((i, o.key), o)
                && previous != o
            {
                conflicting.insert((i, o.key));
            }
        }
        // Conflicting records for one key cannot confirm a choice,
        // even if a later record repeats one of the alternatives.
        for key in conflicting {
            observed.remove(&key);
        }
        let mut observed_by_prefix: BTreeMap<rsim_core::Prefix, Vec<(usize, RouteKey)>> =
            BTreeMap::new();
        for &(i, k) in observed.keys() {
            observed_by_prefix.entry(k.prefix).or_default().push((i, k));
        }
        let mut net = Net {
            procs,
            links,
            links_in,
            links_out,
            seeds,
            mac_sources,
            received_macs,
            uncovered,
            seeds_by_proc_key,
            has_seed,
            leaks,
            leaks_in,
            leaks_out,
            igp_routes,
            igp_conflicts,
            igp_prefixes,
            igp_by_prefix,
            networks_by_prefix,
            mac_ips_by_prefix,
            seeds_by_prefix,
            aggregate_prefixes,
            observed_by_prefix,
            evpn_components,
            evpn_procs,
            rd_component,
            rd_targets,
            rd_originators,
            evpn_policy_adds_rt,
            unicast_seed_rts,
            unicast_procs,
            observed,
            igp,
            key_list: Vec::new(),
        };
        let (keys, exports) = net.sparse_keys();
        check_table_size::<RouteKey>(keys.len())?;
        net.key_list
            .try_reserve_exact(keys.len())
            .map_err(|_| InputError::TableAllocation)?;
        for key in keys {
            validate_key(key)?;
            net.key_list.push(key);
        }
        Ok((net, exports))
    }

    /// The index of `key` in [`Net::key_list`].
    pub fn key_id(&self, key: &RouteKey) -> u32 {
        let index = self
            .key_list
            .binary_search(key)
            .expect("a key of the calculation");
        u32::try_from(index).expect("Net::new validated the key count")
    }

    /// The keys of the originations, the installed routes of the processes
    /// with a `redistribute` statement and the seeds, the unicast key of
    /// each EVPN MAC/IP advertisement route and EVPN seed, and the EVPN IP prefix
    /// keys of each VRF that advertises its routes as EVPN routes. A VRF
    /// with a session, a seed or a leak from another VRF advertises a key
    /// of each unicast key. Another VRF advertises a key of each prefix
    /// that it originates.
    fn sparse_keys(&self) -> (BTreeSet<RouteKey>, Exports) {
        let mut out = BTreeSet::new();
        for p in &self.procs {
            out.extend(p.networks.iter().map(|n| n.key));
            out.extend(p.aggregates.iter().map(|a| a.key));
            for m in &p.mac_ips {
                out.insert(m.nlri());
                out.insert(RouteKey::unicast(m.key.prefix));
            }
        }
        for &(i, prefix) in self.igp_routes.keys() {
            if !self.procs[i].redistributions.is_empty() {
                out.insert(RouteKey::unicast(prefix));
            }
        }
        out.extend(self.uncovered.keys().copied().map(RouteKey::unicast));
        for s in &self.seeds {
            out.insert(s.key);
            if s.key.family.is_evpn() {
                out.insert(RouteKey::unicast(s.key.prefix));
            }
        }
        let mut exports = Exports::default();
        for l in self.leaks.iter().filter(|l| l.kind == LeakKind::EvpnExport) {
            let i = l.from;
            let p = self.procs[i];
            let Some(rd) = p.targets.rd else {
                continue;
            };
            let open = !self.links_in[i].is_empty()
                || self.has_seed[i]
                || self.leaks_in[i]
                    .iter()
                    .any(|&li| self.leaks[li].kind == LeakKind::Vrf);
            if open {
                if p.targets.advertises(Family::Ipv4Unicast) {
                    exports.v4.insert(rd);
                }
                if p.targets.advertises(Family::Ipv6Unicast) {
                    exports.v6.insert(rd);
                }
                continue;
            }
            let own: BTreeSet<rsim_core::Prefix> = p
                .networks
                .iter()
                .map(|n| n.key.prefix)
                .chain(p.aggregates.iter().map(|a| a.key.prefix))
                .chain(
                    if !p.redistributions.is_empty() {
                        self.igp_prefixes[i].as_slice()
                    } else {
                        &[]
                    }
                    .iter()
                    .copied(),
                )
                .collect();
            for prefix in own {
                if p.targets.advertises(RouteKey::unicast(prefix).family)
                    && out.contains(&RouteKey::unicast(prefix))
                {
                    out.insert(RouteKey::evpn_ip_prefix(rd, prefix));
                }
            }
        }
        (out, exports)
    }

    /// The processes that a path of one of `keys` reaches, by process
    /// index: each process with a `network` or an `aggregate` statement, an
    /// EVPN MAC/IP advertisement route, a redistributed route or a seed of a
    /// key, and each process that a
    /// session or a leak reaches from such a process.
    pub fn reached(&self, keys: &BTreeSet<RouteKey>) -> Vec<bool> {
        let mut seen = vec![false; self.procs.len()];
        let mut queue: Vec<usize> = Vec::new();
        let mut origin = |i: usize, queue: &mut Vec<usize>| {
            if !seen[i] {
                seen[i] = true;
                queue.push(i);
            }
        };
        for k in keys {
            if !k.family.is_evpn()
                && let Some(sources) = self.uncovered.get(&k.prefix)
            {
                for &i in sources {
                    origin(i, &mut queue);
                }
            }
            if let Some(ns) = self.networks_by_prefix.get(&k.prefix) {
                for &(pi, ni) in ns {
                    if self.procs[pi].networks[ni].key == *k {
                        origin(pi, &mut queue);
                    }
                }
            }
            if self.aggregate_prefixes.contains(&k.prefix) {
                for (pi, p) in self.procs.iter().enumerate() {
                    if p.aggregates.iter().any(|a| a.key == *k) {
                        origin(pi, &mut queue);
                    }
                }
            }
            if let Some(ms) = self.mac_ips_by_prefix.get(&k.prefix) {
                for &(pi, mi) in ms {
                    if self.procs[pi].mac_ips[mi].nlri() == *k {
                        origin(pi, &mut queue);
                    }
                }
            }
            if !k.family.is_evpn()
                && let Some(ps) = self.igp_by_prefix.get(&k.prefix)
            {
                for &pi in ps {
                    if !self.procs[pi].redistributions.is_empty() {
                        origin(pi, &mut queue);
                    }
                }
            }
            if let Some(sis) = self.seeds_by_prefix.get(&k.prefix) {
                for &si in sis {
                    let sd = self.seeds[si];
                    if sd.key != *k {
                        continue;
                    }
                    if let Ok(pi) = self.procs.binary_search_by(|p| {
                        (p.device.as_str(), p.vrf.as_str())
                            .cmp(&(sd.device.as_str(), sd.vrf.as_str()))
                    }) {
                        origin(pi, &mut queue);
                    }
                }
            }
        }
        while let Some(i) = queue.pop() {
            let to = self.links_out[i]
                .iter()
                .map(|&l| self.links[l].to)
                .chain(self.leaks_out[i].iter().map(|&li| self.leaks[li].to));
            for j in to {
                if !seen[j] {
                    seen[j] = true;
                    queue.push(j);
                }
            }
        }
        seen
    }

    /// Process indices that can hold `key`, in ascending order.
    pub fn holders(&self, key: &RouteKey) -> Vec<usize> {
        if !key.family.is_evpn() {
            return self.unicast_procs.clone();
        }
        let family = RouteKey::unicast(key.prefix).family;
        match key.rd.and_then(|rd| self.rd_component.get(&(rd, family))) {
            Some(cs) if cs.len() == 1 => {
                let c = *cs.iter().next().unwrap();
                self.evpn_components.get(&c).cloned().unwrap_or_default()
            }
            Some(cs) => {
                let mut out = Vec::new();
                for c in cs {
                    if let Some(ps) = self.evpn_components.get(c) {
                        out.extend(ps.iter().copied());
                    }
                }
                out.sort_unstable();
                out
            }
            None => self.evpn_procs.clone(),
        }
    }
}

/// Candidate identity. The group gathers leaks before session paths.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Source {
    Network,
    Aggregate,
    /// An index into the `redistribute` statements of the process.
    Redistribute(usize),
    /// An index into `Net::seeds`.
    Seed(usize),
    /// An index into `Net::links`.
    Link(usize),
    /// A position in the leaks into the variable (`Group::inleaks`).
    Leak(usize),
}

/// A candidate of a variable.
#[derive(Clone, Debug)]
pub(crate) struct Cand {
    pub source: Source,
    pub offer: Result<BgpPath, Unknown>,
}

/// The selection of a variable from its candidates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Choice {
    None,
    Best(Source, Box<Selection>),
    /// The decision reaches a tie, or more than 1 path is the best path in
    /// some order of receipt. Each tied path with its multipath.
    Tie(Vec<(Source, Selection)>),
    Unknown(Unknown),
}

/// `p` with no peer address, no peer router ID and no spans.
fn no_peer_id(p: &BgpPath) -> BgpPath {
    let mut q = p.clone();
    q.peer.address = None;
    q.peer.router_id = None;
    q.peer_id_choices = None;
    q.spans.clear();
    q
}

/// `o` with no peer address, no peer router ID and no spans on its path.
fn offer_no_peer_id(o: Offer) -> Offer {
    match o {
        Offer::Path(p) => Offer::Path(no_peer_id(&p)),
        o => o,
    }
}

impl Choice {
    /// The best path that the forward pass takes: the first tied path for
    /// a tie.
    pub fn pick(&self) -> BestPath {
        match self {
            Choice::None => BestPath::None,
            Choice::Best(_, s) => BestPath::Path((*s.best).clone()),
            Choice::Tie(t) => BestPath::Path((*t[0].1.best).clone()),
            Choice::Unknown(u) => BestPath::Unknown(u.clone()),
        }
    }

    /// The selection whose best path is `best`.
    pub fn selection_of(&self, best: &BgpPath) -> Option<&Selection> {
        match self {
            Choice::Best(_, s) if *s.best == *best => Some(&**s),
            Choice::Tie(t) => t.iter().map(|(_, s)| s).find(|s| *s.best == *best),
            _ => None,
        }
    }
}

/// The variables of a prefix group and the data that their candidates
/// read.
pub(crate) struct Group<'n, 'a> {
    pub net: &'n Net<'a>,
    /// The process and the key of each variable, in the order of the key
    /// and the process.
    pub vars: Vec<(usize, RouteKey)>,
    pub index: BTreeMap<(usize, RouteKey), usize>,
    /// The links into the process of each variable, with the variable of
    /// the sender.
    pub inlinks: Vec<Vec<(usize, usize)>>,
    /// The links out of the process of each variable.
    pub outlinks: Vec<Vec<usize>>,
    /// The variables of the routes inside an aggregate of each variable.
    pub contributors: Vec<Vec<usize>>,
    /// The variables of the summary-only aggregates of the process that
    /// hold each variable back.
    pub suppressors: Vec<Vec<usize>>,
    pub network: Vec<Option<Offer>>,
    pub has_aggregate: Vec<bool>,
    /// The offer of each `redistribute` statement that offers a path or an
    /// unknown result, by the index of the statement.
    pub redistributed: Vec<Vec<(usize, Offer)>>,
    pub seeds: Vec<Vec<(usize, Offer)>>,
    /// The leaks into the process of each variable, with the variable of
    /// the source.
    pub inleaks: Vec<Vec<(usize, usize)>>,
    /// The leaks out of each variable, with the variable of the target.
    pub outleaks: Vec<Vec<(usize, usize)>>,
    /// True for a variable inside an aggregate of its process.
    pub aggregated: Vec<bool>,
    /// True after the collected selection decides a tie of a variable.
    pub observed_used: Cell<bool>,
    /// Present only during one residual search over this immutable group.
    pub(super) transfers: std::cell::RefCell<Option<super::converge::Transfers>>,
    /// Choices that depended on an observed tie, including alternatives
    /// eliminated before the final assignment.
    pub observed_ties: Vec<Cell<bool>>,
}

impl<'n, 'a> Group<'n, 'a> {
    pub fn new(net: &'n Net<'a>, keys: &BTreeSet<RouteKey>) -> Group<'n, 'a> {
        let reached = net.reached(keys);
        let mut vars = Vec::new();
        for &k in keys {
            for i in net.holders(&k) {
                if reached[i] {
                    vars.push((i, k));
                }
            }
        }
        let index: BTreeMap<(usize, RouteKey), usize> =
            vars.iter().enumerate().map(|(v, &x)| (x, v)).collect();
        let mut g = Group {
            net,
            inlinks: vec![Vec::new(); vars.len()],
            outlinks: vec![Vec::new(); vars.len()],
            contributors: vec![Vec::new(); vars.len()],
            suppressors: vec![Vec::new(); vars.len()],
            network: vec![None; vars.len()],
            has_aggregate: vec![false; vars.len()],
            redistributed: vec![Vec::new(); vars.len()],
            seeds: vec![Vec::new(); vars.len()],
            inleaks: vec![Vec::new(); vars.len()],
            outleaks: vec![Vec::new(); vars.len()],
            aggregated: vec![false; vars.len()],
            observed_used: Cell::new(false),
            transfers: Default::default(),
            observed_ties: vec![Cell::new(false); vars.len()],
            vars,
            index,
        };
        // The EVPN keys of each prefix.
        let mut evpn_keys: BTreeMap<rsim_core::Prefix, Vec<RouteKey>> = BTreeMap::new();
        for k in keys.iter().filter(|k| k.family.is_evpn()) {
            evpn_keys.entry(k.prefix).or_default().push(*k);
        }
        for v in 0..g.vars.len() {
            let (i, k) = g.vars[v];
            let p = net.procs[i];
            for &l in &net.links_in[i] {
                let link = &net.links[l];
                if let Some(&w) = g.index.get(&(link.from, k)) {
                    g.inlinks[v].push((l, w));
                }
            }
            g.outlinks[v].extend_from_slice(&net.links_out[i]);
            for &li in &net.leaks_in[i] {
                let lk = &net.leaks[li];
                let from = net.procs[lk.from];
                match lk.kind {
                    LeakKind::EvpnExport => {
                        if k.family == Family::EvpnIpPrefix
                            && from.targets.advertises(RouteKey::unicast(k.prefix).family)
                            && let Some(rd) = from.targets.rd
                            && k.rd == Some(rd)
                            && let Some(&w) = g.index.get(&(lk.from, RouteKey::unicast(k.prefix)))
                        {
                            g.inleaks[v].push((li, w));
                        }
                    }
                    LeakKind::EvpnImport if !k.family.is_evpn() => {
                        if let Some(sks) = evpn_keys.get(&k.prefix) {
                            for &sk in sks {
                                if let Some(&w) = g.index.get(&(lk.from, sk)) {
                                    g.inleaks[v].push((li, w));
                                }
                            }
                        }
                    }
                    LeakKind::EvpnImport => {}
                    LeakKind::Vrf if !k.family.is_evpn() => {
                        if let Some(&w) = g.index.get(&(lk.from, k)) {
                            g.inleaks[v].push((li, w));
                        }
                    }
                    LeakKind::Vrf => {}
                }
            }
            if let Some(route) = net.igp_routes.get(&(i, k.prefix))
                && !k.family.is_evpn()
            {
                for (ri, r) in p.redistributions.iter().enumerate() {
                    let resolve =
                        |installed| g.resolve(i, false, redistribute_offer(p, r, &k, installed));
                    let mut offer = resolve(route);
                    if let Some(others) = net.igp_conflicts.get(&(i, k.prefix))
                        && others.iter().any(|other| resolve(other) != offer)
                    {
                        offer = Offer::Unknown(Unknown::new(
                            Reason::RedistributedRouteNotKnown,
                            format!(
                                "{} at {} {}: conflicting installed routes",
                                k.prefix, p.device, p.vrf
                            ),
                        ));
                    }
                    if !matches!(offer, Offer::None) {
                        g.redistributed[v].push((ri, offer));
                    }
                }
            }
            if let Some(n) = net.network_at(i, k) {
                let present = net.igp.network_route(&p.device, &p.vrf, k.prefix);
                g.network[v] = Some(network_offer(p, n, present));
            } else if k.family == Family::EvpnMacIp
                && let Some(entries) = net.mac_ips_by_prefix.get(&k.prefix)
            {
                let mut local = entries.iter().filter_map(|&(pi, mi)| {
                    if pi != i {
                        return None;
                    }
                    let m = &p.mac_ips[mi];
                    (m.nlri() == k).then_some(m)
                });
                if let Some(first) = local.next() {
                    let offer = local_mac_offer(p, first, local);
                    g.network[v] = Some(g.resolve(i, true, offer));
                }
            }
            if p.aggregates.iter().any(|a| a.key == k) {
                g.has_aggregate[v] = true;
                g.contributors[v] = keys
                    .iter()
                    .filter(|&c| inside(c, &k))
                    .filter_map(|c| g.index.get(&(i, *c)).copied())
                    .collect();
            }
            g.suppressors[v] = p
                .aggregates
                .iter()
                .filter(|a| a.summary_only && inside(&k, &a.key))
                .filter_map(|a| g.index.get(&(i, a.key)).copied())
                .collect();
            if !k.family.is_evpn()
                && let Some(peers) = p.uncovered.get(&k.prefix)
            {
                // A missing alternative prevents a known local choice.
                g.network[v] = Some(Offer::Unknown(Unknown {
                    reason: Reason::AlternativesNotCollected,
                    details: peers
                        .iter()
                        .map(|peer| {
                            format!("neighbor {peer} at {} {} for {}", p.device, p.vrf, k.prefix)
                        })
                        .collect(),
                }));
            }
            if let Some(sis) = net.seeds_by_proc_key.get(&(i, k)) {
                for &si in sis {
                    let offer = g.seed_offer(i, si);
                    g.seeds[v].push((si, offer));
                }
            }
        }
        for u in 0..g.vars.len() {
            for i in 0..g.inleaks[u].len() {
                let (li, w) = g.inleaks[u][i];
                g.outleaks[w].push((li, u));
            }
            for i in 0..g.contributors[u].len() {
                let c = g.contributors[u][i];
                g.aggregated[c] = true;
            }
        }
        g
    }

    pub fn at(&self, v: usize) -> (&BgpProcess, RouteKey) {
        let (i, k) = self.vars[v];
        (self.net.procs[i], k)
    }

    fn seed_offer(&self, i: usize, si: usize) -> Offer {
        let s = self.net.seeds[si];
        let p = self.net.procs[i];
        let n = &p.neighbors[&s.neighbor];
        if n.shutdown {
            return Offer::None;
        }
        match super::session::families_carry(p, n, &s.key) {
            Ok(true) => {}
            Ok(false) => return Offer::None,
            Err(u) => return Offer::Unknown(u),
        }
        let evpn = s.key.family.is_evpn();
        let offer = if s.received {
            // A matching accepted row proves protocol receipt even when
            // it lost the selection. Separately, an unambiguous installed
            // winner can confirm a receipt without an accepted table.
            let unread = p.session_kind(n) == SessionKind::Ibgp && !s.path.reflection().resolved();
            let confirmed = unread && s.path.confirms_ibgp_receipt(p, s.key, s.neighbor);
            let observed = unread
                && !confirmed
                && n.import_policy.is_none()
                && self.net.seeds_by_proc_key[&(i, s.key)].len() == 1
                && self.net.observed.get(&(i, s.key)).is_some_and(|o| {
                    o.peers.len() == 1
                        && o.peers.contains(&s.neighbor)
                        && o.next_hops.len() == 1
                        && s.path
                            .next_hop
                            .is_some_and(|hop| o.next_hops.contains(&hop))
                });
            let offer = if confirmed || observed {
                super::session::receive_with_local(
                    p,
                    n,
                    n.local_address,
                    s.path.peer.router_id,
                    &s.key,
                    &s.path,
                    true,
                )
            } else {
                receive(p, n, s.path.peer.router_id, &s.key, &s.path)
            };
            if observed && matches!(offer, Offer::Path(_)) {
                self.observed_used.set(true);
            }
            self.own_next_hop(i, evpn, offer)
        } else {
            let mut path = s.path.clone();
            path.accepted_ecmp = None;
            path.peer.address = Some(s.neighbor);
            path.peer.kind = p.session_kind(n);
            match (n.graceful_shutdown, p.profile()) {
                (false, _) => Offer::Path(path),
                (true, Some(profile)) => {
                    super::session::drained_receipt(profile, p, n, path.peer.kind, path)
                }
                (true, None) => {
                    Offer::Unknown(Unknown::new(Reason::NoBgpProfile, p.device.clone()))
                }
            }
        };
        if s.key.family != Family::EvpnMacIp {
            return self.resolve(i, evpn, offer);
        }
        let path = match &offer {
            Offer::None => return Offer::None,
            Offer::Path(path) => path,
            Offer::Unknown(_) => &s.path,
        };
        let resolved = self.resolve(i, evpn, offer.clone());
        if !matches!(resolved, Offer::None)
            && let Some(vni) = path.mac_vni
        {
            self.net.mac_sources[&si].get_or_init(|| MacSource {
                vni,
                targets: path.route_targets().collect(),
                spans: path.spans.clone(),
            });
        }
        if let Offer::Path(path) = &resolved {
            if path.mac_vni.is_none() {
                return Offer::Unknown(Unknown::new(
                    Reason::AttachmentNotKnown,
                    format!(
                        "missing layer 2 VNI for {} from {} at {}",
                        s.key.prefix, s.neighbor, p.device
                    ),
                ));
            }
            if path.next_hop.is_none() {
                return Offer::Unknown(Unknown::new(
                    Reason::NextHopNotResolved,
                    format!(
                        "missing tunnel end for {} from {} at {}",
                        s.key.prefix, s.neighbor, p.device
                    ),
                ));
            }
        }
        resolved
    }

    /// The VRF of the next hop of `path` at process `i`: the VRF of a leaked
    /// path, the VRF of the underlay for an EVPN path with `evpn`,
    /// and else the VRF of the process.
    fn next_hop_vrf<'p>(&'p self, i: usize, evpn: bool, path: &'p BgpPath) -> &'p str {
        let p = self.net.procs[i];
        match (&path.leaked, evpn) {
            (Some(l), _) => l.vrf.as_str(),
            (None, true) => p.targets.evpn_underlay.as_deref().unwrap_or(p.vrf.as_str()),
            (None, false) => p.vrf.as_str(),
        }
    }

    /// The offer of a path at process `i` after the import policy: no path
    /// when the next hop is an address of the router (RFC 4271 6.3), unless
    /// `allow_martian_nexthop` is set.
    fn own_next_hop(&self, i: usize, evpn: bool, offer: Offer) -> Offer {
        let Offer::Path(path) = offer else {
            return offer;
        };
        let p = self.net.procs[i];
        let own = !p.options.allow_martian_nexthop
            && path.next_hop.is_some_and(|nh| {
                self.net
                    .igp
                    .owns(&p.device, self.next_hop_vrf(i, evpn, &path), nh)
            });
        if own { Offer::None } else { Offer::Path(path) }
    }

    /// The offer with the IGP cost of its next hop at process `i`, in the
    /// VRF of a leaked path, and with `evpn` for an EVPN path in the VRF of
    /// the underlay. A next hop that does not resolve gives no
    /// path.
    fn resolve(&self, i: usize, evpn: bool, offer: Offer) -> Offer {
        let Offer::Path(mut path) = offer else {
            return offer;
        };
        let Some(nh) = path.next_hop else {
            return Offer::Path(path);
        };
        let p = self.net.procs[i];
        let vrf = self.next_hop_vrf(i, evpn, &path);
        match self.net.igp.resolve(&p.device, vrf, nh) {
            Resolution::Resolved { cost } => {
                path.igp_cost = cost;
                Offer::Path(path)
            }
            Resolution::Unresolved => Offer::None,
            Resolution::Unknown(why) => Offer::Unknown(Unknown::new(
                Reason::NextHopNotResolved,
                format!("{nh} at {} {vrf}: {why}", p.device),
            )),
        }
    }

    /// At a single origin on a tree of sessions, the only path a
    /// receiver could select if the tunnel resolves is the one from
    /// its parent. Replay the wire and receiver policies on that path.
    /// This bounds an unknown, never elects a winner. Stop at a second
    /// origin, a second path, or an undecidable policy.
    pub(super) fn mac_paths(&self, key: RouteKey) -> Option<BTreeMap<usize, (Offer, bool)>> {
        if key.family != Family::EvpnMacIp
            || self.net.seeds_by_prefix.contains_key(&key.prefix)
            || self.net.uncovered.contains_key(&key.prefix)
        {
            return None;
        }
        let &[(origin, mi)] = self.net.mac_ips_by_prefix.get(&key.prefix)?.as_slice() else {
            return None;
        };
        let p = self.net.procs[origin];
        let mac = &p.mac_ips[mi];
        if mac.nlri() != key {
            return None;
        }
        let root = *self.index.get(&(origin, key))?;
        let source = match self.network[root].as_ref()? {
            Offer::Path(path) => Offer::Path(path.clone()),
            Offer::Unknown(u) if u.reason == Reason::NextHopNotResolved => mac_ip_offer(p, mac),
            _ => return None,
        };
        // The flag is a witnessed, unresolved next hop on this exact
        // path. A generic component diagnostic is insufficient.
        let pending = matches!(self.network[root], Some(Offer::Unknown(_)));
        let mut paths = BTreeMap::from([(root, (source, pending))]);
        let mut todo = vec![(root, None)];
        while let Some((v, parent)) = todo.pop() {
            rsim_core::work::tick();
            if !self.suppressors[v].is_empty()
                || self.has_aggregate[v]
                || !self.inleaks[v].is_empty()
                || (v != root && self.network[v].is_some())
            {
                return None;
            }
            for &l in &self.outlinks[v] {
                let wire = &self.net.links[l];
                let Some(&next) = self.index.get(&(wire.to, key)) else {
                    continue;
                };
                if parent == Some((next, wire.from_neighbor, wire.to_neighbor)) {
                    continue;
                }
                if paths.contains_key(&next) {
                    return None;
                }
                let (prior, pending) = &paths[&v];
                let offer = match prior {
                    Offer::None => Offer::None,
                    Offer::Unknown(_) => return None,
                    Offer::Path(path) => {
                        // This proof also runs inside the memoized transfer
                        // of an unknown sender. Replay only concrete paths
                        // without re-entering that mutable memo.
                        let wire_offer = self.transfer_policy(l, v, &BestPath::Path(path.clone()));
                        self.own_next_hop(wire.to, true, wire_offer)
                    }
                };
                if matches!(offer, Offer::Unknown(_)) {
                    return None;
                }
                let path = match self.resolve(wire.to, true, offer.clone()) {
                    Offer::Unknown(u) if u.reason == Reason::NextHopNotResolved => (offer, true),
                    Offer::Unknown(_) => return None,
                    Offer::None => (Offer::None, false),
                    resolved => (resolved, *pending),
                };
                paths.insert(next, path);
                todo.push((next, Some((v, wire.to_neighbor, wire.from_neighbor))));
            }
        }
        Some(paths)
    }

    /// Loss of a tunnel at the receiver cannot make it a new
    /// source back toward the only speaker that supplied this MAC.
    fn mac_return(&self, w: usize, peer: IpAddr, key: RouteKey) -> bool {
        if key.family != Family::EvpnMacIp {
            return false;
        }
        self.mac_paths(key)
            .is_some_and(|paths| match paths.get(&w) {
                Some((Offer::None, _)) => true,
                Some((Offer::Path(p), _)) => p.peer.address == Some(peer),
                _ => false,
            })
    }

    fn excludes_mac_import(&self, w: usize, tenant: &BgpProcess, key: RouteKey) -> bool {
        let Some(paths) = self.mac_paths(key) else {
            return false;
        };
        match paths.get(&w) {
            Some((Offer::None, _)) => true,
            Some((Offer::Path(p), _)) => matches!(evpn_import(tenant, p, &key), Offer::None),
            _ => false,
        }
    }

    /// The offer of leak `li` for the best path `best` of its source
    /// variable `w`, with the IGP cost at the receiver.
    pub fn leak(&self, li: usize, w: usize, best: &BestPath) -> Offer {
        let lk = self.net.leaks[li];
        let (from, to) = (self.net.procs[lk.from], self.net.procs[lk.to]);
        let key = self.vars[w].1;
        let offer = match best {
            BestPath::None => Offer::None,
            BestPath::Unknown(u) => match lk.kind {
                LeakKind::EvpnExport => {
                    if !from.targets.advertises(key.family) || from.targets.rd.is_none() {
                        Offer::None
                    } else {
                        Offer::Unknown(u.clone())
                    }
                }
                LeakKind::Vrf => {
                    if from.vrf == to.vrf
                        || from
                            .targets
                            .export_for(key.family)
                            .is_disjoint(to.targets.import_for(key.family))
                    {
                        Offer::None
                    } else {
                        Offer::Unknown(u.clone())
                    }
                }
                LeakKind::EvpnImport => {
                    let family = RouteKey::unicast(key.prefix).family;
                    let imports = to.targets.evpn_import_for(family);
                    if to.vrf == DEFAULT_VRF
                        || imports.is_empty()
                        || self.excludes_mac_import(w, to, key)
                    {
                        Offer::None
                    } else if let Some(rd) = key.rd {
                        let only_self = self
                            .net
                            .rd_originators
                            .get(&(rd, family))
                            .is_some_and(|orig| orig.len() == 1 && orig.contains(&lk.to));
                        let rt_disjoint = !self.net.evpn_policy_adds_rt
                            && self
                                .net
                                .unicast_seed_rts
                                .get(&family)
                                .is_none_or(|targets| {
                                    targets.as_ref().is_some_and(|rts| rts.is_disjoint(imports))
                                })
                            && self
                                .net
                                .rd_targets
                                .get(&(rd, family))
                                .and_then(|t| t.as_ref())
                                .is_some_and(|rts| rts.is_disjoint(imports));
                        if only_self || rt_disjoint {
                            Offer::None
                        } else {
                            Offer::Unknown(u.clone())
                        }
                    } else {
                        Offer::Unknown(u.clone())
                    }
                }
            },
            BestPath::Path(p) => match lk.kind {
                LeakKind::EvpnExport => evpn_export(from, to, p, &key),
                LeakKind::EvpnImport => evpn_import(to, p, &key),
                LeakKind::Vrf => vrf_leak(from, to, p, &key),
            },
        };
        let evpn = lk.kind == LeakKind::EvpnExport || key.family.is_evpn();
        self.resolve(lk.to, evpn, offer)
    }

    /// True if each path that `w` can select comes from an iBGP neighbour
    /// that is not a route-reflector client.
    fn ibgp_only(&self, w: usize) -> bool {
        let p = self.net.procs[self.vars[w].0];
        let non_client = |address| {
            let n = &p.neighbors[&address];
            p.session_kind(n) == SessionKind::Ibgp && !n.client_in(self.vars[w].1.family)
        };
        self.network[w].is_none()
            && !self.has_aggregate[w]
            && self.redistributed[w].is_empty()
            && self.inleaks[w].is_empty()
            && self.seeds[w].iter().all(|(si, offer)| {
                let seed = self.net.seeds[*si];
                // Leaked paths use separate export rules.
                matches!(offer, Offer::None)
                    || (seed.path.leaked.is_none() && non_client(seed.neighbor))
            })
            && self.inlinks[w]
                .iter()
                .all(|&(l, _)| non_client(self.net.links[l].to_neighbor))
    }

    /// True if each path that `w` can select comes from the neighbour
    /// `peer`.
    fn only_from(&self, w: usize, peer: IpAddr) -> bool {
        self.network[w].is_none()
            && !self.has_aggregate[w]
            && self.redistributed[w].is_empty()
            && self.seeds[w].iter().all(|(si, offer)| {
                matches!(offer, Offer::None) || self.net.seeds[*si].neighbor == peer
            })
            && self.inleaks[w].is_empty()
            && self.inlinks[w]
                .iter()
                .all(|&(l, _)| self.net.links[l].to_neighbor == peer)
    }

    // Both installed hops or the peer table must identify this sole fallback. A
    // receipt on one link cannot remove a possible community block on
    // another. Never use this proof to infer the communities themselves.
    fn observed_fallback(
        &self,
        l: usize,
        w: usize,
        key: &RouteKey,
        selected: &BgpPath,
        wire: &BgpPath,
    ) -> bool {
        let [(si, Offer::Path(seed))] = self.seeds[w].as_slice() else {
            return false;
        };
        let link = &self.net.links[l];
        let source = self.net.seeds[*si];
        if source.received
            || seed != selected
            || selected.next_hop != Some(source.neighbor)
            || self.network[w].is_some()
            || self.has_aggregate[w]
            || !self.inleaks[w].is_empty()
            || !self.redistributed[w].is_empty()
            || self.inlinks[w]
                .iter()
                .any(|&(i, _)| self.net.links[i].to_neighbor != link.from_neighbor)
        {
            return false;
        }
        if let Some(proof) = &source.path.export_witness {
            let sender = self.net.procs[link.from];
            let receiver = self.net.procs[link.to];
            let n = &sender.neighbors[&link.from_neighbor];
            if proof.key == *key
                && proof.source == source.neighbor
                && proof.sender.device == sender.device
                && proof.sender.vrf == sender.vrf
                && proof.sender.neighbor == link.from_neighbor
                && proof.receiver.device == receiver.device
                && proof.receiver.vrf == receiver.vrf
                && proof.receiver.neighbor == link.to_neighbor
                && proof.receiver_as == receiver.asn
                && n.export_policy.is_none()
                && n.local_as.is_none()
                && wire.next_hop == Some(link.to_neighbor)
                && wire.as_path_known
                && wire.as_path == proof.wire_path
            {
                return true;
            }
        }
        let installed = |i, peer| {
            self.net.observed.get(&(i, *key)).is_some_and(|o| {
                o.next_hops.len() == 1
                    && o.next_hops.contains(&peer)
                    && (o.peers.is_empty() || (o.peers.len() == 1 && o.peers.contains(&peer)))
            })
        };
        installed(link.from, source.neighbor)
            && installed(link.to, link.to_neighbor)
            && self.observed_from(l, key, wire)
    }

    /// When the only possible local winner is a redistribution with a
    /// finite tag domain, keep the same tag through both policy decisions.
    /// No path rejected by redistribution can reach the outbound map.
    fn conditional_export(&self, l: usize, w: usize) -> Option<Offer> {
        let (sender, key) = self.at(w);
        let (pi, _) = self.vars[w];
        let &[(ri, Offer::Unknown(_))] = self.redistributed[w].as_slice() else {
            return None;
        };
        if self.network[w].is_some()
            || self.has_aggregate[w]
            || !self.inleaks[w].is_empty()
            || !self.seeds[w].is_empty()
            || self.net.igp_conflicts.contains_key(&(pi, key.prefix))
            || self.inlinks[w].iter().any(|&(link, other)| {
                link != l && !self.only_from(other, self.net.links[link].from_neighbor)
            })
        {
            return None;
        }
        let installed = *self.net.igp_routes.get(&(pi, key.prefix))?;
        let super::IgpSource::OspfTags { tags, .. } = &installed.source else {
            return None;
        };
        let mut agreed = None;
        for tag in tags.iter().copied() {
            rsim_core::work::tick();
            let mut r = installed.clone();
            let super::IgpSource::OspfTags { tags, .. } = &mut r.source else {
                unreachable!()
            };
            *tags = [tag].into();
            let offered = redistribute_offer(sender, &sender.redistributions[ri], &key, &r);
            let wire = match self.resolve(pi, false, offered) {
                Offer::None => Offer::None,
                Offer::Path(p) => self.sent(l, w, &BestPath::Path(p)),
                Offer::Unknown(_) => return None,
            };
            if agreed.as_ref().is_some_and(|a| a != &wire) {
                return None;
            }
            agreed = Some(wire);
        }
        agreed
    }

    /// The sent path over link `l` for the best path `best` of variable
    /// `w` at the sender, with no summary-only check. An unknown best path
    /// gives no path to an iBGP neighbour that is not a route-reflector
    /// client when each path of `w` comes from such a neighbour, and no path
    /// to the neighbour that each path of `w` comes from.
    pub fn sent(&self, l: usize, w: usize, best: &BestPath) -> Offer {
        let link = &self.net.links[l];
        let sender = self.net.procs[link.from];
        let key = self.vars[w].1;
        match best {
            BestPath::None => Offer::None,
            BestPath::Unknown(u) => {
                let n = &sender.neighbors[&link.from_neighbor];
                if n.shutdown || link.export_denied {
                    return Offer::None;
                }
                match families_carry(sender, n, &key) {
                    Ok(true) => {}
                    Ok(false) => return Offer::None,
                    Err(err) => return Offer::Unknown(err),
                }
                if (sender.session_kind(n) == SessionKind::Ibgp
                    && !n.client_in(key.family)
                    && self.ibgp_only(w))
                    || self.only_from(w, link.from_neighbor)
                    || self.mac_return(w, link.from_neighbor, key)
                {
                    Offer::None
                } else {
                    self.conditional_export(l, w)
                        .unwrap_or_else(|| Offer::Unknown(u.clone()))
                }
            }
            BestPath::Path(p) => {
                let n = &sender.neighbors[&link.from_neighbor];
                if !p.communities_known
                    && !n.send_community
                    && !p.attributes_collected
                    && sender.session_kind(n) == SessionKind::Ebgp
                    && !link.export_denied
                    && !link.import_denied
                    && let Some(profile) = sender.profile()
                {
                    super::session::export_checked(
                        sender,
                        profile,
                        n,
                        link.to_neighbor,
                        &key,
                        p,
                        |q| self.observed_fallback(l, w, &key, p, q),
                    )
                } else {
                    export(sender, n, link.to_neighbor, &key, p)
                }
            }
        }
    }

    /// The accepted path over link `l` for the best path `best` of the
    /// sender variable `w`, with the IGP cost at the receiver, with no
    /// summary-only check.
    pub fn transfer(&self, l: usize, w: usize, best: &BestPath) -> Offer {
        rsim_core::work::tick();
        #[cfg(feature = "bgp-metrics")]
        super::converge::search_metrics::record(|m| m.transfers += 1);
        let offer = self.received(l, w, best);
        self.resolve(self.net.links[l].to, self.vars[w].1.family.is_evpn(), offer)
    }

    /// Binding actually received from a selected sender. Preserve the
    /// receiver's policy result before next-hop resolution erases it.
    pub fn received_mac(&self, l: usize, w: usize, best: &BgpPath) -> Option<MacSource> {
        let Offer::Path(path) = self.received(l, w, &BestPath::Path(best.clone())) else {
            return None;
        };
        let i = self.net.links[l].to;
        let device = &self.net.procs[i].device;
        if !matches!(
            self.net
                .igp
                .resolve(device, self.next_hop_vrf(i, true, &path), path.next_hop?),
            Resolution::Unknown(_)
        ) {
            return None;
        }
        let targets = path.route_targets().collect();
        Some(MacSource {
            vni: path.mac_vni?,
            targets,
            spans: path.spans,
        })
    }

    fn received(&self, l: usize, w: usize, best: &BestPath) -> Offer {
        let policy = || self.transfer_policy(l, w, best);
        let offer = match self.transfers.borrow_mut().as_mut() {
            Some(memo) => memo.evaluate(l, w, best, &self.observed_used, policy),
            None => policy(),
        };
        // Query the live IGP view on every logical transfer.
        self.own_next_hop(self.net.links[l].to, self.vars[w].1.family.is_evpn(), offer)
    }

    fn transfer_policy(&self, l: usize, w: usize, best: &BestPath) -> Offer {
        let link = &self.net.links[l];
        let receiver = self.net.procs[link.to];
        let sender = self.net.procs[link.from];
        let key = self.vars[w].1;
        let rn = &receiver.neighbors[&link.to_neighbor];
        match self.sent(l, w, best) {
            Offer::Path(p) => {
                let accepted = !p.as_path_known
                    && matches!(
                        receiver.session_kind(rn),
                        SessionKind::Ebgp | SessionKind::ConfedEbgp
                    )
                    && self.observed_from(l, &key, &p);
                super::session::receive_with_local(
                    receiver,
                    rn,
                    Some(link.from_neighbor),
                    sender.router_id,
                    &key,
                    &p,
                    accepted,
                )
            }
            Offer::Unknown(u) => {
                super::session::receive_unknown(receiver, rn, &key, u, link.import_denied)
            }
            Offer::None => Offer::None,
        }
    }

    /// The effect of the summary-only aggregates of the sender of `w`:
    /// `Some(true)` holds the route back, `None` is not known.
    pub fn suppressed<T: std::borrow::Borrow<BestPath>>(
        &self,
        w: usize,
        get: &dyn Fn(usize) -> Option<T>,
    ) -> Option<Option<bool>> {
        let mut unknown = false;
        for &s in &self.suppressors[w] {
            match get(s)?.borrow() {
                BestPath::Path(_) => return Some(Some(true)),
                BestPath::Unknown(_) => unknown = true,
                BestPath::None => {}
            }
        }
        Some(if unknown { None } else { Some(false) })
    }

    pub fn aggregate(&self, v: usize, contributors: &[BestPath]) -> Offer {
        let (p, k) = self.at(v);
        match p.aggregates.iter().find(|a| a.key == k) {
            Some(a) => aggregate_offer(p, a, contributors),
            None => Offer::None,
        }
    }

    /// The candidates of `v` for the best paths that `get` gives. `None`
    /// when `get` gives none for a variable that they read.
    pub fn candidates(
        &self,
        v: usize,
        get: &dyn Fn(usize) -> Option<BestPath>,
    ) -> Option<Vec<Cand>> {
        self.candidates_with(v, get, &|_| false)
    }

    /// The candidates of `v` with no leak or link for which `skip` is true.
    /// `get` is not called for the source variable of a skipped leak or
    /// link.
    pub fn candidates_with<T: std::borrow::Borrow<BestPath>>(
        &self,
        v: usize,
        get: &dyn Fn(usize) -> Option<T>,
        skip: &dyn Fn(Source) -> bool,
    ) -> Option<Vec<Cand>> {
        let mut out = Vec::new();
        let mut push = |source: Source, offer: Offer| match offer {
            Offer::None => {}
            Offer::Path(p) => out.push(Cand {
                source,
                offer: Ok(p),
            }),
            Offer::Unknown(u) => out.push(Cand {
                source,
                offer: Err(u),
            }),
        };
        if let Some(n) = &self.network[v] {
            push(Source::Network, n.clone());
        }
        if self.has_aggregate[v] {
            let cs: Option<Vec<BestPath>> = self.contributors[v]
                .iter()
                .map(|&c| Some(get(c)?.borrow().clone()))
                .collect();
            push(Source::Aggregate, self.aggregate(v, &cs?));
        }
        for (ri, offer) in &self.redistributed[v] {
            push(Source::Redistribute(*ri), offer.clone());
        }
        for (si, offer) in &self.seeds[v] {
            push(Source::Seed(*si), offer.clone());
        }
        for (pos, &(li, w)) in self.inleaks[v].iter().enumerate() {
            if skip(Source::Leak(pos)) {
                continue;
            }
            let best = get(w)?;
            push(Source::Leak(pos), self.leak(li, w, best.borrow()));
        }
        for &(l, w) in &self.inlinks[v] {
            if skip(Source::Link(l)) {
                continue;
            }
            let best = get(w)?;
            let offer = match self.suppressed(w, get)? {
                Some(true) => Offer::None,
                Some(false) => self.transfer(l, w, best.borrow()),
                None => match self.transfer(l, w, best.borrow()) {
                    Offer::None => Offer::None,
                    _ => Offer::Unknown(Unknown::new(
                        Reason::SelectionNotKnown,
                        "summary-only aggregate".to_string(),
                    )),
                },
            };
            push(Source::Link(l), offer);
        }
        Some(out)
    }

    /// The selection of `v` from `cands`, with a tie that the collected
    /// selection of `v` decides as [`Group::observe`] gives it.
    pub fn choose(&self, v: usize, cands: &[Cand]) -> Choice {
        match self.choose_unobserved(v, cands) {
            Choice::Tie(t) => match self.observe(v, t) {
                Choice::Tie(t) => self.same_effect(v, t),
                c => c,
            },
            c => c,
        }
    }

    /// The first tied path of `tied` when the tied paths have the same
    /// effect ([`Group::same_effect_paths`]) and their multipath paths are
    /// equal with no peer address, no peer router ID and no spans. Else the
    /// tie.
    pub fn same_effect(&self, v: usize, tied: Vec<(Source, Selection)>) -> Choice {
        fn paths(s: &Selection) -> Vec<BgpPath> {
            let mut ps: Vec<BgpPath> = s.multipath().map(no_peer_id).collect();
            ps.sort();
            ps
        }
        let first = &tied[0].1;
        let first_paths = paths(first);
        let same = tied[1..].iter().all(|(_, s)| {
            paths(s) == first_paths && self.same_effect_paths(v, &first.best, &s.best)
        });
        if same {
            let (src, sel) = tied.into_iter().next().expect("a tie has 2 paths");
            Choice::Best(src, Box::new(sel))
        } else {
            Choice::Tie(tied)
        }
    }

    /// True if the eBGP paths `a` and `b` of `v` differ at most in the peer
    /// address, the peer router ID and the spans, and give the same offer on
    /// each link and each leak out of `v` with no peer address, no peer
    /// router ID and no spans.
    /// A variable inside an aggregate, a process of `v` or of the target of
    /// a leak with `compare_routerid`, and a path of another session kind
    /// give false.
    pub fn same_effect_paths(&self, v: usize, a: &BgpPath, b: &BgpPath) -> bool {
        let ebgp = |p: &BgpPath| p.peer.kind == SessionKind::Ebgp;
        let compares_ids = |i: usize| self.net.procs[i].options.compare_routerid;
        if self.aggregated[v]
            || !ebgp(a)
            || !ebgp(b)
            || compares_ids(self.vars[v].0)
            || self.outleaks[v]
                .iter()
                .any(|&(_, u)| compares_ids(self.vars[u].0))
            || no_peer_id(a) != no_peer_id(b)
        {
            return false;
        }
        let (x, y) = (BestPath::Path(a.clone()), BestPath::Path(b.clone()));
        // A receiver can reject an update that the other path never
        // advertises. Compare before import, which sees the same inputs
        // for equal advertisements on this link.
        self.outlinks[v].iter().all(|&l| {
            offer_no_peer_id(self.sent(l, v, &x)) == offer_no_peer_id(self.sent(l, v, &y))
        }) && self.outleaks[v].iter().all(|&(li, _)| {
            offer_no_peer_id(self.leak(li, v, &x)) == offer_no_peer_id(self.leak(li, v, &y))
        })
    }

    /// The tied path of `tied` that the collected selection of `v` marks,
    /// when it marks exactly 1 tied path, else the tie. A marked tied path
    /// sets `observed_used`.
    pub fn observe(&self, v: usize, tied: Vec<(Source, Selection)>) -> Choice {
        if let Some(o) = self.net.observed.get(&self.vars[v]) {
            let mut hit = tied.iter().filter(|(_, s)| o.marks(&s.best));
            if let (Some((src, sel)), None) = (hit.next(), hit.next()) {
                self.observed_used.set(true);
                self.observed_ties[v].set(true);
                return Choice::Best(*src, Box::new(sel.clone()));
            }
        }
        Choice::Tie(tied)
    }

    /// Can another session produce the same observed hop? Reject a
    /// competing source only when the link cannot send an update or
    /// its next hop must be another address.
    fn could_use_hop(&self, l: usize, w: usize, key: &RouteKey, hop: IpAddr) -> bool {
        use super::{NextHopSelf, PeerSubnet};
        let link = &self.net.links[l];
        let sender = self.net.procs[link.from];
        let receiver = self.net.procs[link.to];
        let sn = &sender.neighbors[&link.from_neighbor];
        let rn = &receiver.neighbors[&link.to_neighbor];
        if sn.shutdown
            || rn.shutdown
            || link.export_denied
            || link.import_denied
            || matches!(families_carry(sender, sn, key), Ok(false))
            || matches!(families_carry(receiver, rn, key), Ok(false))
            || self.only_from(w, link.from_neighbor)
        {
            return false;
        }
        if link.to_neighbor == hop
            || key.family.is_evpn()
            || sn.export_policy.is_some()
            || rn.import_policy.is_some()
        {
            return true;
        }
        match sender.session_kind(sn) {
            SessionKind::Ebgp => {
                sn.next_hop_unchanged
                    || (sn.next_hop_self == NextHopSelf::Off
                        && sn.third_party_next_hop != Some(false)
                        && match sn.subnet {
                            PeerSubnet::Connected(s) => s.contains(hop),
                            PeerSubnet::Unconnected => false,
                            PeerSubnet::NotKnown => true,
                        })
            }
            _ => sn.next_hop_self != NextHopSelf::All,
        }
    }

    /// True if the collected selection of `key` at the receiver marks
    /// the path `sent` over link `l`. A true result sets
    /// `observed_used`.
    fn observed_from(&self, l: usize, key: &RouteKey, sent: &BgpPath) -> bool {
        let link = &self.net.links[l];
        let proc = link.to;
        let peer = link.to_neighbor;
        let marked = self.net.observed.get(&(proc, *key)).is_some_and(|o| {
            // A best marker and an installed hop, when both exist,
            // must agree. A third-party hop alone cannot identify a peer.
            let hop_matches = sent
                .next_hop
                .is_some_and(|h| o.next_hops.len() == 1 && o.next_hops.contains(&h));
            if o.peers.is_empty() {
                hop_matches
                    && sent.next_hop == Some(peer)
                    && self.index.get(&(proc, *key)).is_some_and(|&v| {
                        // An installed next hop alone cannot distinguish
                        // this link from another offer with the same hop.
                        let distinct = |offer: &Offer| match offer {
                            Offer::Path(p) => p.next_hop != sent.next_hop,
                            Offer::Unknown(_) => false,
                            Offer::None => true,
                        };
                        self.network[v].as_ref().is_none_or(distinct)
                            && self.seeds[v].iter().all(|(_, o)| distinct(o))
                            && self.redistributed[v].iter().all(|(_, o)| distinct(o))
                            && self.inleaks[v].is_empty()
                            && self.inlinks[v].iter().all(|&(other, w)| {
                                other == l || !self.could_use_hop(other, w, key, peer)
                            })
                    })
            } else {
                o.peers.len() == 1
                    && o.peers.contains(&peer)
                    && (o.next_hops.is_empty() || hop_matches)
            }
        });
        if marked {
            self.observed_used.set(true);
        }
        marked
    }

    /// True if the collected selection of `v` marks exactly 1 of the paths
    /// `a` and `b`. A true result sets `observed_used`.
    pub fn observed_between(&self, v: usize, a: &BgpPath, b: &BgpPath) -> bool {
        let between = self
            .net
            .observed
            .get(&self.vars[v])
            .is_some_and(|o| o.marks(a) != o.marks(b));
        if between {
            self.observed_used.set(true);
            self.observed_ties[v].set(true);
        }
        between
    }

    fn accepted_best(&self, cands: &[Cand], paths: &[BgpPath]) -> Option<usize> {
        let mut best = None;
        for (i, (c, path)) in cands.iter().zip(paths).enumerate() {
            let Source::Seed(si) = c.source else {
                return None;
            };
            let seed = self.net.seeds[si];
            let (width, selected) = seed.path.accepted_ecmp?;
            let fields = path.scalars();
            if seed.received
                || width as usize != paths.len()
                || path.peer.kind != SessionKind::Ebgp
                || path.igp_cost != 0
                || !path.as_path_known
                || !fields.weight.resolved()
                || !fields.med.resolved()
                || !fields.origin.resolved()
                || path.local_pref != paths[0].local_pref
                || path.communities_known != paths[0].communities_known
                || (selected && best.replace(i).is_some())
            {
                return None;
            }
        }
        best
    }

    /// Decide before the final collected tie-break. A unique mark still
    /// matters when only some tied candidates have known communities.
    pub fn choose_unobserved(&self, v: usize, cands: &[Cand]) -> Choice {
        if cands.is_empty() {
            return Choice::None;
        }
        if let Some(u) = cands.iter().find_map(|c| c.offer.as_ref().err()) {
            return Choice::Unknown(u.clone());
        }
        let (p, key) = self.at(v);
        let options = p.options.of_family(key.family);
        let paths: Vec<BgpPath> = cands
            .iter()
            .filter_map(|c| c.offer.as_ref().ok().cloned())
            .collect();
        let profile = p.profile();
        let sel = |base: usize, mp: &[usize]| Selection {
            best: Arc::new(paths[base].clone()),
            capacity_unknown: mp.len() > 1
                && profile
                    .and_then(|pr| pr.maximum_paths(paths[base].peer.kind, &options))
                    .is_none(),
            others: mp
                .iter()
                .filter(|&&j| j != base)
                .map(|&j| Arc::new(paths[j].clone()))
                .collect(),
        };
        let tie = |tied: &[usize], profile: &BgpProfile| {
            let mut out = Vec::new();
            for &t in tied {
                match multipath_for(&paths, t, &options, profile) {
                    Ok(mp) => out.push((cands[t].source, sel(t, &mp))),
                    Err(u) => return Choice::Unknown(u),
                }
            }
            Choice::Tie(out)
        };
        // A complete accepted ECMP set establishes equal rank through IGP
        // cost and the current best peer, even if the summary omits standard
        // communities or local preference. Keep those fields unread.
        if paths.len() > 1
            && paths.iter().any(|p| !p.ranking_known())
            && let Some(profile) = profile
            && matches!(
                profile.platform,
                crate::Platform::FrrTraditional | crate::Platform::FrrDatacenter
            )
            && let Some(best) = self.accepted_best(cands, &paths)
            && let Some(mp) = super::decision::accepted_multipath(&paths, best, &options, &profile)
        {
            return Choice::Best(cands[best].source, Box::new(sel(best, &mp)));
        }
        let decision = decide(&paths, &options, profile.as_ref());
        if matches!(decision, Decision::Best { .. } | Decision::Tie { .. }) {
            match order_winners(&paths, &options, profile.as_ref()) {
                Err(u) => return Choice::Unknown(u),
                Ok(Some(winners)) if winners.len() > 1 => {
                    let profile = profile.expect("order winners have a profile");
                    return tie(&winners, &profile);
                }
                Ok(Some(winners)) if winners.len() == 1 => {
                    let profile = profile.expect("order winners have a profile");
                    let best = winners[0];
                    return match multipath_for(&paths, best, &options, &profile) {
                        Ok(mp) => Choice::Best(cands[best].source, Box::new(sel(best, &mp))),
                        Err(u) => Choice::Unknown(u),
                    };
                }
                Ok(_) => {}
            }
        }
        match decision {
            Decision::NoCandidate => Choice::None,
            Decision::Best {
                best, multipath, ..
            } => Choice::Best(cands[best].source, Box::new(sel(best, &multipath))),
            Decision::Tie { tied, .. } => {
                // After ranking, an isolated speaker can enumerate the
                // age tie without reading either peer's communities.
                if (!self.outlinks[v].is_empty()
                    || !self.outleaks[v].is_empty()
                    || !self.suppressors[v].is_empty())
                    && tied.iter().any(|&i| !paths[i].communities_known)
                {
                    let observed = self.net.observed.get(&self.vars[v]);
                    let mut marked = tied
                        .iter()
                        .map(|&i| &paths[i])
                        .filter(|p| observed.is_some_and(|o| o.marks(p)));
                    if !matches!((marked.next(), marked.next()), (Some(p), None) if p.communities_known)
                    {
                        return Choice::Unknown(super::decision::missing_attributes(
                            tied.iter()
                                .map(|&i| &paths[i])
                                .filter(|p| !p.communities_known),
                        ));
                    }
                }
                let profile = profile.expect("a tie has a profile");
                tie(&tied, &profile)
            }
            Decision::Unknown(u) => Choice::Unknown(u),
        }
    }

    /// The selection of `v` for the best paths of `state`.
    pub fn choice(&self, v: usize, state: &[BestPath]) -> Choice {
        self.choice_with_offers(v, state, |_| {})
    }

    /// Preserve the offers of an unresolved decision at replay without
    /// evaluating its policy, transfer or next-hop resolution again.
    pub fn choice_with_offers(
        &self,
        v: usize,
        state: &[BestPath],
        unresolved: impl FnOnce(&[Cand]),
    ) -> Choice {
        rsim_core::work::tick();
        let get = |w: usize| Some(state[w].clone());
        let cands = self
            .candidates(v, &get)
            .expect("a full state gives each variable");
        let choice = self.choose(v, &cands);
        if matches!(choice, Choice::Unknown(_)) {
            unresolved(&cands);
        }
        choice
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::bgp::AdminValue;
    use crate::bgp::process::Neighbor;
    use crate::bgp::session::SessionEnd;
    use crate::platform::Platform;

    struct AlwaysResolved;

    impl IgpView for AlwaysResolved {
        fn resolve(&self, _: &str, _: &str, _: IpAddr) -> Resolution {
            Resolution::Resolved { cost: 1 }
        }

        fn network_route(&self, _: &str, _: &str, _: Prefix) -> NetworkRoute {
            NetworkRoute::Present { metric: Some(0) }
        }
    }

    #[test]
    fn evpn_import_unknown_respects_vrf_leak_export_route_targets() {
        let rt_x: AdminValue = "65100:10".parse().unwrap();
        let rt_y: AdminValue = "65100:20".parse().unwrap();
        let rd_c = RouteDistinguisher("10.0.0.2:100".parse().unwrap());
        let rd_d = RouteDistinguisher("10.0.0.2:200".parse().unwrap());

        let vrf_a = {
            let mut p = BgpProcess::new(
                "r1",
                "A",
                Some(Platform::Nxos),
                Asn(65100),
                Ipv4Addr::new(10, 0, 0, 1),
            );
            p.targets.export = BTreeSet::from([rt_x]);
            p
        };
        let vrf_b = {
            let mut p = BgpProcess::new(
                "r1",
                "B",
                Some(Platform::Nxos),
                Asn(65100),
                Ipv4Addr::new(10, 0, 0, 1),
            );
            p.targets.import = BTreeSet::from([rt_x]);
            p.neighbors.insert(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
                Neighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), Asn(65100)),
            );
            p.networks.push(crate::bgp::process::Network {
                key: RouteKey::unicast("198.51.100.0/24".parse().unwrap()),
                policy: None,
                spans: Vec::new(),
            });
            p
        };
        let r2_default = BgpProcess::new(
            "r2",
            DEFAULT_VRF,
            Some(Platform::Nxos),
            Asn(65100),
            Ipv4Addr::new(10, 0, 0, 2),
        );
        let vrf_c = {
            let mut p = BgpProcess::new(
                "r2",
                "C",
                Some(Platform::Nxos),
                Asn(65100),
                Ipv4Addr::new(10, 0, 0, 2),
            );
            p.targets.rd = Some(rd_c);
            p.targets.advertise_evpn = true;
            p.targets.evpn_export = BTreeSet::from([rt_y]);
            p.targets.evpn_next_hop = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
            p.neighbors.insert(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                Neighbor::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), Asn(65100)),
            );
            p
        };
        let vrf_d = {
            let mut p = BgpProcess::new(
                "r2",
                "D",
                Some(Platform::Nxos),
                Asn(65100),
                Ipv4Addr::new(10, 0, 0, 2),
            );
            p.targets.rd = Some(rd_d);
            p.targets.evpn_import = BTreeSet::from([rt_x]);
            p.targets.evpn_next_hop = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
            p
        };

        let input = BgpInput {
            processes: vec![vrf_a, vrf_b, r2_default, vrf_c, vrf_d],
            sessions: vec![Session {
                a: SessionEnd {
                    device: "r1".to_string(),
                    vrf: "B".to_string(),
                    neighbor: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
                },
                b: SessionEnd {
                    device: "r2".to_string(),
                    vrf: "C".to_string(),
                    neighbor: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                },
            }],
            ..BgpInput::default()
        };
        let igp = AlwaysResolved;
        let net = Net::new(&input, &igp).unwrap();
        let prefix: Prefix = "198.51.100.0/24".parse().unwrap();
        let evpn_key = RouteKey::evpn_ip_prefix(rd_c, prefix);
        let unicast_key = RouteKey::unicast(prefix);
        let keys = BTreeSet::from([evpn_key, unicast_key]);
        let g = Group::new(&net, &keys);

        let d_proc = net
            .procs
            .iter()
            .position(|p| p.device == "r2" && p.vrf == "D")
            .unwrap();
        let v_d = g.index[&(d_proc, unicast_key)];
        let (li, w) = g.inleaks[v_d]
            .iter()
            .copied()
            .find(|&(li, _)| net.leaks[li].kind == LeakKind::EvpnImport)
            .unwrap();
        let u = Unknown::new(Reason::NextHopNotResolved, "test");
        assert!(matches!(
            g.leak(li, w, &BestPath::Unknown(u.clone())),
            Offer::Unknown(ref reason) if reason==&u
        ));
        // A supplies the only network. B imports it and sends to C
        // over the unicast family. Only extended communities carry X
        // to the EVPN speaker and on to D.
        let mut live = input.clone();
        live.processes[1].networks.clear();
        // Inject an external path with no MED. NX-OS export of a
        // locally originated leaked MED is a separate open question.
        let address: IpAddr = "198.51.100.254".parse().unwrap();
        let asn = Asn(65102);
        let mut neighbor = Neighbor::new(address, asn);
        neighbor.activated.insert(Family::Ipv4Unicast);
        live.processes[0].neighbors.insert(address, neighbor);
        let peer = Peer {
            address: Some(address),
            router_id: Some("10.0.0.3".parse().unwrap()),
            asn,
            kind: SessionKind::Ebgp,
        };
        live.seeds.push(Seed {
            device: "r1".into(),
            vrf: "A".into(),
            neighbor: address,
            key: unicast_key,
            path: BgpPath::new(peer, Some(address), AsPath::sequence(&[65102])),
            received: false,
        });
        // Use eBGP here since the NX-OS iBGP leak rule is unresolved.
        for p in &mut live.processes[2..] {
            p.asn = Asn(65101);
        }
        let sender = live.processes[1].neighbors.values_mut().next().unwrap();
        sender.remote_as = Asn(65101);
        sender.subnet = crate::bgp::PeerSubnet::Unconnected;
        for idx in [1, 3] {
            for n in live.processes[idx].neighbors.values_mut() {
                n.activated.insert(Family::Ipv4Unicast);
            }
        }
        live.processes[4].targets.evpn_next_hop = Some("10.0.0.4".parse().unwrap());
        for send in [true, false, true] {
            live.processes[1]
                .neighbors
                .values_mut()
                .next()
                .unwrap()
                .send_community_extended = send;
            let r = crate::bgp::compute(&live, &igp).unwrap();
            for (device, vrf) in [("r1", "A"), ("r1", "B"), ("r2", "C")] {
                assert!(
                    matches!(
                        r.routes.route(device, vrf, &unicast_key).as_deref(),
                        Some(crate::bgp::RouteState::Selected(_))
                    ),
                    "{send} {device} {vrf} {:?}",
                    r.routes
                );
            }
            let item = r.routes.route("r2", "D", &unicast_key);
            if send {
                assert!(
                    matches!(item.as_deref(),Some(crate::bgp::RouteState::Selected(s)) if s.best.route_targets().any(|t|t==rt_x)),
                    "{item:?}"
                );
            } else {
                assert!(item.is_none(), "{item:?}");
            }
        }
    }
}
