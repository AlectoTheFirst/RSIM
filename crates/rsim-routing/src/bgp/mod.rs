//! BGP: the paths, the processes, the route policies, the vendor profiles,
//! the decision function, the propagation over the sessions and the
//! convergence detection.
//!
//! The communities and the route targets are ordered sets. The policies and
//! the lists are held by name in `BTreeMap`s.

pub mod converge;
pub mod decision;
pub mod leak;
pub mod lists;
pub mod pattern;
pub mod policy;
pub mod process;
pub mod profile;
pub mod propagate;
pub mod redistribute;
pub mod session;
pub mod stage;

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::ops::{Deref, DerefMut};
use std::str::FromStr;
use std::sync::Arc;

use rsim_core::{Prefix, SourceSpan};

pub use converge::{
    BaseBgp, BgpResult, ComputeOptions, Convergence, ConvergenceKind, CycleWitness, Event,
    GroupResult, Installation, Method, Note, Outcome, OverlayCandidate, PartResult, RemoteMac,
    RoundBudget, RouteAt, RouteIndexError, RoutePosition, RouteState, Routes, WheelSpoke, compute,
    compute_on, compute_with, install_candidates, installation, overlay_candidates, remote_macs,
};
pub use decision::{
    Decision, DecisionStage, DecisionStep, ORDER_WINNERS_LIMIT, decide, med_group, order_winners,
};
pub use leak::{evpn_export, evpn_import, vrf_leak};
pub use lists::{
    AsPathLine, AsPathList, AsPathTerm, Cmp, CommunityLine, CommunityList, CommunityTerm, Half,
    PrefixList, PrefixListEntry,
};
pub use pattern::Pattern;
pub use policy::{
    Clause, Continue, Direction, Guard, MatchTerm, MedSet, NextHopMatch, NextHopSet, PolicyBody,
    PolicyContext, PolicyResult, PolicyStage, RoutePolicy, RouteTypeMatch, SetAction, Statement,
    evaluate, neighbor_policy,
};
pub use process::{
    Aggregate, BgpOptions, BgpProcess, FamilyRouteTargets, LocalAs, MacIp, MaximumPaths, Neighbor,
    Network, NextHopSelf, OspfRouteType, PeerSubnet, PolicySet, RedistSource, Redistribution,
    RemovePrivateAs, VrfTargets,
};
pub use profile::{
    BgpProfile, ConfedMed, DECISION_ORDER, EbgpMed, GshutNeighbor, GshutReceive, GshutSend,
    GshutSendPreference, MatchReads, NetworkMed, PrivateRule, RedistributeDefaults, ReflectedSets,
    RemovePrivate, ThirdPartyNextHop, UndefinedPolicy,
};
pub use propagate::{
    BestPath, BgpInput, IgpView, InputError, Multipath, NetworkRoute, Observed, OriginateInput,
    OriginateStage, Resolution, Seed, Selection, aggregate_as_path, aggregate_offer, network_offer,
};
pub use redistribute::{IgpRoute, IgpSource, RedistributeStage, redistribute_offer};
pub use session::{
    Offer, Session, SessionEnd, SessionStage, as_path_dependencies, export, keeps_as_path, receive,
};
pub use stage::{ObjectRef, RoutingStage};

/// The name of the default VRF of a device. The EVPN IP prefix routes are
/// routes of its process.
pub const DEFAULT_VRF: &str = "default";

/// The VRF where the next hop of a path from a VRF leak or an EVPN import
/// resolves.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Leaked {
    pub vrf: String,
    /// True for an EVPN IP prefix route imported into the VRF. Its next
    /// hop is a tunnel end.
    pub evpn: bool,
}

/// An AS number in the asplain form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Asn(pub u32);

impl Asn {
    /// True for the private ranges of RFC 6996: 64512 to 65534 and
    /// 4200000000 to 4294967294.
    pub fn is_private(self) -> bool {
        (64_512..=65_534).contains(&self.0) || (4_200_000_000..=4_294_967_294).contains(&self.0)
    }
}

impl fmt::Display for Asn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// The text is not an AS number in the asplain or the asdot form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseAsnError(pub String);

impl fmt::Display for ParseAsnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "not an AS number: {}", self.0)
    }
}

impl std::error::Error for ParseAsnError {}

impl FromStr for Asn {
    type Err = ParseAsnError;

    /// Reads the asplain form `65546` and the asdot form `1.10` of RFC 5396.
    /// Each half of the asdot form is at most 65535.
    fn from_str(s: &str) -> Result<Asn, ParseAsnError> {
        let err = || ParseAsnError(s.to_string());
        let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
        match s.split_once('.') {
            None if digits(s) => s.parse::<u32>().map(Asn).map_err(|_| err()),
            Some((high, low)) if digits(high) && digits(low) => {
                let high: u32 = high.parse().map_err(|_| err())?;
                let low: u32 = low.parse().map_err(|_| err())?;
                if high > 0xFFFF || low > 0xFFFF {
                    return Err(err());
                }
                Ok(Asn((high << 16) | low))
            }
            _ => Err(err()),
        }
    }
}

/// An address family of a route.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Family {
    Ipv4Unicast,
    Ipv6Unicast,
    /// The EVPN IP prefix route, route type 5 of RFC 9136.
    EvpnIpPrefix,
    /// The EVPN MAC/IP advertisement route with an IP address, route type 2
    /// of RFC 7432. The prefix of its key is the host route of the IP
    /// address.
    EvpnMacIp,
}

impl Family {
    /// True for an EVPN route type.
    pub fn is_evpn(self) -> bool {
        matches!(self, Family::EvpnIpPrefix | Family::EvpnMacIp)
    }

    /// The family that a neighbour activates for the routes of the family.
    /// `EvpnIpPrefix` stands for `l2vpn evpn`, which carries each EVPN
    /// route type.
    pub fn session(self) -> Family {
        if self.is_evpn() {
            Family::EvpnIpPrefix
        } else {
            self
        }
    }
}

/// The administrator and assigned number of a route distinguisher or a
/// route target (RFC 4364 4.2, RFC 4360 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AdminValue {
    /// Type 0: a 2-byte AS number and a 4-byte number.
    As2 { asn: u16, value: u32 },
    /// Type 1: an IPv4 address and a 2-byte number.
    Ipv4 { addr: Ipv4Addr, value: u16 },
    /// Type 2: a 4-byte AS number and a 2-byte number.
    As4 { asn: u32, value: u16 },
}

impl fmt::Display for AdminValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdminValue::As2 { asn, value } => write!(f, "{asn}:{value}"),
            AdminValue::Ipv4 { addr, value } => write!(f, "{addr}:{value}"),
            AdminValue::As4 { asn, value } => write!(f, "{asn}:{value}"),
        }
    }
}

impl FromStr for AdminValue {
    type Err = ParseAsnError;

    /// Reads `a:n`. An IPv4 address gives type 1, an AS number up to 65535
    /// gives type 0, and a larger AS number or an asdot AS number gives
    /// type 2.
    fn from_str(s: &str) -> Result<AdminValue, ParseAsnError> {
        let err = || ParseAsnError(s.to_string());
        let (admin, value) = s.rsplit_once(':').ok_or_else(err)?;
        if let Ok(addr) = admin.parse::<Ipv4Addr>() {
            let value = value.parse().map_err(|_| err())?;
            return Ok(AdminValue::Ipv4 { addr, value });
        }
        let asn: Asn = admin.parse().map_err(|_| err())?;
        if asn.0 <= 0xFFFF && !admin.contains('.') {
            let value = value.parse().map_err(|_| err())?;
            Ok(AdminValue::As2 {
                asn: asn.0 as u16,
                value,
            })
        } else {
            let value = value.parse().map_err(|_| err())?;
            Ok(AdminValue::As4 { asn: asn.0, value })
        }
    }
}

/// A route distinguisher.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouteDistinguisher(pub AdminValue);

/// The key of a route: the family, the route distinguisher of an EVPN
/// route and the prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RouteKey {
    pub family: Family,
    pub rd: Option<RouteDistinguisher>,
    pub prefix: Prefix,
    /// Ethernet tag and MAC for a Type-2 route (RFC 7432 section 7.2).
    pub binding: Option<(u32, [u8; 6])>,
}

impl RouteKey {
    /// The unicast key of a prefix, IPv4 or IPv6 by the prefix.
    pub fn unicast(prefix: Prefix) -> RouteKey {
        let family = if prefix.is_ipv4() {
            Family::Ipv4Unicast
        } else {
            Family::Ipv6Unicast
        };
        RouteKey {
            family,
            rd: None,
            prefix,
            binding: None,
        }
    }

    /// The key of an EVPN IP prefix route.
    pub fn evpn_ip_prefix(rd: RouteDistinguisher, prefix: Prefix) -> RouteKey {
        RouteKey {
            family: Family::EvpnIpPrefix,
            rd: Some(rd),
            prefix,
            binding: None,
        }
    }

    /// An EVPN MAC/IP lookup by route distinguisher and host prefix.
    /// A solver input also needs the Ethernet tag and MAC in `binding`.
    /// [`MacIp::nlri`] supplies these for a local advertisement.
    pub fn evpn_mac_ip(rd: RouteDistinguisher, prefix: Prefix) -> RouteKey {
        RouteKey {
            family: Family::EvpnMacIp,
            rd: Some(rd),
            prefix,
            binding: None,
        }
    }
}

/// A standard community of RFC 1997, as the 32-bit value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Community(pub u32);

impl Community {
    pub const INTERNET: Community = Community(0);
    /// RFC 8326 well-known GRACEFUL_SHUTDOWN community (`65535:0`).
    pub const GRACEFUL_SHUTDOWN: Community = Community(0xFFFF_0000);
    pub const NO_EXPORT: Community = Community(0xFFFF_FF01);
    pub const NO_ADVERTISE: Community = Community(0xFFFF_FF02);
    pub const NO_EXPORT_SUBCONFED: Community = Community(0xFFFF_FF03);

    pub fn new(high: u16, low: u16) -> Community {
        Community((u32::from(high) << 16) | u32::from(low))
    }
}

impl fmt::Display for Community {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.0 >> 16, self.0 & 0xFFFF)
    }
}

impl FromStr for Community {
    type Err = ParseAsnError;

    /// Reads `high:low`, a 32-bit number, or the names `internet` (0:0),
    /// `no-export`, `no-advertise`, `local-as` and `no-export-subconfed`.
    fn from_str(s: &str) -> Result<Community, ParseAsnError> {
        let err = || ParseAsnError(s.to_string());
        match s.to_ascii_lowercase().as_str() {
            "internet" => return Ok(Community::INTERNET),
            "gshut" | "graceful-shutdown" => return Ok(Community::GRACEFUL_SHUTDOWN),
            "no-export" => return Ok(Community::NO_EXPORT),
            "no-advertise" => return Ok(Community::NO_ADVERTISE),
            "local-as" | "no-export-subconfed" => return Ok(Community::NO_EXPORT_SUBCONFED),
            _ => {}
        }
        match s.split_once(':') {
            Some((high, low)) => Ok(Community::new(
                high.parse().map_err(|_| err())?,
                low.parse().map_err(|_| err())?,
            )),
            None => s.parse().map(Community).map_err(|_| err()),
        }
    }
}

/// An extended community of RFC 4360.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExtCommunity {
    RouteTarget(AdminValue),
    /// Another extended community as its 8 bytes.
    Other(u64),
}

impl ExtCommunity {
    /// The EVPN Router's MAC extended community of RFC 9135 section 8.1:
    /// the type 0x06, the sub-type 0x03 and the MAC in the last 6 bytes.
    pub fn router_mac(mac: [u8; 6]) -> ExtCommunity {
        let mut b = [0u8; 8];
        b[0] = 0x06;
        b[1] = 0x03;
        b[2..].copy_from_slice(&mac);
        ExtCommunity::Other(u64::from_be_bytes(b))
    }

    /// The MAC of an EVPN Router's MAC extended community.
    pub fn router_mac_of(self) -> Option<[u8; 6]> {
        let ExtCommunity::Other(v) = self else {
            return None;
        };
        let b = v.to_be_bytes();
        if b[0] != 0x06 || b[1] != 0x03 {
            return None;
        }
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&b[2..]);
        Some(mac)
    }
}

/// A large community of RFC 8092.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LargeCommunity(pub u32, pub u32, pub u32);

/// The type of an AS path segment (RFC 4271 4.3, RFC 5065 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SegmentKind {
    Sequence,
    Set,
    ConfedSequence,
    ConfedSet,
}

/// One segment of an AS path.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AsSegment {
    pub kind: SegmentKind,
    pub asns: Vec<Asn>,
}

/// The neighbour AS of a path for the MED step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NeighbourAs {
    /// The path has no AS. The path comes from the local AS.
    Local,
    /// The path has only confederation segments, and the first is an
    /// AS_CONFED_SEQUENCE: its first AS, the member AS of the neighbour.
    Confed(Asn),
    /// The first AS of the first AS_SEQUENCE after the confederation
    /// segments.
    As(Asn),
    /// The first segment after the confederation segments is an AS_SET.
    /// The MED of such a path compares with no other path, as in FRR
    /// `aspath_cmp_left`.
    Set,
}

/// An AS path as its segments, the leftmost segment first.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AsPath {
    pub segments: Vec<AsSegment>,
}

impl AsPath {
    /// A path of one AS_SEQUENCE. An empty list gives the empty path.
    pub fn sequence(asns: &[u32]) -> AsPath {
        if asns.is_empty() {
            return AsPath::default();
        }
        AsPath {
            segments: vec![AsSegment {
                kind: SegmentKind::Sequence,
                asns: asns.iter().map(|&a| Asn(a)).collect(),
            }],
        }
    }

    /// The length for the decision (RFC 4271 9.1.2.2 a, RFC 5065 5.3): each
    /// AS of an AS_SEQUENCE counts 1, an AS_SET counts 1, and the
    /// confederation segments count 0.
    #[allow(
        clippy::len_without_is_empty,
        reason = "the decision length of a path, not a container size"
    )]
    pub fn len(&self) -> u32 {
        self.segments
            .iter()
            .map(|s| match s.kind {
                SegmentKind::Sequence => s.asns.len() as u32,
                SegmentKind::Set => u32::from(!s.asns.is_empty()),
                SegmentKind::ConfedSequence | SegmentKind::ConfedSet => 0,
            })
            .sum()
    }

    /// The neighbour AS for the MED step.
    pub fn neighbour_as(&self) -> NeighbourAs {
        let first = self.segments.iter().find(|s| {
            matches!(s.kind, SegmentKind::Sequence | SegmentKind::Set) && !s.asns.is_empty()
        });
        match first {
            None => match self.segments.iter().find(|s| !s.asns.is_empty()) {
                None => NeighbourAs::Local,
                Some(s) if s.kind == SegmentKind::ConfedSequence => NeighbourAs::Confed(s.asns[0]),
                Some(_) => NeighbourAs::Set,
            },
            Some(s) if s.kind == SegmentKind::Sequence => NeighbourAs::As(s.asns[0]),
            Some(_) => NeighbourAs::Set,
        }
    }

    /// Each AS of each segment, leftmost first.
    pub fn flat(&self) -> Vec<Asn> {
        self.segments
            .iter()
            .flat_map(|s| s.asns.iter().copied())
            .collect()
    }

    /// True if an AS of any segment is `asn`.
    pub fn contains(&self, asn: Asn) -> bool {
        self.segments.iter().any(|s| s.asns.contains(&asn))
    }

    /// True if an AS of a confederation segment is `asn`.
    pub fn contains_confed(&self, asn: Asn) -> bool {
        self.segments
            .iter()
            .filter(|s| matches!(s.kind, SegmentKind::ConfedSequence | SegmentKind::ConfedSet))
            .any(|s| s.asns.contains(&asn))
    }

    /// The path with the confederation segments removed.
    pub fn without_confed(&self) -> AsPath {
        AsPath {
            segments: self
                .segments
                .iter()
                .filter(|s| matches!(s.kind, SegmentKind::Sequence | SegmentKind::Set))
                .cloned()
                .collect(),
        }
    }

    /// Prepend the member AS, starting another confederation sequence
    /// when the current one is full (RFC 5065 section 4.1).
    pub fn prepend_confed(&self, asn: Asn) -> AsPath {
        self.prepend_at(0, SegmentKind::ConfedSequence, &[asn])
    }

    /// The path with `asns` before its regular segments, after any
    /// leading confederation segments (RFC 4271 section 5.1.2).
    pub fn prepend(&self, asns: &[Asn]) -> AsPath {
        let pos = self
            .segments
            .iter()
            .position(|s| !matches!(s.kind, SegmentKind::ConfedSequence | SegmentKind::ConfedSet))
            .unwrap_or(self.segments.len());
        self.prepend_at(pos, SegmentKind::Sequence, asns)
    }

    fn prepend_at(&self, pos: usize, kind: SegmentKind, mut asns: &[Asn]) -> AsPath {
        const LIMIT: usize = u8::MAX as usize;
        let mut out = self.clone();
        // Prepending one AS at a time would add the rightmost AS first.
        // Fill available space with that suffix, then insert whole segments
        // in one pass so earlier entries keep their order.
        if let Some(first) = out.segments.get_mut(pos)
            && first.kind == kind
            && first.asns.len() < LIMIT
            && !asns.is_empty()
        {
            let room = LIMIT - first.asns.len();
            let (remaining, suffix) = asns.split_at(asns.len().saturating_sub(room));
            first.asns.splice(0..0, suffix.iter().copied());
            asns = remaining;
        }
        if !asns.is_empty() {
            let segments = asns.rchunks(LIMIT).rev().map(|chunk| AsSegment {
                kind,
                asns: chunk.to_vec(),
            });
            out.segments.splice(pos..pos, segments);
        }
        out
    }
}

impl fmt::Display for AsPath {
    /// The text form that the AS-path patterns match: the segments joined
    /// by a space, an AS_SEQUENCE as `1 2`, an AS_SET as `{1,2}`, an
    /// AS_CONFED_SEQUENCE as `(1 2)` and an AS_CONFED_SET as `[1,2]`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, s) in self.segments.iter().enumerate() {
            if i > 0 {
                f.write_str(" ")?;
            }
            let (open, sep, close) = match s.kind {
                SegmentKind::Sequence => ("", " ", ""),
                SegmentKind::Set => ("{", ",", "}"),
                SegmentKind::ConfedSequence => ("(", " ", ")"),
                SegmentKind::ConfedSet => ("[", ",", "]"),
            };
            f.write_str(open)?;
            for (j, a) in s.asns.iter().enumerate() {
                if j > 0 {
                    f.write_str(sep)?;
                }
                write!(f, "{a}")?;
            }
            f.write_str(close)?;
        }
        Ok(())
    }
}

/// The ORIGIN attribute.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BgpOrigin {
    #[default]
    Igp,
    Egp,
    Incomplete,
}

/// The form of a local origination.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocalOrigin {
    Network,
    Redistribute,
    Aggregate,
}

/// The kind of the session that a path came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SessionKind {
    Ebgp,
    Ibgp,
    /// A session to a peer in another member AS of the confederation.
    ConfedEbgp,
    /// The device originates the path.
    Local(LocalOrigin),
}

impl SessionKind {
    /// True for an iBGP or a confederation eBGP session: the decision
    /// ranks both as internal.
    pub fn is_internal(self) -> bool {
        matches!(self, SessionKind::Ibgp | SessionKind::ConfedEbgp)
    }
}

/// The peer that a path came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Peer {
    /// The address of the peer. A local origination has none.
    pub address: Option<IpAddr>,
    /// `None` when the router ID is not known.
    pub router_id: Option<Ipv4Addr>,
    pub asn: Asn,
    pub kind: SessionKind,
}

/// The attributes of a path that the paths of many routes share: the AS
/// path, the origin, the MED, the local preference, the weight, the
/// communities, the ORIGINATOR_ID and the CLUSTER_LIST.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BgpAttr {
    /// Layer 2 VNI carried by the selected MAC/IP advertisement.
    pub mac_vni: Option<u32>,
    pub as_path: AsPath,
    pub origin: BgpOrigin,
    pub med: Option<u32>,
    /// `None` takes the default local preference of the process.
    pub local_pref: Option<u32>,
    pub weight: u32,
    pub communities: BTreeSet<Community>,
    pub ext_communities: BTreeSet<ExtCommunity>,
    pub large_communities: BTreeSet<LargeCommunity>,
    pub originator_id: Option<Ipv4Addr>,
    pub cluster_list: Vec<Ipv4Addr>,
}

/// Evidence for a field. For optional fields a known None means absence.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttributeEvidence {
    #[default]
    Known,
    Inferred,
    Unread,
    Contradicted,
    Unsupported,
}

impl AttributeEvidence {
    pub fn resolved(self) -> bool {
        matches!(self, Self::Known | Self::Inferred)
    }
}

/// Evidence for the scalar ranking attributes of one path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ScalarEvidence {
    pub origin: AttributeEvidence,
    pub med: AttributeEvidence,
    pub local_pref: AttributeEvidence,
    pub weight: AttributeEvidence,
}

impl ScalarEvidence {
    const UNREAD: Self = Self {
        origin: AttributeEvidence::Unread,
        med: AttributeEvidence::Unread,
        local_pref: AttributeEvidence::Unread,
        weight: AttributeEvidence::Unread,
    };

    pub fn resolved(self) -> bool {
        self.origin.resolved()
            && self.med.resolved()
            && self.local_pref.resolved()
            && self.weight.resolved()
    }
}

/// Completeness of the two community lists independent of standard
/// communities. An incomplete list can still contain proven members.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CommunityEvidence {
    pub extended: AttributeEvidence,
    pub large: AttributeEvidence,
}

impl CommunityEvidence {
    pub const UNREAD: Self = Self {
        extended: AttributeEvidence::Unread,
        large: AttributeEvidence::Unread,
    };
}

/// RFC 4456 attributes needed for loop checks and late tie-breaks.
/// A known empty value records absence on the wire.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReflectionEvidence {
    pub originator_id: AttributeEvidence,
    pub cluster_list: AttributeEvidence,
}

impl ReflectionEvidence {
    pub const UNREAD: Self = Self {
        originator_id: AttributeEvidence::Unread,
        cluster_list: AttributeEvidence::Unread,
    };

    pub fn resolved(self) -> bool {
        self.originator_id.resolved() && self.cluster_list.resolved()
    }
}

/// The loop checks belong to the receiving process at collection time.
/// A change of router or cluster ID invalidates that observation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct IbgpReceipt {
    end: SessionEnd,
    key: RouteKey,
    asn: Asn,
    router_id: Ipv4Addr,
    cluster_id: Ipv4Addr,
}

/// A peer table that confirms transmission of a single installed fallback.
/// This identifies a wire advertisement, not the contents of the sender's
/// community list.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ExportWitness {
    pub key: RouteKey,
    pub source: IpAddr,
    pub sender: SessionEnd,
    pub receiver: SessionEnd,
    pub receiver_as: Asn,
    pub wire_path: AsPath,
}

/// One path of a route with its attributes. The fields of [`BgpAttr`] are
/// reached through `Deref`, and a write of one of them copies the shared
/// attributes first. The order of 2 paths is the order of their fields as
/// they are listed, with the fields of [`BgpAttr`] in place of `attr`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BgpPath {
    pub next_hop: Option<IpAddr>,
    pub attr: Arc<BgpAttr>,
    pub peer: Peer,
    /// Conflicting IDs of this specific external session in a single read.
    peer_id_choices: Option<Arc<[Ipv4Addr]>>,
    /// The IGP cost to the next hop. 0 for a local origination and for a
    /// next hop on a connected subnet.
    pub igp_cost: u32,
    pub tag: Option<u32>,
    /// Local redistribution metadata, never a BGP wire attribute.
    pub(super) redistributed_distance: Option<u8>,
    /// A tag is local to this process. A missing redistribution tag can
    /// be unread even though tags are absent on the wire.
    pub tag_evidence: AttributeEvidence,
    tag_choices: Option<Arc<[u32]>>,
    /// False for a seed path whose attributes other than the prefix, the
    /// next hop and the peer are not collected.
    pub attributes_collected: bool,
    /// None uses the row-wide evidence until a field is replaced.
    scalar_evidence: Option<ScalarEvidence>,
    reflection_evidence: Option<ReflectionEvidence>,
    receipt: Option<Arc<IbgpReceipt>>,
    // Local to the accepted seed. Never infer attributes for export.
    accepted_ecmp: Option<(u32, bool)>,
    community_evidence: Option<CommunityEvidence>,
    /// False for a path whose AS path is not read. A match of the AS path,
    /// the AS path loop check of a receipt and a decision between 2 or more
    /// candidates are not known on such a path.
    pub as_path_known: bool,
    /// An incomplete aggregate can prove membership but not absence or
    /// ordering. An arbitrary unread input has no such proof.
    as_path_subset: bool,
    /// False when the standard community list could contain additional values.
    pub communities_known: bool,
    pub export_witness: Option<Arc<ExportWitness>>,
    /// The VRF of the next hop of a path from a VRF leak or an EVPN import.
    /// `None` for the VRF of the process.
    pub leaked: Option<Box<Leaked>>,
    pub spans: Vec<SourceSpan>,
}

impl Deref for BgpPath {
    type Target = BgpAttr;

    fn deref(&self) -> &BgpAttr {
        &self.attr
    }
}

impl DerefMut for BgpPath {
    fn deref_mut(&mut self) -> &mut BgpAttr {
        Arc::make_mut(&mut self.attr)
    }
}

impl BgpPath {
    pub fn set_peer_id_choices(&mut self, choices: BTreeSet<Ipv4Addr>) {
        self.peer.router_id = None;
        self.peer_id_choices = Some(choices.into_iter().collect());
    }

    /// Exhaustive possibilities for a disputed local redistribution tag.
    /// A tag write, a VRF leak or a wire transfer clears this state.
    pub fn tag_choices(&self) -> Option<&[u32]> {
        self.tag_choices.as_deref()
    }

    /// Record membership only after checking every accepted path against
    /// the complete installed gateway set in this VRF and prefix.
    pub fn record_accepted_ecmp(&mut self, width: u32, best: bool) {
        self.accepted_ecmp = Some((width, best));
    }

    /// Record a matching accepted row without converting the input to
    /// a post-policy seed. The two RFC 4456 attributes remain unread.
    pub fn record_ibgp_receipt(&mut self, receiver: &BgpProcess, key: RouteKey) {
        let (Some(router_id), Some(cluster_id), Some(neighbor)) =
            (receiver.router_id, receiver.cluster_id(), self.peer.address)
        else {
            return;
        };
        self.receipt = Some(Arc::new(IbgpReceipt {
            end: SessionEnd {
                device: receiver.device.clone(),
                vrf: receiver.vrf.clone(),
                neighbor,
            },
            key,
            asn: receiver.asn,
            router_id,
            cluster_id,
        }));
    }

    fn confirms_ibgp_receipt(
        &self,
        receiver: &BgpProcess,
        key: RouteKey,
        neighbor: IpAddr,
    ) -> bool {
        self.receipt.as_ref().is_some_and(|r| {
            r.key == key
                && r.end.device == receiver.device
                && r.end.vrf == receiver.vrf
                && r.end.neighbor == neighbor
                && self.peer.address == Some(neighbor)
                && self.peer.kind == SessionKind::Ibgp
                && self.peer.asn == receiver.asn
                && receiver.asn == r.asn
                && receiver.router_id == Some(r.router_id)
                && receiver.cluster_id() == Some(r.cluster_id)
        })
    }

    pub(super) fn has_as_membership_evidence(&self) -> bool {
        self.as_path_known || self.as_path_subset
    }

    pub(super) fn ranking_known(&self) -> bool {
        self.as_path_known
            && self.communities_known
            && self.scalars().resolved()
            && self.reflection().resolved()
    }

    pub fn community_evidence(&self) -> CommunityEvidence {
        self.community_evidence
            .unwrap_or_else(|| self.row_communities())
    }

    fn row_communities(&self) -> CommunityEvidence {
        if self.attributes_collected {
            CommunityEvidence::default()
        } else {
            CommunityEvidence::UNREAD
        }
    }

    pub fn set_community_evidence(&mut self, evidence: CommunityEvidence) {
        self.community_evidence = (evidence != self.row_communities()).then_some(evidence);
    }

    pub fn reflection(&self) -> ReflectionEvidence {
        self.reflection_evidence
            .unwrap_or_else(|| self.row_reflection())
    }

    fn row_reflection(&self) -> ReflectionEvidence {
        if !self.attributes_collected && self.peer.kind == SessionKind::Ibgp {
            ReflectionEvidence::UNREAD
        } else {
            ReflectionEvidence::default()
        }
    }

    pub fn set_reflection(&mut self, evidence: ReflectionEvidence) {
        self.reflection_evidence = (evidence != self.row_reflection()).then_some(evidence);
    }

    pub fn scalars(&self) -> ScalarEvidence {
        self.scalar_evidence.unwrap_or_else(|| self.row_scalars())
    }

    fn row_scalars(&self) -> ScalarEvidence {
        if self.attributes_collected {
            ScalarEvidence::default()
        } else {
            ScalarEvidence::UNREAD
        }
    }

    /// Avoid distinguishing identical paths by the order of writes.
    pub fn set_scalars(&mut self, evidence: ScalarEvidence) {
        self.scalar_evidence = (evidence != self.row_scalars()).then_some(evidence);
    }

    pub fn replace_med(&mut self, med: Option<u32>) {
        if self.med != med {
            self.med = med;
        }
        self.set_scalars(ScalarEvidence {
            med: AttributeEvidence::Known,
            ..self.scalars()
        });
    }

    pub fn replace_local_pref(&mut self, pref: Option<u32>) {
        if self.local_pref != pref {
            self.local_pref = pref;
        }
        self.set_scalars(ScalarEvidence {
            local_pref: AttributeEvidence::Known,
            ..self.scalars()
        });
    }

    pub fn replace_origin(&mut self, origin: BgpOrigin) {
        if self.origin != origin {
            self.origin = origin;
        }
        self.set_scalars(ScalarEvidence {
            origin: AttributeEvidence::Known,
            ..self.scalars()
        });
    }

    pub fn replace_weight(&mut self, weight: u32) {
        if self.weight != weight {
            self.weight = weight;
        }
        self.set_scalars(ScalarEvidence {
            weight: AttributeEvidence::Known,
            ..self.scalars()
        });
    }

    /// A path from `peer` with the origin IGP, no optional attribute and
    /// collected attributes.
    pub fn new(peer: Peer, next_hop: Option<IpAddr>, as_path: AsPath) -> BgpPath {
        BgpPath {
            next_hop,
            attr: Arc::new(BgpAttr {
                as_path,
                origin: BgpOrigin::Igp,
                ..BgpAttr::default()
            }),
            peer,
            peer_id_choices: None,
            igp_cost: 0,
            tag: None,
            redistributed_distance: None,
            tag_evidence: AttributeEvidence::Known,
            tag_choices: None,
            attributes_collected: true,
            scalar_evidence: None,
            reflection_evidence: None,
            receipt: None,
            accepted_ecmp: None,
            community_evidence: None,
            export_witness: None,
            as_path_known: true,
            as_path_subset: false,
            communities_known: true,
            leaked: None,
            spans: Vec::new(),
        }
    }

    /// The route targets of the extended communities.
    pub fn route_targets(&self) -> impl Iterator<Item = AdminValue> + '_ {
        self.ext_communities.iter().filter_map(|c| match c {
            ExtCommunity::RouteTarget(v) => Some(*v),
            ExtCommunity::Other(_) => None,
        })
    }

    /// The MAC of the EVPN Router's MAC extended community of the path.
    pub fn router_mac(&self) -> Option<[u8; 6]> {
        self.ext_communities.iter().find_map(|c| c.router_mac_of())
    }
}

/// The reason of an unknown BGP result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reason {
    /// A policy clause with an unhandled construct decides the result.
    PolicyClauseNotEvaluated,
    /// The platform of the device has no BGP profile.
    NoBgpProfile,
    AlternativesNotCollected,
    /// The decision compares a path whose attributes are not collected.
    PathAttributesNotCollected,
    /// The address families of a neighbour depend on a default that the
    /// profile does not hold.
    AddressFamilyNotKnown,
    /// The IGP view does not know the resolution of a next hop.
    NextHopNotResolved,
    /// The IGP view does not know whether the route of a `network`
    /// statement is present.
    OriginationNotKnown,
    /// A selection that a path depends on is not known: an unknown
    /// selection of the search, or an unknown summary-only aggregate.
    SelectionNotKnown,
    /// A decision, an ORIGINATOR_ID or a loop check needs a router ID or a
    /// cluster ID that is not known.
    RouterIdNotKnown,
    /// The prefix group has more than one stable outcome.
    MultipleStableOutcomes,
    /// The prefix group has no stable outcome.
    NoConvergence,
    /// The stable outcome of the prefix group holds an unknown route.
    ConvergenceNotDetermined,
    /// The route of a redistribution or its route type is not known.
    RedistributedRouteNotKnown,
    /// The tunnel end of an EVPN IP prefix route is not known.
    TunnelEndNotKnown,
    /// A local MAC observation may no longer be reachable on its VLAN.
    AttachmentNotKnown,
    /// The connected prefix that holds the address of a neighbour is not
    /// known.
    PeerSubnetNotKnown,
    /// A rule of the platform that the result depends on is not known.
    VendorRuleNotKnown,
    /// A deterministic calculation budget ran out.
    ResourceLimit,
    /// The calculation reaches a state that its invariants exclude.
    Internal,
}

impl Reason {
    pub fn text(self) -> &'static str {
        match self {
            Reason::PolicyClauseNotEvaluated => "policy clause not evaluated",
            Reason::NoBgpProfile => "no bgp profile",
            Reason::AlternativesNotCollected => "alternatives not collected",
            Reason::PathAttributesNotCollected => "path attributes not collected",
            Reason::AddressFamilyNotKnown => "address family not known",
            Reason::NextHopNotResolved => "next hop not resolved",
            Reason::OriginationNotKnown => "origination not known",
            Reason::SelectionNotKnown => "selection not known",
            Reason::RouterIdNotKnown => "router id not known",
            Reason::MultipleStableOutcomes => "multiple stable outcomes",
            Reason::NoConvergence => "no convergence",
            Reason::ConvergenceNotDetermined => "convergence not determined",
            Reason::RedistributedRouteNotKnown => "redistributed route not known",
            Reason::AttachmentNotKnown => "EVPN attachment not known",
            Reason::TunnelEndNotKnown => "tunnel end not known",
            Reason::PeerSubnetNotKnown => "peer subnet not known",
            Reason::VendorRuleNotKnown => "vendor rule not known",
            Reason::ResourceLimit => "BGP resource limit",
            Reason::Internal => "internal error",
        }
    }
}

/// An unknown BGP result with its reason and the constructs that cause it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Unknown {
    pub reason: Reason,
    /// The constructs or paths that cause the result, in a fixed order.
    pub details: BTreeSet<String>,
}

impl Unknown {
    pub fn new(reason: Reason, detail: impl Into<String>) -> Unknown {
        Unknown {
            reason,
            details: BTreeSet::from([detail.into()]),
        }
    }
}

impl fmt::Display for Unknown {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason.text())?;
        for (i, d) in self.details.iter().enumerate() {
            f.write_str(if i == 0 { ": " } else { "; " })?;
            f.write_str(d)?;
        }
        Ok(())
    }
}
