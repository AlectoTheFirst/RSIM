//! OSPF: the link-state databases of a device and the OSPF routes that a
//! router computes from its database.
//!
//! [`compute`] follows RFC 2328 section 16 with the RFC 3101 changes for
//! NSSA areas for OSPFv2, and RFC 5340 for OSPFv3 with the same
//! shortest-path code. The calculation is a port of HST `simul/ospf.py`.
//! The order is fixed: LSAs by area, type, link-state ID and advertising
//! router, candidates by cost, vertex kind and ID, routes by prefix and
//! next hops by gateway and interface.

pub mod build;
// Database edits are legacy test oracles. Production scenarios rebuild
// the database from their effective interfaces and adjacencies.
#[cfg(test)]
mod change;
pub mod config;
mod spf;

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, OnceLock};

use rsim_core::{Prefix, SourceSpan};

use crate::platform::{Origin, Platform};

pub use spf::{AreaIndex, StoreIndex, compute, compute_all, mask_len, threads_for};

/// A router ID.
pub type RouterId = Ipv4Addr;
/// An area ID in its dotted form.
pub type AreaId = Ipv4Addr;

/// The backbone area.
pub const BACKBONE: AreaId = Ipv4Addr::UNSPECIFIED;
/// The metric that means "unreachable" (RFC 2328 A.4.4 and A.4.5).
pub const LS_INFINITY: u32 = 0xFF_FFFF;
/// An LSA at this age is flushed and is not used (RFC 2328 appendix B).
pub const MAX_AGE: u32 = 3600;
/// Equal instance headers tolerate 15 minutes of age dispersion.
pub const MAX_AGE_DIFF: u32 = 900;
/// The highest metric of a link (RFC 2328 A.4.2).
pub const MAX_LINK_COST: u32 = 65_535;

/// The OSPF version: OSPFv2 for IPv4, OSPFv3 for IPv6.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Version {
    V2,
    V3,
}

impl Version {
    pub fn name(self) -> &'static str {
        match self {
            Version::V2 => "ospfv2",
            Version::V3 => "ospfv3",
        }
    }
}

/// The type of an LSA. The OSPFv3 types share the variants of the OSPFv2
/// types with the same role: `Summary` is the inter-area-prefix LSA,
/// `AsbrSummary` the inter-area-router LSA, `External` the AS-external LSA
/// and `NssaExternal` the NSSA LSA. `Link` and `IntraAreaPrefix` are OSPFv3
/// only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LsaType {
    Router,
    Network,
    Summary,
    AsbrSummary,
    External,
    NssaExternal,
    Link,
    IntraAreaPrefix,
}

impl LsaType {
    /// The name of the type in a version.
    pub fn name(self, version: Version) -> &'static str {
        match (self, version) {
            (LsaType::Router, _) => "router",
            (LsaType::Network, _) => "network",
            (LsaType::Summary, Version::V2) => "summary",
            (LsaType::Summary, Version::V3) => "inter-area-prefix",
            (LsaType::AsbrSummary, Version::V2) => "asbr-summary",
            (LsaType::AsbrSummary, Version::V3) => "inter-area-router",
            (LsaType::External, Version::V2) => "external",
            (LsaType::External, Version::V3) => "as-external",
            (LsaType::NssaExternal, Version::V2) => "nssa-external",
            (LsaType::NssaExternal, Version::V3) => "nssa",
            (LsaType::Link, _) => "link",
            (LsaType::IntraAreaPrefix, _) => "intra-area-prefix",
        }
    }

    /// True for a type that the database holds in one area. An AS-external
    /// LSA is flooded in the whole domain and has no area.
    pub fn area_scoped(self) -> bool {
        self != LsaType::External
    }
}

/// The type of a link of a router LSA (RFC 2328 A.4.2, RFC 5340 A.4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LinkKind {
    PointToPoint,
    Transit,
    /// An OSPFv2 stub link. OSPFv3 has no stub link.
    Stub,
    Virtual,
}

impl LinkKind {
    pub fn name(self) -> &'static str {
        match self {
            LinkKind::PointToPoint => "point-to-point",
            LinkKind::Transit => "transit",
            LinkKind::Stub => "stub",
            LinkKind::Virtual => "virtual",
        }
    }
}

/// One link of a router LSA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouterLink {
    pub kind: LinkKind,
    /// OSPFv2: the link ID, the neighbour router ID, the address of the
    /// designated router or the stub network. OSPFv3: the neighbour router
    /// ID, which is the designated router for a transit link.
    pub id: Ipv4Addr,
    /// OSPFv2: the link data, the interface address of the router, or the
    /// mask of a stub link. OSPFv3: none.
    pub data: Option<Ipv4Addr>,
    pub metric: u32,
    /// OSPFv3: the interface ID of the router.
    pub interface_id: Option<u32>,
    /// OSPFv3: the interface ID of the neighbour, of the designated router
    /// for a transit link.
    pub neighbor_interface_id: Option<u32>,
}

/// The LSA that an OSPFv3 intra-area-prefix LSA refers to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reference {
    /// The router LSAs of the referenced router.
    Router,
    /// The network LSA of the referenced router, with its link-state ID,
    /// the interface ID of the designated router.
    Network(u32),
}

/// The body of an LSA.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    Router {
        links: Vec<RouterLink>,
    },
    /// OSPFv2 has the mask. OSPFv3 has none: its prefixes are in the
    /// intra-area-prefix LSAs.
    Network {
        mask: Option<Ipv4Addr>,
        attached: Vec<RouterId>,
    },
    /// The OSPFv2 summary LSA and the OSPFv3 inter-area-prefix LSA.
    Summary {
        prefix: Prefix,
        metric: u32,
    },
    /// The OSPFv2 ASBR-summary LSA, whose link-state ID is the router, and
    /// the OSPFv3 inter-area-router LSA.
    AsbrSummary {
        router: RouterId,
        metric: u32,
    },
    /// The AS-external LSA and the NSSA LSA. `metric_type` is 1 or 2, the E
    /// bit. A zero forwarding address is no forwarding address.
    External {
        prefix: Prefix,
        metric: u32,
        metric_type: Option<u8>,
        forwarding: Option<IpAddr>,
        tag: Option<u32>,
        p_bit: bool,
    },
    /// The OSPFv3 link LSA: the link-local address of the advertising router
    /// on the link, its prefixes on the link and the interface of the
    /// calculating router on which the database lists the LSA.
    Link {
        address: Option<Ipv6Addr>,
        prefixes: Vec<Prefix>,
        interface: Option<String>,
    },
    /// The OSPFv3 intra-area-prefix LSA: the referenced LSA and its
    /// advertising router, and each prefix with its metric.
    IntraAreaPrefix {
        reference: Reference,
        router: RouterId,
        prefixes: Vec<(Prefix, u32)>,
    },
}

/// One LSA with the span of its lines in the collected section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lsa {
    pub lsa_type: LsaType,
    /// `None` for an AS-external LSA.
    pub area: Option<AreaId>,
    /// The link-state ID. An OSPFv3 link-state ID is a number, held in the
    /// same 32 bits.
    pub lsid: Ipv4Addr,
    pub adv_router: RouterId,
    pub seq: Option<u32>,
    pub checksum: Option<u16>,
    /// An instance built from a model has no observed header.
    pub generated: bool,
    /// The V bit of an OSPFv2 Router LSA.
    pub virtual_link_endpoint: bool,
    pub age: Option<u32>,
    pub body: Body,
    pub span: SourceSpan,
}

impl Lsa {
    /// The key of the LSA in its database.
    pub fn key(&self) -> LsaKey {
        LsaKey {
            no_area: self.area.is_none(),
            area: self.area.unwrap_or(BACKBONE),
            lsa_type: self.lsa_type,
            lsid: self.lsid,
            adv_router: self.adv_router,
        }
    }

    /// True for an LSA at the maximum age.
    pub fn expired(&self) -> bool {
        self.age.is_some_and(|a| a >= MAX_AGE)
    }

    /// The text of the LSA for a note or a gap.
    pub fn describe(&self, version: Version) -> String {
        let area = self
            .area
            .map(|a| format!(" in area {a}"))
            .unwrap_or_default();
        format!(
            "{} LSA {} from {}{area}",
            self.lsa_type.name(version),
            self.lsid,
            self.adv_router
        )
    }

    /// RFC 2328 section 13.1 and RFC 5340 section 4.4. The comparison
    /// applies only to the same scoped key. An absent discriminator yields
    /// no order. A tie in age is not transitive.
    pub fn recency(&self, other: &Lsa) -> Option<Ordering> {
        if self.key() != other.key() {
            return None;
        }
        if self.generated || other.generated {
            return (self.generated && other.generated).then_some(Ordering::Equal);
        }
        let seq = (self.seq? as i32).cmp(&(other.seq? as i32));
        if !seq.is_eq() {
            return Some(seq);
        }
        let sum = self.checksum?.cmp(&other.checksum?);
        if !sum.is_eq() {
            return Some(sum);
        }
        let (a, b) = (self.age?, other.age?);
        Some(match (a >= MAX_AGE, b >= MAX_AGE) {
            (false, false) if a.abs_diff(b) > MAX_AGE_DIFF => b.cmp(&a),
            (x, y) => x.cmp(&y),
        })
    }

    pub fn fresher(&self, other: &Lsa) -> bool {
        self.recency(other) == Some(Ordering::Greater)
    }

    /// A complete copy of the same instance settles a missing E bit.
    /// Neither a different instance nor an unrelated body is evidence.
    /// The caller establishes the flooding domain before comparing peers.
    pub fn supplies_metric_type(&self, incomplete: &Lsa) -> bool {
        let Body::External {
            metric_type: Some(kind @ (1 | 2)),
            ..
        } = self.body
        else {
            return false;
        };
        let Body::External { metric_type, .. } = incomplete.body else {
            return false;
        };
        if matches!(metric_type, Some(1 | 2))
            || self.generated
            || self.recency(incomplete) != Some(Ordering::Equal)
        {
            return false;
        }
        let mut completed = incomplete.body.clone();
        if let Body::External { metric_type, .. } = &mut completed {
            *metric_type = Some(kind);
        }
        completed == self.body
    }

    /// Fields after reading this observation alongside the receiver.
    /// Both must describe the same live instance and agree wherever
    /// both have a value. The caller verifies the flooding scope.
    fn external_fields(&self, receiver: &Lsa) -> Option<(Option<u8>, Option<u32>)> {
        let (
            Body::External {
                prefix,
                metric,
                forwarding,
                p_bit,
                metric_type,
                tag,
            },
            Body::External {
                prefix: local_prefix,
                metric: local_metric,
                forwarding: local_forwarding,
                p_bit: local_p_bit,
                metric_type: local_type,
                tag: local_tag,
            },
        ) = (&self.body, &receiver.body)
        else {
            return None;
        };
        if self.generated
            || receiver.generated
            || self.expired()
            || receiver.expired()
            || self.recency(receiver) != Some(Ordering::Equal)
            || (prefix, metric, forwarding, p_bit)
                != (local_prefix, local_metric, local_forwarding, local_p_bit)
        {
            return None;
        }
        let kind = metric_type.filter(|v| matches!(*v, 1 | 2));
        let local = local_type.filter(|v| matches!(*v, 1 | 2));
        if kind.zip(local).is_some_and(|(a, b)| a != b)
            || tag.zip(*local_tag).is_some_and(|(a, b)| a != b)
        {
            return None;
        }
        if (kind.is_some() && local.is_none()) || (tag.is_some() && local_tag.is_none()) {
            Some((kind.or(local), tag.or(*local_tag)))
        } else {
            None
        }
    }

    /// True when this observation contributes a missing metric type or tag.
    pub fn contributes_external(&self, receiver: &Lsa) -> bool {
        self.external_fields(receiver).is_some()
    }

    /// True when the more complete report retains every known field
    /// of the other report and settles at least one missing field.
    pub fn supplies_external(&self, incomplete: &Lsa) -> bool {
        self.contributes_external(incomplete) && !incomplete.contributes_external(self)
    }

    /// Combine complementary observations of one external.
    pub fn complete_external(&self, incomplete: &Lsa) -> Option<Lsa> {
        let (kind, value) = self.external_fields(incomplete)?;
        let mut completed = self.clone();
        if let Body::External {
            metric_type, tag, ..
        } = &mut completed.body
        {
            *metric_type = kind;
            *tag = value;
        }
        Some(completed)
    }

    fn same_effect(&self, other: &Lsa) -> bool {
        (self.expired() && other.expired())
            || (self.expired() == other.expired()
                && self.body == other.body
                && self.virtual_link_endpoint == other.virtual_link_endpoint)
    }
}

/// The key of an LSA: the area with the area-free LSAs last, the type, the
/// link-state ID and the advertising router.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LsaKey {
    pub no_area: bool,
    pub area: AreaId,
    pub lsa_type: LsaType,
    pub lsid: Ipv4Addr,
    pub adv_router: RouterId,
}

/// The type of an area.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AreaType {
    Normal,
    Stub,
    Nssa,
}

/// An OSPF interface of the calculating router.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    pub name: String,
    pub area: Option<AreaId>,
    /// The address and the prefix length. OSPFv3 gives the link-local
    /// address with no length.
    pub address: Option<(IpAddr, Option<u8>)>,
    /// The global prefixes of the interface.
    pub prefixes: Vec<Prefix>,
    /// Additional interface addresses beyond `address`, including OSPFv3
    /// global addresses and OSPFv2 secondary addresses.
    pub extra_addresses: Vec<IpAddr>,
    /// The OSPFv3 interface ID, or the OSPFv2 interface index that an
    /// unnumbered point-to-point link of the router states as its link
    /// data. An unnumbered OSPFv2 interface has no address.
    pub interface_id: Option<u32>,
    pub cost: Option<u32>,
    pub span: SourceSpan,
}

/// An OSPF neighbour of the calculating router.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Neighbor {
    pub router_id: RouterId,
    pub address: Option<IpAddr>,
    pub interface: Option<String>,
    /// The state word, such as `FULL`.
    pub state: Option<String>,
    pub span: SourceSpan,
}

/// A fact of a database or of a calculation that a reader or the
/// calculation reports: an LSA that is not read, a virtual link that is
/// not computed, a next hop that is not certain.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Note {
    /// The kind, for example `ospf-virtual-link-not-modeled`.
    pub kind: String,
    pub subject: String,
    pub detail: String,
}

impl Note {
    pub fn new(kind: &str, subject: impl Into<String>, detail: impl Into<String>) -> Note {
        Note {
            kind: kind.to_string(),
            subject: subject.into(),
            detail: detail.into(),
        }
    }
}

/// An LSA store that the databases of one area instance or of one AS share,
/// with the index of its router, network and link LSAs. The databases of
/// the store share one index, which the first calculation builds. Equality
/// and the debug form take only the LSAs.
#[derive(Clone, Default)]
pub struct SharedLsas {
    lsas: Arc<BTreeMap<LsaKey, Lsa>>,
    index: Arc<OnceLock<Arc<StoreIndex>>>,
}

impl PartialEq for SharedLsas {
    fn eq(&self, other: &SharedLsas) -> bool {
        self.lsas == other.lsas
    }
}

impl Eq for SharedLsas {}

impl fmt::Debug for SharedLsas {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SharedLsas").field(&self.lsas).finish()
    }
}

impl SharedLsas {
    pub fn new(lsas: BTreeMap<LsaKey, Lsa>) -> SharedLsas {
        SharedLsas {
            lsas: Arc::new(lsas),
            index: Arc::default(),
        }
    }

    pub fn lsas(&self) -> &BTreeMap<LsaKey, Lsa> {
        &self.lsas
    }

    /// The LSAs for a change. The store gets an index of its own, so the
    /// databases that hold the store before the change keep theirs.
    pub fn lsas_mut(&mut self) -> &mut BTreeMap<LsaKey, Lsa> {
        match Arc::get_mut(&mut self.index) {
            Some(cell) => {
                cell.take();
            }
            None => self.index = Arc::default(),
        }
        Arc::make_mut(&mut self.lsas)
    }

    /// The index of the store for the databases of `version`. A store whose
    /// index has another version gives a new index.
    pub fn index(&self, version: Version) -> Arc<StoreIndex> {
        let held = self
            .index
            .get_or_init(|| Arc::new(StoreIndex::new(version, self.lsas.values())));
        if held.version() == version {
            Arc::clone(held)
        } else {
            Arc::new(StoreIndex::new(version, self.lsas.values()))
        }
    }
}

/// The representative in `lsas` followed by these other copies. When
/// complementary reports settle a body, the joined bodies come first.
/// Keep every original header for the next recency comparison.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Copies {
    others: Vec<Lsa>,
    joined: usize,
}

/// A report with just the E bit and one with just the tag can establish
/// both. Never combine values from contradictory complete bodies.
fn complementary(reports: &[Lsa]) -> Vec<Lsa> {
    #[derive(Default)]
    struct Fields<'a> {
        typed: BTreeMap<u8, &'a Lsa>,
        tagged: BTreeMap<u32, &'a Lsa>,
        complete_types: BTreeSet<u8>,
        complete_tags: BTreeSet<u32>,
    }

    // Only the undominated live headers reach this point. For one
    // sequence and checksum their ages therefore differ by at most
    // MaxAgeDiff. Never transfer a field across distinct payloads.
    let mut groups = BTreeMap::new();
    for report in reports {
        let Body::External {
            prefix,
            metric,
            forwarding,
            p_bit,
            metric_type,
            tag,
        } = report.body
        else {
            return Vec::new();
        };
        let (Some(seq), Some(sum), Some(_)) = (report.seq, report.checksum, report.age) else {
            continue;
        };
        if report.generated || report.expired() {
            continue;
        }
        let fields = groups
            .entry((seq, sum, prefix, metric, forwarding, p_bit))
            .or_insert_with(Fields::default);
        match (metric_type, tag) {
            (Some(kind @ (1 | 2)), Some(t)) => {
                fields.complete_types.insert(kind);
                fields.complete_tags.insert(t);
            }
            (Some(kind @ (1 | 2)), None) => {
                fields.typed.entry(kind).or_insert(report);
            }
            (_, Some(t)) => {
                fields.tagged.entry(t).or_insert(report);
            }
            (_, None) => {}
        }
    }
    let mut joined = Vec::new();
    for fields in groups.values() {
        for (kind, a) in &fields.typed {
            for (tag, b) in &fields.tagged {
                if !(fields.complete_types.contains(kind) && fields.complete_tags.contains(tag))
                    && let Some(body) = b.complete_external(a)
                {
                    joined.push(body);
                }
            }
        }
    }
    joined
}

/// Additional evidence for a generated AS default, shared by its flooding scope.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DefaultEvidence {
    borrowed: bool,
    spans: Vec<SourceSpan>,
    tag_choices: Option<Arc<[u32]>>,
}

/// The link-state database of one OSPF process of a device, in one VRF and
/// one version. The database is immutable for a calculation, and each
/// change gives a new database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Database {
    pub version: Version,
    pub vrf: String,
    pub process: String,
    /// The router ID of the process, the root of the calculation.
    pub router_id: Option<RouterId>,
    /// The area types that the process states. An area that holds an NSSA
    /// LSA is an NSSA.
    pub area_types: BTreeMap<AreaId, AreaType>,
    /// Non-backbone areas with an active router LSA carrying the V bit.
    /// SPF still needs a path to the endpoint in that specific area.
    pub virtual_link_endpoints: BTreeSet<(AreaId, RouterId)>,
    /// Areas where this router suppresses type 3 summary imports.
    pub no_summary: BTreeSet<AreaId>,
    pub interfaces: Vec<Interface>,
    pub neighbors: Vec<Neighbor>,
    pub lsas: BTreeMap<LsaKey, Lsa>,
    /// Additional instances with no proven order relative to the retained
    /// instance. Only different effects require separate calculations.
    alternatives: BTreeMap<LsaKey, Copies>,
    defaults: Arc<BTreeMap<RouterId, DefaultEvidence>>,
    /// Immutable shared area and AS link-state stores from [`build::build`].
    pub shared: Vec<SharedLsas>,
    /// The LSAs that the build of the twin leaves out in the flooding scope
    /// of the database. [`compute`] adds these gaps to the gaps of the
    /// calculation.
    pub gaps: Vec<Gap>,
    /// The LSAs that the build of the twin leaves out for the router of the
    /// database itself. [`compute`] does not read these gaps.
    pub own_gaps: Vec<Gap>,
    /// The area and AS stores of the other area instances and the other AS
    /// that an adjacency gap of `gaps` joins. [`compute`] reads them only
    /// for the reach of the adjacency gaps.
    pub beyond: Vec<SharedLsas>,
    /// The gaps of the stores of `beyond`.
    pub beyond_gaps: Vec<Gap>,
    /// The subnets of the passive interfaces of the router whose stub links
    /// the build of the twin leaves out. [`compute`] gives no route of them.
    pub own_stubs: Vec<Prefix>,
    /// The `maximum-paths` of the process. `None` takes the default of the
    /// platform.
    pub max_paths: Option<u32>,
    /// The facts of the read of the database.
    pub notes: Vec<Note>,
}

impl Database {
    pub fn new(version: Version, vrf: &str, process: &str) -> Database {
        Database {
            version,
            vrf: vrf.to_string(),
            process: process.to_string(),
            router_id: None,
            area_types: BTreeMap::new(),
            virtual_link_endpoints: BTreeSet::new(),
            no_summary: BTreeSet::new(),
            interfaces: Vec::new(),
            neighbors: Vec::new(),
            lsas: BTreeMap::new(),
            alternatives: BTreeMap::new(),
            defaults: Arc::default(),
            shared: Vec::new(),
            gaps: Vec::new(),
            own_gaps: Vec::new(),
            beyond: Vec::new(),
            beyond_gaps: Vec::new(),
            own_stubs: Vec::new(),
            notes: Vec::new(),
            max_paths: None,
        }
    }

    /// All LSAs in the database, across `lsas` and `shared`.
    pub fn iter_lsas(&self) -> impl Iterator<Item = &Lsa> {
        self.lsas
            .values()
            .chain(self.shared.iter().flat_map(|s| s.lsas().values()))
    }

    /// True when the database holds no LSAs.
    pub fn is_empty_lsas(&self) -> bool {
        self.lsas.is_empty() && self.shared.iter().all(|s| s.lsas().is_empty())
    }

    /// Moves all LSAs from `shared` into `lsas` for mutation.
    pub fn materialize_lsas(&mut self) {
        if self.shared.is_empty() {
            return;
        }
        let stores = std::mem::take(&mut self.shared);
        for store in stores {
            for lsa in store.lsas().values() {
                self.insert(lsa.clone());
            }
        }
    }

    /// Retain the undominated instances of this key. A subsequent
    /// observation can settle a prior conflict in either arrival order.
    pub fn insert(&mut self, mut lsa: Lsa) {
        if !lsa.lsa_type.area_scoped() {
            lsa.area = None;
        }
        let key = lsa.key();
        if self.lsas.contains_key(&key) {
            if self.reports(&key).any(|l| *l == lsa || l.fresher(&lsa)) {
                return;
            }
            let mut candidates = self.take_reports(key);
            candidates.retain(|l| !lsa.fresher(l));
            candidates.push(lsa);
            self.choose(key, candidates);
        } else {
            self.select(key, lsa);
        }
    }

    /// The undominated original reports. A derived field cannot serve
    /// as the observation of a neighbour.
    pub fn reports(&self, key: &LsaKey) -> impl Iterator<Item = &Lsa> {
        let copies = self.alternatives.get(key);
        self.lsas
            .get(key)
            .into_iter()
            .chain(copies.into_iter().flat_map(|c| &c.others))
            .skip(copies.map_or(0, |c| c.joined))
    }

    fn take_reports(&mut self, key: LsaKey) -> Vec<Lsa> {
        let head = self.lsas.remove(&key).unwrap();
        let Copies { mut others, joined } = self.alternatives.remove(&key).unwrap_or_default();
        if joined == 0 {
            others.push(head);
        } else {
            others.drain(..joined - 1);
        }
        others
    }

    /// Add direct peer observations from the same flooding scope together.
    /// The local header can tie both peer ages even though the youngest
    /// peer supersedes the oldest. Compare before joining any fields.
    pub fn corroborate_external(&mut self, key: LsaKey, mut peers: Vec<Lsa>) {
        let Some(local) = self.lsas.get(&key) else {
            return;
        };
        peers.retain(|copy| copy.contributes_external(local));
        if peers.is_empty() {
            return;
        }
        let youngest = self
            .reports(&key)
            .chain(&peers)
            .filter(|l| l.recency(local) == Some(Ordering::Equal))
            .min_by_key(|l| l.age)
            .unwrap()
            .clone();
        let mut candidates = self.take_reports(key);
        candidates.append(&mut peers);
        candidates.retain(|l| !youngest.fresher(l));
        self.choose(key, candidates);
    }

    fn choose(&mut self, key: LsaKey, mut candidates: Vec<Lsa>) {
        let missing = |l: &Lsa| match l.body {
            Body::External {
                metric_type, tag, ..
            } => u8::from(!matches!(metric_type, Some(1 | 2))) + u8::from(tag.is_none()),
            _ => 0,
        };
        candidates.sort_by(|a, b| {
            missing(a)
                .cmp(&missing(b))
                .then_with(|| a.span.cmp(&b.span))
        });
        let mut copies = complementary(&candidates);
        let joined = copies.len();
        copies.append(&mut candidates);
        let head = copies.remove(0);
        if !copies.is_empty() {
            self.alternatives.insert(
                key,
                Copies {
                    others: copies,
                    joined,
                },
            );
        }
        self.select(key, head);
    }

    fn select(&mut self, key: LsaKey, lsa: Lsa) {
        if self.version == Version::V2 && key.lsa_type == LsaType::Router {
            let endpoint = (key.area, key.adv_router);
            let active = |l: &Lsa| l.virtual_link_endpoint && !l.expired();
            if active(&lsa)
                && self
                    .alternatives
                    .get(&key)
                    .into_iter()
                    .flat_map(|c| &c.others)
                    .all(active)
            {
                self.virtual_link_endpoints.insert(endpoint);
            } else {
                self.virtual_link_endpoints.remove(&endpoint);
            }
        }
        self.lsas.insert(key, lsa);
    }

    fn default_evidence(&self, lsa: &Lsa) -> Option<&DefaultEvidence> {
        if lsa.generated
            && lsa.lsa_type == LsaType::External
            && let Body::External { prefix, .. } = lsa.body
            && prefix.len() == 0
        {
            self.defaults.get(&lsa.adv_router)
        } else {
            None
        }
    }

    /// A projected default borrowed its observed attributes and cannot
    /// independently confirm the configuration in a guard comparison.
    pub fn borrowed_default(&self, lsa: &Lsa) -> bool {
        self.default_evidence(lsa).is_some_and(|e| e.borrowed)
    }

    /// Other reports settled by this instance, or the effective policy
    /// and observations that supplied a generated default.
    pub fn companion_spans<'a>(&'a self, lsa: &'a Lsa) -> impl Iterator<Item = SourceSpan> + 'a {
        self.alternatives
            .get(&lsa.key())
            .into_iter()
            .flat_map(|c| &c.others)
            .filter(move |other| other.span != lsa.span && lsa.supplies_external(other))
            .map(|other| other.span.clone())
            .chain(
                self.default_evidence(lsa)
                    .into_iter()
                    .flat_map(|e| e.spans.iter().cloned()),
            )
    }

    /// The instances whose order could affect the calculation.
    pub fn conflicts(&self) -> impl Iterator<Item = (LsaKey, Vec<&Lsa>)> {
        self.alternatives.iter().filter_map(|(key, copies)| {
            let others = &copies.others;
            let first = self.lsas.get(key)?;
            let mut choices = vec![first];
            for l in others {
                if !choices.iter().any(|c| c.same_effect(l))
                    && !std::iter::once(first)
                        .chain(others)
                        .any(|c| c.supplies_external(l))
                {
                    choices.push(l);
                }
            }
            (choices.len() > 1).then_some((*key, choices))
        })
    }

    /// The areas of the area-scoped LSAs, in order.
    pub fn areas(&self) -> Vec<AreaId> {
        let mut out: Vec<AreaId> = self.iter_lsas().filter_map(|l| l.area).collect();
        out.sort();
        out.dedup();
        out
    }

    /// The type of an area: an NSSA if it holds an NSSA LSA, else the
    /// stated type, else normal.
    pub fn area_type(&self, area: AreaId) -> AreaType {
        if self
            .iter_lsas()
            .any(|l| l.area == Some(area) && l.lsa_type == LsaType::NssaExternal)
        {
            return AreaType::Nssa;
        }
        self.area_types
            .get(&area)
            .copied()
            .unwrap_or(AreaType::Normal)
    }
}

/// The OSPF defaults of a platform, from HST `simul/platforms.py`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OspfProfile {
    pub platform: Platform,
    /// True: the external route preference is the cost rule of RFC 1583.
    /// False: RFC 2328 section 16.4.1, where an intra-area path to the ASBR
    /// through an area other than the backbone ranks first.
    pub rfc1583_compatible: bool,
    /// The default `auto-cost reference-bandwidth`. FRR: 100000, from
    /// `OSPF_DEFAULT_REF_BANDWIDTH` in `lib/libospf.h`, which
    /// `ospf_vty.c` stores in Mbit/s. The FRR user manual gives 100, and
    /// the code of `lib/libospf.h` gives 100000.
    pub reference_bandwidth_mbps: u32,
    /// True if the interface cost rounds the quotient, false if it
    /// truncates it.
    pub cost_rounds: bool,
    /// The rule of the forwarding address of an AS-external LSA of a
    /// redistributed route with a gateway.
    pub forwarding_address: ForwardingRule,
    /// True if a receiver ignores an external LSA whose forwarding address
    /// is in no intra-area and no inter-area route (RFC 2328 16.4 step 3).
    /// IOS-XR: false. It installs the route of such an LSA through the AS
    /// boundary router when another route of its RIB reaches the address,
    /// from "Compare OSPF Forwarding Address Behaviour on IOS and IOS-XR"
    /// (document 213533). Both IOS-XR and the other platforms route
    /// through a forwarding address in an intra-area or inter-area route.
    pub ignores_unresolved_forwarding_address: bool,
    /// The bandwidth of an interface whose kernel speed is not known. FRR:
    /// 10000 Mbit/s, from `OSPF_DEFAULT_BANDWIDTH` in `lib/libospf.h` and
    /// `ospf_if_get_output_cost` in `ospfd/ospf_interface.c`. `zebra` reads
    /// the kernel speed of a physical Ethernet interface, and each interface
    /// with the speed 0 or no speed, such as an SVI, a bridge, a dummy, a
    /// tunnel or a virtual NIC, takes this value. `None`: the cost of the
    /// interface is not known.
    pub unknown_speed_kbps: Option<u64>,
    /// Selection rule when equal-cost Type-5 and non-equivalent Type-7
    /// external paths exist for the same prefix.
    pub external_order: ExternalOrder,
}

/// How equal-cost Type-5 and Type-7 external paths are ordered or merged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalOrder {
    /// Type-5 LSA beats equal-cost non-equivalent Type-7 LSA (RFC 1587 §3.5).
    Type5First,
    /// RFC 3101 §2.5 step 6(e): Type-7 with P-bit > Type-5 > Type-7 without
    /// P-bit, tie-broken by higher advertising router ID.
    Rfc3101,
    /// FRR (`ospf_route_copy_nexthops`): merge equal-cost Type-5 and Type-7
    /// next hops into ECMP.
    Merge,
}

/// The connected routes that a redistribution of the connected routes
/// leaves out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectedRule {
    /// The subnet of each up OSPF interface: the address of the interface
    /// with its prefix length, with the host bits cleared. FRR
    /// `ospfd/ospf_zebra.c`, `ospf_distribute_check_connected`, called from
    /// `ospf_redistribute_check` for `ZEBRA_ROUTE_CONNECT`.
    InterfaceSubnet,
    /// No route. FRR `ospf6d/ospf6_zebra.c`, `ospf6_zebra_read_route`,
    /// leaves out only the link-local prefixes, and
    /// `ospf6d/ospf6_asbr.c`, `ospf6_asbr_redistribute_add`, has no check of
    /// the interface prefixes.
    NoRoute,
    /// The subnet of each up OSPF interface, and the subnet of a loopback
    /// with a prefix length shorter than a host route is not known.
    NotKnown,
}

/// The rule that sets the forwarding address of an AS-external LSA to the
/// gateway of the redistributed route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardingRule {
    /// The gateway is in the subnet of an up OSPF interface that is not
    /// passive and has the network type broadcast. Cisco "Common Routing
    /// Problem with OSPF Forwarding Address" (document 13682) for IOS, and
    /// "Compare OSPF Forwarding Address Behaviour on IOS and IOS-XR"
    /// (document 213533).
    BroadcastNotPassive,
    /// The gateway is in the subnet of an up OSPF interface. FRR
    /// `ospfd/ospf_lsa.c`, `ospf_external_lsa_nexthop_get`.
    AnyInterface,
    /// The forwarding address is 0.0.0.0. NX-OS sets a forwarding address
    /// only with `set forwarding-address` in the route map of the
    /// redistribution or of the default route (Cisco Nexus 9000 Series NX-OS
    /// Unicast Routing Configuration Guide and Command Reference).
    Zero,
}

impl OspfProfile {
    /// The OSPFv2 daemon of FRR. Its ABR and NSSA rules are independent
    /// of the OSPFv3 daemon.
    pub(super) fn frr_ospfd(&self, version: Version) -> bool {
        version == Version::V2
            && matches!(
                self.platform,
                Platform::FrrTraditional | Platform::FrrDatacenter
            )
    }

    /// The OSPF defaults of a platform.
    pub fn of(platform: Platform) -> OspfProfile {
        let (rfc1583_compatible, reference_bandwidth_mbps, cost_rounds, forwarding_address) =
            match platform {
                Platform::Iosxe => (true, 100, false, ForwardingRule::BroadcastNotPassive),
                Platform::Iosxr => (false, 100, false, ForwardingRule::BroadcastNotPassive),
                Platform::Nxos => (false, 40_000, false, ForwardingRule::Zero),
                Platform::FrrTraditional | Platform::FrrDatacenter => {
                    (false, 100_000, true, ForwardingRule::AnyInterface)
                }
            };
        OspfProfile {
            platform,
            rfc1583_compatible,
            reference_bandwidth_mbps,
            cost_rounds,
            forwarding_address,
            ignores_unresolved_forwarding_address: platform != Platform::Iosxr,
            unknown_speed_kbps: match platform {
                Platform::FrrTraditional | Platform::FrrDatacenter => Some(10_000_000),
                _ => None,
            },
            external_order: match platform {
                Platform::Iosxe => ExternalOrder::Rfc3101,
                Platform::FrrTraditional | Platform::FrrDatacenter => ExternalOrder::Merge,
                Platform::Iosxr | Platform::Nxos => ExternalOrder::Type5First,
            },
        }
    }

    /// The number of equal-cost paths that the platform installs for one
    /// prefix with no `maximum-paths` line. IOS-XE: 4 for OSPFv2 ("the
    /// default is 4 for most IP routing protocols", IP Routing
    /// Configuration Guide, Catalyst 9500, 17.10) and 16 for OSPFv3
    /// (Catalyst 9400, 17.13). NX-OS: 8 (Nexus 9000 Unicast Routing
    /// Configuration Guide 10.5). IOS-XR: 8, a lower bound. The default
    /// depends on the platform in the IOS-XR command references: 8 on the
    /// early ASR 9000 releases, 16 on XR 12000, 32 on CRS-1, NCS 5500, NCS
    /// 540, NCS 560 and for OSPFv3 on ASR 9000, and a platform-dependent
    /// value up to 64 for OSPFv2 on the current ASR 9000 releases. A route
    /// with more than 8 equal-cost paths on IOS-XR with no `maximum-paths`
    /// line has alternatives of the kind `AlternativeKind::Candidate`. FRR:
    /// 16, the build default of `--enable-multipath` (FRR documentation
    /// "Installation").
    pub fn max_paths(&self, version: Version) -> u32 {
        match (self.platform, version) {
            (Platform::Iosxe, Version::V2) => 4,
            (Platform::Iosxe, Version::V3) => 16,
            (Platform::Nxos | Platform::Iosxr, _) => 8,
            (Platform::FrrTraditional | Platform::FrrDatacenter, _) => 16,
        }
    }

    /// The connected routes that a redistribution of the connected routes
    /// leaves out.
    ///
    /// - FRR OSPFv2: `ConnectedRule::InterfaceSubnet`.
    /// - FRR OSPFv3: `ConnectedRule::NoRoute`.
    /// - IOS-XE, IOS-XR and NX-OS: `ConnectedRule::NotKnown`. Cisco document
    ///   18722, "Redistributing Connected Networks into OSPF", states the
    ///   rule for Cisco IOS 12.1(3) and later only.
    pub fn connected_rule(&self, version: Version) -> ConnectedRule {
        match (self.platform, version) {
            (Platform::FrrTraditional | Platform::FrrDatacenter, Version::V2) => {
                ConnectedRule::InterfaceSubnet
            }
            (Platform::FrrTraditional | Platform::FrrDatacenter, Version::V3) => {
                ConnectedRule::NoRoute
            }
            (Platform::Iosxe | Platform::Iosxr | Platform::Nxos, _) => ConnectedRule::NotKnown,
        }
    }

    /// The cost of a loopback with the configured cost `configured` and
    /// the cost `collected` of the collected database.
    ///
    /// - FRR OSPFv2: the collected cost, else 0. `ospfd` advertises the
    ///   stub link of a loopback with the cost 0 and ignores `ip ospf cost`
    ///   (FRR issue 2922).
    /// - FRR OSPFv3: the collected cost, else the configured cost, else 0.
    ///   `ospf6d` takes `ipv6 ospf6 cost` in FRR 9.0.2 and from FRR 9.1
    ///   (<https://github.com/FRRouting/frr/pull/14787>, commit `aa521c6e`,
    ///   on `stable/9.0` <https://github.com/FRRouting/frr/pull/14793> and on
    ///   `stable/9.1` <https://github.com/FRRouting/frr/pull/14794>), and
    ///   FRR 9.0.1 and the releases before it take 0. With no configured
    ///   cost, both take 0 (`ospf6_interface_get_cost` in
    ///   `ospf6d/ospf6_interface.c`). A configured cost that differs from the
    ///   collected cost, a collected cost other than 0 with no configured
    ///   cost, and a configured cost other than 0 with no collected cost
    ///   are not known, because the release of FRR is not known.
    /// - For IOS-XE, IOS-XR and NX-OS, rsim uses the configured cost, then
    ///   the collected cost. With neither, it assumes 1 for OSPFv2 and
    ///   0 for OSPFv3 (RFC 5340 section 4.4.3.9).
    pub fn loopback_cost(
        &self,
        version: Version,
        configured: Option<u32>,
        collected: Option<u32>,
    ) -> Option<u32> {
        match (self.platform, version) {
            (Platform::FrrTraditional | Platform::FrrDatacenter, Version::V2) => {
                Some(collected.unwrap_or(0))
            }
            (Platform::FrrTraditional | Platform::FrrDatacenter, Version::V3) => {
                match (configured, collected) {
                    (Some(a), Some(b)) if a != b => None,
                    (None, Some(b)) if b != 0 => None,
                    (Some(a), None) if a != 0 => None,
                    _ => Some(collected.or(configured).unwrap_or(0)),
                }
            }
            (_, Version::V2) => Some(configured.or(collected).unwrap_or(1)),
            (_, Version::V3) => Some(configured.or(collected).unwrap_or(0)),
        }
    }

    /// The metric of the default route of `default-information originate`
    /// with no metric in the statement, or `None` when it is not known.
    ///
    /// - IOS-XE: 1 (Cisco documents 13692, "How Does OSPF Generate Default
    ///   Routes?", and 47868, "Identify how OSPF Injects a Default Route in
    ///   a Normal Area").
    /// - IOS-XR: 1 (ASR 9000 routing command reference,
    ///   `default-information originate (OSPF)`).
    /// - FRR: 1 with `always`, else 10 (`ospfd/ospf_lsa.h`
    ///   `DEFAULT_DEFAULT_ALWAYS_METRIC` and
    ///   `DEFAULT_DEFAULT_ORIGINATE_METRIC`).
    /// - NX-OS: 1 with the type 2 (Cisco Nexus 9000 Series NX-OS Unicast
    ///   Routing Configuration Guide and Command Reference). A route map of
    ///   the statement can set another metric.
    pub fn default_originate_metric(&self, always: bool) -> Option<u32> {
        match self.platform {
            Platform::Iosxe | Platform::Iosxr | Platform::Nxos => Some(1),
            Platform::FrrTraditional | Platform::FrrDatacenter => Some(if always { 1 } else { 10 }),
        }
    }

    /// The administrative distance of an OSPF route.
    pub fn distance(&self) -> u8 {
        self.platform.distance(Origin::Ospf)
    }

    /// The cost of an interface with no configured cost: the reference
    /// bandwidth over the interface bandwidth, in 1 to [`MAX_LINK_COST`].
    pub fn interface_cost(&self, bandwidth_kbps: u64) -> u32 {
        if bandwidth_kbps == 0 {
            return MAX_LINK_COST;
        }
        let reference = u128::from(self.reference_bandwidth_mbps) * 1000;
        let bw = u128::from(bandwidth_kbps);
        let cost = if self.cost_rounds {
            (2 * reference + bw) / (2 * bw)
        } else {
            reference / bw
        };
        cost.clamp(1, u128::from(MAX_LINK_COST)) as u32
    }
}

/// The path type of an OSPF route, in the order of preference (RFC 2328
/// section 11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PathType {
    IntraArea,
    InterArea,
    External1,
    External2,
}

impl PathType {
    pub fn name(self) -> &'static str {
        match self {
            PathType::IntraArea => "intra-area",
            PathType::InterArea => "inter-area",
            PathType::External1 => "external-1",
            PathType::External2 => "external-2",
        }
    }
}

/// A next hop of an OSPF route: the address of the neighbour, a link-local
/// address for OSPFv3, and the interface of the calculating router when the
/// database gives it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NextHop {
    pub gateway: IpAddr,
    pub interface: Option<String>,
}

impl fmt::Display for NextHop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.interface {
            Some(i) => write!(f, "{} on {i}", self.gateway),
            None => write!(f, "{}", self.gateway),
        }
    }
}

/// One route that the OSPF process offers the main route table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    /// Distinct outcomes when a comparison is unresolved, including a
    /// possible withdrawal. Scalar ranking fields describe the first
    /// present outcome. Use the agreement methods for installation.
    pub alternatives: Vec<Option<Route>>,
    pub prefix: Prefix,
    pub path_type: PathType,
    /// The total cost for an intra-area, inter-area or type 1 external
    /// path, and the metric of the LSA for a type 2 external path.
    pub metric: u32,
    /// The internal distance of an external path.
    pub forward_metric: Option<u32>,
    pub area: Option<AreaId>,
    pub advertising_router: Option<RouterId>,
    pub lsa_type: Option<LsaType>,
    pub tag: Option<u32>,
    /// Exhaustive, distinct tags of the surviving alternatives when no
    /// single tag is proved. Absent if any surviving report lacks a tag.
    pub tag_choices: Option<Arc<[u32]>>,
    pub next_hops: Vec<NextHop>,
    /// The spans of the LSAs that give the prefix.
    pub spans: Vec<SourceSpan>,
    /// The reason when the route depends on a gap of the database. A cheaper
    /// path or a path of a better type can pass through the LSA that the
    /// database lacks.
    pub unknown: Option<String>,
    /// The assumption of a route with more next hops than the router
    /// installs. The router installs some of the next hops, and the
    /// collected data does not show which.
    pub selection: Option<String>,
}

impl Route {
    /// The selected cost, when all admissible databases agree.
    pub fn known_metric(&self) -> Option<u32> {
        (self.unknown.is_none()
            && self.alternatives.iter().all(|choice| {
                choice
                    .as_ref()
                    .is_some_and(|r| r.known_metric() == Some(self.metric))
            }))
        .then_some(self.metric)
    }

    pub fn known_type(&self) -> Option<PathType> {
        (self.unknown.is_none()
            && self.alternatives.iter().all(|choice| {
                choice.as_ref().is_some_and(|r| {
                    (r.known_type(), r.lsa_type) == (Some(self.path_type), self.lsa_type)
                })
            }))
        .then_some(self.path_type)
    }
}

/// A permitted range of BGP routes whose receipt cannot be verified.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ImportRange {
    pub prefix: Prefix,
    pub min_len: u8,
    pub max_len: u8,
    pub reason: std::sync::Arc<str>,
    pub spans: std::sync::Arc<[SourceSpan]>,
}

impl ImportRange {
    pub fn includes(&self, prefix: Prefix) -> bool {
        self.prefix.contains(prefix.addr()) && (self.min_len..=self.max_len).contains(&prefix.len())
    }
}

/// The routes that a gap makes unknown.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum GapReach {
    /// Each route. The database has no router LSA of the calculating
    /// router.
    All,
    /// The intra-area routes with a cost of at least the bound, and each
    /// inter-area and external route. The gap is a vertex of the shortest
    /// path tree, and the bound is the cost at which the tree meets it. For
    /// a virtual link of the calculating router, the bound is the cost of
    /// the link.
    FromCost(u32),
    /// The routes of the prefixes, and the prefixes with no route.
    Prefixes(Vec<Prefix>),
    /// External LSAs that an unobserved import could originate.
    Import(ImportRange),
    /// Each inter-area and external route, and each prefix with no route.
    /// The prefixes of the left-out summary LSAs are not known.
    InterArea,
    /// Each external route, and each prefix with no route. The prefixes of
    /// the left-out external LSAs are not known.
    External,
    /// An adjacency that the build does not settle, with the router ID of
    /// each end and the cost of its link, 1 for a cost that is not known.
    /// The gap is in a database and in no calculation. [`compute`] gives it
    /// the reach `Prefixes` with each prefix whose route differs when the
    /// calculation adds a link from each end to each other end at the cost
    /// of the first end, and leaves it out when the router is not in the
    /// area of the gap.
    Adjacency(Vec<(RouterId, u32)>),
}

/// An LSA that the calculation needs and that the database does not hold,
/// a virtual link of the calculating router, or LSAs that the build of the
/// twin leaves out. The calculation does not compute a virtual link of the
/// calculating router, and the gap of the link is on the router LSA of the
/// calculating router in the backbone. The link-state ID of a gap of the
/// build is the router that leaves out the LSAs.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Gap {
    pub lsa_type: LsaType,
    pub lsid: Ipv4Addr,
    pub area: Option<AreaId>,
    pub detail: String,
    pub reach: GapReach,
}

impl Gap {
    /// A v3 area change can lack just the type of the destination area.
    /// Keep other Router LSA holes with a zero link-state ID distinct.
    fn missing_v3_area_type(area: AreaId) -> Self {
        Self {
            lsa_type: LsaType::Router,
            lsid: Ipv4Addr::UNSPECIFIED,
            area: Some(area),
            detail: format!("the type of area {area} is not known"),
            reach: GapReach::All,
        }
    }
}

/// The result of the calculation of one router over one database.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Calculation {
    pub router_id: RouterId,
    pub version: Version,
    pub routes: Vec<Route>,
    /// The cost to each router that the calculation places, by area and
    /// router ID.
    pub router_costs: BTreeMap<(AreaId, RouterId), u32>,
    pub gaps: Vec<Gap>,
    pub notes: Vec<Note>,
    pub area_border_router: bool,
    /// The advertising routers of the tied external LSAs for each external
    /// route.
    pub(crate) external_advertisers: BTreeMap<Prefix, Vec<RouterId>>,
}

impl Calculation {
    /// The route of a prefix.
    pub fn route(&self, prefix: Prefix) -> Option<&Route> {
        self.routes
            .binary_search_by(|r| r.prefix.cmp(&prefix))
            .ok()
            .map(|i| &self.routes[i])
    }

    /// The gap that makes a prefix with no route unknown: a gap of the
    /// shortest path tree, the missing router LSA of the calculating
    /// router, left-out LSAs of prefixes that are not known, or a gap of
    /// that prefix.
    pub fn absent_gap(&self, prefix: Prefix) -> Option<&Gap> {
        self.gaps.iter().find(|g| match &g.reach {
            GapReach::All
            | GapReach::FromCost(_)
            | GapReach::InterArea
            | GapReach::External
            | GapReach::Adjacency(_) => true,
            GapReach::Prefixes(p) => p.contains(&prefix),
            GapReach::Import(range) => range.includes(prefix),
        })
    }
}
