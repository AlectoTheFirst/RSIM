//! The compiled twin: function instances and endpoints, immutable after the
//! build. The build validates the composition.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Weak};

use rsim_core::{
    ContextAttr, DdError, Dependency, DeviceId, EndpointId, FunctionId, InterfaceId, NetFunction,
    Prefix, PrefixTable, Reason, ReasonCode, SetArena, SetBase, SourceSpan, TriePrefixTable,
};

use crate::answer::{Ingress, IngressBasis, Mode};

/// The nodes and the cache entries that the arena of a run of a path query
/// has room for at its start.
pub const PATH_RUN_ROOM: usize = 16384;

/// The nodes and the cache entries that the arena of a run of a set query
/// has room for at its start.
pub const SET_RUN_ROOM: usize = 4096;

/// A host that sends and receives packets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub id: EndpointId,
    pub addresses: Vec<IpAddr>,
}

/// The kind of an attachment record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttachmentKind {
    /// The collected client attachment of a controller.
    Client,
    /// A neighbour entry that names a host.
    Neighbour,
}

/// A record that an address is attached at an interface of a device.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AttachmentRecord {
    pub address: IpAddr,
    pub device: DeviceId,
    pub interface: InterfaceId,
    pub kind: AttachmentKind,
    /// The host that the record names.
    pub host: String,
    pub provenance: Vec<SourceSpan>,
}

/// A candidate ingress for the source addresses of a prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub device: DeviceId,
    pub interface: InterfaceId,
    pub function: FunctionId,
    /// True for an attachment record, false for a connected network.
    pub record: bool,
    pub spans: Vec<SourceSpan>,
}

/// The ingress of the source addresses of a prefix. Attachment records
/// come before connected networks. Exactly one interface gives the ingress.
/// No candidate, or 2 or more, give no ingress, and the reason names the
/// candidates.
pub fn ingress_of(p: &Prefix, cands: &[Candidate]) -> Ingress {
    let records: Vec<&Candidate> = cands.iter().filter(|c| c.record).collect();
    let chosen: Vec<&Candidate> = if records.is_empty() {
        cands.iter().collect()
    } else {
        records
    };
    match chosen.as_slice() {
        [] => Ingress::NotFound(Reason::new(
            ReasonCode::UnknownAttribute,
            format!("no ingress candidate for source {p}"),
        )),
        [one] => Ingress::Found {
            device: one.device.clone(),
            interface: one.interface.clone(),
            function: one.function.clone(),
            basis: if one.record {
                IngressBasis::Attachment(one.spans.clone())
            } else {
                IngressBasis::ConnectedNetwork {
                    network: *p,
                    spans: one.spans.clone(),
                }
            },
        },
        many => {
            let names: Vec<String> = many
                .iter()
                .map(|c| format!("{}/{}", c.device, c.interface))
                .collect();
            let mut detail = format!(
                "no ingress, source {p} has {} ingress candidates: {}",
                names.len(),
                names.join(", ")
            );
            for (name, candidate) in names.iter().zip(many) {
                for span in &candidate.spans {
                    detail.push_str(&format!(" ({name} {}:{})", span.file, span.first_line));
                }
            }
            Ingress::NotFound(Reason::new(ReasonCode::AmbiguousOwner, detail))
        }
    }
}

/// An interface at the edge of the network, with its connected networks.
/// A match of a source address on a connected network of an edge interface
/// is an ingress with a host that is not confirmed.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EdgeInterface {
    pub device: DeviceId,
    pub interface: InterfaceId,
    pub networks: Vec<Prefix>,
    pub provenance: Vec<SourceSpan>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BuildError {
    DuplicateFunction(FunctionId),
    DuplicateEndpoint(EndpointId),
    UnknownSuccessor {
        from: FunctionId,
        to: FunctionId,
    },
    /// A record names an interface that has no ingress function.
    UnknownInterface {
        device: DeviceId,
        interface: InterfaceId,
    },
    /// Two ingress functions are on one interface.
    DuplicateIngress {
        device: DeviceId,
        interface: InterfaceId,
    },
    /// The frozen base of the packet sets does not build.
    SetBase(String),
    /// A routing calculation cannot represent all its results.
    RoutingBudget(String),
    /// A function requires a context attribute that a path to it does not
    /// provide. `via` is a predecessor on such a path, or `None` if the
    /// function has no predecessor.
    MissingContext {
        function: FunctionId,
        attribute: ContextAttr,
        via: Option<FunctionId>,
    },
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BuildError::DuplicateFunction(id) => write!(f, "function {id} is defined twice"),
            BuildError::DuplicateEndpoint(id) => write!(f, "endpoint {id} is defined twice"),
            BuildError::UnknownSuccessor { from, to } => {
                write!(f, "{from} forwards to {to}, no such function")
            }
            BuildError::UnknownInterface { device, interface } => {
                write!(f, "{device}/{interface} has no ingress function")
            }
            BuildError::DuplicateIngress { device, interface } => {
                write!(f, "{device}/{interface} has two ingress functions")
            }
            BuildError::RoutingBudget(e) => {
                write!(f, "routing calculation exceeds its storage limit: {e}")
            }
            BuildError::SetBase(e) => write!(f, "the packet set base does not build: {e}"),
            BuildError::MissingContext {
                function,
                attribute,
                via,
            } => match via {
                Some(v) => write!(
                    f,
                    "{function} requires {attribute:?}, and the path through {v} does not provide it"
                ),
                None => write!(
                    f,
                    "{function} requires {attribute:?}, and it has no predecessor"
                ),
            },
        }
    }
}

impl std::error::Error for BuildError {}

/// The functions of a twin by their identifier.
pub type Functions = BTreeMap<FunctionId, Arc<dyn NetFunction>>;

/// A feasible selection of local links at one observation, including
/// the sources constraining it. A selected local interface does not by
/// itself imply two-way adjacency.
#[derive(Clone, Debug)]
pub struct LinkAssignment {
    pub links: Vec<(DeviceId, InterfaceId, bool)>,
    pub spans: Vec<SourceSpan>,
    pub reason: String,
}

impl LinkAssignment {
    /// Local line protocol decisions for this simultaneous assignment.
    pub fn description(&self) -> String {
        self.links
            .iter()
            .map(|(d, i, up)| format!("{d}:{i} {}", if *up { "up" } else { "down" }))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[derive(Clone, Default)]
pub struct TwinBuilder {
    selection: Option<LinkAssignment>,
    alternatives: Vec<(LinkAssignment, TwinBuilder)>,
    origin: Option<Arc<dyn std::any::Any + Send + Sync>>,
    functions: Vec<Arc<dyn NetFunction>>,
    endpoints: Vec<Endpoint>,
    attachments: Vec<AttachmentRecord>,
    edges: Vec<EdgeInterface>,
    /// The functions of another twin, for [`TwinBuilder::share`].
    shared: Option<Arc<Functions>>,
    shared_base: Weak<SetBase>,
    routing_limit: Option<String>,
}

impl TwinBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach the producer's immutable input generation when all functions
    /// and attachments are complete. Mutating the model clears this binding.
    pub fn bind_origin<T: Send + Sync + 'static>(&mut self, origin: Arc<T>) {
        self.origin = Some(origin);
    }

    /// Shares the functions of another twin: a function of the builder
    /// that has the identifier and the content of a function of
    /// `functions` gives place to that function.
    pub fn share(&mut self, functions: Arc<Functions>) -> &mut Self {
        for f in &mut self.functions {
            if let Some(old) = functions.get(f.id()).filter(|old| old.same(f.as_ref())) {
                *f = old.clone();
            }
        }
        self.shared_base = Weak::new();
        self.shared = Some(functions);
        self
    }

    /// Reuse an immutable predicate base while the source twin is alive.
    /// Each run still creates its own scratch arena with its own limits.
    pub fn share_twin(&mut self, twin: &Twin) -> &mut Self {
        self.share(twin.shared_functions());
        self.shared_base = Arc::downgrade(twin.set_base());
        self
    }

    /// Adds a function. Its tables give up their room beyond their length.
    pub fn add(&mut self, mut f: impl NetFunction + 'static) -> &mut Self {
        f.shrink_to_fit();
        self.add_arc(Arc::new(f))
    }

    pub fn add_arc(&mut self, f: Arc<dyn NetFunction>) -> &mut Self {
        self.add_held(f);
        self
    }

    /// Adds a function, and gives the function that the builder holds in
    /// its place: the function of the shared twin with the identifier and
    /// the content of `f`, else `f`.
    pub fn add_held(&mut self, f: Arc<dyn NetFunction>) -> Arc<dyn NetFunction> {
        let held = self.shared.as_ref().and_then(|s| s.get(f.id()));
        let f = match held {
            Some(old)
                if std::ptr::addr_eq(Arc::as_ptr(old), Arc::as_ptr(&f)) || old.same(f.as_ref()) =>
            {
                old.clone()
            }
            _ => f,
        };
        self.origin = None;
        self.functions.push(f.clone());
        f
    }

    /// Replaces each function for which `f` gives another function. A new
    /// function with the identifier and the content of a function of the
    /// shared twin gives place to that function.
    pub fn replace(
        &mut self,
        mut f: impl FnMut(&dyn NetFunction) -> Option<Arc<dyn NetFunction>>,
    ) -> &mut Self {
        for slot in &mut self.functions {
            if let Some(new) = f(slot.as_ref()) {
                let held = self
                    .shared
                    .as_ref()
                    .and_then(|s| s.get(new.id()))
                    .filter(|old| old.same(new.as_ref()))
                    .cloned();
                self.origin = None;
                *slot = held.unwrap_or(new);
            }
        }
        self
    }

    pub fn endpoint(&mut self, e: Endpoint) -> &mut Self {
        self.origin = None;
        self.endpoints.push(e);
        self
    }

    pub fn attachment(&mut self, a: AttachmentRecord) -> &mut Self {
        self.origin = None;
        self.attachments.push(a);
        self
    }

    pub fn edge_interface(&mut self, e: EdgeInterface) -> &mut Self {
        self.origin = None;
        self.edges.push(e);
        self
    }

    /// Refuse a partial routing table when even its unknown rows cannot fit.
    pub fn reject_routing_limit(&mut self, reason: impl Into<String>) {
        self.routing_limit = Some(reason.into());
    }

    /// Each pass has independently resolved ingress, adjacencies, routes,
    /// endpoints and policy. Do not mix the graphs at a next-hop lookup.
    pub fn select_links(
        &mut self,
        first: LinkAssignment,
        others: Vec<(LinkAssignment, TwinBuilder)>,
    ) {
        self.origin = None;
        self.selection = Some(first);
        self.alternatives = others;
    }

    /// Builds the twin. Reject missing routing results before allocating a
    /// packet set base. Report validation errors in a fixed order.
    pub fn build(self) -> Result<Twin, Vec<BuildError>> {
        if let Some(reason) = self.routing_limit {
            return Err(vec![BuildError::RoutingBudget(reason)]);
        }
        let mut errors = Vec::new();
        let mut functions = Functions::new();
        for f in self.functions {
            let id = f.id().clone();
            if functions.insert(id.clone(), f).is_some() {
                errors.push(BuildError::DuplicateFunction(id));
            }
        }
        let mut ingress: BTreeMap<(DeviceId, InterfaceId), FunctionId> = BTreeMap::new();
        for (id, f) in &functions {
            if let (Some(d), Some(i)) = (f.device(), f.ingress_interface()) {
                let k = (d.clone(), i.clone());
                if ingress.insert(k, id.clone()).is_some() {
                    errors.push(BuildError::DuplicateIngress {
                        device: d.clone(),
                        interface: i.clone(),
                    });
                }
            }
        }
        let named = self
            .attachments
            .iter()
            .map(|a| (&a.device, &a.interface))
            .chain(self.edges.iter().map(|e| (&e.device, &e.interface)));
        for (d, i) in named {
            if !ingress.contains_key(&(d.clone(), i.clone())) {
                errors.push(BuildError::UnknownInterface {
                    device: d.clone(),
                    interface: i.clone(),
                });
            }
        }
        let mut owners = BTreeMap::<IpAddr, Owners>::new();
        let mut endpoints = BTreeMap::new();
        for e in self.endpoints {
            let id = e.id.clone();
            for &address in &e.addresses {
                owners
                    .entry(address)
                    .and_modify(|ids| ids.insert(&id))
                    .or_insert_with(|| Owners::One(id.clone()));
            }
            if endpoints.insert(id.clone(), e).is_some() {
                errors.push(BuildError::DuplicateEndpoint(id));
            }
        }
        let mut successors: BTreeMap<FunctionId, Vec<FunctionId>> = BTreeMap::new();
        for (id, f) in &functions {
            let mut s = f.successors();
            s.sort();
            s.dedup();
            for to in &s {
                if !functions.contains_key(to) {
                    errors.push(BuildError::UnknownSuccessor {
                        from: id.clone(),
                        to: to.clone(),
                    });
                }
            }
            s.retain(|to| functions.contains_key(to));
            successors.insert(id.clone(), s);
        }
        errors.extend(validate_composition(&functions, &successors));
        // Predicate order follows function ID. A changed, added or removed
        // predicate producer (including a profile change) forces compilation.
        // Bit layout and predicate semantics are fixed by this executable.
        let held = self.shared_base.upgrade().filter(|_| {
            let Some(shared) = &self.shared else {
                return false;
            };
            let compatible = |a: &Functions, b: &Functions| {
                a.iter().all(|(id, f)| {
                    b.get(id).is_some_and(|other| Arc::ptr_eq(f, other))
                        || f.predicates().is_empty()
                })
            };
            compatible(shared, &functions) && compatible(&functions, shared)
        });
        let compiled = held.map_or_else(
            || SetBase::build(functions.values().flat_map(|f| f.predicates())),
            Ok,
        );
        let base = match compiled {
            Ok(b) => Some(b),
            Err(e) => {
                errors.push(BuildError::SetBase(e.to_string()));
                None
            }
        };
        if let (true, Some(base)) = (errors.is_empty(), base) {
            let mut attachments = self.attachments;
            attachments.sort();
            attachments.dedup();
            attachments.shrink_to_fit();
            let mut edges = self.edges;
            edges.sort();
            edges.dedup();
            edges.shrink_to_fit();
            let ingress_table = ingress_table(&attachments, &edges, &ingress);
            let mut twin = Twin {
                selection: self.selection,
                alternatives: Vec::new(),
                origin: self.origin,
                ingress_table,
                functions: Arc::new(functions),
                successors,
                owners,
                endpoints,
                ingress,
                attachments,
                edges,
                base,
            };
            for (selection, mut builder) in self.alternatives {
                rsim_core::work::tick();
                builder.share_twin(&twin);
                let mut other = builder.build()?;
                other.selection = Some(selection);
                twin.alternatives.push(other);
            }
            Ok(twin)
        } else {
            errors.sort();
            errors.dedup();
            Err(errors)
        }
    }
}

/// A reachable must-analysis over the function graph using bitmasks over
/// [`ContextAttr::ALL`]. Every entry point (no predecessor or an ingress
/// interface) starts with no attributes set.
fn validate_composition(
    functions: &BTreeMap<FunctionId, Arc<dyn NetFunction>>,
    successors: &BTreeMap<FunctionId, Vec<FunctionId>>,
) -> Vec<BuildError> {
    let ids: Vec<&FunctionId> = functions.keys().collect();
    let n = ids.len();
    let index_of: BTreeMap<&FunctionId, usize> =
        ids.iter().enumerate().map(|(i, id)| (*id, i)).collect();
    let mask = |attrs: Vec<ContextAttr>| attrs.into_iter().fold(0u16, |m, a| m | a.bit());
    // Each entry holds the successor and the masks of the attributes that
    // the edge provides and clears.
    let mut succs: Vec<Vec<(usize, u16, u16)>> = vec![Vec::new(); n];
    let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (from, tos) in successors {
        let u = index_of[from];
        let f = &functions[from];
        let mut indexed = f.provided_by_successor();
        for to in tos {
            let v = index_of[to];
            let provides = indexed.remove(to).unwrap_or_else(|| f.provides_to(to));
            succs[u].push((v, mask(provides), mask(f.clears_to(to))));
            preds[v].push(u);
        }
    }
    let is_entry: Vec<bool> = (0..n)
        .map(|i| preds[i].is_empty() || functions[ids[i]].ingress_interface().is_some())
        .collect();
    let mut reachable = vec![false; n];
    let mut queue = VecDeque::new();
    for (i, &entry) in is_entry.iter().enumerate() {
        if entry {
            reachable[i] = true;
            queue.push_back(i);
        }
    }
    while let Some(u) = queue.pop_front() {
        for &(v, _, _) in &succs[u] {
            if !reachable[v] {
                reachable[v] = true;
                queue.push_back(v);
            }
        }
    }
    let enters: Vec<bool> = ids
        .iter()
        .map(|id| functions[*id].enters_device())
        .collect();
    let out_of = |i: usize, input: u16, provides: u16, clears: u16| -> u16 {
        let mut o = if enters[i] {
            input & ContextAttr::cross_device_mask()
        } else {
            input
        };
        o &= !clears;
        o |= provides;
        o
    };
    let all = ContextAttr::all_mask();
    let mut avail: Vec<u16> = reachable
        .iter()
        .zip(&is_entry)
        .map(|(&r, &e)| if !r || e { 0 } else { all })
        .collect();
    let mut in_queue = vec![false; n];
    for (i, &r) in reachable.iter().enumerate() {
        if r {
            queue.push_back(i);
            in_queue[i] = true;
        }
    }
    while let Some(u) = queue.pop_front() {
        in_queue[u] = false;
        for &(v, provides, clears) in &succs[u] {
            if !reachable[v] || is_entry[v] {
                continue;
            }
            let next = avail[v] & out_of(u, avail[u], provides, clears);
            if next != avail[v] {
                avail[v] = next;
                if !in_queue[v] {
                    in_queue[v] = true;
                    queue.push_back(v);
                }
            }
        }
    }
    let mut errors = Vec::new();
    for (i, &id) in ids.iter().enumerate() {
        if !reachable[i] {
            continue;
        }
        let f = &functions[id];
        for attr in f.requires() {
            if avail[i] & attr.bit() != 0 {
                continue;
            }
            let via = preds[i]
                .iter()
                .copied()
                .find(|&p| {
                    reachable[p]
                        && succs[p].iter().any(|&(v, provides, clears)| {
                            v == i && out_of(p, avail[p], provides, clears) & attr.bit() == 0
                        })
                })
                .map(|p| ids[p].clone());
            errors.push(BuildError::MissingContext {
                function: id.clone(),
                attribute: attr,
                via,
            });
        }
    }
    errors
}

pub(crate) enum Owners {
    One(EndpointId),
    Shared(BTreeSet<EndpointId>),
}

impl Owners {
    fn insert(&mut self, id: &EndpointId) {
        match self {
            Self::One(old) if old != id => {
                *self = Self::Shared(BTreeSet::from([old.clone(), id.clone()]));
            }
            Self::Shared(ids) => {
                ids.insert(id.clone());
            }
            _ => {}
        }
    }
}

/// The compiled twin of one version. It is immutable, so queries can run in
/// parallel on many threads.
pub struct Twin {
    pub(crate) selection: Option<LinkAssignment>,
    alternatives: Vec<Twin>,
    origin: Option<Arc<dyn std::any::Any + Send + Sync>>,
    pub(crate) successors: BTreeMap<FunctionId, Vec<FunctionId>>,
    functions: Arc<Functions>,
    pub(crate) owners: BTreeMap<IpAddr, Owners>,
    endpoints: BTreeMap<EndpointId, Endpoint>,
    ingress: BTreeMap<(DeviceId, InterfaceId), FunctionId>,
    attachments: Vec<AttachmentRecord>,
    edges: Vec<EdgeInterface>,
    base: Arc<SetBase>,
    ingress_table: TriePrefixTable<Vec<Candidate>>,
}

/// The candidates of each host address of a record and of each connected
/// network of an edge interface. The candidates of one interface join.
fn ingress_table(
    attachments: &[AttachmentRecord],
    edges: &[EdgeInterface],
    ingress: &BTreeMap<(DeviceId, InterfaceId), FunctionId>,
) -> TriePrefixTable<Vec<Candidate>> {
    let mut t: TriePrefixTable<Vec<Candidate>> = TriePrefixTable::new();
    let mut add = |p: Prefix,
                   device: &DeviceId,
                   interface: &InterfaceId,
                   record: bool,
                   spans: &[SourceSpan]| {
        let Some(f) = ingress.get(&(device.clone(), interface.clone())) else {
            return;
        };
        let mut v = t.get(&p).cloned().unwrap_or_default();
        match v
            .iter_mut()
            .find(|c| c.device == *device && c.interface == *interface && c.record == record)
        {
            Some(c) => {
                for s in spans {
                    if !c.spans.contains(s) {
                        c.spans.push(s.clone());
                    }
                }
            }
            None => v.push(Candidate {
                device: device.clone(),
                interface: interface.clone(),
                function: f.clone(),
                record,
                spans: spans.to_vec(),
            }),
        }
        t.insert(p, v);
    };
    for a in attachments {
        add(
            Prefix::host(a.address),
            &a.device,
            &a.interface,
            true,
            &a.provenance,
        );
    }
    for e in edges {
        for n in &e.networks {
            add(*n, &e.device, &e.interface, false, &e.provenance);
        }
    }
    // Copy connected-network candidates from each covering supernet onto each
    // covered edge network.
    let net_entries: Vec<(Prefix, Vec<Candidate>)> = t
        .entries()
        .into_iter()
        .filter_map(|(p, cs)| {
            let nets: Vec<Candidate> = cs.iter().filter(|c| !c.record).cloned().collect();
            (!nets.is_empty()).then_some((p, nets))
        })
        .collect();
    // The index of each edge network in `net_entries`. The supernets of a
    // network merge in that order.
    let index: BTreeMap<Prefix, usize> = net_entries
        .iter()
        .enumerate()
        .map(|(i, (p, _))| (*p, i))
        .collect();
    for (p, _) in &net_entries {
        let mut merged = t.get(p).cloned().unwrap_or_default();
        let mut changed = false;
        let mut supernets: Vec<usize> = (0..p.len())
            .filter_map(|len| index.get(&Prefix::new(p.addr(), len)).copied())
            .collect();
        supernets.sort_unstable();
        for i in supernets {
            for c in &net_entries[i].1 {
                if !merged
                    .iter()
                    .any(|m| !m.record && m.device == c.device && m.interface == c.interface)
                {
                    merged.push(c.clone());
                    changed = true;
                }
            }
        }
        if changed {
            merged.sort_by(|a, b| (&a.device, &a.interface).cmp(&(&b.device, &b.interface)));
            t.insert(*p, merged);
        }
    }
    for cs in t.values_mut() {
        for c in cs.iter_mut() {
            c.spans.shrink_to_fit();
        }
        cs.shrink_to_fit();
    }
    t.shrink_to_fit();
    t
}

impl Twin {
    /// Other mutually exclusive forwarding graphs. Functions and the
    /// frozen predicate base are shared where the inputs agree.
    pub fn alternatives(&self) -> &[Twin] {
        &self.alternatives
    }

    pub fn link_assignment(&self) -> Option<&LinkAssignment> {
        self.selection.as_ref()
    }

    /// The generation bound by the producer, if the model was left intact.
    pub fn origin<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        self.origin.as_ref()?.clone().downcast::<T>().ok()
    }

    /// An empty builder that can reuse this twin's unchanged functions and predicates.
    pub fn held_builder(&self) -> TwinBuilder {
        let mut builder = TwinBuilder::new();
        builder.share_twin(self);
        builder
    }

    /// The ingress candidates by source prefix.
    pub fn ingress_table(&self) -> &TriePrefixTable<Vec<Candidate>> {
        &self.ingress_table
    }

    /// The ingress function of an interface.
    pub fn ingress(&self, device: &DeviceId, interface: &InterfaceId) -> Option<&FunctionId> {
        self.ingress.get(&(device.clone(), interface.clone()))
    }

    /// The registered ingress pairs whose device starts with the given
    /// text. The keys are ordered first by device, then by interface.
    pub fn ingress_points(
        &self,
        device_prefix: &str,
    ) -> impl Iterator<Item = &(DeviceId, InterfaceId)> {
        let start = (DeviceId::new(device_prefix), InterfaceId::new(""));
        self.ingress
            .range(start..)
            .map(|(key, _)| key)
            .take_while(move |(d, _)| d.as_str().starts_with(device_prefix))
    }

    /// The attachment records, in a fixed order.
    pub fn attachments(&self) -> &[AttachmentRecord] {
        &self.attachments
    }

    /// The edge interfaces, in a fixed order.
    pub fn edge_interfaces(&self) -> &[EdgeInterface] {
        &self.edges
    }

    /// The frozen base of the packet sets.
    pub fn set_base(&self) -> &Arc<SetBase> {
        &self.base
    }

    /// A new arena for the packet sets of one query. Its tables start empty.
    pub fn arena(&self, budget: Option<usize>) -> Arc<SetArena> {
        SetArena::new(&self.base, budget)
    }

    /// A new arena for one run of a query of the mode `mode`. Its tables
    /// start with room for [`PATH_RUN_ROOM`] nodes for a path query and
    /// [`SET_RUN_ROOM`] nodes for a set query, at most the budget, and grow
    /// with the nodes of the run.
    pub fn run_arena(&self, budget: Option<usize>, mode: Mode) -> Arc<SetArena> {
        let room = match mode {
            Mode::Path => PATH_RUN_ROOM,
            Mode::Set => SET_RUN_ROOM,
        };
        SetArena::with_room(&self.base, budget, room)
    }

    /// The fault of the frozen base, if its validation fails.
    pub fn validate(&self) -> Result<(), DdError> {
        self.base.validate()
    }

    pub fn function(&self, id: &FunctionId) -> Option<&Arc<dyn NetFunction>> {
        self.functions.get(id)
    }

    /// Resolve a shared address only when the original attachment selects
    /// one host and every competing owner has a known attachment elsewhere.
    pub(crate) fn sender(&self, address: IpAddr, ingress: &Ingress) -> Option<&EndpointId> {
        let ids = match self.owners.get(&address)? {
            Owners::One(id) => return Some(id),
            Owners::Shared(ids) => ids,
        };
        let Ingress::Found {
            device, interface, ..
        } = ingress
        else {
            return None;
        };
        let start = self.attachments.partition_point(|a| a.address < address);
        let mut located = BTreeSet::new();
        let mut selected = None;
        for a in self.attachments[start..]
            .iter()
            .take_while(|a| a.address == address)
        {
            let Some(id) = ids.iter().find(|id| id.as_str() == a.host) else {
                continue;
            };
            located.insert(id);
            if &a.device == device && &a.interface == interface {
                if selected.is_some_and(|s| s != id) {
                    return None;
                }
                selected = Some(id);
            }
        }
        selected.filter(|_| located.len() == ids.len())
    }

    pub fn endpoint(&self, id: &EndpointId) -> Option<&Endpoint> {
        self.endpoints.get(id)
    }

    pub fn functions(&self) -> impl Iterator<Item = &Arc<dyn NetFunction>> {
        self.functions.values()
    }

    /// The functions that declare each dependency in `reads`, in order. A
    /// function that declares no dependency is in no list.
    pub fn readers(&self) -> BTreeMap<Dependency, Vec<FunctionId>> {
        let mut out: BTreeMap<Dependency, Vec<FunctionId>> = BTreeMap::new();
        for (id, f) in self.functions.iter() {
            for d in f.reads() {
                let list = out.entry(d).or_default();
                if list.last() != Some(id) {
                    list.push(id.clone());
                }
            }
        }
        out
    }

    /// The functions of the twin, for [`TwinBuilder::share`].
    pub fn shared_functions(&self) -> Arc<Functions> {
        self.functions.clone()
    }

    /// The identifiers of the functions that `other` does not hold as the
    /// same allocation, in order.
    pub fn not_shared_with(&self, other: &Twin) -> Vec<FunctionId> {
        self.functions
            .iter()
            .filter(|(id, f)| {
                other
                    .functions
                    .get(*id)
                    .is_none_or(|o| !std::ptr::addr_eq(Arc::as_ptr(f), Arc::as_ptr(o)))
            })
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// The device identifiers, in identifier order.
    pub fn devices(&self) -> Vec<DeviceId> {
        let devices: BTreeSet<&DeviceId> =
            self.functions.values().filter_map(|f| f.device()).collect();
        devices.into_iter().cloned().collect()
    }

    /// The endpoints, in identifier order.
    pub fn endpoints(&self) -> impl Iterator<Item = &Endpoint> {
        self.endpoints.values()
    }

    pub fn function_count(&self) -> usize {
        self.functions.len()
    }

    pub fn device_count(&self) -> usize {
        let devices: BTreeSet<_> = self
            .functions
            .values()
            .filter_map(|f| f.device().cloned())
            .collect();
        devices.len()
    }
}

impl fmt::Debug for Twin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Twin")
            .field("functions", &self.functions.len())
            .field("endpoints", &self.endpoints.len())
            .field("attachments", &self.attachments.len())
            .finish()
    }
}
