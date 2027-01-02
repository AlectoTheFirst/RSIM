//! A forwarding table: a prefix trie with interned next-hop groups and
//! compact provenance.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use rsim_core::{
    AddrField, GroupPartition, PacketSet, Prefix, PrefixTable, ReasonCode, RibGuardFlag,
    SourceSpan, TriePrefixTable,
};

use crate::routing::{Route, RouteKind, RouteNextHop, RouteProtocol, Withdrawal};

/// The forwarding result of a route: its forwarding kind, its next hops in
/// the fixed order of the alternatives, and for a route with no next hop
/// the reason that its packets are unknown. Routes with the same group
/// forward the same packets the same way. A learned route has the kind
/// `Static`, so it shares the group of a static route with the same next
/// hops; its protocol is a column of its entry.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct NextHopGroup {
    pub kind: RouteKind,
    pub next_hops: Vec<RouteNextHop>,
    /// True if the forwarding group also has a discard alternative.
    pub discard: bool,
    /// Selection of this group depends on an aggregate or SVI.
    pub withdrawal: Option<Arc<Withdrawal>>,
    pub unknown: Option<(ReasonCode, String)>,
    /// The assumption of a selection of the next hops that is not collected.
    pub selection: Option<String>,
}

impl From<&Route> for NextHopGroup {
    fn from(route: &Route) -> Self {
        Self {
            kind: route.kind.forwarding(),
            next_hops: route.next_hops().to_vec(),
            discard: route.has_discard(),
            withdrawal: route.withdrawal.clone(),
            unknown: route.unknown_code().map(|(c, why)| (c, why.to_string())),
            selection: route.selection().map(str::to_string),
        }
    }
}

const NONE: u32 = u32::MAX;

/// The first span of a route when it has 1 line: an interned file and the
/// line. A route keeps each other span in a side map.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Span {
    file: u32,
    line: u32,
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Entry {
    group: u32,
    span: Span,
    protocol: Option<RouteProtocol>,
    guard: RibGuardFlag,
}

/// The summary of a trie node: the number of entries in its subtree and
/// the group of each of them, if they all have one group.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Summary {
    count: u32,
    uniform: u32,
    /// Guard flags in the subtree. A uniform next hop does not imply
    /// that every prefix in the group had the same guard result.
    guards: u8,
}

/// A forwarding table. Each route holds the number of its next-hop group
/// and its provenance, so a full internet table stays small. The index of
/// the entry of a prefix in the trie is the index of its route in
/// `entries`.
#[derive(Debug, Default)]
pub struct Fib {
    /// Multicast forwarding depends on a route table that was not collected.
    pub(crate) missing_multicast: bool,
    trie: TriePrefixTable<()>,
    entries: Vec<Entry>,
    groups: Vec<NextHopGroup>,
    group_ids: BTreeMap<NextHopGroup, u32>,
    /// A replacement may have retired an interned group or file.
    replaced: bool,
    files: Vec<Arc<str>>,
    file_ids: BTreeMap<Arc<str>, u32>,
    extra_spans: BTreeMap<u32, Vec<SourceSpan>>,
    summary: OnceLock<Vec<Summary>>,
    computed_only: Vec<Prefix>,
    guard_index: OnceLock<TriePrefixTable<bool>>,
}

/// One route borrowed from a FIB. The kind includes the original protocol
/// even if several protocols share the forwarding group.
#[derive(Clone, Copy)]
pub struct RouteRef<'a> {
    pub prefix: Prefix,
    pub kind: RouteKind,
    pub group: &'a NextHopGroup,
    table: &'a Fib,
    id: u32,
}

impl RouteRef<'_> {
    /// Expand the compact first span and preserve the order of the rest.
    pub fn spans(&self) -> impl Iterator<Item = SourceSpan> + '_ {
        let span = self.table.entries[self.id as usize].span;
        (span.file != NONE)
            .then(|| self.table.first_span(span))
            .into_iter()
            .chain(
                self.table
                    .extra_spans
                    .get(&self.id)
                    .into_iter()
                    .flatten()
                    .cloned(),
            )
    }
}

impl PartialEq for Fib {
    /// The equality of the routes and of their order of insertion. The
    /// summary is not compared.
    fn eq(&self, other: &Self) -> bool {
        let Fib {
            missing_multicast,
            trie,
            entries,
            groups,
            group_ids,
            replaced: _,
            files,
            file_ids,
            extra_spans,
            summary: _,
            computed_only,
            guard_index: _,
        } = self;
        *computed_only == other.computed_only
            && *missing_multicast == other.missing_multicast
            && *trie == other.trie
            && *entries == other.entries
            && *groups == other.groups
            && *group_ids == other.group_ids
            && *files == other.files
            && *file_ids == other.file_ids
            && *extra_spans == other.extra_spans
    }
}

impl Clone for Fib {
    fn clone(&self) -> Self {
        Fib {
            missing_multicast: self.missing_multicast,
            trie: self.trie.clone(),
            entries: self.entries.clone(),
            groups: self.groups.clone(),
            group_ids: self.group_ids.clone(),
            replaced: self.replaced,
            files: self.files.clone(),
            file_ids: self.file_ids.clone(),
            extra_spans: self.extra_spans.clone(),
            summary: OnceLock::new(),
            computed_only: self.computed_only.clone(),
            guard_index: OnceLock::new(),
        }
    }
}

impl FromIterator<(Prefix, Route)> for Fib {
    fn from_iter<I: IntoIterator<Item = (Prefix, Route)>>(iter: I) -> Self {
        let mut f = Fib::new();
        for (p, r) in iter {
            f.insert(p, r);
        }
        f
    }
}

/// The routes of one group in a split of a packet set.
#[derive(Clone, Debug)]
pub struct GroupRoutes<'a> {
    pub group: &'a NextHopGroup,
    /// The number of routes that the packets of the group matched. If
    /// `exact` is false, it is an upper bound: the split gave a whole
    /// subtree to the group, and the packets can touch fewer routes of it.
    pub count: usize,
    pub exact: bool,
    /// The first routes, in prefix order, at most the asked number.
    pub sample: Vec<Prefix>,
    /// The protocol of each route of the sample that a routing protocol
    /// gave.
    pub protocols: Vec<Option<RouteProtocol>>,
    /// The RIB guard result of each route of the sample.
    pub guards: Vec<RibGuardFlag>,
    /// True if a route of the group differs from the collected route.
    pub differs: bool,
    /// True if every route selected by the packets passed comparison.
    pub matches_collected: bool,
    /// The provenance of the routes of the sample.
    pub spans: Vec<SourceSpan>,
    pub packets: PacketSet,
}

/// Remove unused interned values and rewrite their references. Retain
/// the first-use order of the surviving values and the original entries
/// and trie order. An absent span never references a file.
fn retain_used<T: Ord>(
    entries: &mut [Entry],
    field: fn(&mut Entry) -> &mut u32,
    values: &mut Vec<T>,
    ids: &mut BTreeMap<T, u32>,
) {
    if values.is_empty() {
        return;
    }
    let mut remap = vec![NONE; values.len()];
    for entry in &mut *entries {
        let id = *field(entry);
        if id != NONE {
            remap[id as usize] = 0;
        }
    }
    let mut next = 0;
    let mut used = remap.iter_mut();
    values.retain(|_| {
        let id = used.next().expect("one slot per interned value");
        if *id == NONE {
            return false;
        }
        *id = next;
        next += 1;
        true
    });
    if values.len() == remap.len() {
        return;
    }
    ids.retain(|_, id| {
        *id = remap[*id as usize];
        *id != NONE
    });
    for entry in entries {
        let id = field(entry);
        if *id != NONE {
            *id = remap[*id as usize];
        }
    }
}

impl Fib {
    pub fn new() -> Self {
        Fib::default()
    }

    /// Mark the multicast routes of this VRF as uncollected.
    pub fn mark_missing_multicast(&mut self) {
        self.missing_multicast = true;
    }

    fn intern_file(&mut self, file: &Arc<str>) -> u32 {
        if let Some(i) = self.file_ids.get(file) {
            return *i;
        }
        let i = u32::try_from(self.files.len()).expect("too many files");
        self.files.push(file.clone());
        self.file_ids.insert(file.clone(), i);
        i
    }

    fn intern_group(&mut self, g: NextHopGroup) -> u32 {
        if let Some(i) = self.group_ids.get(&g) {
            return *i;
        }
        let i = u32::try_from(self.groups.len()).expect("too many groups");
        self.groups.push(g.clone());
        self.group_ids.insert(g, i);
        i
    }

    /// Inserts a route. A route of the same prefix is replaced.
    pub fn insert(&mut self, prefix: Prefix, route: Route) {
        self.summary = OnceLock::new();
        self.guard_index = OnceLock::new();
        let group = self.intern_group(NextHopGroup::from(&route));
        let protocol = route.kind.protocol();
        let mut spans = route.spans.into_iter().peekable();
        let span = match spans.next_if(|s| s.first_line == s.last_line) {
            Some(s) => Span {
                file: self.intern_file(&s.file),
                line: s.first_line,
            },
            None => Span {
                file: NONE,
                line: 0,
            },
        };
        let entry = Entry {
            group,
            span,
            protocol,
            guard: RibGuardFlag::NotChecked,
        };
        let id = match self.trie.index_of(&prefix) {
            Some(i) => {
                let old = std::mem::replace(&mut self.entries[i], entry);
                self.replaced |= old.group != group || old.span.file != span.file;
                // At least half the slots are unused at this threshold.
                // A scan is amortised over at least one table's worth of
                // distinct replacements. Append-only builds never scan.
                let threshold = self.entries.len().saturating_mul(2);
                if self.groups.len() >= threshold || self.files.len() >= threshold {
                    self.compact_interns();
                }
                i as u32
            }
            None => {
                let i = u32::try_from(self.entries.len()).expect("too many routes");
                self.entries.push(entry);
                self.trie.insert(prefix, ());
                i
            }
        };
        let rest: Vec<SourceSpan> = spans.collect();
        if rest.is_empty() {
            self.extra_spans.remove(&id);
        } else {
            self.extra_spans.insert(id, rest);
        }
    }

    /// Sets the RIB guard result of the route of `prefix`. A route that a
    /// later insert replaces gets `NotChecked`.
    pub fn set_guard(&mut self, prefix: &Prefix, flag: RibGuardFlag) {
        if let Some(i) = self.trie.index_of(prefix) {
            self.entries[i].guard = flag;
            self.summary = OnceLock::new();
        }
    }

    /// Record the prefixes that have a computed route and no collected
    /// route. They affect the comparison, never the forwarding decision.
    pub fn set_computed_only(&mut self, prefixes: impl Iterator<Item = Prefix>) {
        self.computed_only = prefixes.collect();
        self.computed_only.sort_unstable();
        self.guard_index = OnceLock::new();
    }

    /// The destinations where a computed-only route beats the collected
    /// longest match. A more specific collected route wins its own range.
    pub(crate) fn computed_difference(&self, input: &PacketSet) -> Option<PacketSet> {
        if self.computed_only.is_empty() {
            return None;
        }
        let index = self.guard_index.get_or_init(|| {
            let mut index = TriePrefixTable::default();
            for p in &self.computed_only {
                index.insert(*p, true);
            }
            for i in 0..self.entries.len() {
                let p = self.trie.entry(i).0;
                if index.longest_match(p.addr()).is_some() {
                    index.insert(p, false);
                }
            }
            index.shrink_to_fit();
            index
        });
        input
            .partition_by_group(AddrField::Dst, index, &|_, value| *value, &|_| None)
            .groups
            .into_iter()
            .find(|group| group.key)
            .map(|group| group.packets)
    }

    /// The RIB guard result of the route of `prefix`.
    pub fn guard(&self, prefix: &Prefix) -> Option<RibGuardFlag> {
        self.trie.index_of(prefix).map(|i| self.entries[i].guard)
    }

    pub fn len(&self) -> usize {
        self.trie.len()
    }

    pub fn is_empty(&self) -> bool {
        self.trie.is_empty()
    }

    /// Walk prefixes in numeric order without sorting the whole table or
    /// expanding any routes. Visiting an entry before its zero child puts
    /// the shorter prefix first when the two network addresses coincide.
    pub fn prefixes(&self) -> impl Iterator<Item = Prefix> + '_ {
        self.walk().map(|(prefix, _)| prefix)
    }

    fn walk(&self) -> impl Iterator<Item = (Prefix, u32)> + '_ {
        let mut stack: Vec<_> = [true, false]
            .into_iter()
            .filter_map(|ipv6| self.trie.walk_root(ipv6))
            .collect();
        std::iter::from_fn(move || {
            loop {
                let node = self.trie.walk_node(stack.pop()?);
                stack.extend(node.children.into_iter().rev().flatten());
                if let Some((id, p, _)) = node.entry {
                    return Some((p, id as u32));
                }
            }
        })
    }

    fn borrowed(&self, prefix: Prefix, id: u32) -> RouteRef<'_> {
        let (kind, group) = self.forwarding(id);
        RouteRef {
            prefix,
            kind,
            group,
            table: self,
            id,
        }
    }

    /// The exact route, without copying its forwarding group or spans.
    pub fn get_ref(&self, prefix: &Prefix) -> Option<RouteRef<'_>> {
        let id = self.trie.index_of(prefix)?;
        Some(self.borrowed(*prefix, id as u32))
    }

    /// Borrow each route in prefix order using only the trie walk stack.
    pub fn ordered(&self) -> impl Iterator<Item = RouteRef<'_>> {
        self.walk().map(|(prefix, id)| self.borrowed(prefix, id))
    }

    /// The next-hop groups, in the order of their first use.
    pub fn groups(&self) -> &[NextHopGroup] {
        &self.groups
    }

    /// The next-hop groups referenced by at least one current route entry.
    pub fn active_groups(&self) -> Vec<&NextHopGroup> {
        if !self.replaced {
            return self.groups.iter().collect();
        }
        let mut used = vec![false; self.groups.len()];
        for e in &self.entries {
            used[e.group as usize] = true;
        }
        self.groups
            .iter()
            .enumerate()
            .filter_map(|(i, g)| used[i].then_some(g))
            .collect()
    }

    /// Whether a current route mentions a source file with this prefix.
    /// Interned files can outlive a replaced route. A match in the file
    /// list must still be used by a live entry.
    pub fn has_source_prefix(&self, prefix: &str) -> bool {
        (self.files.iter().any(|f| f.starts_with(prefix))
            && self.entries.iter().any(|e| {
                e.span.file != NONE && self.files[e.span.file as usize].starts_with(prefix)
            }))
            || self
                .extra_spans
                .values()
                .flatten()
                .any(|s| s.file.starts_with(prefix))
            || self.replacement_spans().any(|s| s.file.starts_with(prefix))
    }

    fn replacement_spans(&self) -> impl Iterator<Item = &SourceSpan> {
        self.entries
            .iter()
            .filter_map(|e| self.groups[e.group as usize].withdrawal.as_deref())
            .flat_map(Withdrawal::replacements)
            .flat_map(|(_, r)| &r.spans)
    }

    /// Calls `f` with the provenance of each route.
    pub fn each_span(&self, f: &mut dyn FnMut(&SourceSpan)) {
        for e in &self.entries {
            if e.span.file != NONE {
                f(&self.first_span(e.span));
            }
        }
        for s in self.extra_spans.values().flatten() {
            f(s);
        }
        self.replacement_spans().for_each(f);
    }

    fn first_span(&self, s: Span) -> SourceSpan {
        SourceSpan {
            file: self.files[s.file as usize].clone(),
            first_line: s.line,
            last_line: s.line,
        }
    }

    fn spans_of(&self, id: u32) -> Vec<SourceSpan> {
        let e = self.entries[id as usize];
        let mut v = Vec::new();
        if e.span.file != NONE {
            v.push(self.first_span(e.span));
        }
        if let Some(x) = self.extra_spans.get(&id) {
            v.extend(x.iter().cloned());
        }
        v
    }

    /// The route of exactly a prefix.
    pub fn get(&self, prefix: &Prefix) -> Option<Route> {
        let id = self.trie.index_of(prefix)?;
        Some(self.route(id as u32))
    }

    fn forwarding(&self, id: u32) -> (RouteKind, &NextHopGroup) {
        let e = self.entries[id as usize];
        let g = &self.groups[e.group as usize];
        let kind = match e.protocol {
            Some(p) => RouteKind::Learned(p),
            None => g.kind,
        };
        (kind, g)
    }

    /// The original route kind and borrowed forwarding group in prefix
    /// order. Only the sorted prefix index is materialised.
    pub fn forwarding_entries(&self) -> impl Iterator<Item = (Prefix, (RouteKind, &NextHopGroup))> {
        self.sorted()
            .into_iter()
            .map(|(p, id)| (p, self.forwarding(id)))
    }

    fn route(&self, id: u32) -> Route {
        let (kind, g) = self.forwarding(id);
        match &g.unknown {
            Some((code, why)) => Route::unknown_with(kind, *code, why.clone(), self.spans_of(id)),
            None => {
                let mut r = Route::new(kind, g.next_hops.clone(), self.spans_of(id))
                    .with_discard(g.discard);
                r.selection = g.selection.clone();
                r.withdrawal = g.withdrawal.clone();
                r
            }
        }
    }

    /// The longest-prefix match of one address: the prefix and its group.
    pub fn lookup(&self, addr: std::net::IpAddr) -> Option<(Prefix, &NextHopGroup)> {
        let (p, id) = self.trie.longest_match_index(addr)?;
        Some((p, &self.groups[self.entries[id].group as usize]))
    }

    /// True if `other` holds the same prefixes, each with the same route
    /// and the same RIB guard result, and has the same multicast coverage.
    /// The order of insertion is not compared.
    pub fn same_routes(&self, other: &Fib) -> bool {
        let (a, b) = (self.sorted(), other.sorted());
        self.missing_multicast == other.missing_multicast
            && self.computed_only == other.computed_only
            && a.len() == b.len()
            && a.iter().zip(&b).all(|((p, x), (q, y))| {
                p == q
                    && self.entries[*x as usize].guard == other.entries[*y as usize].guard
                    && self.route(*x) == other.route(*y)
            })
    }

    /// The prefix and the entry index of each route, in prefix order.
    fn sorted(&self) -> Vec<(Prefix, u32)> {
        let mut v: Vec<(Prefix, u32)> = (0..self.entries.len())
            .map(|i| (self.trie.entry(i).0, i as u32))
            .collect();
        v.sort_by_key(|(p, _)| *p);
        v
    }

    /// All routes in prefix order.
    pub fn entries(&self) -> Vec<(Prefix, Route)> {
        self.sorted()
            .into_iter()
            .map(|(p, id)| (p, self.route(id)))
            .collect()
    }

    /// The bytes that the table holds, for the memory benchmark.
    pub fn heap_bytes(&self) -> usize {
        self.route_bytes()
            + self
                .guard_index
                .get()
                .map_or(0, TriePrefixTable::heap_bytes)
            + self
                .summary
                .get()
                .map_or(0, |s| s.capacity() * std::mem::size_of::<Summary>())
    }

    /// Reading a table may allocate both indexes. Charge them before the
    /// first read so that a query cannot change the cost of a later edit.
    pub(crate) fn cache_bytes(&self) -> usize {
        let guards = if self.computed_only.is_empty() {
            0
        } else {
            self.trie
                .compact_index_bytes::<bool>(self.computed_only.len())
        };
        self.route_bytes().saturating_add(guards).saturating_add(
            self.trie
                .node_count()
                .saturating_mul(std::mem::size_of::<Summary>()),
        )
    }

    /// Used and reserved bytes of each compacted allocation, in order of
    /// prefix index, route entries, next-hop groups and source file handles.
    /// The group and file counts exclude allocations behind their handles.
    pub fn storage_bytes(&self) -> [(usize, usize); 4] {
        fn storage<T>(values: &Vec<T>) -> (usize, usize) {
            (
                std::mem::size_of_val(values.as_slice()),
                values.capacity() * std::mem::size_of::<T>(),
            )
        }
        [
            (
                self.trie.compact_index_bytes::<()>(0),
                self.trie.heap_bytes(),
            ),
            storage(&self.entries),
            storage(&self.groups),
            storage(&self.files),
        ]
    }

    fn route_bytes(&self) -> usize {
        self.trie.heap_bytes()
            + self.computed_only.capacity() * std::mem::size_of::<Prefix>()
            + self.entries.capacity() * std::mem::size_of::<Entry>()
            + self.groups.capacity() * std::mem::size_of::<NextHopGroup>()
            + self
                .groups
                .iter()
                .map(|g| {
                    g.next_hops.capacity() * std::mem::size_of::<RouteNextHop>()
                        + g.withdrawal.as_ref().map_or(0, |w| w.retained_bytes())
                })
                .sum::<usize>()
            + self.files.capacity() * std::mem::size_of::<Arc<str>>()
            + self
                .extra_spans
                .values()
                .map(|v| {
                    std::mem::size_of::<(u32, Vec<SourceSpan>)>()
                        + v.capacity() * std::mem::size_of::<SourceSpan>()
                })
                .sum::<usize>()
    }

    fn compact_interns(&mut self) {
        if !std::mem::take(&mut self.replaced) {
            return;
        }
        // The summary records interned group numbers.
        self.summary = OnceLock::new();
        retain_used(
            &mut self.entries,
            |e| &mut e.group,
            &mut self.groups,
            &mut self.group_ids,
        );
        retain_used(
            &mut self.entries,
            |e| &mut e.span.file,
            &mut self.files,
            &mut self.file_ids,
        );
    }

    /// Retire obsolete groups and files at the builder boundary, then
    /// free vector capacity beyond the length of the live data.
    pub fn shrink_to_fit(&mut self) {
        self.compact_interns();
        self.trie.shrink_to_fit();
        self.entries.shrink_to_fit();
        self.groups.shrink_to_fit();
        self.files.shrink_to_fit();
    }

    /// The number of elements of room beyond the length, summed over the
    /// trie, the entries, the groups and the files.
    pub fn spare_capacity(&self) -> usize {
        self.trie.spare_capacity()
            + (self.entries.capacity() - self.entries.len())
            + (self.groups.capacity() - self.groups.len())
            + (self.files.capacity() - self.files.len())
    }

    /// The summary of each node, built at the first split of a set with
    /// more than one destination. A path query does not build it.
    fn summary(&self) -> &[Summary] {
        self.summary.get_or_init(|| {
            let mut out = vec![
                Summary {
                    count: 0,
                    uniform: NONE,
                    guards: 0,
                };
                self.trie.node_count()
            ];
            for v6 in [false, true] {
                if let Some(r) = self.trie.walk_root(v6) {
                    self.summarize(r, &mut out);
                }
            }
            out
        })
    }

    /// The summary of a node, from its children. The walk is iterative, so
    /// a deep trie does not use the stack.
    fn summarize(&self, root: u32, out: &mut [Summary]) {
        let mut stack = vec![(root, false)];
        while let Some((n, done)) = stack.pop() {
            let node = self.trie.walk_node(n);
            if !done {
                stack.push((n, true));
                for c in node.children.into_iter().flatten() {
                    stack.push((c, false));
                }
                continue;
            }
            let mut count = 0u32;
            // The groups of the subtree: the entry, then the children. NONE
            // stands for a child with mixed groups.
            let mut seen: Vec<u32> = Vec::new();
            let mut guards = 0;
            if let Some((id, _, _)) = node.entry {
                count += 1;
                let e = &self.entries[id];
                seen.push(e.group);
                guards |= 1 << (e.guard as u8);
            }
            for c in node.children.into_iter().flatten() {
                let s = out[c as usize];
                count += s.count;
                seen.push(s.uniform);
                guards |= s.guards;
            }
            let mixed = seen.contains(&NONE) || seen.windows(2).any(|w| w[0] != w[1]);
            let uniform = seen.first().copied();
            let uniform = match (mixed, uniform) {
                (false, Some(u)) => u,
                _ => NONE,
            };
            out[n as usize] = Summary {
                count,
                uniform,
                guards,
            };
        }
    }

    /// The deepest trie entry strictly above `target`, if any.
    fn ancestor_entry(&self, target: u32) -> Option<(Prefix, u32)> {
        let target_node = self.trie.walk_node(target);
        let mut n = self.trie.walk_root(!target_node.key.is_ipv4())?;
        let mut best: Option<(Prefix, u32)> = None;
        while n != target {
            let cur = self.trie.walk_node(n);
            if cur.depth >= target_node.depth {
                break;
            }
            if let Some((id, p, _)) = cur.entry {
                best = Some((p, id as u32));
            }
            let bit = match target_node.key {
                std::net::IpAddr::V4(a) => (u32::from(a) >> (31 - cur.depth)) & 1 != 0,
                std::net::IpAddr::V6(a) => (u128::from(a) >> (127 - cur.depth)) & 1 != 0,
            };
            n = cur.children[usize::from(bit)]?;
        }
        best
    }

    /// The prefixes in the subtree of `root` that are the longest-prefix match
    /// for at least 1 packet in `packets`. `out` keeps the smallest `max`
    /// entries in prefix order.
    fn subtree_matched(
        &self,
        root: u32,
        packets: &PacketSet,
        max: usize,
        out: &mut std::collections::BTreeMap<Prefix, u32>,
    ) {
        if max == 0 {
            return;
        }
        let root_node = self.trie.walk_node(root);
        let root_prefix = Prefix::new(root_node.key, root_node.depth);
        let ancestor = if root_node.entry.is_none() {
            self.ancestor_entry(root)
        } else {
            None
        };
        if out.len() >= max {
            let cutoff = *out.last_key_value().expect("non-empty").0;
            let need_ancestor = ancestor.is_some_and(|(p, _)| p < cutoff && !out.contains_key(&p));
            if root_prefix >= cutoff && !need_ancestor {
                return;
            }
        }
        if !packets.intersects_prefix(AddrField::Dst, &root_prefix) {
            return;
        }
        let initial = if packets.within_prefix(AddrField::Dst, &root_prefix) {
            packets.clone()
        } else {
            packets.in_prefix(AddrField::Dst, &root_prefix)
        };
        if initial.is_empty() {
            return;
        }
        let record = |entry: Option<(Prefix, u32)>,
                      out: &mut std::collections::BTreeMap<Prefix, u32>| {
            if let Some((p, id)) = entry {
                if out.contains_key(&p) {
                    return;
                }
                if out.len() < max {
                    out.insert(p, id);
                } else if p < *out.last_key_value().expect("non-empty").0 {
                    out.pop_last();
                    out.insert(p, id);
                }
            }
        };
        type WalkFrame = (u32, PacketSet, Option<(Prefix, u32)>);
        let mut stack: Vec<WalkFrame> = vec![(root, initial, ancestor)];
        while let Some((n, set, best)) = stack.pop() {
            if set.is_empty() {
                continue;
            }
            let node = self.trie.walk_node(n);
            let best = node.entry.map(|(id, p, _)| (p, id as u32)).or(best);
            if out.len() >= max {
                let cutoff = *out.last_key_value().expect("non-empty").0;
                let node_prefix = Prefix::new(node.key, node.depth);
                let need_best = best.is_some_and(|(bp, _)| bp < cutoff && !out.contains_key(&bp));
                if node_prefix >= cutoff && !need_best {
                    continue;
                }
            }
            let [c0, c1] = node.children;
            if c0.is_none() && c1.is_none() {
                record(best, out);
                continue;
            }
            let p0 = c0.map(|c| {
                let cn = self.trie.walk_node(c);
                Prefix::new(cn.key, cn.depth)
            });
            let p1 = c1.map(|c| {
                let cn = self.trie.walk_node(c);
                Prefix::new(cn.key, cn.depth)
            });
            let i0 = p0.is_some_and(|p| set.intersects_prefix(AddrField::Dst, &p));
            let i1 = p1.is_some_and(|p| set.intersects_prefix(AddrField::Dst, &p));
            match (i0, i1) {
                (false, false) => {
                    record(best, out);
                }
                (true, false) => {
                    let c = c0.expect("child 0 exists");
                    let p = p0.expect("child 0 prefix exists");
                    if set.within_prefix(AddrField::Dst, &p) {
                        stack.push((c, set, best));
                    } else {
                        let s0 = set.in_prefix(AddrField::Dst, &p);
                        let rem = set.difference(&s0);
                        if !rem.is_empty() {
                            record(best, out);
                        }
                        if !s0.is_empty() {
                            stack.push((c, s0, best));
                        }
                    }
                }
                (false, true) => {
                    let c = c1.expect("child 1 exists");
                    let p = p1.expect("child 1 prefix exists");
                    if set.within_prefix(AddrField::Dst, &p) {
                        stack.push((c, set, best));
                    } else {
                        let s1 = set.in_prefix(AddrField::Dst, &p);
                        let rem = set.difference(&s1);
                        if !rem.is_empty() {
                            record(best, out);
                        }
                        if !s1.is_empty() {
                            stack.push((c, s1, best));
                        }
                    }
                }
                (true, true) => {
                    let s0 = set.in_prefix(AddrField::Dst, &p0.expect("child 0 prefix exists"));
                    let s1 = set.in_prefix(AddrField::Dst, &p1.expect("child 1 prefix exists"));
                    let covered = s0.union(&s1);
                    let rem = set.difference(&covered);
                    if !rem.is_empty() {
                        record(best, out);
                    }
                    if !s1.is_empty() {
                        stack.push((c1.expect("child 1 exists"), s1, best));
                    }
                    if !s0.is_empty() {
                        stack.push((c0.expect("child 0 exists"), s0, best));
                    }
                }
            }
        }
    }

    /// Splits a packet set by the next-hop group and guard of its longest-prefix
    /// match on the destination. Each group has the number of its routes and
    /// the first `sample` of them in prefix order.
    pub fn split(
        &self,
        input: &PacketSet,
        sample: usize,
    ) -> (Vec<GroupRoutes<'_>>, PacketSet, PacketSet) {
        // A shared action can carry different evidence. The trie walker
        // also checks this key against the inherited fallback before
        // collapsing a subtree with no entry at its root.
        let key = |id: usize, _: &()| {
            let e = &self.entries[id];
            (e.group, 1u8 << (e.guard as u8))
        };
        let uniform = |n: u32| {
            let s = self.summary()[n as usize];
            (s.uniform != NONE && s.guards.is_power_of_two()).then_some((s.uniform, s.guards))
        };
        let part: GroupPartition<(u32, u8)> =
            input.partition_by_group(AddrField::Dst, &self.trie, &key, &uniform);
        let groups = part
            .groups
            .into_iter()
            .map(|g| {
                let mut routes: std::collections::BTreeMap<Prefix, u32> =
                    std::collections::BTreeMap::new();
                for i in &g.entries {
                    routes.insert(self.trie.entry(*i).0, *i as u32);
                }
                while routes.len() > sample {
                    routes.pop_last();
                }
                let exact = g.subtrees.is_empty();
                let (group, guards) = g.key;
                let mut count = g.entries.len();
                let mut subtrees: Vec<(Prefix, u32)> = g
                    .subtrees
                    .iter()
                    .map(|&n| {
                        let node = self.trie.walk_node(n);
                        (Prefix::new(node.key, node.depth), n)
                    })
                    .collect();
                subtrees.sort_by_key(|(p, _)| *p);
                for (_, n) in subtrees {
                    let summary = self.summary()[n as usize];
                    count += summary.count as usize;
                    self.subtree_matched(n, &g.packets, sample, &mut routes);
                }
                let routes: Vec<(Prefix, u32)> = routes.into_iter().collect();
                count = count.max(routes.len());
                GroupRoutes {
                    group: &self.groups[group as usize],
                    count,
                    exact,
                    differs: guards & (1 << (RibGuardFlag::DiffersFromCollected as u8)) != 0,
                    matches_collected: guards == 1 << (RibGuardFlag::MatchesCollected as u8),
                    spans: routes
                        .iter()
                        .flat_map(|(_, id)| self.spans_of(*id))
                        .collect(),
                    protocols: routes
                        .iter()
                        .map(|(_, id)| self.entries[*id as usize].protocol)
                        .collect(),
                    guards: routes
                        .iter()
                        .map(|(_, id)| self.entries[*id as usize].guard)
                        .collect(),
                    sample: routes.into_iter().map(|(p, _)| p).collect(),
                    packets: g.packets,
                }
            })
            .collect();
        (groups, part.unmatched, part.uncertain)
    }
}

#[cfg(test)]
mod tests {
    use rsim_core::{FieldValue, FunctionId, InterfaceId, Rewrite, SetArena, SetSpec};

    use super::*;

    #[test]
    fn multicast_coverage_distinguishes_tables_with_the_same_prefixes() {
        let mut f = Fib::new();
        let other = f.clone();
        f.mark_missing_multicast();
        assert_ne!(f, other);
        assert!(!f.same_routes(&other));
        assert_eq!(f.clone(), f);
        assert!(f.same_routes(&f.clone()));
    }

    fn route(iface: &str) -> Route {
        Route::new(
            RouteKind::Static,
            vec![RouteNextHop {
                interface: InterfaceId::new(iface),
                gateway: None,
                next: FunctionId::new(format!("r1/out/{iface}")),
            }],
            vec![SourceSpan::line("r1/routes", 1)],
        )
    }

    #[test]
    fn a_conditional_miss_is_distinct_from_a_discard_and_an_installed_route() {
        let p: Prefix = "198.51.100.0/24".parse().unwrap();
        let stable = route("Po3");
        let conditional = stable.clone().with_withdrawal("missing carrier");
        let discard = stable
            .clone()
            .with_discard(true)
            .with_selection("missing carrier");
        let mut table = Fib::new();
        for r in [&conditional, &discard, &stable, &conditional] {
            table.insert(p, r.clone());
            table.shrink_to_fit();
            assert_eq!(table.get(&p).as_ref(), Some(r));
            let (_, g) = table.lookup(p.addr()).unwrap();
            assert_eq!(g.withdrawal.is_some(), *r == conditional);
            assert_eq!(g.discard, *r == discard);
        }
    }

    #[test]
    fn a_conditional_group_retains_the_backup_and_its_own_evidence() {
        let p: Prefix = "198.51.100.0/24".parse().unwrap();
        let ordinary: Prefix = "203.0.113.0/24".parse().unwrap();
        let mut table = Fib::new();
        let mut learned = route("Ethernet1/7");
        learned.kind = RouteKind::Learned(RouteProtocol::Ospf);
        table.insert(ordinary, learned.clone());
        for port in ["Ethernet1/8", "Ethernet1/9", "Ethernet1/8"] {
            let mut backup = route(port);
            backup.spans = vec![SourceSpan::line(port, 3)];
            let r = route("Po3.10").with_link_choice(
                InterfaceId::new("Po3"),
                "unread membership",
                Some((p, backup)),
            );
            table.insert(p, r.clone());
            table.shrink_to_fit();
            assert_eq!(table.get(&ordinary), Some(learned.clone()));
            assert_eq!(table.get(&p), Some(r));
            let (_, group) = table.lookup(p.addr()).unwrap();
            assert_eq!(group.next_hops.len(), 1);
            assert_eq!(group.next_hops[0].interface.as_str(), "Po3.10");
            let w = group.withdrawal.as_ref().unwrap();
            assert_eq!(w.interface.as_str(), "Po3");
            assert!(w.description().contains(port));
            assert!(table.has_source_prefix(port));
            let mut evidence = Vec::new();
            table.each_span(&mut |s| evidence.push(s.clone()));
            assert_eq!(evidence.iter().filter(|s| s.first_line == 3).count(), 1);
            assert!(evidence.contains(&SourceSpan::line(port, 3)));
        }
    }

    #[test]
    fn repeated_replacement_bounds_groups_and_keeps_only_live_files() {
        let prefix: Prefix = "203.0.113.0/24".parse().unwrap();
        let mut table = Fib::new();
        let version = |i: u32| {
            let mut r = route(&format!("port-{i}"));
            r.spans = vec![SourceSpan::line(format!("routes-{i}"), i + 1)];
            r
        };
        for i in 0..128 {
            table.insert(prefix, version(i));
            assert_eq!(table.get(&prefix), Some(version(i)));
            assert_eq!(table.groups().len(), 1);
            assert_eq!(table.files.len(), 1);
        }
        let mut reference: Fib = [(prefix, version(127))].into_iter().collect();
        reference.shrink_to_fit();
        check_compaction(&mut table, &reference);
        assert_eq!(table, reference);
        assert_eq!(table.get(&prefix), Some(version(127)));
        assert_eq!(table.groups().len(), 1);
        assert_eq!(table.files.len(), 1);
        assert_eq!(&*table.files[0], "routes-127");
        assert_eq!(table.file_ids.len(), 1);
        assert_eq!(table.group_ids.len(), 1);
    }

    #[test]
    fn compacting_preserves_shared_groups_guard_flags_and_span_order() {
        let a: Prefix = "10.0.0.0/25".parse().unwrap();
        let b: Prefix = "10.0.0.128/25".parse().unwrap();
        let c: Prefix = "2001:db8::/32".parse().unwrap();
        let mut fib = Fib::new();
        let mut old = route("gone");
        old.spans[0] = SourceSpan::line("stale", 99);
        fib.insert(a, old);
        fib.insert(b, route("shared"));
        let mut learned = route("shared");
        learned.kind = RouteKind::Learned(RouteProtocol::Ospf);
        learned.spans.push(SourceSpan::new("evidence", 2, 4));
        fib.insert(c, learned.clone());
        fib.set_guard(&a, RibGuardFlag::DiffersFromCollected);
        fib.set_guard(&b, RibGuardFlag::MatchesCollected);
        fib.set_guard(&c, RibGuardFlag::DiffersFromCollected);
        fib.insert(a, route("new"));
        let before = fib.clone();
        let _ = fib.summary();
        assert!(fib.summary.get().is_some());
        fib.shrink_to_fit();
        assert!(fib.same_routes(&before));
        assert_eq!(fib.groups().len(), 2);
        assert_eq!(fib.group_ids.len(), 2);
        assert_eq!(fib.file_ids.len(), 1);
        assert_eq!(fib.get(&c), Some(learned));
        assert_eq!(fib.guard(&a), Some(RibGuardFlag::NotChecked));
        assert_eq!(fib.guard(&b), Some(RibGuardFlag::MatchesCollected));
        assert_eq!(fib.guard(&c), Some(RibGuardFlag::DiffersFromCollected));
        let interfaces: Vec<_> = fib
            .groups()
            .iter()
            .map(|g| g.next_hops[0].interface.as_str())
            .collect();
        assert_eq!(interfaces, ["shared", "new"]);
        assert_eq!(fib.split(&set("10.0.0.0/24"), 5).0.len(), 2);
        fib.insert(a, route("shared"));
        fib.shrink_to_fit();
        assert_eq!(fib.groups().len(), 1);
        assert_eq!(fib.get(&a), Some(route("shared")));
        fib.insert(a, route("new"));
        assert!(fib.same_routes(&before));
    }

    #[test]
    fn prefix_walk_matches_sorted_entries_in_both_families() {
        let mut f = Fib::new();
        assert_eq!(f.prefixes().next(), None);
        let mut inserted = std::collections::BTreeSet::new();
        for raw in [
            "2001:db8::1/128",
            "192.0.2.0/25",
            "::/0",
            "2001:db8::/32",
            "0.0.0.0/0",
            "192.0.2.0/24",
            "192.0.2.128/25",
            "192.0.2.0/25",
            "::/64",
            "192.0.2.0/32",
            "198.51.100.10/32",
        ] {
            let prefix: Prefix = raw.parse().unwrap();
            inserted.insert(prefix);
            f.insert(prefix, route("out"));
            assert!(f.prefixes().eq(inserted.iter().copied()));
            assert_eq!(
                f.prefixes().collect::<Vec<_>>(),
                f.entries().into_iter().map(|(p, _)| p).collect::<Vec<_>>()
            );
        }
    }

    fn set(dst: &str) -> PacketSet {
        let spec = SetSpec {
            src_ip: Some(vec!["192.0.2.1/32".parse().unwrap()]),
            dst_ip: Some(vec![dst.parse().unwrap()]),
            ..SetSpec::default()
        };
        PacketSet::from_spec(&SetArena::standalone(), &spec)
    }

    #[test]
    fn a_whole_subtree_gives_an_upper_bound_and_names_only_touched_routes() {
        let f: Fib = [
            ("10.0.0.0/8", "eth1"),
            ("10.1.0.0/16", "eth1"),
            ("10.2.0.0/16", "eth1"),
            ("10.3.0.0/16", "eth2"),
        ]
        .into_iter()
        .map(|(p, i)| (p.parse().unwrap(), route(i)))
        .collect();
        let one = set("10.1.0.0/16");
        let (groups, missed, unknown) = f.split(&one, 5);
        assert!(missed.is_empty() && unknown.is_empty());
        assert_eq!(groups[0].packets, one);
        assert_eq!(groups[0].sample, ["10.1.0.0/16".parse().unwrap()]);
        if groups[0].exact {
            assert_eq!(groups[0].count, 1);
        }
        assert_eq!(groups.len(), 1);
        let g = &groups[0];
        let names: Vec<String> = g.sample.iter().map(ToString::to_string).collect();
        assert!(!names.contains(&"10.2.0.0/16".to_string()), "{names:?}");
        assert!(names.contains(&"10.1.0.0/16".to_string()), "{names:?}");
        assert!(g.exact || g.count >= names.len());

        // All of 10/8: both groups, each with its own routes.
        let all = set("10.0.0.0/8");
        let (groups, unmatched, unknown) = f.split(&all, 5);
        assert!(unknown.is_empty());
        check_routes(&groups, &all);
        assert!(unmatched.is_empty());
        assert_eq!(groups.len(), 2);
        let total: usize = groups.iter().map(|g| g.count).sum();
        assert!(total >= 4, "{total}");
    }

    fn check_routes(groups: &[GroupRoutes<'_>], input: &PacketSet) {
        let special = input.in_prefix(AddrField::Dst, &"10.3.0.0/16".parse().unwrap());
        let ordinary = input.difference(&special);
        assert_eq!(groups.len(), 2);
        for (port, packets, prefixes) in [
            (
                "eth1",
                ordinary,
                vec!["10.0.0.0/8", "10.1.0.0/16", "10.2.0.0/16"],
            ),
            ("eth2", special, vec!["10.3.0.0/16"]),
        ] {
            let g = groups
                .iter()
                .find(|g| g.group.next_hops[0].interface.as_str() == port)
                .unwrap();
            assert_eq!(g.packets, packets);
            assert_eq!(
                g.sample,
                prefixes
                    .iter()
                    .map(|p| p.parse::<Prefix>().unwrap())
                    .collect::<Vec<_>>()
            );
            if g.exact {
                assert_eq!(g.count, prefixes.len());
            } else {
                assert!(g.count >= prefixes.len());
            }
        }
    }

    #[test]
    fn a_whole_subtree_keeps_routes_for_translated_packets() {
        let mut f: Fib = [
            ("10.0.0.0/8", "eth1"),
            ("10.1.0.0/16", "eth1"),
            ("10.2.0.0/16", "eth1"),
            ("10.3.0.0/16", "eth2"),
        ]
        .into_iter()
        .map(|(p, i)| (p.parse().unwrap(), route(i)))
        .collect();
        for (i, prefix) in ["10.0.0.0/8", "10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"]
            .into_iter()
            .enumerate()
        {
            let p = prefix.parse().unwrap();
            let mut r = f.get(&p).unwrap();
            r.spans = vec![SourceSpan::line("routes", i as u32 + 1)];
            f.insert(p, r);
        }
        let translated = set("10.0.0.0/8").rewrite(&Rewrite {
            src_ip: Some(FieldValue::Known("198.51.100.1".parse().unwrap())),
            dscp: Some(FieldValue::Unknown),
            ..Rewrite::default()
        });
        let (groups, unmatched, uncertain) = f.split(&translated, 5);
        assert!(unmatched.is_empty() && uncertain.is_empty());
        assert_eq!(groups.len(), 2);
        check_routes(&groups, &translated);
        for g in &groups {
            let lines = if g.group.next_hops[0].interface.as_str() == "eth1" {
                1..=3
            } else {
                4..=4
            };
            assert_eq!(
                g.spans,
                lines
                    .map(|n| SourceSpan::line("routes", n))
                    .collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn a_learned_route_shares_the_group_of_a_static_route_and_keeps_its_protocol() {
        let learned = |iface: &str, p: RouteProtocol| {
            let r = route(iface);
            Route::new(RouteKind::Learned(p), r.next_hops().to_vec(), r.spans)
        };
        let f: Fib = [
            ("10.1.0.0/16", route("eth1")),
            ("10.2.0.0/16", learned("eth1", RouteProtocol::Bgp)),
            ("10.3.0.0/16", learned("eth2", RouteProtocol::Ospf)),
        ]
        .into_iter()
        .map(|(p, r)| (p.parse().unwrap(), r))
        .collect();
        assert_eq!(f.groups().len(), 2);
        let kinds: Vec<&str> = f.entries().iter().map(|(_, r)| r.kind.name()).collect();
        assert_eq!(kinds, ["static", "bgp", "ospf"]);
        let (groups, _, _) = f.split(&set("10.0.0.0/8"), 5);
        assert_eq!(groups.len(), 2);
        let eth1 = groups
            .iter()
            .find(|g| g.group.next_hops[0].interface == InterfaceId::new("eth1"))
            .unwrap();
        assert_eq!(eth1.protocols, [None, Some(RouteProtocol::Bgp)]);
    }

    #[test]
    fn the_reason_of_an_unknown_route_is_part_of_its_group() {
        let why = |w: &str| Route::unknown(RouteKind::Static, w, Vec::new());
        let f: Fib = [
            ("10.1.0.0/16", why("a")),
            ("10.2.0.0/16", why("a")),
            ("10.3.0.0/16", why("b")),
            (
                "10.4.0.0/16",
                Route::new(RouteKind::Static, Vec::new(), Vec::new()),
            ),
        ]
        .into_iter()
        .map(|(p, r)| (p.parse().unwrap(), r))
        .collect();
        assert_eq!(f.groups().len(), 3);
        let p: Prefix = "10.3.0.0/16".parse().unwrap();
        assert_eq!(f.get(&p).unwrap().unknown_reason(), Some("b"));
        let (groups, _, uncertain) = f.split(&set("10.0.0.0/8"), 5);
        assert!(uncertain.is_empty());
        assert_eq!(groups.len(), 3);
        for (why, prefixes) in [
            (Some("a"), vec!["10.1.0.0/16", "10.2.0.0/16"]),
            (Some("b"), vec!["10.3.0.0/16"]),
            (None, vec!["10.4.0.0/16"]),
        ] {
            let g = groups
                .iter()
                .find(|g| g.group.unknown.as_ref().map(|(_, text)| text.as_str()) == why)
                .unwrap();
            assert_eq!(
                g.sample,
                prefixes
                    .into_iter()
                    .map(|p| p.parse::<Prefix>().unwrap())
                    .collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn a_path_query_names_its_exact_route_without_the_summary() {
        let f: Fib = [("0.0.0.0/0", "eth0"), ("10.0.0.0/8", "eth1")]
            .into_iter()
            .map(|(p, i)| (p.parse().unwrap(), route(i)))
            .collect();
        let (groups, _, _) = f.split(&set("10.9.9.9/32"), 5);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].count, 1);
        assert!(groups[0].exact);
        assert_eq!(groups[0].sample[0].to_string(), "10.0.0.0/8");
        assert!(f.summary.get().is_none(), "a path query built the summary");
    }

    #[test]
    fn uniform_subtree_skips_shadowed_supernets_and_finds_deep_matches() {
        let mut f = Fib::new();
        f.insert("10.0.0.0/8".parse().unwrap(), route("eth1"));
        f.set_guard(
            &"10.0.0.0/8".parse().unwrap(),
            RibGuardFlag::DiffersFromCollected,
        );
        for second in 0..=24u8 {
            let p: Prefix = format!("10.{second}.0.0/16").parse().unwrap();
            let mut r = route("eth1");
            r.kind = RouteKind::Learned(RouteProtocol::Bgp);
            f.insert(p, r);
            f.set_guard(&p, RibGuardFlag::MatchesCollected);
        }
        let deep: Prefix = "10.24.0.0/24".parse().unwrap();
        let mut deep_r = route("eth1");
        deep_r.kind = RouteKind::Learned(RouteProtocol::Bgp);
        f.insert(deep, deep_r);
        f.set_guard(&deep, RibGuardFlag::MatchesCollected);

        let (groups, _, _) = f.split(&set("10.24.0.0/24"), 5);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].sample, vec![deep]);
        assert_eq!(groups[0].guards, vec![RibGuardFlag::MatchesCollected]);
    }

    #[test]
    fn lazy_route_indexes_preserve_the_cache_charge() {
        let mut fib = Fib::new();
        fib.insert("0.0.0.0/0".parse().unwrap(), route("default"));
        fib.insert("192.0.2.0/26".parse().unwrap(), route("specific"));
        let whole = set("192.0.2.0/24");
        let initial = fib.cache_bytes();
        assert!(fib.computed_difference(&whole).is_none());
        fib.set_computed_only(["192.0.2.0/25".parse().unwrap()].into_iter());
        let charge = fib.cache_bytes();
        assert!(charge > initial);
        assert!(fib.summary.get().is_none() && fib.guard_index.get().is_none());
        let cold = fib.heap_bytes();
        let expected = whole.in_prefix(AddrField::Dst, &"192.0.2.64/26".parse().unwrap());
        assert_eq!(fib.computed_difference(&whole), Some(expected));
        assert!(fib.heap_bytes() > cold);
        assert_eq!(fib.cache_bytes(), charge);
        let indexed = fib.heap_bytes();
        fib.summary();
        assert!(fib.heap_bytes() > indexed);
        assert!(fib.heap_bytes() <= charge);
        assert_eq!(fib.cache_bytes(), charge);
        fib.set_computed_only(std::iter::empty());
        assert_eq!(fib.cache_bytes(), initial);
        assert!(fib.computed_difference(&whole).is_none());
    }

    #[test]
    fn a_differing_route_after_the_sample_keeps_its_own_guard() {
        let mut f = Fib::new();
        for second in 0..10u8 {
            let p: Prefix = format!("10.{second}.0.0/16").parse().unwrap();
            f.insert(p, route("eth1"));
            f.set_guard(&p, RibGuardFlag::MatchesCollected);
        }
        f.set_guard(
            &"10.9.0.0/16".parse().unwrap(),
            RibGuardFlag::DiffersFromCollected,
        );
        let (groups, _, _) = f.split(&set("10.0.0.0/8"), 5);
        assert_eq!(groups.len(), 2);
        let matching = groups.iter().find(|g| g.matches_collected).unwrap();
        assert_eq!(matching.sample.len(), 5);
        assert!(!matching.differs);
        let different = groups.iter().find(|g| g.differs).unwrap();
        assert_eq!(different.sample, ["10.9.0.0/16".parse().unwrap()]);
        let (groups, _, _) = f.split(&set("10.0.0.0/13"), 5);
        assert!(!groups[0].differs);
        assert!(groups[0].matches_collected);
        f.set_guard(&"10.7.0.0/16".parse().unwrap(), RibGuardFlag::NotChecked);
        let (groups, _, _) = f.split(&set("10.0.0.0/13"), 5);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups.iter().filter(|g| g.matches_collected).count(), 1);
        assert!(groups.iter().all(|g| !g.differs));
    }

    #[test]
    fn shared_actions_keep_prefix_specific_guard_evidence() {
        let mut f = Fib::new();
        let whole = set("192.0.2.0/24");
        let inputs = [
            ("192.0.2.0/25", RibGuardFlag::MatchesCollected, 7),
            ("192.0.2.128/25", RibGuardFlag::DiffersFromCollected, 9),
        ];
        for (prefix, flag, line) in inputs {
            let p = prefix.parse().unwrap();
            let mut r = route("eth1");
            r.spans = vec![SourceSpan::line("r1/routes", line)];
            f.insert(p, r);
            f.set_guard(&p, flag);
        }
        let (groups, missed, unknown) = f.split(&whole, 1);
        assert_eq!(groups.len(), 2);
        assert!(missed.is_empty() && unknown.is_empty());
        for (prefix, flag, line) in inputs {
            let p = prefix.parse().unwrap();
            let packets = whole.in_prefix(AddrField::Dst, &p);
            let (one, unselected, uncertain) = f.split(&packets, 1);
            assert!(unselected.is_empty() && uncertain.is_empty());
            assert_eq!(one.len(), 1);
            assert_eq!(one[0].packets, packets);
            assert_eq!(one[0].sample, [p]);
            assert_eq!(one[0].guards, [flag]);
            assert_eq!(one[0].spans, [SourceSpan::line("r1/routes", line)]);
            let both = groups.iter().find(|g| g.sample == [p]).unwrap();
            assert_eq!(both.packets, packets);
            assert_eq!(both.guards, [flag]);
            assert_eq!(both.spans, [SourceSpan::line("r1/routes", line)]);
            assert_eq!(both.differs, one[0].differs);
            assert_eq!(both.matches_collected, one[0].matches_collected);
            assert_eq!(both.differs, flag == RibGuardFlag::DiffersFromCollected);
            assert_eq!(
                both.matches_collected,
                flag == RibGuardFlag::MatchesCollected
            );
            let host = if line == 7 {
                "192.0.2.127/32"
            } else {
                "192.0.2.128/32"
            };
            let single = set(host);
            let (selected, missed, unknown) = f.split(&single, 1);
            assert!(missed.is_empty() && unknown.is_empty());
            assert_eq!(selected.len(), 1);
            assert_eq!(selected[0].packets, single);
            assert_eq!(selected[0].sample, [p]);
            assert_eq!(selected[0].guards, [flag]);
            assert_eq!(selected[0].spans, both.spans);
            assert_eq!(selected[0].group, both.group);
        }
        f.set_guard(
            &"192.0.2.128/25".parse().unwrap(),
            RibGuardFlag::MatchesCollected,
        );
        let (groups, missed, unknown) = f.split(&whole, 1);
        assert!(missed.is_empty() && unknown.is_empty());
        assert_eq!(groups.len(), 1);
        let merged = &groups[0];
        assert_eq!(merged.packets, whole);
        assert_eq!(merged.count, 2);
        assert_eq!(merged.sample, ["192.0.2.0/25".parse().unwrap()]);
        assert_eq!(merged.spans, [SourceSpan::line("r1/routes", 7)]);
        assert_eq!(merged.guards, [RibGuardFlag::MatchesCollected]);
        assert!(merged.matches_collected && !merged.differs);
    }

    #[test]
    fn leaf_route_stays_exact_on_multi_address_query() {
        let mut f = Fib::new();
        f.insert("10.1.0.0/16".parse().unwrap(), route("eth1"));
        f.set_guard(
            &"10.1.0.0/16".parse().unwrap(),
            RibGuardFlag::MatchesCollected,
        );
        f.insert("10.2.0.0/16".parse().unwrap(), route("eth2"));
        let (groups, _, _) = f.split(&set("10.1.0.0/24"), 5);
        assert_eq!(groups.len(), 1);
        assert!(groups[0].exact);
        assert_eq!(groups[0].count, 1);
        assert_eq!(groups[0].guards, vec![RibGuardFlag::MatchesCollected]);
    }

    #[test]
    fn uniform_fork_does_not_inject_shadowed_supernet() {
        let mut f = Fib::new();
        f.insert("10.0.0.0/8".parse().unwrap(), route("eth1"));
        f.set_guard(
            &"10.0.0.0/8".parse().unwrap(),
            RibGuardFlag::DiffersFromCollected,
        );
        for p in ["10.1.0.0/16", "10.2.0.0/16"] {
            let mut r = route("eth1");
            r.kind = RouteKind::Learned(RouteProtocol::Bgp);
            let pfx: Prefix = p.parse().unwrap();
            f.insert(pfx, r);
            f.set_guard(&pfx, RibGuardFlag::MatchesCollected);
        }
        f.insert("10.128.0.0/9".parse().unwrap(), route("eth2"));

        let (groups, _, _) = f.split(&set("10.1.0.0/16"), 5);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].sample, vec!["10.1.0.0/16".parse().unwrap()]);
        assert_eq!(groups[0].guards, vec![RibGuardFlag::MatchesCollected]);
    }

    fn check_compaction(table: &mut Fib, reference: &Fib) {
        table.entries.reserve(4096);
        table.groups.reserve(4096);
        table.files.reserve(4096);
        let staging = table.storage_bytes();
        assert!(staging[1..].iter().all(|(used, held)| held > used));
        table.shrink_to_fit();
        for (i, ((used, held), (live, compact))) in table
            .storage_bytes()
            .into_iter()
            .zip(reference.storage_bytes())
            .enumerate()
        {
            assert_eq!(used, live, "allocation {i}");
            assert!(
                held >= used && held <= compact,
                "allocation {i} holds {held} bytes, compact {compact}, used {used}"
            );
            if staging[i].1 > compact {
                assert!(held < staging[i].1);
            }
        }
        assert!(table.heap_bytes() <= reference.heap_bytes());
    }

    #[test]
    fn compact_entries_retain_every_ipv4_and_ipv6_mapping() {
        assert!(std::mem::size_of::<Entry>() <= 16);
        let mut f = Fib::new();
        for i in 0..=255u8 {
            for net in [[192, 0, 2], [198, 51, 100], [203, 0, 113]] {
                let a = std::net::Ipv4Addr::new(net[0], net[1], net[2], i);
                f.insert(Prefix::host(a.into()), route("eth1"));
            }
            let b = std::net::Ipv6Addr::from((0x2001_0db8_u128 << 96) | (u128::from(i) << 64));
            f.insert(Prefix::new(b.into(), 64), route("eth2"));
        }
        let before = f.entries();
        let mut compact: Fib = before.iter().cloned().collect();
        compact.shrink_to_fit();
        check_compaction(&mut f, &compact);
        for (prefix, route) in &before {
            assert_eq!(f.get(prefix).as_ref(), Some(route));
            assert_eq!(f.lookup(prefix.addr()).unwrap().0, *prefix);
        }
        assert_eq!(f.entries(), before);
        assert_eq!(f.len(), 1024);
    }

    #[test]
    fn source_search_uses_current_spans_including_secondary_evidence() {
        let mut table = Fib::new();
        let prefix = "192.0.2.0/24".parse().unwrap();
        let base = SourceSpan::line("snapshot", 1);
        let layer = SourceSpan::line("layer edited", 1);
        for (spans, expected) in [
            (vec![layer.clone()], true),
            (vec![base.clone()], false),
            (vec![base, layer], true),
            (vec![], false),
        ] {
            table.insert(prefix, Route::new(RouteKind::Null, vec![], spans));
            let mut found = false;
            table.each_span(&mut |s| found |= s.file.starts_with("layer "));
            assert_eq!(found, expected);
            assert_eq!(table.has_source_prefix("layer "), expected);
        }
    }

    #[test]
    fn a_route_keeps_the_order_of_its_spans() {
        let mut f = Fib::new();
        let spans = vec![
            SourceSpan::new("r1/config", 3, 5),
            SourceSpan::line("r1/routes", 7),
            SourceSpan::line("r1/routes", 2),
        ];
        let p: Prefix = "198.51.100.0/24".parse().unwrap();
        let r = Route::new(RouteKind::Static, route("eth1").next_hops().to_vec(), spans);
        f.insert(p, r.clone());
        assert_eq!(f.get(&p).unwrap().spans, r.spans);
        let q: Prefix = "203.0.113.0/24".parse().unwrap();
        f.insert(q, route("eth1"));
        assert_eq!(f.get(&q).unwrap().spans, route("eth1").spans);
        let mut all = Vec::new();
        f.each_span(&mut |s| all.push(s.clone()));
        assert_eq!(all.len(), 4);
        let mut expected = r.spans;
        expected.extend(route("eth1").spans);
        all.sort();
        expected.sort();
        assert_eq!(all, expected);
    }

    #[test]
    fn subtree_sample_is_independent_of_insertion_order() {
        let prefixes_a = [
            "192.0.2.0/28",
            "192.0.2.16/28",
            "192.0.2.32/28",
            "192.0.2.48/28",
            "192.0.2.64/28",
            "192.0.2.80/28",
            "10.1.0.0/16",
            "10.2.0.0/16",
            "10.3.0.0/16",
            "10.4.0.0/16",
            "10.5.0.0/16",
            "10.6.0.0/16",
        ];
        let mut f1 = Fib::new();
        for p in prefixes_a {
            f1.insert(p.parse().unwrap(), route("eth1"));
        }
        f1.insert("172.16.0.0/12".parse().unwrap(), route("eth2"));

        let mut f2 = Fib::new();
        for p in prefixes_a.into_iter().rev() {
            f2.insert(p.parse().unwrap(), route("eth1"));
        }
        f2.insert("172.16.0.0/12".parse().unwrap(), route("eth2"));

        let spec = SetSpec {
            src_ip: Some(vec!["198.51.100.1/32".parse().unwrap()]),
            dst_ip: Some(vec!["0.0.0.0/0".parse().unwrap()]),
            ..SetSpec::default()
        };
        let all = PacketSet::from_spec(&SetArena::standalone(), &spec);
        let (g1, _, _) = f1.split(&all, 5);
        let (g2, _, _) = f2.split(&all, 5);
        let s1 = &g1
            .iter()
            .find(|g| g.group.next_hops[0].interface == InterfaceId::new("eth1"))
            .unwrap()
            .sample;
        let s2 = &g2
            .iter()
            .find(|g| g.group.next_hops[0].interface == InterfaceId::new("eth1"))
            .unwrap()
            .sample;
        assert_eq!(s1, s2);
        assert_eq!(
            s1,
            &(1..=5)
                .map(|i| format!("10.{i}.0.0/16").parse::<Prefix>().unwrap())
                .collect::<Vec<_>>()
        );
    }
}
