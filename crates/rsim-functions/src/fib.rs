//! A forwarding table: a prefix trie with interned next-hop groups and
//! compact provenance.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use rsim_core::{
    AddrField, GroupPartition, PacketSet, Prefix, PrefixTable, ReasonCode, RibGuardFlag,
    SourceSpan, TriePrefixTable,
};

use crate::routing::{Route, RouteKind, RouteNextHop, RouteProtocol};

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
    pub unknown: Option<(ReasonCode, String)>,
    /// The assumption of a selection of the next hops that is not collected.
    pub selection: Option<String>,
}

const NONE: u32 = u32::MAX;

/// The provenance of a route: an interned file and a line range. A route
/// with more spans keeps the others in a side map.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Span {
    file: u32,
    first: u32,
    last: u32,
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
    /// True if a route of the subtree differs from the collected route.
    differs: bool,
}

/// A forwarding table. Each route holds the number of its next-hop group
/// and its provenance, so a full internet table stays small.
#[derive(Debug, Default)]
pub struct Fib {
    trie: TriePrefixTable<u32>,
    entries: Vec<Entry>,
    groups: Vec<NextHopGroup>,
    group_ids: BTreeMap<NextHopGroup, u32>,
    files: Vec<Arc<str>>,
    file_ids: BTreeMap<Arc<str>, u32>,
    extra_spans: BTreeMap<u32, Vec<SourceSpan>>,
    summary: OnceLock<Vec<Summary>>,
}

impl PartialEq for Fib {
    /// The equality of the routes and of their order of insertion. The
    /// summary is not compared.
    fn eq(&self, other: &Self) -> bool {
        let Fib {
            trie,
            entries,
            groups,
            group_ids,
            files,
            file_ids,
            extra_spans,
            summary: _,
        } = self;
        *trie == other.trie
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
            trie: self.trie.clone(),
            entries: self.entries.clone(),
            groups: self.groups.clone(),
            group_ids: self.group_ids.clone(),
            files: self.files.clone(),
            file_ids: self.file_ids.clone(),
            extra_spans: self.extra_spans.clone(),
            summary: OnceLock::new(),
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
    /// The provenance of the routes of the sample.
    pub spans: Vec<SourceSpan>,
    pub packets: PacketSet,
}

impl Fib {
    pub fn new() -> Self {
        Fib::default()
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
        let group = self.intern_group(NextHopGroup {
            kind: route.kind.forwarding(),
            next_hops: route.next_hops().to_vec(),
            unknown: route.unknown_code().map(|(c, why)| (c, why.to_string())),
            selection: route.selection().map(str::to_string),
        });
        let protocol = route.kind.protocol();
        let mut spans = route.spans.into_iter();
        let span = match spans.next() {
            Some(s) => Span {
                file: self.intern_file(&s.file),
                first: s.first_line,
                last: s.last_line,
            },
            None => Span {
                file: NONE,
                first: 0,
                last: 0,
            },
        };
        let entry = Entry {
            group,
            span,
            protocol,
            guard: RibGuardFlag::NotChecked,
        };
        let id = match self.trie.get(&prefix) {
            Some(i) => {
                self.entries[*i as usize] = entry;
                *i
            }
            None => {
                let i = u32::try_from(self.entries.len()).expect("too many routes");
                self.entries.push(entry);
                self.trie.insert(prefix, i);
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
        if let Some(i) = self.trie.get(prefix) {
            self.entries[*i as usize].guard = flag;
            self.summary = OnceLock::new();
        }
    }

    /// The RIB guard result of the route of `prefix`.
    pub fn guard(&self, prefix: &Prefix) -> Option<RibGuardFlag> {
        self.trie
            .get(prefix)
            .map(|i| self.entries[*i as usize].guard)
    }

    pub fn len(&self) -> usize {
        self.trie.len()
    }

    pub fn is_empty(&self) -> bool {
        self.trie.is_empty()
    }

    /// The next-hop groups, in the order of their first use.
    pub fn groups(&self) -> &[NextHopGroup] {
        &self.groups
    }

    /// The next-hop groups referenced by at least one current route entry.
    pub fn active_groups(&self) -> Vec<&NextHopGroup> {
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

    /// Calls `f` with the provenance of each route.
    pub fn each_span(&self, f: &mut dyn FnMut(&SourceSpan)) {
        for e in &self.entries {
            if e.span.file != NONE {
                f(&SourceSpan {
                    file: self.files[e.span.file as usize].clone(),
                    first_line: e.span.first,
                    last_line: e.span.last,
                });
            }
        }
        for s in self.extra_spans.values().flatten() {
            f(s);
        }
    }

    fn spans_of(&self, id: u32) -> Vec<SourceSpan> {
        let e = self.entries[id as usize];
        let mut v = Vec::new();
        if e.span.file != NONE {
            v.push(SourceSpan {
                file: self.files[e.span.file as usize].clone(),
                first_line: e.span.first,
                last_line: e.span.last,
            });
        }
        if let Some(x) = self.extra_spans.get(&id) {
            v.extend(x.iter().cloned());
        }
        v
    }

    /// The route of exactly a prefix.
    pub fn get(&self, prefix: &Prefix) -> Option<Route> {
        let id = *self.trie.get(prefix)?;
        Some(self.route(id))
    }

    fn route(&self, id: u32) -> Route {
        let e = self.entries[id as usize];
        let g = &self.groups[e.group as usize];
        let kind = match e.protocol {
            Some(p) => RouteKind::Learned(p),
            None => g.kind,
        };
        match &g.unknown {
            Some((code, why)) => Route::unknown_with(kind, *code, why.clone(), self.spans_of(id)),
            None => {
                let r = Route::new(kind, g.next_hops.clone(), self.spans_of(id));
                match &g.selection {
                    Some(why) => r.with_selection(why.clone()),
                    None => r,
                }
            }
        }
    }

    /// The longest-prefix match of one address: the prefix and its group.
    pub fn lookup(&self, addr: std::net::IpAddr) -> Option<(Prefix, &NextHopGroup)> {
        let (p, id) = self.trie.longest_match(addr)?;
        Some((p, &self.groups[self.entries[*id as usize].group as usize]))
    }

    /// True if `other` holds the same prefixes, each with the same route
    /// and the same RIB guard result. The order of insertion is not
    /// compared.
    pub fn same_routes(&self, other: &Fib) -> bool {
        let (a, b) = (self.trie.entries(), other.trie.entries());
        a.len() == b.len()
            && a.iter().zip(&b).all(|((p, x), (q, y))| {
                p == q
                    && self.entries[**x as usize].guard == other.entries[**y as usize].guard
                    && self.route(**x) == other.route(**y)
            })
    }

    /// All routes in prefix order.
    pub fn entries(&self) -> Vec<(Prefix, Route)> {
        self.trie
            .entries()
            .into_iter()
            .map(|(p, id)| (p, self.route(*id)))
            .collect()
    }

    /// The bytes that the table holds, for the memory benchmark.
    pub fn heap_bytes(&self) -> usize {
        self.trie.heap_bytes()
            + self.entries.capacity() * std::mem::size_of::<Entry>()
            + self
                .groups
                .iter()
                .map(|g| g.next_hops.capacity() * 64)
                .sum::<usize>()
    }

    /// The summary of each node, built at the first split of a set with
    /// more than one destination. A path query does not build it.
    fn summary(&self) -> &[Summary] {
        self.summary.get_or_init(|| {
            let mut out = vec![
                Summary {
                    count: 0,
                    uniform: NONE,
                    differs: false,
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
            let mut differs = false;
            if let Some((_, _, id)) = node.entry {
                count += 1;
                let e = &self.entries[*id as usize];
                seen.push(e.group);
                differs = e.guard == RibGuardFlag::DiffersFromCollected;
            }
            for c in node.children.into_iter().flatten() {
                let s = out[c as usize];
                count += s.count;
                seen.push(s.uniform);
                differs |= s.differs;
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
                differs,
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
            if let Some((_, p, id)) = cur.entry {
                best = Some((p, *id));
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
            let best = node.entry.map(|(_, p, id)| (p, *id)).or(best);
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

    /// Splits a packet set by the next-hop group of its longest-prefix
    /// match on the destination. Each group has the number of its routes and
    /// the first `sample` of them in prefix order.
    pub fn split(
        &self,
        input: &PacketSet,
        sample: usize,
    ) -> (Vec<GroupRoutes<'_>>, PacketSet, PacketSet) {
        let key = |id: &u32| self.entries[*id as usize].group;
        let uniform = |n: u32| {
            let s = self.summary()[n as usize];
            (s.uniform != NONE).then_some(s.uniform)
        };
        let part: GroupPartition<u32> =
            input.partition_by_group(AddrField::Dst, &self.trie, &key, &uniform);
        let groups = part
            .groups
            .into_iter()
            .map(|g| {
                let mut routes: std::collections::BTreeMap<Prefix, u32> =
                    std::collections::BTreeMap::new();
                for i in &g.entries {
                    let (p, id) = self.trie.entry(*i);
                    routes.insert(p, *id);
                }
                while routes.len() > sample {
                    routes.pop_last();
                }
                let exact = g.subtrees.is_empty();
                let mut differs = g.entries.iter().any(|i| {
                    let (_, id) = self.trie.entry(*i);
                    self.entries[*id as usize].guard == RibGuardFlag::DiffersFromCollected
                });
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
                    count += self.summary()[n as usize].count as usize;
                    if !differs && self.summary()[n as usize].differs {
                        let mut all = std::collections::BTreeMap::new();
                        self.subtree_matched(n, &g.packets, usize::MAX, &mut all);
                        differs = all.values().any(|id| {
                            self.entries[*id as usize].guard == RibGuardFlag::DiffersFromCollected
                        });
                    }
                    self.subtree_matched(n, &g.packets, sample, &mut routes);
                }
                let routes: Vec<(Prefix, u32)> = routes.into_iter().collect();
                differs |= routes.iter().any(|(_, id)| {
                    self.entries[*id as usize].guard == RibGuardFlag::DiffersFromCollected
                });
                count = count.max(routes.len());
                GroupRoutes {
                    group: &self.groups[g.key as usize],
                    count,
                    exact,
                    differs,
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
        let (groups, _, _) = f.split(&set("10.1.0.0/16"), 5);
        assert_eq!(groups.len(), 1);
        let g = &groups[0];
        let names: Vec<String> = g.sample.iter().map(ToString::to_string).collect();
        assert!(!names.contains(&"10.2.0.0/16".to_string()), "{names:?}");
        assert!(names.contains(&"10.1.0.0/16".to_string()), "{names:?}");
        assert!(g.exact || g.count >= names.len());

        // All of 10/8: both groups, each with its own routes.
        let (groups, unmatched, _) = f.split(&set("10.0.0.0/8"), 5);
        assert!(unmatched.is_empty());
        assert_eq!(groups.len(), 2);
        let total: usize = groups.iter().map(|g| g.count).sum();
        assert!(total >= 4, "{total}");
    }

    #[test]
    fn a_whole_subtree_keeps_routes_for_translated_packets() {
        let f: Fib = [
            ("10.0.0.0/8", "eth1"),
            ("10.1.0.0/16", "eth1"),
            ("10.2.0.0/16", "eth1"),
            ("10.3.0.0/16", "eth2"),
        ]
        .into_iter()
        .map(|(p, i)| (p.parse().unwrap(), route(i)))
        .collect();
        let translated = set("10.0.0.0/8").rewrite(&Rewrite {
            src_ip: Some(FieldValue::Known("198.51.100.1".parse().unwrap())),
            dscp: Some(FieldValue::Unknown),
            ..Rewrite::default()
        });
        let (groups, unmatched, uncertain) = f.split(&translated, 5);
        assert!(unmatched.is_empty() && uncertain.is_empty());
        assert_eq!(groups.len(), 2);
        for g in &groups {
            assert!(!g.sample.is_empty());
            assert!(!g.spans.is_empty());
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
    fn a_group_differs_with_a_differing_route_after_its_sample() {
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
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].sample.len(), 5);
        assert!(groups[0].differs);
        let (groups, _, _) = f.split(&set("10.0.0.0/13"), 5);
        assert!(!groups[0].differs);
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
        assert_eq!(s1[0], "10.1.0.0/16".parse().unwrap());
    }
}
