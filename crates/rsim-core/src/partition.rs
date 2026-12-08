//! The partition of a packet set by the value of a field: by the longest
//! prefix match of an address in a prefix table, or by the exact value in a
//! sorted list. A walk follows the projection of the set to the value bits
//! of the field. It builds the diagram of the values of each group from the
//! leaves up with [`Dd::mk_node`], and the set is intersected once with the
//! diagram of each group.

use std::collections::BTreeMap;

use rsim_dd::{Dd, DdError, Edge};

use crate::addr::Prefix;
use crate::bits::{self, Bank, FieldBits, level};
use crate::prefix_table::PrefixTable;

/// The group of the values that no entry holds.
pub(crate) const UNMATCHED: u32 = u32::MAX;

/// The diagrams of the groups below one level, in the order of the group
/// number. No diagram is empty.
pub(crate) type Parts = Vec<(u32, Edge)>;

/// The groups of a partition by exact value, each with the sorted indexes of
/// its reached values and its packets, and the packets of no value.
pub(crate) type ValueGroups = (BTreeMap<u32, (Vec<usize>, Edge)>, Edge);

/// The 0 child and the 1 child of `e` at `level`. `e` has no level above
/// `level`.
fn cofactors(dd: &Dd, e: Edge, level: u32) -> Result<(Edge, Edge), DdError> {
    match dd.branch(e)? {
        Some((top, lo, hi)) if top == level => Ok((lo, hi)),
        Some((top, _, _)) if top < level => Err(DdError::InvariantBroken(
            "a projection has a level above the walk".to_string(),
        )),
        _ => Ok((e, e)),
    }
}

/// The parts of the 0 child and of the 1 child joined at `level`.
fn join(dd: &mut Dd, level: u32, lo: Parts, hi: Parts) -> Result<Parts, DdError> {
    let mut out = Vec::with_capacity(lo.len().max(hi.len()));
    let mut a = lo.into_iter().peekable();
    let mut b = hi.into_iter().peekable();
    loop {
        let (g, l, h) = match (a.peek().copied(), b.peek().copied()) {
            (None, None) => break,
            (Some((x, e)), None) => {
                a.next();
                (x, e, Edge::FALSE)
            }
            (None, Some((y, e))) => {
                b.next();
                (y, Edge::FALSE, e)
            }
            (Some((x, e)), Some((y, f))) => {
                if x < y {
                    a.next();
                    (x, e, Edge::FALSE)
                } else if y < x {
                    b.next();
                    (y, Edge::FALSE, f)
                } else {
                    a.next();
                    b.next();
                    (x, e, f)
                }
            }
        };
        out.push((g, dd.mk_node(level, l, h)?));
    }
    Ok(out)
}

fn one(g: u32, e: Edge) -> Parts {
    if e == Edge::FALSE {
        Vec::new()
    } else {
        vec![(g, e)]
    }
}

/// The projection of `e` to the current levels of the bits `keep`.
fn project(dd: &mut Dd, e: Edge, keep: &[u32]) -> Result<Edge, DdError> {
    let mut keep: Vec<u32> = keep.iter().map(|&b| level(b, Bank::Current)).collect();
    keep.sort_unstable();
    let rest: Vec<u32> = (0..bits::LEVELS)
        .filter(|l| keep.binary_search(l).is_err())
        .collect();
    let c = dd.cube(&rest)?;
    dd.exists(e, c)
}

/// The current levels of the first `width` value bits of `f`.
fn value_levels(f: FieldBits, width: u32) -> Vec<u32> {
    (0..width).map(|i| level(f.bit(i), Bank::Current)).collect()
}

/// The bits of the projection of an address field: the address family and
/// the value bits.
fn addr_keep(f: FieldBits) -> Vec<u32> {
    let mut keep = vec![bits::AF];
    keep.extend(f.value_bits());
    keep
}

/// The packets of each group of the parts: the set `known` intersected with
/// the diagram of the group. The packets of [`UNMATCHED`] are the second
/// value.
fn finish(dd: &mut Dd, known: Edge, parts: Parts) -> Result<(BTreeMap<u32, Edge>, Edge), DdError> {
    let mut groups = BTreeMap::new();
    let mut unmatched = Edge::FALSE;
    for (g, e) in parts {
        let s = dd.and(known, e)?;
        if g == UNMATCHED {
            unmatched = s;
        } else {
            groups.insert(g, s);
        }
    }
    Ok((groups, unmatched))
}

/// A group of a walk of a prefix table.
pub(crate) struct WalkGroup<K> {
    pub(crate) key: K,
    /// The indexes of the entries that the walk gave packets to.
    pub(crate) entries: Vec<usize>,
    /// The trie nodes whose whole subtree went to the group.
    pub(crate) subtrees: Vec<u32>,
    pub(crate) edge: Edge,
}

/// The walk of a prefix table along the projection of a set.
struct TrieWalk<'w, V, T: ?Sized, K> {
    table: &'w T,
    key: &'w dyn Fn(usize, &V) -> K,
    uniform: &'w dyn Fn(u32) -> Option<K>,
    ids: BTreeMap<K, u32>,
    groups: Vec<WalkGroup<K>>,
    /// The levels of the bits of the address of the family of the walk.
    levels: Vec<u32>,
    width: u8,
}

impl<V, T, K> TrieWalk<'_, V, T, K>
where
    T: PrefixTable<V> + ?Sized,
    K: Ord + Clone,
{
    /// The parts of the packets `p` that go to the entry `best`, or to no
    /// entry. `subtree` is the trie node whose whole subtree goes to the
    /// group.
    fn give(&mut self, p: Edge, best: &Option<(usize, K)>, subtree: Option<u32>) -> Parts {
        if p == Edge::FALSE {
            return Vec::new();
        }
        let Some((e, k)) = best else {
            return vec![(UNMATCHED, p)];
        };
        let next = u32::try_from(self.groups.len()).expect("fewer groups than u32::MAX");
        let g = *self.ids.entry(k.clone()).or_insert(next);
        if g == next {
            self.groups.push(WalkGroup {
                key: k.clone(),
                entries: Vec::new(),
                subtrees: Vec::new(),
                edge: Edge::FALSE,
            });
        }
        let group = &mut self.groups[g as usize];
        match subtree {
            Some(n) => group.subtrees.push(n),
            None => group.entries.push(*e),
        }
        vec![(g, p)]
    }

    /// The parts of the packets `p` of the trie node `n`. `p` has no level
    /// above the bit of the depth of `n`.
    fn node(
        &mut self,
        dd: &mut Dd,
        n: u32,
        p: Edge,
        best: Option<(usize, K)>,
    ) -> Result<Parts, DdError> {
        let node = self.table.walk_node(n);
        let best = match node.entry {
            Some((i, _, v)) => Some((i, (self.key)(i, v))),
            None => best,
        };
        if node.depth == self.width || node.children == [None, None] {
            return Ok(self.give(p, &best, None));
        }
        if let Some(k) = (self.uniform)(n)
            && (node.entry.is_some() || best.as_ref().is_some_and(|b| b.1 == k))
        {
            let e = best.as_ref().map_or(0, |b| b.0);
            return Ok(self.give(p, &Some((e, k)), Some(n)));
        }
        let d = node.depth;
        let l = self.levels[usize::from(d)];
        let (p0, p1) = cofactors(dd, p, l)?;
        let mut halves: [Parts; 2] = [Vec::new(), Vec::new()];
        for (b, part) in [(0usize, p0), (1usize, p1)] {
            if part == Edge::FALSE {
                continue;
            }
            halves[b] = match node.children[b] {
                None => self.give(part, &best, None),
                Some(c) => self.descend(dd, d + 1, c, part, &best)?,
            };
        }
        let [lo, hi] = halves;
        join(dd, l, lo, hi)
    }

    /// The parts of the packets `p` below the bit `from`, along the
    /// compressed bits of the trie node `c` to `c`. The packets off the key
    /// of `c` go to `best`.
    fn descend(
        &mut self,
        dd: &mut Dd,
        from: u8,
        c: u32,
        p: Edge,
        best: &Option<(usize, K)>,
    ) -> Result<Parts, DdError> {
        let child = self.table.walk_node(c);
        let key = Prefix::new(child.key, child.depth);
        let mut chain: Vec<(u32, bool, Edge)> = Vec::new();
        let mut q = p;
        for i in from..child.depth {
            let l = self.levels[usize::from(i)];
            let (q0, q1) = cofactors(dd, q, l)?;
            let kb = key.bit(i);
            let (on, off) = if kb { (q1, q0) } else { (q0, q1) };
            chain.push((l, kb, off));
            q = on;
            if q == Edge::FALSE {
                break;
            }
        }
        let mut sub = if q == Edge::FALSE {
            Vec::new()
        } else {
            self.node(dd, c, q, best.clone())?
        };
        for (l, kb, off) in chain.into_iter().rev() {
            let other = self.give(off, best, None);
            sub = if kb {
                join(dd, l, other, sub)?
            } else {
                join(dd, l, sub, other)?
            };
        }
        Ok(sub)
    }
}

/// The groups of the longest prefix match of the address field `f` of the
/// set `known`, in key order, and the packets of no entry. `known` has no
/// packet with an unknown address. `key` gives the group of an entry from
/// its index and its value. `uniform` gives the group of a trie node if each
/// entry of its subtree has that group; the walk then gives the packets of
/// the subtree to the group without a descent, if no packet of the subtree
/// can fall back to another group.
pub(crate) fn by_prefix<V, T, K>(
    dd: &mut Dd,
    known: Edge,
    f: FieldBits,
    table: &T,
    key: &dyn Fn(usize, &V) -> K,
    uniform: &dyn Fn(u32) -> Option<K>,
) -> Result<(Vec<WalkGroup<K>>, Edge), DdError>
where
    T: PrefixTable<V> + ?Sized,
    K: Ord + Clone,
{
    let p = project(dd, known, &addr_keep(f))?;
    let af = level(bits::AF, Bank::Current);
    let (p4, p6) = cofactors(dd, p, af)?;
    let mut walk = TrieWalk {
        table,
        key,
        uniform,
        ids: BTreeMap::new(),
        groups: Vec::new(),
        levels: Vec::new(),
        width: 0,
    };
    let mut halves: [Parts; 2] = [Vec::new(), Vec::new()];
    for (v6, q) in [(false, p4), (true, p6)] {
        if q == Edge::FALSE {
            continue;
        }
        halves[usize::from(v6)] = match table.walk_root(v6) {
            None => one(UNMATCHED, q),
            Some(root) => {
                let width = if v6 { 128 } else { bits::V4_BITS };
                walk.levels = value_levels(f, width);
                walk.width = u8::try_from(width).expect("an address has at most 128 bits");
                walk.descend(dd, 0, root, q, &None)?
            }
        };
    }
    let [lo, hi] = halves;
    let parts = join(dd, af, lo, hi)?;
    let (edges, unmatched) = finish(dd, known, parts)?;
    let mut groups = walk.groups;
    for (g, e) in edges {
        groups[g as usize].edge = e;
    }
    let mut ordered: Vec<WalkGroup<K>> = Vec::with_capacity(groups.len());
    let mut slots: Vec<Option<WalkGroup<K>>> = groups.into_iter().map(Some).collect();
    for g in walk.ids.into_values() {
        if let Some(mut group) = slots[g as usize].take() {
            group.entries.sort_unstable();
            group.entries.dedup();
            group.subtrees.sort_unstable();
            group.subtrees.dedup();
            ordered.push(group);
        }
    }
    Ok((ordered, unmatched))
}

/// The parts of the packets `p` over the levels `levels` by the sorted
/// distinct values `values[s..e]`, which agree on the bits above `depth`.
/// The value `i` goes to the group `key(i)`, and `reached` gets the index of
/// each value that has packets.
#[allow(clippy::too_many_arguments)]
fn by_value(
    dd: &mut Dd,
    levels: &[u32],
    values: &[u128],
    key: &dyn Fn(usize) -> u32,
    reached: &mut Vec<usize>,
    p: Edge,
    s: usize,
    e: usize,
    depth: usize,
) -> Result<Parts, DdError> {
    if p == Edge::FALSE {
        return Ok(Vec::new());
    }
    if s == e {
        return Ok(vec![(UNMATCHED, p)]);
    }
    let width = levels.len();
    if depth == width {
        reached.push(s);
        return Ok(vec![(key(s), p)]);
    }
    let shift = width - 1 - depth;
    let mid = s + values[s..e].partition_point(|v| v >> shift & 1 == 0);
    let l = levels[depth];
    let (p0, p1) = cofactors(dd, p, l)?;
    let lo = by_value(dd, levels, values, key, reached, p0, s, mid, depth + 1)?;
    let hi = by_value(dd, levels, values, key, reached, p1, mid, e, depth + 1)?;
    join(dd, l, lo, hi)
}

/// The groups of the exact values of the field `f` of the set `known`, and
/// the packets of no value. `values` holds sorted distinct values of the
/// value bits of `f`. `known` has no packet with an unknown value of `f`.
/// Each group has the indexes of the values that it reached, sorted.
pub(crate) fn by_field(
    dd: &mut Dd,
    known: Edge,
    f: FieldBits,
    values: &[u128],
    key: &dyn Fn(usize) -> u32,
) -> Result<ValueGroups, DdError> {
    let keep: Vec<u32> = f.value_bits().collect();
    let p = project(dd, known, &keep)?;
    let levels = value_levels(f, f.width);
    let mut reached = Vec::new();
    let parts = by_value(
        dd,
        &levels,
        values,
        key,
        &mut reached,
        p,
        0,
        values.len(),
        0,
    )?;
    let (edges, unmatched) = finish(dd, known, parts)?;
    Ok((with_reached(edges, &reached, key), unmatched))
}

/// The groups of the exact addresses of the address field `f` of the set
/// `known`, and the packets of no address. `addrs` holds sorted distinct
/// addresses, the IPv4 addresses first. `known` has no packet with an
/// unknown address.
pub(crate) fn by_address(
    dd: &mut Dd,
    known: Edge,
    f: FieldBits,
    addrs: &[std::net::IpAddr],
    key: &dyn Fn(usize) -> u32,
) -> Result<ValueGroups, DdError> {
    let p = project(dd, known, &addr_keep(f))?;
    let af = level(bits::AF, Bank::Current);
    let (p4, p6) = cofactors(dd, p, af)?;
    let split = addrs.partition_point(std::net::IpAddr::is_ipv4);
    let mut reached = Vec::new();
    let mut halves: [Parts; 2] = [Vec::new(), Vec::new()];
    for (v6, q, s, e) in [(false, p4, 0, split), (true, p6, split, addrs.len())] {
        let width = if v6 { 128 } else { bits::V4_BITS };
        let levels = value_levels(f, width);
        let values: Vec<u128> = addrs[s..e]
            .iter()
            .map(|a| match a {
                std::net::IpAddr::V4(a) => u128::from(u32::from(*a)),
                std::net::IpAddr::V6(a) => u128::from(*a),
            })
            .collect();
        let shifted = |i: usize| key(s + i);
        let mut got = Vec::new();
        halves[usize::from(v6)] = by_value(
            dd,
            &levels,
            &values,
            &shifted,
            &mut got,
            q,
            0,
            values.len(),
            0,
        )?;
        reached.extend(got.into_iter().map(|i| s + i));
    }
    let [lo, hi] = halves;
    let parts = join(dd, af, lo, hi)?;
    let (edges, unmatched) = finish(dd, known, parts)?;
    Ok((with_reached(edges, &reached, key), unmatched))
}

/// The packets of each group with the sorted indexes of its reached values.
fn with_reached(
    edges: BTreeMap<u32, Edge>,
    reached: &[usize],
    key: &dyn Fn(usize) -> u32,
) -> BTreeMap<u32, (Vec<usize>, Edge)> {
    let mut out: BTreeMap<u32, (Vec<usize>, Edge)> = edges
        .into_iter()
        .map(|(g, e)| (g, (Vec::new(), e)))
        .collect();
    for &i in reached {
        if let Some((v, _)) = out.get_mut(&key(i)) {
            v.push(i);
        }
    }
    for (v, _) in out.values_mut() {
        v.sort_unstable();
    }
    out
}
