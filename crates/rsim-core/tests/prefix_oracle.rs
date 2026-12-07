//! The path-compressed prefix table and the prefix partition of a packet set
//! agree with a brute-force longest-prefix match.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use proptest::prelude::*;
use rsim_core::{
    AddrField, Header, PROTO_TCP, PacketSet, Prefix, PrefixTable, SetArena, TriePrefixTable,
};

/// The longest prefix of the list that contains `a`, with its index.
fn brute(prefixes: &[Prefix], a: IpAddr) -> Option<usize> {
    prefixes
        .iter()
        .enumerate()
        .filter(|(_, p)| p.contains(a))
        .max_by_key(|(_, p)| p.len())
        .map(|(i, _)| i)
}

/// Prefixes in a small space, so that they nest and share bits.
fn prefix() -> impl Strategy<Value = Prefix> {
    prop_oneof![
        (0u32..65_536, 0u8..=32).prop_map(|(x, l)| {
            Prefix::new(
                IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | (x << 8) | (x & 0xff))),
                l,
            )
        }),
        (0u128..65_536, 0u8..=128).prop_map(|(x, l)| {
            Prefix::new(
                IpAddr::V6(Ipv6Addr::from((0x2001_0db8u128 << 96) | (x << 64) | x)),
                l,
            )
        }),
    ]
}

fn address() -> impl Strategy<Value = IpAddr> {
    prop_oneof![
        (0u32..65_536)
            .prop_map(|x| IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | (x << 8) | (x & 0xff)))),
        any::<u32>().prop_map(|x| IpAddr::V4(Ipv4Addr::from(x))),
        (0u128..65_536)
            .prop_map(|x| IpAddr::V6(Ipv6Addr::from((0x2001_0db8u128 << 96) | (x << 64) | x))),
    ]
}

fn unique(mut v: Vec<Prefix>) -> Vec<Prefix> {
    v.sort();
    v.dedup();
    v
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(500))]

    #[test]
    fn lookups_agree_with_brute_force(
        prefixes in prop::collection::vec(prefix(), 0..60),
        addrs in prop::collection::vec(address(), 1..40),
    ) {
        let prefixes = unique(prefixes);
        let t: TriePrefixTable<usize> =
            prefixes.iter().enumerate().map(|(i, p)| (*p, i)).collect();
        prop_assert_eq!(t.len(), prefixes.len());
        for (i, p) in prefixes.iter().enumerate() {
            prop_assert_eq!(t.get(p), Some(&i));
        }
        for a in addrs {
            prop_assert_eq!(t.longest_match(a).map(|(_, v)| *v), brute(&prefixes, a), "{}", a);
        }
    }

    #[test]
    fn the_prefix_partition_agrees_with_brute_force(
        prefixes in prop::collection::vec(prefix(), 0..40),
        addrs in prop::collection::vec(address(), 2..12),
    ) {
        let prefixes = unique(prefixes);
        let t: TriePrefixTable<usize> =
            prefixes.iter().enumerate().map(|(i, p)| (*p, i)).collect();
        let arena = SetArena::standalone();
        let one = |a: IpAddr| {
            let src = if a.is_ipv4() { "192.0.2.1" } else { "2001:db8:ffff::1" };
            PacketSet::single(&arena, &Header::request(src.parse().unwrap(), a, PROTO_TCP))
        };
        let mut all = one(addrs[0]);
        for a in &addrs[1..] {
            all = all.union(&one(*a));
        }
        let part = all.partition_by_prefix(AddrField::Dst, &t);
        prop_assert!(part.uncertain.is_empty());
        for a in &addrs {
            let s = one(*a);
            let want = brute(&prefixes, *a);
            let got: Vec<usize> = part
                .matched
                .iter()
                .filter(|(_, _, set)| !s.intersect(set).is_empty())
                .map(|(_, v, _)| **v)
                .collect();
            match want {
                Some(i) => prop_assert_eq!(got, vec![i], "{}", a),
                None => {
                    prop_assert!(got.is_empty(), "{}", a);
                    prop_assert!(s.is_subset(&part.unmatched), "{}", a);
                }
            }
        }
    }
}

/// The uniform group of each trie node: the group of each entry of its
/// subtree, or `None`.
fn uniform_of(t: &TriePrefixTable<usize>, groups: usize) -> std::collections::BTreeMap<u32, usize> {
    fn walk(
        t: &TriePrefixTable<usize>,
        n: u32,
        g: usize,
        out: &mut std::collections::BTreeMap<u32, usize>,
    ) -> Option<Option<usize>> {
        // None: mixed. Some(None): no entry. Some(Some(k)): all k.
        let node = t.walk_node(n);
        let mut acc: Option<usize> = node.entry.map(|e| *e.2 % g);
        for c in node.children.into_iter().flatten() {
            match walk(t, c, g, out)? {
                None => {}
                Some(k) => match acc {
                    None => acc = Some(k),
                    Some(a) if a == k => {}
                    Some(_) => return None,
                },
            }
        }
        if let Some(k) = acc {
            out.insert(n, k);
        }
        Some(acc)
    }
    let mut out = std::collections::BTreeMap::new();
    for v6 in [false, true] {
        if let Some(r) = t.walk_root(v6) {
            walk(t, r, groups, &mut out);
        }
    }
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    #[test]
    fn the_group_partition_agrees_with_brute_force(
        prefixes in prop::collection::vec(prefix(), 0..40),
        addrs in prop::collection::vec(address(), 2..12),
        groups in 1usize..4,
        shortcut in any::<bool>(),
    ) {
        let prefixes = unique(prefixes);
        let t: TriePrefixTable<usize> =
            prefixes.iter().enumerate().map(|(i, p)| (*p, i)).collect();
        let uniform = uniform_of(&t, groups);
        let arena = SetArena::standalone();
        let one = |a: IpAddr| {
            let src = if a.is_ipv4() { "192.0.2.1" } else { "2001:db8:ffff::1" };
            PacketSet::single(&arena, &Header::request(src.parse().unwrap(), a, PROTO_TCP))
        };
        let mut all = one(addrs[0]);
        for a in &addrs[1..] {
            all = all.union(&one(*a));
        }
        let key = |_: usize, v: &usize| *v % groups;
        let uni = |n: u32| if shortcut { uniform.get(&n).copied() } else { None };
        let part = all.partition_by_group(AddrField::Dst, &t, &key, &uni);
        prop_assert!(part.uncertain.is_empty());
        let mut keys: Vec<usize> = part.groups.iter().map(|g| g.key).collect();
        keys.dedup();
        prop_assert_eq!(keys.len(), part.groups.len());
        for a in &addrs {
            let s = one(*a);
            let got: Vec<usize> = part
                .groups
                .iter()
                .filter(|g| !s.intersect(&g.packets).is_empty())
                .map(|g| g.key)
                .collect();
            match brute(&prefixes, *a) {
                Some(i) => prop_assert_eq!(got, vec![i % groups], "{}", a),
                None => prop_assert!(got.is_empty() && s.is_subset(&part.unmatched), "{}", a),
            }
        }
    }
}

/// One group of the reference walk: the entries, the subtrees and the
/// packets.
type RefGroup = (Vec<usize>, Vec<u32>, PacketSet);

/// A trie node of the reference walk with its packets and its entry.
type Frame = (u32, PacketSet, Option<(usize, usize)>);

/// The prefix of the trie node `key/depth` with the bit `depth` set to `b`.
fn half(key: IpAddr, depth: u8, b: bool) -> Prefix {
    let addr = match key {
        IpAddr::V4(a) => {
            let x = u32::from(a);
            let m = 1u32 << (31 - depth);
            IpAddr::V4(Ipv4Addr::from(if b { x | m } else { x & !m }))
        }
        IpAddr::V6(a) => {
            let x = u128::from(a);
            let m = 1u128 << (127 - depth);
            IpAddr::V6(Ipv6Addr::from(if b { x | m } else { x & !m }))
        }
    };
    Prefix::new(addr, depth + 1)
}

/// The partition by group with set operations from the root at each trie
/// node: the groups in key order and the packets of no entry.
fn reference_groups(
    all: &PacketSet,
    t: &TriePrefixTable<usize>,
    key: &dyn Fn(usize, &usize) -> usize,
    uniform: &dyn Fn(u32) -> Option<usize>,
) -> (std::collections::BTreeMap<usize, RefGroup>, PacketSet) {
    let mut groups: std::collections::BTreeMap<usize, RefGroup> = Default::default();
    let mut unmatched = all.empty();
    let mut give = |s: PacketSet, best: Option<(usize, usize)>, subtree: Option<u32>| {
        if s.is_empty() {
            return;
        }
        match best {
            Some((e, k)) => {
                let g = groups
                    .entry(k)
                    .or_insert_with(|| (Vec::new(), Vec::new(), all.empty()));
                g.2 = g.2.union(&s);
                match subtree {
                    Some(n) => g.1.push(n),
                    None => g.0.push(e),
                }
            }
            None => unmatched = unmatched.union(&s),
        }
    };
    for v6 in [false, true] {
        let any: Prefix = if v6 { "::/0" } else { "0.0.0.0/0" }.parse().unwrap();
        let fam = all.in_prefix(AddrField::Dst, &any);
        if fam.is_empty() {
            continue;
        }
        let Some(root) = t.walk_root(v6) else {
            give(fam, None, None);
            continue;
        };
        let width = if v6 { 128 } else { 32 };
        let mut stack: Vec<Frame> = vec![(root, fam, None)];
        while let Some((n, s, best)) = stack.pop() {
            let node = t.walk_node(n);
            let best = match node.entry {
                Some((i, _, v)) => Some((i, key(i, v))),
                None => best,
            };
            if node.depth == width || node.children == [None, None] {
                give(s, best, None);
                continue;
            }
            if let Some(k) = uniform(n)
                && (node.entry.is_some() || best.is_some_and(|b| b.1 == k))
            {
                give(s, Some((best.map_or(0, |b| b.0), k)), Some(n));
                continue;
            }
            for b in [true, false] {
                let part = s.in_prefix(AddrField::Dst, &half(node.key, node.depth, b));
                if part.is_empty() {
                    continue;
                }
                let Some(c) = node.children[usize::from(b)] else {
                    give(part, best, None);
                    continue;
                };
                let child = t.walk_node(c);
                let keep = part.in_prefix(AddrField::Dst, &Prefix::new(child.key, child.depth));
                give(part.difference(&keep), best, None);
                if !keep.is_empty() {
                    stack.push((c, keep, best));
                }
            }
        }
    }
    for g in groups.values_mut() {
        g.0.sort_unstable();
        g.0.dedup();
        g.1.sort_unstable();
        g.1.dedup();
    }
    (groups, unmatched)
}

/// A set of destination prefixes, each with its own source and its own
/// destination ports, so that the destination depends on the other fields,
/// and with `unknown`, the packets of the first prefix also with an unknown
/// destination.
fn spec_set(arena: &std::sync::Arc<SetArena>, dsts: &[(Prefix, u8)], unknown: bool) -> PacketSet {
    let mut all: Option<PacketSet> = None;
    for (i, (p, src)) in dsts.iter().enumerate() {
        let source: Prefix = if p.is_ipv4() {
            format!("192.0.2.{src}/32")
        } else {
            format!("2001:db8:ffff::{src:x}/128")
        }
        .parse()
        .unwrap();
        let port = u16::try_from(i).unwrap();
        let spec = rsim_core::SetSpec {
            src_ip: Some(vec![source]),
            dst_ip: Some(vec![*p]),
            dst_port: Some(vec![(port, port + 10)]),
            ..rsim_core::SetSpec::default()
        };
        let mut s = PacketSet::from_spec(arena, &spec);
        if unknown && i == 0 {
            let rw = rsim_core::Rewrite {
                dst_ip: Some(rsim_core::FieldValue::Unknown),
                ..rsim_core::Rewrite::default()
            };
            s = s.union(&s.rewrite(&rw));
        }
        all = Some(match all {
            Some(a) => a.union(&s),
            None => s,
        });
    }
    all.expect("at least one destination")
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]

    /// The bottom-up walk gives the groups, the entries, the subtrees and
    /// the packets of the walk with set operations from the root.
    #[test]
    fn the_group_partition_agrees_with_the_walk_from_the_root(
        prefixes in prop::collection::vec(prefix(), 0..40),
        dsts in prop::collection::vec((prefix(), 1u8..200), 1..6),
        groups in 1usize..4,
        shortcut in any::<bool>(),
        unknown in any::<bool>(),
    ) {
        let prefixes = unique(prefixes);
        let t: TriePrefixTable<usize> =
            prefixes.iter().enumerate().map(|(i, p)| (*p, i)).collect();
        let uniform = uniform_of(&t, groups);
        let arena = SetArena::standalone();
        let all = spec_set(&arena, &dsts, unknown);
        let key = |_: usize, v: &usize| *v % groups;
        let uni = |n: u32| if shortcut { uniform.get(&n).copied() } else { None };
        let part = all.partition_by_group(AddrField::Dst, &t, &key, &uni);
        let (want, unmatched) = reference_groups(&all, &t, &key, &uni);
        prop_assert!(arena.fault().is_none());
        let got: Vec<(usize, Vec<usize>, Vec<u32>, PacketSet)> = part
            .groups
            .iter()
            .map(|g| (g.key, g.entries.clone(), g.subtrees.clone(), g.packets.clone()))
            .collect();
        let want: Vec<(usize, Vec<usize>, Vec<u32>, PacketSet)> = want
            .into_iter()
            .map(|(k, (e, s, p))| (k, e, s, p))
            .collect();
        prop_assert_eq!(got, want);
        prop_assert_eq!(&part.unmatched, &unmatched);
        let known = part
            .groups
            .iter()
            .fold(part.unmatched.clone(), |acc, g| acc.union(&g.packets));
        prop_assert_eq!(known.union(&part.uncertain), all.clone());
        prop_assert!(known.intersect(&part.uncertain).is_empty());
    }
}
