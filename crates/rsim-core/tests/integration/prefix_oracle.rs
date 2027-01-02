//! The path-compressed prefix table and the prefix partition of a packet set
//! agree with a brute-force longest-prefix match.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use proptest::prelude::*;
use std::collections::BTreeMap;
use std::sync::Arc;

use rsim_core::{
    AddrCond, AddrField, Encap, FieldValue, Header, MatchFields, PROTO_TCP, PROTO_UDP, PacketSet,
    Prefix, PrefixTable, RulePredicate, SetArena, TriePrefixTable, ValuePartition,
};

/// The longest prefix of the list that contains `a`, with its index.
fn brute(prefixes: &[Prefix], a: IpAddr) -> Option<usize> {
    prefixes
        .iter()
        .enumerate()
        .filter(|(_, p)| match (a, p.addr()) {
            (IpAddr::V4(x), IpAddr::V4(y)) => {
                (u32::from(x) ^ u32::from(y)).leading_zeros() >= u32::from(p.len())
            }
            (IpAddr::V6(x), IpAddr::V6(y)) => {
                (u128::from(x) ^ u128::from(y)).leading_zeros() >= u32::from(p.len())
            }
            _ => false,
        })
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
    #![proptest_config(ProptestConfig::with_cases(128))]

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
        let mut prefixes=prefixes;
        let mut addrs=addrs;
        prefixes.extend(["10.0.0.0/24","10.0.0.128/25"].map(|p|p.parse::<Prefix>().unwrap()));
        addrs.extend(["10.0.0.127","10.0.0.128","10.0.0.255","10.0.1.0"].map(|a|a.parse::<IpAddr>().unwrap()));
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
        let mut covered = part.unmatched.clone();
        for (prefix,index,set) in &part.matched {
            prop_assert_eq!(prefix,&prefixes[**index]);
            prop_assert!(!set.is_empty() && covered.intersect(set).is_empty());
            covered=covered.union(set);
        }
        prop_assert_eq!(covered,all);
        prop_assert_eq!(arena.fault(),None);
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
                Some(i) => {
                    prop_assert_eq!(got,vec![i],"{}",a);
                    prop_assert!(s.is_subset(&part.matched.iter().find(|(_,v,_)|**v==i).unwrap().2));
                    prop_assert!(s.intersect(&part.unmatched).is_empty());
                }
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
    #![proptest_config(ProptestConfig::with_cases(128))]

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
        let mut expected = BTreeMap::new();
        let mut rest = all.empty();
        for a in &addrs {
            let slot = if let Some(i)=brute(&prefixes,*a) {
                expected.entry(i%groups).or_insert_with(||all.empty())
            } else {&mut rest};
            *slot=slot.union(&one(*a));
        }
        let actual: BTreeMap<_,_> = part.groups.iter().map(|g|(g.key,g.packets.clone())).collect();
        prop_assert_eq!(actual.len(),part.groups.len());
        prop_assert_eq!(actual,expected);
        prop_assert_eq!(&rest,&part.unmatched);
        prop_assert_eq!(arena.fault(),None);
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
    let any_v4: Prefix = "0.0.0.0/0".parse().unwrap();
    let any_v6: Prefix = "::/0".parse().unwrap();
    let known = all
        .in_prefix(AddrField::Dst, &any_v4)
        .union(&all.in_prefix(AddrField::Dst, &any_v6));
    if let Some(a) = known.single_address(AddrField::Dst) {
        let unmatched = match t.longest_match_index(a) {
            Some((_, i)) => {
                let k = key(i, t.entry(i).1);
                groups.insert(k, (vec![i], Vec::new(), known));
                all.empty()
            }
            None => known,
        };
        return (groups, unmatched);
    }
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
    #![proptest_config(ProptestConfig::with_cases(100))]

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
        // Longest match by descending masks, independent of the trie walk.
        let mut rest = spec_set(&arena,&dsts,false);
        prop_assert_eq!(&part.uncertain,&all.difference(&rest));
        let mut ordered:Vec<_> = prefixes.iter().enumerate().collect();
        ordered.sort_by_key(|(_,p)|std::cmp::Reverse(p.len()));
        let mut expected = BTreeMap::new();
        for (i,p) in ordered {
            let mask = PacketSet::from_spec(&arena,&rsim_core::SetSpec {
                dst_ip:Some(vec![*p]),..Default::default()
            });
            let slice = rest.intersect(&mask);
            if !slice.is_empty() {
                let set = expected.entry(i%groups).or_insert_with(||all.empty());
                *set=set.union(&slice);
                rest=rest.difference(&slice);
            }
        }
        prop_assert_eq!(&part.unmatched,&rest);
        prop_assert_eq!(part.groups.len(),expected.len());
        for g in &part.groups {
            prop_assert_eq!(expected.remove(&g.key),Some(g.packets.clone()));
        }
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

/// The groups of the parts of each value of a list, in key order, each with
/// the indexes of its values that have packets, and the packets of no value.
fn reference_values(
    known: &PacketSet,
    count: usize,
    part: &dyn Fn(usize) -> PacketSet,
    key: &dyn Fn(usize) -> u32,
) -> (Vec<(u32, Vec<usize>, PacketSet)>, PacketSet) {
    let mut want: BTreeMap<u32, (Vec<usize>, PacketSet)> = BTreeMap::new();
    let mut rest = known.clone();
    for i in 0..count {
        let p = part(i);
        if p.is_empty() {
            continue;
        }
        rest = rest.difference(&p);
        let e = want
            .entry(key(i))
            .or_insert_with(|| (Vec::new(), known.empty()));
        e.0.push(i);
        e.1 = e.1.union(&p);
    }
    let want = want.into_iter().map(|(k, (v, p))| (k, v, p)).collect();
    (want, rest)
}

fn groups_of(part: &ValuePartition) -> Vec<(u32, Vec<usize>, PacketSet)> {
    part.groups
        .iter()
        .map(|g| (g.key, g.values.clone(), g.packets.clone()))
        .collect()
}

/// A VXLAN packet with the network identifier `vni`.
fn vxlan(arena: &Arc<SetArena>, vni: u32) -> PacketSet {
    let mut h = Header::request(
        "192.0.2.1".parse().unwrap(),
        "192.0.2.2".parse().unwrap(),
        PROTO_UDP,
    )
    .with_src_port(49152)
    .with_dst_port(4789)
    .untagged();
    h.dscp = FieldValue::Known(0);
    h.ecn = FieldValue::Known(0);
    h.src_mac = FieldValue::Unknown;
    h.dst_mac = FieldValue::Unknown;
    h.encap = vec![Encap::Vxlan {
        src: "192.0.2.1".parse().unwrap(),
        dst: "192.0.2.2".parse().unwrap(),
        vni,
    }];
    let inner = Header::request(
        "198.51.100.21".parse().unwrap(),
        "203.0.113.22".parse().unwrap(),
        PROTO_TCP,
    );
    PacketSet::single(arena, &inner).encapsulate(&h).done
}

fn vni() -> impl Strategy<Value = u32> {
    prop_oneof![0u32..64, 0u32..(1 << 24)]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(100))]

    #[test]
    fn the_address_partition_agrees_with_the_host_prefixes(
        addrs in prop::collection::vec(address(), 0..30),
        dsts in prop::collection::vec((prefix(), 1u8..200), 1..6),
        groups in 1u32..4,
        unknown in any::<bool>(),
    ) {
        let mut addrs = addrs;
        addrs.push(dsts[0].0.addr());
        addrs.sort();
        addrs.dedup();
        let arena = SetArena::standalone();
        let all = spec_set(&arena, &dsts, unknown);
        let key = |i: usize| u32::try_from(i).unwrap() % groups;
        let part = all.partition_by_address(AddrField::Dst, &addrs, &key);
        prop_assert!(arena.fault().is_none());
        prop_assert!(part.uncertain.difference(&all).is_empty());
        prop_assert!(unknown || part.uncertain.is_empty());
        let known = spec_set(&arena,&dsts,false);
        let rewritten = if unknown {
            spec_set(&arena,&dsts[..1],false).rewrite(&rsim_core::Rewrite {dst_ip:Some(FieldValue::Unknown),..Default::default()})
        } else {known.empty()};
        prop_assert_eq!(&part.uncertain,&rewritten);
        if unknown {
            let address = dsts[0].0.addr();
            let fixed = rewritten.rewrite(&rsim_core::Rewrite{dst_ip:Some(FieldValue::Known(address)),..Default::default()});
            let fixed_part = fixed.partition_by_address(AddrField::Dst,&addrs,&key);
            prop_assert!(fixed_part.uncertain.is_empty() && fixed_part.unmatched.is_empty());
            prop_assert_eq!(fixed_part.groups.len(),1);
            prop_assert_eq!(&fixed_part.groups[0].packets,&fixed);
            prop_assert_eq!(fixed_part.groups[0].key,key(addrs.binary_search(&address).unwrap()));
        }
        let host = |i: usize| known.in_prefix(AddrField::Dst, &Prefix::host(addrs[i]));
        let (want, rest) = reference_values(&known, addrs.len(), &host, &key);
        prop_assert_eq!(groups_of(&part), want);
        prop_assert_eq!(&part.unmatched, &rest);
    }

    #[test]
    fn the_vni_partition_agrees_with_the_vni_split(
        sent in prop::collection::vec(vni(), 1..8),
        vnis in prop::collection::vec(vni(), 0..12),
        groups in 1u32..4,
    ) {
        let mut sent = sent;
        let mut vnis = vnis;
        sent.extend([0,31,16_777_215]);
        vnis.retain(|v|*v!=31);
        vnis.extend([0,16_777_215]);
        vnis.sort();
        vnis.dedup();
        let arena = SetArena::standalone();
        let all = sent
            .iter()
            .map(|v| vxlan(&arena, *v))
            .reduce(|a, b| a.union(&b))
            .unwrap();
        let key = |i: usize| u32::try_from(i).unwrap() % groups;
        prop_assert!(!all.is_empty());
        prop_assert_eq!(all.vxlan(), all.clone());
        let part = all.partition_by_vxlan_vni(&vnis, &key);
        prop_assert!(arena.fault().is_none());
        prop_assert!(part.uncertain.is_empty());
        let one = |i: usize| if sent.contains(&vnis[i]) {vxlan(&arena,vnis[i])} else {all.empty()};
        for (i,v) in vnis.iter().enumerate() {
            prop_assert_eq!(all.vxlan_vni(*v),one(i));
        }
        let (want, rest) = reference_values(&all, vnis.len(), &one, &key);
        prop_assert_eq!(groups_of(&part), want);
        prop_assert_eq!(&part.unmatched, &rest);
    }
}

/// The set of the header with an unknown destination address.
fn unknown_destination(arena: &Arc<SetArena>, h: &Header) -> PacketSet {
    PacketSet::single(arena, h).rewrite(&rsim_core::Rewrite {
        dst_ip: Some(FieldValue::Unknown),
        ..rsim_core::Rewrite::default()
    })
}

#[test]
fn a_split_by_1_prefix_puts_an_unknown_address_by_its_family_and_the_prefix_length() {
    let arena = SetArena::standalone();
    // The index of the part of the unknown address: 0 matched, 1 uncertain
    // and 2 unmatched.
    let cases = [
        ("192.0.2.2", "192.0.2.1", "0.0.0.0/0", 0usize),
        ("192.0.2.2", "192.0.2.1", "192.0.2.0/24", 1),
        ("192.0.2.2", "192.0.2.1", "::/0", 2),
        ("2001:db8::2", "2001:db8::1", "::/0", 0),
        ("2001:db8::2", "2001:db8::1", "2001:db8::/32", 1),
        ("2001:db8::2", "2001:db8::1", "192.0.2.0/24", 2),
    ];
    for (src, dst, prefix, at) in cases {
        let h = Header::request(src.parse().unwrap(), dst.parse().unwrap(), PROTO_UDP);
        let unknown = unknown_destination(&arena, &h);
        let mut want = [unknown.empty(), unknown.empty(), unknown.empty()];
        want[at] = unknown.clone();
        let p: Prefix = prefix.parse().unwrap();
        let split = unknown.split_prefix(AddrField::Dst, p);
        assert_eq!(
            [split.matched, split.uncertain, split.unmatched],
            want,
            "{prefix}"
        );
        let pred = RulePredicate::exact(MatchFields {
            dst_ip: AddrCond::prefixes(&[prefix]),
            ..MatchFields::any()
        });
        let by_pred = unknown.split(&pred);
        assert_eq!(
            [by_pred.matched, by_pred.uncertain, by_pred.unmatched],
            want,
            "{prefix}"
        );
        let mut t: TriePrefixTable<()> = TriePrefixTable::new();
        t.insert(p, ());
        let part = unknown.partition_by_prefix(AddrField::Dst, &t);
        let mut matched = unknown.empty();
        for (q, _, s) in &part.matched {
            assert_eq!(*q, p, "{prefix}");
            matched = matched.union(s);
        }
        assert_eq!([matched, part.uncertain, part.unmatched], want, "{prefix}");
        assert!(arena.fault().is_none(), "{prefix}");
    }
}

#[test]
fn a_partition_puts_an_unknown_address_by_the_entries_of_its_family() {
    let arena = SetArena::standalone();
    // The part of the unknown address: 0 the group of the first prefix,
    // 1 uncertain and 2 unmatched.
    let cases: [(&str, &[&str], usize); 6] = [
        ("192.0.2.1", &["0.0.0.0/0", "2001:db8::/32"], 0),
        ("192.0.2.1", &["0.0.0.0/0", "192.0.2.0/24"], 1),
        ("192.0.2.1", &["2001:db8::/32", "::/0"], 2),
        (
            "2001:db8::1",
            &["::/0", "192.0.2.0/24", "198.51.100.0/24"],
            0,
        ),
        ("2001:db8::1", &["2001:db8::/32", "0.0.0.0/0"], 1),
        ("2001:db8::1", &["198.51.100.0/24", "0.0.0.0/0"], 2),
    ];
    let winners = [
        Some("0.0.0.0/0"),
        Some("192.0.2.0/24"),
        None,
        Some("::/0"),
        Some("2001:db8::/32"),
        None,
    ];
    for ((addr, prefixes, at), winner) in cases.into_iter().zip(winners) {
        let a: IpAddr = addr.parse().unwrap();
        let h = Header::request(a, a, PROTO_TCP);
        let known = PacketSet::single(&arena, &h);
        let unknown = unknown_destination(&arena, &h);
        let t: TriePrefixTable<usize> = prefixes
            .iter()
            .enumerate()
            .map(|(i, p)| (p.parse::<Prefix>().unwrap(), i))
            .collect();
        let part = known
            .union(&unknown)
            .partition_by_prefix(AddrField::Dst, &t);
        let mut groups: BTreeMap<Prefix, PacketSet> = BTreeMap::new();
        let mut uncertain = known.empty();
        let mut unmatched = known.empty();
        let completed = unknown.rewrite(&rsim_core::Rewrite {
            dst_ip: Some(FieldValue::Known(a)),
            ..Default::default()
        });
        assert_eq!(completed, known);
        match winner {
            Some(p) => {
                groups.insert(p.parse().unwrap(), known.clone());
            }
            None => unmatched = unmatched.union(&known),
        }
        match at {
            0 => {
                let p: Prefix = prefixes[0].parse().unwrap();
                let g = groups.remove(&p).unwrap_or_else(|| known.empty());
                groups.insert(p, g.union(&unknown));
            }
            1 => uncertain = unknown.clone(),
            _ => unmatched = unmatched.union(&unknown),
        }
        let got: Vec<(Prefix, PacketSet)> = part
            .matched
            .iter()
            .map(|(p, _, s)| (*p, s.clone()))
            .collect();
        let want: Vec<(Prefix, PacketSet)> = groups.into_iter().collect();
        assert_eq!(got, want, "{addr} {prefixes:?}");
        assert_eq!(part.uncertain, uncertain, "{addr} {prefixes:?}");
        assert_eq!(part.unmatched, unmatched, "{addr} {prefixes:?}");
        assert!(arena.fault().is_none(), "{addr} {prefixes:?}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn a_split_and_a_partition_of_each_address_field_agree_with_brute_force(
        inserts in prop::collection::vec((prefix(), 0usize..8), 0..40),
        addrs in prop::collection::vec(address(), 2..12),
        src in any::<bool>(),
        reuse in any::<bool>(),
    ) {
        // An insert of a prefix that the table holds replaces its value.
        let mut model: BTreeMap<Prefix, usize> = BTreeMap::new();
        let mut t: TriePrefixTable<usize> = TriePrefixTable::new();
        for (p, v) in &inserts {
            prop_assert_eq!(t.insert(*p, *v), model.insert(*p, *v), "{}", p);
            prop_assert_eq!(t.len(), model.len());
        }
        for (p, v) in &model {
            prop_assert_eq!(t.get(p), Some(v), "{}", p);
        }
        let entries: Vec<(Prefix, usize)> = t.entries().into_iter().map(|(p, v)| (p, *v)).collect();
        let want: Vec<(Prefix, usize)> = model.iter().map(|(p, v)| (*p, *v)).collect();
        prop_assert_eq!(entries, want);
        let prefixes: Vec<Prefix> = model.keys().copied().collect();

        let field = if src { AddrField::Src } else { AddrField::Dst };
        let arena = SetArena::standalone();
        arena.set_slot_reuse(reuse);
        let one = |a: IpAddr| {
            let other = if a.is_ipv4() { "192.0.2.1" } else { "2001:db8:ffff::1" };
            let other: IpAddr = other.parse().unwrap();
            let (s, d) = if src { (a, other) } else { (other, a) };
            PacketSet::single(&arena, &Header::request(s, d, PROTO_TCP))
        };
        let all = addrs.iter().map(|a| one(*a)).reduce(|x, y| x.union(&y)).unwrap();
        let part = all.partition_by_prefix(field, &t);
        prop_assert!(part.uncertain.is_empty());
        for a in &addrs {
            let s = one(*a);
            let got: Vec<(Prefix, usize)> = part
                .matched
                .iter()
                .filter(|(_, _, set)| !s.intersect(set).is_empty())
                .map(|(p, v, _)| (*p, **v))
                .collect();
            match brute(&prefixes, *a) {
                Some(i) => {
                    prop_assert_eq!(got,vec![(prefixes[i],model[&prefixes[i]])],"{}",a);
                    let (_,_,set) = part.matched.iter().find(|(p,_,_)|*p==prefixes[i]).unwrap();
                    prop_assert!(s.is_subset(set) && s.intersect(&part.unmatched).is_empty());
                }
                None => {
                    prop_assert!(got.is_empty(), "{}", a);
                    prop_assert!(s.is_subset(&part.unmatched), "{}", a);
                }
            }
            for p in &prefixes {
                let split = s.split_prefix(field, *p);
                prop_assert!(split.uncertain.is_empty(), "{} {}", a, p);
                if p.contains(*a) {
                    prop_assert_eq!(&split.matched, &s, "{} {}", a, p);
                    prop_assert!(split.unmatched.is_empty(), "{} {}", a, p);
                } else {
                    prop_assert!(split.matched.is_empty(), "{} {}", a, p);
                    prop_assert_eq!(&split.unmatched, &s, "{} {}", a, p);
                }
            }
        }

        // A sweep keeps the input and each set of the partition, and the
        // partition after the sweep gives the same sets.
        let kept: Vec<PacketSet> = part
            .matched
            .iter()
            .map(|(_, _, s)| s.clone())
            .chain([part.unmatched.clone()])
            .collect();
        arena.sweep(|root| {
            root(&all);
            for s in &kept {
                root(s);
            }
        });
        prop_assert!(arena.fault().is_none(), "{:?}", arena.fault());
        let again = all.partition_by_prefix(field, &t);
        let again_sets: Vec<PacketSet> = again
            .matched
            .iter()
            .map(|(_, _, s)| s.clone())
            .chain([again.unmatched.clone()])
            .collect();
        prop_assert_eq!(again_sets, kept);
        prop_assert!(again.uncertain.is_empty());
        let keys = |part:&rsim_core::PrefixPartition<'_,usize>| part.matched.iter().map(|(p,v,_)|(*p,**v)).collect::<Vec<_>>();
        prop_assert_eq!(keys(&part),keys(&again));
        let mut covered = again.unmatched;
        for (_,_,set) in again.matched {
            prop_assert!(!set.is_empty() && set.intersect(&covered).is_empty());
            covered = covered.union(&set);
        }
        prop_assert_eq!(covered,all);
        prop_assert!(arena.fault().is_none(), "{:?}", arena.fault());
    }
}
