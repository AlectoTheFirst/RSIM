//! The packet set operations compared with an explicit list of packet pairs
//! on small random sets. Each header of the lists states all fields, so it
//! is one member of a set.

use std::net::IpAddr;
use std::sync::Arc;

use proptest::prelude::*;
use proptest::test_runner::TestCaseError;
use rsim_core::{
    AddrCond, AddrField, Encap, FieldValue, Header, Mac, Match, MatchClass, MatchFields,
    PROTO_ICMP, PROTO_TCP, PROTO_UDP, PacketPair, PacketSet, PortCond, Prefix, PrefixTable,
    Rewrite, RulePredicate, SessionDirection, SetArena, SetBase, TriePrefixTable, ValueCond,
    VlanTag,
};

const ADDRS: [&str; 4] = ["10.0.0.1", "10.0.0.2", "10.0.1.7", "192.0.2.9"];
const ADDRS6: [&str; 3] = ["2001:db8::1", "2001:db8::2", "2001:db8:1::7"];
const PORTS: [u16; 4] = [22, 53, 1024, 40000];

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn unknown_or<T: Copy + std::fmt::Debug + 'static>(
    v: impl Strategy<Value = T>,
) -> impl Strategy<Value = FieldValue<T>> {
    prop_oneof![5 => v.prop_map(FieldValue::Known), 1 => Just(FieldValue::Unknown)]
}

prop_compose! {
    /// A header that states each field.
    fn header()(
        v6 in prop::bool::weighted(0.3),
        src in 0..ADDRS.len(),
        dst in 0..ADDRS.len(),
        proto in prop_oneof![Just(PROTO_TCP), Just(PROTO_UDP), Just(PROTO_ICMP)],
        sport in unknown_or(prop::sample::select(PORTS.to_vec())),
        dport in unknown_or(prop::sample::select(PORTS.to_vec())),
        flags in prop_oneof![Just(0x02u8), Just(0x10), Just(0x12)],
        icmp in prop_oneof![Just(8u8), Just(0), Just(13)],
        dscp in unknown_or(prop_oneof![Just(0u8), Just(46)]),
        later in prop::bool::weighted(0.1),
        mac in 0u8..3,
        tags in prop_oneof![3 => Just(0usize), 2 => Just(1), 1 => Just(2)],
        outer in tag(),
        inner in tag(),
    ) -> Header {
        let (s, d) = if v6 {
            (ADDRS6[src % ADDRS6.len()], ADDRS6[dst % ADDRS6.len()])
        } else {
            (ADDRS[src], ADDRS[dst])
        };
        let mut h = Header::request(ip(s), ip(d), proto);
        if h.src_port.is_present() {
            h.src_port = sport;
            h.dst_port = dport;
        }
        if h.tcp_flags.is_present() {
            h.tcp_flags = FieldValue::Known(flags);
        }
        if h.icmp_type.is_present() {
            h.icmp_type = FieldValue::Known(icmp);
            h.icmp_code = FieldValue::Known(0);
        }
        h.dscp = dscp;
        h.ecn = FieldValue::Known(0);
        h.src_mac = FieldValue::Known(Mac([0, 0, 0, 0, 0, mac]));
        h.dst_mac = FieldValue::Known(Mac([0, 0, 0, 0, 1, mac]));
        h = with_tags(h.untagged(), tags, outer, inner);
        if later {
            h = h.as_later_fragment();
        }
        h
    }
}

/// A VLAN tag: the VLAN, the priority and the TPID.
type Tag = (u16, u8, u16);

fn tag() -> impl Strategy<Value = Tag> {
    (
        prop::sample::select(vec![10u16, 20]),
        0u8..2,
        prop::sample::select(vec![0x8100u16, 0x88a8]),
    )
}

/// The header with its first `n` tags of `outer` and `inner`.
fn with_tags(mut h: Header, n: usize, outer: Tag, inner: Tag) -> Header {
    if n > 0 {
        h.vlan = FieldValue::Known(outer.0);
        h.l2_priority = FieldValue::Known(outer.1);
        h.vlan_tpid = FieldValue::Known(outer.2);
    }
    if n > 1 {
        h.inner_vlan = FieldValue::Known(inner.0);
        h.inner_l2_priority = FieldValue::Known(inner.1);
        h.inner_vlan_tpid = FieldValue::Known(inner.2);
    }
    h
}

fn headers() -> impl Strategy<Value = Vec<Header>> {
    prop::collection::vec(header(), 0..6)
}

/// True if each address that the rewrite sets has the family of each header.
/// A rewrite does not change the address family.
fn same_family(rw: &Rewrite, hs: &[Header]) -> bool {
    let fam = |v: &Option<FieldValue<IpAddr>>| match v {
        Some(FieldValue::Known(a)) => Some(a.is_ipv6()),
        _ => None,
    };
    [fam(&rw.src_ip), fam(&rw.dst_ip)]
        .into_iter()
        .flatten()
        .all(|v6| {
            hs.iter()
                .all(|h| h.src_ip.known().is_none_or(|a| a.is_ipv6() == v6))
        })
}

/// An explicit set: sorted pairs without repeats.
type Explicit = Vec<PacketPair>;

fn explicit(hs: &[Header]) -> Explicit {
    let mut v: Explicit = hs
        .iter()
        .map(|h| PacketPair {
            original: h.clone(),
            current: h.clone(),
        })
        .collect();
    v.sort();
    v.dedup();
    v
}

/// The set of an explicit list.
fn set(arena: &Arc<SetArena>, e: &Explicit) -> PacketSet {
    let mut s = PacketSet::single(arena, &e.first().map_or_else(dummy, |p| p.current.clone()));
    s = s.empty();
    for p in e {
        s = s.union(&PacketSet::pair(arena, p));
    }
    s
}

fn dummy() -> Header {
    Header::request(ip("10.0.0.1"), ip("10.0.0.2"), PROTO_UDP)
}

fn winner(ps: &[&str], a: IpAddr) -> Option<Prefix> {
    ps.iter()
        .map(|p| p.parse::<Prefix>().unwrap())
        .filter(|p| match (p.addr(), a) {
            (IpAddr::V4(x), IpAddr::V4(y)) => {
                (u32::from(x) ^ u32::from(y)).leading_zeros() >= u32::from(p.len())
            }
            (IpAddr::V6(x), IpAddr::V6(y)) => {
                (u128::from(x) ^ u128::from(y)).leading_zeros() >= u32::from(p.len())
            }
            _ => false,
        })
        .max_by_key(|p| p.len())
}

fn arena() -> Arc<SetArena> {
    SetArena::standalone()
}

fn addr_cond() -> impl Strategy<Value = AddrCond> {
    prop_oneof![
        Just(AddrCond::Any),
        prop::sample::subsequence(
            vec!["10.0.0.0/24", "10.0.0.2/32", "192.0.2.0/24", "10.0.0.0/8"],
            1..3
        )
        .prop_map(|v| AddrCond::prefixes(&v)),
    ]
}

prop_compose! {
    fn a_match()(
        src in addr_cond(),
        dst in addr_cond(),
        proto in prop_oneof![Just(ValueCond::Any), Just(ValueCond::one(PROTO_TCP)), Just(ValueCond::one(PROTO_ICMP))],
        sport in prop_oneof![Just(PortCond::Any), Just(PortCond::In(vec![(0, 1023)]))],
        dport in prop_oneof![Just(PortCond::Any), Just(PortCond::one(53)), Just(PortCond::In(vec![(20, 1024)]))],
        dscp in prop_oneof![Just(ValueCond::Any), Just(ValueCond::one(46))],
        icmp in prop_oneof![Just(ValueCond::Any), Just(ValueCond::one(8))],
        tags in (
            prop_oneof![Just(PortCond::Any), Just(PortCond::one(10)), Just(PortCond::In(vec![(10, 20)]))],
            prop_oneof![Just(ValueCond::Any), Just(ValueCond::one(1))],
            prop_oneof![Just(PortCond::Any), Just(PortCond::one(0x88a8))],
            prop_oneof![Just(PortCond::Any), Just(PortCond::one(20)), Just(PortCond::In(vec![(0, 15)]))],
            prop_oneof![Just(ValueCond::Any), Just(ValueCond::one(0))],
            prop_oneof![Just(PortCond::Any), Just(PortCond::one(0x8100))],
        ),
    ) -> Match {
        let (vlan, l2_priority, vlan_tpid, inner_vlan, inner_l2_priority, inner_vlan_tpid) = tags;
        MatchFields {
            src_ip: src, dst_ip: dst, protocol: proto, src_port: sport, dst_port: dport, dscp, icmp_type: icmp,
            vlan, l2_priority, vlan_tpid, inner_vlan, inner_l2_priority, inner_vlan_tpid,
            ..MatchFields::any()
        }
        .into()
    }
}

fn predicate() -> impl Strategy<Value = RulePredicate> {
    prop_oneof![
        3 => a_match().prop_map(RulePredicate::exact),
        1 => a_match().prop_map(|m| RulePredicate::bounded(m.clone().with_dscp(ValueCond::one(0)), m)),
    ]
}

fn rewrite() -> impl Strategy<Value = Rewrite> {
    let addr = || {
        prop::option::of(unknown_or(
            prop::sample::select(ADDRS.to_vec()).prop_map(ip),
        ))
    };
    let port = || prop::option::of(unknown_or(prop::sample::select(PORTS.to_vec())));
    let dscp = prop::option::of(unknown_or(prop_oneof![Just(0u8), Just(10)]));
    (addr(), addr(), port(), port(), dscp).prop_map(|(s, d, sp, dp, q)| Rewrite {
        src_ip: s,
        dst_ip: d,
        src_port: sp,
        dst_port: dp,
        dscp: q,
        ..Rewrite::default()
    })
}

/// The flow of a header: the protocol, the addresses and the ports.
type Flow = (
    FieldValue<u8>,
    FieldValue<IpAddr>,
    FieldValue<IpAddr>,
    FieldValue<u16>,
    FieldValue<u16>,
);

fn flow(h: &Header) -> Flow {
    (h.protocol, h.src_ip, h.dst_ip, h.src_port, h.dst_port)
}

fn reverse(f: Flow) -> Flow {
    (f.0, f.2, f.1, f.4, f.3)
}

fn with_flow(h: &Header, f: Flow) -> Header {
    let mut h = h.clone();
    h.protocol = f.0;
    h.src_ip = f.1;
    h.dst_ip = f.2;
    h.src_port = f.3;
    h.dst_port = f.4;
    h
}

/// Construct one fully stated reply member while preserving the original
/// request's protocol and family through a change in the outer header.
fn reply_member(original: &Header, mut current: Header) -> PacketPair {
    current.dscp = FieldValue::Known(0);
    current.ecn = FieldValue::Known(0);
    if current.tcp_flags.is_unstated() {
        current.tcp_flags = FieldValue::Known(0x10);
    }
    if current.icmp_type.is_unstated() {
        current.icmp_type = FieldValue::Known(0);
    }
    if current.icmp_code.is_unstated() {
        current.icmp_code = FieldValue::Known(0);
    }
    let mut original = original.clone();
    std::mem::swap(&mut original.src_ip, &mut original.dst_ip);
    std::mem::swap(&mut original.src_port, &mut original.dst_port);
    std::mem::swap(&mut original.src_mac, &mut original.dst_mac);
    original.dscp = current.dscp;
    original.ecn = current.ecn;
    if original.tcp_flags.is_present() && current.tcp_flags.is_present() {
        original.tcp_flags = current.tcp_flags;
    }
    if original.icmp_type.is_present() && current.icmp_type.is_present() {
        original.icmp_type = current.icmp_type;
        original.icmp_code = current.icmp_code;
    }
    PacketPair { original, current }
}

fn oracle_config(cases: u32) -> ProptestConfig {
    ProptestConfig {
        max_global_rejects: 16_384,
        ..ProptestConfig::with_cases(cases)
    }
}

proptest! {
    #![proptest_config(oracle_config(48))]

    #[test]
    fn set_algebra_agrees_with_the_explicit_lists(a in headers(), b in headers()) {
        let ar = arena();
        let (ea, eb) = (explicit(&a), explicit(&b));
        let (sa, sb) = (set(&ar, &ea), set(&ar, &eb));
        let mut union = ea.clone();
        union.extend(eb.iter().cloned());
        union.sort();
        union.dedup();
        let inter: Explicit = ea.iter().filter(|p| eb.contains(p)).cloned().collect();
        let diff: Explicit = ea.iter().filter(|p| !eb.contains(p)).cloned().collect();
        prop_assert_eq!(sa.union(&sb), set(&ar, &union));
        prop_assert_eq!(sa.intersect(&sb), set(&ar, &inter));
        prop_assert_eq!(sa.difference(&sb), set(&ar, &diff));
        prop_assert_eq!(sa.is_empty(), ea.is_empty());
        for p in &ea {
            prop_assert!(sa.contains(p));
        }
        if let Some(w) = sa.witness() {
            prop_assert!(ea.contains(&w), "{:?}", w);
        }
        prop_assert_eq!(sa.project_original(), sa.clone());
        prop_assert_eq!(sa.witness().is_none(),ea.is_empty());
        prop_assert_eq!(sb.witness().is_none(),eb.is_empty());
        let make = |n| PacketSet::single(&ar,&stated(ip("192.0.2.11"),ip("203.0.113.1"),n));
        let shared=make(101);
        let left=sa.union(&shared).union(&make(102));
        let right=sb.union(&shared).union(&make(103));
        prop_assert_eq!(left.intersect(&right),set(&ar,&inter).union(&shared));
        prop_assert_eq!(left.difference(&right),set(&ar,&diff).union(&make(102)));
        prop_assert_eq!(right.difference(&left),sb.difference(&sa).union(&make(103)));
        prop_assert_eq!(ar.fault(),None);
    }

    #[test]
    fn a_split_agrees_with_the_concrete_classification(a in headers(), pred in predicate(), base in any::<bool>()) {
        // A bounded predicate of `predicate()` whose upper match has a DSCP
        // has a definite match outside its upper match.
        let inverted = pred.definite() != pred.upper() && pred.upper().fields().dscp != ValueCond::Any;
        let built = SetBase::build([&pred]);
        prop_assert_eq!(built.is_err(), inverted);
        if inverted {
            prop_assert!(matches!(&built,Err(rsim_core::DdError::InvariantBroken(_))));
        }
        let ar = match built {
            Ok(b) if base => SetArena::new(&b, None),
            _ => arena(),
        };
        let ea = explicit(&a);
        let class = |c: MatchClass| -> Explicit {
            ea.iter().filter(|p| pred.classify(&p.current) == c).cloned().collect()
        };
        // A split by an inverted predicate leaves a fault on the arena, and
        // an arena with a fault builds no set.
        let want = [
            set(&ar, &class(MatchClass::Match)),
            set(&ar, &class(MatchClass::Uncertain)),
            set(&ar, &class(MatchClass::NoMatch)),
        ];
        let s = set(&ar, &ea).split(&pred);
        prop_assert_eq!([s.matched, s.uncertain, s.unmatched], want);
        prop_assert_eq!(ar.fault().is_some(), inverted, "{:?}", ar.fault());
    }

    #[test]
    fn a_prefix_partition_agrees_with_the_longest_match(
        a in headers(),
        ps in prop::sample::subsequence(
            vec!["10.0.0.0/8", "10.0.0.0/24", "10.0.0.2/32", "0.0.0.0/0", "2001:db8::/48", "::/0"],
            0..6
        ),
        dst in any::<bool>(),
    ) {
        let ar = arena();
        let mut t: TriePrefixTable<usize> = TriePrefixTable::new();
        for (i, p) in ps.iter().enumerate() {
            t.insert(p.parse::<Prefix>().unwrap(), i);
        }
        let ea = explicit(&a);
        let field = if dst { AddrField::Dst } else { AddrField::Src };
        let part = set(&ar, &ea).partition_by_prefix(field, &t);
        let addr = |h: &Header| if dst { h.dst_ip } else { h.src_ip };
        let mut want: Vec<(Prefix, Explicit)> = Vec::new();
        let mut unmatched = Vec::new();
        let mut uncertain = Vec::new();
        for p in &ea {
            match addr(&p.current) {
                FieldValue::Known(a) => match winner(&ps,a) {
                    Some(pfx) => match want.iter_mut().find(|(q, _)| *q == pfx) {
                        Some((_, v)) => v.push(p.clone()),
                        None => want.push((pfx, vec![p.clone()])),
                    },
                    None => unmatched.push(p.clone()),
                },
                _ => uncertain.push(p.clone()),
            }
        }
        want.sort_by_key(|(p, _)| *p);
        let got: Vec<(Prefix, PacketSet)> = part.matched.iter().map(|(p, _, s)| (*p, s.clone())).collect();
        let want: Vec<(Prefix, PacketSet)> = want.iter().map(|(p, e)| (*p, set(&ar, e))).collect();
        prop_assert_eq!(got, want);
        prop_assert_eq!(part.unmatched, set(&ar, &unmatched));
        prop_assert_eq!(part.uncertain, set(&ar, &uncertain));
    }

    #[test]
    fn a_rewrite_agrees_with_the_rewrite_of_each_header(a in headers(), rw in rewrite()) {
        prop_assume!(same_family(&rw, &a));
        let ar = arena();
        let ea = explicit(&a);
        let mut want: Explicit = ea
            .iter()
            .map(|p| {
                let mut c = p.current.clone();
                rw.apply_to(&mut c);
                PacketPair { original: p.original.clone(), current: c }
            })
            .collect();
        want.sort();
        want.dedup();
        prop_assert_eq!(set(&ar, &ea).rewrite(&rw), set(&ar, &want));
    }

    #[test]
    fn a_reply_agrees_with_the_reply_header(a in headers(), rw in rewrite()) {
        prop_assume!(same_family(&rw, &a));
        let ar = arena();
        let ea = explicit(&a);
        let s = set(&ar, &ea).rewrite(&rw);
        let mut want_cur = s.empty();
        for p in &ea {
            let mut c = p.current.clone();
            rw.apply_to(&mut c);
            want_cur = want_cur.union(&PacketSet::single(&ar, &c.reply()));
        }
        let r = s.reply();
        prop_assert_eq!(
            r.project(&rsim_core::HEADER_FIELDS),
            want_cur.project(&rsim_core::HEADER_FIELDS)
        );
        for p in &ea {
            let mut c = p.current.clone();
            rw.apply_to(&mut c);
            let pair = reply_member(&p.original, c.reply());
            prop_assert!(r.contains(&pair));
        }
        prop_assert!(r.has_free_levels() && r.has_valid_tags());
    }

    #[test]
    fn a_session_lookup_agrees_with_the_relation_of_the_flows(
        a in headers(),
        rw in rewrite(),
        later in headers(),
        source in 1024u16..40000,
    ) {
        prop_assume!(same_family(&rw, &a));
        check_session(explicit(&a), rw, explicit(&later))?;
        check_translated_session(source, false)?;
    }
}

fn check_translated_session(source: u16, wrapped: bool) -> Result<(), TestCaseError> {
    use FieldValue::Known;
    let ar = arena();
    let original = stated(ip("192.0.2.10"), ip("203.0.113.53"), 53).with_src_port(source);
    let mut entry = original.clone();
    if wrapped {
        let src = ip("198.51.100.1");
        let dst = ip("198.51.100.2");
        let mut outer = stated(src, dst, 4789).with_src_port(49152);
        outer.encap.push(Encap::Vxlan { src, dst, vni: 77 });
        entry = original.encapsulate(&outer).unwrap();
    }
    let row = |original: &Header, current: &Header| {
        PacketSet::pair(
            &ar,
            &PacketPair {
                original: original.clone(),
                current: current.clone(),
            },
        )
    };
    let lookup = row(&original, &entry);
    let mut wire = entry.clone().with_src_port(52000);
    wire.src_ip = Known(ip("198.51.100.99"));
    let commit = row(&original, &wire);
    let (left, right) = lookup.session_binding(&commit);
    let forward = lookup.session_lookup_binding(&left, &right, SessionDirection::Forward);
    prop_assert!(!commit.is_empty());
    prop_assert_eq!(forward.matched, commit.clone());
    prop_assert!(
        forward.unmatched.is_empty()
            && forward.ambiguous.is_empty()
            && forward.uncertain.is_empty()
    );

    let reply = |src: &str, sport, dst: &str, dport| {
        let mut h = stated(ip(src), ip(dst), dport).with_src_port(sport);
        h.src_mac = Known(Mac([0, 0, 0x5e, 0, 0x53, 2]));
        h.dst_mac = Known(Mac([0, 0, 0x5e, 0, 0x53, 1]));
        h
    };
    let key = reply("203.0.113.53", 53, "192.0.2.10", source);
    let (peer, port, restored) = if wrapped {
        (
            "198.51.100.2",
            4789,
            reply("198.51.100.2", 4789, "198.51.100.1", 49152),
        )
    } else {
        ("203.0.113.53", 53, key.clone())
    };
    let reversed = reply(peer, port, "198.51.100.99", 52000);
    let hit = row(&key, &reversed);
    let mut bad_mac = key.clone();
    bad_mac.dst_mac = Known(Mac([0, 0, 0x5e, 0, 0x53, 3]));
    let mut bad_addr = reversed.clone();
    bad_addr.dst_ip = Known(ip("198.51.100.100"));
    let mut miss = row(&key, &reversed.clone().with_dst_port(52001))
        .union(&row(&bad_mac, &reversed))
        .union(&row(&key, &bad_addr));
    if wrapped {
        miss = miss.union(&row(&key, &key));
    }
    let varied = key.clone().with_dscp(46);
    let probes = hit.union(&row(&varied, &reversed)).union(&miss);
    let expected = row(&key, &restored).union(&row(&varied, &restored));
    prop_assert!(!expected.is_empty() && !hit.is_empty() && !miss.is_empty());
    let result = probes.session_lookup_binding(&left, &right, SessionDirection::Reply);
    prop_assert_eq!(result.matched, expected);
    prop_assert_eq!(result.unmatched, miss);
    prop_assert!(result.ambiguous.is_empty() && result.uncertain.is_empty());

    let other = entry.with_src_port(50001);
    let multi = lookup.union(&row(&original, &other));
    let (left, right) = multi.session_binding(&commit);
    let result = hit.session_lookup_binding(&left, &right, SessionDirection::Reply);
    prop_assert_eq!(result.ambiguous, hit);
    prop_assert!(
        result.matched.is_empty() && result.unmatched.is_empty() && result.uncertain.is_empty()
    );
    prop_assert!(ar.fault().is_none());
    Ok(())
}

#[test]
fn the_two_rewrites_and_reverse_pairs_keep_their_owners() {
    let ar = arena();
    let mut input = PacketSet::single(&ar, &dummy()).empty();
    let mut expected = input.empty();
    let mut returns = input.empty();
    let mut crossed = input.empty();
    let mut wrong_returns = input.empty();
    let mut rows = Vec::new();
    let reverse = |addr, port, peer, service| {
        let mut h = stated(ip(peer), ip(addr), port).with_src_port(service);
        std::mem::swap(&mut h.src_mac, &mut h.dst_mac);
        h.dscp = FieldValue::Unstated;
        h.ecn = FieldValue::Unstated;
        h
    };
    for (client, source, other) in [("192.0.2.1", 40001, 40002), ("192.0.2.2", 40002, 40001)] {
        let h = stated(ip(client), ip("203.0.113.53"), 53).with_src_port(source);
        input = input.union(&PacketSet::single(&ar, &h));
        let current = stated(ip("198.51.100.1"), ip("203.0.113.53"), 53).with_src_port(source);
        let row = PacketPair {
            original: h.clone(),
            current: current.clone(),
        };
        expected = expected.union(&PacketSet::pair(&ar, &row));
        rows.push(row);
        crossed = crossed.union(&PacketSet::pair(
            &ar,
            &PacketPair {
                original: h,
                current: current.with_src_port(other),
            },
        ));
        let one = PacketSet::single(&ar, &reverse(client, source, "203.0.113.53", 53));
        let back = |port| {
            one.rewrite(&Rewrite {
                dst_ip: Some(FieldValue::Known(ip("198.51.100.1"))),
                dst_port: Some(FieldValue::Known(port)),
                ..Default::default()
            })
        };
        returns = returns.union(&back(source));
        wrong_returns = wrong_returns.union(&back(other));
    }
    let wire = input.rewrite(&Rewrite {
        src_ip: Some(FieldValue::Known(ip("198.51.100.1"))),
        ..Default::default()
    });
    assert_eq!(wire, expected);
    assert!(!crossed.is_empty() && wire.intersect(&crossed).is_empty());
    assert_eq!(wire.reply(), returns);
    assert!(!wrong_returns.is_empty() && returns.intersect(&wrong_returns).is_empty());
    exact_description(&rows, &wire.describe()).unwrap();
    let members = wire.describe();
    assert!(
        !members
            .iter()
            .any(|m| member_contains(m, &crossed.witness().unwrap()))
    );
    assert_eq!(ar.fault(), None);
}

#[test]
fn opposing_inner_and_outer_addresses_and_ports_select_only_the_outer_flow() {
    let ar = arena();
    let inner = stated(ip("10.0.0.1"), ip("10.0.0.2"), 53);
    let mut input = PacketSet::single(&ar, &inner).empty();
    let mut expected = input.empty();
    let mut responses = input.empty();
    let mut members = Vec::new();
    for (index, dest) in ["198.51.100.2", "198.51.100.3"].into_iter().enumerate() {
        let inner = inner.clone().with_src_port(40000 + index as u16);
        let src = ip("198.51.100.1");
        let dst = ip(dest);
        let mut outer = stated(src, dst, 4789).with_src_port(49000 + index as u16);
        outer.encap.push(Encap::Vxlan {
            src,
            dst,
            vni: 100 + index as u32,
        });
        let mut current = outer.clone();
        current.inner = Some(Box::new(inner.clone()));
        let row = PacketPair {
            original: inner.clone(),
            current: current.clone(),
        };
        members.push(row.clone());
        input = input.union(&PacketSet::pair(&ar, &row));
        current.dst_port = FieldValue::Known(8472);
        expected = expected.union(&PacketSet::pair(
            &ar,
            &PacketPair {
                original: inner.clone(),
                current,
            },
        ));
        let mut back =
            stated(ip("10.0.0.2"), ip("10.0.0.1"), 40000 + index as u16).with_src_port(53);
        std::mem::swap(&mut back.src_mac, &mut back.dst_mac);
        back.dscp = FieldValue::Unstated;
        back.ecn = FieldValue::Unstated;
        let response = PacketSet::single(&ar, &back).rewrite(&Rewrite {
            src_ip: Some(FieldValue::Known(dst)),
            dst_ip: Some(FieldValue::Known(src)),
            src_port: Some(FieldValue::Known(4789)),
            dst_port: Some(FieldValue::Known(49000 + index as u16)),
            ..Default::default()
        });
        responses = responses.union(&response);
    }
    assert_eq!(
        input.rewrite(&Rewrite {
            dst_port: Some(FieldValue::Known(8472)),
            ..Default::default()
        }),
        expected
    );
    assert_eq!(input.reply(), responses);
    let no_ips = Rewrite {
        src_ip: Some(FieldValue::Unknown),
        dst_ip: Some(FieldValue::Unknown),
        ..Default::default()
    };
    let anonymous = input.rewrite(&no_ips).reply();
    assert_eq!(anonymous, responses.rewrite(&no_ips));
    // Both owners have a possible outer response. The two crossed
    // assignments must stay impossible even after hiding both addresses.
    let known = input.reply();
    for (client, wire, dest, other) in [
        (40000, 49000, "198.51.100.2", 40001),
        (40001, 49001, "198.51.100.3", 40000),
    ] {
        let mut current = stated(ip(dest), ip("198.51.100.1"), wire).with_src_port(4789);
        let mut original = stated(ip("10.0.0.2"), ip("10.0.0.1"), client).with_src_port(53);
        std::mem::swap(&mut current.src_mac, &mut current.dst_mac);
        std::mem::swap(&mut original.src_mac, &mut original.dst_mac);
        for (answers, hide) in [(&known, false), (&anonymous, true)] {
            if hide {
                current.src_ip = FieldValue::Unknown;
                current.dst_ip = FieldValue::Unknown;
            }
            let mut reply = PacketPair {
                original: original.clone(),
                current: current.clone(),
            };
            assert!(answers.contains(&reply), "{reply:?}");
            reply.original.dst_port = FieldValue::Known(other);
            assert!(!answers.contains(&reply), "{reply:?}");
        }
    }
    let p = |port| {
        RulePredicate::exact(MatchFields {
            dst_port: PortCond::one(port),
            ..MatchFields::any()
        })
    };
    assert_eq!(input.split(&p(53)).unmatched, input);
    assert_eq!(input.split(&p(4789)).matched, input);
    let mut table = TriePrefixTable::new();
    for (prefix, key) in [
        ("10.0.0.0/8", 0),
        ("198.51.100.0/24", 1),
        ("198.51.100.3/32", 2),
    ] {
        table.insert(prefix.parse().unwrap(), key);
    }
    let part = input.partition_by_prefix(AddrField::Dst, &table);
    assert!(part.uncertain.is_empty() && part.unmatched.is_empty());
    assert_eq!(part.matched.len(), 2);
    for (_, key, set) in part.matched {
        assert_eq!(set, PacketSet::pair(&ar, &members[*key - 1]));
    }
    let members_desc = input.describe();
    exact_description(&members, &members_desc).unwrap();
    let mut crossed = members[0].clone();
    crossed.current.encap = members[1].current.encap.clone();
    assert!(!members_desc.iter().any(|m| member_contains(m, &crossed)));
    let mut crossed = members[0].clone();
    crossed.current.inner = members[1].current.inner.clone();
    assert!(!members_desc.iter().any(|m| member_contains(m, &crossed)));
    assert_eq!(ar.fault(), None);
}

#[test]
fn split_bounds_keep_hit_miss_and_uncertainty_separate() {
    let upper = Match::from(MatchFields {
        protocol: ValueCond::one(PROTO_UDP),
        dst_port: PortCond::one(53),
        ..MatchFields::any()
    });
    let pred = RulePredicate::bounded(upper.clone().with_dscp(ValueCond::one(46)), upper);
    let base = SetBase::build([&pred]).unwrap();
    for ar in [arena(), SetArena::new(&base, None)] {
        let one = |port, dscp| {
            PacketSet::single(
                &ar,
                &stated(ip("192.0.2.1"), ip("192.0.2.2"), port).with_dscp(dscp),
            )
        };
        let yes = one(53, 46);
        let no = one(54, 46);
        let maybe = one(53, 0);
        let parts = yes.union(&no).union(&maybe).split(&pred);
        assert_eq!(
            (parts.matched, parts.unmatched, parts.uncertain),
            (yes, no, maybe)
        );
        assert_eq!(ar.fault(), None);
    }
}

/// The session lookup of `probe` in the correlated binding of `lookup` and its
/// rewrite by `rw`, against the explicit correlated flows.
fn check_session(lookup: Explicit, rw: Rewrite, probe: Explicit) -> Result<(), TestCaseError> {
    {
        let ar = arena();
        let known = |h: &Header| {
            [
                h.src_port,
                h.dst_port,
                h.src_ip.map(|_| 0),
                h.dst_ip.map(|_| 0),
            ]
            .iter()
            .all(|v| !matches!(v, FieldValue::Unknown))
        };
        let mut rw = rw;
        // The explicit model has exact matches only: no unknown value.
        for f in [&mut rw.src_port, &mut rw.dst_port] {
            if matches!(f, Some(FieldValue::Unknown)) {
                *f = None;
            }
        }
        for f in [&mut rw.src_ip, &mut rw.dst_ip] {
            if matches!(f, Some(FieldValue::Unknown)) {
                *f = None;
            }
        }
        let strip_reply_varied = |h: &Header| -> Header {
            let mut k = h.clone();
            k.dscp = FieldValue::Known(0);
            k.ecn = FieldValue::Known(0);
            if k.tcp_flags.is_present() {
                k.tcp_flags = FieldValue::Known(0);
            }
            if k.icmp_type.is_present() {
                k.icmp_type = FieldValue::Known(0);
                k.icmp_code = FieldValue::Known(0);
            }
            k
        };
        let swap_key = |mut k: Header| -> Header {
            std::mem::swap(&mut k.src_ip, &mut k.dst_ip);
            std::mem::swap(&mut k.src_port, &mut k.dst_port);
            std::mem::swap(&mut k.src_mac, &mut k.dst_mac);
            k
        };
        let ea: Explicit = lookup.into_iter().filter(|p| known(&p.current)).collect();
        let lookup_set = set(&ar, &ea);
        let commit = lookup_set.rewrite(&rw);
        let (entry_flow, commit_flow) = lookup_set.session_binding(&commit);
        prop_assert!(entry_flow.has_free_levels() && commit_flow.has_free_levels());
        let pairs: Vec<(Header, Flow, Flow)> = ea
            .iter()
            .map(|p| {
                let mut c = p.current.clone();
                rw.apply_to(&mut c);
                (strip_reply_varied(&p.original), flow(&p.current), flow(&c))
            })
            .collect();
        let probe: Explicit = probe.into_iter().filter(|p| known(&p.current)).collect();
        let s = set(&ar, &probe);
        for dir in [SessionDirection::Forward, SessionDirection::Reply] {
            let r = s.session_lookup_binding(&entry_flow, &commit_flow, dir);
            let mut matched = Vec::new();
            let mut unmatched = Vec::new();
            let mut ambiguous = Vec::new();
            for p in &probe {
                let pk = strip_reply_varied(&p.original);
                let f = flow(&p.current);
                let in_dom = pairs.iter().any(|(ok, l, c)| match dir {
                    SessionDirection::Forward => *ok == pk && *l == f,
                    SessionDirection::Reply => swap_key(ok.clone()) == pk && reverse(*c) == f,
                });
                if !in_dom {
                    unmatched.push(p.clone());
                    continue;
                }
                let mut images: Vec<Flow> = pairs
                    .iter()
                    .filter_map(|(ok, l, c)| match dir {
                        SessionDirection::Forward => (*ok == pk).then_some(*c),
                        SessionDirection::Reply => {
                            (swap_key(ok.clone()) == pk).then_some(reverse(*l))
                        }
                    })
                    .collect();
                images.sort();
                images.dedup();
                match images.as_slice() {
                    [] => unmatched.push(p.clone()),
                    [img] => matched.push(PacketPair {
                        original: p.original.clone(),
                        current: with_flow(&p.current, *img),
                    }),
                    _ => ambiguous.push(p.clone()),
                }
            }
            matched.sort();
            matched.dedup();
            prop_assert_eq!(&r.matched, &set(&ar, &matched), "{:?}", dir);
            prop_assert_eq!(&r.unmatched, &set(&ar, &unmatched), "{:?}", dir);
            prop_assert_eq!(&r.ambiguous, &set(&ar, &ambiguous), "{:?}", dir);
            prop_assert!(r.uncertain.is_empty());
            for x in [&r.matched, &r.unmatched, &r.ambiguous] {
                prop_assert!(x.has_free_levels() && x.has_valid_tags());
            }
        }
    }
    Ok(())
}

#[test]
fn an_unknown_port_matches_its_own_session_and_is_uncertain_against_a_known_port() {
    let ar = arena();
    let h = Header::request(ip("10.0.0.1"), ip("192.0.2.9"), PROTO_UDP)
        .with_src_port(40000)
        .with_dst_port(53);
    let lookup = PacketSet::single(&ar, &h);
    let commit = lookup.rewrite(&Rewrite {
        src_ip: Some(FieldValue::Known(ip("10.0.0.2"))),
        src_port: Some(FieldValue::Unknown),
        ..Rewrite::default()
    });
    let (entry_flow, commit_flow) = lookup.session_binding(&commit);
    let reply = commit.reply();
    let r = reply.session_lookup_binding(&entry_flow, &commit_flow, SessionDirection::Reply);
    assert!(!r.matched.is_empty());
    assert!(r.uncertain.is_empty() && r.unmatched.is_empty());
    let back = r.matched.witness().unwrap().current;
    assert_eq!(back.dst_ip, FieldValue::Known(ip("10.0.0.1")));
    assert_eq!(back.dst_port, FieldValue::Known(40000));
    let known = reply.rewrite(&Rewrite {
        dst_port: Some(FieldValue::Known(5000)),
        ..Rewrite::default()
    });
    let r = known.session_lookup_binding(&entry_flow, &commit_flow, SessionDirection::Reply);
    assert_eq!(r.uncertain, known);
    assert!(r.unmatched.is_empty() && r.ambiguous.is_empty());
    for allocated in [5000, 5001] {
        let wire = commit.rewrite(&Rewrite {
            src_port: Some(FieldValue::Known(allocated)),
            ..Default::default()
        });
        let (entry, actual) = lookup.session_binding(&wire);
        let split = known.session_lookup_binding(&entry, &actual, SessionDirection::Reply);
        assert!(split.uncertain.is_empty() && split.ambiguous.is_empty());
        if allocated == 5000 {
            assert_eq!(split.matched, lookup.reply());
            assert!(split.unmatched.is_empty());
        } else {
            assert_eq!(split.unmatched, known);
            assert!(split.matched.is_empty());
        }
    }
    assert!(r.matched.is_empty());
    assert!(!r.uncertain.is_empty());
    let other = known.rewrite(&Rewrite {
        src_ip: Some(FieldValue::Known(ip("192.0.2.1"))),
        ..Rewrite::default()
    });
    let r = other.session_lookup_binding(&entry_flow, &commit_flow, SessionDirection::Reply);
    assert!(r.matched.is_empty() && r.uncertain.is_empty());
    assert_eq!(r.unmatched, other);
    assert!(r.ambiguous.is_empty());
    let wrong_sport = known.rewrite(&Rewrite {
        src_port: Some(FieldValue::Known(80)),
        ..Rewrite::default()
    });
    let r = wrong_sport.session_lookup_binding(&entry_flow, &commit_flow, SessionDirection::Reply);
    assert!(r.matched.is_empty() && r.uncertain.is_empty());
    assert_eq!(r.unmatched, wrong_sport);
    assert!(r.ambiguous.is_empty());
    let unk_ip = known.rewrite(&Rewrite {
        src_ip: Some(FieldValue::Unknown),
        ..Rewrite::default()
    });
    let r = unk_ip.session_lookup_binding(&entry_flow, &commit_flow, SessionDirection::Reply);
    assert!(r.matched.is_empty() && !r.uncertain.is_empty() && r.unmatched.is_empty());
    assert_eq!(r.uncertain, unk_ip);
    assert!(r.ambiguous.is_empty());
    assert_eq!(ar.fault(), None);
}

#[test]
fn cross_family_rewrite_apply_to_matches_packet_set_rewrite() {
    let ar = arena();
    let mut h = Header::request(ip("2001:db8::1"), ip("2001:db8::2"), PROTO_UDP)
        .with_src_port(40000)
        .with_dst_port(53)
        .untagged();
    h.dscp = FieldValue::Known(0);
    h.ecn = FieldValue::Known(0);
    h.src_mac = FieldValue::Known(rsim_core::Mac([0x02, 0, 0, 0, 0, 1]));
    h.dst_mac = FieldValue::Known(rsim_core::Mac([0x02, 0, 0, 0, 0, 2]));
    let rw = Rewrite {
        src_ip: Some(FieldValue::Known(ip("10.0.0.1"))),
        ..Rewrite::default()
    };
    let mut h_after = h.clone();
    rw.apply_to(&mut h_after);
    assert_eq!(h_after.src_ip, FieldValue::Unknown);
    assert_eq!(h_after.dst_ip, FieldValue::Known(ip("2001:db8::2")));
    let s = PacketSet::single(&ar, &h).rewrite(&rw);
    assert_eq!(s.witness().unwrap().current.src_ip, FieldValue::Unknown);
    assert_eq!(
        s.witness().unwrap().current.dst_ip,
        FieldValue::Known(ip("2001:db8::2"))
    );
}

#[test]
fn apply_defaults_preserves_stated_inner_vlan_and_l2_priority() {
    let mut h = Header::request(ip("10.0.0.1"), ip("10.0.0.2"), PROTO_UDP);
    h.inner_vlan = FieldValue::Known(100);
    h.apply_defaults();
    assert_eq!(h.tag_presence(), (Some(true), Some(true)));
    assert_eq!(h.inner_vlan, FieldValue::Known(100));
    assert_eq!(h.vlan_tpid, FieldValue::Known(0x88a8));

    let mut h2 = Header::request(ip("10.0.0.1"), ip("10.0.0.2"), PROTO_UDP);
    h2.l2_priority = FieldValue::Known(5);
    h2.apply_defaults();
    assert_eq!(h2.tag_presence(), (Some(true), Some(false)));
    assert_eq!(h2.l2_priority, FieldValue::Known(5));
}

/// A UDP request with each field stated and no VLAN tag.
fn stated(src: IpAddr, dst: IpAddr, dst_port: u16) -> Header {
    let mut h = Header::request(src, dst, PROTO_UDP)
        .with_src_port(40000)
        .with_dst_port(dst_port)
        .untagged();
    h.dscp = FieldValue::Known(0);
    h.ecn = FieldValue::Known(0);
    h.src_mac = FieldValue::Known(Mac([0, 0, 0x5e, 0, 0x53, 1]));
    h.dst_mac = FieldValue::Known(Mac([0, 0, 0x5e, 0, 0x53, 2]));
    h
}

/// The pair of a request with itself as the current header.
fn request_pair(h: &Header) -> PacketPair {
    PacketPair {
        original: h.clone(),
        current: h.clone(),
    }
}

/// The IPv6 address whose first 32 bits are the bits of the IPv4 address `a`.
fn v6_with_bits_of(a: &str) -> IpAddr {
    let IpAddr::V4(a) = ip(a) else {
        panic!("{a} is not an IPv4 address")
    };
    IpAddr::V6(std::net::Ipv6Addr::from(u128::from(u32::from(a)) << 96))
}

/// The IPv4 address with the first 32 bits of the IPv6 address `a`.
fn v4_with_bits_of(a: &str) -> IpAddr {
    let IpAddr::V6(a) = ip(a) else {
        panic!("{a} is not an IPv6 address")
    };
    let high = u32::try_from(u128::from(a) >> 96).unwrap();
    IpAddr::V4(std::net::Ipv4Addr::from(high))
}

#[test]
fn a_projection_to_an_address_keeps_the_address_family() {
    let ar = arena();
    let v4 = stated(ip("192.0.2.1"), ip("192.0.2.2"), 53);
    let v6 = stated(ip("2001:db8::1"), ip("2001:db8::"), 53);
    let dst = [rsim_core::HeaderField::DstIp];
    let to_v4 = PacketSet::single(&ar, &v4).project(&dst);
    assert!(to_v4.contains(&request_pair(&v4)));
    let alias = stated(ip("2001:db8::1"), v6_with_bits_of("192.0.2.2"), 53);
    assert!(!to_v4.contains(&request_pair(&alias)));
    let to_v6 = PacketSet::single(&ar, &v6).project(&dst);
    assert!(to_v6.contains(&request_pair(&v6)));
    let alias = stated(ip("192.0.2.1"), v4_with_bits_of("2001:db8::"), 53);
    assert!(!to_v6.contains(&request_pair(&alias)));
    let related =
        PacketSet::single(&ar, &v4).project_with_original(&[rsim_core::HeaderField::SrcIp]);
    assert!(related.contains(&request_pair(&v4)));
    let alias = PacketPair {
        original: v4.clone(),
        current: stated(v6_with_bits_of("192.0.2.1"), ip("2001:db8::2"), 53),
    };
    assert!(!related.contains(&alias));
}

#[test]
fn a_definite_match_outside_the_upper_bound_is_uncertain() {
    let udp: Match = MatchFields {
        protocol: ValueCond::one(PROTO_UDP),
        ..MatchFields::any()
    }
    .into();
    let dns: Match = MatchFields {
        protocol: ValueCond::one(PROTO_UDP),
        dst_port: PortCond::one(53),
        ..MatchFields::any()
    }
    .into();
    let pred = RulePredicate::bounded(udp, dns);
    let web = stated(ip("192.0.2.1"), ip("198.51.100.1"), 80);
    assert_eq!(pred.classify(&web), MatchClass::Uncertain);
    let ar = arena();
    let s = PacketSet::single(&ar, &web).split(&pred);
    assert!(
        matches!(ar.fault(), Some(rsim_core::DdError::InvariantBroken(_))),
        "{:?}",
        ar.fault()
    );
    assert!(s.matched.is_empty() && s.unmatched.is_empty());
    assert!(!s.uncertain.is_empty());
    let dns_request = stated(ip("192.0.2.1"), ip("198.51.100.1"), 53);
    assert_eq!(pred.classify(&dns_request), MatchClass::Match);
    let s = PacketSet::single(&arena(), &dns_request).split(&pred);
    assert!(!s.matched.is_empty() && s.uncertain.is_empty() && s.unmatched.is_empty());
    assert!(SetBase::build([&pred]).is_err());
}

#[test]
fn a_header_with_2_address_families_gives_the_empty_set() {
    for (src, dst) in [("192.0.2.1", "2001:db8::1"), ("2001:db8::1", "192.0.2.1")] {
        let ar = arena();
        let h = stated(ip(src), ip(dst), 53);
        assert!(PacketSet::single(&ar, &h).is_empty(), "{src} {dst}");
        assert!(!PacketSet::single(&ar, &dummy()).contains(&request_pair(&h)));
        assert!(!PacketSet::single(&ar, &stated(ip(src), ip(src), 53)).is_empty());
        assert_eq!(ar.fault(), None);
    }
    let ar = arena();
    let inner = stated(ip("198.51.100.1"), ip("198.51.100.2"), 53);
    let mut outer = Header::request(ip("192.0.2.1"), ip("192.0.2.2"), 47).untagged();
    outer.dscp = FieldValue::Known(0);
    outer.ecn = FieldValue::Known(0);
    outer.src_mac = FieldValue::Known(Mac([0, 0, 0x5e, 0, 0x53, 3]));
    outer.dst_mac = FieldValue::Known(Mac([0, 0, 0x5e, 0, 0x53, 4]));
    outer.encap = vec![Encap::Gre {
        src: ip("2001:db8::1"),
        dst: ip("2001:db8::2"),
    }];
    let s = PacketSet::single(&ar, &inner).encapsulate(&outer);
    assert!(s.done.is_empty() && s.nested.is_empty());
    outer.encap = vec![Encap::Gre {
        src: ip("192.0.2.1"),
        dst: ip("192.0.2.2"),
    }];
    assert!(
        !PacketSet::single(&ar, &inner)
            .encapsulate(&outer)
            .done
            .is_empty()
    );
    assert_eq!(ar.fault(), None);
}

#[test]
fn a_vlan_above_4095_is_unknown() {
    let ar = arena();
    let h = stated(ip("192.0.2.1"), ip("198.51.100.1"), 53);
    let s = PacketSet::single(&ar, &h);
    let set = s.set_vlan(Some(VlanTag::dot1q(4096)));
    assert!(!set.is_empty());
    assert_eq!(set.witness().unwrap().current.vlan, FieldValue::Unknown);
    let pushed = s.push_vlan(4096, 0x8100).done;
    assert_eq!(pushed.witness().unwrap().current.vlan, FieldValue::Unknown);
    let mut tagged = h.clone();
    tagged.vlan = FieldValue::Known(4096);
    tagged.l2_priority = FieldValue::Known(0);
    tagged.vlan_tpid = FieldValue::Known(0x8100);
    let one = PacketSet::single(&ar, &tagged);
    assert_eq!(one.witness().unwrap().current.vlan, FieldValue::Unknown);
}

#[test]
fn a_rewrite_of_an_unstated_tag_keeps_the_untagged_frames() {
    let ar = arena();
    let h = Header::request(ip("192.0.2.1"), ip("198.51.100.1"), PROTO_UDP);
    let rw = Rewrite {
        vlan: Some(FieldValue::Known(10)),
        l2_priority: Some(FieldValue::Known(5)),
        ..Rewrite::default()
    };
    let mut after = h.clone();
    rw.apply_to(&mut after);
    assert_eq!(after.tag_presence().0, None);
    let rewritten = PacketSet::single(&ar, &h).rewrite(&rw);
    let after = PacketSet::single(&ar, &after).forget_original();
    assert!(rewritten.forget_original().is_subset(&after));
    let plain = PacketSet::single(&ar, &h.clone().untagged());
    assert_eq!(rewritten.filter_original(&plain), plain);
    let mut tag = h.clone().untagged();
    tag.vlan = FieldValue::Known(10);
    tag.l2_priority = FieldValue::Known(5);
    tag.vlan_tpid = FieldValue::Known(0x8100);
    let original = PacketSet::single(&ar, &h);
    assert_eq!(rewritten.project_original(), original);
    assert_eq!(
        rewritten.difference(&plain).forget_original(),
        PacketSet::single(&ar, &tag).forget_original()
    );
    assert_eq!(ar.fault(), None);
}

#[test]
fn a_correlated_session_binding_restores_many_to_one_snat_replies() {
    let ar = arena();
    let h1 = Header::request(ip("10.0.0.1"), ip("192.0.2.9"), PROTO_UDP)
        .with_src_port(40000)
        .with_dst_port(53);
    let h2 = Header::request(ip("10.0.0.2"), ip("192.0.2.9"), PROTO_UDP)
        .with_src_port(40001)
        .with_dst_port(53);
    let lookup = PacketSet::single(&ar, &h1).union(&PacketSet::single(&ar, &h2));
    let commit = lookup.rewrite(&Rewrite {
        src_ip: Some(FieldValue::Known(ip("198.51.100.1"))),
        src_port: Some(FieldValue::Unknown),
        ..Rewrite::default()
    });
    let (entry_flow, commit_flow) = lookup.session_binding(&commit);
    assert_ne!(entry_flow, commit_flow);
    let reply = commit.reply();
    let r = reply.session_lookup_binding(&entry_flow, &commit_flow, SessionDirection::Reply);
    assert!(r.uncertain.is_empty() && r.ambiguous.is_empty() && r.unmatched.is_empty());
    let reverse = |addr, port| {
        PacketSet::single(
            &ar,
            &Header::request(ip("192.0.2.9"), ip(addr), PROTO_UDP)
                .with_src_port(53)
                .with_dst_port(port),
        )
    };
    let expected = reverse("10.0.0.1", 40000).union(&reverse("10.0.0.2", 40001));
    assert_eq!(r.matched, expected);
    assert!(r.matched.intersect(&reverse("10.0.0.1", 40001)).is_empty());
    assert!(r.matched.intersect(&reverse("10.0.0.2", 40000)).is_empty());
    assert_eq!(ar.fault(), None);
    assert!(
        r.matched
            .intersects_prefix(AddrField::Dst, &"10.0.0.1/32".parse().unwrap())
    );
    assert!(
        r.matched
            .intersects_prefix(AddrField::Dst, &"10.0.0.2/32".parse().unwrap())
    );
}

#[test]
fn sets_of_two_queries_give_a_fault_and_then_empty_sets() {
    let (a, b) = (arena(), arena());
    let x = PacketSet::single(&a, &dummy());
    let y = PacketSet::single(&b, &dummy());
    assert!(x.union(&y).is_empty());
    assert!(a.fault().is_some());
    assert!(PacketSet::single(&a, &dummy()).is_empty());
    assert!(b.fault().is_none());
}

fn a_copy_to_another_arena_has_the_same_members() {
    let (a, b) = (arena(), arena());
    let x =
        PacketSet::single(&a, &dummy()).union(&PacketSet::single(&a, &dummy().with_dst_port(53)));
    let y = x.copy_to(&b);
    assert_eq!(y.describe(), x.describe());
    assert_eq!(
        y,
        PacketSet::single(&b, &dummy()).union(&PacketSet::single(&b, &dummy().with_dst_port(53)))
    );
}

#[test]
fn a_copy_to_an_arena_of_another_base_has_the_same_members() {
    crate::cases::check!(
        a_copy_to_an_arena_of_another_base_has_the_same_members_case,
        a_copy_to_another_arena_has_the_same_members,
    );
}

fn a_copy_to_an_arena_of_another_base_has_the_same_members_case() {
    let port = |p: u16| {
        RulePredicate::exact(MatchFields {
            dst_port: PortCond::one(p),
            ..MatchFields::any()
        })
    };
    let (dns, ssh) = (port(53), port(22));
    let a = SetArena::new(&SetBase::build([&dns]).unwrap(), None);
    let b = SetArena::new(&SetBase::build([&ssh]).unwrap(), None);
    let headers = |arena: &Arc<SetArena>| {
        [53, 22, 80]
            .iter()
            .map(|p| PacketSet::single(arena, &dummy().with_dst_port(*p)))
            .reduce(|x, y| x.union(&y))
            .unwrap()
    };
    let x = headers(&a).split(&dns).unmatched;
    let y = x.copy_to(&b);
    let built = headers(&b).split(&dns).unmatched;
    assert!(!y.is_empty());
    assert!(y.is_subset(&built) && built.is_subset(&y));
    assert_eq!(y.describe(), x.describe());
    // The copy is a set of the second arena.
    assert_eq!(
        y.split(&ssh).matched.describe(),
        built.split(&ssh).matched.describe()
    );
    assert!(a.fault().is_none() && b.fault().is_none());
}

#[test]
fn a_set_over_the_budget_gives_the_fault_node_budget() {
    let base = SetBase::build([]).unwrap();
    let a = SetArena::new(&base, Some(100));
    let s = PacketSet::single(&a, &dummy());
    assert!(s.is_empty());
    assert!(matches!(
        a.fault(),
        Some(rsim_core::DdError::NodeBudget { budget: 100 })
    ));
}

// ------------------------------------------------------------ description

use rsim_core::{HeaderField, Member, Values};

fn field_value(h: &Header, f: HeaderField) -> FieldValue<u128> {
    let ip = |v: FieldValue<IpAddr>| v.map(rsim_core::bits::ip_bits);
    let n = |v: FieldValue<u16>| v.map(u128::from);
    let b = |v: FieldValue<u8>| v.map(u128::from);
    match f {
        HeaderField::SrcMac => h.src_mac.map(rsim_core::bits::mac_bits),
        HeaderField::DstMac => h.dst_mac.map(rsim_core::bits::mac_bits),
        HeaderField::Vlan => n(h.vlan),
        HeaderField::L2Priority => b(h.l2_priority),
        HeaderField::VlanTpid => n(h.vlan_tpid),
        HeaderField::InnerVlan => n(h.inner_vlan),
        HeaderField::InnerL2Priority => b(h.inner_l2_priority),
        HeaderField::InnerVlanTpid => n(h.inner_vlan_tpid),
        HeaderField::SrcIp => ip(h.src_ip),
        HeaderField::DstIp => ip(h.dst_ip),
        HeaderField::Protocol => b(h.protocol),
        HeaderField::Dscp => b(h.dscp),
        HeaderField::Ecn => b(h.ecn),
        HeaderField::Fragment => h.fragment.map(rsim_core::bits::fragment_code),
        HeaderField::SrcPort => n(h.src_port),
        HeaderField::DstPort => n(h.dst_port),
        HeaderField::TcpFlags => b(h.tcp_flags),
        HeaderField::IcmpType => b(h.icmp_type),
        HeaderField::IcmpCode => b(h.icmp_code),
        HeaderField::MplsTrafficClass => b(h.mpls_tc),
    }
}

fn holds(v: &Values, x: FieldValue<u128>, addr: Option<IpAddr>, orig: FieldValue<u128>) -> bool {
    match (v, x) {
        (Values::Absent, FieldValue::Absent) => true,
        (Values::Unknown, FieldValue::Unknown) => true,
        (Values::Original, x) => x == orig,
        (Values::Translated(prefix), FieldValue::Known(x)) => {
            let width = if prefix.is_ipv4() { 32 } else { 128 };
            let mask = u128::MAX
                .checked_shr(128 - (width - u32::from(prefix.len())))
                .unwrap_or(0);
            addr.is_some_and(|a| prefix.contains(a))
                && orig.known().is_some_and(|o| x & mask == o & mask)
        }
        (Values::Ranges(rs), FieldValue::Known(x)) => rs.iter().any(|&(lo, hi)| lo <= x && x <= hi),
        (Values::Prefixes(ps), FieldValue::Known(_)) => {
            addr.is_some_and(|a| ps.iter().any(|p| p.contains(a)))
        }
        _ => false,
    }
}

/// True if the member holds the pair: each field of each header.
fn member_contains(m: &Member, p: &PacketPair) -> bool {
    use rsim_core::HEADER_FIELDS;
    let addr = |h: &Header, f: HeaderField| match f {
        HeaderField::SrcIp => h.src_ip.known(),
        HeaderField::DstIp => h.dst_ip.known(),
        _ => None,
    };
    HEADER_FIELDS.iter().all(|&f| {
        let o = field_value(&p.original, f);
        holds(m.original.get(f), o, addr(&p.original, f), o)
            && holds(
                m.current.get(f),
                field_value(&p.current, f),
                addr(&p.current, f),
                o,
            )
    }) && m.original.encap.is_none()
        && m.original.inner.is_none()
        && encap_holds(&m.current.encap, &p.current)
        && match (&m.current.inner, &p.current.inner) {
            (None, None) => true,
            (Some(mi), Some(pi)) => HEADER_FIELDS.iter().all(|&f| {
                let o = field_value(&p.original, f);
                holds(mi.get(f), field_value(pi, f), addr(pi, f), o)
            }),
            _ => false,
        }
}

/// True if the encapsulation of a member holds the encapsulation of `h`.
fn encap_holds(d: &Option<rsim_core::EncapDesc>, h: &Header) -> bool {
    use rsim_core::bits::{
        ENCAP_GRE, ENCAP_MPLS, ENCAP_VCMP, ENCAP_VXLAN, ENCAP_WIREGUARD, ip_bits,
    };
    let r = |v: &Values, x: u128| matches!(v, Values::Ranges(rs) if rs.iter().any(|&(lo, hi)| lo <= x && x <= hi));
    match (d, h.encap.first()) {
        (None, None) => true,
        (Some(d), Some(e)) => {
            let (kind, src, dst, vni, label) = match e {
                Encap::Vxlan { src, dst, vni } => (
                    ENCAP_VXLAN,
                    ip_bits(*src),
                    ip_bits(*dst),
                    u128::from(*vni),
                    0,
                ),
                Encap::Gre { src, dst } => (ENCAP_GRE, ip_bits(*src), ip_bits(*dst), 0, 0),
                Encap::Mpls { label, .. } => (ENCAP_MPLS, 0, 0, 0, u128::from(*label)),
                Encap::Wireguard { src, dst } => {
                    (ENCAP_WIREGUARD, ip_bits(*src), ip_bits(*dst), 0, 0)
                }
                Encap::Vcmp { src, dst, segment } => (
                    ENCAP_VCMP,
                    ip_bits(*src),
                    ip_bits(*dst),
                    u128::from(*segment),
                    0,
                ),
            };
            d.kind == kind
                && d.ipv6 == h.ipv6
                && r(&d.src, src)
                && r(&d.dst, dst)
                && r(&d.vni, vni)
                && r(&d.label, label)
        }
        _ => false,
    }
}

/// Count a Cartesian product independently of the diagram. A reference to
/// the original or a host-preserving translation adds no independent choice.
fn header_population(header: &rsim_core::HeaderDesc) -> u128 {
    fn choices(value: &Values) -> u128 {
        match value {
            Values::Absent | Values::Unknown | Values::Original | Values::Translated(_) => 1,
            Values::Ranges(rs) => rs.iter().fold(0u128, |n, &(lo, hi)| {
                n.saturating_add((hi - lo).saturating_add(1))
            }),
            Values::Prefixes(ps) => ps.iter().fold(0u128, |n, p| {
                let width = if p.is_ipv4() { 32 } else { 128 };
                n.saturating_add(
                    1u128
                        .checked_shl(width - u32::from(p.len()))
                        .unwrap_or(u128::MAX),
                )
            }),
        }
    }
    let mut size = header
        .fields
        .iter()
        .map(|(_, v)| choices(v))
        .fold(1, u128::saturating_mul);
    if let Some(encap) = &header.encap {
        for v in [&encap.src, &encap.dst, &encap.vni, &encap.label] {
            size = size.saturating_mul(choices(v));
        }
    }
    if let Some(inner) = &header.inner {
        size = size.saturating_mul(header_population(inner));
    }
    size
}

fn exact_description(rows: &[PacketPair], members: &[Member]) -> Result<(), TestCaseError> {
    prop_assert_eq!(rows.is_empty(), members.is_empty());
    for pair in rows {
        let hits = members.iter().filter(|m| member_contains(m, pair)).count();
        prop_assert_eq!(hits, 1, "{:?} in {:?}", pair, members);
    }
    for member in members {
        let hits = rows.iter().filter(|p| member_contains(member, p)).count();
        let size =
            header_population(&member.original).saturating_mul(header_population(&member.current));
        prop_assert!(hits > 0);
        prop_assert_eq!(size, hits as u128, "{:?}", member);
    }
    Ok(())
}

proptest! {
    #![proptest_config(oracle_config(48))]

    /// Each pair of the set is in exactly 1 member of its description, and
    /// the description has no member outside the set.
    #[test]
    fn the_members_of_a_description_are_disjoint_and_cover_the_set(a in headers(), rw in rewrite()) {
        prop_assume!(same_family(&rw, &a));
        let ar = arena();
        let mut want: Explicit = explicit(&a)
            .into_iter()
            .map(|p| {
                let mut c = p.current.clone();
                rw.apply_to(&mut c);
                PacketPair { original: p.original, current: c }
            })
            .collect();
        want.sort();
        want.dedup();
        let s = set(&ar, &want);
        exact_description(&want, &s.describe())?;
        prop_assert!(ar.fault().is_none());
    }
}

// ------------------------------------------------------------ encapsulation

const VTEPS: [&str; 3] = ["198.51.100.1", "198.51.100.2", "203.0.113.5"];
const VTEPS6: [&str; 2] = ["2001:db8:ff::1", "2001:db8:ff::2"];

prop_compose! {
    /// An outer header with one encapsulation and each field stated.
    fn outer()(
        v6 in prop::bool::weighted(0.2),
        src in 0..VTEPS.len(),
        dst in 0..VTEPS.len(),
        kind in 0u8..5,
        sport in unknown_or(prop_oneof![Just(49152u16), Just(50000)]),
        vni in prop_oneof![Just(10u32), Just(20)],
        dscp in prop_oneof![Just(0u8), Just(46)],
        mac in 0u8..2,
    ) -> Header {
        let (s, d) = if v6 {
            (ip(VTEPS6[src % VTEPS6.len()]), ip(VTEPS6[dst % VTEPS6.len()]))
        } else {
            (ip(VTEPS[src]), ip(VTEPS[dst]))
        };
        let proto = if kind == 1 { 47 } else { PROTO_UDP };
        let mut h = Header::request(s, d, proto);
        if proto == PROTO_UDP {
            h.src_port = sport;
            h.dst_port = FieldValue::Known(4789);
        }
        h.dscp = FieldValue::Known(dscp);
        h.ecn = FieldValue::Known(0);
        h.src_mac = FieldValue::Known(Mac([0, 0, 0, 0, 2, mac]));
        h.dst_mac = FieldValue::Known(Mac([0, 0, 0, 0, 3, mac]));
        h = h.untagged();
        let e = match kind {
            0 => Encap::Vxlan { src: s, dst: d, vni },
            1 => Encap::Gre { src: s, dst: d },
            3 => Encap::Wireguard { src: s, dst: d },
            4 => Encap::Vcmp { src: s, dst: d, segment: vni },
            _ => {
                h.mpls_tc = FieldValue::Known(5);
                Encap::Mpls { label: 100 + vni, traffic_class: FieldValue::Known(5) }
            }
        };
        h.encap = vec![e];
        h
    }
}

/// Pairs of a plain original request and a current header: the request,
/// with a rewrite or not, and then in an outer header or not.
fn pairs() -> impl Strategy<Value = Explicit> {
    let item = (
        header(),
        prop::option::weighted(0.4, rewrite()),
        prop::option::weighted(0.5, outer()),
    );
    prop::collection::vec(item, 0..6).prop_map(|v| {
        let mut e: Explicit = v
            .into_iter()
            .map(|(h, rw, o)| {
                let mut c = h.clone();
                if let Some(rw) = rw.filter(|rw| same_family(rw, std::slice::from_ref(&h))) {
                    rw.apply_to(&mut c);
                }
                PacketPair {
                    current: match &o {
                        Some(o) => c.encapsulate(o).unwrap(),
                        None => c,
                    },
                    original: h,
                }
            })
            .collect();
        e.sort();
        e.dedup();
        e
    })
}

/// Adds a pair to the group of a prefix.
fn add_to(want: &mut Vec<(Prefix, Explicit)>, pfx: Prefix, p: &PacketPair) {
    match want.iter_mut().find(|(q, _)| *q == pfx) {
        Some((_, v)) => v.push(p.clone()),
        None => want.push((pfx, vec![p.clone()])),
    }
}

fn is_encapsulated(p: &PacketPair) -> bool {
    !p.current.encap.is_empty()
}

/// Known addresses and tunnel endpoints determine the current family.
/// With neither, the current header retains its own family.
fn current_family(p: &PacketPair) -> bool {
    let h = &p.current;
    match (h.src_ip, h.dst_ip, h.encap.first()) {
        (FieldValue::Known(a), _, _) | (_, FieldValue::Known(a), _) => a.is_ipv6(),
        (
            _,
            _,
            Some(
                Encap::Gre { src, .. }
                | Encap::Vxlan { src, .. }
                | Encap::Wireguard { src, .. }
                | Encap::Vcmp { src, .. },
            ),
        ) => src.is_ipv6(),
        _ => h.ipv6,
    }
}

#[test]
fn forgetting_the_original_keeps_the_current_family_with_unknown_addresses() {
    let ar = arena();
    let v4 = dummy();
    let v6 = Header::request(ip("2001:db8::1"), ip("2001:db8::2"), PROTO_UDP);
    for (original, other) in [(&v4, &v6), (&v6, &v4)] {
        let mut current = original.clone();
        current.src_ip = FieldValue::Unknown;
        current.dst_ip = FieldValue::Unknown;
        let pair = PacketPair {
            original: original.clone(),
            current,
        };
        let forgot = PacketSet::pair(&ar, &pair).forget_original();
        let mut probe = PacketPair {
            original: other.clone(),
            current: pair.current,
        };
        assert!(forgot.contains(&probe));
        probe.current.ipv6 = !probe.current.ipv6;
        assert!(!forgot.contains(&probe));
    }
}

fn currents(e: &Explicit) -> Vec<Header> {
    e.iter().map(|p| p.current.clone()).collect()
}

fn sorted(mut e: Explicit) -> Explicit {
    e.sort();
    e.dedup();
    e
}

proptest! {
    #![proptest_config(oracle_config(48))]

    #[test]
    fn the_set_algebra_agrees_with_lists_of_encapsulated_pairs(ea in pairs(), eb in pairs()) {
        let ar = arena();
        let (sa, sb) = (set(&ar, &ea), set(&ar, &eb));
        let mut union = ea.clone();
        union.extend(eb.iter().cloned());
        let union = sorted(union);
        let inter: Explicit = ea.iter().filter(|p| eb.contains(p)).cloned().collect();
        let diff: Explicit = ea.iter().filter(|p| !eb.contains(p)).cloned().collect();
        prop_assert_eq!(sa.union(&sb), set(&ar, &union));
        prop_assert_eq!(sa.intersect(&sb), set(&ar, &inter));
        prop_assert_eq!(sa.difference(&sb), set(&ar, &diff));
        prop_assert_eq!(sa.is_empty(), ea.is_empty());
        for p in &ea {
            prop_assert!(sa.contains(p));
        }
        for p in &eb {
            prop_assert_eq!(sa.contains(p), ea.contains(p));
        }
        if let Some(w) = sa.witness() {
            prop_assert!(ea.contains(&w), "{:?}", w);
        }
        let originals: Explicit = sorted(ea
            .iter()
            .map(|p| PacketPair { original: p.original.clone(), current: p.original.clone() })
            .collect());
        let po = sa.project_original();
        prop_assert_eq!(&po, &set(&ar, &originals));
        let projected = sa.project(&[rsim_core::HeaderField::DstIp]);
        let related = sa.project_with_original(&[rsim_core::HeaderField::Dscp]);
        let related_src = sa.project_with_original(&[rsim_core::HeaderField::SrcIp]);
        for x in [&sa, &po, &projected, &related, &related_src] {
            prop_assert!(x.has_free_levels());
        }
        for p in ea.iter().chain(&eb) {
            let family = current_family(p);
            let kept = ea
                .iter()
                .any(|q| q.current.dst_ip == p.current.dst_ip && current_family(q) == family);
            prop_assert_eq!(projected.contains(p), kept, "{:?}", p);
        }
        for p in ea.iter().chain(&eb) {
            for q in ea.iter().chain(&eb) {
                let probe = PacketPair { original: q.original.clone(), current: p.current.clone() };
                let family = current_family(&probe);
                let kept = ea.iter().any(|r| {
                    r.original == probe.original
                        && r.current.src_ip == probe.current.src_ip
                        && current_family(r) == family
                });
                prop_assert_eq!(related_src.contains(&probe), kept, "{:?}", probe);
            }
        }
        // A projection leaves the tags of the other banks free.
        prop_assert!(sa.has_valid_tags() && po.has_valid_tags());
        prop_assert!(sa.is_subset(&related));
        prop_assert_eq!(related.project_original(), po.clone());
        for p in &eb {
            let kept = ea.iter().any(|q| q.original == p.original && q.current.dscp == p.current.dscp);
            prop_assert_eq!(related.contains(p), kept, "{:?}", p);
        }
        let forgot = sa.forget_original();
        prop_assert!(forgot.has_free_levels());
        prop_assert!(sa.is_subset(&forgot));
        for p in ea.iter().chain(&eb) {
            for q in ea.iter().chain(&eb) {
                let probe = PacketPair { original: q.original.clone(), current: p.current.clone() };
                // Header equality includes the retained family and the inner header.
                let kept = ea.iter().any(|r| r.current == probe.current);
                prop_assert_eq!(forgot.contains(&probe), kept, "{:?}", probe);
            }
        }
    }

    #[test]
    fn an_encapsulation_agrees_with_the_encapsulation_of_each_header(ea in pairs(), o in outer()) {
        let ar = arena();
        let s = set(&ar, &ea);
        let r = s.encapsulate(&o);
        let done: Explicit = sorted(ea
            .iter()
            .filter_map(|p| Some(PacketPair {
                original: p.original.clone(),
                current: p.current.encapsulate(&o)?,
            }))
            .collect());
        let nested: Explicit = ea.iter().filter(|p| is_encapsulated(p)).cloned().collect();
        prop_assert_eq!(&r.done, &set(&ar, &done));
        prop_assert_eq!(&r.nested, &set(&ar, &nested));
        prop_assert!((r.done.has_free_levels() && r.done.has_valid_tags()) && (r.nested.has_free_levels() && r.nested.has_valid_tags()));
        // The 2 parts partition the input.
        let back = r.done.decapsulate();
        prop_assert!(back.plain.is_empty());
        prop_assert!(back.done.intersect(&r.nested).is_empty());
        prop_assert_eq!(back.done.union(&r.nested), s);
    }

    #[test]
    fn a_decapsulation_agrees_with_the_decapsulation_of_each_header(ea in pairs()) {
        let ar = arena();
        let s = set(&ar, &ea);
        let r = s.decapsulate();
        let done: Explicit = sorted(ea
            .iter()
            .filter_map(|p| Some(PacketPair {
                original: p.original.clone(),
                current: p.current.decapsulate()?,
            }))
            .collect());
        let plain: Explicit = ea.iter().filter(|p| !is_encapsulated(p)).cloned().collect();
        prop_assert_eq!(&r.done, &set(&ar, &done));
        prop_assert_eq!(&r.plain, &set(&ar, &plain));
        prop_assert!((r.done.has_free_levels() && r.done.has_valid_tags()) && (r.plain.has_free_levels() && r.plain.has_valid_tags()));
        // The 2 parts partition the input.
        prop_assert!(r.plain.is_subset(&s));
        prop_assert!(s.difference(&r.plain).decapsulate().plain.is_empty());
        prop_assert_eq!(
            r.done.project_original().union(&r.plain.project_original()),
            s.project_original()
        );
    }

    #[test]
    fn an_encapsulation_and_then_a_decapsulation_give_the_same_set(
        a in headers(),
        rw in rewrite(),
        o in outer(),
        v6 in any::<bool>(),
    ) {
        prop_assume!(same_family(&rw, &a));
        let ar = arena();
        // A set of rewritten pairs, and a request with unstated fields.
        let (src, dst) = if v6 { ("2001:db8::1", "2001:db8::2") } else { ("10.0.0.1", "10.0.0.2") };
        let wide = PacketSet::single(&ar, &Header::request(ip(src), ip(dst), PROTO_TCP));
        let s = set(&ar, &explicit(&a)).rewrite(&rw).union(&wide);
        let e = s.encapsulate(&o);
        prop_assert!(e.nested.is_empty());
        prop_assert!(e.done.has_free_levels() && e.done.has_valid_tags());
        let d = e.done.decapsulate();
        prop_assert!(d.plain.is_empty());
        prop_assert_eq!(d.done, s);
    }

    #[test]
    fn a_rewrite_of_an_encapsulated_pair_changes_the_outer_header(ea in pairs(), rw in rewrite()) {
        // A plain current header has the address family of its original
        // request, also with unknown addresses.
        let plain: Vec<Header> = ea.iter().filter(|p| !is_encapsulated(p)).map(|p| p.original.clone()).collect();
        prop_assume!(same_family(&rw, &currents(&ea)) && same_family(&rw, &plain));
        let ar = arena();
        let want: Explicit = sorted(ea
            .iter()
            .map(|p| {
                let mut c = p.current.clone();
                rw.apply_to(&mut c);
                PacketPair { original: p.original.clone(), current: c }
            })
            .collect());
        let input = set(&ar,&ea);
        let r = input.rewrite(&rw);
        prop_assert_eq!(&r, &set(&ar, &want));
        prop_assert_eq!(r.project_original(),input.project_original());
        for p in &ea {
            let one = PacketSet::pair(&ar,p).rewrite(&rw);
            let image = one.witness().unwrap();
            prop_assert_eq!(&image.original,&p.original);
            prop_assert_eq!(&image.current.inner,&p.current.inner);
        }
        prop_assert_eq!(ar.fault(),None);
        prop_assert!(r.has_free_levels() && r.has_valid_tags());
    }

    #[test]
    fn a_split_of_an_encapsulated_pair_reads_the_outer_header(ea in pairs(), pred in predicate()) {
        let ar = arena();
        let inverted = pred.definite()!=pred.upper() && pred.upper().fields().dscp!=ValueCond::Any;
        prop_assert_eq!(SetBase::build([&pred]).is_err(),inverted);
        let class = |c: MatchClass| -> Explicit {
            ea.iter().filter(|p| pred.classify(&p.current) == c).cloned().collect()
        };
        // A split by an inverted predicate leaves a fault on the arena, and
        // an arena with a fault builds no set.
        let want = [
            set(&ar, &class(MatchClass::Match)),
            set(&ar, &class(MatchClass::Uncertain)),
            set(&ar, &class(MatchClass::NoMatch)),
        ];
        let s = set(&ar, &ea).split(&pred);
        prop_assert_eq!([s.matched, s.uncertain, s.unmatched], want);
        prop_assert_eq!(ar.fault().is_some(), inverted, "{:?}", ar.fault());
    }

    #[test]
    fn a_prefix_partition_of_an_encapsulated_pair_reads_the_outer_address(
        ea in pairs(),
        ps in prop::sample::subsequence(
            vec!["10.0.0.0/8", "198.51.100.0/24", "198.51.100.2/32", "0.0.0.0/0", "2001:db8:ff::/48"],
            0..5
        ),
    ) {
        let ar = arena();
        let mut t: TriePrefixTable<usize> = TriePrefixTable::new();
        for (i, p) in ps.iter().enumerate() {
            t.insert(p.parse::<Prefix>().unwrap(), i);
        }
        let part = set(&ar, &ea).partition_by_prefix(AddrField::Dst, &t);
        let mut want: Vec<(Prefix, Explicit)> = Vec::new();
        let mut unmatched = Vec::new();
        let mut uncertain = Vec::new();
        for p in &ea {
            let FieldValue::Known(a) = p.current.dst_ip else {
                // An unknown address is unmatched with no entry of its
                // family, in the group of the only entry of its family if
                // that entry has length 0, and uncertain otherwise.
                let v6 = current_family(p);
                let family: Vec<Prefix> = t
                    .entries()
                    .into_iter()
                    .map(|(q, _)| q)
                    .filter(|q| q.is_ipv4() != v6)
                    .collect();
                match family.as_slice() {
                    [] => unmatched.push(p.clone()),
                    [q] if q.len() == 0 => add_to(&mut want, *q, p),
                    _ => uncertain.push(p.clone()),
                }
                continue;
            };
            match winner(&ps,a) {
                Some(pfx) => add_to(&mut want, pfx, p),
                None => unmatched.push(p.clone()),
            }
        }
        want.sort_by_key(|(p, _)| *p);
        let got: Vec<(Prefix, PacketSet)> = part.matched.iter().map(|(p, _, s)| (*p, s.clone())).collect();
        let want: Vec<(Prefix, PacketSet)> = want.iter().map(|(p, e)| (*p, set(&ar, e))).collect();
        prop_assert_eq!(got, want);
        prop_assert_eq!(part.unmatched, set(&ar, &unmatched));
        prop_assert_eq!(part.uncertain, set(&ar, &uncertain));
    }

    #[test]
    fn the_reply_of_an_encapsulated_pair_is_the_reply_of_its_outer_header(ea in pairs()) {
        let ar = arena();
        let s = set(&ar, &ea);
        let mut want_cur = s.empty();
        for p in &ea {
            // The outer header retains its family even with both addresses unknown.
            let r = p.current.reply();
            want_cur = want_cur.union(&PacketSet::single(&ar, &r));
        }
        let r = s.reply();
        prop_assert_eq!(
            r.project(&rsim_core::HEADER_FIELDS),
            want_cur.project(&rsim_core::HEADER_FIELDS)
        );
        for p in &ea {
            let pair = reply_member(&p.original,p.current.reply());
            prop_assert!(r.contains(&pair),"{:?}",pair);
        }
        prop_assert!(r.has_free_levels() && r.has_valid_tags());
        prop_assert_eq!(ar.fault(), None);
    }

    #[test]
    fn a_session_lookup_of_encapsulated_pairs_reads_the_outer_flow(
        lookup in pairs(),
        rw in rewrite(),
        probe in pairs(),
        source in 1024u16..40000,
    ) {
        prop_assume!(same_family(&rw, &currents(&lookup)));
        // The relation joins the lookup and the commit by the original
        // request, so the explicit model needs 1 pair for each original
        // request.
        let mut lookup = lookup;
        lookup.dedup_by(|a, b| a.original == b.original);
        check_session(lookup, rw, probe)?;
        check_translated_session(source, true)?;
    }

    /// Each pair of the set is in exactly 1 member of its description, and
    /// the description has no member outside the set.
    #[test]
    fn the_members_of_the_description_of_encapsulated_pairs_are_disjoint_and_cover_the_set(ea in pairs()) {
        let ar = arena();
        let s = set(&ar, &ea);
        let members = s.describe();
        exact_description(&ea, &members)?;
        prop_assert!(ar.fault().is_none());
    }
}

#[test]
fn a_single_encapsulated_request_has_the_inner_header_as_its_original_request() {
    let ar = arena();
    let inner = Header::request(ip("10.0.0.1"), ip("10.0.0.2"), PROTO_TCP).with_dst_port(22);
    let mut o = Header::request(ip("198.51.100.1"), ip("198.51.100.2"), PROTO_UDP)
        .with_src_port(49152)
        .with_dst_port(4789);
    o.dscp = FieldValue::Known(0);
    o.ecn = FieldValue::Known(0);
    o.src_mac = FieldValue::Known(Mac([0, 0, 0, 0, 2, 1]));
    o.dst_mac = FieldValue::Known(Mac([0, 0, 0, 0, 3, 1]));
    o = o.untagged();
    o.encap = vec![Encap::Vxlan {
        src: ip("198.51.100.1"),
        dst: ip("198.51.100.2"),
        vni: 10,
    }];
    let h = inner.encapsulate(&o).unwrap();
    let s = PacketSet::single(&ar, &h);
    assert_eq!(s, PacketSet::single(&ar, &inner).encapsulate(&o).done);
    assert_eq!(s.project_original(), PacketSet::single(&ar, &inner));
    let mut outer = o.clone();
    outer.encap.clear();
    assert!(
        s.filter_original(&PacketSet::single(&ar, &outer))
            .is_empty()
    );
    let w = s.witness().unwrap();
    assert_eq!(w.current.encap, o.encap);
    assert!(PacketSet::single(&ar, &w.original).contains(&PacketPair {
        original: w.original.clone(),
        current: w.current.decapsulate().unwrap(),
    }));
    assert!(s.has_free_levels() && s.has_valid_tags());
}

#[test]
#[should_panic(expected = "no unstated field")]
fn an_outer_header_with_an_unstated_field_is_refused() {
    let ar = arena();
    let mut o = Header::request(ip("198.51.100.1"), ip("198.51.100.2"), 47)
        .untagged()
        .with_dscp(0)
        .with_ecn(0);
    o.src_mac = FieldValue::Unknown;
    o.dst_mac = FieldValue::Unknown;
    o.encap = vec![Encap::Gre {
        src: ip("198.51.100.1"),
        dst: ip("198.51.100.2"),
    }];
    assert!(
        !PacketSet::single(&ar, &dummy())
            .encapsulate(&o)
            .done
            .is_empty()
    );
    assert_eq!(ar.fault(), None);
    o.dscp = FieldValue::Unstated;
    let _ = PacketSet::single(&ar, &dummy()).encapsulate(&o);
}

#[test]
#[should_panic(expected = "inner header exactly with one encapsulation")]
fn a_header_with_an_encapsulation_and_no_inner_header_is_refused() {
    let ar = arena();
    let mut h = dummy();
    h.encap = vec![Encap::Gre {
        src: ip("198.51.100.1"),
        dst: ip("198.51.100.2"),
    }];
    let _ = PacketSet::single(&ar, &h);
}

/// The outer tag of `h` as the inner tag and no outer tag.
fn outer_to_inner(h: &mut Header) {
    h.inner_vlan = h.vlan;
    h.inner_l2_priority = h.l2_priority;
    h.inner_vlan_tpid = h.vlan_tpid;
}

/// The inner tag of `h` as the outer tag and no inner tag.
fn inner_to_outer(h: &mut Header) {
    h.vlan = h.inner_vlan;
    h.l2_priority = h.inner_l2_priority;
    h.vlan_tpid = h.inner_vlan_tpid;
    h.inner_vlan = FieldValue::Absent;
    h.inner_l2_priority = FieldValue::Absent;
    h.inner_vlan_tpid = FieldValue::Absent;
}

/// The set of `e` with `f` applied to the current header of each pair.
fn each_current(e: &Explicit, f: impl Fn(&mut Header)) -> Explicit {
    sorted(
        e.iter()
            .map(|p| {
                let mut c = p.current.clone();
                f(&mut c);
                PacketPair {
                    original: p.original.clone(),
                    current: c,
                }
            })
            .collect(),
    )
}

proptest! {
    #[test]
    fn the_tag_operations_agree_with_the_tags_of_each_header(
        a in headers(),
        v in prop::sample::select(vec![10u16, 30]),
        tpid in prop::sample::select(vec![0x8100u16, 0x88a8]),
    ) {
        let ar = arena();
        let ea = explicit(&a);
        let s = set(&ar, &ea);
        let two = |p: &PacketPair| p.current.inner_vlan.is_present();
        let tagged = |h: &Header| h.vlan.is_present();

        let pushed = s.push_vlan(v, tpid);
        let full: Explicit = ea.iter().filter(|p| two(p)).cloned().collect();
        let rest: Explicit = ea.iter().filter(|p| !two(p)).cloned().collect();
        let done = each_current(&rest, |h| {
            if tagged(h) {
                outer_to_inner(h);
            }
            h.vlan = FieldValue::Known(v);
            h.l2_priority = FieldValue::Unknown;
            h.vlan_tpid = FieldValue::Known(tpid);
        });
        prop_assert_eq!(&pushed.full, &set(&ar, &full));
        prop_assert_eq!(&pushed.done, &set(&ar, &done));

        let popped = each_current(&ea, |h| {
            if h.inner_vlan.is_present() {
                inner_to_outer(h);
            } else {
                *h = h.clone().untagged();
            }
        });
        prop_assert_eq!(&s.pop_vlan(), &set(&ar, &popped));
        prop_assert_eq!(&pushed.done.pop_vlan(), &set(&ar, &rest));

        let cleared = each_current(&ea, |h| *h = h.clone().untagged());
        prop_assert_eq!(&s.set_vlan(None), &set(&ar, &cleared));
        let retagged = each_current(&ea, |h| {
            if !tagged(h) {
                h.l2_priority = FieldValue::Unknown;
            }
            h.vlan = FieldValue::Known(v);
            h.vlan_tpid = FieldValue::Known(tpid);
        });
        let tag = VlanTag { vlan: v, tpid };
        prop_assert_eq!(&s.set_vlan(Some(tag)), &set(&ar, &retagged));

        let (inner, plain) = s.split_inner_vlan();
        prop_assert_eq!(&inner, &set(&ar, &full));
        prop_assert_eq!(&plain, &set(&ar, &rest));
        for x in [&pushed.done, &pushed.full, &s.pop_vlan(), &s.set_vlan(None), &s.set_vlan(Some(tag)), &inner, &plain] {
            prop_assert!(x.has_free_levels() && x.has_valid_tags());
        }
    }
}

proptest! {
    #![proptest_config(oracle_config(48))]

    #[test]
    fn a_sweep_keeps_each_root_set_and_the_operations_after_it_give_the_same_sets(
        a in headers(),
        b in headers(),
        rw in rewrite(),
        pred in predicate(),
        reuse in any::<bool>(),
    ) {
        prop_assume!(same_family(&rw, &a));
        // A split by an inverted predicate leaves a fault on the arena.
        let built = SetBase::build([&pred]);
        let (pred, ar) = match built {
            Ok(base) => (pred, SetArena::new(&base, None)),
            Err(_) => (RulePredicate::exact(pred.upper().clone()), arena()),
        };
        ar.set_slot_reuse(reuse);
        let (ea, eb) = (explicit(&a), explicit(&b));
        let mut union = ea.clone();
        union.extend(eb.iter().cloned());
        union.sort();
        union.dedup();
        let diff: Explicit = ea.iter().filter(|p| !eb.contains(p)).cloned().collect();
        let (sa, sb) = (set(&ar, &ea), set(&ar, &eb));
        let kept = [
            sa.union(&sb),
            sa.difference(&sb),
            sa.rewrite(&rw),
            sa.reply(),
            sa.project(&[HeaderField::DstIp]),
        ];
        let split = sb.split(&pred);
        let independent = arena();
        let roots:Vec<_> = kept.iter().chain([&split.matched,&split.uncertain,&split.unmatched]).map(|s|s.copy_to(&independent)).collect();
        let garbage = sa.intersect(&sb).rewrite(&rw).reply().union(&PacketSet::single(&ar,&stated(ip("203.0.113.99"),ip("198.51.100.99"),64537)));
        prop_assert!(ar.fault().is_none());
        let swept = ar.sweep(|root| {
            for s in kept.iter().chain([&split.matched, &split.uncertain, &split.unmatched]) {
                root(s);
            }
        });
        drop(garbage);
        prop_assert!(ar.fault().is_none(), "{:?}", ar.fault());
        prop_assert_eq!(ar.freed_nodes(), swept);
        prop_assert!(swept>0);
        for (root,expected) in kept.iter().chain([&split.matched,&split.uncertain,&split.unmatched]).zip(roots) {
            prop_assert_eq!(root.copy_to(&independent),expected);
        }
        prop_assert_eq!(independent.fault(),None);
        for round in 0..2 {
            let (sa, sb) = (set(&ar, &ea), set(&ar, &eb));
            prop_assert_eq!(&kept[0], &set(&ar, &union), "round {}", round);
            prop_assert_eq!(&kept[1], &set(&ar, &diff), "round {}", round);
            prop_assert_eq!(&kept[2], &sa.rewrite(&rw), "round {}", round);
            prop_assert_eq!(&kept[3], &sa.reply(), "round {}", round);
            prop_assert_eq!(&kept[4], &sa.project(&[HeaderField::DstIp]), "round {}", round);
            for p in &ea {
                prop_assert!(kept[0].contains(p));
            }
            let again = sb.split(&pred);
            prop_assert_eq!(&split.matched, &again.matched, "round {}", round);
            prop_assert_eq!(&split.uncertain, &again.uncertain, "round {}", round);
            prop_assert_eq!(&split.unmatched, &again.unmatched, "round {}", round);
            prop_assert!(ar.fault().is_none(), "{:?}", ar.fault());
            ar.release_tables();
        }
    }
}

#[test]
fn a_failed_difference_cannot_prove_a_subset() {
    let a = arena();
    let [zero, one, two] =
        [0, 1, 2].map(|port| PacketSet::single(&a, &stated(ip(ADDRS[0]), ip(ADDRS[1]), port)));
    let left = zero.union(&one);
    let right = one.union(&two);
    assert!(one.is_subset(&left));
    let operands = |scratch: &Arc<SetArena>| (left.copy_to(scratch), right.copy_to(scratch));
    let probe = a.scratch(None);
    let (x, y) = operands(&probe);
    let budget = probe.local_nodes();
    assert!(!x.is_subset(&y));
    assert!(probe.local_nodes() > budget);
    assert!(probe.fault().is_none());

    let limited = a.scratch(Some(budget));
    let (x, y) = operands(&limited);
    assert!(limited.fault().is_none());
    assert!(!x.is_subset(&y));
    assert_eq!(
        limited.fault(),
        Some(rsim_core::DdError::NodeBudget { budget })
    );
    assert!(!x.is_subset(&left));
    assert_eq!(
        limited.fault(),
        Some(rsim_core::DdError::NodeBudget { budget })
    );
    assert!(!left.is_subset(&x));
    assert!(matches!(
        a.fault(),
        Some(rsim_core::DdError::InvariantBroken(_))
    ));
}

#[test]
fn transport_presence_and_unknown_flags_are_checked_before_encoding() {
    use rsim_core::{FlagsCond, Fragment};
    let a = arena();
    let udp = stated(ip(ADDRS[0]), ip(ADDRS[1]), 0);
    let mut first = udp.clone();
    first.fragment = FieldValue::Known(Fragment::First);
    let later = udp.clone().as_later_fragment();
    for h in [&udp, &first, &later] {
        assert_eq!(PacketSet::single(&a, h).witness().unwrap().current, *h);
    }
    let reject = |h: Header| {
        let single = a.scratch(None);
        assert!(PacketSet::single(&single, &h).is_empty());
        assert!(matches!(
            single.fault(),
            Some(rsim_core::DdError::InvariantBroken(_))
        ));
        let pair = a.scratch(None);
        assert!(PacketSet::pair(&pair, &request_pair(&h)).is_empty());
        assert!(pair.fault().is_some());
    };
    let mut bad = udp.clone();
    bad.src_port = FieldValue::Absent;
    reject(bad);
    let mut bad = udp.clone();
    bad.dst_port = FieldValue::Absent;
    reject(bad);
    let mut bad = udp.clone();
    bad.fragment = FieldValue::Known(Fragment::Later);
    reject(bad);
    let mut bad = udp.clone();
    bad.protocol = FieldValue::Known(PROTO_TCP);
    reject(bad);
    let mut bad = Header::request(ip(ADDRS[0]), ip(ADDRS[1]), PROTO_ICMP);
    bad.icmp_type = FieldValue::Known(8);
    bad.icmp_code = FieldValue::Absent;
    reject(bad);
    let tcp = Header::request(ip(ADDRS[0]), ip(ADDRS[1]), PROTO_TCP);
    let mut bad = tcp.clone();
    bad.tcp_flags = FieldValue::Unknown;
    reject(bad);
    let syn = RulePredicate::exact(MatchFields {
        tcp_flags: FlagsCond::Bits { mask: 2, value: 2 },
        ..MatchFields::any()
    });
    let all = PacketSet::single(&a, &tcp);
    let parts = all.split(&syn);
    assert!(!parts.matched.is_empty() && !parts.unmatched.is_empty());
    assert!(parts.uncertain.is_empty());
    assert!(parts.matched.intersect(&parts.unmatched).is_empty());
    assert_eq!(parts.matched.union(&parts.unmatched), all);
    let known = PacketSet::single(&a, &tcp.with_tcp_flags(2));
    assert_eq!(known.split(&syn).matched, known);
    let mut free = udp;
    free.fragment = FieldValue::Unstated;
    free.protocol = FieldValue::Unstated;
    let mut ordinary = first.clone();
    ordinary.fragment = FieldValue::Known(Fragment::Unfragmented);
    assert_eq!(
        PacketSet::single(&a, &free),
        PacketSet::single(&a, &first).union(&PacketSet::single(&a, &ordinary))
    );
    assert!(a.fault().is_none());
}

#[test]
fn tunnel_identifiers_must_fit_their_fields() {
    let a = arena();
    let (src, dst) = (ip(ADDRS[0]), ip(ADDRS[1]));
    let h = stated(src, dst, 4789);
    for overflow in [false, true] {
        let id = 16_777_215 + u32::from(overflow);
        let label = 1_048_575 + u32::from(overflow);
        for encap in [
            Encap::Vxlan { src, dst, vni: id },
            Encap::Vcmp {
                src,
                dst,
                segment: id,
            },
            Encap::Mpls {
                label,
                traffic_class: FieldValue::Known(0),
            },
        ] {
            let ar = a.scratch(None);
            let mut outer = h.clone();
            if matches!(encap, Encap::Mpls { .. }) {
                outer.mpls_tc = FieldValue::Known(0);
            }
            outer.encap.push(encap.clone());
            let e = PacketSet::single(&ar, &h).encapsulate(&outer).done;
            assert_eq!(ar.fault().is_some(), overflow);
            if overflow {
                assert!(e.is_empty());
            } else {
                assert_eq!(e.witness().unwrap().current.encap, [encap]);
            }
        }
    }
}

#[test]
fn numeric_rewrites_use_the_same_width_on_headers_and_sets() {
    let a = arena();
    let h = stated(ip(ADDRS[0]), ip(ADDRS[1]), 53);
    let plain = PacketSet::single(&a, &h);
    let mut outer = h.clone();
    outer.vlan = FieldValue::Known(0);
    outer.l2_priority = FieldValue::Known(0);
    outer.vlan_tpid = FieldValue::Known(0x8100);
    outer.mpls_tc = FieldValue::Known(0);
    outer.encap.push(Encap::Mpls {
        label: 12,
        traffic_class: outer.mpls_tc,
    });
    let tagged = plain.encapsulate(&outer).done;
    for extra in [0u8, 1] {
        let rw = Rewrite {
            dscp: Some(FieldValue::Known(63 + extra)),
            ecn: Some(FieldValue::Known(3 + extra)),
            mpls_tc: Some(FieldValue::Known(7 + extra)),
            vlan: Some(FieldValue::Known(4095 + u16::from(extra))),
            ..Rewrite::default()
        };
        let mut concrete = h.encapsulate(&outer).unwrap();
        rw.apply_to(&mut concrete);
        let rewritten = tagged.rewrite(&rw);
        let pair = rewritten.witness().unwrap();
        assert_eq!(pair.original, h);
        assert_eq!(pair.current, concrete);
        let expected = |x| {
            if extra == 0 {
                FieldValue::Known(x)
            } else {
                FieldValue::Unknown
            }
        };
        assert_eq!(concrete.dscp, expected(63));
        assert_eq!(concrete.ecn, expected(3));
        assert_eq!(concrete.mpls_tc, expected(7));
        assert_eq!(concrete.vlan, expected(0).map(|_| 4095));
        let parts = rewritten.split(&RulePredicate::exact(MatchFields {
            dscp: ValueCond::one(63),
            ..MatchFields::any()
        }));
        assert_eq!(
            if extra == 0 {
                parts.matched
            } else {
                parts.uncertain
            },
            rewritten
        );
        let bare = plain.rewrite(&rw).witness().unwrap().current;
        assert_eq!(bare.vlan, FieldValue::Absent);
        assert_eq!(bare.mpls_tc, FieldValue::Absent);
    }
    assert!(a.fault().is_none());
}

#[test]
fn witnesses_keep_the_family_of_each_bank_after_a_rewrite() {
    let a = arena();
    for (from, to, v6) in [(ADDRS[0], ADDRS6[0], true), (ADDRS6[1], ADDRS[1], false)] {
        let h = stated(ip(from), ip(from), 53);
        let flip = Rewrite {
            src_ip: Some(FieldValue::Known(ip(to))),
            dst_ip: Some(FieldValue::Known(ip(to))),
            ..Rewrite::default()
        };
        let erase = Rewrite {
            src_ip: Some(FieldValue::Unknown),
            dst_ip: Some(FieldValue::Unknown),
            ..Rewrite::default()
        };
        let flipped = PacketSet::single(&a, &h).rewrite(&flip);
        let set = flipped.rewrite(&erase);
        let mut expected = h.clone();
        flip.apply_to(&mut expected);
        erase.apply_to(&mut expected);
        assert_eq!(set.witness().unwrap().current, expected);
        let mut outer = stated(ip(from), ip(from), 4789);
        outer.encap.push(Encap::Vxlan {
            src: ip(from),
            dst: ip(from),
            vni: 1,
        });
        let tunnel = set.encapsulate(&outer).done;
        let inner = tunnel.decapsulate().done;
        assert_eq!(inner, set);
        let one = flipped.rewrite(&Rewrite {
            src_ip: Some(FieldValue::Unknown),
            ..Rewrite::default()
        });
        for s in [&set, &one, &tunnel, &inner] {
            let w = s.witness().unwrap();
            assert!(s.contains(&w));
            assert_eq!(PacketSet::pair(&a, &w), *s);
        }
        let reply = set.reply();
        assert!(reply.contains(&reply.witness().unwrap()));
        for s in [&set, &reply] {
            assert_eq!(s.witness().unwrap().current.ipv6, v6);
            for (p, same) in [("0.0.0.0/0", !v6), ("::/0", v6)] {
                let generic = s.split(&RulePredicate::exact(MatchFields {
                    src_ip: AddrCond::prefixes(&[p]),
                    ..MatchFields::any()
                }));
                let fast = s.split_prefix(AddrField::Src, p.parse().unwrap());
                assert_eq!(generic.matched, fast.matched);
                assert_eq!(generic.unmatched, fast.unmatched);
                assert!(generic.uncertain.is_empty() && fast.uncertain.is_empty());
                assert_eq!(if same { fast.matched } else { fast.unmatched }, *s);
            }
        }
    }
    assert!(a.fault().is_none());
}

#[test]
fn only_selected_mac_fields_determine_flow_uncertainty() {
    use rsim_core::HeaderField::{DstMac, SrcMac};
    let a = arena();
    let h = stated(ip(ADDRS[0]), ip(ADDRS[1]), 53);
    let flow = PacketSet::single(&a, &h);
    let mut probe = h.clone();
    probe.src_mac = FieldValue::Unknown;
    probe.dst_mac = h.src_mac;
    let p = PacketSet::single(&a, &probe);
    assert_eq!(p.split_by_flow(&flow, &[SrcMac], true).matched, p);
    assert_eq!(p.split_by_flow(&flow, &[SrcMac], false).uncertain, p);
    assert_eq!(p.split_by_flow(&flow, &[DstMac], true).uncertain, p);
    assert_eq!(flow.split_by_flow(&flow, &[SrcMac], true).unmatched, flow);
    probe.dst_mac = FieldValue::Unknown;
    let both = PacketSet::single(&a, &probe);
    for other in [&flow, &both] {
        let split = both.split_by_flow(other, &[SrcMac], true);
        assert_eq!(split.uncertain, both);
        assert!(split.matched.is_empty() && split.unmatched.is_empty());
    }
    assert_eq!(flow.split_by_flow(&both, &[DstMac], true).uncertain, flow);
    assert!(a.fault().is_none());
}
