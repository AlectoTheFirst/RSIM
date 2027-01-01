//! Finite packet-pair oracle. Expected rewrites, replies and inverse images
//! are built from literal headers without calling the operations under test.

use std::net::IpAddr;
use std::sync::Arc;

use rsim_core::{
    AddrField,
    FieldValue::{Absent, Known, Unknown},
    Fragment, Header, HeaderField, Mac, PROTO_TCP, PacketPair, PacketSet, Rewrite,
    SessionDirection, SetArena,
};

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn tcp(src: &str, sport: u16, dst: &str, dport: u16, flags: u8) -> Header {
    let mut h = Header::request(ip(src), ip(dst), PROTO_TCP)
        .with_src_port(sport)
        .with_dst_port(dport)
        .with_tcp_flags(flags)
        .with_dscp(0)
        .with_ecn(0)
        .untagged();
    h.src_mac = Known(Mac([0, 0, 0x5e, 0, 0x53, 1]));
    h.dst_mac = Known(Mac([0, 0, 0x5e, 0, 0x53, 2]));
    h
}

fn row(arena: &Arc<SetArena>, original: &Header, current: &Header) -> PacketSet {
    PacketSet::pair(
        arena,
        &PacketPair {
            original: original.clone(),
            current: current.clone(),
        },
    )
}

#[test]
fn all_relations_of_two_originals_and_two_current_headers() {
    let before = [
        tcp("192.0.2.10", 40000, "203.0.113.53", 443, 2),
        tcp("192.0.2.11", 40001, "203.0.113.53", 443, 2),
    ];
    let after = [
        tcp("198.51.100.10", 42000, "203.0.113.53", 443, 2),
        tcp("198.51.100.11", 42001, "203.0.113.53", 443, 2),
    ];
    let pairs: [_; 4] = std::array::from_fn(|i| PacketPair {
        original: before[i / 2].clone(),
        current: after[i % 2].clone(),
    });
    for reuse in [false, true] {
        let ar = SetArena::standalone();
        ar.set_slot_reuse(reuse);
        let atoms = pairs.each_ref().map(|p| PacketSet::pair(&ar, p));
        let sets: [_; 16] = std::array::from_fn(|bits| {
            atoms
                .iter()
                .enumerate()
                .filter(|(i, _)| bits & (1 << i) != 0)
                .fold(atoms[0].empty(), |set, (_, atom)| set.union(atom))
        });
        for (i, a) in sets.iter().enumerate() {
            for (k, pair) in pairs.iter().enumerate() {
                assert_eq!(a.contains(pair), i & (1 << k) != 0);
            }
            assert_eq!(sets[15].difference(a), sets[15 ^ i]);
            for (j, b) in sets.iter().enumerate() {
                assert_eq!(a == b, i == j);
                assert_eq!(a.is_subset(b), i & !j == 0);
                assert_eq!(a.union(b), sets[i | j]);
                assert_eq!(a.intersect(b), sets[i & j]);
                assert_eq!(a.difference(b), sets[i & !j]);
            }
            let columns = (if i & 5 != 0 { 5 } else { 0 }) | (if i & 10 != 0 { 10 } else { 0 });
            let rows = (if i & 3 != 0 { 3 } else { 0 }) | (if i & 12 != 0 { 12 } else { 0 });
            assert_eq!(a.forget_original().intersect(&sets[15]), sets[columns]);
            assert_eq!(
                a.project(&[HeaderField::SrcIp]).intersect(&sets[15]),
                sets[columns]
            );
            assert_eq!(
                a.project_with_original(&[HeaderField::DstPort])
                    .intersect(&sets[15]),
                sets[rows]
            );
            assert_eq!(sets[15].filter_original(&a.project_original()), sets[rows]);
            assert!(ar.fault().is_none());
            ar.sweep(|keep| {
                for s in sets.iter().chain(&atoms) {
                    keep(s);
                }
            });
        }
        assert!(ar.fault().is_none());
    }
}

#[test]
fn prefix_boundaries_and_family_changes_keep_the_incoming_header() {
    let ar = SetArena::standalone();
    for (source, dest, target, expected) in [
        ("192.0.2.11", "203.0.113.53", "0.0.0.0/0", "192.0.2.11"),
        (
            "192.0.2.10",
            "203.0.113.53",
            "198.51.100.4/31",
            "198.51.100.4",
        ),
        (
            "192.0.2.11",
            "203.0.113.53",
            "198.51.100.4/31",
            "198.51.100.5",
        ),
        (
            "192.0.2.11",
            "203.0.113.53",
            "198.51.100.4/32",
            "198.51.100.4",
        ),
        ("2001:db8::b", "2001:db8:2::1", "::/0", "2001:db8::b"),
        (
            "2001:db8::b",
            "2001:db8:2::1",
            "2001:db8:1::4/127",
            "2001:db8:1::5",
        ),
        (
            "2001:db8::b",
            "2001:db8:2::1",
            "2001:db8:1::4/128",
            "2001:db8:1::4",
        ),
    ] {
        let h = tcp(source, 40000, dest, 443, 2);
        let input = PacketSet::single(&ar, &h);
        let output = tcp(expected, 40000, dest, 443, 2);
        assert_eq!(
            input.rewrite_prefix(AddrField::Src, target.parse().unwrap()),
            row(&ar, &h, &output)
        );
        let dual = if h.ipv6 {
            tcp("192.0.2.10", 40000, "203.0.113.53", 443, 2)
        } else {
            tcp("2001:db8::a", 40000, "2001:db8:2::1", 443, 2)
        };
        let mut single = h.clone();
        single.src_ip = Unknown;
        let mut rw = Rewrite {
            src_ip: Some(dual.src_ip),
            ..Default::default()
        };
        assert_eq!(input.rewrite(&rw), row(&ar, &h, &single));
        rw.dst_ip = Some(dual.dst_ip);
        assert_eq!(input.rewrite(&rw), row(&ar, &h, &dual));
        assert!(ar.fault().is_none());
    }
}

#[test]
fn reassembly_keeps_the_fragment_and_introduces_exactly_the_256_flag_values() {
    let ar = SetArena::standalone();
    let mut fragment = tcp("192.0.2.10", 40000, "203.0.113.53", 443, 2);
    fragment.fragment = Known(Fragment::Later);
    fragment.src_port = Absent;
    fragment.dst_port = Absent;
    fragment.tcp_flags = Absent;
    let input = PacketSet::single(&ar, &fragment);
    let result = input.reassemble_later_tcp();
    let mut expected = input.empty();
    for flags in 0..=u8::MAX {
        let mut full = fragment.clone();
        full.fragment = Known(Fragment::Unfragmented);
        full.src_port = Unknown;
        full.dst_port = Unknown;
        full.tcp_flags = Known(flags);
        let p = row(&ar, &fragment, &full);
        assert!(!p.is_empty());
        assert!(p.intersect(&expected).is_empty());
        expected = expected.union(&p);
    }
    assert_eq!(result, expected);
    assert_eq!(result.project_original(), input);
    assert!(ar.fault().is_none());
    let invalid = SetArena::standalone();
    fragment.src_port = Known(40000);
    assert!(PacketSet::single(&invalid, &fragment).is_empty());
    assert!(invalid.fault().is_some());
}

#[test]
fn one_translated_tuple_retains_each_return_and_its_original() {
    let ar = SetArena::standalone();
    let external = tcp("198.51.100.10", 42000, "203.0.113.53", 443, 2);
    let mut wire_reply = tcp("203.0.113.53", 443, "198.51.100.10", 42000, 0x12);
    wire_reply.src_mac = external.dst_mac;
    wire_reply.dst_mac = external.src_mac;
    let empty = PacketSet::single(&ar, &external).empty();
    let (mut original, mut sent, mut probes, mut restored) =
        (empty.clone(), empty.clone(), empty.clone(), empty.clone());
    let mut responses = Vec::new();
    for (host, port) in [("192.0.2.10", 40000), ("192.0.2.11", 40001)] {
        let h = tcp(host, port, "203.0.113.53", 443, 2);
        let mut reply = tcp("203.0.113.53", 443, host, port, 0x12);
        reply.src_mac = h.dst_mac;
        reply.dst_mac = h.src_mac;
        original = original.union(&row(&ar, &h, &h));
        sent = sent.union(&row(&ar, &h, &external));
        let probe = row(&ar, &reply, &wire_reply);
        probes = probes.union(&probe);
        restored = restored.union(&row(&ar, &reply, &reply));
        let answer = tcp(host, port, "203.0.113.53", 443, 0x12);
        responses.push((probe, row(&ar, &h, &answer)));
    }
    let (entry, commit) = original.session_binding(&sent);
    let reverse = probes.session_lookup_binding(&entry, &commit, SessionDirection::Reply);
    assert_eq!(reverse.matched, restored);
    assert!(
        reverse.unmatched.is_empty()
            && reverse.ambiguous.is_empty()
            && reverse.uncertain.is_empty()
    );
    for (probe, expected) in responses {
        assert_eq!(sent.reply_pairs(None, &probe), expected);
        assert!(sent.reply_pairs(Some(0x10), &probe).is_empty());
    }
    assert!(ar.fault().is_none());
}
