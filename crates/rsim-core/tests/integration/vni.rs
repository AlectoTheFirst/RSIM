//! The selection of packets by VXLAN network identifier.

use rsim_core::{Encap, FieldValue, Header, PROTO_TCP, PROTO_UDP, PacketSet, SetArena};

fn ip(s: &str) -> std::net::IpAddr {
    s.parse().unwrap()
}

fn inner() -> Header {
    Header::request(ip("10.1.0.10"), ip("10.2.0.10"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(22)
}

fn outer(vni: u32) -> Header {
    let mut o = Header::request(ip("192.0.2.1"), ip("192.0.2.2"), PROTO_UDP).with_dst_port(4789);
    o.src_port = FieldValue::Unknown;
    o.dscp = FieldValue::Unknown;
    o.ecn = FieldValue::Unknown;
    o.src_mac = FieldValue::Unknown;
    o.dst_mac = FieldValue::Unknown;
    o = o.untagged();
    o.encap = vec![Encap::Vxlan {
        src: ip("192.0.2.1"),
        dst: ip("192.0.2.2"),
        vni,
    }];
    o
}

#[test]
fn a_vni_selects_only_the_packets_of_its_segment() {
    let a = SetArena::standalone();
    let plain = PacketSet::single(&a, &inner());
    let e10 = plain.encapsulate(&outer(10)).done;
    let e20 = plain.encapsulate(&outer(20)).done;
    assert!(!e10.is_empty() && !e20.is_empty() && e10.intersect(&e20).is_empty());
    assert!(plain.encapsulate(&outer(10)).nested.is_empty());
    assert!(plain.encapsulate(&outer(20)).nested.is_empty());
    assert_eq!(a.fault(), None);
    let both = e10.union(&e20).union(&plain);
    assert_eq!(both.vxlan_vni(10), e10);
    assert_eq!(both.vxlan_vni(20), e20);
    assert!(both.vxlan_vni(30).is_empty());
    assert!(plain.vxlan_vni(0).is_empty());
    assert!(both.vxlan_vni(10).has_free_levels());
    assert!(both.vxlan_vni(10).has_valid_tags());
    let w = e10.witness().unwrap().current;
    assert_eq!(w.src_port, FieldValue::Unknown);
    assert_eq!(w.dst_port, FieldValue::Known(4789));
    assert_eq!(e10.decapsulate().done, plain);
}

#[test]
fn grouped_vnis_preserve_table_indices_and_reject_invalid_entries() {
    let a = SetArena::standalone();
    let plain = PacketSet::single(&a, &inner());
    let [zero, one, two, last] = [0, 1, 2, 16_777_215].map(|v| plain.encapsulate(&outer(v)).done);
    let mut all = plain.empty();
    for singleton in [&zero, &one, &two, &last] {
        assert!(!singleton.is_empty() && singleton.intersect(&all).is_empty());
        all = all.union(singleton);
    }
    let parts = all.partition_by_vxlan_vni(&[0, 1, 16_777_215], &|i| [4, 3, 4][i]);
    assert_eq!(parts.groups.len(), 2);
    assert_eq!(parts.groups[0].key, 3);
    assert_eq!(parts.groups[0].values, [1]);
    assert_eq!(parts.groups[0].packets, one);
    assert_eq!(parts.groups[1].values, [0, 2]);
    assert_eq!(parts.groups[1].packets, zero.union(&last));
    assert_eq!(parts.unmatched, two);
    assert!(parts.uncertain.is_empty());
    let mut seen = parts.unmatched;
    for group in parts.groups {
        assert!(seen.intersect(&group.packets).is_empty());
        seen = seen.union(&group.packets);
    }
    assert_eq!(seen, all);
    for (v, set) in [(0, zero), (1, one), (16_777_215, last)] {
        assert_eq!(all.vxlan_vni(v), set);
    }
    assert!(a.fault().is_none());
    for (vnis, key) in [
        (&[16_777_216][..], 0),
        (&[16_777_217], 0),
        (&[1, 1], 0),
        (&[1, 0], 0),
        (&[1], u32::MAX),
    ] {
        let scratch = a.scratch(None);
        let result = all.copy_to(&scratch).partition_by_vxlan_vni(vnis, &|_| key);
        assert!(result.groups.is_empty());
        assert!(matches!(
            scratch.fault(),
            Some(rsim_core::DdError::InvariantBroken(_))
        ));
    }
}
