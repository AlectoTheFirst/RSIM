//! Replication membership and the route to a selected VTEP are different decisions.

use super::*;
use rsim_core::{Encap, SourceSpan};
use rsim_engine::BranchView;
use rsim_test_support::delta;
use serde_json::json;

const SRC: &str = "198.51.100.11";
const DST: &str = "198.51.100.12";

/// Only .2 has the destination. The RIB has no route to .9, even when the
/// replication list includes .9 and its peer is reported Up.
fn observations(ir: &[u8], peers: &[(u8, &str)], lost_at: Option<u8>) -> Vec<Input> {
    let opts = Opts {
        leaf1_knows_host2: false,
        ..Opts::default()
    };
    (1..=2)
        .map(|n| {
            let mut state = sections(n, &opts);
            if n == 1 {
                let peers = peers.iter().map(|(p, status)| {
                json!({"if-name":"nve1","peer-ip":format!("192.0.2.{p}"),"peer-state":status})
            }).collect::<Vec<_>>();
                let members = ir
                    .iter()
                    .map(|p| json!({"repl-ip":format!("192.0.2.{p}"),"source":"BGP-IMET"}))
                    .collect::<Vec<_>>();
                let list = json!({"TABLE_nve_vni_ingr_repl":{"ROW_nve_vni_ingr_repl":[
                    {"if-name":"nve1","vni":"10010","TABLE_peer":{"ROW_peer":members}}
                ]}});
                let status = json!({"TABLE_nve_peers":{"ROW_nve_peers":peers}});
                state.get_mut("nve_ir").unwrap().0 = serde_json::to_vec(&list).unwrap();
                state.get_mut("nve_peers").unwrap().0 = serde_json::to_vec(&status).unwrap();
            }
            let mut rows = collected(n, &opts);
            if lost_at == Some(n) {
                let before = rows.routes.len();
                rows.routes.retain(|r| r.protocol.as_str() != "ospf-1");
                assert_eq!(rows.routes.len() + 1, before);
            }
            Input::Nxos {
                name: format!("leaf{n}"),
                config: config(n, &opts).into_bytes(),
                file: format!("leaf{n}/config"),
                collected: rows,
                sections: state,
            }
        })
        .collect()
}

fn packet(h: &Header, reply: bool) {
    let (src, dst, sport, dport) = if reply {
        (DST, SRC, 443, 40000)
    } else {
        (SRC, DST, 40000, 443)
    };
    assert_eq!(h.src_ip, FieldValue::Known(ip(src)));
    assert_eq!(h.dst_ip, FieldValue::Known(ip(dst)));
    assert_eq!(h.protocol, FieldValue::Known(PROTO_TCP));
    assert_eq!(h.src_port, FieldValue::Known(sport));
    assert_eq!(h.dst_port, FieldValue::Known(dport));
    assert!(h.encap.is_empty());
}

fn check_tunnel(branch: &BranchView<'_>, from: u8, to: u8, routed: bool) {
    let reply = from == 2;
    let src = ip(&format!("192.0.2.{from}"));
    let dst = ip(&format!("192.0.2.{to}"));
    let mut encap = branch
        .steps
        .iter()
        .filter(|s| s.function.as_str().contains("/vxlan/encap/"));
    let step = encap.next().unwrap();
    assert!(encap.next().is_none());
    assert_eq!(
        step.function.as_str(),
        format!("leaf{from}/vxlan/encap/{dst}")
    );
    let w = step.output.witness().unwrap();
    packet(&w.original, reply);
    packet(w.current.inner.as_deref().unwrap(), reply);
    assert_eq!(
        w.current.encap,
        [Encap::Vxlan {
            src,
            dst,
            vni: 10010
        }]
    );
    assert_eq!(w.current.protocol, FieldValue::Known(PROTO_UDP));
    assert_eq!(w.current.dst_port, FieldValue::Known(4789));
    assert_eq!(w.current.src_ip, FieldValue::Known(src));
    assert_eq!(w.current.dst_ip, FieldValue::Known(dst));
    let route = branch
        .steps
        .iter()
        .find(|s| s.function.as_str() == format!("leaf{from}/vxlan/route"))
        .unwrap();
    if routed {
        assert!(
            route
                .reason
                .detail
                .contains(&format!("via 172.16.0.{} on Ethernet1/49", 2 - from))
        );
        assert!(
            branch
                .steps
                .iter()
                .any(|s| s.function.as_str() == format!("leaf{to}/vxlan-decap"))
        );
        assert_eq!(branch.verdict.kind(), VerdictKind::Deliver);
        packet(&branch.packets.witness().unwrap().current, reply);
    } else {
        assert!(
            route.reason.detail.contains("no route in VRF default"),
            "{route:?}"
        );
        assert!(
            !branch
                .steps
                .iter()
                .any(|s| s.function.as_str().contains("vxlan-decap"))
        );
        assert_eq!(branch.verdict.kind(), VerdictKind::Drop);
    }
}

/// All outbound copies, including the local SVI, own the same original
/// request. Only the delivered copy to .2 can own the response.
fn check(a: &Answer, expected: &[(u8, VerdictKind)], lost_at: Option<u8>) {
    let mut want = BTreeMap::from([("svi/Vlan10".to_owned(), (0, VerdictKind::Drop))]);
    for &(to, verdict) in expected {
        want.insert(format!("nve1(192.0.2.{to})"), (to, verdict));
    }
    let count = want.len();
    let mut ordinals = std::collections::BTreeSet::new();
    for b in a.branches() {
        let copy = b.steps.iter().find_map(|s| s.flood_copy.as_ref()).unwrap();
        assert_eq!(copy.count as usize, count, "{:#?}", show(a));
        assert!(ordinals.insert(copy.index) && copy.index < copy.count);
        let (to, verdict) = want.remove(copy.port.as_str()).unwrap();
        assert_eq!(b.verdict.kind(), verdict, "{:#?}", show(a));
        packet(&b.packets.witness().unwrap().original, false);
        if to != 0 {
            let step = b
                .steps
                .iter()
                .find(|s| s.function.as_str().starts_with("leaf1/vxlan/"))
                .unwrap();
            assert!(
                step.provenance
                    .contains(&SourceSpan::row("leaf1/nve_ir", 1)),
                "{step:?}"
            );
            if verdict != VerdictKind::Unknown {
                assert!(
                    step.provenance
                        .iter()
                        .any(|s| s.file.starts_with("leaf1/nve_peers"))
                );
                check_tunnel(&b, 1, to, verdict == VerdictKind::Deliver);
            } else {
                assert!(step.reason.detail.contains(&format!("192.0.2.{to}")));
                assert!(step.output.witness().unwrap().current.encap.is_empty());
            }
        }
        if verdict == VerdictKind::Deliver {
            assert_eq!(to, 2);
            let back = a.reply_of(b.index).unwrap();
            assert_eq!(back.branches().count(), 1);
            check_tunnel(&back.branches().next().unwrap(), 2, 1, lost_at != Some(2));
        } else {
            assert!(a.reply_for(&b).is_none());
        }
    }
    assert!(want.is_empty(), "{want:?}");
}

#[test]
fn changing_replication_list_preserves_each_copy_across_a_one_way_route_loss() {
    use VerdictKind::{Deliver, Drop};
    let peers = [(2, "Up"), (9, "Up")];
    let inputs = observations(&[2], &peers, None);
    let pinned = assemble(inputs).builder.build().unwrap();
    let original = run(&pinned, SRC, DST);
    check(&original, &[(2, Deliver)], None);
    for (list, loss, expected) in [
        (&[2, 9][..], None, &[(2, Deliver), (9, Drop)][..]),
        (&[2, 9], Some(2), &[(2, Deliver), (9, Drop)]),
        (&[9], Some(2), &[(9, Drop)]),
        (&[9, 2, 2], Some(2), &[(2, Deliver), (9, Drop)]),
        (&[2, 9], Some(1), &[(2, Drop), (9, Drop)]),
        (&[2], None, &[(2, Deliver)]),
    ] {
        let inputs = observations(list, &peers, loss);
        let fresh = assemble(inputs).builder.build().unwrap();
        let a = run(&fresh, SRC, DST);
        check(&a, expected, loss);
        if list == [2] {
            delta::same_path(&original, &a);
        }
    }
    delta::same_path(&original, &run(&pinned, SRC, DST));
}

#[test]
fn one_unresolved_peer_keeps_the_other_peers_encapsulation_and_reply() {
    use VerdictKind::{Deliver, Drop, Unknown};
    for (peers, expected) in [
        (&[(9, "Up")][..], &[(2, Unknown), (9, Drop)][..]),
        (&[(9, "Up"), (2, "Init")], &[(2, Unknown), (9, Drop)]),
        (
            &[(9, "Up"), (2, "Up"), (2, "Down")],
            &[(2, Unknown), (9, Drop)],
        ),
        (
            &[(2, "Down"), (2, "Up"), (9, "Up")],
            &[(2, Unknown), (9, Drop)],
        ),
        (&[(2, "Down"), (9, "Up")], &[(9, Drop)]),
        (&[(2, "Up"), (9, "Init")], &[(2, Deliver), (9, Unknown)]),
        (
            &[(2, "Up"), (9, "Up"), (2, "Up"), (8, "Init")],
            &[(2, Deliver), (9, Drop)],
        ),
    ] {
        let inputs = observations(&[2, 9], peers, None);
        let (e, reused) =
            delta::held_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &[]).unwrap();
        assert!(reused.is_some());
        let t = e.builder.build().unwrap();
        check(&run(&t, SRC, DST), expected, None);
    }
}

#[test]
fn an_unread_replication_address_keeps_the_known_copy_and_row() {
    use VerdictKind::{Deliver, Drop, Unknown};
    let peers = [(2, "Up"), (9, "Up"), (8, "Down")];
    for (known, verdict) in [(2, Deliver), (9, Drop)] {
        for reverse in [false, true] {
            let input =
                |lost: Option<u8>| {
                    let mut inputs = observations(&[known, lost.unwrap_or(8)], &peers, None);
                    let Input::Nxos { sections, .. } = &mut inputs[0] else {
                        unreachable!()
                    };
                    let bytes = &mut sections.get_mut("nve_ir").unwrap().0;
                    let mut ir: serde_json::Value = serde_json::from_slice(bytes).unwrap();
                    let rows = ir["TABLE_nve_vni_ingr_repl"]["ROW_nve_vni_ingr_repl"][0]
                    ["TABLE_peer"]["ROW_peer"].as_array_mut().unwrap();
                    if lost.is_none() {
                        rows[1] = json!({"source":"BGP-IMET"});
                    }
                    if reverse {
                        rows.reverse();
                    }
                    *bytes = serde_json::to_vec(&ir).unwrap();
                    let e = assemble(inputs);
                    let unread = e
                        .unread_sections
                        .get("leaf1")
                        .is_some_and(|s| s.contains("nve_ir"));
                    assert_eq!(unread, lost.is_none());
                    run(&e.builder.build().unwrap(), SRC, DST)
                };
            let other = if known == 2 { 9 } else { 2 };
            let a = input(None);
            assert_eq!(a.branch_count(), 3, "{:#?}", show(&a));
            let mut seen = std::collections::BTreeSet::new();
            for b in a.branches() {
                let copy = b.steps.iter().find_map(|s| s.flood_copy.as_ref()).unwrap();
                assert_eq!(copy.count, 3);
                assert!(seen.insert(copy.port.clone()));
                packet(&b.packets.witness().unwrap().original, false);
                if copy.port.as_str() == format!("nve1(192.0.2.{known})") {
                    assert_eq!(b.verdict.kind(), verdict);
                    check_tunnel(&b, 1, known, known == 2);
                    if known == 2 {
                        let reply = a.reply_of(b.index).unwrap();
                        assert_eq!(reply.branch_count(), 1);
                        check_tunnel(&reply.branches().next().unwrap(), 2, 1, true);
                    }
                } else if copy.port.as_str() == "svi/Vlan10" {
                    assert_eq!(b.verdict.kind(), Drop);
                } else {
                    let ordinal = if reverse { 1 } else { 2 };
                    assert_eq!(copy.port.as_str(), format!("nve1(unread peer {ordinal})"));
                    let end = b.steps.last().unwrap();
                    assert_eq!(b.verdict.kind(), Unknown);
                    assert!(
                        end.reason
                            .detail
                            .contains(&format!("peer {ordinal} of VNI 10010 has no address"))
                    );
                    assert!(end.provenance.contains(&SourceSpan::row("leaf1/nve_ir", 1)));
                }
                if b.verdict.kind() != Deliver {
                    assert!(a.reply_for(&b).is_none());
                }
            }
            check(&input(Some(8)), &[(known, verdict)], None);
            check(&input(Some(other)), &[(2, Deliver), (9, Drop)], None);
        }
    }
}
