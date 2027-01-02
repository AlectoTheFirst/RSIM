//! Both surviving and failed membership are possible after cutting the
//! last known forwarding member. The intermediate link via r3 costs 20,
//! independently of the direct adjacency, in both directions.
use super::*;
use rsim_engine::BranchView;

pub(super) fn routers(branch: &BranchView<'_>) -> Vec<String> {
    let mut ids: Vec<_> = branch
        .steps
        .iter()
        .map(|s| s.function.as_str().split('/').next().unwrap().to_owned())
        .collect();
    ids.dedup();
    ids
}

fn built(flag: char, edits: &[&str]) -> Twin {
    let changes: Vec<_> = edits.iter().map(|e| Layer::parse(e).unwrap()).collect();
    twin(
        assemble_scenario(
            observed_pair(flag),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &changes,
        )
        .unwrap(),
    )
}

fn probe(t: &Twin, router: &str, from: &str, to: &str) -> Answer {
    let h = Header::request(ip(from), ip(to), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(2);
    let q = Query::path(t, &h).with_ingress(router, "Ethernet1/3");
    Executor::new(t).run(&q).expect("routed packet")
}

const CUT: &str = "link-down r1:Ethernet1/4";

#[test]
fn ospf_recomputes_each_admissible_membership_and_returns_over_the_same_topology() {
    let one = "203.0.113.1";
    let two = "203.0.113.65";
    for (flag, cut, via) in [
        ('P', true, false),
        ('D', true, true),
        ('P', true, false),
        ('x', false, false),
    ] {
        let t = built(flag, if cut { &[CUT] } else { &[] });
        let a = probe(&t, "r1", one, two);
        assert_eq!(path(&a).1, VerdictKind::Deliver, "{:#?}", text(&a));
        assert_eq!(
            path(&a).0,
            if via {
                vec!["r1", "r3", "r2"]
            } else {
                vec!["r1", "r2"]
            }
        );
        let back = a.reply_of(0).expect("router reply");
        assert_eq!(path(back).1, VerdictKind::Deliver, "{:#?}", text(back));
        assert_eq!(
            path(back).0,
            path(&a).0.into_iter().rev().collect::<Vec<_>>()
        );
    }

    for cut in [CUT, "link-down r2:Ethernet1/4"] {
        let t = built('x', &[cut]);
        for (src, from, dst, to) in [("r1", one, "r2", two), ("r2", two, "r1", one)] {
            let a = probe(&t, src, from, to);
            assert_eq!(
                a.single_summary().unwrap().kind(),
                Some(VerdictKind::Deliver),
                "{:#?}",
                text(&a)
            );
            let mut observed = Vec::new();
            for b in a.branches() {
                // Static mode has no agreement protocol. Both ends must
                // be active for adjacency. One local address may survive
                // the loss of the peer. Identical request/reply evidence
                // can be shared by all three disconnected assignments.
                let active = routers(&b).len() == 2;
                let devices = if active {
                    vec![src, dst]
                } else {
                    vec![src, "r3", dst]
                };
                assert_eq!(routers(&b), devices, "{:#?}", text(&a));
                for d in ["r1", "r2"] {
                    let state = b.state.link_state(&d.into(), &"port-channel1".into());
                    if active {
                        assert_eq!(state, Some(true));
                    } else {
                        assert!(
                            a.runs[b.run]
                                .assumption
                                .as_ref()
                                .is_some_and(|s| s.contains(&format!("{d}:port-channel1 down")))
                        );
                    }
                    assert!(
                        b.steps
                            .iter()
                            .flat_map(|s| &s.provenance)
                            .any(|span| span.file.as_ref() == format!("{d}/bundle_members")),
                        "missing member evidence on {d} {:#?}",
                        text(&a)
                    );
                }
                assert!(
                    b.state
                        .link_state(&"r3".into(), &"port-channel1".into())
                        .is_none()
                );
                let back = a.reply_of(b.index).expect("reply for each topology");
                assert_eq!(path(back).1, VerdictKind::Deliver, "{:#?}", text(back));
                assert_eq!(path(back).0, devices.into_iter().rev().collect::<Vec<_>>());
                observed.push(active);
            }
            let mut cases = Vec::new();
            for graph in std::iter::once(&t).chain(t.alternatives()) {
                let links = &graph.link_assignment().unwrap().links;
                cases.push(links.iter().map(|(_, _, state)| *state).collect::<Vec<_>>());
            }
            cases.sort();
            assert_eq!(
                cases,
                [[false, false], [false, true], [true, false], [true, true]]
            );
            observed.sort();
            assert_eq!(observed, [false, true], "{:#?}", text(&a));
        }
        let control = run(&t, "203.0.113.129");
        assert_eq!(path(&control).0, ["r1", "r3"]);
        assert_eq!(path(&control).1, VerdictKind::Deliver);
    }
}

#[test]
fn a_route_with_no_remaining_path_is_distinct_from_a_cost_tie_and_an_unused_adjacency() {
    let from = "203.0.113.1";
    let to = "203.0.113.65";
    let t = built('x', &[CUT, "link-down r2:Ethernet1/2"]);
    let a = probe(&t, "r1", from, to);
    assert_eq!(
        a.single_summary().unwrap().kind(),
        Some(VerdictKind::Unknown),
        "{:#?}",
        text(&a)
    );
    let mut kinds = Vec::new();
    for b in a.branches() {
        if b.verdict.kind() == VerdictKind::Deliver {
            assert_eq!(routers(&b), ["r1", "r2"]);
            assert_eq!(path(a.reply_of(b.index).unwrap()).0, ["r2", "r1"]);
            kinds.push("active");
        } else {
            assert_eq!(b.verdict.kind(), VerdictKind::Drop, "{:#?}", text(&a));
            assert_eq!(routers(&b), ["r1"]);
            assert!(a.reply_for(&b).is_none());
            kinds.push("withdrawn");
        }
    }
    kinds.sort();
    assert_eq!(kinds, ["active", "withdrawn"]);

    // At 20, direct and indirect tie only in the active assignment. The
    // return interface cost is untouched, so that assignment returns direct.
    let t = built('x', &[CUT, "ospf-cost r1:port-channel1 20"]);
    let a = probe(&t, "r1", from, to);
    let mut hops = Vec::new();
    for b in a.branches() {
        assert_eq!(b.verdict.kind(), VerdictKind::Deliver, "{:#?}", text(&a));
        let back = a.reply_of(b.index).unwrap();
        assert_eq!(path(back).1, VerdictKind::Deliver);
        hops.push((routers(&b).len(), path(back).0.len()));
    }
    hops.sort();
    assert_eq!(hops, [(2, 2), (3, 2), (3, 3)], "{:#?}", text(&a));
    let t = built('x', &[CUT, "ospf-cost r1:port-channel1 21"]);
    assert_eq!(path(&run(&t, to)).0, ["r1", "r3", "r2"]);
    let a = probe(&t, "r1", from, to);
    let mut replies = Vec::new();
    for b in a.branches() {
        assert_eq!(routers(&b), ["r1", "r3", "r2"]);
        let back = a.reply_of(b.index).expect("return for this selection");
        assert_eq!(path(back).1, VerdictKind::Deliver);
        replies.push(path(back).0.len());
    }
    replies.sort();
    assert_eq!(replies, [2, 3]);
}

#[test]
fn an_independent_far_role_preserves_local_address_ownership_for_each_completion() {
    // r1 Eth1/1 is in service. r2's unread state can remove the
    // adjacency, but cannot take the local static bundle down at r1.
    for flag in ['D', 'x', 'P'] {
        let mut inputs = observed_pair(flag);
        inputs[0] = observed_pair('P').remove(0);
        let edits = vec![Layer::parse(CUT).unwrap()];
        let snap = twin(assemble(inputs.clone()));
        let base =
            rsim_ingest::estate::assemble_base(inputs.clone(), &BTreeMap::new(), &snap).unwrap();
        let held = twin(
            rsim_ingest::estate::assemble_scenario_on(
                &base,
                &snap,
                inputs.clone(),
                &BTreeMap::new(),
                &BTreeMap::new(),
                &edits,
            )
            .unwrap(),
        );
        let fresh = twin(
            delta::assemble_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &edits).unwrap(),
        );
        for dst in ["198.51.100.1", "203.0.113.65", "203.0.113.129"] {
            let a = probe(&fresh, "r1", "203.0.113.1", dst);
            delta::same_answer(&a, &probe(&held, "r1", "203.0.113.1", dst));
            assert_eq!(
                a.single_summary().unwrap().kind(),
                Some(VerdictKind::Deliver),
                "{flag} {dst} {:?}",
                text(&a)
            );
            delta::assert_reply_coverage(&a);
            let mut paths = Vec::new();
            for branch in a.branches() {
                let hops = routers(&branch);
                let back = a
                    .reply_of(branch.index)
                    .expect("return for this membership");
                assert_eq!(
                    path(back),
                    (hops.iter().rev().cloned().collect(), VerdictKind::Deliver),
                    "{flag} {dst} {:?}",
                    text(back)
                );
                assert_eq!(
                    back.input.single_address(rsim_core::AddrField::Src),
                    Some(ip(dst))
                );
                assert_eq!(
                    back.input.single_address(rsim_core::AddrField::Dst),
                    Some(ip("203.0.113.1"))
                );
                use rsim_core::{FlagsCond, MatchFields, PortCond, RulePredicate, ValueCond};
                let response = back.branches().next().unwrap();
                for (packets, from, to, sport, dport, flags) in [
                    (branch.packets, "203.0.113.1", dst, 40000, 443, 2),
                    (response.packets, dst, "203.0.113.1", 443, 40000, 0x12),
                ] {
                    let tcp = RulePredicate::exact(MatchFields {
                        protocol: ValueCond::one(PROTO_TCP),
                        src_port: PortCond::one(sport),
                        dst_port: PortCond::one(dport),
                        tcp_flags: FlagsCond::Bits {
                            mask: u8::MAX,
                            value: flags,
                        },
                        ..MatchFields::any()
                    });
                    for set in [packets.clone(), packets.project_original()] {
                        assert!(!set.is_empty());
                        assert_eq!(
                            set.single_address(rsim_core::AddrField::Src),
                            Some(ip(from))
                        );
                        assert_eq!(set.single_address(rsim_core::AddrField::Dst), Some(ip(to)));
                        assert_eq!(set.split(&tcp).matched, set);
                        assert_eq!(set.arena().fault(), None);
                    }
                }
                paths.push(hops);
            }
            paths.sort();
            let direct = vec!["r1", "r2"];
            let detour = vec!["r1", "r3", "r2"];
            let expected = match dst {
                "198.51.100.1" => vec![vec!["r1"]],
                "203.0.113.129" => vec![vec!["r1", "r3"]],
                _ => match flag {
                    'D' => vec![detour],
                    'P' => vec![direct],
                    _ => vec![direct, detour],
                },
            };
            assert_eq!(paths, expected, "{flag} {dst} {:?}", text(&a));
        }
    }
}
