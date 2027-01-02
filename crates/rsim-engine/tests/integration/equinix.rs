//! The circuits of an Equinix Fabric account between 2 switched sites: a
//! circuit with one tag at both ends, a circuit with a QinQ end, a tag of no
//! circuit, a service profile end, and the set query.

use rsim_core::{
    Context, DelayGap, Destination, EndpointId, FieldValue, FlowState, Header, Outcome, PROTO_TCP,
    PacketSet, ReasonCode, SetSpec, Verdict, VerdictKind,
};
use rsim_engine::{Answer, BranchView, Executor, Query, Summary, Twin, check_partition};
use rsim_topologies::*;

fn twin() -> Twin {
    equinix_fabric().build().expect("the twin builds")
}

fn run(t: &Twin, h: &Header) -> Answer {
    Executor::new(t)
        .run(&Query::path(t, h))
        .expect("the query runs")
}

fn deliver(e: &str) -> Verdict {
    Verdict::Deliver(Destination::Endpoint(EndpointId::new(e)))
}

fn functions(b: &BranchView<'_>) -> Vec<String> {
    b.steps.iter().map(|s| s.function.to_string()).collect()
}

/// The outer VLAN, its TPID, the inner VLAN and its TPID.
type TagFields = (
    FieldValue<u16>,
    FieldValue<u16>,
    FieldValue<u16>,
    FieldValue<u16>,
);

/// The tag fields after the step of the function `f`.
fn tags_after(b: &BranchView<'_>, f: &str) -> TagFields {
    let s = b
        .steps
        .iter()
        .find(|s| s.function.as_str() == f)
        .unwrap_or_else(|| panic!("{f} is not in {:?}", functions(b)));
    let w = s.output.witness().unwrap().current;
    (w.vlan, w.vlan_tpid, w.inner_vlan, w.inner_vlan_tpid)
}

fn one_tag(vlan: u16) -> TagFields {
    (
        FieldValue::Known(vlan),
        FieldValue::Known(0x8100),
        FieldValue::Absent,
        FieldValue::Absent,
    )
}

const QINQ: TagFields = (
    FieldValue::Known(300),
    FieldValue::Known(0x88a8),
    FieldValue::Known(200),
    FieldValue::Known(0x8100),
);

fn unknown_reason(b: &BranchView<'_>) -> (ReasonCode, String) {
    match b.verdict {
        Verdict::Unknown(r) => (r.code, r.detail.clone()),
        v => panic!("{v:?}"),
    }
}

#[test]
fn a_path_and_its_reply_cross_the_circuit_with_the_same_tag_at_both_ends() {
    let t = twin();
    let a = run(&t, &tcp("192.0.2.10", 40000, "192.0.2.20", 443));
    assert_eq!(a.verdict(), Some(&deliver("hb")));
    let b = &a.branches().next().unwrap();
    assert_eq!(
        functions(b),
        [
            "sw-a/host/port/2",
            "sw-a/port/2/in",
            "sw-a/mac",
            "sw-a/port/1/out",
            "equinix-acct/port/fp-a/in",
            "equinix-acct/port/fp-a/circuit",
            "sw-b/port/1/in",
            "sw-b/mac",
            "sw-b/port/3/out",
        ]
    );
    assert_eq!(tags_after(b, "sw-a/port/1/out"), one_tag(100));
    assert_eq!(
        tags_after(b, "equinix-acct/port/fp-a/circuit"),
        one_tag(100)
    );
    let circuit = &b.steps[5];
    assert_eq!(circuit.reason.code, ReasonCode::LinkHandOff);
    assert!(
        circuit.reason.detail.contains("circuit evpl-100"),
        "{:?}",
        circuit.reason
    );
    let link = DelayGap::Link(fid("equinix-acct/port/fp-a/circuit"));
    assert!(b.delay.missing().contains(&link));

    let reply = a.reply_of(0).expect("a reply");
    assert_eq!(reply.verdict(), Some(&deliver("ha")));
    let r = &reply.branches().next().unwrap();
    assert_eq!(tags_after(r, "sw-b/port/1/out"), one_tag(100));
    assert_eq!(
        tags_after(r, "equinix-acct/port/fp-b1/circuit"),
        one_tag(100)
    );
}

#[test]
fn a_path_and_its_reply_cross_the_circuit_with_a_qinq_end() {
    let t = twin();
    let a = run(&t, &tcp("198.51.100.10", 40000, "198.51.100.20", 443));
    assert_eq!(a.verdict(), Some(&deliver("hb2")));
    let b = &a.branches().next().unwrap();
    assert_eq!(
        functions(b),
        [
            "sw-a/host/port/3",
            "sw-a/port/3/in",
            "sw-a/mac",
            "sw-a/port/1/out",
            "equinix-acct/port/fp-a/in",
            "equinix-acct/port/fp-a/circuit",
            "equinix-acct/port/fp-b2/pop",
            "sw-b/port/2/in",
            "sw-b/mac",
            "sw-b/port/4/out",
        ]
    );
    assert_eq!(tags_after(b, "sw-a/port/1/out"), one_tag(200));
    assert_eq!(tags_after(b, "equinix-acct/port/fp-a/circuit"), QINQ);
    assert_eq!(tags_after(b, "equinix-acct/port/fp-b2/pop"), one_tag(200));

    let reply = a.reply_of(0).expect("a reply");
    assert_eq!(reply.verdict(), Some(&deliver("ha2")));
    let r = &reply.branches().next().unwrap();
    assert_eq!(tags_after(r, "equinix-acct/port/fp-b2/push"), QINQ);
    assert_eq!(
        tags_after(r, "equinix-acct/port/fp-b2/circuit"),
        one_tag(200)
    );
    assert_eq!(
        functions(r)[functions(r).len() - 3..],
        ["sw-a/port/1/in", "sw-a/mac", "sw-a/port/3/out"]
    );
}

#[test]
fn a_frame_with_a_tag_of_no_circuit_is_unknown_at_the_port_gate() {
    let t = twin();
    let a = run(&t, &tcp("198.51.100.70", 40000, "198.51.100.80", 443));
    let b = &a.branches().next().unwrap();
    assert_eq!(tags_after(b, "sw-a/port/1/out"), one_tag(150));
    assert_eq!(
        b.steps.last().unwrap().function.as_str(),
        "equinix-acct/port/fp-a/in"
    );
    let (code, detail) = unknown_reason(b);
    assert_eq!(code, ReasonCode::UnhandledStanza);
    assert!(detail.contains("no circuit for the frame tags"), "{detail}");
    assert!(a.replies.is_empty());
}

#[test]
fn a_frame_with_2_tags_on_an_end_with_one_tag_is_unknown_at_the_circuit() {
    let t = twin();
    let arena = t.arena(None);
    let spec = SetSpec {
        vlan: Some(vec![(100, 100)]),
        inner_vlan: Some(vec![(30, 30)]),
        ..SetSpec::default()
    };
    let input = PacketSet::from_spec(&arena, &spec);
    let f = t.function(&fid("equinix-acct/port/fp-a/circuit")).unwrap();
    let out = f.apply(&input, &Context::default(), &FlowState::default());
    check_partition(&input, &out).unwrap();
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].outcome, Outcome::Unknown);
    assert_eq!(
        out[0].reason.detail,
        "no circuit for the frame tags on port port/fp-a"
    );
}

#[test]
fn each_frame_of_a_port_goes_to_one_circuit_or_is_unknown() {
    let t = twin();
    let arena = t.arena(None);
    let input = PacketSet::from_spec(&arena, &SetSpec::default()).union(&PacketSet::from_spec(
        &arena,
        &SetSpec {
            vlan: Some(vec![(0, 4095)]),
            vlan_tpid: Some(vec![(0x88a8, 0x88a8)]),
            ..Default::default()
        },
    ));
    let f = t.function(&fid("equinix-acct/port/fp-a/circuit")).unwrap();
    let out = f.apply(&input, &Context::default(), &FlowState::default());
    check_partition(&input, &out).unwrap();
    let mut rest = input.clone();
    for (b, vid) in out.iter().zip([100, 200, 400]) {
        let expected = PacketSet::from_spec(
            &arena,
            &SetSpec {
                vlan: Some(vec![(vid, vid)]),
                vlan_tpid: Some(vec![(0x8100, 0x8100)]),
                ..Default::default()
            },
        );
        assert_eq!(b.packets.project_original(), expected.project_original());
        rest = rest.difference(&expected);
    }
    assert_eq!(out[3].packets, rest);
    assert_eq!(out[3].reason.code, ReasonCode::UnknownAttribute);
    let targets: Vec<String> = out
        .iter()
        .map(|b| match &b.outcome {
            Outcome::Forward(next) => next.to_string(),
            o => format!("{o:?}"),
        })
        .collect();
    assert_eq!(
        targets,
        [
            "sw-b/port/1/in",
            "equinix-acct/port/fp-b2/pop",
            "equinix-acct/circuit/sp-cloud/sink",
            "Unknown",
        ]
    );
}

#[test]
fn a_frame_to_the_service_profile_end_is_unknown_with_its_reason() {
    let t = twin();
    let a = run(&t, &tcp("203.0.113.10", 40000, "203.0.113.1", 443));
    let b = &a.branches().next().unwrap();
    assert_eq!(
        functions(b)[functions(b).len() - 3..],
        [
            "equinix-acct/port/fp-a/in",
            "equinix-acct/port/fp-a/circuit",
            "equinix-acct/circuit/sp-cloud/sink",
        ]
    );
    let (code, detail) = unknown_reason(b);
    assert_eq!(code, ReasonCode::UnhandledStanza);
    assert!(
        detail.contains(
            "the far end is the service profile cloud-onramp-1 of the provider example-cloud"
        ),
        "{detail}"
    );
    assert!(
        b.steps
            .last()
            .unwrap()
            .provenance
            .contains(&rsim_core::SourceSpan::new(
                "equinix-acct/connections",
                21,
                30
            ))
    );
    assert!(a.replies.is_empty());
}

const QUERIES: [(&str, &str); 4] = [
    ("192.0.2.10", "192.0.2.20"),
    ("198.51.100.10", "198.51.100.20"),
    ("198.51.100.70", "198.51.100.80"),
    ("203.0.113.10", "203.0.113.1"),
];

#[test]
fn the_set_query_agrees_with_the_path_query() {
    let t = twin();
    let ex = Executor::new(&t);
    for (site, (src, dst)) in QUERIES.into_iter().enumerate() {
        for h in [tcp(src, 40000, dst, 443), udp(src, 40000, dst, 53)] {
            let path = ex.run(&Query::path(&t, &h)).unwrap();
            let set = ex.run(&Query::set(Query::path(&t, &h).packets)).unwrap();
            let want = path.single_summary().unwrap();
            assert_eq!(path.branch_count(), 1);
            let branch = path.branches().next().unwrap();
            if site < 2 {
                assert_eq!(branch.verdict, &deliver(["hb", "hb2"][site]));
                assert_eq!(
                    path.reply_of(0).unwrap().verdict(),
                    Some(&deliver(["ha", "ha2"][site]))
                );
            } else {
                let (terminal, cause) = [
                    ("equinix-acct/port/fp-a/in", "no circuit for the frame tags"),
                    (
                        "equinix-acct/circuit/sp-cloud/sink",
                        "service profile cloud-onramp-1",
                    ),
                ][site - 2];
                assert_eq!(branch.steps.last().unwrap().function.as_str(), terminal);
                let (code, detail) = unknown_reason(&branch);
                assert_eq!(code, ReasonCode::UnhandledStanza);
                assert!(detail.contains(cause));
                assert!(path.replies.is_empty());
            }
            let arena = t.arena(None);
            let mut observed = super::determinism::normalized(&set, &arena);
            let expected = super::determinism::normalized(&path, &arena);
            observed.mode = expected.mode;
            for r in &mut observed.replies {
                let rsim_engine::ReplyResult::Ran(a) = &mut r.result else {
                    panic!("missing return")
                };
                std::sync::Arc::make_mut(a).mode = expected.reply_of(0).unwrap().mode;
            }
            assert_eq!(observed, expected);
            assert!(!set.summary.is_empty(), "{h:?}");
            for p in &set.summary {
                assert_eq!(&p.summary, want, "{h:?}");
            }
        }
    }
}

#[test]
fn a_set_query_over_all_ports_crosses_both_circuits() {
    let t = twin();
    let arena = t.arena(None);
    for (src, dst, host) in [
        ("192.0.2.10", "192.0.2.20", "hb"),
        ("198.51.100.10", "198.51.100.20", "hb2"),
    ] {
        let spec = SetSpec {
            src_ip: Some(vec![pfx(&format!("{src}/32"))]),
            dst_ip: Some(vec![pfx(&format!("{dst}/32"))]),
            protocol: Some(vec![(PROTO_TCP, PROTO_TCP)]),
            ..SetSpec::default()
        };
        let set = PacketSet::from_spec(&arena, &spec);
        let a = Executor::new(&t).run(&Query::set(set.clone())).unwrap();
        let mut summary = set.empty();
        let mut covered = set.empty();
        for p in &a.summary {
            assert_eq!(p.summary, Summary::Same(deliver(host)), "{src}");
            let cell = p.packets.copy_to(&arena);
            assert!(!cell.is_empty() && summary.intersect(&cell).is_empty());
            summary = summary.union(&cell);
        }
        for b in a.branches() {
            assert_eq!(b.verdict.kind(), VerdictKind::Deliver, "{src}");
            assert_eq!(b.verdict, &deliver(host));
            let cell = b.packets.copy_to(&arena).project_original();
            assert!(!cell.is_empty() && covered.intersect(&cell).is_empty());
            covered = covered.union(&cell);
        }
        assert!(!set.is_empty());
        assert_eq!(summary, set.project_original());
        assert_eq!(covered, set.project_original());
    }
}

#[test]
fn a_path_and_its_reply_cross_the_circuit_that_swaps_the_s_tag_and_keeps_the_c_tag() {
    let t = twin();
    let a = run(&t, &tcp("192.0.2.130", 40000, "192.0.2.140", 443));
    assert_eq!(a.verdict(), Some(&deliver("hb5")));
    let b = &a.branches().next().unwrap();
    assert_eq!(
        functions(b),
        [
            "sw-a/host/port/7",
            "sw-a/port/7/in",
            "sw-a/mac",
            "sw-a/port/6/out",
            "equinix-acct/port/fp-a2/push",
            "equinix-acct/port/fp-a2/in",
            "equinix-acct/port/fp-a2/circuit",
            "equinix-acct/port/fp-b3/pop",
            "sw-b/port/5/in",
            "sw-b/mac",
            "sw-b/port/6/out",
        ]
    );
    let s_tag = |vlan| -> TagFields {
        (
            FieldValue::Known(vlan),
            FieldValue::Known(0x88a8),
            FieldValue::Known(500),
            FieldValue::Known(0x8100),
        )
    };
    assert_eq!(tags_after(b, "equinix-acct/port/fp-a2/push"), s_tag(310));
    assert_eq!(tags_after(b, "equinix-acct/port/fp-a2/circuit"), s_tag(320));
    assert_eq!(tags_after(b, "equinix-acct/port/fp-b3/pop"), one_tag(500));

    let reply = a.reply_of(0).expect("a reply");
    assert_eq!(reply.verdict(), Some(&deliver("ha5")));
    let r = &reply.branches().next().unwrap();
    assert_eq!(tags_after(r, "equinix-acct/port/fp-b3/circuit"), s_tag(310));
}

#[test]
fn an_end_of_the_outer_tag_only_takes_each_inner_tag_and_partitions_the_frames() {
    let t = twin();
    let arena = t.arena(None);
    let frames = |vlan, inner: Option<u16>| {
        PacketSet::from_spec(
            &arena,
            &SetSpec {
                vlan: Some(vec![(vlan, vlan)]),
                vlan_tpid: Some(vec![(0x88a8, 0x88a8)]),
                inner_vlan: inner.map(|v| vec![(v, v)]),
                ..SetSpec::default()
            },
        )
    };
    let with_c = frames(310, Some(500));
    let without_c = frames(310, None).union(&frames(310, Some(501)));
    let other = frames(311, Some(500));
    let input = with_c.union(&without_c).union(&other);
    let f = t.function(&fid("equinix-acct/port/fp-a2/circuit")).unwrap();
    let out = f.apply(&input, &Context::default(), &FlowState::default());
    check_partition(&input, &out).unwrap();
    assert_eq!(out.len(), 2, "{out:?}");
    assert_eq!(
        out[0].outcome,
        Outcome::Forward(fid("equinix-acct/port/fp-b3/pop"))
    );
    assert_eq!(
        out[0].packets.project_original(),
        with_c.union(&without_c).project_original()
    );
    assert_eq!(out[1].outcome, Outcome::Unknown);
    assert_eq!(out[1].packets, other);
    assert_eq!(out[1].reason.code, ReasonCode::UnknownAttribute);
    assert_eq!(
        out[0].packets,
        with_c
            .union(&without_c)
            .set_vlan(Some(rsim_core::VlanTag {
                vlan: 320,
                tpid: 0x88a8
            }))
            .rewrite(&rsim_core::Rewrite {
                l2_priority: Some(FieldValue::Unknown),
                ..Default::default()
            })
    );
}

#[test]
fn the_mtu_charges_the_extra_tag_only_between_the_push_and_the_pop() {
    use rsim_core::{MtuCondition, PathMtu};

    let mut builder = equinix_fabric();
    builder.replace(|f| {
        let mut eg = (f as &dyn std::any::Any)
            .downcast_ref::<rsim_functions::PortEgress>()?
            .clone();
        eg.mtu = Some(1500);
        Some(std::sync::Arc::new(eg))
    });
    let t = builder.build().unwrap();
    for (src, dst, stacked) in [
        ("192.0.2.10", "192.0.2.20", false),
        ("198.51.100.10", "198.51.100.20", true),
        ("192.0.2.130", "192.0.2.140", false),
    ] {
        let answer = run(&t, &tcp(src, 40000, dst, 443));
        let reply = answer.reply_of(0).expect("delivered request");
        for (path, returning) in [(&answer, false), (reply, true)] {
            assert_eq!(path.branches().count(), 1);
            let branch = path.branches().next().unwrap();
            assert!(matches!(branch.verdict, Verdict::Deliver(_)));
            let mtu = branch.mtu.as_ref().unwrap();
            assert!(mtu.missing.is_empty());
            assert_eq!(mtu.all().bytes, Some(1500));
            assert!(!mtu.all().upper_bound);
            if stacked {
                let mut conditions: Vec<_> = branch
                    .steps
                    .iter()
                    .map(|s| (&s.function, s.mtu.as_ref()))
                    .collect();
                // The reverse direction traverses a port gate between
                // the push and the circuit. That gate measures no link.
                let (start, end) = if returning {
                    (
                        "equinix-acct/port/fp-b2/push",
                        "equinix-acct/port/fp-b2/circuit",
                    )
                } else {
                    (
                        "equinix-acct/port/fp-a/circuit",
                        "equinix-acct/port/fp-b2/pop",
                    )
                };
                let position = |name| {
                    conditions
                        .iter()
                        .position(|(id, _)| id.as_str() == name)
                        .unwrap()
                };
                let push = position(start);
                let pop = position(end);
                assert!(push < pop);
                assert_eq!(tags_after(&branch, start), QINQ);
                assert_eq!(tags_after(&branch, end), one_tag(200));
                assert_eq!(conditions[push].1, Some(&MtuCondition::TagPush));
                assert!(conditions[push + 1..pop].iter().all(|(_, op)| op.is_none()));
                assert_eq!(conditions[pop].1, Some(&MtuCondition::TagPop));
                let measured = MtuCondition::Link(Some(1500));
                conditions.insert(push + 1, (conditions[push].0, Some(&measured)));
                let inside = PathMtu::of(conditions).unwrap().all();
                assert_eq!(inside.bytes, Some(1496));
                assert!(!inside.upper_bound);
            }
        }
    }
}
