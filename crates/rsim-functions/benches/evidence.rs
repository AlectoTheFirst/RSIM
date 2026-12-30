//! Repeated policy evidence and session transfers between packet arenas.
//! Use RSIM_EVIDENCE_COUNT=1 for a separate heap run.

#![allow(unsafe_code)]

use std::collections::BTreeSet;
use std::hint::black_box;
use std::sync::atomic::Ordering;
use std::time::Instant;

use rsim_core::{
    AddrCond, FieldValue, FlowState, HoldsSets, MatchFields, PROTO_UDP, PacketSet, PortCond,
    Rewrite, RulePredicate, Session, SetArena, SetBase, SetSpec, SourceSpan, Tri, Unstated,
};
use rsim_functions::rules::{self, Decision, Rule, RuleRef};

#[path = "../../rsim-test-support/benches/support/capped.rs"]
mod capped;
#[path = "../../rsim-test-support/benches/support/run.rs"]
mod run;

fn input(arena: &std::sync::Arc<SetArena>, n: u16) -> PacketSet {
    let spec = SetSpec {
        src_ip: Some(vec!["192.0.2.0/24".parse().unwrap()]),
        dst_ip: Some(vec!["198.51.100.0/24".parse().unwrap()]),
        protocol: Some(vec![(PROTO_UDP, PROTO_UDP)]),
        src_port: Some(vec![(32768, 60999)]),
        dst_port: Some(vec![(10000, 9999 + n)]),
        ..Default::default()
    };
    PacketSet::from_query_spec(arena, &spec, Unstated::Defaults)
}

fn evidence(n: u16, counted: bool) {
    let mut policy = vec![Rule::new(
        "possible",
        RulePredicate::exact(MatchFields::any()),
        true,
    )];
    for i in 0..n {
        let matches = MatchFields {
            src_ip: AddrCond::prefixes(&["192.0.2.0/24"]),
            dst_ip: AddrCond::prefixes(&["198.51.100.0/24"]),
            dst_port: PortCond::one(10000 + i),
            ..Default::default()
        };
        policy.push(
            Rule::new(format!("service-{i}"), RulePredicate::exact(matches), true)
                .with_span(SourceSpan::line("policy", u32::from(i) + 1)),
        );
    }
    let base = SetBase::build(rules::predicates_of(&policy)).unwrap();
    let src = SetArena::new(&base, None);
    let packets = input(&src, n);
    let evaluate = || {
        rules::evaluate(&policy, &false, &packets, &|i| {
            if i == 0 { Tri::Unknown } else { Tri::True }
        })
    };
    let start = Instant::now();
    let expected = evaluate();
    let first = start.elapsed();
    let mut covered = packets.empty();
    let mut used = BTreeSet::new();
    for (part, decision) in &expected {
        let Decision::Action {
            action: true,
            decided_by,
        } = decision
        else {
            panic!("all continuations permit this traffic");
        };
        assert!(decided_by.windows(2).all(|p| p[0] < p[1]));
        assert!(decided_by.contains(&RuleRef::Rule(0)));
        used.extend(decided_by.iter().copied());
        assert!(part.intersect(&covered).is_empty());
        covered = covered.union(part);
    }
    assert_eq!(covered, packets);
    assert!((0..policy.len()).all(|i| used.contains(&RuleRef::Rule(i))));
    assert_eq!(
        used.contains(&RuleRef::Aggregate),
        usize::from(n) > rules::MAX_SUFFIX_GROUPS
    );
    let before = capped::reset_peak();
    let start = Instant::now();
    for _ in 0..5 {
        assert_eq!(black_box(evaluate()), expected);
    }
    let repeated = start.elapsed();
    let live = capped::LIVE.load(Ordering::Relaxed) - before;
    let peak = capped::PEAK.load(Ordering::Relaxed) - before;
    src.release_tables();
    let released = capped::LIVE.load(Ordering::Relaxed) - before;
    assert_eq!(evaluate(), expected);
    assert_eq!(src.fault(), None);
    let groups = expected.len();
    let aggregate = used.contains(&RuleRef::Aggregate);
    if counted {
        println!(
            "rules={n} groups={groups} aggregate={aggregate} live_delta={live} peak={peak} release_delta={released}"
        );
    } else {
        println!(
            "rules={n} groups={groups} aggregate={aggregate} first_ns={} repeat_ns={}",
            first.as_nanos(),
            repeated.as_nanos()
        );
    }
}

fn transfers(depth: usize, nat: bool, counted: bool) {
    let src = SetArena::standalone();
    let mut flow = FlowState::new();
    let mut entry = input(&src, 128);
    for i in 1..=depth {
        let commit = if nat {
            entry.rewrite(&Rewrite {
                src_ip: Some(FieldValue::Known(format!("203.0.113.{i}").parse().unwrap())),
                ..Default::default()
            })
        } else {
            entry.clone()
        };
        let (entry_flow, commit_flow) = entry.session_binding(&commit);
        let session = Session {
            entry_flow,
            commit_flow,
            translated: nat,
            created_by: "commit".into(),
            vrf: None,
            ingress_interface: None,
        };
        flow = flow.with_session(&format!("device-{i}").into(), session).0;
        entry = commit;
    }
    let mut roots = Vec::new();
    flow.each_set(&mut |set| roots.push(set.clone()));
    let unique = roots.iter().collect::<BTreeSet<_>>().len();
    assert_eq!(roots.len(), 2 * depth);
    assert_eq!(src.fault(), None);
    let dst = src.scratch(None);
    let live = || capped::LIVE.load(Ordering::Relaxed);
    let base = live();
    let expected = flow.copy_to(&dst);
    assert_eq!(expected.copy_to(&src), flow);
    let before = capped::reset_peak();
    let start = Instant::now();
    for _ in 0..20 {
        assert_eq!(black_box(flow.copy_to(&dst)), expected);
    }
    let elapsed = start.elapsed();
    let peak = capped::PEAK.load(Ordering::Relaxed) - before;
    let retained = live() - base;
    dst.release_tables();
    let released = live() - base;
    assert_eq!(flow.copy_to(&dst), expected);
    assert_eq!(dst.fault(), None);
    if counted {
        println!(
            "depth={depth} nat={nat} unique={unique} peak={peak} retained={retained} released={released}"
        );
    } else {
        println!(
            "depth={depth} nat={nat} unique={unique} repeat_ns={}",
            elapsed.as_nanos()
        );
    }
}

fn main() {
    let counted = std::env::var("RSIM_EVIDENCE_COUNT").as_deref() == Ok("1");
    capped::COUNT.store(counted, Ordering::Relaxed);
    run::report("evidence", counted, false);
    for n in [8, 64, 128] {
        evidence(n, counted);
    }
    for depth in [1, 4, 8] {
        for nat in [false, true] {
            transfers(depth, nat, counted);
        }
    }
}
