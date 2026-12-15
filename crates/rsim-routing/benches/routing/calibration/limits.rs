//! Isolate policy evaluation from the routing solver. Each input would
//! permit the route with unlimited work, including either uncertain branch.

use std::sync::atomic::Ordering;
use std::time::Instant;

use rsim_routing::bgp::{
    AsPath, AsPathLine, AsPathList, Asn, Direction, Guard, MatchReads, MatchTerm, PolicyBody,
    PolicyContext, PolicyResult, PolicySet, Reason, RouteKey, RoutePolicy, SetAction, Statement,
    evaluate,
};

use super::{LIVE, PEAK, out, reset_peak, seed};

#[derive(Clone, Copy, Debug)]
enum Work {
    Pattern,
    Subject,
    Prepend,
    Statements,
    Choices,
}

fn branch(term: MatchTerm, otherwise: Statement) -> Statement {
    Statement::If {
        branches: vec![(Guard::Term(term), vec![Statement::Pass])],
        otherwise: vec![otherwise],
    }
}

fn sample(work: Work, size: usize, limited: bool) {
    let key = RouteKey::unicast("203.0.113.0/24".parse().unwrap());
    let mut update = seed("edge", key, 1);
    let mut set = PolicySet::default();
    let statements = match work {
        Work::Statements => vec![Statement::Pass; size],
        Work::Prepend => vec![Statement::Set(SetAction::AsPathPrepend(vec![
            Asn(64500);
            size
        ]))],
        Work::Choices => (0..size)
            .map(|i| branch(MatchTerm::Unhandled(format!("term-{i}")), Statement::Pass))
            .collect(),
        Work::Subject | Work::Pattern => {
            update.path.as_path = AsPath::sequence(&vec![64500; size]);
            let pattern = if matches!(work, Work::Pattern) {
                format!("^64500{}$", " 64500".repeat(size - 1))
            } else {
                "^64500".to_string()
            };
            set.as_path_lists.insert(
                "match".into(),
                AsPathList::new(vec![AsPathLine::regex(1, true, &pattern)]),
            );
            vec![branch(
                MatchTerm::AsPathList(vec!["match".into()]),
                Statement::Drop,
            )]
        }
    };
    let policy = RoutePolicy {
        name: "accept".into(),
        body: PolicyBody::Rpl(statements),
        spans: Vec::new(),
    };
    let context = PolicyContext {
        set: &set,
        direction: Direction::Import,
        local_address: None,
        peer_address: Some(update.neighbor),
        default_local_pref: 100,
        match_reads: MatchReads::Input,
    };
    let start = reset_peak();
    let t = Instant::now();
    let result = evaluate(&policy, &update.key, &update.path, &context);
    let us = t.elapsed().as_micros();
    let peak = PEAK.load(Ordering::Relaxed) - start;
    let held = LIVE.load(Ordering::Relaxed) - start;
    match &result {
        PolicyResult::Permit(path) if !limited => {
            if matches!(work, Work::Prepend) {
                assert_eq!(path.as_path, AsPath::sequence(&vec![64500; size + 1]));
            } else {
                assert_eq!(path.as_path, update.path.as_path);
            }
        }
        PolicyResult::Unknown(cause) if limited => {
            assert_eq!(cause.reason, Reason::ResourceLimit);
            let detail = if matches!(work, Work::Choices) {
                "policy exploration step limit reached"
            } else {
                "policy execution limit reached"
            };
            assert!(cause.details.contains(detail));
        }
        _ => panic!("unexpected policy outcome for {work:?} size={size} limited={limited}"),
    }
    out(format!(
        "case=limits work={work:?} size={size} limited={limited} us={us} peak_delta={peak} held_delta={held}"
    ));
}

pub(super) fn run() {
    // At n five-digit ASNs, the subject is 6n-1 bytes. A literal anchored
    // match costs 2 + (12n+3)*6n units including the list and line reads.
    // Seven independent choices visit 255 nodes in a complete binary tree.
    for (work, last) in [
        (Work::Pattern, 482),
        (Work::Subject, 10922),
        (Work::Prepend, 4096),
        (Work::Statements, 65536),
        (Work::Choices, 7),
    ] {
        sample(work, 1, false);
        sample(work, last, false);
        sample(work, last + 1, true);
        sample(work, 1, false);
    }
}
