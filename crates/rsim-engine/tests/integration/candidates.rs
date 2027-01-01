//! The summary over the candidates of a selection that is not collected.

use std::collections::BTreeSet;

use rsim_core::{Destination, DeviceId, FunctionId, Reason, ReasonCode, Verdict, VerdictKind};
use rsim_engine::Summary;
use rsim_engine::answer::{combine_candidates, combine_flood, combine_paths};

fn select() -> FunctionId {
    FunctionId::new("edge1/sdwan/select/0/hub1")
}

fn deliver(device: &str) -> Summary {
    Summary::Same(Verdict::Deliver(Destination::Device(DeviceId::new(device))))
}

fn denied(detail: &str) -> Summary {
    Summary::Same(Verdict::Drop(Reason::new(ReasonCode::Denied, detail)))
}

#[test]
fn candidates_with_one_result_give_that_result() {
    let s = [deliver("hub1"), deliver("hub1"), deliver("hub1")];
    assert_eq!(combine_candidates(&select(), &s), deliver("hub1"));
}

#[test]
fn candidates_with_one_kind_of_result_give_that_kind() {
    let s = [denied("rule 10"), denied("rule 20")];
    assert_eq!(
        combine_candidates(&select(), &s),
        Summary::SameKind(VerdictKind::Drop)
    );
}

#[test]
fn candidates_with_different_kinds_of_result_give_unknown() {
    let s = [deliver("hub1"), denied("rule 10")];
    let Summary::Same(Verdict::Unknown(r)) = combine_candidates(&select(), &s) else {
        panic!("the summary is not unknown");
    };
    assert_eq!(r.code, ReasonCode::SelectionNotCollected);
    assert_eq!(
        r.detail,
        "the candidates of edge1/sdwan/select/0/hub1 end differently"
    );
}

#[test]
fn a_candidate_that_depends_on_its_path_gives_unknown() {
    let dep = Summary::DependsOnPath(BTreeSet::from([VerdictKind::Deliver, VerdictKind::Drop]));
    let s = [deliver("hub1"), dep];
    assert_eq!(
        combine_candidates(&select(), &s).kind(),
        Some(VerdictKind::Unknown)
    );
}

#[test]
fn candidates_with_different_depends_on_path_kinds_give_unknown() {
    let a = Summary::DependsOnPath(BTreeSet::from([VerdictKind::Deliver, VerdictKind::Drop]));
    let b = Summary::DependsOnPath(BTreeSet::from([VerdictKind::Exit, VerdictKind::Unknown]));
    assert_eq!(
        combine_candidates(&select(), &[a, b]).kind(),
        Some(VerdictKind::Unknown)
    );
}

#[test]
fn the_paths_of_a_forwarding_choice_keep_their_rule() {
    let s = [deliver("hub1"), denied("rule 10")];
    assert_eq!(
        combine_paths(&s),
        Summary::DependsOnPath(BTreeSet::from([VerdictKind::Deliver, VerdictKind::Drop]))
    );
}

#[test]
fn flood_unknown_and_deliver_capable_ecmp_outrank_exit() {
    let exit = Summary::Same(Verdict::Exit(rsim_core::ExitPoint {
        device: DeviceId::new("edge1"),
        interface: rsim_core::InterfaceId::new("eth0"),
    }));
    let unk = Summary::Same(Verdict::Unknown(Reason::new(
        ReasonCode::NotCollected,
        "mac table not collected",
    )));
    assert_eq!(
        combine_flood(&[exit.clone(), unk.clone()]).kind(),
        Some(VerdictKind::Unknown)
    );

    let ecmp_del =
        Summary::DependsOnPath(BTreeSet::from([VerdictKind::Deliver, VerdictKind::Drop]));
    assert_eq!(
        combine_flood(&[exit.clone(), ecmp_del]),
        Summary::DependsOnPath(BTreeSet::from([VerdictKind::Deliver, VerdictKind::Exit]))
    );

    let ecmp_exit = Summary::DependsOnPath(BTreeSet::from([VerdictKind::Exit, VerdictKind::Drop]));
    assert_eq!(
        combine_flood(&[exit.clone(), ecmp_exit]),
        Summary::SameKind(VerdictKind::Exit)
    );

    let ecmp_del_drop =
        Summary::DependsOnPath(BTreeSet::from([VerdictKind::Deliver, VerdictKind::Drop]));
    assert_eq!(
        combine_flood(&[unk.clone(), ecmp_del_drop]),
        Summary::DependsOnPath(BTreeSet::from([VerdictKind::Deliver, VerdictKind::Unknown]))
    );

    let ecmp_del_exit =
        Summary::DependsOnPath(BTreeSet::from([VerdictKind::Deliver, VerdictKind::Exit]));
    assert_eq!(
        combine_flood(&[ecmp_del_exit.clone(), denied("rule 1")]),
        ecmp_del_exit
    );

    let ecmp_del_unk =
        Summary::DependsOnPath(BTreeSet::from([VerdictKind::Deliver, VerdictKind::Unknown]));
    assert_eq!(
        combine_flood(&[ecmp_del_unk.clone(), exit.clone()]),
        ecmp_del_unk
    );

    assert_eq!(
        combine_flood(&[deliver("hub1"), deliver("hub2")]),
        Summary::SameKind(VerdictKind::Deliver)
    );
    assert_eq!(
        combine_flood(&[deliver("hub2"), deliver("hub1")]),
        Summary::SameKind(VerdictKind::Deliver)
    );
}

#[test]
fn a_flood_with_a_delivered_copy_and_an_unknown_copy_has_the_kind_deliver() {
    let unk = Summary::Same(Verdict::Unknown(Reason::new(
        ReasonCode::NotCollected,
        "mac table not collected",
    )));
    assert_eq!(
        combine_flood(&[deliver("hub1"), unk.clone()]),
        Summary::SameKind(VerdictKind::Deliver)
    );
    assert_eq!(
        combine_flood(&[unk, deliver("hub1")]),
        Summary::SameKind(VerdictKind::Deliver)
    );
}

#[test]
fn agreement_is_idempotent_for_every_nonempty_set_of_path_outcomes() {
    let dep_unk =
        Summary::DependsOnPath(BTreeSet::from([VerdictKind::Deliver, VerdictKind::Unknown]));
    assert_eq!(
        combine_candidates(&select(), std::slice::from_ref(&dep_unk)),
        dep_unk
    );

    // Enumerate the legal terminals of each network independently. A
    // permutation or a repeated report cannot create a new terminal kind.
    let paths = |mask: u8| {
        let all = [
            VerdictKind::Deliver,
            VerdictKind::Drop,
            VerdictKind::Exit,
            VerdictKind::Unknown,
        ];
        let kinds: BTreeSet<_> = all
            .into_iter()
            .enumerate()
            .filter_map(|(i, k)| (mask & (1 << i) != 0).then_some(k))
            .collect();
        if kinds.len() == 1 {
            Summary::SameKind(*kinds.first().unwrap())
        } else {
            Summary::DependsOnPath(kinds)
        }
    };
    for left in 1..16 {
        for right in 1..16 {
            let a = paths(left);
            let b = paths(right);
            for group in [
                vec![a.clone(), b.clone()],
                vec![b.clone(), a.clone(), b.clone()],
            ] {
                let result = combine_candidates(&select(), &group);
                if left == right {
                    assert_eq!(result, a);
                } else {
                    assert!(
                        matches!(result, Summary::Same(Verdict::Unknown(r))
                        if r.code == ReasonCode::SelectionNotCollected),
                        "{left} {right}"
                    );
                }
            }
        }
    }
}
