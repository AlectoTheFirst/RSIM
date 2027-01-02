//! The difference of a query answer and of claim evidence between 2 twins,
//! on the stored answer of `leaf-spine` and on hand-built evidence rows.

use rsim_cli::diff;
use rsim_contract::claim::{ClaimResult, Evidence};
use rsim_contract::json::{AnswerJson, PathAnswerOut};
use rsim_contract::table::{DiffCounts, RowChange};

/// The answer of `leaf-spine.json`: 2 branches, 1 for each next hop of
/// leaf1, each with a reply.
fn stored() -> AnswerJson {
    let text = include_str!("../golden/leaf-spine.json");
    serde_json::from_str::<PathAnswerOut>(text).unwrap().answer
}

fn an_answer_has_no_difference_from_itself_or_from_other_spans() {
    let a = stored();
    let d = diff::answer(&a, &a);
    assert!(d.branches.is_empty() && d.added_parts.is_empty() && d.removed_parts.is_empty());
    let mut b = a.clone();
    for s in &mut b.branches[0].steps {
        s.provenance.clear();
    }
    assert!(diff::answer(&a, &b).branches.is_empty());
}

#[test]
fn a_changed_step_gives_the_first_different_step_of_its_branch() {
    crate::cases::check!(
        a_changed_step_gives_the_first_different_step_of_its_branch_case,
        an_answer_has_no_difference_from_itself_or_from_other_spans,
        a_branch_of_a_next_hop_that_is_gone_is_removed,
    );
}

fn a_changed_step_gives_the_first_different_step_of_its_branch_case() {
    let before = stored();
    let mut after = before.clone();
    after.branches[1].steps[4].reason.detail = "other".into();
    after.branches[1].steps[7].reason.detail = "other".into();
    let d = diff::answer(&before, &after);
    assert_eq!(
        d.counts,
        DiffCounts {
            added: 0,
            removed: 0,
            changed: 1
        }
    );
    let c = &d.branches[0];
    assert_eq!((c.change, c.first_step), (RowChange::Changed, Some(4)));
    assert_eq!(c.branch.index, 1);
    assert_eq!(c.branch.step.as_ref().unwrap().reason.detail, "other");
    assert_ne!(
        c.before
            .as_ref()
            .unwrap()
            .step
            .as_ref()
            .unwrap()
            .reason
            .detail,
        "other"
    );
    assert!(c.reply.is_none());
}

fn a_branch_of_a_next_hop_that_is_gone_is_removed() {
    let before = stored();
    let mut after = before.clone();
    after.branches.remove(0);
    after.branches[0].index = 0;
    after.replies.retain(|r| r.forward_branch == 1);
    after.replies[0].forward_branch = 0;
    let d = diff::answer(&before, &after);
    assert_eq!(
        d.counts,
        DiffCounts {
            added: 0,
            removed: 1,
            changed: 0
        }
    );
    assert_eq!(d.branches[0].change, RowChange::Removed);
    assert_eq!(d.branches[0].branch.index, 0);
    let d = diff::answer(&after, &before);
    assert_eq!(d.branches[0].change, RowChange::Added);
}

#[test]
fn a_changed_reply_changes_its_forward_branch() {
    let before = stored();
    let mut after = before.clone();
    let reply = after.replies[1].answer.as_mut().unwrap();
    reply.branches[0].steps[2].reason.detail = "other".into();
    let d = diff::answer(&before, &after);
    assert_eq!(d.counts.changed, 1);
    let c = &d.branches[0];
    assert_eq!((c.branch.index, c.first_step), (1, None));
    let r = c.reply.as_ref().unwrap();
    assert!(r.ran && r.before_ran);
    let inner = r.diff.as_ref().unwrap();
    assert_eq!(inner.counts.changed, 1);
    assert_eq!(inner.branches[0].first_step, Some(2));
}

#[test]
fn a_changed_reason_for_skipping_a_reply_is_preserved_in_both_directions() {
    let skipped = |reason: &str| {
        let mut a = stored();
        let r = &mut a.replies[1];
        r.answer = None;
        r.ran = false;
        r.not_run_reason = Some(reason.into());
        a
    };
    let missing = "no reply ingress";
    let budget = "reply over the node budget 1";
    let before = skipped(missing);
    assert!(diff::answer(&before, &skipped(missing)).branches.is_empty());
    for (after, cause) in [(skipped(budget), Some(budget)), (stored(), None)] {
        for (from, to, previous, current) in [
            (&before, &after, Some(missing), cause),
            (&after, &before, cause, Some(missing)),
        ] {
            let d = diff::answer(from, to);
            assert_eq!(d.counts.changed, 1);
            assert_eq!(d.branches[0].branch.index, 1);
            assert_eq!(d.branches[0].first_step, None);
            let reply = d.branches[0].reply.as_ref().unwrap();
            assert_eq!(reply.before_ran, previous.is_none());
            assert_eq!(reply.ran, current.is_none());
            assert_eq!(reply.before_not_run_reason.as_deref(), previous);
            assert_eq!(reply.not_run_reason.as_deref(), current);
            assert!(reply.diff.is_none());
        }
    }
}

#[test]
fn ingress_changes_stay_on_the_affected_leg_and_old_diffs_round_trip() {
    let a = stored();
    let mut b = a.clone();
    b.ingress.clear();
    let forward = diff::answer(&a, &b);
    assert!(forward.ingress_changed && forward.branches.is_empty());
    let mut b = a.clone();
    b.replies[1].answer.as_mut().unwrap().ingress[0].resolved_by = Some("other".into());
    let d = diff::answer(&a, &b);
    assert!(!d.ingress_changed);
    assert_eq!(d.counts.changed, 1);
    assert_eq!(d.branches[0].branch.index, 1);
    let r = d.branches[0].reply.as_ref().unwrap().diff.as_ref().unwrap();
    assert!(r.ingress_changed && r.branches.is_empty());
    assert!(r.added_parts.is_empty() && r.removed_parts.is_empty());

    let mut wire = serde_json::to_value(&d).unwrap();
    let reply = &mut wire["branches"][0]["reply"];
    assert!(reply.get("before_not_run_reason").is_none());
    assert!(reply.get("not_run_reason").is_none());
    assert_eq!(
        reply["diff"]
            .as_object_mut()
            .unwrap()
            .remove("ingress_changed"),
        Some(true.into())
    );
    let old: rsim_contract::diff::AnswerDiff = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(wire, serde_json::to_value(old).unwrap());
}

fn row(subject: &str, result: ClaimResult, span: &str) -> Evidence {
    Evidence {
        subject: subject.into(),
        result,
        expected: None,
        observed: None,
        reason: "x".into(),
        detail: String::new(),
        provenance: vec![span.into()],
    }
}

#[test]
fn evidence_rows_pair_by_subject_and_ignore_spans() {
    use ClaimResult::*;
    let before = [
        row("a", Confirmed, "s1"),
        row("b", Confirmed, "s1"),
        row("c", Confirmed, "s1"),
    ];
    let after = [
        row("d", Unknown, "s2"),
        row("b", Refuted, "s2"),
        row("a", Confirmed, "s2"),
    ];
    let d = diff::evidence(&before, &after);
    let got: Vec<(&str, RowChange)> = d
        .iter()
        .map(|c| (c.row.subject.as_str(), c.change))
        .collect();
    assert_eq!(
        got,
        [
            ("b", RowChange::Changed),
            ("c", RowChange::Removed),
            ("d", RowChange::Added)
        ]
    );
    assert_eq!(d[0].before.as_ref().unwrap().result, Confirmed);
    assert_eq!(d[0].row.result, Refuted);
}

#[test]
fn forward_and_shared_reply_cuts_survive_full_and_brief_comparison() {
    use rsim_contract::{
        args::Form,
        json::{AnswerBriefJson, BranchesCutJson},
    };
    let mut before = stored();
    let brief = |a: &rsim_contract::json::AnswerJson| AnswerBriefJson::from_answer(a, Form::Steps);
    let mut after = before.clone();
    let reply = after.replies[1].answer.as_mut().unwrap();
    reply.branches_cut = Some(BranchesCutJson {
        listed: 0,
        total: reply.branches.len(),
    });
    reply.branches.clear();
    before = after.clone();
    assert_eq!(
        diff::answer(&before, &after).incomplete,
        ["before replies", "after replies"]
    );
    assert_eq!(
        rsim_cli::blast::path_diff(&brief(&before), &brief(&after)).incomplete,
        ["before replies", "after replies"]
    );
    after.branches_cut = Some(BranchesCutJson {
        listed: after.branches.len(),
        total: 1025,
    });
    after.branches[0].steps[0].reason.detail = "changed".into();
    let full = diff::answer(&before, &after);
    let lines = rsim_cli::blast::path_diff(&brief(&before), &brief(&after));
    assert_eq!(
        full.incomplete,
        ["before replies", "after paths", "after replies"]
    );
    assert_eq!(full.incomplete, lines.incomplete);
    assert_eq!(full.counts.changed, 1);
    assert_eq!(lines.counts.changed, 1);
}
