//! Semantic checks for benchmark preflights.
use rsim_engine::{Answer, ExecOptions, Executor, Query, ReplyResult, RunBody};
use rsim_topologies::{fan_stages, tcp};

#[path = "../../benches/support/query.rs"]
mod checks;

#[path = "../../benches/support/sessions.rs"]
mod sessions;

#[test]
fn each_alternative_has_only_its_own_session_and_restores_the_original_service() {
    for width in [1, 4] {
        let twin = sessions::model(width);
        let answer = Executor::new(&twin).run(&sessions::query(&twin)).unwrap();
        sessions::check(&answer, width);
    }
}

fn fan(options: ExecOptions) -> Answer {
    let twin = fan_stages(3, 2).build().unwrap();
    let q =
        Query::path(&twin, &tcp("192.0.2.1", 40000, "198.51.100.1", 80)).with_ingress("r1", "eth0");
    Executor::with_options(&twin, options).run(&q).unwrap()
}

#[test]
fn shared_paths_keep_each_association_and_count_storage_once() {
    let answer = fan(ExecOptions::default());
    let work = checks::preflight(&answer, true);
    assert_eq!(work.associations, 8);
    assert_eq!(answer.replies.len(), 1);
    assert_eq!(work.unique_replies, 1);
    assert_eq!(work.reply_branches, 8);
    assert_eq!(work.summary.count, 1);
    assert_eq!(work.reply_summary.count, 1);
    assert_eq!(work.forward.count, 1);
    assert_eq!(work.reply.count, 1);
    let reply = answer.reply_of(0).unwrap();
    assert_eq!(work.reply.nodes, reply.runs[0].input.arena().local_nodes());
    assert_eq!(work.reply_summary.nodes, reply.input.arena().local_nodes());
}

#[test]
fn distinct_edges_with_the_same_reply_share_their_storage() {
    let mut answer = fan(ExecOptions::default());
    let nodes = answer.reply_of(0).unwrap().runs[0]
        .input
        .arena()
        .local_nodes();
    let mut second = answer.replies[0].clone();
    let RunBody::Walked(walk) = &mut answer.runs[second.run].body else {
        panic!()
    };
    let edges = &mut walk[second.end.0].edges;
    edges.push(edges[second.end.1].clone());
    second.end.1 = edges.len() - 1;
    answer.replies.push(second);
    let work = checks::preflight(&answer, true);
    assert_eq!(work.associations, 16);
    assert_eq!(work.unique_replies, 1);
    assert_eq!(work.reply.nodes, nodes);
    assert_eq!(work.reply_summary.count, 1);
}

#[test]
#[should_panic(expected = "expected replies")]
fn preflight_rejects_an_empty_reply_list() {
    let mut answer = fan(ExecOptions::default());
    answer.replies.clear();
    checks::preflight(&answer, true);
}

#[test]
#[should_panic(expected = "unexpected limit or fault StepBudget")]
fn preflight_rejects_a_step_limit() {
    let answer = fan(ExecOptions {
        max_steps: 1,
        ..Default::default()
    });
    checks::preflight(&answer, true);
}

#[test]
#[should_panic(expected = "unexpected limit or fault SetBudget")]
fn preflight_rejects_a_run_limit() {
    let answer = fan(ExecOptions {
        max_runs: 0,
        ..Default::default()
    });
    checks::preflight(&answer, true);
}

#[test]
#[should_panic(expected = "reply run limit")]
fn preflight_rejects_a_refused_reply() {
    let mut answer = fan(ExecOptions::default());
    answer.replies[0].result = ReplyResult::NotRun("reply run limit 1 reached".into());
    checks::preflight(&answer, true);
}
