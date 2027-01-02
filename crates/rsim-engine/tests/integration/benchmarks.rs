//! Semantic checks for benchmark preflights.
use rsim_engine::{Answer, ExecOptions, Executor, Query, ReplyResult, RunBody};
use rsim_topologies::{fan_stages, tcp};

#[path = "../../benches/support/query.rs"]
mod checks;

#[path = "../../benches/support/sessions.rs"]
pub(super) mod sessions;

#[test]
fn each_alternative_has_only_its_own_session_and_restores_the_original_service() {
    for width in [1, 4] {
        let twin = sessions::model(width);
        let answer = Executor::new(&twin).run(&sessions::query(&twin)).unwrap();
        sessions::check(&answer, width);
    }
}

#[test]
#[should_panic(expected = "reply backend")]
fn exchanging_replies_between_backends_is_detected() {
    let twin = sessions::model(4);
    let mut answer = Executor::new(&twin).run(&sessions::query(&twin)).unwrap();
    let (a, b) = answer.replies.split_at_mut(1);
    std::mem::swap(&mut a[0].result, &mut b[0].result);
    sessions::check(&answer, 4);
}

#[test]
fn a_return_only_filter_keeps_each_clients_backend_and_original_tuple() {
    let twin = sessions::model_for_clients(4, "192.0.2.0/24", Some(2));
    for (client, port) in [("192.0.2.1", 40000), ("192.0.2.2", 40001)] {
        let packet = rsim_topologies::udp(client, port, "203.0.113.1", 53);
        let query = Query::path(&twin, &packet).with_ingress("front", "in");
        let answer = Executor::new(&twin).run(&query).unwrap();
        sessions::check_client(&answer, 4, client, port, Some(2));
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
    let mut answer = fan(ExecOptions::default());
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
    let summary_nodes = work.reply_summary.nodes;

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
    assert_eq!(work.reply_summary.nodes, summary_nodes);
    assert_eq!(work.reply_branches, 8);
}

#[test]
#[should_panic(expected = "duplicate reply owner")]
fn preflight_rejects_a_repeated_reply_owner() {
    let mut answer = fan(ExecOptions::default());
    answer.replies.push(answer.replies[0].clone());
    checks::preflight(&answer, true);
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
