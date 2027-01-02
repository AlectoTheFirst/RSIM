//! The commands `path` and `set`, the history and the completion of the
//! command line, and the routes of a query over HTTP on `rsim-api` with no
//! inventory on a loopback port.

#![allow(clippy::disallowed_methods)]

use std::sync::Arc;

use crate::common::*;
use rsim_api::handler::State;
use rsim_contract::json::{PathAnswerOut, PathBriefOut, StepOut};
use rsim_tui::catalog::Catalog;
use rsim_tui::client::{Api, ApiError, Http};
use rsim_tui::command::{Command, parse};
use rsim_tui::env::ClientEnv;
use rsim_tui::line::{History, Names, complete};
use serde_json::{Value, json};

#[test]
fn flag_fields_show_the_name_and_optional_bits() {
    use rsim_tui::answer::field_text;
    assert_eq!(
        field_text("tcp_flags", &json!({"known": 18})).text(),
        "SYN+ACK"
    );
    assert_eq!(
        field_text("tcp_flags", &json!({"in": [[0, 255]]})).text(),
        "Any flags"
    );
    assert_eq!(
        field_text("tcp_flags", &json!({"in": [[2, 2], [10, 10]]})).text(),
        "SYN (optional PSH)"
    );
}

fn catalog() -> Catalog {
    local().json("/v1/tables", &[]).unwrap()
}

#[test]
fn a_path_command_gives_the_body_of_the_query_with_numbers_and_texts() {
    crate::cases::check!(
        a_path_command_gives_the_body_of_the_query_with_numbers_and_texts_case,
        a_set_command_gives_each_value_as_a_text_and_the_mode_set,
    );
}

fn a_path_command_gives_the_body_of_the_query_with_numbers_and_texts_case() {
    let c = parse(
        "path --source.ip 10.1.0.10 --destination.ip 10.2.0.10 --network.transport tcp --destination.port 22 --tcp_flags syn,ack --no-reply",
        &catalog(),
        None,
    )
    .unwrap();
    let Command::Query { set, body, flags } = c else {
        panic!("{c:?}");
    };
    assert!(!set);
    assert_eq!(
        Value::Object(body),
        json!({
            "source.ip": "10.1.0.10",
            "destination.ip": "10.2.0.10",
            "network.transport": "tcp",
            "destination.port": 22,
            "tcp_flags": ["syn", "ack"],
            "reply": false
        })
    );
    assert!(flags.starts_with("--source.ip 10.1.0.10 "));
}

fn a_set_command_gives_each_value_as_a_text_and_the_mode_set() {
    let c = parse(
        "set --source.ip 172.31.10.0/24 --destination.port 53,80 --unstated all",
        &catalog(),
        None,
    )
    .unwrap();
    let Command::Query { set, body, .. } = c else {
        panic!("{c:?}");
    };
    assert!(set);
    assert_eq!(
        Value::Object(body),
        json!({"source.ip": "172.31.10.0/24", "destination.port": "53,80", "mode": "set", "unstated": "all"})
    );
}

#[test]
fn a_flag_that_a_query_does_not_have_is_refused() {
    let cat = catalog();
    assert_eq!(
        parse("path --nope 1", &cat, None).unwrap_err(),
        "--nope is not a flag of path"
    );
    assert_eq!(
        parse("set --nope defaults", &cat, None).unwrap_err(),
        "--nope is not a flag of set"
    );
    assert_eq!(
        parse("path --source.ip", &cat, None).unwrap_err(),
        "--source.ip has no value"
    );
    assert_eq!(
        parse("path 10.1.0.10", &cat, None).unwrap_err(),
        "10.1.0.10 is not a flag"
    );
}

#[test]
fn the_history_walks_back_and_forward_and_keeps_the_text_of_the_edit() {
    let mut h = History::default();
    for t in ["fib show", "fib show", " ", "devices show"] {
        h.push(t);
    }
    assert_eq!(h.items, ["fib show", "devices show"]);
    assert_eq!(h.up("dra").as_deref(), Some("devices show"));
    assert_eq!(h.up("x").as_deref(), Some("fib show"));
    assert_eq!(h.up("x").as_deref(), Some("fib show"));
    assert_eq!(h.down().as_deref(), Some("devices show"));
    assert_eq!(h.down().as_deref(), Some("dra"));
    assert_eq!(h.down(), None);
}

#[test]
fn the_completion_gives_the_tables_the_verbs_the_columns_and_the_claims() {
    let cat = catalog();
    let claims = vec!["bgp-peers-agree".to_string(), "bgp-peers-up".to_string()];
    let layers = vec!["r1:Ethernet1/1".to_string()];
    let names = Names {
        catalog: Some(&cat),
        claims: &claims,
        current: None,
        layers: &layers,
    };
    let c = complete("rib-g", 5, &names);
    assert_eq!(c.text, "rib-guard ");
    assert_eq!(c.cursor, 10);
    let c = complete("fib sum", 7, &names);
    assert_eq!(c.text, "fib summarize ");
    let c = complete("fib show --dev", 14, &names);
    assert_eq!(c.text, "fib show --device ");
    let c = complete("fib show --sort device,-pre", 27, &names);
    assert_eq!(c.text, "fib show --sort device,-prefix ");
    let c = complete("claim run bgp-peers-", 20, &names);
    assert_eq!(c.text, "claim run bgp-peers-");
    assert_eq!(c.candidates, ["bgp-peers-agree", "bgp-peers-up"]);
    let c = complete("set --destination.p", 19, &names);
    assert_eq!(c.text, "set --destination.port ");
    let c = complete("fib show --nothing", 18, &names);
    assert_eq!(c.text, "fib show --nothing");
    assert!(c.candidates.is_empty());
    let c = complete("claim d", 7, &names);
    assert_eq!(c.text, "claim diff ");
    let c = complete("claim diff bgp-peers-a", 22, &names);
    assert_eq!(c.text, "claim diff bgp-peers-agree ");
    let c = complete("claim run bgp-peers-up --dev", 28, &names);
    assert_eq!(c.text, "claim run bgp-peers-up --device ");
    let c = complete("up r", 4, &names);
    assert_eq!(c.text, "up r1:Ethernet1/1 ");
    let c = complete("topo", 4, &names);
    assert_eq!(c.text, "topology ");
    let c = complete("topology --ar", 13, &names);
    assert_eq!(c.text, "topology --around ");
    let c = complete("fib di", 6, &names);
    assert_eq!(c.text, "fib diff ");
    let c = complete("do", 2, &names);
    assert_eq!(c.text, "down ");
    let c = complete("sea", 3, &names);
    assert_eq!(c.text, "search ");
    let c = complete("search --dev", 12, &names);
    assert_eq!(c.text, "search --dev");
    assert!(c.candidates.is_empty());
}

#[test]
fn the_client_runs_a_query_and_reads_its_forms_and_a_step_over_http() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let addr = listener.local_addr().unwrap();
    rt.spawn(rsim_api::server::serve(
        listener,
        Arc::new(State::new(settings(addr))),
    ));
    let env = ClientEnv {
        url: format!("http://{addr}"),
        token: None,
        ca_file: None,
    };
    let api = Api::new(Arc::new(Http::new(&env).unwrap()));
    let base = format!("/v1/twins/{TWIN}");
    let body = json!({
        "source.ip": "10.1.0.10",
        "destination.ip": "10.2.0.10",
        "network.transport": "tcp",
        "source.port": 40000,
        "destination.port": 22
    });
    let r: Value = api.post(&format!("{base}/queries"), &body).unwrap();
    let qid = r["qid"].as_str().unwrap().to_string();
    let q = format!("{base}/queries/{qid}");
    let form = |f: &str| vec![("form".to_string(), f.to_string())];
    let steps: PathBriefOut = api.json(&q, &form("steps")).unwrap();
    assert!(!steps.answer.branches[0].steps.is_empty());
    let full: PathAnswerOut = api.json(&q, &form("full")).unwrap();
    assert_eq!(full.answer.branches.len(), steps.answer.branches.len());
    let step: StepOut = api
        .json(
            &format!("{q}/branches/0/steps/3"),
            &[("source_lines".to_string(), "true".to_string())],
        )
        .unwrap();
    assert_eq!(qid, rsim_contract::qid::of(&body.to_string()));
    assert_eq!(r["href"], q);
    assert_eq!(full.twin.id, TWIN);
    assert_eq!(steps.twin.id, TWIN);
    assert_eq!(
        steps.answer.branches[0].steps[3].function,
        "leaf1/vxlan-encap"
    );
    assert_eq!(steps.answer.branches[0].verdict.kind, "deliver");
    assert_eq!(full.answer.branches[0].verdict.kind, "deliver");
    let route: StepOut = api
        .json(
            &format!("{q}/branches/0/steps/4"),
            &[("source_lines".into(), "true".into())],
        )
        .unwrap();
    assert_eq!((route.reply_of, route.branch, route.step), (None, 0, 4));
    assert_eq!(route.trace_step.function, "leaf1/route");
    assert_eq!(
        route.trace_step.reason.detail,
        "192.0.2.2/32 in VRF default via 172.16.1.2 on eth1"
    );
    assert_eq!(
        serde_json::to_value(&route.trace_step).unwrap(),
        serde_json::to_value(&full.answer.branches[0].steps[4]).unwrap()
    );
    for (out, ranges) in [(&step, vec![(60, 62)]), (&route, vec![(10, 18), (14, 14)])] {
        assert_eq!(
            serde_json::to_value(&out.query).unwrap(),
            serde_json::to_value(&full.query).unwrap()
        );
        let spans = out.source_lines.as_ref().unwrap();
        assert_eq!(spans.len(), ranges.len());
        for (span, range) in spans.iter().zip(ranges) {
            let rsim_contract::source::StepSourceJson::Refused {
                file,
                first_line,
                last_line,
                error,
            } = span
            else {
                panic!("{span:?}")
            };
            assert_eq!(file, "leaf1.conf");
            assert_eq!((*first_line, *last_line), range);
            assert_eq!(error.code.as_str(), "no_source_text");
        }
    }
    let bad = api.post::<Value>(&format!("{base}/queries"), &json!({"source.ip": "x"}));
    assert!(
        matches!(&bad, Err(ApiError::Problem { status: 422, .. })),
        "{bad:?}"
    );

    let mut a = app(false);
    let jobs = a.start();
    run(&mut a, &api, jobs);
    assert!(!a.claims.is_empty());
    let jobs = a.command(
        "path --source.ip 10.1.0.10 --destination.ip 10.2.0.10 --network.transport tcp --source.port 40000 --destination.port 22",
    );
    run(&mut a, &api, jobs);
    assert_eq!(a.error, None);
    let answer = a.query.as_ref().unwrap().answer.as_ref().unwrap();
    assert!(answer.full);
    assert_eq!(answer.paths.len(), full.answer.branches.len());
    assert_eq!(a.query.as_ref().unwrap().qid.as_deref(), Some(qid.as_str()));
    assert_eq!((step.reply_of, step.branch, step.step), (None, 0, 3));
    assert_eq!(step.twin.id, TWIN);
    assert_eq!(step.trace_step.function, "leaf1/vxlan-encap");
    assert_eq!(
        serde_json::to_value(&step.trace_step).unwrap(),
        serde_json::to_value(&full.answer.branches[0].steps[3]).unwrap()
    );
    assert_eq!(
        serde_json::to_value(&step.query).unwrap(),
        serde_json::to_value(&full.query).unwrap()
    );
    rt.shutdown_background();
}
