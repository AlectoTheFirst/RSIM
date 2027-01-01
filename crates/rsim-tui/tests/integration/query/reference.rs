//! Pin the query resource before issuing the first GET. Only the twin
//! list is simulated for the cold interval. The query goes through the
//! REST handler, snapshot retention and scenario assembly.

use std::sync::Arc;

use ratatui::crossterm::event::KeyCode;
use rsim_cli::scenarios::{Scenarios, StoreBases};
use rsim_contract::twin::snapshot_name;
use rsim_tui::app::{self, App, Done, Job, Options};
use rsim_tui::client::{Api, ApiError, Transport};
use rsim_tui::theme::{Depth, Scheme, Theme};
use serde_json::{Value, json};

use crate::common::*;

const TRACE: &str = "path --ingress r1/Ethernet1/3 --source.ip 203.0.113.10 --destination.ip 203.0.113.74 --network.transport tcp --source.port 40000 --destination.port 22";

fn one(jobs: Vec<Job>) -> Job {
    assert_eq!(jobs.len(), 1, "{jobs:?}");
    jobs.into_iter().next().unwrap()
}

fn json_body(done: &mut Done) -> &mut Value {
    let Done::Json {
        result: Ok(body), ..
    } = done
    else {
        panic!("expected successful JSON: {done:?}")
    };
    body
}

fn new_app(twin: Option<String>) -> App {
    App::new(Options {
        theme: Theme::new(Scheme::Dark, Depth::True),
        motion: false,
        instance: "http://127.0.0.1:8787".into(),
        twin,
    })
}

fn cold(local: Arc<Local>) -> (App, Api) {
    let api = Api::new(local);
    let mut a = new_app(None);
    // Start with no held snapshot even if a background load finished.
    for job in a.start() {
        let twins = matches!(&job, Job::Json { path, .. } if path == "/v1/twins");
        let mut done = app::run(&api, job);
        if twins {
            let store = json_body(&mut done)["twins"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|t| t["id"] == "store")
                .unwrap();
            store["held"] = Value::Null;
        }
        assert!(a.done(done).is_empty());
    }
    assert_eq!(a.pinned.as_deref(), Some("store"));
    (a, api)
}

fn publish(local: &Local, dir: &std::path::Path, extra: &str) -> String {
    let second = fixture_store::write_triangle_config(dir, "r1", extra);
    local.get("/v1/twins", &[]).unwrap();
    local.wait_store();
    local.get("/v1/twins/store", &[]).unwrap();
    local.wait_store();
    snapshot_name(second)
}

#[test]
fn the_first_trace_survives_publication_between_post_and_get_then_expires() {
    // The LAN host has ARP evidence but no attached cable. Trace
    // to the router itself so it receives the request and owns a reply.
    let trace = TRACE.replace("203.0.113.74", "203.0.113.65");
    let dir = folder("trace-first-pin");
    fixture_store::write_triangle(&dir);
    let local = Arc::new(Local::with_store(&dir));
    let (mut warm, api) = started_arc(local.clone(), false);
    let initial = warm.pinned.clone().unwrap();
    command(&mut warm, &api, &trace);
    let expected = warm.query.as_ref().unwrap().answer.clone().unwrap();
    assert_eq!(expected.paths[0].devices(), ["r1", "r2"]);
    assert!(
        expected
            .replies
            .iter()
            .any(|r| r.ran && !r.paths.is_empty())
    );
    assert_eq!(expected.replies[0].paths[0].devices(), ["r2", "r1"]);
    let (mut a, api) = cold(local.clone());
    let post = one(a.command(&trace));
    assert!(matches!(&post, Job::Post {path, ..} if path == "/v1/twins/store/queries"));
    let mut response = app::run(&api, post);
    let href = json_body(&mut response)["href"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(href.starts_with(&format!("/v1/twins/{initial}/queries/")));
    let alias = href.replace(&initial, "store");
    assert_eq!(local.get(&alias, &[]).unwrap().status, 307);
    assert!(api.json::<Value>(&alias, &[]).is_err());
    let step = format!("{href}/branches/0/steps/0");
    let source = [("source_lines".into(), "true".into())];
    let earlier: Value = api.json(&step, &source).unwrap();
    let next = publish(&local, &dir, "interface loopback8\n");
    assert_ne!(initial, next);
    let steps = one(a.done(response));
    assert_eq!(a.pinned.as_ref(), Some(&initial));
    assert!(matches!(&steps, Job::Json {path, ..} if path == &href));
    let full = one(a.done(app::run(&api, steps)));
    assert!(matches!(&full, Job::Json {path, ..} if path == &href));
    assert!(a.done(app::run(&api, full)).is_empty());
    assert_eq!(a.error, None);
    assert_eq!(a.query.as_ref().unwrap().answer.as_ref(), Some(&expected));
    assert!(press(&mut a, KeyCode::Enter).is_empty());
    let details = one(press(&mut a, KeyCode::Enter));
    assert!(matches!(&details, Job::Json {path, query, ..} if path == &step && query == &source));
    let mut later = app::run(&api, details);
    assert_eq!(*json_body(&mut later), earlier);
    assert!(a.done(later).is_empty());
    assert!(
        a.query
            .as_ref()
            .unwrap()
            .step
            .as_ref()
            .unwrap()
            .entries
            .is_some()
    );
    let latest = publish(&local, &dir, "interface loopback9\n");
    assert_ne!(latest, next);
    assert!(matches!(
        api.json::<Value>(&href, &[]),
        Err(ApiError::Problem { status: 410, .. })
    ));
    let retired = one(press(&mut a, KeyCode::Enter));
    let response = app::run(&api, retired);
    assert!(matches!(
        &response,
        Done::Json {
            result: Err(ApiError::Problem { status: 410, .. }),
            ..
        }
    ));
    assert!(a.done(response).is_empty());
    assert!(a.error.as_deref().unwrap().contains("expired"));
    assert_eq!(a.pinned.as_ref(), Some(&initial));
    assert_eq!(a.query.as_ref().unwrap().answer.as_ref(), Some(&expected));
    let (mut fresh, api) = started_arc(local, false);
    command(&mut fresh, &api, &trace);
    assert_eq!(fresh.pinned.as_ref(), Some(&latest));
}

#[test]
fn a_superseded_post_cannot_set_the_first_pin_or_schedule_an_alias_get() {
    let dir = folder("trace-superseded");
    fixture_store::write_triangle(&dir);
    let local = Arc::new(Local::with_store(&dir));
    let (mut a, api) = cold(local.clone());
    let old = app::run(&api, one(a.command(TRACE)));
    let next = publish(&local, &dir, "interface loopback8\n");
    let current = one(a.command(TRACE));
    assert!(a.done(old).is_empty());
    assert_eq!(a.pinned.as_deref(), Some("store"));
    let steps = one(a.done(app::run(&api, current)));
    assert_eq!(a.pinned.as_ref(), Some(&next));
    assert!(
        matches!(&steps, Job::Json {path, ..} if path.starts_with(&format!("/v1/twins/{next}/queries/")))
    );
    run(&mut a, &api, vec![steps]);
    assert_eq!(a.error, None);
    assert!(a.query.as_ref().unwrap().answer.as_ref().unwrap().full);
}

#[test]
fn a_query_claim_uses_the_same_cold_store_pin() {
    let dir = folder("claim-first-pin");
    fixture_store::write_triangle(&dir);
    let (mut a, api) = cold(Arc::new(Local::with_store(&dir)));
    let post = one(a.command(&TRACE.replacen("path ", "claim run no-unknown ", 1)));
    let mut done = app::run(&api, post);
    let href = json_body(&mut done)["href"].as_str().unwrap().to_owned();
    let get = one(a.done(done));
    assert!(matches!(&get, Job::Json {path, ..} if path == &format!("{href}/claims/no-unknown")));
    run(&mut a, &api, vec![get]);
    assert_eq!(a.error, None);
    let out = a.claim.as_ref().unwrap().out.as_ref().unwrap();
    assert_eq!(a.pinned.as_ref(), Some(&out.twin.id));
    assert_eq!(out.scope, "query");
}

#[test]
fn an_explicit_named_pin_and_its_unnamed_equivalent_remain_distinct() {
    let dir = folder("trace-scenario-pin");
    fixture_store::write_triangle(&dir);
    let bases = StoreBases(dir.to_str().unwrap());
    let named = Scenarios::memory();
    named
        .create(
            &bases,
            "tester",
            None,
            &serde_json::from_value(json!({"name":"repair"})).unwrap(),
        )
        .unwrap();
    let layer = json!({"edits":[{"kind":"state","text":"link-down r1:Ethernet1/1"}]});
    let revision = named
        .add_layer(
            &bases,
            "tester",
            None,
            "repair",
            &serde_json::from_value(layer).unwrap(),
        )
        .unwrap()
        .out;
    let local = Arc::new(Local::with_store(&dir).with_scenarios(named));
    let api = Api::new(local.clone());
    let mut a = new_app(Some(revision.twin.id.clone()));
    let start = a.start();
    run(&mut a, &api, start);
    command(&mut a, &api, TRACE);
    assert_eq!(a.pinned.as_ref(), Some(&revision.twin.id));
    let expected = ["r1", "r3", "r2"];
    assert_eq!(
        a.query.as_ref().unwrap().answer.as_ref().unwrap().paths[0].devices(),
        expected
    );
    let (mut b, api) = cold(local);
    command(&mut b, &api, "down r1:Ethernet1/1");
    let post = one(b.command(TRACE));
    let steps = one(b.done(app::run(&api, post)));
    assert_eq!(b.pinned.as_ref(), Some(&revision.base));
    assert!(matches!(&steps, Job::Json {path, query, ..}
        if path.starts_with(&format!("/v1/twins/{}/queries/", revision.base))
        && query == &[("form".into(),"steps".into()),("down".into(),"r1:Ethernet1/1".into())]));
    run(&mut b, &api, vec![steps]);
    assert_eq!(b.error, None);
    assert!(
        b.scenario
            .as_ref()
            .unwrap()
            .starts_with(&format!("{}~~", revision.base))
    );
    assert_ne!(b.scenario.as_ref(), a.pinned.as_ref());
    assert_eq!(
        b.query.as_ref().unwrap().answer.as_ref().unwrap().paths[0].devices(),
        expected
    );
    let jobs = b.command("topology");
    assert!(!jobs.is_empty());
    assert!(jobs.iter().all(|job| matches!(job, Job::Json {path,..} if path.starts_with(&format!("/v1/twins/{}/", revision.base)))));
    run(&mut b, &api, jobs);
    assert_eq!(b.error, None);
    assert!(b.topology.as_ref().unwrap().layout.is_some());
}

#[test]
fn invalid_references_never_change_a_pin_or_dispatch_a_follow_up() {
    let (mut a, api) = started(false);
    let trace = "path --source.ip 10.1.0.10 --destination.ip 10.2.0.10 --network.transport tcp --source.port 40000 --destination.port 443";
    let mut first = app::run(&api, one(a.command(trace)));
    let valid = json_body(&mut first).clone();
    let href = valid["href"].as_str().unwrap();
    let qid = valid["qid"].as_str().unwrap();
    let mut corrupt = Vec::new();
    for field in ["kind", "href", "qid"] {
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove(field);
        corrupt.push(missing);
    }
    for path in [
        format!("https://example.invalid{href}"),
        format!("//example.invalid{href}"),
        href.replace(TWIN, "store"),
        href.replace(TWIN, "builtin.ecmp"),
        href.replace(TWIN, "snapshot-2026-11-02-080000"),
        href.replace(TWIN, "builtin.leaf-spine%2F.."),
        href.replace("queries", "claims"),
        format!("{href}/topology"),
        format!("{href}?down=r1%3Aeth0"),
        format!("{href}?form=summary"),
        format!("{href}#step"),
        href.replace(qid, "qe30"),
    ] {
        let mut invalid = valid.clone();
        invalid["href"] = json!(path);
        corrupt.push(invalid);
    }
    let mut different = valid.clone();
    different["qid"] = json!("qe30");
    different["href"] = json!(href.replace(qid, "qe30"));
    corrupt.push(different);
    for value in corrupt {
        let Job::Post { id, .. } = one(a.command(trace)) else {
            panic!("POST")
        };
        assert!(
            a.done(Done::Json {
                id,
                result: Ok(value.clone())
            })
            .is_empty(),
            "{value}"
        );
        assert_eq!(a.pinned.as_deref(), Some(TWIN));
        assert!(a.query.as_ref().unwrap().qid.is_none());
        assert!(a.error.as_deref().unwrap().contains("reference"));
    }
    command(&mut a, &api, trace);
    assert_eq!(a.query.as_ref().unwrap().qid.as_deref(), Some(qid));
}

#[test]
fn a_changed_down_parameter_or_returned_scenario_is_rejected() {
    let dir = folder("trace-reject-layer");
    fixture_store::write_triangle(&dir);
    let (mut a, api) = cold(Arc::new(Local::with_store(&dir)));
    command(&mut a, &api, "down r1:Ethernet1/1");
    let mut reply = app::run(&api, one(a.command(TRACE)));
    let reference = json_body(&mut reply);
    let href = reference["href"].as_str().unwrap();
    assert!(href.ends_with("?down=r1%3AEthernet1%2F1"));
    reference["href"] = json!(href.replace("%2F1", "%2F2"));
    assert!(a.done(reply).is_empty());
    assert_eq!(a.pinned.as_deref(), Some("store"));
    let post = one(a.command(TRACE));
    let steps = one(a.done(app::run(&api, post)));
    let mut answer = app::run(&api, steps);
    let v = json_body(&mut answer);
    v["twin"] = json!(rsim_contract::twin::TwinJson::scenario(
        rsim_contract::twin::snapshot_second(a.pinned.as_ref().unwrap()).unwrap() * 1000,
        vec!["link-down r1:Ethernet1/2".into()]
    ));
    assert!(a.done(answer).is_empty());
    assert!(a.error.as_deref().unwrap().contains("another twin"));
    assert!(a.scenario.is_none());
    assert!(a.query.as_ref().unwrap().answer.is_none());
}
