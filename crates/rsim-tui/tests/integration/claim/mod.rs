//! The claim catalog and the claim view on the fixture `leaf-spine`, and
//! the claim view on the stored claim answers of
//! `crates/rsim-cli/tests/golden/`.

use std::path::Path;
use std::sync::Arc;

use ratatui::crossterm::event::KeyCode;
use rsim_contract::claim::CLAIMS;
use rsim_tui::app::{Focus, Job, Screen};
use rsim_tui::client::{Api, Reply, Transport};
use serde_json::Value;

use crate::common::*;

/// The stored claim answers.
const STORED: [&str; 4] = [
    "claim-bgp-peers-agree",
    "claim-bgp-peers-agree-confirmed",
    "claim-bgp-peers-up",
    "claim-bgp-peers-up-no-neighbour",
];

/// The transport of a stored claim answer: a claim resource answers with
/// the stored answer, and each other request goes to the request handler of
/// `rsim-api`.
struct StoredClaim {
    local: Local,
    body: Vec<u8>,
    target: String,
    filters: Vec<(String, String)>,
}

impl Transport for StoredClaim {
    fn get(&self, path: &str, query: &[(String, String)]) -> Result<Reply, String> {
        let segs: Vec<&str> = path.split('/').collect();
        if segs.len() == 6 && segs[4] == "claims" {
            assert_eq!(path, self.target);
            assert_eq!(query, self.filters);
            return Ok(Reply {
                status: 200,
                content_type: Some("application/json".into()),
                retry_after: None,
                body: Box::new(std::io::Cursor::new(self.body.clone())),
            });
        }
        self.local.get(path, query)
    }
}

#[test]
fn the_claim_view_shows_each_stored_claim_answer() {
    let mut frames = Vec::new();
    for name in STORED {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../rsim-cli/tests/golden")
            .join(format!("{name}.json"));
        let body = std::fs::read(p).unwrap();
        let file: Value = serde_json::from_slice(&body).unwrap();
        let snapshot = "snapshot-2026-11-22-140512";
        let (claim, devices, result, counts) = match name {
            "claim-bgp-peers-agree" => ("bgp-peers-agree", None, "refuted", [8, 5, 5]),
            "claim-bgp-peers-agree-confirmed" => (
                "bgp-peers-agree",
                Some("r6,r7,r8,r9,r10,r11"),
                "confirmed",
                [5, 0, 0],
            ),
            "claim-bgp-peers-up" => ("bgp-peers-up", None, "refuted", [9, 6, 4]),
            "claim-bgp-peers-up-no-neighbour" => ("bgp-peers-up", Some("r4"), "unknown", [0, 0, 0]),
            _ => unreachable!(),
        };
        let filters = devices
            .into_iter()
            .map(|d| ("device".to_owned(), d.to_owned()))
            .collect();
        let api = Api::new(Arc::new(StoredClaim {
            local: Local::new(),
            body,
            target: format!("/v1/twins/{snapshot}/claims/{claim}"),
            filters,
        }));
        let (mut a, _) = started(false);
        a.chosen = Some(snapshot.into());
        a.pinned = Some(snapshot.into());
        let selector = devices
            .map(|d| format!(" --device {d}"))
            .unwrap_or_default();
        let cmd = format!("claim run {claim}{selector}");
        command(&mut a, &api, &cmd);
        assert_eq!(a.screen, Screen::Claim, "{name}");
        let c = a.claim.as_ref().unwrap();
        let o = c.out.as_ref().unwrap();
        assert_eq!(c.command(), cmd);
        assert_eq!(o.claim, claim);
        assert_eq!(o.twin.id, snapshot);
        assert_eq!(o.topology, "bgp-summaries");
        assert_eq!(o.scope, if devices.is_some() { "devices" } else { "twin" });
        assert_eq!(serde_json::to_value(o.result).unwrap(), result);
        assert_eq!(
            [o.counts.confirmed, o.counts.refuted, o.counts.unknown],
            counts
        );
        assert_eq!(
            serde_json::to_value(&o.evidence).unwrap(),
            file["evidence"],
            "{name}"
        );
        assert!(
            o.evidence
                .iter()
                .all(|e| !e.subject.contains("198.51.100.30"))
        );
        if claim == "bgp-peers-agree" {
            assert!(
                o.evidence
                    .iter()
                    .all(|e| !e.subject.contains("203.0.113.200"))
            );
        }
        if devices == Some("r4") {
            assert_eq!(o.detail, "no BGP neighbour in scope");
            press_run(&mut a, &api, KeyCode::Char(' '));
            assert!(a.panel.is_none());
        }
        frames.push((name.to_string(), draw(&mut a, 140, 30)));
    }
    check_all(&frames);
}

#[test]
fn rejects_claims_from_another_snapshot_claim_or_scope() {
    let (mut a, api) = started(false);
    for field in ["twin", "claim", "scope"] {
        let jobs = a.command("claim run path-mtu");
        let [job] = jobs.as_slice() else {
            panic!("{jobs:?}")
        };
        let mut done = rsim_tui::app::run(&api, job.clone());
        let rsim_tui::app::Done::Json {
            result: Ok(value), ..
        } = &mut done
        else {
            panic!("{done:?}")
        };
        value[field] = match field {
            "twin" => serde_json::json!({"id":"builtin.ecmp","base":"builtin.ecmp","layers":[]}),
            "claim" => serde_json::json!("bgp-peers-up"),
            _ => serde_json::json!("devices"),
        };
        assert!(a.done(done).is_empty());
        assert!(
            a.error
                .as_deref()
                .is_some_and(|e| e.contains("another twin or resource")),
            "{field}"
        );
        assert!(a.claim.as_ref().unwrap().out.is_none());
        assert!(!a.claim_results.contains_key("path-mtu"));
    }
}

/// The flags of the stored query `leaf-spine`.
const QUERY: &str = "--source.ip 10.1.0.10 --destination.ip 10.2.0.10 --network.transport tcp --source.port 40000 --destination.port 22";

#[test]
fn claim_list_shows_the_claim_catalog() {
    let (mut a, _) = after(false, "claim list");
    assert_eq!(a.screen, Screen::Claims);
    let names: Vec<&str> = a.claim_defs.iter().map(|d| d.name.as_str()).collect();
    let catalog: Vec<&str> = CLAIMS.iter().map(|c| c.name).collect();
    assert_eq!(names, catalog);
    assert_eq!(a.claims, catalog);
    check("claim-list", &draw(&mut a, 120, 16));
}

#[test]
fn each_claim_of_the_catalog_runs() {
    let (mut a, api) = started(false);
    use rsim_contract::claim::ClaimResult::{Confirmed, Refuted, Unknown};
    let mut links = Vec::new();
    for leaf in 1..=4 {
        for spine in 1..=2 {
            links.push(format!(
                "leaf{leaf}/out/eth{spine} to spine{spine}/in/eth{leaf}"
            ));
            links.push(format!(
                "spine{spine}/out/eth{leaf} to leaf{leaf}/in/eth{spine}"
            ));
        }
    }
    links.sort();
    let subjects = links.iter().map(String::as_str).collect::<Vec<_>>();
    let cases = [
        ("link-speed-duplex", "twin", Unknown, subjects.as_slice()),
        ("path-mtu", "twin", Unknown, subjects.as_slice()),
        (
            "no-unknown",
            "query",
            Confirmed,
            &[
                "branch 0",
                "branch 1",
                "reply of branch 0 branch 0",
                "reply of branch 0 branch 1",
                "reply of branch 1 branch 0",
                "reply of branch 1 branch 1",
            ],
        ),
        ("reachable", "query", Confirmed, &["summary part 0"]),
        ("isolated", "query", Refuted, &["summary part 0"]),
        (
            "stateful-symmetry",
            "query",
            Confirmed,
            &["branch 0", "branch 1"],
        ),
        ("bgp-peers-up", "twin", Unknown, &[]),
        ("bgp-peers-agree", "twin", Unknown, &[]),
        ("rib-fib-agree", "twin", Unknown, &[]),
    ];
    assert_eq!(
        a.claim_defs
            .iter()
            .map(|d| d.name.as_str())
            .collect::<Vec<_>>(),
        cases.map(|c| c.0)
    );
    for (name, scope, result, expected) in cases {
        let text = if scope == "twin" {
            format!("claim run {name}")
        } else {
            format!("claim run {name} {QUERY}")
        };
        command(&mut a, &api, &text);
        assert_eq!(a.screen, Screen::Claim, "{text}");
        let c = a.claim.as_ref().unwrap();
        let o = c.out.as_ref().unwrap();
        assert_eq!(o.claim, name, "{text}");
        assert_eq!(c.command(), text);
        let total = o.counts.confirmed + o.counts.refuted + o.counts.unknown;
        assert_eq!(o.scope, scope, "{name}");
        assert_eq!(o.result, result, "{name}");
        assert_eq!(
            o.evidence
                .iter()
                .map(|e| e.subject.as_str())
                .collect::<Vec<_>>(),
            expected,
            "{name}"
        );
        assert!(o.evidence.iter().all(|e| e.result == result), "{name}");
        assert_eq!(total, o.evidence.len(), "{text}");
    }
}

#[test]
fn a_claim_runs_on_the_twin_on_devices_and_on_a_query() {
    let (mut a, api) = started(false);
    command(&mut a, &api, "claim run path-mtu");
    assert_eq!(
        a.claim.as_ref().unwrap().out.as_ref().unwrap().scope,
        "twin"
    );
    let mut frames = vec![("claim-path-mtu".to_string(), draw(&mut a, 140, 30))];
    let jobs = a.command("claim run path-mtu --device leaf1");
    let [Job::Json { path, query, .. }] = jobs.as_slice() else {
        panic!("{jobs:?}")
    };
    assert_eq!(path, "/v1/twins/builtin.leaf-spine/claims/path-mtu");
    assert_eq!(query, &[("device".into(), "leaf1".into())]);
    run(&mut a, &api, jobs);
    assert_eq!(a.error, None);
    let evidence = &a.claim.as_ref().unwrap().out.as_ref().unwrap().evidence;
    assert_eq!(
        evidence
            .iter()
            .map(|e| e.subject.as_str())
            .collect::<Vec<_>>(),
        [
            "leaf1/out/eth1 to spine1/in/eth1",
            "leaf1/out/eth2 to spine2/in/eth1"
        ]
    );
    assert_eq!(
        a.claim.as_ref().unwrap().out.as_ref().unwrap().scope,
        "devices"
    );
    command(&mut a, &api, &format!("claim run no-unknown {QUERY}"));
    let c = a.claim.as_ref().unwrap();
    assert!(c.qid.is_some());
    assert_eq!(c.out.as_ref().unwrap().scope, "query");
    frames.push(("claim-no-unknown".to_string(), draw(&mut a, 140, 20)));
    press_run(&mut a, &api, KeyCode::Esc);
    assert_eq!(a.screen, Screen::Tables);
    check_all(&frames);
}

#[test]
fn a_claim_in_the_query_view_runs_on_the_query_of_the_view() {
    let (mut a, api) = started(false);
    command(&mut a, &api, &format!("path {QUERY}"));
    let qid = a.query.as_ref().unwrap().qid.clone();
    assert!(qid.is_some());
    command(&mut a, &api, "claim run no-unknown");
    let c = a.claim.as_ref().unwrap();
    assert_eq!(c.qid, qid);
    assert_eq!(c.command(), format!("claim run no-unknown {QUERY}"));
    assert_eq!(c.out.as_ref().unwrap().scope, "query");
    press_run(&mut a, &api, KeyCode::Esc);
    assert_eq!(a.screen, Screen::Query);
}

#[test]
fn enter_in_the_claim_catalog_runs_a_claim_of_the_twin_and_edits_a_claim_of_a_query() {
    let (mut a, api) = after(false, "claim list");
    let mtu = a
        .claim_defs
        .iter()
        .position(|d| d.name == "path-mtu")
        .unwrap();
    a.claims_selected = mtu;
    press_run(&mut a, &api, KeyCode::Enter);
    assert_eq!(a.error, None);
    assert_eq!(a.screen, Screen::Claim);
    assert_eq!(a.claim.as_ref().unwrap().claim, "path-mtu");
    press_run(&mut a, &api, KeyCode::Esc);
    assert_eq!(a.screen, Screen::Claims);
    let none = a
        .claim_defs
        .iter()
        .position(|d| d.name == "no-unknown")
        .unwrap();
    a.claims_selected = none;
    press_run(&mut a, &api, KeyCode::Enter);
    assert_eq!(a.focus, Focus::Line);
    assert_eq!(a.line.as_ref().unwrap().1.text, "claim run no-unknown ");
}

#[test]
fn space_opens_the_panel_of_an_evidence_row() {
    let (mut a, api) = started(false);
    command(&mut a, &api, "claim run path-mtu");
    let evidence = &a.claim.as_ref().unwrap().out.as_ref().unwrap().evidence;
    assert_eq!(evidence.len(), 16);
    assert_eq!(evidence[0].subject, "leaf1/out/eth1 to spine1/in/eth1");
    press_run(&mut a, &api, KeyCode::Char(' '));
    assert_eq!(a.focus, Focus::Panel);
    let subject = a.claim.as_ref().unwrap().out.as_ref().unwrap().evidence[0]
        .subject
        .clone();
    assert_eq!(a.panel.as_ref().unwrap().title, subject);
    check("claim-panel", &draw(&mut a, 140, 30));
    press_run(&mut a, &api, KeyCode::Esc);
    assert!(a.panel.is_none());
    assert_eq!(a.screen, Screen::Claim);
}

#[test]
fn a_claim_that_the_catalog_does_not_have_gives_an_error() {
    let (mut a, api) = started(false);
    let jobs = a.command("claim run nope");
    let [job] = jobs.as_slice() else {
        panic!("{jobs:?}")
    };
    let done = rsim_tui::app::run(&api, job.clone());
    assert!(
        matches!(&done,rsim_tui::app::Done::Json { result: Err(rsim_tui::client::ApiError::Problem {
        status:422,code,detail,..
    }),..} if code=="invalid_query" && detail.contains("nope") && detail.contains("not a claim")),
        "{done:?}"
    );
    assert!(a.done(done).is_empty());
    assert!(
        a.error
            .as_deref()
            .is_some_and(|s| s.contains("not a claim"))
    );
    assert!(a.claim.as_ref().unwrap().out.is_none());
    assert!(!a.claim_results.contains_key("nope"));
    command(&mut a, &api, "claim run path-mtu");
    assert_eq!(
        a.claim.as_ref().unwrap().out.as_ref().unwrap().claim,
        "path-mtu"
    );
    assert!(a.claim_results.contains_key("path-mtu"));
}

#[test]
fn a_refresh_replaces_the_claim_and_ignores_failures_from_the_previous_model() {
    use rsim_tui::app::Done;
    let (mut a, api) = after(false, "claim run path-mtu");
    let jobs = a.command("claim run path-mtu");
    let [Job::Json { id, .. }] = jobs.as_slice() else {
        panic!("expected claim")
    };
    assert!(a.claim.as_ref().unwrap().out.is_none());
    a.newer = Some("builtin.ecmp".to_string());
    press_run(&mut a, &api, KeyCode::Char('L'));
    assert_eq!(a.pinned.as_deref(), Some("builtin.ecmp"));
    let current = a.claim.as_ref().unwrap().out.as_ref().unwrap().result;
    a.done(Done::Json {
        id: *id,
        result: Err(rsim_tui::client::ApiError::Failed("late".into())),
    });
    assert_eq!(a.error, None);
    assert_eq!(
        a.claim.as_ref().unwrap().out.as_ref().unwrap().result,
        current
    );
    assert_eq!(a.claim_results["path-mtu"], current);
}

#[test]
fn the_claim_view_keeps_return_validation_separate_from_request_counts() {
    use rsim_contract::claim::{ClaimResult, Evidence};
    let (mut a, api) = started(false);
    command(&mut a, &api, &format!("claim run reachable {QUERY}"));
    let out = a.claim.as_mut().unwrap().out.as_mut().unwrap();
    let count = out.evidence.len();
    assert_eq!(out.result, ClaimResult::Confirmed);
    out.validation.push(Evidence {
        subject: "reply 0".into(),
        result: ClaimResult::Refuted,
        reason: "acl_conflict".into(),
        expected: Some(serde_json::json!({"configured":"permit"})),
        observed: Some(serde_json::json!({"observed":"deny"})),
        detail: "Configured permit. Observed deny.".into(),
        provenance: vec!["r1/config:10-10".into(), "r1/acls:5-5".into()],
    });
    let text = frame_text(&draw(&mut a, 180, 30));
    assert!(text.contains("validation reply 0"), "{text}");
    assert!(text.contains("acl_conflict"), "{text}");
    press_run(&mut a, &api, KeyCode::End);
    let view = a.claim.as_ref().unwrap();
    assert_eq!(view.row, count);
    assert_eq!(view.out.as_ref().unwrap().counts.refuted, 0);
    press_run(&mut a, &api, KeyCode::Enter);
    let panel = frame_text(&draw(&mut a, 180, 30));
    assert!(panel.contains("r1/config:10-10"), "{panel}");
    assert!(panel.contains("r1/acls:5-5"), "{panel}");
}
