//! The claim catalog and the claim view on the fixture `leaf-spine`, and
//! the claim view on the stored claim answers of
//! `crates/rsim-cli/tests/golden/`.

use std::path::Path;
use std::sync::Arc;

use ratatui::crossterm::event::KeyCode;
use rsim_contract::claim::CLAIMS;
use rsim_tui::app::{Focus, Screen};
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
}

impl Transport for StoredClaim {
    fn get(&self, path: &str, query: &[(String, String)]) -> Result<Reply, String> {
        let segs: Vec<&str> = path.split('/').collect();
        if segs.len() == 6 && segs[4] == "claims" {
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
        let api = Api::new(Arc::new(StoredClaim {
            local: Local::new(),
            body,
        }));
        let mut a = app(false);
        let jobs = a.start();
        run(&mut a, &api, jobs);
        let claim = file["claim"].as_str().unwrap();
        command(&mut a, &api, &format!("claim run {claim}"));
        assert_eq!(a.screen, Screen::Claim, "{name}");
        let o = a.claim.as_ref().unwrap().out.as_ref().unwrap();
        assert_eq!(o.claim, claim);
        assert_eq!(
            o.evidence.len(),
            file["evidence"].as_array().unwrap().len(),
            "{name}"
        );
        frames.push((name.to_string(), draw(&mut a, 140, 30)));
    }
    check_all(&frames);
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
    for d in a.claim_defs.clone() {
        let text = if d.scopes.iter().any(|s| s == "twin") {
            format!("claim run {}", d.name)
        } else {
            format!("claim run {} {QUERY}", d.name)
        };
        command(&mut a, &api, &text);
        assert_eq!(a.screen, Screen::Claim, "{text}");
        let c = a.claim.as_ref().unwrap();
        let o = c.out.as_ref().unwrap();
        assert_eq!(o.claim, d.name, "{text}");
        assert_eq!(c.command(), text);
        let total = o.counts.confirmed + o.counts.refuted + o.counts.unknown;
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
    command(&mut a, &api, "claim run path-mtu --device leaf1");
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
    let rows = a
        .claim
        .as_ref()
        .unwrap()
        .out
        .as_ref()
        .unwrap()
        .evidence
        .len();
    press_run(&mut a, &api, KeyCode::Char(' '));
    if rows == 0 {
        assert!(a.panel.is_none());
        return;
    }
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
    run(&mut a, &api, jobs);
    assert!(
        a.error.as_deref().unwrap().contains("nope"),
        "{:?}",
        a.error
    );
}

#[test]
fn a_refresh_replaces_the_claim_and_ignores_failures_from_the_previous_model() {
    use rsim_tui::app::{Done, Job};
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
