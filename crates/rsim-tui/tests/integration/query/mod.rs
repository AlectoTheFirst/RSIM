//! The frames of the query view on the stored answers of
//! `crates/rsim-cli/tests/golden/`.

mod reference;

use std::collections::VecDeque;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyModifiers, MouseEvent, MouseEventKind};
use rsim_contract::args::Form;
use rsim_contract::json::{PathAnswerOut, PathBriefOut, SetAnswerOut, SetBriefOut, StepOut};
use rsim_contract::source::{SourceLineJson, SourceTextJson, StepSourceJson};
use rsim_tui::answer::{Answer, Hop, Path as AnswerPath, step_entries};
use rsim_tui::app::{self, App, Job, Options, Screen};
use rsim_tui::client::{Api, Reply, Transport};
use rsim_tui::command::{PATH_FIELDS, SET_FIELDS};
use rsim_tui::ladder::{Rung, ladder};
use rsim_tui::query::{HopRow, QueryView, Region};
use rsim_tui::theme::{Depth, Scheme, Theme};
use serde_json::{Value, json};

use crate::common::*;

/// The stored path and set answers.
const ANSWERS: [&str; 17] = [
    "chain",
    "ecmp",
    "edge-dnat",
    "equinix-fabric",
    "equinix-fabric-no-circuit",
    "equinix-fabric-qinq",
    "equinix-fabric-service-profile",
    "hairpin",
    "leaf-spine",
    "leaf-spine-acl",
    "leaf-spine-no-route",
    "leaf-spine.steps",
    "leaf-spine.summary",
    "mini-enterprise",
    "routing-loop",
    "set-mini-enterprise",
    "set-mini-enterprise.summary",
];

/// A stored answer of `crates/rsim-cli/tests/golden/`.
fn stored(name: &str) -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../rsim-cli/tests/golden")
        .join(format!("{name}.json"));
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

/// The body of a stored answer in a form: the brief form of a full answer,
/// or the file itself.
fn body(file: &Value, form: &str) -> Vec<u8> {
    let brief = match form {
        "steps" => Form::Steps,
        "full" => return serde_json::to_vec(file).unwrap(),
        _ => Form::Summary,
    };
    match file["kind"].as_str() {
        Some("path_answer") => {
            let full: PathAnswerOut = serde_json::from_value(file.clone()).unwrap();
            serde_json::to_vec(&PathBriefOut::from_full(&full, brief)).unwrap()
        }
        Some("set_answer") => {
            let full: SetAnswerOut = serde_json::from_value(file.clone()).unwrap();
            serde_json::to_vec(&SetBriefOut::from_full(&full, brief)).unwrap()
        }
        _ => serde_json::to_vec(file).unwrap(),
    }
}

/// The transport of a stored answer: a query resource answers with the
/// stored answer in the form of the parameter `form`, and each other
/// request goes to the request handler of `rsim-api`.
struct Golden {
    local: Local,
    file: Value,
}

impl Transport for Golden {
    fn get(&self, path: &str, query: &[(String, String)]) -> Result<Reply, String> {
        let segs: Vec<&str> = path.split('/').collect();
        if segs.len() == 6 && segs[4] == "queries" {
            let form = query
                .iter()
                .find(|(k, _)| k == "form")
                .map_or("summary", |(_, v)| v.as_str());
            return Ok(Reply {
                status: 200,
                content_type: Some("application/json".into()),
                retry_after: None,
                body: Box::new(std::io::Cursor::new(body(&self.file, form))),
            });
        }
        self.local.get(path, query)
    }

    fn post(&self, path: &str, query: &[(String, String)], body: &[u8]) -> Result<Reply, String> {
        self.local.post(path, query, body)
    }
}

/// The command of the query of a stored answer.
fn command(file: &Value) -> String {
    let set = file["kind"].as_str().unwrap().starts_with("set");
    let q = &file["query"];
    let fields: &[&str] = if set {
        &SET_FIELDS[..]
    } else {
        &PATH_FIELDS[..]
    };
    let mut words = vec![if set { "set" } else { "path" }.to_string()];
    for f in fields {
        let v = &q[*f];
        if v.is_null() || (*f == "network.iana_number" && q["network.transport"].is_string()) {
            continue;
        }
        let text = match v {
            Value::String(s) => s.clone(),
            Value::Array(a) => a
                .iter()
                .map(|x| x.as_str().map_or_else(|| x.to_string(), str::to_string))
                .collect::<Vec<_>>()
                .join(","),
            x => x.to_string(),
        };
        words.push(format!("--{f}"));
        words.push(text);
    }
    if q["reply"] == json!(false) {
        words.push("--no-reply".into());
    }
    words.join(" ")
}

/// True for the request of the full form of a query.
fn is_full(j: &Job) -> bool {
    matches!(j, Job::Json { query, .. } if query.iter().any(|(k, v)| k == "form" && v == "full"))
}

/// Runs the jobs and the jobs of their answers, in order. With `brief`, the
/// request of the full form gets no answer.
fn run_brief(a: &mut App, api: &Api, jobs: Vec<Job>, brief: bool) {
    let mut queue: VecDeque<Job> = jobs.into();
    while let Some(j) = queue.pop_front() {
        if brief && is_full(&j) {
            continue;
        }
        let more = a.done(app::run(api, j));
        queue.extend(more);
    }
}

/// The app with the query of a stored file on its twin, with the answers
/// from the file.
fn opened_file(file: Value, motion: bool) -> (App, Api) {
    let brief = file["kind"].as_str().unwrap().ends_with("_brief");
    let twin = file["twin"]["id"].as_str().unwrap().to_string();
    let text = command(&file);
    let api = Api::new(Arc::new(Golden {
        local: Local::new(),
        file,
    }));
    let mut a = App::new(Options {
        theme: Theme::new(Scheme::Dark, Depth::True),
        motion,
        instance: "http://127.0.0.1:8787".into(),
        twin: Some(twin),
    });
    let jobs = a.start();
    run(&mut a, &api, jobs);
    let jobs = a.command(&text);
    run_brief(&mut a, &api, jobs, brief);
    assert_eq!(a.error, None, "{text}");
    assert_eq!(a.screen, Screen::Query);
    (a, api)
}

/// The app with the query of a stored answer.
fn opened(name: &str, motion: bool) -> (App, Api) {
    opened_file(stored(name), motion)
}

fn key(a: &mut App, api: &Api, code: KeyCode) {
    press_run(a, api, code);
}

#[test]
fn each_stored_answer_shows_its_paths_and_the_hops_of_the_first_path() {
    let mut frames: Vec<(String, Buffer)> = Vec::new();
    for name in ANSWERS {
        let file = stored(name);
        let (mut a, _) = opened(name, false);
        let q = a.query.as_ref().unwrap();
        let answer = q.answer.as_ref().unwrap();
        let branches = file["answer"]["branches"].as_array().unwrap().len();
        assert_eq!(answer.paths.len(), branches, "{name}");
        assert_eq!(answer.full, !name.contains('.'), "{name}");
        let steps = file["answer"]["branches"][0]["steps"].as_array().unwrap();
        let forward = q
            .hop_rows()
            .iter()
            .filter(|r| matches!(r, HopRow::Forward(_)))
            .count();
        assert_eq!(forward, steps.len(), "{name}");
        frames.push((format!("query-{name}"), draw(&mut a, 140, 40)));
    }
    check_all(&frames);
}

#[test]
fn the_path_list_has_a_row_for_each_path_of_a_reply() {
    let (mut a, api) = opened("leaf-spine", false);
    let numbers: Vec<String> = a
        .query
        .as_ref()
        .unwrap()
        .path_rows()
        .into_iter()
        .map(rsim_tui::answer::Answer::number)
        .collect();
    assert_eq!(numbers, ["1", "1.1", "1.2", "2", "2.1", "2.2"]);
    key(&mut a, &api, KeyCode::Down);
    key(&mut a, &api, KeyCode::Down);
    let q = a.query.as_ref().unwrap();
    assert!(q.hop_rows().contains(&HopRow::Head("Reply 1.2".into())));
    check("query-leaf-spine-reply", &draw(&mut a, 140, 40));
}

#[test]
fn the_step_panel_shows_the_step_the_rewrite_the_packet_set_and_the_source_lines() {
    let (mut a, api) = opened("leaf-spine", false);
    key(&mut a, &api, KeyCode::Enter);
    assert_eq!(a.query.as_ref().unwrap().region, Region::Hops);
    for _ in 0..3 {
        key(&mut a, &api, KeyCode::Down);
    }
    key(&mut a, &api, KeyCode::Enter);
    assert_eq!(a.error, None);
    let q = a.query.as_ref().unwrap();
    let p = q.step.as_ref().unwrap();
    assert_eq!(p.title, "leaf1/vxlan-encap");
    let entries = p.entries.as_ref().unwrap();
    let heads: Vec<&str> = entries
        .iter()
        .filter_map(|e| match e {
            rsim_tui::answer::Entry::Head(h) => Some(h.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(heads, ["Rewrite", "Packet set", "Source lines"]);
    let mut frames = vec![("query-step".to_string(), draw(&mut a, 160, 45))];

    // The source lines of a hand-built step resource.
    let file = stored("leaf-spine");
    let mut o = StepOut {
        rsim_json: 2,
        kind: "step".into(),
        topology: "leaf-spine".into(),
        twin: serde_json::from_value(file["twin"].clone()).unwrap(),
        query: serde_json::from_value(file["query"].clone()).unwrap(),
        reply_of: None,
        branch: 0,
        step: 3,
        trace_step: serde_json::from_value(file["answer"]["branches"][0]["steps"][3].clone())
            .unwrap(),
        source_lines: None,
    };
    o.source_lines = Some(vec![StepSourceJson::Lines(SourceTextJson {
        file: "leaf1.conf".into(),
        first_line: 60,
        last_line: 62,
        lines: vec![
            SourceLineJson {
                number: 60,
                text: "interface nve1".into(),
            },
            SourceLineJson {
                number: 61,
                text: "  source-interface loopback0".into(),
            },
            SourceLineJson {
                number: 62,
                text: "  member vni 50001 associate-vrf".into(),
            },
        ],
        left_out: Vec::new(),
        cut: 0,
        note: None,
    })]);
    let entries = step_entries(&o);
    {
        let q = a.query.as_mut().unwrap();
        q.step.as_mut().unwrap().entries = Some(entries);
    }
    key(&mut a, &api, KeyCode::Tab);
    assert_eq!(a.query.as_ref().unwrap().region, Region::Step);
    key(&mut a, &api, KeyCode::End);
    frames.push(("query-step-source".to_string(), draw(&mut a, 160, 45)));
    check_all(&frames);
    key(&mut a, &api, KeyCode::Esc);
    let q = a.query.as_ref().unwrap();
    assert!(q.step.is_none());
    assert_eq!(q.region, Region::Hops);
}

#[test]
fn the_step_panel_of_a_reply_step_reads_the_reply() {
    let (mut a, api) = opened("leaf-spine", false);
    key(&mut a, &api, KeyCode::Enter);
    key(&mut a, &api, KeyCode::End);
    let q = a.query.as_ref().unwrap();
    assert!(matches!(q.hop_rows()[q.hop], HopRow::Reply(_)));
    key(&mut a, &api, KeyCode::Enter);
    assert_eq!(a.error, None);
    let p = a.query.as_ref().unwrap().step.as_ref().unwrap();
    assert_eq!(p.error, None);
    assert!(p.entries.is_some());
    assert_eq!(p.title, "leaf1/out/eth9");
}

/// The frames of the packet replay of path 1 of `leaf-spine` at 0, 300
/// and 600 ms.
fn replay() -> Vec<(String, Buffer)> {
    let (mut a, api) = opened("leaf-spine", true);
    key(&mut a, &api, KeyCode::Enter);
    key(&mut a, &api, KeyCode::Char('p'));
    assert!(a.animating());
    let mut out = Vec::new();
    for (i, ms) in [0, 300, 600].into_iter().enumerate() {
        if i > 0 {
            assert!(a.tick(Duration::from_millis(300)).is_empty());
        }
        assert_eq!(a.query.as_ref().unwrap().replay.as_ref().unwrap().at, i);
        out.push((format!("replay-{ms}"), draw(&mut a, 140, 30)));
    }
    out
}

#[test]
fn the_replay_moves_the_mark_one_step_each_300_ms() {
    let frames = replay();
    let again = replay();
    for ((_, x), (_, y)) in frames.iter().zip(&again) {
        assert_eq!(frame_text(x), frame_text(y));
    }
    check_all(&frames);
}

#[test]
fn the_replay_goes_through_the_forward_path_and_the_reply_and_stops() {
    let (mut a, api) = opened("leaf-spine", true);
    key(&mut a, &api, KeyCode::Char('p'));
    let n = a.query.as_ref().unwrap().replay_rows().len();
    assert_eq!(n, 19 + 19);
    a.tick(Duration::from_millis(300 * 100));
    let q = a.query.as_ref().unwrap();
    let r = q.replay.as_ref().unwrap();
    assert_eq!(r.at, n - 1);
    assert!(!r.playing);
    assert!(!a.animating());
    assert!(matches!(
        q.hop_rows()[q.replay_row().unwrap()],
        HopRow::Reply(_)
    ));
    key(&mut a, &api, KeyCode::Char(','));
    assert_eq!(a.query.as_ref().unwrap().replay.as_ref().unwrap().at, n - 2);
    key(&mut a, &api, KeyCode::Char('.'));
    key(&mut a, &api, KeyCode::Char('.'));
    assert_eq!(a.query.as_ref().unwrap().replay.as_ref().unwrap().at, n - 1);
    key(&mut a, &api, KeyCode::Char('p'));
    let r = a.query.as_ref().unwrap().replay.clone().unwrap();
    assert_eq!(r.at, 0);
    assert!(r.playing);
    key(&mut a, &api, KeyCode::Char('p'));
    assert!(!a.query.as_ref().unwrap().replay.as_ref().unwrap().playing);
}

#[test]
fn the_first_step_key_puts_the_mark_on_the_first_step() {
    let (mut a, api) = opened("leaf-spine", false);
    key(&mut a, &api, KeyCode::Char('.'));
    assert_eq!(a.query.as_ref().unwrap().replay.as_ref().unwrap().at, 0);
    key(&mut a, &api, KeyCode::Char('.'));
    assert_eq!(a.query.as_ref().unwrap().replay.as_ref().unwrap().at, 1);
}

#[test]
fn the_wheel_in_the_hop_list_reads_the_step_of_each_row() {
    let (mut a, api) = opened("leaf-spine", false);
    key(&mut a, &api, KeyCode::Enter);
    key(&mut a, &api, KeyCode::Enter);
    assert!(!a.loading());
    let jobs = a.mouse(MouseEvent {
        kind: MouseEventKind::ScrollDown,
        column: 0,
        row: 0,
        modifiers: KeyModifiers::NONE,
    });
    assert_eq!(jobs.len(), 3);
    run(&mut a, &api, jobs);
    assert!(!a.loading());
    let q = a.query.as_ref().unwrap();
    assert_eq!(q.hop, 3);
    let p = q.step.as_ref().unwrap();
    assert_eq!(p.row, 3);
    assert!(p.entries.is_some());
}

#[test]
fn with_motion_off_the_replay_shows_its_end_state() {
    let (mut a, api) = opened("leaf-spine", false);
    key(&mut a, &api, KeyCode::Char('p'));
    let q = a.query.as_ref().unwrap();
    let r = q.replay.as_ref().unwrap();
    assert!(!r.playing);
    assert_eq!(r.at, q.replay_rows().len() - 1);
    assert!(!a.animating());
}

#[test]
fn a_part_of_a_set_query_opens_the_hops_of_its_branch() {
    let (mut a, api) = opened("set-mini-enterprise", false);
    let q = a.query.as_ref().unwrap();
    let parts = &q.answer.as_ref().unwrap().parts;
    assert_eq!(parts.len(), 3);
    assert!(parts.iter().all(|p| !p.fields.is_empty()));
    key(&mut a, &api, KeyCode::Down);
    key(&mut a, &api, KeyCode::Enter);
    let q = a.query.as_ref().unwrap();
    assert_eq!(q.region, Region::Hops);
    assert_eq!(q.selected, 1);
    check("query-set-part-2", &draw(&mut a, 140, 40));
}

#[test]
fn a_flood_copy_is_a_branch_of_the_line() {
    let mut file = stored("leaf-spine");
    for (b, index) in [(0, 0), (1, 1)] {
        let s = &mut file["answer"]["branches"][b]["steps"][4];
        s["alternative"] = Value::Null;
        s["flood_copy"] =
            json!({"flood": "leaf1/route", "port": "eth1", "index": index, "count": 2});
    }
    let (mut a, _) = opened_file(file, false);
    let q = a.query.as_ref().unwrap();
    let (h, _) = q.hop_at(4).unwrap();
    assert_eq!(h.copy, Some((0, 2)));
    assert_eq!(h.kind_text(), "copy 1 of 2");
    check("query-flood", &draw(&mut a, 140, 30));
}

#[test]
fn esc_goes_back_from_the_hops_to_the_paths_and_to_the_form() {
    let (mut a, api) = opened("mini-enterprise", false);
    key(&mut a, &api, KeyCode::Enter);
    key(&mut a, &api, KeyCode::Enter);
    assert!(a.query.as_ref().unwrap().step.is_some());
    key(&mut a, &api, KeyCode::Esc);
    assert!(a.query.as_ref().unwrap().step.is_none());
    key(&mut a, &api, KeyCode::Esc);
    assert_eq!(a.query.as_ref().unwrap().region, Region::Paths);
    key(&mut a, &api, KeyCode::Esc);
    assert_eq!(a.screen, Screen::Query);
    assert!(a.form.open && a.form.active);
}

#[test]
fn esc_on_the_paths_closes_an_open_step_panel_first() {
    let (mut a, api) = opened("mini-enterprise", false);
    key(&mut a, &api, KeyCode::Enter);
    key(&mut a, &api, KeyCode::Enter);
    assert!(a.query.as_ref().unwrap().step.is_some());
    for _ in 0..3 {
        if a.query.as_ref().unwrap().region == Region::Paths {
            break;
        }
        key(&mut a, &api, KeyCode::Tab);
    }
    assert_eq!(a.query.as_ref().unwrap().region, Region::Paths);
    key(&mut a, &api, KeyCode::Esc);
    assert!(a.query.as_ref().unwrap().step.is_none());
    assert_eq!(a.screen, Screen::Query);
    key(&mut a, &api, KeyCode::Esc);
    assert!(a.form.open && a.form.active);
}

#[test]
fn tab_completes_the_flags_of_a_path_query() {
    let (mut a, api) = started(false);
    key(&mut a, &api, KeyCode::Char(':'));
    for c in "path --source.".chars() {
        key(&mut a, &api, KeyCode::Char(c));
    }
    key(&mut a, &api, KeyCode::Tab);
    assert_eq!(
        a.completions,
        ["--source.ip", "--source.mac", "--source.port"]
    );
    key(&mut a, &api, KeyCode::Char('i'));
    key(&mut a, &api, KeyCode::Tab);
    assert_eq!(a.line.as_ref().unwrap().1.text, "path --source.ip ");
    assert!(a.completions.is_empty());
    for c in "10.1.0.10 --dest".chars() {
        key(&mut a, &api, KeyCode::Char(c));
    }
    key(&mut a, &api, KeyCode::Tab);
    assert_eq!(
        a.line.as_ref().unwrap().1.text,
        "path --source.ip 10.1.0.10 --destination."
    );
    check("command-complete", &draw(&mut a, 100, 12));
}

#[test]
fn up_on_the_command_line_shows_the_command_before() {
    let (mut a, api) = started(false);
    for text in ["fib show", "devices show"] {
        key(&mut a, &api, KeyCode::Char(':'));
        for c in text.chars() {
            key(&mut a, &api, KeyCode::Char(c));
        }
        key(&mut a, &api, KeyCode::Enter);
    }
    key(&mut a, &api, KeyCode::Char(':'));
    key(&mut a, &api, KeyCode::Char('x'));
    key(&mut a, &api, KeyCode::Up);
    assert_eq!(a.line.as_ref().unwrap().1.text, "devices show");
    key(&mut a, &api, KeyCode::Up);
    assert_eq!(a.line.as_ref().unwrap().1.text, "fib show");
    key(&mut a, &api, KeyCode::Up);
    assert_eq!(a.line.as_ref().unwrap().1.text, "fib show");
    key(&mut a, &api, KeyCode::Down);
    key(&mut a, &api, KeyCode::Down);
    assert_eq!(a.line.as_ref().unwrap().1.text, "x");
}

#[test]
fn the_key_list_scrolls_to_its_last_row() {
    let (mut a, api) = started(false);
    key(&mut a, &api, KeyCode::Char('?'));
    key(&mut a, &api, KeyCode::End);
    check("keys-end", &draw(&mut a, 100, 40));
}

fn core_hop(index: usize, function: &str, outcome: &str) -> Hop {
    Hop {
        index,
        function: function.into(),
        device: Some("core1".into()),
        outcome: outcome.into(),
        code: "passed".into(),
        reason: String::new(),
        kind: None,
        choice: None,
        copy: None,
        packet: Vec::new(),
        rewritten: Vec::new(),
    }
}

/// A path query with 1 device that exits on `pppoe0`.
fn exit_view() -> QueryView {
    let mut body = serde_json::Map::new();
    body.insert("source.ip".into(), json!("192.0.2.59"));
    body.insert("destination.ip".into(), json!("198.51.100.1"));
    let mut q = QueryView::new(
        false,
        body,
        "--source.ip 192.0.2.59 --destination.ip 198.51.100.1".into(),
    );
    q.answer = Some(Answer {
        acl_warning: None,
        set: false,
        full: true,
        paths: vec![AnswerPath {
            index: 0,
            verdict: "exit".into(),
            place: Some("core1 pppoe0".into()),
            reason: None,
            hops: vec![
                core_hop(0, "core1/in/eth0.10", "forward"),
                core_hop(1, "core1/route", "forward"),
                core_hop(2, "core1/out/pppoe0", "exit"),
            ],
        }],
        replies: Vec::new(),
        parts: Vec::new(),
        results: Vec::new(),
        groups: Vec::new(),
    });
    q
}

#[test]
fn the_ladder_of_an_exit_has_a_lane_for_the_source_the_device_and_the_exit() {
    let q = exit_view();
    let l = ladder(&q).unwrap();
    let labels: Vec<&str> = l.lanes.iter().map(|x| x.label.as_str()).collect();
    assert_eq!(labels, ["192.0.2.59", "core1", "exit pppoe0"]);
    let rung = |from, to| Some(Rung { lane: 1, from, to });
    assert_eq!(
        l.rungs,
        [rung(Some(0), None), rung(None, None), rung(None, Some(2))]
    );
    let (mut a, _) = opened("leaf-spine", false);
    a.query = Some(q);
    check("query-exit", &draw(&mut a, 140, 20));
}

#[test]
fn the_ladder_of_a_reply_goes_back_to_the_lane_of_the_source() {
    let (a, _) = opened("leaf-spine", false);
    let q = a.query.as_ref().unwrap();
    let l = ladder(q).unwrap();
    assert_eq!(l.lanes[0].label, q.body["source.ip"].as_str().unwrap());
    let rows = q.hop_rows();
    let last = rows
        .iter()
        .rposition(|r| matches!(r, HopRow::Reply(_)))
        .unwrap();
    let r = l.rungs[last].as_ref().unwrap();
    assert_eq!(r.to, Some(0));
    let first = rows
        .iter()
        .position(|r| matches!(r, HopRow::Reply(_)))
        .unwrap();
    assert!(l.rungs[first].as_ref().unwrap().from.is_some());
}

#[test]
fn candidate_summary_survives_listing_limits() {
    let mut file = stored("set-mini-enterprise");
    let mut answer = stored("ecmp")["answer"].take();
    answer["mode"] = json!("set");
    let result = json!({
        "kind": "same",
        "verdict_kind": "unknown",
        "verdict": {
            "kind": "unknown",
            "reason": {
                "code": "selection_not_collected",
                "detail": "The candidates end differently"
            }
        }
    });
    answer["summary"][0]["result"] = result.clone();
    for branch in answer["branches"].as_array_mut().unwrap() {
        for step in branch["steps"].as_array_mut().unwrap() {
            if step["alternative"].is_object() {
                step["alternative"]["kind"] = json!("candidate");
            }
        }
    }
    let reply = &mut answer["replies"][0]["answer"];
    reply["summary"][0]["result"] = result;
    reply["branches"] = json!([]);
    reply["branches_cut"] = json!({"listed": 0, "total": 2});
    for listed in [2, 1] {
        answer["branches"].as_array_mut().unwrap().truncate(listed);
        if listed == 1 {
            answer["branches_cut"] = json!({"listed": 1, "total": 2});
        }
        file["answer"] = answer.clone();
        let brief = serde_json::from_slice::<SetBriefOut>(&body(&file, "steps")).unwrap();
        let (mut app, api) = opened_file(file.clone(), false);
        let q = app.query.as_ref().unwrap();
        assert_eq!(
            Answer::from_brief(&brief.answer).results,
            q.answer.as_ref().unwrap().results
        );
        assert_eq!(q.outcomes(), [("unknown".to_string(), 1)]);
        assert_eq!(q.path_rows().len(), listed);
        assert!(
            app.recent[0]
                .outcome
                .as_ref()
                .unwrap()
                .contains("selection_not_collected")
        );
        let screen = frame_text(&draw(&mut app, 140, 40));
        assert!(screen.contains("selection_not_collected"));
        assert!(screen.contains("0 of 2 paths listed"));
        key(&mut app, &api, KeyCode::Char('o'));
        let q = app.query.as_ref().unwrap();
        assert!(q.selected_path().is_none());
        let forward = q.selected_result().unwrap();
        assert_eq!(forward.reply_of, None);
        assert_eq!(forward.code.as_deref(), Some("selection_not_collected"));
        assert!(forward.originals[0].contains("10.1.0.10"));
        key(&mut app, &api, KeyCode::Down);
        let q = app.query.as_ref().unwrap();
        let reply = q.selected_result().unwrap();
        assert_eq!(reply.reply_of, Some(0));
        assert_eq!(reply.listed, 0);
        assert_eq!(reply.code.as_deref(), Some("selection_not_collected"));
        assert!(q.hop_rows().is_empty());
        key(&mut app, &api, KeyCode::Char('o'));
        assert_eq!(app.query.as_ref().unwrap().path_rows().len(), listed);
    }
}

#[test]
fn equal_results_and_path_dependence_remain_distinct() {
    for (name, kind) in [("leaf-spine", "deliver"), ("ecmp", "depends_on_path")] {
        let (app, _) = opened(name, false);
        let q = app.query.as_ref().unwrap();
        assert_eq!(q.outcomes(), [(kind.to_string(), 1)]);
        assert_eq!(q.answer.as_ref().unwrap().paths.len(), 2);
    }
}

fn grouped_exit() -> Value {
    let mut file = stored("set-mini-enterprise");
    let a = &mut file["answer"];
    let mut template = a["branches"][1].clone();
    template["verdict"] = json!({
        "kind": "exit", "reason": {"code": "exited", "detail": "edge wan"}
    });
    let mut direct = Vec::new();
    let mut members = Vec::new();
    let mut branches = Vec::new();
    for i in 0..22 {
        let mut b = template.clone();
        let mut h = a["input"]["members"][0]["original"].clone();
        h["source.ip"] = if i == 7 {
            json!({"in": ["192.0.2.43/32", "192.0.2.44/31"]})
        } else {
            direct.push(i);
            json!({"known": format!("192.0.2.{}", 10 + i)})
        };
        let member = json!({"original": h, "current": h});
        members.push(member.clone());
        b["index"] = json!(i);
        b["packets"] = json!({"members": [member]});
        let mut access = b["steps"][0].clone();
        access["function"] = json!(format!("sw/in/{i}"));
        let mut steps = vec![access];
        if i == 7 {
            let mut tunnel = b["steps"][1].clone();
            tunnel["function"] = json!("edge/wireguard/wg0");
            steps.push(tunnel);
        }
        let mut exit = b["steps"][2].clone();
        exit["index"] = json!(steps.len());
        exit["function"] = json!("edge/out/wan");
        steps.push(exit);
        b["steps"] = json!(steps);
        branches.push(b);
    }
    a["branches"] = json!(branches);
    a["replies"] = json!([]);
    a["input"] = json!({"members": members});
    a["summary"] = json!([{
        "packets": a["input"],
        "result": {"kind": "same", "verdict_kind": "exit", "verdict": template["verdict"]}
    }]);
    let tunnel = members.remove(7);
    a["forwarding_groups"] = json!([
        {"branches": direct, "packets": {"members": members}, "tunnels": []},
        {"branches": [7], "packets": {"members": [tunnel]}, "tunnels": ["edge/wireguard/wg0"]}
    ]);
    file
}

#[test]
fn forwarding_groups_open_the_original_paths_in_both_forms() {
    let file = grouped_exit();
    let brief = serde_json::from_slice::<SetBriefOut>(&body(&file, "steps")).unwrap();
    let (mut app, api) = opened_file(file, false);
    let q = app.query.as_ref().unwrap();
    assert_eq!(q.group_rows().len(), 2);
    assert_eq!(q.group_rows(), Answer::from_brief(&brief.answer).groups);
    assert_eq!(q.outcomes(), [("exit".to_string(), 1)]);
    assert!(q.selected_path().is_none());
    let screen = frame_text(&draw(&mut app, 140, 40));
    assert!(screen.contains("direct"));
    assert!(screen.contains("edge/wireguard/wg0"));
    key(&mut app, &api, KeyCode::Enter);
    for _ in 0..7 {
        key(&mut app, &api, KeyCode::Down);
    }
    let q = app.query.as_ref().unwrap();
    assert_eq!(q.path_rows().len(), 21);
    assert_eq!(q.selected_path().unwrap().forward, 8);
    assert_eq!(q.hop_at(0).unwrap().0.function, "sw/in/8");
    assert!(frame_text(&draw(&mut app, 140, 40)).contains("192.0.2.18"));
    key(&mut app, &api, KeyCode::Char('o'));
    assert!(app.query.as_ref().unwrap().selected_result().is_some());
    key(&mut app, &api, KeyCode::Esc);
    let q = app.query.as_ref().unwrap();
    assert_eq!(q.selected_path().unwrap().forward, 8);
    key(&mut app, &api, KeyCode::Esc);
    key(&mut app, &api, KeyCode::Down);
    let group = app.query.as_ref().unwrap().selected_group().unwrap();
    assert!(group.originals[0].contains("192.0.2.44/31"));
    key(&mut app, &api, KeyCode::Enter);
    let q = app.query.as_ref().unwrap();
    assert_eq!(q.selected_path().unwrap().forward, 7);
    assert_eq!(q.hop_at(1).unwrap().0.function, "edge/wireguard/wg0");
}

#[test]
fn forwarding_groups_require_a_complete_listing() {
    let mut file = grouped_exit();
    file["answer"]["branches_cut"] = json!({"listed": 22, "total": 25});
    let (app, _) = opened_file(file, false);
    let q = app.query.as_ref().unwrap();
    assert!(q.group_rows().is_empty());
    assert_eq!(q.path_rows().len(), 22);
    assert_eq!(q.result_rows()[0].listing(), "22 of 25 paths listed");
}

#[test]
fn the_exit_step_explains_the_delivery_boundary() {
    use rsim_tui::answer::Entry;
    let file = stored("leaf-spine");
    let mut resource = StepOut {
        rsim_json: 2,
        kind: "step".into(),
        topology: "leaf-spine".into(),
        twin: serde_json::from_value(file["twin"].clone()).unwrap(),
        query: serde_json::from_value(file["query"].clone()).unwrap(),
        reply_of: None,
        branch: 0,
        step: 0,
        trace_step: serde_json::from_value(file["answer"]["branches"][0]["steps"][0].clone())
            .unwrap(),
        source_lines: None,
    };
    let shows_boundary = |step: &StepOut| {
        step_entries(step).iter().any(|entry| matches!(entry,
            Entry::Field { label, value } if label == "delivery" && value.text() == "unverified beyond the exit"
        ))
    };
    assert!(!shows_boundary(&resource));
    resource.trace_step.outcome.kind = "exit".into();
    resource.trace_step.outcome.next = None;
    resource.trace_step.reason.code = "exited".into();
    resource.trace_step.reason.detail = "core1 pppoe0".into();
    assert!(shows_boundary(&resource));
}

#[test]
fn the_same_step_index_in_a_new_branch_does_not_accept_an_older_explanation() {
    for fail in [false, true] {
        let (mut a, api) = opened("leaf-spine", false);
        key(&mut a, &api, KeyCode::Enter);
        let first = press(&mut a, KeyCode::Enter).pop().unwrap();
        key(&mut a, &api, KeyCode::BackTab);
        // Rows 1.1 and 1.2 are replies on the first forward path.
        for _ in 0..3 {
            key(&mut a, &api, KeyCode::Down);
        }
        key(&mut a, &api, KeyCode::Enter);
        let second = press(&mut a, KeyCode::Enter).pop().unwrap();
        let (
            Job::Json {
                id, path: before, ..
            },
            Job::Json { path: after, .. },
        ) = (&first, &second)
        else {
            panic!("expected steps")
        };
        assert_ne!(before, after);
        assert_eq!(
            before.rsplit("/steps/").next(),
            after.rsplit("/steps/").next()
        );
        let late = if fail {
            app::Done::Json {
                id: *id,
                result: Err(rsim_tui::client::ApiError::Failed("late".into())),
            }
        } else {
            app::run(&api, first)
        };
        a.done(app::run(&api, second));
        let current = a.query.as_ref().unwrap().step.clone().unwrap();
        assert!(current.entries.is_some(), "{:?}", current.error);
        a.done(late);
        assert_eq!(a.query.as_ref().unwrap().step.as_ref(), Some(&current));
        assert_eq!(a.error, None);
    }
}

#[test]
fn routing_uncertainty_keeps_its_code_and_detail() {
    let cases: Vec<Value> = serde_json::from_str(include_str!(
        "../../../../rsim-cli/tests/integration/routing_reasons.json"
    ))
    .unwrap();
    for case in cases {
        let mut file = stored("leaf-spine-no-route");
        let reason = &case["reason"];
        let code = reason["code"].as_str().unwrap();
        let detail = reason["detail"].as_str().unwrap();
        let branch = &mut file["answer"]["branches"][0];
        branch["verdict"] = json!({"kind":"unknown","destination":null,"reason":reason});
        let step = branch["steps"].as_array_mut().unwrap().last_mut().unwrap();
        assert_eq!(step["function"], "spine1/route");
        step["outcome"]["kind"] = json!("unknown");
        step["reason"] = reason.clone();
        step["provenance"] = case["provenance"].clone();
        let trace_step = step.clone();
        file["answer"]["summary"][0]["result"]["verdict_kinds"] = json!(["deliver", "unknown"]);
        let lines: Vec<Value> = case["provenance"].as_array().unwrap().iter().map(|s| json!({
            "file":s["file"], "first_line":10, "last_line":10, "left_out":[], "cut":0, "note":null,
            "lines":[{"number":10,"text":"network 10.4.0.0/24"}]
        })).collect();
        let resource = json!({
            "rsim_json":2, "kind":"step", "topology":file["topology"], "twin":file["twin"],
            "query":file["query"], "branch":0, "reply_of":null, "step":trace_step["index"],
            "trace_step":trace_step, "source_lines":lines
        });
        let (mut a, api) = opened_file(file, false);
        let q = a.query.as_ref().unwrap();
        let paths = &q.answer.as_ref().unwrap().paths;
        assert_eq!(paths[0].reason.as_deref(), Some(detail));
        assert_eq!(paths[0].hops.last().unwrap().code, code);
        assert_eq!(paths[1].verdict, "deliver");
        key(&mut a, &api, KeyCode::Enter);
        key(&mut a, &api, KeyCode::End);
        let Job::Json { id, .. } = press(&mut a, KeyCode::Enter).pop().unwrap() else {
            panic!("expected step")
        };
        a.done(app::Done::Json {
            id,
            result: Ok(resource),
        });
        let screen = frame_text(&draw(&mut a, 240, 56));
        assert!(screen.contains(code), "{screen}");
        assert!(screen.contains("unknown"));
        assert_eq!(screen.contains("spine1.conf:10-10"), !lines.is_empty());
    }
}
