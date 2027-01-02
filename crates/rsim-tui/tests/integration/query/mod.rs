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
        // Locally constructed fixtures use the same query reference as a server.
        if matches!(
            self.file["topology"].as_str(),
            Some("wide-flood" | "edge-exits")
        ) {
            let qid = rsim_contract::qid::of(std::str::from_utf8(body).unwrap());
            let reference = json!({"kind":"query_ref","qid":qid,"href":format!("{path}/{qid}")});
            return Ok(Reply {
                status: 303,
                content_type: Some("application/json".into()),
                retry_after: None,
                body: Box::new(std::io::Cursor::new(
                    serde_json::to_vec(&reference).unwrap(),
                )),
            });
        }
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
    let mut expected = None;
    let mut reads = Vec::new();
    while let Some(j) = queue.pop_front() {
        if let Job::Json { path, query, .. } = &j {
            assert_eq!(Some(path), expected.as_ref());
            reads.push(query.iter().find(|(k, _)| k == "form").unwrap().1.clone());
            if brief && is_full(&j) {
                continue;
            }
        }
        let response = app::run(api, j);
        if expected.is_none() {
            let app::Done::Json {
                result: Ok(reference),
                ..
            } = &response
            else {
                panic!("{response:?}")
            };
            expected = Some(reference["href"].as_str().unwrap().to_string());
        }
        queue.extend(a.done(response));
    }
    assert_eq!(reads, ["steps", "full"]);
}

/// The app with the query of a stored file on its twin, with the answers
/// from the file.
fn opened_file(file: Value, motion: bool) -> (App, Api) {
    let brief = file["kind"].as_str().unwrap().ends_with("_brief");
    let twin = file["twin"]["id"].as_str().unwrap().to_string();
    let text = command(&file);
    let mut request = file["query"].as_object().unwrap().clone();
    request.retain(|_, v| !v.is_null());
    request.remove("topology");
    if request.contains_key("network.transport") {
        request.remove("network.iana_number");
    }
    if file["kind"].as_str().unwrap().starts_with("set") {
        request.insert("mode".into(), json!("set"));
    }
    let expected = Value::Object(request);
    let qid = rsim_contract::qid::of(&expected.to_string());
    let api = Api::new(Arc::new(Golden {
        local: Local::new(),
        file,
    }));
    let mut a = if matches!(twin.as_str(), "builtin.wide-flood" | "builtin.edge-exits") {
        let (mut a, _) = started(motion);
        a.chosen = Some(twin.clone());
        a.pinned = Some(twin.clone());
        a
    } else {
        let mut a = App::new(Options {
            theme: Theme::new(Scheme::Dark, Depth::True),
            motion,
            instance: "http://127.0.0.1:8787".into(),
            twin: Some(twin.clone()),
        });
        let jobs = a.start();
        run(&mut a, &api, jobs);
        a
    };
    let jobs = a.command(&text);
    let [
        Job::Post {
            path, body, query, ..
        },
    ] = jobs.as_slice()
    else {
        panic!("{jobs:?}")
    };
    assert_eq!(path, &format!("/v1/twins/{twin}/queries"));
    assert!(query.is_empty());
    assert_eq!(body, &expected, "{text}");
    run_brief(&mut a, &api, jobs, brief);
    assert_eq!(a.query.as_ref().unwrap().qid.as_ref(), Some(&qid), "{text}");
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

fn check_branches(name: &str, paths: &[AnswerPath], expected: &Value) {
    let branches = expected["branches"].as_array().unwrap();
    assert_eq!(paths.len(), branches.len(), "{name}");
    for (path, branch) in paths.iter().zip(branches) {
        assert_eq!(
            path.index,
            branch["index"].as_u64().unwrap() as usize,
            "{name}"
        );
        assert_eq!(
            path.verdict,
            branch["verdict"]["kind"].as_str().unwrap(),
            "{name}, path {}",
            path.index
        );
        let steps = branch["steps"].as_array().unwrap();
        assert_eq!(path.hops.len(), steps.len(), "{name}, path {}", path.index);
        for (hop, step) in path.hops.iter().zip(steps) {
            assert_eq!(
                hop.index,
                step["index"].as_u64().unwrap() as usize,
                "{name}"
            );
            assert_eq!(hop.function, step["function"].as_str().unwrap(), "{name}");
        }
    }
}

#[test]
fn each_stored_answer_shows_its_paths_and_the_hops_of_the_first_path() {
    let mut frames: Vec<(String, Buffer)> = Vec::new();
    for name in ANSWERS {
        let file = stored(name);
        let (mut a, _) = opened(name, false);
        let q = a.query.as_ref().unwrap();
        let answer = q.answer.as_ref().unwrap();
        check_branches(name, &answer.paths, &file["answer"]);
        let replies = file["answer"]["replies"].as_array().unwrap();
        assert_eq!(answer.replies.len(), replies.len(), "{name}");
        for (reply, expected) in answer.replies.iter().zip(replies) {
            assert_eq!(
                reply.forward,
                expected["forward_branch"].as_u64().unwrap() as usize,
                "{name}"
            );
            assert_eq!(reply.ran, expected["ran"].as_bool().unwrap(), "{name}");
            if reply.ran {
                check_branches(
                    &format!("{name}, reply to {}", reply.forward),
                    &reply.paths,
                    &expected["answer"],
                );
            } else {
                assert!(reply.paths.is_empty(), "{name}");
            }
        }
        // The same number of alternatives can mean one result or a path-dependent result.
        if matches!(name, "leaf-spine" | "ecmp") {
            assert_eq!(answer.paths.len(), 2, "{name}");
            let kind = if name == "leaf-spine" {
                "deliver"
            } else {
                "depends_on_path"
            };
            assert_eq!(q.outcomes(), [(kind.to_string(), 1)], "{name}");
        }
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
    let q = a.query.as_mut().unwrap();
    for (selection, spine) in [
        (0, "spine1"),
        (1, "spine1"),
        (2, "spine2"),
        (4, "spine1"),
        (5, "spine2"),
    ] {
        q.selected = selection;
        let l = ladder(q).unwrap();
        assert_eq!(l.lanes[0].label, "10.1.0.10");
        assert_eq!(l.lanes[l.end.unwrap()].label, "host2");
        let reply: Vec<_> = q
            .hop_rows()
            .iter()
            .zip(&l.rungs)
            .filter(|(row, _)| matches!(row, HopRow::Reply(_)))
            .map(|(_, r)| r.as_ref().unwrap())
            .collect();
        assert_eq!(reply.first().unwrap().from, l.end);
        assert_eq!(reply.last().unwrap().to, Some(0));
        let mut chain = Vec::new();
        let mut from = l.end;
        for rung in reply {
            assert_eq!(rung.from, from.filter(|lane| *lane != rung.lane));
            chain.push(l.lanes[rung.lane].label.as_str());
            from = Some(rung.lane);
        }
        chain.dedup();
        assert_eq!(
            chain,
            ["leaf2", spine, "leaf1"],
            "reply on selection {selection}"
        );
    }
    q.selected = 0;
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

    // Reverse path 2.1 has different owner, branch and step indexes.
    let (mut a, api) = opened("leaf-spine", false);
    for _ in 0..4 {
        key(&mut a, &api, KeyCode::Down);
    }
    key(&mut a, &api, KeyCode::Enter);
    let q = a.query.as_mut().unwrap();
    q.hop = q
        .hop_rows()
        .iter()
        .position(|row| *row == HopRow::Reply(9))
        .unwrap();
    let qid = q.qid.clone().unwrap();
    let jobs = press(&mut a, KeyCode::Enter);
    let [Job::Json { path, query, .. }] = jobs.as_slice() else {
        panic!("{jobs:?}")
    };
    assert_eq!(
        path,
        &format!("/v1/twins/{TWIN}/queries/{qid}/branches/0/steps/9")
    );
    assert_eq!(
        query,
        &[
            ("source_lines".into(), "true".into()),
            ("reply_of".into(), "1".into())
        ]
    );
    run(&mut a, &api, jobs);
    let panel = a.query.as_ref().unwrap().step.as_ref().unwrap();
    assert_eq!(panel.title, "spine1/route");
    assert_eq!(panel.error, None);
    assert!(panel.entries.as_ref().unwrap().iter().any(|e| matches!(e,
        rsim_tui::answer::Entry::Field{label,value} if label=="reason" &&
        value.text()=="192.0.2.1/32 in VRF default via 172.16.1.3 on eth1"
    )));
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
    crate::cases::check!(
        the_replay_goes_through_the_forward_path_and_the_reply_and_stops_case,
        the_first_step_key_puts_the_mark_on_the_first_step,
        with_motion_off_the_replay_shows_its_end_state,
    );
}

fn the_replay_goes_through_the_forward_path_and_the_reply_and_stops_case() {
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
    let qid = a.query.as_ref().unwrap().qid.as_ref().unwrap();
    for (i, job) in jobs.iter().enumerate() {
        let Job::Json { path, query, .. } = job else {
            panic!("{job:?}")
        };
        assert_eq!(
            path,
            &format!("/v1/twins/{TWIN}/queries/{qid}/branches/0/steps/{}", i + 1)
        );
        assert_eq!(query, &[("source_lines".into(), "true".into())]);
    }
    let mut replies = jobs.into_iter().rev().map(|j| app::run(&api, j));
    let last = replies.next().unwrap();
    let app::Done::Json { result: Ok(v), .. } = &last else {
        panic!("{last:?}")
    };
    let expected: StepOut = serde_json::from_value(v.clone()).unwrap();
    assert_eq!(expected.trace_step.function, "leaf1/vxlan-encap");
    assert_eq!(
        expected.trace_step.reason.detail,
        "VXLAN VNI 50001 from 192.0.2.1 to 192.0.2.2, VRF tenant"
    );
    for reply in std::iter::once(last).chain(replies) {
        assert!(a.done(reply).is_empty());
        let q = a.query.as_ref().unwrap();
        assert_eq!(q.hop, 3);
        let p = q.step.as_ref().unwrap();
        assert_eq!(p.row, 3);
        assert_eq!(p.title, "leaf1/vxlan-encap");
        assert_eq!(p.entries.as_ref().unwrap(), &step_entries(&expected));
    }
    assert!(!a.loading());
}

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
    let input = rsim_cli::args::query(
        json!({
            "topology":"wide-flood","source.ip":"192.0.2.1","destination.ip":"192.0.2.3",
            "network.transport":"tcp","source.port":40000,"destination.port":22,"reply":false,
        })
        .as_object()
        .unwrap(),
        &[],
    )
    .unwrap();
    // Built-in models have no collected state. Supply the actual three-port switch.
    let mut model = rsim_cli::model::load("chain").unwrap();
    model.twin = rsim_topologies::wide_flood(3).build().unwrap();
    model.identity = rsim_contract::twin::TwinJson::builtin("wide-flood").unwrap();
    let out = rsim_cli::service::path(&input, &model).unwrap();
    assert_eq!(out.answer.branches.len(), 2);
    for (i, b) in out.answer.branches.iter().enumerate() {
        let copy = b.steps.iter().find_map(|s| s.flood_copy.as_ref()).unwrap();
        assert_eq!(copy.flood, "sw1/flood");
        assert_eq!(copy.port, format!("port/{}", i + 2));
        assert_eq!((copy.index, copy.count), (i as u32, 2));
        assert_eq!(
            b.steps.last().unwrap().function,
            format!("sw1/port/{}/out", i + 2)
        );
    }
    let file = serde_json::to_value(&out).unwrap();
    let (mut a, _) = opened_file(file, false);
    let paths = &a.query.as_ref().unwrap().answer.as_ref().unwrap().paths;
    for (i, label) in ["copy 1 of 2", "copy 2 of 2"].into_iter().enumerate() {
        let hop = paths[i]
            .hops
            .iter()
            .find(|h| h.function == "sw1/flood")
            .unwrap();
        assert_eq!(hop.copy, Some((i as u32, 2)));
        assert_eq!(hop.choice, None);
        assert_eq!(hop.kind_text(), label);
    }
    assert_eq!(paths[0].verdict, "unknown");
    assert_eq!(paths[1].verdict, "deliver");
    assert_eq!(paths[1].place.as_deref(), Some("h3"));
    assert_eq!(
        a.query.as_ref().unwrap().outcomes(),
        [("deliver".into(), 1)]
    );
    let (control, _) = opened("leaf-spine", false);
    for (index, path) in control
        .query
        .as_ref()
        .unwrap()
        .answer
        .as_ref()
        .unwrap()
        .paths
        .iter()
        .enumerate()
    {
        assert_eq!(path.hops[4].copy, None);
        assert_eq!(path.hops[4].choice, Some((index as u32, 2)));
    }
    check("query-flood", &draw(&mut a, 140, 30));
}

#[test]
fn esc_goes_back_from_the_hops_to_the_paths_and_to_the_form() {
    crate::cases::check!(
        esc_goes_back_from_the_hops_to_the_paths_and_to_the_form_case,
        esc_on_the_paths_closes_an_open_step_panel_first,
    );
}

fn esc_goes_back_from_the_hops_to_the_paths_and_to_the_form_case() {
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
fn candidate_summary_survives_listing_limits() {
    // Execute the matching set first, then model uncollected candidate
    // selection on the two paths that actually deliver and drop.
    let input = rsim_cli::args::set_query(json!({
        "topology":"ecmp","source.ip":"10.1.0.10/32","destination.ip":"10.4.0.10/32",
        "network.transport":"tcp","source.port":"40000","destination.port":"22","unstated":"defaults"
    }).as_object().unwrap(),&[]).unwrap();
    let model = rsim_cli::model::load("ecmp").unwrap();
    let mut file = serde_json::to_value(rsim_cli::service::set(&input, &model).unwrap()).unwrap();
    let mut answer = file["answer"].take();
    assert_eq!(answer["mode"], "set");
    assert_eq!(answer["branches"].as_array().unwrap().len(), 2);
    assert_eq!(answer["branches"][0]["verdict"]["kind"], "deliver");
    assert_eq!(answer["branches"][1]["verdict"]["kind"], "drop");
    assert_eq!(answer["replies"].as_array().unwrap().len(), 1);
    assert_eq!(answer["replies"][0]["forward_branch"], 0);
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
    assert_eq!(reply["mode"], "set");
    assert_eq!(
        reply["input"]["members"][0]["original"]["source.ip"]["known"],
        "10.4.0.10"
    );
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
        let short = Answer::from_brief(&brief.answer);
        let (brief_app, _) = opened_file(serde_json::to_value(&brief).unwrap(), false);
        assert_eq!(
            brief_app.query.as_ref().unwrap().answer.as_ref().unwrap(),
            &short
        );
        let (mut app, api) = opened_file(file.clone(), false);
        let q = app.query.as_ref().unwrap();
        assert_eq!(short.results, q.answer.as_ref().unwrap().results);
        assert_eq!(q.body["source.ip"], "10.1.0.10/32");
        assert_eq!(q.body["destination.ip"], "10.4.0.10/32");
        assert_eq!(q.body["mode"], "set");
        for view in [&short, q.answer.as_ref().unwrap()] {
            assert_eq!(
                view.paths
                    .iter()
                    .map(|p| p.verdict.as_str())
                    .collect::<Vec<_>>(),
                ["deliver", "drop"][..listed]
            );
            assert_eq!(view.results.len(), 2);
            let forward = &view.results[0];
            assert_eq!(forward.listed, listed);
            assert_eq!(
                forward.cut.map(|c| (c.listed, c.total)),
                (listed == 1).then_some((1, 2))
            );
            assert_eq!(forward.detail, "The candidates end differently");
            assert!(forward.originals[0].contains("source.ip 10.1.0.10"));
            assert!(forward.originals[0].contains("destination.ip 10.4.0.10"));
            let reply = &view.results[1];
            assert_eq!(reply.cut.map(|c| (c.listed, c.total)), Some((0, 2)));
            assert!(reply.originals[0].contains("source.ip 10.4.0.10"));
            assert!(reply.originals[0].contains("destination.ip 10.1.0.10"));
        }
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

/// A complete set with 21 direct requests and a separate WireGuard
/// exit. Keep the original branch order interleaved with the two groups.
fn grouped_exit() -> Value {
    let mut sources = Vec::new();
    let mut ingress = Vec::new();
    let mut members = Vec::new();
    let mut branches = Vec::new();
    let mut direct = Vec::new();
    let delay = json!({"known_ns":0,"lower_bound":false,"missing":[]});
    let verdict = json!({"kind":"exit","reason":{"code":"exited","detail":"edge wan"}});
    for i in 0..22 {
        let tunnel = i == 7;
        let ip = if tunnel {
            sources.extend(["192.0.2.43/32".to_string(), "192.0.2.44/31".to_string()]);
            json!({"in":["192.0.2.43/32","192.0.2.44/31"]})
        } else {
            direct.push(i);
            let address = format!("192.0.2.{}", 10 + i);
            sources.push(format!("{address}/32"));
            json!({"known":address})
        };
        let original = json!({
            "source.mac":{"in":[["00:00:00:00:00:00","ff:ff:ff:ff:ff:ff"]]},
            "destination.mac":{"in":[["00:00:00:00:00:00","ff:ff:ff:ff:ff:ff"]]},
            "network.vlan.id":"absent","l2_priority":"absent",
            "source.ip":ip,"destination.ip":{"known":"203.0.113.8"},
            "network.iana_number":{"known":17},"source.port":{"known":40000},"destination.port":{"known":53},
            "dscp":{"known":0},"ecn":{"known":0},"fragment":{"known":"unfragmented"},
            "tcp_flags":"absent","icmp_type":"absent","icmp_code":"absent","mpls_tc":"absent","encap":[]
        });
        let mut current = original.clone();
        current["source.mac"] = json!("original");
        current["destination.mac"] = json!("original");
        if tunnel {
            current["source.ip"] = json!("original");
        }
        let member = json!({"original":original,"current":current});
        members.push(member.clone());
        let packets = json!({"members":[member]});
        let access = format!("sw/in/{i}");
        ingress.push(
            json!({"packets":packets,"found":true,"device":"sw","interface":i.to_string(),
            "function":access,"resolved_by":"attachment","host_confirmed":true,"provenance":[]}),
        );
        let step = |index: usize,
                    function: &str,
                    kind: &str,
                    input: &Value,
                    output: &Value,
                    next: Option<&str>,
                    reason: Value| {
            json!({"index":index,"function":function,"device":function.split('/').next().unwrap(),
              "kind":kind,"input":input,"output":output,
              "outcome":{"kind":if next.is_some() {"forward"}else{"exit"},"next":next},
              "reason":reason,"provenance":[],"delay":delay,
              "qos":{"dscp":{"value":{"known":0}},"ecn":{"value":{"known":0}},"traffic_class":"unset","drop_precedence":"unset","queue":"unset"},
              "rib_guard":"not_applicable"})
        };
        let mut exiting = packets.clone();
        let (function, kind, reason) = if tunnel {
            let outer = &mut exiting["members"][0]["current"];
            outer["inner"] = current;
            outer["source.ip"] = json!({"known":"198.51.100.1"});
            outer["destination.ip"] = json!({"known":"198.51.100.2"});
            outer["source.port"] = json!({"known":51820});
            outer["destination.port"] = json!({"known":51820});
            outer["encap"] = json!([{"kind":"wireguard","src":{"known":"198.51.100.1"},"dst":{"known":"198.51.100.2"}}]);
            (
                "edge/wireguard/wg0",
                "encapsulation",
                json!({"code":"encapsulated","detail":"WireGuard wg0"}),
            )
        } else {
            (
                "spine1/route",
                "route_lookup",
                json!({"code":"routed","detail":"203.0.113.0/24 via edge"}),
            )
        };
        let steps = [
            step(
                0,
                &access,
                "ingress",
                &packets,
                &packets,
                Some(function),
                json!({"code":"passed","detail":format!("enter sw on {i}")}),
            ),
            step(
                1,
                function,
                kind,
                &packets,
                &exiting,
                Some("edge/out/wan"),
                reason,
            ),
            step(
                2,
                "edge/out/wan",
                "egress",
                &exiting,
                &exiting,
                None,
                verdict["reason"].clone(),
            ),
        ];
        branches.push(
            json!({"index":i,"verdict":verdict,"packets":exiting,"delay":delay,"steps":steps}),
        );
    }
    let input = json!({"members":members});
    let tunnel = members.remove(7);
    let query = rsim_cli::args::set_query(
        json!({"topology":"edge-exits","source.ip":sources.join(","),
        "destination.ip":"203.0.113.8/32","network.transport":"udp","source.port":"40000",
        "destination.port":"53","reply":false,"unstated":"defaults"})
        .as_object()
        .unwrap(),
        &[],
    )
    .unwrap()
    .echo();
    json!({"rsim_json":2,"kind":"set_answer","topology":"edge-exits",
      "twin":rsim_contract::twin::TwinJson::builtin("edge-exits").unwrap(),"query":query,
      "answer":{"mode":"set","input":input,"ingress":ingress,"branches":branches,"replies":[],
        "summary":[{"packets":input,"result":{"kind":"same","verdict_kind":"exit","verdict":verdict}}],
        "forwarding_groups":[
          {"branches":direct,"packets":{"members":members},"tunnels":[]},
          {"branches":[7],"packets":{"members":[tunnel]},"tunnels":["edge/wireguard/wg0"]}]}})
}

pub(super) fn grouped_trace() -> (App, Api) {
    opened_file(grouped_exit(), false)
}

#[test]
fn forwarding_groups_open_the_original_paths_in_both_forms() {
    let file = grouped_exit();
    let brief = serde_json::from_slice::<SetBriefOut>(&body(&file, "steps")).unwrap();
    for data in [file.clone(), serde_json::to_value(&brief).unwrap()] {
        let (mut app, api) = opened_file(data, false);
        let q = app.query.as_ref().unwrap();
        assert_eq!(q.group_rows().len(), 2);
        assert_eq!(q.group_rows(), Answer::from_brief(&brief.answer).groups);
        assert_eq!(
            q.group_rows()[0].branches,
            (0..22).filter(|i| *i != 7).collect::<Vec<_>>()
        );
        assert_eq!(q.group_rows()[1].branches, [7]);
        assert_eq!(q.group_rows()[0].originals.len(), 21);
        assert_eq!(q.group_rows()[1].originals.len(), 1);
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
        assert_eq!(q.hop_at(2).unwrap().0.outcome, "exit");
    }
    for case in ["cut", "duplicate", "omitted"] {
        let mut malformed = file.clone();
        let answer = &mut malformed["answer"];
        match case {
            "cut" => answer["branches_cut"] = json!({"listed":22,"total":25}),
            "duplicate" => answer["forwarding_groups"][1]["branches"] = json!([7, 8]),
            _ => {
                answer["forwarding_groups"][0]["branches"]
                    .as_array_mut()
                    .unwrap()
                    .pop();
            }
        }
        let brief: Value = serde_json::from_slice(&body(&malformed, "steps")).unwrap();
        for data in [malformed, brief] {
            let (app, _) = opened_file(data, false);
            let q = app.query.as_ref().unwrap();
            assert!(q.group_rows().is_empty(), "{case}");
            assert_eq!(q.path_rows().len(), 22, "{case}");
            if case == "cut" {
                assert_eq!(q.result_rows()[0].listing(), "22 of 25 paths listed");
            }
        }
    }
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
