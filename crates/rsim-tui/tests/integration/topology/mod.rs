//! The topology view on the fixture `leaf-spine`, on the paths of a query,
//! on a link-down layer of the OSPF triangle of `fixture_store.rs` and on a
//! scope of more than 300 devices.

mod query;

use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use rsim_tui::app::{App, Focus, Job, LineKind, Screen};
use rsim_tui::client::{Api, Reply, Transport};
use rsim_tui::frame::Tab;
use rsim_tui::layout::LinkKind;
use rsim_tui::topology::{MAX_DRAWN, Source};
use serde_json::{Value, json};

use crate::common::*;

/// The path query of the stored answer `leaf-spine`: 2 paths, through
/// `spine1` and through `spine2`.
const PATH: &str = "path --source.ip 10.1.0.10 --destination.ip 10.2.0.10 --network.transport tcp --source.port 40000 --destination.port 22";

/// The path query from the LAN of r1 to the LAN of r2 on the OSPF triangle.
const TRIANGLE: &str = "path --ingress r1/Ethernet1/3 --source.ip 203.0.113.10 --destination.ip 203.0.113.74 --network.transport tcp --source.port 40000 --destination.port 22 --no-reply";

/// The card ids of each row of the layout, from the top.
fn rows_of(a: &App) -> Vec<Vec<String>> {
    let l = a.topology.as_ref().unwrap().layout.as_ref().unwrap();
    let mut out: Vec<(i32, Vec<String>)> = Vec::new();
    for c in &l.cards {
        match out.last_mut() {
            Some((y, ids)) if *y == c.y => ids.push(c.id.clone()),
            _ => out.push((c.y, vec![c.id.clone()])),
        }
    }
    out.into_iter().map(|(_, ids)| ids).collect()
}

/// The links of the layout, each as its 2 card ids in order and its kind.
fn links_of(a: &App) -> Vec<(String, String, LinkKind)> {
    let l = a.topology.as_ref().unwrap().layout.as_ref().unwrap();
    let mut out: Vec<(String, String, LinkKind)> = l
        .links
        .iter()
        .map(|k| {
            let (x, y) = (&l.cards[k.a].id, &l.cards[k.b].id);
            let (x, y) = if x <= y { (x, y) } else { (y, x) };
            (x.clone(), y.clone(), k.kind)
        })
        .collect();
    out.sort();
    out
}

fn link(a: &str, b: &str, kind: LinkKind) -> (String, String, LinkKind) {
    (a.to_string(), b.to_string(), kind)
}

/// The cell of the first cell of a text in a frame.
fn find(buf: &Buffer, text: &str) -> (u16, u16) {
    let a = buf.area;
    let chars: Vec<String> = text.chars().map(|c| c.to_string()).collect();
    for y in a.y..a.bottom() {
        let row: Vec<&str> = (a.x..a.right())
            .map(|x| buf.cell((x, y)).unwrap().symbol())
            .collect();
        for x in 0..row.len().saturating_sub(chars.len()) {
            if chars.iter().enumerate().all(|(i, c)| row[x + i] == c) {
                return (a.x + x as u16, y);
            }
        }
    }
    panic!("{text} is not in the frame");
}

fn mouse(kind: MouseEventKind, column: u16, row: u16) -> MouseEvent {
    MouseEvent {
        kind,
        column,
        row,
        modifiers: KeyModifiers::NONE,
    }
}

#[test]
fn the_topology_of_leaf_spine_has_the_spines_above_the_leaves() {
    crate::cases::check!(
        the_topology_of_leaf_spine_has_the_spines_above_the_leaves_case,
        the_layout_is_the_same_in_2_runs,
    );
}

fn the_topology_of_leaf_spine_has_the_spines_above_the_leaves_case() {
    let (mut a, _) = after(false, "topology");
    assert_eq!(a.screen, Screen::Topology);
    assert_eq!(
        rows_of(&a),
        [
            vec!["spine1", "spine2"],
            vec!["leaf1", "leaf2", "leaf3", "leaf4"]
        ]
    );
    let links = links_of(&a);
    assert_eq!(links.len(), 8);
    assert!(links.iter().all(|(_, _, k)| *k == LinkKind::Plain));
    check("topology-leaf-spine", &draw(&mut a, 100, 20));
}

fn the_layout_is_the_same_in_2_runs() {
    let (a, _) = after(false, "topology");
    let (b, _) = after(false, "topology");
    let layout = |x: &App| x.topology.as_ref().unwrap().layout.clone().unwrap();
    assert_eq!(layout(&a), layout(&b));
}

#[test]
fn around_and_hops_are_the_parameters_of_the_route() {
    crate::cases::check!(
        around_and_hops_are_the_parameters_of_the_route_case,
        the_topology_command_refuses_hops_with_no_device_around,
    );
}

fn around_and_hops_are_the_parameters_of_the_route_case() {
    let (mut a, api) = started(false);
    let jobs = a.command("topology --around leaf1 --hops 1");
    let Some(Job::Json { path, query, .. }) = jobs.first() else {
        panic!("{jobs:?}");
    };
    assert_eq!(path, &format!("/v1/twins/{TWIN}/topology"));
    let want: Vec<(String, String)> = [("around", "leaf1"), ("hops", "1"), ("layer", "physical")]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    assert_eq!(query, &want);
    run(&mut a, &api, jobs);
    assert_eq!(a.error, None);
    assert_eq!(rows_of(&a), [vec!["leaf1"], vec!["spine1", "spine2"]]);
    check("topology-around", &draw(&mut a, 100, 20));
}

fn the_topology_command_refuses_hops_with_no_device_around() {
    let (mut a, _) = started(false);
    let jobs = a.command("topology --hops 2");
    assert!(jobs.is_empty());
    assert_eq!(a.error.as_deref(), Some("--hops needs --around"));
}

#[test]
fn the_map_of_a_query_draws_its_paths_in_forward() {
    let (mut a, api) = after(false, PATH);
    command(&mut a, &api, "topology");
    assert_eq!(a.screen, Screen::Topology);
    assert_eq!(a.topology.as_ref().unwrap().source, Source::Query);
    assert_eq!(
        rows_of(&a),
        [
            vec!["source:10.1.0.10"],
            vec!["leaf1"],
            vec!["spine1", "spine2"],
            vec!["leaf2", "leaf3", "leaf4"],
            vec!["end:host2"],
        ]
    );
    let paths: Vec<_> = links_of(&a)
        .into_iter()
        .filter(|(_, _, k)| *k == LinkKind::Path)
        .collect();
    assert_eq!(
        paths,
        [
            link("end:host2", "leaf2", LinkKind::Path),
            link("leaf1", "source:10.1.0.10", LinkKind::Path),
            link("leaf1", "spine1", LinkKind::Path),
            link("leaf1", "spine2", LinkKind::Path),
            link("leaf2", "spine1", LinkKind::Path),
            link("leaf2", "spine2", LinkKind::Path),
        ]
    );
    assert!(links_of(&a).iter().any(|(x, y, k)| (x, y)
        == (&"leaf3".to_string(), &"spine1".to_string())
        && *k == LinkKind::Plain));
    check("topology-query", &draw(&mut a, 100, 24));
    press_run(&mut a, &api, KeyCode::Esc);
    assert_eq!(a.screen, Screen::Query);
    assert!(!a.query.as_ref().unwrap().map);
}

#[test]
fn the_replay_on_the_map_puts_the_mark_on_each_alternative() {
    let (mut a, api) = after(true, PATH);
    command(&mut a, &api, "topology");
    let marks = |a: &App| -> Vec<String> {
        a.query
            .as_ref()
            .unwrap()
            .replay_devices()
            .into_iter()
            .collect()
    };
    press_run(&mut a, &api, KeyCode::Char('p'));
    assert!(a.animating());
    assert_eq!(marks(&a), ["leaf1"]);
    let mut frames = vec![("topology-replay-0".to_string(), draw(&mut a, 100, 24))];
    a.tick(Duration::from_millis(2100));
    assert_eq!(marks(&a), ["spine1", "spine2"]);
    frames.push(("topology-replay-2100".to_string(), draw(&mut a, 100, 24)));
    press_run(&mut a, &api, KeyCode::Char('.'));
    assert!(!a.animating());
    check_all(&frames);
}

#[test]
fn a_link_down_in_a_layer_is_a_dashed_line_in_drop() {
    let dir = folder("topology-layer");
    fixture_store::write_triangle(&dir);
    let (mut a, api) = started_on(Local::with_store(&dir), false);
    command(&mut a, &api, "down r1:Ethernet1/1");
    let jobs = a.command("topology");
    for j in &jobs {
        if let Job::Json { path, query, .. } = j
            && path.ends_with("/topology")
        {
            assert!(query.iter().all(|(k, _)| k != "down"), "{query:?}");
        }
    }
    run(&mut a, &api, jobs);
    assert_eq!(a.error, None);
    assert!(a.scenario.is_some());
    let links = links_of(&a);
    assert!(
        links.contains(&link("r1", "r2", LinkKind::Down)),
        "{links:?}"
    );
    assert!(
        links.contains(&link("r1", "r3", LinkKind::Plain)),
        "{links:?}"
    );
    assert!(
        links.contains(&link("r2", "r3", LinkKind::Plain)),
        "{links:?}"
    );
    let mut frames = vec![("topology-layer".to_string(), draw(&mut a, 100, 20))];
    command(&mut a, &api, TRIANGLE);
    command(&mut a, &api, "topology");
    let links = links_of(&a);
    for l in [
        link("r1", "r2", LinkKind::Down),
        link("r1", "r3", LinkKind::Path),
        link("r2", "r3", LinkKind::Path),
    ] {
        assert!(links.contains(&l), "{links:?}");
    }
    frames.push(("topology-layer-query".to_string(), draw(&mut a, 100, 20)));
    command(&mut a, &api, "up r1:Ethernet1/1");
    assert_eq!(a.screen, Screen::Topology);
    let links = links_of(&a);
    assert!(
        links.iter().all(|(_, _, k)| *k != LinkKind::Down),
        "{links:?}"
    );
    assert!(
        links.contains(&link("r1", "r2", LinkKind::Path)),
        "{links:?}"
    );
    check_all(&frames);
}

/// Pad the unscoped topology to a specified size, leaving device queries intact.
struct Many {
    local: Local,
    count: usize,
}

impl Transport for Many {
    fn get(&self, path: &str, query: &[(String, String)]) -> Result<Reply, String> {
        let mut r = self.local.get(path, query)?;
        let pad = path.ends_with("/topology")
            && !path.contains("/queries/")
            && !query.iter().any(|(k, _)| k == "around");
        if !pad {
            return Ok(r);
        }
        let mut body = Vec::new();
        r.body.read_to_end(&mut body).map_err(|e| e.to_string())?;
        let mut v: Value = serde_json::from_slice(&body).unwrap();
        let nodes = v["nodes"].as_array_mut().unwrap();
        for i in nodes.len()..self.count {
            let id = format!("extra{i:03}");
            nodes.push(json!({
                "id": id,
                "kind": "device",
                "label": id,
                "device": id,
                "functions": 1
            }));
        }
        Ok(Reply {
            status: 200,
            content_type: Some("application/json".into()),
            retry_after: None,
            body: Box::new(std::io::Cursor::new(serde_json::to_vec(&v).unwrap())),
        })
    }

    fn post(&self, path: &str, query: &[(String, String)], body: &[u8]) -> Result<Reply, String> {
        self.local.post(path, query, body)
    }
}

#[test]
fn a_scope_of_more_than_300_devices_does_not_draw_and_shows_the_device_field() {
    assert_eq!(MAX_DRAWN, 300);
    let load = |count| {
        let api = Api::new(Arc::new(Many {
            local: Local::new(),
            count,
        }));
        let mut a = app(false);
        let jobs = a.start();
        run(&mut a, &api, jobs);
        a.select_tab(Tab::Tables);
        command(&mut a, &api, "topology");
        (a, api)
    };
    let (a, _) = load(300);
    let v = a.topology.as_ref().unwrap();
    assert_eq!(v.too_many, None);
    assert_eq!(v.layout.as_ref().unwrap().cards.len(), 300);
    assert_eq!(a.focus, Focus::Main);
    for count in [301, 306] {
        let (mut a, api) = load(count);
        let v = a.topology.as_ref().unwrap();
        assert_eq!(v.too_many, Some(count));
        assert!(v.layout.is_none());
        assert_eq!(a.focus, Focus::Line);
        assert_eq!(a.line.as_ref().unwrap().0, LineKind::Device);
        if count == 306 {
            check("topology-too-many", &draw(&mut a, 100, 12));
        }
        for c in "leaf1".chars() {
            press_run(&mut a, &api, KeyCode::Char(c));
        }
        press_run(&mut a, &api, KeyCode::Enter);
        assert_eq!(a.error, None);
        assert_eq!(a.topology.as_ref().unwrap().too_many, None);
        assert_eq!(rows_of(&a), [vec!["leaf1"], vec!["spine1", "spine2"]]);
    }
}

/// The request handler of `rsim-api` with the 422 of a view of 2400 nodes
/// for each `GET .../topology` with no parameter `around`.
struct TooLarge {
    local: Local,
    problem: Value,
}

impl Transport for TooLarge {
    fn get(&self, path: &str, query: &[(String, String)]) -> Result<Reply, String> {
        let refuse = path.ends_with("/topology")
            && !path.contains("/queries/")
            && !query.iter().any(|(k, _)| k == "around");
        if !refuse {
            return self.local.get(path, query);
        }
        let body = &self.problem;
        Ok(Reply {
            status: 422,
            content_type: Some("application/problem+json".into()),
            retry_after: None,
            body: Box::new(std::io::Cursor::new(serde_json::to_vec(&body).unwrap())),
        })
    }
}

#[test]
fn a_scope_above_the_node_limit_of_the_server_shows_the_device_field() {
    let load = |problem| {
        let api = Api::new(Arc::new(TooLarge {
            local: Local::new(),
            problem,
        }));
        let mut a = app(false);
        let jobs = a.start();
        run(&mut a, &api, jobs);
        a.select_tab(Tab::Tables);
        let jobs = a.command("topology");
        run(&mut a, &api, jobs);
        (a, api)
    };
    let mut body =
        serde_json::to_value(rsim_cli::topology::check_nodes(2400).unwrap_err()).unwrap();
    body["type"] = json!("about:blank");
    body["title"] = json!("Invalid filter");
    body["status"] = json!(422);
    assert_eq!(body["node_count"], 2400);
    assert_eq!(body["code"], "invalid_filter");
    let mut legacy = body.clone();
    legacy.as_object_mut().unwrap().remove("node_count");
    let (old, _) = load(legacy.clone());
    assert_eq!(old.topology.as_ref().unwrap().too_many, Some(2400));
    legacy["detail"] = json!("unknown device r12");
    let (other, _) = load(legacy);
    assert_eq!(other.topology.as_ref().unwrap().too_many, None);
    assert_eq!(other.focus, Focus::Main);
    assert!(other.error.unwrap().contains("r12"));
    body["detail"] = json!("Zu viele Knoten");
    let (mut a, api) = load(body);
    assert_eq!(a.error, None);
    let v = a.topology.as_ref().unwrap();
    assert_eq!(v.too_many, Some(2400));
    assert!(v.layout.is_none());
    assert_eq!(a.focus, Focus::Line);
    assert_eq!(a.line.as_ref().unwrap().0, LineKind::Device);
    for c in "leaf1".chars() {
        press_run(&mut a, &api, KeyCode::Char(c));
    }
    press_run(&mut a, &api, KeyCode::Enter);
    assert_eq!(a.error, None);
    assert_eq!(a.topology.as_ref().unwrap().too_many, None);
    assert_eq!(rows_of(&a), [vec!["leaf1"], vec!["spine1", "spine2"]]);
}

#[test]
fn a_click_selects_a_device_a_drag_moves_the_view_and_enter_opens_the_device() {
    let (mut a, api) = after(false, "topology");
    let buf = draw(&mut a, 100, 20);
    let (x, y) = find(&buf, "spine1");
    a.mouse(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    let v = a.topology.as_ref().unwrap();
    let l = v.layout.as_ref().unwrap();
    assert_eq!(l.cards[v.selected.unwrap()].id, "spine1");
    let before = v.pan_in(v.area);
    a.mouse(mouse(MouseEventKind::Drag(MouseButton::Left), x - 6, y + 2));
    a.mouse(mouse(MouseEventKind::Up(MouseButton::Left), x - 6, y + 2));
    let v = a.topology.as_ref().unwrap();
    assert_eq!(v.pan, Some((before.0 + 6, before.1 - 2)));
    assert_eq!(v.drag, None);
    check("topology-drag", &draw(&mut a, 100, 20));
    press_run(&mut a, &api, KeyCode::Enter);
    assert_eq!(a.screen, Screen::Table);
    let view = a.view.as_ref().unwrap();
    assert_eq!(view.table, "devices");
    assert_eq!(
        view.sel.filters,
        [("device".to_string(), "spine1".to_string())]
    );
}

#[test]
fn down_selects_the_cards_in_the_order_of_the_rows() {
    let (mut a, api) = after(false, "topology");
    let selected = |a: &App| {
        let v = a.topology.as_ref().unwrap();
        v.selected
            .map(|i| v.layout.as_ref().unwrap().cards[i].id.clone())
    };
    assert_eq!(selected(&a), None);
    press_run(&mut a, &api, KeyCode::Down);
    assert_eq!(selected(&a).as_deref(), Some("spine1"));
    press_run(&mut a, &api, KeyCode::Down);
    press_run(&mut a, &api, KeyCode::Down);
    assert_eq!(selected(&a).as_deref(), Some("leaf1"));
    press_run(&mut a, &api, KeyCode::End);
    assert_eq!(selected(&a).as_deref(), Some("leaf4"));
    press_run(&mut a, &api, KeyCode::Esc);
    assert_eq!(a.screen, Screen::Tables);
}

#[test]
fn the_device_panel_shows_the_selected_device() {
    let (mut a, api) = after(false, "topology");
    press_run(&mut a, &api, KeyCode::Down);
    assert!(a.topology.as_ref().unwrap().card.is_none());
    assert!(a.tick(Duration::from_millis(199)).is_empty());
    let jobs = a.tick(Duration::from_millis(1));
    assert_eq!(jobs.len(), 2);
    run(&mut a, &api, jobs);
    let card = a.topology.as_ref().unwrap().card.as_ref().unwrap();
    assert_eq!(card.device, "spine1");
    assert_eq!(card.facts.as_deref(), Some([].as_slice()));
    assert_eq!(card.interfaces.as_deref(), Some([].as_slice()));
    check("topology-card", &draw(&mut a, 140, 40));

    // The built-in twin lacks inventory data. Use a collected switch for a
    // partial response, then return to the same switch to retry the read.
    let dir = folder("topology-device");
    fixture_store::write_triangle(&dir);
    let (mut a, api) = started_on(Local::with_store(&dir), false);
    command(&mut a, &api, "topology --around r1 --hops 1");
    press_run(&mut a, &api, KeyCode::Down);
    let jobs = a.tick(Duration::from_millis(200));
    assert_eq!(jobs.len(), 2);
    for job in jobs {
        let Job::Json { id, path, query } = &job else {
            panic!("{job:?}")
        };
        assert!(query.contains(&("device".into(), "r1".into())));
        if path.ends_with("/interfaces/rows") {
            a.done(rsim_tui::app::Done::Json {
                id: *id,
                result: Err(rsim_tui::client::ApiError::Failed("interrupted".into())),
            });
        } else {
            run(&mut a, &api, vec![job]);
        }
    }
    let partial = a.topology.as_ref().unwrap().card.as_ref().unwrap();
    assert_eq!(partial.device, "r1");
    assert!(
        partial
            .facts
            .as_ref()
            .unwrap()
            .contains(&("vendor".into(), "nxos".into())),
        "{partial:?}"
    );
    assert!(partial.interfaces.is_none());
    assert_eq!(partial.issues.len(), 1);
    assert!(partial.issues[0].contains("interrupted"));
    press_run(&mut a, &api, KeyCode::Down);
    press_run(&mut a, &api, KeyCode::Up);
    assert!(a.tick(Duration::from_millis(199)).is_empty());
    let jobs = a.tick(Duration::from_millis(1));
    assert_eq!(jobs.len(), 2);
    run(&mut a, &api, jobs);
    let card = a.topology.as_ref().unwrap().card.as_ref().unwrap();
    assert_eq!(card.device, "r1");
    assert!(card.issues.is_empty());
    assert!(
        card.interfaces
            .as_ref()
            .unwrap()
            .iter()
            .any(|r| r[0] == "Ethernet1/1" && r[2] == "r2" && r[3] == "Ethernet1/1"),
        "{card:?}"
    );
}

#[test]
fn n_turns_the_neighbours_of_the_map_of_a_query_off_and_on() {
    let (mut a, api) = after(false, PATH);
    command(&mut a, &api, "topology");
    let rows = rows_of(&a);
    let all = links_of(&a);
    let path = vec![
        link("end:host2", "leaf2", LinkKind::Path),
        link("leaf1", "source:10.1.0.10", LinkKind::Path),
        link("leaf1", "spine1", LinkKind::Path),
        link("leaf1", "spine2", LinkKind::Path),
        link("leaf2", "spine1", LinkKind::Path),
        link("leaf2", "spine2", LinkKind::Path),
    ];
    assert_eq!(rows[3], ["leaf2", "leaf3", "leaf4"]);
    assert_eq!(
        all.iter()
            .filter(|(_, _, k)| *k == LinkKind::Path)
            .cloned()
            .collect::<Vec<_>>(),
        path
    );
    press_run(&mut a, &api, KeyCode::Char('n'));
    assert_eq!(
        rows_of(&a),
        [
            vec!["source:10.1.0.10"],
            vec!["leaf1"],
            vec!["spine1", "spine2"],
            vec!["leaf2"],
            vec!["end:host2"],
        ]
    );
    assert_eq!(links_of(&a), path);
    press_run(&mut a, &api, KeyCode::Char('n'));
    assert_eq!(rows_of(&a), rows);
    assert_eq!(links_of(&a), all);
}

#[test]
fn plus_and_minus_change_the_hops_of_a_scope_around_a_device() {
    let (mut a, api) = after(false, "topology --around leaf1 --hops 1");
    let hops = |a: &App| match &a.topology.as_ref().unwrap().source {
        Source::Twin(s) => s.hops,
        Source::Query => None,
    };
    let initial = rows_of(&a);
    assert_eq!(initial, [vec!["leaf1"], vec!["spine1", "spine2"]]);
    press_run(&mut a, &api, KeyCode::Char('+'));
    assert_eq!(hops(&a), Some(2));
    assert_eq!(
        rows_of(&a),
        [
            vec!["leaf1"],
            vec!["spine1", "spine2"],
            vec!["leaf2", "leaf3", "leaf4"]
        ]
    );
    for _ in 0..2 {
        press_run(&mut a, &api, KeyCode::Char('-'));
        assert_eq!(hops(&a), Some(1));
        assert_eq!(rows_of(&a), initial);
    }
}

#[test]
fn the_map_of_a_group_member_marks_only_its_raw_path() {
    use rsim_tui::answer::PathRef;
    use rsim_tui::app::Done;
    let (mut app, api) = crate::query::grouped_trace();
    let groups = app.query.as_ref().unwrap().group_rows();
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[1].branches, [7]);
    assert!(groups[1].originals[0].contains("192.0.2.44/31"));
    press_run(&mut app, &api, KeyCode::Down);
    press_run(&mut app, &api, KeyCode::Enter);
    let at = PathRef {
        forward: 7,
        reply: None,
    };
    assert_eq!(app.query.as_ref().unwrap().selected_path(), Some(at));
    // The remaining paths traverse spine1. Only raw branch 7 uses sw to edge.
    let direct = (0..22).filter(|i| *i != 7).collect::<Vec<_>>();
    let edge = |from: &str, to: &str, branches: &[usize]| {
        json!({"id":format!("{from}-{to}"),
        "from":from,"to":to,"layer":"physical","facts":{},"provenance":[],"claims":{},"branches":branches})
    };
    let twin = rsim_contract::twin::TwinJson::builtin("edge-exits").unwrap();
    let mut jobs = app.command("topology");
    let mut requests = Vec::new();
    while let Some(job) = jobs.pop() {
        let Job::Json {
            id, path, query, ..
        } = job
        else {
            panic!()
        };
        let value = if path.ends_with("/devices/rows") {
            requests.push("hosts");
            json!({"twin":twin,"columns":["device"],"rows":[],"total":0})
        } else {
            let drawing = path.contains("/queries/");
            assert!(path.ends_with("/topology"));
            if drawing {
                requests.push("drawing");
            } else {
                requests.push("around");
                assert_eq!(
                    query
                        .iter()
                        .filter(|(k, _)| k == "around")
                        .map(|(_, v)| v.as_str())
                        .collect::<Vec<_>>(),
                    ["edge", "sw"]
                );
            }
            let nodes = ["sw", "spine1", "edge"]
                .map(|d| json!({"kind":"device","id":d,"device":d,"label":d}));
            let edges = if drawing {
                [
                    edge("sw", "spine1", &direct),
                    edge("spine1", "edge", &direct),
                    edge("sw", "edge", &[7]),
                ]
            } else {
                [
                    edge("sw", "spine1", &[]),
                    edge("spine1", "edge", &[]),
                    edge("sw", "edge", &[]),
                ]
            };
            json!({"rsim_json":2,"kind":if drawing {"path_drawing"}else{"topology"},"topology":"edge-exits",
                "twin":twin,"level":"device","layers":["physical"],"nodes":nodes,"edges":edges})
        };
        jobs.extend(app.done(Done::Json {
            id,
            result: Ok(value),
        }));
    }
    assert_eq!(requests, ["hosts", "drawing", "around"]);
    assert_eq!(app.error, None);
    let paths: Vec<_> = links_of(&app)
        .into_iter()
        .filter(|(_, _, k)| *k == LinkKind::Path)
        .collect();
    assert_eq!(
        paths,
        [
            link("edge", "end:exit wan", LinkKind::Path),
            link("edge", "sw", LinkKind::Path),
            link("source:192.0.2.43/32, 192.0.2.44/31", "sw", LinkKind::Path),
        ]
    );
    for expected in ["sw", "edge", "edge"] {
        press_run(&mut app, &api, KeyCode::Char('.'));
        let q = app.query.as_ref().unwrap();
        assert_eq!(q.replay_devices(), [expected.to_string()].into());
        assert!(q.replay_on(at));
        assert!(!q.replay_on(PathRef {
            forward: 0,
            reply: None
        }));
        assert!(!q.replay_on(PathRef {
            forward: 8,
            reply: None
        }));
    }
}

#[test]
fn changing_device_discards_old_facts_and_reports_partial_interfaces() {
    use rsim_tui::app::{Done, run};
    let (mut a, api) = after(false, "topology");
    press_run(&mut a, &api, KeyCode::Down);
    let late = a.tick(Duration::from_millis(250));
    assert_eq!(late.len(), 2);
    press_run(&mut a, &api, KeyCode::Down);
    assert!(a.topology.as_ref().unwrap().card.is_none());
    let jobs = a.tick(Duration::from_millis(250));
    assert_eq!(jobs.len(), 2);
    for job in jobs {
        let partial = matches!(&job, Job::Json { path, .. } if path.contains("/interfaces/"));
        let mut response = run(&api, job);
        if partial && let Done::Json { result: Ok(v), .. } = &mut response {
            v["total"] = json!(101);
            v["next_cursor"] = json!("next");
        }
        a.done(response);
    }
    let current = a.topology.as_ref().unwrap().card.clone().unwrap();
    assert_eq!(current.device, "spine2");
    assert!(current.facts.is_some());
    assert!(current.issues[0].contains("of 101 rows"));
    for job in late {
        a.done(run(&api, job));
    }
    assert_eq!(a.topology.as_ref().unwrap().card.as_ref(), Some(&current));
}

#[test]
fn an_optional_topology_failure_is_visible_and_a_late_one_is_ignored() {
    use rsim_tui::app::Done;
    let (mut a, api) = started(false);
    let first = a.command("topology");
    let next = a.command("topology");
    for job in next {
        if let Job::Json { id, path, .. } = &job
            && path.contains("/devices/")
        {
            a.done(Done::Json {
                id: *id,
                result: Err(rsim_tui::client::ApiError::Failed("refused".into())),
            });
        } else {
            run(&mut a, &api, vec![job]);
        }
    }
    for job in first {
        let Job::Json { id, .. } = job else {
            panic!("expected topology")
        };
        a.done(Done::Json {
            id,
            result: Err(rsim_tui::client::ApiError::Failed("late".into())),
        });
    }
    let view = a.topology.as_ref().unwrap();
    assert!(view.layout.is_some());
    assert_eq!(view.issues.len(), 1);
    assert!(view.issues[0].contains("Hosts unavailable"));
    assert!(view.issues[0].contains("refused"));
    assert!(a.error.is_none());
}
