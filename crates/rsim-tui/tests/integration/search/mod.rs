//! The search view on the fixtures `leaf-spine` and `mini-enterprise`: the
//! groups of an address, a prefix, a MAC address, a device name and a text,
//! the open of a group, a filter and a row, and the same answer in 2 runs.

use ratatui::crossterm::event::KeyCode;
use rsim_contract::table::SearchOp;
use rsim_tui::app::{App, Focus, Job, LineKind, Screen};
use rsim_tui::command::Form;
use rsim_tui::search::SearchLine;

use crate::common::*;

/// A group as its table, its filters with their row counts, and its total.
type Group = (String, Vec<(String, SearchOp, usize)>, usize);

fn groups(a: &App) -> Vec<Group> {
    a.search
        .as_ref()
        .unwrap()
        .out
        .as_ref()
        .unwrap()
        .groups
        .iter()
        .map(|g| {
            (
                g.table.clone(),
                g.filters
                    .iter()
                    .map(|f| (f.column.clone(), f.op, f.rows))
                    .collect(),
                g.total,
            )
        })
        .collect()
}

fn group(table: &str, filters: &[(&str, SearchOp, usize)], total: usize) -> Group {
    (
        table.to_string(),
        filters
            .iter()
            .map(|(c, op, n)| (c.to_string(), *op, *n))
            .collect(),
        total,
    )
}

/// The index of a line of the search view.
fn line_at(a: &App, line: SearchLine) -> usize {
    let s = a.search.as_ref().unwrap();
    s.lines().iter().position(|l| *l == line).unwrap()
}

/// The filters of the table view.
fn filters(a: &App) -> Vec<(String, String)> {
    a.view.as_ref().unwrap().sel.filters.clone()
}

fn pair(k: &str, v: &str) -> (String, String) {
    (k.to_string(), v.to_string())
}

#[test]
fn slash_in_the_table_list_opens_the_search_of_a_text() {
    use SearchOp::*;
    let (mut a, api) = started(false);
    let mut frames = vec![("search-table-list".to_string(), draw(&mut a, 100, 12))];
    press_run(&mut a, &api, KeyCode::Char('/'));
    assert_eq!(a.focus, Focus::Line);
    assert_eq!(
        a.line.as_ref().map(|(k, e)| (*k, e.text.as_str())),
        Some((LineKind::Command, "search "))
    );
    for c in "leaf1".chars() {
        press_run(&mut a, &api, KeyCode::Char(c));
    }
    frames.push(("search-line".to_string(), draw(&mut a, 100, 12)));
    press_run(&mut a, &api, KeyCode::Enter);
    assert_eq!(a.error, None);
    assert_eq!(a.screen, Screen::Search);
    assert_eq!(a.focus, Focus::Main);
    assert_eq!(
        groups(&a),
        [
            group("devices", &[("device", Eq, 1)], 1),
            group("functions", &[("device", Eq, 11)], 11),
            group("attachments", &[("device", Eq, 1)], 1),
            group("edge-interfaces", &[("device", Eq, 1)], 1),
            group("fib", &[("device", Eq, 8)], 8),
            group("links", &[("device", Eq, 2), ("peer_device", Eq, 2)], 4),
        ]
    );
    frames.push(("search-text".to_string(), draw(&mut a, 140, 40)));
    press_run(&mut a, &api, KeyCode::Esc);
    assert_eq!(a.screen, Screen::Tables);
    check_all(&frames);
}

#[test]
fn a_search_gives_the_groups_of_an_address_a_prefix_and_a_mac_address() {
    use SearchOp::*;
    let (mut a, api) = started(false);
    command(&mut a, &api, "search 10.1.0.10");
    assert_eq!(
        groups(&a),
        [
            group("endpoints", &[("addresses", Eq, 1)], 1),
            group("attachments", &[("address", Eq, 1)], 1),
            group("fib", &[("prefix", Lpm, 4)], 4),
        ]
    );
    let address = draw(&mut a, 140, 24);
    command(&mut a, &api, "search 10.2.0.0/16");
    assert_eq!(
        groups(&a),
        [
            group("endpoints", &[("addresses", InPrefix, 1)], 1),
            group("attachments", &[("address", InPrefix, 1)], 1),
            group("edge-interfaces", &[("networks", InPrefix, 1)], 1),
            group("fib", &[("prefix", InPrefix, 4)], 4),
        ]
    );
    command(&mut a, &api, "search 02:00:00:00:00:10");
    assert!(groups(&a).is_empty());
    let empty = draw(&mut a, 100, 10);
    assert!(rows(&empty).join("\n").contains("no match"));
    check_all(&[
        ("search-address".to_string(), address),
        ("search-empty".to_string(), empty),
    ]);
}

#[test]
fn a_search_on_mini_enterprise_gives_the_groups_of_a_device_and_a_text() {
    use SearchOp::*;
    let (mut a, api) = started(false);
    command(&mut a, &api, "twin builtin.mini-enterprise");
    command(&mut a, &api, "search device:fra01-core-01");
    assert_eq!(
        groups(&a),
        [
            group("devices", &[("device", Eq, 1)], 1),
            group("functions", &[("device", Eq, 8)], 8),
            group("attachments", &[("device", Eq, 1)], 1),
            group("edge-interfaces", &[("device", Eq, 1)], 1),
            group("fib", &[("device", Eq, 4)], 4),
            group("links", &[("device", Eq, 1), ("peer_device", Eq, 1)], 2),
        ]
    );
    command(&mut a, &api, "search dns");
    assert_eq!(
        groups(&a),
        [
            group("endpoints", &[("endpoint", Contains, 1)], 1),
            group("attachments", &[("host", Contains, 1)], 1),
        ]
    );
    check("search-contains", &draw(&mut a, 140, 16));
}

#[test]
fn two_runs_of_a_search_give_the_same_answer() {
    let (mut a, api) = started(false);
    let mut runs = Vec::new();
    for attempt in 0..2 {
        if attempt == 1 {
            command(&mut a, &api, "search leaf1");
            assert_eq!(
                groups(&a)[0],
                group("devices", &[("device", SearchOp::Eq, 1)], 1)
            );
        }
        command(&mut a, &api, "search spine");
        let out = a.search.as_ref().unwrap().out.as_ref().unwrap();
        assert_eq!(out.q, "spine");
        assert_eq!(
            out.groups
                .iter()
                .map(|g| g.table.as_str())
                .collect::<Vec<_>>(),
            ["devices", "functions", "fib", "links"]
        );
        let devices = &out.groups[0];
        let device = devices.columns.iter().position(|c| c == "device").unwrap();
        assert_eq!(
            devices
                .rows
                .iter()
                .map(|r| r[device].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["spine1", "spine2"]
        );
        runs.push(serde_json::to_string(out).unwrap());
    }
    assert_eq!(runs[0], runs[1]);
}

#[test]
fn enter_on_a_group_opens_the_table_with_the_filter_of_the_search() {
    let (mut a, api) = after(false, "search leaf1");
    press_run(&mut a, &api, KeyCode::Enter);
    let v = a.view.as_ref().unwrap();
    assert_eq!(a.screen, Screen::Table);
    assert_eq!((v.table.as_str(), &v.form), ("devices", &Form::Show));
    assert_eq!(filters(&a), [pair("device", "leaf1")]);
    press_run(&mut a, &api, KeyCode::Esc);
    assert_eq!(a.screen, Screen::Search);

    let at = line_at(
        &a,
        SearchLine::Filter {
            group: 5,
            filter: 1,
        },
    );
    a.search.as_mut().unwrap().selected = at;
    press_run(&mut a, &api, KeyCode::Enter);
    assert_eq!(a.view.as_ref().unwrap().table, "links");
    assert_eq!(filters(&a), [pair("peer_device", "leaf1")]);
    let g = a.view.as_ref().unwrap().grid.as_ref().unwrap();
    assert_eq!(g.total, Some(2));
    let filter = draw(&mut a, 140, 12);

    command(&mut a, &api, "search spine");
    assert_eq!(a.search.as_ref().unwrap().back, Screen::Table);
    press_run(&mut a, &api, KeyCode::Esc);
    assert_eq!(a.screen, Screen::Table);
    press_run(&mut a, &api, KeyCode::Esc);
    assert_eq!(a.screen, Screen::Tables);
    check("search-filter", &filter);
}

#[test]
fn a_filter_of_an_op_opens_the_table_with_the_op() {
    let (mut a, api) = after(false, "search spine");
    let at = line_at(
        &a,
        SearchLine::Filter {
            group: 1,
            filter: 0,
        },
    );
    a.search.as_mut().unwrap().selected = at;
    press_run(&mut a, &api, KeyCode::Enter);
    assert_eq!(a.error, None);
    assert_eq!(a.view.as_ref().unwrap().table, "functions");
    assert_eq!(filters(&a), [pair("function.contains", "spine")]);
    let g = a.view.as_ref().unwrap().grid.as_ref().unwrap();
    assert_eq!(g.total, Some(23));

    command(&mut a, &api, "search 10.1.0.10");
    let at = line_at(&a, SearchLine::Head { group: 2 });
    a.search.as_mut().unwrap().selected = at;
    press_run(&mut a, &api, KeyCode::Enter);
    assert_eq!(a.error, None);
    let v = a.view.as_ref().unwrap();
    assert_eq!(v.table, "fib");
    assert_eq!(
        v.form,
        Form::Lpm {
            address: "10.1.0.10".into(),
            column: Some("prefix".into()),
        }
    );
    assert!(filters(&a).is_empty());
    assert!(!v.grid.as_ref().unwrap().rows.is_empty());
    let lpm = draw(&mut a, 140, 14);

    command(&mut a, &api, "search 10.2.0.0/16");
    let at = line_at(&a, SearchLine::Head { group: 3 });
    a.search.as_mut().unwrap().selected = at;
    press_run(&mut a, &api, KeyCode::Enter);
    assert_eq!(filters(&a), [pair("prefix.in_prefix", "10.2.0.0/16")]);
    let g = a.view.as_ref().unwrap().grid.as_ref().unwrap();
    assert_eq!(g.total, Some(4));
    check("search-lpm", &lpm);
}

#[test]
fn enter_on_a_row_opens_the_row_in_its_table() {
    let (mut a, api) = after(false, "search leaf1");
    press_run(&mut a, &api, KeyCode::Down);
    assert_eq!(
        a.search.as_ref().unwrap().line(),
        Some(SearchLine::Filter {
            group: 0,
            filter: 0
        })
    );
    press_run(&mut a, &api, KeyCode::Down);
    assert_eq!(
        a.search.as_ref().unwrap().line(),
        Some(SearchLine::Row { group: 0, row: 0 })
    );
    let selected = draw(&mut a, 140, 16);
    press_run(&mut a, &api, KeyCode::Enter);
    assert_eq!(a.error, None);
    assert_eq!(a.screen, Screen::Table);
    assert_eq!(a.view.as_ref().unwrap().table, "devices");
    assert_eq!(filters(&a), [pair("device", "leaf1")]);
    assert_eq!(a.focus, Focus::Panel);
    assert_eq!(a.panel.as_ref().unwrap().title, "leaf1");
    let panel = draw(&mut a, 140, 20);
    press_run(&mut a, &api, KeyCode::Esc);
    assert_eq!(a.focus, Focus::Main);
    press_run(&mut a, &api, KeyCode::Esc);
    assert_eq!(a.screen, Screen::Search);

    let at = line_at(&a, SearchLine::Row { group: 4, row: 0 });
    a.search.as_mut().unwrap().selected = at;
    let s = a.search.as_ref().unwrap().out.clone().unwrap();
    let fib = &s.groups[4];
    press_run(&mut a, &api, KeyCode::Enter);
    assert_eq!(a.error, None);
    let view = a.view.as_ref().unwrap();
    assert_eq!(view.table, "fib");
    assert_eq!(
        filters(&a),
        [
            pair("device", "leaf1"),
            pair("vrf", "default"),
            pair("prefix", "192.0.2.1/32"),
            pair("function", "leaf1/route")
        ]
    );
    assert_eq!(view.grid.as_ref().unwrap().rows[view.row], fib.rows[0]);
    let mut typed = fib.clone();
    typed.columns = ["index", "optional", "active", "tags"]
        .map(str::to_string)
        .to_vec();
    let row = [
        serde_json::json!(17),
        serde_json::Value::Null,
        serde_json::json!(false),
        serde_json::json!(["blue"]),
    ];
    let keys = ["active", "tags", "optional", "index", "missing"].map(str::to_string);
    let view = rsim_tui::search::row_view(&typed, &row, &keys);
    assert!(view.open_row);
    assert_eq!(
        view.sel.filters,
        [pair("active", "false"), pair("index", "17")]
    );
    assert_eq!(a.focus, Focus::Panel);
    check_all(&[
        ("search-row-selected".to_string(), selected),
        ("search-row".to_string(), panel),
    ]);
}

#[test]
fn the_search_sends_the_link_down_layers_and_refuses_a_wrong_text() {
    let (mut a, api) = started(false);
    a.layers = vec!["leaf1:eth1".into()];
    let jobs = a.command("search leaf1");
    let Some(Job::Json { path, query, .. }) = jobs.first() else {
        panic!("{jobs:?}");
    };
    assert_eq!(path, "/v1/twins/builtin.leaf-spine/search");
    assert_eq!(query, &[pair("q", "leaf1"), pair("down", "leaf1:eth1")]);
    a.layers.clear();

    let jobs = a.command("search");
    assert!(jobs.is_empty());
    assert_eq!(a.error.as_deref(), Some("search needs a text"));
    let jobs = a.command("search ip:leaf1");
    run(&mut a, &api, jobs);
    assert!(
        a.error.as_deref().is_some_and(|e| e.contains("leaf1")),
        "{:?}",
        a.error
    );
    let dir = folder("search-layers");
    fixture_store::write_triangle(&dir);
    let (mut a, api) = started_on(Local::with_store(&dir), false);
    let base = a.pinned.clone().unwrap();
    a.layers = vec!["r1:Ethernet1/1".into(), "r2:Ethernet1/2".into()];
    let jobs = a.command("search r1");
    let [Job::Json { path, query, .. }] = jobs.as_slice() else {
        panic!("{jobs:?}")
    };
    assert_eq!(path, &format!("/v1/twins/{base}/search"));
    assert_eq!(
        query,
        &[
            pair("q", "r1"),
            pair("down", "r1:Ethernet1/1"),
            pair("down", "r2:Ethernet1/2")
        ]
    );
    run(&mut a, &api, jobs);
    assert_eq!(a.error, None);
    let out = a.search.as_ref().unwrap().out.as_ref().unwrap();
    let twin = rsim_contract::twin::TwinJson::scenario(
        rsim_contract::twin::snapshot_second(&base).unwrap() * 1000,
        vec![
            "link-down r1:Ethernet1/1".into(),
            "link-down r2:Ethernet1/2".into(),
        ],
    );
    assert_eq!(out.twin.id, twin.id);
    assert_eq!(out.twin.base, base);
    assert_eq!(out.twin.layers, twin.layers);
    assert_eq!(out.groups[0].table, "devices");
    assert_eq!(out.groups[0].rows[0][0], "r1");
}
