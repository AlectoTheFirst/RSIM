//! The frames of the views on the fixture `leaf-spine`, drawn on the
//! `TestBackend` of `ratatui` and compared with `tests/frames/`.

use std::time::Duration;

use crate::common::*;
use ratatui::crossterm::event::KeyCode;
use rsim_tui::app::{Focus, Grid, Screen, TableView};
use rsim_tui::command::{Form, Sel};
use serde_json::{Value, json};

fn check_catalog(a: &rsim_tui::app::App) {
    let mut names = a
        .catalog
        .as_ref()
        .unwrap()
        .tables
        .iter()
        .map(|t| t.name.as_str())
        .collect::<Vec<_>>();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "arp",
            "attachments",
            "bgp-sessions",
            "coverage",
            "devices",
            "edge-interfaces",
            "endpoints",
            "fabric-connections",
            "fib",
            "functions",
            "guests",
            "interfaces",
            "links",
            "mac",
            "neighbours",
            "ospf-guard",
            "rib-guard",
            "routes",
            "sdwan-paths"
        ]
    );
}

#[test]
fn the_table_list_shows_each_table_of_the_catalog() {
    let (mut a, _) = started(false);
    check_catalog(&a);
    let buf = draw(&mut a, 100, 30);
    let text = rows(&buf).join("\n");
    for t in &a.catalog.as_ref().unwrap().tables {
        assert!(text.contains(&t.name), "{}", t.name);
    }
    check("table-list", &buf);
}

#[test]
fn the_filter_of_the_table_list_keeps_the_tables_with_the_text() {
    let (mut a, api) = started(false);
    press_run(&mut a, &api, KeyCode::Char('f'));
    for c in "guard".chars() {
        press_run(&mut a, &api, KeyCode::Char(c));
    }
    let names: Vec<String> = a.listed().iter().map(|t| t.name.clone()).collect();
    assert_eq!(names, ["rib-guard", "ospf-guard"]);
    press_run(&mut a, &api, KeyCode::Enter);
    assert_eq!(a.focus, Focus::Main);
    check("table-list-filter", &draw(&mut a, 100, 16));
}

fn the_table_view_shows_the_first_page_of_fib() {
    let (mut a, _) = after(false, "fib show");
    let g = a.view.as_ref().unwrap().grid.as_ref().unwrap();
    assert_eq!(g.rows.len(), 39);
    assert_eq!(g.rows[0][0], "leaf1");
    assert_eq!(g.rows[0][2], "192.0.2.1/32");
    assert_eq!(g.next, None);
    assert!(a.view.as_ref().unwrap().cursors.is_empty());
    check("table-fib", &draw(&mut a, 140, 30));
}

#[test]
fn a_filter_and_a_sort_are_the_parameters_of_the_route() {
    let (mut a, _) = after(false, "fib show --device leaf1 --sort -prefix --limit 3");
    let v = a.view.as_ref().unwrap();
    let g = v.grid.as_ref().unwrap();
    assert!(g.rows.len() <= 3);
    let device = g.columns.iter().position(|c| c == "device").unwrap();
    assert!(g.rows.iter().all(|r| r[device] == json!("leaf1")));
    check("table-fib-filter", &draw(&mut a, 140, 14));
}

#[test]
fn the_next_page_uses_the_cursor_and_the_previous_page_goes_back() {
    crate::cases::check!(
        the_table_view_shows_the_first_page_of_fib,
        page_two_and_back,
    );
}
fn page_two_and_back() {
    let (mut a, api) = after(false, "fib show --limit 2");
    let first = a.view.as_ref().unwrap().grid.clone().unwrap();
    assert!(first.next.is_some());
    press_run(&mut a, &api, KeyCode::Char('n'));
    let second = a.view.as_ref().unwrap().grid.clone().unwrap();
    assert_ne!(first.rows, second.rows);
    assert_eq!(a.view.as_ref().unwrap().start(), 2);
    check("table-fib-page-2", &draw(&mut a, 140, 12));
    press_run(&mut a, &api, KeyCode::Char('N'));
    assert_eq!(
        a.view.as_ref().unwrap().grid.as_ref().unwrap().rows,
        first.rows
    );
}

#[test]
fn a_null_fact_shows_the_hatch_and_its_reason() {
    let (mut a, _) = after(false, "devices show");
    let buf = draw(&mut a, 160, 20);
    assert!(rows(&buf).join("\n").contains("╱╱╱ not_collected"));
    check("table-devices", &buf);
}

#[test]
fn a_table_with_no_rows_shows_no_rows() {
    let (mut a, _) = after(false, "mac show");
    assert!(
        a.view
            .as_ref()
            .unwrap()
            .grid
            .as_ref()
            .unwrap()
            .rows
            .is_empty()
    );
    check("table-empty", &draw(&mut a, 100, 12));
}

#[test]
fn the_tabs_are_the_forms_of_the_table() {
    let (mut a, api) = after(false, "fib show");
    press_run(&mut a, &api, KeyCode::Tab);
    assert_eq!(a.view.as_ref().unwrap().form, Form::Summarize);
    assert_eq!(a.error, None);
    check("table-fib-summarize", &draw(&mut a, 140, 16));
    press_run(&mut a, &api, KeyCode::Tab);
    assert_eq!(
        a.view.as_ref().unwrap().form,
        Form::Unique {
            columns: vec!["device".into()]
        }
    );
    assert_eq!(a.error, None);
    check("table-fib-unique", &draw(&mut a, 100, 16));
}

#[test]
fn describe_shows_the_columns_of_the_catalog() {
    let (mut a, _) = after(false, "fib describe");
    let g = a.view.as_ref().unwrap().grid.as_ref().unwrap();
    let names: Vec<&str> = g.rows.iter().map(|r| r[0].as_str().unwrap()).collect();
    assert_eq!(names[..3], ["device", "vrf", "prefix"]);
    check("table-fib-describe", &draw(&mut a, 140, 16));
}

#[test]
fn a_missing_route_table_shows_its_reason_for_both_address_families() {
    let dir = folder("fib-no-rib");
    fixture_store::write_xr_without_rib(&dir);
    let (mut a, api) = started_on(Local::with_store(&dir), false);
    command(&mut a, &api, "fib show --columns prefix,kind,reason");
    let grid = a.view.as_ref().unwrap().grid.as_ref().unwrap();
    assert_eq!(grid.columns, ["prefix", "kind", "reason"]);
    for prefix in ["0.0.0.0/0", "::/0"] {
        let row = grid.rows.iter().find(|r| r[0] == prefix).unwrap();
        assert_eq!(row[1], "unknown");
        assert_eq!(row[2], "vrf route table not collected");
    }
    let shown = rows(&draw(&mut a, 140, 20)).join("\n");
    assert!(shown.contains("vrf route table not collected"), "{shown}");
}

#[test]
fn top_shows_the_values_of_an_integer_column_as_bars() {
    let (mut a, _) = started(false);
    let mut v = TableView::new(
        "coverage",
        Form::Top {
            column: "lines".into(),
            count: None,
            ascending: false,
        },
        Sel::default(),
    );
    let row = |d: &str, p: &str, s: u64, l: u64| vec![json!(d), json!(p), json!(s), json!(l)];
    v.grid = Some(Grid {
        columns: ["device", "path", "stanzas", "lines"]
            .map(String::from)
            .to_vec(),
        rows: vec![
            row("leaf1", "policy-map", 4, 40),
            row("leaf2", "class-map", 2, 20),
            row("spine1", "snmp-server", 1, 5),
            vec![json!("spine2"), json!("ntp"), json!(1), Value::Null],
        ],
        total: Some(4),
        next: None,
        bar: Some(3),
    });
    a.view = Some(v);
    a.screen = Screen::Table;
    check("table-top-bars", &draw(&mut a, 100, 12));
}

#[test]
fn the_row_panel_of_a_device_lists_the_tables_with_a_device_column() {
    let (mut a, api) = after(false, "devices show");
    press_run(&mut a, &api, KeyCode::Char(' '));
    assert_eq!(a.focus, Focus::Panel);
    assert!(a.slide.is_none());
    check("panel-device", &draw(&mut a, 140, 40));
}

#[test]
fn enter_on_a_device_cell_opens_the_row_of_the_device_and_esc_goes_back() {
    let (mut a, api) = after(false, "fib show");
    let before = a.view.clone().unwrap();
    press_run(&mut a, &api, KeyCode::Down);
    press_run(&mut a, &api, KeyCode::Enter);
    let v = a.view.as_ref().unwrap();
    assert_eq!(v.table, "devices");
    assert_eq!(v.sel.filters.len(), 1);
    assert_eq!(v.sel.filters[0].0, "device");
    assert!(a.panel.is_some());
    check("move-device", &draw(&mut a, 140, 30));
    press_run(&mut a, &api, KeyCode::Esc);
    assert_eq!(a.focus, Focus::Main);
    assert!(a.panel.is_none());
    press_run(&mut a, &api, KeyCode::Esc);
    let back = a.view.as_ref().unwrap();
    assert_eq!(back.table, "fib");
    assert_eq!(back.row, 1);
    assert_eq!(back.grid, before.grid);
    press_run(&mut a, &api, KeyCode::Esc);
    assert_eq!(a.screen, Screen::Tables);
    let fib = a.listed().iter().position(|t| t.name == "fib").unwrap();
    assert_eq!(a.list_selected, fib);
}

#[test]
fn enter_on_a_table_of_the_device_panel_opens_the_table_filtered_to_the_device() {
    let (mut a, api) = after(false, "devices show");
    press_run(&mut a, &api, KeyCode::Char(' '));
    let at = a
        .panel
        .as_ref()
        .unwrap()
        .items
        .iter()
        .position(|i| i.go().is_some_and(|g| g.table == "fib"))
        .unwrap();
    a.panel.as_mut().unwrap().selected = at;
    let device = a.view.as_ref().unwrap().grid.as_ref().unwrap().rows[0][0].clone();
    press_run(&mut a, &api, KeyCode::Enter);
    let v = a.view.as_ref().unwrap();
    assert_eq!(v.table, "fib");
    assert_eq!(
        v.sel.filters,
        vec![("device".to_string(), device.as_str().unwrap().to_string())]
    );
    assert_eq!(a.error, None);
}

#[test]
fn the_key_list_has_each_key_with_its_view_and_action() {
    let (mut a, api) = started(false);
    press_run(&mut a, &api, KeyCode::Char('?'));
    assert!(a.keys_open);
    check("keys", &draw(&mut a, 100, 40));
    let (mut end, other) = started(false);
    press_run(&mut end, &other, KeyCode::Char('?'));
    press_run(&mut end, &other, KeyCode::End);
    check("keys-end", &draw(&mut end, 100, 40));
    press_run(&mut a, &api, KeyCode::Esc);
    assert!(!a.keys_open);
}

#[test]
fn the_twin_list_shows_the_twins_of_the_instance() {
    let (mut a, api) = started(false);
    press_run(&mut a, &api, KeyCode::Char('w'));
    assert_eq!(a.screen, Screen::Twins);
    check("twins", &draw(&mut a, 100, 20));
}

#[test]
fn the_command_line_shows_its_text_and_an_error() {
    let (mut a, api) = after(false, "fib show");
    press_run(&mut a, &api, KeyCode::Char('f'));
    assert_eq!(a.focus, Focus::Line);
    check("command-line", &draw(&mut a, 100, 12));
    for c in "--nope 1".chars() {
        press_run(&mut a, &api, KeyCode::Char(c));
    }
    press_run(&mut a, &api, KeyCode::Enter);
    assert_eq!(a.error.as_deref(), Some("fib has no column nope"));
    check("command-error", &draw(&mut a, 100, 12));
}

/// The frames of the slide of the row panel at 0, 50, 100 and 150 ms.
fn slide() -> Vec<String> {
    let (mut a, api) = after(true, "devices show");
    press_run(&mut a, &api, KeyCode::Char(' '));
    assert!(a.slide.is_some());
    let mut out = vec![frame_text(&draw(&mut a, 120, 20))];
    for _ in 0..3 {
        let jobs = a.tick(Duration::from_millis(50));
        assert!(jobs.is_empty());
        out.push(frame_text(&draw(&mut a, 120, 20)));
    }
    assert!(a.slide.is_none());
    out
}

#[test]
fn the_panel_slides_in_from_the_right_in_150_ms() {
    crate::cases::check!(
        the_panel_slides_in_from_the_right_in_150_ms_case,
        with_motion_off_the_panel_shows_its_end_state,
    );
}

fn the_panel_slides_in_from_the_right_in_150_ms_case() {
    let frames = slide();
    assert_eq!(frames, slide());
    let (mut a, api) = after(true, "devices show");
    press_run(&mut a, &api, KeyCode::Char(' '));
    let mut drawn = Vec::new();
    for (i, ms) in [0, 50, 100, 150].into_iter().enumerate() {
        if i > 0 {
            a.tick(Duration::from_millis(50));
        }
        drawn.push((format!("slide-{ms}"), draw(&mut a, 120, 20)));
    }
    check_all(&drawn);
    assert_ne!(frames[0], frames[3]);
}

fn with_motion_off_the_panel_shows_its_end_state() {
    let (mut a, api) = after(false, "devices show");
    press_run(&mut a, &api, KeyCode::Char(' '));
    assert!(a.slide.is_none());
    assert_eq!(frame_text(&draw(&mut a, 120, 20)), slide()[3]);
}

#[test]
fn the_load_mark_moves_while_a_request_runs() {
    crate::cases::check!(
        the_load_mark_moves_while_a_request_runs_case,
        with_motion_off_the_load_mark_stays_at_the_start,
    );
}

fn the_load_mark_moves_while_a_request_runs_case() {
    let (mut a, api) = started(true);
    let jobs = a.command("fib show");
    assert!(a.loading());
    assert!(a.animating());
    check("load-0", &draw(&mut a, 100, 10));
    a.tick(Duration::from_millis(120));
    check("load-120", &draw(&mut a, 100, 10));
    run(&mut a, &api, jobs);
    assert!(!a.loading());
    assert!(!a.animating());
}

fn with_motion_off_the_load_mark_stays_at_the_start() {
    let (mut a, _) = started(false);
    let _jobs = a.command("fib show");
    assert!(a.loading());
    assert!(!a.animating());
    let at_0 = frame_text(&draw(&mut a, 100, 10));
    a.tick(Duration::from_millis(120));
    assert_eq!(frame_text(&draw(&mut a, 100, 10)), at_0);
}

#[test]
fn each_table_of_the_catalog_opens_in_the_table_view() {
    let (mut a, api) = started(false);
    check_catalog(&a);
    let tables = a.catalog.clone().unwrap().tables;
    assert!(!tables.is_empty());
    for t in &tables {
        let jobs = a.command(&format!("{} show", t.name));
        run(&mut a, &api, jobs);
        assert_eq!(a.error, None, "{}", t.name);
        let g = a.view.as_ref().unwrap().grid.as_ref().unwrap();
        let names: Vec<&str> = t.columns.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(g.columns, names, "{}", t.name);
        let text = rows(&draw(&mut a, 120, 20)).join("\n");
        assert!(text.contains(&format!(" {} ", t.name)), "{}", t.name);
    }
}
