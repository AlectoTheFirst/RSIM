//! The tab row, the gauge row, the command palette and the key routing.

use ratatui::crossterm::event::KeyCode;
use rsim_tui::app::{App, Focus, Screen};
use rsim_tui::client::Api;

use crate::common::*;

const PATH: &str = "path --source.ip 10.1.0.10 --destination.ip 10.2.0.10 --network.transport tcp --destination.port 22";

fn typed(a: &mut App, api: &Api, text: &str) {
    for c in text.chars() {
        press_run(a, api, KeyCode::Char(c));
    }
}

#[test]
fn the_keys_1_to_5_show_the_tabs() {
    let (mut a, api) = started(false);
    assert_eq!(a.screen, Screen::Tables);
    check("tabs-tables", &draw(&mut a, 120, 20));
    press_run(&mut a, &api, KeyCode::Char('1'));
    assert_eq!(a.screen, Screen::Query);
    check("tabs-trace-empty", &draw(&mut a, 120, 12));
    press_run(&mut a, &api, KeyCode::Esc);
    assert_eq!(a.screen, Screen::Query);
    press_run(&mut a, &api, KeyCode::Char('4'));
    assert_eq!(a.screen, Screen::Claims);
    press_run(&mut a, &api, KeyCode::Char('5'));
    assert_eq!(a.screen, Screen::Diff);
    check("tabs-changes-empty", &draw(&mut a, 120, 12));
    press_run(&mut a, &api, KeyCode::Char('2'));
    assert_eq!(a.screen, Screen::Topology);
    assert!(a.topology.as_ref().unwrap().layout.is_some());
    press_run(&mut a, &api, KeyCode::Char('3'));
    assert_eq!(a.screen, Screen::Tables);
}

#[test]
fn each_tab_keeps_its_last_screen() {
    let (mut a, api) = after(false, "fib show");
    assert_eq!(a.screen, Screen::Table);
    press_run(&mut a, &api, KeyCode::Char('4'));
    assert_eq!(a.screen, Screen::Claims);
    press_run(&mut a, &api, KeyCode::Char('3'));
    assert_eq!(a.screen, Screen::Table);
}

#[test]
fn the_palette_takes_each_printable_key() {
    let (mut a, api) = started(false);
    press_run(&mut a, &api, KeyCode::Char(':'));
    assert_eq!(a.focus, Focus::Line);
    let text = "path --source.ip 2001:db8::1 --destination.ip 1.1.1.1 q 12345?";
    typed(&mut a, &api, text);
    assert!(!a.quit);
    assert_eq!(a.screen, Screen::Tables);
    assert!(!a.keys_open);
    assert_eq!(a.line.as_ref().unwrap().1.text, text);
    check("tabs-palette", &draw(&mut a, 120, 16));
    press_run(&mut a, &api, KeyCode::Esc);
    assert_eq!(a.focus, Focus::Main);
    assert!(a.line.is_none());
}

#[test]
fn the_palette_lists_the_completions() {
    let (mut a, api) = started(false);
    press_run(&mut a, &api, KeyCode::Char(':'));
    typed(&mut a, &api, "s");
    press_run(&mut a, &api, KeyCode::Tab);
    assert!(a.completions.len() > 1);
    check("tabs-palette-completions", &draw(&mut a, 120, 20));
}

#[test]
fn each_tab_draws_at_4_sizes() {
    let (mut a, api) = after(false, PATH);
    for key in ['1', '2', '3', '4', '5'] {
        press_run(&mut a, &api, KeyCode::Char(key));
        for (w, h) in [(120, 40), (80, 24), (40, 10), (24, 5)] {
            draw(&mut a, w, h);
        }
    }
    press_run(&mut a, &api, KeyCode::Char('1'));
    press_run(&mut a, &api, KeyCode::Char(':'));
    typed(&mut a, &api, "s");
    press_run(&mut a, &api, KeyCode::Tab);
    for (w, h) in [(120, 40), (80, 24), (40, 10), (24, 5)] {
        draw(&mut a, w, h);
    }
}

#[test]
fn the_gauge_row_shows_the_progress_of_the_replay() {
    let (mut a, api) = after(false, PATH);
    press_run(&mut a, &api, KeyCode::Char('p'));
    let buf = draw(&mut a, 120, 30);
    let last = rows(&buf).pop().unwrap();
    assert!(last.contains(" of "), "{last}");
}

#[test]
fn the_tables_tab_has_a_sidebar_of_the_groups() {
    let (mut a, api) = started(false);
    assert_eq!(a.listed()[0].name, "devices");
    let buf = draw(&mut a, 140, 30);
    let text = rows(&buf).join("\n");
    assert!(text.contains("Inventory") && text.contains("Forwarding"));
    check("tables-sidebar", &buf);
    press_run(&mut a, &api, KeyCode::Enter);
    assert_eq!(a.screen, Screen::Table);
    check("tables-sidebar-table", &draw(&mut a, 140, 40));
}

#[test]
fn the_claims_tab_shows_the_result_and_the_evidence_of_a_claim() {
    let (mut a, api) = started(false);
    let jobs = a.command("claim run bgp-peers-up");
    run(&mut a, &api, jobs);
    assert!(a.claim_results.contains_key("bgp-peers-up"));
    let jobs = a.command("claim list");
    run(&mut a, &api, jobs);
    assert_eq!(a.screen, Screen::Claims);
    a.claims_selected = a
        .claim_defs
        .iter()
        .position(|d| d.name == "bgp-peers-up")
        .unwrap();
    check("claims-evidence", &draw(&mut a, 140, 40));
}
