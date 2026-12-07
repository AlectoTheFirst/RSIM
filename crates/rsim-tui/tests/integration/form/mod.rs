//! The query form of the Trace tab.

use std::time::Duration;

use ratatui::crossterm::event::KeyCode;
use rsim_tui::app::{App, Screen};
use rsim_tui::client::Api;
use rsim_tui::form::{FIELDS, Item};

use crate::common::*;

fn typed(a: &mut App, api: &Api, text: &str) {
    for c in text.chars() {
        press_run(a, api, KeyCode::Char(c));
    }
}

/// Types the source and the destination and selects `tcp` and the port 22.
fn filled(a: &mut App, api: &Api) {
    typed(a, api, "10.1.0.10");
    press_run(a, api, KeyCode::Tab);
    typed(a, api, "10.2.0.10");
    press_run(a, api, KeyCode::Tab);
    assert_eq!(a.form.item, Item::Field(2));
    press_run(a, api, KeyCode::Enter);
    assert!(a.form.popup.is_some());
    press_run(a, api, KeyCode::Down);
    press_run(a, api, KeyCode::Enter);
    assert_eq!(a.form.values[2], "tcp");
    press_run(a, api, KeyCode::Tab);
    press_run(a, api, KeyCode::Tab);
    typed(a, api, "22");
}

#[test]
fn the_start_shows_the_form_with_the_focus_on_the_source() {
    let (mut a, _) = started_trace(false);
    assert_eq!(a.screen, Screen::Query);
    assert!(a.form.active && a.form.open);
    assert_eq!(a.form.item, Item::Field(0));
    check("form-start", &draw(&mut a, 120, 24));
}

#[test]
fn a_field_takes_digits_and_letters_of_the_global_keys() {
    let (mut a, api) = started_trace(false);
    typed(&mut a, &api, "12:q?");
    assert_eq!(a.screen, Screen::Query);
    assert!(!a.quit && !a.keys_open);
    assert_eq!(a.form.values[0], "12:q?");
    assert_eq!(a.form.invalid(0), Some("not an address"));
    check("form-invalid", &draw(&mut a, 120, 24));
}

#[test]
fn a_query_runs_from_the_form_with_no_command() {
    let (mut a, api) = started_trace(false);
    filled(&mut a, &api);
    press_run(&mut a, &api, KeyCode::Enter);
    let q = a.query.as_ref().unwrap();
    assert!(!q.set);
    assert_eq!(q.body["source.ip"], "10.1.0.10");
    assert_eq!(q.body["destination.port"], 22);
    assert!(!q.answer.as_ref().unwrap().paths.is_empty());
    assert!(!a.form.open && !a.form.active);
    assert_eq!(a.recent.len(), 1);
    assert_eq!(a.recent[0].outcome.as_deref(), Some("deliver"));
    check("form-after-run", &draw(&mut a, 140, 40));
    press_run(&mut a, &api, KeyCode::Char('e'));
    assert!(a.form.open && a.form.active);
    assert_eq!(a.form.values[0], "10.1.0.10");
    check("form-recent", &draw(&mut a, 140, 40));
}

#[test]
fn the_query_does_not_run_with_a_field_that_is_not_valid() {
    let (mut a, api) = started_trace(false);
    typed(&mut a, &api, "10.1.0.10");
    press_run(&mut a, &api, KeyCode::Enter);
    assert!(a.query.is_none());
    assert_eq!(a.form.item, Item::Field(1));
    assert_eq!(a.form.invalid(1), Some("required"));
}

#[test]
fn the_source_completes_from_the_attachments() {
    let (mut a, api) = started_trace(false);
    typed(&mut a, &api, "10.1.0");
    let jobs = a.tick(Duration::from_millis(100));
    assert!(jobs.is_empty());
    let jobs = a.tick(Duration::from_millis(150));
    assert_eq!(jobs.len(), 1);
    run(&mut a, &api, jobs);
    let p = a.form.popup.clone().unwrap();
    assert!(p.items.iter().all(|(v, _)| v.contains("10.1.0")), "{p:?}");
    assert_eq!(p.selected, None);
    check("form-completion", &draw(&mut a, 120, 24));
    press_run(&mut a, &api, KeyCode::Down);
    press_run(&mut a, &api, KeyCode::Enter);
    assert_eq!(a.form.values[0], p.items[0].0);
    assert!(a.form.popup.is_none());
}

#[test]
fn tab_with_an_open_completion_goes_to_the_next_field_with_the_typed_text() {
    let (mut a, api) = started_trace(false);
    typed(&mut a, &api, "10.1.0");
    let jobs = a.tick(Duration::from_millis(250));
    run(&mut a, &api, jobs);
    assert!(a.form.popup.is_some());
    press_run(&mut a, &api, KeyCode::Tab);
    assert_eq!(a.form.item, Item::Field(1));
    assert_eq!(a.form.values[0], "10.1.0");
    assert!(a.form.popup.is_none());
}

#[test]
fn enter_with_an_open_completion_and_no_selected_line_runs_the_query() {
    let (mut a, api) = started_trace(false);
    typed(&mut a, &api, "10.1.0.10");
    press_run(&mut a, &api, KeyCode::Tab);
    typed(&mut a, &api, "10.2.0.10");
    let jobs = a.tick(Duration::from_millis(250));
    run(&mut a, &api, jobs);
    assert!(a.form.popup.is_some());
    press_run(&mut a, &api, KeyCode::Enter);
    assert_eq!(
        a.query.as_ref().unwrap().body["destination.ip"],
        "10.2.0.10"
    );
}

#[test]
fn tab_after_esc_with_no_query_gives_the_keys_back_to_the_form() {
    let (mut a, api) = started_trace(false);
    press_run(&mut a, &api, KeyCode::Esc);
    assert!(!a.form.active);
    press_run(&mut a, &api, KeyCode::Tab);
    assert!(a.form.active && a.form.open);
    typed(&mut a, &api, "10.1.0.10");
    assert_eq!(a.form.values[0], "10.1.0.10");
}

#[test]
fn x_swaps_the_source_and_the_destination_outside_a_text_field() {
    let (mut a, api) = started_trace(false);
    typed(&mut a, &api, "10.1.0.10");
    press_run(&mut a, &api, KeyCode::Tab);
    typed(&mut a, &api, "10.2.0.10");
    press_run(&mut a, &api, KeyCode::Tab);
    press_run(&mut a, &api, KeyCode::Char('x'));
    assert_eq!(a.form.values[0], "10.2.0.10");
    assert_eq!(a.form.values[1], "10.1.0.10");
}

#[test]
fn a_command_in_the_palette_fills_the_form() {
    let (mut a, api) = started_trace(false);
    command(
        &mut a,
        &api,
        "path --source.ip 10.1.0.10 --destination.ip 10.2.0.10 --network.transport tcp --dscp 10 --tcp_flags syn --no-reply",
    );
    let reply = FIELDS.iter().position(|f| f.key == "reply").unwrap();
    let dscp = FIELDS.iter().position(|f| f.key == "dscp").unwrap();
    assert_eq!(a.form.values[reply], "off");
    assert_eq!(a.form.values[dscp], "10");
    assert!(a.form.flags[0]);
    assert!(a.form.more);
    assert_eq!(a.form.values[2], "tcp");
}

#[test]
fn a_set_query_runs_from_the_form() {
    let (mut a, api) = started_trace(false);
    press_run(&mut a, &api, KeyCode::BackTab);
    assert_eq!(a.form.item, Item::Mode);
    press_run(&mut a, &api, KeyCode::Right);
    assert!(a.form.set);
    press_run(&mut a, &api, KeyCode::Tab);
    typed(&mut a, &api, "10.1.0.0/24");
    press_run(&mut a, &api, KeyCode::Tab);
    typed(&mut a, &api, "10.2.0.10");
    press_run(&mut a, &api, KeyCode::Enter);
    assert!(a.query.as_ref().unwrap().set);
}

#[test]
fn enter_on_a_recent_query_runs_it_again() {
    let (mut a, api) = started_trace(false);
    filled(&mut a, &api);
    press_run(&mut a, &api, KeyCode::Enter);
    press_run(&mut a, &api, KeyCode::Char('e'));
    a.form.item = Item::Recent;
    let before = a.query.as_ref().unwrap().qid.clone();
    press_run(&mut a, &api, KeyCode::Enter);
    assert_eq!(a.recent.len(), 1);
    assert_eq!(a.query.as_ref().unwrap().qid, before);
    assert!(!a.form.open);
}

#[test]
fn the_form_draws_at_4_sizes() {
    let (mut a, api) = started_trace(false);
    filled(&mut a, &api);
    for (w, h) in [(120, 40), (80, 24), (40, 10), (24, 5)] {
        draw(&mut a, w, h);
    }
    press_run(&mut a, &api, KeyCode::Enter);
    press_run(&mut a, &api, KeyCode::Char('e'));
    a.form.more = true;
    for (w, h) in [(120, 40), (80, 24), (40, 10), (24, 5)] {
        draw(&mut a, w, h);
    }
}
