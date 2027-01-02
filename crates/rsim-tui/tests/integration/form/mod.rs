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
    assert!(a.tick(Duration::from_millis(199)).is_empty());
    let stale = a.tick(Duration::from_millis(1));
    assert_eq!(stale.len(), 1);
    typed(&mut a, &api, ".1");
    run(&mut a, &api, stale);
    assert!(a.form.popup.is_none());
    let stale = a.tick(Duration::from_millis(200));
    assert_eq!(stale.len(), 1);
    press_run(&mut a, &api, KeyCode::Tab);
    run(&mut a, &api, stale);
    assert!(a.form.popup.is_none());
    press_run(&mut a, &api, KeyCode::BackTab);
    press_run(&mut a, &api, KeyCode::Backspace);
    press_run(&mut a, &api, KeyCode::Backspace);
    assert!(a.tick(Duration::from_millis(199)).is_empty());
    let jobs = a.tick(Duration::from_millis(1));
    assert_eq!(jobs.len(), 1);
    run(&mut a, &api, jobs);
    let p = a.form.popup.clone().unwrap();
    assert!(p.items.iter().all(|(v, _)| v.contains("10.1.0")), "{p:?}");
    assert_eq!(p.selected, None);
    assert_eq!(p.items[0].0, "10.1.0.10");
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
fn editing_keeps_the_typed_request_and_both_directions_of_the_trace() {
    let (mut a, api) = started_trace(false);
    for mode in ["path", "set"] {
        for fields in [
            "--network.transport tcp --source.port 40000 --destination.port 22",
            "--network.transport tcp --tcp_flags 0 --reply_tcp_flags 0",
            "--network.transport tcp --tcp_flags ack,syn --reply_tcp_flags rst",
            "--network.iana_number 6 --tcp_flags syn --reply_tcp_flags rst",
            "--network.transport tcp --network.vlan.id 21 --l2_priority 4 --network.vlan.tpid 34984 --network.inner.vlan.id 13 --inner_l2_priority 0 --network.inner.vlan.tpid 33024",
            "--network.transport icmpv6 --icmp_type 128 --icmp_code 0",
        ] {
            let addresses = if fields.contains("icmpv6") {
                "--source.ip 2001:db8::1 --destination.ip 2001:db8::2"
            } else {
                "--source.ip 10.1.0.10 --destination.ip 10.2.0.10"
            };
            let text = format!("{mode} {addresses} {fields}");
            command(&mut a, &api, &text);
            assert_eq!(a.error, None, "{text}");
            let before = a.query.as_ref().unwrap();
            let qid = before.qid.clone();
            let mut original = before.body.clone();
            let answer = before.answer.clone().unwrap();
            assert!(answer.full);
            if fields.contains("--destination.port") {
                assert!(!answer.replies.is_empty());
                assert!(!original.contains_key("tcp_flags"));
                assert!(!original.contains_key("reply_tcp_flags"));
            }
            if fields.contains("--reply_tcp_flags 0") {
                assert_eq!(original["reply_tcp_flags"], serde_json::json!([]));
                assert_eq!(
                    original["tcp_flags"],
                    if mode == "set" {
                        serde_json::json!("0")
                    } else {
                        serde_json::json!([])
                    }
                );
            }
            let generation = a.recent[0].generation;
            press_run(&mut a, &api, KeyCode::Char('e'));
            press_run(&mut a, &api, KeyCode::Enter);
            assert!(a.recent[0].generation > generation, "{text}");
            let after = a.query.as_ref().unwrap();
            assert_eq!(after.body, original, "{text}");
            assert_eq!(after.qid, qid);
            assert_eq!(after.answer.as_ref(), Some(&answer), "{text}");
            press_run(&mut a, &api, KeyCode::Char('e'));
            a.form.item = Item::Field(FIELDS.iter().position(|f| f.key == "dscp").unwrap());
            typed(&mut a, &api, "7");
            press_run(&mut a, &api, KeyCode::Enter);
            original.insert(
                "dscp".into(),
                if mode == "set" { "7".into() } else { 7.into() },
            );
            assert_eq!(a.query.as_ref().unwrap().body, original, "{text}");
            assert_eq!(a.error, None, "{text}");
            a.form.item = Item::Field(0);
        }
    }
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
    let jobs = press(&mut a, KeyCode::Enter);
    let [rsim_tui::app::Job::Post { path, body, .. }] = jobs.as_slice() else {
        panic!("{jobs:?}")
    };
    assert_eq!(path, "/v1/twins/builtin.leaf-spine/queries");
    assert_eq!(
        body,
        &serde_json::json!({"source.ip":"10.1.0.0/24","destination.ip":"10.2.0.10","mode":"set"})
    );
    run(&mut a, &api, jobs);
    assert_eq!(a.error, None);
    let q = a.query.as_ref().unwrap();
    let answer = q.answer.as_ref().unwrap();
    assert!(q.set && answer.set && answer.full);
    let rest = "10.1.0.0/29, 10.1.0.8/31, 10.1.0.11/32, 10.1.0.12/30, 10.1.0.16/28, 10.1.0.32/27, 10.1.0.64/26, 10.1.0.128/25";
    assert_eq!(answer.parts.len(), 4);
    for (index, source) in [rest, rest, "10.1.0.10", "10.1.0.10"]
        .into_iter()
        .enumerate()
    {
        let part = &answer.parts[index];
        assert_eq!(part.branch, index);
        assert_eq!(part.fields, [("source.ip".into(), source.into())]);
    }
}

#[test]
fn enter_on_a_recent_query_runs_it_again() {
    let (mut a, api) = started_trace(false);
    filled(&mut a, &api);
    press_run(&mut a, &api, KeyCode::Enter);
    press_run(&mut a, &api, KeyCode::Char('e'));
    a.form.values[0] = "192.0.2.99".into();
    a.form.item = Item::Recent;
    let before = a.query.as_ref().unwrap().qid.clone();
    let expected = a.query.as_ref().unwrap().body.clone();
    let generation = a.recent[0].generation;
    let jobs = press(&mut a, KeyCode::Enter);
    let [rsim_tui::app::Job::Post { path, body, .. }] = jobs.as_slice() else {
        panic!("{jobs:?}")
    };
    assert_eq!(path, "/v1/twins/builtin.leaf-spine/queries");
    assert_eq!(body.as_object(), Some(&expected));
    run(&mut a, &api, jobs);
    assert!(a.recent[0].generation > generation);
    assert_eq!(a.recent.len(), 1);
    assert_eq!(a.query.as_ref().unwrap().qid, before);
    assert!(!a.form.open);
}

#[test]
fn the_form_draws_at_4_sizes() {
    let (mut a, api) = started_trace(false);
    filled(&mut a, &api);
    let visible = |a: &mut App, item: Item, label: &str, value: &str| {
        assert_eq!(a.form.item, item);
        for (w, h) in [(120, 40), (80, 24), (40, 10), (24, 5)] {
            let buf = draw(a, w, h);
            let (_, rect) = a
                .form
                .rows
                .iter()
                .find(|(i, _)| *i == item)
                .unwrap_or_else(|| panic!("{item:?} missing at {w}x{h}"));
            let row = &rows(&buf)[usize::from(rect.y)];
            let short = |n: usize, limit| if w == 24 { n.min(limit) } else { n };
            assert!(
                row.contains(&label[..short(label.len(), 14)]),
                "{w}x{h}: {row:?}"
            );
            assert!(
                row.contains(&value[..short(value.len(), 5)]),
                "{w}x{h}: {row:?}"
            );
            assert_eq!(buf[(2, rect.y)].fg, a.theme.action_ink);
        }
    };
    visible(&mut a, Item::Field(4), "Destination port", "22");
    press_run(&mut a, &api, KeyCode::Enter);
    press_run(&mut a, &api, KeyCode::Char('e'));
    a.form.more = true;
    visible(&mut a, Item::Field(4), "Destination port", "22");
    a.form.item = Item::Field(7);
    typed(&mut a, &api, "02:00:00:00:00:10");
    visible(&mut a, Item::Field(7), "Source MAC", "02:00:00:00:00:10");
}
