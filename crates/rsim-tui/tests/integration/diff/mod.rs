//! The differences of a table, a query and a claim against the previous
//! snapshot of a store, and the fade of the changed rows.

use std::sync::Arc;
use std::time::Duration;

use ratatui::buffer::Buffer;
use ratatui::crossterm::event::KeyCode;
use rsim_contract::table::RowChange;
use rsim_tui::app::{FADE_MS, POLL, Screen};
use rsim_tui::client::Transport;
use rsim_tui::diff::DiffOf;
use rsim_tui::frame::Tab;

use crate::common::*;

/// The query of the store of `fixture_store::write`.
const QUERY: &str = "path --source.ip 192.0.2.10 --destination.ip 192.0.2.70 --network.transport udp --destination.port 53";

/// The difference of `devices` with each column other than `provenance`,
/// whose values hold the hashes of the random store keys.
const DEVICES_DIFF: &str = "devices diff --columns device,vendor,platform,os_version,serial,management_address,collected_at,store_device";

/// The names of the 2 snapshots of the store of `two_snapshots`.
fn snapshots(a: &rsim_tui::app::App) -> (String, String) {
    let store = a.twins.as_ref().unwrap().entry("store").unwrap().clone();
    (store.previous.unwrap(), store.held.unwrap())
}

#[test]
fn the_difference_of_a_table_shows_the_removed_rows() {
    let (local, _) = two_snapshots("diff-table");
    let (mut a, api) = started_on(local, false);
    let (first, second) = snapshots(&a);
    assert_eq!(a.pinned.as_deref(), Some(second.as_str()));
    command(&mut a, &api, DEVICES_DIFF);
    assert_eq!(a.screen, Screen::Diff);
    let d = a.diff.as_ref().unwrap();
    assert_eq!(d.against, first);
    let lines = d.lines.as_ref().unwrap();
    assert_eq!(lines.len(), 3);
    assert!(lines.iter().all(|l| l.change == Some(RowChange::Removed)));
    let device = d.columns.iter().position(|c| c == "device").unwrap();
    let names: Vec<&str> = lines
        .iter()
        .map(|l| l.cells[device].as_str().unwrap())
        .collect();
    assert_eq!(names, ["ap1", "gw1", "sw1"]);
    assert_eq!(d.counts.removed, 3);
    assert!(a.fade.is_none());
    check("diff-table", &draw(&mut a, 160, 20));
    press_run(&mut a, &api, KeyCode::Esc);
    assert_eq!(a.screen, Screen::Tables);
}

#[test]
fn a_replaced_snapshot_compares_against_the_previous_snapshot_of_the_new_list() {
    let (local, dir) = two_snapshots("diff-repin");
    let local = Arc::new(local);
    let (mut a, api) = started_arc(local.clone(), false);
    let (first, second) = snapshots(&a);
    command(&mut a, &api, DEVICES_DIFF);
    assert_eq!(a.diff.as_ref().unwrap().against, first);
    let third = remove_device(&dir, "r1");
    local.get("/v1/twins", &[]).unwrap();
    local.wait_store();
    local.get("/v1/twins/store", &[]).unwrap();
    local.wait_store();
    command(&mut a, &api, DEVICES_DIFF);
    assert_eq!(a.pinned.as_deref(), Some(third.as_str()));
    assert_eq!(a.diff.as_ref().unwrap().against, second);
    assert_eq!(
        a.note.as_deref(),
        Some(format!("snapshot {second} replaced by {third}").as_str())
    );
}

#[test]
fn diff_in_the_table_view_compares_the_columns_of_the_view() {
    let (local, _) = two_snapshots("diff-table-view");
    let (mut a, api) = started_on(local, false);
    command(
        &mut a,
        &api,
        "devices show --device ap1,r1 --columns device,vendor",
    );
    command(&mut a, &api, "diff");
    let d = a.diff.as_ref().unwrap();
    assert_eq!(
        d.of,
        DiffOf::Table {
            table: "devices".into(),
            sel: rsim_tui::command::Sel {
                columns: Some(vec!["device".into(), "vendor".into()]),
                ..Default::default()
            },
        }
    );
    assert_eq!(d.columns, ["device", "vendor"]);
    assert_eq!(d.lines.as_ref().unwrap().len(), 3);
    press_run(&mut a, &api, KeyCode::Esc);
    assert_eq!(a.screen, Screen::Table);
}

#[test]
fn the_difference_of_a_query_and_of_a_claim_against_the_previous_snapshot() {
    let (local, _) = two_snapshots("diff-query-claim");
    let (mut a, api) = started_on(local, false);
    let (first, _) = snapshots(&a);
    command(&mut a, &api, QUERY);
    command(&mut a, &api, "diff");
    let d = a.diff.as_ref().unwrap();
    assert!(matches!(d.of, DiffOf::Query { .. }));
    assert_eq!(d.command(), QUERY);
    assert_eq!(d.against, first);
    assert!(d.lines.is_some());
    let mut frames = vec![("diff-query".to_string(), draw(&mut a, 160, 20))];
    press_run(&mut a, &api, KeyCode::Esc);
    assert_eq!(a.screen, Screen::Query);
    press_run(&mut a, &api, KeyCode::Esc);
    assert!(a.form.open);
    a.select_tab(Tab::Tables);

    command(&mut a, &api, "claim run path-mtu");
    press_run(&mut a, &api, KeyCode::Char('d'));
    assert_eq!(a.error, None);
    let d = a.diff.clone().unwrap();
    assert_eq!(
        d.of,
        DiffOf::Claim {
            claim: "path-mtu".into(),
            params: Vec::new(),
        }
    );
    assert!(d.results.is_some());
    frames.push(("diff-claim".to_string(), draw(&mut a, 160, 20)));
    command(&mut a, &api, "claim diff path-mtu");
    let again = a.diff.as_ref().unwrap();
    assert_eq!(again.lines, d.lines);
    assert_eq!(again.results, d.results);
    check_all(&frames);
}

#[test]
fn a_twin_with_no_previous_snapshot_has_no_difference() {
    let (mut a, api) = started(false);
    let jobs = a.command("fib diff");
    assert!(jobs.is_empty());
    assert_eq!(
        a.error.as_deref(),
        Some("the instance holds no snapshot before builtin.leaf-spine")
    );
    command(
        &mut a,
        &api,
        "claim run no-unknown --source.ip 10.1.0.10 --destination.ip 10.2.0.10 --network.transport tcp --source.port 40000 --destination.port 22",
    );
    let jobs = a.command("diff");
    assert!(jobs.is_empty());
    assert_eq!(
        a.error.as_deref(),
        Some("a claim on a query has no difference")
    );
}

/// The frames of the fade of the difference of `devices` at 0, 200 and
/// 400 ms.
fn fade() -> Vec<(String, Buffer)> {
    let (local, _) = two_snapshots("diff-fade");
    let (mut a, api) = started_on(local, true);
    command(&mut a, &api, DEVICES_DIFF);
    assert!(a.fade.is_some());
    assert!(a.animating());
    let mut out = Vec::new();
    for (i, ms) in [0, 200, 400].into_iter().enumerate() {
        if i > 0 {
            assert!(a.tick(Duration::from_millis(200)).is_empty());
        }
        out.push((format!("diff-fade-{ms}"), draw(&mut a, 160, 20)));
    }
    assert!(a.fade.is_none());
    assert!(!a.animating());
    out
}

#[test]
fn the_changed_rows_fade_from_selected_to_their_colour_in_400_ms() {
    assert_eq!(FADE_MS, 400);
    let frames = fade();
    check_all(&frames);
    let again = fade();
    for ((_, x), (_, y)) in frames.iter().zip(&again) {
        assert_eq!(frame_text(x), frame_text(y));
    }
    assert_ne!(frame_text(&frames[0].1), frame_text(&frames[2].1));

    // With motion off, the view shows the end state of the fade.
    let (local, _) = two_snapshots("diff-fade-off");
    let (mut a, api) = started_on(local, false);
    command(&mut a, &api, DEVICES_DIFF);
    assert!(a.fade.is_none());
    assert_eq!(frame_text(&draw(&mut a, 160, 20)), frame_text(&frames[2].1));
}

#[test]
fn the_load_of_a_newer_snapshot_marks_the_rows_that_changed() {
    let dir = folder("diff-load");
    fixture_store::write_triangle(&dir);
    let local = Arc::new(Local::with_store(&dir));
    let (mut a, api) = started_arc(local.clone(), false);
    command(&mut a, &api, "devices show");
    let old = a.view.as_ref().unwrap().grid.clone().unwrap().rows;
    let first = a.pinned.clone().unwrap();
    let store = rsim_store::Store::open(dir.join("store"), fixture_store::keys(&dir)).unwrap();
    let snap = store.latest().unwrap().unwrap();
    let r3 = &snap.devices["r3"];
    let mut cycle = store
        .begin(store.head_manifest().unwrap().unwrap().time + 1000)
        .unwrap();
    cycle.remove("r1");
    cycle
        .add(rsim_store::DeviceUpdate {
            device: r3.device.clone(),
            vendor: r3.vendor.clone(),
            collected_at: r3.collected_at,
            sections: r3.sections.clone(),
            tables: Default::default(),
            management_address: Some("192.0.2.3".into()),
            ssh_host_key: r3.ssh_host_key.clone(),
            other_names: r3.other_names.clone(),
            ha: r3.ha,
        })
        .unwrap();
    let second = rsim_contract::twin::snapshot_name(
        cycle
            .prepare()
            .unwrap()
            .unwrap()
            .publish()
            .unwrap()
            .manifest
            .time,
    );
    let jobs = a.tick(POLL);
    assert_eq!(jobs.len(), 1);
    run(&mut a, &api, jobs);
    local.wait_store();
    let jobs = a.tick(POLL);
    assert_eq!(jobs.len(), 1);
    run(&mut a, &api, jobs);
    assert_eq!(a.newer.as_deref(), Some(second.as_str()), "{first}");
    assert_eq!(a.pinned.as_deref(), Some(first.as_str()));
    let before = a.view.as_ref().unwrap();
    assert_eq!(before.grid.as_ref().unwrap().rows, old);
    assert_eq!(
        old.iter()
            .map(|r| r[0].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["r1", "r2", "r3"]
    );
    assert!(before.changed.is_empty());
    press_run(&mut a, &api, KeyCode::Char('L'));
    assert_eq!(a.error, None);
    assert_eq!(a.pinned.as_deref(), Some(second.as_str()));
    let v = a.view.as_ref().unwrap();
    let rows = &v.grid.as_ref().unwrap().rows;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0], old[1]);
    assert_eq!(rows[1][0], "r3");
    let address = v
        .grid
        .as_ref()
        .unwrap()
        .columns
        .iter()
        .position(|c| c == "management_address")
        .unwrap();
    assert_ne!(old[2][address], "192.0.2.3");
    assert_eq!(rows[1][address], "192.0.2.3");
    assert_eq!(v.changed, [1]);
}
