//! The link-down layers on the OSPF triangle of `fixture_store.rs`: the
//! parameter `down` of each query, table and claim request, and the
//! scenario twin in the status line.

use rsim_tui::app::{App, Job, Screen};

use crate::common::*;

/// The path query from the LAN of r1 to the LAN of r2, with no reply.
const QUERY: &str = "path --ingress r1/Ethernet1/3 --source.ip 203.0.113.10 --destination.ip 203.0.113.74 --network.transport tcp --source.port 40000 --destination.port 22 --no-reply";

fn triangle(name: &str) -> (App, rsim_tui::client::Api) {
    let dir = folder(name);
    fixture_store::write_triangle(&dir);
    started_on(Local::with_store(&dir), false)
}

/// The devices of the first path of the query view.
fn devices(a: &App) -> Vec<String> {
    a.query.as_ref().unwrap().answer.as_ref().unwrap().paths[0].devices()
}

#[test]
fn a_link_down_layer_changes_the_path_and_names_the_scenario_twin() {
    let (mut a, api) = triangle("layer-path");
    let snapshot = a.pinned.clone().unwrap();
    command(&mut a, &api, QUERY);
    assert_eq!(devices(&a), ["r1", "r2"]);
    assert_eq!(a.scenario, None);
    command(&mut a, &api, "down r1:Ethernet1/1");
    assert_eq!(a.layers, ["r1:Ethernet1/1"]);
    assert_eq!(a.screen, Screen::Query);
    assert_eq!(devices(&a), ["r1", "r3", "r2"]);
    let id = a.scenario.clone().unwrap();
    assert!(id.starts_with(&format!("{snapshot}~~")), "{id}");
    assert_eq!(a.pinned.as_deref(), Some(snapshot.as_str()));
    let buf = draw(&mut a, 140, 30);
    assert!(rows(&buf).join("\n").contains(&id));
    check("layer-query", &buf);
    command(&mut a, &api, "up r1:Ethernet1/1");
    assert!(a.layers.is_empty());
    assert_eq!(a.scenario, None);
    assert_eq!(devices(&a), ["r1", "r2"]);
}

#[test]
fn a_table_and_a_claim_run_on_the_scenario() {
    let (mut a, api) = triangle("layer-table");
    let check_route = |a: &App, next: &str| {
        let grid = a.view.as_ref().unwrap().grid.as_ref().unwrap();
        let routes: Vec<_> = grid
            .rows
            .iter()
            .filter(|r| r[0] == "r1" && r[1] == "default" && r[2] == "203.0.113.64/26")
            .collect();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0][3], "ospf");
        assert_eq!(grid.columns[5], "next_hops");
        assert_eq!(routes[0][5], serde_json::json!([next]));
    };
    command(&mut a, &api, "fib show --device r1");
    check_route(&a, "198.51.100.2@Ethernet1/1");
    command(&mut a, &api, "down r1:Ethernet1/1");
    command(&mut a, &api, "fib show --device r1");
    let id = a.scenario.clone().unwrap();
    assert!(id.contains("~~"), "{id}");
    assert_eq!(a.view.as_ref().unwrap().table, "fib");
    check_route(&a, "198.51.100.6@Ethernet1/2");
    command(&mut a, &api, "claim run path-mtu");
    assert_eq!(a.scenario.as_deref(), Some(id.as_str()));
    let o = a.claim.as_ref().unwrap().out.as_ref().unwrap();
    assert_eq!(o.twin.id, id);
    assert_eq!(o.twin.layers, ["link-down r1:Ethernet1/1"]);
}

/// The parameters `down` of a job.
fn down_of(j: &Job) -> Vec<String> {
    let q = match j {
        Job::Json { query, .. } | Job::Post { query, .. } | Job::Download { query, .. } => query,
    };
    q.iter()
        .filter(|(k, _)| k == "down")
        .map(|(_, v)| v.clone())
        .collect()
}

#[test]
fn each_query_table_and_claim_request_sends_the_layers_in_order() {
    let (mut a, _) = started(false);
    for l in ["r1:Ethernet1/1", "r2:Ethernet1/2"] {
        assert!(a.command(&format!("down {l}")).is_empty());
    }
    let layers = ["r1:Ethernet1/1", "r2:Ethernet1/2"];
    for text in [
        "fib show",
        "fib export --as csv --to fib.csv",
        "path --source.ip 10.1.0.10 --destination.ip 10.2.0.10",
        "claim run path-mtu",
        "claim run no-unknown --source.ip 10.1.0.10 --destination.ip 10.2.0.10",
    ] {
        let jobs = a.command(text);
        assert_eq!(jobs.len(), 1, "{text}");
        assert_eq!(down_of(&jobs[0]), layers, "{text}");
    }
}

#[test]
fn a_wrong_layer_gives_an_error() {
    let (mut a, _) = started(false);
    assert!(a.command("down r1:eth1").is_empty());
    assert!(a.command("down r1:eth1").is_empty());
    assert_eq!(a.error.as_deref(), Some("r1:eth1 is down"));
    assert!(a.command("up r2:eth1").is_empty());
    assert_eq!(a.error.as_deref(), Some("r2:eth1 is not down"));
    assert_eq!(a.layers, ["r1:eth1"]);
}

#[test]
fn a_layer_on_a_twin_that_is_not_a_store_twin_gives_the_problem() {
    let (mut a, api) = started(false);
    command(&mut a, &api, "fib show");
    let jobs = a.command("down leaf1:eth1");
    assert_eq!(jobs.len(), 1);
    run(&mut a, &api, jobs);
    assert!(
        a.error.as_deref().unwrap().contains("store twin"),
        "{:?}",
        a.error
    );
}

#[test]
fn returning_to_a_tab_after_a_layer_change_re_runs_the_stale_view() {
    let (mut a, api) = triangle("layer-stale-tab");
    command(&mut a, &api, QUERY);
    assert_eq!(devices(&a), ["r1", "r2"]);
    // Switch to Tables and apply a link-down layer there.
    let jobs = a.select_tab(rsim_tui::frame::Tab::Tables);
    assert!(jobs.is_empty());
    command(&mut a, &api, "down r1:Ethernet1/1");
    assert_eq!(a.layers, ["r1:Ethernet1/1"]);
    // Switching back to Trace must immediately request the updated query with
    // the active `down` parameter instead of showing the pre-layer answer.
    let jobs = a.select_tab(rsim_tui::frame::Tab::Trace);
    assert_eq!(jobs.len(), 1);
    assert_eq!(down_of(&jobs[0]), ["r1:Ethernet1/1"]);
    run(&mut a, &api, jobs);
    assert_eq!(devices(&a), ["r1", "r3", "r2"]);
    // Switching away and back with no new layer change sends no extra request.
    assert!(a.select_tab(rsim_tui::frame::Tab::Tables).is_empty());
    assert!(a.select_tab(rsim_tui::frame::Tab::Trace).is_empty());
}
