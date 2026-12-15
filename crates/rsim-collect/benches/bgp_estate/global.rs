//! Measure cycle three of the global demo in a fresh temporary store.
//! Compare the loaded twin to the materialised snapshot and a reload
//! pinned to that cycle. No scenario or service call is made.

use std::collections::BTreeMap;

use rsim_cli::args;
use rsim_cli::commands::{self, Loaded};
use rsim_collect::demo::{CYCLE_MS, START_MS};
use rsim_contract::twin::TwinJson;
use serde_json::json;

use super::phase;

fn guards(twin: &Loaded) {
    let mut routes = BTreeMap::new();
    let mut lsas = BTreeMap::new();
    let mut seeded = Vec::new();
    for (device, rows) in &twin.guard {
        for row in rows {
            let category = row.category.name();
            *routes.entry(category).or_insert(0usize) += 1;
            if category == "seeded" {
                seeded.push(format!("{device} {} {}", row.vrf, row.prefix));
            }
        }
    }
    for row in twin.ospf_guard.values().flatten() {
        *lsas.entry(row.category.name()).or_insert(0usize) += 1;
    }
    println!(
        "snapshot={} devices={} endpoints={} sessions={} routes={routes:?} lsas={lsas:?}",
        twin.identity.id,
        twin.devices().len(),
        twin.endpoints().count(),
        twin.control.sessions.len(),
    );
    assert!(twin.unguarded.is_empty());
    assert_eq!(
        seeded,
        ["ams-bl2 PROD 10.200.0.0/16", "iad-bl2 PROD 10.200.0.0/16"]
    );
    assert_eq!(routes.len(), 2);
    assert!(routes.contains_key("match"));
    assert_eq!(lsas.len(), 1);
    assert!(lsas.contains_key("match"));
    let bgp = twin
        .control
        .convergence
        .iter()
        .find(|r| r.scope == "bgp")
        .unwrap();
    assert_eq!(bgp.state, "converged", "{bgp:?}");
}

fn queries(topology: &str, twin: &Loaded) -> Vec<Vec<u8>> {
    // The London WAN ACL denies the database port. Cycle two permits
    // DEV requests to the database but keeps the reply blocked.
    let mut answers = Vec::new();
    for (src, dst, port, forward, reply) in [
        (
            "10.10.110.20",
            "10.16.10.11",
            443,
            "deliver",
            Some("deliver"),
        ),
        ("10.10.110.20", "10.16.30.11", 5432, "drop", None),
        ("10.32.10.11", "10.16.30.11", 5432, "deliver", Some("drop")),
        (
            "10.16.10.11",
            "10.16.158.11",
            5432,
            "deliver",
            Some("deliver"),
        ),
    ] {
        let fields = json!({"topology":topology,"source.ip":src,"destination.ip":dst,
            "network.transport":"tcp","source.port":40000,"destination.port":port,"reply":true});
        let query = args::query(fields.as_object().unwrap(), &[]).unwrap();
        let path = phase("path", || commands::path(&query, twin).unwrap());
        let answer = &path.answer;
        assert!(answer.branches_cut.is_none() && !answer.branches.is_empty());
        for branch in &answer.branches {
            assert_eq!(branch.verdict.kind, forward, "{src} to {dst} port {port}");
            let back = answer
                .replies
                .iter()
                .find(|r| r.forward_branch == branch.index);
            if let Some(expected) = reply {
                let b = back.unwrap();
                assert!(b.ran);
                let a = b.answer.as_ref().unwrap();
                assert!(a.branches_cut.is_none() && !a.branches.is_empty());
                for b in &a.branches {
                    assert_eq!(
                        b.verdict.kind, expected,
                        "reply to {src} from {dst} port {port}"
                    );
                }
            } else {
                assert!(back.is_none_or(|b| !b.ran && b.answer.is_none()));
            }
        }
        let bytes = phase("path_json", || serde_json::to_vec(&path).unwrap());
        println!(
            "src={src} dst={dst} port={port} branches={} forward={forward} reply={reply:?} bytes={}",
            answer.branches.len(),
            bytes.len()
        );
        answers.push(bytes);
    }
    answers
}

pub(super) fn check(folder: &str, topology: &str, base: &Loaded) {
    let snapshot = phase("snapshot", || {
        commands::open_store(folder)
            .unwrap()
            .latest()
            .unwrap()
            .unwrap()
    });
    assert_eq!(snapshot.devices.len(), 43);
    assert_eq!(snapshot.manifest.time, START_MS + 2 * CYCLE_MS);
    assert_eq!(base.identity, TwinJson::snapshot(snapshot.manifest.time));
    assert!(base.source.as_ref().unwrap().snapshot == snapshot);
    let cycle = snapshot.manifest.cycle;
    let sections: usize = snapshot.devices.values().map(|d| d.sections.len()).sum();
    println!("cycle={cycle} sections={sections}");
    phase("guards", || guards(base));
    let before = queries(topology, base);
    let reload = phase("reload", || {
        commands::load_store_at(folder, Some(cycle), &[]).unwrap()
    });
    assert!(reload.source.as_ref().unwrap().snapshot == snapshot);
    assert_eq!(reload.identity, base.identity);
    assert_eq!(reload.control, base.control);
    assert!(reload.guard == base.guard && reload.ospf_guard == base.ospf_guard);
    assert!(
        queries(topology, &reload) == before,
        "global reload answers differ"
    );
}
