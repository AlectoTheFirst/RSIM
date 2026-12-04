//! The twin of a scenario built on a held base against the twin of the full
//! build, on a store twin of the OSPF triangle of the NX-OS switches r1, r2
//! and r3.

use std::path::PathBuf;

use rsim_cli::commands::{self, Loaded};
use rsim_cli::{args, tables};
use rsim_ingest::scenario::{Layer, SourcePatch};
use serde_json::{Value, json};

#[path = "support/fixture_store.rs"]
mod fixture_store;

/// The data folder of the triangle, written once for each test.
#[allow(clippy::disallowed_methods)]
fn store(name: &str) -> String {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write_triangle(&dir);
    dir.display().to_string()
}

fn object(v: Value) -> serde_json::Map<String, Value> {
    v.as_object().expect("an object").clone()
}

/// The JSON of a path query, of a set query and of the tables `fib`,
/// `functions` and `rib-guard` of a twin.
fn answers(topology: &str, t: &Loaded) -> Vec<String> {
    let path = object(json!({
        "topology": topology,
        "ingress": "r1/Ethernet1/3",
        "source.ip": "203.0.113.10",
        "destination.ip": "203.0.113.74",
        "network.transport": "tcp",
        "source.port": 40000,
        "destination.port": 22,
    }));
    let set = object(json!({
        "topology": topology,
        "ingress": "r1/Ethernet1/3",
        "source.ip": "203.0.113.0/26",
        "destination.ip": "203.0.113.64/26",
        "network.transport": "tcp",
        "destination.port": "22,80",
    }));
    let mut out = vec![
        text(&commands::path(&args::query(&path, &[]).unwrap(), t).unwrap()),
        text(&commands::set(&args::set_query(&set, &[]).unwrap(), t).unwrap()),
        text(&commands::devices(topology, t)),
    ];
    for table in ["fib", "functions", "rib-guard"] {
        out.push(text(
            &tables::show(topology, t, table, &Default::default()).unwrap(),
        ));
    }
    out
}

fn text<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_string(v).expect("the value is JSON")
}

#[test]
fn a_scenario_on_a_held_twin_gives_the_bytes_of_the_full_build() {
    let folder = store("delta-bytes");
    let topology = format!("store:{folder}");
    let base = commands::load_store_at(&folder, None, &[]).unwrap();
    let snippet = Layer::Source(SourcePatch::MergeSnippet {
        device: "r2".into(),
        section: "config".into(),
        text: "ip access-list LAN-IN\n  10 deny tcp any any eq 22\n  20 permit ip any any\ninterface Ethernet1/3\n  ip access-group LAN-IN out\n".into(),
    });
    let cases = [
        vec![Layer::link_down("r1:Ethernet1/1").unwrap()],
        vec![snippet.clone()],
        vec![Layer::parse("device-down r3").unwrap(), snippet],
    ];
    for layers in cases {
        let full = commands::load_store_at(&folder, None, &layers).unwrap();
        let on = commands::load_on(&base, &folder, &layers, None).unwrap();
        assert_eq!(on.identity.id, full.identity.id);
        assert_eq!(answers(&topology, &on), answers(&topology, &full));
        let all = on.functions().count();
        let new = on.twin.not_shared_with(&base.twin).len();
        assert!(new < all, "{new} of {all} functions are not shared");
        assert_eq!(full.twin.not_shared_with(&base.twin).len(), all);
    }
    // No layer gives the functions of the base.
    let none = commands::load_on(&base, &folder, &[], None).unwrap();
    assert_eq!(none.twin.not_shared_with(&base.twin), []);
    assert_eq!(answers(&topology, &none), answers(&topology, &base));
}

#[test]
fn a_cost_layer_and_a_macro_on_a_held_twin_give_the_bytes_of_the_full_build() {
    let folder = store("delta-semantic");
    let topology = format!("store:{folder}");
    let base = commands::load_store_at(&folder, None, &[]).unwrap();
    let layer = |text: &str| Layer::parse(text).unwrap();
    let cost = layer("ospf-cost r1:Ethernet1/1 100");
    // The layers of each case, and true if the path to the LAN of r2 goes
    // through r3.
    let cases = [
        (vec![cost.clone()], true),
        (vec![cost, layer("drain-device r3")], false),
        (vec![layer("fail-selector links r1,r2")], true),
        (vec![layer("fail-selector devices r2,r3")], false),
    ];
    assert!(!answers(&topology, &base)[0].contains("\"r3/"));
    for (layers, through_r3) in cases {
        let full = commands::load_store_at(&folder, None, &layers).unwrap();
        let on = commands::load_on(&base, &folder, &layers, None).unwrap();
        assert_eq!(on.identity.id, full.identity.id);
        let after = answers(&topology, &on);
        assert_eq!(after, answers(&topology, &full));
        assert_eq!(after[0].contains("\"r3/"), through_r3, "{layers:?}");
        let all = on.functions().count();
        let new = on.twin.not_shared_with(&base.twin).len();
        assert!(new < all, "{new} of {all} functions are not shared");
    }
}

#[test]
fn a_scenario_twin_is_no_base_of_a_scenario() {
    let folder = store("delta-base");
    let layers = [Layer::link_down("r1:Ethernet1/1").unwrap()];
    let scenario = commands::load_store_at(&folder, None, &layers).unwrap();
    let e = commands::load_on(&scenario, &folder, &layers, None)
        .err()
        .expect("an error");
    assert_eq!(e.code, rsim_cli::ErrorCode::InvalidQuery);
    assert!(
        e.detail.ends_with("is not a snapshot of a store"),
        "{}",
        e.detail
    );
}
