//! The layers of a scenario on a store twin of the OSPF triangle of the
//! NX-OS switches r1, r2 and r3.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::Value;

use rsim_test_support::fixture_store;

const LAYER: &str = "layer 1: link-down r1:Ethernet1/1";

/// The data folder of the triangle, written once for each test.
#[allow(clippy::disallowed_methods)]
fn store(name: &str) -> String {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write_triangle(&dir);
    format!("store:{}", dir.display())
}

fn rsim(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rsim"))
        .args(args)
        .output()
        .expect("rsim runs")
}

fn json_of(o: &Output) -> Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
        panic!(
            "{e}: {}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    })
}

/// The flags of a path query from the LAN host of r1 to `dst`.
fn query(dst: &str) -> Vec<String> {
    [
        "--ingress",
        "r1/Ethernet1/3",
        "--source.ip",
        "203.0.113.10",
        "--destination.ip",
        dst,
        "--network.transport",
        "tcp",
        "--source.port",
        "40000",
        "--destination.port",
        "22",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

fn path(topology: &str, dst: &str, down: &[&str]) -> Output {
    let mut a: Vec<String> = vec!["path".into(), topology.into()];
    a.extend(query(dst));
    a.extend(["--no-reply", "--format", "json"].map(String::from));
    for d in down {
        a.extend(["--down".to_string(), d.to_string()]);
    }
    let args: Vec<&str> = a.iter().map(String::as_str).collect();
    rsim(&args)
}

/// The devices of the steps of the one branch of a path answer, each once
/// in order.
fn devices(v: &Value) -> Vec<String> {
    let branches = v["answer"]["branches"].as_array().unwrap();
    assert_eq!(branches.len(), 1, "{v:#}");
    let mut out: Vec<String> = Vec::new();
    for s in branches[0]["steps"].as_array().unwrap() {
        let f = s["function"].as_str().unwrap();
        let d = f.split('/').next().unwrap().to_string();
        if out.last() != Some(&d) {
            out.push(d);
        }
    }
    out
}

#[test]
fn a_link_down_moves_the_path_and_the_twin_has_the_layer() {
    crate::cases::check!(
        a_link_down_moves_the_path_and_the_twin_has_the_layer_case,
        a_scenario_writes_no_file_in_the_data_folder,
    );
}

fn a_link_down_moves_the_path_and_the_twin_has_the_layer_case() {
    let topology = store("rsim-cli-scenario-path");
    let base = path(&topology, "203.0.113.74", &[]);
    assert_eq!(base.status.code(), Some(0), "{base:?}");
    let v = json_of(&base);
    assert_eq!(devices(&v), ["r1", "r2"]);
    assert_eq!(v["twin"]["layers"], serde_json::json!([]));
    assert!(!v.to_string().contains(LAYER));

    let o = path(&topology, "203.0.113.74", &["r1:Ethernet1/1"]);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let v = json_of(&o);
    assert_eq!(devices(&v), ["r1", "r3", "r2"]);
    assert_eq!(
        v["twin"]["layers"],
        serde_json::json!(["link-down r1:Ethernet1/1"])
    );
    let id = v["twin"]["id"].as_str().unwrap();
    let snapshot = json_of(&base)["twin"]["id"].as_str().unwrap().to_string();
    assert_eq!(id.len(), snapshot.len() + 2 + 12);
    assert!(id.starts_with(&format!("{snapshot}~~")), "{id}");
    assert_eq!(v["twin"]["base"], snapshot.as_str());
    assert!(v.to_string().contains(LAYER), "{v:#}");

    // The same scenario gives the same bytes.
    let again = path(&topology, "203.0.113.74", &["r1:Ethernet1/1"]);
    assert_eq!(again.stdout, o.stdout);
}

#[test]
fn a_bgp_route_is_unknown_with_a_layer_and_the_claim_and_the_table_take_the_layer() {
    let topology = store("rsim-cli-scenario-claim");
    let o = path(&topology, "192.0.2.130", &["r2:Ethernet1/2"]);
    let v = json_of(&o);
    assert_eq!(devices(&v), ["r1"]);
    let text = v.to_string();
    assert!(
        text.contains("bgp route not computed: no bgp process of the vrf"),
        "{v:#}"
    );

    let claim = |down: &[&str]| {
        let mut a: Vec<String> = [topology.as_str(), "claim", "run", "no-unknown"]
            .map(String::from)
            .to_vec();
        a.extend(query("192.0.2.130"));
        for d in down {
            a.extend(["--down".to_string(), d.to_string()]);
        }
        a.extend(["--format", "json"].map(String::from));
        let args: Vec<&str> = a.iter().map(String::as_str).collect();
        rsim(&args)
    };
    let base = claim(&[]);
    assert_eq!(base.status.code(), Some(0), "{base:?}");
    let o = claim(&["r2:Ethernet1/2"]);
    let v = json_of(&o);
    assert_ne!(v["result"], "confirmed", "{v:#}");
    assert_eq!(
        v["twin"]["layers"],
        serde_json::json!(["link-down r2:Ethernet1/2"])
    );

    // The row of 203.0.113.64/26 of r1 in the table `fib`.
    let fib = |down: &[&str]| {
        let mut a = vec![
            topology.as_str(),
            "fib",
            "show",
            "--device",
            "r1",
            "--format",
            "json",
        ];
        for d in down {
            a.extend(["--down", *d]);
        }
        let v = json_of(&rsim(&a));
        let columns: Vec<&str> = v["columns"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap())
            .collect();
        let at = columns.iter().position(|c| *c == "prefix").unwrap();
        let rows: Vec<&Value> = v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r[at] == "203.0.113.64/26")
            .collect();
        assert_eq!(rows.len(), 1, "{v:#}");
        (rows[0].to_string(), v["twin"]["layers"].clone())
    };
    let (row, layers) = fib(&[]);
    assert!(row.contains("198.51.100.2@Ethernet1/1"), "{row}");
    assert_eq!(layers, serde_json::json!([]));
    let (row, layers) = fib(&["r1:Ethernet1/1"]);
    assert!(row.contains("198.51.100.6@Ethernet1/2"), "{row}");
    assert!(!row.contains("@Ethernet1/1"), "{row}");
    assert!(row.contains(LAYER), "{row}");
    assert_eq!(layers, serde_json::json!(["link-down r1:Ethernet1/1"]));
}

#[test]
fn a_layer_is_refused_on_a_missing_interface_and_on_a_hand_built_twin() {
    let topology = store("rsim-cli-scenario-refused");
    let o = path(&topology, "203.0.113.74", &["r1:Ethernet1/9"]);
    assert_eq!(o.status.code(), Some(1));
    let v = json_of(&o);
    assert_eq!(v["error"]["code"], "invalid_query", "{v:#}");
    assert!(
        v["error"]["detail"]
            .as_str()
            .unwrap()
            .contains("no interface Ethernet1/9 in the config of r1"),
        "{v:#}"
    );
    let o = path("leaf-spine", "203.0.113.74", &["r1:Ethernet1/1"]);
    assert_eq!(json_of(&o)["error"]["code"], "invalid_query");
    let o = path(&topology, "203.0.113.74", &["r1-Ethernet1/1"]);
    assert_eq!(json_of(&o)["error"]["code"], "invalid_query");
}

/// Each file below `dir` with its bytes.
fn files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                todo.push(path);
            } else {
                let bytes = std::fs::read(&path).unwrap();
                out.insert(path, bytes);
            }
        }
    }
    out
}

/// The folder of a topology `store:<folder>`.
fn folder(topology: &str) -> &str {
    topology.strip_prefix("store:").unwrap()
}

fn a_scenario_writes_no_file_in_the_data_folder() {
    let topology = store("rsim-cli-scenario-no-write");
    let before = files(Path::new(folder(&topology)));
    assert!(before.len() > 3, "{:?}", before.keys());
    let o = path(&topology, "203.0.113.74", &["r1:Ethernet1/1"]);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let o = path(&topology, "192.0.2.130", &["r2:Ethernet1/2"]);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert_eq!(files(Path::new(folder(&topology))), before);
}

#[test]
fn a_replace_section_layer_needs_the_hash_of_the_config_of_the_snapshot() {
    use rsim_ingest::scenario::{Layer, SourcePatch};
    let topology = store("rsim-cli-scenario-replace");
    let dir = folder(&topology);
    let before = files(Path::new(dir));
    let store = rsim_cli::commands::open_store(dir).unwrap();
    let snap = store.latest().unwrap().unwrap();
    let blob = snap.devices["r1"].section("config").unwrap().blob.unwrap();
    let config = String::from_utf8(store.read_blob(&blob).unwrap()).unwrap();
    let cost = "ip ospf cost 10";
    assert!(config.contains(cost));
    let layer = |hash: String| {
        Layer::Source(SourcePatch::ReplaceSection {
            device: "r1".into(),
            section: "config".into(),
            base_blob_hash: hash,
            text: config.replacen(cost, "ip ospf cost 100", 1),
        })
    };
    let devices = |layers: &[Layer]| {
        let loaded = rsim_cli::commands::load_store_at(dir, None, layers)?;
        let mut out: Vec<String> = Vec::new();
        let h = rsim_core::Header::request(
            "203.0.113.10".parse().unwrap(),
            "203.0.113.74".parse().unwrap(),
            rsim_core::PROTO_TCP,
        )
        .with_src_port(40000)
        .with_dst_port(22);
        let q = rsim_engine::Query::path(&loaded.twin, &h)
            .with_ingress("r1", "Ethernet1/3")
            .without_reply();
        let a = rsim_engine::Executor::new(&loaded.twin).run(&q).unwrap();
        for s in a.branches().next().unwrap().steps {
            let f = s.function.to_string();
            let d = f.split('/').next().unwrap().to_string();
            if out.last() != Some(&d) {
                out.push(d);
            }
        }
        Ok::<_, rsim_cli::error::QueryError>(out)
    };
    assert_eq!(devices(&[]).unwrap(), ["r1", "r2"]);
    // The cost 100 on the link to r2 moves the path through r3.
    assert_eq!(
        devices(&[layer(blob.to_string())]).unwrap(),
        ["r1", "r3", "r2"]
    );
    // The 12 characters of the file name are not the hash.
    let short: String = blob.to_string().chars().take(12).collect();
    for hash in [short, "0".repeat(64)] {
        let err = devices(&[layer(hash)]).expect_err("the layer is refused");
        assert_eq!(
            err.detail,
            "replace-section r1/config: the base hash of the layer is not the hash of the section"
        );
    }
    assert_eq!(files(Path::new(dir)), before);
}

#[test]
fn a_scenario_with_a_session_layer_and_a_replaced_config_gives_the_same_bytes_in_2_runs() {
    use rsim_ingest::scenario::{Layer, SourcePatch};
    let topology = store("rsim-cli-scenario-bytes");
    let dir = folder(&topology);
    let store = rsim_cli::commands::open_store(dir).unwrap();
    let snap = store.latest().unwrap().unwrap();
    let blob = snap.devices["r1"].section("config").unwrap().blob.unwrap();
    let config = String::from_utf8(store.read_blob(&blob).unwrap()).unwrap();
    let layers = [
        Layer::parse("session-down ospf r2:Ethernet1/2").unwrap(),
        Layer::Source(SourcePatch::ReplaceSection {
            device: "r1".into(),
            section: "config".into(),
            base_blob_hash: blob.to_string(),
            text: config.replacen("ip ospf cost 10", "ip ospf cost 100", 1),
        }),
    ];
    let args = serde_json::json!({
        "topology": topology,
        "ingress": "r1/Ethernet1/3",
        "source.ip": "203.0.113.10",
        "destination.ip": "203.0.113.74",
        "network.transport": "tcp",
        "source.port": 40000,
        "destination.port": 22,
    });
    let args = args.as_object().unwrap();
    let input = rsim_cli::args::query(args, &[]).expect("the query is valid");
    let answer = || {
        let loaded = rsim_cli::commands::load_store_at(dir, None, &layers).unwrap();
        let out = rsim_cli::commands::path(&input, &loaded).unwrap();
        rsim_cli::json::to_text(&out, false)
    };
    let first = answer();
    assert_eq!(first, answer());
    let v: Value = serde_json::from_str(&first).unwrap();
    assert_eq!(
        v["twin"]["layers"],
        serde_json::json!([layers[0].text(), layers[1].text()])
    );
    // r2 and r3 have no adjacency, so the path stays on the link of the
    // cost 100.
    assert_eq!(devices(&v), ["r1", "r2"]);
    let steps = v["answer"]["branches"][0]["steps"].to_string();
    assert!(steps.contains("layer 2: replace-section r1/config"));
}

/// Runs `rsim scenario <args>` on a scenario folder and a data folder, with
/// JSON output.
fn named(scenarios: &Path, data: &str, args: &[&str]) -> Output {
    let folder = scenarios.display().to_string();
    let mut a = vec!["scenario"];
    a.extend(args);
    a.extend(["--scenarios", folder.as_str(), "--store", data]);
    a.extend(["--format", "json"]);
    rsim(&a)
}

#[test]
#[allow(clippy::disallowed_methods)]
fn the_scenario_commands_write_a_scenario_file_and_the_queries_run_on_it() {
    let topology = store("rsim-cli-named-data");
    let data = folder(&topology);
    let scenarios = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("rsim-cli-named-scenarios");
    let _ = std::fs::remove_dir_all(&scenarios);
    let before = files(Path::new(data));

    let o = named(&scenarios, data, &["create", "dc-move"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v = json_of(&o);
    assert_eq!(v["revision"], "r1");
    assert_eq!(v["revisions"][0]["author"], "rsim-cli");
    let o = named(
        &scenarios,
        data,
        &[
            "add-layer",
            "dc-move",
            "--title",
            "drain",
            "--edit",
            "link-down r1:Ethernet1/1",
            "--author",
            "ann",
        ],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));
    let v = json_of(&o);
    assert_eq!(v["layers"][0]["author"], "ann");
    let twin = v["twin"]["id"].as_str().unwrap().to_string();
    let etag = v["layers"][0]["etag"].as_str().unwrap().to_string();

    // A path query, a table and a claim on the scenario.
    let folder_text = scenarios.display().to_string();
    let with = ["--scenario", "dc-move", "--scenarios", folder_text.as_str()];
    let mut a: Vec<String> = vec!["path".into(), topology.clone()];
    a.extend(query("203.0.113.74"));
    a.extend(["--no-reply", "--format", "json"].map(String::from));
    a.extend(with.map(String::from));
    let args: Vec<&str> = a.iter().map(String::as_str).collect();
    let answer = json_of(&rsim(&args));
    assert_eq!(answer["twin"]["id"], twin.as_str());
    assert_eq!(devices(&answer), ["r1", "r3", "r2"]);
    assert!(answer.to_string().contains(LAYER));
    let mut a = vec![topology.as_str(), "fib", "show", "--device", "r1"];
    a.extend(with);
    a.extend(["--format", "json"]);
    assert_eq!(json_of(&rsim(&a))["twin"]["id"], twin.as_str());
    let mut both = args.clone();
    both.extend(["--down", "r1:Ethernet1/2"]);
    let o = rsim(&both);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(json_of(&o)["error"]["code"], "invalid_query");

    // A layer that the base refuses writes no revision.
    let file = scenarios.join("dc-move.json");
    let kept = std::fs::read(&file).unwrap();
    let o = named(
        &scenarios,
        data,
        &["add-layer", "dc-move", "--edit", "device-down r9"],
    );
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(json_of(&o)["error"]["code"], "layer_conflict");
    let o = named(
        &scenarios,
        data,
        &[
            "change-layer",
            "dc-move",
            "1",
            "--etag",
            "\"x.1\"",
            "--disable",
        ],
    );
    assert_eq!(json_of(&o)["error"]["code"], "twin_changed");
    assert_eq!(std::fs::read(&file).unwrap(), kept);

    let o = named(
        &scenarios,
        data,
        &["change-layer", "dc-move", "1", "--etag", &etag, "--disable"],
    );
    let v = json_of(&o);
    assert_eq!(v["layers"][0]["enabled"], false);
    assert_eq!(v["revision"], "r3");
    let o = named(
        &scenarios,
        data,
        &["clone", "dc-move", "dc-move-b", "--revision", "r2"],
    );
    assert_eq!(
        json_of(&o)["twin"]["layers"],
        serde_json::json!(["link-down r1:Ethernet1/1"])
    );
    let o = named(&scenarios, data, &["revert", "dc-move", "r2"]);
    assert_eq!(json_of(&o)["twin"]["id"], twin.as_str());
    let o = named(&scenarios, data, &["list"]);
    let names: Vec<String> = json_of(&o)["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["scenario"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(names, ["dc-move", "dc-move-b"]);

    // The text output of a scenario.
    let o = rsim(&[
        "scenario",
        "show",
        "dc-move",
        "--scenarios",
        folder_text.as_str(),
    ]);
    let text = String::from_utf8(o.stdout).unwrap();
    assert!(text.starts_with("dc-move r4 on snapshot-"), "{text}");
    assert!(text.contains("  link-down r1:Ethernet1/1\n"), "{text}");
    assert!(text.contains("r3 rsim-cli disable layer 1 "), "{text}");

    // The usage errors, and a scenario folder in the data folder.
    assert_eq!(rsim(&["scenario", "list"]).status.code(), Some(2));
    let o = rsim(&[
        "scenario",
        "create",
        "x",
        "--scenarios",
        folder_text.as_str(),
    ]);
    assert_eq!(o.status.code(), Some(2));
    let inside = format!("{data}/scenarios");
    let o = rsim(&[
        "scenario",
        "create",
        "x",
        "--scenarios",
        &inside,
        "--store",
        data,
    ]);
    assert_eq!(o.status.code(), Some(1));
    // A relative scenario folder from the data folder.
    for store in [data, "."] {
        let o = Command::new(env!("CARGO_BIN_EXE_rsim"))
            .args(["scenario", "create", "x", "--scenarios", "scen"])
            .args(["--store", store, "--format", "json"])
            .current_dir(data)
            .output()
            .expect("rsim runs");
        assert_eq!(o.status.code(), Some(1), "{store}");
        assert_eq!(json_of(&o)["error"]["code"], "scenario_store", "{store}");
    }
    assert_eq!(files(Path::new(data)), before);
}

#[test]
#[allow(clippy::disallowed_methods)]
fn a_scenario_takes_a_cost_edit_and_a_macro_by_their_texts() {
    let topology = store("rsim-cli-macro-data");
    let data = folder(&topology);
    let scenarios = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("rsim-cli-macro-scenarios");
    let _ = std::fs::remove_dir_all(&scenarios);
    assert!(
        named(&scenarios, data, &["create", "drain"])
            .status
            .success()
    );
    let cost = "ospf-cost r1:Ethernet1/1 100";
    let o = named(&scenarios, data, &["add-layer", "drain", "--edit", cost]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));
    let folder_text = scenarios.display().to_string();
    let run = || {
        let mut a: Vec<String> = vec!["path".into(), topology.clone()];
        a.extend(query("203.0.113.74"));
        a.extend(["--no-reply", "--format", "json", "--scenario", "drain"].map(String::from));
        a.extend(["--scenarios".to_string(), folder_text.clone()]);
        let args: Vec<&str> = a.iter().map(String::as_str).collect();
        json_of(&rsim(&args))
    };
    assert_eq!(devices(&run()), ["r1", "r3", "r2"]);
    let o = named(
        &scenarios,
        data,
        &["add-layer", "drain", "--edit", "drain-device r3"],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));
    let v = json_of(&o);
    assert_eq!(v["layers"][0]["edits"], serde_json::json!([cost]));
    assert_eq!(
        v["layers"][1]["edits"],
        serde_json::json!(["drain-device r3"])
    );
    let twin = v["twin"]["id"].as_str().unwrap().to_string();
    let answer = run();
    assert_eq!(answer["twin"]["id"], twin.as_str());
    assert_eq!(devices(&answer), ["r1", "r2"]);
    // The scenario file has the text of the macro and the kind of each
    // edit.
    let file = std::fs::read_to_string(scenarios.join("drain.json")).unwrap();
    let file: Value = serde_json::from_str(&file).unwrap();
    let file = file.to_string();
    assert!(file.contains(r#""kind":"macro""#), "{file}");
    assert!(file.contains(r#""kind":"semantic""#), "{file}");
    assert!(!file.contains("65535"), "{file}");

    // A text with the kind of another plane, a macro on a device that the
    // base does not have, and the macro of a site are refused.
    let state = serde_json::json!({"kind": "state", "text": "drain-device r3"}).to_string();
    for (edit, text) in [
        (state.as_str(), "is an edit of the kind macro"),
        (
            "drain-device r9",
            "no device r9 in the base of the scenario",
        ),
        ("fail-site fra", "the twin has no sites"),
    ] {
        let o = named(&scenarios, data, &["add-layer", "drain", "--edit", edit]);
        assert!(!o.status.success(), "{edit}");
        let detail = json_of(&o)["error"]["detail"].to_string();
        assert!(detail.contains(text), "{edit}: {detail}");
    }
}

#[test]
#[allow(clippy::disallowed_methods)]
fn a_scenario_with_an_added_device_has_its_preview_its_twin_and_its_impact() {
    let topology = store("rsim-cli-add-device-data");
    let data = folder(&topology);
    let scenarios =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("rsim-cli-add-device-scenarios");
    let _ = std::fs::remove_dir_all(&scenarios);
    let o = named(&scenarios, data, &["create", "new-router"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let edit = serde_json::json!({
        "kind": "add-device",
        "device": "r4",
        "vendor": "nxos",
        "text": "hostname r4\ninterface Ethernet1/3\n  no switchport\n  ip address 203.0.113.193/26\n  no shutdown\n",
    })
    .to_string();
    let o = named(
        &scenarios,
        data,
        &["add-layer", "new-router", "--edit", edit.as_str()],
    );
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));
    let v = json_of(&o);
    let text = v["layers"][0]["edits"][0].as_str().unwrap();
    assert!(text.starts_with("add-device r4/config "), "{text}");
    // The output has the stanza keys of the preview and no other config
    // line.
    assert!(!String::from_utf8_lossy(&o.stdout).contains("203.0.113.193"));
    let preview = &v["previews"][0];
    assert_eq!(preview["device"], "r4");
    assert_eq!(
        preview["stanzas_added"],
        serde_json::json!([["hostname r4"], ["interface Ethernet1/3"]])
    );
    assert_eq!(preview["stanzas_modified"], serde_json::json!([]));
    assert_eq!(preview["stanzas_removed"], serde_json::json!([]));

    // A path query that enters the new device.
    let folder_text = scenarios.display().to_string();
    let with = [
        "--scenario",
        "new-router",
        "--scenarios",
        folder_text.as_str(),
    ];
    let mut a = vec![
        "path",
        topology.as_str(),
        "--ingress",
        "r4/Ethernet1/3",
        "--source.ip",
        "203.0.113.202",
        "--destination.ip",
        "203.0.113.193",
        "--network.transport",
        "tcp",
        "--destination.port",
        "22",
        "--no-reply",
        "--format",
        "json",
    ];
    a.extend(with);
    let answer = json_of(&rsim(&a));
    assert_eq!(answer["twin"]["id"], v["twin"]["id"]);
    assert_eq!(devices(&answer), ["r4"]);
    assert_eq!(
        answer["answer"]["branches"][0]["verdict"]["kind"],
        "deliver"
    );
    assert_eq!(
        answer["answer"]["branches"][0]["verdict"]["destination"]["device"],
        preview["device"]
    );
    assert_eq!(preview["layer"], 1);
    assert_eq!(preview["edit"], 1);
    assert!(
        preview["impact_domains"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d == "forwarding_only")
    );
    assert!(answer.to_string().contains("layer 1: add-device r4/config"));

    // The impact against the base, which has no such device.
    let mut a = vec!["impact", topology.as_str()];
    a.extend(with);
    a.extend(["--format", "json"]);
    let o = rsim(&a);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));
    let impact = json_of(&o);
    assert_eq!(impact["kind"], "impact");
    assert_eq!(impact["twin"]["id"], v["twin"]["id"]);
    assert_eq!(impact["confirmed"]["routes_total"], 2);
    assert_eq!(
        impact["confirmed"]["routes"],
        serde_json::json!([
            {"change":"added","device":"r4","vrf":"default","function":"r4/route",
             "prefix":"203.0.113.192/26","before":null,"after":{"kind":"connected","next_hops":["Ethernet1/3"],"unknown":null}},
            {"change":"added","device":"r4","vrf":"default","function":"r4/route",
             "prefix":"203.0.113.193/32","before":null,"after":{"kind":"local","next_hops":[],"unknown":null}},
        ])
    );
}

#[test]
fn explicit_exits_apply_only_to_the_requested_path_or_set() {
    let topology = store("rsim-cli-scenario-edges");
    let dst = "203.0.113.74";
    let args = query(dst);
    for cmd in ["path", "set"] {
        let mut flags = vec![cmd, topology.as_str(), "--no-reply", "--format", "json"];
        flags.extend(args.iter().map(String::as_str));
        flags.extend(["--edge", "r2:Ethernet1/3", "--edge", "r3:Ethernet1/3"]);
        let output = rsim(&flags);
        assert!(output.status.success(), "{output:?}");
        let v = json_of(&output);
        assert_eq!(
            v["twin"]["layers"],
            serde_json::json!(["edge r2:Ethernet1/3", "edge r3:Ethernet1/3"])
        );
        assert!(v["answer"].to_string().contains("owner mark"), "{v}");
        flags.extend(["--edge", "r1:Ethernet1/1"]);
        assert!(!rsim(&flags).status.success());
    }
    let base = json_of(&path(&topology, dst, &[]));
    assert!(
        base["answer"]
            .to_string()
            .contains("no link on interface Ethernet1/3")
    );
}
