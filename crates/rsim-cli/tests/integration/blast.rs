//! The blast radius and the sweep of the link failures on a store twin of
//! the OSPF triangle of the NX-OS switches r1, r2 and r3, against the
//! stored answers `blast-radius-triangle.json` and `sweep-triangle.json` in
//! `tests/golden/`. Each field `provenance` of a stored answer is empty,
//! because the span of a collected row holds a hash under the keys of the
//! store. With `RSIM_BLESS=1`, the test writes the stored answers.

use std::path::PathBuf;

use rsim_cli::blast::{self, Layers, Selector};
use rsim_cli::commands::{self, Loaded};
use rsim_cli::json::FromEngine;
use rsim_cli::{SetInput, args};
use rsim_contract::blast::ImpactKind;
use rsim_contract::json::SummaryResultJson;
use rsim_engine::{Answer, Executor, Query};
use rsim_ingest::scenario::Layer;
use serde_json::{Value, json};

use rsim_test_support::fixture_store;

/// The topology name of the stored answers.
const TOPOLOGY: &str = "store:triangle";

/// The data folder of the triangle, written once for each test.
#[allow(clippy::disallowed_methods)]
fn store(name: &str) -> String {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write_triangle(&dir);
    dir.display().to_string()
}

/// A set query from the host of the LAN of r1 to a host of the LAN of r2
/// and to an address with a BGP route, on TCP port 22.
fn input() -> SetInput {
    input_for("203.0.113.74,192.0.2.130")
}

fn input_for(destinations: &str) -> SetInput {
    let v = json!({
        "topology": TOPOLOGY,
        "ingress": "r1/Ethernet1/3",
        "source.ip": "203.0.113.10",
        "destination.ip": destinations,
        "network.transport": "tcp",
        "destination.port": "22",
    });
    args::set_query(v.as_object().unwrap(), &[]).unwrap()
}

fn down(link: &str) -> Vec<Layer> {
    vec![Layer::link_down(link).unwrap()]
}

#[allow(clippy::disallowed_methods)]
fn write(path: &PathBuf, text: &str) {
    std::fs::write(path, text).unwrap();
}

/// Compares the output, with each field `provenance` empty, with its
/// stored answer.
fn stored<T: serde::Serialize + serde::de::DeserializeOwned>(file: &str, o: &T) {
    fn clear(v: &mut Value) {
        match v {
            Value::Object(m) => {
                for (k, x) in m.iter_mut() {
                    if k == "provenance" {
                        *x = json!([]);
                    } else {
                        clear(x);
                    }
                }
            }
            Value::Array(a) => a.iter_mut().for_each(clear),
            _ => {}
        }
    }
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(file);
    let mut v = serde_json::to_value(o).unwrap();
    clear(&mut v);
    let o: T = serde_json::from_value(v).unwrap();
    let text = rsim_cli::json::to_text(&o, false) + "\n";
    if std::env::var_os("RSIM_BLESS").is_some() {
        write(&path, &text);
    }
    let want = std::fs::read_to_string(&path).unwrap_or_default();
    assert_eq!(text, want, "{file} differs from the stored answer");
}

/// The kind of a summary result, the kind of its verdict and the code of
/// its reason. A set query and a path query give other detail texts.
fn kinds(r: &SummaryResultJson) -> Value {
    let v = serde_json::to_value(r).unwrap();
    json!([v["kind"], v["verdict_kind"], v["verdict"]["reason"]["code"]])
}

/// The one summary result of an answer.
fn result(a: &Answer) -> Value {
    assert_eq!(a.summary.len(), 1);
    kinds(&SummaryResultJson::new(&a.summary[0].summary))
}

/// The snapshot twin of a data folder, and the twin with a link-down
/// layer built on it.
fn load(folder: &str, layer: &str) -> (Loaded, Loaded) {
    let base = commands::load_store_at(folder, None, &[]).unwrap();
    let twin = commands::load_on(&base, folder, &down(layer), None).unwrap();
    (base, twin)
}

fn twins(name: &str, layer: &str) -> (String, Loaded, Loaded) {
    let folder = store(name);
    let (base, twin) = load(&folder, layer);
    (folder, base, twin)
}

#[test]
fn the_blast_radius_has_the_packets_with_a_changed_result_and_the_moved_paths() {
    let (folder, base, twin) = twins("blast-radius", "r1:Ethernet1/1");
    let o = blast::radius(&input(), &twin, &base, None).unwrap();
    assert_eq!(o.kind, "blast_radius");
    assert_eq!(o.against.id, base.identity.id);
    assert_eq!(o.twin.layers, ["link-down r1:Ethernet1/1"]);
    // The BGP route of 192.0.2.130 is not computed in a scenario. The path
    // to 203.0.113.74 moves to r3 and has the same result.
    assert_eq!(o.changed_total, 1);
    let change = serde_json::to_value(&o.changed[0]).unwrap();
    assert!(
        change["packets"].to_string().contains("192.0.2.130"),
        "{change:#}"
    );
    assert!(
        !change["packets"].to_string().contains("203.0.113.74"),
        "{change:#}"
    );
    assert_eq!(change["after"]["verdict_kind"], "unknown");
    assert_ne!(change["before"]["verdict_kind"], "unknown");
    // The 2 grouped causes pair each destination by packet set.
    assert_eq!(o.causes_total, 2);
    assert_eq!(o.causes.len(), 2);
    assert_eq!(o.causes[0].impact, ImpactKind::Rerouted);
    assert_eq!(o.causes[0].after_devices, ["r1", "r3", "r2"]);
    assert_eq!(o.causes[1].impact, ImpactKind::Changed);
    assert_eq!(o.causes[1].before, "drop");
    assert_eq!(o.causes[1].after, "unknown");
    // The 2 paths of the query: the moved path and the path with the
    // route that is not computed.
    assert_eq!(
        (
            o.paths.counts.added,
            o.paths.counts.removed,
            o.paths.counts.changed
        ),
        (0, 0, 2)
    );
    let moved = o
        .paths
        .paths
        .iter()
        .find(|p| p.path.devices == ["r1", "r3", "r2"])
        .expect("the moved path");
    assert_eq!(
        moved.before.as_ref().map(|b| b.devices.clone()),
        Some(vec!["r1".to_string(), "r2".to_string()])
    );
    assert!(moved.first_step.is_some());
    assert_eq!(o.symmetry.regressions_total, 0);
    stored("blast-radius-triangle.json", &o);

    // A second build of the 2 twins gives the same bytes.
    let (base, twin) = load(&folder, "r1:Ethernet1/1");
    let again = blast::radius(&input(), &twin, &base, None).unwrap();
    assert_eq!(
        rsim_cli::json::to_text(&again, false),
        rsim_cli::json::to_text(&o, false)
    );

    // A limit cuts the lists and keeps the counts.
    let cut = blast::radius(&input(), &twin, &base, Some(0)).unwrap();
    assert!(cut.changed.is_empty() && cut.paths.paths.is_empty() && cut.causes.is_empty());
    assert_eq!(cut.changed_total, 1);
    assert_eq!(cut.causes_total, 2);
    assert_eq!(cut.paths.counts, o.paths.counts);
    let e = blast::radius(&input(), &twin, &base, Some(1001)).unwrap_err();
    assert_eq!(e.detail, "limit is 1001, and the most is 1000");
}

#[test]
fn a_packet_of_a_change_has_the_2_results_of_the_change_as_a_path_query() {
    let (_, base, twin) = twins("blast-witness", "r1:Ethernet1/1");
    let before = commands::run_set(&input(), &base).unwrap();
    let after = commands::run_set(&input(), &twin).unwrap();
    let arena = twin.twin.arena(None);
    let (compared, changes) = blast::changes(&before, &after, &arena).unwrap();
    let members = compared.describe();
    assert_eq!(members.len(), 1);
    let header = &members[0].original;
    assert_eq!(
        header.get(rsim_core::HeaderField::Vlan),
        &rsim_core::Values::Absent
    );
    assert_eq!(
        header.get(rsim_core::HeaderField::TcpFlags).single(),
        Some(2)
    );
    assert_eq!(
        header.get(rsim_core::HeaderField::SrcPort),
        &rsim_core::Values::Ranges(vec![(49152, 65535)])
    );
    assert_eq!(changes.len(), 1);
    let packet = changes[0].packets.witness().expect("a packet").original;
    let run = |t: &Loaded| {
        let q = Query::path(&t.twin, &packet).with_ingress("r1", "Ethernet1/3");
        result(&Executor::new(&t.twin).run(&q).unwrap())
    };
    assert_eq!(Some(run(&base)), changes[0].before.as_ref().map(kinds));
    assert_eq!(Some(run(&twin)), changes[0].after.as_ref().map(kinds));
    assert_ne!(run(&base), run(&twin));
    // A twin against itself has no change.
    let (_, none) = blast::changes(&after, &after, &arena).unwrap();
    assert!(none.is_empty());
}

#[test]
fn named_source_prefix_keeps_disabled_offsets_across_cached_pairs_and_refusals() {
    use rsim_cli::scenarios::{Scenarios, StoreBases};
    use rsim_contract::scenario::{EditIn, LayerIn, ScenarioIn};
    use rsim_ingest::estate::{self, ScenarioError, ScenarioSweep};
    use rsim_test_support::delta;

    let data = store("rsim-cli-sweep-prefix");
    let bases = StoreBases(&data);
    let plans = Scenarios::memory();
    plans
        .create(
            &bases,
            "tester",
            None,
            &ScenarioIn {
                name: "test".into(),
                base: None,
            },
        )
        .unwrap();
    let saved = plans.head("test").unwrap();
    let inactive = LayerIn {
        enabled: Some(false),
        title: Some("sweep.4".into()),
        edits: vec![EditIn::State {
            text: "device-down r3".into(),
        }],
    };
    plans
        .add_layer(&bases, "tester", None, "test", &inactive)
        .unwrap();
    let empty = plans.head("test").unwrap();
    assert_eq!(saved.identity, empty.identity);
    assert_eq!(saved.plan.scenario_view().unwrap().revision, "r1");
    assert_eq!(empty.plan.scenario_view().unwrap().revision, "r2");
    let patch = LayerIn {
        edits: vec![EditIn::MergeSnippet {
            device: "r1".into(),
            section: "config".into(),
            text: "interface Ethernet1/1\n  ip ospf cost 100\n".into(),
        }],
        ..Default::default()
    };
    let enabled = plans
        .add_layer(&bases, "tester", None, "test", &patch)
        .unwrap();
    plans
        .add_layer(&bases, "tester", None, "test", &inactive)
        .unwrap();
    let selected = plans.head("test").unwrap();
    assert_eq!(selected.identity, enabled.out.twin);
    let plan = &selected.plan;
    let view = plan.scenario_view().unwrap();
    assert_eq!(view.revision, "r4");
    assert_eq!(view.disabled_layers, [1, 3]);
    assert_eq!(plan.labels, ["2"]);
    let pairs = plan.sweep(2).unwrap();
    let store = commands::open_store(&data).unwrap();
    let snap = store.latest().unwrap().unwrap();
    let (observed, base) = estate::build_for_changes(&store, &snap).unwrap();
    let twin = observed.builder.build().unwrap();
    let held = ScenarioSweep::new(
        &base,
        &twin,
        &store,
        &snap,
        &plan.layers,
        Some(&plan.labels),
    );
    let local = json!({"topology":TOPOLOGY, "ingress":"r1/Ethernet1/3", "source.ip":"203.0.113.10",
        "destination.ip":"203.0.113.1","network.transport":"tcp","source.port":40000,
        "destination.port":22,"tcp_flags":"syn","reply":true});
    let local = args::set_query(local.as_object().unwrap(), &[]).unwrap();
    let links = [
        "r1:Ethernet1/1",
        "r1:Ethernet1/2",
        "r2:Ethernet1/2",
        "r1:Ethernet1/99",
    ];
    for (a, b) in [(0, 1), (0, 2), (1, 2), (1, 3), (0, 1)] {
        let failures = [a, b].map(|i| Layer::link_down(links[i]).unwrap());
        let member = pairs.member(failures.to_vec()).unwrap();
        assert_eq!(member.labels, ["2", "sweep.4", "sweep.5"]);
        assert_eq!(member.origin, [(2, 1), (4, 1), (5, 1)]);
        let mut explicit = plan.layers.clone();
        explicit.extend(failures);
        assert_eq!(member.layers, explicit);
        let labels = ["2".into(), "sweep.4".into(), "sweep.5".into()];
        let fresh = estate::build_scenario_as(&store, &snap, &explicit, &labels);
        let cached = held.build(&member.layers, Some(&member.labels));
        if b == 3 {
            let (Err(ScenarioError::Layer(left)), Err(ScenarioError::Layer(right))) =
                (fresh, cached)
            else {
                panic!("an unknown port must be refused")
            };
            assert_eq!(left, right);
            assert_eq!(left.layer, Some(2));
            continue;
        }
        let fresh = fresh.unwrap();
        let cached = cached.unwrap();
        assert!(cached.source_changes.contains("r1"));
        let after = delta::same(&fresh, &cached, &twin).unwrap();
        let before = fresh.builder.build().unwrap();
        for q in [&local, &input()] {
            let reference = commands::run_set(q, &before).unwrap();
            let result = commands::run_set(q, &after).unwrap();
            delta::same_answer(&reference, &result);
        }
        let independent = commands::run_set(&local, &after).unwrap();
        assert!(independent.reply_of(0).is_some());
        delta::assert_reply_coverage(&independent);
    }
}

#[test]
fn omitted_replies_leave_the_sweep_visible_and_prevent_a_success_exit() {
    let folder = store("sweep-omitted-replies");
    let topology = format!("store:{folder}");
    let mut args = vec![
        "sweep",
        &topology,
        "--ingress",
        "r1/Ethernet1/3",
        "--source.ip",
        "203.0.113.10",
        "--destination.ip",
        "203.0.113.1",
        "--network.transport",
        "tcp",
        "--source.port",
        "40000",
        "--destination.port",
        "22",
        "--tcp_flags",
        "syn",
        "--format",
        "json",
        "--link",
        "r1:Ethernet1/1",
    ];
    let normal = rsim(&args);
    assert!(normal.status.success(), "{normal:?}");
    let complete = json_of(&normal);
    assert_eq!(complete["completion"]["completed"], 1);
    // The .10 ARP row resolves, but its final cable is absent from
    // this observation. With and without that cable delivery can differ.
    // The reply did run. Suppressing it below is a separate operation.
    assert_eq!(complete["members"][0]["symmetry"]["before"], "unknown");
    assert_eq!(complete["members"][0]["symmetry"]["after"], "unknown");
    assert_eq!(complete["completion"]["incomplete"], 0);
    assert_eq!(complete["members"][0]["result"], "unknown");
    args.push("--no-reply");
    let partial = rsim(&args);
    assert_eq!(partial.status.code(), Some(3), "{partial:?}");
    let report = json_of(&partial);
    assert_eq!(
        report["completion"],
        json!({"requested":1,"completed":0,"incomplete":1,"refused":0})
    );
    assert_eq!(
        report["members"][0]["layer"],
        complete["members"][0]["layer"]
    );
    assert_eq!(
        report["members"][0]["incomplete"],
        json!(["before symmetry", "after symmetry"])
    );
    args.pop();
    assert_eq!(rsim(&args).stdout, normal.stdout);
}

#[test]
fn a_depth_two_sweep_previews_and_runs_the_three_pairs() {
    let (folder, base, _) = twins("sweep-pairs", "r1:Ethernet1/1");
    let run = |preview, max| {
        blast::sweep_with_cap(
            &input(),
            &base,
            &base,
            &folder,
            &Layers::default(),
            &Selector::default(),
            None,
            None,
            max,
            max,
            blast::SweepOptions {
                depth: Some(2),
                preview,
                ..Default::default()
            },
        )
    };
    let preview = run(true, 2).unwrap();
    assert_eq!(preview.combinations, Some(3));
    assert!(preview.completion.is_none());
    assert!(preview.scenario_view.is_none());
    assert!(preview.members.is_empty());
    assert!(run(false, 2).is_err());
    let report = run(false, 3).unwrap();
    assert_eq!(report.members.len(), 3);
    let counts = report.completion.unwrap();
    assert_eq!(counts.requested, 3);
    assert_eq!(counts.completed + counts.incomplete, 3);
    assert_eq!(counts.refused, 0);
    for row in report.members {
        assert_eq!(row.layers.len(), 2);
        assert_ne!(row.layers[0], row.layers[1]);
        assert_ne!(row.result, "refused", "{:?}", row.detail);
    }
}

#[test]
fn the_sweep_has_one_member_for_each_link_in_order_against_the_twin() {
    let (folder, base, _) = twins("sweep", "r1:Ethernet1/1");
    let sweep = |twin: &Loaded, layers: &Layers, select: &Selector, members| {
        blast::sweep(
            &input(),
            twin,
            &base,
            &folder,
            layers,
            select,
            members,
            None,
        )
    };
    let all = Selector::default();
    let o = sweep(&base, &Layers::default(), &all, None).unwrap();
    assert_eq!(o.kind, "sweep");
    assert_eq!(o.twin.id, base.identity.id);
    assert_eq!(o.links_total, 3);
    let layers: Vec<&str> = o.members.iter().map(|m| m.layer.as_str()).collect();
    assert_eq!(
        layers,
        [
            "link-down r1:Ethernet1/1",
            "link-down r1:Ethernet1/2",
            "link-down r2:Ethernet1/2"
        ]
    );
    assert_eq!(o.members[0].far, ["r2:Ethernet1/1"]);
    // Each member has the layer of a scenario, so the BGP route is not
    // computed.
    for m in &o.members {
        assert_eq!(m.result, "changed", "{}", m.layer);
        assert_eq!(m.changed_total, 1, "{}", m.layer);
    }
    // The OSPF and BGP prefixes have separate route evidence even
    // when the next hop is shared. Only loss of r1-r2 reroutes the LAN.
    let changes = |m: &rsim_contract::blast::SweepMember| {
        serde_json::to_value(m).unwrap()["forwarding"].clone()
    };
    assert_eq!(changes(&o.members[0]), json!(["rerouted", "changed"]));
    for member in &o.members[1..] {
        assert_eq!(changes(member), json!(["changed"]));
        assert_eq!(member.paths.changed, 1);
    }
    let text = rsim_cli::text::sweep(&o);
    assert_eq!(text.matches("  rerouted\n").count(), 1);
    assert_eq!(text.matches("  reason changed\n").count(), 0);
    // Compare the same LAN queried without the BGP destination.
    let single = input_for("203.0.113.74");
    let isolated = blast::sweep(
        &single,
        &base,
        &base,
        &folder,
        &Layers::default(),
        &all,
        None,
        None,
    )
    .unwrap();
    assert_eq!(isolated.members.len(), 3);
    for (index, member) in isolated.members.iter().enumerate() {
        assert_eq!(member.layer, o.members[index].layer);
        assert_eq!(member.paths.changed, usize::from(index == 0));
        assert_eq!(
            member.forwarding.contains(&ImpactKind::Rerouted),
            index == 0
        );
        assert!(!member.forwarding.contains(&ImpactKind::ReasonChanged));
    }
    stored("sweep-triangle.json", &o);

    // The links of a device, and a limit below the count of the links.
    let r3 = Selector {
        devices: vec!["r3".into()],
        links: Vec::new(),
    };
    let o = sweep(&base, &Layers::default(), &r3, None).unwrap();
    let layers: Vec<&str> = o.members.iter().map(|m| m.layer.as_str()).collect();
    assert_eq!(
        layers,
        ["link-down r1:Ethernet1/2", "link-down r2:Ethernet1/2"]
    );
    let e = sweep(&base, &Layers::default(), &all, Some(2)).unwrap_err();
    assert_eq!(e.detail, "the sweep has 3 links, and the limit is 2");

    // The sweep of a scenario twin has the links that the scenario has,
    // and each member is compared with the scenario twin.
    let layers = Layers {
        layers: down("r1:Ethernet1/1"),
        named: None,
    };
    let twin = commands::load_on(&base, &folder, &layers.layers, None).unwrap();
    let o = sweep(&twin, &layers, &all, None).unwrap();
    assert_eq!(o.twin.id, twin.identity.id);
    assert_eq!(o.links_total, 2);
    // With the link r1 to r2 down, r1 reaches r2 only through r3.
    let lost = &o.members[0];
    assert_eq!(lost.layer, "link-down r1:Ethernet1/2");
    assert_eq!(lost.result, "changed");
    let text = serde_json::to_string(&lost.changed).unwrap();
    assert!(text.contains("203.0.113.74"), "{text}");
}

fn rsim(args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_rsim"))
        .args(args)
        .output()
        .expect("rsim runs")
}

fn json_of(o: &std::process::Output) -> Value {
    serde_json::from_slice(&o.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&o.stdout)))
}

#[test]
#[allow(clippy::disallowed_methods)]
fn the_commands_take_the_layers_of_a_twin_and_give_json_and_text() {
    let folder = store("blast-cli");
    let topology = format!("store:{folder}");
    let scenarios = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("blast-cli-scenarios");
    let _ = std::fs::remove_dir_all(&scenarios);
    let scenarios = scenarios.display().to_string();
    let run = |command: &str, more: &[&str]| {
        let mut a = vec![
            command,
            topology.as_str(),
            "--ingress",
            "r1/Ethernet1/3",
            "--source.ip",
            "203.0.113.10",
            "--destination.ip",
            "203.0.113.74,192.0.2.130",
            "--network.transport",
            "tcp",
            "--destination.port",
            "22",
        ];
        a.extend(more);
        rsim(&a)
    };
    let down = ["--down", "r1:Ethernet1/1"];
    let json = ["--format", "json"];

    let o = run("blast-radius", &[down, json].concat());
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let v = json_of(&o);
    assert_eq!(v["kind"], "blast_radius");
    assert_eq!(v["topology"], topology.as_str());
    assert_eq!(v["changed_total"], 1);
    assert_eq!(v["causes_total"], 2);
    assert_eq!(run("blast-radius", &[down, json].concat()).stdout, o.stdout);
    let text = String::from_utf8(run("blast-radius", &down).stdout).unwrap();
    assert!(text.starts_with("blast radius of "), "{text}");
    assert!(text.contains("causes 2\n"), "{text}");
    assert!(text.contains("changed results 1\n"), "{text}");
    assert!(
        text.contains("paths: 0 added, 0 removed, 2 changed\n"),
        "{text}"
    );
    // A twin with no layer has no blast radius.
    assert_eq!(run("blast-radius", &json).status.code(), Some(2));

    let o = run("sweep", &[&["--device", "r3"][..], &json].concat());
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let v = json_of(&o);
    assert_eq!(v["kind"], "sweep");
    assert_eq!(v["links_total"], 3);
    assert_eq!(v["members"].as_array().unwrap().len(), 2);
    let text = String::from_utf8(run("sweep", &[]).stdout).unwrap();
    assert!(text.starts_with("sweep of 3 of 3 links of "), "{text}");
    assert!(
        text.contains("changed link-down r1:Ethernet1/1 r2:Ethernet1/1\n"),
        "{text}"
    );
    let o = run("sweep", &[&["--members", "2"][..], &json].concat());
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(json_of(&o)["error"]["code"], "invalid_query");

    // A named scenario: the sweep has the links that the scenario has.
    let named = |args: &[&str]| {
        let mut a = vec!["scenario"];
        a.extend(args);
        a.extend([
            "--scenarios",
            scenarios.as_str(),
            "--store",
            folder.as_str(),
        ]);
        a.extend(json);
        rsim(&a)
    };
    assert!(named(&["create", "drain"]).status.success());
    let o = named(&["add-layer", "drain", "--edit", "link-down r1:Ethernet1/1"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stdout));
    let twin = json_of(&o)["twin"]["id"].clone();
    let with = ["--scenario", "drain", "--scenarios", scenarios.as_str()];
    let v = json_of(&run("blast-radius", &[&with[..], &json].concat()));
    let expected_view = json!({"scenario":"drain","revision":"r2","origin":"workspace",
        "layers_total":1,"disabled_layers":[]});
    assert_eq!(v["scenario_view"], expected_view);
    assert!(v.get("against_view").is_none());
    assert_eq!(v["twin"]["id"], twin);
    assert_eq!(v["changed_total"], 1);
    let o = run(
        "sweep",
        &[&with[..], &["--link", "r3:Ethernet1/2"], &json].concat(),
    );
    let v = json_of(&o);
    assert_eq!(v["twin"]["id"], twin);
    assert_eq!(v["scenario_view"], expected_view);
    assert_eq!(v["completion"]["requested"], 1);
    assert_eq!(v["links_total"], 2);
    assert_eq!(v["members"][0]["layer"], "link-down r2:Ethernet1/2");
    assert_eq!(v["members"][0]["result"], "changed");

    // A hand-built topology has no store.
    let o = rsim(&["sweep", "mini-enterprise", "--format", "json"]);
    assert_eq!(o.status.code(), Some(1));
    let detail = json_of(&o)["error"]["detail"].to_string();
    assert!(detail.contains("is not a store twin"), "{detail}");
}

#[test]
#[allow(clippy::disallowed_methods)]
fn pinned_revision() {
    use rsim_cli::scenarios::{Scenarios, StoreBases};
    use rsim_contract::scenario::{RebaseIn, ScenarioIn};
    let data = store("rsim-cli-pinned");
    let plans = format!("{data}-plans");
    let _ = std::fs::remove_dir_all(&plans);
    let bases = StoreBases(&data);
    let topology = format!("store:{data}");
    let scenarios = Scenarios::open(&plans, Some(&data)).unwrap();
    let options = commands::LayerOptions {
        scenario: Some("plan".into()),
        scenarios: Some(plans),
        ..Default::default()
    };
    scenarios
        .create(
            &bases,
            "tester",
            None,
            &ScenarioIn {
                name: "plan".into(),
                base: None,
            },
        )
        .unwrap();
    let (view, snapshot, folder, layers) = commands::load_for_sweep(&topology, &options).unwrap();
    let expected = scenarios.head("plan").unwrap().identity;
    assert_ne!(expected.id, snapshot.identity.id);
    for (depth, count) in [(1, 3), (2, 3), (3, 1)] {
        let opts = blast::SweepOptions {
            depth: Some(depth),
            ..Default::default()
        };
        let report = blast::sweep_with_cap(
            &input(),
            view.as_ref().unwrap_or(&snapshot),
            &snapshot,
            &folder,
            &layers,
            &Selector::default(),
            None,
            None,
            3,
            3,
            opts,
        )
        .unwrap();
        assert_eq!(report.twin, expected);
        let view = report.scenario_view.unwrap();
        assert_eq!(
            (view.scenario.as_str(), view.revision.as_str()),
            ("plan", "r1")
        );
        assert_eq!(view.layers_total, 0);
        assert!(view.disabled_layers.is_empty());
        assert_eq!(report.members.len(), count);
        for row in report.members {
            assert_ne!(row.result, "refused", "{:?}", row.detail);
            if depth > 1 {
                assert_eq!(
                    row.layers
                        .iter()
                        .collect::<std::collections::BTreeSet<_>>()
                        .len(),
                    depth
                );
            }
        }
    }
    let first = commands::load_base(&topology, &options).unwrap();
    let time = fixture_store::write_triangle_config(
        std::path::Path::new(&data),
        "r1",
        "! second snapshot",
    );
    let base = rsim_contract::twin::TwinJson::snapshot(time).id;
    scenarios
        .rebase(
            &bases,
            "tester",
            "plan",
            &RebaseIn {
                base: base.clone(),
                base_hashes: None,
            },
        )
        .unwrap();
    assert!(commands::load_layered_on(&topology, &options, &first).is_err());
    let (_, current, _, _) = commands::load_for_sweep(&topology, &options).unwrap();
    assert_eq!(current.identity.id, base);
}

#[test]
#[allow(clippy::disallowed_methods)]
fn sweep_previews_and_refuses_before_execution_through_the_binary() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "sweep-contract-{}",
        u64::from_le_bytes(fixture_store::random())
    ));
    fixture_store::write_sweep_links(&dir);
    let topology = format!("store:{}", dir.display());
    for c in fixture_store::sweep_cases(64, 1024) {
        let mut args = vec![
            "sweep",
            &topology,
            "--format",
            "json",
            "--unit",
            c.unit,
            "--ingress",
            c.ingress(),
            "--source.ip",
            "203.0.113.10",
            "--destination.ip",
            "203.0.113.74",
            "--network.transport",
            "tcp",
            "--destination.port",
            "22",
        ];
        if c.scope {
            args.extend(["--link", "r1:port-channel10"]);
        }
        if c.preview {
            args.push("--preview");
        }
        let depth = c.depth.map(|n| n.to_string());
        let members = c.members.map(|n| n.to_string());
        if let Some(depth) = &depth {
            args.extend(["--depth", depth.as_str()]);
        }
        if let Some(members) = &members {
            args.extend(["--members", members.as_str()]);
        }
        let o = rsim(&args);
        let v = json_of(&o);
        match c.expected {
            Err(why) => {
                assert_eq!(o.status.code(), Some(1), "{args:?} {v}");
                assert_eq!(v["error"]["code"], "invalid_query");
                assert!(
                    v["error"]["detail"].as_str().unwrap().contains(&why),
                    "{args:?} {v}"
                );
                assert!(v.get("members").is_none());
            }
            Ok(count) => {
                assert_eq!(o.status.code(), Some(0), "{args:?} {v}");
                let rows = v["members"].as_array().unwrap();
                if c.preview {
                    assert!(rows.is_empty());
                    assert_eq!(v["combinations"], count, "{args:?} {v}");
                } else {
                    assert_eq!(rows.len(), count);
                    assert_ne!(rows[0]["result"], "refused", "{v}");
                    if c.depth == Some(2) {
                        assert_eq!(
                            rows[0]["layers"],
                            json!(["link-down r1:Ethernet1/4", "link-down r1:Ethernet1/5"])
                        );
                    }
                }
            }
        }
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn sweep_separates_a_reroute_from_a_verdict_change() {
    let (folder, base, _) = twins("sweep-reroute", "r1:Ethernet1/1");
    let v = json!({
        "topology": TOPOLOGY, "ingress": "r1/Ethernet1/3",
        "source.ip": "203.0.113.10", "destination.ip": "203.0.113.74",
        "network.transport": "tcp", "destination.port": "22",
    });
    let query = args::set_query(v.as_object().unwrap(), &[]).unwrap();
    let sweep = blast::sweep(
        &query,
        &base,
        &base,
        &folder,
        &Layers::default(),
        &Selector::default(),
        None,
        None,
    )
    .unwrap();
    let v = serde_json::to_value(&sweep).unwrap();
    let r = &v["members"][0];
    assert_eq!(r["result"], "changed");
    assert_eq!(r["changed_total"], 0);
    assert_eq!(r["forwarding"], json!(["rerouted"]));
    assert!(rsim_cli::text::sweep(&sweep).contains("rerouted"));
}
