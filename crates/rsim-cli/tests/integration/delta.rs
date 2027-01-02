//! The twin of a scenario built on a held base against the twin of the full
//! build, on a store twin of the OSPF triangle of the NX-OS switches r1, r2
//! and r3.

use std::collections::BTreeMap;
use std::path::PathBuf;

use rsim_cli::commands::{self, Loaded};
use rsim_cli::{args, tables};
use rsim_contract::twin::TwinJson;
use rsim_core::{ReasonCode, Verdict};
use rsim_ingest::collected::{Collected, RouteRow, row_span};
use rsim_ingest::estate::{self, Estate, Input};
use rsim_ingest::scenario::{Layer, NOT_RECOMPUTED, SourcePatch};
use serde_json::{Value, json};

use rsim_test_support::{delta, fixture_store};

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
    let layer = |text: &str| Layer::parse(text).unwrap();
    let cost = layer("ospf-cost r1:Ethernet1/1 100");
    let before = answers(&topology, &base);
    let path = |text: &str| {
        let v: Value = serde_json::from_str(text).unwrap();
        let branches = v["answer"]["branches"].as_array().unwrap();
        assert_eq!(branches.len(), 1);
        let b = &branches[0];
        let steps = b["steps"].as_array().unwrap();
        let mut devices = steps
            .iter()
            .filter_map(|s| s["device"].as_str().map(str::to_owned))
            .collect::<Vec<_>>();
        devices.dedup();
        let routes = steps
            .iter()
            .filter_map(|s| {
                s["function"]
                    .as_str()
                    .filter(|n| n.ends_with("/route"))
                    .map(str::to_owned)
            })
            .collect::<Vec<_>>();
        (
            b["verdict"]["kind"].as_str().unwrap().to_string(),
            devices,
            routes,
        )
    };
    let (_, direct, owners) = path(&before[0]);
    assert_eq!(direct, ["r1", "r2"]);
    assert_eq!(owners, ["r1/route", "r2/route"]);
    let check = |layers: Vec<Layer>, detour: bool, denied: bool, disconnected: bool| {
        let full = commands::load_store_at(&folder, None, &layers).unwrap();
        let on = commands::load_on(&base, &folder, &layers, None).unwrap();
        assert_eq!(on.identity.id, full.identity.id);
        let after = answers(&topology, &on);
        assert_eq!(after, answers(&topology, &full));
        let (verdict, devices, routes) = path(&after[0]);
        if detour {
            assert_eq!(devices, ["r1", "r3", "r2"]);
            assert_eq!(routes, ["r1/route", "r3/route", "r2/route"]);
        } else if disconnected {
            assert_eq!(devices, ["r1"]);
            assert_eq!(routes, ["r1/route"]);
        } else {
            assert_eq!(devices, direct);
            assert_eq!(routes, owners);
        }
        if !disconnected {
            let v: Value = serde_json::from_str(&after[0]).unwrap();
            let steps = v["answer"]["branches"][0]["steps"].as_array().unwrap();
            let route = steps.iter().find(|s| s["function"] == "r1/route").unwrap();
            let via = if detour {
                "198.51.100.6 on Ethernet1/2"
            } else {
                "198.51.100.2 on Ethernet1/1"
            };
            assert_eq!(
                route["reason"]["detail"],
                format!("203.0.113.64/26 (ospf) in VRF default via {via}")
            );
        }
        if denied {
            assert_eq!(verdict, "drop");
            let v: Value = serde_json::from_str(&after[0]).unwrap();
            assert_eq!(
                v["answer"]["branches"][0]["verdict"]["reason"]["code"],
                "denied"
            );
        } else if !disconnected {
            assert_eq!(verdict, path(&before[0]).0);
        }
        let changed = on.twin.not_shared_with(&base.twin);
        let all = on.functions().count();
        assert!(changed.len() < all, "{layers:?}");
        assert_eq!(full.twin.not_shared_with(&base.twin).len(), all);
        if detour {
            assert!(changed.iter().any(|id| id.as_str() == "r1/route"));
            assert!(!changed.iter().any(|id| id.as_str() == "r2/in/Ethernet1/3"));
            assert!(
                on.functions()
                    .any(|f| f.id().as_str() == "r2/in/Ethernet1/3")
            );
        }
    };
    crate::cases::run(&[
        ("cut r1 Ethernet1/1", &|| {
            check(
                vec![Layer::link_down("r1:Ethernet1/1").unwrap()],
                true,
                false,
                false,
            )
        }),
        ("LAN-IN", &|| {
            check(vec![snippet.clone()], false, true, false)
        }),
        ("r3 down and LAN-IN", &|| {
            check(
                vec![layer("device-down r3"), snippet.clone()],
                false,
                true,
                false,
            )
        }),
        ("r1 Ethernet1/1 cost 100", &|| {
            check(vec![cost.clone()], true, false, false)
        }),
        ("drain r3", &|| {
            check(
                vec![cost.clone(), layer("drain-device r3")],
                false,
                false,
                false,
            )
        }),
        ("r1-r2 link selector", &|| {
            check(vec![layer("fail-selector links r1,r2")], true, false, false)
        }),
        ("r2 and r3 device selector", &|| {
            check(
                vec![layer("fail-selector devices r2,r3")],
                false,
                false,
                true,
            )
        }),
    ]);
    let none = commands::load_on(&base, &folder, &[], None).unwrap();
    assert_eq!(none.twin.not_shared_with(&base.twin), []);
    assert_eq!(answers(&topology, &none), before);
    assert_eq!(answers(&topology, &base), before);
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

const PREFIX: &str = "198.51.100.0/24";

fn backup_router(protocol: &str, via: Option<&str>, floating: Option<u8>) -> Input {
    let mut route = json!({"interface":{"eth1":{"distance":"1"}}});
    if let Some(distance) = floating {
        let options = json!({"distance":distance.to_string()});
        if via.is_some() {
            route["blackhole"] = options;
        } else {
            route["interface"]["eth2"] = options;
        }
    }
    let config = json!({
        "interfaces":{"ethernet":{
            "eth0":{"address":["192.0.2.1/26"]},
            "eth1":{"address":["192.0.2.65/26"]},
            "eth2":{"address":["192.0.2.129/26"]}
        }},
        "protocols":{"static":{"route":{(PREFIX):route}}}
    });
    let distance = if protocol == "kernel" { 200 } else { 120 };
    let rows = [
        ("192.0.2.0/26", "connected", Some("eth0"), true, 0),
        ("192.0.2.64/26", "connected", Some("eth1"), true, 0),
        ("192.0.2.128/26", "connected", Some("eth2"), true, 0),
        (PREFIX, "static", Some("eth1"), true, 1),
        (PREFIX, protocol, via, false, distance),
        ("203.0.113.0/24", "kernel", None, true, 200),
    ];
    let mut collected = Collected::default();
    for (prefix, origin, iface, selected, distance) in rows {
        collected.routes.push(RouteRow {
            vrf: "default".into(),
            prefix: prefix.into(),
            protocol: origin.into(),
            selected,
            next_hop: None,
            interface: iface.map(Into::into),
            kind: Some(
                if iface.is_some() {
                    "forward"
                } else {
                    "blackhole"
                }
                .into(),
            ),
            active: Some(true),
            distance: Some(distance),
            metric: None,
            span: row_span("edge", "routes", "b1", collected.routes.len() as u64),
        });
    }
    // Neither an inactive backup nor a row of another VRF can win.
    for (vrf, active) in [("default", false), ("blue", true)] {
        let mut row = collected.routes[4].clone();
        row.vrf = vrf.into();
        row.active = Some(active);
        row.distance = Some(2);
        row.interface = Some("eth2".into());
        row.kind = Some("forward".into());
        row.span = row_span("edge", "routes", "b1", collected.routes.len() as u64);
        collected.routes.push(row);
    }
    Input::Vyos {
        name: "edge".into(),
        file: "edge/config".into(),
        config: config.to_string().into_bytes(),
        collected,
    }
}

fn router_twin(estate: Estate, layers: &[Layer]) -> Loaded {
    Loaded {
        twin: estate.builder.build().unwrap(),
        identity: if layers.is_empty() {
            TwinJson::snapshot(0)
        } else {
            TwinJson::scenario(0, layers.iter().map(Layer::text).collect())
        },
        coverage: estate.coverage,
        bgp: estate.bgp,
        facts: estate.facts,
        seen: estate.seen,
        fabric: estate.fabric,
        mtu: estate.mtu,
        guard: estate.guard,
        unguarded: estate.unguarded,
        validation: estate.validation,
        ospf_guard: estate.ospf_guard,
        guests: estate.guests,
        tables: Default::default(),
        source: None,
        previews: estate.previews,
        control: estate.control,
        links: estate.links,
        channels: estate.channels,
        member_links: estate.member_links,
        scenario_base: Default::default(),
    }
}

fn check_backup(input: Input, expected: ReasonCode, edit_policy: bool) {
    let inputs = vec![input];
    let sessions = BTreeMap::new();
    let hashes = BTreeMap::new();
    let snapshot = router_twin(estate::assemble(inputs.clone()), &[]);
    assert!(snapshot.guard["edge"].iter().any(|row| {
        row.prefix.to_string() == PREFIX && row.category == rsim_guard::Category::Match
    }));
    let base = estate::assemble_base(inputs.clone(), &sessions, &snapshot).unwrap();
    let query = |dst: &str| {
        object(json!({
            "topology":"edge", "ingress":"edge/eth0", "source.ip":"192.0.2.2",
            "destination.ip":dst, "network.transport":"tcp",
            "source.port":40000, "destination.port":22, "reply":true
        }))
    };
    let path =
        |t: &Loaded, dst: &str| commands::run(&args::query(&query(dst), &[]).unwrap(), t).unwrap();
    let target = "198.51.100.1";
    let local = "192.0.2.1";
    let selected = "203.0.113.1";
    let original = path(&snapshot, target);
    let control = path(&snapshot, local);
    assert!(matches!(control.verdict(), Some(Verdict::Deliver(_))));
    assert!(matches!(
        control.forward_replies().next(),
        Some((_, rsim_engine::ReplyResult::Ran(_)))
    ));
    assert!(
        matches!(path(&snapshot, selected).verdict(), Some(Verdict::Drop(r)) if r.code == ReasonCode::NullRoute)
    );
    assert!(
        original.branches().next().unwrap().steps.iter().any(|s| {
            s.function.as_str() == "edge/route" && s.reason.code == ReasonCode::Routed
        })
    );

    let loss = Layer::link_down("edge:eth1").unwrap();
    let mut cases = vec![vec![loss.clone()]];
    if edit_policy {
        let policy = Layer::Source(SourcePatch::MergeSnippet {
            device: "edge".into(),
            section: "config".into(),
            text: json!({"firewall":{"ipv4":{"input":{"filter":{"default-action":"drop"}}}}})
                .to_string(),
        });
        cases.extend([vec![loss.clone(), policy], vec![loss]]);
    }
    cases.push(Vec::new());
    for layers in cases {
        let fresh = estate::assemble_scenario(inputs.clone(), &sessions, &hashes, &layers).unwrap();
        let held = estate::assemble_scenario_on(
            &base,
            &snapshot,
            inputs.clone(),
            &sessions,
            &hashes,
            &layers,
        )
        .unwrap();
        let full = router_twin(fresh, &layers);
        let on = router_twin(held, &layers);
        for dst in [target, local, selected] {
            delta::same_path(&path(&full, dst), &path(&on, dst));
        }
        let set = args::set_query(&query("198.51.100.0/31,192.0.2.1/32"), &[]).unwrap();
        let answer = commands::set(&set, &full).unwrap();
        assert_eq!(text(&answer), text(&commands::set(&set, &on).unwrap()));
        let report = |t| rsim_cli::impact::report("edge", t, &snapshot, &[], None).unwrap();
        let impact = report(&full);
        assert_eq!(text(&impact), text(&report(&on)));
        let after = path(&on, target);
        if layers.is_empty() {
            delta::same_path(&original, &after);
            delta::same_path(&control, &path(&on, local));
            assert!(impact.uncertain.is_empty());
            assert!(impact.confirmed.routes.is_empty());
            continue;
        }
        let uncertain = expected == ReasonCode::IncompleteTable;
        assert_eq!(
            impact
                .uncertain
                .iter()
                .any(|g| { g.cause == "W0" && g.routes.iter().any(|r| r.prefix == PREFIX) }),
            uncertain
        );
        assert_eq!(
            impact.confirmed.routes.iter().any(|r| r.prefix == PREFIX),
            !uncertain
        );
        if uncertain {
            assert!(matches!(after.verdict(), Some(Verdict::Unknown(r))
                if r.code == expected && r.detail.contains(NOT_RECOMPUTED)));
            let branch = after.branches().next().unwrap();
            let evidence = &branch.steps.last().unwrap().provenance;
            assert!(evidence.contains(&row_span("edge", "routes", "b1", 4)));
            assert!(evidence.iter().any(|s| s.file.starts_with("layer ")));
            assert!(after.replies.is_empty());
            assert!(text(&answer).contains(NOT_RECOMPUTED));
        } else {
            assert!(matches!(after.verdict(), Some(Verdict::Drop(r)) if r.code == expected));
        }
        assert!(
            matches!(path(&on, selected).verdict(), Some(Verdict::Unknown(r))
            if r.detail.contains(NOT_RECOMPUTED))
        );
        if layers.len() == 2 {
            assert!(matches!(path(&on, local).verdict(), Some(Verdict::Drop(_))));
        } else {
            assert!(matches!(
                path(&on, local).verdict(),
                Some(Verdict::Deliver(_))
            ));
        }
    }
    delta::same_path(&original, &path(&snapshot, target));
    delta::same_path(&control, &path(&snapshot, local));
}

#[test]
fn kernel_backup_after_primary_loss() {
    use ReasonCode::IncompleteTable;
    check_backup(backup_router("kernel", None, None), IncompleteTable, true);
    // The kernel next hop could outrank a discard at the same distance.
    check_backup(
        backup_router("kernel", Some("eth2"), Some(200)),
        IncompleteTable,
        false,
    );
}

#[test]
fn learned_backup_competes_with_floating_static() {
    use ReasonCode::{IncompleteTable, NoRoute, NullRoute};
    for (via, floating, expected) in [
        (Some("eth2"), None, IncompleteTable),
        (Some("eth2"), Some(250), IncompleteTable),
        (None, Some(250), IncompleteTable),
        (Some("eth2"), Some(100), NullRoute),
        (Some("eth1"), Some(250), NullRoute),
        (Some("eth1"), None, NoRoute),
        // A static discard outranks RIP at equal distance.
        (Some("eth2"), Some(120), NullRoute),
    ] {
        check_backup(backup_router("rip", via, floating), expected, false);
    }
}

fn static_edit(routes: Value) -> Layer {
    Layer::Source(SourcePatch::MergeSnippet {
        device: "edge".into(),
        section: "config".into(),
        text: json!({"protocols":{"static":{"route":routes}}}).to_string(),
    })
}

fn check_route_edits(
    input: Input,
    prefix: &str,
    target: &str,
    cases: Vec<(Vec<Layer>, ReasonCode)>,
) {
    let inputs = vec![input];
    let sessions = BTreeMap::new();
    let hashes = BTreeMap::new();
    let snapshot = router_twin(estate::assemble(inputs.clone()), &[]);
    assert!(snapshot.guard["edge"].iter().any(|row| {
        row.prefix.to_string() == PREFIX && row.category == rsim_guard::Category::Match
    }));
    let base = estate::assemble_base(inputs.clone(), &sessions, &snapshot).unwrap();
    let query = |dst: &str| {
        object(json!({
            "topology":"edge", "ingress":"edge/eth0", "source.ip":"192.0.2.2",
            "destination.ip":dst, "network.transport":"tcp",
            "source.port":40000, "destination.port":22, "reply":true
        }))
    };
    let path =
        |t: &Loaded, dst: &str| commands::run(&args::query(&query(dst), &[]).unwrap(), t).unwrap();
    let set = args::set_query(&query(prefix), &[]).unwrap();
    let original = path(&snapshot, target);
    let local = "192.0.2.1";
    for (layers, expected) in cases {
        let fresh = estate::assemble_scenario(inputs.clone(), &sessions, &hashes, &layers).unwrap();
        let held = estate::assemble_scenario_on(
            &base,
            &snapshot,
            inputs.clone(),
            &sessions,
            &hashes,
            &layers,
        )
        .unwrap();
        let full = router_twin(fresh, &layers);
        let on = router_twin(held, &layers);
        let answer = path(&on, target);
        delta::same_path(&path(&full, target), &answer);
        let control = path(&on, local);
        delta::same_path(&path(&full, local), &control);
        assert!(matches!(control.verdict(), Some(Verdict::Deliver(_))));
        assert!(matches!(
            control.forward_replies().next(),
            Some((_, rsim_engine::ReplyResult::Ran(_)))
        ));
        let packets = |t| text(&commands::set(&set, t).unwrap());
        assert_eq!(packets(&full), packets(&on));
        let report = |t| rsim_cli::impact::report("edge", t, &snapshot, &[], None).unwrap();
        let impact = report(&on);
        assert_eq!(text(&report(&full)), text(&impact));
        assert_eq!(
            impact.twin.layers,
            layers.iter().map(Layer::text).collect::<Vec<_>>()
        );
        if expected == ReasonCode::IncompleteTable {
            let group = impact.uncertain.iter().find(|g| g.cause == "W0").unwrap();
            assert_eq!(group.reason, NOT_RECOMPUTED);
            let route = group.routes.iter().find(|r| r.prefix == prefix).unwrap();
            assert!(
                route
                    .after
                    .as_ref()
                    .unwrap()
                    .unknown
                    .as_deref()
                    .unwrap()
                    .contains(NOT_RECOMPUTED)
            );
        } else if prefix == PREFIX && expected == ReasonCode::Routed {
            let route = impact
                .confirmed
                .routes
                .iter()
                .find(|r| r.prefix == prefix)
                .unwrap();
            let after = route.after.as_ref().unwrap();
            assert_eq!(after.kind, "static");
            assert_eq!(after.next_hops, ["192.0.2.130@eth2"]);
            assert!(after.unknown.is_none());
        }
        assert_eq!(
            impact
                .uncertain
                .iter()
                .any(|g| g.cause == "W0" && g.routes.iter().any(|r| r.prefix == prefix)),
            expected == ReasonCode::IncompleteTable
        );
        if layers.is_empty() {
            delta::same_path(&original, &answer);
        }
        let domain = commands::run_set(&set, &on).unwrap();
        for result in [&answer, &domain] {
            match expected {
                ReasonCode::IncompleteTable => {
                    assert!(matches!(result.verdict(), Some(Verdict::Unknown(r))
                        if r.code == expected && r.detail.contains(NOT_RECOMPUTED)));
                    assert!(result.replies.is_empty());
                    for branch in result.branches() {
                        let step = branch.steps.last().unwrap();
                        let evidence = &step.provenance;
                        assert!(evidence.contains(&row_span("edge", "routes", "b1", 4)));
                        assert!(evidence.iter().any(|s| s.file.starts_with("layer ")));
                    }
                }
                ReasonCode::Routed => {
                    assert!(result.branch_count() > 0);
                    assert!(result.branches().all(|branch| {
                        branch.steps.iter().any(|s| {
                            s.function.as_str() == "edge/route" && s.reason.code == expected
                        })
                    }));
                }
                _ => {
                    let drop = result.verdict();
                    assert!(matches!(drop, Some(Verdict::Drop(r)) if r.code == expected));
                }
            }
        }
    }
    delta::same_path(&original, &path(&snapshot, target));
}

#[test]
fn recursive_discard_compares_the_winning_distance_and_rechecks_rip() {
    use ReasonCode::{IncompleteTable, NullRoute};
    for gateway_route in ["0.0.0.0/0", "203.0.113.0/24"] {
        for observed in [Some(1), None, Some(222)] {
            let mut input = backup_router("rip", Some("eth2"), None);
            let Input::Vyos {
                config, collected, ..
            } = &mut input
            else {
                unreachable!()
            };
            let mut cfg: Value = serde_json::from_slice(config).unwrap();
            let target = |d: &str| json!({"next-hop":{"203.0.113.5":{"distance":d}}});
            cfg["protocols"]["static"]["route"] = json!({
                (PREFIX): target("1"),
                (gateway_route): {"blackhole":{"distance":"1"}}
            });
            *config = serde_json::to_vec(&cfg).unwrap();
            let selected = &mut collected.routes[3];
            selected.kind = Some("blackhole".into());
            selected.interface = None;
            selected.distance = observed;
            collected.routes[4].next_hop = Some("192.0.2.130".into());
            let gateway = &mut collected.routes[5];
            gateway.protocol = "static".into();
            gateway.distance = Some(1);
            gateway.prefix = gateway_route.into();
            if observed == Some(222) {
                let snapshot = estate::assemble(vec![input]);
                let row = snapshot.guard["edge"]
                    .iter()
                    .find(|row| row.prefix.to_string() == PREFIX)
                    .unwrap();
                assert_eq!(row.category, rsim_guard::Category::Differ);
                assert_eq!(row.fields, ["distance"]);
                continue;
            }
            let edit = |d: &str| vec![static_edit(json!({(PREFIX):target(d)}))];
            check_route_edits(
                input.clone(),
                PREFIX,
                "198.51.100.9",
                vec![
                    (edit("1"), NullRoute),
                    (edit("100"), NullRoute),
                    (edit("250"), IncompleteTable),
                    (vec![], NullRoute),
                    (edit("250"), IncompleteTable),
                ],
            );
            // RIP at the same distance with no metric is still uncertain
            // under FRR. A separate static backup has no such competitor.
            let alternate = static_edit(json!({(PREFIX): {"next-hop": {
                "203.0.113.5": {"distance": "250"},
                "192.0.2.130": {"distance": "120"}
            }}}));
            check_route_edits(
                input.clone(),
                PREFIX,
                "198.51.100.9",
                vec![(vec![alternate.clone()], IncompleteTable)],
            );
            let Input::Vyos {
                config, collected, ..
            } = &mut input
            else {
                unreachable!()
            };
            collected.routes[4].protocol = "static".into();
            cfg["protocols"]["static"]["route"][PREFIX]["next-hop"]["192.0.2.130"] =
                json!({"distance":"120"});
            *config = serde_json::to_vec(&cfg).unwrap();
            check_route_edits(
                input,
                PREFIX,
                "198.51.100.9",
                vec![(vec![alternate], ReasonCode::Routed), (vec![], NullRoute)],
            );
        }
    }
}

#[test]
fn distance_only_edits_reconsider_backups() {
    crate::cases::check!(
        distance_only_edits_reconsider_backups_case,
        distance_edit_with_missing_selected_distance,
    );
}

fn distance_only_edits_reconsider_backups_case() {
    use ReasonCode::{IncompleteTable, NullRoute};
    let mut input = backup_router("rip", Some("eth2"), None);
    let Input::Vyos {
        config, collected, ..
    } = &mut input
    else {
        unreachable!()
    };
    let mut cfg: Value = serde_json::from_slice(config).unwrap();
    cfg["protocols"]["static"]["route"][PREFIX] = json!({"blackhole":{"distance":"1"}});
    *config = serde_json::to_vec(&cfg).unwrap();
    collected.routes[3].kind = Some("blackhole".into());
    collected.routes[3].interface = None;
    let edit = |distance: &str| {
        let routes = json!({(PREFIX):{"blackhole":{"distance":distance}}});
        vec![static_edit(routes)]
    };
    check_route_edits(
        input,
        PREFIX,
        "198.51.100.1",
        vec![
            (edit("250"), IncompleteTable),
            (edit("100"), NullRoute),
            (vec![], NullRoute),
            (edit("250"), IncompleteTable),
        ],
    );
}

#[test]
fn unknown_backup_propagates_to_new_recursive_static() {
    use ReasonCode::{IncompleteTable, NoRoute, Routed};
    let prefix = "192.0.2.192/26";
    let add = static_edit(json!({(prefix):{"next-hop":{"198.51.100.1":{"distance":"1"}}}}));
    let loss = Layer::link_down("edge:eth1").unwrap();
    let both = vec![loss, add.clone()];
    for (protocol, via, expected) in [
        ("rip", Some("eth2"), IncompleteTable),
        ("kernel", None, IncompleteTable),
        ("rip", Some("eth1"), NoRoute),
    ] {
        check_route_edits(
            backup_router(protocol, via, None),
            prefix,
            "192.0.2.193",
            vec![
                (both.clone(), expected),
                (vec![add.clone()], Routed),
                (both.clone(), expected),
                (vec![], NoRoute),
            ],
        );
    }
}

fn distance_edit_with_missing_selected_distance() {
    use ReasonCode::{IncompleteTable, NullRoute};
    let mut input = backup_router("rip", Some("eth2"), None);
    let Input::Vyos {
        config, collected, ..
    } = &mut input
    else {
        unreachable!()
    };
    let mut cfg: Value = serde_json::from_slice(config).unwrap();
    cfg["protocols"]["static"]["route"][PREFIX] = json!({"blackhole":{"distance":"1"}});
    *config = serde_json::to_vec(&cfg).unwrap();
    let selected = &mut collected.routes[3];
    selected.kind = Some("blackhole".into());
    selected.interface = None;
    selected.distance = None;
    let edit = |d: &str| vec![static_edit(json!({(PREFIX):{"blackhole":{"distance":d}}}))];
    check_route_edits(
        input,
        PREFIX,
        "198.51.100.1",
        vec![
            (edit("100"), NullRoute),
            (vec![], NullRoute),
            (edit("250"), IncompleteTable),
            (vec![], NullRoute),
            (edit("250"), IncompleteTable),
        ],
    );
}

#[test]
fn a_prepared_comparison_matches_lazy_loading_and_complete_rebuilds() {
    let folder = store("delta-prepared");
    let top = format!("store:{folder}");
    let lazy = commands::load_store(&folder).unwrap();
    assert!(lazy.scenario_base.lock().unwrap().is_none());
    let prepared = commands::load_for_changes(&folder, None).unwrap();
    assert!(prepared.scenario_base.lock().unwrap().is_some());
    assert_eq!(answers(&top, &lazy), answers(&top, &prepared));
    let edits = [Layer::link_down("r1:Ethernet1/1").unwrap()];
    for layers in [&edits[..], &[][..], &edits[..]] {
        let held = commands::load_on(&prepared, &folder, layers, None).unwrap();
        let complete = commands::load_store_at(&folder, None, layers).unwrap();
        assert_eq!(held.identity.id, complete.identity.id);
        assert_eq!(answers(&top, &held), answers(&top, &complete));
    }
    assert!(lazy.scenario_base.lock().unwrap().is_none());
}
