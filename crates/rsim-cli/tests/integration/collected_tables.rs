//! The tables of the collected state and the table `links`: the registry
//! rows against the store schemas, the rows of a store twin and of a
//! hand-built twin, and the claim `path-mtu`.

use rsim_cli::claims::{end_mtu, path_mtu};
use rsim_cli::commands;
use rsim_cli::tables::{Mtus, OpenEnd, TwinLink};
use rsim_contract::claim::{ClaimArgs, ClaimResult};
use rsim_contract::table::{self, ColumnType, Selection};
use rsim_core::FunctionId;
use rsim_store::ColType;
use serde_json::{Value, json};

use rsim_test_support::fixture_store;

/// Each column of a table of the collected state, other than `device`,
/// `provenance` and the join columns, is a column of 1 of its store tables
/// with a matching type. Each join column is a column of its table.
/// With 2 or more store tables, each store table has each key column.
#[test]
fn each_collected_column_is_a_store_column() {
    let collected: Vec<_> = table::TABLES
        .iter()
        .filter(|d| !d.collected.is_empty())
        .collect();
    assert_eq!(
        collected.iter().map(|d| d.name).collect::<Vec<_>>(),
        ["interfaces", "routes", "mac", "arp"]
    );
    for d in collected {
        let (keys, fields): (&[&str], &[(&str, &str)]) = match d.name {
            "interfaces" => (
                &["device", "interface"],
                &[
                    ("links", "mtu"),
                    ("link_speeds", "mbps"),
                    ("addresses", "prefix"),
                ],
            ),
            "routes" => (
                &[
                    "device",
                    "vrf",
                    "prefix",
                    "protocol",
                    "next_hop",
                    "interface",
                ],
                &[("routes", "selected")],
            ),
            "mac" => (&["device", "vlan", "mac", "port"], &[("mac_table", "kind")]),
            "arp" => (&["device", "interface", "ip"], &[("neighbours", "state")]),
            _ => unreachable!(),
        };
        assert_eq!(d.key, keys, "{}", d.name);
        assert_eq!(d.collected, fields.iter().map(|x| x.0).collect::<Vec<_>>());
        for &(table, field) in fields {
            assert!(d.column(field).is_some(), "{} {field}", d.name);
            assert!(
                rsim_store::table(table)
                    .unwrap()
                    .columns
                    .iter()
                    .any(|c| c.name == field),
                "{table} {field}"
            );
        }
        let schemas: Vec<_> = d
            .collected
            .iter()
            .map(|n| rsim_store::table(n).unwrap_or_else(|| panic!("{} names {n}", d.name)))
            .collect();
        let joined = rsim_cli::tables::JOINED
            .iter()
            .find(|(n, _)| *n == d.name)
            .map_or(&[][..], |(_, c)| c);
        for j in joined {
            assert!(d.column(j).is_some(), "{} has no join column {j}", d.name);
        }
        for c in d.columns {
            if c.name == "device" || c.name == "provenance" || joined.contains(&c.name) {
                continue;
            }
            let found = schemas
                .iter()
                .flat_map(|s| s.columns.iter())
                .find(|x| x.name == c.name)
                .unwrap_or_else(|| panic!("{} {} is in no store table", d.name, c.name));
            let fits = match found.ty {
                ColType::Str => matches!(
                    c.kind,
                    ColumnType::Text | ColumnType::Address | ColumnType::Prefix | ColumnType::List
                ),
                ColType::U64 => c.kind == ColumnType::Integer,
                ColType::Bool => c.kind == ColumnType::Boolean,
            };
            assert!(fits, "{} {} {:?}", d.name, c.name, c.kind);
        }
        if schemas.len() > 1 {
            for k in d.key.iter().filter(|k| **k != "device") {
                for s in &schemas {
                    assert!(
                        s.columns.iter().any(|x| x.name == *k),
                        "{} key {k} is not in {}",
                        d.name,
                        s.name
                    );
                }
            }
        }
    }
}

fn rows(topology: &str, t: &commands::Loaded, name: &str) -> Vec<Value> {
    rsim_cli::tables::show(topology, t, name, &Selection::default())
        .unwrap()
        .rows
        .iter()
        .map(|r| json!(r))
        .collect()
}

#[test]
#[allow(clippy::disallowed_methods)]
fn the_collected_tables_of_a_store_twin() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-cli-collected");
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write(&dir);
    let topology = format!("store:{}", dir.display());
    let t = commands::load(&topology).unwrap();

    for format in ["csv", "parquet"] {
        let selection = Selection::default();
        let (bytes, _) = rsim_cli::tables::export(&t, "interfaces", format, &selection).unwrap();
        let (exact, _) =
            rsim_cli::tables::export_bounded(&t, "interfaces", format, &selection, bytes.len())
                .unwrap();
        assert_eq!(exact, bytes);
        let err =
            rsim_cli::tables::export_bounded(&t, "interfaces", format, &selection, bytes.len() - 1)
                .unwrap_err();
        assert_eq!(err.code.as_str(), "resource_limit");
    }
    // The interfaces of r1: the 3 rows of `links` and the interface of the
    // row of `addresses`.
    let interfaces = rows(&topology, &t, "interfaces");
    let names: Vec<&Value> = interfaces.iter().map(|r| &r[1]).collect();
    assert_eq!(names, ["eth0", "eth0.10", "eth0.110", "pppoe0"]);
    for r in &interfaces {
        assert_eq!(r[0], "r1");
    }
    assert_eq!(interfaces[0][2], "00:00:5e:00:53:01");
    assert_eq!(interfaces[0][3], 1500);
    assert_eq!(interfaces[0][4], true);
    assert_eq!(interfaces[1][6], "eth0");
    assert_eq!(interfaces[3][2], Value::Null);
    assert_eq!(interfaces[3][10], json!(["203.0.113.10/32"]));
    let span = interfaces[3][14][0].as_str().unwrap();
    assert!(span.starts_with("r1/addresses@"), "{span}");
    let span = interfaces[0][14][0].as_str().unwrap();
    assert!(span.starts_with("r1/links@"), "{span}");
    // Each interface has a far end or the reason that it has none.
    for r in &interfaces {
        assert_ne!(r[11].is_null(), r[13].is_null(), "{r}");
    }

    // The routes of r1 in the numeric order of the prefixes.
    let routes = rows(&topology, &t, "routes");
    let prefixes: Vec<&Value> = routes.iter().map(|r| &r[2]).collect();
    assert_eq!(
        prefixes,
        [
            "0.0.0.0/0",
            "192.0.2.0/26",
            "192.0.2.64/26",
            "192.0.2.192/27"
        ]
    );
    assert_eq!(routes[0][3], "kernel");
    assert_eq!(routes[0][4], true);
    assert_eq!(routes[0][8], "pppoe0");
    // A route with no next hop has no next hop device and no reason.
    assert_eq!(
        (&routes[0][9], &routes[0][10]),
        (&Value::Null, &Value::Null)
    );

    // The store has no MAC table and no ARP table.
    assert!(rows(&topology, &t, "mac").is_empty());
    assert!(rows(&topology, &t, "arp").is_empty());
}

#[test]
fn a_hand_built_twin_has_no_collected_rows() {
    let t = commands::load("mini-enterprise").unwrap();
    for name in ["interfaces", "routes", "mac", "arp"] {
        assert!(rows("mini-enterprise", &t, name).is_empty(), "{name}");
    }
}

#[test]
fn the_links_of_a_hand_built_twin_have_both_ends() {
    let t = commands::load("leaf-spine").unwrap();
    let links = rows("leaf-spine", &t, "links");
    let row = links
        .iter()
        .find(|r| r[0] == "leaf1" && r[1] == "eth1")
        .expect("the link leaf1 eth1");
    assert_eq!(row[2], "spine1");
    assert_eq!(row[3], "eth1");
    assert_eq!(row[4], Value::Null);
    assert_eq!(row[5], Value::Null);
}

fn link(device: &str, interface: &str, peer: &str, peer_interface: &str) -> TwinLink {
    TwinLink {
        function: FunctionId::new(format!("{device}/out/{interface}")),
        device: Some(device.into()),
        interface: interface.into(),
        peer: FunctionId::new(format!("{peer}/in/{peer_interface}")),
        peer_device: Some(peer.into()),
        peer_interface: Some(peer_interface.into()),
        facts: None,
        spans: Vec::new(),
    }
}

fn mtus(rows: &[(&str, &str, Option<u64>)]) -> Mtus {
    rows.iter()
        .map(|(d, i, m)| {
            (
                (d.to_string(), i.to_string()),
                (*m, format!("{d}/links@b:1-1")),
            )
        })
        .collect()
}

#[test]
fn path_mtu_refutes_a_mismatch_and_an_end_below_the_minimum() {
    let l = link("r1", "eth0", "r2", "eth1");
    let e = path_mtu(
        &l,
        &mtus(&[("r1", "eth0", Some(1500)), ("r2", "eth1", Some(9000))]),
        None,
    );
    assert_eq!(
        (e.result, e.reason.as_str()),
        (ClaimResult::Refuted, "mismatch")
    );
    assert_eq!(e.detail, "MTU 1500 and 9000");
    assert_eq!(e.subject, "r1/out/eth0 to r2/in/eth1");

    let both = mtus(&[("r1", "eth0", Some(1500)), ("r2", "eth1", Some(1500))]);
    let e = path_mtu(&l, &both, Some(9000));
    assert_eq!(
        (e.result, e.reason.as_str()),
        (ClaimResult::Refuted, "below_minimum")
    );
    assert_eq!(e.detail, "MTU 1500 is below 9000");
    assert_eq!(
        path_mtu(&l, &both, Some(1500)).result,
        ClaimResult::Confirmed
    );
    assert_eq!(path_mtu(&l, &both, None).result, ClaimResult::Confirmed);

    let one = mtus(&[("r1", "eth0", Some(9000)), ("r2", "eth1", None)]);
    let e = path_mtu(&l, &one, Some(1500));
    assert_eq!(
        (e.result, e.reason.as_str()),
        (ClaimResult::Unknown, "not_collected")
    );
    let e = path_mtu(&l, &one, Some(9216));
    assert_eq!(e.result, ClaimResult::Refuted);
    assert_eq!(e.provenance, ["r1/links@b:1-1", "r2/links@b:1-1"]);
}

/// The MTU of an interface of r1 comes from the collected `links` row of
/// the interface. The far ends of r1 have no collected MTU.
#[test]
fn path_mtu_on_a_store_twin_reads_the_collected_mtu() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-cli-path-mtu");
    #[allow(clippy::disallowed_methods)]
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write(&dir);
    let topology = format!("store:{}", dir.display());
    let t = commands::load(&topology).unwrap();
    let a = ClaimArgs {
        topology: topology.clone(),
        claim: "path-mtu".into(),
        devices: None,
        query: None,
        min: Some(1500),
    };
    let o = rsim_cli::claims::run(&topology, &t, &a).unwrap();
    assert_eq!(o.result, ClaimResult::Unknown);
    let r1 = o
        .evidence
        .iter()
        .find(|e| e.provenance.iter().any(|p| p.starts_with("r1/links@")))
        .expect("a row with the collected MTU of an interface of r1");
    assert!(
        r1.expected.as_ref().is_some_and(|x| x["mtu"] == 1500)
            || r1.observed.as_ref().is_some_and(|x| x["mtu"] == 1500),
        "{r1:?}"
    );
    // The egress of an interface with a collected `links` row has its MTU.
    let egress: std::collections::BTreeMap<_, _> = t
        .functions()
        .filter_map(|f| {
            let any: &dyn std::any::Any = f.as_ref();
            let e = any.downcast_ref::<rsim_functions::Egress>()?;
            (e.meta.device.as_str() == "r1").then_some((e.interface.as_str(), e.mtu))
        })
        .collect();
    assert_eq!(
        egress,
        std::collections::BTreeMap::from([
            ("eth0", Some(1500)),
            ("eth0.10", Some(1500)),
            ("eth0.110", Some(1500)),
            ("dum0", None),
            ("eth1", None),
            ("eth2", None),
            ("pppoe0", None),
        ])
    );
}

#[test]
fn path_mtu_compares_an_egress_with_no_far_end_with_the_minimum() {
    let e = OpenEnd {
        function: FunctionId::new("r1/out/pppoe0"),
        device: Some("r1".into()),
        interface: "pppoe0".into(),
        spans: Vec::new(),
    };
    let m = mtus(&[("r1", "pppoe0", Some(1492))]);
    let r = end_mtu(&e, &m, 1500);
    assert_eq!(
        (r.result, r.reason.as_str()),
        (ClaimResult::Refuted, "below_minimum")
    );
    assert_eq!(r.detail, "MTU 1492 is below 1500");
    assert_eq!(end_mtu(&e, &m, 1492).result, ClaimResult::Confirmed);
    assert_eq!(end_mtu(&e, &mtus(&[]), 1500).result, ClaimResult::Unknown);
}

/// The value of the column `name` of a row of a table answer.
fn cell<'a>(columns: &[String], row: &'a [Value], name: &str) -> &'a Value {
    &row[columns.iter().position(|c| c == name).unwrap()]
}

#[test]
#[allow(clippy::disallowed_methods)]
fn the_join_columns_of_a_store_twin_resolve_the_host_the_addresses_and_the_vlan() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-cli-joins");
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write_l2(&dir);
    let topology = format!("store:{}", dir.display());
    let t = commands::load(&topology).unwrap();

    let mac = rsim_cli::tables::show(&topology, &t, "mac", &Selection::default()).unwrap();
    assert_eq!(mac.rows.len(), 2);
    for r in &mac.rows {
        let c = |n: &str| cell(&mac.columns, r, n);
        // Each join has a value or the reason that it has none.
        for (v, why) in [
            ("host", "host_reason"),
            ("peer_device", "peer_device_reason"),
            ("bridge_domain", "bridge_domain_reason"),
        ] {
            assert_ne!(c(v).is_null(), c(why).is_null(), "{v} {r:?}");
        }
        match c("mac").as_str().unwrap() {
            // The MAC address of the interface eth0 of r1.
            "00:00:5e:00:53:01" => {
                assert_eq!(*c("host"), "r1");
                assert_eq!(c("ip"), &Value::Null);
                assert_eq!(*c("ip_reason"), "not_found");
            }
            "02:00:00:00:00:10" => {
                assert_eq!(c("ip"), &json!(["198.51.100.10"]));
                assert_eq!(c("ip_reason"), &Value::Null);
            }
            m => panic!("{m}"),
        }
    }

    let arp = rsim_cli::tables::show(&topology, &t, "arp", &Selection::default()).unwrap();
    assert_eq!(arp.rows.len(), 1);
    let r = &arp.rows[0];
    let c = |n: &str| cell(&arp.columns, r, n);
    // The links row of eth0.10 has no VLAN.
    assert_eq!(
        (c("vlan"), c("vlan_reason")),
        (&Value::Null, &json!("not_found"))
    );
    assert_ne!(c("host").is_null(), c("host_reason").is_null());
    assert_ne!(
        c("access_device").is_null(),
        c("access_device_reason").is_null()
    );
    assert_eq!(c("access_device").is_null(), c("access_port").is_null());
}

#[test]
#[allow(clippy::disallowed_methods)]
fn two_twins_of_the_same_rows_share_the_frame_of_each_device() {
    let (_root, dir) = fixture_store::temporary();
    fixture_store::write_l2(&dir);
    let topology = format!("store:{}", dir.display());
    let a = commands::load(&topology).unwrap();
    let b = commands::load(&topology).unwrap();
    let tables = ["interfaces", "routes", "mac", "arp"];
    let live = tables.map(|name| {
        let parts = rsim_cli::tables::parts(&a, name).unwrap();
        assert_eq!(parts.len(), 1, "{name}");
        let records = rows(&topology, &a, name);
        assert!(!records.is_empty(), "{name}");
        // The global cache holds weak references. Keep the first view live.
        (parts, records)
    });
    // The second model has the same manifest. A new parquet read would
    // fail while the backing files of this temporary store are offline.
    let files = dir.join("store/tables");
    let offline = dir.join("offline");
    std::fs::rename(&files, &offline).unwrap();
    // Derived columns have independent lazy joins. Read the stored
    // columns with the files offline, then evaluate the joins as well.
    let selection = Selection {
        columns: Some(vec!["device".into()]),
        ..Default::default()
    };
    for (name, (_, expected)) in tables.into_iter().zip(&live) {
        let projected = rsim_cli::tables::show(&topology, &b, name, &selection).unwrap();
        assert_eq!(projected.rows.len(), expected.len(), "{name}");
        assert!(projected.rows.iter().all(|r| r[0] == "r1"), "{name}");
    }
    std::fs::rename(&offline, &files).unwrap();
    for (name, (_, expected)) in tables.into_iter().zip(&live) {
        assert_eq!(
            rsim_cli::tables::parts(&b, name).unwrap().len(),
            1,
            "{name}"
        );
        assert_eq!(&rows(&topology, &b, name), expected, "{name}");
    }
    fixture_store::write_join_snapshot(&dir, Some("mac_table"));
    let changed = commands::load(&topology).unwrap();
    assert!(rows(&topology, &changed, "mac").is_empty());
    assert_eq!(rows(&topology, &changed, "interfaces"), live[0].1);
    assert_eq!(rows(&topology, &b, "mac"), live[2].1);
}

#[test]
#[allow(clippy::disallowed_methods)]
fn stale_mtu() {
    let (root, _) = fixture_store::temporary();
    let dir = root.path().join("mtu");
    let topology = format!("store:{}", dir.display());
    let observe = |stale| {
        fixture_store::write_mtu_snapshot(&dir, stale);
        commands::load(&topology).unwrap()
    };
    let fresh = observe(false);
    let stale = observe(true);
    let recovered = observe(false);
    for (t, expected) in [
        (&fresh, Some(1500)),
        (&stale, None),
        (&recovered, Some(1500)),
    ] {
        let mtus = rsim_cli::tables::collected_mtu(t).unwrap();
        let interfaces = rows(&topology, t, "interfaces");
        assert_eq!(
            interfaces
                .iter()
                .map(|r| r[1].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["eth0", "eth0.10", "eth0.110", "pppoe0"]
        );
        assert!(interfaces[3][3].is_null());
        for name in ["eth0", "eth0.10", "eth0.110"] {
            let key = ("r1".to_string(), name.to_string());
            assert_eq!(mtus.contains_key(&key), expected.is_some(), "{name}");
            assert_eq!(mtus.get(&key).and_then(|v| v.0), expected, "{name}");
            let matched: Vec<_> = interfaces
                .iter()
                .filter(|row| row[0] == "r1" && row[1] == name)
                .collect();
            assert_eq!(matched.len(), 1, "{name}: {interfaces:?}");
            assert_eq!(matched[0][3], json!(expected), "{name}");
        }
    }
    assert_eq!(
        rows(&topology, &fresh, "interfaces"),
        rows(&topology, &recovered, "interfaces")
    );
}

#[test]
#[allow(clippy::disallowed_methods)]
fn stale_routes_mac_and_arp_disappear_only_from_the_affected_table() {
    use rsim_store::SectionStatus;
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-cli-table-age");
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write_l2(&dir);
    let topology = format!("store:{}", dir.display());
    let fresh = commands::load(&topology).unwrap();
    let tables = [
        ("routes_ipv4", "routes"),
        ("mac_table", "mac"),
        ("neighbours", "arp"),
    ];
    for (name, target) in tables {
        let mut stale = commands::load(&topology).unwrap();
        let source = stale.source.as_mut().unwrap();
        let d = source.snapshot.devices.get_mut("r1").unwrap();
        let section = d.sections.iter_mut().find(|s| s.name == name).unwrap();
        section.status = SectionStatus::Old {
            error: "private timeout detail".into(),
        };
        for (_, table) in tables {
            let before = rows(&topology, &fresh, table);
            assert!(!before.is_empty(), "{table}");
            let after = rows(&topology, &stale, table);
            if table == target {
                assert!(after.is_empty(), "{table} {after:?}");
            } else {
                assert_eq!(before.len(), after.len(), "{table}");
            }
        }
        let joined = |table, field, reason| {
            let result =
                rsim_cli::tables::show(&topology, &stale, table, &Selection::default()).unwrap();
            assert!(!result.rows.is_empty());
            for row in &result.rows {
                assert!(cell(&result.columns, row, field).is_null());
                assert_eq!(*cell(&result.columns, row, reason), "not_found");
            }
        };
        match name {
            "neighbours" => joined("mac", "ip", "ip_reason"),
            "mac_table" => joined("arp", "access_port", "access_device_reason"),
            _ => {}
        }
        let inventory = commands::devices(&topology, &stale);
        let health = inventory
            .devices
            .iter()
            .find(|d| d.device == "r1")
            .unwrap()
            .collection
            .as_ref()
            .unwrap();
        assert_eq!(health.state, "partial");
        assert!(
            health
                .failed_sections
                .iter()
                .any(|s| s.section == name && s.state == "stale")
        );
        assert!(
            !serde_json::to_string(&inventory)
                .unwrap()
                .contains("private timeout detail")
        );
    }
    drop(fresh);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
#[allow(clippy::disallowed_methods)]
fn a_partial_route_table_shows_in_the_collection_state() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-cli-partial-rib");
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write_triangle(&dir);
    let topology = format!("store:{}", dir.display());
    let mut t = commands::load(&topology).unwrap();
    let before = rows(&topology, &t, "routes");
    assert!(!before.is_empty());
    let source = t.source.as_mut().unwrap();
    let d = source.snapshot.devices.get_mut("r1").unwrap();
    let rib = d.sections.iter_mut().find(|s| s.name == "routes").unwrap();
    assert!(rib.change_hash.take().is_some());
    let inventory = commands::devices(&topology, &t);
    let health = inventory
        .devices
        .iter()
        .find(|d| d.device == "r1")
        .unwrap()
        .collection
        .as_ref()
        .unwrap();
    assert_eq!(health.state, "partial");
    assert!(
        health
            .failed_sections
            .iter()
            .any(|s| s.section == "routes" && s.state == "partial" && s.last_success.is_some())
    );
    assert_eq!(before, rows(&topology, &t, "routes"));
    drop(t);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
#[allow(clippy::disallowed_methods)]
fn missing_route_tables_are_distinct_from_installed_static_defaults() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-cli-xr-no-rib");
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write_xr_without_rib(&dir);
    let topology = format!("store:{}", dir.display());
    let t = commands::load(&topology).unwrap();
    assert!(rows(&topology, &t, "routes").is_empty());
    let fib = rsim_cli::tables::show(&topology, &t, "fib", &Selection::default()).unwrap();
    for prefix in ["0.0.0.0/0", "::/0"] {
        let row = fib
            .rows
            .iter()
            .find(|r| cell(&fib.columns, r, "prefix") == prefix)
            .unwrap();
        let c = |n: &str| cell(&fib.columns, row, n);
        assert_eq!(c("vrf"), "default");
        assert_eq!(c("kind"), "unknown");
        assert_eq!(c("reason"), "vrf route table not collected");
        assert!(!c("provenance").as_array().unwrap().is_empty());
        assert_eq!(c("next_hops"), &json!([]));
    }
    drop(t);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
#[allow(clippy::disallowed_methods)]
fn projections_then_join_filters_and_full_reads_agree_on_every_cell() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-cli-projected-joins");
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write_l2(&dir);
    let topology = format!("store:{}", dir.display());
    let partial = commands::load(&topology).unwrap();
    let reference = commands::load(&topology).unwrap();
    for (name, columns) in rsim_cli::tables::JOINED {
        let full =
            rsim_cli::tables::show(&topology, &reference, name, &Selection::default()).unwrap();
        let show = |s: &Selection| rsim_cli::tables::show(&topology, &partial, name, s).unwrap();
        let device = Selection {
            columns: Some(vec!["device".into()]),
            ..Default::default()
        };
        let (filter, values, fields, expected): (&str, &[&str], &[&str], Value) = match *name {
            "interfaces" => (
                "interface",
                &["eth0.10", "pppoe0"],
                &["interface", "prefix", "peer_device", "peer_interface"],
                json!([
                    ["eth0.10", [], "sw1", "port/1"],
                    ["pppoe0", ["203.0.113.10/32"], null, null]
                ]),
            ),
            "routes" => (
                "interface",
                &["eth0.10", "eth0.110"],
                &["prefix", "interface", "next_hop_device"],
                json!([
                    ["192.0.2.0/26", "eth0.10", null],
                    ["192.0.2.64/26", "eth0.110", null]
                ]),
            ),
            "mac" => (
                "vlan",
                &["10"],
                &[
                    "vlan",
                    "mac",
                    "port",
                    "host",
                    "ip",
                    "peer_device",
                    "peer_interface",
                ],
                json!([
                    [10, "00:00:5e:00:53:01", "eth0", "r1", null, "sw1", "port/1"],
                    [
                        10,
                        "02:00:00:00:00:10",
                        "eth0.10",
                        null,
                        ["198.51.100.10"],
                        "sw1",
                        "port/1"
                    ]
                ]),
            ),
            "arp" => (
                "interface",
                &["eth0.10"],
                &[
                    "interface",
                    "ip",
                    "mac",
                    "vlan",
                    "vlan_reason",
                    "access_device_reason",
                ],
                json!([[
                    "eth0.10",
                    "198.51.100.10",
                    "02:00:00:00:00:10",
                    null,
                    "not_found",
                    "not_found"
                ]]),
            ),
            _ => panic!("missing joined fixture for {name}"),
        };
        let base = show(&device);
        assert_eq!(base.total, full.total);
        let selected = show(&Selection {
            columns: Some(fields.iter().map(|s| s.to_string()).collect()),
            filters: [(
                filter.into(),
                values.iter().map(|s| s.to_string()).collect(),
            )]
            .into(),
            ..Default::default()
        });
        assert_eq!(json!(selected.rows), expected, "{name}");
        assert_eq!(selected.total, expected.as_array().unwrap().len(), "{name}");
        for col in *columns {
            let at = full.columns.iter().position(|c| c == col).unwrap();
            let projected = Selection {
                columns: Some(vec![col.to_string()]),
                ..Default::default()
            };
            let page = show(&projected);
            assert_eq!(
                page.rows,
                full.rows
                    .iter()
                    .map(|r| vec![r[at].clone()])
                    .collect::<Vec<_>>(),
                "{name} {col}"
            );
            let filtered = Selection {
                sort: Some(vec![format!("-{col}")]),
                ..device.clone()
            };
            assert_eq!(
                show(&filtered).rows,
                rsim_cli::tables::show(&topology, &reference, name, &filtered)
                    .unwrap()
                    .rows
            );
        }
        assert_eq!(show(&Selection::default()).rows, full.rows);
    }
}

#[test]
fn joined_pages_stay_on_their_snapshot_while_the_neighbour_table_changes() {
    let (root, _) = fixture_store::temporary();
    let dir = root.path().join("rollover");
    fixture_store::write_l2(&dir);
    let topology = format!("store:{}", dir.display());
    let load = |stale| {
        let mut t = commands::load(&topology).unwrap();
        if stale {
            let source = t.source.as_mut().unwrap();
            let d = source.snapshot.devices.get_mut("r1").unwrap();
            let section = d
                .sections
                .iter_mut()
                .find(|s| s.name == "neighbours")
                .unwrap();
            section.status = rsim_store::SectionStatus::Old {
                error: "timeout".into(),
            };
        }
        t
    };
    let snapshots = [load(false), load(true)];
    let query = Selection {
        columns: Some(vec![
            "device".into(),
            "mac".into(),
            "ip".into(),
            "ip_reason".into(),
        ]),
        sort: Some(vec!["-ip".into()]),
        ..Default::default()
    };
    let show = |t: &commands::Loaded, sel: &Selection| {
        rsim_cli::tables::show(&topology, t, "mac", sel).unwrap()
    };
    let expected = [
        show(&load(false), &query).rows,
        show(&load(true), &query).rows,
    ];
    assert_ne!(expected[0], expected[1]);
    let barrier = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for i in [0, 1, 0, 1] {
            let (t, want, barrier) = (&snapshots[i], &expected[i], &barrier);
            let mut page = Selection {
                limit: Some(1),
                ..query.clone()
            };
            scope.spawn(move || {
                barrier.wait();
                let first = show(t, &page);
                assert_eq!(first.rows, want[..1]);
                page.cursor = Some(first.next_cursor.unwrap());
                let last = show(t, &page);
                assert!(last.next_cursor.is_none());
                assert_eq!(last.rows, want[1..]);
                assert_eq!(show(t, &page).rows, last.rows);
            });
        }
    });
}

#[test]
fn route_ownership_requires_a_fresh_address_on_the_same_device() {
    let (_root, dir) = fixture_store::temporary();
    fixture_store::write_join_snapshot(&dir, None);
    let topology = format!("store:{}", dir.display());
    let check = |t: &commands::Loaded, fresh: bool| {
        let routes = rsim_cli::tables::show(&topology, t, "routes", &Selection::default()).unwrap();
        let route = routes
            .rows
            .iter()
            .find(|r| cell(&routes.columns, r, "next_hop") == "203.0.113.10")
            .unwrap();
        assert_eq!(
            cell(&routes.columns, route, "next_hop_device"),
            &if fresh { json!("r1") } else { Value::Null }
        );
        assert_eq!(
            cell(&routes.columns, route, "next_hop_device_reason"),
            &if fresh {
                Value::Null
            } else {
                json!("not_found")
            }
        );
    };
    let original = commands::load(&topology).unwrap();
    check(&original, true);
    fixture_store::write_join_snapshot(&dir, Some("addresses"));
    let old = commands::load(&topology).unwrap();
    check(&old, false);
    let mut shared = commands::load(&topology).unwrap();
    let source = shared.source.as_mut().unwrap();
    let device = source.snapshot.devices.get_mut("r1").unwrap();
    let mut same = device.section("addresses").unwrap().clone();
    same.status = rsim_store::SectionStatus::Fresh;
    same.name = "same-capture".into();
    device.sections.push(same);
    check(&shared, true);
    fixture_store::write_join_snapshot(&dir, None);
    check(&commands::load(&topology).unwrap(), true);
    check(&old, false);
    check(&original, true);
}

#[test]
#[allow(clippy::disallowed_methods)]
fn text_rib_paths_come_from_the_pinned_fresh_section() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("rsim-cli-text-rib");
    let _ = std::fs::remove_dir_all(&dir);
    fixture_store::write_xe_single_trunk(&dir);
    let topology = format!("store:{}", dir.display());
    let original = commands::load(&topology).unwrap();
    let before = rows(&topology, &original, "routes");
    assert_eq!(before.len(), 8);
    let route = before
        .iter()
        .find(|r| r[0] == "r1" && r[2] == "192.0.2.0/24")
        .unwrap();
    assert_eq!(route[3], "C");
    assert_eq!(route[4], true);
    assert_eq!(route[8], "GigabitEthernet1/0/2");
    assert!(route[11][0].as_str().unwrap().starts_with("r1/rib_global@"));
    let mut failed = commands::load(&topology).unwrap();
    let source = failed.source.as_mut().unwrap();
    let r1 = source.snapshot.devices.get_mut("r1").unwrap();
    let rib = r1
        .sections
        .iter_mut()
        .find(|s| s.name == "rib_global")
        .unwrap();
    rib.status = rsim_store::SectionStatus::Old {
        error: "timeout".into(),
    };
    let current = rows(&topology, &failed, "routes");
    assert_eq!(current.len(), 4);
    assert!(current.iter().all(|r| r[0] == "r2"));
    assert_eq!(before, rows(&topology, &original, "routes"));
    drop((failed, original));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn mtu_uses_the_cable_end_selected_before_ingress_handoffs() {
    let (root, _) = fixture_store::temporary();
    let dir = root.path().join("triangle");
    fixture_store::write_triangle(&dir);
    let topology = format!("store:{}", dir.display());
    let twin = commands::load(&topology).unwrap();
    let links = rsim_cli::tables::twin_links(&twin);
    let all = rsim_cli::tables::collected_mtu(&twin).unwrap();
    assert_eq!(links.len(), 6);
    for ((a, p), (b, q)) in [
        (("r1", 1), ("r2", 1)),
        (("r1", 2), ("r3", 1)),
        (("r2", 2), ("r3", 2)),
    ] {
        for ((local, i), (far, j)) in [((a, p), (b, q)), ((b, q), (a, p))] {
            let from = format!("Ethernet1/{i}");
            let to = format!("Ethernet1/{j}");
            let link = links
                .iter()
                .find(|l| l.device.as_deref() == Some(local) && l.interface == from)
                .unwrap();
            let endpoint = (far.to_owned(), to.clone());
            assert_eq!(link.peer_device.as_deref(), Some(far));
            assert_eq!(link.peer_interface.as_ref(), Some(&to));
            let joined = link.facts.as_ref().unwrap().remote.as_ref().unwrap();
            assert_eq!(joined.endpoint.as_ref(), Some(&endpoint));
            let claim = path_mtu(link, &all, Some(1500));
            assert_eq!(claim.result, ClaimResult::Confirmed);
            for name in [local, far] {
                assert!(
                    claim
                        .provenance
                        .iter()
                        .any(|span| span.starts_with(&format!("{name}/links@")))
                );
            }
            let mut varied = all.clone();
            varied.get_mut(&endpoint).unwrap().0 = Some(1492);
            assert_eq!(path_mtu(link, &varied, None).result, ClaimResult::Refuted);
            varied.remove(&endpoint);
            assert_eq!(path_mtu(link, &varied, None).result, ClaimResult::Unknown);
            assert_eq!(
                path_mtu(link, &varied, Some(1501)).result,
                ClaimResult::Refuted
            );
        }
    }
}

#[test]
fn the_device_parquet_export_preserves_masked_acl_checks() {
    use arrow_array::cast::AsArray;
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
    use rsim_core::SourceSpan;
    use rsim_ingest::estate::{EvidenceProblem, Validation};

    let (_root, dir) = fixture_store::temporary();
    let mut t = commands::load(&format!("store:{}", dir.display())).unwrap();
    // Insert at the boundary under test. Scheduled acquisition is exercised
    // by the collector's IOS XE integration test.
    let item = Validation {
        device: "r1".into(),
        section: "acls",
        object: "RETURN".into(),
        problem: EvidenceProblem::Acl {
            rule: Some(30),
            interface: Some("eth0".into()),
            direction: Some("out"),
            fields: vec!["action", "source"],
            unread: false,
        },
        spans: vec![
            SourceSpan::line("r1/config", 8),
            SourceSpan::line("r1/acls", 4),
        ],
    };
    assert!(t.validation.insert(item.clone()));
    assert!(!t.validation.insert(item));
    let selection = Selection {
        columns: Some(vec!["device".into(), "acl_validation".into()]),
        filters: [("device".into(), vec!["r1".into()])].into(),
        ..Selection::default()
    };
    let (bytes, _) = rsim_cli::tables::export(&t, "devices", "parquet", &selection).unwrap();
    let mut reader = ParquetRecordBatchReaderBuilder::try_new(bytes::Bytes::from(bytes))
        .unwrap()
        .build()
        .unwrap();
    let batch = reader.next().unwrap().unwrap();
    assert!(reader.next().is_none());
    assert_eq!(batch.num_rows(), 1);
    assert_eq!(batch.column(0).as_string::<i32>().value(0), "r1");
    let checks: Vec<rsim_contract::json::AclValidationJson> =
        serde_json::from_str(batch.column(1).as_string::<i32>().value(0)).unwrap();
    let [c] = checks.as_slice() else {
        panic!("unexpected ACL checks {checks:?}")
    };
    assert_eq!(c.rule, Some(30));
    assert_eq!(c.list, "RETURN");
    assert_eq!(c.fields, ["action", "source"]);
    assert_eq!(c.direction.as_deref(), Some("out"));
    assert!(c.observed.is_none() && c.configured.is_none());
    assert_eq!(c.provenance[0].file, "r1/config");
    assert_eq!(c.provenance[1].file, "r1/acls");
}
