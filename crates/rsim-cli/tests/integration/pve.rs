//! The table `guests` of a twin of a Proxmox VE cluster, on the synthetic
//! sections of `rsim-ingest/tests/fixtures/pve/`.

use std::collections::BTreeMap;

use rsim_cli::commands::Loaded;
use rsim_contract::table::Selection;
use rsim_contract::twin::TwinJson;
use rsim_ingest::estate::{Input, assemble};
use serde_json::{Value, json};

const DEV: &str = "pve-lab";
const N: &str = "pve-lab/node/pve1";

fn loaded() -> Loaded {
    let sections: BTreeMap<String, (Vec<u8>, String)> = rsim_ingest::pve::SECTIONS
        .iter()
        .map(|s| {
            let path = format!(
                "{}/../rsim-ingest/tests/fixtures/pve/{s}.json",
                env!("CARGO_MANIFEST_DIR")
            );
            let bytes = std::fs::read(&path).expect("the fixture is readable");
            (s.to_string(), (bytes, format!("{DEV}/{s}@b1")))
        })
        .collect();
    let estate = assemble(vec![Input::Pve {
        name: DEV.into(),
        sections,
    }]);
    Loaded {
        twin: estate.builder.build().expect("the twin builds"),
        identity: TwinJson::builtin("pve").unwrap(),
        coverage: estate.coverage,
        bgp: estate.bgp,
        facts: BTreeMap::new(),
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
        previews: Vec::new(),
        control: Default::default(),
        links: Default::default(),
        channels: Default::default(),
        member_links: Default::default(),
        scenario_base: Default::default(),
    }
}

fn rows(t: &Loaded) -> (Vec<String>, Vec<Value>) {
    let out = rsim_cli::tables::show("pve", t, "guests", &Selection::default()).unwrap();
    let columns = out.columns.clone();
    (columns, out.rows.iter().map(|r| json!(r)).collect())
}

fn row<'a>(rows: &'a [Value], guest: &str, nic: &str) -> &'a Value {
    rows.iter()
        .find(|r| r[1] == guest && r[4] == nic)
        .unwrap_or_else(|| panic!("no row {guest} {nic}"))
}

#[test]
fn each_nic_of_each_guest_is_a_row() {
    let t = loaded();
    let (columns, rows) = rows(&t);
    assert_eq!(rows.len(), 13);
    let col = |name: &str| columns.iter().position(|c| c == name).unwrap();
    let owners = [
        ("101", "web", "net0", "tap101i0"),
        ("102", "db", "net0", "tap102i0"),
        ("103", "tagged", "net0", "tap103i0"),
        ("104", "off", "net0", "veth104i0"),
        ("105", "linkdown", "net0", "tap105i0"),
        ("105", "linkdown", "net1", "tap105i1"),
        ("106", "trunk", "net0", "tap106i0"),
        ("107", "access", "net0", "tap107i0"),
        ("108", "ovs", "net0", "tap108i0"),
        ("109", "vnet", "net0", "tap109i0"),
        ("110", "fw", "net0", "tap110i0"),
        ("111", "fwgap", "net0", "tap111i0"),
        ("9000", "tmpl", "net0", ""),
    ];
    for (i, (guest, name, nic, port)) in owners.into_iter().enumerate() {
        let actual = row(&rows, guest, nic);
        let bound = guest != "9000";
        assert_eq!(actual[0], N, "{guest} {nic}");
        assert_eq!(actual[col("name")], name, "{guest} {nic}");
        assert_eq!(
            actual[col("mac")],
            format!("00:00:5e:00:53:{:02x}", 0xe1 + i),
            "{guest} {nic}"
        );
        assert_eq!(
            actual[col("port")],
            json!(bound.then_some(port)),
            "{guest} {nic}"
        );
        assert_eq!(
            actual[col("endpoint")],
            json!(bound.then(|| format!("{name}-{guest}-{nic}"))),
            "{guest} {nic}"
        );
    }
    let web = row(&rows, "101", "net0");
    assert_eq!(web[0], N);
    assert_eq!(web[col("port")], "tap101i0");
    assert_eq!(web[col("mac")], "00:00:5e:00:53:e1");
    assert_eq!(web[col("bridge_domain")], "pve-lab/pve1/vmbr0");
    assert_eq!(web[col("state")], "running");
    assert_eq!(web[col("addresses")], json!(["198.51.100.141"]));
    assert_eq!(web[col("address_sources")], json!(["agent"]));
    assert_eq!(web[col("routed_destinations")], json!([]));
    assert_eq!(web[col("endpoint")], "web-101-net0");
    assert_eq!(web[col("switch_device")], Value::Null);
    assert_eq!(web[col("switch_reason")], "no link of the uplink nic0");
    assert_eq!(web[col("result")], "lowered");
    let off = row(&rows, "104", "net0");
    assert_eq!(off[col("type")], "lxc");
    assert_eq!(off[col("state")], "stopped");
    assert_eq!(off[col("address_sources")], json!(["config"]));
    let down = row(&rows, "105", "net1");
    assert_eq!(down[col("link")], "down");
    let fw = row(&rows, "110", "net0");
    assert_eq!(fw[col("firewall")], true);
    assert_eq!(fw[col("result")], "unknown");
    assert_eq!(fw[col("reason")], "firewall of guest 110 not lowered");
    let tmpl = row(&rows, "9000", "net0");
    assert_eq!(tmpl[col("state")], "template");
    assert_eq!(tmpl[col("port")], Value::Null);
    assert_eq!(tmpl[col("endpoint")], Value::Null);
}

#[test]
fn a_search_by_mac_finds_the_guest() {
    let t = loaded();
    let out = rsim_cli::tables::search("pve", &t, "00:00:5e:00:53:e2").unwrap();
    let g = out
        .groups
        .iter()
        .find(|g| g.table == "guests")
        .expect("a group of the table guests");
    assert_eq!(g.total, 1);
    let name = g.columns.iter().position(|c| c == "name").unwrap();
    assert_eq!(g.rows[0][name], "db");
}
