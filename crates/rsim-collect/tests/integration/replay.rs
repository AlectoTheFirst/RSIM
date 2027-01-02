//! Replay an offline capture and compare every decoded row to a separate
//! expectation. CI uses synthetic examples. Private files stay outside git.
use std::collections::BTreeMap;
use std::path::PathBuf;

use rsim_ingest::{iosxr, names::Names, vyos};
use serde_json::{Value, json};

pub(super) fn capture(key: &str, sample: &[u8], expected: Value) -> (Vec<u8>, Value) {
    let Some(path) = std::env::var_os(format!("RSIM_REPLAY_{key}")) else {
        return (sample.to_vec(), expected);
    };
    let path = PathBuf::from(path);
    let bytes = std::fs::read(&path).expect("read capture");
    let rows = std::fs::read(path.with_extension("expected.json")).expect("read expected rows");
    (
        bytes,
        serde_json::from_slice(&rows).expect("expected rows as JSON"),
    )
}

#[cfg(feature = "nxos")]
async fn nxos_state(name: &str, bytes: Vec<u8>) -> rsim_ingest::nxos::state::State {
    let collected = crate::nxos::replay_section(name, bytes).await;
    let sections = BTreeMap::from([(name.to_string(), (collected, name.to_string()))]);
    rsim_ingest::nxos::state::read(&sections, &Names::default())
}

#[cfg(feature = "nxos")]
#[tokio::test]
async fn replay_nxos_ingress_replication() {
    let (bytes, expected) = capture(
        "NVE_IR",
        include_bytes!("../fixtures/nxos/nve_ir.json"),
        json!([
            [10010, "192.0.2.2"],
            [10010, "192.0.2.3"],
            [10020, "192.0.2.2"]
        ]),
    );
    let state = nxos_state("nve_ir", bytes).await;
    let mut rows = Vec::new();
    for (vni, peers) in state
        .nve_ir
        .unwrap()
        .unwrap_or_else(|_| panic!("cannot read VNI table"))
    {
        for (ip, _) in peers.unwrap_or_else(|_| panic!("cannot read peer table")) {
            rows.push(json!([vni, ip]));
        }
    }
    assert!(
        !rows.is_empty() && Value::Array(rows) == expected,
        "NVE peer rows differ"
    );
}

#[cfg(feature = "nxos")]
#[tokio::test]
async fn replay_nxos_spanning_tree() {
    let (bytes, expected) = capture(
        "SPANNING_TREE",
        include_bytes!("../fixtures/nxos/spanning_tree.txt"),
        // The alternate port is blocked in this VLAN.
        json!([["Eth1/1", 10, true], ["Eth1/2", 10, false]]),
    );
    let state = nxos_state("spanning_tree", bytes).await;
    let rows: Vec<_> = state
        .stp
        .expect("read spanning tree")
        .into_iter()
        .map(|((port, vlan), (forward, _))| json!([port, vlan, forward]))
        .collect();
    assert!(
        !rows.is_empty() && Value::Array(rows) == expected,
        "spanning tree rows differ"
    );
}

#[test]
fn replay_iosxr_vrrp() {
    let (bytes, expected) = capture(
        "VRRP",
        include_bytes!("../../../rsim-ingest/tests/fixtures/iosxr/vrrp.txt"),
        json!([["BE20.300", 1, "Master", "192.0.2.250"]]),
    );
    let sections = BTreeMap::from([("vrrp".into(), (bytes, "vrrp".into()))]);
    let state = iosxr::state::read(&sections, &Names::default());
    let rows: Vec<_> = state
        .vrrp
        .unwrap()
        .unwrap_or_else(|_| panic!("cannot read VRRP"))
        .into_iter()
        .map(|r| {
            json!([
                r.interface,
                r.group,
                r.state,
                r.address.expect("virtual IP")
            ])
        })
        .collect();
    assert!(
        !rows.is_empty() && Value::Array(rows) == expected,
        "VRRP rows differ"
    );
}

#[test]
fn replay_vyos_lldp() {
    let (bytes, expected) = capture(
        "LLDP",
        include_bytes!("../fixtures/vyos/lldp.json"),
        json!([["eth1", "core1.example.net", "Gi0/0/0/1"]]),
    );
    assert!(
        !expected.as_array().unwrap().is_empty(),
        "expected LLDP neighbours"
    );
    let rows: Vec<_> = vyos::lldp::read(&bytes, "lldp")
        .unwrap_or_else(|_| panic!("cannot read LLDP"))
        .into_iter()
        .map(|n| json!([n.port, n.name, n.remote_port]))
        .collect();
    assert!(Value::Array(rows) == expected, "LLDP rows differ");
}
