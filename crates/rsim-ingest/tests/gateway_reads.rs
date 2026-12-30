//! Change one remote address and compare both scenario builds with an
//! independently edited snapshot.

use std::collections::BTreeMap;

use rsim_core::{Header, PROTO_TCP};
use rsim_engine::{Executor, Query};
use rsim_ingest::collected::{Collected, RouteRow, row_span};
use rsim_ingest::estate::Input;
use rsim_ingest::scenario::{Layer, SourcePatch};
use rsim_test_support::delta;
use serde_json::json;

fn remote(address: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({"interfaces": {"ethernet": {
        "eth1": {"address": [format!("{address}/32")]}
    }}}))
    .unwrap()
}

fn inputs(address: &str) -> Vec<Input> {
    let edge = json!({
        "interfaces": {"ethernet": {
            "eth0": {"address": ["192.0.2.1/24"]},
            "eth1": {"address": ["203.0.113.2/24"]}
        }},
        "protocols": {"static": {"route": {
            "0.0.0.0/0": {"next-hop": {"203.0.113.1": {}}}
        }}}
    });
    // A selected static default also needs the connected routes that
    // support it. An incomplete RIB would reject reuse independently.
    let rows = [
        ("0.0.0.0/0", "static", "eth1", Some("203.0.113.1")),
        ("192.0.2.0/24", "connected", "eth0", None),
        ("203.0.113.0/24", "connected", "eth1", None),
    ]
    .into_iter()
    .enumerate()
    .map(|(index, (prefix, protocol, port, gateway))| RouteRow {
        vrf: "default".into(),
        prefix: prefix.into(),
        protocol: protocol.into(),
        selected: true,
        next_hop: gateway.map(Into::into),
        interface: Some(port.into()),
        active: Some(true),
        kind: None,
        distance: None,
        metric: None,
        span: row_span("edge", "routes", "base", index as u64),
    })
    .collect();
    vec![
        Input::Vyos {
            name: "edge".into(),
            file: "edge/config".into(),
            config: serde_json::to_vec(&edge).unwrap(),
            collected: Collected {
                routes: rows,
                ..Default::default()
            },
        },
        Input::Vyos {
            name: "far".into(),
            file: "far/config".into(),
            config: remote(address),
            collected: Collected::default(),
        },
    ]
}

#[test]
fn remote_address_only_invalidates_the_router_that_read_it() {
    for (from, to, reuse) in [
        ("198.51.100.1", "198.51.100.2", true),
        ("198.51.100.2", "198.51.100.1", true),
        ("198.51.100.1", "203.0.113.1", false),
        ("203.0.113.1", "198.51.100.1", false),
    ] {
        let layer = Layer::Source(SourcePatch::MergeSnippet {
            device: "far".into(),
            section: "config".into(),
            text: String::from_utf8(remote(to)).unwrap(),
        });
        let [edited, full, held] = delta::source_scenario(
            inputs(from),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &[layer],
            BTreeMap::from([("far".into(), remote(to))]),
        );
        eprintln!(
            "{from} to {to}, parsed reuse {}, lowered reuse {}",
            held.reused.parsed.len(),
            held.reused.lowered.len()
        );
        assert_eq!(
            held.reused.lowered.contains("edge"),
            reuse,
            "{from} to {to}"
        );
        let query = |estate: rsim_ingest::estate::Estate| {
            let twin = estate.builder.build().unwrap();
            let header = Header::request(
                "192.0.2.50".parse().unwrap(),
                "198.51.100.17".parse().unwrap(),
                PROTO_TCP,
            )
            .with_src_port(40000)
            .with_dst_port(443)
            .with_tcp_flags(2);
            Executor::new(&twin)
                .run(&Query::path(&twin, &header))
                .unwrap()
        };
        let expected = query(edited);
        delta::same_path(&expected, &query(full));
        delta::same_path(&expected, &query(held));
    }
}
