//! 2 NX-OS switches at 2 sites, each bound to a Fabric port of an Equinix
//! account, with a circuit from VLAN 100 at the first site to VLAN 200 at
//! the second site, on synthetic configs and sections.

use std::collections::BTreeMap;
use std::net::IpAddr;

use delta::assemble_scenario;
use rsim_core::{Header, PROTO_TCP, Verdict, VerdictKind};
use rsim_engine::{Answer, Executor, Query, Twin};
use rsim_ingest::collected::{Collected, LinkRow, MacRow, NeighbourRow, RouteRow, row_span};
use rsim_ingest::estate::{Estate, Input, assemble};
use rsim_ingest::scenario::Layer;
use rsim_test_support::delta;
use serde_json::json;

const ACCT: &str = "equinix-lab";
const H1: &str = "00:00:5e:00:53:a1";
const H2: &str = "00:00:5e:00:53:a2";

fn switch(name: &str, vlan: u16, svi: &str) -> String {
    format!(
        "hostname {name}
vlan 1,{vlan}
interface Vlan{vlan}
  no shutdown
  ip address {svi}/24
interface Ethernet1/49
  switchport
  switchport mode trunk
  switchport trunk allowed vlan {vlan}
  no shutdown
interface Ethernet1/5
  switchport
  switchport access vlan {vlan}
  no shutdown
"
    )
}

fn mac_row(dev: &str, vlan: u16, mac: &str, port: &str, i: u64) -> MacRow {
    MacRow {
        vlan: vlan.into(),
        mac: mac.into(),
        port: Some(port.into()),
        kind: Some("dynamic".into()),
        span: row_span(dev, "mac_table", "b3", i),
    }
}

/// The collected state of a switch: the connected route of its SVI, the
/// MAC of the SVI, and the ARP rows and the MAC rows of both hosts.
fn collected(dev: &str, vlan: u16, host: (&str, &str), far: (&str, &str)) -> Collected {
    let svi = format!("Vlan{vlan}");
    Collected {
        routes: vec![RouteRow {
            vrf: "default".into(),
            prefix: "192.0.2.0/24".into(),
            protocol: "direct".into(),
            selected: true,
            next_hop: None,
            interface: Some(svi.as_str().into()),
            kind: None,
            active: None,
            span: row_span(dev, "routes", "b1", 0),
            distance: None,
            metric: None,
        }],
        links: vec![LinkRow {
            interface: svi.as_str().into(),
            mac: Some(if vlan == 100 {
                "00:00:5e:00:53:01".into()
            } else {
                "00:00:5e:00:53:02".into()
            }),
            admin_up: None,
            oper_state: None,
            parent: None,
            vlan: None,
            span: row_span(dev, "links", "b4", 0),
        }],
        neighbours: [host, far]
            .iter()
            .zip(0u64..)
            .map(|((ip, mac), i)| NeighbourRow {
                interface: svi.as_str().into(),
                ip: (*ip).into(),
                mac: Some((*mac).into()),
                state: None,
                span: row_span(dev, "neighbours", "b2", i),
            })
            .collect(),
        macs: vec![
            mac_row(dev, vlan, host.1, "Eth1/5", 0),
            mac_row(dev, vlan, far.1, "Eth1/49", 1),
        ],
        ..Collected::default()
    }
}

fn sections(host: &str, vlan: u16) -> BTreeMap<String, (Vec<u8>, String)> {
    let ifs: Vec<String> = [format!("Vlan{vlan}"), "Ethernet1/49".into(), "Ethernet1/5".into()]
        .iter()
        .map(|i| {
            format!(
                r#"{{"interface":"{i}","admin_state":"up","state":"up","svi_admin_state":"up","svi_line_proto":"up"}}"#
            )
        })
        .collect();
    BTreeMap::from([
        (
            "lldp".to_string(),
            r#"{"TABLE_nbor_detail":{"ROW_nbor_detail":[]}}"#.to_string(),
        ),
        (
            "interfaces".to_string(),
            format!(
                r#"{{"TABLE_interface":{{"ROW_interface":[{}]}}}}"#,
                ifs.join(",")
            ),
        ),
        (
            "version".to_string(),
            format!(r#"{{"host_name":"{host}"}}"#),
        ),
    ])
    .into_iter()
    .map(|(k, v)| (k.clone(), (v.into_bytes(), format!("{host}/{k}"))))
    .collect()
}

fn account() -> BTreeMap<String, (Vec<u8>, String)> {
    account_with_tpid(None)
}

/// The account with the `tagProtocolId` `p2_tpid` on the port p2.
fn account_with_tpid(p2_tpid: Option<&str>) -> BTreeMap<String, (Vec<u8>, String)> {
    let port = |uuid: &str| {
        let mut encapsulation = json!({"type": "DOT1Q"});
        if let (Some(t), "p2") = (p2_tpid, uuid) {
            encapsulation["tagProtocolId"] = json!(t);
        }
        json!({"uuid": uuid, "name": format!("lab-{uuid}"), "state": "ACTIVE", "operation": {"operationalStatus": "UP"},
               "encapsulation": encapsulation})
    };
    let colo = |p: &str, tag: u16| {
        json!({"accessPoint": {"type": "COLO", "port": {"uuid": p},
               "linkProtocol": {"type": "DOT1Q", "vlanTag": tag}}})
    };
    [
        ("ports", json!([port("p1"), port("p2")])),
        (
            "connections",
            json!([{"uuid": "c1", "type": "EVPL_VC", "state": "ACTIVE",
                    "operation": {"operationalStatus": "UP", "equinixStatus": "PROVISIONED", "providerStatus": "PROVISIONED"},
                    "aSide": colo("p1", 100), "zSide": colo("p2", 200)}]),
        ),
        (
            "bindings",
            json!([
                {"fabric_port": "p1", "device": "sw-a", "port": "Ethernet1/49"},
                {"fabric_port": "lab-p2", "device": "sw-b", "port": "Ethernet1/49"},
            ]),
        ),
    ]
    .into_iter()
    .map(|(k, v)| {
        (
            k.to_string(),
            (
                serde_json::to_vec_pretty(&v).unwrap(),
                format!("{ACCT}/{k}@b1"),
            ),
        )
    })
    .collect()
}

fn inputs() -> Vec<Input> {
    vec![
        Input::Nxos {
            name: "sw-a".into(),
            config: switch("sw-a", 100, "192.0.2.1").into_bytes(),
            file: "sw-a/config".into(),
            collected: collected("sw-a", 100, ("192.0.2.10", H1), ("192.0.2.20", H2)),
            sections: sections("sw-a", 100),
        },
        Input::Nxos {
            name: "sw-b".into(),
            config: switch("sw-b", 200, "192.0.2.2").into_bytes(),
            file: "sw-b/config".into(),
            collected: collected("sw-b", 200, ("192.0.2.20", H2), ("192.0.2.10", H1)),
            sections: sections("sw-b", 200),
        },
        Input::Equinix {
            name: ACCT.into(),
            sections: account(),
        },
    ]
}

fn estate() -> Estate {
    assemble(inputs())
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn run(t: &Twin, src: &str, dst: &str) -> Answer {
    let h = Header::request(ip(src), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    Executor::new(t)
        .run(&Query::path(t, &h).without_reply())
        .expect("the query runs")
}

fn steps(a: &Answer) -> Vec<String> {
    a.branches()
        .flat_map(|b| {
            b.steps
                .into_iter()
                .map(|s| format!("{} {}", s.function, s.reason.detail))
        })
        .collect()
}

#[test]
fn a_path_crosses_the_circuit_with_the_tag_of_each_site_in_both_directions() {
    let t = estate().builder.build().expect("the twin builds");
    spans::assert_spans(&t);
    crate::binding_spans(
        &t,
        &[
            ("equinix-lab/port/p1/circuit", "equinix-lab/ports@b1", 2, 12),
            (
                "equinix-lab/port/p2/circuit",
                "equinix-lab/ports@b1",
                13,
                23,
            ),
            ("sw-a/port/Ethernet1/49/in", "sw-a/config", 6, 10),
            ("sw-b/port/Ethernet1/49/in", "sw-b/config", 6, 10),
        ],
    );
    for (src, dst, from, to) in [
        ("192.0.2.10", "192.0.2.20", "p1 VLAN 100", "p2 VLAN 200"),
        ("192.0.2.20", "192.0.2.10", "p2 VLAN 200", "p1 VLAN 100"),
    ] {
        let a = run(&t, src, dst);
        let s = steps(&a);
        assert!(
            matches!(a.verdict(), Some(Verdict::Deliver(_))),
            "{src} to {dst}: {:?} {s:#?}",
            a.verdict()
        );
        assert!(
            s.iter()
                .any(|x| x.contains(&format!("from port port/{from} to port port/{to}"))),
            "{s:#?}"
        );
        assert_eq!(
            a.branches().map(|b| b.verdict.kind()).collect::<Vec<_>>(),
            [VerdictKind::Deliver]
        );
    }
}

#[test]
fn the_bound_ports_are_not_edge_ports_and_the_twin_is_the_same_from_2_runs() {
    let one = estate();
    let two = estate();
    assert_eq!(one.notes, two.notes);
    assert!(
        one.notes.get(ACCT).is_none_or(Vec::is_empty),
        "{:?}",
        one.notes.get(ACCT)
    );
    let t = one.builder.build().expect("the twin builds");
    let again = two.builder.build().unwrap();
    let endpoints = |t: &Twin| {
        let mut rows = t
            .attachments()
            .iter()
            .map(|a| (a.address, a.device.to_string(), a.interface.to_string()))
            .collect::<Vec<_>>();
        rows.sort();
        rows
    };
    assert_eq!(endpoints(&t), endpoints(&again));
    for (address, device) in [("192.0.2.10", "sw-a"), ("192.0.2.20", "sw-b")] {
        assert!(endpoints(&t).contains(&(ip(address), device.into(), "Ethernet1/5".into())));
    }
    let hosts: Vec<(String, String)> = t
        .attachments()
        .iter()
        .map(|a| (a.address.to_string(), a.interface.to_string()))
        .collect();
    assert!(
        hosts.contains(&("192.0.2.10".into(), "Ethernet1/5".into())),
        "{hosts:?}"
    );
    assert!(
        hosts.contains(&("192.0.2.20".into(), "Ethernet1/5".into())),
        "{hosts:?}"
    );
    assert!(!hosts.iter().any(|(_, i)| i == "Ethernet1/49"), "{hosts:?}");
    let fabric = &one.fabric[ACCT];
    assert_eq!(fabric.len(), 1);
    assert_eq!(fabric[0].verdict, rsim_ingest::equinix::Verdict::Lowered);
}

/// sw-b with the routed port Ethernet1/49, the address 192.0.2.2/24 on its
/// sub-interface of VLAN 200 and the address 198.51.100.1/32 on loopback0.
fn routed_sw_b() -> Input {
    let config = "hostname sw-b
interface Ethernet1/49
  no switchport
  no shutdown
interface Ethernet1/49.200
  encapsulation dot1q 200
  ip address 192.0.2.2/24
  no shutdown
interface loopback0
  ip address 198.51.100.1/32
";
    let link = |i: &str, n: u64| LinkRow {
        interface: i.into(),
        mac: Some("00:00:5e:00:53:02".into()),
        admin_up: None,
        oper_state: None,
        parent: None,
        vlan: None,
        span: row_span("sw-b", "links", "b4", n),
    };
    let ifs: Vec<String> = ["Ethernet1/49", "Ethernet1/49.200", "loopback0"]
        .iter()
        .map(|i| format!(r#"{{"interface":"{i}","admin_state":"up","state":"up"}}"#))
        .collect();
    let sections = BTreeMap::from([
        (
            "lldp".to_string(),
            r#"{"TABLE_nbor_detail":{"ROW_nbor_detail":[]}}"#.to_string(),
        ),
        (
            "interfaces".to_string(),
            format!(
                r#"{{"TABLE_interface":{{"ROW_interface":[{}]}}}}"#,
                ifs.join(",")
            ),
        ),
        ("version".to_string(), r#"{"host_name":"sw-b"}"#.to_string()),
    ])
    .into_iter()
    .map(|(k, v)| (k.clone(), (v.into_bytes(), format!("sw-b/{k}"))))
    .collect();
    Input::Nxos {
        name: "sw-b".into(),
        config: config.as_bytes().to_vec(),
        file: "sw-b/config".into(),
        collected: Collected {
            routes: vec![
                RouteRow {
                    vrf: "default".into(),
                    prefix: "192.0.2.0/24".into(),
                    protocol: "direct".into(),
                    selected: true,
                    next_hop: None,
                    interface: Some("Ethernet1/49.200".into()),
                    kind: None,
                    active: None,
                    span: row_span("sw-b", "routes", "b1", 0),
                    distance: None,
                    metric: None,
                },
                RouteRow {
                    vrf: "default".into(),
                    prefix: "198.51.100.1/32".into(),
                    protocol: "local".into(),
                    selected: true,
                    next_hop: None,
                    interface: Some("loopback0".into()),
                    kind: None,
                    active: None,
                    span: row_span("sw-b", "routes", "b1", 1),
                    distance: None,
                    metric: None,
                },
            ],
            links: vec![link("Ethernet1/49", 0), link("Ethernet1/49.200", 1)],
            ..Collected::default()
        },
        sections,
    }
}

#[test]
fn a_fabric_port_with_a_tpid_that_the_device_port_does_not_read_is_unknown() {
    // The route of sw-a to 198.51.100.0/24 has the routed sub-interface of
    // sw-b as its next hop.
    let sw_a = || {
        let mut col = collected(
            "sw-a",
            100,
            ("192.0.2.10", H1),
            ("192.0.2.2", "00:00:5e:00:53:02"),
        );
        col.routes.push(RouteRow {
            vrf: "default".into(),
            prefix: "198.51.100.0/24".into(),
            protocol: "static".into(),
            selected: true,
            next_hop: Some("192.0.2.2".into()),
            interface: Some("Vlan100".into()),
            kind: None,
            active: None,
            span: row_span("sw-a", "routes", "b1", 1),
            distance: None,
            metric: None,
        });
        Input::Nxos {
            name: "sw-a".into(),
            config: switch("sw-a", 100, "192.0.2.1").into_bytes(),
            file: "sw-a/config".into(),
            collected: col,
            sections: sections("sw-a", 100),
        }
    };
    let switched = |tpid: Option<&str>| {
        let mut v = inputs();
        v[2] = Input::Equinix {
            name: ACCT.into(),
            sections: account_with_tpid(tpid),
        };
        v
    };
    let routed = |tpid: Option<&str>| {
        vec![
            sw_a(),
            routed_sw_b(),
            Input::Equinix {
                name: ACCT.into(),
                sections: account_with_tpid(tpid),
            },
        ]
    };
    for (what, inputs, dst, function) in [
        (
            "switch port",
            &switched as &dyn Fn(Option<&str>) -> Vec<Input>,
            "192.0.2.20",
            "sw-b/port/Ethernet1/49/in",
        ),
        (
            "routed port",
            &routed,
            "198.51.100.1",
            "sw-b/handoff/Ethernet1/49",
        ),
    ] {
        let t = assemble(inputs(Some("0x8100")))
            .builder
            .build()
            .expect("the twin builds");
        let a = run(&t, "192.0.2.10", dst);
        assert!(
            matches!(a.verdict(), Some(Verdict::Deliver(_))),
            "{what}: {:?} {:#?}",
            a.verdict(),
            steps(&a)
        );
        let t = assemble(inputs(Some("0x88A8")))
            .builder
            .build()
            .expect("the twin builds");
        let a = run(&t, "192.0.2.10", dst);
        let s = steps(&a);
        assert_eq!(
            a.branches().map(|b| b.verdict.kind()).collect::<Vec<_>>(),
            [VerdictKind::Unknown],
            "{what}: {s:#?}"
        );
        assert!(
            s.contains(&format!(
                "{function} TPID of the frame not read by the port"
            )),
            "{what}: {s:#?}"
        );
    }
}

const NE_MAC: &str = "00:00:5e:00:53:31";
const NE: &str = "bbbbbbbb-0000-4000-8000-0000000000f1";

/// An account with the Fabric port `p1` bound to `sw-a` and a circuit from
/// VLAN 100 on `p1` to the interface `eth0` of the Network Edge device
/// `lab-fw`, which no binding names.
fn edge_account() -> BTreeMap<String, (Vec<u8>, String)> {
    [
        (
            "ports",
            json!([{"uuid": "p1", "name": "lab-p1", "state": "ACTIVE", "operation": {"operationalStatus": "UP"},
                    "encapsulation": {"type": "DOT1Q"}}]),
        ),
        ("connections", json!([])),
        (
            "edge_devices",
            json!([{"uuid": NE, "name": "lab-fw", "status": "PROVISIONED",
                    "interfaces": [{"id": 1, "name": "eth0", "type": "DATA",
                                    "status": "ASSIGNED", "operationStatus": "UP",
                                    "macAddress": NE_MAC}]}]),
        ),
        ("edge_links", json!([])),
        (
            "edge_connections",
            json!([{"uuid": "c-ne", "type": "EVPL_VC", "state": "ACTIVE",
                    "operation": {"operationalStatus": "UP", "equinixStatus": "PROVISIONED", "providerStatus": "PROVISIONED"},
                    "aSide": {"accessPoint": {"type": "COLO", "port": {"uuid": "p1"},
                              "linkProtocol": {"type": "DOT1Q", "vlanTag": 100}}},
                    "zSide": {"accessPoint": {"type": "VD", "interface": {"id": 1},
                              "virtualDevice": {"uuid": NE}}}}]),
        ),
        (
            "bindings",
            json!([{"fabric_port": "p1", "device": "sw-a", "port": "Ethernet1/49"}]),
        ),
    ]
    .into_iter()
    .map(|(k, v)| {
        (
            k.to_string(),
            (
                serde_json::to_vec_pretty(&v).unwrap(),
                format!("{ACCT}/{k}@b1"),
            ),
        )
    })
    .collect()
}

#[test]
fn conflicting_interface_identifiers_stop_the_joined_frame_at_the_circuit() {
    let mut account = edge_account();
    let (devices, _) = account.get_mut("edge_devices").unwrap();
    let mut items: serde_json::Value = serde_json::from_slice(devices).unwrap();
    items[0]["interfaces"][0]["uuid"] = json!("u1");
    items[0]["interfaces"]
        .as_array_mut()
        .unwrap()
        .push(json!({"uuid":"u2","id":2,"name":"eth1","status":"ASSIGNED","operationStatus":"UP"}));
    *devices = serde_json::to_vec(&items).unwrap();
    let (circuits, _) = account.get_mut("edge_connections").unwrap();
    let mut items: serde_json::Value = serde_json::from_slice(circuits).unwrap();
    items[0]["zSide"]["accessPoint"]["interface"] = json!({"uuid":"u1","id":2});
    *circuits = serde_json::to_vec(&items).unwrap();
    let mut col = collected("sw-a", 100, ("192.0.2.10", H1), ("192.0.2.30", NE_MAC));
    col.routes.push(RouteRow {
        vrf: "default".into(),
        prefix: "198.51.100.0/24".into(),
        protocol: "static".into(),
        selected: true,
        next_hop: Some("192.0.2.30".into()),
        interface: Some("Vlan100".into()),
        kind: None,
        active: None,
        span: row_span("sw-a", "routes", "b1", 1),
        distance: None,
        metric: None,
    });
    let inputs = vec![
        Input::Nxos {
            name: "sw-a".into(),
            config: switch("sw-a", 100, "192.0.2.1").into_bytes(),
            file: "sw-a/config".into(),
            collected: col,
            sections: sections("sw-a", 100),
        },
        Input::Equinix {
            name: ACCT.into(),
            sections: account,
        },
    ];
    let t = assemble(inputs).builder.build().unwrap();
    let a = run(&t, "192.0.2.10", "198.51.100.5");
    let b = a.branches().next().unwrap();
    let last = b.steps.last().unwrap();
    assert!(
        matches!(a.verdict(), Some(Verdict::Unknown(_))),
        "{:?}",
        steps(&a)
    );
    assert!(
        last.reason
            .detail
            .contains("interface UUID and ID disagree"),
        "{:?}",
        steps(&a)
    );
    for section in ["edge_devices", "edge_connections"] {
        assert!(last.provenance.iter().any(|s| s.file.contains(section)));
    }
}

#[test]
fn a_path_through_a_network_edge_device_with_no_binding_crosses_the_circuit_and_is_unknown() {
    // The route of sw-a to 198.51.100.0/24 has the Network Edge device as
    // its next hop.
    let mut col = collected("sw-a", 100, ("192.0.2.10", H1), ("192.0.2.30", NE_MAC));
    col.routes.push(RouteRow {
        vrf: "default".into(),
        prefix: "198.51.100.0/24".into(),
        protocol: "static".into(),
        selected: true,
        next_hop: Some("192.0.2.30".into()),
        interface: Some("Vlan100".into()),
        kind: None,
        active: None,
        span: row_span("sw-a", "routes", "b1", 1),
        distance: None,
        metric: None,
    });
    let e = assemble(vec![
        Input::Nxos {
            name: "sw-a".into(),
            config: switch("sw-a", 100, "192.0.2.1").into_bytes(),
            file: "sw-a/config".into(),
            collected: col,
            sections: sections("sw-a", 100),
        },
        Input::Equinix {
            name: ACCT.into(),
            sections: edge_account(),
        },
    ]);
    let t = e.builder.build().expect("the twin builds");
    let twin = format!("{ACCT}-ne-{NE}");
    assert!(
        t.devices().iter().any(|d| d.to_string() == twin),
        "{:?}",
        t.devices()
    );
    let a = run(&t, "192.0.2.10", "198.51.100.5");
    let s = steps(&a);
    assert_eq!(
        a.branches().map(|b| b.verdict.kind()).collect::<Vec<_>>(),
        [VerdictKind::Unknown],
        "{s:#?}"
    );
    // The circuit end on the Network Edge device has no link protocol.
    assert!(
        s.iter()
            .any(|x| x.contains("the end on the Network Edge device lab-fw has no link protocol")),
        "{s:#?}"
    );
}

#[test]
fn a_path_through_a_bound_network_edge_device_reaches_the_port_with_its_mac() {
    let mut col = collected("sw-a", 100, ("192.0.2.10", H1), ("192.0.2.30", NE_MAC));
    col.routes.push(RouteRow {
        vrf: "default".into(),
        prefix: "198.51.100.0/24".into(),
        protocol: "static".into(),
        selected: true,
        next_hop: Some("192.0.2.30".into()),
        interface: Some("Vlan100".into()),
        kind: None,
        active: None,
        span: row_span("sw-a", "routes", "b1", 1),
        distance: None,
        metric: None,
    });
    let mut account = edge_account();
    account.insert(
        "bindings".into(),
        (
            serde_json::to_vec_pretty(&json!([
                {"fabric_port": "p1", "device": "sw-a", "port": "Ethernet1/49"},
                {"edge_device": "LAB-FW", "device": "r1"},
            ]))
            .unwrap(),
            format!("{ACCT}/bindings@b1"),
        ),
    );
    let router = Collected {
        links: vec![LinkRow {
            interface: "eth1".into(),
            mac: Some(NE_MAC.into()),
            admin_up: None,
            oper_state: None,
            parent: None,
            vlan: None,
            span: row_span("r1", "links", "b4", 0),
        }],
        ..Collected::default()
    };
    let e = assemble(vec![
        Input::Nxos {
            name: "sw-a".into(),
            config: switch("sw-a", 100, "192.0.2.1").into_bytes(),
            file: "sw-a/config".into(),
            collected: col,
            sections: sections("sw-a", 100),
        },
        Input::Vyos {
            name: "r1".into(),
            config: include_bytes!("../fixtures/vyos/r1-config.json").to_vec(),
            file: "r1/config".into(),
            collected: router,
        },
        Input::Equinix {
            name: ACCT.into(),
            sections: account,
        },
    ]);
    let notes = e.notes.get(ACCT).cloned().unwrap_or_default();
    assert!(!notes.iter().any(|n| n.contains("MAC")), "{notes:#?}");
    let router = ("r1".to_string(), "eth1".to_string());
    let edge = (ACCT.to_string(), format!("ne-{NE}/1"));
    assert_eq!(
        e.links.get(&router).map(|p| p.iter().collect::<Vec<_>>()),
        Some(vec![&edge]),
        "{:?}",
        e.links
    );
    assert_eq!(
        e.links.get(&edge).map(|p| p.iter().collect::<Vec<_>>()),
        Some(vec![&router])
    );
    let t = e.builder.build().expect("the twin builds");
    assert!(
        !t.devices()
            .iter()
            .any(|d| d.to_string() == format!("{ACCT}-ne-{NE}")),
        "{:?}",
        t.devices()
    );
    let a = run(&t, "192.0.2.10", "198.51.100.5");
    let s = steps(&a);
    assert_eq!(
        a.branches().map(|b| b.verdict.kind()).collect::<Vec<_>>(),
        [VerdictKind::Unknown],
        "{s:?}"
    );
    assert!(s.last().unwrap().contains("has no link protocol"));
    // The circuit end on the Network Edge device has no link protocol.
    assert!(
        s.iter()
            .any(|x| x.contains("the end on the Network Edge device lab-fw has no link protocol")),
        "{s:#?}"
    );
}

// A host resolves its destination from the inferred transit. A frame already
// on the wire enters the same switch port with both MAC addresses known.
fn with_frame_ingress(mut estate: Estate) -> Twin {
    let profile = rsim_ingest::nxos::profile();
    for peer in ["sw-a", "sw-b"] {
        estate.builder.add(rsim_functions::Ingress {
            meta: rsim_functions::Meta::new(format!("{peer}/frame/Ethernet1/5"), peer, &profile)
                .with_span(row_span(peer, "mac_table", "b3", 0)),
            interface: "frame/Ethernet1/5".into(),
            next: format!("{peer}/port/Ethernet1/5/in").into(),
        });
    }
    estate.builder.build().unwrap()
}

fn from_peer(t: &Twin, peer: &str, src: IpAddr, dst: IpAddr, from: &str, to: &str) -> Answer {
    let mut h = Header::request(src, dst, PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .untagged();
    h.src_mac = rsim_core::FieldValue::Known(from.parse().unwrap());
    h.dst_mac = rsim_core::FieldValue::Known(to.parse().unwrap());
    let query = Query::path(t, &h)
        .with_ingress(peer, "frame/Ethernet1/5")
        .without_reply();
    Executor::new(t).run(&query).unwrap()
}

#[test]
fn both_bound_peers_stop_at_the_operationally_down_circuit() {
    let mut account = edge_account();
    let (bytes, _) = account.get_mut("edge_connections").unwrap();
    let mut rows: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    rows[0]["operation"]["operationalStatus"] = json!("DOWN");
    *bytes = serde_json::to_vec_pretty(&rows).unwrap();
    account.get_mut("bindings").unwrap().0 = serde_json::to_vec_pretty(&json!([
        {"fabric_port": "p1", "device": "sw-a", "port": "Ethernet1/49"},
        {"edge_device": NE, "device": "sw-b"},
    ]))
    .unwrap();

    // The Fabric peer tags VLAN 100. The virtual device sends untagged frames.
    let mut peers = inputs();
    let Input::Nxos {
        config, collected, ..
    } = &mut peers[1]
    else {
        panic!("missing virtual device")
    };
    *config = switch("sw-b", 200, "192.0.2.2")
        .replace(
            "switchport mode trunk\n  switchport trunk allowed vlan 200",
            "switchport access vlan 200",
        )
        .into_bytes();
    collected.links.push(LinkRow {
        interface: "Ethernet1/49".into(),
        mac: Some(NE_MAC.into()),
        admin_up: None,
        oper_state: None,
        parent: None,
        vlan: None,
        span: row_span("sw-b", "links", "b4", 1),
    });
    peers[2] = Input::Equinix {
        name: ACCT.into(),
        sections: account,
    };
    let t = with_frame_ingress(assemble(peers));
    let a = ip("192.0.2.10");
    let b = ip("192.0.2.20");
    for (peer, src, dst, from, to, suffix) in [
        (
            "sw-a",
            a,
            b,
            H1,
            H2,
            vec![
                format!("{ACCT}/port/p1/in"),
                format!("{ACCT}/port/p1/circuit"),
                format!("{ACCT}/circuit/c-ne/down"),
            ],
        ),
        ("sw-b", b, a, H2, H1, vec![format!("{ACCT}/ne-{NE}/1/in")]),
    ] {
        let answer = from_peer(&t, peer, src, dst, from, to);
        let trace = steps(&answer);
        assert!(
            matches!(answer.verdict(), Some(Verdict::Drop(_))),
            "{trace:?}"
        );
        let branches: Vec<_> = answer.branches().collect();
        assert_eq!(branches.len(), 1, "{trace:?}");
        let path = &branches[0].steps;
        let mut expected = vec![format!("{peer}/port/Ethernet1/49/out")];
        expected.extend(suffix);
        let functions: Vec<_> = path.iter().map(|s| s.function.to_string()).collect();
        assert!(functions.ends_with(&expected), "{trace:?}");
        let cause = &path.last().unwrap().reason.detail;
        assert!(
            cause.contains("operational status DOWN of the circuit"),
            "{trace:?}"
        );
    }
}

#[test]
fn conflicting_port_states_are_unresolved_from_either_end() {
    let build = |status: &str, reverse: bool, shutdown: bool| {
        let mut data = inputs();
        let Some(Input::Equinix { sections, .. }) = data.last_mut() else {
            panic!("missing account")
        };
        let (bytes, _) = sections.get_mut("ports").unwrap();
        let mut rows: Vec<serde_json::Value> = serde_json::from_slice(bytes).unwrap();
        let mut other = rows[0].clone();
        other["operation"]["operationalStatus"] = json!(status);
        rows.push(other);
        if reverse {
            rows.reverse();
        }
        *bytes = serde_json::to_vec_pretty(&rows).unwrap();
        let e = if shutdown {
            let layers = [Layer::parse(&format!("link-down {ACCT}:port/p1")).unwrap()];
            assemble_scenario(data, &BTreeMap::new(), &BTreeMap::new(), &layers).unwrap()
        } else {
            assemble(data)
        };
        with_frame_ingress(e)
    };
    let a = "192.0.2.10";
    let b = "192.0.2.20";
    for reverse in [false, true] {
        let t = build("DOWN", reverse, false);
        for (peer, src, dst, from, to) in [("sw-a", a, b, H1, H2), ("sw-b", b, a, H2, H1)] {
            let answer = from_peer(&t, peer, ip(src), ip(dst), from, to);
            assert!(matches!(answer.verdict(), Some(Verdict::Unknown(_))));
            let trace = steps(&answer);
            assert!(
                trace
                    .iter()
                    .any(|s| s.starts_with(&format!("{peer}/port/Ethernet1/49/out "))),
                "{trace:?}"
            );
            assert!(
                trace
                    .iter()
                    .any(|s| s.contains("items of the Fabric port p1 differ")),
                "{trace:?}"
            );
        }
    }
    let repeated = build("UP", false, false);
    for (src, dst) in [(a, b), (b, a)] {
        assert!(matches!(
            run(&repeated, src, dst).verdict(),
            Some(Verdict::Deliver(_))
        ));
    }
    let shutdown = build("DOWN", true, true);
    let gate = rsim_core::FunctionId::new(format!("{ACCT}/port/p1/in"));
    let frame = rsim_core::PacketSet::single(
        &shutdown.arena(None),
        &Header::request(ip(a), ip(b), PROTO_TCP).untagged(),
    )
    .push_vlan(100, 0x8100)
    .done;
    let out = shutdown.function(&gate).unwrap().apply(
        &frame,
        &rsim_core::Context::default(),
        &rsim_core::FlowState::default(),
    );
    rsim_engine::check_partition(&frame, &out).unwrap();
    assert_eq!(out.len(), 1);
    assert!(matches!(out[0].outcome, rsim_core::Outcome::Drop));
    assert!(out[0].reason.detail.contains("port port/p1 is down"));
}

#[test]
fn a_link_down_and_device_down_on_equinix_fabric_drop_circuit_traffic() {
    let build = |text: &str| {
        let layers = [Layer::parse(text).expect("a valid layer")];
        with_frame_ingress(
            assemble_scenario(inputs(), &BTreeMap::new(), &BTreeMap::new(), &layers)
                .expect("the scenario builds"),
        )
    };
    for text in [
        "link-down sw-a:Ethernet1/49".to_string(),
        format!("link-down {ACCT}:port/p1"),
        format!("device-down {ACCT}"),
    ] {
        let t = build(&text);
        for (peer, src, dst, from, to) in [
            ("sw-a", "192.0.2.10", "192.0.2.20", H1, H2),
            ("sw-b", "192.0.2.20", "192.0.2.10", H2, H1),
        ] {
            let a = from_peer(&t, peer, ip(src), ip(dst), from, to);
            let trace = steps(&a);
            assert_eq!(
                a.branches().map(|b| b.verdict.kind()).collect::<Vec<_>>(),
                [VerdictKind::Drop],
                "{text} {peer} {trace:?}"
            );
            let branch = a.branches().next().unwrap();
            let last = branch.steps.last().unwrap();
            let terminal = if peer == "sw-a" {
                "sw-a/handoff/Vlan100".into()
            } else if text.starts_with("device-down") {
                "sw-b/handoff/Vlan200".into()
            } else {
                format!("{ACCT}/port/p1/down")
            };
            assert_eq!(last.function.as_str(), terminal, "{text} {peer} {trace:?}");
            if peer == "sw-a" || text.starts_with("device-down") {
                assert!(
                    last.reason
                        .detail
                        .contains("destination MAC not a MAC of the router")
                );
                let port = if peer == "sw-a" { "p1" } else { "p2" };
                crate::assert_down_gate(&t, &format!("{ACCT}/port/{port}/in"), &text);
            } else {
                assert!(
                    last.provenance
                        .iter()
                        .any(|p| p.file.as_ref() == format!("layer 1: {text}")),
                    "{text} {trace:?} {:?}",
                    last.provenance
                );
            }
        }
    }
}

use rsim_test_support::spans;

#[test]
fn contradictory_inline_interface_states_do_not_prove_a_circuit_outage() {
    for states in [
        vec!["UP"],
        vec!["DOWN"],
        vec!["UP", "UP"],
        vec!["UP", "DOWN"],
        vec!["DOWN", "UP"],
    ] {
        let mut account = edge_account();
        let bytes = &mut account.get_mut("edge_devices").unwrap().0;
        let mut data: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        let row = data[0]["interfaces"][0].clone();
        data[0]["interfaces"] = serde_json::Value::Array(
            states
                .iter()
                .map(|s| {
                    let mut r = row.clone();
                    r["operationStatus"] = json!(s);
                    r
                })
                .collect(),
        );
        *bytes = serde_json::to_vec_pretty(&data).unwrap();
        let mut col = collected("sw-a", 100, ("192.0.2.10", H1), ("192.0.2.30", NE_MAC));
        col.routes.push(RouteRow {
            vrf: "default".into(),
            prefix: "198.51.100.0/24".into(),
            protocol: "static".into(),
            selected: true,
            next_hop: Some("192.0.2.30".into()),
            interface: Some("Vlan100".into()),
            kind: None,
            active: None,
            span: row_span("sw-a", "routes", "b1", 1),
            distance: None,
            metric: None,
        });
        let e = assemble(vec![
            Input::Nxos {
                name: "sw-a".into(),
                config: switch("sw-a", 100, "192.0.2.1").into_bytes(),
                file: "sw-a/config".into(),
                collected: col,
                sections: sections("sw-a", 100),
            },
            Input::Equinix {
                name: ACCT.into(),
                sections: account,
            },
        ]);
        let t = e.builder.build().expect("the twin builds");

        let a = run(&t, "192.0.2.10", "198.51.100.5");
        let expected = if states == ["DOWN"] {
            VerdictKind::Drop
        } else {
            VerdictKind::Unknown
        };
        assert_eq!(a.branches().count(), 1, "{states:?} {:?}", steps(&a));
        let b = a.branches().next().unwrap();
        assert_eq!(b.verdict.kind(), expected, "{states:?} {:?}", steps(&a));
        if states.first() != states.last() {
            let step = b.steps.last().unwrap();
            assert!(step.reason.detail.contains("conflict"), "{:?}", step.reason);
            assert!(
                step.provenance
                    .iter()
                    .filter(|s| s.file.contains("edge_devices"))
                    .map(|s| (s.first_line, s.last_line))
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    == 2,
                "{:?}",
                step.provenance
            );
        }
    }
}
