//! The cable guard of the link join: a fabric of a vPC pair of NX-OS
//! leaves, 2 NX-OS spines, an NX-OS access switch and a VyOS router with the
//! cables of an Infrahub branch, on synthetic configs and sections.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rsim_core::{FunctionId, Header, PROTO_TCP, SourceSpan, VerdictKind};
use rsim_engine::{Executor, Query, Twin};
use rsim_ingest::collected::{Collected, LinkRow, MacRow, NeighbourRow, RouteRow, row_span};
use rsim_ingest::estate::{Estate, Input, assemble};
use rsim_ingest::links::{CableLink, CableStatus, Neighbour, Summary, join};
use serde_json::{Value, json};

/// A leaf of the vPC pair: the peer link `port-channel1`, the vPC 20 to
/// acc1, the access port `Ethernet1/5`, the trunk `Ethernet1/49` to spine1
/// and the trunk `Ethernet1/50` to spine2 with the admin line `uplink2`.
fn leaf(name: &str, svi: &str, uplink2: &str) -> String {
    format!(
        "hostname {name}
vlan 1,10,20,30
vpc domain 10
  peer-keepalive destination 192.0.2.250
  peer-gateway
interface Vlan10
  no shutdown
  ip address {svi}/26
  hsrp 10
    ip 192.0.2.1
interface port-channel1
  switchport
  switchport mode trunk
  switchport trunk allowed vlan 10
  vpc peer-link
  no shutdown
interface Ethernet1/53
  switchport
  switchport mode trunk
  switchport trunk allowed vlan 10
  channel-group 1 mode active
  no shutdown
interface port-channel20
  switchport
  switchport mode trunk
  switchport trunk allowed vlan 10
  vpc 20
  no shutdown
interface Ethernet1/20
  switchport
  switchport mode trunk
  switchport trunk allowed vlan 10
  channel-group 20 mode active
  no shutdown
interface Ethernet1/5
  switchport
  switchport access vlan 10
  no shutdown
interface Ethernet1/49
  switchport
  switchport mode trunk
  switchport trunk allowed vlan 20
  no shutdown
interface Ethernet1/50
  switchport
  switchport mode trunk
  switchport trunk allowed vlan 30
  {uplink2}
"
    )
}

const ACC1: &str = "hostname acc1
vlan 1,10
interface port-channel30
  switchport
  switchport mode trunk
  switchport trunk allowed vlan 10
  no shutdown
interface Ethernet1/1
  switchport
  switchport mode trunk
  switchport trunk allowed vlan 10
  channel-group 30 mode active
  no shutdown
interface Ethernet1/2
  switchport
  switchport mode trunk
  switchport trunk allowed vlan 10
  channel-group 30 mode active
  no shutdown
interface Ethernet1/3
  switchport
  switchport access vlan 10
  no shutdown
";

/// A spine: the trunk `Ethernet1/1` to leaf1, the trunk `Ethernet1/2` to
/// leaf2 and the access port `Ethernet1/3`, all in the VLAN `vlan`.
fn spine(name: &str, vlan: u16) -> String {
    format!(
        "hostname {name}
vlan 1,{vlan}
interface Ethernet1/1
  switchport
  switchport mode trunk
  switchport trunk allowed vlan {vlan}
  no shutdown
interface Ethernet1/2
  switchport
  switchport mode trunk
  switchport trunk allowed vlan {vlan}
  no shutdown
interface Ethernet1/3
  switchport
  switchport access vlan {vlan}
  no shutdown
"
    )
}

const HOST: &str = "00:00:5e:00:53:c4";
const ORPHAN: &str = "00:00:5e:00:53:c5";
const VMAC: &str = "0000.0c9f.f00a";

fn arp(dev: &str, ip: &str, mac: &str, i: u64) -> NeighbourRow {
    NeighbourRow {
        interface: "Vlan10".into(),
        ip: ip.into(),
        mac: Some(mac.into()),
        state: None,
        span: row_span(dev, "neighbours", "b2", i),
    }
}

fn mac_row(dev: &str, mac: &str, port: &str, i: u64) -> MacRow {
    MacRow {
        vlan: 10,
        mac: mac.into(),
        port: Some(port.into()),
        kind: Some("dynamic".into()),
        span: row_span(dev, "mac_table", "b3", i),
    }
}

fn link(dev: &str, iface: &str, mac: &str) -> LinkRow {
    LinkRow {
        interface: iface.into(),
        mac: Some(mac.into()),
        admin_up: None,
        oper_state: None,
        parent: None,
        vlan: None,
        span: row_span(dev, "links", "b4", 0),
    }
}

fn route(dev: &str) -> RouteRow {
    RouteRow {
        vrf: "default".into(),
        prefix: "192.0.2.0/26".into(),
        protocol: "direct".into(),
        selected: true,
        next_hop: None,
        interface: Some("Vlan10".into()),
        kind: None,
        span: row_span(dev, "routes", "b1", 0),
        active: None,
        distance: None,
        metric: None,
    }
}

/// The JSON sections of an NX-OS switch: the LLDP rows, each with the
/// local port, the name and the port of the neighbour, the interface rows
/// with the state up or down, the version, and the sections `extra`.
fn sections(
    host: &str,
    lldp: &[(&str, &str, &str)],
    up: &[&str],
    down: &[&str],
    extra: &[(&str, String)],
) -> BTreeMap<String, (Vec<u8>, String)> {
    let rows: Vec<Value> = lldp
        .iter()
        .map(|(l, n, p)| json!({"l_port_id": l, "sys_name": n, "port_id": p}))
        .collect();
    let ifs: Vec<Value> = up
        .iter()
        .map(|i| (i, "up"))
        .chain(down.iter().map(|i| (i, "down")))
        .map(|(i, st)| {
            if i.starts_with("Vlan") {
                json!({"interface": i, "svi_admin_state": "up", "svi_line_proto": st})
            } else {
                json!({"interface": i, "admin_state": "up", "state": st})
            }
        })
        .collect();
    let mut m = BTreeMap::from([
        (
            "lldp".to_string(),
            json!({"TABLE_nbor_detail": {"ROW_nbor_detail": rows}}).to_string(),
        ),
        (
            "interfaces".to_string(),
            json!({"TABLE_interface": {"ROW_interface": ifs}}).to_string(),
        ),
        (
            "version".to_string(),
            json!({"host_name": host}).to_string(),
        ),
    ]);
    for (k, v) in extra {
        m.insert((*k).to_string(), v.clone());
    }
    m.into_iter()
        .map(|(k, v)| (k.clone(), (v.into_bytes(), format!("{host}/{k}"))))
        .collect()
}

/// The sections `vpc` and `hsrp` of a leaf with the HSRP state `state`.
fn leaf_sections(state: &str) -> Vec<(&'static str, String)> {
    let vpc = json!({"vpc-domain-id": "10", "vpc-peer-status": "peer-ok",
        "TABLE_peerlink": {"ROW_peerlink": [{"peerlink-ifindex": "Po1"}]}});
    let hsrp = json!({"TABLE_grp_detail": {"ROW_grp_detail": [{"sh_if_index": "Vlan10",
        "sh_group_num": 10, "sh_group_state": state, "sh_vip": "192.0.2.1",
        "sh_vmac": VMAC}]}});
    vec![("vpc", vpc.to_string()), ("hsrp", hsrp.to_string())]
}

const BRANCH: &str = "infrahub-lab";

/// A cable: its id and its 2 interfaces, each a device and an interface.
type Cable = (
    &'static str,
    (&'static str, &'static str),
    (&'static str, &'static str),
);

/// The cable of each link of the fabric.
const CABLES: &[Cable] = &[
    (
        "c-peer",
        ("leaf1", "Ethernet1/53"),
        ("leaf2", "Ethernet1/53"),
    ),
    (
        "c-acc-1",
        ("acc1", "Ethernet1/1"),
        ("leaf1", "Ethernet1/20"),
    ),
    (
        "c-acc-2",
        ("acc1", "Ethernet1/2"),
        ("leaf2", "Ethernet1/20"),
    ),
    (
        "c-l1-s1",
        ("leaf1", "Ethernet1/49"),
        ("spine1", "Ethernet1/1"),
    ),
    (
        "c-l2-s1",
        ("leaf2", "Ethernet1/49"),
        ("spine1", "Ethernet1/2"),
    ),
    (
        "c-l1-s2",
        ("leaf1", "Ethernet1/50"),
        ("spine2", "Ethernet1/1"),
    ),
    (
        "c-l2-s2",
        ("leaf2", "Ethernet1/50"),
        ("spine2", "Ethernet1/2"),
    ),
    ("c-r1", ("spine1", "Ethernet1/3"), ("r1", "eth1")),
];

/// The Infrahub branch with the 6 devices of the fabric and `cables`.
fn branch(cables: &[Cable], edit: fn(&mut Vec<Value>, &mut Vec<Value>)) -> Input {
    let devices: Vec<Value> = ["leaf1", "leaf2", "acc1", "spine1", "spine2", "r1"]
        .iter()
        .map(|d| {
            json!({"id": format!("d-{d}"), "source_kind": "DcimPhysicalDevice",
                "is_provider_port": false, "name": d, "status": "active"})
        })
        .collect();
    let end = |(d, i): (&str, &str)| {
        json!({"role": "interface", "source_kind": "DcimPhysicalInterface",
            "id": format!("d-{d}:{i}"), "device_id": format!("d-{d}"), "interface_name": i})
    };
    let mut cables: Vec<Value> = cables
        .iter()
        .map(|(id, a, b)| {
            json!({"id": id, "source_kind": "DcimCable", "name": id, "cable_type": "smf",
                "length_cm": 300, "endpoints": [end(*a), end(*b)]})
        })
        .collect();
    let mut panels = Vec::new();
    edit(&mut cables, &mut panels);
    let sections = [
        ("meta", json!({"schema_warnings": []})),
        ("locations", json!([])),
        ("devices", Value::Array(devices)),
        ("patch_panels", Value::Array(panels)),
        ("cables", Value::Array(cables)),
    ]
    .into_iter()
    .map(|(n, v)| {
        (
            n.to_string(),
            (v.to_string().into_bytes(), format!("{BRANCH}/{n}")),
        )
    })
    .collect();
    Input::Infrahub {
        name: BRANCH.into(),
        sections,
        facts: BTreeMap::new(),
    }
}

/// The options of the fabric.
struct Opts {
    /// True for the LLDP rows of each link between 2 switches.
    lldp: bool,
    /// The cables of the branch.
    cables: Vec<Cable>,
    edit: fn(&mut Vec<Value>, &mut Vec<Value>),
    /// The interface rows of leaf1 with the state down.
    leaf1_down: Vec<&'static str>,
    /// True for the line `shutdown` of `Ethernet1/50` of leaf2.
    leaf2_shutdown: bool,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            lldp: false,
            cables: CABLES.to_vec(),
            edit: |_, _| {},
            leaf1_down: Vec::new(),
            leaf2_shutdown: false,
        }
    }
}

const LEAF_PORTS: &[&str] = &[
    "Vlan10",
    "port-channel1",
    "Ethernet1/53",
    "port-channel20",
    "Ethernet1/20",
    "Ethernet1/5",
    "Ethernet1/49",
    "Ethernet1/50",
];

/// The fabric. The host 192.0.2.40 is on `Ethernet1/3` of acc1, and the
/// host 192.0.2.41 is on `Ethernet1/5` of leaf1.
fn fabric(o: &Opts) -> Estate {
    let leaf1 = Collected {
        routes: vec![route("leaf1")],
        links: vec![link("leaf1", "Vlan10", "00:00:5e:00:53:1a")],
        neighbours: vec![
            arp("leaf1", "192.0.2.40", HOST, 0),
            arp("leaf1", "192.0.2.41", ORPHAN, 1),
        ],
        macs: vec![
            mac_row("leaf1", HOST, "Po20", 0),
            mac_row("leaf1", ORPHAN, "Eth1/5", 1),
        ],
        ..Collected::default()
    };
    let leaf2 = Collected {
        routes: vec![route("leaf2")],
        links: vec![link("leaf2", "Vlan10", "00:00:5e:00:53:1b")],
        neighbours: vec![
            arp("leaf2", "192.0.2.40", HOST, 0),
            arp("leaf2", "192.0.2.2", "00:00:5e:00:53:1a", 1),
        ],
        macs: vec![
            mac_row("leaf2", HOST, "Po20", 0),
            mac_row("leaf2", ORPHAN, "Po1", 1),
        ],
        ..Collected::default()
    };
    let acc1 = Collected {
        macs: vec![
            mac_row("acc1", HOST, "Eth1/3", 0),
            mac_row("acc1", ORPHAN, "Po30", 1),
            mac_row("acc1", "00:00:0c:9f:f0:0a", "Po30", 2),
            mac_row("acc1", "00:00:5e:00:53:1a", "Po30", 3),
            mac_row("acc1", "00:00:5e:00:53:1b", "Po30", 4),
        ],
        ..Collected::default()
    };
    let r1 = Collected {
        links: vec![link("r1", "eth1", "00:00:5e:00:53:77")],
        ..Collected::default()
    };
    let rows = |list: &[(&'static str, &'static str, &'static str)]| {
        if o.lldp { list.to_vec() } else { Vec::new() }
    };
    let leaf1_lldp = rows(&[
        ("Eth1/53", "leaf2", "Ethernet1/53"),
        ("Eth1/20", "acc1", "Ethernet1/1"),
        ("Eth1/49", "spine1", "Ethernet1/1"),
        ("Eth1/50", "spine2", "Ethernet1/1"),
    ]);
    let leaf2_lldp = rows(&[
        ("Eth1/53", "leaf1", "Ethernet1/53"),
        ("Eth1/20", "acc1", "Ethernet1/2"),
        ("Eth1/49", "spine1", "Ethernet1/2"),
        ("Eth1/50", "spine2", "Ethernet1/2"),
    ]);
    let acc1_lldp = rows(&[
        ("Eth1/1", "leaf1", "Ethernet1/20"),
        ("Eth1/2", "leaf2", "Ethernet1/20"),
    ]);
    let spine1_lldp = rows(&[
        ("Eth1/1", "leaf1", "Ethernet1/49"),
        ("Eth1/2", "leaf2", "Ethernet1/49"),
    ]);
    let spine2_lldp = rows(&[
        ("Eth1/1", "leaf1", "Ethernet1/50"),
        ("Eth1/2", "leaf2", "Ethernet1/50"),
    ]);
    let leaf1_up: Vec<&str> = LEAF_PORTS
        .iter()
        .copied()
        .filter(|p| !o.leaf1_down.contains(p))
        .collect();
    let leaf2_up: Vec<&str> = LEAF_PORTS
        .iter()
        .copied()
        .filter(|p| !o.leaf2_shutdown || *p != "Ethernet1/50")
        .collect();
    let leaf2_uplink2 = if o.leaf2_shutdown {
        "shutdown"
    } else {
        "no shutdown"
    };
    let spine_ports = ["Ethernet1/1", "Ethernet1/2", "Ethernet1/3"];
    let nxos = |name: &str, config: String, collected: Collected, sections| Input::Nxos {
        name: name.into(),
        config: config.into_bytes(),
        file: format!("{name}/config"),
        collected,
        sections,
    };
    assemble(vec![
        nxos(
            "leaf1",
            leaf("leaf1", "192.0.2.2", "no shutdown"),
            leaf1,
            sections(
                "leaf1",
                &leaf1_lldp,
                &leaf1_up,
                &o.leaf1_down,
                &leaf_sections("Active"),
            ),
        ),
        nxos(
            "leaf2",
            leaf("leaf2", "192.0.2.3", leaf2_uplink2),
            leaf2,
            sections(
                "leaf2",
                &leaf2_lldp,
                &leaf2_up,
                &[],
                &leaf_sections("Standby"),
            ),
        ),
        nxos(
            "acc1",
            ACC1.to_string(),
            acc1,
            sections(
                "acc1",
                &acc1_lldp,
                &[
                    "port-channel30",
                    "Ethernet1/1",
                    "Ethernet1/2",
                    "Ethernet1/3",
                ],
                &[],
                &[],
            ),
        ),
        nxos(
            "spine1",
            spine("spine1", 20),
            Collected::default(),
            sections("spine1", &spine1_lldp, &spine_ports, &[], &[]),
        ),
        nxos(
            "spine2",
            spine("spine2", 30),
            Collected::default(),
            sections("spine2", &spine2_lldp, &spine_ports, &[], &[]),
        ),
        Input::Vyos {
            name: "r1".into(),
            config: include_bytes!("../fixtures/vyos/r1-config.json").to_vec(),
            file: "r1/config".into(),
            collected: r1,
        },
        branch(&o.cables, o.edit),
    ])
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// The rows of the cable guard: the device and the port, the status, the
/// far ends of the cables and the far ends of the neighbour records.
fn rows(e: &Estate) -> Vec<(String, CableStatus, Vec<String>, Vec<String>)> {
    let ends = |list: &[(String, String)]| -> Vec<String> {
        list.iter().map(|(d, p)| format!("{d} {p}")).collect()
    };
    e.cable_guard
        .iter()
        .map(|r| {
            (
                format!("{} {}", r.device, r.port),
                r.status,
                ends(&r.cabled),
                ends(&r.observed),
            )
        })
        .collect()
}

/// A row of [`rows`].
fn row(
    port: &str,
    status: CableStatus,
    cabled: &[&str],
    observed: &[&str],
) -> (String, CableStatus, Vec<String>, Vec<String>) {
    let list = |x: &[&str]| x.iter().map(|s| (*s).to_string()).collect();
    (port.to_string(), status, list(cabled), list(observed))
}

/// The far ends of the link of a port, in their order.
fn far(e: &Estate, device: &str, port: &str) -> Vec<String> {
    let mut list: Vec<String> = e
        .links
        .get(&(device.to_string(), port.to_string()))
        .into_iter()
        .flatten()
        .map(|(d, p)| format!("{d} {p}"))
        .collect();
    list.sort();
    list
}

/// The branches of the path from the host 192.0.2.40 to the host
/// 192.0.2.41: the verdict and the steps of each.
fn path_to_the_orphan(t: &Twin) -> Vec<(VerdictKind, Vec<String>)> {
    let h = Header::request(ip("192.0.2.40"), ip("192.0.2.41"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    let a = Executor::new(t)
        .run(&Query::path(t, &h).without_reply())
        .expect("the query runs");
    a.branches()
        .map(|b| {
            (
                b.verdict.kind(),
                b.steps
                    .iter()
                    .map(|s| format!("{} {}", s.function, s.reason.detail))
                    .collect(),
            )
        })
        .collect()
}

/// The path from acc1 has 1 branch through each leaf, and the branch
/// through leaf2 crosses the peer link.
fn assert_forwards_across_the_pair(e: Estate) {
    let t = e.builder.build().expect("the twin builds");
    let branches = path_to_the_orphan(&t);
    assert_eq!(branches.len(), 2, "{branches:#?}");
    let has = |steps: &[String], text: &str| steps.iter().any(|s| s.contains(text));
    for (verdict, steps) in &branches {
        assert_eq!(*verdict, VerdictKind::Deliver, "{steps:#?}");
        assert!(
            has(
                steps,
                "deliver to leaf1/vlan10/00:00:5e:00:53:c5 on port Ethernet1/5"
            ),
            "{steps:#?}"
        );
    }
    let mut paths: Vec<_> = branches
        .iter()
        .map(|(_, steps)| {
            (
                has(steps, "leaf1/port/port-channel20/in"),
                has(steps, "leaf2/port/port-channel20/in"),
                has(steps, "leaf2/port/port-channel1/out"),
            )
        })
        .collect();
    paths.sort_unstable();
    assert_eq!(
        paths,
        [(false, true, true), (true, false, false)],
        "{branches:#?}"
    );
}

#[test]
fn a_malformed_access_cable_leaves_only_the_other_uplink() {
    let e = fabric(&Opts {
        edit: |cables, _| {
            let link = cables.iter_mut().find(|c| c["id"] == "c-acc-2").unwrap();
            link["endpoints"]
                .as_array_mut()
                .unwrap()
                .push(json!({"role": "interface"}));
        },
        ..Opts::default()
    });
    assert!(e.notes[BRANCH].iter().any(|n| n.contains("c-acc-2 is 3")));
    assert_only_leaf1_forwards(e);
}

fn assert_only_leaf1_forwards(e: Estate) {
    assert_eq!(far(&e, "acc1", "port-channel30"), ["leaf1 port-channel20"]);
    assert!(far(&e, "leaf2", "port-channel20").is_empty());
    let t = e.builder.build().expect("the twin builds");
    let paths = path_to_the_orphan(&t);
    assert_eq!(paths.len(), 1, "{paths:#?}");
    let (verdict, steps) = &paths[0];
    assert_eq!(*verdict, VerdictKind::Deliver, "{steps:#?}");
    assert!(steps.iter().any(|s| s.contains("deliver to leaf1/")));
    assert!(!steps.iter().any(|s| s.starts_with("leaf2/")));
}

#[test]
fn an_access_uplink_requires_a_continuous_panel_path() {
    fn via_panel(cables: &mut Vec<Value>, panels: &mut Vec<Value>) {
        let link = cables.iter_mut().find(|c| c["id"] == "c-acc-2").unwrap();
        let far = link["endpoints"][1].take();
        link["endpoints"][1] = json!({"role": "panel_front", "id": "front"});
        cables.push(json!({"id": "to-leaf2", "endpoints": [
            {"role": "panel_rear", "id": "rear"}, far
        ]}));
        panels.push(json!({"id": "a",
            "front_ports": [{"id": "front", "rear_port_id": "rear"}],
            "rear_ports": [{"id": "rear"}]
        }));
    }
    assert_forwards_across_the_pair(fabric(&Opts {
        edit: via_panel,
        ..Opts::default()
    }));
    assert_forwards_across_the_pair(fabric(&Opts {
        edit: |cables, panels| {
            via_panel(cables, panels);
            panels[0]["front_ports"][0]["rear_port_id"] = json!("a-rear");
            let rear = panels[0]["rear_ports"].take();
            panels[0]["rear_ports"] = json!([{"id": "a-rear"}]);
            panels.push(json!({"id": "b", "rear_ports": rear,
                "front_ports": [{"id": "b-front", "rear_port_id": "rear"}]
            }));
            cables.push(json!({"id": "between", "endpoints": [
                {"role": "panel_rear", "id": "a-rear"},
                {"role": "panel_front", "id": "b-front"}
            ]}));
        },
        ..Opts::default()
    }));
    let e = fabric(&Opts {
        edit: |cables, panels| {
            via_panel(cables, panels);
            let rear = panels[0]["rear_ports"].take();
            panels.push(json!({"id": "b", "rear_ports": rear}));
        },
        ..Opts::default()
    });
    assert!(e.notes[BRANCH].iter().any(|n| n.contains("opposite side")));
    assert_only_leaf1_forwards(e);
}

#[test]
fn a_fabric_with_no_neighbour_record_has_its_links_from_the_cables() {
    crate::cases::check!(
        a_fabric_with_no_neighbour_record_has_its_links_from_the_cables_case,
        a_host_below_a_vpc_link_of_the_cables_is_1_endpoint,
    );
}

fn a_fabric_with_no_neighbour_record_has_its_links_from_the_cables_case() {
    let e = fabric(&Opts::default());
    let only = CableStatus::CableOnly;
    assert_eq!(
        rows(&e),
        [
            row(
                "acc1 port-channel30",
                only,
                &["leaf1 port-channel20", "leaf2 port-channel20"],
                &[]
            ),
            row("leaf1 Ethernet1/49", only, &["spine1 Ethernet1/1"], &[]),
            row("leaf1 Ethernet1/50", only, &["spine2 Ethernet1/1"], &[]),
            row("leaf1 port-channel1", only, &["leaf2 port-channel1"], &[]),
            row("leaf2 Ethernet1/49", only, &["spine1 Ethernet1/2"], &[]),
            row("leaf2 Ethernet1/50", only, &["spine2 Ethernet1/2"], &[]),
            row("r1 eth1", only, &["spine1 Ethernet1/3"], &[]),
        ],
        "{:#?}",
        e.notes
    );
    // The peer link, the vPC link, the 4 links to the spines and the link
    // to the router.
    assert_eq!(far(&e, "leaf1", "port-channel1"), ["leaf2 port-channel1"]);
    assert_eq!(
        far(&e, "acc1", "port-channel30"),
        ["leaf1 port-channel20", "leaf2 port-channel20"]
    );
    assert_eq!(far(&e, "leaf1", "port-channel20"), ["acc1 port-channel30"]);
    assert_eq!(far(&e, "leaf2", "port-channel20"), ["acc1 port-channel30"]);
    assert_eq!(far(&e, "spine1", "Ethernet1/1"), ["leaf1 Ethernet1/49"]);
    assert_eq!(far(&e, "spine1", "Ethernet1/2"), ["leaf2 Ethernet1/49"]);
    assert_eq!(far(&e, "spine2", "Ethernet1/1"), ["leaf1 Ethernet1/50"]);
    assert_eq!(far(&e, "spine2", "Ethernet1/2"), ["leaf2 Ethernet1/50"]);
    assert_eq!(far(&e, "spine1", "Ethernet1/3"), ["r1 eth1"]);
    assert_eq!(far(&e, "r1", "eth1"), ["spine1 Ethernet1/3"]);
    // The access port of spine1 to the router is no edge port. The access
    // port of spine2 with no cable is an edge port.
    let bridge = |d: &str, p: &str| e.bridge_ports.contains_key(&(d.to_string(), p.to_string()));
    assert!(bridge("spine1", "Ethernet1/3"));
    assert!(!bridge("spine2", "Ethernet1/3"));
    assert_forwards_across_the_pair(e);
}

fn a_host_below_a_vpc_link_of_the_cables_is_1_endpoint() {
    let t = fabric(&Opts::default())
        .builder
        .build()
        .expect("the twin builds");
    let hosts: Vec<(String, String)> = t
        .attachments()
        .iter()
        .filter(|a| a.address == ip("192.0.2.40"))
        .map(|a| (a.host.clone(), a.interface.to_string()))
        .collect();
    assert_eq!(
        hosts,
        [(
            "acc1/vlan10/00:00:5e:00:53:c4".to_string(),
            "Ethernet1/3".to_string()
        )]
    );
}

#[test]
fn a_cable_that_the_neighbour_records_contradict_gives_differ_rows_and_no_link() {
    let e = fabric(&Opts {
        lldp: true,
        cables: vec![(
            "c-stale",
            ("leaf1", "Ethernet1/49"),
            ("spine2", "Ethernet1/1"),
        )],
        ..Opts::default()
    });
    let differ: Vec<_> = rows(&e)
        .into_iter()
        .filter(|r| r.1 == CableStatus::Differ)
        .collect();
    assert_eq!(
        differ,
        [
            row(
                "leaf1 Ethernet1/49",
                CableStatus::Differ,
                &["spine2 Ethernet1/1"],
                &["spine1 Ethernet1/1"]
            ),
            row(
                "spine2 Ethernet1/1",
                CableStatus::Differ,
                &["leaf1 Ethernet1/49"],
                &["leaf1 Ethernet1/50"]
            ),
        ]
    );
    // Each row has the span of the cable and the spans of the LLDP rows.
    for r in e
        .cable_guard
        .iter()
        .filter(|r| r.status == CableStatus::Differ)
    {
        assert_eq!(r.cables, ["c-stale"]);
        assert!(
            r.cable_spans
                .iter()
                .any(|s| s.file.starts_with("infrahub-lab/cables")),
            "{r:#?}"
        );
        assert!(
            r.observed_spans.iter().any(|s| s.file.contains("/lldp")),
            "{r:#?}"
        );
    }
    assert!(
        e.notes["leaf1"].contains(
            &"Ethernet1/49: the cable names spine2 Ethernet1/1 and the neighbour records name spine1 Ethernet1/1, no link of the cable"
                .to_string()
        ),
        "{:#?}",
        e.notes["leaf1"]
    );
    // The links of the LLDP rows stay.
    assert_eq!(far(&e, "leaf1", "Ethernet1/49"), ["spine1 Ethernet1/1"]);
    assert_eq!(far(&e, "spine2", "Ethernet1/1"), ["leaf1 Ethernet1/50"]);
    assert_forwards_across_the_pair(e);
}

#[test]
fn a_cable_on_a_port_that_is_down_gives_a_cable_down_row_and_no_link() {
    let e = fabric(&Opts {
        leaf1_down: vec!["Ethernet1/49"],
        leaf2_shutdown: true,
        ..Opts::default()
    });
    let down: Vec<_> = rows(&e)
        .into_iter()
        .filter(|r| r.1 == CableStatus::CableDown)
        .collect();
    assert_eq!(
        down,
        [
            row(
                "leaf1 Ethernet1/49",
                CableStatus::CableDown,
                &["spine1 Ethernet1/1"],
                &[]
            ),
            row(
                "leaf2 Ethernet1/50",
                CableStatus::CableDown,
                &["spine2 Ethernet1/2"],
                &[]
            ),
        ],
        "{:#?}",
        e.notes
    );
    // No frame crosses a cable of a port that is down: its 2 ports have no
    // link.
    for (d, p) in [
        ("leaf1", "Ethernet1/49"),
        ("spine1", "Ethernet1/1"),
        ("leaf2", "Ethernet1/50"),
        ("spine2", "Ethernet1/2"),
    ] {
        assert_eq!(far(&e, d, p), [] as [&str; 0], "{d} {p}");
    }
    // The other cable of each spine is a link.
    assert_eq!(far(&e, "spine1", "Ethernet1/2"), ["leaf2 Ethernet1/49"]);
    assert_eq!(far(&e, "spine2", "Ethernet1/1"), ["leaf1 Ethernet1/50"]);
    assert_forwards_across_the_pair(e);
}

#[test]
fn a_link_of_the_neighbour_records_with_no_cable_stays_and_gives_an_only_observed_row() {
    let cables: Vec<Cable> = CABLES
        .iter()
        .copied()
        .filter(|c| c.0 != "c-l1-s1")
        .collect();
    let e = fabric(&Opts {
        lldp: true,
        cables,
        ..Opts::default()
    });
    let pair = ["leaf1 port-channel20", "leaf2 port-channel20"];
    assert_eq!(
        rows(&e),
        [
            row("acc1 port-channel30", CableStatus::Match, &pair, &pair),
            row(
                "leaf1 Ethernet1/49",
                CableStatus::OnlyObserved,
                &[],
                &["spine1 Ethernet1/1"]
            ),
            row(
                "leaf1 Ethernet1/50",
                CableStatus::Match,
                &["spine2 Ethernet1/1"],
                &["spine2 Ethernet1/1"]
            ),
            row(
                "leaf1 port-channel1",
                CableStatus::Match,
                &["leaf2 port-channel1"],
                &["leaf2 port-channel1"]
            ),
            row(
                "leaf2 Ethernet1/49",
                CableStatus::Match,
                &["spine1 Ethernet1/2"],
                &["spine1 Ethernet1/2"]
            ),
            row(
                "leaf2 Ethernet1/50",
                CableStatus::Match,
                &["spine2 Ethernet1/2"],
                &["spine2 Ethernet1/2"]
            ),
            row(
                "r1 eth1",
                CableStatus::CableOnly,
                &["spine1 Ethernet1/3"],
                &[]
            ),
        ],
        "{:#?}",
        e.notes
    );
    assert_eq!(far(&e, "leaf1", "Ethernet1/49"), ["spine1 Ethernet1/1"]);
    assert_eq!(far(&e, "spine1", "Ethernet1/1"), ["leaf1 Ethernet1/49"]);
    assert_forwards_across_the_pair(e);
}

/// A switch with the port `port` and a neighbour section, with the
/// neighbour record `seen` of the port: the name and the port of the
/// neighbour.
fn switch(name: &str, port: &str, seen: Option<(&str, &str)>) -> Summary {
    let mut s = Summary {
        host_name: Some(name.to_string()),
        neighbour_section: true,
        ..Summary::default()
    };
    s.entries.insert(
        port.to_string(),
        FunctionId::new(format!("{name}/in/{port}")),
    );
    if let Some((far, far_port)) = seen {
        s.neighbours.push(Neighbour {
            port: port.to_string(),
            name: Some(far.to_string()),
            remote_port: Some(far_port.to_string()),
            chassis: None,
            port_mac: None,
            span: SourceSpan::line(format!("{name}/lldp"), 1),
        });
    }
    s
}

#[test]
fn a_cable_confirms_a_link_that_only_1_end_reports() {
    let devices = |cabled: bool| {
        let mut a = switch("a", "p1", Some(("b", "q1")));
        if cabled {
            a.cables.push(CableLink {
                port: "p1".into(),
                far: vec![("b".into(), "q1".into())],
                cables: vec!["c1".into()],
                spans: vec![SourceSpan::line("branch/cables", 1)],
            });
        }
        BTreeMap::from([
            ("a".to_string(), a),
            ("b".to_string(), switch("b", "q1", None)),
        ])
    };
    let j = join(&devices(false), &BTreeSet::new(), &BTreeSet::new());
    assert!(j.devices.values().all(|x| x.peers.is_empty()));
    assert_eq!(
        j.notes["a"],
        ["p1: link not reported back by the neighbour, no link"]
    );
    assert!(j.cable_guard.is_empty());

    let j = join(&devices(true), &BTreeSet::new(), &BTreeSet::new());
    assert_eq!(
        j.devices["a"].peers["p1"][0].far,
        ("b".to_string(), "q1".to_string())
    );
    assert_eq!(
        j.devices["b"].peers["q1"][0].far,
        ("a".to_string(), "p1".to_string())
    );
    assert!(j.notes.values().all(Vec::is_empty), "{:#?}", j.notes);
    let status: Vec<CableStatus> = j.cable_guard.iter().map(|r| r.status).collect();
    assert_eq!(status, [CableStatus::Match]);
    // The link has the span of the cable and the span of the LLDP row.
    let files: BTreeSet<&str> = j.devices["a"].peers["p1"][0]
        .provenance
        .iter()
        .map(|s| &*s.file)
        .collect();
    assert_eq!(files, BTreeSet::from(["a/lldp", "branch/cables"]));
}

#[test]
fn cable_identity_is_checked_even_when_one_record_is_malformed() {
    fn duplicate(cables: &mut Vec<Value>, malformed: bool, other: bool) {
        let mut row = cables
            .iter()
            .find(|c| c["id"] == "c-acc-2")
            .unwrap()
            .clone();
        if malformed {
            row["endpoints"]
                .as_array_mut()
                .unwrap()
                .push(json!({"role":"interface"}));
        }
        if other {
            row["id"] = json!("another");
        }
        cables.push(row);
    }
    assert_forwards_across_the_pair(fabric(&Opts {
        edit: |c, _| duplicate(c, true, true),
        ..Default::default()
    }));
    type Edit = fn(&mut Vec<Value>, &mut Vec<Value>);
    let edits: [Edit; 3] = [
        |c, _| duplicate(c, false, false),
        |c, _| duplicate(c, true, false),
        |c, _| {
            duplicate(c, true, false);
            c.reverse();
        },
    ];
    for (i, edit) in edits.into_iter().enumerate() {
        let e = fabric(&Opts {
            edit,
            ..Default::default()
        });
        if i != 0 {
            assert!(e.notes[BRANCH].iter().any(|n| n.contains("c-acc-2 is 3")));
        }
        assert!(
            e.notes[BRANCH]
                .iter()
                .any(|n| n.contains("id c-acc-2 is on 2 records")),
            "{:?}",
            e.notes[BRANCH]
        );
        assert_only_leaf1_forwards(e);
    }
}

#[test]
fn a_port_channel_with_one_traced_cable_names_the_member_without_evidence() {
    let complete = fabric(&Opts::default());
    let endpoint = ("acc1".into(), "Ethernet1/2".into());
    assert_eq!(
        complete.member_links.get(&endpoint),
        Some(&("leaf2".into(), "Ethernet1/20".into()))
    );
    let partial = fabric(&Opts {
        edit: |cables, _| cables.retain(|c| c["id"] != "c-acc-2"),
        ..Opts::default()
    });
    assert_eq!(
        partial
            .member_links
            .get(&("acc1".into(), "Ethernet1/1".into())),
        Some(&("leaf1".into(), "Ethernet1/20".into()))
    );
    assert!(!partial.member_links.contains_key(&endpoint));
    assert!(
        partial.notes["acc1"]
            .iter()
            .any(|n| n.contains("Ethernet1/2") && n.contains("port-channel30")),
        "{:?}",
        partial.notes["acc1"]
    );
    assert_only_leaf1_forwards(partial);
}

#[test]
fn a_branch_cannot_cable_same_named_switches_at_another_inventory_site() {
    for site in ["waw-1", "ktw-1"] {
        let mut inventory = branch(
            &[("c1", ("spine1", "Ethernet1/1"), ("spine2", "Ethernet1/1"))],
            |_, _| {},
        );
        let Input::Infrahub { sections: docs, .. } = &mut inventory else {
            unreachable!()
        };
        docs.get_mut("locations").unwrap().0 = json!([{
            "id":"site", "source_kind":"LocationFacility", "role":"site", "shortname":"ktw-1"
        }])
        .to_string()
        .into_bytes();
        let data = &mut docs.get_mut("devices").unwrap().0;
        let mut rows: Value = serde_json::from_slice(data).unwrap();
        for row in rows.as_array_mut().unwrap() {
            row["deployment_location_id"] = json!("site");
        }
        *data = rows.to_string().into_bytes();
        let mut inputs = vec![inventory];
        for name in ["spine1", "spine2"] {
            inputs.push(Input::Nxos {
                name: name.into(),
                config: spine(name, 10).into_bytes(),
                file: format!("{name}/config"),
                collected: Collected::default(),
                sections: sections(
                    name,
                    &[],
                    &["Ethernet1/1", "Ethernet1/2", "Ethernet1/3"],
                    &[],
                    &[],
                ),
            });
            inputs.push(Input::Site {
                name: name.into(),
                site: site.into(),
            });
        }
        let e = assemble(inputs);
        for (local, remote) in [("spine1", "spine2"), ("spine2", "spine1")] {
            let expected = if site == "ktw-1" {
                vec![format!("{remote} Ethernet1/1")]
            } else {
                vec![]
            };
            assert_eq!(
                far(&e, local, "Ethernet1/1"),
                expected,
                "{site} {local} {:?}",
                e.notes
            );
        }
        assert_eq!(
            far(&e, "spine1", "Ethernet1/1").is_empty(),
            site == "waw-1",
            "{:?}",
            e.notes
        );
    }
}
