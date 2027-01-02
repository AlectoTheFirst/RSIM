//! A vPC pair of NX-OS switches with an access switch below it, on
//! synthetic configs and sections.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rsim_core::{AlternativeKind, FunctionId, Header, PROTO_TCP, ReasonCode, Verdict, VerdictKind};
use rsim_engine::{Answer, Executor, Query, Twin};
use rsim_ingest::collected::{Collected, LinkRow, MacRow, NeighbourRow, RouteRow, row_span};
use rsim_ingest::estate::{Estate, Input, assemble};

fn leaf(name: &str, svi: &str, o: &Opts) -> String {
    let gw = if o.peer_gateway {
        "  peer-gateway\n"
    } else {
        ""
    };
    let hsrp = if o.hsrp {
        "  hsrp 10\n    ip 192.0.2.1\n"
    } else {
        ""
    };
    // The routed port channel of acc1 sends untagged frames.
    let native = if o.acc_routed {
        "  switchport trunk native vlan 10\n"
    } else {
        ""
    };
    format!(
        "hostname {name}
vlan 1,10
vpc domain 10
  peer-keepalive destination 192.0.2.250
{gw}interface Vlan10
  no shutdown
  ip address {svi}/26
{hsrp}interface port-channel1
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
{native}  switchport trunk allowed vlan 10
  vpc 20
  no shutdown
interface Ethernet1/20
  switchport
  switchport mode trunk
{native}  switchport trunk allowed vlan 10
  channel-group 20 mode active
  no shutdown
interface Ethernet1/5
  switchport
  switchport access vlan 10
  no shutdown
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

/// acc1 with a routed port channel to the pair.
const ACC1_ROUTED: &str = "hostname acc1
interface port-channel30
  no switchport
  ip address 192.0.2.50/26
  no shutdown
interface Ethernet1/1
  no switchport
  channel-group 30 mode active
  no shutdown
interface Ethernet1/2
  no switchport
  channel-group 30 mode active
  no shutdown
";

const HOST: &str = "00:00:5e:00:53:c4";
const ORPHAN: &str = "00:00:5e:00:53:c5";
const LOOPED: &str = "00:00:5e:00:53:c7";
const VMAC: &str = "0000.0c9f.f00a";

fn arp(dev: &str, iface: &str, ip: &str, mac: &str, i: u64) -> NeighbourRow {
    NeighbourRow {
        interface: iface.into(),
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
        active: None,
        span: row_span(dev, "routes", "b1", 0),
        distance: None,
        metric: None,
    }
}

fn sections(
    host: &str,
    lldp: &[(&str, &str, &str)],
    up: &[&str],
    extra: &[(&str, &str)],
) -> BTreeMap<String, (Vec<u8>, String)> {
    sections_down(host, lldp, up, &[], extra)
}

fn sections_down(
    host: &str,
    lldp: &[(&str, &str, &str)],
    up: &[&str],
    down: &[&str],
    extra: &[(&str, &str)],
) -> BTreeMap<String, (Vec<u8>, String)> {
    let rows: Vec<String> = lldp
        .iter()
        .map(|(l, n, p)| format!(r#"{{"l_port_id":"{l}","sys_name":"{n}","port_id":"{p}"}}"#))
        .collect();
    let ifs: Vec<String> = up
        .iter()
        .map(|i| (i, "up"))
        .chain(down.iter().map(|i| (i, "down")))
        .map(|(i, st)| {
            if i.starts_with("Vlan") {
                format!(r#"{{"interface":"{i}","svi_admin_state":"up","svi_line_proto":"{st}"}}"#)
            } else {
                format!(r#"{{"interface":"{i}","admin_state":"up","state":"{st}"}}"#)
            }
        })
        .collect();
    let mut m = BTreeMap::from([
        (
            "lldp".to_string(),
            format!(
                r#"{{"TABLE_nbor_detail":{{"ROW_nbor_detail":[{}]}}}}"#,
                rows.join(",")
            ),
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
    ]);
    for (k, v) in extra {
        m.insert((*k).to_string(), (*v).to_string());
    }
    m.into_iter()
        .map(|(k, v)| (k.clone(), (v.into_bytes(), format!("{host}/{k}"))))
        .collect()
}

fn vpc_section() -> &'static str {
    r#"{"vpc-domain-id":"10","vpc-peer-status":"peer-ok","TABLE_peerlink":{"ROW_peerlink":[{"peerlink-ifindex":"Po1"}]}}"#
}

fn hsrp(state: &str, vmac: bool) -> String {
    let vmac = if vmac {
        format!(r#","sh_vmac":"{VMAC}""#)
    } else {
        String::new()
    };
    format!(
        r#"{{"TABLE_grp_detail":{{"ROW_grp_detail":[{{"sh_if_index":"Vlan10","sh_group_num":10,"sh_group_state":"{state}","sh_vip":"192.0.2.1"{vmac}}}]}}}}"#
    )
}

const UP: &[&str] = &[
    "Vlan10",
    "port-channel1",
    "Ethernet1/53",
    "port-channel20",
    "Ethernet1/20",
    "Ethernet1/5",
];

/// The options of the fixture.
struct Opts {
    peer_gateway: bool,
    hsrp: bool,
    /// More MAC rows of vpcb.
    b_macs: Vec<(&'static str, &'static str)>,
    /// The interface rows of vpcb.
    b_up: Vec<&'static str>,
    /// The peer-link rows of LLDP.
    peer_link: bool,
    /// The interface rows of vpcb with the state down.
    b_down: Vec<&'static str>,
    /// True if acc1 has a routed port channel to the pair.
    acc_routed: bool,
    /// True if vpcb has the ARP row of the host 192.0.2.40.
    b_host_arp: bool,
    /// True if vpcb has the interface row of the SVI Vlan10 with its MAC.
    b_svi_mac: bool,
    /// True if the HSRP row of vpcb has the virtual MAC.
    b_vmac: bool,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            peer_gateway: true,
            hsrp: true,
            b_macs: Vec::new(),
            b_up: UP.to_vec(),
            peer_link: true,
            b_down: Vec::new(),
            acc_routed: false,
            b_host_arp: true,
            b_svi_mac: true,
            b_vmac: true,
        }
    }
}

fn estate() -> Estate {
    estate_with(&Opts::default())
}

fn estate_with(o: &Opts) -> Estate {
    let a = Collected {
        routes: vec![route("vpca")],
        links: vec![link("vpca", "Vlan10", "00:00:5e:00:53:1a")],
        neighbours: vec![
            arp("vpca", "Vlan10", "192.0.2.40", HOST, 0),
            arp("vpca", "Vlan10", "192.0.2.41", ORPHAN, 1),
            arp("vpca", "Vlan10", "192.0.2.43", LOOPED, 2),
        ],
        macs: vec![
            mac_row("vpca", HOST, "Po20", 0),
            mac_row("vpca", ORPHAN, "Eth1/5", 1),
            mac_row("vpca", LOOPED, "Po20", 2),
        ],
        ..Collected::default()
    };
    let b = Collected {
        routes: vec![route("vpcb")],
        links: [link("vpcb", "Vlan10", "00:00:5e:00:53:1b")]
            .into_iter()
            .filter(|_| o.b_svi_mac)
            .collect(),
        neighbours: [
            arp("vpcb", "Vlan10", "192.0.2.40", HOST, 0),
            arp("vpcb", "Vlan10", "192.0.2.43", LOOPED, 1),
            arp("vpcb", "Vlan10", "192.0.2.2", "00:00:5e:00:53:1a", 2),
        ]
        .into_iter()
        .filter(|r| o.b_host_arp || r.ip != "192.0.2.40")
        .collect(),
        macs: vec![
            mac_row("vpcb", HOST, "Po20", 0),
            mac_row("vpcb", ORPHAN, "Po1", 1),
            mac_row("vpcb", LOOPED, "Po1", 2),
        ]
        .into_iter()
        .chain(
            o.b_macs
                .iter()
                .enumerate()
                .map(|(i, (m, p))| mac_row("vpcb", m, p, 10 + u64::try_from(i).unwrap())),
        )
        .collect(),
        ..Collected::default()
    };
    let c = if o.acc_routed {
        Collected {
            routes: vec![
                RouteRow {
                    interface: Some("port-channel30".into()),
                    ..route("acc1")
                },
                RouteRow {
                    prefix: "0.0.0.0/0".into(),
                    protocol: "static".into(),
                    next_hop: Some("192.0.2.1".into()),
                    interface: Some("port-channel30".into()),
                    ..route("acc1")
                },
            ],
            links: vec![link("acc1", "port-channel30", "00:00:5e:00:53:30")],
            neighbours: vec![arp(
                "acc1",
                "port-channel30",
                "192.0.2.1",
                "00:00:0c:9f:f0:0a",
                0,
            )],
            ..Collected::default()
        }
    } else {
        Collected {
            macs: vec![
                mac_row("acc1", HOST, "Eth1/3", 0),
                mac_row("acc1", ORPHAN, "Po30", 1),
                mac_row("acc1", "00:00:0c:9f:f0:0a", "Po30", 2),
                mac_row("acc1", "00:00:5e:00:53:1a", "Po30", 3),
                mac_row("acc1", "00:00:5e:00:53:1b", "Po30", 4),
            ],
            ..Collected::default()
        }
    };
    let acc1 = if o.acc_routed { ACC1_ROUTED } else { ACC1 };
    let hsrp_a = hsrp("Active", true);
    let hsrp_b = hsrp("Standby", o.b_vmac);
    let extra_a: Vec<(&str, &str)> = if o.hsrp {
        vec![("vpc", vpc_section()), ("hsrp", hsrp_a.as_str())]
    } else {
        vec![("vpc", vpc_section())]
    };
    let extra_b: Vec<(&str, &str)> = if o.hsrp {
        vec![("vpc", vpc_section()), ("hsrp", hsrp_b.as_str())]
    } else {
        vec![("vpc", vpc_section())]
    };
    let pl_a: Vec<(&str, &str, &str)> = if o.peer_link {
        vec![
            ("Eth1/53", "vpcb", "Ethernet1/53"),
            ("Eth1/20", "acc1", "Ethernet1/1"),
        ]
    } else {
        vec![("Eth1/20", "acc1", "Ethernet1/1")]
    };
    let pl_b: Vec<(&str, &str, &str)> = if o.peer_link {
        vec![
            ("Eth1/53", "vpca", "Ethernet1/53"),
            ("Eth1/20", "acc1", "Ethernet1/2"),
        ]
    } else {
        vec![("Eth1/20", "acc1", "Ethernet1/2")]
    };
    assemble(vec![
        Input::Nxos {
            name: "vpca".into(),
            config: leaf("vpca", "192.0.2.2", o).into_bytes(),
            file: "vpca/config".into(),
            collected: a,
            sections: sections("vpca", &pl_a, UP, &extra_a),
        },
        Input::Nxos {
            name: "vpcb".into(),
            config: leaf("vpcb", "192.0.2.3", o).into_bytes(),
            file: "vpcb/config".into(),
            collected: b,
            sections: sections_down("vpcb", &pl_b, &o.b_up, &o.b_down, &extra_b),
        },
        Input::Nxos {
            name: "acc1".into(),
            config: acc1.as_bytes().to_vec(),
            file: "acc1/config".into(),
            collected: c,
            sections: sections(
                "acc1",
                &[
                    ("Eth1/1", "vpca", "Ethernet1/20"),
                    ("Eth1/2", "vpcb", "Ethernet1/20"),
                ],
                &[
                    "port-channel30",
                    "Ethernet1/1",
                    "Ethernet1/2",
                    "Ethernet1/3",
                ],
                &[],
            ),
        },
    ])
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn run(t: &Twin, dst: &str) -> Answer {
    let h = Header::request(ip("192.0.2.40"), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    Executor::new(t)
        .run(&Query::path(t, &h).without_reply())
        .expect("the query runs")
}

fn show(a: &Answer) -> Vec<(VerdictKind, Vec<String>)> {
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

fn has(steps: &[String], text: &str) -> bool {
    steps.iter().any(|s| s.contains(text))
}

#[test]
fn the_host_below_the_pair_is_one_endpoint() {
    let e = estate();
    let t = e.builder.build().expect("the twin builds");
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
fn the_port_channel_to_the_pair_is_a_forwarding_choice() {
    crate::cases::check!(
        the_port_channel_to_the_pair_is_a_forwarding_choice_case,
        each_vpc_alternative_has_only_its_own_neighbour_proof,
    );
}

fn the_port_channel_to_the_pair_is_a_forwarding_choice_case() {
    let t = estate().builder.build().expect("the twin builds");
    spans::assert_spans(&t);
    crate::binding_spans(
        &t,
        &[
            ("vpca/port/port-channel20/in", "vpca/config", 23, 28),
            ("vpcb/port/port-channel20/in", "vpcb/config", 23, 28),
            ("acc1/port/port-channel30/in", "acc1/config", 3, 7),
        ],
    );
    let a = run(&t, "192.0.2.41");
    let branches = show(&a);
    assert_eq!(branches.len(), 2, "{branches:#?}");
    for (verdict, steps) in &branches {
        assert_eq!(*verdict, VerdictKind::Deliver, "{steps:#?}");
        assert!(has(
            steps,
            "deliver to vpca/vlan10/00:00:5e:00:53:c5 on port Ethernet1/5"
        ));
    }
    // Through vpcb, the frame crosses the peer link to the orphan port.
    assert!(
        branches
            .iter()
            .any(|b| has(&b.1, "vpcb/port/port-channel1/out"))
    );
    for peer in ["vpca", "vpcb"] {
        let via = branches
            .iter()
            .filter(|(_, path)| has(path, &format!("{peer}/port/port-channel20/in")))
            .collect::<Vec<_>>();
        assert_eq!(via.len(), 1, "{peer}: {branches:?}");
        assert_eq!(
            has(&via[0].1, "vpcb/port/port-channel1/out"),
            peer == "vpcb"
        );
    }
}

#[test]
fn a_frame_from_the_peer_link_does_not_leave_on_a_vpc_member_port() {
    let t = estate().builder.build().expect("the twin builds");
    // vpcb routes the packet into VLAN 10. Its MAC table has the MAC on the
    // peer link, and vpca has it on the vPC member port.
    let h = Header::request(ip("192.0.2.40"), ip("192.0.2.43"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    let a = Executor::new(&t)
        .run(
            &Query::path(&t, &h)
                .with_ingress("vpcb", "Vlan10")
                .without_reply(),
        )
        .expect("the query runs");
    let branches = show(&a);
    assert_eq!(branches.len(), 1, "{branches:#?}");
    assert_eq!(branches[0].0, VerdictKind::Drop);
    assert!(
        has(&branches[0].1, "vpcb/port/port-channel1/out"),
        "{branches:#?}"
    );
    assert!(has(&branches[0].1, "vpca/mac-peer"), "{branches:#?}");
    assert!(
        has(&branches[0].1, "vpca/vpc/loop/port-channel20 denied"),
        "{branches:#?}"
    );
}

#[test]
fn both_peers_hand_the_virtual_mac_and_the_peer_mac_to_layer_3() {
    let t = estate().builder.build().expect("the twin builds");
    // The gateway is the virtual MAC: the active and the standby peer both
    // take it.
    let a = run(&t, "10.9.9.9");
    let branches = show(&a);
    assert_eq!(branches.len(), 2, "{branches:#?}");
    for dev in ["vpca", "vpcb"] {
        assert!(
            branches.iter().any(|b| has(
                &b.1,
                &format!("{dev}/handoff/Vlan10 untagged to {dev}/in/Vlan10")
            )),
            "{dev}: {branches:#?}"
        );
    }
    // With peer-gateway, vpcb takes the MAC of the SVI of vpca too.
    let a = run(&t, "192.0.2.2");
    let all: Vec<String> = show(&a).into_iter().flat_map(|b| b.1).collect();
    assert!(
        has(&all, "vpcb/mac 00:00:5e:00:53:1a on port svi/Vlan10"),
        "{all:#?}"
    );
}

#[test]
fn a_vpc_domain_with_no_state_gives_unknown() {
    let mut inputs = Vec::new();
    // The same estate, with no vPC section on vpca.
    let a = Collected {
        routes: vec![route("vpca")],
        links: vec![link("vpca", "Vlan10", "00:00:5e:00:53:1a")],
        ..Collected::default()
    };
    let hsrp_a = hsrp("Active", true);
    inputs.push(Input::Nxos {
        name: "vpca".into(),
        config: leaf("vpca", "192.0.2.2", &Opts::default()).into_bytes(),
        file: "vpca/config".into(),
        collected: a,
        sections: sections("vpca", &[], UP, &[("hsrp", &hsrp_a)]),
    });
    let e = assemble(inputs);
    assert!(
        e.notes["vpca"].contains(&"port-channel20: vPC domain not known".to_string()),
        "{:#?}",
        e.notes
    );
    let t = e.builder.build().expect("the twin builds");
    let f = t
        .function(&FunctionId::new("vpca/port/port-channel20/in"))
        .unwrap();
    let mut h = Header::request(ip("192.0.2.40"), ip("192.0.2.41"), PROTO_TCP);
    h.vlan = rsim_core::FieldValue::Known(10);
    let set = rsim_core::PacketSet::single(&t.arena(None), &h);
    let branches = f.apply(&set, &Default::default(), &Default::default());
    rsim_engine::check_partition(&set, &branches).unwrap();
    let [b] = branches.as_slice() else {
        panic!("{branches:?}")
    };
    assert_eq!(b.outcome, rsim_core::Outcome::Unknown, "{b:?}");
    assert!(
        b.reason
            .detail
            .contains("port-channel20: vPC domain not known"),
        "{b:?}"
    );
}

fn run_reply(t: &Twin, dst: &str) -> Answer {
    let h = Header::request(ip("192.0.2.40"), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    Executor::new(t)
        .run(&Query::path(t, &h))
        .expect("the query runs")
}

/// The run of a packet that vpcb routes into VLAN 10.
fn routed_by_b(t: &Twin, dst: &str) -> Vec<(VerdictKind, Vec<String>)> {
    let h = Header::request(ip("192.0.2.40"), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    let a = Executor::new(t)
        .run(
            &Query::path(t, &h)
                .with_ingress("vpcb", "Vlan10")
                .without_reply(),
        )
        .expect("the query runs");
    show(&a)
}

#[test]
fn the_pair_reports_no_false_notes_and_the_reply_comes_back() {
    let e = estate();
    for dev in ["vpca", "vpcb", "acc1"] {
        for n in e.notes.get(dev).into_iter().flatten() {
            assert!(!n.contains("does not report the link back"), "{dev}: {n}");
        }
    }
    let t = e.builder.build().expect("the twin builds");
    let a = run_reply(&t, "192.0.2.41");
    assert_eq!(a.replies.len(), 2);
    for r in &a.replies {
        let rsim_engine::ReplyResult::Ran(r) = &r.result else {
            panic!("the reply did not run");
        };
        assert!(r.branch_count() > 0);
        for b in r.branches() {
            assert_eq!(
                r.runs[b.run].return_target(b.end),
                rsim_engine::ReturnTarget::Sender
            );
        }
        for (verdict, steps) in show(r) {
            assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
            assert!(has(
                &steps,
                "deliver to acc1/vlan10/00:00:5e:00:53:c4 on port Ethernet1/3"
            ));
        }
    }
}

#[test]
fn a_frame_from_the_peer_link_without_a_route_drops_on_the_owner() {
    // No peer-gateway and no HSRP: vpcb has the SVI MAC of vpca on the peer
    // link, and only vpca has the ARP row of the host, so the gateway of the
    // host is the SVI MAC of vpca.
    let o = Opts {
        peer_gateway: false,
        hsrp: false,
        b_macs: vec![("00:00:5e:00:53:1a", "Po1")],
        b_host_arp: false,
        ..Opts::default()
    };
    let t = estate_with(&o).builder.build().expect("the twin builds");
    let branches = show(&run(&t, "10.9.9.9"));
    let via_b = branches
        .iter()
        .find(|b| has(&b.1, "vpcb/port/port-channel20/in"))
        .expect("a branch through vpcb");
    assert_eq!(branches.len(), 2, "{branches:#?}");
    assert!(has(&via_b.1, "vpca/mac-peer"), "{via_b:#?}");
    for (verdict, steps) in &branches {
        assert_eq!(*verdict, VerdictKind::Drop, "{steps:#?}");
        assert!(has(steps, "vpca/route no route"), "{steps:#?}");
        assert!(!has(steps, "vpcb/route"), "{steps:#?}");
    }
}

#[test]
fn a_frame_that_the_standby_peer_routes_uses_the_collected_row() {
    // vpcb routes a packet to the SVI address of vpca. With peer-gateway,
    // vpcb takes the MAC of vpca at its own hand-off, but a frame that vpcb
    // routes itself goes by the collected row: the peer link.
    let o = Opts {
        b_macs: vec![("00:00:5e:00:53:1a", "Po1")],
        ..Opts::default()
    };
    let t = estate_with(&o).builder.build().expect("the twin builds");
    let h = Header::request(ip("192.0.2.40"), ip("192.0.2.2"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    let answer = Executor::new(&t)
        .run(&Query::path(&t, &h).with_ingress("vpcb", "Vlan10"))
        .unwrap();
    let branches = show(&answer);
    assert_eq!(branches.len(), 1, "{branches:#?}");
    let (verdict, steps) = &branches[0];
    assert!(
        has(
            steps,
            "vpcb/mac-svi 00:00:5e:00:53:1a on port port-channel1"
        ),
        "{steps:#?}"
    );
    assert!(has(steps, "vpca/mac-peer"), "{steps:#?}");
    assert!(has(steps, "vpca/route"), "{steps:#?}");
    assert_eq!(*verdict, VerdictKind::Deliver);
    // The local reply is a new frame and may use the local vPC member.
    let reply = answer.reply_of(0).expect("reply from vpca");
    let paths = show(reply);
    assert_eq!(paths.len(), 1, "{paths:#?}");
    assert_eq!(paths[0].0, VerdictKind::Deliver, "{paths:#?}");
    assert!(
        has(&paths[0].1, "vpca/port/port-channel20/out"),
        "{paths:#?}"
    );
    assert!(has(&paths[0].1, "acc1/port/Ethernet1/3/out"), "{paths:#?}");
    assert!(!has(&paths[0].1, "vpc/loop"), "{paths:#?}");
}

#[test]
fn vpc_loop_avoidance_follows_a_routed_frame_to_the_egress_member() {
    // The /32 sends the packet from vpcb to the SVI of vpca on Po1.
    // vpca routes the packet back to VLAN 10. Only now is its egress
    // known to be Po20, with the original peer-link restriction.
    let mut inputs = bundled_pair(paired_inputs(), false);
    let Input::Nxos {
        name,
        config,
        collected,
        ..
    } = &mut inputs[1]
    else {
        unreachable!()
    };
    assert_eq!(name, "vpcb");
    config.extend_from_slice(b"\nip route 192.0.2.43/32 192.0.2.2\n");
    // The base lookup reads the installed table. Without this host
    // route the connected /26 would use .43's MAC directly.
    collected.routes.push(RouteRow {
        prefix: "192.0.2.43/32".into(),
        protocol: "static".into(),
        next_hop: Some("192.0.2.2".into()),
        distance: Some(1),
        span: row_span("vpcb", "routes", "b1", 1),
        ..route("vpcb")
    });
    let mac = "00:00:5e:00:53:1a";
    collected
        .neighbours
        .push(arp("vpcb", "Vlan10", "192.0.2.2", mac, 3));
    collected.macs.push(mac_row("vpcb", mac, "Po1", 3));
    for down in [false, true, false] {
        let edits = ["link-down vpcb:port-channel20"];
        let e = cut_vpc(inputs.clone(), if down { &edits } else { &[] });
        let t = e.builder.build().unwrap();
        let paths = routed_by_b(&t, "192.0.2.43");
        assert_eq!(paths.len(), 1, "{paths:#?}");
        let (verdict, steps) = &paths[0];
        for step in [
            "vpcb/route 192.0.2.43/32",
            "vpcb/port/port-channel1/out",
            "vpca/mac-peer",
            "vpca/route",
        ] {
            assert!(has(steps, step), "{steps:#?}");
        }
        assert_eq!(
            has(steps, "vpca/vpc/loop/port-channel20"),
            !down,
            "{steps:#?}"
        );
        assert_eq!(
            has(steps, "vpca/port/port-channel20/out"),
            down,
            "{steps:#?}"
        );
        assert_eq!(
            *verdict,
            if down {
                VerdictKind::Deliver
            } else {
                VerdictKind::Drop
            },
            "{steps:#?}"
        );
    }
}

#[test]
fn the_loop_avoidance_rule_follows_the_state_of_the_member_on_the_peer() {
    let others = || {
        let mut v = UP.to_vec();
        v.retain(|i| *i != "port-channel20");
        v
    };
    // The member of vPC 20 is down on vpcb: the frame from the peer link may
    // leave on the member port of vpca.
    let o = Opts {
        b_up: others(),
        b_down: vec!["port-channel20"],
        ..Opts::default()
    };
    let t = estate_with(&o).builder.build().expect("the twin builds");
    let paths = routed_by_b(&t, "192.0.2.43");
    let [(verdict, steps)] = paths.as_slice() else {
        panic!("{paths:?}")
    };
    assert_eq!(*verdict, VerdictKind::Unknown, "{paths:?}");
    assert!(
        steps
            .last()
            .unwrap()
            .contains("vpca/port/port-channel20/out no known host or link"),
        "{steps:?}"
    );
    assert!(has(steps, "vpcb/port/port-channel1/out"), "{paths:?}");
    let all = steps.clone();
    assert!(!has(&all, "vpc/loop"), "{all:#?}");
    assert!(has(&all, "vpca/port/port-channel20/out"), "{all:#?}");

    // vpcb has no state row of the member: the rule gives Unknown.
    let o = Opts {
        b_up: others(),
        ..Opts::default()
    };
    let t = estate_with(&o).builder.build().expect("the twin builds");
    let paths = routed_by_b(&t, "192.0.2.43");
    let [(verdict, steps)] = paths.as_slice() else {
        panic!("{paths:?}")
    };
    assert_eq!(*verdict, VerdictKind::Unknown, "{paths:?}");
    assert!(has(steps, "vpcb/port/port-channel1/out"), "{paths:?}");
    let all = steps.clone();
    assert!(has(&all, "vpca/vpc/unknown/port-channel20"), "{all:#?}");
    assert!(
        all.last()
            .unwrap()
            .contains("vpca/vpc/unknown/port-channel20"),
        "{all:?}"
    );
}

#[test]
fn a_domain_id_alone_makes_no_pair() {
    let o = Opts {
        peer_link: false,
        ..Opts::default()
    };
    let e = estate_with(&o);
    assert!(
        e.notes["acc1"].contains(
            &"port-channel30: link not reported back by the vPC pair, no link".to_string()
        ),
        "{:#?}",
        e.notes
    );
    let port = ("acc1".to_string(), "port-channel30".to_string());
    assert!(!e.links.contains_key(&port), "{:?}", e.links);
    assert!(!e.links.values().flatten().any(|other| other == &port));
    e.builder.build().expect("the twin builds");
}

/// The assumptions of the steps of the branches of an answer.
fn assumptions(a: &Answer) -> BTreeSet<String> {
    a.branches()
        .flat_map(|b| b.steps.into_iter().filter_map(|s| s.assumption.clone()))
        .collect()
}

fn gateway_assumptions(macs: &[&str]) -> BTreeSet<String> {
    macs.iter()
        .map(|m| format!("the host sends to the gateway MAC {m}"))
        .collect()
}

#[test]
fn a_host_with_the_arp_rows_of_2_svi_macs_has_2_candidate_gateways() {
    // No HSRP: the host sends to the SVI MAC of vpca or of vpcb. With
    // peer-gateway each peer routes both MACs, and both drop the packet.
    let o = Opts {
        hsrp: false,
        ..Opts::default()
    };
    let t = estate_with(&o).builder.build().expect("the twin builds");
    let a = run(&t, "10.9.9.9");
    let branches = show(&a);
    assert_eq!(
        assumptions(&a),
        gateway_assumptions(&["00:00:5e:00:53:1a", "00:00:5e:00:53:1b"]),
        "{branches:#?}"
    );
    let first: BTreeSet<Option<AlternativeKind>> = a
        .branches()
        .map(|b| b.steps[0].alternative.as_ref().map(|x| x.kind))
        .collect();
    assert_eq!(first, BTreeSet::from([Some(AlternativeKind::Candidate)]));
    assert_eq!(
        a.verdict().map(Verdict::kind),
        Some(VerdictKind::Drop),
        "{branches:#?}"
    );
}

#[test]
fn candidate_gateways_with_the_same_path_outcomes_keep_both_outcomes() {
    // The local leg reaches the SVI and drops for lack of a route.
    // On the other leg there is no FDB entry for the peer SVI. A flood
    // reaches the peer and also an unobserved access port. The choices
    // of host gateway have the same set of outcomes.
    let o = Opts {
        peer_gateway: false,
        hsrp: false,
        ..Opts::default()
    };
    let e = estate_with(&o);
    let t = e.builder.build().expect("the twin builds");
    let a = run(&t, "10.9.9.9");
    let branches = show(&a);
    assert_eq!(
        assumptions(&a),
        gateway_assumptions(&["00:00:5e:00:53:1a", "00:00:5e:00:53:1b"]),
        "{branches:#?}"
    );
    assert_eq!(
        a.single_summary(),
        Some(&rsim_engine::Summary::DependsOnPath(
            [VerdictKind::Drop, VerdictKind::Unknown].into()
        )),
        "{branches:?}"
    );
    for gateway in gateway_assumptions(&["00:00:5e:00:53:1a", "00:00:5e:00:53:1b"]) {
        let kinds = a
            .branches()
            .filter(|b| {
                b.steps
                    .iter()
                    .any(|s| s.assumption.as_ref() == Some(&gateway))
            })
            .map(|b| b.verdict.kind())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            kinds,
            [VerdictKind::Drop, VerdictKind::Unknown].into(),
            "{branches:?}"
        );
    }

    // Only the A gateway now has a known unicast path from B.
    let opts = Opts {
        b_macs: vec![("00:00:5e:00:53:1a", "Po1")],
        ..o
    };
    let t = estate_with(&opts).builder.build().unwrap();
    let different = run(&t, "10.9.9.9");
    assert!(
        matches!(different.verdict(),Some(Verdict::Unknown(r)) if r.code==ReasonCode::SelectionNotCollected),
        "{:?}",
        show(&different)
    );
}

#[test]
fn a_standby_group_with_no_virtual_mac_gives_no_gateway_candidate() {
    // vpcb has the HSRP group in the state standby with no virtual MAC. Its
    // SVI MAC is not a gateway of the hosts.
    let o = Opts {
        b_vmac: false,
        ..Opts::default()
    };
    let e = estate_with(&o);
    let notes: Vec<&String> = e.notes.values().flatten().collect();
    assert!(
        !notes
            .iter()
            .any(|n| n.contains("differ in their gateway MAC")),
        "{notes:#?}"
    );
    assert!(
        notes
            .iter()
            .any(|n| n.ends_with("the SVI vpcb VLAN 10 has no gateway MAC, no gateway")),
        "{notes:#?}"
    );
    let t = e.builder.build().expect("the twin builds");
    let a = run(&t, "10.9.9.9");
    assert!(assumptions(&a).is_empty(), "{:#?}", show(&a));
    let paths = show(&a);
    let [(verdict, path)] = paths.as_slice() else {
        panic!("{paths:?}")
    };
    assert_eq!(*verdict, VerdictKind::Unknown, "{path:?}");
    assert!(path.last().unwrap().contains("gateway"), "{path:?}");
}

#[test]
fn a_mac_with_rows_on_2_ports_of_one_vlan_is_unknown() {
    let o = Opts {
        b_macs: vec![(ORPHAN, "Eth1/5")],
        ..Opts::default()
    };
    let e = estate_with(&o);
    assert!(
        e.notes["vpcb"].iter().any(|n| n.starts_with(&format!(
            "VLAN 10 MAC {ORPHAN}: rows of the MAC table on the ports"
        ))),
        "{:?}",
        e.notes["vpcb"]
    );
    let t = e.builder.build().expect("the twin builds");
    let branches = show(&run(&t, "192.0.2.41"));
    let via_b: Vec<_> = branches
        .iter()
        .filter(|b| has(&b.1, "vpcb/port/port-channel20/in"))
        .collect();
    assert!(!via_b.is_empty(), "{branches:#?}");
    for b in via_b {
        assert_eq!(b.0, VerdictKind::Unknown, "{b:#?}");
        assert!(b.1.iter().any(|s| s.contains("mac-dup")), "{b:#?}");
    }
}

#[test]
fn a_flood_copy_toward_an_svi_with_no_collected_mac_is_unknown() {
    let mut inputs = observed_vpc_tree("vpca", true);
    for input in &mut inputs[..2] {
        let Input::Nxos { collected, .. } = input else {
            unreachable!()
        };
        collected.macs.retain(|r| r.mac != HOST);
    }
    for missing in [false, true] {
        let mut devices = inputs.clone();
        let Input::Nxos {
            collected, name, ..
        } = &mut devices[1]
        else {
            unreachable!()
        };
        assert_eq!(name, "vpcb");
        if missing {
            collected.links.retain(|l| l.interface.as_ref() != "Vlan10");
        }
        let a = from_bound_orphan(
            devices,
            &[
                "link-down vpca:port-channel20",
                "link-down vpcb:port-channel20",
            ],
        );
        let paths = show(&a);
        let copies = paths
            .iter()
            .filter(|(_, steps)| {
                has(
                    steps,
                    if missing {
                        "vpcb/flood-peer flood copy to port svi-no-mac/Vlan10,"
                    } else {
                        "vpcb/flood-peer flood copy to port svi/Vlan10,"
                    },
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(copies.len(), 1, "{paths:?}");
        let (verdict, steps) = copies[0];
        if missing {
            assert_eq!(*verdict, VerdictKind::Unknown);
            assert!(
                has(steps, "vpcb/svi/Vlan10/no-mac")
                    && has(steps, "Vlan10: no collected MAC of the SVI"),
                "{steps:?}"
            );
        } else {
            assert_eq!(*verdict, VerdictKind::Drop);
        }
        assert_eq!(
            paths
                .iter()
                .filter(|(_, s)| has(s, "vpcb/port/Ethernet1/5/out"))
                .count(),
            1,
            "{paths:?}"
        );
    }
}

#[test]
fn a_routed_port_channel_to_the_2_switches_of_the_pair_is_a_forwarding_choice() {
    let o = Opts {
        acc_routed: true,
        ..Opts::default()
    };
    let t = estate_with(&o).builder.build().expect("the twin builds");
    assert!(
        t.function(&FunctionId::new("acc1/handoff/port-channel30"))
            .is_some()
    );
    // acc1 routes the packet on its default route out of port-channel30.
    let h = Header::request(ip("192.0.2.50"), ip("10.9.9.9"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    let a = Executor::new(&t)
        .run(
            &Query::path(&t, &h)
                .with_ingress("acc1", "port-channel30")
                .without_reply(),
        )
        .expect("the query runs");
    let branches = show(&a);
    assert_eq!(branches.len(), 2, "{branches:#?}");
    let mut alternatives = Vec::new();
    for (b, dev) in a.branches().zip(["vpca", "vpcb"]) {
        let step = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == "acc1/out/port-channel30")
            .expect("the egress step");
        let alt = step.alternative.as_ref().expect("an alternative");
        alternatives.push((alt.kind, alt.key.to_string(), alt.index, alt.count));
        assert!(
            b.steps
                .iter()
                .any(|s| s.function.as_str() == format!("{dev}/port/port-channel20/in")),
            "{dev}: {branches:#?}"
        );
        // The peer routes the packet and has no route.
        assert!(
            b.steps
                .iter()
                .any(|s| s.function.as_str() == format!("{dev}/route")
                    && s.reason.detail.starts_with("no route")),
            "{dev}: {branches:#?}"
        );
        assert_eq!(b.verdict.kind(), VerdictKind::Drop, "{branches:#?}");
    }
    assert_eq!(
        alternatives,
        [
            (AlternativeKind::Choice, "port-channel30".to_string(), 0, 2),
            (AlternativeKind::Choice, "port-channel30".to_string(), 1, 2),
        ]
    );
}

use rsim_test_support::spans;

#[test]
fn a_standby_gateway_with_only_gated_switch_ports_keeps_the_svi_lookup() {
    let mut config = leaf("vpcb", "192.0.2.3", &Opts::default());
    config.push_str("ip load-sharing address source-destination\n");
    let standby = hsrp("Standby", true);
    let estate = assemble(vec![Input::Nxos {
        name: "vpcb".into(),
        file: "vpcb/config".into(),
        config: config.into_bytes(),
        collected: Collected {
            routes: vec![route("vpcb")],
            links: vec![link("vpcb", "Vlan10", "00:00:5e:00:53:1b")],
            ..Collected::default()
        },
        sections: sections(
            "vpcb",
            &[],
            UP,
            &[("vpc", vpc_section()), ("hsrp", &standby)],
        ),
    }]);
    let t = estate.builder.build().expect("the twin builds");
    assert!(t.function(&FunctionId::new("vpcb/mac")).is_none());
    assert!(t.function(&FunctionId::new("vpcb/mac-svi")).is_some());
    assert!(t.function(&FunctionId::new("vpcb/flood")).is_some());
    let branches = routed_by_b(&t, "192.0.2.41");
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0].0, VerdictKind::Unknown);
    assert!(has(
        &branches[0].1,
        "ip load-sharing address source-destination not lowered"
    ));
}

fn each_vpc_alternative_has_only_its_own_neighbour_proof() {
    use rsim_core::SourceSpan;
    let t = estate().builder.build().unwrap();
    let answer = run(&t, "192.0.2.41");
    assert_eq!(answer.branches().count(), 2);
    for b in answer.branches() {
        let step = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == "acc1/port/port-channel30/out")
            .unwrap();
        let alt = step.alternative.as_ref().unwrap();
        assert_eq!(alt.kind, AlternativeKind::Choice);
        let (peer, other, row) = if alt.label.starts_with("vpca/") {
            ("vpca", "vpcb", 1)
        } else {
            ("vpcb", "vpca", 2)
        };
        let proof = &step.provenance;
        assert!(
            proof.contains(&SourceSpan::row("acc1/lldp", row)),
            "{proof:?}"
        );
        assert!(proof.contains(&SourceSpan::row(format!("{peer}/lldp"), 2)));
        assert!(!proof.contains(&SourceSpan::row("acc1/lldp", 3 - row)));
        assert!(!proof.contains(&SourceSpan::row(format!("{other}/lldp"), 2)));
    }
}

fn paired_inputs() -> Vec<Input> {
    let o = Opts {
        hsrp: false,
        ..Opts::default()
    };
    let mut inputs = Vec::new();
    for (name, addr, peer, far, mac) in [
        (
            "vpca",
            "192.0.2.2",
            "vpcb",
            "Ethernet1/1",
            "00:00:5e:00:53:1a",
        ),
        (
            "vpcb",
            "192.0.2.3",
            "vpca",
            "Ethernet1/2",
            "00:00:5e:00:53:1b",
        ),
    ] {
        inputs.push(Input::Nxos {
            name: name.into(),
            config: leaf(name, addr, &o).into_bytes(),
            file: format!("{name}/config"),
            collected: Collected {
                routes: vec![route(name)],
                links: vec![link(name, "Vlan10", mac)],
                neighbours: vec![
                    arp(name, "Vlan10", "192.0.2.40", HOST, 0),
                    arp(name, "Vlan10", "192.0.2.41", ORPHAN, 1),
                    arp(name, "Vlan10", "192.0.2.43", LOOPED, 2),
                ],
                macs: vec![
                    mac_row(name, HOST, "Po20", 0),
                    mac_row(
                        name,
                        ORPHAN,
                        if name == "vpca" { "Eth1/5" } else { "Po1" },
                        1,
                    ),
                    mac_row(name, LOOPED, if name == "vpca" { "Po20" } else { "Po1" }, 2),
                ],
                ..Collected::default()
            },
            sections: sections(
                name,
                &[("Eth1/53", peer, "Ethernet1/53"), ("Eth1/20", "acc1", far)],
                UP,
                &[("vpc", vpc_section())],
            ),
        });
    }
    inputs.push(Input::Nxos {
        name: "acc1".into(),
        config: ACC1.as_bytes().to_vec(),
        file: "acc1/config".into(),
        collected: Collected {
            macs: vec![
                mac_row("acc1", HOST, "Eth1/3", 0),
                mac_row("acc1", ORPHAN, "Po30", 1),
                mac_row("acc1", LOOPED, "Eth1/3", 2),
            ],
            ..Collected::default()
        },
        sections: sections(
            "acc1",
            &[
                ("Eth1/1", "vpca", "Ethernet1/20"),
                ("Eth1/2", "vpcb", "Ethernet1/20"),
            ],
            &[
                "port-channel30",
                "Ethernet1/1",
                "Ethernet1/2",
                "Ethernet1/3",
            ],
            &[],
        ),
    });
    inputs
}

// The interface and LLDP rows identify the two cables. The port-channel
// summaries identify which of those cables actually joined LACP.
fn bundled_pair(mut inputs: Vec<Input>, routed: bool) -> Vec<Input> {
    for input in &mut inputs {
        let Input::Nxos { name, sections, .. } = input else {
            unreachable!()
        };
        let summary = match (name.as_str(), routed) {
            ("acc1", true) => "30 Po30(RU) Eth LACP Eth1/1(P) Eth1/2(P)\n",
            ("acc1", false) => "30 Po30(SU) Eth LACP Eth1/1(P) Eth1/2(P)\n",
            _ => "1 Po1(SU) Eth LACP Eth1/53(P)\n20 Po20(SU) Eth LACP Eth1/20(P)\n",
        };
        sections.insert(
            "bundle_members".into(),
            (
                summary.as_bytes().to_vec(),
                format!("{name}/bundle_members"),
            ),
        );
    }
    inputs
}

// Both vPC members and the peer link forward VLAN 10. Reuse the two
// independently parsed switch observations, without adding HSRP or a
// routed interface to the access switch.
fn forwarding_pair() -> Vec<Input> {
    let mut inputs = bundled_pair(paired_inputs(), false);
    for (input, obs) in inputs.iter_mut().zip(gateway_inputs()).take(2) {
        let Input::Nxos { name, sections, .. } = input else {
            unreachable!()
        };
        let Input::Nxos {
            name: observed,
            sections: mut raw,
            ..
        } = obs
        else {
            unreachable!()
        };
        assert_eq!(*name, observed);
        sections.insert("spanning_tree".into(), raw.remove("spanning_tree").unwrap());
    }
    inputs
}

// Independently observed after the cable to vpca goes down. The surviving
// peer learns the sender locally and vpca learns it across the peer link.
fn observed_without_a(mut inputs: Vec<Input>, routed: bool) -> Vec<Input> {
    for input in &mut inputs {
        let Input::Nxos {
            name,
            sections,
            collected,
            ..
        } = input
        else {
            unreachable!()
        };
        match name.as_str() {
            "vpca" => {
                let mut state = sections_down(
                    name,
                    &[("Eth1/53", "vpcb", "Ethernet1/53")],
                    &["Vlan10", "port-channel1", "Ethernet1/53", "Ethernet1/5"],
                    &["port-channel20", "Ethernet1/20"],
                    &[
                        ("vpc", vpc_section()),
                        (
                            "bundle_members",
                            "1 Po1(SU) Eth LACP Eth1/53(P)\n20 Po20(SD) Eth LACP Eth1/20(D)\n",
                        ),
                    ],
                );
                if let Some(hsrp) = sections.remove("hsrp") {
                    state.insert("hsrp".into(), hsrp);
                }
                if let Some(stp) = sections.remove("spanning_tree") {
                    state.insert("spanning_tree".into(), stp);
                }
                *sections = state;
                let row = collected.macs.iter_mut().find(|r| r.mac == HOST).unwrap();
                row.port = Some("Po1".into());
            }
            "acc1" => {
                let summary = if routed {
                    "30 Po30(RU) Eth LACP Eth1/1(D) Eth1/2(P)\n"
                } else {
                    "30 Po30(SU) Eth LACP Eth1/1(D) Eth1/2(P)\n"
                };
                *sections = sections_down(
                    name,
                    &[("Eth1/2", "vpcb", "Ethernet1/20")],
                    &["port-channel30", "Ethernet1/2", "Ethernet1/3"],
                    &["Ethernet1/1"],
                    &[("bundle_members", summary)],
                );
            }
            "vpcb" => {}
            _ => unreachable!(),
        }
    }
    inputs
}

fn check_access_members(inputs: &[Input], first_active: bool) {
    let Input::Nxos { name, sections, .. } = inputs.last().unwrap() else {
        unreachable!()
    };
    assert_eq!(name, "acc1");
    let names = rsim_ingest::nxos::names::new(["port-channel30", "Ethernet1/1", "Ethernet1/2"]);
    let state = rsim_ingest::nxos::state::read(sections, &names);
    let members = state.bundles.unwrap().unwrap();
    assert!(!state.bundle_coverage.incomplete);
    let group = &state.bundle_coverage.groups["port-channel30"];
    assert_eq!(group.up, Some(true));
    assert!(
        group
            .spans
            .contains(&rsim_core::SourceSpan::line("acc1/bundle_members", 1))
    );
    assert_eq!(members.len(), 2);
    for (port, active) in [("Ethernet1/1", first_active), ("Ethernet1/2", true)] {
        assert_eq!(members[port].aggregate, "port-channel30");
        assert_eq!(members[port].bundled, Some(active));
    }
}

fn cut_vpc(inputs: Vec<Input>, edits: &[&str]) -> Estate {
    let layers: Vec<_> = edits
        .iter()
        .map(|edit| rsim_ingest::scenario::Layer::parse(edit).unwrap())
        .collect();
    rsim_test_support::delta::assemble_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &layers)
        .unwrap()
}

#[test]
fn the_shared_port_keeps_each_surviving_vpc_leg_and_loses_the_last() {
    let port = ("acc1".into(), "port-channel30".into());
    let a = "link-down vpca:port-channel20";
    let b = "link-down vpcb:port-channel20";
    let legs = |edits: &[&str]| {
        let e = cut_vpc(bundled_pair(paired_inputs(), false), edits);
        e.links.get(&port).cloned().unwrap_or_default()
    };
    assert_eq!(legs(&[]).len(), 2);
    for (lost, kept) in [
        (a, "vpcb"),
        (b, "vpca"),
        ("device-down vpca", "vpcb"),
        ("device-down vpcb", "vpca"),
    ] {
        assert_eq!(
            legs(&[lost]),
            [(kept.into(), "port-channel20".into())],
            "{lost}"
        );
    }
    for both in [
        [a, b],
        [b, a],
        ["device-down vpca", "device-down vpcb"],
        ["device-down vpcb", "device-down vpca"],
    ] {
        let e = cut_vpc(bundled_pair(paired_inputs(), false), &both);
        assert!(!e.links.contains_key(&port), "{both:?}");
        assert!(!e.bridge_ports.contains_key(&port), "{both:?}");
    }
    assert_eq!(legs(&[]).len(), 2);
}

#[test]
fn a_vpc_failure_layer_changes_the_peer_link_loop_check() {
    let inputs = forwarding_pair();
    let t = cut_vpc(inputs.clone(), &["link-down vpcb:port-channel20"])
        .builder
        .build()
        .unwrap();
    let all: Vec<_> = routed_by_b(&t, "192.0.2.43")
        .into_iter()
        .flat_map(|branch| branch.1)
        .collect();
    assert!(!has(&all, "vpc/loop"), "{all:#?}");
    assert!(has(&all, "vpca/port/port-channel20/out"), "{all:#?}");

    let observed = observed_without_a(inputs.clone(), false);
    check_access_members(&inputs, true);
    check_access_members(&observed, false);
    for e in [
        cut_vpc(inputs, &["link-down vpca:port-channel20"]),
        assemble(observed),
    ] {
        let t = e.builder.build().unwrap();
        check_orphan_path(&run_reply(&t, "192.0.2.41"));
    }
}

fn check_orphan_path(answer: &Answer) {
    let branches = show(answer);
    assert_eq!(branches.len(), 1, "{branches:#?}");
    assert_eq!(branches[0].0, VerdictKind::Deliver, "{branches:#?}");
    assert!(
        has(&branches[0].1, "vpcb/port/port-channel1/out"),
        "{branches:#?}"
    );
    // The orphan is on vpca. Only vpcb can now reach the sender, so
    // the reply must cross the peer link and leave on vpcb's member.
    let reply = answer.reply_of(0).expect("reply from the orphan");
    let paths = show(reply);
    assert_eq!(paths.len(), 1, "{paths:#?}");
    assert_eq!(paths[0].0, VerdictKind::Deliver, "{paths:#?}");
    for step in [
        "vpca/port/port-channel1/out",
        "vpcb/port/port-channel20/out",
        "acc1/port/Ethernet1/3/out",
    ] {
        assert!(has(&paths[0].1, step), "{paths:#?}");
    }
    let path = reply.branches().next().unwrap();
    assert_eq!(
        reply.runs[path.run].return_target(path.end),
        rsim_engine::ReturnTarget::Sender
    );
}

#[test]
fn an_unread_access_member_cannot_prove_the_orphan_path_after_a_cut() {
    let t = cut_vpc(paired_inputs(), &["link-down vpca:port-channel20"])
        .builder
        .build()
        .unwrap();
    let answer = run_reply(&t, "192.0.2.41");
    let paths = show(&answer);
    assert_eq!(
        answer.single_summary().unwrap().kind(),
        Some(VerdictKind::Unknown),
        "{paths:#?}"
    );
    assert!(
        paths
            .iter()
            .any(|(_, steps)| has(steps, "Ethernet1/2") && has(steps, "bundle_members")),
        "{paths:#?}"
    );
    assert_eq!(paths.len(), 1, "{paths:?}");
    assert!(
        paths[0]
            .1
            .last()
            .unwrap()
            .contains("acc1/port/port-channel30/out"),
        "{paths:?}"
    );
    assert!(
        paths[0]
            .1
            .last()
            .unwrap()
            .contains("0 to 1 active members of port-channel30, 1 required")
    );
    assert!(answer.replies.is_empty());
    // Resolve the missing observation in each direction. Only a
    // participating survivor can carry either leg of the conversation.
    for state in ["P", "D"] {
        let mut inputs = forwarding_pair();
        let Input::Nxos { sections, .. } = inputs.last_mut().unwrap() else {
            unreachable!()
        };
        sections.get_mut("bundle_members").unwrap().0 =
            format!("30 Po30(SU) Eth LACP Eth1/1(P) Eth1/2({state})\n").into_bytes();
        let t = cut_vpc(inputs, &["link-down vpca:port-channel20"])
            .builder
            .build()
            .unwrap();
        let answer = run_reply(&t, "192.0.2.41");
        if state == "P" {
            check_orphan_path(&answer);
        } else {
            let paths = show(&answer);
            assert!(!paths.is_empty());
            assert!(paths.iter().all(|(k,p)|*k==VerdictKind::Drop && !has(p,"vpcb/port/port-channel1/out")),"{paths:?}");
            assert!(answer.replies.is_empty());
        }
    }
}

fn double_sided_vpc() -> Vec<Input> {
    let o = Opts {
        hsrp: false,
        ..Opts::default()
    };
    let mut inputs = Vec::new();
    for (n, name, peer, left, right, remote, domain) in [
        (2, "a1", "a2", "b1", "b2", "Ethernet1/20", "10"),
        (3, "a2", "a1", "b1", "b2", "Ethernet1/21", "10"),
        (4, "b1", "b2", "a1", "a2", "Ethernet1/20", "11"),
        (5, "b2", "b1", "a1", "a2", "Ethernet1/21", "11"),
    ] {
        let mut cfg = leaf(name, &format!("192.0.2.{n}"), &o)
            .replace("vpc domain 10", &format!("vpc domain {domain}"));
        cfg.push_str("interface Ethernet1/21\n  switchport\n  switchport mode trunk\n  switchport trunk allowed vlan 10\n  channel-group 20 mode active\n  no shutdown\n");
        let vpc = vpc_section().replace("\"10\"", &format!("\"{domain}\""));
        let mut up = UP.to_vec();
        up.push("Ethernet1/21");
        inputs.push(Input::Nxos {
            name: name.into(),
            config: cfg.into_bytes(),
            file: format!("{name}/config"),
            collected: Collected::default(),
            sections: sections(
                name,
                &[
                    ("Eth1/53", peer, "Ethernet1/53"),
                    ("Eth1/20", left, remote),
                    ("Eth1/21", right, remote),
                ],
                &up,
                &[("vpc", &vpc)],
            ),
        });
    }
    inputs
}

#[test]
fn the_4_member_cables_of_a_double_sided_vpc_join_both_pairs() {
    let ch = |name: &str| (name.to_string(), "port-channel20".to_string());
    let e = assemble(double_sided_vpc());
    for (local, far) in [(["a1", "a2"], ["b1", "b2"]), (["b1", "b2"], ["a1", "a2"])] {
        for name in local {
            assert_eq!(
                e.links.get(&ch(name)),
                Some(&far.map(ch).to_vec()),
                "{name}: {:?}",
                e.notes
            );
        }
    }
}

/// Two standalone switches joined by a 20 Gbit/s channel and a separate
/// trunk. A root cost of 1,500 separates 20 and 10 Gbit/s in long mode.
fn parallel_nxos_trunks(explicit: bool) -> Vec<Input> {
    [("vpca","vpcb",1),("vpcb","vpca",2)].into_iter().map(|(name,peer,id)| {
        let explicit = if explicit {"  spanning-tree vlan 10 cost 1000\n"} else {""};
        let config = format!("hostname {name}
feature interface-vlan
feature lldp
feature lacp
spanning-tree mode rapid-pvst
spanning-tree pathcost method long
vlan 10
interface Vlan10
  ip address 192.0.2.{id}/26
  no shutdown
interface port-channel1
  switchport
  switchport mode trunk
  switchport trunk allowed vlan 10
{explicit}  no shutdown
interface Ethernet1/1
  switchport
  switchport mode trunk
  switchport trunk allowed vlan 10
  channel-group 1 mode active
  no shutdown
interface Ethernet1/4
  switchport
  switchport mode trunk
  switchport trunk allowed vlan 10
  channel-group 1 mode active
  no shutdown
interface Ethernet1/2
  switchport
  switchport mode trunk
  switchport trunk allowed vlan 10
  spanning-tree vlan 10 cost 1500
  no shutdown
");
        let (root, po, other) = if id==1 {("This bridge is the root","Desg FWD","Desg FWD")}
            else {("Cost        1000\n             Port        4096 (port-channel1)","Root FWD","Altn BLK")};
        let tree = format!("VLAN0010
  Spanning tree enabled protocol rstp
  Root ID    Priority    32778
             Address     0000.5e00.5310
             {root}
  Bridge ID  Priority    32778  (priority 32768 sys-id-ext 10)
             Address     0000.5e00.53{id}0
Interface           Role Sts Cost      Prio.Nbr Type
------------------- ---- --- --------- -------- --------------------------------
Po1                 {po} 1000      128.4096   P2p
Eth1/2              {other} 1500      128.2      P2p
");
        let members = "Group Port-       Type     Protocol  Member Ports\n      Channel\n--------------------------------------------------------------------------------\n1     Po1(SU)     Eth      LACP      Eth1/1(P)    Eth1/4(P)\n";
        let mut sec=sections(name,&[("Eth1/1",peer,"Ethernet1/1"),("Eth1/2",peer,"Ethernet1/2"),("Eth1/4",peer,"Ethernet1/4")],
            &["Vlan10","port-channel1","Ethernet1/1","Ethernet1/2","Ethernet1/4"],
            &[("spanning_tree", &tree),("bundle_members",members),
                ("mac_table", r#"{"TABLE_mac_address":{"ROW_mac_address":[]}}"#)]);
        let interfaces=&mut sec.get_mut("interfaces").unwrap().0;
        let mut rows:serde_json::Value=serde_json::from_slice(interfaces).unwrap();
        for row in rows["TABLE_interface"]["ROW_interface"].as_array_mut().unwrap() {
            let kbps=if row["interface"]=="port-channel1"{20_000_000}else{10_000_000};
            row["eth_bw"]=kbps.into();
        }
        *interfaces=serde_json::to_vec(&rows).unwrap();
        Input::Nxos { name:name.into(), config:config.into_bytes(), file:format!("{name}/config"),
            collected:Collected {
                routes:vec![route(name)], links:vec![link(name,"Vlan10",&format!("00:00:5e:00:53:{id}0"))],
                neighbours:vec![arp(name,"Vlan10","192.0.2.43", LOOPED, 0)],
                ..Collected::default()
            }, sections:sec }
    }).collect()
}

#[test]
fn a_formerly_blocked_trunk_keeps_the_svi_only_after_the_new_election() {
    // Po1 costs 1000, Ethernet1/2 costs 1500 and was Altn BLK on vpcb.
    // Once Po1 is gone the independent cable is the only path to the root.
    for edit in [
        "link-down vpca:port-channel1",
        "link-down vpcb:port-channel1",
    ] {
        let e = cut_vpc(parallel_nxos_trunks(false), &[edit]);
        assert_eq!(e.spanning_tree.calculated, 1, "{edit} {:?}", e.notes);
        let t = e.builder.build().unwrap();
        let local = routed_by_b(&t, "192.0.2.2");
        assert_eq!(local.len(), 1, "{edit} {local:#?}");
        assert_eq!(local[0].0, VerdictKind::Deliver, "{edit} {local:#?}");
        let paths = routed_by_b(&t, "192.0.2.43");
        assert!(
            paths
                .iter()
                .any(|(_, steps)| has(steps, "vpcb/port/Ethernet1/2/out")),
            "{edit} {paths:#?}"
        );
        assert!(
            paths
                .iter()
                .all(|(_, steps)| !has(steps, "vpcb/port/port-channel1/out")),
            "{edit} {paths:#?}"
        );
    }
}

#[test]
fn a_single_10g_member_moves_the_nxos_root_port_only_for_automatic_cost() {
    for explicit in [false, true] {
        for edits in [
            vec![],
            vec!["link-down vpca:Ethernet1/4"],
            vec!["link-down vpcb:Ethernet1/4"],
        ] {
            let e = cut_vpc(parallel_nxos_trunks(explicit), &edits);
            let changed = !explicit && !edits.is_empty();
            if changed {
                assert_eq!(
                    e.spanning_tree.calculated, 1,
                    "{:?} {:?}",
                    e.spanning_tree, e.notes
                );
            }
            let t = e.builder.build().unwrap();
            let steps: Vec<_> = routed_by_b(&t, "192.0.2.43")
                .into_iter()
                .flat_map(|b| b.1)
                .collect();
            assert_eq!(
                has(&steps, "vpcb/port/port-channel1/out"),
                !changed,
                "{steps:?}"
            );
            assert_eq!(
                has(&steps, "vpcb/port/Ethernet1/2/out"),
                changed,
                "{steps:?}"
            );
        }
    }
}

#[test]
fn the_two_ends_of_a_double_sided_vpc_cable_remove_the_same_leg() {
    let po = |d: &str| (d.to_owned(), "port-channel20".to_owned());
    let member = |d: &str, n: u8| (d.to_owned(), format!("Ethernet1/{n}"));
    let inputs = double_sided_vpc();
    let base = assemble(inputs.clone());
    for d in ["a1", "a2", "b1", "b2"] {
        for p in [20, 21] {
            assert!(
                base.member_links.contains_key(&member(d, p)),
                "{:?}",
                base.notes
            );
        }
    }
    for endpoint in ["a1", "b1"] {
        let edit = format!("link-down {endpoint}:Ethernet1/20");
        let e = cut_vpc(inputs.clone(), &[&edit]);
        for (local, far) in [("a1", "b2"), ("b1", "a2")] {
            assert_eq!(e.links[&po(local)], [po(far)], "{:?}", e.notes);
            assert!(!e.channels.contains_key(&member(local, 20)));
            assert_eq!(e.channels[&member(local, 21)], "port-channel20");
        }
        assert_eq!(e.links[&po("b2")].len(), 2);
        assert_eq!(e.links[&po("a2")].len(), 2);
    }
    // A logical LLDP port ID still proves the aggregate adjacency, but
    // cannot identify the physical member at the far end of this cable.
    let mut partial = inputs;
    for input in &mut partial {
        let Input::Nxos { name, sections, .. } = input else {
            unreachable!()
        };
        if name != "a1" && name != "b1" {
            continue;
        }
        let lldp = &mut sections.get_mut("lldp").unwrap().0;
        *lldp = String::from_utf8_lossy(lldp)
            .replacen(
                "\"port_id\":\"Ethernet1/20\"",
                "\"port_id\":\"port-channel20\"",
                1,
            )
            .into_bytes();
    }
    let e = assemble(partial);
    for d in ["a1", "b1"] {
        assert!(!e.member_links.contains_key(&member(d, 20)));
        assert!(e.member_links.contains_key(&member(d, 21)));
        assert_eq!(e.links[&po(d)].len(), 2);
        assert!(
            e.notes[d]
                .iter()
                .any(|n| n.contains("member Ethernet1/20 has no confirmed far member")),
            "{:?}",
            e.notes
        );
    }
}

fn gateway_inputs() -> Vec<Input> {
    let o = Opts {
        acc_routed: true,
        ..Opts::default()
    };
    let mut inputs = paired_inputs();
    for input in &mut inputs {
        let Input::Nxos {
            name,
            config,
            sections,
            collected,
            ..
        } = input
        else {
            unreachable!()
        };
        if name == "acc1" {
            *config = format!("{ACC1_ROUTED}interface Ethernet1/3\n  no switchport\n  ip address 198.51.100.1/30\n  no shutdown\nip route 0.0.0.0/0 192.0.2.1\n").into_bytes();
            *collected = Collected {
                links: vec![
                    link(name, "port-channel30", "00:00:5e:00:53:30"),
                    link(name, "Ethernet1/3", "00:00:5e:00:53:31"),
                ],
                routes: vec![
                    RouteRow {
                        interface: Some("port-channel30".into()),
                        ..route(name)
                    },
                    RouteRow {
                        prefix: "198.51.100.0/30".into(),
                        interface: Some("Ethernet1/3".into()),
                        ..route(name)
                    },
                    RouteRow {
                        prefix: "0.0.0.0/0".into(),
                        protocol: "static".into(),
                        next_hop: Some("192.0.2.1".into()),
                        interface: Some("port-channel30".into()),
                        distance: Some(1),
                        ..route(name)
                    },
                ],
                neighbours: vec![arp(
                    name,
                    "port-channel30",
                    "192.0.2.1",
                    "00:00:0c:9f:f0:0a",
                    0,
                )],
                ..Collected::default()
            };
        } else {
            let (svi, role, root, po1, bid) = if name == "vpca" {
                (
                    "192.0.2.2",
                    "Active",
                    "This bridge is the root",
                    "Desg FWD",
                    "0000.5e00.531a",
                )
            } else {
                (
                    "192.0.2.3",
                    "Standby",
                    "Cost        2\n             Port        4096 (port-channel1)",
                    "Root FWD",
                    "0000.5e00.531b",
                )
            };
            *config =
                format!("spanning-tree mode rapid-pvst\n{}", leaf(name, svi, &o)).into_bytes();
            let tree = format!(
                "VLAN0010\n  Spanning tree enabled protocol rstp\n  Root ID    Priority    32778\n             Address     0000.5e00.531a\n             {root}\n  Bridge ID  Priority    32778  (priority 32768 sys-id-ext 10)\n             Address     {bid}\nInterface           Role Sts Cost      Prio.Nbr Type\n------------------- ---- --- --------- -------- --------------------------------\nPo1                 {po1} 2         128.4096   P2p\nPo20                Desg FWD 2         128.4115   P2p\nEth1/5              Desg FWD 2         128.5      P2p\n"
            );
            sections.insert(
                "spanning_tree".into(),
                (tree.into_bytes(), format!("{name}/spanning_tree")),
            );
            let interfaces = &mut sections.get_mut("interfaces").unwrap().0;
            let mut rows: serde_json::Value = serde_json::from_slice(interfaces).unwrap();
            for row in rows["TABLE_interface"]["ROW_interface"]
                .as_array_mut()
                .unwrap()
            {
                row["eth_bw"] = 10_000_000.into();
            }
            *interfaces = serde_json::to_vec(&rows).unwrap();
            sections.insert(
                "hsrp".into(),
                (hsrp(role, true).into_bytes(), format!("{name}/hsrp")),
            );
        }
    }
    inputs
}

fn gateway_probe(t: &Twin, dst: &str) -> Answer {
    let h = Header::request(ip("198.51.100.2"), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    Executor::new(t)
        .run(&Query::path(t, &h).with_ingress("acc1", "Ethernet1/3"))
        .unwrap()
}

#[test]
fn the_loss_of_both_vpc_gateways_cannot_turn_the_virtual_ip_into_an_exit() {
    let inputs = bundled_pair(gateway_inputs(), true);
    let a = "device-down vpca";
    let b = "device-down vpcb";
    let loss_a = "link-down vpca:port-channel20";
    let loss_b = "link-down vpcb:port-channel20";
    for edits in [
        vec![],
        vec![a],
        vec![b],
        vec![loss_a],
        vec![loss_b],
        vec![a, b],
        vec![b, a],
        vec![loss_a, loss_b],
        vec![loss_b, loss_a],
        vec![],
    ] {
        let estate = cut_vpc(inputs.clone(), &edits);
        let port = ("acc1".into(), "port-channel30".into());
        let peers = estate.links.get(&port).map_or(0, Vec::len);
        let expected = ["vpca", "vpcb"]
            .into_iter()
            .filter(|dev| !edits.iter().any(|e| e.contains(dev)))
            .collect::<BTreeSet<_>>();
        let observed = estate
            .links
            .get(&port)
            .into_iter()
            .flatten()
            .map(|(dev, port)| {
                assert_eq!(port, "port-channel20");
                dev.as_str()
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(observed, expected, "{edits:?}");
        assert_eq!(peers, 2 - edits.len(), "{edits:?} {:?}", estate.notes);
        let t = estate.builder.build().unwrap();
        let local = gateway_probe(&t, "198.51.100.1");
        assert_eq!(
            local.branches().next().unwrap().verdict.kind(),
            VerdictKind::Deliver
        );
        let remote = gateway_probe(&t, "10.9.9.9");
        assert!(remote.replies.is_empty(), "{edits:?}");
        let branches = show(&remote);
        assert_eq!(branches.len(), peers.max(1), "{edits:?} {branches:?}");
        let mut routed = BTreeSet::new();
        for (verdict, steps) in branches {
            let names = ["vpca", "vpcb"]
                .into_iter()
                .filter(|dev| has(&steps, &format!("{dev}/route")))
                .collect::<Vec<_>>();
            assert_eq!(names.len(), usize::from(peers > 0), "{edits:?} {steps:?}");
            routed.extend(names);
            assert_eq!(verdict, VerdictKind::Drop, "{edits:?} {steps:?}");
            assert_eq!(
                has(&steps, "acc1/out/port-channel30"),
                peers > 0,
                "{edits:?} {steps:?}"
            );
        }
        assert_eq!(routed, expected, "{edits:?}");
    }
}

#[test]
fn missing_peer_link_stp_cannot_certify_hsrp_across_a_routed_vpc_access_link() {
    let mut inputs = bundled_pair(gateway_inputs(), true);
    for input in &mut inputs {
        if let Input::Nxos { name, sections, .. } = input
            && name != "acc1"
        {
            assert!(sections.remove("spanning_tree").is_some());
        }
    }
    // Without spanning-tree evidence on the peer-link Po1, the routed
    // access port-channel30 cannot bridge HSRP between vpca and vpcb.
    // Losing vpca therefore leaves vpcb's HSRP election Unknown rather
    // than silently assuming vpca was in its broadcast domain.
    let t = cut_vpc(inputs, &["device-down vpca"])
        .builder
        .build()
        .unwrap();
    let vip = gateway_probe(&t, "192.0.2.1");
    assert_eq!(
        vip.single_summary().unwrap().kind(),
        Some(VerdictKind::Unknown),
        "{:#?}",
        show(&vip)
    );
    assert!(
        show(&vip)
            .iter()
            .any(|(_, steps)| has(steps, "HSRP group 10")),
        "{:#?}",
        show(&vip)
    );
    let paths = show(&vip);
    assert_eq!(paths.len(), 2, "{paths:?}");
    for terminal in [
        "vpcb/port/Ethernet1/5/out no known host or link",
        "Vlan10: HSRP group 10: active router not known after a layer changes the group: no router of the twin is active in the collected state",
    ] {
        assert_eq!(
            paths
                .iter()
                .filter(|(k, p)| *k == VerdictKind::Unknown && p.last().unwrap().contains(terminal))
                .count(),
            1,
            "{paths:?}"
        );
    }
    assert!(vip.replies.is_empty());
    let t = cut_vpc(bundled_pair(gateway_inputs(), true), &["device-down vpca"])
        .builder
        .build()
        .unwrap();
    let recovered = gateway_probe(&t, "192.0.2.1");
    assert_eq!(
        recovered.single_summary().unwrap().kind(),
        Some(VerdictKind::Deliver),
        "{:?}",
        show(&recovered)
    );
    assert!(show(&recovered).iter().all(|(_, p)| has(p, "vpcb/route")));
}

fn orphan_packet(t: &Twin, ingress: &str) -> Answer {
    let h = Header::request(ip("192.0.2.41"), ip("192.0.2.40"), PROTO_TCP)
        .with_src_port(443)
        .with_dst_port(40000);
    Executor::new(t)
        .run(
            &Query::path(t, &h)
                .with_ingress("vpca", ingress)
                .without_reply(),
        )
        .unwrap()
}

fn from_orphan(inputs: Vec<Input>, edits: &[&str]) -> Answer {
    let t = cut_vpc(inputs, edits).builder.build().unwrap();
    orphan_packet(&t, "Ethernet1/5")
}

// Keep the sender's own ARP cache even when neither switch knows
// the location of the destination. Inject the identical Ethernet frame
// at the same ingress as the normal endpoint resolution.
fn from_bound_orphan(inputs: Vec<Input>, edits: &[&str]) -> Answer {
    use rsim_core::{Prefix, PrefixTable, SourceSpan, TriePrefixTable};
    use rsim_functions::{HostMac, HostResolution, Meta};
    let mut builder = cut_vpc(inputs, edits).builder;
    let mut hosts = TriePrefixTable::new();
    for (addr, mac, file) in [
        ("192.0.2.41", ORPHAN, "orphan/interface"),
        ("192.0.2.40", HOST, "orphan/arp"),
    ] {
        hosts.insert(
            Prefix::host(ip(addr)),
            HostMac {
                mac: mac.parse().unwrap(),
                spans: vec![SourceSpan::line(file, 1)],
            },
        );
    }
    builder.add(HostResolution {
        meta: Meta::new("vpca/bound", "vpca", &rsim_ingest::nxos::profile()),
        interface: "bound".into(),
        hosts,
        local: vec![Prefix::new(ip("192.0.2.41"), 26)],
        gateway: Vec::new(),
        next: "vpca/port/Ethernet1/5/in".into(),
    });
    orphan_packet(&builder.build().unwrap(), "bound")
}

#[test]
fn a_vpc_destination_floods_when_neither_member_survives() {
    let both = [
        "link-down vpca:port-channel20",
        "link-down vpcb:port-channel20",
    ];
    let inputs = observed_vpc_tree("vpca", true);
    let mut empty = inputs.clone();
    for input in &mut empty[..2] {
        let Input::Nxos { collected, .. } = input else {
            unreachable!()
        };
        collected.macs.retain(|r| r.mac != HOST);
    }
    let paths = show(&from_bound_orphan(inputs.clone(), &both));
    assert_eq!(paths, show(&from_bound_orphan(empty.clone(), &both)));
    let unresolved = show(&from_orphan(empty.clone(), &both));
    assert_eq!(unresolved.len(), 1);
    assert_eq!(unresolved[0].0, VerdictKind::Unknown);
    assert!(has(&unresolved[0].1, "no MAC of the local destination"));
    // Neither SVI owns c4. Ingress A:5 is excluded from its own flood.
    // B:5 is a different, live access port with no far-end observation.
    let copies = |paths: &[(VerdictKind, Vec<String>)]| {
        let mut leaves = Vec::new();
        for (verdict, steps) in paths {
            assert!(!has(steps, "no egress function"), "{steps:#?}");
            assert!(!has(steps, "/port/port-channel20/out"), "{steps:#?}");
            assert!(
                has(steps, "vpca/mac broadcast or unknown MAC"),
                "{steps:#?}"
            );
            let peer = has(steps, "vpca/flood flood copy to port port-channel1,");
            let edge = has(steps, "vpcb/port/Ethernet1/5/out");
            if edge {
                assert!(peer, "{steps:#?}");
                if *verdict == VerdictKind::Unknown {
                    assert!(has(steps, "no known host or link on port Ethernet1/5"));
                    assert!(has(
                        steps,
                        "vpcb/flood-peer flood copy to port Ethernet1/5,"
                    ));
                }
            } else {
                assert!(has(steps, "flood copy to port svi/Vlan10,"), "{steps:#?}");
            }
            leaves.push(((peer, edge), *verdict));
        }
        leaves.sort_by_key(|r| r.0);
        leaves
    };
    let svis = [
        ((false, false), VerdictKind::Drop),
        ((true, false), VerdictKind::Drop),
    ];
    let with_edge = |kind| [svis[0], svis[1], ((true, true), kind)];
    assert_eq!(
        copies(&paths),
        with_edge(VerdictKind::Unknown),
        "{paths:#?}"
    );
    let closed = [both[0], both[1], "link-down vpcb:Ethernet1/5"];
    assert_eq!(
        copies(&show(&from_bound_orphan(empty.clone(), &closed))),
        svis
    );
    // A separate capture resolves c4 at the surviving B access port.
    // Remove the previous access-switch sighting before moving the host.
    let mut moved = empty.clone();
    for input in &mut moved {
        let Input::Nxos {
            name, collected, ..
        } = input
        else {
            unreachable!()
        };
        collected.macs.retain(|row| row.mac != HOST);
        if name == "vpcb" {
            collected.macs.push(mac_row(name, HOST, "Eth1/5", 3));
        }
    }
    let reached = show(&from_bound_orphan(moved, &both));
    // A floods to its SVI and the peer link. B now has a *known*
    // unicast destination, so it emits no second SVI copy.
    assert_eq!(
        copies(&reached),
        [svis[0], ((true, true), VerdictKind::Deliver)],
        "{reached:#?}"
    );
    assert!(reached.iter().any(|(v, s)| *v == VerdictKind::Deliver
        && has(s, "vpcb/mac-peer 00:00:5e:00:53:c4 on port Ethernet1/5")));
    assert_eq!(paths, show(&from_bound_orphan(empty, &both)));
    let restored = show(&from_orphan(inputs, &[]));
    assert_eq!(restored.len(), 1, "{restored:#?}");
    assert_eq!(restored[0].0, VerdictKind::Deliver, "{restored:#?}");
    assert!(
        has(&restored[0].1, "vpca/port/port-channel20/out"),
        "{restored:#?}"
    );
}

/// Both chassis run STP on the peer link. The primary alone advertises
/// the downstream BPDU. A is the STP root even when B is vPC primary.
fn observed_vpc_tree(primary: &str, roles: bool) -> Vec<Input> {
    let mut inputs = forwarding_pair();
    for input in &mut inputs {
        let Input::Nxos {
            name,
            config,
            sections,
            ..
        } = input
        else {
            unreachable!()
        };
        if name == "acc1" {
            *config = String::from_utf8_lossy(config)
                .replace(
                    "interface port-channel30\n",
                    "interface port-channel30\n  spanning-tree vlan 10 cost 2\n",
                )
                .into_bytes();
            let cost = if primary == "vpca" { 2 } else { 4 };
            let tree = format!(
                "VLAN0010
  Spanning tree enabled protocol rstp
  Root ID    Priority    32778
             Address     0000.5e00.531a
             Cost        {cost}
             Port        4125 (port-channel30)
  Bridge ID  Priority    32778  (priority 32768 sys-id-ext 10)
             Address     0000.5e00.531c
Interface           Role Sts Cost      Prio.Nbr Type
------------------- ---- --- --------- -------- --------------------------------
Po30                Root FWD 2         128.4125   P2p
Eth1/3              Desg FWD 2         128.3      P2p Edge
"
            );
            sections.insert(
                "spanning_tree".into(),
                (tree.into_bytes(), "acc1/spanning_tree".into()),
            );
        } else {
            if roles {
                let vpc = &mut sections.get_mut("vpc").unwrap().0;
                let mut status: serde_json::Value = serde_json::from_slice(vpc).unwrap();
                status["vpc-role"] = if name == primary {
                    "primary"
                } else {
                    "secondary"
                }
                .into();
                *vpc = status.to_string().into_bytes();
            }
            let tree = &mut sections.get_mut("spanning_tree").unwrap().0;
            *tree = String::from_utf8_lossy(tree)
                .replace("128.5      P2p\n", "128.5      P2p Edge\n")
                .into_bytes();
        }
    }
    inputs
}

#[test]
fn the_vpc_primary_controls_the_logical_port_even_after_losing_its_local_cable() {
    use rsim_ingest::scenario::{Layer, SourcePatch};
    // A:Po20 fails. Changing the downstream cost forces an election.
    // The active data leg is always on B. The expected root cost after
    // the edit is 3 via A or 5 via B, independent of device order.
    let loss = Layer::parse("link-down vpca:port-channel20").unwrap();
    let cost = Layer::Source(SourcePatch::MergeSnippet {
        device: "acc1".into(),
        section: "config".into(),
        text: "interface port-channel30\n  spanning-tree vlan 10 cost 3\n".into(),
    });
    let packet = Header::request(ip("192.0.2.41"), ip("192.0.2.40"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    for (primary, roles, distance) in [("vpca", true, 3), ("vpcb", true, 5), ("vpcb", false, 5)] {
        let mut inputs = observed_vpc_tree(primary, roles);
        if primary == "vpcb" {
            inputs.reverse();
        }
        for layers in [
            vec![cost.clone()],
            vec![cost.clone(), loss.clone()],
            vec![loss.clone(), cost.clone()],
            vec![cost.clone()],
        ] {
            let e = rsim_test_support::delta::assemble_scenario(
                inputs.clone(),
                &BTreeMap::new(),
                &BTreeMap::new(),
                &layers,
            )
            .unwrap();
            assert!(
                e.spanning_tree.calculated > 0,
                "{primary} {roles} {:?} {:?}",
                e.spanning_tree,
                e.notes
            );
            assert_eq!(
                e.spanning_tree.unresolved, 0,
                "{primary} {roles} {:?}",
                e.notes
            );
            let t = e.builder.build().unwrap();
            let answer = Executor::new(&t)
                .run(&Query::path(&t, &packet).with_ingress("vpca", "Ethernet1/5"))
                .unwrap();
            let paths = show(&answer);
            let delivered = answer
                .branches()
                .find(|b| b.verdict.kind() == VerdictKind::Deliver)
                .unwrap_or_else(|| panic!("{primary} {roles} {paths:#?}"));
            let trace = &paths[delivered.index].1;
            assert!(
                has(trace, &format!("cost {distance}, designated by")),
                "{primary} {trace:#?}"
            );
            if layers.len() == 2 {
                assert!(
                    has(trace, "vpca/mac 00:00:5e:00:53:c4 on port port-channel1"),
                    "{trace:#?}"
                );
                assert!(has(trace, "vpcb/port/port-channel20/out"), "{trace:#?}");
                assert!(!has(trace, "vpca/port/port-channel20/out"), "{trace:#?}");
            }
            let reply = answer.reply_of(delivered.index).unwrap();
            assert!(
                reply
                    .branches()
                    .any(|b| b.verdict.kind() == VerdictKind::Deliver
                        && reply.runs[b.run].return_target(b.end)
                            == rsim_engine::ReturnTarget::Sender),
                "{:#?}",
                show(reply)
            );
        }
    }
}

#[test]
fn a_unique_observed_sender_cost_resolves_contradictory_vpc_roles() {
    use rsim_ingest::scenario::{Layer, SourcePatch};
    // Both switches claim primary. A advertises cost zero, B advertises
    // two. The observed root path at acc1 cost four over a cost-two
    // interface. Only B could have advertised the selected vector.
    let mut inputs = observed_vpc_tree("vpcb", true);
    let Input::Nxos { sections, .. } = &mut inputs[0] else {
        unreachable!()
    };
    let raw = &mut sections.get_mut("vpc").unwrap().0;
    *raw = String::from_utf8_lossy(raw)
        .replace("secondary", "primary")
        .into_bytes();
    for input in &inputs {
        let Input::Nxos { name, sections, .. } = input else {
            unreachable!()
        };
        if name == "acc1" {
            let tree = String::from_utf8_lossy(&sections["spanning_tree"].0);
            assert!(
                tree.contains("Cost        4") && tree.contains("Po30                Root FWD 2"),
                "{tree}"
            );
        } else {
            let status: serde_json::Value = serde_json::from_slice(&sections["vpc"].0).unwrap();
            assert_eq!(status["vpc-role"], "primary", "{name}");
        }
    }
    let layers = [Layer::Source(SourcePatch::MergeSnippet {
        device: "acc1".into(),
        section: "config".into(),
        text: "interface port-channel30\n  spanning-tree vlan 10 cost 3\n".into(),
    })];
    let e = rsim_test_support::delta::assemble_scenario(
        inputs,
        &BTreeMap::new(),
        &BTreeMap::new(),
        &layers,
    )
    .unwrap();
    assert!(e.spanning_tree.calculated > 0);
    assert_eq!(e.spanning_tree.unresolved, 0);
    let t = e.builder.build().unwrap();
    let a = run_reply(&t, "192.0.2.41");
    let paths = show(&a);
    assert!(
        paths
            .iter()
            .any(|(k, steps)| *k == VerdictKind::Deliver && has(steps, "cost 5, designated by")),
        "{paths:#?}"
    );
}

#[test]
fn an_unread_member_role_cannot_validate_a_learned_vpc_destination() {
    // Po1 is forwarding. Neither chassis reports a VLAN 10 role for
    // Po20. The previous destination row on B can outlive a block.
    // The local miss on A floods, the known lookup on B must still
    // check the forwarding role of the surviving member.
    let complete = forwarding_pair();
    let loss = ["link-down vpca:port-channel20"];
    let mut missing = complete.clone();
    for input in &mut missing[..2] {
        let Input::Nxos { sections, .. } = input else {
            unreachable!()
        };
        let raw = &mut sections.get_mut("spanning_tree").unwrap().0;
        *raw = String::from_utf8_lossy(raw)
            .lines()
            .filter(|s| !s.starts_with("Po20 "))
            .collect::<Vec<_>>()
            .join("\n")
            .into_bytes();
    }
    let paths = show(&from_orphan(missing, &loss));
    assert!(
        paths.iter().any(|(k, steps)| *k == VerdictKind::Unknown
            && has(steps, "vpca/mac broadcast or unknown MAC")
            && has(steps, "vpcb/port/port-channel20/stp-out")),
        "{paths:#?}"
    );
    assert!(
        paths.iter().all(|(k, _)| *k != VerdictKind::Deliver),
        "{paths:#?}"
    );
    let restored = show(&from_orphan(complete, &loss));
    assert_eq!(restored.len(), 1, "{restored:#?}");
    assert_eq!(restored[0].0, VerdictKind::Deliver);
}

#[test]
fn a_learned_vpc_mac_moves_only_to_a_peer_forwarding_its_vlan() {
    let loss = ["link-down vpca:port-channel20"];
    let inputs = forwarding_pair();
    let answer = from_orphan(inputs.clone(), &loss);
    let paths = show(&answer);
    assert_eq!(paths.len(), 1, "{paths:#?}");
    assert_eq!(paths[0].0, VerdictKind::Deliver, "{paths:#?}");
    assert!(
        has(
            &paths[0].1,
            "vpca/mac 00:00:5e:00:53:c4 on port port-channel1"
        ),
        "{paths:#?}"
    );
    assert!(
        has(&paths[0].1, "vpcb/port/port-channel20/out"),
        "{paths:#?}"
    );
    let branch = answer.branches().next().unwrap();
    let step = branch
        .steps
        .iter()
        .find(|s| s.function.as_str() == "vpca/mac")
        .unwrap();
    for dev in ["vpca", "vpcb"] {
        assert!(
            step.provenance
                .iter()
                .any(|sp| sp.file.as_ref() == format!("{dev}/spanning_tree")),
            "{step:#?}"
        );
    }
    for blocked in [false, true] {
        let mut altered = inputs.clone();
        let Input::Nxos {
            config, sections, ..
        } = &mut altered[1]
        else {
            unreachable!()
        };
        if blocked {
            let tree = &mut sections.get_mut("spanning_tree").unwrap().0;
            *tree = String::from_utf8_lossy(tree)
                .replace(
                    "Po20                Desg FWD",
                    "Po20                Altn BLK",
                )
                .into_bytes();
        } else {
            *config = String::from_utf8_lossy(config)
                .replace("allowed vlan 10\n  vpc 20", "allowed vlan 1\n  vpc 20")
                .into_bytes();
        }
        let paths = show(&from_orphan(altered, &loss));
        assert!(
            paths.iter().any(|(_, steps)| has(steps, "vpcb/mac-peer")),
            "{paths:#?}"
        );
        for (verdict, steps) in &paths {
            assert!(
                has(steps, "vpca/mac broadcast or unknown MAC"),
                "{steps:#?}"
            );
            // A learned hit on B still has to pass its egress gates.
            // The final VLAN check runs inside the port function.
            assert!(!has(steps, "leave port port-channel20"), "{steps:#?}");
            assert!(!has(steps, "acc1/"), "{steps:#?}");
            if has(steps, "vpcb/mac-peer") {
                assert_eq!(*verdict, VerdictKind::Drop, "{steps:#?}");
                let why = if blocked {
                    "spanning tree blocks port port-channel20"
                } else {
                    "bridge domain vpcb/vlan10 not on port port-channel20"
                };
                assert!(has(steps, why), "{steps:#?}");
            }
        }
    }
    let mut fixed = inputs;
    for input in &mut fixed[..2] {
        let Input::Nxos { collected, .. } = input else {
            unreachable!()
        };
        let row = collected.macs.iter_mut().find(|r| r.mac == HOST).unwrap();
        row.kind = Some("static".into());
    }
    let static_paths = show(&from_orphan(fixed, &loss));
    assert_eq!(static_paths.len(), 1, "{static_paths:#?}");
    assert_eq!(static_paths[0].0, VerdictKind::Drop, "{static_paths:#?}");
    assert!(
        has(&static_paths[0].1, "vpca/mac-static-down/port-channel20"),
        "{static_paths:#?}"
    );
}

#[test]
fn reaching_the_active_virtual_ip_requires_a_surviving_access_member() {
    // The second cable fails. The remote VIP is still local on vpca,
    // which has only the connected /26 and no route back to 198.51.100.2.
    let complete = bundled_pair(gateway_inputs(), true);
    let down = observed_without_a(complete.clone(), true);
    check_access_members(&complete, true);
    check_access_members(&down, false);
    for (inputs, reachable) in [(complete.clone(), true), (down, false), (complete, true)] {
        let t = cut_vpc(inputs, &["link-down vpcb:port-channel20"])
            .builder
            .build()
            .unwrap();
        let vip = gateway_probe(&t, "192.0.2.1");
        let branches = show(&vip);
        assert_eq!(branches.len(), 1, "{branches:#?}");
        let (kind, steps) = &branches[0];
        assert_eq!(
            has(steps, "acc1/out/port-channel30"),
            reachable,
            "{steps:#?}"
        );
        if reachable {
            assert_eq!(*kind, VerdictKind::Deliver, "{steps:#?}");
            assert!(has(steps, "vpca/route"), "{steps:#?}");
            let reply = vip.reply_of(0).expect("reply from the active gateway");
            let paths = show(reply);
            assert_eq!(paths.len(), 1, "{paths:#?}");
            assert_eq!(paths[0].0, VerdictKind::Drop, "{paths:#?}");
            assert!(has(&paths[0].1, "vpca/route no route"), "{paths:#?}");
        } else {
            assert_eq!(*kind, VerdictKind::Drop, "{steps:#?}");
            assert!(vip.replies.is_empty());
        }
        let remote = gateway_probe(&t, "10.9.9.9");
        assert_eq!(
            remote.single_summary().unwrap().kind(),
            Some(VerdictKind::Drop),
            "{:#?}",
            show(&remote)
        );
        assert!(remote.replies.is_empty());
        let local = gateway_probe(&t, "198.51.100.1");
        assert_eq!(
            local.single_summary().unwrap().kind(),
            Some(VerdictKind::Deliver)
        );
    }
}

#[test]
fn an_unread_vpc_member_can_change_vip_delivery_without_changing_the_remote_drop() {
    // Keep the original capture without either LACP read. The remaining
    // interface has carrier. It may have joined Po30 or been suspended.
    for (lost, peer, member, row) in [
        ("device-down vpca", "vpcb", "Ethernet1/2", 3),
        ("device-down vpcb", "vpca", "Ethernet1/1", 2),
        ("link-down vpca:port-channel20", "vpcb", "Ethernet1/2", 3),
        ("link-down vpcb:port-channel20", "vpca", "Ethernet1/1", 2),
    ] {
        let t = cut_vpc(gateway_inputs(), &[lost]).builder.build().unwrap();
        let local = gateway_probe(&t, "198.51.100.1");
        assert_eq!(
            local.single_summary().unwrap().kind(),
            Some(VerdictKind::Deliver)
        );
        assert_eq!(local.branch_count(), 1);
        for dst in ["10.9.9.9", "192.0.2.1"] {
            // Only vpca is the observed owner of the virtual address.
            if dst == "192.0.2.1" && lost != "link-down vpcb:port-channel20" {
                continue;
            }
            let a = gateway_probe(&t, dst);
            let paths = show(&a);
            let vip = dst == "192.0.2.1";
            let summary = a.single_summary().unwrap();
            if vip {
                assert!(
                    matches!(summary.verdict(), Some(Verdict::Unknown(r))
                    if r.code == ReasonCode::SelectionNotCollected),
                    "{lost}: {paths:#?}"
                );
            } else {
                assert_eq!(
                    summary.kind(),
                    Some(VerdictKind::Drop),
                    "{lost}: {paths:#?}"
                );
            }
            assert_eq!(paths.len(), 2, "{lost}: {paths:#?}");
            assert_eq!(a.replies.len(), usize::from(vip));
            let mut cases = BTreeSet::new();
            for b in a.branches() {
                let steps = &paths[b.index].1;
                let via_peer = has(steps, "acc1/out/port-channel30");
                assert!(cases.insert(via_peer), "{lost}: {paths:#?}");
                let choice = b
                    .steps
                    .iter()
                    .find(|step| {
                        step.alternative
                            .as_ref()
                            .is_some_and(|alt| alt.kind == AlternativeKind::Candidate)
                    })
                    .expect("membership is an uncertain selection, not ECMP");
                let alt = choice.alternative.as_ref().unwrap();
                assert_eq!(alt.count, 2);
                assert!(
                    choice
                        .provenance
                        .contains(&rsim_core::SourceSpan::row("acc1/interfaces", row)),
                    "{lost}: {choice:?}"
                );
                assert!(
                    choice.reason.detail.contains(member) || alt.label.contains(member),
                    "{lost}: {choice:?}"
                );
                assert_eq!(
                    has(steps, &format!("{peer}/route")),
                    via_peer,
                    "{lost}: {steps:#?}"
                );
                if vip && via_peer {
                    assert_eq!(b.verdict.kind(), VerdictKind::Deliver);
                    let reply = a.reply_of(b.index).expect("only the VIP owner replies");
                    assert_eq!(
                        reply.single_summary().unwrap().kind(),
                        Some(VerdictKind::Drop)
                    );
                } else {
                    assert_eq!(b.verdict.kind(), VerdictKind::Drop);
                    assert!(a.reply_for(&b).is_none());
                    if via_peer {
                        assert_eq!(b.steps.last().unwrap().reason.code, ReasonCode::NoRoute);
                    }
                }
            }
        }
    }
}

fn floating_default() -> Vec<Input> {
    let mut inputs = gateway_inputs();
    let Input::Nxos {
        name,
        config,
        sections,
        collected,
        ..
    } = inputs.last_mut().unwrap()
    else {
        unreachable!()
    };
    assert_eq!(name, "acc1");
    config.extend_from_slice(
        b"interface Ethernet1/9\n  no switchport\n  ip address 198.51.100.5/30\n  no shutdown\nip route 0.0.0.0/0 198.51.100.6 200\n",
    );
    let bytes = &mut sections.get_mut("interfaces").unwrap().0;
    let mut state: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    state["TABLE_interface"]["ROW_interface"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({"interface":"Ethernet1/9","admin_state":"up","state":"up"}));
    *bytes = serde_json::to_vec(&state).unwrap();
    collected
        .links
        .push(link(name, "Ethernet1/9", "00:00:5e:00:53:39"));
    collected.routes.push(RouteRow {
        prefix: "198.51.100.4/30".into(),
        interface: Some("Ethernet1/9".into()),
        ..route(name)
    });
    inputs
}

#[test]
fn a_backup_default_prevents_treating_an_uncertain_channel_as_a_pure_miss() {
    // The failed primary can reach the leaf only when the member joined.
    // The backup lacks an ARP row. Keep this gap on Ethernet1/9 alone.
    let inputs = floating_default();
    let t = cut_vpc(inputs, &["link-down vpca:port-channel20"])
        .builder
        .build()
        .unwrap();
    let remote = gateway_probe(&t, "10.9.9.9");
    assert_eq!(
        remote.single_summary().unwrap().kind(),
        Some(VerdictKind::Unknown),
        "{:#?}",
        show(&remote)
    );
    let paths = show(&remote);
    assert_eq!(paths.len(), 2, "{paths:#?}");
    assert!(
        paths
            .iter()
            .any(|(verdict, steps)| *verdict == VerdictKind::Drop
                && has(steps, "vpcb/route no route")),
        "{paths:#?}"
    );
    assert!(
        paths
            .iter()
            .any(|(verdict, steps)| *verdict == VerdictKind::Unknown
                && has(steps, "198.51.100.6 on Ethernet1/9")),
        "{paths:#?}"
    );
    let local = gateway_probe(&t, "198.51.100.1");
    assert_eq!(
        local.single_summary().unwrap().kind(),
        Some(VerdictKind::Deliver)
    );
}

#[test]
fn an_unread_member_falls_back_to_the_covering_discard_only_for_its_partition() {
    // The leaf has no route to 10.9.9.9. The floating default instead
    // discards at acc1. A separately installed host route always wins.
    let mut inputs = gateway_inputs();
    let Input::Nxos {
        name,
        config,
        collected,
        ..
    } = inputs.last_mut().unwrap()
    else {
        unreachable!()
    };
    *config = String::from_utf8(config.clone())
        .unwrap()
        .replace(
            "ip route 0.0.0.0/0 192.0.2.1",
            "ip route 10.9.9.0/24 192.0.2.1\nip route 0.0.0.0/0 Null0\nip route 10.9.9.8/32 Null0",
        )
        .into_bytes();
    collected.routes.last_mut().unwrap().prefix = "10.9.9.0/24".into();
    for prefix in ["0.0.0.0/0", "10.9.9.8/32"] {
        collected.routes.push(RouteRow {
            prefix: prefix.into(),
            protocol: "static".into(),
            interface: Some("Null0".into()),
            distance: Some(1),
            ..route(name)
        });
    }
    for (cut, peer) in [("vpca", "vpcb"), ("vpcb", "vpca")] {
        let t = cut_vpc(
            inputs.clone(),
            &[&format!("link-down {cut}:port-channel20")],
        )
        .builder
        .build()
        .unwrap();
        let a = gateway_probe(&t, "10.9.9.9");
        let paths = show(&a);
        assert_eq!(
            a.single_summary().unwrap().kind(),
            Some(VerdictKind::Drop),
            "{paths:#?}"
        );
        assert_eq!(paths.len(), 2, "{paths:#?}");
        assert!(a.replies.is_empty());
        assert!(
            paths
                .iter()
                .any(|(_, steps)| has(steps, &format!("{peer}/route no route"))),
            "{paths:#?}"
        );
        assert!(
            paths
                .iter()
                .any(|(_, steps)| has(steps, "acc1/route discard route 0.0.0.0/0")),
            "{paths:#?}"
        );
        let other = gateway_probe(&t, "10.9.9.8");
        assert_eq!(other.branch_count(), 1);
        assert_eq!(
            other
                .branches()
                .next()
                .unwrap()
                .steps
                .last()
                .unwrap()
                .reason
                .code,
            ReasonCode::NullRoute
        );
        assert!(other.replies.is_empty());
    }
}

fn with_backup_host() -> Vec<Input> {
    let mut inputs = with_sender(floating_default());
    let Input::Nxos {
        name,
        sections: state,
        collected,
        ..
    } = inputs.last_mut().unwrap()
    else {
        unreachable!()
    };
    let bytes = &mut state.get_mut("lldp").unwrap().0;
    let mut lldp: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    lldp["TABLE_nbor_detail"]["ROW_nbor_detail"].as_array_mut().unwrap().push(
        serde_json::json!({"l_port_id": "Eth1/9", "sys_name": "backup", "port_id": "Ethernet1/1"})
    );
    *bytes = serde_json::to_vec(&lldp).unwrap();
    collected.neighbours.push(arp(
        name,
        "Ethernet1/9",
        "198.51.100.6",
        "00:00:5e:00:53:36",
        2,
    ));
    inputs.push(Input::Nxos {
        name: "backup".into(),
        file: "backup/config".into(),
        config: b"hostname backup\nfeature lldp\ninterface Ethernet1/1\n  no switchport\n  ip address 198.51.100.6/30\n  no shutdown\ninterface loopback0\n  ip address 10.9.9.9/32\n  no shutdown\nip route 198.51.100.0/30 198.51.100.5\n".to_vec(),
        sections: sections("backup", &[("Eth1/1", "acc1", "Ethernet1/9")], &["Ethernet1/1","loopback0"], &[]),
        collected: Collected {
            links: vec![link("backup", "Ethernet1/1", "00:00:5e:00:53:36")],
            routes: vec![
                RouteRow { prefix: "198.51.100.4/30".into(), interface: Some("Ethernet1/1".into()), ..route("backup") },
                RouteRow { prefix: "10.9.9.9/32".into(), interface: Some("loopback0".into()), protocol: "local".into(), ..route("backup") },
                RouteRow { prefix: "198.51.100.0/30".into(), interface: Some("Ethernet1/1".into()), protocol: "static".into(), next_hop: Some("198.51.100.5".into()), distance: Some(1), ..route("backup") },
            ],
            neighbours: vec![arp("backup","Ethernet1/1","198.51.100.5","00:00:5e:00:53:39",0)],
            ..Default::default()
        },
    });
    inputs
}

#[test]
fn an_unread_member_preserves_the_other_equal_cost_hop_in_both_states() {
    let mut inputs = with_backup_host();
    for input in &mut inputs {
        let Input::Nxos {
            name,
            config,
            collected,
            ..
        } = input
        else {
            unreachable!()
        };
        if name != "acc1" {
            continue;
        }
        *config = String::from_utf8_lossy(config)
            .replace("198.51.100.6 200", "198.51.100.6")
            .into_bytes();
        collected.routes.push(RouteRow {
            prefix: "0.0.0.0/0".into(),
            protocol: "static".into(),
            next_hop: Some("198.51.100.6".into()),
            interface: Some("Ethernet1/9".into()),
            distance: Some(1),
            ..route(name)
        });
    }
    let t = cut_vpc(inputs, &["link-down vpcb:port-channel20"])
        .builder
        .build()
        .unwrap();
    let answer = gateway_probe(&t, "10.9.9.9");
    let paths = show(&answer);
    // Both hops at AD 1 if Po30 forwards, Ethernet1/9 alone if it does not.
    assert_eq!(paths.len(), 3, "{paths:#?}");
    let mut backup_states = BTreeSet::new();
    let mut leaf = 0;
    for b in answer.branches() {
        let (kind, steps) = &paths[b.index];
        let up = has(steps, "(port-channel30 active)");
        assert_ne!(up, has(steps, "(port-channel30 inactive)"), "{steps:#?}");
        assert_eq!(
            b.steps.iter().any(|s| s.function.as_str() == "acc1/route"
                && s.alternative
                    .as_ref()
                    .is_some_and(|a| a.kind == AlternativeKind::Choice)),
            up,
            "{steps:#?}"
        );
        if has(steps, "acc1/out/Ethernet1/9") {
            backup_states.insert(up);
            assert_eq!(*kind, VerdictKind::Deliver, "{steps:#?}");
            let reply = answer.reply_of(b.index).expect("reply from backup");
            assert_eq!(
                reply.single_summary().unwrap().kind(),
                Some(VerdictKind::Deliver),
                "{:#?}",
                show(reply)
            );
        } else {
            leaf += 1;
            assert!(up && has(steps, "vpca/route no route"), "{steps:#?}");
            assert_eq!(*kind, VerdictKind::Drop, "{steps:#?}");
            assert!(answer.reply_for(&b).is_none());
        }
    }
    assert_eq!(backup_states, BTreeSet::from([false, true]));
    assert_eq!(leaf, 1);
}

#[test]
fn the_floating_default_delivers_only_the_reply_of_the_inactive_selection() {
    let t = cut_vpc(with_backup_host(), &["link-down vpcb:port-channel20"])
        .builder
        .build()
        .unwrap();
    let remote = gateway_probe(&t, "10.9.9.9");
    let paths = show(&remote);
    assert_eq!(paths.len(), 2, "{paths:#?}");
    assert!(
        matches!(remote.single_summary().unwrap().verdict(), Some(Verdict::Unknown(r)) if r.code == ReasonCode::SelectionNotCollected),
        "{paths:#?}"
    );
    assert_eq!(remote.replies.len(), 1, "{paths:#?}");
    for b in remote.branches() {
        let (kind, steps) = &paths[b.index];
        if has(steps, "acc1/out/Ethernet1/9") {
            assert_eq!(*kind, VerdictKind::Deliver, "{steps:#?}");
            assert!(has(steps, "backup/route"), "{steps:#?}");
            let reply = remote.reply_of(b.index).expect("only the backup replies");
            assert_eq!(
                reply.single_summary().unwrap().kind(),
                Some(VerdictKind::Deliver),
                "{:#?}",
                show(reply)
            );
            assert!(has(&show(reply)[0].1, "sender/route"));
        } else {
            assert_eq!(*kind, VerdictKind::Drop, "{steps:#?}");
            assert!(has(steps, "vpca/route no route"), "{steps:#?}");
            assert!(remote.reply_for(&b).is_none());
        }
    }
}

#[test]
fn a_vpc_loop_drop_cites_its_member_command_and_the_matching_peer_row() {
    use rsim_core::SourceSpan;

    for reversed in [false, true] {
        let mut options = Opts::default();
        if reversed {
            options.b_up.reverse();
        }
        let peer_row = |port: &str| {
            let at = options.b_up.iter().position(|p| *p == port).unwrap();
            SourceSpan::row("vpcb/interfaces", u32::try_from(at + 1).unwrap())
        };
        let t = estate_with(&options).builder.build().unwrap();
        let h = Header::request(ip("192.0.2.40"), ip("192.0.2.43"), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443);
        let a = Executor::new(&t)
            .run(
                &Query::path(&t, &h)
                    .with_ingress("vpcb", "Vlan10")
                    .without_reply(),
            )
            .unwrap();
        let branch = a.branches().next().unwrap();
        assert_eq!(branch.verdict.kind(), VerdictKind::Drop);
        let step = branch
            .steps
            .iter()
            .find(|step| step.function.as_str() == "vpca/vpc/loop/port-channel20")
            .unwrap();
        let proof = &step.provenance;
        for (dev, ip) in [("vpca", "192.0.2.2"), ("vpcb", "192.0.2.3")] {
            let config = leaf(dev, ip, &options);
            let line = config.lines().position(|s| s.trim() == "vpc 20").unwrap();
            assert!(
                proof.contains(&SourceSpan::line(
                    format!("{dev}/config"),
                    u32::try_from(line + 1).unwrap()
                )),
                "{proof:?}"
            );
            assert!(
                proof.contains(&SourceSpan::row(format!("{dev}/vpc"), 1)),
                "{proof:?}"
            );
        }
        assert!(proof.contains(&peer_row("port-channel20")), "{proof:?}");
        assert!(!proof.contains(&peer_row("port-channel1")));
        assert!(!proof.contains(&peer_row("Ethernet1/20")));
    }
}

fn svi_inputs(system: &str, option: &str) -> Vec<Input> {
    let mut inputs = paired_inputs();
    let Input::Nxos {
        name,
        config,
        sections: state,
        collected,
        ..
    } = inputs.last_mut().unwrap()
    else {
        unreachable!()
    };
    assert_eq!(name, "acc1");
    // The channel is the only bridge port carrying VLAN 10. The
    // independent routed Ethernet1/3 remains a usable ingress.
    let base = ACC1.split_once("interface Ethernet1/3").unwrap().0;
    *config = format!("feature interface-vlan\nfeature lacp\nfeature lldp\n{system}{base}interface Ethernet1/3\n  no switchport\n  ip address 198.51.100.1/30\n  no shutdown\ninterface Vlan10\n{option}  ip address 192.0.2.50/26\n  no shutdown\n").into_bytes();
    *state = sections(
        name,
        &[
            ("Eth1/1", "vpca", "Ethernet1/20"),
            ("Eth1/2", "vpcb", "Ethernet1/20"),
        ],
        &[
            "port-channel30",
            "Ethernet1/1",
            "Ethernet1/2",
            "Ethernet1/3",
            "Vlan10",
        ],
        &[],
    );
    *collected = Collected {
        links: vec![
            link(name, "Vlan10", "00:00:5e:00:53:30"),
            link(name, "Ethernet1/3", "00:00:5e:00:53:31"),
        ],
        routes: vec![
            route(name),
            RouteRow {
                prefix: "198.51.100.0/30".into(),
                interface: Some("Ethernet1/3".into()),
                ..route(name)
            },
        ],
        ..Default::default()
    };
    inputs
}

/// Attach a synthetic routed peer `sender` (198.51.100.2/30) to acc1:Ethernet1/3
/// so replies from acc1 traverse the link and deliver to the sender.
fn with_sender(mut inputs: Vec<Input>) -> Vec<Input> {
    let Input::Nxos {
        name,
        sections: acc_sections,
        collected,
        ..
    } = inputs.last_mut().unwrap()
    else {
        unreachable!()
    };
    assert_eq!(name, "acc1");
    let lldp_bytes = &mut acc_sections.get_mut("lldp").unwrap().0;
    let mut lldp: serde_json::Value = serde_json::from_slice(lldp_bytes).unwrap();
    lldp["TABLE_nbor_detail"]["ROW_nbor_detail"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "l_port_id": "Eth1/3",
            "sys_name": "sender",
            "port_id": "Ethernet1/1"
        }));
    *lldp_bytes = serde_json::to_vec(&lldp).unwrap();
    collected.neighbours.push(arp(
        name,
        "Ethernet1/3",
        "198.51.100.2",
        "00:00:5e:00:53:32",
        0,
    ));
    let sender_cfg = "hostname sender\nfeature lldp\ninterface Ethernet1/1\n  no switchport\n  ip address 198.51.100.2/30\n  no shutdown\n";
    inputs.insert(
        0,
        Input::Nxos {
            name: "sender".into(),
            config: sender_cfg.as_bytes().to_vec(),
            file: "sender/config".into(),
            collected: Collected {
                links: vec![link("sender", "Ethernet1/1", "00:00:5e:00:53:32")],
                routes: vec![RouteRow {
                    prefix: "198.51.100.0/30".into(),
                    interface: Some("Ethernet1/1".into()),
                    ..route("sender")
                }],
                neighbours: vec![arp(
                    "sender",
                    "Ethernet1/1",
                    "198.51.100.1",
                    "00:00:5e:00:53:31",
                    0,
                )],
                ..Default::default()
            },
            sections: sections(
                "sender",
                &[("Eth1/1", "acc1", "Ethernet1/3")],
                &["Ethernet1/1"],
                &[],
            ),
        },
    );
    inputs
}

#[test]
fn only_a_confirmed_local_carrier_in_the_same_vlan_settles_autostate() {
    for (vlan, expected) in [
        (10, VerdictKind::Deliver),
        (20, VerdictKind::Unknown),
        (10, VerdictKind::Deliver),
    ] {
        let mut inputs = with_sender(svi_inputs("", ""));
        let Input::Nxos {
            config, sections, ..
        } = inputs.last_mut().unwrap()
        else {
            unreachable!()
        };
        config.extend_from_slice(format!(
            "vlan 20\ninterface Ethernet1/4\n  switchport\n  switchport access vlan {vlan}\n  no shutdown\n"
        ).as_bytes());
        let bytes = &mut sections.get_mut("interfaces").unwrap().0;
        let mut state: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        state["TABLE_interface"]["ROW_interface"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"interface":"Ethernet1/4", "admin_state":"up", "state":"up"}));
        *bytes = serde_json::to_vec(&state).unwrap();
        let t = cut_vpc(inputs, &["link-down vpca:port-channel20"])
            .builder
            .build()
            .unwrap();
        let answer = gateway_probe(&t, "192.0.2.50");
        assert_eq!(
            answer.single_summary().unwrap().kind(),
            Some(expected),
            "VLAN {vlan} {:#?}",
            show(&answer)
        );
        if expected == VerdictKind::Deliver {
            assert_eq!(
                answer.reply_of(0).unwrap().single_summary().unwrap().kind(),
                Some(VerdictKind::Deliver)
            );
        }
    }
}

#[test]
fn an_up_trunk_without_a_forwarding_role_cannot_prove_svi_carrier() {
    // Po30 was forwarding before either cut. In one completion the
    // surviving member is suspended and a Rapid PVST+ dispute leaves
    // the designated trunk discarding. In the other the same member
    // is suspended but the trunk forwards without a dispute.
    // Nothing in the two up interface rows distinguishes these trees.
    for (mode, option, guaranteed) in [
        ("mode trunk\n  switchport trunk allowed vlan 10", "", false),
        ("access vlan 10", "", true),
        (
            "mode trunk\n  switchport trunk allowed vlan 10",
            "  no autostate\n",
            true,
        ),
    ] {
        let mut inputs = with_sender(svi_inputs("", option));
        let Input::Nxos {
            config, sections, ..
        } = inputs.last_mut().unwrap()
        else {
            unreachable!()
        };
        config.extend_from_slice(
            format!("interface Ethernet1/4\n  switchport\n  switchport {mode}\n  no shutdown\n")
                .as_bytes(),
        );
        let bytes = &mut sections.get_mut("interfaces").unwrap().0;
        let mut state: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        state["TABLE_interface"]["ROW_interface"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"interface":"Ethernet1/4","admin_state":"up","state":"up"}));
        *bytes = serde_json::to_vec(&state).unwrap();
        for edits in [
            vec![],
            vec!["link-down vpca:port-channel20"],
            vec!["link-down vpcb:port-channel20"],
            vec![],
        ] {
            let t = cut_vpc(inputs.clone(), &edits).builder.build().unwrap();
            for dst in ["192.0.2.50", "198.51.100.1"] {
                let answer = gateway_probe(&t, dst);
                let unresolved = dst == "192.0.2.50" && !edits.is_empty() && !guaranteed;
                let expected = if unresolved {
                    VerdictKind::Unknown
                } else {
                    VerdictKind::Deliver
                };
                assert_eq!(
                    answer.single_summary().unwrap().kind(),
                    Some(expected),
                    "{mode} {option} {edits:?} {:#?}",
                    show(&answer)
                );
                assert_eq!(answer.replies.len(), 1);
                let delivered = answer
                    .branches()
                    .find(|b| b.verdict.kind() == VerdictKind::Deliver)
                    .unwrap();
                assert_eq!(
                    answer
                        .reply_of(delivered.index)
                        .unwrap()
                        .single_summary()
                        .unwrap()
                        .kind(),
                    Some(VerdictKind::Deliver)
                );
                if unresolved {
                    let paths = show(&answer);
                    assert_eq!(paths.len(), 2);
                    assert!(paths.iter().any(|(k, _)| *k == VerdictKind::Drop));
                    assert!(paths.iter().any(|(k, _)| *k == VerdictKind::Deliver));
                    assert!(
                        paths
                            .iter()
                            .any(|(_, steps)| has(steps, "Ethernet1/4")
                                && has(steps, "port-channel30")),
                        "{paths:#?}"
                    );
                }
            }
        }
    }
}

#[test]
fn unresolved_channels_preserve_both_possible_carriers_of_the_svi() {
    let mut inputs = svi_inputs("", "");
    let Input::Nxos {
        config, sections, ..
    } = inputs.last_mut().unwrap()
    else {
        unreachable!()
    };
    config.extend_from_slice(b"interface port-channel40\n  switchport\n  switchport mode trunk\n  switchport trunk allowed vlan 10\n  no shutdown\n");
    for port in ["Ethernet1/4", "Ethernet1/5"] {
        config.extend_from_slice(format!(
            "interface {port}\n  switchport\n  switchport mode trunk\n  switchport trunk allowed vlan 10\n  channel-group 40 mode active\n  no shutdown\n"
        ).as_bytes());
    }
    let bytes = &mut sections.get_mut("interfaces").unwrap().0;
    let mut state: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    let rows = state["TABLE_interface"]["ROW_interface"]
        .as_array_mut()
        .unwrap();
    for port in ["port-channel40", "Ethernet1/4", "Ethernet1/5"] {
        rows.push(serde_json::json!({"interface":port, "admin_state":"up", "state":"up"}));
    }
    *bytes = serde_json::to_vec(&state).unwrap();
    let a = "link-down vpca:port-channel20";
    let b = "link-down acc1:Ethernet1/4";
    for edits in [[a, b], [b, a]] {
        let t = cut_vpc(inputs.clone(), &edits).builder.build().unwrap();
        let answer = gateway_probe(&t, "192.0.2.50");
        assert_eq!(
            answer.single_summary().unwrap().kind(),
            Some(VerdictKind::Unknown),
            "{:#?}",
            show(&answer)
        );
        let paths = show(&answer);
        let mut states = BTreeSet::new();
        for branch in answer.branches() {
            let steps = &paths[branch.index].1;
            // The first possible carrier makes the second immaterial. Its
            // VLAN role is still unknown until the autostate choice.
            let mut selected = Vec::new();
            for step in &branch.steps {
                if let Some(alt) = &step.alternative {
                    assert_eq!((alt.kind, alt.count), (AlternativeKind::Candidate, 2));
                    assert!(
                        step.reason
                            .detail
                            .contains("port-channel30: no member state of Ethernet1/2")
                    );
                    assert!(
                        step.reason
                            .detail
                            .contains("port-channel40: no member state of Ethernet1/5")
                    );
                    let state = step
                        .reason
                        .detail
                        .rsplit_once('(')
                        .unwrap()
                        .1
                        .trim_end_matches(')');
                    assert_eq!(alt.index, u32::from(state.ends_with(" inactive")));
                    selected.push(state);
                }
            }
            let delivered = selected.last() == Some(&"Vlan10 active");
            assert_eq!(
                branch.verdict.kind(),
                if delivered {
                    VerdictKind::Deliver
                } else {
                    VerdictKind::Drop
                },
                "{edits:?} {steps:?}"
            );
            assert_eq!(answer.reply_for(&branch).is_some(), delivered);
            assert!(states.insert(selected.join(", ")), "{edits:?} {paths:?}");
        }
        let expected = [
            "port-channel30 active, Vlan10 active",
            "port-channel30 active, Vlan10 inactive",
            "port-channel30 inactive, port-channel40 active, Vlan10 active",
            "port-channel30 inactive, port-channel40 active, Vlan10 inactive",
            "port-channel30 inactive, port-channel40 inactive",
        ]
        .map(str::to_owned);
        assert_eq!(states, BTreeSet::from(expected), "{edits:?}");
    }
}

#[test]
fn an_unread_surviving_vpc_member_affects_only_an_svi_with_autostate() {
    let disabled = "no system default interface-vlan autostate\n";
    for (system, option, keep) in [
        ("", "", false),
        ("", "  no autostate\n", true),
        (disabled, "", true),
        (disabled, "  autostate\n", false),
    ] {
        // The sender of both probes is reachable over a separate routed
        // interface. Its ARP row cannot establish Po30 membership.
        let inputs = with_sender(svi_inputs(system, option));
        for (cut, member) in [
            ("link-down vpca:port-channel20", "Ethernet1/2"),
            ("link-down vpcb:port-channel20", "Ethernet1/1"),
        ] {
            let t = cut_vpc(inputs.clone(), &[cut]).builder.build().unwrap();
            for dst in ["198.51.100.1", "192.0.2.50"] {
                let answer = gateway_probe(&t, dst);
                let paths = show(&answer);
                if dst == "192.0.2.50" && !keep {
                    // This is the only bridge port carrying VLAN 10. A
                    // bundled survivor keeps the address, suspension removes it.
                    assert_eq!(
                        answer.single_summary().unwrap().kind(),
                        Some(VerdictKind::Unknown),
                        "{cut} {system} {option} {paths:#?}"
                    );
                    assert_eq!(paths.len(), 2, "{paths:#?}");
                    assert_eq!(answer.replies.len(), 1, "{paths:#?}");
                    for (result, steps) in &paths {
                        let carrier = if *result == VerdictKind::Deliver {
                            "(port-channel30 active)"
                        } else {
                            "(port-channel30 inactive)"
                        };
                        assert!(has(steps, carrier), "{cut} {paths:#?}");
                        assert!(!has(steps, "(Vlan10 "), "{cut} {paths:#?}");
                    }
                    for branch in answer.branches() {
                        if branch.verdict.kind() == VerdictKind::Deliver {
                            let reply = answer.reply_of(branch.index).unwrap();
                            assert_eq!(
                                reply.single_summary().unwrap().kind(),
                                Some(VerdictKind::Deliver)
                            );
                        } else {
                            assert_eq!(branch.verdict.kind(), VerdictKind::Drop);
                            assert!(answer.reply_for(&branch).is_none());
                        }
                    }
                    assert!(
                        paths
                            .iter()
                            .any(|(_, steps)| has(steps, member) && has(steps, "port-channel30")),
                        "{cut} {paths:#?}"
                    );
                } else {
                    assert_eq!(paths.len(), 1, "{cut} {paths:#?}");
                    assert_eq!(paths[0].0, VerdictKind::Deliver, "{cut} {paths:#?}");
                    let reply = answer.reply_of(0).expect("reply to the independent sender");
                    assert_eq!(
                        reply.single_summary().unwrap().kind(),
                        Some(VerdictKind::Deliver),
                        "{cut} {:#?}",
                        show(reply)
                    );
                }
            }
        }
    }
}

#[test]
fn the_last_vpc_leg_withdraws_only_the_svi_with_autostate() {
    use rsim_core::VrfId;
    use rsim_functions::{RouteKind, RouteLookup};
    let disabled = "no system default interface-vlan autostate\n";
    for (system, option, keep) in [
        ("", "", false),
        ("", "  no autostate\n", true),
        (disabled, "", true),
        (disabled, "  autostate\n", false),
    ] {
        let inputs = bundled_pair(svi_inputs(system, option), false);
        let a = "device-down vpca";
        let b = "device-down vpcb";
        let left = "link-down vpca:port-channel20";
        let right = "link-down vpcb:port-channel20";
        for edits in [
            vec![],
            vec![a],
            vec![b],
            vec![left],
            vec![right],
            vec![a, b],
            vec![b, a],
            vec![left, right],
            vec![right, left],
            vec![],
        ] {
            let e = cut_vpc(inputs.clone(), &edits);
            let port = ("acc1".into(), "port-channel30".into());
            let up = keep || edits.len() < 2;
            assert_eq!(
                e.bridge_ports.contains_key(&port),
                edits.len() < 2,
                "{edits:?} {:?}",
                e.notes
            );
            let t = e.builder.build().unwrap();
            let f = t.function(&FunctionId::new("acc1/route")).unwrap();
            let any: &dyn std::any::Any = f.as_ref();
            let lookup = any.downcast_ref::<RouteLookup>().unwrap();
            let table = &lookup.tables[&VrfId::new("default")];
            for (p, expected) in [("198.51.100.0/30", true), ("192.0.2.0/26", up)] {
                assert_eq!(
                    table
                        .get(&p.parse().unwrap())
                        .is_some_and(|r| r.kind == RouteKind::Connected),
                    expected,
                    "{p} {keep} {edits:?}"
                );
            }
            let h = Header::request(ip("198.51.100.2"), ip("192.0.2.50"), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(443);
            let answer = Executor::new(&t)
                .run(
                    &Query::path(&t, &h)
                        .with_ingress("acc1", "Ethernet1/3")
                        .without_reply(),
                )
                .unwrap();
            assert_eq!(
                answer.single_summary().unwrap().kind(),
                Some(if up {
                    VerdictKind::Deliver
                } else {
                    VerdictKind::Drop
                }),
                "{keep} {edits:?} {:?}",
                show(&answer)
            );
        }
    }
}
