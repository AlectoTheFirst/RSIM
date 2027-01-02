//! Two NX-OS leaves with a layer 2 VNI over a routed link, on synthetic
//! configs and sections.

use std::collections::BTreeMap;
use std::net::IpAddr;

use rsim_core::{
    Attr, Branch, Context, FieldValue, FlowState, FunctionId, Header, InterfaceId, Outcome,
    PROTO_TCP, PROTO_UDP, PacketSet, PortId, VerdictKind, VrfId,
};
use rsim_engine::{Answer, Executor, Query, Twin, check_partition};
use rsim_ingest::collected::{Collected, LinkRow, MacRow, NeighbourRow, RouteRow, row_span};
use rsim_ingest::estate::{Estate, Input, assemble};

const HOST1: &str = "00:00:5e:00:53:11";
const HOST2: &str = "00:00:5e:00:53:12";

/// The MAC of the routed port Ethernet1/49 of leaf `n`.
fn uplink_mac(n: u8) -> String {
    format!("00:00:5e:00:53:4{n}")
}

/// The MAC of the SVI Vlan10 of leaf `n`.
fn svi_mac(n: u8) -> String {
    format!("00:00:5e:00:53:1{}", n + 4)
}

/// The options of the fixture.
#[derive(Clone)]
struct Opts {
    /// The `member vni` block of the NVE interface.
    member: &'static str,
    /// More lines of the NVE interface.
    nve_extra: &'static str,
    /// The NVE peer section of leaf1, or `None` for no section.
    peers: Option<&'static str>,
    /// The state of the VNI in the NVE VNI section of leaf1.
    vni_state: &'static str,
    /// True if the MAC table of leaf1 has host2.
    leaf1_knows_host2: bool,
    /// More lines of Ethernet1/49 of leaf1.
    uplink_extra: &'static str,
    /// More top-level lines of leaf1.
    leaf1_extra: &'static str,
    /// The bytes of the NVE VNI section of leaf2 in place of the fixture.
    leaf2_vnis: Option<&'static str>,
    /// The bytes of the NVE peer section of leaf1 in place of the fixture.
    leaf1_peers: Option<&'static str>,
    /// True if leaf2 has no MAC table rows.
    leaf2_no_macs: bool,
    /// The bytes of the MAC table section of leaf2, if it has one.
    leaf2_mac_section: Option<&'static str>,
    /// True if leaf1 has no NVE VNI section.
    leaf1_no_vnis: bool,
    /// True if the LLDP section of leaf2 has the router r3 on Ethernet1/5.
    r3: bool,
    /// The bytes of the ingress replication section of leaf1 in place of
    /// the fixture, or `Some("")` for no section.
    leaf1_ir: Option<&'static str>,
    /// The VRF of loopback1 and Ethernet1/49 of both leaves and of their
    /// collected routes.
    underlay: Option<&'static str>,
    /// True if the config has no `vrf context` stanza of `underlay`.
    no_underlay_context: bool,
    /// True if loopback1 of leaf2 is shut down.
    leaf2_loopback_shutdown: bool,
    /// The interface of `ip unnumbered` on Ethernet1/49 of both leaves in
    /// place of the /31 address, with loopback0 and the routes of an
    /// unnumbered link.
    unnumbered: Option<&'static str>,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            member: "  member vni 10010\n    ingress-replication protocol bgp\n",
            nve_extra: "",
            peers: Some("Up"),
            vni_state: "Up",
            leaf1_knows_host2: true,
            uplink_extra: "",
            leaf1_extra: "",
            leaf2_vnis: None,
            leaf1_peers: None,
            leaf2_no_macs: false,
            leaf2_mac_section: None,
            leaf1_no_vnis: false,
            r3: false,
            leaf1_ir: None,
            underlay: None,
            no_underlay_context: false,
            leaf2_loopback_shutdown: false,
            unnumbered: None,
        }
    }
}

fn config(n: u8, o: &Opts) -> String {
    let link = if n == 1 { "172.16.0.0" } else { "172.16.0.1" };
    format!(
        "hostname leaf{n}
feature nv overlay
nv overlay evpn
vlan 1,10
vlan 10
  vn-segment 10010
interface nve1
  no shutdown
  host-reachability protocol bgp
  source-interface loopback1
{extra}{member}{lo_vrf}interface loopback1
{lo_member}{lo_shut}  ip address 192.0.2.{n}/32
{lo0}interface Ethernet1/49
  no switchport
{lo_member}{uplink_address}{uplink}  no shutdown
interface Vlan10
  no shutdown
  ip address 198.51.100.{n}/24
interface Ethernet1/5
  switchport
  switchport access vlan 10
  no shutdown
evpn
  vni 10010 l2
    rd auto
    route-target import auto
router bgp 65000
  neighbor 172.16.0.{peer}
{top}",
        extra = o.nve_extra,
        top = if n == 1 { o.leaf1_extra } else { "" },
        uplink = if n == 1 { o.uplink_extra } else { "" },
        member = o.member,
        lo_vrf = match o.underlay {
            Some(v) if !o.no_underlay_context => format!("vrf context {v}\n"),
            _ => String::new(),
        },
        lo_shut = if n == 2 && o.leaf2_loopback_shutdown {
            "  shutdown\n"
        } else {
            ""
        },
        lo_member = match o.underlay {
            Some(v) => format!("  vrf member {v}\n"),
            None => String::new(),
        },
        peer = if n == 1 { 1 } else { 0 },
        lo0 = match o.unnumbered {
            Some(_) => format!(
                "interface loopback0\n{}  ip address 192.0.2.10{n}/32\n",
                o.underlay
                    .map(|v| format!("  vrf member {v}\n"))
                    .unwrap_or_default()
            ),
            None => String::new(),
        },
        uplink_address = match o.unnumbered {
            Some(lo) =>
                format!("  medium p2p\n  ip unnumbered {lo}\n  ip ospf network point-to-point\n"),
            None => format!("  ip address {link}/31\n"),
        },
    )
}

fn route(
    dev: &str,
    i: u64,
    prefix: &str,
    protocol: &str,
    gw: Option<&str>,
    iface: &str,
) -> RouteRow {
    RouteRow {
        vrf: "default".into(),
        prefix: prefix.into(),
        protocol: protocol.into(),
        selected: true,
        next_hop: gw.map(Into::into),
        interface: Some(iface.into()),
        kind: None,
        active: None,
        span: row_span(dev, "routes", "b1", i),
        distance: None,
        metric: None,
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

fn arp(dev: &str, iface: &str, ip: &str, mac: &str, i: u64) -> NeighbourRow {
    NeighbourRow {
        interface: iface.into(),
        ip: ip.into(),
        mac: Some(mac.into()),
        state: None,
        span: row_span(dev, "neighbours", "b2", i),
    }
}

fn link(dev: &str, iface: &str, mac: &str, i: u64) -> LinkRow {
    LinkRow {
        interface: iface.into(),
        mac: Some(mac.into()),
        admin_up: None,
        oper_state: None,
        parent: None,
        vlan: None,
        span: row_span(dev, "links", "b4", i),
    }
}

fn collected(n: u8, o: &Opts) -> Collected {
    let dev = format!("leaf{n}");
    let d = dev.as_str();
    let (me, peer) = (n, 3 - n);
    let (local_link, peer_link) = if n == 1 {
        ("172.16.0.0", "172.16.0.1")
    } else {
        ("172.16.0.1", "172.16.0.0")
    };
    let (local_host, remote_host) = if n == 1 {
        (HOST1, HOST2)
    } else {
        (HOST2, HOST1)
    };
    let mut c = Collected {
        routes: vec![
            route(
                d,
                0,
                &format!("192.0.2.{me}/32"),
                "local",
                None,
                "loopback1",
            ),
            route(
                d,
                1,
                &format!("192.0.2.{peer}/32"),
                "ospf-1",
                Some(peer_link),
                "Ethernet1/49",
            ),
            route(d, 2, "172.16.0.0/31", "direct", None, "Ethernet1/49"),
            route(
                d,
                3,
                &format!("{local_link}/32"),
                "local",
                None,
                "Ethernet1/49",
            ),
            route(d, 4, "198.51.100.0/24", "direct", None, "Vlan10"),
        ],
        links: vec![
            link(d, "Ethernet1/49", &uplink_mac(n), 0),
            link(d, "Vlan10", &svi_mac(n), 1),
        ],
        neighbours: vec![
            arp(d, "Ethernet1/49", peer_link, &uplink_mac(3 - n), 0),
            arp(d, "Vlan10", "198.51.100.11", HOST1, 1),
            arp(d, "Vlan10", "198.51.100.12", HOST2, 2),
        ],
        macs: [
            Some(mac_row(d, local_host, "Eth1/5", 0)),
            (n == 2 || o.leaf1_knows_host2)
                .then(|| mac_row(d, remote_host, &format!("nve1(192.0.2.{peer})"), 1)),
        ]
        .into_iter()
        .flatten()
        .filter(|_| n == 1 || !o.leaf2_no_macs)
        .collect(),
        ..Collected::default()
    };
    if o.unnumbered.is_some() {
        let peer_lo0 = format!("192.0.2.10{peer}");
        c.routes = vec![
            route(
                d,
                0,
                &format!("192.0.2.{me}/32"),
                "local",
                None,
                "loopback1",
            ),
            route(
                d,
                1,
                &format!("192.0.2.{peer}/32"),
                "ospf-1",
                Some(peer_lo0.as_str()),
                "Ethernet1/49",
            ),
            route(
                d,
                2,
                &format!("192.0.2.10{me}/32"),
                "local",
                None,
                "loopback0",
            ),
            route(
                d,
                3,
                &format!("{peer_lo0}/32"),
                "ospf-1",
                Some(peer_lo0.as_str()),
                "Ethernet1/49",
            ),
            route(d, 4, "198.51.100.0/24", "direct", None, "Vlan10"),
        ];
        c.neighbours.retain(|r| &*r.interface != "Ethernet1/49");
    }
    if let Some(v) = o.underlay {
        for r in c
            .routes
            .iter_mut()
            .filter(|r| r.interface.as_deref() != Some("Vlan10"))
        {
            r.vrf = v.into();
        }
    }
    c
}

fn sections(n: u8, o: &Opts) -> BTreeMap<String, (Vec<u8>, String)> {
    let peer = 3 - n;
    let host = format!("leaf{n}");
    let ifs: Vec<String> = ["Ethernet1/49", "Ethernet1/5", "Vlan10", "loopback1", "nve1"]
        .iter()
        .chain(o.unnumbered.map(|_| &"loopback0"))
        .map(|i| format!(r#"{{"interface":"{i}","admin_state":"up","state":"up","svi_admin_state":"up","svi_line_proto":"up"}}"#))
        .collect();
    let mut m = BTreeMap::from([
        (
            "interfaces".to_string(),
            format!(
                r#"{{"TABLE_interface":{{"ROW_interface":[{}]}}}}"#,
                ifs.join(",")
            ),
        ),
        (
            "lldp".to_string(),
            format!(
                r#"{{"TABLE_nbor_detail":{{"ROW_nbor_detail":[{{"l_port_id":"Eth1/49","sys_name":"leaf{peer}","port_id":"Ethernet1/49"}}]}}}}"#
            ),
        ),
        (
            "version".to_string(),
            format!(r#"{{"host_name":"{host}"}}"#),
        ),
    ]);
    let state = if n == 1 { o.vni_state } else { "Up" };
    m.insert(
        "nve_vnis".into(),
        format!(
            r#"{{"TABLE_nve_vni":{{"ROW_nve_vni":[{{"if-name":"nve1","vni":"10010","vni-state":"{state}","type":"L2 [10]"}}]}}}}"#
        ),
    );
    let peers = if n == 1 { o.peers } else { Some("Up") };
    if let Some(p) = peers {
        m.insert(
            "nve_peers".into(),
            format!(
                r#"{{"TABLE_nve_peers":{{"ROW_nve_peers":[{{"if-name":"nve1","peer-ip":"192.0.2.{peer}","peer-state":"{p}"}}]}}}}"#
            ),
        );
    }
    match (n, o.leaf1_ir) {
        (1, Some("")) => {}
        (1, Some(raw)) => {
            m.insert("nve_ir".into(), raw.into());
        }
        _ => {
            m.insert(
                "nve_ir".into(),
                format!(
                    r#"{{"TABLE_nve_vni_ingr_repl":{{"ROW_nve_vni_ingr_repl":[{{"if-name":"nve1","vni":"10010","TABLE_peer":{{"ROW_peer":[{{"repl-ip":"192.0.2.{peer}","source":"BGP-IMET","up-time":"P1D"}}]}}}}]}}}}"#
                ),
            );
        }
    }
    if let (2, Some(raw)) = (n, o.leaf2_vnis) {
        m.insert("nve_vnis".into(), raw.into());
    }
    if let (1, Some(raw)) = (n, o.leaf1_peers) {
        m.insert("nve_peers".into(), raw.into());
    }
    if n == 2 && o.r3 {
        m.insert(
            "lldp".into(),
            r#"{"TABLE_nbor_detail":{"ROW_nbor_detail":[{"l_port_id":"Eth1/49","sys_name":"leaf1","port_id":"Ethernet1/49"},{"l_port_id":"Eth1/5","sys_name":"r3","port_id":"GigabitEthernet0/0/0/1"}]}}"#.into(),
        );
    }
    if n == 1 && o.leaf1_no_vnis {
        m.remove("nve_vnis");
    }
    if let (2, Some(raw)) = (n, o.leaf2_mac_section) {
        m.insert("mac_table".into(), raw.into());
    }
    m.into_iter()
        .map(|(k, v)| (k.clone(), (v.into_bytes(), format!("{host}/{k}"))))
        .collect()
}

const R3_MAC: &str = "00:00:5e:00:53:33";

/// The IOS-XR router r3 with its routed port GigabitEthernet0/0/0/1 on
/// Ethernet1/5 of leaf2.
fn r3() -> Input {
    let sections = [
        (
            "interfaces",
            "Tue Nov 17 10:00:01.000 UTC
GigabitEthernet0/0/0/1 is up, line protocol is up
  Interface state transitions: 1
  Hardware is GigabitEthernet, address is 0000.5e00.5333 (bia 0000.5e00.5333)
  Internet address is 198.51.100.13/24
  MTU 1514 bytes, BW 1000000 Kbit (Max: 1000000 Kbit)
  Encapsulation ARPA,
",
        ),
        (
            "rib",
            "Tue Nov 17 10:00:02.000 UTC

Codes: C - connected, S - static, R - RIP, B - BGP, (>) - Diversion path
       L - local, (!) - FRR Backup path

Gateway of last resort is not set

C    198.51.100.0/24 is directly connected, 3d04h, GigabitEthernet0/0/0/1
L    198.51.100.13/32 is directly connected, 3d04h, GigabitEthernet0/0/0/1
",
        ),
        (
            "lldp",
            "Tue Nov 17 10:00:06.000 UTC
Capability codes:
        (R) Router, (B) Bridge, (T) Telephone, (C) DOCSIS Cable Device
        (W) WLAN Access Point, (P) Repeater, (S) Station, (O) Other

------------------------------------------------
Local Interface: GigabitEthernet0/0/0/1
Chassis id: 0000.5e00.5300
Port id: Ethernet1/5
Port Description: access
System Name: leaf2

System Description:
Example NX-OS Software

Time remaining: 101 seconds
Hold Time: 120 seconds
System Capabilities: B
Enabled Capabilities: B

Total entries displayed: 1

",
        ),
    ]
    .into_iter()
    .map(|(n, t)| (n.to_string(), (t.as_bytes().to_vec(), format!("r3/{n}"))))
    .collect();
    Input::Iosxr {
        name: "r3".into(),
        config: b"hostname r3\ninterface GigabitEthernet0/0/0/1\n ipv4 address 198.51.100.13 255.255.255.0\n!\nend\n".to_vec(),
        file: "r3/config".into(),
        collected: Collected::default(),
        sections,
    }
}

fn estate(o: &Opts) -> Estate {
    assemble(
        [1u8, 2]
            .iter()
            .map(|&n| Input::Nxos {
                name: format!("leaf{n}"),
                config: config(n, o).into_bytes(),
                file: format!("leaf{n}/config"),
                collected: collected(n, o),
                sections: sections(n, o),
            })
            .collect(),
    )
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn run(t: &Twin, src: &str, dst: &str) -> Answer {
    let h = Header::request(ip(src), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    Executor::new(t)
        .run(&Query::path(t, &h))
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
fn the_vxlan_lines_are_handled_and_read() {
    let e = estate(&Opts::default());
    for leaf in ["leaf1", "leaf2"] {
        let c = &e.coverage[leaf];
        let unhandled: Vec<&String> = c.unhandled.keys().collect();
        assert!(unhandled.is_empty(), "{leaf}: {unhandled:?}");
        assert!(e.unread[leaf].is_empty(), "{leaf}: {:?}", e.unread[leaf]);
    }
    use rsim_ingest::{State, nxos, route_tables::RouteTables};
    for n in 1..=2 {
        let config = config(n, &Opts::default());
        let doc = nxos::read_text(config.as_bytes());
        let table = nxos::table(&RouteTables::uniform(true, nxos::dynamic_vrfs(&doc)));
        let cfg = nxos::read(&doc, &table);
        for (path, line) in [
            (vec!["vlan 10", "vn-segment 10010"], 6),
            (vec!["interface nve1", "member vni 10010"], 11),
            (
                vec![
                    "interface nve1",
                    "member vni 10010",
                    "ingress-replication protocol bgp",
                ],
                12,
            ),
        ] {
            assert_eq!(
                doc.root.at(&path).unwrap().first_line,
                line,
                "leaf{n}: {path:?}"
            );
            assert_eq!(table.state(&path), State::Handled, "leaf{n}: {path:?}");
            assert!(cfg.read.contains(&line), "leaf{n}: {path:?}");
        }
    }
}

#[test]
fn a_frame_to_a_remote_mac_crosses_the_tunnel_and_the_reply_comes_back() {
    let t = estate(&Opts::default())
        .builder
        .build()
        .expect("the twin builds");
    spans::assert_spans(&t);
    crate::binding_spans(
        &t,
        &[
            ("leaf1/vxlan/encap/192.0.2.2", "leaf1/config", 7, 12),
            ("leaf2/vxlan/encap/192.0.2.1", "leaf2/config", 7, 12),
        ],
    );
    let a = run(&t, "198.51.100.11", "198.51.100.12");
    let branches = show(&a);
    assert_eq!(branches.len(), 1, "{branches:#?}");
    let (verdict, steps) = &branches[0];
    assert_eq!(*verdict, VerdictKind::Deliver, "{steps:#?}");
    for text in [
        "leaf1/mac 00:00:5e:00:53:12 on port nve1(192.0.2.2)",
        "leaf1/vxlan/encap/192.0.2.2 VXLAN VNI 10010 from 192.0.2.1 to 192.0.2.2",
        "leaf1/vxlan/route 192.0.2.2/32 (ospf) in VRF default via 172.16.0.1 on Ethernet1/49",
        "leaf2/vxlan-decap VXLAN VNI 10010, bridge domain leaf2/vlan10",
        "leaf2/mac-tunnel 00:00:5e:00:53:12 on port Ethernet1/5",
    ] {
        assert!(has(steps, text), "{text}: {steps:#?}");
    }
    let reply = a.reply_of(0).expect("the reply ran");
    assert_eq!(
        reply.verdict().map(rsim_core::Verdict::kind),
        Some(VerdictKind::Deliver),
        "{:#?}",
        show(reply)
    );
    assert!(has(
        &show(reply)[0].1,
        "leaf2/vxlan/encap/192.0.2.1 VXLAN VNI 10010 from 192.0.2.2 to 192.0.2.1"
    ));
}

#[test]
fn the_flood_copies_into_the_tunnel_and_the_far_end_does_not_send_it_back() {
    let o = Opts {
        leaf1_knows_host2: false,
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let a = run(&t, "198.51.100.11", "198.51.100.12");
    let branches = show(&a);
    let tunnel: Vec<&(VerdictKind, Vec<String>)> = branches
        .iter()
        .filter(|(_, s)| has(s, "flood copy to port nve1(192.0.2.2)"))
        .collect();
    assert_eq!(tunnel.len(), 1, "{branches:#?}");
    let (verdict, steps) = tunnel[0];
    assert_eq!(*verdict, VerdictKind::Deliver, "{steps:#?}");
    assert!(has(steps, "leaf2/vxlan-decap"), "{steps:#?}");
    // A frame out of the tunnel never floods back into it.
    let flood = t
        .function(&rsim_core::FunctionId::new("leaf2/flood-tunnel"))
        .expect("the flood of the tunnel");
    let next: Vec<String> = flood.successors().iter().map(ToString::to_string).collect();
    assert!(!next.is_empty(), "{next:?}");
    assert!(next.iter().all(|f| !f.contains("vxlan/encap")), "{next:?}");
    let mac = t
        .function(&rsim_core::FunctionId::new("leaf2/mac-tunnel"))
        .expect("the MAC lookup of the tunnel");
    assert!(
        mac.successors()
            .iter()
            .all(|f| !f.as_str().contains("vxlan/encap")),
        "{:?}",
        mac.successors()
    );
}

#[test]
fn a_tunnel_end_with_an_option_that_is_not_lowered_is_unknown() {
    let o = Opts {
        nve_extra: "  source-interface hold-down-time 30\n",
        ..Opts::default()
    };
    let e = estate(&o);
    let t = e.builder.build().expect("the twin builds");
    let a = run(&t, "198.51.100.11", "198.51.100.12");
    let branches = show(&a);
    assert_eq!(branches[0].0, VerdictKind::Unknown, "{branches:#?}");
    assert!(
        has(&branches[0].1, "source-interface hold-down-time 30"),
        "{branches:#?}"
    );
    assert_eq!(branches.len(), 1, "{branches:?}");
    assert!(a.replies.is_empty());
    let b = a.branches().next().unwrap();
    let stop = b.steps.last().unwrap();
    assert_eq!(
        stop.function.as_str(),
        "leaf1/vxlan/unknown",
        "{branches:?}"
    );
    assert!(
        stop.reason
            .detail
            .contains("source-interface hold-down-time 30"),
        "{branches:?}"
    );
    assert!(
        stop.provenance
            .contains(&rsim_core::SourceSpan::new("leaf1/config", 7, 13)),
        "{:?}",
        stop.provenance
    );
}

/// The flood copies of leaf1 into the tunnel for a frame to a MAC that it
/// does not know, with their verdicts.
fn tunnel_copies(o: Opts) -> Vec<(VerdictKind, Vec<String>)> {
    let o = Opts {
        leaf1_knows_host2: false,
        ..o
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let a = run(&t, "198.51.100.11", "198.51.100.12");
    show(&a)
        .into_iter()
        .filter(|(_, s)| has(s, "flood copy to port nve1"))
        .collect()
}

#[test]
fn with_no_ingress_replication_section_the_flood_into_the_tunnel_is_unknown() {
    let copies = tunnel_copies(Opts {
        leaf1_ir: Some(""),
        ..Opts::default()
    });
    assert_eq!(copies.len(), 1, "{copies:#?}");
    assert_eq!(copies[0].0, VerdictKind::Unknown, "{copies:#?}");
    assert!(
        has(
            &copies[0].1,
            "ingress replication peer list for VNI 10010 not collected"
        ),
        "{copies:#?}"
    );
    // A known MAC still crosses the tunnel.
    let o = Opts {
        leaf1_ir: Some(""),
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let a = run(&t, "198.51.100.11", "198.51.100.12");
    assert_eq!(show(&a)[0].0, VerdictKind::Deliver);
}

#[test]
fn with_no_vni_section_the_tunnel_end_is_unknown() {
    let o = Opts {
        leaf1_no_vnis: true,
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let a = run(&t, "198.51.100.11", "198.51.100.12");
    let branches = show(&a);
    assert!(
        branches
            .iter()
            .any(|(v, s)| *v == VerdictKind::Unknown && has(s, "no NVE VNI section")),
        "{branches:#?}"
    );
    assert_eq!(branches.len(), 1, "{branches:?}");
    assert!(a.replies.is_empty());
    let b = a.branches().next().unwrap();
    let stop = b.steps.last().unwrap();
    assert_eq!(
        stop.function.as_str(),
        "leaf1/vxlan/unknown",
        "{branches:?}"
    );
    assert!(
        stop.reason.detail.contains("no NVE VNI section"),
        "{branches:?}"
    );
    assert!(
        stop.provenance
            .contains(&rsim_core::SourceSpan::new("leaf1/config", 7, 12)),
        "{:?}",
        stop.provenance
    );
}

#[test]
fn a_vni_that_is_down_has_no_tunnel() {
    let o = Opts {
        vni_state: "Down",
        ..Opts::default()
    };
    let e = estate(&o);
    assert!(
        e.notes["leaf1"]
            .iter()
            .any(|n| n.contains("VNI 10010: collected state not up")),
        "{:?}",
        e.notes["leaf1"]
    );
    let t = e.builder.build().expect("the twin builds");
    let a = run(&t, "198.51.100.11", "198.51.100.12");
    let branches = show(&a);
    assert_eq!(branches[0].0, VerdictKind::Unknown, "{branches:#?}");
    assert_eq!(branches.len(), 1, "{branches:?}");
    assert!(a.replies.is_empty());
    let b = a.branches().next().unwrap();
    let stop = b.steps.last().unwrap();
    assert_eq!(
        stop.function.as_str(),
        "leaf1/vxlan/encap/192.0.2.2",
        "{branches:?}"
    );
    assert!(
        stop.reason
            .detail
            .contains("VNI 10010: collected state not up"),
        "{branches:?}"
    );
    assert!(
        stop.provenance
            .contains(&rsim_core::SourceSpan::row("leaf1/nve_vnis", 1)),
        "{:?}",
        stop.provenance
    );
}

#[test]
fn a_peer_section_that_is_not_read_makes_the_flood_unknown() {
    for (peers, raw, why) in [
        (None, None, "no NVE peer section"),
        (Some("Init"), None, "state of NVE peer 192.0.2.2 not known"),
        (
            Some("Up"),
            Some(r#"{"TABLE_peers":{"ROW_peers":[]}}"#),
            "no TABLE_nve_peers",
        ),
        (
            Some("Up"),
            Some(
                r#"{"TABLE_nve_peers":{"ROW_nve_peers":[{"if-name":"nve1","peer-ip":"192.0.2.9","peer-state":"Up"}]}}"#,
            ),
            "ingress replication peer 192.0.2.2 of VNI 10010 not in the NVE peers",
        ),
    ] {
        let copies = tunnel_copies(Opts {
            peers,
            leaf1_peers: raw,
            ..Opts::default()
        });
        assert_eq!(copies.len(), 1, "{why}: {copies:#?}");
        assert_eq!(copies[0].0, VerdictKind::Unknown, "{why}: {copies:#?}");
        assert!(has(&copies[0].1, why), "{why}: {copies:#?}");
    }
}

#[test]
fn an_ingress_replication_peer_that_is_down_gets_no_copy() {
    let copies = tunnel_copies(Opts {
        peers: Some("Down"),
        ..Opts::default()
    });
    assert!(copies.is_empty(), "{copies:#?}");
    let o = Opts {
        peers: Some("Down"),
        leaf1_knows_host2: false,
        leaf1_extra: "interface Ethernet1/6\n  switchport\n  switchport access vlan 10\n  no shutdown\n",
        ..Default::default()
    };
    let t = estate(&o).builder.build().unwrap();
    let answer = run(&t, "198.51.100.11", "198.51.100.12");
    let paths = show(&answer);
    assert_eq!(paths.len(), 2, "{paths:?}");
    for (port, kind) in [
        ("Ethernet1/6", VerdictKind::Unknown),
        ("svi/Vlan10", VerdictKind::Drop),
    ] {
        assert_eq!(
            paths
                .iter()
                .filter(|(k, path)| *k == kind
                    && has(path, &format!("flood copy to port {port}"))
                    && !has(path, "flood copy to port nve1"))
                .count(),
            1,
            "{paths:?}"
        );
    }
}

#[test]
fn the_flood_goes_only_to_the_ingress_replication_peers_of_its_vni() {
    let copies = tunnel_copies(Opts {
        leaf1_peers: Some(
            r#"{"TABLE_nve_peers":{"ROW_nve_peers":[{"if-name":"nve1","peer-ip":"192.0.2.2","peer-state":"Up"},{"if-name":"nve1","peer-ip":"192.0.2.9","peer-state":"Up"}]}}"#,
        ),
        ..Opts::default()
    });
    assert_eq!(copies.len(), 1, "{copies:#?}");
    assert_eq!(copies[0].0, VerdictKind::Deliver, "{copies:#?}");
    assert!(
        has(&copies[0].1, "flood copy to port nve1(192.0.2.2)"),
        "{copies:#?}"
    );
}

#[test]
fn a_vni_with_no_ingress_replication_row_no_peer_table_or_another_table_key_makes_the_flood_unknown()
 {
    for (raw, why) in [
        (
            r#"{"TABLE_nve_vni_ingr_repl":{"ROW_nve_vni_ingr_repl":[{"vni":"10020","TABLE_peer":{"ROW_peer":[{"repl-ip":"192.0.2.2"}]}}]}}"#,
            "ingress replication peer list for VNI 10010 not collected",
        ),
        (
            r#"{"TABLE_nve_vni_ingr_repl":{"ROW_nve_vni_ingr_repl":[{"vni":"10010"}]}}"#,
            "ingress replication peer list for VNI 10010 not collected: the expected JSON table key TABLE_peer is missing in the section nve_ir",
        ),
        (
            r#"{"TABLE_vni":{"ROW_vni":[]}}"#,
            "ingress replication peer list for VNI 10010 not collected: the expected JSON table key TABLE_nve_vni_ingr_repl is missing in the section nve_ir",
        ),
        (
            r#"{"TABLE_nve_vni_ingress_replication":{"ROW_nve_vni_ingress_replication":[{"vni":"10010","TABLE_peer":{"ROW_peer":[{"repl-ip":"192.0.2.2"}]}}]}}"#,
            "ingress replication peer list for VNI 10010 not collected: the expected JSON table key TABLE_nve_vni_ingr_repl is missing in the section nve_ir",
        ),
        (
            r#"{"TABLE_nve_vni_ingr_repl":{"ROW_nve_vni_ingr_repl":[]}}"#,
            "ingress replication peer list for VNI 10010 not collected",
        ),
    ] {
        let copies = tunnel_copies(Opts {
            leaf1_ir: Some(raw),
            ..Opts::default()
        });
        assert_eq!(copies.len(), 1, "{copies:#?}");
        assert_eq!(copies[0].0, VerdictKind::Unknown, "{copies:#?}");
        assert!(has(&copies[0].1, why), "{why}: {copies:#?}");
    }
}

#[test]
fn an_output_acl_on_the_egress_of_the_outer_header_is_unknown() {
    let o = Opts {
        uplink_extra: "  ip access-group FABRIC out\n",
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let a = run(&t, "198.51.100.11", "198.51.100.12");
    let branches = show(&a);
    assert_eq!(branches[0].0, VerdictKind::Unknown, "{branches:#?}");
    assert!(
        has(&branches[0].1, "leaf1/vxlan/acl-out/Ethernet1/49"),
        "{branches:#?}"
    );
    assert_eq!(branches.len(), 1, "{branches:?}");
    assert!(a.replies.is_empty());
    let b = a.branches().next().unwrap();
    let stop = b.steps.last().unwrap();
    assert_eq!(
        stop.function.as_str(),
        "leaf1/vxlan/acl-out/Ethernet1/49",
        "{branches:?}"
    );
    assert!(
        stop.reason.detail.contains("output ACL FABRIC"),
        "{branches:?}"
    );
    assert!(
        stop.provenance
            .contains(&rsim_core::SourceSpan::new("leaf1/config", 18, 18)),
        "{:?}",
        stop.provenance
    );
}

#[test]
fn a_nat_role_on_the_egress_of_the_outer_header_is_unknown() {
    crate::cases::check!(
        a_nat_role_on_the_egress_of_the_outer_header_is_unknown_case,
        a_nat_role_on_the_underlay_makes_a_vxlan_packet_to_the_tunnel_end_unknown,
    );
}

fn a_nat_role_on_the_egress_of_the_outer_header_is_unknown_case() {
    let o = Opts {
        uplink_extra: "  ip nat outside\n",
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let a = run(&t, "198.51.100.11", "198.51.100.12");
    let branches = show(&a);
    assert_eq!(branches.len(), 1, "{branches:#?}");
    assert_eq!(branches[0].0, VerdictKind::Unknown, "{branches:#?}");
    assert!(
        has(&branches[0].1, "leaf1/vxlan/acl-out/Ethernet1/49") && has(&branches[0].1, "NAT role"),
        "{branches:#?}"
    );
}

#[test]
fn an_input_acl_on_the_underlay_makes_a_vxlan_packet_to_the_tunnel_end_unknown() {
    let o = Opts {
        uplink_extra: "  ip access-group FABRIC in\n",
        leaf1_extra: "ip access-list FABRIC\n  10 permit ip any any\n",
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let a = run(&t, "198.51.100.11", "198.51.100.12");
    let branches = show(&a);
    assert_eq!(branches.len(), 1, "{branches:#?}");
    assert_eq!(branches[0].0, VerdictKind::Deliver, "{branches:#?}");
    // The reply crosses the tunnel into the input ACL of leaf1.
    let reply = show(a.reply_of(0).expect("the reply ran"));
    assert_eq!(reply.len(), 1, "{reply:#?}");
    assert_eq!(reply[0].0, VerdictKind::Unknown, "{reply:#?}");
    assert!(
        has(&reply[0].1, "leaf1/acl-in/Ethernet1/49")
            && has(
                &reply[0].1,
                "input ACL or NAT role on a VXLAN packet to the tunnel end"
            ),
        "{reply:#?}"
    );
}

fn a_nat_role_on_the_underlay_makes_a_vxlan_packet_to_the_tunnel_end_unknown() {
    let o = Opts {
        uplink_extra: "  ip nat outside\n",
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    // The packet that leaf2 sends to the tunnel end of leaf1.
    let a = run(&t, "198.51.100.12", "198.51.100.11");
    let branches = show(&a);
    assert_eq!(branches.len(), 1, "{branches:#?}");
    assert_eq!(branches[0].0, VerdictKind::Unknown, "{branches:#?}");
    assert!(
        has(&branches[0].1, "leaf1/acl-in/Ethernet1/49")
            && has(
                &branches[0].1,
                "input ACL or NAT role on a VXLAN packet to the tunnel end"
            ),
        "{branches:#?}"
    );
}

#[test]
fn a_vni_section_with_no_vni_table_makes_the_tunnel_end_unknown() {
    let o = Opts {
        leaf2_vnis: Some(r#"{"TABLE_vni":{"ROW_vni":[]}}"#),
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let a = run(&t, "198.51.100.11", "198.51.100.12");
    let branches = show(&a);
    assert_eq!(branches.len(), 1, "{branches:#?}");
    let (verdict, steps) = &branches[0];
    assert_eq!(*verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(has(steps, "no TABLE_nve_vni"), "{steps:#?}");
}

#[test]
fn an_empty_vni_section_is_an_empty_table() {
    let o = Opts {
        leaf2_vnis: Some("{}"),
        ..Opts::default()
    };
    let e = estate(&o);
    assert!(
        e.notes["leaf2"]
            .iter()
            .any(|n| n.contains("VNI 10010: not in the collected VNIs")),
        "{:?}",
        e.notes["leaf2"]
    );
    let t = e.builder.build().unwrap();
    let empty = decap_of(&t, "192.0.2.2", 10010);
    assert_eq!(empty.len(), 1);
    assert_eq!(empty[0].outcome, Outcome::Drop);
    assert_eq!(empty[0].reason.code, rsim_core::ReasonCode::NoSegment);
    let sibling = two_vnis(r#"{"vni":"10020","vni-state":"Up"}"#);
    let absent = decap_of(&sibling, "192.0.2.2", 10010);
    assert_eq!(absent.len(), 1);
    assert_eq!(absent[0].outcome, Outcome::Drop);
    assert_eq!(absent[0].reason.code, rsim_core::ReasonCode::NoSegment);
    let live = decap_of(&sibling, "192.0.2.2", 10020);
    assert_eq!(live.len(), 1);
    assert_eq!(
        live[0].outcome,
        Outcome::Forward(FunctionId::new("leaf2/mac-tunnel"))
    );
}

#[test]
fn malformed_vni_rows_cannot_prove_that_a_segment_is_absent() {
    for (bytes, why) in [
        (r#"{"TABLE_nve_vni":{"ROW_nve_vni":7}}"#, "ROW_nve_vni"),
        (r#"{"TABLE_nve_vni":{}}"#, "ROW_nve_vni"),
        (
            r#"{"TABLE_nve_vni":{"ROW_nve_vni":[{"vni-state":"Up"}]}}"#,
            "has no VNI",
        ),
    ] {
        let t = estate(&Opts {
            leaf2_vnis: Some(bytes),
            ..Opts::default()
        })
        .builder
        .build()
        .unwrap();
        let b = decap_of(&t, "192.0.2.2", 10010);
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].outcome, Outcome::Unknown, "{bytes}");
        assert!(b[0].reason.detail.contains(why), "{:?}", b[0].reason);
    }
    let t = estate(&Opts {
        leaf2_vnis: Some(r#"{"TABLE_nve_vni":{"ROW_nve_vni":[]}}"#),
        ..Opts::default()
    })
    .builder
    .build()
    .unwrap();
    let b = decap_of(&t, "192.0.2.2", 10010);
    assert_eq!(b.len(), 1);
    assert_eq!(b[0].outcome, Outcome::Drop);
    assert_eq!(b[0].reason.code, rsim_core::ReasonCode::NoSegment);
}

fn two_vnis(rows: &str) -> Twin {
    let opts = Opts {
        member: "  member vni 10010\n    ingress-replication protocol bgp\n  member vni 10020\n    ingress-replication protocol bgp\n",
        ..Opts::default()
    };
    assemble(
        [1, 2]
            .into_iter()
            .map(|n| {
                let mut sections = sections(n, &opts);
                if n == 2 {
                    sections.get_mut("nve_vnis").unwrap().0 =
                        format!(r#"{{"TABLE_nve_vni":{{"ROW_nve_vni":[{rows}]}}}}"#).into_bytes();
                }
                Input::Nxos {
                    name: format!("leaf{n}"),
                    config: config(n, &opts)
                        .replace("vlan 1,10\n", "vlan 1,10,20\nvlan 20\n  vn-segment 10020\n")
                        .into_bytes(),
                    file: format!("leaf{n}/config"),
                    collected: collected(n, &opts),
                    sections,
                }
            })
            .collect(),
    )
    .builder
    .build()
    .unwrap()
}

#[test]
fn conflicting_and_unread_states_only_affect_their_own_vni() {
    let up = r#"{"vni":"10010","vni-state":"Up"}"#;
    let down = r#"{"vni":"10010","vni-state":"Down"}"#;
    let other = r#"{"vni":"10020","vni-state":"Up"}"#;
    for (a, b) in [(up, down), (down, up)] {
        let t = two_vnis(&format!("{a},{b},{other}"));
        let incoming = decap_of(&t, "192.0.2.2", 10010);
        assert_eq!(incoming.len(), 1);
        assert_eq!(incoming[0].outcome, Outcome::Unknown);
        let spans = &incoming[0].spans;
        for row in [1, 2] {
            assert!(
                spans.contains(&rsim_core::SourceSpan::row("leaf2/nve_vnis", row)),
                "{spans:?}"
            );
        }
        assert!(!spans.contains(&rsim_core::SourceSpan::row("leaf2/nve_vnis", 3)));
        assert!(
            incoming[0]
                .reason
                .detail
                .contains("conflicting Up and Down reports for VNI 10010")
        );
        assert!(matches!(
            decap_of(&t, "192.0.2.2", 10020)[0].outcome,
            Outcome::Forward(_)
        ));
        for (src, dst) in [
            ("198.51.100.11", "198.51.100.12"),
            ("198.51.100.12", "198.51.100.11"),
        ] {
            let path = show(&run(&t, src, dst));
            assert_eq!(path.len(), 1);
            assert_eq!(path[0].0, VerdictKind::Unknown, "{path:#?}");
            assert!(
                has(&path[0].1, "conflicting Up and Down reports for VNI 10010"),
                "{path:#?}"
            );
        }
    }
    let t = two_vnis(&format!(r#"{up},{up},{{"vni":"10020"}}"#));
    let incoming = decap_of(&t, "192.0.2.2", 10020);
    assert_eq!(incoming[0].outcome, Outcome::Unknown);
    assert!(
        incoming[0]
            .reason
            .detail
            .contains("state of VNI 10020 not known")
    );
    let a = run(&t, "198.51.100.11", "198.51.100.12");
    let path = show(&a);
    assert_eq!(path.len(), 1);
    assert_eq!(path[0].0, VerdictKind::Deliver, "{path:#?}");
    assert!(has(&path[0].1, "leaf2/vxlan-decap VXLAN VNI 10010"));
    let reply = a.reply_of(0).expect("a reply for the clean VNI");
    assert_eq!(
        reply.verdict().map(rsim_core::Verdict::kind),
        Some(VerdictKind::Deliver)
    );
    assert!(has(
        &show(reply)[0].1,
        "leaf2/vxlan/encap/192.0.2.1 VXLAN VNI 10010"
    ));
}

/// The run of a packet that leaf2 routes into VLAN 10 from its uplink.
fn routed_by_leaf2(t: &Twin) -> Vec<(VerdictKind, Vec<String>)> {
    let h = Header::request(ip("172.16.0.0"), ip("198.51.100.12"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    let a = Executor::new(t)
        .run(
            &Query::path(t, &h)
                .with_ingress("leaf2", "Ethernet1/49")
                .without_reply(),
        )
        .expect("the query runs");
    show(&a)
}

#[test]
fn a_switch_with_no_mac_table_section_gives_unknown_for_a_unicast_frame() {
    let o = Opts {
        leaf2_no_macs: true,
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let branches = routed_by_leaf2(&t);
    assert!(!branches.is_empty());
    for (verdict, steps) in &branches {
        assert_eq!(*verdict, VerdictKind::Unknown, "{steps:#?}");
        assert!(has(steps, "MAC table not collected"), "{steps:#?}");
    }
    // A frame out of the tunnel that the MAC lookup does not find.
    assert_eq!(miss_of(&t, "leaf2/mac-tunnel"), ["leaf2/mac-miss-tunnel"]);
}

/// The successors of a MAC lookup that are not a port egress.
fn miss_of(t: &Twin, f: &str) -> Vec<String> {
    t.function(&rsim_core::FunctionId::new(f))
        .expect("the MAC lookup")
        .successors()
        .iter()
        .map(ToString::to_string)
        .filter(|s| !s.contains("/port/") && !s.contains("/svi/") && !s.contains("vxlan/"))
        .collect()
}

#[test]
fn with_no_mac_table_a_frame_out_of_the_tunnel_finds_the_router_at_the_far_end_of_a_port() {
    let o = Opts {
        leaf2_no_macs: true,
        r3: true,
        ..Opts::default()
    };
    let mut leaf1 = collected(1, &o);
    leaf1
        .macs
        .push(mac_row("leaf1", R3_MAC, "nve1(192.0.2.2)", 2));
    leaf1
        .neighbours
        .push(arp("leaf1", "Vlan10", "198.51.100.13", R3_MAC, 3));
    let mut inputs: Vec<Input> = vec![
        Input::Nxos {
            name: "leaf1".into(),
            config: config(1, &o).into_bytes(),
            file: "leaf1/config".into(),
            collected: leaf1,
            sections: sections(1, &o),
        },
        Input::Nxos {
            name: "leaf2".into(),
            config: config(2, &o).into_bytes(),
            file: "leaf2/config".into(),
            collected: collected(2, &o),
            sections: sections(2, &o),
        },
    ];
    inputs.push(r3());
    let t = assemble(inputs).builder.build().expect("the twin builds");
    let h = Header::request(ip("172.16.0.1"), ip("198.51.100.13"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    let a = Executor::new(&t)
        .run(
            &Query::path(&t, &h)
                .with_ingress("leaf1", "Ethernet1/49")
                .without_reply(),
        )
        .expect("the query runs");
    let branches = show(&a);
    assert!(
        has(
            &branches[0].1,
            "leaf2/mac-tunnel 00:00:5e:00:53:33 on port Ethernet1/5"
        ),
        "{branches:#?}"
    );
    assert_eq!(branches.len(), 1, "{branches:?}");
    let (kind, steps) = &branches[0];
    assert_eq!(*kind, VerdictKind::Deliver, "{steps:?}");
    for proof in [
        "leaf1/vxlan/encap/192.0.2.2 VXLAN VNI 10010 from 192.0.2.1 to 192.0.2.2",
        "leaf2/vxlan-decap VXLAN VNI 10010, bridge domain leaf2/vlan10",
        "r3/in/GigabitEthernet0/0/0/1",
        "r3/route 198.51.100.13/32",
    ] {
        assert!(has(steps, proof), "{proof} {steps:?}");
    }
    assert!(
        steps.last().unwrap().starts_with("r3/deliver to r3"),
        "{steps:?}"
    );
}

#[test]
fn malformed_mac_container() {
    let o = Opts {
        leaf2_no_macs: true,
        leaf2_mac_section: Some(r#"{"TABLE_mac_address":{"ROW_mac_address":"truncated"}}"#),
        ..Opts::default()
    };
    let t = estate(&o).builder.build().unwrap();
    let branches = routed_by_leaf2(&t);
    assert!(!branches.is_empty());
    for (verdict, steps) in branches {
        assert_eq!(verdict, VerdictKind::Unknown);
        assert!(has(&steps, "MAC table not collected"));
    }
}

#[test]
fn an_empty_mac_table_section_is_an_empty_table() {
    let o = Opts {
        leaf2_no_macs: true,
        leaf2_mac_section: Some("{}"),
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let branches = routed_by_leaf2(&t);
    assert!(
        branches
            .iter()
            .any(|(_, s)| has(s, "flood copy to port Ethernet1/5")),
        "{branches:#?}"
    );
    assert!(
        branches
            .iter()
            .all(|(_, s)| !has(s, "MAC table not collected")),
        "{branches:#?}"
    );
    assert_eq!(miss_of(&t, "leaf2/mac-tunnel"), ["leaf2/flood-tunnel"]);
}

#[test]
fn a_tunnel_end_with_its_source_interface_in_another_vrf_uses_that_vrf_as_the_underlay() {
    let o = Opts {
        underlay: Some("UNDERLAY"),
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let branches = show(&run(&t, "198.51.100.11", "198.51.100.12"));
    assert_eq!(branches.len(), 1, "{branches:#?}");
    let (verdict, steps) = &branches[0];
    assert_eq!(*verdict, VerdictKind::Deliver, "{steps:#?}");
    for text in [
        "leaf1/vxlan/encap/192.0.2.2 VXLAN VNI 10010 from 192.0.2.1 to 192.0.2.2",
        "leaf1/vxlan/route 192.0.2.2/32 (ospf) in VRF UNDERLAY via 172.16.0.1 on Ethernet1/49",
        "leaf2/vxlan-decap VXLAN VNI 10010, bridge domain leaf2/vlan10",
        "leaf2/mac-tunnel 00:00:5e:00:53:12 on port Ethernet1/5",
    ] {
        assert!(has(steps, text), "{text}: {steps:#?}");
    }
    // A VXLAN packet in the default VRF is not for the tunnel end.
    let ctx = |v: &str| Context {
        vrf: Attr::Known(VrfId::new(v)),
        ..Context::default()
    };
    let b = decap_in(&t, "192.0.2.2", 10010, &ctx("UNDERLAY"));
    assert_eq!(b.len(), 1, "{b:#?}");
    assert_eq!(
        b[0].outcome,
        Outcome::Forward(FunctionId::new("leaf2/mac-tunnel")),
        "{b:#?}"
    );
    let b = decap_in(&t, "192.0.2.2", 10010, &ctx("default"));
    assert!(
        b.iter()
            .all(|x| x.outcome != Outcome::Forward(FunctionId::new("leaf2/mac-tunnel"))),
        "{b:#?}"
    );
    assert_eq!(b.len(), 1);
    assert_eq!(
        b[0].outcome,
        Outcome::Forward(FunctionId::new("leaf2/local")),
        "{b:?}"
    );
    assert_eq!(
        b[0].reason.detail,
        "VXLAN packets outside the VRF UNDERLAY or to no tunnel end of leaf2"
    );
}

#[test]
fn a_source_interface_that_is_shut_down_keeps_its_vrf_as_the_underlay_of_the_unknown_tunnel_end() {
    let o = Opts {
        underlay: Some("UNDERLAY"),
        leaf2_loopback_shutdown: true,
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let ctx = Context {
        vrf: Attr::Known(VrfId::new("UNDERLAY")),
        ..Context::default()
    };
    let b = decap_in(&t, "192.0.2.2", 10010, &ctx);
    assert!(!b.is_empty());
    for x in &b {
        assert_eq!(x.outcome, Outcome::Unknown, "{b:#?}");
        assert!(
            x.reason
                .detail
                .contains("source interface loopback1 not active"),
            "{b:#?}"
        );
    }
}

#[test]
fn a_source_interface_in_a_vrf_with_no_vrf_context_makes_the_tunnel_end_unknown() {
    let o = Opts {
        underlay: Some("UNDERLAY"),
        no_underlay_context: true,
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let branches = show(&run(&t, "198.51.100.11", "198.51.100.12"));
    assert!(!branches.is_empty());
    for (verdict, steps) in &branches {
        assert_eq!(*verdict, VerdictKind::Unknown, "{steps:#?}");
        assert!(
            has(
                steps,
                "VRF UNDERLAY of the source interface loopback1 not configured"
            ),
            "{steps:#?}"
        );
    }
}

/// The branches of the decapsulation of leaf2 on a VXLAN packet of the VNI
/// `vni` from leaf1 to `dst` in the default VRF.
fn decap_of(t: &Twin, dst: &str, vni: u32) -> Vec<Branch> {
    let ctx = Context {
        vrf: Attr::Known(VrfId::new("default")),
        ..Context::default()
    };
    decap_in(t, dst, vni, &ctx)
}

/// The branches of the decapsulation of leaf2 on a VXLAN packet of the VNI
/// `vni` from leaf1 to `dst` with the context `ctx`.
fn decap_in(t: &Twin, dst: &str, vni: u32, ctx: &Context) -> Vec<Branch> {
    let arena = t.arena(None);
    let outer = rsim_functions::OuterFields {
        udp_port: 4789,
        src_port: FieldValue::Known(49152),
        dscp: FieldValue::Known(0),
        ecn: FieldValue::Known(0),
    }
    .header(ip("192.0.2.1"), ip(dst), vni);
    let mut h = Header::request(ip("198.51.100.11"), ip("198.51.100.12"), PROTO_UDP).untagged();
    h.src_mac = FieldValue::Known(HOST1.parse().unwrap());
    h.dst_mac = FieldValue::Known(HOST2.parse().unwrap());
    let input = PacketSet::single(&arena, &h).encapsulate(&outer).done;
    let f = t
        .function(&FunctionId::new("leaf2/vxlan-decap"))
        .expect("the decapsulation is in the twin");
    let out = f.apply(&input, ctx, &FlowState::default());
    check_partition(&input, &out).unwrap();
    out
}

#[test]
fn a_frame_out_of_the_tunnel_comes_in_on_the_tunnel_port_from_each_underlay_ingress() {
    // The underlay VRF, the ingress interface and the ingress port of the
    // VXLAN packet.
    for (underlay, interface, port) in [
        (None, "Ethernet1/49", "Ethernet1/49"),
        (None, "Ethernet1/49.20", "Ethernet1/49"),
        (None, "port-channel1", "port-channel1"),
        (None, "Vlan20", "Ethernet1/49"),
        (Some("UNDERLAY"), "Ethernet1/49", "Ethernet1/49"),
    ] {
        let o = Opts {
            underlay,
            ..Opts::default()
        };
        let t = estate(&o).builder.build().expect("the twin builds");
        let ctx = Context {
            vrf: Attr::Known(VrfId::new(underlay.unwrap_or("default"))),
            ingress_interface: Attr::Known(InterfaceId::new(interface)),
            ingress_port: Attr::Known(PortId::new(port)),
            ..Context::default()
        };
        let b = decap_in(&t, "192.0.2.2", 10010, &ctx);
        let to_mac: Vec<&Branch> = b
            .iter()
            .filter(|x| x.outcome == Outcome::Forward(FunctionId::new("leaf2/mac-tunnel")))
            .collect();
        assert_eq!(to_mac.len(), 1, "{interface}: {b:#?}");
        let x = to_mac[0];
        assert_eq!(
            x.ctx.ingress_port,
            Attr::Known(PortId::new("nve1")),
            "{interface}"
        );
        for f in ["leaf2/mac-tunnel", "leaf2/flood-tunnel"] {
            let out = t
                .function(&FunctionId::new(f))
                .expect("the function is in the twin")
                .apply(&x.packets, &x.ctx, &x.state);
            check_partition(&x.packets, &out).unwrap();
            if f == "leaf2/flood-tunnel" {
                assert_eq!(out.len(), 2, "{interface} {f}: {out:?}");
                for (port, target) in [
                    ("Ethernet1/5", "leaf2/port/Ethernet1/5/out"),
                    ("svi/Vlan10", "leaf2/svi/Vlan10/out"),
                ] {
                    let branch = out
                        .iter()
                        .find(|br| br.flood_copy.as_ref().unwrap().port.as_str() == port)
                        .unwrap();
                    assert_eq!(branch.outcome, Outcome::Forward(FunctionId::new(target)));
                    assert_eq!(branch.flood_copy.as_ref().unwrap().count, 2);
                }
            } else {
                assert_eq!(out.len(), 1, "{interface} {f}: {out:?}");
                assert_eq!(
                    out[0].outcome,
                    Outcome::Forward(FunctionId::new("leaf2/port/Ethernet1/5/out")),
                    "{interface} {f}: {out:?}"
                );
                assert!(
                    out[0]
                        .reason
                        .detail
                        .contains("00:00:5e:00:53:12 on port Ethernet1/5")
                );
            }
            assert!(
                out.iter().all(|y| y.outcome != Outcome::Unknown),
                "{interface} {f}: {out:#?}"
            );
        }
    }
}

#[test]
fn a_multicast_group_that_is_not_one_multicast_address_makes_the_tunnel_end_unknown() {
    for (member, group, dst) in [
        (
            "  member vni 10010\n    mcast-group 233.252.0.0/24\n",
            "233.252.0.0/24",
            "233.252.0.0",
        ),
        (
            "  member vni 10010\n    mcast-group 203.0.113.200\n",
            "203.0.113.200",
            "203.0.113.200",
        ),
    ] {
        let o = Opts {
            member,
            ..Opts::default()
        };
        let t = estate(&o).builder.build().expect("the twin builds");
        let why = format!("VNI 10010: multicast group {group} not read");
        let branches = show(&run(&t, "198.51.100.11", "198.51.100.12"));
        assert_eq!(branches.len(), 1, "{group}: {branches:#?}");
        assert_eq!(
            branches[0].0,
            VerdictKind::Unknown,
            "{group}: {branches:#?}"
        );
        assert!(has(&branches[0].1, &why), "{group}: {branches:#?}");
        let b = decap_of(&t, dst, 10010);
        assert!(!b.is_empty(), "{group}");
        for x in &b {
            assert_eq!(x.outcome, Outcome::Unknown, "{group}: {b:#?}");
            assert!(x.reason.detail.contains(&why), "{group}: {b:#?}");
        }
    }
}

#[test]
fn a_unicast_frame_to_a_peer_tunnel_end_that_is_not_up_is_unknown() {
    for (peers, raw, why) in [
        (Some("Down"), None, "NVE peer 192.0.2.2 down"),
        (None, None, "NVE peer 192.0.2.2: no NVE peer section"),
        (
            Some("Up"),
            Some(
                r#"{"TABLE_nve_peers":{"ROW_nve_peers":[{"if-name":"nve1","peer-ip":"192.0.2.9","peer-state":"Up"}]}}"#,
            ),
            "NVE peer 192.0.2.2 not in the NVE peers",
        ),
    ] {
        let o = Opts {
            peers,
            leaf1_peers: raw,
            ..Opts::default()
        };
        let t = estate(&o).builder.build().expect("the twin builds");
        let branches = show(&run(&t, "198.51.100.11", "198.51.100.12"));
        assert_eq!(branches.len(), 1, "{why}: {branches:#?}");
        let (verdict, steps) = &branches[0];
        assert_eq!(*verdict, VerdictKind::Unknown, "{why}: {steps:#?}");
        assert!(
            has(steps, "leaf1/vxlan/encap/192.0.2.2"),
            "{why}: {steps:#?}"
        );
        assert!(has(steps, why), "{why}: {steps:#?}");
    }
}

use rsim_test_support::spans;

/// The branches of a routed packet from host1 to `dst` that enters leaf1 on
/// Vlan10.
fn routed_by_leaf1(t: &Twin, dst: &str) -> Answer {
    let h = Header::request(ip("198.51.100.11"), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    Executor::new(t)
        .run(
            &Query::path(t, &h)
                .with_ingress("leaf1", "Vlan10")
                .without_reply(),
        )
        .expect("the query runs")
}

/// The verdict and the functions of each branch.
fn functions(a: &Answer) -> Vec<(VerdictKind, Vec<String>)> {
    a.branches()
        .map(|b| {
            (
                b.verdict.kind(),
                b.steps.iter().map(|s| s.function.to_string()).collect(),
            )
        })
        .collect()
}

#[test]
fn the_ip_unnumbered_and_medium_p2p_lines_are_handled_and_read() {
    let e = estate(&Opts {
        unnumbered: Some("loopback0"),
        ..Opts::default()
    });
    for leaf in ["leaf1", "leaf2"] {
        let c = &e.coverage[leaf];
        let unhandled: Vec<&String> = c.unhandled.keys().collect();
        assert!(unhandled.is_empty(), "{leaf}: {unhandled:?}");
        assert!(e.unread[leaf].is_empty(), "{leaf}: {:?}", e.unread[leaf]);
    }
    let t = e.builder.build().unwrap();
    spans::assert_spans(&t);
    use rsim_ingest::{State, nxos, route_tables::RouteTables};
    for n in 1..=2 {
        let config = config(
            n,
            &Opts {
                unnumbered: Some("loopback0"),
                ..Default::default()
            },
        );
        let doc = nxos::read_text(config.as_bytes());
        let table = nxos::table(&RouteTables::uniform(true, nxos::dynamic_vrfs(&doc)));
        let cfg = nxos::read(&doc, &table);
        for (line, word) in [(19, "medium p2p"), (20, "ip unnumbered loopback0")] {
            let path = ["interface Ethernet1/49", word];
            assert_eq!(
                doc.root.at(&path).unwrap().first_line,
                line,
                "leaf{n} {path:?}"
            );
            assert_eq!(table.state(&path), State::Handled);
            assert!(cfg.read.contains(&line));
        }
        let port = cfg
            .interfaces
            .iter()
            .find(|i| i.name == "Ethernet1/49")
            .unwrap();
        let (borrowed, lines) = port.unnumbered.as_ref().unwrap();
        assert_eq!(
            (borrowed.as_str(), lines.first, lines.last),
            ("loopback0", 20, 20)
        );
        crate::binding_spans(
            &t,
            &[(
                &format!("leaf{n}/in/Ethernet1/49"),
                &format!("leaf{n}/config"),
                17,
                22,
            )],
        );
    }
}

#[test]
fn an_unnumbered_fabric_link_gives_the_paths_and_verdicts_of_the_numbered_link() {
    let numbered = estate(&Opts::default())
        .builder
        .build()
        .expect("the twin builds");
    let unnumbered = estate(&Opts {
        unnumbered: Some("loopback0"),
        ..Opts::default()
    })
    .builder
    .build()
    .expect("the twin builds");
    for (src, dst) in [
        ("198.51.100.11", "198.51.100.12"),
        ("198.51.100.12", "198.51.100.11"),
    ] {
        let (a, b) = (run(&numbered, src, dst), run(&unnumbered, src, dst));
        assert_eq!(
            functions(&a),
            functions(&b),
            "{src} to {dst}: {:#?}",
            show(&b)
        );
        assert_eq!(
            a.reply_of(0).map(functions),
            b.reply_of(0).map(functions),
            "{src} to {dst}"
        );
    }
    let (a, b) = (
        routed_by_leaf1(&numbered, "192.0.2.2"),
        routed_by_leaf1(&unnumbered, "192.0.2.2"),
    );
    assert_eq!(functions(&a), functions(&b), "{:#?}", show(&b));
    let routed = show(&b);
    assert!(
        routed
            .iter()
            .all(|(_, s)| has(s, "leaf1/nexthop next hop of Ethernet1/49, leaf2")),
        "{routed:#?}"
    );
    let a = run(&unnumbered, "198.51.100.11", "198.51.100.12");
    let branches = show(&a);
    assert_eq!(branches.len(), 1, "{branches:#?}");
    let (verdict, steps) = &branches[0];
    assert_eq!(*verdict, VerdictKind::Deliver, "{steps:#?}");
    for text in [
        "leaf1/vxlan/route 192.0.2.2/32 (ospf) in VRF default via 192.0.2.102 on Ethernet1/49",
        "leaf1/vxlan/nexthop next hop of Ethernet1/49, leaf2",
        "leaf2/vxlan-decap VXLAN VNI 10010, bridge domain leaf2/vlan10",
    ] {
        assert!(has(steps, text), "{text}: {steps:#?}");
    }
}

#[test]
fn an_ip_unnumbered_line_to_a_loopback_that_is_not_in_the_config_gives_unknown_with_the_reason() {
    let t = estate(&Opts {
        unnumbered: Some("loopback9"),
        ..Opts::default()
    })
    .builder
    .build()
    .expect("the twin builds");
    let why = "ip unnumbered loopback9, address not known, loopback9 not in the config";
    for (dst, a) in [
        ("198.51.100.12", run(&t, "198.51.100.11", "198.51.100.12")),
        ("192.0.2.2", routed_by_leaf1(&t, "192.0.2.2")),
    ] {
        let branches = show(&a);
        assert!(!branches.is_empty(), "{dst}");
        for (verdict, steps) in &branches {
            assert_eq!(*verdict, VerdictKind::Unknown, "{dst}: {steps:#?}");
            assert!(has(steps, why), "{dst}: {steps:#?}");
        }
    }
    let branches = show(&run(&t, "198.51.100.11", "198.51.100.12"));
    assert!(
        has(&branches[0].1, &format!("Ethernet1/49: {why}")),
        "{branches:#?}"
    );
}

#[test]
fn gateway_flood_needs_an_operational_vni_and_replication() {
    use rsim_ingest::scenario::{Layer, SourcePatch};
    use rsim_test_support::delta;
    for (vni, ir, reason) in [
        ("Up", None, Some("2 active routers")),
        // A missing report about .9 cannot change the election between .1 and .2.
        (
            "Up",
            Some(
                r#"{"TABLE_nve_vni_ingr_repl":{"ROW_nve_vni_ingr_repl":[{"vni":"10010","TABLE_peer":{"ROW_peer":[{"repl-ip":"192.0.2.9"},{"repl-ip":"192.0.2.2"}]}}]}}"#,
            ),
            Some("2 active routers"),
        ),
        (
            "Up",
            Some(
                r#"{"TABLE_nve_vni_ingr_repl":{"ROW_nve_vni_ingr_repl":[{"vni":"10010","TABLE_peer":{"ROW_peer":[{},{"repl-ip":"192.0.2.2"}]}}]}}"#,
            ),
            Some("2 active routers"),
        ),
        ("Down", None, None),
        ("Up", Some(""), Some("replication")),
    ] {
        let o = Opts {
            vni_state: vni,
            leaf1_ir: ir,
            ..Default::default()
        };
        let inputs=(1..=2).map(|n|{
            let mut rows=sections(n,&o);
            let row=serde_json::json!({"sh_if_index":"Vlan10","sh_group_num":10,"sh_group_state":"Active","sh_vip":"198.51.100.254","sh_vmac":"0000.0c9f.f00a"});
            let data=serde_json::json!({"TABLE_grp_detail":{"ROW_grp_detail":[row]}});
            rows.insert("hsrp".into(),(data.to_string().into_bytes(),format!("leaf{n}/hsrp")));
            let cfg=config(n,&o).replace("feature nv overlay","feature hsrp\nfeature nv overlay").replace("interface Ethernet1/5\n","  hsrp 10\n    ip 198.51.100.254\ninterface Ethernet1/5\n");
            Input::Nxos{name:format!("leaf{n}"),file:format!("leaf{n}/config"),config:cfg.into_bytes(),collected:collected(n,&o),sections:rows}
        }).collect();
        let edits = [Layer::Source(SourcePatch::MergeSnippet {
            device: "leaf1".into(),
            section: "config".into(),
            text: "interface Vlan10\n  hsrp 10\n    priority 150\n".into(),
        })];
        let estate =
            delta::assemble_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &edits).unwrap();
        for d in ["leaf1", "leaf2"] {
            let why = estate.notes[d]
                .iter()
                .find(|line| line.contains("active router not known"));
            assert_eq!(
                why.is_some(),
                reason.is_some(),
                "{vni} {ir:?} {d} {:?}",
                estate.notes[d]
            );
            if let Some(reason) = reason {
                assert!(why.unwrap().contains(reason), "{d} {why:?}");
            }
        }
        let t = estate.builder.build().unwrap();
        for n in 1..=2 {
            let dev = format!("leaf{n}");
            let mut h = Header::request(
                ip(&format!("198.51.100.1{n}")),
                ip("198.51.100.254"),
                PROTO_TCP,
            )
            .with_src_port(40000)
            .with_dst_port(443)
            .untagged();
            h.dst_mac = FieldValue::Known("00:00:0c:9f:f0:0a".parse().unwrap());
            h.src_mac = FieldValue::Known(if n == 1 { HOST1 } else { HOST2 }.parse().unwrap());
            let a = Executor::new(&t)
                .run(
                    &Query::path(&t, &h)
                        .with_ingress(dev.as_str(), "Ethernet1/5")
                        .without_reply(),
                )
                .unwrap();
            let paths = show(&a);
            assert!(!paths.is_empty());
            if reason.is_some() {
                assert!(
                    paths.iter().all(|(k, _)| *k != VerdictKind::Deliver),
                    "{vni} {ir:?} {dev}: {paths:?}"
                );
                assert!(
                    paths
                        .iter()
                        .any(|(k, p)| *k == VerdictKind::Unknown && has(p, "HSRP group 10")),
                    "{vni} {ir:?} {dev}: {paths:?}"
                );
            } else {
                let [(kind, steps)] = paths.as_slice() else {
                    panic!("{vni} {ir:?} {dev}: {paths:?}")
                };
                assert_eq!(*kind, VerdictKind::Deliver, "{vni} {ir:?} {dev}: {steps:?}");
                assert!(
                    steps
                        .last()
                        .unwrap()
                        .starts_with(&format!("{dev}/deliver ")),
                    "{steps:?}"
                );
            }
        }
    }
}

#[test]
fn a_static_ingress_replication_peer_with_no_peer_section_is_unknown() {
    for (peers, raw, expected, why) in [
        (
            Some("Up"),
            None,
            Some(VerdictKind::Deliver),
            "leaf2/vxlan-decap",
        ),
        (Some("Down"), None, None, ""),
        (
            None,
            None,
            Some(VerdictKind::Unknown),
            "no NVE peer section",
        ),
        (
            Some("Up"),
            Some(r#"{"TABLE_nve_peers":{"ROW_nve_peers":[]}}"#),
            Some(VerdictKind::Unknown),
            "192.0.2.2 not in the NVE peers",
        ),
        (
            Some("Up"),
            Some(
                r#"{"TABLE_nve_peers":{"ROW_nve_peers":[{"if-name":"nve1","peer-ip":"192.0.2.9","peer-state":"Up"}]}}"#,
            ),
            Some(VerdictKind::Unknown),
            "192.0.2.2 not in the NVE peers",
        ),
    ] {
        let o = Opts {
            peers,
            leaf1_peers: raw,
            leaf1_knows_host2: false,
            ..Opts::default()
        };
        let inputs = (1..=2)
            .map(|n| {
                let peer = 3 - n;
                let mut cfg = config(n, &o)
                    .replace("nv overlay evpn\n", "")
                    .replace("  host-reachability protocol bgp\n", "")
                    .replace(
                        "ingress-replication protocol bgp",
                        &format!(
                            "ingress-replication protocol static\n      peer-ip 192.0.2.{peer}"
                        ),
                    );
                cfg.truncate(cfg.find("\nevpn\n").unwrap());
                cfg.push_str(&format!(
                    "\nip route 192.0.2.{peer}/32 172.16.0.{}\n",
                    peer - 1
                ));
                let mut sections = sections(n, &o);
                sections.remove("nve_ir");
                let mut collected = collected(n, &o);
                collected.routes[1].protocol = "static".into();
                Input::Nxos {
                    name: format!("leaf{n}"),
                    file: format!("leaf{n}/config"),
                    config: cfg.into_bytes(),
                    collected,
                    sections,
                }
            })
            .collect();
        let t = assemble(inputs).builder.build().unwrap();
        let branches = show(&run(&t, "198.51.100.11", "198.51.100.12"));
        let copies: Vec<_> = branches
            .iter()
            .filter(|(_, s)| has(s, "flood copy to port nve1(192.0.2.2)"))
            .collect();
        assert_eq!(
            copies.len(),
            usize::from(expected.is_some()),
            "{branches:#?}"
        );
        if let Some(kind) = expected {
            assert_eq!(copies[0].0, kind, "{branches:#?}");
            assert!(has(&copies[0].1, why), "{branches:#?}");
        }
        let local = show(&run(&t, "198.51.100.11", "198.51.100.1"));
        assert_eq!(local[0].0, VerdictKind::Deliver, "{local:#?}");
    }
}

mod peers;
