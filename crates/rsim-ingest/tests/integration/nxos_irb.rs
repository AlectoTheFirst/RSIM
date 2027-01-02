//! Two NX-OS leaves with symmetric routing over a layer 3 VNI and an
//! anycast gateway, on synthetic configs and sections.

use std::collections::BTreeMap;
use std::net::IpAddr;

use rsim_core::SourceSpan;
use rsim_core::{
    Attr, Branch, Context, FieldValue, FlowState, FunctionId, Header, Outcome, PROTO_TCP,
    PROTO_UDP, PacketSet, VerdictKind, VrfId,
};
use rsim_engine::TwinBuilder;
use rsim_engine::{Answer, Executor, Query, Twin, check_partition};
use rsim_guard::Category;
use rsim_ingest::bgp_build::VrfBgp;
use rsim_ingest::collected::{
    Collected, LinkRow, MacRow, NeighbourRow, ROUTES_NOT_READ, RouteRow, UnreadRoute, row_span,
};
use rsim_ingest::estate::{Estate, Input, assemble, assemble_scenario};
use rsim_ingest::links::External;
use rsim_ingest::nxos;
use rsim_ingest::route_tables::RouteTables;
use rsim_ingest::scenario::{DeviceScenario, Layer, Pass, SourcePatch};
use rsim_routing::bgp::OverlayCandidate;

const HOST1: &str = "00:00:5e:00:53:11";
const HOST2: &str = "00:00:5e:00:53:12";

/// The options of the fixture.
#[derive(Clone)]
struct Opts {
    /// The `fabric forwarding anycast-gateway-mac` line.
    anycast_line: &'static str,
    /// The VNI of the VXLAN path to the far host in the route table section
    /// of leaf1.
    segid: u32,
    /// True if leaf2 has the SVI of the layer 3 VNI.
    l3_svi: bool,
    /// The suffix of the VXLAN next hop of leaf1, for example `%default`.
    suffix: &'static str,
    /// True if the BGP config of leaf1 sends the LAN of VRF RED as an EVPN
    /// IP prefix route to leaf2.
    evpn: bool,
    /// The protocol word of the collected route to the far tunnel end.
    underlay: &'static str,
    /// The `router-mac` of the peer in the NVE peer section, in place of
    /// the MAC of the SVI `Vlan3001` of the peer.
    peer_rmac: Option<&'static str>,
    /// An extra line of the NVE interface.
    nve_line: &'static str,
    /// An extra line of the NVE interface of leaf1 only.
    leaf1_nve_line: &'static str,
    /// The replication line of the layer 2 VNI 10010.
    l2_replication: &'static str,
    /// The state of the row of the NVE peer section of leaf1.
    leaf1_peer_state: &'static str,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            anycast_line: "fabric forwarding anycast-gateway-mac 0000.5e00.5300\n",
            segid: 50001,
            l3_svi: true,
            suffix: "",
            evpn: false,
            underlay: "ospf-1",
            peer_rmac: None,
            nve_line: "",
            leaf1_nve_line: "",
            l2_replication: "    ingress-replication protocol bgp\n",
            leaf1_peer_state: "Up",
        }
    }
}

fn config(n: u8, o: &Opts) -> String {
    let link = if n == 1 { "172.16.0.0" } else { "172.16.0.1" };
    let access = if n == 1 { 10 } else { 20 };
    let l3_svi = if n == 1 || o.l3_svi {
        "interface Vlan3001\n  no shutdown\n  vrf member RED\n  ip forward\n"
    } else {
        ""
    };
    format!(
        "hostname leaf{n}
feature nv overlay
nv overlay evpn
{anycast}vlan 1,10,20,3001
vlan 10
  vn-segment 10010
vlan 20
  vn-segment 10020
vlan 3001
  vn-segment 50001
vrf context RED
  vni 50001
  rd auto
  address-family ipv4 unicast
    route-target both auto evpn
interface nve1
  no shutdown
  host-reachability protocol bgp
  source-interface loopback1
{nve_line}  member vni 10010
{l2_replication}  member vni 10020
    ingress-replication protocol bgp
  member vni 50001 associate-vrf
interface loopback1
  ip address 192.0.2.{n}/32
interface Ethernet1/49
  no switchport
  ip address {link}/31
  no shutdown
interface Vlan10
  no shutdown
  vrf member RED
  ip address 198.51.100.1/24
  fabric forwarding mode anycast-gateway
interface Vlan20
  no shutdown
  vrf member RED
  ip address 203.0.113.1/24
  fabric forwarding mode anycast-gateway
{l3_svi}interface Ethernet1/5
  switchport
  switchport access vlan {access}
  no shutdown
evpn
  vni 10010 l2
    rd auto
    route-target import auto
    route-target export auto
  vni 10020 l2
    rd auto
    route-target both auto
{bgp}",
        anycast = o.anycast_line,
        nve_line = if n == 1 {
            format!("{}{}", o.nve_line, o.leaf1_nve_line)
        } else {
            o.nve_line.to_string()
        },
        l2_replication = o.l2_replication,
        bgp = if o.evpn {
            evpn_bgp(n, "198.51.100.0/24")
        } else {
            format!("router bgp 65000\n  neighbor 172.16.0.{}\n", 2 - n)
        },
    )
}

/// The BGP config of leaf `n` with an EVPN session between the loopbacks and
/// the network `lan` in VRF RED.
fn evpn_bgp(n: u8, lan: &str) -> String {
    format!(
        "router bgp 65000
  router-id 192.0.2.{n}
  address-family l2vpn evpn
  neighbor 192.0.2.{peer}
    remote-as 65000
    update-source loopback1
    address-family l2vpn evpn
      send-community extended
  vrf RED
    router-id 192.0.2.{n}
    address-family ipv4 unicast
      network {lan}
      advertise l2vpn evpn
",
        peer = 3 - n,
    )
}

fn route(
    dev: &str,
    i: u64,
    vrf: &str,
    prefix: &str,
    protocol: &str,
    gw: Option<&str>,
    iface: Option<&str>,
) -> RouteRow {
    RouteRow {
        vrf: vrf.into(),
        prefix: prefix.into(),
        protocol: protocol.into(),
        selected: true,
        next_hop: gw.map(Into::into),
        interface: iface.map(Into::into),
        kind: None,
        active: None,
        span: row_span(dev, "routes", "b1", i),
        distance: None,
        metric: None,
    }
}

fn mac_row(dev: &str, vlan: u64, mac: &str, port: &str, i: u64) -> MacRow {
    MacRow {
        vlan,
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

/// The far host and the tunnel end of leaf `n`.
fn far(n: u8) -> (&'static str, &'static str) {
    if n == 1 {
        ("203.0.113.12", "192.0.2.2")
    } else {
        ("198.51.100.11", "192.0.2.1")
    }
}

fn collected(n: u8, o: &Opts) -> Collected {
    let dev = format!("leaf{n}");
    let d = dev.as_str();
    let (local_link, peer_link) = if n == 1 {
        ("172.16.0.0", "172.16.0.1")
    } else {
        ("172.16.0.1", "172.16.0.0")
    };
    let (far_host, far_vtep) = far(n);
    let (host, host_ip, svi, vlan) = if n == 1 {
        (HOST1, "198.51.100.11", "Vlan10", 10)
    } else {
        (HOST2, "203.0.113.12", "Vlan20", 20)
    };
    Collected {
        routes: vec![
            route(
                d,
                0,
                "default",
                &format!("192.0.2.{n}/32"),
                "local",
                None,
                Some("loopback1"),
            ),
            route(
                d,
                1,
                "default",
                &format!("{far_vtep}/32"),
                o.underlay,
                Some(peer_link),
                Some("Ethernet1/49"),
            ),
            route(
                d,
                2,
                "default",
                "172.16.0.0/31",
                "direct",
                None,
                Some("Ethernet1/49"),
            ),
            route(
                d,
                3,
                "default",
                &format!("{local_link}/32"),
                "local",
                None,
                Some("Ethernet1/49"),
            ),
            route(
                d,
                4,
                "RED",
                "198.51.100.0/24",
                "direct",
                None,
                Some("Vlan10"),
            ),
            route(
                d,
                5,
                "RED",
                "203.0.113.0/24",
                "direct",
                None,
                Some("Vlan20"),
            ),
            route(
                d,
                6,
                "RED",
                &format!("{far_host}/32"),
                "bgp-65000",
                Some(&format!("{far_vtep}{}", if n == 1 { o.suffix } else { "" })),
                None,
            ),
        ],
        links: vec![
            link(d, "Ethernet1/49", &format!("00:00:5e:00:53:4{n}"), 0),
            link(d, "Vlan10", &format!("00:00:5e:00:53:5{n}"), 1),
            link(d, "Vlan20", &format!("00:00:5e:00:53:6{n}"), 2),
            link(d, "Vlan3001", &format!("00:00:5e:00:53:7{n}"), 3),
        ],
        neighbours: vec![
            arp(
                d,
                "Ethernet1/49",
                peer_link,
                &format!("00:00:5e:00:53:4{}", 3 - n),
                0,
            ),
            arp(d, svi, host_ip, host, 1),
        ],
        macs: vec![mac_row(d, vlan, host, "Eth1/5", 0)],
        ..Collected::default()
    }
}

fn sections(n: u8, o: &Opts) -> BTreeMap<String, (Vec<u8>, String)> {
    let peer = 3 - n;
    let host = format!("leaf{n}");
    let ifs: Vec<String> = [
        "Ethernet1/49",
        "Ethernet1/5",
        "Vlan10",
        "Vlan20",
        "Vlan3001",
        "loopback1",
        "nve1",
    ]
    .iter()
    .map(|i| format!(r#"{{"interface":"{i}","admin_state":"up","state":"up","svi_admin_state":"up","svi_line_proto":"up"}}"#))
    .collect();
    let vnis: Vec<String> = [10010, 10020, 50001]
        .iter()
        .map(|v| format!(r#"{{"if-name":"nve1","vni":"{v}","vni-state":"Up"}}"#))
        .collect();
    let (far_host, far_vtep) = far(n);
    let segid = if n == 1 { o.segid } else { 50001 };
    let suffix = if n == 1 { o.suffix } else { "" };
    let rib = format!(
        r#"{{"TABLE_vrf":{{"ROW_vrf":[{{"vrf-name-out":"RED","TABLE_addrf":{{"ROW_addrf":[{{"addrf":"ipv4","TABLE_prefix":{{"ROW_prefix":[{{"ipprefix":"{far_host}/32","TABLE_path":{{"ROW_path":[{{"ipnexthop":"{far_vtep}{suffix}","clientname":"bgp-65000","ubest":"true","segid":"{segid}","encap":"vxlan"}}]}}}}]}}}}]}}}}]}}}}"#
    );
    let m = BTreeMap::from([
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
        (
            "nve_vnis".to_string(),
            format!(
                r#"{{"TABLE_nve_vni":{{"ROW_nve_vni":[{}]}}}}"#,
                vnis.join(",")
            ),
        ),
        (
            "nve_peers".to_string(),
            format!(
                r#"{{"TABLE_nve_peers":{{"ROW_nve_peers":[{{"if-name":"nve1","peer-ip":"192.0.2.{peer}","peer-state":"{}","router-mac":"{}"}}]}}}}"#,
                if n == 1 { o.leaf1_peer_state } else { "Up" },
                o.peer_rmac.unwrap_or(&format!("0000.5e00.537{peer}")),
            ),
        ),
        (
            "nve_ir".to_string(),
            format!(
                r#"{{"TABLE_nve_vni_ingr_repl":{{"ROW_nve_vni_ingr_repl":[{{"vni":"10010","TABLE_peer":{{"ROW_peer":[{{"repl-ip":"192.0.2.{peer}"}}]}}}},{{"vni":"10020","TABLE_peer":{{"ROW_peer":[{{"repl-ip":"192.0.2.{peer}"}}]}}}}]}}}}"#
            ),
        ),
        ("rib".to_string(), rib),
    ]);
    m.into_iter()
        .map(|(k, v)| (k.clone(), (v.into_bytes(), format!("{host}/{k}"))))
        .collect()
}

fn estate(o: &Opts) -> Estate {
    pair(o, o)
}

fn pair(left: &Opts, right: &Opts) -> Estate {
    assemble(leaves(left, right))
}

fn leaves(left: &Opts, right: &Opts) -> Vec<Input> {
    [(1, left), (2, right)]
        .into_iter()
        .map(|(n, o)| Input::Nxos {
            name: format!("leaf{n}"),
            config: config(n, o).into_bytes(),
            file: format!("leaf{n}/config"),
            collected: collected(n, o),
            sections: sections(n, o),
        })
        .collect()
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn run(t: &Twin) -> Answer {
    let h = Header::request(ip("198.51.100.11"), ip("203.0.113.12"), PROTO_TCP)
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
fn the_vxlan_and_anycast_lines_are_handled_and_read() {
    let e = estate(&Opts::default());
    for leaf in ["leaf1", "leaf2"] {
        let unhandled: Vec<&String> = e.coverage[leaf].unhandled.keys().collect();
        assert!(unhandled.is_empty(), "{leaf}: {unhandled:?}");
        assert!(e.unread[leaf].is_empty(), "{leaf}: {:?}", e.unread[leaf]);
    }
    let t = e.builder.build().unwrap();
    for n in 1..=2 {
        let config = config(n, &Opts::default());
        let doc = nxos::read_text(config.as_bytes());
        let table = nxos::table(&RouteTables::uniform(true, nxos::dynamic_vrfs(&doc)));
        let cfg = nxos::read(&doc, &table);
        for (path, line) in [
            (vec!["interface nve1", "member vni 50001 associate-vrf"], 25),
            (
                vec!["interface Vlan10", "fabric forwarding mode anycast-gateway"],
                36,
            ),
            (vec!["interface Vlan3001", "ip forward"], 45),
            (vec!["evpn", "vni 10010 l2", "route-target import auto"], 53),
        ] {
            assert_eq!(
                doc.root.at(&path).unwrap().first_line,
                line,
                "leaf{n}: {path:?}"
            );
            assert_eq!(
                table.state(&path),
                rsim_ingest::State::Handled,
                "leaf{n}: {path:?}"
            );
            assert!(cfg.read.contains(&line), "leaf{n}: {path:?}");
        }
        crate::binding_spans(
            &t,
            &[
                (
                    &format!("leaf{n}/in/Vlan3001"),
                    &format!("leaf{n}/config"),
                    42,
                    45,
                ),
                (
                    &format!("leaf{n}/vxlan/encap-l3"),
                    &format!("leaf{n}/config"),
                    17,
                    25,
                ),
            ],
        );
    }
}

#[test]
fn a_routed_packet_crosses_the_layer_3_vni_and_the_reply_comes_back() {
    let t = estate(&Opts::default())
        .builder
        .build()
        .expect("the twin builds");
    spans::assert_spans(&t);
    crate::binding_spans(
        &t,
        &[
            ("leaf1/vxlan/encap-l3", "leaf1/config", 17, 25),
            ("leaf2/vxlan-decap-l3", "leaf2/config", 17, 25),
        ],
    );
    let a = run(&t);
    let branches = show(&a);
    assert_eq!(branches.len(), 1, "{branches:#?}");
    let (verdict, steps) = &branches[0];
    assert_eq!(*verdict, VerdictKind::Deliver, "{steps:#?}");
    for text in [
        "leaf1/host/Ethernet1/5 from 00:00:5e:00:53:11 to the gateway 00:00:5e:00:53:00",
        "leaf1/route 203.0.113.12/32 (bgp) in VRF RED via 192.0.2.2 on nve1",
        "leaf1/nexthop next hop of nve1, peer tunnel end",
        "leaf1/vxlan/encap-l3 VXLAN VNI 50001 from 192.0.2.1 to 192.0.2.2, VRF RED",
        "leaf2/vxlan-decap-l3 VXLAN VNI 50001, VRF RED",
        "leaf2/in/Vlan3001 enter leaf2 on Vlan3001",
        "leaf2/route 203.0.113.0/24 in VRF RED connected on Vlan20",
    ] {
        assert!(has(steps, text), "{text}: {steps:#?}");
    }
    let reply = a.reply_of(0).expect("the reply ran");
    let rb = show(reply);
    assert_eq!(rb[0].0, VerdictKind::Deliver, "{rb:#?}");
    assert!(
        has(&rb[0].1, "leaf1/vxlan-decap-l3 VXLAN VNI 50001, VRF RED"),
        "{rb:#?}"
    );
}

#[test]
fn a_tunnel_end_with_an_unread_route_row_with_no_vrf_builds_and_a_routed_packet_is_unknown() {
    let o = Opts::default();
    let e = assemble(
        [1u8, 2]
            .iter()
            .map(|&n| {
                let mut collected = collected(n, &o);
                if n == 1 {
                    collected.unread_routes.push(UnreadRoute {
                        vrf: None,
                        span: row_span("leaf1", "routes", "b1", 90),
                    });
                }
                Input::Nxos {
                    name: format!("leaf{n}"),
                    config: config(n, &o).into_bytes(),
                    file: format!("leaf{n}/config"),
                    collected,
                    sections: sections(n, &o),
                }
            })
            .collect(),
    );
    let t = e.builder.build().expect("the twin builds");
    let h = Header::request(ip("198.51.100.11"), ip("203.0.113.12"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    let a = Executor::new(&t)
        .run(
            &Query::path(&t, &h)
                .with_ingress("leaf1", "Vlan10")
                .without_reply(),
        )
        .expect("the query runs");
    let branches = show(&a);
    assert!(!branches.is_empty());
    for (verdict, steps) in &branches {
        assert_eq!(*verdict, VerdictKind::Unknown, "{steps:#?}");
        assert!(
            has(steps, &format!("in VRF RED, {ROUTES_NOT_READ}")),
            "{steps:#?}"
        );
    }
}

#[test]
fn only_selected_paths_supply_the_routed_vni() {
    for (selected, other, both) in [
        (50002, 50001, false),
        (50001, 50002, false),
        (50001, 50002, true),
    ] {
        for reverse in [false, true] {
            let o = Opts {
                segid: selected,
                ..Opts::default()
            };
            let mut s = sections(1, &o);
            let bytes = &mut s.get_mut("rib").unwrap().0;
            let mut rib: serde_json::Value = serde_json::from_slice(bytes).unwrap();
            let paths = rib["TABLE_vrf"]["ROW_vrf"][0]["TABLE_addrf"]["ROW_addrf"][0]
                ["TABLE_prefix"]["ROW_prefix"][0]["TABLE_path"]["ROW_path"]
                .as_array_mut().unwrap();
            let mut extra = paths[0].clone();
            extra["segid"] = other.into();
            extra["ubest"] = both.into();
            paths.push(extra);
            if reverse {
                paths.reverse();
            }
            *bytes = rib.to_string().into_bytes();
            let mut col = collected(1, &o);
            let mut extra = col
                .routes
                .iter()
                .find(|r| r.prefix.text() == "203.0.113.12/32")
                .unwrap()
                .clone();
            extra.span = row_span("leaf1", "routes", "b1", 99);
            extra.selected = both;
            if reverse {
                col.routes.insert(0, extra);
            } else {
                col.routes.push(extra);
            }
            let t = assemble(vec![
                Input::Nxos {
                    name: "leaf1".into(),
                    config: config(1, &o).into_bytes(),
                    file: "leaf1/config".into(),
                    collected: col,
                    sections: s,
                },
                Input::Nxos {
                    name: "leaf2".into(),
                    config: config(2, &o).into_bytes(),
                    file: "leaf2/config".into(),
                    collected: collected(2, &o),
                    sections: sections(2, &o),
                },
            ])
            .builder
            .build()
            .unwrap();
            let a = run(&t);
            let b = show(&a);
            assert_eq!(b.len(), 1, "{b:#?}");
            let first = a.branches().next().unwrap();
            let step = first
                .steps
                .iter()
                .find(|s| s.function.as_str() == "leaf1/route")
                .unwrap();
            assert!(
                step.provenance
                    .iter()
                    .any(|s| s.file.as_ref() == "leaf1/rib")
            );
            if selected == 50001 && !both {
                assert_eq!(b[0].0, VerdictKind::Deliver, "{b:#?}");
                assert!(has(&b[0].1, "leaf1/vxlan/encap-l3 VXLAN VNI 50001"));
                assert_eq!(show(a.reply_of(0).unwrap())[0].0, VerdictKind::Deliver);
            } else {
                assert_eq!(b[0].0, VerdictKind::Unknown, "{b:#?}");
                assert!(step.reason.detail.contains("203.0.113.12/32"), "{b:#?}");
                assert!(a.reply_of(0).is_none());
            }
        }
    }
}

#[test]
fn a_vxlan_path_with_another_vni_is_unknown() {
    let o = Opts {
        segid: 50002,
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let branches = show(&run(&t));
    assert_eq!(branches[0].0, VerdictKind::Unknown, "{branches:#?}");
    assert!(
        has(
            &branches[0].1,
            "route 203.0.113.12/32 (bgp) in VRF RED, no next hop"
        ),
        "{branches:#?}"
    );
}

#[test]
fn a_layer_3_vni_with_no_svi_is_unknown_at_the_far_end() {
    let o = Opts {
        l3_svi: false,
        ..Opts::default()
    };
    let e = estate(&o);
    assert!(
        e.notes["leaf2"]
            .iter()
            .any(|n| n.contains("VNI 50001: no active SVI in VRF RED")),
        "{:?}",
        e.notes["leaf2"]
    );
    let t = e.builder.build().expect("the twin builds");
    let branches = show(&run(&t));
    assert_eq!(branches[0].0, VerdictKind::Unknown, "{branches:#?}");
    assert!(
        has(
            &branches[0].1,
            "leaf2/vxlan-decap-l3 VNI 50001: no active SVI in VRF RED"
        ),
        "{branches:#?}"
    );
}

/// Leaf1 still has the /32 and the router MAC of leaf2. At leaf2,
/// absence of a local SVI does not establish operational VNI state.
#[test]
fn absent_l3_svi_distinguishes_a_down_vni_from_conflicting_or_missing_state() {
    use VerdictKind::{Deliver, Drop, Unknown};
    for (svi, state, expected) in [
        (true, Some("Up"), Deliver),
        (false, Some("Up"), Unknown),
        (false, None, Unknown),
        (false, Some("Down"), Drop),
        (true, Some("Down"), Drop),
        (true, Some("Up"), Deliver),
    ] {
        let mut inputs = leaves(
            &Opts::default(),
            &Opts {
                l3_svi: svi,
                ..Opts::default()
            },
        );
        let Input::Nxos {
            collected,
            sections,
            ..
        } = &mut inputs[1]
        else {
            unreachable!()
        };
        if !svi {
            collected
                .links
                .retain(|l| l.interface.as_ref() != "Vlan3001");
            let raw = &mut sections.get_mut("interfaces").unwrap().0;
            let mut table: serde_json::Value = serde_json::from_slice(raw).unwrap();
            let rows = table["TABLE_interface"]["ROW_interface"]
                .as_array_mut()
                .unwrap();
            let count = rows.len();
            rows.retain(|row| row["interface"] != "Vlan3001");
            assert_eq!(rows.len(), count - 1);
            *raw = serde_json::to_vec(&table).unwrap();
        }
        if let Some(state) = state {
            let raw = &mut sections.get_mut("nve_vnis").unwrap().0;
            let mut table: serde_json::Value = serde_json::from_slice(raw).unwrap();
            let row = &mut table["TABLE_nve_vni"]["ROW_nve_vni"][2];
            assert_eq!(row["vni"], "50001");
            row["vni-state"] = state.into();
            *raw = serde_json::to_vec(&table).unwrap();
        } else {
            sections.remove("nve_vnis").unwrap();
        }
        let twin = assemble(inputs).builder.build().unwrap();
        let a = run(&twin);
        assert_eq!(a.branch_count(), 1, "{:?}", show(&a));
        let b = a.branches().next().unwrap();
        assert_eq!(
            b.verdict.kind(),
            expected,
            "svi={svi} state={state:?} {:?}",
            show(&a)
        );
        assert!(has(&show(&a)[0].1, "leaf1/vxlan/encap-l3 VXLAN VNI 50001"));
        if expected == Deliver {
            let reply = a.reply_of(0).unwrap();
            assert_eq!(reply.branch_count(), 1);
            assert_eq!(reply.verdict().unwrap().kind(), Deliver);
            continue;
        }
        assert!(a.replies.is_empty());
        let last = b.steps.last().unwrap();
        assert_eq!(
            last.function.as_str(),
            if state == Some("Up") {
                "leaf2/vxlan-decap-l3"
            } else {
                "leaf2/vxlan-decap"
            }
        );
        if state.is_some() {
            assert!(
                last.provenance
                    .contains(&SourceSpan::row("leaf2/nve_vnis", 3))
            );
        }
        match state {
            Some("Down") => assert_eq!(last.reason.code, rsim_core::ReasonCode::NoSegment),
            Some("Up") => assert!(
                last.reason
                    .detail
                    .contains("VNI 50001: no active SVI in VRF RED")
            ),
            _ => assert!(last.reason.detail.contains("no NVE VNI section")),
        }
    }
}

#[test]
fn a_peer_router_mac_that_is_not_the_far_router_mac_drops_at_the_far_end() {
    let o = Opts {
        peer_rmac: Some("0000.5e00.5399"),
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let branches = show(&run(&t));
    assert_eq!(branches.len(), 1, "{branches:#?}");
    assert_eq!(branches[0].0, VerdictKind::Drop, "{branches:#?}");
    assert!(
        has(
            &branches[0].1,
            "leaf2/vxlan-decap-l3 inner destination MAC not the router MAC 00:00:5e:00:53:72"
        ),
        "{branches:#?}"
    );
}

#[test]
fn a_peer_with_no_router_mac_is_unknown_at_the_encapsulation() {
    let o = Opts {
        peer_rmac: Some("n/a"),
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let branches = show(&run(&t));
    assert_eq!(branches.len(), 1, "{branches:#?}");
    assert_eq!(branches[0].0, VerdictKind::Unknown, "{branches:#?}");
    assert!(
        has(
            &branches[0].1,
            "leaf1/vxlan/encap-l3 router MAC of peer 192.0.2.2 not collected"
        ),
        "{branches:#?}"
    );
}

#[test]
fn advertise_virtual_rmac_makes_the_local_router_mac_unknown() {
    let o = Opts {
        nve_line: "  advertise virtual-rmac\n",
        ..Opts::default()
    };
    let e = estate(&o);
    for leaf in ["leaf1", "leaf2"] {
        let unhandled: Vec<&String> = e.coverage[leaf].unhandled.keys().collect();
        assert!(unhandled.is_empty(), "{leaf}: {unhandled:?}");
        assert!(e.unread[leaf].is_empty(), "{leaf}: {:?}", e.unread[leaf]);
    }
    let t = e.builder.build().expect("the twin builds");
    let branches = show(&run(&t));
    assert_eq!(branches.len(), 1, "{branches:#?}");
    assert_eq!(branches[0].0, VerdictKind::Unknown, "{branches:#?}");
    assert!(
        has(
            &branches[0].1,
            "leaf1/vxlan/encap-l3 advertise virtual-rmac not lowered"
        ),
        "{branches:#?}"
    );
}

#[test]
fn advertise_virtual_rmac_on_the_local_tunnel_end_makes_the_encapsulation_unknown() {
    let o = Opts {
        leaf1_nve_line: "  advertise virtual-rmac\n",
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let branches = show(&run(&t));
    assert_eq!(branches.len(), 1, "{branches:#?}");
    assert_eq!(branches[0].0, VerdictKind::Unknown, "{branches:#?}");
    assert!(
        has(
            &branches[0].1,
            "leaf1/vxlan/encap-l3 advertise virtual-rmac not lowered"
        ),
        "{branches:#?}"
    );
    let receiver = Opts {
        nve_line: "  advertise virtual-rmac\n",
        ..Default::default()
    };
    let t = pair(&Opts::default(), &receiver).builder.build().unwrap();
    let forward = run(&t);
    let paths = show(&forward);
    assert_eq!(paths.len(), 1, "{paths:?}");
    assert_eq!(paths[0].0, VerdictKind::Unknown, "{paths:?}");
    assert!(
        has(&paths[0].1, "leaf1/vxlan/encap-l3 VXLAN VNI 50001")
            && paths[0]
                .1
                .last()
                .unwrap()
                .contains("leaf2/vxlan-decap-l3 advertise virtual-rmac not lowered"),
        "{paths:?}"
    );
    assert!(forward.replies.is_empty());
    let h = Header::request(ip("203.0.113.12"), ip("198.51.100.11"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    let reverse = Executor::new(&t).run(&Query::path(&t, &h)).unwrap();
    let paths = show(&reverse);
    assert_eq!(paths.len(), 1, "{paths:?}");
    assert_eq!(paths[0].0, VerdictKind::Unknown, "{paths:?}");
    assert!(
        paths[0]
            .1
            .last()
            .unwrap()
            .contains("leaf2/vxlan/encap-l3 advertise virtual-rmac not lowered"),
        "{paths:?}"
    );
    assert!(reverse.replies.is_empty());
}

#[test]
fn a_routed_packet_to_a_peer_tunnel_end_that_is_down_is_unknown_at_the_encapsulation() {
    let o = Opts {
        leaf1_peer_state: "Down",
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let branches = show(&run(&t));
    assert_eq!(branches.len(), 1, "{branches:#?}");
    assert_eq!(branches[0].0, VerdictKind::Unknown, "{branches:#?}");
    assert!(
        has(
            &branches[0].1,
            "leaf1/vxlan/encap-l3 NVE peer 192.0.2.2 down"
        ),
        "{branches:#?}"
    );
}

/// The branches of the layer 3 decapsulation of leaf2 on a VXLAN packet of
/// VNI 50001 from leaf1 to `dst` in the default VRF, with the router MAC of
/// leaf2 as the inner destination MAC.
fn decap_l3_of(t: &Twin, dst: &str) -> Vec<Branch> {
    let arena = t.arena(None);
    let outer = rsim_functions::OuterFields {
        udp_port: 4789,
        src_port: FieldValue::Known(49152),
        dscp: FieldValue::Known(0),
        ecn: FieldValue::Known(0),
    }
    .header(ip("192.0.2.1"), ip(dst), 50001);
    let mut h = Header::request(ip("198.51.100.11"), ip("203.0.113.12"), PROTO_UDP).untagged();
    h.dst_mac = FieldValue::Known("00:00:5e:00:53:72".parse().unwrap());
    let input = PacketSet::single(&arena, &h).encapsulate(&outer).done;
    let ctx = Context {
        vrf: Attr::Known(VrfId::new("default")),
        ..Context::default()
    };
    let f = t
        .function(&FunctionId::new("leaf2/vxlan-decap-l3"))
        .expect("the layer 3 decapsulation is in the twin");
    let out = f.apply(&input, &ctx, &FlowState::default());
    check_partition(&input, &out).unwrap();
    out
}

#[test]
fn a_layer_3_vni_packet_to_the_multicast_group_of_a_layer_2_vni_is_not_decapsulated() {
    let o = Opts {
        l2_replication: "    mcast-group 233.252.0.20\n",
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let svi = Outcome::Forward(FunctionId::new("leaf2/in/Vlan3001"));
    let b = decap_l3_of(&t, "192.0.2.2");
    assert_eq!(b.len(), 1, "{b:#?}");
    assert_eq!(b[0].outcome, svi, "{b:#?}");
    let b = decap_l3_of(&t, "233.252.0.20");
    assert_eq!(b.len(), 1);
    assert_eq!(b[0].outcome, Outcome::Unknown, "{b:?}");
    assert_eq!(b[0].reason.code, rsim_core::ReasonCode::UnhandledStanza);
    assert_eq!(
        b[0].reason.detail,
        "encapsulated packets reach leaf2 with no decapsulation"
    );
}

#[test]
fn an_anycast_gateway_with_no_mac_is_unknown() {
    let o = Opts {
        anycast_line: "",
        ..Opts::default()
    };
    let e = estate(&o);
    assert!(
        e.notes["leaf1"]
            .iter()
            .any(|n| n.contains("an anycast gateway with no anycast gateway MAC")),
        "{:?}",
        e.notes["leaf1"]
    );
    let t = e.builder.build().unwrap();
    let implicit = run(&t);
    let paths = show(&implicit);
    assert_eq!(paths.len(), 1, "{paths:?}");
    assert_eq!(paths[0].0, VerdictKind::Unknown);
    assert!(
        paths[0]
            .1
            .last()
            .unwrap()
            .contains("leaf1/host/Ethernet1/5 no gateway"),
        "{paths:?}"
    );
    assert!(implicit.replies.is_empty());
    let h = Header::request(ip("198.51.100.11"), ip("203.0.113.12"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    let explicit = Executor::new(&t)
        .run(&Query::path(&t, &h).with_ingress("leaf1", "Vlan10"))
        .unwrap();
    let paths = show(&explicit);
    assert_eq!(paths.len(), 1);
    assert_eq!(paths[0].0, VerdictKind::Deliver, "{paths:?}");
    assert!(has(&paths[0].1, "leaf2/vxlan-decap-l3 VXLAN VNI 50001"));
    assert_eq!(
        show(explicit.reply_of(0).unwrap())[0].0,
        VerdictKind::Unknown
    );
}

/// An existing host binding addresses a frame to the ordinary router
/// MAC of an up SVI. A fresh lookup of the virtual address does not
/// establish such a binding. Exercise both on the same access port.
#[test]
fn an_observed_host_binding_to_the_svi_survives_anycast_mac_loss() {
    use rsim_core::{Prefix, PrefixTable, TriePrefixTable};
    use rsim_engine::ReturnTarget;
    use rsim_functions::{HostMac, HostResolution, Meta};

    let intact = Opts::default();
    let lost = Opts {
        anycast_line: "",
        ..Opts::default()
    };
    for (n, src, dst, host, router, svi, row, gateway) in [
        (
            1,
            "198.51.100.11",
            "203.0.113.12",
            HOST1,
            "00:00:5e:00:53:51",
            "Vlan10",
            1,
            "198.51.100.1",
        ),
        (
            2,
            "203.0.113.12",
            "198.51.100.11",
            HOST2,
            "00:00:5e:00:53:62",
            "Vlan20",
            2,
            "203.0.113.1",
        ),
    ] {
        let leaf = format!("leaf{n}");
        let peer = format!("leaf{}", 3 - n);
        let binding = SourceSpan::row(format!("{src}/arp"), 1);
        for local in [&intact, &lost, &intact] {
            let mut builder = if n == 1 {
                pair(local, &intact)
            } else {
                pair(&intact, local)
            }
            .builder;
            // HostResolution models the host's own ARP row here. The
            // switch's ARP row for that host proves only the other direction.
            let mut hosts = TriePrefixTable::new();
            hosts.insert(
                Prefix::host(ip(src)),
                HostMac {
                    mac: host.parse().unwrap(),
                    spans: vec![SourceSpan::line(format!("{src}/interface"), 1)],
                },
            );
            builder.add(HostResolution {
                meta: Meta::new(format!("{leaf}/bound"), leaf.as_str(), &nxos::profile()),
                interface: "bound".into(),
                hosts,
                local: vec![Prefix::new(ip(src), 24)],
                gateway: vec![HostMac {
                    mac: router.parse().unwrap(),
                    spans: vec![binding.clone()],
                }],
                next: format!("{leaf}/port/Ethernet1/5/in").into(),
            });
            let t = builder.build().unwrap();
            let exec = Executor::new(&t);
            let packet = |to| {
                Header::request(ip(src), ip(to), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443)
            };
            let q = Query::path(&t, &packet(dst));
            let fresh = exec.run(&q).unwrap();
            if local.anycast_line.is_empty() {
                assert_eq!(fresh.verdict().unwrap().kind(), VerdictKind::Unknown);
                assert!(has(&show(&fresh)[0].1, "no gateway"));
                assert!(fresh.reply_of(0).is_none());
                let address = exec.run(&Query::path(&t, &packet(gateway))).unwrap();
                assert_eq!(address.verdict().unwrap().kind(), VerdictKind::Unknown);
                assert!(has(&show(&address)[0].1, "no MAC of the local destination"));
            } else {
                assert_eq!(fresh.verdict().unwrap().kind(), VerdictKind::Deliver);
                assert!(has(&show(&fresh)[0].1, "to the gateway 00:00:5e:00:53:00"));
            }

            let bound = exec.run(&q.with_ingress(leaf.as_str(), "bound")).unwrap();
            assert_eq!(bound.branch_count(), 1, "{:#?}", show(&bound));
            let b = bound.branches().next().unwrap();
            assert_eq!(
                b.verdict.kind(),
                VerdictKind::Deliver,
                "{:#?}",
                show(&bound)
            );
            assert!(b.steps[0].provenance.contains(&binding));
            let handoff = b
                .steps
                .iter()
                .find(|s| s.function.as_str() == format!("{leaf}/handoff/{svi}"))
                .unwrap();
            assert!(
                handoff
                    .provenance
                    .contains(&row_span(&leaf, "links", "b4", row))
            );
            assert_eq!(
                handoff.input.witness().unwrap().current.dst_mac,
                FieldValue::Known(router.parse().unwrap())
            );
            assert!(has(
                &show(&bound)[0].1,
                &format!("{peer}/vxlan-decap-l3 VXLAN VNI 50001")
            ));
            let reply = bound.reply_of(0).unwrap();
            assert_eq!(reply.branch_count(), 1);
            let r = reply.branches().next().unwrap();
            assert_eq!(r.verdict.kind(), VerdictKind::Deliver, "{:#?}", show(reply));
            assert!(has(
                &show(reply)[0].1,
                &format!("{leaf}/vxlan-decap-l3 VXLAN VNI 50001")
            ));
            assert_eq!(reply.runs[r.run].return_target(r.end), ReturnTarget::Sender);
        }
    }
}

/// An off-link sender needs the anycast MAC of its own gateway. The far
/// VTEP routes the decapsulated packet to a local host using the host ARP
/// and MAC rows. Only the return sender needs that VTEP's gateway MAC.
#[test]
fn anycast_mac_loss_follows_the_sending_leaf_on_the_request_and_the_reply() {
    fn check(a: &Answer, from: u8, to: u8, missing: bool) {
        let paths = show(a);
        assert_eq!(paths.len(), 1, "{paths:#?}");
        let (verdict, steps) = &paths[0];
        let host = format!("leaf{from}/host/Ethernet1/5");
        if missing {
            assert_eq!(*verdict, VerdictKind::Unknown, "{steps:#?}");
            assert!(has(steps, &format!("{host} no gateway")), "{steps:?}");
            assert!(!has(steps, "vxlan/encap-l3"), "{steps:?}");
        } else {
            assert_eq!(*verdict, VerdictKind::Deliver, "{steps:#?}");
            assert!(has(steps, &host) && has(steps, "to the gateway 00:00:5e:00:53:00"));
            assert!(has(
                steps,
                &format!("leaf{to}/vxlan-decap-l3 VXLAN VNI 50001")
            ));
            let step = a
                .branches()
                .next()
                .unwrap()
                .steps
                .into_iter()
                .find(|s| s.function.as_str() == host)
                .unwrap();
            assert!(
                step.provenance
                    .contains(&SourceSpan::new(format!("leaf{from}/config"), 4, 4))
            );
        }
    }

    let ok = Opts::default();
    let absent = Opts {
        anycast_line: "",
        ..Opts::default()
    };
    let hosts = [
        (1, "198.51.100.11", "Vlan10"),
        (2, "203.0.113.12", "Vlan20"),
    ];
    for (left, right) in [
        (&ok, &ok),
        (&absent, &ok),
        (&ok, &absent),
        (&absent, &absent),
        (&ok, &ok),
    ] {
        let t = pair(left, right).builder.build().unwrap();
        for (source, dest, first, last) in [
            (hosts[0], hosts[1], left, right),
            (hosts[1], hosts[0], right, left),
        ] {
            let h = Header::request(ip(source.1), ip(dest.1), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(443);
            let exec = Executor::new(&t);
            let a = exec.run(&Query::path(&t, &h)).unwrap();
            check(&a, source.0, dest.0, first.anycast_line.is_empty());
            if first.anycast_line.is_empty() {
                assert!(a.reply_of(0).is_none());
            } else {
                check(
                    a.reply_of(0).unwrap(),
                    dest.0,
                    source.0,
                    last.anycast_line.is_empty(),
                );
            }
            // An explicit L3 ingress starts after the host's MAC lookup.
            let q = Query::path(&t, &h).with_ingress(format!("leaf{}", source.0), source.2);
            let injected = exec.run(&q).unwrap();
            let paths = show(&injected);
            assert_eq!(paths.len(), 1, "{paths:#?}");
            assert_eq!(paths[0].0, VerdictKind::Deliver, "{paths:#?}");
            assert!(has(&paths[0].1, &format!("leaf{}/vxlan-decap-l3", dest.0)));
            check(
                injected.reply_of(0).unwrap(),
                dest.0,
                source.0,
                last.anycast_line.is_empty(),
            );
        }
    }
}

#[test]
fn a_vxlan_next_hop_in_the_vrf_of_the_underlay_is_lowered() {
    let o = Opts {
        suffix: "%default",
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let a = run(&t);
    let branches = show(&a);
    assert_eq!(branches[0].0, VerdictKind::Deliver, "{branches:#?}");
    assert_eq!(branches.len(), 1);
    assert!(
        has(
            &branches[0].1,
            "leaf1/route 203.0.113.12/32 (bgp) in VRF RED via 192.0.2.2 on nve1"
        ),
        "{branches:?}"
    );
    assert!(
        has(
            &branches[0].1,
            "leaf1/vxlan/route 192.0.2.2/32 (ospf) in VRF default"
        ),
        "{branches:?}"
    );
    assert!(has(
        &branches[0].1,
        "VXLAN VNI 50001 from 192.0.2.1 to 192.0.2.2"
    ));
    let reply = a.reply_of(0).unwrap();
    let back = show(reply);
    assert_eq!(back.len(), 1);
    assert_eq!(back[0].0, VerdictKind::Deliver, "{back:?}");
    assert!(has(
        &back[0].1,
        "VXLAN VNI 50001 from 192.0.2.2 to 192.0.2.1"
    ));
    let b = reply.branches().next().unwrap();
    assert_eq!(
        reply.runs[b.run].return_target(b.end),
        rsim_engine::ReturnTarget::Sender
    );
}

/// The config of leaf2 as a device of an add-device layer, with no
/// collected state, a routed LAN port in VRF RED and the EVPN session to
/// leaf1.
fn added_leaf2_config() -> String {
    format!(
        "hostname leaf2
feature nv overlay
nv overlay evpn
vlan 1,3001
vlan 3001
  vn-segment 50001
vrf context RED
  vni 50001
  rd auto
  address-family ipv4 unicast
    route-target both auto evpn
interface nve1
  no shutdown
  host-reachability protocol bgp
  source-interface loopback1
  member vni 50001 associate-vrf
interface loopback1
  ip address 192.0.2.2/32
interface Ethernet1/49
  no switchport
  ip address 172.16.0.1/31
  no shutdown
interface Ethernet1/3
  no switchport
  vrf member RED
  ip address 203.0.113.1/24
  no shutdown
interface Vlan3001
  no shutdown
  vrf member RED
  ip forward
ip route 192.0.2.1/32 172.16.0.0
{}",
        evpn_bgp(2, "203.0.113.0/24")
    )
}

/// The scenario of leaf1 with leaf2 as an added device with the config
/// `text`, and a `link-add` of their uplinks. leaf1 has a collected static
/// route to the tunnel end of leaf2.
fn added_leaf2_scenario(text: String) -> Estate {
    added_leaf2_scenario_with(text, |_| {})
}

/// [`added_leaf2_scenario`] with the collected state of leaf1 after `edit`.
fn added_leaf2_scenario_with(text: String, edit: impl Fn(&mut Collected)) -> Estate {
    let o = Opts {
        evpn: true,
        underlay: "static",
        ..Opts::default()
    };
    let mut leaf1 = collected(1, &o);
    edit(&mut leaf1);
    let inputs = vec![Input::Nxos {
        name: "leaf1".into(),
        config: config(1, &o).into_bytes(),
        file: "leaf1/config".into(),
        collected: leaf1,
        sections: sections(1, &o),
    }];
    let layers = [
        Layer::Source(SourcePatch::AddDevice {
            device: "leaf2".into(),
            vendor: "nxos".into(),
            text,
        }),
        Layer::parse("link-add leaf1:Ethernet1/49 leaf2:Ethernet1/49").unwrap(),
    ];
    assemble_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &layers)
        .expect("the scenario builds")
}

/// The path from `src` to `dst` in VRF RED that enters `device` on
/// `port`, with no reply.
fn path_in(e: Estate, src: &str, dst: &str, device: &str, port: &str) -> Answer {
    let t = e.builder.build().expect("the twin builds");
    let h = Header::request(ip(src), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    let q = Query::path(&t, &h)
        .with_ingress(device, port)
        .without_reply();
    Executor::new(&t).run(&q).expect("the query runs")
}

/// The path from the LAN of leaf2 to the LAN of leaf1 in VRF RED.
fn from_added_leaf2(e: Estate) -> Vec<(VerdictKind, Vec<String>)> {
    show(&path_in(
        e,
        "203.0.113.12",
        "198.51.100.11",
        "leaf2",
        "Ethernet1/3",
    ))
}

/// The assumption of the step of the function `function` of the first
/// branch.
fn assumption_of(a: &Answer, function: &str) -> Option<String> {
    a.branches()
        .next()
        .unwrap()
        .steps
        .iter()
        .find(|s| s.function.as_str() == function)
        .and_then(|s| s.assumption.clone())
}

#[test]
fn an_added_tunnel_end_with_a_new_link_takes_the_evpn_routes_and_forwards_over_vxlan() {
    let a = path_in(
        added_leaf2_scenario(added_leaf2_config()),
        "203.0.113.12",
        "198.51.100.11",
        "leaf2",
        "Ethernet1/3",
    );
    let branches = show(&a);
    assert_eq!(branches.len(), 1, "{branches:#?}");
    let (verdict, steps) = &branches[0];
    assert!(
        has(
            steps,
            "leaf2/route 198.51.100.11/32 (bgp) in VRF RED via 192.0.2.1 on nve1"
        ),
        "{branches:#?}"
    );
    assert_eq!(*verdict, VerdictKind::Deliver, "{branches:#?}");
    assert_eq!(
        assumption_of(&a, "leaf2/vxlan/encap-l3").as_deref(),
        Some("peer 192.0.2.1 advertises router MAC 00:00:5e:00:53:71"),
        "{branches:#?}"
    );
    let encap = a
        .branches()
        .next()
        .unwrap()
        .steps
        .iter()
        .find(|s| s.function.as_str() == "leaf2/vxlan/encap-l3")
        .map(|s| s.provenance.clone())
        .unwrap_or_default();
    assert!(
        encap.iter().any(|s| s.file.starts_with("leaf1/")),
        "{encap:?}"
    );
}

#[test]
fn a_collected_tunnel_end_forwards_to_an_added_tunnel_end_with_its_router_mac_from_the_twin() {
    // The LAN of leaf2 is a prefix that leaf1 has no other route to.
    let text = added_leaf2_config()
        .replace("ip address 203.0.113.1/24", "ip address 192.0.2.129/25")
        .replace("network 203.0.113.0/24", "network 192.0.2.128/25");
    // The collected ARP row of leaf1 for the uplink of leaf2 holds a MAC
    // of the collected leaf2.
    let e = added_leaf2_scenario_with(text, |c| {
        c.neighbours.retain(|n| n.ip != "172.16.0.1");
    });
    let a = path_in(e, "198.51.100.11", "192.0.2.129", "leaf1", "Ethernet1/5");
    let branches = show(&a);
    assert_eq!(branches.len(), 1, "{branches:#?}");
    let (verdict, steps) = &branches[0];
    assert!(
        has(
            steps,
            "leaf1/vxlan/encap-l3 VXLAN VNI 50001 from 192.0.2.1 to 192.0.2.2, VRF RED"
        ),
        "{branches:#?}"
    );
    assert!(
        has(steps, "leaf2/vxlan-decap VXLAN VNI 50001, VRF RED"),
        "{branches:#?}"
    );
    assert_eq!(*verdict, VerdictKind::Deliver, "{branches:#?}");
    let rmac = rsim_ingest::scenario::synthetic_mac("leaf2", "Vlan3001");
    assert_eq!(
        assumption_of(&a, "leaf1/vxlan/encap-l3"),
        Some(format!("peer 192.0.2.2 advertises router MAC {rmac:?}")),
        "{branches:#?}"
    );
}

#[test]
fn a_collected_peer_with_no_router_mac_is_unknown_in_a_scenario_with_an_added_tunnel_end() {
    let o = Opts {
        peer_rmac: Some("n/a"),
        evpn: true,
        underlay: "static",
        ..Opts::default()
    };
    // leaf2 sends a LAN in VRF RED that only it has.
    let leaf2 = config(2, &o)
        .replace("network 198.51.100.0/24", "network 192.0.2.64/26")
        .replace(
            "interface Ethernet1/5\n",
            "interface Ethernet1/3\n  no switchport\n  vrf member RED\n  ip address 192.0.2.65/26\n  no shutdown\ninterface Ethernet1/5\n",
        );
    let inputs = [1u8, 2]
        .iter()
        .map(|&n| Input::Nxos {
            name: format!("leaf{n}"),
            config: if n == 1 {
                config(1, &o)
            } else {
                leaf2.clone()
            }
            .into_bytes(),
            file: format!("leaf{n}/config"),
            collected: {
                let mut c = collected(n, &o);
                if n == 1 {
                    c.routes.push(route(
                        "leaf1",
                        7,
                        "RED",
                        "192.0.2.64/26",
                        "bgp-65000",
                        Some("192.0.2.2"),
                        None,
                    ));
                }
                c
            },
            sections: {
                let mut m = sections(n, &o);
                if n == 1
                    && let Some((rib, _)) = m.get_mut("rib")
                {
                    let row = r#"{"ipprefix":"192.0.2.64/26","TABLE_path":{"ROW_path":[{"ipnexthop":"192.0.2.2","clientname":"bgp-65000","ubest":"true","segid":"50001","encap":"vxlan"}]}},"#;
                    *rib = String::from_utf8(rib.clone())
                        .unwrap()
                        .replace(r#""ROW_prefix":["#, &format!(r#""ROW_prefix":[{row}"#))
                        .into_bytes();
                }
                m
            },
        })
        .collect();
    // leaf3 has a tunnel end and no BGP.
    let leaf3 = added_leaf2_config()
        .split("router bgp")
        .next()
        .unwrap()
        .replace("hostname leaf2", "hostname leaf3")
        .replace("192.0.2.2", "192.0.2.3")
        .replace("172.16.0.1/31", "172.16.0.3/31")
        .replace("203.0.113.1/24", "192.0.2.129/25");
    let layers = [Layer::Source(SourcePatch::AddDevice {
        device: "leaf3".into(),
        vendor: "nxos".into(),
        text: leaf3,
    })];
    let e = assemble_scenario(inputs, &BTreeMap::new(), &BTreeMap::new(), &layers)
        .expect("the scenario builds");
    let a = path_in(e, "198.51.100.11", "192.0.2.65", "leaf1", "Ethernet1/5");
    let branches = show(&a);
    assert_eq!(branches.len(), 1, "{branches:#?}");
    assert_eq!(branches[0].0, VerdictKind::Unknown, "{branches:#?}");
    assert!(
        has(
            &branches[0].1,
            "leaf1/vxlan/encap-l3 router MAC of peer 192.0.2.2 not collected"
        ),
        "{branches:#?}"
    );
}

fn check_added_session(e: &Estate, active: bool) {
    let b = e.bgp_routing.as_ref().unwrap();
    assert_eq!(
        b.input.sessions.len(),
        usize::from(active),
        "{}",
        red_states(b)
    );
    if let Some(session) = b.input.sessions.first() {
        let mut endpoints = [&session.a, &session.b];
        endpoints.sort_by_key(|end| &end.device);
        assert_eq!(
            endpoints.map(|end| (end.device.as_str(), end.vrf.as_str(), end.neighbor)),
            [
                ("leaf1", "default", ip("192.0.2.2")),
                ("leaf2", "default", ip("192.0.2.1"))
            ]
        );
    }
    let overlay = leaf2_red_overlay(b);
    assert_eq!(
        overlay
            .iter()
            .any(|o| o.prefix.to_string() == "198.51.100.11/32"
                && o.tunnel_ends == [ip("192.0.2.1")]),
        active,
        "{overlay:?}"
    );
    if !active {
        assert!(overlay.is_empty(), "{overlay:?}");
    }
}

#[test]
fn an_added_tunnel_end_whose_filter_drops_bgp_has_no_evpn_route() {
    let text = added_leaf2_config().replace(
        "interface Ethernet1/49\n  no switchport\n",
        "ip access-list NO-BGP\n  10 deny tcp any any eq 179\n  20 deny tcp any eq 179 any\n  30 permit ip any any\ninterface Ethernet1/49\n  no switchport\n  ip access-group NO-BGP in\n",
    );
    let e = added_leaf2_scenario(text);
    let notes = e.notes.get("leaf2").cloned().unwrap_or_default();
    assert!(
        notes
            .iter()
            .any(|n| n
                == "bgp neighbor 192.0.2.1: the filters of the scenario take the session down"),
        "{notes:#?}"
    );
    check_added_session(&e, false);
    let branches = from_added_leaf2(e);
    assert!(
        !branches
            .iter()
            .any(|(_, steps)| has(steps, "via 192.0.2.1 on nve1")),
        "{branches:#?}"
    );
    assert_eq!(branches.len(), 1, "{branches:?}");
    assert_eq!(branches[0].0, VerdictKind::Drop, "{branches:?}");
    assert!(
        branches[0]
            .1
            .last()
            .unwrap()
            .contains("leaf2/route no route in VRF RED"),
        "{branches:?}"
    );
}

#[test]
fn an_added_tunnel_end_that_only_waits_for_a_connection_that_its_filter_drops_is_a_gap() {
    let filtered = |text: String| {
        text.replace(
            "interface Ethernet1/49\n  no switchport\n",
            "ip access-list NO-BGP-IN\n  10 deny tcp any any eq 179\n  20 permit ip any any\ninterface Ethernet1/49\n  no switchport\n  ip access-group NO-BGP-IN in\n",
        )
    };
    // leaf2 opens the connection, and its filter lets the reply through.
    let e = added_leaf2_scenario(filtered(added_leaf2_config()));
    check_added_session(&e, true);
    let branches = from_added_leaf2(e);
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0].0, VerdictKind::Deliver, "{branches:?}");
    assert!(
        branches
            .iter()
            .any(|(_, steps)| has(steps, "via 192.0.2.1 on nve1")),
        "{branches:#?}"
    );
    // leaf2 waits for leaf1 to open the connection, and its filter drops
    // the packets of that connection.
    let passive = filtered(added_leaf2_config()).replace(
        "    update-source loopback1\n",
        "    update-source loopback1\n    transport connection-mode passive\n",
    );
    let e = added_leaf2_scenario(passive);
    let notes = e.notes.get("leaf2").cloned().unwrap_or_default();
    assert!(
        notes.iter().any(|n| n
            == "bgp gap: neighbor 192.0.2.1: session filters not decided: the end that opens the connection is not read on leaf2"),
        "{notes:#?}"
    );
    check_added_session(&e, false);
    let b = e.bgp_routing.as_ref().unwrap();
    let unresolved = b
        .changed
        .iter()
        .filter(|c| {
            c.state == rsim_ingest::control::SessionState::Unknown
                && c.cause
                    .contains("the end that opens the connection is not read")
        })
        .map(|c| c.end.device.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(unresolved, ["leaf1", "leaf2"].into());
    let paths = from_added_leaf2(e);
    assert_eq!(paths.len(), 1, "{paths:?}");
    // The session remains undecided. No import is installed on
    // this added leaf, which has no fallback in RED.
    assert_eq!(paths[0].0, VerdictKind::Drop, "{paths:?}");
    assert!(!has(&paths[0].1, "via 192.0.2.1 on nve1"), "{paths:?}");
    assert!(
        paths[0]
            .1
            .last()
            .unwrap()
            .contains("leaf2/route no route in VRF RED"),
        "{paths:?}"
    );
}

/// The lowering of leaf2 of [`added_leaf2_config`] in a scenario, with the BGP
/// routes `bgp` of VRF RED.
fn lowered_added_leaf2(bgp: VrfBgp) -> Twin {
    lowered_added_leaf2_with(added_leaf2_config(), bgp)
}

/// The lowering of leaf2 with the config `text` in a scenario, with the BGP
/// routes `bgp` of VRF RED.
fn lowered_added_leaf2_with(text: String, bgp: VrfBgp) -> Twin {
    let doc = nxos::read_text(text.as_bytes());
    let cfg = nxos::read(
        &doc,
        &nxos::table(&RouteTables::uniform(false, nxos::dynamic_vrfs(&doc))),
    );
    let ext = External {
        pass: Pass::Scenario(DeviceScenario {
            added_device: true,
            ..DeviceScenario::default()
        }),
        bgp: BTreeMap::from([("RED".to_string(), bgp)]),
        ..External::default()
    };
    let (low, _) = nxos::lower(
        "leaf2",
        "leaf2/config".into(),
        &nxos::profile(),
        &cfg,
        &Collected::default(),
        &BTreeMap::new(),
        &ext,
    );
    let mut b = TwinBuilder::new();
    for f in low.functions {
        b.add_arc(f);
    }
    b.build().expect("the twin builds")
}

#[test]
fn an_added_tunnel_end_installs_the_evpn_ip_prefix_routes_of_its_vrf() {
    let t = lowered_added_leaf2(VrfBgp {
        overlay: vec![OverlayCandidate {
            prefix: "198.51.100.0/24".parse().unwrap(),
            distance: 200,
            tunnel_ends: vec![ip("192.0.2.1")],
            spans: vec![SourceSpan::line("leaf1/config", 1)],
        }],
        ..VrfBgp::default()
    });
    let h = Header::request(ip("203.0.113.12"), ip("198.51.100.11"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    let q = Query::path(&t, &h)
        .with_ingress("leaf2", "Ethernet1/3")
        .without_reply();
    let a = Executor::new(&t).run(&q).expect("the query runs");
    let branches = show(&a);
    assert!(
        has(
            &branches[0].1,
            "leaf2/route 198.51.100.0/24 (bgp) in VRF RED via 192.0.2.1 on nve1"
        ),
        "{branches:#?}"
    );
}

/// The guard row of the route of `prefix` of VRF RED of leaf1.
fn red_row(e: &Estate, prefix: &str) -> rsim_guard::Row {
    e.guard["leaf1"]
        .iter()
        .find(|r| r.vrf == "RED" && r.prefix.to_string() == prefix)
        .cloned()
        .unwrap_or_else(|| panic!("{:#?}", e.guard["leaf1"]))
}

/// The estate of the 2 leaves with the EVPN sessions and a static route
/// to the far tunnel end, with the collected state of leaf2 after `edit`.
fn evpn_estate_with(edit: impl Fn(&mut Collected)) -> Estate {
    evpn_estate_of(|n, c| {
        if n == 2 {
            edit(c);
        }
    })
}

/// [`evpn_estate_with`] with the collected state of leaf `n` after
/// `edit(n, ..)`.
fn evpn_estate_of(edit: impl Fn(u8, &mut Collected)) -> Estate {
    let o = Opts {
        evpn: true,
        underlay: "static",
        ..Opts::default()
    };
    assemble(
        [1u8, 2]
            .iter()
            .map(|&n| {
                let mut c = collected(n, &o);
                edit(n, &mut c);
                Input::Nxos {
                    name: format!("leaf{n}"),
                    config: format!(
                        "{}ip route 192.0.2.{}/32 172.16.0.{}\n",
                        config(n, &o),
                        3 - n,
                        2 - n
                    )
                    .into_bytes(),
                    file: format!("leaf{n}/config"),
                    collected: c,
                    sections: sections(n, &o),
                }
            })
            .collect(),
    )
}

#[test]
fn a_collected_evpn_host_route_matches_the_mac_ip_route_of_the_far_leaf() {
    let e = evpn_estate_with(|_| {});
    let row = red_row(&e, "203.0.113.12/32");
    assert_eq!(row.category, Category::Match, "{row:#?}");
    let b = e.bgp_routing.as_ref().expect("a BGP calculation");
    let host: rsim_core::Prefix = "203.0.113.12/32".parse().unwrap();
    let overlay = match b.result.as_deref() {
        Some(Ok(r)) => rsim_routing::bgp::overlay_candidates(r, &b.input.processes)
            .remove(&("leaf1".to_string(), "RED".to_string()))
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    assert!(
        overlay
            .iter()
            .any(|o| o.prefix == host && o.tunnel_ends == [ip("192.0.2.2")]),
        "{overlay:#?}"
    );
}

/// The port of the MAC table entry of the MAC `mac` in VLAN `vlan` of
/// `device`.
fn mac_port(e: Estate, device: &str, vlan: u16, mac: &str) -> Option<String> {
    let t = e.builder.build().expect("the twin builds");
    let f = t
        .function(&FunctionId::new(format!("{device}/mac")))
        .expect("a MAC lookup");
    let any: &dyn std::any::Any = f.as_ref();
    let m = any
        .downcast_ref::<rsim_functions::MacLookup>()
        .expect("a MAC lookup");
    let entry = m.tables.get(
        &rsim_core::BridgeDomainId::new(format!("{device}/vlan{vlan}")),
        &rsim_core::Mac(mac_bytes(mac)),
    )?;
    assert!(m.egress.contains_key(&entry.port), "{:?}", entry.port);
    Some(entry.port.as_str().to_string())
}

fn mac_bytes(mac: &str) -> [u8; 6] {
    let v: Vec<u8> = mac
        .split(':')
        .map(|x| u8::from_str_radix(x, 16).unwrap())
        .collect();
    v.try_into().unwrap()
}

#[test]
fn the_mac_of_a_mac_ip_route_of_the_far_leaf_is_in_the_mac_table_at_its_tunnel_end() {
    let e = evpn_estate_with(|_| {});
    assert_eq!(
        mac_port(e, "leaf1", 20, HOST2).as_deref(),
        Some("nve1(192.0.2.2)")
    );
}

#[test]
fn a_mac_ip_route_replaces_a_collected_row_on_another_tunnel_end() {
    let e = evpn_estate_of(|n, c| {
        if n == 1 {
            c.macs
                .push(mac_row("leaf1", 20, HOST2, "nve1(192.0.2.9)", 1));
        }
    });
    assert_eq!(
        mac_port(e, "leaf1", 20, HOST2).as_deref(),
        Some("nve1(192.0.2.2)")
    );
}

#[test]
fn a_collected_row_on_a_local_port_stays_beside_a_mac_ip_route() {
    let e = evpn_estate_of(|n, c| {
        if n == 1 {
            c.macs.push(mac_row("leaf1", 20, HOST2, "Eth1/5", 1));
        }
    });
    let port = mac_port(e, "leaf1", 20, HOST2);
    assert!(port.as_deref() == Some("Ethernet1/5"), "{port:?}");
}

#[test]
fn a_collected_evpn_host_route_of_a_host_with_no_arp_row_in_the_twin_is_not_computed() {
    let e = evpn_estate_with(|c| c.neighbours.retain(|n| n.ip != "203.0.113.12"));
    let row = red_row(&e, "203.0.113.12/32");
    assert_eq!(row.category, Category::NotComputed, "{row:#?}");
    assert!(
        row.reason
            .contains("EVPN MAC-IP host route with no host entry in the twin"),
        "{row:#?}"
    );
    assert_eq!(mac_port(e, "leaf1", 20, HOST2), None);
}

#[test]
fn a_host_whose_mac_is_on_the_nve_port_gives_no_mac_ip_route() {
    let e = evpn_estate_with(|c| {
        for m in &mut c.macs {
            m.port = Some("nve1(192.0.2.1)".into());
        }
    });
    let row = red_row(&e, "203.0.113.12/32");
    assert_eq!(row.category, Category::NotComputed, "{row:#?}");
    assert!(
        row.reason
            .contains("EVPN MAC-IP host route with no host entry"),
        "{row:?}"
    );
    let b = e.bgp_routing.as_ref().unwrap();
    let local = b
        .input
        .processes
        .iter()
        .find(|p| p.device == "leaf2" && p.vrf == "default")
        .unwrap();
    assert!(!local.mac_ips.iter().any(|x| x.mac == mac_bytes(HOST2)));
    let result = b.result.as_deref().unwrap().as_ref().unwrap();
    let overlay = rsim_routing::bgp::overlay_candidates(result, &b.input.processes);
    assert!(
        !overlay
            .get(&("leaf1".into(), "RED".into()))
            .into_iter()
            .flatten()
            .any(|o| o.prefix.to_string() == "203.0.113.12/32")
    );
}

#[test]
fn a_collected_evpn_host_route_is_unknown_in_a_scenario() {
    let a = path_in(
        added_leaf2_scenario(added_leaf2_config()),
        "198.51.100.11",
        "203.0.113.12",
        "leaf1",
        "Ethernet1/5",
    );
    let branches = show(&a);
    assert_eq!(branches.len(), 1, "{branches:#?}");
    let (verdict, steps) = &branches[0];
    assert_eq!(*verdict, VerdictKind::Unknown, "{branches:#?}");
    assert!(
        has(
            steps,
            "bgp route not computed: EVPN MAC-IP host route with no host entry in the twin"
        ),
        "{branches:#?}"
    );
}

/// The config of the added leaf2 with the stretched subnet 198.51.100.0/24
/// on the SVI `Vlan10`.
fn stretched_leaf2_config() -> String {
    added_leaf2_config()
        .replace(
            "vlan 1,3001\n",
            "vlan 1,10,3001\nvlan 10\n  vn-segment 10010\n",
        )
        .replace(
            "  member vni 50001 associate-vrf\n",
            "  member vni 10010\n    ingress-replication protocol bgp\n  member vni 50001 associate-vrf\n",
        )
        .replace(
            "interface Vlan3001\n",
            "interface Vlan10\n  no shutdown\n  vrf member RED\n  ip address 198.51.100.1/24\ninterface Vlan3001\n",
        )
}

/// The path from the LAN of the lowered added leaf2 to `dst`.
fn from_lowered_leaf2(t: &Twin, dst: &str) -> Vec<(VerdictKind, Vec<String>)> {
    let h = Header::request(ip("203.0.113.12"), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    let q = Query::path(t, &h)
        .with_ingress("leaf2", "Ethernet1/3")
        .without_reply();
    show(&Executor::new(t).run(&q).expect("the query runs"))
}

#[test]
fn an_added_tunnel_end_with_a_stretched_subnet_has_its_connected_route_and_the_evpn_host_routes() {
    let t = lowered_added_leaf2_with(stretched_leaf2_config(), VrfBgp::default());
    let branches = from_lowered_leaf2(&t, "198.51.100.11");
    assert!(
        branches.iter().any(|(_, steps)| has(
            steps,
            "leaf2/route 198.51.100.0/24 in VRF RED connected on Vlan10"
        )),
        "{branches:#?}"
    );
    let t = lowered_added_leaf2_with(
        stretched_leaf2_config(),
        VrfBgp {
            overlay: vec![OverlayCandidate {
                prefix: "198.51.100.11/32".parse().unwrap(),
                distance: 200,
                tunnel_ends: vec![ip("192.0.2.1")],
                spans: vec![SourceSpan::line("leaf1/config", 1)],
            }],
            ..VrfBgp::default()
        },
    );
    let branches = from_lowered_leaf2(&t, "198.51.100.11");
    assert!(
        has(
            &branches[0].1,
            "leaf2/route 198.51.100.11/32 (bgp) in VRF RED via 192.0.2.1 on nve1"
        ),
        "{branches:#?}"
    );
}

use rsim_test_support::spans;

/// The BGP calculation of the 2 leaves with an EVPN session between their
/// loopback0 in the default VRF, the tunnel end loopback1 in VRF UNDERLAY
/// and the LAN 192.0.2.64/26 of VRF RED on leaf1. With `in_underlay`, the
/// static route to the tunnel end of the peer is in VRF UNDERLAY, else in
/// the default VRF. With `leaf2_context` false, leaf2 has no `vrf context`
/// stanza of UNDERLAY and its route to the tunnel end of leaf1 is in the
/// default VRF.
fn underlay_evpn(in_underlay: bool, leaf2_context: bool) -> rsim_ingest::bgp_build::BgpBuild {
    let o = Opts {
        evpn: true,
        ..Opts::default()
    };
    let inputs = [1u8, 2]
        .iter()
        .map(|&n| {
            let peer = 3 - n;
            let (link, peer_link) = if n == 1 { (0, 1) } else { (1, 0) };
            let context = n == 1 || leaf2_context;
            let (in_vrf, top) = if in_underlay && context {
                (
                    format!("  ip route 192.0.2.{peer}/32 172.16.1.{peer_link}\n"),
                    String::new(),
                )
            } else {
                (
                    String::new(),
                    format!("ip route 192.0.2.{peer}/32 172.16.0.{peer_link}\n"),
                )
            };
            let mut text = config(n, &o)
                .replace(
                    "\ninterface loopback1\n",
                    &format!(
                        "\n{vrf_context}{in_vrf}{top}ip route 192.0.2.1{peer}/32 172.16.0.{peer_link}\ninterface loopback0\n  ip address 192.0.2.1{n}/32\ninterface Ethernet1/50\n  no switchport\n  vrf member UNDERLAY\n  ip address 172.16.1.{link}/31\n  no shutdown\ninterface loopback1\n  vrf member UNDERLAY\n",
                        vrf_context = if context { "vrf context UNDERLAY\n" } else { "" },
                    ),
                )
                .replace(
                    &format!("  neighbor 192.0.2.{peer}\n"),
                    &format!("  neighbor 192.0.2.1{peer}\n"),
                )
                .replace("update-source loopback1", "update-source loopback0");
            if n == 1 {
                text = text
                    .replace("network 198.51.100.0/24", "network 192.0.2.64/26")
                    .replace(
                        "interface Ethernet1/5\n",
                        "interface Ethernet1/3\n  no switchport\n  vrf member RED\n  ip address 192.0.2.65/26\n  no shutdown\ninterface Ethernet1/5\n",
                    );
            }
            let d = format!("leaf{n}");
            let mut rows = vec![
                ("default", format!("192.0.2.1{n}/32"), "local", None, "loopback0"),
                (
                    "default",
                    format!("192.0.2.1{peer}/32"),
                    "static",
                    Some(format!("172.16.0.{peer_link}")),
                    "Ethernet1/49",
                ),
                ("default", "172.16.0.0/31".to_string(), "direct", None, "Ethernet1/49"),
                ("default", format!("172.16.0.{link}/32"), "local", None, "Ethernet1/49"),
                ("RED", "198.51.100.0/24".to_string(), "direct", None, "Vlan10"),
                ("RED", "203.0.113.0/24".to_string(), "direct", None, "Vlan20"),
            ];
            if in_underlay && context {
                rows.push((
                    "UNDERLAY",
                    format!("192.0.2.{peer}/32"),
                    "static",
                    Some(format!("172.16.1.{peer_link}")),
                    "Ethernet1/50",
                ));
            } else {
                rows.push((
                    "default",
                    format!("192.0.2.{peer}/32"),
                    "static",
                    Some(format!("172.16.0.{peer_link}")),
                    "Ethernet1/49",
                ));
            }
            if context {
                rows.extend([
                    ("UNDERLAY", format!("192.0.2.{n}/32"), "local", None, "loopback1"),
                    ("UNDERLAY", "172.16.1.0/31".to_string(), "direct", None, "Ethernet1/50"),
                    ("UNDERLAY", format!("172.16.1.{link}/32"), "local", None, "Ethernet1/50"),
                ]);
            }
            if n == 1 {
                rows.extend([
                    ("RED", "192.0.2.64/26".to_string(), "direct", None, "Ethernet1/3"),
                    ("RED", "192.0.2.65/32".to_string(), "local", None, "Ethernet1/3"),
                ]);
            }
            let mut collected = collected(n, &o);
            collected.routes = rows
                .iter()
                .zip(0u64..)
                .map(|((vrf, prefix, protocol, gw, iface), i)| {
                    route(&d, i, vrf, prefix, protocol, gw.as_deref(), Some(*iface))
                })
                .collect();
            let mut sections = sections(n, &o);
            if let Some((bytes, _)) = sections.get_mut("interfaces") {
                let added: String = ["loopback0", "Ethernet1/50", "Ethernet1/3"]
                    .iter()
                    .map(|i| format!(r#"{{"interface":"{i}","admin_state":"up","state":"up"}},"#))
                    .collect();
                *bytes = String::from_utf8(bytes.clone())
                    .unwrap()
                    .replace(r#""ROW_interface":["#, &format!(r#""ROW_interface":[{added}"#))
                    .into_bytes();
            }
            Input::Nxos {
                name: format!("leaf{n}"),
                config: text.into_bytes(),
                file: format!("leaf{n}/config"),
                collected,
                sections,
            }
        })
        .collect();
    assemble(inputs).bgp_routing.expect("a BGP calculation")
}

/// The overlay candidates of VRF RED of leaf2 in the BGP calculation `b`.
fn leaf2_red_overlay(b: &rsim_ingest::bgp_build::BgpBuild) -> Vec<OverlayCandidate> {
    match b.result.as_deref() {
        Some(Ok(r)) => rsim_routing::bgp::overlay_candidates(r, &b.input.processes)
            .remove(&("leaf2".to_string(), "RED".to_string()))
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// The sessions, the refused sessions, the session changes, the notes and
/// the state of each route of VRF RED of the BGP calculation `b`.
fn red_states(b: &rsim_ingest::bgp_build::BgpBuild) -> String {
    let mut out = format!(
        "sessions: {:#?}\nrefused: {:?}\nchanged: {:?}\nnotes: {:?}\n",
        b.input.sessions, b.refused, b.changed, b.notes
    );
    match b.result.as_deref() {
        Some(Ok(r)) => {
            for (at, state) in r.routes.iter() {
                if r.routes.vrf(at).unwrap() != "RED" {
                    continue;
                }
                let state = match &*state {
                    rsim_routing::bgp::RouteState::Unknown(u) => format!("unknown: {u}"),
                    rsim_routing::bgp::RouteState::Selected(s) => {
                        format!("selected via {:?}", s.best.next_hop)
                    }
                };
                out.push_str(&format!(
                    "{} {:?} {state}\n",
                    r.routes.device(at).unwrap(),
                    r.routes.key(at).unwrap()
                ));
            }
        }
        Some(Err(e)) => out.push_str(&format!("bgp calculation not run: {e}\n")),
        None => out.push_str("no bgp calculation\n"),
    }
    out
}

#[test]
fn an_evpn_route_whose_tunnel_end_is_reachable_in_the_underlay_vrf_is_imported() {
    let b = underlay_evpn(true, true);
    let lan: rsim_core::Prefix = "192.0.2.64/26".parse().unwrap();
    let overlay = leaf2_red_overlay(&b);
    assert!(
        overlay
            .iter()
            .any(|o| o.prefix == lan && o.tunnel_ends == [ip("192.0.2.1")]),
        "{overlay:#?}\n{:#?}\n{}",
        b.gaps,
        red_states(&b)
    );
}

#[test]
fn an_evpn_route_on_a_tunnel_end_whose_underlay_vrf_has_no_vrf_context_is_unknown() {
    let b = underlay_evpn(false, false);
    let lan: rsim_core::Prefix = "192.0.2.64/26".parse().unwrap();
    let unknown = b
        .installed
        .get(&("leaf2".to_string(), "RED".to_string()))
        .is_some_and(|i| i.unknown.contains(&lan));
    assert!(unknown, "{:#?}\n{}", b.installed, red_states(&b));
    assert!(
        leaf2_red_overlay(&b).iter().all(|o| o.prefix != lan),
        "{}",
        red_states(&b)
    );
    assert!(
        b.gaps.get("leaf2").is_some_and(|g| g.iter().any(
            |t| t.contains("underlay VRF UNDERLAY of the NVE source interface with no vrf context")
        )),
        "{:#?}",
        b.gaps
    );
}

#[test]
fn an_evpn_route_whose_tunnel_end_is_reachable_only_in_the_default_vrf_is_not_imported() {
    let b = underlay_evpn(false, true);
    let lan: rsim_core::Prefix = "192.0.2.64/26".parse().unwrap();
    let overlay = leaf2_red_overlay(&b);
    assert!(overlay.iter().all(|o| o.prefix != lan), "{overlay:#?}");
    let key = rsim_routing::bgp::RouteKey::unicast(lan);
    let state = match b.result.as_deref() {
        Some(Ok(r)) => r.routes.route("leaf2", "RED", &key).map(|s| match &*s {
            rsim_routing::bgp::RouteState::Unknown(u) => u.to_string(),
            rsim_routing::bgp::RouteState::Selected(_) => "selected".to_string(),
        }),
        _ => None,
    };
    assert!(
        state
            .as_deref()
            .is_some_and(|s| s.contains("192.0.2.1 at leaf2 UNDERLAY")),
        "{state:?}\n{}",
        red_states(&b)
    );
    assert!(
        b.gaps.values().flatten().all(|g| !g.contains("UNDERLAY")),
        "{:#?}",
        b.gaps
    );
}

#[test]
fn losing_the_only_access_port_withdraws_the_remote_mac_and_host_route() {
    let o = Opts {
        evpn: true,
        underlay: "static",
        ..Opts::default()
    };
    let inputs = || {
        [1u8, 2]
            .into_iter()
            .map(|n| Input::Nxos {
                name: format!("leaf{n}"),
                config: format!(
                    "{}ip route 192.0.2.{}/32 172.16.0.{}\n",
                    config(n, &o),
                    3 - n,
                    2 - n
                )
                .into_bytes(),
                file: format!("leaf{n}/config"),
                collected: collected(n, &o),
                sections: sections(n, &o),
            })
            .collect()
    };
    let layers = [Layer::parse("link-down leaf2:Ethernet1/5").unwrap()];
    let e = assemble_scenario(inputs(), &BTreeMap::new(), &BTreeMap::new(), &layers).unwrap();
    let b = e.bgp_routing.as_ref().unwrap();
    let host: rsim_core::Prefix = "203.0.113.12/32".parse().unwrap();
    let leaf = b
        .input
        .processes
        .iter()
        .find(|p| p.device == "leaf2" && p.vrf == "default")
        .unwrap();
    assert!(
        leaf.mac_ips.iter().all(|m| m.key.prefix != host),
        "{:?}",
        leaf.mac_ips
    );
    let r = b.result.as_deref().unwrap().as_ref().unwrap();
    let overlay = rsim_routing::bgp::overlay_candidates(r, &b.input.processes);
    assert!(
        !overlay
            .get(&("leaf1".to_string(), "RED".to_string()))
            .is_some_and(|rows| rows.iter().any(|o| o.prefix == host))
    );
    assert_eq!(mac_port(e, "leaf1", 20, HOST2), None);
}

#[test]
fn evpn_host_coverage_requires_a_matching_tenant_import() {
    let o = Opts {
        evpn: true,
        underlay: "static",
        ..Opts::default()
    };
    let e = assemble(
        [1u8, 2]
            .into_iter()
            .map(|n| {
                let mut text = config(n, &o);
                if n == 1 {
                    text = text.replace(
                        "route-target both auto evpn",
                        "route-target both 65000:50002 evpn",
                    );
                }
                Input::Nxos {
                    name: format!("leaf{n}"),
                    config: format!("{text}ip route 192.0.2.{}/32 172.16.0.{}\n", 3 - n, 2 - n)
                        .into_bytes(),
                    file: format!("leaf{n}/config"),
                    collected: collected(n, &o),
                    sections: sections(n, &o),
                }
            })
            .collect(),
    );
    let row = red_row(&e, "203.0.113.12/32");
    assert_eq!(row.category, Category::NotComputed, "{row:#?}");
    assert!(
        row.reason
            .contains("EVPN MAC-IP host route with no host entry"),
        "{row:#?}"
    );
}

#[test]
fn ipv4_advertisement_does_not_create_an_ipv6_type_five_key() {
    let o = Opts {
        evpn: true,
        underlay: "static",
        ..Opts::default()
    };
    let e = assemble([1u8, 2].into_iter().map(|n| Input::Nxos {
        name: format!("leaf{n}"),
        config: format!("{}    address-family ipv6 unicast\n      network 2001:db8:20::/64\nip route 192.0.2.{}/32 172.16.0.{}\n",config(n, &o),3-n,2-n).into_bytes(),
        file: format!("leaf{n}/config"),
        collected: collected(n, &o),
        sections: sections(n, &o),
    }).collect());
    let b = e.bgp_routing.as_ref().unwrap();
    let r = b.result.as_deref().unwrap().as_ref().unwrap();
    let prefix: rsim_core::Prefix = "2001:db8:20::/64".parse().unwrap();
    let keys: Vec<_> = r
        .groups
        .iter()
        .flat_map(|g| &g.keys)
        .filter(|k| k.prefix == prefix)
        .collect();
    assert!(keys.iter().any(|k| !k.family.is_evpn()));
    assert!(!keys.iter().any(|k| k.family.is_evpn()), "{keys:?}");
}

fn attachment_inputs(status: &str) -> Vec<Input> {
    let o = Opts {
        evpn: true,
        underlay: "static",
        ..Default::default()
    };
    [1u8,2].into_iter().map(|n|{
        let mut state=sections(n,&o);
        if n==2 {
            let text=format!("VLAN0020\n  Spanning tree enabled protocol rstp\n\nInterface        Role Sts Cost      Prio.Nbr Type\n---------------- ---- --- --------- -------- --------------------------------\nEth1/5           Desg {status} 2         128.177  P2p\n");
            state.insert("spanning_tree".into(),(text.into_bytes(),"leaf2/spanning_tree".into()));
        }
        Input::Nxos{
            name:format!("leaf{n}"),
            config:format!("{}ip route 192.0.2.{}/32 172.16.0.{}\n",config(n,&o),3-n,2-n).into_bytes(),
            file:format!("leaf{n}/config"),
            collected:collected(n,&o),
            sections:state,
        }
    }).collect()
}

#[test]
fn an_uncertain_spanning_tree_row_cannot_originate_a_known_evpn_binding() {
    use rsim_routing::bgp::{RouteState, remote_macs};
    for status in ["BLK", "FWD"] {
        let e = assemble(attachment_inputs(status));
        let b = e.bgp_routing.as_ref().unwrap();
        let host = b
            .input
            .processes
            .iter()
            .find(|p| p.device == "leaf2" && p.vrf == "default")
            .unwrap()
            .mac_ips
            .iter()
            .find(|m| m.mac == mac_bytes(HOST2))
            .unwrap();
        let result = b.result.as_deref().unwrap().as_ref().unwrap();
        let local = result
            .routes
            .route("leaf2", "default", &host.nlri())
            .unwrap();
        let remotes = remote_macs(result, &b.input.processes);
        let remote = remotes["leaf1"].iter().find(|m| m.mac == host.mac).unwrap();
        if status == "FWD" {
            assert!(matches!(&*local, RouteState::Selected(_)));
            assert_eq!(remote.tunnel_end, Ok(ip("192.0.2.2")));
        } else {
            assert!(matches!(&*local, RouteState::Unknown(_)), "{local:?}");
            assert!(
                remote
                    .tunnel_end
                    .as_ref()
                    .is_err_and(|e| e.contains("attachment")),
                "{remote:?}"
            );
        }
        assert!(
            host.spans
                .iter()
                .any(|s| s.file.as_ref() == "leaf2/spanning_tree")
        );
    }
}

fn attachment_scenarios(inputs: Vec<Input>, down: Option<&str>) -> [Estate; 2] {
    use rsim_ingest::estate::{assemble_base, assemble_scenario_on};
    let layers: Vec<_> = down
        .into_iter()
        .map(|p| Layer::parse(&format!("link-down leaf2:{p}")).unwrap())
        .collect();
    let sections = BTreeMap::new();
    let hashes = BTreeMap::new();
    let twin = assemble(inputs.clone()).builder.build().unwrap();
    let base = assemble_base(inputs.clone(), &sections, &twin).unwrap();
    let full = assemble_scenario(inputs.clone(), &sections, &hashes, &layers).unwrap();
    let held = assemble_scenario_on(&base, &twin, inputs, &sections, &hashes, &layers).unwrap();
    rsim_test_support::delta::same(&full, &held, &twin);
    [full, held]
}

#[test]
fn attachment_dependencies_withdraw_the_local_and_remote_binding_together() {
    for port in ["Ethernet1/5", "Vlan20", "loopback1"] {
        for estate in attachment_scenarios(attachment_inputs("FWD"), Some(port)) {
            let b = estate.bgp_routing.as_ref().unwrap();
            let leaf = b
                .input
                .processes
                .iter()
                .find(|p| p.device == "leaf2" && p.vrf == "default")
                .unwrap();
            assert!(
                leaf.mac_ips.iter().all(|m| m.mac != mac_bytes(HOST2)),
                "{port}: {:?}",
                leaf.mac_ips
            );
            let result = b.result.as_deref().unwrap().as_ref().unwrap();
            let overlay = rsim_routing::bgp::overlay_candidates(result, &b.input.processes);
            assert!(
                !overlay
                    .get(&("leaf1".to_string(), "RED".to_string()))
                    .is_some_and(|rows| rows
                        .iter()
                        .any(|o| o.prefix.to_string() == "203.0.113.12/32")),
                "{port}"
            );
            assert_eq!(mac_port(estate, "leaf1", 20, HOST2), None, "{port}");
        }
    }
}

#[test]
fn a_surviving_attachment_preserves_the_tunnel_and_reply_across_builds() {
    for reverse in [false, true] {
        let mut inputs = attachment_inputs("FWD");
        let Input::Nxos {
            config,
            collected,
            sections,
            ..
        } = &mut inputs[1]
        else {
            unreachable!()
        };
        config.extend_from_slice(
            b"interface Ethernet1/6\n  switchport\n  switchport access vlan 20\n  no shutdown\n",
        );
        let (bytes, _) = sections.get_mut("interfaces").unwrap();
        let mut state: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        state["TABLE_interface"]["ROW_interface"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"interface":"Ethernet1/6","admin_state":"up","state":"up"}));
        *bytes = state.to_string().into_bytes();
        sections
            .get_mut("spanning_tree")
            .unwrap()
            .0
            .extend_from_slice(b"Eth1/6           Desg FWD 2         128.178  P2p\n");
        collected
            .macs
            .push(mac_row("leaf2", 20, HOST2, "Eth1/6", 1));
        if reverse {
            collected.macs.reverse();
        }
        for estate in attachment_scenarios(inputs, Some("Ethernet1/5")) {
            let b = estate.bgp_routing.as_ref().unwrap();
            let result = b.result.as_deref().unwrap().as_ref().unwrap();
            let overlay = rsim_routing::bgp::overlay_candidates(result, &b.input.processes);
            assert!(
                overlay[&("leaf1".into(), "RED".into())]
                    .iter()
                    .any(|o| o.prefix.to_string() == "203.0.113.12/32"
                        && o.tunnel_ends == [ip("192.0.2.2")])
            );
            let t = estate.builder.build().unwrap();
            let answer = run(&t);
            let branches = show(&answer);
            assert_eq!(branches.len(), 1, "{branches:?}");
            assert_eq!(branches[0].0, VerdictKind::Deliver, "{branches:?}");
            assert!(has(
                &branches[0].1,
                "VXLAN VNI 50001 from 192.0.2.1 to 192.0.2.2"
            ));
            let reply = show(answer.reply_of(0).unwrap());
            assert_eq!(reply[0].0, VerdictKind::Deliver, "{reply:?}");
        }
    }
}

#[test]
fn competing_tunnel_ends_for_a_mac_are_resolved_after_import_filtering() {
    use rsim_routing::bgp::RemoteMac;
    let o = Opts {
        evpn: true,
        underlay: "static",
        ..Default::default()
    };
    let doc = nxos::read_text(config(1, &o).as_bytes());
    let cfg = nxos::read(
        &doc,
        &nxos::table(&RouteTables::uniform(false, nxos::dynamic_vrfs(&doc))),
    );
    let binding = |vni, rt: &str, addr: &str, line| RemoteMac {
        mac: mac_bytes(HOST2),
        vni,
        route_targets: [rt.parse().unwrap()].into(),
        tunnel_end: Ok(ip(addr)),
        spans: vec![SourceSpan::line("evpn", line)],
    };
    let a = binding(10020, "65000:10020", "192.0.2.2", 1);
    for (other, conflict) in [
        (binding(10020, "65000:10020", "192.0.2.3", 2), true),
        (binding(10020, "65000:10030", "192.0.2.3", 2), false),
        (binding(10020, "65000:10020", "192.0.2.1", 2), false),
        (binding(10030, "65000:10020", "192.0.2.3", 2), false),
    ] {
        for macs in [
            vec![a.clone(), other.clone()],
            vec![other.clone(), a.clone()],
        ] {
            let ext = External {
                bgp: BTreeMap::from([(
                    "default".into(),
                    VrfBgp {
                        macs,
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            };
            let (low, _) = nxos::lower(
                "leaf1",
                "leaf1/config".into(),
                &nxos::profile(),
                &cfg,
                &collected(1, &o),
                &sections(1, &o),
                &ext,
            );
            let table = low
                .functions
                .iter()
                .find_map(|f| {
                    let any: &dyn std::any::Any = f.as_ref();
                    any.downcast_ref::<rsim_functions::MacLookup>()
                })
                .unwrap();
            let entry = table
                .tables
                .get(
                    &rsim_core::BridgeDomainId::new("leaf1/vlan20"),
                    &rsim_core::Mac(a.mac),
                )
                .unwrap();
            if conflict {
                assert!(entry.port.as_str().starts_with("mac-evpn/"), "{entry:?}");
                assert!(entry.spans.contains(&a.spans[0]) && entry.spans.contains(&other.spans[0]));
            } else {
                assert_eq!(entry.port.as_str(), "nve1(192.0.2.2)");
            }
        }
    }
}

fn dual_stack_leaves(advertise_v6: bool, target: &str) -> Vec<Input> {
    let opts = Opts {
        evpn: true,
        underlay: "static",
        ..Opts::default()
    };
    [1u8, 2].into_iter().map(|n| {
        let local = format!("leaf{n}");
        let vlan = n*10;
        let prefix = format!("2001:db8:{vlan}::/64");
        let svi = format!("Vlan{vlan}");
        let mut c = collected(n,&opts);
        c.routes.retain(|r| r.protocol.as_str() != "bgp-65000");
        // A scenario with no edits forwards on the collected baseline. The
        // computed route must independently match it before testing packets.
        if target == "65000:60001" && (n==2 || advertise_v6) {
            let far = 3-n;
            c.routes.push(route(&local,6,"RED",&format!("2001:db8:{far}0::/64"),"bgp-65000",Some(&format!("192.0.2.{far}")),None));
        }
        c.routes.push(route(&local,7,"RED",&prefix,"direct",None,Some(&svi)));
        c.neighbours.push(arp(&local,&svi,&format!("2001:db8:{vlan}::11"),if n==1 {HOST1} else {HOST2},2));
        let mut state=sections(n,&opts);
        let (rib,_) = state.remove("rib").unwrap();
        let rib6=if target == "65000:60001" && (n==2 || advertise_v6) {
            String::from_utf8(rib).unwrap().replace("ipv4","ipv6").replace(&format!("{}/32",far(n).0),&format!("2001:db8:{}0::/64",3-n)).into_bytes()
        } else {b"{}".to_vec()};
        state.insert("rib_ipv6".into(),(rib6,format!("{local}/rib_ipv6")));
        let rt=if n==1 {target} else {"65000:60001"};
        // A routed VNI needs both families on the receiving transit SVI.
        let mut cfg=config(n,&opts)
            .replace("  ip forward\n", "  ip forward\n  ipv6 address use-link-local-only\n")
            .replace("interface nve1",&format!("  address-family ipv6 unicast\n    route-target both {rt} evpn\ninterface nve1"))
            .replace(&format!("interface {svi}\n  no shutdown\n  vrf member RED\n"),&format!("interface {svi}\n  no shutdown\n  vrf member RED\n  ipv6 address 2001:db8:{vlan}::1/64\n"));
        // Only Type 5 can provide the remote prefix in this routed fabric.
        let start=cfg.find("\nevpn\n").unwrap();
        let end=cfg.find("\nrouter bgp").unwrap();
        cfg.replace_range(start..end,"");
        cfg.push_str(&format!("    address-family ipv6 unicast\n      network {prefix}\n"));
        if n==1 || advertise_v6 {
            cfg.push_str("      advertise l2vpn evpn\n");
        }
        cfg.push_str(&format!("ip route 192.0.2.{}/32 172.16.0.{}\n",3-n,2-n));
        Input::Nxos{name:local.clone(),config:cfg.into_bytes(),file:format!("{local}/config"),collected:c,sections:state}
    }).collect()
}

#[test]
fn the_receiving_transit_svi_needs_ipv6_for_each_direction_of_a_routed_vni() {
    let packet = Header::request(ip("2001:db8:10::11"), ip("2001:db8:20::11"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    for disabled in [None, Some("leaf2"), Some("leaf1"), None] {
        let mut inputs = dual_stack_leaves(true, "65000:60001");
        if let Some(leaf) = disabled {
            for input in &mut inputs {
                let Input::Nxos { name, config, .. } = input else {
                    unreachable!()
                };
                if name == leaf {
                    let text = std::str::from_utf8(config).unwrap();
                    let command = "  ipv6 address use-link-local-only\n";
                    assert_eq!(text.matches(command).count(), 1);
                    *config = text.replace(command, "").into_bytes();
                }
            }
        }
        for state in attachment_scenarios(inputs, None) {
            let twin = state.builder.build().unwrap();
            let a = Executor::new(&twin)
                .run(&Query::path(&twin, &packet))
                .unwrap();
            let request = show(&a);
            assert_eq!(request.len(), 1, "{request:?}");
            let check = |paths: &[(VerdictKind, Vec<String>)], leaf: &str| {
                assert_eq!(paths.len(), 1, "{paths:?}");
                let (kind, steps) = &paths[0];
                assert!(has(steps, &format!("{leaf}/in/Vlan3001")), "{steps:?}");
                if disabled == Some(leaf) {
                    assert_eq!(*kind, VerdictKind::Drop, "{steps:?}");
                    assert!(
                        has(steps, "IPv6 processing disabled on Vlan3001"),
                        "{steps:?}"
                    );
                } else {
                    assert_eq!(*kind, VerdictKind::Deliver, "{steps:?}");
                }
            };
            check(&request, "leaf2");
            if disabled == Some("leaf2") {
                assert!(a.replies.is_empty());
            } else {
                check(&show(a.reply_of(0).unwrap()), "leaf1");
            }
        }
    }
}

#[test]
fn routed_ipv6_prefix_requires_both_advertisement_and_matching_family_target() {
    for (advertise, rt, import) in [
        (true, "65000:60001", true),
        (false, "65000:60001", false),
        (true, "65000:50001", false),
    ] {
        for e in attachment_scenarios(dual_stack_leaves(advertise, rt), None) {
            let b = e.bgp_routing.as_ref().unwrap();
            let result = b.result.as_deref().unwrap().as_ref().unwrap();
            let overlay = rsim_routing::bgp::overlay_candidates(result, &b.input.processes);
            let tunnel = overlay
                .get(&("leaf1".into(), "RED".into()))
                .into_iter()
                .flatten()
                .find(|o| o.prefix.to_string() == "2001:db8:20::/64");
            assert_eq!(
                tunnel.is_some(),
                import,
                "{overlay:?} {:?}",
                e.notes["leaf1"]
            );
            if let Some(t) = tunnel {
                assert_eq!(t.tunnel_ends, [ip("192.0.2.2")]);
                let row = red_row(&e, "2001:db8:20::/64");
                assert_eq!(row.category, rsim_guard::Category::Match, "{row:?}");
            }
            let t = e.builder.build().unwrap();
            let h = Header::request(ip("2001:db8:10::11"), ip("2001:db8:20::11"), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(443);
            let a = Executor::new(&t).run(&Query::path(&t, &h)).unwrap();
            let paths = show(&a);
            assert_eq!(paths.len(), 1, "{paths:?}");
            if import {
                assert_eq!(paths[0].0, VerdictKind::Deliver, "{paths:?}");
                assert!(
                    has(&paths[0].1, "VXLAN VNI 50001 from 192.0.2.1 to 192.0.2.2"),
                    "{paths:?}"
                );
                let reply = show(a.reply_of(0).unwrap());
                assert_eq!(reply[0].0, VerdictKind::Deliver, "{reply:?}");
            } else {
                assert_eq!(paths[0].0, VerdictKind::Drop, "{paths:?}");
            }
        }
    }
}

#[test]
fn sole_attachment_restoration_recovers_forward_and_reply_on_a_held_base() {
    use rsim_ingest::estate::{assemble_base, assemble_scenario_on};
    let inputs = attachment_inputs("FWD");
    let sessions = BTreeMap::new();
    let hashes = BTreeMap::new();
    let twin = assemble(inputs.clone()).builder.build().unwrap();
    let base = assemble_base(inputs.clone(), &sessions, &twin).unwrap();
    let loss = [Layer::parse("link-down leaf2:Ethernet1/5").unwrap()];
    // Removing the failure layer restores the same observed attachment.
    for layers in [&loss[..], &[][..], &loss[..], &[][..]] {
        let restore = layers.is_empty();
        let full = assemble_scenario(inputs.clone(), &sessions, &hashes, layers).unwrap();
        let held =
            assemble_scenario_on(&base, &twin, inputs.clone(), &sessions, &hashes, layers).unwrap();
        rsim_test_support::delta::same(&full, &held, &twin);
        let answers = [full, held].map(|estate| run(&estate.builder.build().unwrap()));
        rsim_test_support::delta::same_path(&answers[0], &answers[1]);
        for answer in answers {
            let forward = show(&answer);
            assert!(!forward.is_empty());
            if !restore {
                assert!(
                    forward
                        .iter()
                        .all(|(k, _)| !matches!(k, VerdictKind::Deliver | VerdictKind::Exit)),
                    "{forward:?}"
                );
                assert_eq!(forward.len(), 1, "{forward:?}");
                assert_eq!(forward[0].0, VerdictKind::Unknown, "{forward:?}");
                assert!(has(
                    &forward[0].1,
                    "leaf1/route 203.0.113.0/24 in VRF RED connected on Vlan20"
                ));
                assert!(forward[0].1.last().unwrap().contains("leaf1/nexthop 203.0.113.12 not in the ARP table of leaf1 on Vlan20, table incomplete"),"{forward:?}");
                assert!(answer.replies.is_empty());
            } else {
                assert_eq!(forward.len(), 1, "{forward:?}");
                assert_eq!(forward[0].0, VerdictKind::Deliver, "{forward:?}");
                assert!(has(
                    &forward[0].1,
                    "VXLAN VNI 50001 from 192.0.2.1 to 192.0.2.2"
                ));
                let reply = show(answer.reply_of(0).unwrap());
                assert_eq!(reply.len(), 1, "{reply:?}");
                assert_eq!(reply[0].0, VerdictKind::Deliver, "{reply:?}");
                assert!(
                    has(&reply[0].1, "VXLAN VNI 50001 from 192.0.2.2 to 192.0.2.1"),
                    "{reply:?}"
                );
            }
        }
    }
}

#[test]
fn config_alone_cannot_confirm_a_host_entry_missing_from_the_base() {
    use rsim_ingest::estate::{assemble_base, assemble_scenario_on};
    let mut inputs = attachment_inputs("FWD");
    let Input::Nxos { config, .. } = &mut inputs[1] else {
        unreachable!()
    };
    let up = String::from_utf8(config.clone()).unwrap();
    let down = up.replace(
        "switchport access vlan 20\n  no shutdown",
        "switchport access vlan 20\n  shutdown",
    );
    assert_ne!(up, down);
    *config = down.into_bytes();
    let layers = [Layer::Source(SourcePatch::ReplaceSection {
        device: "leaf2".into(),
        section: "config".into(),
        base_blob_hash: "original".into(),
        text: up,
    })];
    let hashes = BTreeMap::from([(("leaf2".into(), "config".into()), "original".into())]);
    let sessions = BTreeMap::new();
    let twin = assemble(inputs.clone()).builder.build().unwrap();
    let base = assemble_base(inputs.clone(), &sessions, &twin).unwrap();
    let full = assemble_scenario(inputs.clone(), &sessions, &hashes, &layers).unwrap();
    let held = assemble_scenario_on(&base, &twin, inputs, &sessions, &hashes, &layers).unwrap();
    rsim_test_support::delta::same(&full, &held, &twin);
    let answers = [full, held].map(|estate| run(&estate.builder.build().unwrap()));
    rsim_test_support::delta::same_path(&answers[0], &answers[1]);
    for answer in answers {
        let forward = show(&answer);
        assert_eq!(forward.len(), 1);
        assert_eq!(forward[0].0, VerdictKind::Unknown);
        assert!(has(
            &forward[0].1,
            "EVPN MAC-IP host route with no host entry in the twin"
        ));
        assert!(answer.reply_of(0).is_none());
    }
}

#[test]
fn type_five_family_edits_recompute_the_remote_packet_and_reply() {
    use rsim_ingest::estate::{assemble_base, assemble_scenario_on};
    for initial in [true, false] {
        let inputs = dual_stack_leaves(initial, "65000:60001");
        let sessions = BTreeMap::new();
        let hashes = BTreeMap::from([(("leaf2".into(), "config".into()), "base".into())]);
        let twin = assemble(inputs.clone()).builder.build().unwrap();
        let base = assemble_base(inputs.clone(), &sessions, &twin).unwrap();
        for (v4, v6) in [(true, false), (false, false), (false, true), (true, true)] {
            let alternative = dual_stack_leaves(v6, "65000:60001");
            let Input::Nxos { config, .. } = &alternative[1] else {
                unreachable!()
            };
            let mut text = String::from_utf8(config.clone()).unwrap();
            if !v4 {
                text = text.replacen("      advertise l2vpn evpn\n", "", 1);
            }
            assert_eq!(
                text.matches("advertise l2vpn evpn").count(),
                usize::from(v4) + usize::from(v6)
            );
            let layers = [Layer::Source(SourcePatch::ReplaceSection {
                device: "leaf2".into(),
                section: "config".into(),
                base_blob_hash: "base".into(),
                text,
            })];
            let fresh = assemble_scenario(inputs.clone(), &sessions, &hashes, &layers).unwrap();
            let held =
                assemble_scenario_on(&base, &twin, inputs.clone(), &sessions, &hashes, &layers)
                    .unwrap();
            rsim_test_support::delta::same(&fresh, &held, &twin);
            let answers = [fresh, held].map(|estate| {
                let b = estate.bgp_routing.as_ref().unwrap();
                let result = b.result.as_deref().unwrap().as_ref().unwrap();
                let overlay = rsim_routing::bgp::overlay_candidates(result, &b.input.processes);
                let found = overlay
                    .get(&("leaf1".into(), "RED".into()))
                    .into_iter()
                    .flatten()
                    .find(|r| r.prefix.to_string() == "2001:db8:20::/64");
                assert_eq!(found.is_some(), v6, "base {initial} v4 {v4} v6 {v6}");
                if let Some(route) = found {
                    assert_eq!(route.tunnel_ends, [ip("192.0.2.2")]);
                }
                let t = estate.builder.build().unwrap();
                let h = Header::request(ip("2001:db8:10::11"), ip("2001:db8:20::11"), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443);
                Executor::new(&t).run(&Query::path(&t, &h)).unwrap()
            });
            rsim_test_support::delta::same_path(&answers[0], &answers[1]);
            for answer in answers {
                let paths = show(&answer);
                assert_eq!(paths.len(), 1);
                assert_eq!(
                    paths[0].0,
                    if v6 {
                        VerdictKind::Deliver
                    } else {
                        VerdictKind::Drop
                    },
                    "base {initial} v4 {v4} v6 {v6} {paths:?}"
                );
                if v6 {
                    assert_eq!(show(answer.reply_of(0).unwrap())[0].0, VerdictKind::Deliver);
                } else {
                    assert!(answer.reply_of(0).is_none());
                }
            }
        }
    }
}

#[test]
fn disjoint_host_evidence_cannot_change_tenant_coverage_or_the_packet() {
    for edit in [None, Some("Ethernet1/5")] {
        let mut reference = None;
        for present in [false, true] {
            for reversed in [false, true] {
                let mut inputs = attachment_inputs("FWD");
                let Input::Nxos { config, .. } = &mut inputs[0] else {
                    unreachable!()
                };
                let original = String::from_utf8(config.clone()).unwrap();
                let disjoint = original.replace(
                    "route-target both auto evpn",
                    "route-target both 65000:50002 evpn",
                );
                assert_ne!(original, disjoint);
                *config = disjoint.into_bytes();
                // Keep the destination ARP and FIB rows identical. Removing the
                // actual endpoint would independently change the last hop.
                if !present {
                    let Input::Nxos { config, .. } = &mut inputs[1] else {
                        unreachable!()
                    };
                    let original = String::from_utf8(config.clone()).unwrap();
                    let without_evi = original.replace(
                        "  vni 10020 l2\n    rd auto\n    route-target both auto\n",
                        "",
                    );
                    assert_ne!(original, without_evi);
                    *config = without_evi.into_bytes();
                }
                if reversed {
                    inputs.reverse();
                }
                let row = red_row(&assemble(inputs.clone()), "203.0.113.12/32");
                assert_eq!(row.category, Category::NotComputed, "{row:?}");
                assert!(
                    row.reason
                        .contains("EVPN MAC-IP host route with no host entry"),
                    "{row:?}"
                );
                for estate in attachment_scenarios(inputs, edit) {
                    let b = estate.bgp_routing.as_ref().unwrap();
                    let result = b.result.as_deref().unwrap().as_ref().unwrap();
                    let overlay = rsim_routing::bgp::overlay_candidates(result, &b.input.processes);
                    assert!(
                        !overlay
                            .get(&("leaf1".into(), "RED".into()))
                            .into_iter()
                            .flatten()
                            .any(|o| o.prefix.to_string() == "203.0.113.12/32")
                    );
                    // The separate L2 EVI for VLAN 10 still imports the local sender.
                    let macs = rsim_routing::bgp::remote_macs(result, &b.input.processes);
                    assert!(
                        macs.get("leaf2")
                            .into_iter()
                            .flatten()
                            .any(|r| r.mac == mac_bytes(HOST1)
                                && r.tunnel_end == Ok(ip("192.0.2.1"))),
                        "{macs:?}"
                    );
                    let answer = path_in(
                        estate,
                        "198.51.100.11",
                        "203.0.113.12",
                        "leaf1",
                        "Ethernet1/5",
                    );
                    let paths = show(&answer);
                    assert_eq!(paths.len(), 1, "{paths:?}");
                    if edit.is_none() {
                        // With no edit the collected route remains authoritative.
                        assert_eq!(paths[0].0, VerdictKind::Deliver, "{paths:?}");
                        assert!(has(
                            &paths[0].1,
                            "leaf1/route 203.0.113.12/32 (bgp) in VRF RED via 192.0.2.2 on nve1"
                        ));
                        assert!(
                            paths[0]
                                .1
                                .last()
                                .unwrap()
                                .contains("deliver to leaf2/vlan20/00:00:5e:00:53:12"),
                            "{paths:?}"
                        );
                    } else {
                        assert_eq!(paths[0].0, VerdictKind::Unknown, "{paths:?}");
                        assert!(
                            paths[0]
                                .1
                                .last()
                                .unwrap()
                                .contains("EVPN MAC-IP host route with no host entry"),
                            "{paths:?}"
                        );
                    }
                    if let Some(first) = &reference {
                        rsim_test_support::delta::same_path_without_replies(first, &answer);
                    } else {
                        reference = Some(answer);
                    }
                }
            }
        }
    }
}

// Preserve the MAC observation on the member. Attachment follows the
// effective bundle and must not infer the forwarding state from STP alone.
#[test]
fn type_two_requires_a_working_local_attachment_and_excludes_the_peer_link() {
    use rsim_routing::bgp::RouteState;
    for (peer, observed) in [(false, true), (false, false), (true, true), (false, true)] {
        let mut inputs = attachment_inputs("FWD");
        let Input::Nxos {
            config, sections, ..
        } = &mut inputs[1]
        else {
            unreachable!()
        };
        let original = String::from_utf8(config.clone()).unwrap();
        let kind = if peer { "  vpc peer-link\n" } else { "" };
        let next=original.replace("interface Ethernet1/5\n  switchport\n  switchport access vlan 20\n  no shutdown", &format!("interface port-channel5\n  switchport\n  switchport access vlan 20\n  no shutdown\n{kind}interface Ethernet1/5\n  switchport\n  channel-group 5 mode active\n  no shutdown"));
        assert_ne!(original, next);
        *config = next.into_bytes();
        let (bytes, _) = sections.get_mut("interfaces").unwrap();
        let mut state: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        state["TABLE_interface"]["ROW_interface"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({"interface":"port-channel5","admin_state":"up","state":"up"}));
        *bytes = state.to_string().into_bytes();
        let stp = &mut sections.get_mut("spanning_tree").unwrap().0;
        *stp = String::from_utf8(stp.clone())
            .unwrap()
            .replace("Eth1/5", "Po5")
            .into_bytes();
        // Both forwarding on Po5 and its own line state prove operation
        // independently of the member command. Remove both for the
        // incomplete capture.
        if !observed {
            sections.remove("spanning_tree");
            state["TABLE_interface"]["ROW_interface"]
                .as_array_mut()
                .unwrap()
                .pop();
            sections.get_mut("interfaces").unwrap().0 = state.to_string().into_bytes();
        }
        sections.insert(
            "bundle_members".into(),
            (
                b"% Invalid command at '^' marker.\n".to_vec(),
                "leaf2/bundle_members".into(),
            ),
        );
        for estate in attachment_scenarios(inputs, None) {
            let b = estate.bgp_routing.as_ref().unwrap();
            let leaf = b
                .input
                .processes
                .iter()
                .find(|p| p.device == "leaf2" && p.vrf == "default")
                .unwrap();
            let host = leaf.mac_ips.iter().find(|m| m.mac == mac_bytes(HOST2));
            if peer {
                assert!(host.is_none(), "{host:?}");
                continue;
            }
            let key = host
                .expect("uncertain bundle retains possible binding")
                .nlri();
            let r = b.result.as_deref().unwrap().as_ref().unwrap();
            let local = r.routes.route("leaf2", "default", &key).unwrap();
            let remote = rsim_routing::bgp::remote_macs(r, &b.input.processes);
            let m = remote["leaf1"]
                .iter()
                .find(|m| m.mac == mac_bytes(HOST2))
                .unwrap();
            if observed {
                assert!(matches!(&*local, RouteState::Selected(_)), "{local:?}");
                assert_eq!(m.tunnel_end, Ok(ip("192.0.2.2")), "{m:?}");
            } else {
                assert!(matches!(&*local, RouteState::Unknown(_)), "{local:?}");
                assert!(m.tunnel_end.is_err(), "{m:?}");
            }
        }
    }
}

#[test]
fn loss_of_the_underlay_preserves_local_attachment_but_withdraws_remote_delivery() {
    for discard in [false, true] {
        let mut inputs = attachment_inputs("FWD");
        for (i, input) in inputs.iter_mut().enumerate() {
            let Input::Nxos {
                config, collected, ..
            } = input
            else {
                unreachable!()
            };
            // Pin both static next hops to the failed interface. A recursive
            // route alone can depend on the platform default-resolution rule.
            let hop = format!("172.16.0.{}", 1 - i);
            let original = String::from_utf8(config.clone()).unwrap();
            let direct = original.replace(
                &format!("/32 {hop}\n"),
                &format!("/32 Ethernet1/49 {hop}\n"),
            );
            assert_ne!(original, direct);
            let direct = if i == 0 && discard {
                // A covering discard gives a definite result after the /32
                // disappears. Otherwise the connected subnet requires ARP.
                collected.routes.push(route(
                    "leaf1",
                    10,
                    "RED",
                    "203.0.113.0/25",
                    "static",
                    None,
                    Some("Null0"),
                ));
                direct.replace(
                    "vrf context RED\n",
                    "vrf context RED\n  ip route 203.0.113.0/25 Null0\n",
                )
            } else {
                direct
            };
            *config = direct.into_bytes();
        }
        for estate in attachment_scenarios(inputs.clone(), None) {
            let a = run(&estate.builder.build().unwrap());
            assert_eq!(show(&a)[0].0, VerdictKind::Deliver);
            assert_eq!(show(a.reply_of(0).unwrap())[0].0, VerdictKind::Deliver);
        }
        for estate in attachment_scenarios(inputs, Some("Ethernet1/49")) {
            let b = estate.bgp_routing.as_ref().unwrap();
            let leaf = b
                .input
                .processes
                .iter()
                .find(|p| p.device == "leaf2" && p.vrf == "default")
                .unwrap();
            assert!(leaf.mac_ips.iter().any(|m| m.mac == mac_bytes(HOST2)));
            let r = b.result.as_deref().unwrap().as_ref().unwrap();
            let remote = rsim_routing::bgp::remote_macs(r, &b.input.processes);
            assert!(
                !remote
                    .get("leaf1")
                    .into_iter()
                    .flatten()
                    .any(|m| m.mac == mac_bytes(HOST2)),
                "{remote:?}"
            );
            let overlay = rsim_routing::bgp::overlay_candidates(r, &b.input.processes);
            assert!(
                !overlay
                    .get(&("leaf1".into(), "RED".into()))
                    .into_iter()
                    .flatten()
                    .any(|r| r.prefix.to_string() == "203.0.113.12/32")
            );
            let answer = run(&estate.builder.build().unwrap());
            let paths = show(&answer);
            assert_eq!(paths.len(), 1);
            if discard {
                assert_eq!(paths[0].0, VerdictKind::Drop, "{paths:?}");
                assert!(has(&paths[0].1, "203.0.113.0/25"), "{paths:?}");
            } else {
                assert_eq!(paths[0].0, VerdictKind::Unknown, "{paths:?}");
                assert!(
                    has(&paths[0].1, "not in the ARP table of leaf1"),
                    "{paths:?}"
                );
            }
            assert!(answer.reply_of(0).is_none());
        }
    }
}

#[test]
fn moving_the_access_port_to_another_vlan_invalidates_the_old_host_binding() {
    use rsim_ingest::estate::{assemble_base, assemble_scenario_on};
    let inputs = attachment_inputs("FWD");
    let Input::Nxos { config, .. } = &inputs[1] else {
        unreachable!()
    };
    let original = String::from_utf8(config.clone()).unwrap();
    let moved = original.replace("switchport access vlan 20", "switchport access vlan 10");
    assert_ne!(original, moved);
    let change = [Layer::Source(SourcePatch::ReplaceSection {
        device: "leaf2".into(),
        section: "config".into(),
        base_blob_hash: "original".into(),
        text: moved,
    })];
    let sections = BTreeMap::new();
    let hashes = BTreeMap::from([(("leaf2".into(), "config".into()), "original".into())]);
    let twin = assemble(inputs.clone()).builder.build().unwrap();
    let base = assemble_base(inputs.clone(), &sections, &twin).unwrap();
    for layers in [&change[..], &[][..]] {
        let restored = layers.is_empty();
        let fresh = assemble_scenario(inputs.clone(), &sections, &hashes, layers).unwrap();
        let held =
            assemble_scenario_on(&base, &twin, inputs.clone(), &sections, &hashes, layers).unwrap();
        rsim_test_support::delta::same(&fresh, &held, &twin);
        let answers = [fresh, held].map(|estate| {
            let b = estate.bgp_routing.as_ref().unwrap();
            let leaf = b
                .input
                .processes
                .iter()
                .find(|p| p.device == "leaf2" && p.vrf == "default")
                .unwrap();
            assert_eq!(
                leaf.mac_ips
                    .iter()
                    .any(|m| m.mac == mac_bytes(HOST2) && m.vni == 10020),
                restored
            );
            let r = b.result.as_deref().unwrap().as_ref().unwrap();
            let remote = rsim_routing::bgp::remote_macs(r, &b.input.processes);
            assert_eq!(
                remote
                    .get("leaf1")
                    .into_iter()
                    .flatten()
                    .any(|m| m.mac == mac_bytes(HOST2) && m.vni == 10020),
                restored
            );
            let overlay = rsim_routing::bgp::overlay_candidates(r, &b.input.processes);
            assert_eq!(
                overlay
                    .get(&("leaf1".into(), "RED".into()))
                    .into_iter()
                    .flatten()
                    .any(|r| r.prefix.to_string() == "203.0.113.12/32"
                        && r.tunnel_ends == [ip("192.0.2.2")]),
                restored
            );
            run(&estate.builder.build().unwrap())
        });
        rsim_test_support::delta::same_path(&answers[0], &answers[1]);
        for answer in answers {
            let paths = show(&answer);
            assert_eq!(paths.len(), 1);
            if restored {
                assert_eq!(paths[0].0, VerdictKind::Deliver);
                assert_eq!(show(answer.reply_of(0).unwrap())[0].0, VerdictKind::Deliver);
            } else {
                assert_ne!(paths[0].0, VerdictKind::Deliver, "{paths:?}");
                assert!(answer.reply_of(0).is_none());
            }
        }
    }
}

#[test]
fn failed_host_dependencies_expose_a_discard_instead_of_a_stale_host_route() {
    let mut inputs = attachment_inputs("FWD");
    let Input::Nxos {
        config, collected, ..
    } = &mut inputs[0]
    else {
        unreachable!()
    };
    collected.routes.push(route(
        "leaf1",
        10,
        "RED",
        "203.0.113.0/25",
        "static",
        None,
        Some("Null0"),
    ));
    *config = String::from_utf8(config.clone())
        .unwrap()
        .replace(
            "vrf context RED\n",
            "vrf context RED\n  ip route 203.0.113.0/25 Null0\n",
        )
        .into_bytes();
    for port in [Some("Ethernet1/5"), Some("Vlan20"), Some("loopback1"), None] {
        let answers = attachment_scenarios(inputs.clone(), port).map(|estate| {
            let b = estate.bgp_routing.as_ref().unwrap();
            let r = b.result.as_deref().unwrap().as_ref().unwrap();
            let remote = rsim_routing::bgp::remote_macs(r, &b.input.processes);
            let host = remote
                .get("leaf1")
                .into_iter()
                .flatten()
                .find(|m| m.mac == mac_bytes(HOST2));
            if port.is_some() {
                assert!(host.is_none(), "{port:?} {host:?}");
            } else {
                assert_eq!(host.unwrap().tunnel_end, Ok(ip("192.0.2.2")));
            }
            run(&estate.builder.build().unwrap())
        });
        rsim_test_support::delta::same_path(&answers[0], &answers[1]);
        for answer in answers {
            let paths = show(&answer);
            assert_eq!(paths.len(), 1);
            if port.is_some() {
                assert_eq!(paths[0].0, VerdictKind::Drop, "{port:?} {paths:?}");
                assert!(has(&paths[0].1, "203.0.113.0/25"), "{port:?} {paths:?}");
                assert!(answer.reply_of(0).is_none());
            } else {
                assert_eq!(paths[0].0, VerdictKind::Deliver);
                assert_eq!(show(answer.reply_of(0).unwrap())[0].0, VerdictKind::Deliver);
            }
        }
    }
}

#[test]
fn type_five_dual_stack_routes_need_the_underlay_and_recover_with_it() {
    use rsim_ingest::estate::{assemble_base, assemble_scenario_on};
    use rsim_test_support::delta;

    let mut inputs = dual_stack_leaves(true, "65000:60001");
    for (n, input) in (1u8..=2).zip(&mut inputs) {
        let Input::Nxos {
            name,
            config,
            collected,
            sections: state,
            ..
        } = input
        else {
            unreachable!()
        };
        // Give each leaf only its own IPv4 subnet, as for IPv6. Both
        // remote prefixes then depend solely on the Type 5 advertisement.
        let (own, remote) = if n == 1 {
            ("198.51.100", "203.0.113")
        } else {
            ("203.0.113", "198.51.100")
        };
        let prefix = format!("{remote}.0/24");
        let (far_host, vtep) = far(n);
        let hop = format!("172.16.0.{}", 2 - n);
        let text = String::from_utf8(config.clone())
            .unwrap()
            .replace(&format!("  ip address {remote}.1/24\n"), "")
            .replace("network 198.51.100.0/24", &format!("network {own}.0/24"))
            .replace(
                &format!("/32 {hop}\n"),
                &format!("/32 Ethernet1/49 {hop}\n"),
            );
        assert!(text.contains(&format!("ip route {vtep}/32 Ethernet1/49 {hop}")));
        *config = text.into_bytes();
        collected
            .routes
            .retain(|row| row.prefix.to_string() != prefix);
        collected.routes.push(route(
            name,
            8,
            "RED",
            &prefix,
            "bgp-65000",
            Some(vtep),
            None,
        ));
        let (rib, file) = sections(n, &Opts::default()).remove("rib").unwrap();
        let rib = String::from_utf8(rib)
            .unwrap()
            .replace(&format!("{far_host}/32"), &prefix);
        state.insert("rib".into(), (rib.into_bytes(), file));
    }

    let sessions = BTreeMap::new();
    let hashes = BTreeMap::new();
    let twin = assemble(inputs.clone()).builder.build().unwrap();
    let base = assemble_base(inputs.clone(), &sessions, &twin).unwrap();
    let loss = [Layer::parse("link-down leaf2:Ethernet1/49").unwrap()];
    for layers in [&[][..], &loss[..], &[][..]] {
        let up = layers.is_empty();
        let fresh = assemble_scenario(inputs.clone(), &sessions, &hashes, layers).unwrap();
        let held =
            assemble_scenario_on(&base, &twin, inputs.clone(), &sessions, &hashes, layers).unwrap();
        assert!(delta::same(&fresh, &held, &twin).is_some());
        let answers = [fresh, held].map(|estate| {
            let b = estate.bgp_routing.as_ref().unwrap();
            let result = b.result.as_deref().unwrap().as_ref().unwrap();
            let overlay = rsim_routing::bgp::overlay_candidates(result, &b.input.processes);
            for (device, prefixes, tunnel) in [
                ("leaf1", ["203.0.113.0/24", "2001:db8:20::/64"], "192.0.2.2"),
                (
                    "leaf2",
                    ["198.51.100.0/24", "2001:db8:10::/64"],
                    "192.0.2.1",
                ),
            ] {
                for prefix in prefixes {
                    let route = overlay
                        .get(&(device.into(), "RED".into()))
                        .into_iter()
                        .flatten()
                        .find(|r| r.prefix.to_string() == prefix);
                    assert_eq!(
                        route.is_some(),
                        up,
                        "{device} {prefix} {overlay:?} {:?}",
                        b.gaps
                    );
                    if let Some(r) = route {
                        assert_eq!(r.tunnel_ends, [ip(tunnel)]);
                        let row = estate.guard[device]
                            .iter()
                            .find(|g| g.vrf == "RED" && g.prefix.to_string() == prefix)
                            .unwrap();
                        assert_eq!(row.category, rsim_guard::Category::Match, "{row:?}");
                    }
                }
            }
            let t = estate.builder.build().unwrap();
            let h = Header::request(ip("2001:db8:10::11"), ip("2001:db8:20::11"), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(443);
            [
                run(&t),
                Executor::new(&t).run(&Query::path(&t, &h)).unwrap(),
            ]
        });
        for (af, (a, b)) in ["ipv4", "ipv6"]
            .into_iter()
            .zip(answers[0].iter().zip(&answers[1]))
        {
            delta::same_path(a, b);
            let paths = show(a);
            assert_eq!(paths.len(), 1, "{af} {paths:?}");
            if up {
                assert_eq!(paths[0].0, VerdictKind::Deliver, "{af} {paths:?}");
                assert!(
                    has(&paths[0].1, "VXLAN VNI 50001 from 192.0.2.1 to 192.0.2.2"),
                    "{paths:?}"
                );
                let reply = show(a.reply_of(0).unwrap());
                assert_eq!(reply.len(), 1, "{af} {reply:?}");
                assert_eq!(reply[0].0, VerdictKind::Deliver, "{af} {reply:?}");
                assert!(
                    has(&reply[0].1, "VXLAN VNI 50001 from 192.0.2.2 to 192.0.2.1"),
                    "{reply:?}"
                );
            } else {
                assert_eq!(paths[0].0, VerdictKind::Drop, "{af} {paths:?}");
                assert!(a.reply_of(0).is_none());
            }
        }
    }
}

fn check_binding(e: &Estate, gap: Option<(&str, &SourceSpan)>) {
    use rsim_routing::bgp::{overlay_candidates, remote_macs};
    let b = e.bgp_routing.as_ref().unwrap();
    let result = b.result.as_deref().unwrap().as_ref().unwrap();
    let remote = remote_macs(result, &b.input.processes);
    let rows: Vec<_> = remote["leaf1"]
        .iter()
        .filter(|m| m.mac == mac_bytes(HOST2))
        .collect();
    assert_eq!(rows.len(), 1);
    let host = "203.0.113.12/32";
    let candidates = overlay_candidates(result, &b.input.processes);
    let routes: Vec<_> = candidates
        .get(&("leaf1".into(), "RED".into()))
        .into_iter()
        .flatten()
        .filter(|o| o.prefix.to_string() == host)
        .collect();
    if let Some((cause, span)) = gap {
        assert!(
            rows[0]
                .tunnel_end
                .as_ref()
                .is_err_and(|e| e.contains(cause)),
            "{rows:?}"
        );
        assert!(rows[0].spans.contains(span), "{rows:?}");
        assert!(routes.is_empty(), "{routes:?}");
    } else {
        assert_eq!(rows[0].tunnel_end, Ok(ip("192.0.2.2")));
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].tunnel_ends, [ip("192.0.2.2")]);
    }
}

fn binding_path(e: Estate, known: bool) -> Answer {
    let a = run(&e.builder.build().unwrap());
    let branches = show(&a);
    assert!(!branches.is_empty());
    if known {
        assert_eq!(branches.len(), 1);
        assert_eq!(branches[0].0, VerdictKind::Deliver, "{branches:?}");
        assert!(has(
            &branches[0].1,
            "VXLAN VNI 50001 from 192.0.2.1 to 192.0.2.2"
        ));
        assert!(
            has(&branches[0].1, "deliver to leaf2/vlan20/00:00:5e:00:53:12"),
            "{branches:?}"
        );
        assert_eq!(show(a.reply_of(0).unwrap())[0].0, VerdictKind::Deliver);
    } else {
        for (i, (verdict, steps)) in branches.iter().enumerate() {
            assert_eq!(*verdict, VerdictKind::Unknown, "{steps:?}");
            assert!(a.reply_of(i).is_none());
        }
    }
    a
}

fn unread_binding(table: &'static str, interface: Option<&str>) {
    let span = row_span("leaf2", table, "b9", 7);
    let e = evpn_estate_with(|c| {
        c.unread_rows.push(rsim_ingest::collected::UnreadRow {
            table,
            interface: interface.map(Into::into),
            span: span.clone(),
        })
    });
    let affected = interface != Some("Vlan10");
    check_binding(&e, affected.then_some((table, &span)));
    let guard = red_row(&e, "203.0.113.12/32");
    assert_eq!(guard.category == Category::Match, !affected, "{guard:?}");
    binding_path(e, !affected);
    if affected {
        let restored = evpn_estate_with(|_| {});
        check_binding(&restored, None);
        assert_eq!(
            red_row(&restored, "203.0.113.12/32").category,
            Category::Match
        );
        binding_path(restored, true);
    }
}

#[test]
fn type_two_with_a_missing_neighbour_ip_is_uncertain_only_on_that_svi() {
    crate::cases::check!(
        type_two_with_a_missing_neighbour_ip_is_uncertain_only_on_that_svi_case,
        type_two_with_a_missing_vlan_has_no_usable_mac_table,
    );
}

fn type_two_with_a_missing_neighbour_ip_is_uncertain_only_on_that_svi_case() {
    unread_binding("neighbours", Some("Vlan10"));
    unread_binding("neighbours", Some("Vlan20"));
}

fn type_two_with_a_missing_vlan_has_no_usable_mac_table() {
    unread_binding("mac_table", None);
}

fn transit_attachment_inputs() -> Vec<Input> {
    let mut inputs = attachment_inputs("FWD");
    let Input::Nxos {
        config, sections, ..
    } = &mut inputs[1]
    else {
        unreachable!()
    };
    let trunk = "  switchport mode trunk\n  switchport trunk allowed vlan 20\n";
    *config = String::from_utf8(config.clone())
        .unwrap()
        .replace("  switchport access vlan 20\n", trunk)
        .into_bytes();
    config.extend_from_slice(
        format!("interface Ethernet1/6\n  switchport\n{trunk}  no shutdown\n").as_bytes(),
    );
    let mut edge = BTreeMap::new();
    for (name, target) in [("leaf2", sections), ("edge", &mut edge)] {
        let peer = if name == "edge" { "leaf2" } else { "edge" };
        for (table, key, rows) in [
            (
                "interfaces",
                "TABLE_interface",
                if name == "edge" {
                    vec!["Ethernet1/5", "Ethernet1/6", "Ethernet1/7"]
                } else {
                    vec!["Ethernet1/6"]
                }
                .into_iter()
                .map(|p| serde_json::json!({"interface":p,"admin_state":"up","state":"up"}))
                .collect::<Vec<_>>(),
            ),
            (
                "lldp",
                "TABLE_nbor_detail",
                vec![
                    serde_json::json!({"l_port_id":"Eth1/5","sys_name":peer,"port_id":"Ethernet1/5"}),
                ],
            ),
        ] {
            let row = key.replace("TABLE", "ROW");
            let (bytes, _) = target.entry(table.into()).or_insert_with(|| {
                (
                    serde_json::json!({key:{&row:[]}}).to_string().into_bytes(),
                    format!("{name}/{table}"),
                )
            });
            let mut state: serde_json::Value = serde_json::from_slice(bytes).unwrap();
            state[key][&row].as_array_mut().unwrap().extend(rows);
            *bytes = state.to_string().into_bytes();
        }
        target.insert("spanning_tree".into(),(b"VLAN0020\n  Spanning tree enabled protocol rstp\n\nInterface        Role Sts Cost      Prio.Nbr Type\n---------------- ---- --- --------- -------- --------------------------------\nEth1/5           Desg FWD 2         128.177  P2p\nEth1/6           Desg FWD 2         128.178  P2p\n".to_vec(),format!("{name}/spanning_tree")));
    }
    inputs.push(Input::Nxos {
        name:"edge".into(),file:"edge/config".into(),sections:edge,
        config:format!("hostname edge\nvlan 20\ninterface Ethernet1/5\n  switchport\n{trunk}  no shutdown\ninterface Ethernet1/6\n  switchport\n{trunk}  no shutdown\ninterface Ethernet1/7\n  switchport\n  switchport access vlan 20\n  no shutdown\n").into_bytes(),
        collected:Collected{macs:vec![mac_row("edge",20,HOST2,"Eth1/7",0),mac_row("edge",20,"00:00:5e:00:53:00","Eth1/5",1)],..Default::default()}
    });
    inputs
}

#[test]
fn transit_attachment_is_uncertain_until_the_parallel_trunk_is_removed() {
    use rsim_ingest::estate::{assemble_base, assemble_scenario_on};
    use rsim_test_support::delta::{same, same_path};
    let inputs = transit_attachment_inputs();
    let sessions = BTreeMap::new();
    let hashes = BTreeMap::new();
    let twin = assemble(inputs.clone()).builder.build().unwrap();
    let base = assemble_base(inputs.clone(), &sessions, &twin).unwrap();
    let add = [Layer::parse("link-add leaf2:Ethernet1/6 edge:Ethernet1/6").unwrap()];
    let original = run(&twin);
    let steps = show(&original);
    assert_eq!(steps.len(), 1, "{steps:?}");
    assert_eq!(steps[0].0, VerdictKind::Deliver, "{steps:?}");
    assert!(has(&steps[0].1, "deliver to edge/vlan20/00:00:5e:00:53:12"));
    assert_eq!(
        show(original.reply_of(0).unwrap())[0].0,
        VerdictKind::Deliver
    );
    for layers in [&add[..], &[][..]] {
        let full = assemble_scenario(inputs.clone(), &sessions, &hashes, layers).unwrap();
        let held =
            assemble_scenario_on(&base, &twin, inputs.clone(), &sessions, &hashes, layers).unwrap();
        same(&full, &held, &twin);
        let answers = [full, held].map(|e| {
            let changed = !layers.is_empty();
            check_binding(&e, changed.then_some(("flushed", &add[0].span(1))));
            // The scenario guard compares the unedited base with the snapshot.
            assert_eq!(red_row(&e, "203.0.113.12/32").category, Category::Match);
            let t = e.builder.build().unwrap();
            assert!(
                t.attachments()
                    .iter()
                    .any(|a| a.address == ip("203.0.113.12")
                        && a.host == "edge/vlan20/00:00:5e:00:53:12")
            );
            let answer = run(&t);
            if changed {
                assert!(
                    show(&answer)
                        .iter()
                        .all(|(k, _)| *k == VerdictKind::Unknown),
                    "{:?}",
                    show(&answer)
                );
                let paths = show(&answer);
                assert_eq!(paths.len(), 1, "{paths:?}");
                assert!(paths[0].1.last().unwrap().contains("flushed"), "{paths:?}");
                assert!(answer.replies.is_empty());
            } else {
                same_path(&original, &answer);
            }
            answer
        });
        same_path(&answers[0], &answers[1]);
    }
}

#[test]
fn the_static_mac_survives_a_topology_change_but_still_requires_a_forwarding_port() {
    use rsim_test_support::delta;
    for (fixed, complete) in [(true, true), (false, true), (true, false)] {
        let mut inputs = transit_attachment_inputs();
        for input in &mut inputs[1..] {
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
            if fixed && name == "leaf2" {
                let host = collected.macs.iter_mut().find(|m| m.mac == HOST2).unwrap();
                host.kind = Some("STATIC".into());
            }
            if !complete {
                continue;
            }
            // Leaf2 is the root. Edge sees the same cost on both links
            // and prefers the lower sender port ID. Only the unused
            // alternate fails. The fixed destination on Eth1/5 survives.
            let (id, peer, root, first, second) = if name == "leaf2" {
                (1, "edge", "This bridge is the root", "Desg FWD", "Desg FWD")
            } else {
                (
                    2,
                    "leaf2",
                    "Cost        2\n             Port        177 (Ethernet1/5)",
                    "Root FWD",
                    "Altn BLK",
                )
            };
            config.extend_from_slice(b"spanning-tree mode rapid-pvst\n");
            let bytes = &mut sections.get_mut("lldp").unwrap().0;
            let mut rows: serde_json::Value = serde_json::from_slice(bytes).unwrap();
            rows["TABLE_nbor_detail"]["ROW_nbor_detail"].as_array_mut().unwrap().push(
                serde_json::json!({"l_port_id":"Eth1/6","sys_name":peer,"port_id":"Ethernet1/6"})
            );
            *bytes = rows.to_string().into_bytes();
            sections.get_mut("spanning_tree").unwrap().0 = format!(
                "VLAN0020
  Spanning tree enabled protocol rstp
  Root ID    Priority    32788
             Address     0000.5e00.5310
             {root}
  Bridge ID  Priority    32788  (priority 32768 sys-id-ext 20)
             Address     0000.5e00.53{id}0
Interface           Role Sts Cost      Prio.Nbr Type
------------------- ---- --- --------- -------- --------------------------------
Eth1/5              {first} 2         128.177    P2p
Eth1/6              {second} 2         128.178    P2p
"
            )
            .into_bytes();
        }
        let edit = if complete {
            "link-down edge:Ethernet1/6"
        } else {
            "link-add leaf2:Ethernet1/6 edge:Ethernet1/6"
        };
        let loss = [Layer::parse(edit).unwrap()];
        for layers in [&[][..], &loss[..], &[][..]] {
            let e = delta::assemble_scenario(
                inputs.clone(),
                &BTreeMap::new(),
                &BTreeMap::new(),
                layers,
            )
            .unwrap();
            let changed = !layers.is_empty();
            if changed && complete {
                assert!(e.spanning_tree.calculated > 0, "{:?}", e.spanning_tree);
                assert_eq!(e.spanning_tree.unresolved, 0, "{:?}", e.spanning_tree);
            }
            let gap = changed && (!fixed || !complete);
            let cause = if fixed {
                "port state not known"
            } else {
                "flushed"
            };
            check_binding(&e, gap.then_some((cause, &loss[0].span(1))));
            let t = e.builder.build().unwrap();
            let answer = run(&t);
            let paths = show(&answer);
            assert!(!paths.is_empty());
            if gap {
                assert!(
                    paths.iter().all(|(k, _)| *k == VerdictKind::Unknown),
                    "{paths:?}"
                );
                assert!(answer.replies.is_empty());
            } else {
                assert_eq!(paths.len(), 1, "{paths:?}");
                assert_eq!(paths[0].0, VerdictKind::Deliver, "{paths:?}");
                assert!(
                    has(&paths[0].1, "deliver to edge/vlan20/00:00:5e:00:53:12"),
                    "{paths:?}"
                );
                assert_eq!(show(answer.reply_of(0).unwrap())[0].0, VerdictKind::Deliver);
            }
        }
    }
}

mod withdrawal;
