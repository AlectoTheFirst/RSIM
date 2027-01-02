//! A vPC pair of NX-OS leaves with one shared VXLAN tunnel end, and a third
//! leaf, on synthetic configs and sections.

use std::collections::BTreeMap;
use std::net::IpAddr;

use rsim_core::{
    Attr, Branch, Context, FieldValue, FlowState, FunctionId, Header, Outcome, PROTO_TCP,
    PROTO_UDP, PacketSet, VerdictKind, VrfId,
};
use rsim_engine::{Answer, Executor, Query, Twin, check_partition};
use rsim_ingest::collected::{Collected, LinkRow, MacRow, NeighbourRow, RouteRow, row_span};
use rsim_ingest::estate::{Estate, Input, assemble};

/// The host on the orphan port Ethernet1/5 of vpca.
const ORPHAN: &str = "00:00:5e:00:53:20";
/// The host on Ethernet1/5 of leaf3.
const FAR: &str = "00:00:5e:00:53:30";

/// The layer 3 VNI 50001 of VRF RED on the pair, with or without
/// `peer-gateway` on the vPC domain.
#[derive(Clone, Copy)]
struct L3 {
    peer_gateway: bool,
}

fn pair(name: &str, primary: &str, svi: &str, uplink: &str, vpc: bool, l3: Option<L3>) -> String {
    let peer_gateway = if l3.is_some_and(|x| x.peer_gateway) {
        "  peer-gateway\n"
    } else {
        ""
    };
    let domain = if vpc {
        format!("vpc domain 10\n  peer-keepalive destination 192.0.2.250\n{peer_gateway}")
    } else {
        String::new()
    };
    let peer_link = if vpc { "  vpc peer-link\n" } else { "" };
    let (vlans, nve_line, l3_vni, l3_lines) = match l3 {
        None => ("1,10", "  advertise virtual-rmac\n", "", ""),
        Some(_) => (
            "1,10,3001",
            "",
            "  member vni 50001 associate-vrf\n",
            "vlan 3001
  vn-segment 50001
vrf context RED
  vni 50001
interface Vlan3001
  no shutdown
  vrf member RED
  ip forward
",
        ),
    };
    format!(
        "hostname {name}
feature nv overlay
nv overlay evpn
vlan {vlans}
vlan 10
  vn-segment 10010
{l3_lines}{domain}interface nve1
  no shutdown
  host-reachability protocol bgp
  source-interface loopback1
{nve_line}  member vni 10010
    ingress-replication protocol bgp
{l3_vni}interface loopback1
  ip address {primary}/32
  ip address 192.0.2.10/32 secondary
interface Vlan10
  no shutdown
  ip address {svi}/24
interface port-channel1
  switchport
  switchport mode trunk
  switchport trunk allowed vlan 10
{peer_link}  no shutdown
interface Ethernet1/53
  switchport
  switchport mode trunk
  switchport trunk allowed vlan 10
  channel-group 1 mode active
  no shutdown
interface Ethernet1/49
  no switchport
  ip address {uplink}/31
  no shutdown
interface Ethernet1/5
  switchport
  switchport access vlan 10
  no shutdown
"
    )
}

const LEAF3: &str = "hostname leaf3
feature nv overlay
nv overlay evpn
vlan 1,10
vlan 10
  vn-segment 10010
interface nve1
  no shutdown
  host-reachability protocol bgp
  source-interface loopback1
  member vni 10010
    ingress-replication protocol bgp
interface loopback1
  ip address 192.0.2.3/32
interface Vlan10
  no shutdown
  ip address 198.51.100.4/24
interface Ethernet1/49
  no switchport
  ip address 172.16.1.1/31
  no shutdown
interface Ethernet1/50
  no switchport
  ip address 172.16.2.1/31
  no shutdown
interface Ethernet1/5
  switchport
  switchport access vlan 10
  no shutdown
";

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

/// The collected state of vpca (`a` true) or vpcb.
fn pair_collected(a: bool, l3: bool) -> Collected {
    let mut c = pair_collected_l2(a);
    if !l3 {
        return c;
    }
    let (d, rmac) = if a {
        ("vpca", RMAC_A)
    } else {
        ("vpcb", RMAC_B)
    };
    c.links.push(link(d, "Vlan3001", rmac, 2));
    c
}

/// The router MAC of vpca, the MAC of its SVI Vlan3001.
const RMAC_A: &str = "00:00:5e:00:53:7a";
/// The router MAC of vpcb.
const RMAC_B: &str = "00:00:5e:00:53:7b";

fn pair_collected_l2(a: bool) -> Collected {
    let (d, primary, net, svi_mac, up_mac, far_up) = if a {
        (
            "vpca",
            "192.0.2.11",
            "1",
            "00:00:5e:00:53:1a",
            "00:00:5e:00:53:4a",
            "00:00:5e:00:53:4c",
        )
    } else {
        (
            "vpcb",
            "192.0.2.12",
            "2",
            "00:00:5e:00:53:1b",
            "00:00:5e:00:53:4b",
            "00:00:5e:00:53:4d",
        )
    };
    Collected {
        routes: vec![
            route(d, 0, &format!("{primary}/32"), "local", None, "loopback1"),
            route(d, 1, "192.0.2.10/32", "local", None, "loopback1"),
            route(
                d,
                2,
                "192.0.2.3/32",
                "ospf-1",
                Some(&format!("172.16.{net}.1")),
                "Ethernet1/49",
            ),
            route(
                d,
                3,
                &format!("172.16.{net}.0/31"),
                "direct",
                None,
                "Ethernet1/49",
            ),
            route(d, 4, "198.51.100.0/24", "direct", None, "Vlan10"),
        ],
        links: vec![
            link(d, "Vlan10", svi_mac, 0),
            link(d, "Ethernet1/49", up_mac, 1),
        ],
        neighbours: vec![
            arp(d, "Ethernet1/49", &format!("172.16.{net}.1"), far_up, 0),
            arp(d, "Vlan10", "198.51.100.20", ORPHAN, 1),
        ],
        macs: vec![
            mac_row(d, ORPHAN, if a { "Eth1/5" } else { "Po1" }, 0),
            mac_row(d, FAR, "nve1(192.0.2.3)", 1),
        ],
        ..Collected::default()
    }
}

fn leaf3_collected() -> Collected {
    let d = "leaf3";
    Collected {
        routes: vec![
            route(d, 0, "192.0.2.3/32", "local", None, "loopback1"),
            route(
                d,
                1,
                "192.0.2.10/32",
                "ospf-1",
                Some("172.16.1.0"),
                "Ethernet1/49",
            ),
            route(
                d,
                2,
                "192.0.2.10/32",
                "ospf-1",
                Some("172.16.2.0"),
                "Ethernet1/50",
            ),
            route(d, 3, "172.16.1.0/31", "direct", None, "Ethernet1/49"),
            route(d, 4, "172.16.2.0/31", "direct", None, "Ethernet1/50"),
            route(d, 5, "198.51.100.0/24", "direct", None, "Vlan10"),
        ],
        links: vec![
            link(d, "Vlan10", "00:00:5e:00:53:1c", 0),
            link(d, "Ethernet1/49", "00:00:5e:00:53:4c", 1),
            link(d, "Ethernet1/50", "00:00:5e:00:53:4d", 2),
        ],
        neighbours: vec![
            arp(d, "Ethernet1/49", "172.16.1.0", "00:00:5e:00:53:4a", 0),
            arp(d, "Ethernet1/50", "172.16.2.0", "00:00:5e:00:53:4b", 1),
            arp(d, "Vlan10", "198.51.100.30", FAR, 2),
        ],
        macs: vec![
            mac_row(d, FAR, "Eth1/5", 0),
            mac_row(d, ORPHAN, "nve1(192.0.2.10)", 1),
        ],
        ..Collected::default()
    }
}

fn sections(
    host: &str,
    lldp: &[(&str, &str, &str)],
    up: &[&str],
    peers: &[&str],
    vpc: bool,
    vnis: &[u32],
) -> BTreeMap<String, (Vec<u8>, String)> {
    let rows: Vec<String> = lldp
        .iter()
        .map(|(l, n, p)| format!(r#"{{"l_port_id":"{l}","sys_name":"{n}","port_id":"{p}"}}"#))
        .collect();
    let ifs: Vec<String> = up
        .iter()
        .map(|i| format!(r#"{{"interface":"{i}","admin_state":"up","state":"up","svi_admin_state":"up","svi_line_proto":"up"}}"#))
        .collect();
    let vni_rows: Vec<String> = vnis
        .iter()
        .map(|v| format!(r#"{{"if-name":"nve1","vni":"{v}","vni-state":"Up"}}"#))
        .collect();
    let peer_rows: Vec<String> = peers
        .iter()
        .map(|p| format!(r#"{{"if-name":"nve1","peer-ip":"{p}","peer-state":"Up"}}"#))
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
        (
            "nve_peers".to_string(),
            format!(
                r#"{{"TABLE_nve_peers":{{"ROW_nve_peers":[{}]}}}}"#,
                peer_rows.join(",")
            ),
        ),
        (
            "nve_vnis".to_string(),
            format!(
                r#"{{"TABLE_nve_vni":{{"ROW_nve_vni":[{}]}}}}"#,
                vni_rows.join(",")
            ),
        ),
    ]);
    if vpc {
        m.insert(
            "vpc".into(),
            r#"{"vpc-domain-id":"10","vpc-peer-status":"peer-ok","TABLE_peerlink":{"ROW_peerlink":[{"peerlink-ifindex":"Po1"}]}}"#.into(),
        );
    }
    m.into_iter()
        .map(|(k, v)| (k.clone(), (v.into_bytes(), format!("{host}/{k}"))))
        .collect()
}

const PAIR_UP: &[&str] = &[
    "Vlan10",
    "port-channel1",
    "Ethernet1/53",
    "Ethernet1/49",
    "Ethernet1/5",
    "loopback1",
    "nve1",
];

fn estate(vpc: bool) -> Estate {
    estate_l3(vpc, None)
}

fn estate_l3(vpc: bool, l3: Option<L3>) -> Estate {
    let vnis: &[u32] = if l3.is_some() {
        &[10010, 50001]
    } else {
        &[10010]
    };
    let mut up = PAIR_UP.to_vec();
    if l3.is_some() {
        up.push("Vlan3001");
    }
    let mut inputs = Vec::new();
    for (a, name, primary, svi, uplink, far_port) in [
        (
            true,
            "vpca",
            "192.0.2.11",
            "198.51.100.2",
            "172.16.1.0",
            "Ethernet1/49",
        ),
        (
            false,
            "vpcb",
            "192.0.2.12",
            "198.51.100.3",
            "172.16.2.0",
            "Ethernet1/50",
        ),
    ] {
        let other = if a { "vpcb" } else { "vpca" };
        inputs.push(Input::Nxos {
            name: name.into(),
            config: pair(name, primary, svi, uplink, vpc, l3).into_bytes(),
            file: format!("{name}/config"),
            collected: pair_collected(a, l3.is_some()),
            sections: sections(
                name,
                &[
                    ("Eth1/53", other, "Ethernet1/53"),
                    ("Eth1/49", "leaf3", far_port),
                ],
                &up,
                &["192.0.2.3"],
                vpc,
                vnis,
            ),
        });
    }
    inputs.push(Input::Nxos {
        name: "leaf3".into(),
        config: LEAF3.as_bytes().to_vec(),
        file: "leaf3/config".into(),
        collected: leaf3_collected(),
        sections: sections(
            "leaf3",
            &[
                ("Eth1/49", "vpca", "Ethernet1/49"),
                ("Eth1/50", "vpcb", "Ethernet1/49"),
            ],
            &[
                "Vlan10",
                "Ethernet1/49",
                "Ethernet1/50",
                "Ethernet1/5",
                "loopback1",
                "nve1",
            ],
            &["192.0.2.10"],
            false,
            &[10010],
        ),
    });
    assemble(inputs)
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
fn the_pair_lines_are_handled_and_read() {
    let e = estate(true);
    for leaf in ["vpca", "vpcb", "leaf3"] {
        let unhandled: Vec<&String> = e.coverage[leaf].unhandled.keys().collect();
        assert!(unhandled.is_empty(), "{leaf}: {unhandled:?}");
        assert!(e.unread[leaf].is_empty(), "{leaf}: {:?}", e.unread[leaf]);
    }
    use rsim_ingest::{State, nxos, route_tables::RouteTables};
    for (name, addr, svi, uplink) in [
        ("vpca", "192.0.2.11", "198.51.100.2", "172.16.1.0"),
        ("vpcb", "192.0.2.12", "198.51.100.3", "172.16.2.0"),
    ] {
        let config = pair(name, addr, svi, uplink, true, None);
        let doc = nxos::read_text(config.as_bytes());
        let table = nxos::table(&RouteTables::uniform(true, nxos::dynamic_vrfs(&doc)));
        let cfg = nxos::read(&doc, &table);
        for path in [
            ["interface loopback1", "ip address 192.0.2.10/32 secondary"],
            ["interface port-channel1", "vpc peer-link"],
        ] {
            let line = doc.root.at(&path).unwrap().first_line;
            assert_eq!(table.state(&path), State::Handled, "{name}: {path:?}");
            assert!(cfg.read.contains(&line), "{name}: {path:?}");
        }
    }
}

#[test]
fn the_shared_tunnel_end_is_reached_through_either_switch_of_the_pair() {
    let t = estate(true).builder.build().expect("the twin builds");
    let a = run(&t, "198.51.100.30", "198.51.100.20");
    let branches = show(&a);
    assert_eq!(branches.len(), 2, "{branches:#?}");
    for (verdict, steps) in &branches {
        assert_eq!(*verdict, VerdictKind::Deliver, "{steps:#?}");
        assert!(
            has(
                steps,
                "leaf3/vxlan/encap/192.0.2.10 VXLAN VNI 10010 from 192.0.2.3 to 192.0.2.10"
            ),
            "{steps:#?}"
        );
        assert!(has(
            steps,
            "deliver to vpca/vlan10/00:00:5e:00:53:20 on port Ethernet1/5"
        ));
    }
    assert!(
        has(&branches[0].1, "vpca/vxlan-decap VXLAN VNI 10010"),
        "{branches:#?}"
    );
    // Through vpcb, the frame crosses the peer link to the orphan port.
    assert!(
        has(&branches[1].1, "vpcb/vxlan-decap VXLAN VNI 10010"),
        "{branches:#?}"
    );
    assert!(
        has(&branches[1].1, "on port port-channel1"),
        "{branches:#?}"
    );
    assert_eq!(a.replies.len(), 2);
    for i in 0..2 {
        let reply = a.reply_of(i).expect("the reply ran");
        let rb = show(reply);
        assert_eq!(rb.len(), 1, "{i}: {rb:?}");
        let branch = reply.branches().next().unwrap();
        assert_eq!(
            reply.runs[branch.run].return_target(branch.end),
            rsim_engine::ReturnTarget::Sender
        );
        assert!(
            has(&rb[0].1, "leaf3/vxlan-decap VXLAN VNI 10010")
                && has(&rb[0].1, "leaf3/vlan10/00:00:5e:00:53:30"),
            "{i}: {rb:?}"
        );
        assert_eq!(rb[0].0, VerdictKind::Deliver, "{rb:#?}");
        assert!(
            has(
                &rb[0].1,
                "vpca/vxlan/encap/192.0.2.3 VXLAN VNI 10010 from 192.0.2.10 to 192.0.2.3"
            ),
            "{rb:#?}"
        );
    }
}

#[test]
fn a_secondary_source_address_with_no_vpc_domain_is_unknown() {
    let e = estate(false);
    let t = e.builder.build().expect("the twin builds");
    let a = run(&t, "198.51.100.20", "198.51.100.30");
    let branches = show(&a);
    assert_eq!(branches.len(), 1, "{branches:?}");
    assert!(
        branches[0]
            .1
            .last()
            .unwrap()
            .contains("with a secondary address, no lowered vPC domain"),
        "{branches:?}"
    );
    assert_eq!(branches[0].0, VerdictKind::Unknown, "{branches:#?}");
    assert!(
        has(
            &branches[0].1,
            "with a secondary address, no lowered vPC domain"
        ),
        "{branches:#?}"
    );
}

/// The branches of the layer 3 decapsulation of vpca on a VXLAN packet of
/// VNI 50001 to the shared tunnel end, one for each inner destination MAC of
/// `macs`.
fn decap_l3(t: &Twin, macs: &[&str]) -> Vec<Branch> {
    let arena = t.arena(None);
    let outer = rsim_functions::OuterFields {
        udp_port: 4789,
        src_port: FieldValue::Known(49152),
        dscp: FieldValue::Known(0),
        ecn: FieldValue::Known(0),
    }
    .header(ip("192.0.2.3"), ip("192.0.2.10"), 50001);
    let input = macs
        .iter()
        .map(|m| {
            let mut h =
                Header::request(ip("203.0.113.30"), ip("203.0.113.20"), PROTO_UDP).untagged();
            h.dst_mac = FieldValue::Known(m.parse().unwrap());
            PacketSet::single(&arena, &h).encapsulate(&outer).done
        })
        .reduce(|a, b| a.union(&b))
        .expect("a MAC");
    let ctx = Context {
        vrf: Attr::Known(VrfId::new("default")),
        ..Context::default()
    };
    let f = t
        .function(&FunctionId::new("vpca/vxlan-decap-l3"))
        .expect("the layer 3 decapsulation is in the twin");
    let out = f.apply(&input, &ctx, &FlowState::default());
    check_partition(&input, &out).unwrap();
    out
}

#[test]
fn a_vpc_tunnel_end_with_peer_gateway_takes_the_router_macs_of_both_switches() {
    let t = estate_l3(true, Some(L3 { peer_gateway: true }))
        .builder
        .build()
        .expect("the twin builds");
    for mac in [RMAC_A, RMAC_B] {
        let b = decap_l3(&t, &[mac]);
        assert_eq!(b.len(), 1, "{mac}: {b:#?}");
        assert_eq!(
            b[0].outcome,
            Outcome::Forward(FunctionId::new("vpca/in/Vlan3001")),
            "{mac}"
        );
    }
    let b = decap_l3(&t, &["00:00:5e:00:53:99"]);
    assert_eq!(b.len(), 1, "{b:#?}");
    assert_eq!(b[0].outcome, Outcome::Drop);
    assert_eq!(
        b[0].reason.detail,
        "inner destination MAC not a router MAC of [00:00:5e:00:53:7a, 00:00:5e:00:53:7b]"
    );
    let b = decap_l3(&t, &[RMAC_A, RMAC_B, "00:00:5e:00:53:99"]);
    assert_eq!(b.len(), 2, "{b:#?}");
    for (mac, action) in [
        (
            RMAC_A,
            Outcome::Forward(FunctionId::new("vpca/in/Vlan3001")),
        ),
        (
            RMAC_B,
            Outcome::Forward(FunctionId::new("vpca/in/Vlan3001")),
        ),
        ("00:00:5e:00:53:99", Outcome::Drop),
    ] {
        let only = decap_l3(&t, &[mac]);
        let actual = b.iter().find(|br| br.outcome == action).unwrap();
        assert!(
            only[0]
                .packets
                .copy_to(actual.packets.arena())
                .is_subset(&actual.packets),
            "{mac}: {b:?}"
        );
    }
}

#[test]
fn a_vpc_tunnel_end_with_no_peer_gateway_has_router_macs_that_are_not_known() {
    let t = estate_l3(
        true,
        Some(L3 {
            peer_gateway: false,
        }),
    )
    .builder
    .build()
    .expect("the twin builds");
    let b = decap_l3(&t, &[RMAC_A]);
    assert_eq!(b.len(), 1, "{b:#?}");
    assert_eq!(b[0].outcome, Outcome::Unknown);
    assert_eq!(
        b[0].reason.detail,
        "VNI 50001: router MAC of a vPC tunnel end with no peer-gateway not known"
    );
}
