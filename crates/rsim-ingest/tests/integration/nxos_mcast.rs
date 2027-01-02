//! Two NX-OS leaves and a spine with a multicast underlay for the flood of
//! a layer 2 VNI, on synthetic configs and sections.

use std::collections::BTreeMap;
use std::net::IpAddr;

use rsim_core::{Header, PROTO_TCP, PROTO_UDP, ReasonCode, SourceSpan, VerdictKind};
use rsim_engine::{Answer, Executor, Query, Twin};
use rsim_ingest::collected::{
    Collected, LinkRow, MacRow, NeighbourRow, RouteRow, UnreadRow, row_span,
};
use rsim_ingest::estate::{Estate, Input, assemble};

const HOST1: &str = "00:00:5e:00:53:11";
const HOST2: &str = "00:00:5e:00:53:12";
const GROUP: &str = "233.252.0.20";

/// The options of the fixture.
#[derive(Clone, Default)]
struct Opts {
    omit_spine_routes: bool,
    malformed_spine_routes: bool,
    spine_route: Option<String>,
    /// The incoming interface of the (S,G) route of the spine.
    spine_iif: Option<&'static str>,
    /// True if the spine has only the (*,G) route.
    spine_star_only: bool,
    /// True if both routes of the spine also name the outgoing interface
    /// Ethernet1/3, which has no config.
    spine_unlowered_oif: bool,
    /// True if leaf2 has the routed port Ethernet1/6 in the VRF TENANT and
    /// 2 routes of a group of that VRF with nve1 as an outgoing interface.
    tenant: bool,
    /// The lines added to the uplink Ethernet1/49 of leaf1.
    leaf1_uplink: &'static str,
    /// The `mcast-group` value of leaf1 in place of the group.
    leaf1_group: Option<&'static str>,
    /// The lines added to Ethernet1/2 of the spine.
    spine_e2: &'static str,
    /// True if leaf1 has a second routed link from Ethernet1/50 to
    /// Ethernet1/4 of the spine.
    second_uplink: bool,
    /// The device and the interface of each unread links row.
    unread: &'static [(&'static str, &'static str)],
}

const LEAF1_E50: &str = "interface Ethernet1/50
  no switchport
  ip address 172.16.3.1/31
  no shutdown
";

const SPINE_E4: &str = "interface Ethernet1/4
  no switchport
  ip address 172.16.3.0/31
  no shutdown
";

const TENANT_GROUP: &str = "233.252.0.30";

const TENANT: &str = "vrf context TENANT
interface Ethernet1/6
  no switchport
  vrf member TENANT
  ip address 203.0.113.1/24
  no shutdown
";

fn leaf_config(n: u8) -> String {
    format!(
        "hostname leaf{n}
feature nv overlay
feature pim
nv overlay evpn
ip pim rp-address 192.0.2.254 group-list 233.252.0.0/24
vlan 1,10
vlan 10
  vn-segment 10010
interface nve1
  no shutdown
  host-reachability protocol bgp
  source-interface loopback1
  member vni 10010
    mcast-group {GROUP}
interface loopback1
  ip address 192.0.2.{n}/32
  ip pim sparse-mode
interface Ethernet1/49
  no switchport
  ip address 172.16.{n}.1/31
  ip pim sparse-mode
  no shutdown
interface Vlan10
  no shutdown
  ip address 198.51.100.{n}/24
interface Ethernet1/5
  switchport
  switchport access vlan 10
  no shutdown
"
    )
}

const SPINE: &str = "hostname spine
feature pim
ip pim rp-address 192.0.2.254 group-list 233.252.0.0/24
interface loopback254
  ip address 192.0.2.254/32
interface Ethernet1/1
  no switchport
  ip address 172.16.1.0/31
  ip pim sparse-mode
  no shutdown
interface Ethernet1/2
  no switchport
  ip address 172.16.2.0/31
  ip pim sparse-mode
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

/// The links rows of `o.unread` of the device `dev`.
fn unread_rows(dev: &str, o: &Opts) -> Vec<UnreadRow> {
    o.unread
        .iter()
        .filter(|(d, _)| *d == dev)
        .zip(0u64..)
        .map(|((_, iface), i)| UnreadRow {
            table: "links",
            interface: Some((*iface).into()),
            span: row_span(dev, "links", "b9", i),
        })
        .collect()
}

fn leaf_collected(n: u8) -> Collected {
    let dev = format!("leaf{n}");
    let d = dev.as_str();
    let other = 3 - n;
    let (host, ip) = if n == 1 {
        (HOST1, "198.51.100.11")
    } else {
        (HOST2, "198.51.100.12")
    };
    Collected {
        routes: vec![
            route(d, 0, &format!("192.0.2.{n}/32"), "local", None, "loopback1"),
            route(
                d,
                1,
                &format!("192.0.2.{other}/32"),
                "ospf-1",
                Some(&format!("172.16.{n}.0")),
                "Ethernet1/49",
            ),
            route(
                d,
                2,
                &format!("172.16.{n}.0/31"),
                "direct",
                None,
                "Ethernet1/49",
            ),
            route(d, 3, "198.51.100.0/24", "direct", None, "Vlan10"),
        ],
        links: vec![
            link(d, "Ethernet1/49", &format!("00:00:5e:00:53:4{n}"), 0),
            link(d, "Vlan10", &format!("00:00:5e:00:53:5{n}"), 1),
        ],
        neighbours: vec![
            arp(
                d,
                "Ethernet1/49",
                &format!("172.16.{n}.0"),
                &format!("00:00:5e:00:53:6{n}"),
                0,
            ),
            arp(d, "Vlan10", ip, host, 1),
        ],
        macs: vec![mac_row(d, host, "Eth1/5", 0)],
        ..Collected::default()
    }
}

fn spine_collected() -> Collected {
    let d = "spine";
    Collected {
        routes: vec![
            route(
                d,
                0,
                "192.0.2.1/32",
                "ospf-1",
                Some("172.16.1.1"),
                "Ethernet1/1",
            ),
            route(
                d,
                1,
                "192.0.2.2/32",
                "ospf-1",
                Some("172.16.2.1"),
                "Ethernet1/2",
            ),
            route(d, 2, "172.16.1.0/31", "direct", None, "Ethernet1/1"),
            route(d, 3, "172.16.2.0/31", "direct", None, "Ethernet1/2"),
        ],
        links: vec![
            link(d, "Ethernet1/1", "00:00:5e:00:53:61", 0),
            link(d, "Ethernet1/2", "00:00:5e:00:53:62", 1),
        ],
        neighbours: vec![
            arp(d, "Ethernet1/1", "172.16.1.1", "00:00:5e:00:53:41", 0),
            arp(d, "Ethernet1/2", "172.16.2.1", "00:00:5e:00:53:42", 1),
        ],
        ..Collected::default()
    }
}

/// A route row of the multicast section.
fn mroute(source: &str, iif: &str, oifs: &[&str]) -> String {
    mroute_of(source, GROUP, iif, oifs)
}

/// A route row of the multicast section for a group.
fn mroute_of(source: &str, group: &str, iif: &str, oifs: &[&str]) -> String {
    let oifs: Vec<String> = oifs
        .iter()
        .map(|o| format!(r#"{{"oif-name":"{o}"}}"#))
        .collect();
    format!(
        r#"{{"source-addr":"{source}","group-addr":"{group}/32","route-iif":"{iif}","TABLE_oif":{{"ROW_oif":[{}]}}}}"#,
        oifs.join(",")
    )
}

fn sections(
    host: &str,
    lldp: &[(&str, &str, &str)],
    up: &[&str],
    mroutes: &[String],
    tenant_mroutes: &[String],
    peer: Option<&str>,
) -> BTreeMap<String, (Vec<u8>, String)> {
    let mut vrfs = vec![format!(
        r#"{{"vrf-name":"default","TABLE_one_route":{{"ROW_one_route":[{}]}}}}"#,
        mroutes.join(",")
    )];
    if !tenant_mroutes.is_empty() {
        vrfs.push(format!(
            r#"{{"vrf-name":"TENANT","TABLE_one_route":{{"ROW_one_route":[{}]}}}}"#,
            tenant_mroutes.join(",")
        ));
    }
    let rows: Vec<String> = lldp
        .iter()
        .map(|(l, n, p)| format!(r#"{{"l_port_id":"{l}","sys_name":"{n}","port_id":"{p}"}}"#))
        .collect();
    let ifs: Vec<String> = up
        .iter()
        .map(|i| format!(r#"{{"interface":"{i}","admin_state":"up","state":"up","svi_admin_state":"up","svi_line_proto":"up"}}"#))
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
            "mroutes".to_string(),
            format!(r#"{{"TABLE_vrf":{{"ROW_vrf":[{}]}}}}"#, vrfs.join(",")),
        ),
    ]);
    if let Some(peer) = peer {
        m.insert(
            "nve_vnis".into(),
            r#"{"TABLE_nve_vni":{"ROW_nve_vni":[{"if-name":"nve1","vni":"10010","vni-state":"Up"}]}}"#.into(),
        );
        m.insert(
            "nve_peers".into(),
            format!(
                r#"{{"TABLE_nve_peers":{{"ROW_nve_peers":[{{"if-name":"nve1","peer-ip":"{peer}","peer-state":"Up"}}]}}}}"#
            ),
        );
    }
    m.into_iter()
        .map(|(k, v)| (k.clone(), (v.into_bytes(), format!("{host}/{k}"))))
        .collect()
}

fn estate(o: &Opts) -> Estate {
    assemble(inputs(o))
}

fn inputs(o: &Opts) -> Vec<Input> {
    let mut inputs = Vec::new();
    for n in [1u8, 2] {
        let name = format!("leaf{n}");
        let mroutes = if n == 1 {
            vec![
                mroute("192.0.2.1", "loopback1", &["Ethernet1/49"]),
                mroute("*", "Ethernet1/49", &["nve1"]),
            ]
        } else {
            vec![
                mroute("192.0.2.1", "Ethernet1/49", &["nve1"]),
                mroute("*", "Ethernet1/49", &["nve1"]),
            ]
        };
        let tenant = o.tenant && n == 2;
        let mut config = leaf_config(n);
        if n == 1 {
            config = config.replacen(
                "  ip address 172.16.1.1/31\n",
                &format!("  ip address 172.16.1.1/31\n{}", o.leaf1_uplink),
                1,
            );
            config.push_str("ip access-list B\n  10 permit ip any any\n");
            if let Some(g) = o.leaf1_group {
                config = config.replacen(
                    &format!("    mcast-group {GROUP}\n"),
                    &format!("    mcast-group {g}\n"),
                    1,
                );
            }
        }
        let mut up = vec!["Ethernet1/49", "Ethernet1/5", "Vlan10", "loopback1", "nve1"];
        let spine_port = format!("Ethernet1/{n}");
        let mut lldp = vec![("Eth1/49", "spine", spine_port.as_str())];
        let mut collected = leaf_collected(n);
        if o.second_uplink && n == 1 {
            config.push_str(LEAF1_E50);
            up.push("Ethernet1/50");
            lldp.push(("Eth1/50", "spine", "Ethernet1/4"));
            collected
                .links
                .push(link(&name, "Ethernet1/50", "00:00:5e:00:53:73", 2));
        }
        collected.unread_rows = unread_rows(&name, o);
        let mut tenant_mroutes = Vec::new();
        if tenant {
            config.push_str(TENANT);
            up.push("Ethernet1/6");
            tenant_mroutes = vec![
                mroute_of("203.0.113.10", TENANT_GROUP, "Ethernet1/6", &["nve1"]),
                mroute_of("*", TENANT_GROUP, "nve1", &["nve1"]),
            ];
        }
        inputs.push(Input::Nxos {
            name: name.clone(),
            config: config.into_bytes(),
            file: format!("{name}/config"),
            collected,
            sections: sections(
                &name,
                &lldp,
                &up,
                &mroutes,
                &tenant_mroutes,
                Some(&format!("192.0.2.{}", 3 - n)),
            ),
        });
    }
    let extra: &[&str] = if o.spine_unlowered_oif {
        &["Ethernet1/3"]
    } else {
        &[]
    };
    let oifs = |base: &[&'static str]| -> Vec<&str> { base.iter().chain(extra).copied().collect() };
    let mut spine_routes = Vec::new();
    if let Some(route) = &o.spine_route {
        spine_routes.push(route.clone());
        spine_routes.push(mroute_of("192.0.2.1", TENANT_GROUP, "Ethernet1/1", &[]));
    } else if !o.spine_star_only {
        spine_routes.push(mroute(
            "192.0.2.1",
            o.spine_iif.unwrap_or("Ethernet1/1"),
            &oifs(&["Ethernet1/2"]),
        ));
    }
    spine_routes.push(mroute(
        "*",
        "loopback254",
        &oifs(&["Ethernet1/1", "Ethernet1/2"]),
    ));
    let mut spine = SPINE.replacen(
        "  ip address 172.16.2.0/31\n",
        &format!("  ip address 172.16.2.0/31\n{}", o.spine_e2),
        1,
    );
    spine.push_str("ip access-list B\n  10 permit ip any any\n");
    let mut spine_lldp = vec![
        ("Eth1/1", "leaf1", "Ethernet1/49"),
        ("Eth1/2", "leaf2", "Ethernet1/49"),
    ];
    let mut spine_up = vec!["Ethernet1/1", "Ethernet1/2", "loopback254"];
    let mut collected = spine_collected();
    if o.second_uplink {
        spine.push_str(SPINE_E4);
        spine_lldp.push(("Eth1/4", "leaf1", "Ethernet1/50"));
        spine_up.push("Ethernet1/4");
        collected
            .links
            .push(link("spine", "Ethernet1/4", "00:00:5e:00:53:74", 2));
    }
    collected.unread_rows = unread_rows("spine", o);
    let mut spine_sections = sections("spine", &spine_lldp, &spine_up, &spine_routes, &[], None);
    if o.omit_spine_routes {
        spine_sections.remove("mroutes");
    } else if o.malformed_spine_routes {
        spine_sections.get_mut("mroutes").unwrap().0 = b"{".to_vec();
    }
    inputs.push(Input::Nxos {
        name: "spine".into(),
        config: spine.into_bytes(),
        file: "spine/config".into(),
        collected,
        sections: spine_sections,
    });
    inputs
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn run(t: &Twin) -> Answer {
    let h = Header::request(ip("198.51.100.11"), ip("198.51.100.12"), PROTO_TCP)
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

/// The branch of the flood copy into the tunnel.
fn tunnel_copy(branches: &[(VerdictKind, Vec<String>)]) -> &(VerdictKind, Vec<String>) {
    let found: Vec<&(VerdictKind, Vec<String>)> = branches
        .iter()
        .filter(|(_, s)| has(s, &format!("flood copy to port nve1({GROUP})")))
        .collect();
    assert_eq!(found.len(), 1, "{branches:#?}");
    found[0]
}

#[test]
fn the_multicast_lines_are_handled_or_known_irrelevant() {
    let e = estate(&Opts::default());
    for d in ["leaf1", "leaf2", "spine"] {
        let unhandled: Vec<&String> = e.coverage[d].unhandled.keys().collect();
        assert!(unhandled.is_empty(), "{d}: {unhandled:?}");
        assert!(e.unread[d].is_empty(), "{d}: {:?}", e.unread[d]);
    }
    use rsim_ingest::{State, nxos, route_tables::RouteTables};
    for (device, config, uplink) in [
        ("leaf1", leaf_config(1), "interface Ethernet1/49"),
        ("leaf2", leaf_config(2), "interface Ethernet1/49"),
        ("spine", SPINE.to_string(), "interface Ethernet1/2"),
    ] {
        let doc = nxos::read_text(config.as_bytes());
        let table = nxos::table(&RouteTables::uniform(true, nxos::dynamic_vrfs(&doc)));
        let pim = [uplink, "ip pim sparse-mode"];
        assert!(doc.root.at(&pim).is_some());
        assert_eq!(table.state(&pim), State::Irrelevant);
        assert!(e.coverage[device].lines[&State::Irrelevant] > 0);
        if device != "spine" {
            let path = [
                "interface nve1",
                "member vni 10010",
                "mcast-group 233.252.0.20",
            ];
            let line = doc.root.at(&path).unwrap().first_line;
            assert_eq!(table.state(&path), State::Handled);
            assert!(nxos::read(&doc, &table).read.contains(&line));
        }
    }
}

#[test]
fn the_flood_goes_to_the_group_and_the_spine_replicates_it_to_the_far_leaf() {
    let t = estate(&Opts::default())
        .builder
        .build()
        .expect("the twin builds");
    spans::assert_spans(&t);
    crate::binding_spans(
        &t,
        &[
            ("leaf1/vxlan/encap/233.252.0.20", "leaf1/config", 9, 14),
            ("leaf2/vxlan-decap", "leaf2/config", 9, 14),
            ("spine/mcast/out/Ethernet1/2", "spine/config", 11, 15),
        ],
    );
    let branches = show(&run(&t));
    let (verdict, steps) = tunnel_copy(&branches);
    assert_eq!(*verdict, VerdictKind::Deliver, "{steps:#?}");
    for text in [
        "leaf1/vxlan/encap/233.252.0.20 VXLAN VNI 10010 from 192.0.2.1 to 233.252.0.20",
        "leaf1/vxlan/mroute (192.0.2.1, 233.252.0.20/32) in VRF default copy to Ethernet1/49",
        "spine/mroute (192.0.2.1, 233.252.0.20/32) in VRF default copy to Ethernet1/2",
        "leaf2/mroute (192.0.2.1, 233.252.0.20/32) in VRF default copy to nve1",
        "leaf2/vxlan-decap VXLAN VNI 10010",
        "deliver to leaf2/vlan10/00:00:5e:00:53:12 on port Ethernet1/5",
    ] {
        assert!(has(steps, text), "{text}: {steps:#?}");
    }
}

const LEAF_ACL_GAP: &str = "Ethernet1/49: output ACL B not lowered on the egress of a VXLAN packet";

fn check_vxlan_uplink_gap(o: &Opts, cause: &str, absent: &str, source: SourceSpan) {
    let t = estate(o).builder.build().expect("the twin builds");
    let a = run(&t);
    let branches = show(&a);
    let (verdict, steps) = tunnel_copy(&branches);
    assert_eq!(*verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        has(
            steps,
            "leaf1/vxlan/mroute (192.0.2.1, 233.252.0.20/32) in VRF default copy to Ethernet1/49"
        ),
        "{steps:#?}"
    );
    assert!(!has(steps, absent), "{steps:#?}");
    let branch = a
        .branches()
        .find(|b| {
            b.steps
                .iter()
                .any(|s| s.function.as_str() == "leaf1/vxlan/encap/233.252.0.20")
        })
        .unwrap();
    let stop = branch.steps.last().unwrap();
    assert_eq!(stop.function.as_str(), "leaf1/vxlan/acl-out/Ethernet1/49");
    assert_eq!(stop.reason.code, ReasonCode::UnhandledStanza);
    assert!(stop.reason.detail.contains(cause), "{:?}", stop.reason);
    assert!(stop.provenance.contains(&source), "{:?}", stop.provenance);
}

#[test]
fn a_flood_copy_out_of_an_uplink_with_an_output_acl_or_a_nat_role_is_unknown() {
    for (lines, cause, absent) in [
        ("  ip access-group B out\n", LEAF_ACL_GAP, "NAT role"),
        (
            "  ip nat outside\n",
            "Ethernet1/49: NAT role outside not lowered on the egress of a VXLAN packet",
            "output ACL",
        ),
        (
            "  ip nat inside\n",
            "Ethernet1/49: NAT role inside not lowered on the egress of a VXLAN packet",
            "output ACL",
        ),
    ] {
        check_vxlan_uplink_gap(
            &Opts {
                leaf1_uplink: lines,
                ..Opts::default()
            },
            cause,
            absent,
            SourceSpan::line("leaf1/config", 21),
        );
    }
}

#[test]
fn a_multicast_copy_out_of_an_interface_with_an_output_acl_or_a_nat_role_is_unknown() {
    for lines in ["  ip access-group B out\n", "  ip nat outside\n"] {
        let o = Opts {
            spine_e2: lines,
            ..Opts::default()
        };
        let t = estate(&o).builder.build().expect("the twin builds");
        let branches = show(&run(&t));
        let (verdict, steps) = tunnel_copy(&branches);
        assert_eq!(*verdict, VerdictKind::Unknown, "{lines}: {steps:#?}");
        assert!(
            has(steps, "spine/mcast/acl-out/Ethernet1/2")
                && has(
                    steps,
                    "Ethernet1/2: output ACL, NAT role or line not lowered on the egress of a multicast copy"
                ),
            "{lines}: {steps:#?}"
        );
    }
}

/// The flood copy into the tunnel of the fixture with the options `o`.
fn tunnel_copy_of(o: &Opts) -> (VerdictKind, Vec<String>) {
    let t = estate(o).builder.build().expect("the twin builds");
    tunnel_copy(&show(&run(&t))).clone()
}

const DELIVER_HOST2: &str = "deliver to leaf2/vlan10/00:00:5e:00:53:12 on port Ethernet1/5";

#[test]
fn a_multicast_copy_out_of_an_interface_of_an_unread_links_row_is_unknown() {
    crate::cases::check!(
        a_multicast_copy_out_of_an_interface_of_an_unread_links_row_is_unknown_case,
        a_flood_copy_out_of_an_uplink_of_an_unread_links_row_is_unknown,
    );
}

fn a_multicast_copy_out_of_an_interface_of_an_unread_links_row_is_unknown_case() {
    let (verdict, steps) = tunnel_copy_of(&Opts {
        unread: &[("spine", "Ethernet1/2")],
        ..Opts::default()
    });
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        has(&steps, "spine/mcast/acl-out/Ethernet1/2")
            && has(&steps, "Ethernet1/2: collected links row not read"),
        "{steps:#?}"
    );
    // Another interface of the spine.
    let (verdict, steps) = tunnel_copy_of(&Opts {
        second_uplink: true,
        unread: &[("spine", "Ethernet1/4")],
        ..Opts::default()
    });
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    assert!(has(&steps, DELIVER_HOST2), "{steps:#?}");
}

fn a_flood_copy_out_of_an_uplink_of_an_unread_links_row_is_unknown() {
    let (verdict, steps) = tunnel_copy_of(&Opts {
        unread: &[("leaf1", "Ethernet1/49")],
        ..Opts::default()
    });
    assert_eq!(verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        has(
            &steps,
            "leaf1/vxlan/mroute (192.0.2.1, 233.252.0.20/32) in VRF default copy to Ethernet1/49"
        ) && has(&steps, "leaf1/vxlan/acl-out/Ethernet1/49"),
        "{steps:#?}"
    );
    // Another interface of leaf1.
    let (verdict, steps) = tunnel_copy_of(&Opts {
        second_uplink: true,
        unread: &[("leaf1", "Ethernet1/50")],
        ..Opts::default()
    });
    assert_eq!(verdict, VerdictKind::Deliver, "{steps:#?}");
    assert!(has(&steps, DELIVER_HOST2), "{steps:#?}");
}

#[test]
fn the_vxlan_egress_of_an_uplink_of_an_unread_links_row_has_the_reason_of_the_row() {
    // Only the missing row on the selected interface takes precedence over its ACL.
    check_vxlan_uplink_gap(
        &Opts {
            leaf1_uplink: "  ip access-group B out\n",
            unread: &[("leaf1", "Ethernet1/49")],
            ..Opts::default()
        },
        "Ethernet1/49: collected links row not read",
        "output ACL",
        SourceSpan::row("leaf1/links@b9", 1),
    );
    check_vxlan_uplink_gap(
        &Opts {
            leaf1_uplink: "  ip access-group B out\n",
            second_uplink: true,
            unread: &[("leaf1", "Ethernet1/50")],
            ..Opts::default()
        },
        LEAF_ACL_GAP,
        "collected links row not read",
        SourceSpan::line("leaf1/config", 21),
    );
}

#[test]
fn a_vxlan_packet_at_an_underlay_acl_of_an_unknown_tunnel_end_is_unknown() {
    let o = Opts {
        leaf1_uplink: "  ip access-group B in\n",
        leaf1_group: Some("233.252.0.0/24"),
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let h = Header::request(ip("172.16.1.0"), ip("192.0.2.1"), PROTO_UDP)
        .with_src_port(40000)
        .with_dst_port(4789);
    let a = Executor::new(&t)
        .run(
            &Query::path(&t, &h)
                .with_ingress("leaf1", "Ethernet1/49")
                .without_reply(),
        )
        .expect("the query runs");
    let branches = show(&a);
    assert_eq!(branches.len(), 1, "{branches:#?}");
    let (verdict, steps) = &branches[0];
    assert_eq!(*verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        has(steps, "leaf1/acl-in/Ethernet1/49")
            && has(
                steps,
                "Ethernet1/49: input ACL or NAT role on a VXLAN packet to the tunnel end"
            ),
        "{steps:#?}"
    );
}

fn direct(t: &Twin, group: &str) -> Answer {
    let h = Header::request(ip("192.0.2.1"), ip(group), PROTO_UDP)
        .with_src_port(40000)
        .with_dst_port(5000);
    Executor::new(t)
        .run(
            &Query::path(t, &h)
                .with_ingress("spine", "Ethernet1/1")
                .without_reply(),
        )
        .unwrap()
}

fn check_spine_stop(o: Opts, verdict: VerdictKind, code: ReasonCode, detail: &str) {
    let t = estate(&o).builder.build().unwrap();
    let lookup = if o.omit_spine_routes {
        "spine/route"
    } else {
        "spine/mroute"
    };
    let tunnel = run(&t);
    if o.spine_iif == Some("Ethernet1/2") && !o.spine_star_only {
        let branches = show(&tunnel);
        let (actual, steps) = tunnel_copy(&branches);
        assert_eq!(*actual, VerdictKind::Drop, "{steps:#?}");
        assert!(has(steps, "reverse path check fails"), "{steps:#?}");
    }
    for answer in [tunnel, direct(&t, GROUP)] {
        let mut count = 0;
        for branch in answer.branches() {
            let Some(step) = branch.steps.iter().find(|s| s.function.as_str() == lookup) else {
                continue;
            };
            count += 1;
            assert_eq!(branch.verdict.kind(), verdict);
            assert_eq!(step.reason.code, code);
            assert!(step.reason.detail.contains(detail), "{:?}", step.reason);
            if !o.omit_spine_routes {
                assert!(
                    step.provenance
                        .contains(&SourceSpan::row("spine/mroutes", 1))
                );
            }
        }
        assert_eq!(count, 1, "{:?}", show(&answer));
    }
    if o.omit_spine_routes || o.malformed_spine_routes {
        let control = direct(&t, "198.51.100.1");
        let b = control.branches().next().unwrap();
        assert_eq!(b.verdict.kind(), VerdictKind::Drop);
        let last = b.steps.last().unwrap();
        assert_eq!(last.function.as_str(), "spine/route");
        if o.omit_spine_routes {
            assert_eq!(b.steps[b.steps.len() - 2].function.as_str(), "spine/dnat");
            assert!(
                !b.steps
                    .iter()
                    .any(|s| s.function.as_str() == "spine/mroute")
            );
        }
        assert_eq!(last.reason.code, ReasonCode::NoRoute);
    }
    if o.spine_route.is_some() {
        let control = direct(&t, TENANT_GROUP);
        assert_eq!(control.summary[0].summary.kind(), Some(VerdictKind::Drop));
        let b = control.branches().next().unwrap();
        assert_eq!(b.steps.last().unwrap().reason.code, ReasonCode::NoRoute);
    }
}

#[test]
fn missing_and_unread_spine_routes_leave_multicast_unknown() {
    for missing in [true, false] {
        check_spine_stop(
            Opts {
                omit_spine_routes: missing,
                malformed_spine_routes: !missing,
                ..Opts::default()
            },
            VerdictKind::Unknown,
            ReasonCode::IncompleteTable,
            if missing {
                "no multicast route section"
            } else {
                "multicast route section not read"
            },
        );
    }
}

#[test]
fn an_unread_incoming_interface_cannot_pass_the_reverse_path_check() {
    let row = mroute("192.0.2.1", "Ethernet1/1", &["Ethernet1/2"]);
    check_spine_stop(
        Opts {
            spine_route: Some(row.replace(r#""route-iif":"Ethernet1/1","#, "")),
            ..Opts::default()
        },
        VerdictKind::Unknown,
        ReasonCode::IncompleteTable,
        "incoming interface not known",
    );
    for shared in [true, false] {
        check_spine_stop(
            Opts {
                spine_iif: Some("Ethernet1/2"),
                spine_star_only: shared,
                ..Opts::default()
            },
            if shared {
                VerdictKind::Unknown
            } else {
                VerdictKind::Drop
            },
            if shared {
                ReasonCode::IncompleteTable
            } else {
                ReasonCode::Denied
            },
            "reverse path check fails",
        );
    }
}

#[test]
fn only_a_known_empty_output_list_proves_there_is_no_copy() {
    let row = mroute("192.0.2.1", "Ethernet1/1", &[]);
    for unread in [
        row.replace("[]", "[{}]"),
        row.replace(r#","TABLE_oif":{"ROW_oif":[]}"#, ""),
    ] {
        check_spine_stop(
            Opts {
                spine_route: Some(unread),
                ..Opts::default()
            },
            VerdictKind::Unknown,
            ReasonCode::IncompleteTable,
            "outgoing interface not known",
        );
    }
    check_spine_stop(
        Opts {
            spine_route: Some(row),
            ..Opts::default()
        },
        VerdictKind::Drop,
        ReasonCode::NoRoute,
        "no other outgoing interface",
    );
}

#[test]
fn an_unread_output_keeps_its_copy_beside_the_delivered_copy() {
    let row = mroute("192.0.2.1", "Ethernet1/1", &["Ethernet1/2"]);
    let t = estate(&Opts {
        spine_route: Some(row.replace("[{", "[{},{")),
        ..Opts::default()
    })
    .builder
    .build()
    .unwrap();
    let routed = run(&t);
    assert_eq!(routed.summary[0].summary.kind(), Some(VerdictKind::Deliver));
    let injected = direct(&t, GROUP);
    for (answer, is_tunnel) in [(&routed, true), (&injected, false)] {
        let mut copies = Vec::new();
        for b in answer.branches() {
            let Some(s) = b
                .steps
                .iter()
                .find(|s| s.function.as_str() == "spine/mroute")
            else {
                continue;
            };
            let copy = s.flood_copy.as_ref().unwrap();
            assert_eq!(copy.count, 2);
            assert!(s.provenance.contains(&SourceSpan::row("spine/mroutes", 1)));
            if copy.index == 0 {
                assert_eq!(s.reason.code, ReasonCode::IncompleteTable);
                assert_eq!(b.verdict.kind(), VerdictKind::Unknown);
            } else {
                assert_eq!(copy.port.as_str(), "Ethernet1/2");
                assert_eq!(s.reason.code, ReasonCode::Routed);
                if is_tunnel {
                    assert_eq!(b.verdict.kind(), VerdictKind::Deliver);
                }
            }
            copies.push(copy.index);
        }
        copies.sort_unstable();
        assert_eq!(copies, [0, 1]);
    }
}

#[test]
fn a_copy_that_only_a_shared_tree_route_matches_off_its_path_is_unknown() {
    let o = Opts {
        spine_star_only: true,
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let branches = show(&run(&t));
    let (verdict, steps) = tunnel_copy(&branches);
    assert_eq!(*verdict, VerdictKind::Unknown, "{steps:#?}");
    assert!(
        has(steps, "spine/mroute (*, 233.252.0.20/32)"),
        "{steps:#?}"
    );
}

#[test]
fn an_outgoing_interface_that_is_not_lowered_in_2_routes_gives_unknown() {
    let o = Opts {
        spine_unlowered_oif: true,
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let a = run(&t);
    let branches = show(&a);
    let mut copies: Vec<_> = a
        .branches()
        .filter_map(|b| {
            let route = b
                .steps
                .iter()
                .find(|step| step.function.as_str() == "spine/mroute")?;
            let copy = route.flood_copy.as_ref().unwrap();
            Some((
                copy.index,
                copy.count,
                copy.port.to_string(),
                b.verdict.kind(),
            ))
        })
        .collect();
    copies.sort_by_key(|r| r.0);
    assert_eq!(
        copies,
        [
            (0, 2, "Ethernet1/2".into(), VerdictKind::Deliver),
            (1, 2, "Ethernet1/3".into(), VerdictKind::Unknown)
        ],
        "{branches:?}"
    );
    let found: Vec<&(VerdictKind, Vec<String>)> = branches
        .iter()
        .filter(|(_, s)| has(s, "spine/mcast/unknown/Ethernet1/3"))
        .collect();
    assert_eq!(found.len(), 1, "{branches:#?}");
    assert_eq!(found[0].0, VerdictKind::Unknown, "{:#?}", found[0].1);
    assert!(
        has(&found[0].1, "outgoing interface Ethernet1/3 not lowered"),
        "{:#?}",
        found[0].1
    );
}

#[test]
fn a_copy_to_the_tunnel_end_in_a_tenant_vrf_gives_unknown() {
    let o = Opts {
        tenant: true,
        ..Opts::default()
    };
    let t = estate(&o).builder.build().expect("the twin builds");
    let h = Header::request(ip("203.0.113.10"), ip(TENANT_GROUP), PROTO_UDP)
        .with_src_port(40000)
        .with_dst_port(5000);
    let a = Executor::new(&t)
        .run(
            &Query::path(&t, &h)
                .with_ingress("leaf2", "Ethernet1/6")
                .without_reply(),
        )
        .expect("the query runs");
    let branches = show(&a);
    assert!(!branches.is_empty());
    for (verdict, steps) in &branches {
        assert!(!has(steps, "leaf2/vxlan-decap"), "{steps:#?}");
        assert_eq!(*verdict, VerdictKind::Unknown, "{steps:#?}");
    }
    assert!(
        branches
            .iter()
            .any(|(_, s)| has(s, "in VRF TENANT copy to nve1") && has(s, "leaf2/mcast/tenant")),
        "{branches:#?}"
    );
}

use rsim_test_support::spans;

fn spine_with(rows: String) -> Twin {
    estate(&Opts {
        spine_route: Some(rows),
        ..Default::default()
    })
    .builder
    .build()
    .unwrap()
}

fn check_replication(t: &Twin, expected: VerdictKind, conflicts: bool) {
    for (a, encap) in [(run(t), true), (direct(t, GROUP), false)] {
        let routes: Vec<_> = a
            .branches()
            .filter_map(|b| {
                b.steps
                    .iter()
                    .copied()
                    .find(|s| s.function.as_str() == "spine/mroute")
                    .map(|s| (b.verdict, s))
            })
            .collect();
        assert_eq!(routes.len(), 1, "{:?}", show(&a));
        let (b, s) = routes[0];
        if encap || conflicts || expected == VerdictKind::Drop {
            assert_eq!(b.kind(), expected, "{:?}", show(&a));
        }
        if !encap && expected == VerdictKind::Drop {
            assert_eq!(a.branches().count(), 1);
            assert_eq!(s.reason.code, ReasonCode::NoRoute);
            assert!(s.flood_copy.is_none());
        }
        if conflicts {
            for i in [1, 2] {
                assert!(s.provenance.contains(&SourceSpan::row("spine/mroutes", i)));
            }
            assert!(s.flood_copy.is_none());
        } else if expected == VerdictKind::Deliver {
            let copy = s.flood_copy.as_ref().unwrap();
            assert_eq!(
                (copy.index, copy.count, copy.port.as_str()),
                (0, 1, "Ethernet1/2")
            );
        }
    }
    let control = direct(t, TENANT_GROUP);
    assert_eq!(
        control
            .branches()
            .next()
            .unwrap()
            .steps
            .last()
            .unwrap()
            .reason
            .code,
        ReasonCode::NoRoute
    );
}

#[test]
fn conflicting_multicast_rows_do_not_select_by_order() {
    crate::cases::check!(
        conflicting_multicast_rows_do_not_select_by_order_case,
        identical_multicast_outputs_share_one_copy,
    );
}

fn conflicting_multicast_rows_do_not_select_by_order_case() {
    let a = mroute("192.0.2.1", "Ethernet1/1", &["Ethernet1/2"]);
    let b = mroute("192.0.2.1", "Ethernet1/1", &[]);
    check_replication(&spine_with(a.clone()), VerdictKind::Deliver, false);
    check_replication(&spine_with(b.clone()), VerdictKind::Drop, false);
    check_replication(&spine_with(format!("{a},{a}")), VerdictKind::Deliver, false);
    for rows in [format!("{a},{b}"), format!("{b},{a}")] {
        check_replication(&spine_with(rows), VerdictKind::Unknown, true);
    }
}

fn identical_multicast_outputs_share_one_copy() {
    for interfaces in [
        vec!["Ethernet1/2"],
        vec!["Ethernet1/2", "Ethernet1/2"],
        vec!["Ethernet1/1", "Ethernet1/2", "Ethernet1/2"],
    ] {
        check_replication(
            &spine_with(mroute("192.0.2.1", "Ethernet1/1", &interfaces)),
            VerdictKind::Deliver,
            false,
        );
    }
}

#[test]
fn a_multicast_prefix_uses_the_packet_group_for_the_mac() {
    for len in [32, 31] {
        let row = mroute("192.0.2.1", "Ethernet1/1", &["Ethernet1/2"]);
        let t = spine_with(row.replace(&format!("{GROUP}/32"), &format!("{GROUP}/{len}")));
        for (addr, low) in [(GROUP, 20), ("233.252.0.21", 21)] {
            if low == 21 && len == 32 {
                continue;
            }
            let a = direct(&t, addr);
            let b = a.branches().next().unwrap();
            let step = b
                .steps
                .iter()
                .find(|s| s.function.as_str() == "spine/mroute")
                .unwrap();
            assert_eq!(
                step.output.witness().unwrap().current.dst_mac,
                rsim_core::FieldValue::Known(rsim_core::Mac([1, 0, 94, 124, 0, low]))
            );
        }
        check_replication(&t, VerdictKind::Deliver, false);
        assert_eq!(
            direct(&t, "198.51.100.1").verdict().unwrap().kind(),
            VerdictKind::Drop
        );
    }
}

#[test]
fn an_rpf_change_and_a_unicast_discard_have_independent_copy_and_reply_scopes() {
    // The (S,G) entry supplies its own RPF interface. A static discard
    // of the other VTEP's address never matches the multicast group.
    let mut baseline = None;
    for (rpf_lost, discard) in [
        (false, false),
        (true, false),
        (true, true),
        (false, true),
        (false, false),
    ] {
        let mut devices = inputs(&Opts {
            spine_iif: rpf_lost.then_some("Ethernet1/2"),
            ..Opts::default()
        });
        let Input::Nxos {
            name,
            config,
            collected,
            ..
        } = devices.last_mut().unwrap()
        else {
            panic!()
        };
        assert_eq!(name, "spine");
        collected.routes.push(route(
            "spine",
            4,
            "192.0.2.254/32",
            "local",
            None,
            "loopback254",
        ));
        if discard {
            config.extend_from_slice(b"ip route 192.0.2.2/32 Null0\n");
            assert_eq!(collected.routes[1].prefix, "192.0.2.2/32");
            collected.routes[1] = route("spine", 1, "192.0.2.2/32", "static", None, "Null0");
        }
        let t = assemble(devices).builder.build().unwrap();
        let flood = run(&t);
        let mut arrivals = 0;
        for branch in flood.branches() {
            if let Some(step) = branch
                .steps
                .iter()
                .find(|s| s.function.as_str() == "spine/mroute")
            {
                arrivals += 1;
                assert!(
                    step.provenance
                        .contains(&SourceSpan::row("spine/mroutes", 1))
                );
                if rpf_lost {
                    assert_eq!(
                        branch.verdict.kind(),
                        VerdictKind::Drop,
                        "{:?}",
                        show(&flood)
                    );
                    assert!(step.reason.detail.contains("reverse path check fails"));
                    assert!(step.flood_copy.is_none());
                } else {
                    assert_eq!(
                        branch.verdict.kind(),
                        VerdictKind::Deliver,
                        "{:?}",
                        show(&flood)
                    );
                    let copy = step.flood_copy.as_ref().unwrap();
                    assert_eq!(
                        (copy.index, copy.count, copy.port.as_str()),
                        (0, 1, "Ethernet1/2")
                    );
                    assert!(
                        branch
                            .steps
                            .iter()
                            .any(|s| s.reason.detail.contains("leaf2/vlan10/00:00:5e:00:53:12"))
                    );
                }
            }
        }
        assert_eq!(arrivals, 1);
        let check = |dst, blocked| {
            let h = Header::request(ip("192.0.2.1"), ip(dst), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(443);
            let a = Executor::new(&t)
                .run(&Query::path(&t, &h).with_ingress("spine", "Ethernet1/1"))
                .unwrap();
            let paths = show(&a);
            assert_eq!(paths.len(), 1, "{paths:?}");
            if blocked {
                assert_eq!(paths[0].0, VerdictKind::Drop, "{paths:?}");
                assert!(a.replies.is_empty());
            } else {
                assert_eq!(paths[0].0, VerdictKind::Deliver, "{paths:?}");
                assert_eq!(a.replies.len(), 1);
                let back = show(a.reply_of(0).expect("reply of the sole delivered branch"));
                assert_eq!(back.len(), 1, "{back:?}");
                assert_eq!(back[0].0, VerdictKind::Deliver, "{back:?}");
                assert!(has(&back[0].1, "leaf1/route"), "{back:?}");
            }
            a
        };
        let request = check("192.0.2.2", discard);
        let control = check("192.0.2.254", false);
        if let Some((original, unicast, untouched)) = &baseline {
            rsim_test_support::delta::same_path(untouched, &control);
            if !discard {
                rsim_test_support::delta::same_path(unicast, &request);
            }
            if !rpf_lost {
                rsim_test_support::delta::same_path_without_replies(original, &flood);
            }
        } else {
            baseline = Some((flood, request, control));
        }
    }
}
