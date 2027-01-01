//! A disabled session needs no proof of the old transport's hop budget.
use super::*;
use rsim_core::{ReasonCode, Verdict, VerdictKind};

#[test]
fn multihop_shutdown_withdraws_without_a_new_ttl_proof() {
    let n1 = fixture("n1-config.txt").replace(
        "    description isp",
        "    description isp\n    ebgp-multihop 5",
    );
    let inputs = || inputs_with(&n1, &fixture("x1-config.txt"));
    let mut tables = n1_tables(&[]);
    let summary = serde_json::json!({"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default","TABLE_neighbor":{"ROW_neighbor":[
        {"neighbor-id":"203.0.113.2","remoteas":"64499","state":"Established"},
        {"neighbor-id":"198.51.100.2","remoteas":"64502","state":"Established"}
    ]}}]}});
    tables.get_mut("n1").unwrap().insert(
        rsim_ingest::bgp::SESSIONS.into(),
        Section::Fresh(summary.to_string().into_bytes(), "n1/bgp_sessions".into()),
    );
    let snapshot = assemble_with(inputs(), &tables);
    let prefix = "198.51.100.128/25".to_string();
    assert!(installed(&snapshot, "n1").contains(&prefix));
    let twin = snapshot.builder.build().unwrap();
    let base = estate::assemble_base(inputs(), &tables, &twin).unwrap();
    let hashes = BTreeMap::new();
    let shutdown = "session-down bgp n1 default 203.0.113.2";
    for down in [true, false] {
        let layers = if down {
            vec![Layer::parse(shutdown).unwrap()]
        } else {
            vec![]
        };
        let full = estate::assemble_scenario(inputs(), &tables, &hashes, &layers).unwrap();
        let held = estate::assemble_scenario_on(&base, &twin, inputs(), &tables, &hashes, &layers)
            .unwrap();
        assert!(delta::same(&full, &held, &twin).is_some());
        let cases = [full, held].map(|e| {
            if down {
                assert_eq!(
                    layer_sessions(&e),
                    [("n1".into(), "203.0.113.2".into(), "down", shutdown.into())]
                );
                assert!(e.bgp_routing.as_ref().unwrap().input.seeds.is_empty());
            }
            assert!(
                !gaps(&e).iter().any(|g| g.contains("ebgp-multihop")),
                "{:?}",
                gaps(&e)
            );
            for device in ["n1", "x1", "x2", "x3"] {
                assert_eq!(installed(&e, device).contains(&prefix), !down, "{device}");
            }
            let t = e.builder.build().unwrap();
            let h = Header::request(ip("203.0.113.70"), ip("198.51.100.130"), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(443);
            let q = Query::path(&t, &h).with_ingress("n1", "Ethernet1/3");
            let answer = Executor::new(&t).run(&q).unwrap();
            assert_eq!(answer.branch_count(), 1, "{answer:?}");
            let branch = answer.branches().next().unwrap();
            let route = branch
                .steps
                .iter()
                .find(|s| s.function.as_str() == "n1/route")
                .unwrap();
            if down {
                assert_eq!(branch.verdict.kind(), VerdictKind::Drop, "{branch:?}");
                assert!(route.reason.detail.contains("no route"), "{route:?}");
            } else {
                assert!(route.reason.detail.contains("via 203.0.113.2"), "{route:?}");
                let Verdict::Unknown(reason) = branch.verdict else {
                    panic!("{branch:?}");
                };
                assert_eq!(reason.code, ReasonCode::IncompleteTable);
                assert!(reason.detail.contains("203.0.113.2"), "{branch:?}");
            }
            assert!(answer.reply_of(0).is_none());
            answer
        });
        delta::same_path(&cases[0], &cases[1]);
    }
}

#[test]
fn multihop_activation_checks_the_current_path_and_peer_coverage() {
    for (peer, asn) in [("198.51.100.2", 64502), ("203.0.113.2", 64499)] {
        let n1 = fixture("n1-config.txt").replace(
            &format!("    remote-as {asn}\n"),
            &format!("    remote-as {asn}\n    shutdown\n    ebgp-multihop 5\n"),
        );
        let inputs = || inputs_with(&n1, &fixture("x1-config.txt"));
        let tables = BTreeMap::new();
        let hashes = BTreeMap::new();
        let snapshot = assemble_with(inputs(), &tables);
        let ttl = format!("neighbor {peer}: ebgp-multihop 5: transport hop count not known");
        assert!(!gaps(&snapshot).iter().any(|g| g.contains(&ttl)));
        let twin = snapshot.builder.build().unwrap();
        let base = estate::assemble_base(inputs(), &tables, &twin).unwrap();
        let layers = [Layer::parse(&format!("session-up bgp n1 default {peer}")).unwrap()];
        let full = estate::assemble_scenario(inputs(), &tables, &hashes, &layers).unwrap();
        let held = estate::assemble_scenario_on(&base, &twin, inputs(), &tables, &hashes, &layers)
            .unwrap();
        assert!(delta::same(&full, &held, &twin).is_some());
        for e in [full, held] {
            let reasons = gaps(&e);
            // The managed peer is on Ethernet1/1. Even on a new session
            // that one hop fits TTL 5. The outside peer has no far end.
            assert_eq!(
                reasons.iter().any(|g| g.contains(&ttl)),
                asn == 64499,
                "{peer} {reasons:?}"
            );
            if asn == 64502 {
                assert!(sessions(&e).contains(&pair("n1", "x1")));
            }
            if asn == 64499 {
                // The peer was explicitly shut down. A complete capture of
                // that state cannot settle what it will advertise on activation.
                assert_eq!(
                    reasons
                        .iter()
                        .filter(|g| g.contains("future advertisements"))
                        .collect::<Vec<_>>(),
                    [&format!(
                        "n1: bgp gap: neighbor {peer}: the peer was inactive, future advertisements are unknown on n1"
                    )],
                );
                assert!(
                    !reasons
                        .iter()
                        .any(|g| g.contains("routes of the peer are not collected"))
                );
            }
        }
    }
}

#[test]
fn an_unrelated_layer_keeps_the_observed_multihop_proof() {
    let n1 = fixture("n1-config.txt").replace(
        "    description isp",
        "    description isp\n    ebgp-multihop 5",
    );
    let mut tables = n1_tables(&[]);
    let summary = serde_json::json!({"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default","TABLE_neighbor":{"ROW_neighbor":[
        {"neighbor-id":"203.0.113.2","remoteas":"64499","state":"Established"},
        {"neighbor-id":"198.51.100.2","remoteas":"64502","state":"Established"}
    ]}}]}});
    tables.get_mut("n1").unwrap().insert(
        rsim_ingest::bgp::SESSIONS.into(),
        Section::Fresh(summary.to_string().into_bytes(), "n1/bgp_sessions".into()),
    );
    let scenario = scenario_of(
        inputs_with(&n1, &fixture("x1-config.txt")),
        &tables,
        &["session-down bgp x1 default 192.0.2.2"],
    )
    .unwrap();
    // The configuration still declares the adjacency. Both processes
    // must stop exporting through it when the session is down.
    let bgp = scenario.bgp_routing.as_ref().unwrap();
    for (device, peer) in [("x1", "192.0.2.2"), ("x2", "192.0.2.1")] {
        let p = bgp
            .input
            .processes
            .iter()
            .find(|p| p.device == device)
            .unwrap();
        assert!(p.neighbors[&ip(peer)].shutdown);
    }
    assert!(!installed(&scenario, "n1").contains(&"192.0.2.64/27".to_string()));
    assert!(!gaps(&scenario).iter().any(|g| g.contains("ebgp-multihop")));
    assert!(installed(&scenario, "n1").contains(&"198.51.100.128/25".to_string()));
}

#[test]
fn evpn_multihop_over_ebgp_underlay_proves_hop_count_in_scenarios() {
    use rsim_ingest::collected::{LinkRow, RouteRow};
    let route = |dev: &str,
                 row: u64,
                 vrf: &str,
                 prefix: &str,
                 protocol: &str,
                 gw: Option<&str>,
                 iface: &str| {
        RouteRow {
            vrf: vrf.into(),
            prefix: prefix.into(),
            protocol: protocol.into(),
            selected: true,
            next_hop: gw.map(Into::into),
            interface: Some(iface.into()),
            kind: None,
            active: None,
            span: row_span(dev, "routes", "b1", row),
            distance: None,
            metric: None,
        }
    };
    let link = |dev: &str, row: u64, iface: &str, mac: &str| LinkRow {
        interface: iface.into(),
        mac: Some(mac.into()),
        admin_up: None,
        oper_state: None,
        parent: None,
        vlan: None,
        span: row_span(dev, "links", "b4", row),
    };
    let make_inputs = |ttl: u8| {
        let leaf = |i: usize| {
            let other = 3 - i;
            let (net, local, peer_ip, spine_name, spine_port, spine_as) = if i == 1 {
                (0, 1, 2, "spine1", "Ethernet1/1", 65101)
            } else {
                (8, 10, 9, "spine2", "Ethernet1/2", 65102)
            };
            let name = format!("leaf{i}");
            let config = format!(
                "hostname {name}
feature bgp
feature nv overlay
nv overlay evpn
vlan 500
  vn-segment 50000
vrf context TENANT
  vni 50000
  rd auto
  address-family ipv4 unicast
    route-target both 65000:50000 evpn
interface nve1
  no shutdown
  host-reachability protocol bgp
  source-interface loopback0
  member vni 50000 associate-vrf
interface Vlan500
  no shutdown
  vrf member TENANT
  ip forward
interface Ethernet1/1
  no switchport
  ip address 198.51.100.{local}/30
  no shutdown
interface loopback0
  ip address 192.0.2.{i}/32
interface loopback1
  vrf member TENANT
  ip address 10.{i}.0.1/32
ip access-list UNRELATED
  10 permit ip any any
router bgp 6500{i}
  router-id 192.0.2.{i}
  address-family ipv4 unicast
    network 192.0.2.{i}/32
  address-family l2vpn evpn
  neighbor 198.51.100.{peer_ip}
    remote-as {spine_as}
    address-family ipv4 unicast
  neighbor 192.0.2.{other}
    remote-as 6500{other}
    update-source loopback0
    ebgp-multihop {ttl}
    address-family l2vpn evpn
      send-community extended
  vrf TENANT
    address-family ipv4 unicast
      network 10.{i}.0.1/32
      advertise l2vpn evpn
"
            );
            let routes = vec![
                route(
                    &name,
                    1,
                    "default",
                    &format!("198.51.100.{net}/30"),
                    "direct",
                    None,
                    "Ethernet1/1",
                ),
                route(
                    &name,
                    2,
                    "default",
                    &format!("198.51.100.{local}/32"),
                    "local",
                    None,
                    "Ethernet1/1",
                ),
                route(
                    &name,
                    3,
                    "default",
                    &format!("192.0.2.{i}/32"),
                    "local",
                    None,
                    "loopback0",
                ),
                route(
                    &name,
                    4,
                    "default",
                    &format!("192.0.2.{other}/32"),
                    &format!("bgp-6500{i}"),
                    Some(&format!("198.51.100.{peer_ip}")),
                    "Ethernet1/1",
                ),
                route(
                    &name,
                    5,
                    "TENANT",
                    &format!("10.{i}.0.1/32"),
                    "local",
                    None,
                    "loopback1",
                ),
            ];
            let ifaces = serde_json::json!({"TABLE_interface":{"ROW_interface":[
                {"interface":"Ethernet1/1","state":"up","admin_state":"up","eth_mode":"routed"},
                {"interface":"loopback0","state":"up","admin_state":"up"},
                {"interface":"loopback1","state":"up","admin_state":"up"},
                {"interface":"Vlan500","svi_admin_state":"up","svi_line_proto":"up"},
                {"interface":"nve1","state":"up","admin_state":"up"}
            ]}});
            let nve_vnis = serde_json::json!({"TABLE_nve_vni":{"ROW_nve_vni":[
                {"if-name":"nve1","vni":"50000","vni-state":"Up"}
            ]}});
            let nve_peers = serde_json::json!({"TABLE_nve_peers":{"ROW_nve_peers":[
                {"if-name":"nve1","peer-ip":format!("192.0.2.{other}"),"peer-state":"Up","router-mac":format!("0000.5e00.537{other}")}
            ]}});
            let lldp = serde_json::json!({"TABLE_nbor_detail":{"ROW_nbor_detail":[{
                "l_port_id":"Ethernet1/1","port_id":spine_port,"sys_name":spine_name
            }]}});
            let version = serde_json::json!({"host_name": name});
            Input::Nxos {
                name: name.clone(),
                file: format!("{name}/config"),
                config: config.into_bytes(),
                sections: BTreeMap::from([
                    (
                        "interfaces".into(),
                        (
                            ifaces.to_string().into_bytes(),
                            format!("{name}/interfaces"),
                        ),
                    ),
                    (
                        "nve_vnis".into(),
                        (
                            nve_vnis.to_string().into_bytes(),
                            format!("{name}/nve_vnis"),
                        ),
                    ),
                    (
                        "nve_peers".into(),
                        (
                            nve_peers.to_string().into_bytes(),
                            format!("{name}/nve_peers"),
                        ),
                    ),
                    (
                        "lldp".into(),
                        (lldp.to_string().into_bytes(), format!("{name}/lldp")),
                    ),
                    (
                        "version".into(),
                        (version.to_string().into_bytes(), format!("{name}/version")),
                    ),
                ]),
                collected: Collected {
                    routes,
                    links: vec![
                        link(&name, 1, "Ethernet1/1", &format!("00:00:5e:00:53:1{i}")),
                        link(&name, 2, "Vlan500", &format!("00:00:5e:00:53:7{i}")),
                    ],
                    ..Collected::default()
                },
            }
        };
        let spine = |i: usize| {
            let name = format!("spine{i}");
            let (
                e1_net,
                e1_ip,
                e1_peer,
                e1_as,
                e1_sys,
                e1_port,
                e2_net,
                e2_ip,
                e2_peer,
                e2_as,
                e2_sys,
                e2_port,
            ) = if i == 1 {
                (
                    0,
                    2,
                    1,
                    65001,
                    "leaf1",
                    "Ethernet1/1",
                    4,
                    5,
                    6,
                    65102,
                    "spine2",
                    "Ethernet1/1",
                )
            } else {
                (
                    4,
                    6,
                    5,
                    65101,
                    "spine1",
                    "Ethernet1/2",
                    8,
                    9,
                    10,
                    65002,
                    "leaf2",
                    "Ethernet1/1",
                )
            };
            let cfg = format!(
                "hostname {name}
feature bgp
interface Ethernet1/1
  no switchport
  ip address 198.51.100.{e1_ip}/30
  no shutdown
interface Ethernet1/2
  no switchport
  ip address 198.51.100.{e2_ip}/30
  no shutdown
interface loopback0
  ip address 192.0.2.1{i}/32
router bgp 6510{i}
  router-id 192.0.2.1{i}
  address-family ipv4 unicast
  neighbor 198.51.100.{e1_peer}
    remote-as {e1_as}
    address-family ipv4 unicast
  neighbor 198.51.100.{e2_peer}
    remote-as {e2_as}
    address-family ipv4 unicast
"
            );
            let routes = vec![
                route(
                    &name,
                    1,
                    "default",
                    &format!("198.51.100.{e1_net}/30"),
                    "direct",
                    None,
                    "Ethernet1/1",
                ),
                route(
                    &name,
                    2,
                    "default",
                    &format!("198.51.100.{e1_ip}/32"),
                    "local",
                    None,
                    "Ethernet1/1",
                ),
                route(
                    &name,
                    3,
                    "default",
                    &format!("198.51.100.{e2_net}/30"),
                    "direct",
                    None,
                    "Ethernet1/2",
                ),
                route(
                    &name,
                    4,
                    "default",
                    &format!("198.51.100.{e2_ip}/32"),
                    "local",
                    None,
                    "Ethernet1/2",
                ),
                route(
                    &name,
                    5,
                    "default",
                    &format!("192.0.2.1{i}/32"),
                    "local",
                    None,
                    "loopback0",
                ),
            ];
            let ifaces = serde_json::json!({"TABLE_interface":{"ROW_interface":[
                {"interface":"Ethernet1/1","state":"up","admin_state":"up","eth_mode":"routed"},
                {"interface":"Ethernet1/2","state":"up","admin_state":"up","eth_mode":"routed"},
                {"interface":"loopback0","state":"up","admin_state":"up"}
            ]}});
            let lldp = serde_json::json!({"TABLE_nbor_detail":{"ROW_nbor_detail":[
                {"l_port_id":"Ethernet1/1","port_id":e1_port,"sys_name":e1_sys},
                {"l_port_id":"Ethernet1/2","port_id":e2_port,"sys_name":e2_sys}
            ]}});
            let version = serde_json::json!({"host_name": name});
            Input::Nxos {
                name: name.clone(),
                file: format!("{name}/config"),
                config: cfg.into_bytes(),
                sections: BTreeMap::from([
                    (
                        "interfaces".into(),
                        (
                            ifaces.to_string().into_bytes(),
                            format!("{name}/interfaces"),
                        ),
                    ),
                    (
                        "lldp".into(),
                        (lldp.to_string().into_bytes(), format!("{name}/lldp")),
                    ),
                    (
                        "version".into(),
                        (version.to_string().into_bytes(), format!("{name}/version")),
                    ),
                ]),
                collected: Collected {
                    routes,
                    links: vec![
                        link(&name, 1, "Ethernet1/1", &format!("00:00:5e:00:53:2{i}")),
                        link(&name, 2, "Ethernet1/2", &format!("00:00:5e:00:53:3{i}")),
                    ],
                    ..Collected::default()
                },
            }
        };
        vec![leaf(1), leaf(2), spine(1), spine(2)]
    };

    let make_tables = || {
        let mut tables = BTreeMap::new();
        for (dev, underlay_peer, underlay_as, evpn_peer, evpn_as) in [
            ("leaf1", "198.51.100.2", "65101", "192.0.2.2", "65002"),
            ("leaf2", "198.51.100.9", "65102", "192.0.2.1", "65001"),
        ] {
            let summary = serde_json::json!({"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default","TABLE_neighbor":{"ROW_neighbor":[
                {"neighbor-id":underlay_peer,"remoteas":underlay_as,"state":"Established"},
                {"neighbor-id":evpn_peer,"remoteas":evpn_as,"state":"Established"}
            ]}}]}});
            tables.insert(
                dev.to_string(),
                BTreeMap::from([(
                    rsim_ingest::bgp::SESSIONS.to_string(),
                    Section::Fresh(
                        summary.to_string().into_bytes(),
                        format!("{dev}/bgp_sessions"),
                    ),
                )]),
            );
        }
        for (dev, p1, as1, p2, as2) in [
            ("spine1", "198.51.100.1", "65001", "198.51.100.6", "65102"),
            ("spine2", "198.51.100.5", "65101", "198.51.100.10", "65002"),
        ] {
            let summary = serde_json::json!({"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default","TABLE_neighbor":{"ROW_neighbor":[
                {"neighbor-id":p1,"remoteas":as1,"state":"Established"},
                {"neighbor-id":p2,"remoteas":as2,"state":"Established"}
            ]}}]}});
            tables.insert(
                dev.to_string(),
                BTreeMap::from([(
                    rsim_ingest::bgp::SESSIONS.to_string(),
                    Section::Fresh(
                        summary.to_string().into_bytes(),
                        format!("{dev}/bgp_sessions"),
                    ),
                )]),
            );
        }
        tables
    };

    // Patching an unrelated config stanza on leaf1 must keep the 3-hop
    // BGP-underlay EVPN session up when ebgp-multihop 3 fits, and reject it
    // when ebgp-multihop 2 cannot cross spine1 and spine2.
    for (ttl, expected_up) in [(3u8, true), (2u8, false)] {
        let inputs = || make_inputs(ttl);
        let tables = make_tables();
        let snapshot = assemble_with(inputs(), &tables);
        let twin = snapshot.builder.build().unwrap();
        let base = estate::assemble_base(inputs(), &tables, &twin).unwrap();
        let hashes = BTreeMap::new();
        let layers = [Layer::Source(
            rsim_ingest::scenario::SourcePatch::PatchStanza {
                device: "leaf1".into(),
                section: "config".into(),
                path: vec![rsim_ingest::scenario::Step::new("interface loopback1")],
                op: rsim_ingest::scenario::StanzaOp::Set(
                    "interface loopback1\n  vrf member TENANT\n  ip address 10.1.0.1/32\n  description unrelated"
                        .into(),
                ),
            },
        )];
        let full = estate::assemble_scenario(inputs(), &tables, &hashes, &layers).unwrap();
        let held = estate::assemble_scenario_on(&base, &twin, inputs(), &tables, &hashes, &layers)
            .unwrap();
        assert!(delta::same(&full, &held, &twin).is_some());
        for e in [full, held] {
            let g = gaps(&e);
            assert!(
                !g.iter()
                    .any(|s| s.contains("ebgp-multihop") || s.contains("transport")),
                "ttl={ttl} links={:?} notes={:?} unexpected gaps: {g:?}",
                e.links,
                e.notes,
            );
            let bgp = e.bgp_routing.as_ref().unwrap();
            let evpn_up = bgp.input.sessions.iter().any(|s| {
                (s.a.device == "leaf1" && s.b.device == "leaf2")
                    || (s.a.device == "leaf2" && s.b.device == "leaf1")
            });
            assert_eq!(evpn_up, expected_up, "ttl={ttl}");
            let tenant = bgp
                .installed
                .get(&("leaf1".to_string(), "TENANT".to_string()));
            let has_remote_tenant =
                tenant.is_some_and(|v| v.routes.keys().any(|p| p.to_string() == "10.2.0.1/32"));
            assert_eq!(
                has_remote_tenant, expected_up,
                "ttl={ttl} installed={:?} gaps={g:?}",
                bgp.installed,
            );
            assert!(
                tenant.is_none_or(|v| v.unknown.is_empty()),
                "ttl={ttl} unexpected unknown tenant routes: {:?}",
                tenant.map(|v| &v.unknown),
            );
            assert!(
                bgp.installed
                    .get(&("leaf1".to_string(), "default".to_string()))
                    .is_none_or(|v| v.unknown.is_empty()),
                "ttl={ttl} unexpected unknown default routes: {:?}",
                bgp.installed
                    .get(&("leaf1".to_string(), "default".to_string()))
                    .map(|v| &v.unknown),
            );
        }
    }
}
