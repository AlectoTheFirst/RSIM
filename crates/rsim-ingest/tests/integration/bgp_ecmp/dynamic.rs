//! Observed peers of a passive listener use the same forwarding and
//! withdrawal paths as explicit neighbors.
use super::*;
use rsim_ingest::bgp::{Collected as Section, SESSIONS, SessionSections};

fn listener() -> Vec<Input> {
    let mut inputs = devices(false, false, false);
    let Input::Vyos { config, .. } = &mut inputs[0] else {
        unreachable!()
    };
    let mut v: serde_json::Value = serde_json::from_slice(config).unwrap();
    let bgp = &mut v["protocols"]["bgp"];
    bgp.as_object_mut().unwrap().remove("neighbor");
    bgp["peer-group"] = json!({"LAN":{"remote-as":"64499","address-family":{"ipv4-unicast":{}}}});
    bgp["listen"] = json!({"range":{"203.0.113.0/28":{"peer-group":"LAN"}}});
    *config = v.to_string().into_bytes();
    inputs
}

fn summary() -> BTreeMap<String, SessionSections> {
    let peer = json!({"remoteAs":64499,"state":"Established","pfxRcd":1});
    let v = json!({"default":{"ipv4Unicast":{"peers":{(A):peer,(B):peer}}}});
    BTreeMap::from([(
        "edge".into(),
        BTreeMap::from([(
            SESSIONS.into(),
            Section::Fresh(v.to_string().into_bytes(), "edge/bgp_sessions".into()),
        )]),
    )])
}

#[test]
fn dynamic_peers_survive_unrelated_loss_and_withdraw_individually() {
    let inputs = listener();
    let tables = summary();
    let snapshot = estate::assemble_with(inputs.clone(), &tables);
    guard(&snapshot, false);
    let twin = snapshot.builder.build().unwrap();
    gateway_packets(&twin, &[A, B], false);
    let base = estate::assemble_base(inputs.clone(), &tables, &twin).unwrap();
    for (change, best, hops) in [
        ("link-down edge:eth3", A, vec![A, B]),
        ("link-down edge:eth0", B, vec![B]),
        ("session-down bgp edge default 203.0.113.6", A, vec![A]),
    ] {
        let layers = [Layer::parse(change).unwrap()];
        let full =
            estate::assemble_scenario(inputs.clone(), &tables, &BTreeMap::new(), &layers).unwrap();
        let held = estate::assemble_scenario_on(
            &base,
            &twin,
            inputs.clone(),
            &tables,
            &BTreeMap::new(),
            &layers,
        )
        .unwrap();
        delta::same(&full, &held, &twin);
        delta::same_path(
            &packet(full, best, &hops, false),
            &packet(held, best, &hops, false),
        );
    }
}

#[test]
fn outside_peers_on_one_lan_are_independent_of_the_wan_vlan() {
    let v = json!({
        "interfaces":{"ethernet":{
            "eth0":{"address":["203.0.113.1/28"]},
            "eth2":{"vif":{"7":{"address":["192.0.2.1/30"]}}}
        }},
        "protocols":{"bgp":{
            "system-as":"64501","parameters":{"router-id":"192.0.2.10"},
            "peer-group":{"LAN":{"remote-as":"64499","address-family":{"ipv4-unicast":{}}}},
            "listen":{"range":{"203.0.113.0/28":{"peer-group":"LAN"}}},
            "address-family":{"ipv4-unicast":{"maximum-paths":{"ebgp":"2"}}}
        }}
    });
    let inputs = vec![Input::Vyos {
        name: "edge".into(),
        file: "edge/config".into(),
        config: v.to_string().into_bytes(),
        collected: routes(
            "edge",
            &[
                ("203.0.113.0/28", "connected", None, "eth0"),
                ("192.0.2.0/30", "connected", None, "eth2.7"),
                (PREFIX, "bgp", Some(A), "eth0"),
                (PREFIX, "bgp", Some(B), "eth0"),
            ],
        ),
    }];
    let mut tables = summary();
    let incomplete = estate::assemble_with(inputs.clone(), &tables);
    let unknown = incomplete.guard["edge"]
        .iter()
        .find(|r| r.prefix.to_string() == PREFIX)
        .unwrap();
    assert_eq!(unknown.category, Category::NotComputed);
    assert!(
        unknown.reason.contains("path attributes not collected"),
        "{unknown:?}"
    );
    let received = |hop| {
        json!({"received-routes":{"answer":{"receivedRoutes":{(PREFIX):{
            "network":PREFIX,"nextHop":hop,"path":"64499","origin":"IGP","metric":0,"weight":0,"community":{"string":"64499:1"}
        }},"totalPrefixCounter":1}},
        "routes":{"answer":{"numRoutes":1,"routes":{(PREFIX):[{
            "valid":true,"bestpath":hop==A,"path":"64499","origin":"IGP","nexthops":[{"ip":hop}],"metric":0,"weight":0,"community":{"string":"64499:1"}
        }]}}}})
    };
    let paths = json!({"default":{(A):received(A),(B):received(B)}});
    tables.get_mut("edge").unwrap().insert(
        rsim_ingest::bgp_routes::ROUTES.into(),
        Section::Fresh(paths.to_string().into_bytes(), "edge/bgp_routes".into()),
    );
    let snapshot = estate::assemble_with(inputs.clone(), &tables);
    let row = snapshot.guard["edge"]
        .iter()
        .find(|r| r.prefix.to_string() == PREFIX)
        .unwrap();
    assert_eq!(row.category, Category::Seeded, "{row:?}");
    let twin = snapshot.builder.build().unwrap();
    let base = estate::assemble_base(inputs.clone(), &tables, &twin).unwrap();
    for (port, keep) in [("eth2.7", true), ("eth0", false)] {
        let layers = [Layer::parse(&format!("link-down edge:{port}")).unwrap()];
        let full =
            estate::assemble_scenario(inputs.clone(), &tables, &BTreeMap::new(), &layers).unwrap();
        let held = estate::assemble_scenario_on(
            &base,
            &twin,
            inputs.clone(),
            &tables,
            &BTreeMap::new(),
            &layers,
        )
        .unwrap();
        delta::same(&full, &held, &twin);
        let b = full.bgp_routing.as_ref().unwrap();
        let prefix = PREFIX.parse().unwrap();
        let installed = b.installed.get(&("edge".into(), "default".into()));
        assert!(
            !installed.is_some_and(|i| i.unknown.contains(&prefix)),
            "{:?}",
            b.notes
        );
        assert_eq!(
            installed.and_then(|i| i.next_hops.get(&prefix)).cloned(),
            keep.then(|| BTreeSet::from([ip(A), ip(B)])),
            "{:?}",
            b.notes
        );
    }
}

#[test]
fn dynamic_identity_requires_a_unique_same_vrf_range_and_a_consistent_as() {
    for case in [
        "internal",
        "explicit",
        "overlap",
        "missing",
        "wrong-as",
        "other-vrf",
        "empty",
        "absent",
        "implicit",
    ] {
        let mut inputs = listener();
        inputs.truncate(1);
        let Input::Vyos { config, .. } = &mut inputs[0] else {
            unreachable!()
        };
        let mut v: serde_json::Value = serde_json::from_slice(config).unwrap();
        let bgp = &mut v["protocols"]["bgp"];
        bgp["system-as"] = json!("64499");
        bgp["peer-group"]["LAN"]["remote-as"] = json!("internal");
        bgp["peer-group"]["LAN"]["address-family"]["ipv4-unicast"] =
            json!({"route-reflector-client":{},"route-map":{"import":"FROM-LAN"}});
        match case {
            "explicit" => {
                bgp["neighbor"] =
                    json!({(A):{"remote-as":"64499","address-family":{"ipv4-unicast":{}}}})
            }
            "overlap" => bgp["listen"]["range"]["203.0.113.0/30"] = json!({"peer-group":"LAN"}),
            "missing" => bgp["listen"]["range"]["203.0.113.0/28"]["peer-group"] = json!("ABSENT"),
            "wrong-as" => bgp["peer-group"]["LAN"]["remote-as"] = json!("64500"),
            "implicit" => {
                bgp["peer-group"]["LAN"]
                    .as_object_mut()
                    .unwrap()
                    .remove("address-family");
            }
            _ => {}
        }
        *config = v.to_string().into_bytes();
        let mut tables = summary();
        match case {
            "absent" => tables.clear(),
            "other-vrf" | "empty" => {
                let name = if case == "empty" { "default" } else { "blue" };
                let peers = if case == "empty" {
                    json!({})
                } else {
                    json!({(A):{"state":"Established","remoteAs":64499}})
                };
                let data = json!({(name):{"ipv4Unicast":{"peers":peers}}});
                tables.get_mut("edge").unwrap().insert(
                    SESSIONS.into(),
                    Section::Fresh(data.to_string().into_bytes(), "sessions".into()),
                );
            }
            _ => {}
        }
        let e = estate::assemble_with(inputs, &tables);
        let build = e.bgp_routing.as_ref().unwrap();
        let p = &build.input.processes[0];
        let gap = build
            .gaps
            .values()
            .flatten()
            .any(|g| g.contains("listen range"));
        assert_eq!(
            gap,
            !matches!(case, "internal" | "explicit" | "empty"),
            "{case}: {:?}",
            build.gaps
        );
        assert_eq!(
            p.neighbors.contains_key(&ip(A)),
            matches!(case, "internal" | "explicit" | "implicit"),
            "{case}"
        );
        assert_eq!(
            p.neighbors.contains_key(&ip(B)),
            matches!(case, "internal" | "explicit" | "overlap" | "implicit"),
            "{case}"
        );
        for (addr, n) in &p.neighbors {
            let dynamic = case != "explicit" || *addr != ip(A);
            let inherited = dynamic && case != "implicit";
            if case == "implicit" {
                assert!(p.families(n).unwrap().is_empty());
            }
            assert_eq!(n.remote_as.0, 64499);
            assert_eq!(n.route_reflector_client, inherited);
            assert_eq!(n.import_policy.as_deref(), inherited.then_some("FROM-LAN"));
            let fact = e.bgp["edge"]
                .iter()
                .find(|f| f.peer.to_string() == addr.to_string())
                .unwrap();
            assert_eq!(n.spans.contains(&fact.sessions[0].span), dynamic);
            assert!(n.spans.contains(&fact.spans[0]));
        }
    }
}

#[test]
fn cisco_ranges_keep_their_own_policy_and_operational_source() {
    use rsim_ingest::bgp::VRF_SESSIONS;
    for (vendor, config, peer, asn) in [
        (
            "iosxe",
            "hostname edge
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
!
route-map IMPORT permit 10
!
router bgp 64500
 bgp router-id 192.0.2.1
 neighbor CLIENTS peer-group
 neighbor CLIENTS remote-as 64504
 neighbor CLIENTS update-source Loopback0
 bgp listen range 203.0.113.0/24 peer-group CLIENTS
 address-family ipv4
  neighbor CLIENTS activate
  neighbor CLIENTS route-map IMPORT in
 exit-address-family
!
end
",
            "203.0.113.7",
            64504,
        ),
        (
            "nxos",
            "hostname edge
feature bgp
interface loopback0
  ip address 192.0.2.1/32
route-map IMPORT permit 10
router bgp 64500
  router-id 192.0.2.1
  neighbor 192.0.2.0/24
    remote-as 64501
    update-source loopback0
    address-family ipv4 unicast
      route-map IMPORT in
",
            "192.0.2.2",
            64501,
        ),
        (
            "iosxr",
            "hostname edge
interface Loopback0
 ipv4 address 192.0.2.1 255.255.255.255
!
route-policy IMPORT
  pass
end-policy
!
router bgp 64500
 bgp router-id 192.0.2.1
 address-family ipv4 unicast
 !
 neighbor 192.0.2.0/24
  remote-as 64501
  update-source Loopback0
  address-family ipv4 unicast
   route-policy IMPORT in
  !
 !
!
end
",
            "192.0.2.2",
            64501,
        ),
    ] {
        let name = "edge".to_string();
        let file = "edge/config".to_string();
        let config = config.as_bytes().to_vec();
        let collected = Collected::default();
        let sections = BTreeMap::new();
        let input = match vendor {
            "iosxe" => Input::Iosxe {
                name,
                file,
                config,
                collected,
                sections,
            },
            "iosxr" => Input::Iosxr {
                name,
                file,
                config,
                collected,
                sections,
            },
            _ => Input::Nxos {
                name,
                file,
                config,
                collected,
                sections,
            },
        };
        let ext = if vendor == "nxos" { "json" } else { "txt" };
        let bytes = std::fs::read(format!(
            "{}/../rsim-collect/tests/fixtures/{vendor}/bgp_sessions.{ext}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let mut sections = SessionSections::from([(
            SESSIONS.into(),
            Section::Fresh(bytes, "edge/bgp_sessions".into()),
        )]);
        if vendor != "nxos" {
            sections.insert(
                VRF_SESSIONS.into(),
                Section::Fresh(vec![], "edge/bgp_vrf_sessions".into()),
            );
        }
        let e = estate::assemble_with(vec![input], &BTreeMap::from([("edge".into(), sections)]));
        let b = e.bgp_routing.as_ref().unwrap();
        let p = &b.input.processes[0];
        let n = p
            .neighbors
            .get(&ip(peer))
            .unwrap_or_else(|| panic!("{vendor}: {:?}", b.gaps));
        assert_eq!(n.remote_as.0, asn);
        assert_eq!(n.import_policy.as_deref(), Some("IMPORT"), "{vendor}");
        assert_eq!(n.local_address, Some(ip("192.0.2.1")));
        assert_eq!(p.neighbors.len(), 1);
        assert!(
            !b.gaps
                .values()
                .flatten()
                .any(|g| g.contains("listen range")),
            "{vendor}: {:?}",
            b.gaps
        );
    }
}

#[test]
fn the_ipv6_summary_of_one_peer_cannot_negotiate_ipv6_for_another() {
    let mut inputs = listener();
    let Input::Vyos { config, .. } = &mut inputs[0] else {
        unreachable!()
    };
    let mut v: serde_json::Value = serde_json::from_slice(config).unwrap();
    v["protocols"]["bgp"]["peer-group"]["LAN"]["address-family"]["ipv6-unicast"] = json!({});
    *config = v.to_string().into_bytes();
    for (present, missing) in [(A, B), (B, A)] {
        let mut tables = summary();
        let Section::Fresh(bytes, _) = tables.get_mut("edge").unwrap().get_mut(SESSIONS).unwrap()
        else {
            unreachable!()
        };
        let mut summary: serde_json::Value = serde_json::from_slice(bytes).unwrap();
        summary["default"]["ipv6Unicast"] =
            json!({"peers":{(present):{"remoteAs":64499,"state":"Established"}}});
        *bytes = summary.to_string().into_bytes();
        let snapshot = estate::assemble_with(inputs.clone(), &tables);
        guard(&snapshot, false);
        let b = snapshot.bgp_routing.as_ref().unwrap();
        let v6 = b
            .gaps
            .values()
            .flatten()
            .filter(|g| g.contains("ipv6-unicast"))
            .collect::<Vec<_>>();
        assert_eq!(v6.len(), 1, "{:?}", b.gaps);
        assert!(
            v6[0].contains(missing) && !v6[0].contains(present),
            "{v6:?}"
        );
        assert!(
            !b.gaps
                .values()
                .flatten()
                .any(|g| g.contains("ipv4-unicast"))
        );
        let process = b
            .input
            .processes
            .iter()
            .find(|p| p.device == "edge")
            .unwrap();
        for address in [present, missing] {
            let neighbor = &process.neighbors[&ip(address)];
            let fs = process.families(neighbor).unwrap();
            assert!(fs.contains(&rsim_routing::bgp::Family::Ipv4Unicast));
            assert!(fs.contains(&rsim_routing::bgp::Family::Ipv6Unicast));
            let fact = snapshot.bgp["edge"]
                .iter()
                .find(|f| f.peer.to_string() == address)
                .unwrap();
            let families = fact
                .sessions
                .iter()
                .filter(|s| s.established)
                .map(|s| s.family.as_deref().unwrap())
                .collect::<BTreeSet<_>>();
            assert_eq!(
                families,
                if address == present {
                    BTreeSet::from(["ipv4-unicast", "ipv6-unicast"])
                } else {
                    BTreeSet::from(["ipv4-unicast"])
                }
            );
        }
    }
}
