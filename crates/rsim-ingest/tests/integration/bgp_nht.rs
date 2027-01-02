//! FRR next-hop tracking distinguishes a TCP path from active initiation.
use rsim_ingest::{
    bgp,
    control::SessionState,
    estate::{self, Input},
    scenario::{Layer, SourcePatch},
};
use rsim_ingest::{classify, read_json, route_tables::RouteTables, vyos};
use serde_json::json;
use std::collections::BTreeMap;

#[test]
fn vyos_nht_records_only_known_family_and_vrf_options() {
    for named_vrf in [false, true] {
        for key in ["ip", "ipv6"] {
            let mut cfg = json!({"system":{"frr":{"profile":"traditional"}},"vrf":{"name":{"RED":{"table":"100"}}}});
            let path = if named_vrf {
                vec!["vrf", "name", "RED", key, "nht"]
            } else {
                vec!["system", key, "nht"]
            };
            let mut root = &mut cfg;
            for k in &path {
                root = &mut root[*k];
            }
            *root = json!({"no-resolve-via-default":{}});
            for unknown in [false, true] {
                let mut input = cfg.clone();
                if unknown {
                    let mut nht = &mut input;
                    for k in &path {
                        nht = &mut nht[*k];
                    }
                    nht["unrecognised-setting"] = json!({});
                }
                let doc = read_json(input.to_string().as_bytes()).unwrap();
                let table = vyos::table(&RouteTables::uniform(true, vyos::dynamic_vrfs(&doc)));
                let covered = classify(&doc, &table);
                let parsed = vyos::read(&doc);
                let option = doc
                    .root
                    .at(&path)
                    .unwrap()
                    .get("no-resolve-via-default")
                    .unwrap();
                for vrf in ["default", "RED", "BLUE"] {
                    for ipv6 in [false, true] {
                        let applies = vrf == (if named_vrf { "RED" } else { "default" })
                            && ipv6 == (key == "ipv6");
                        let span = parsed.nht_suppression(vrf, ipv6);
                        assert_eq!(
                            span.map(|s| (s.first, s.last)),
                            applies.then_some((option.first_line, option.last_line))
                        );
                        assert_eq!(parsed.nht_via_default(vrf, ipv6), !applies);
                    }
                }
                assert!(
                    parsed.read.contains(&option.first_line),
                    "{input} {covered:?}"
                );
                assert!(vyos::unread(&doc, &table, &parsed.read).is_empty());
                if unknown {
                    let other = doc
                        .root
                        .at(&path)
                        .unwrap()
                        .get("unrecognised-setting")
                        .unwrap();
                    assert!(
                        covered
                            .at
                            .iter()
                            .any(|(start, end, _)| (*start, *end)
                                == (other.first_line, other.last_line)),
                        "{input} {covered:?}"
                    );
                } else {
                    assert!(covered.unhandled.is_empty(), "{input} {covered:?}");
                }
            }
        }
    }
}

fn pair(
    profile: &str,
    ipv6: bool,
    blocked: Option<bool>,
    specific: bool,
    shut: bool,
) -> Vec<Input> {
    use rsim_ingest::collected::{Collected, RouteRow, row_span};
    let mut devices = Vec::new();
    for n in [1, 2] {
        let name = format!("r{n}");
        let far = 3 - n;
        let (family, code, zero, point, link, local, peer, gate, segment, lan, origin) = if ipv6 {
            (
                "ipv6-unicast",
                "route6",
                "::/0",
                128,
                "2001:db8:1::/64",
                format!("2001:db8:2::{n}"),
                format!("2001:db8:2::{far}"),
                format!("2001:db8:1::{far}"),
                format!("2001:db8:1::{n}/64"),
                format!("2001:db8:{n}0::1/64"),
                format!("2001:db8:{n}0::/64"),
            )
        } else {
            (
                "ipv4-unicast",
                "route",
                "0.0.0.0/0",
                32,
                "192.0.2.0/30",
                format!("192.0.2.1{n}"),
                format!("192.0.2.1{far}"),
                format!("192.0.2.{far}"),
                format!("192.0.2.{n}/30"),
                if n == 1 {
                    "198.51.100.1/24"
                } else {
                    "203.0.113.1/24"
                }
                .to_string(),
                if n == 1 {
                    "198.51.100.0/24"
                } else {
                    "203.0.113.0/24"
                }
                .to_string(),
            )
        };
        let mut cfg = json!({
            "system":{"frr":{"profile":profile}},
            "interfaces":{"ethernet":{"eth0":{"address":[segment]},"eth1":{"address":[lan]}},"loopback":{"lo":{"address":[format!("{local}/{point}")]}}},
            "protocols":{
              "static":{(code):{(zero):{"next-hop":{(&gate):{}}}}},
              "bgp":{"system-as":"64500","parameters":{"router-id":format!("192.0.2.1{n}")},
              "address-family":{(family):{"network":{(&origin):{}}}},
              "neighbor":{(&peer):{"remote-as":"64500","update-source":local,"address-family":{(family):{}}}}}
            }
        });
        if shut {
            cfg["protocols"]["bgp"]["neighbor"][&peer]["shutdown"] = json!({});
        }
        if let Some(v6) = blocked {
            cfg["system"][if v6 { "ipv6" } else { "ip" }]["nht"] =
                json!({"no-resolve-via-default":{}});
        }
        let mut entries = vec![
            (link.to_string(), "connected", None, "eth0"),
            (format!("{local}/{point}"), "connected", None, "lo"),
            (origin, "connected", None, "eth1"),
            (zero.to_string(), "static", Some(gate.as_str()), "eth0"),
        ];
        if specific {
            let key = format!("{peer}/{point}");
            cfg["protocols"]["static"][code][&key] = json!({"next-hop":{(&gate):{}}});
            entries.push((key, "static", Some(gate.as_str()), "eth0"));
        }
        let routes = entries
            .into_iter()
            .enumerate()
            .map(|(i, (prefix, protocol, hop, interface))| RouteRow {
                vrf: "default".into(),
                prefix: prefix.as_str().into(),
                protocol: protocol.into(),
                selected: true,
                next_hop: hop.map(Into::into),
                interface: Some(interface.into()),
                kind: None,
                active: None,
                span: row_span(&name, "routes", "b1", i as u64),
                distance: None,
                metric: None,
            })
            .collect();
        devices.push(Input::Vyos {
            file: format!("{name}/config"),
            name,
            config: cfg.to_string().into_bytes(),
            collected: Collected {
                routes,
                ..Collected::default()
            },
        });
    }
    devices
}

fn activate(
    inputs: Vec<Input>,
    enabled: Vec<Input>,
    tables: &BTreeMap<String, bgp::SessionSections>,
) -> [estate::Estate; 2] {
    let twin = estate::assemble_with(inputs.clone(), tables)
        .builder
        .build()
        .unwrap();
    let base = estate::assemble_base(inputs.clone(), tables, &twin).unwrap();
    let hashes = BTreeMap::from([
        (("r1".into(), "config".into()), "original".into()),
        (("r2".into(), "config".into()), "original".into()),
    ]);
    let layers: Vec<_> = enabled
        .into_iter()
        .map(|input| {
            let Input::Vyos { name, config, .. } = input else {
                unreachable!()
            };
            Layer::Source(SourcePatch::ReplaceSection {
                device: name,
                section: "config".into(),
                base_blob_hash: "original".into(),
                text: String::from_utf8(config).unwrap(),
            })
        })
        .collect();
    let full = estate::assemble_scenario(inputs.clone(), tables, &hashes, &layers).unwrap();
    let held =
        estate::assemble_scenario_on(&base, &twin, inputs, tables, &hashes, &layers).unwrap();
    assert!(rsim_test_support::delta::same(&full, &held, &twin).is_some());
    [full, held]
}

#[test]
fn vyos_nht_new_peer_needs_default_tracking_or_a_specific_route() {
    for ipv6 in [false, true] {
        for (profile, blocked, specific, up) in [
            ("traditional", None, false, true),
            ("datacenter", None, true, true),
            ("datacenter", None, false, false),
            ("traditional", Some(ipv6), false, false),
            ("traditional", Some(!ipv6), false, true),
            ("traditional", Some(ipv6), true, true),
        ] {
            let inputs = pair(profile, ipv6, blocked, specific, true);
            let enabled = pair(profile, ipv6, blocked, specific, false);
            let answers = activate(inputs, enabled, &BTreeMap::new()).map(|e| {
                use rsim_core::{Header, PROTO_TCP, Verdict};
                use rsim_engine::{Executor, Query};
                let b = e.bgp_routing.as_ref().unwrap();
                assert_eq!(
                    b.input.sessions.len(),
                    usize::from(up),
                    "{profile} {ipv6} {blocked:?} {specific} {:?} {:?}",
                    b.gaps,
                    b.input.sessions
                );
                let wanted = if ipv6 {
                    "2001:db8:20::/64"
                } else {
                    "203.0.113.0/24"
                };
                let route = b
                    .installed
                    .get(&("r1".into(), "default".into()))
                    .is_some_and(|r| r.routes.keys().any(|p| p.to_string() == wanted));
                assert_eq!(
                    route, up,
                    "{profile} {ipv6} {blocked:?} {specific} {:?}",
                    b.gaps
                );
                let (src, dst, default, gateway) = if ipv6 {
                    (
                        "2001:db8:10::11",
                        "2001:db8:20::11",
                        "::/0",
                        "2001:db8:1::2",
                    )
                } else {
                    ("198.51.100.11", "203.0.113.11", "0.0.0.0/0", "192.0.2.2")
                };
                let expected = if up { wanted } else { default };
                let t = e.builder.build().unwrap();
                let h = Header::request(src.parse().unwrap(), dst.parse().unwrap(), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443);
                let answer = Executor::new(&t)
                    .run(&Query::path(&t, &h).with_ingress("r1", "eth1"))
                    .unwrap();
                assert!(answer.branch_count() > 0);
                for (i, branch) in answer.branches().enumerate() {
                    let step = branch
                        .steps
                        .iter()
                        .find(|s| s.function.as_str() == "r1/route")
                        .unwrap_or_else(|| {
                            panic!("{profile} {ipv6} {blocked:?} {specific} {branch:?}")
                        });
                    assert!(
                        step.reason.detail.contains(expected),
                        "{profile} {ipv6} {blocked:?} {specific} {step:?}"
                    );
                    assert!(
                        step.reason
                            .detail
                            .contains(&format!("via {gateway} on eth0")),
                        "{step:?}"
                    );
                    // No ARP or ND observation was supplied for the gateway.
                    assert!(matches!(branch.verdict, Verdict::Unknown(r) if r.code==rsim_core::ReasonCode::IncompleteTable && r.detail.contains(gateway)), "{branch:?}");
                    assert!(answer.reply_of(i).is_none());
                }
                answer
            });
            rsim_test_support::delta::same_path(&answers[0], &answers[1]);
            if profile == "traditional" && blocked.is_none() {
                use rsim_core::{Header, PROTO_TCP, Verdict};
                use rsim_engine::{Executor, Query};
                use rsim_ingest::collected::{LinkRow, NeighbourRow, row_span};
                let (src, dst, gate) = if ipv6 {
                    ("2001:db8:10::11", "2001:db8:20::11", "2001:db8:1::2")
                } else {
                    ("198.51.100.11", "203.0.113.11", "192.0.2.2")
                };
                let mut bound = pair(profile, ipv6, blocked, specific, true);
                let Input::Vyos { collected, .. } = &mut bound[0] else {
                    unreachable!()
                };
                collected.links.push(LinkRow {
                    interface: "eth0".into(),
                    mac: Some("00:00:5e:00:53:11".into()),
                    admin_up: Some(true),
                    oper_state: Some("UP".into()),
                    parent: None,
                    vlan: None,
                    span: row_span("r1", "links", "b1", 0),
                });
                collected.neighbours.push(NeighbourRow {
                    interface: "eth0".into(),
                    ip: gate.into(),
                    mac: Some("00:00:5e:00:53:12".into()),
                    state: Some("REACHABLE".into()),
                    span: row_span("r1", "neighbours", "b1", 0),
                });
                let [e, _] = activate(
                    bound,
                    pair(profile, ipv6, blocked, specific, false),
                    &BTreeMap::new(),
                );
                let t = e.builder.build().unwrap();
                let h = Header::request(src.parse().unwrap(), dst.parse().unwrap(), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443)
                    .with_tcp_flags(2);
                let a = Executor::new(&t)
                    .run(&Query::path(&t, &h).with_ingress("r1", "eth1"))
                    .unwrap();
                assert_eq!(a.branch_count(), 1, "{a:?}");
                let branch = a.branches().next().unwrap();
                assert!(
                    matches!(branch.verdict,Verdict::Unknown(r) if r.code==rsim_core::ReasonCode::NoLink&&r.detail.contains("eth0")),
                    "{:?}",
                    branch.verdict
                );
                let hop = branch
                    .steps
                    .iter()
                    .find(|s| s.function.as_str() == "r1/nexthop")
                    .unwrap();
                assert!(hop.reason.detail.contains(gate), "{:?}", hop.reason);
                assert_eq!(
                    hop.output.witness().unwrap().current.dst_mac,
                    rsim_core::FieldValue::Known("00:00:5e:00:53:12".parse().unwrap())
                );
            }
        }
    }
}

#[test]
fn an_established_session_proves_base_transport_across_unmapped_gateways() {
    // Both routers use an uncollected transit router, each on a distinct
    // /30. The two defaults alone cannot show what the transit router does.
    let mut inputs = pair("traditional", false, None, false, false);
    let Input::Vyos {
        config, collected, ..
    } = &mut inputs[1]
    else {
        unreachable!()
    };
    let mut cfg: serde_json::Value = serde_json::from_slice(config).unwrap();
    cfg["interfaces"]["ethernet"]["eth0"]["address"] = json!(["192.0.2.6/30"]);
    cfg["protocols"]["static"]["route"]["0.0.0.0/0"]["next-hop"] = json!({"192.0.2.5": {}});
    *config = cfg.to_string().into_bytes();
    collected.routes[0].prefix = "192.0.2.4/30".into();
    collected.routes[3].next_hop = Some("192.0.2.5".into());
    let mut tables = BTreeMap::new();
    for (device, peer) in [("r1", "192.0.2.12"), ("r2", "192.0.2.11")] {
        let summary =
            json!({"ipv4Unicast":{"peers":{(peer):{"remoteAs":64500,"state":"Established"}}}});
        tables.insert(
            device.to_string(),
            BTreeMap::from([(
                bgp::SESSIONS.into(),
                bgp::Collected::Fresh(
                    summary.to_string().into_bytes(),
                    format!("{device}/bgp_sessions"),
                ),
            )]),
        );
    }
    for observed in [true, false] {
        let sections = if observed {
            tables.clone()
        } else {
            BTreeMap::new()
        };
        let base = estate::assemble_with(inputs.clone(), &sections);
        let (noop, held) = rsim_test_support::delta::held_scenario(
            inputs.clone(),
            &sections,
            &BTreeMap::new(),
            &[],
        )
        .unwrap();
        assert!(held.is_some());
        for estate in [base, noop] {
            let routing = estate.bgp_routing.as_ref().unwrap();
            assert_eq!(
                routing.input.sessions.len(),
                usize::from(observed),
                "{:?}",
                routing.gaps
            );
            assert_eq!(estate.control.sessions.len(), 2);
            for row in &estate.control.sessions {
                if observed {
                    assert_eq!(row.state, SessionState::Up, "{row:?}");
                } else {
                    assert_eq!(row.state, SessionState::Unknown, "{row:?}");
                    assert!(row.cause.contains("transport"), "{row:?}");
                }
            }
        }
    }
}

#[test]
fn vyos_nht_malformed_configuration_is_not_a_valid_profile_default() {
    for knob in [
        json!("bad"),
        json!({"nht":"bad"}),
        json!({"nht":{"no-resolve-via-default":"bad"}}),
    ] {
        let cfg = json!({"system":{"ip":knob}});
        let doc = read_json(cfg.to_string().as_bytes()).unwrap();
        let table = vyos::table(&RouteTables::uniform(true, vyos::dynamic_vrfs(&doc)));
        let covered = classify(&doc, &table);
        let mut parsed = vyos::read(&doc);
        vyos::config::set_unhandled(&mut parsed, &covered.at);
        assert!(parsed.invalid_nht_for("default", false).is_some());
        assert!(!parsed.nht_via_default("default", false));
        assert!(parsed.nht_via_default("default", true));
        assert!(parsed.nht_via_default("RED", false));
        assert!(
            parsed
                .device_unhandled
                .iter()
                .any(|(path, _)| path.contains("ip")),
            "{cfg} {parsed:?}"
        );
    }
}

#[test]
fn vyos_nht_one_active_side_cannot_prove_a_passive_open_or_erase_an_observation() {
    for ipv6 in [false, true] {
        let config = |shut| {
            let mut peers = pair("traditional", ipv6, Some(ipv6), false, shut);
            peers[1] = pair("traditional", ipv6, None, false, shut).remove(1);
            peers
        };
        for observed in [false, true] {
            let inputs = config(!observed);
            let mut tables = BTreeMap::new();
            if observed {
                for (name, far) in [("r1", 2), ("r2", 1)] {
                    let (family, peer) = if ipv6 {
                        ("ipv6Unicast", format!("2001:db8:2::{far}"))
                    } else {
                        ("ipv4Unicast", format!("192.0.2.1{far}"))
                    };
                    let summary = json!({(family):{"peers":{(peer):{"remoteAs":64500,"state":"Established"}}}});
                    tables.insert(
                        name.into(),
                        BTreeMap::from([(
                            bgp::SESSIONS.into(),
                            bgp::Collected::Fresh(
                                summary.to_string().into_bytes(),
                                format!("{name}/bgp_sessions"),
                            ),
                        )]),
                    );
                }
            }
            for e in activate(inputs, config(false), &tables) {
                assert_eq!(e.control.sessions.len(), 2, "{:?}", e.control.sessions);
                for s in &e.control.sessions {
                    if observed {
                        assert_eq!(s.state, SessionState::Up, "{s:?}");
                    } else {
                        assert_eq!(s.state, SessionState::Unknown, "{s:?}");
                        assert!(s.cause.contains("passive"), "{s:?}");
                    }
                }
            }
        }
    }
}

#[test]
fn vyos_nht_missing_ipv4_table_is_not_a_known_unreachable_peer() {
    let config = |shut| {
        let mut devices = pair("traditional", false, None, false, shut);
        let v6 = pair("traditional", true, None, false, shut);
        for (v4, extra) in devices.iter_mut().zip(v6) {
            let Input::Vyos {
                config, collected, ..
            } = v4
            else {
                unreachable!()
            };
            let Input::Vyos {
                config: other,
                collected: other_rows,
                ..
            } = extra
            else {
                unreachable!()
            };
            let mut cfg: serde_json::Value = serde_json::from_slice(config).unwrap();
            let extra: serde_json::Value = serde_json::from_slice(&other).unwrap();
            cfg["interfaces"]["ethernet"]["eth0"]["address"]
                .as_array_mut()
                .unwrap()
                .push(extra["interfaces"]["ethernet"]["eth0"]["address"][0].clone());
            *config = cfg.to_string().into_bytes();
            // The only observed table contains a known IPv6 link.
            // There is no evidence for absence of the IPv4 gateway.
            collected.routes = other_rows.routes.into_iter().take(1).collect();
        }
        devices
    };
    for e in activate(config(true), config(false), &BTreeMap::new()) {
        assert_eq!(e.control.sessions.len(), 2, "{:?}", e.control.sessions);
        for s in &e.control.sessions {
            assert_eq!(s.state, SessionState::Unknown, "{s:?}");
            let guard = &e.guard[&s.device];
            assert!(guard.iter().all(|r| !r.prefix.is_ipv4()), "{guard:?}");
            assert!(
                guard
                    .iter()
                    .any(|r| r.prefix.to_string() == "2001:db8:1::/64"
                        && r.category == rsim_guard::Category::Match),
                "{guard:?}"
            );
        }
    }
}

#[test]
fn vyos_nht_preserves_the_unhandled_system_family_with_the_exact_other_setting() {
    for family in ["ip", "ipv6"] {
        // IPv4 disable-forwarding is now modeled. Retain the unsupported
        // sibling alongside NHT on both families.
        let sibling = if family == "ip" {
            "unsupported-forwarding"
        } else {
            "disable-forwarding"
        };
        let cfg = json!({"system":{(family):{
            (sibling):{},
            "nht":{"no-resolve-via-default":{}}
        }}});
        let doc = read_json(cfg.to_string().as_bytes()).unwrap();
        let table = vyos::table(&RouteTables::uniform(true, vyos::dynamic_vrfs(&doc)));
        let coverage = classify(&doc, &table);
        let mut parsed = vyos::read(&doc);
        vyos::config::set_unhandled(&mut parsed, &coverage.at);
        let disabled = doc.root.at(&["system", family, sibling]).unwrap();
        assert_eq!(parsed.device_unhandled.len(), 1);
        let (path, lines) = &parsed.device_unhandled[0];
        assert_eq!(path, &format!("system/{family}"));
        assert_eq!(
            (lines.first, lines.last),
            (disabled.first_line, disabled.last_line)
        );
        assert!(!parsed.nht_via_default("default", family == "ipv6"));
    }
}

#[test]
fn vyos_nht_new_single_hop_external_peer_needs_connected_reachability() {
    for ipv6 in [false, true] {
        for (direct, option) in [
            (true, None),
            (false, Some("ebgp-multihop")),
            (false, Some("disable-connected-check")),
            (false, None),
        ] {
            let peers = |shut| {
                // Both loopbacks have a specific static route through the
                // directly connected link. Only the peer address changes.
                let mut inputs = pair("traditional", ipv6, None, true, shut);
                for (n, input) in (1..=2).zip(&mut inputs) {
                    let Input::Vyos { config, .. } = input else {
                        unreachable!()
                    };
                    let far = 3 - n;
                    let mut cfg: serde_json::Value = serde_json::from_slice(config).unwrap();
                    let bgp = &mut cfg["protocols"]["bgp"];
                    bgp["system-as"] = json!(format!("6450{n}"));
                    let mut peer = bgp["neighbor"]
                        .as_object()
                        .unwrap()
                        .keys()
                        .next()
                        .unwrap()
                        .clone();
                    let mut settings = bgp["neighbor"][&peer].take();
                    settings["remote-as"] = json!(format!("6450{far}"));
                    if direct {
                        let address = |i| {
                            if ipv6 {
                                format!("2001:db8:1::{i}")
                            } else {
                                format!("192.0.2.{i}")
                            }
                        };
                        peer = address(far);
                        settings["update-source"] = json!(address(n));
                    }
                    if let Some(key) = option {
                        settings[key] = if key == "ebgp-multihop" {
                            json!("2")
                        } else {
                            json!({})
                        };
                    }
                    bgp["neighbor"] = json!({(peer):settings});
                    *config = cfg.to_string().into_bytes();
                }
                inputs
            };
            for e in activate(peers(true), peers(false), &BTreeMap::new()) {
                let b = e.bgp_routing.as_ref().unwrap();
                if let Some(key) = option {
                    assert!(
                        b.gaps.values().flatten().any(|g| g.contains(key)),
                        "{key} {:?}",
                        b.gaps
                    );
                    continue;
                }
                assert_eq!(
                    b.input.sessions.len(),
                    usize::from(direct),
                    "{ipv6} {direct} {:?} {:?}",
                    b.input.sessions,
                    b.gaps
                );
                let wanted = if ipv6 {
                    "2001:db8:20::/64"
                } else {
                    "203.0.113.0/24"
                };
                let route = b
                    .installed
                    .get(&("r1".into(), "default".into()))
                    .is_some_and(|r| r.routes.keys().any(|p| p.to_string() == wanted));
                assert_eq!(route, direct, "{ipv6} {direct} {:?}", b.gaps);
                if !direct {
                    assert_eq!(e.control.sessions.len(), 2);
                    for s in &e.control.sessions {
                        assert_eq!(s.state, SessionState::Down, "{s:?}");
                        assert!(s.cause.contains("connected"), "{s:?}");
                    }
                }
            }
        }
    }
}

fn malformed_nht_pair(ipv6: bool, bad_v6: bool, shut: bool) -> Vec<Input> {
    let mut inputs = pair("traditional", ipv6, None, false, shut);
    for input in &mut inputs {
        let Input::Vyos { config, .. } = input else {
            unreachable!()
        };
        let mut cfg: serde_json::Value = serde_json::from_slice(config).unwrap();
        cfg["system"][if bad_v6 { "ipv6" } else { "ip" }]["nht"] =
            json!({"no-resolve-via-default":"invalid"});
        *config = cfg.to_string().into_bytes();
    }
    inputs
}

fn invalid_tracking(inputs: &[Input], vrf: &str, ipv6: bool, setting: &str) {
    assert_eq!(inputs.len(), 2);
    for input in inputs {
        let Input::Vyos { config, .. } = input else {
            unreachable!()
        };
        let doc = read_json(config).unwrap();
        let parsed = vyos::read(&doc);
        let family = if ipv6 { "ipv6" } else { "ip" };
        let [invalid] = parsed.invalid_nht.as_slice() else {
            panic!("{:?}", parsed.invalid_nht)
        };
        assert_eq!(invalid.0, vrf);
        assert_eq!(invalid.1, ipv6);
        assert!(invalid.2.contains(&format!("{family}/nht")), "{invalid:?}");
        let node = if vrf == "default" {
            doc.root.get("system").unwrap()
        } else {
            doc.root.at(&["vrf", "name", vrf]).unwrap()
        };
        let child = node.at(&[family, "nht", setting]).unwrap();
        assert_eq!(invalid.3.first, child.first_line);
    }
}

fn tracking_peers(e: &estate::Estate, ipv6: bool) {
    assert_eq!(e.control.sessions.len(), 2);
    for (device, far, peer) in [("r1", "r2", 2), ("r2", "r1", 1)] {
        let s = e
            .control
            .sessions
            .iter()
            .find(|s| s.device == device)
            .unwrap();
        assert_eq!(s.vrf, "default");
        assert_eq!(s.far.as_deref(), Some(far));
        assert_eq!(
            s.peer.to_string(),
            if ipv6 {
                format!("2001:db8:2::{peer}")
            } else {
                format!("192.0.2.1{peer}")
            }
        );
    }
}

#[test]
fn vyos_nht_malformed_default_rule_cannot_establish_both_initiators_are_blocked() {
    for ipv6 in [false, true] {
        let initial = malformed_nht_pair(ipv6, ipv6, true);
        let activated = malformed_nht_pair(ipv6, ipv6, false);
        invalid_tracking(&activated, "default", ipv6, "no-resolve-via-default");
        for e in activate(initial, activated, &BTreeMap::new()) {
            tracking_peers(&e, ipv6);
            for s in &e.control.sessions {
                assert_eq!(s.state, SessionState::Unknown, "{ipv6} {s:?}");
                assert!(
                    s.cause.contains("initiation") || s.cause.contains("tracking"),
                    "{s:?}"
                );
            }
        }
    }
}

#[test]
fn vyos_nht_malformed_default_rule_keeps_the_other_family_decidable() {
    use rsim_core::{Header, PROTO_TCP, Verdict};
    use rsim_engine::{Executor, Query};
    for ipv6 in [false, true] {
        let initial = malformed_nht_pair(ipv6, !ipv6, true);
        let activated = malformed_nht_pair(ipv6, !ipv6, false);
        let answers = activate(initial, activated, &BTreeMap::new()).map(|e| {
            let b = e.bgp_routing.as_ref().unwrap();
            assert_eq!(b.input.sessions.len(), 1, "{ipv6} {:?}", b.gaps);
            let (src, dst, wanted, gateway) = if ipv6 {
                (
                    "2001:db8:10::11",
                    "2001:db8:20::11",
                    "2001:db8:20::/64",
                    "2001:db8:1::2",
                )
            } else {
                (
                    "198.51.100.11",
                    "203.0.113.11",
                    "203.0.113.0/24",
                    "192.0.2.2",
                )
            };
            assert!(
                b.installed
                    .get(&("r1".into(), "default".into()))
                    .is_some_and(|r| r.routes.keys().any(|p| p.to_string() == wanted)),
                "{ipv6} {:?}",
                b.gaps
            );
            let t = e.builder.build().unwrap();
            let h = Header::request(src.parse().unwrap(), dst.parse().unwrap(), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(443);
            let a = Executor::new(&t)
                .run(&Query::path(&t, &h).with_ingress("r1", "eth1"))
                .unwrap();
            assert!(a.branch_count() > 0);
            for (i, branch) in a.branches().enumerate() {
                let step = branch
                    .steps
                    .iter()
                    .find(|s| s.function.as_str() == "r1/route")
                    .unwrap_or_else(|| panic!("{ipv6} {branch:?}"));
                assert!(
                    step.reason.detail.contains(wanted)
                        && step
                            .reason
                            .detail
                            .contains(&format!("via {gateway} on eth0")),
                    "{step:?}"
                );
                assert!(matches!(branch.verdict, Verdict::Unknown(r) if r.code==rsim_core::ReasonCode::IncompleteTable && r.detail.contains(gateway)));
                assert!(a.reply_of(i).is_none());
            }
            a
        });
        rsim_test_support::delta::same_path(&answers[0], &answers[1]);
    }
}

#[test]
fn vyos_nht_unknown_child_keeps_its_family_and_vrf_scope() {
    use rsim_core::{Header, PROTO_TCP};
    use rsim_engine::{Executor, Query};
    for ipv6 in [false, true] {
        for (named, same) in [(false, true), (false, false), (true, true)] {
            let peers = |shut| {
                let mut inputs = pair("traditional", ipv6, None, false, shut);
                let family = if ipv6 == same { "ipv6" } else { "ip" };
                for input in &mut inputs {
                    let Input::Vyos { config, .. } = input else {
                        unreachable!()
                    };
                    let mut cfg: serde_json::Value = serde_json::from_slice(config).unwrap();
                    let root = if named {
                        cfg["vrf"]["name"]["RED"] = json!({"table":"100"});
                        &mut cfg["vrf"]["name"]["RED"]
                    } else {
                        &mut cfg["system"]
                    };
                    root[family]["nht"] = json!({"unrecognised-setting":{}});
                    *config = cfg.to_string().into_bytes();
                }
                inputs
            };
            let activated = peers(false);
            invalid_tracking(
                &activated,
                if named { "RED" } else { "default" },
                ipv6 == same,
                "unrecognised-setting",
            );
            let cases = activate(peers(true), activated, &BTreeMap::new());
            if !named && same {
                for e in cases {
                    tracking_peers(&e, ipv6);
                    for s in &e.control.sessions {
                        assert_eq!(s.state, SessionState::Unknown, "{s:?}");
                        assert!(
                            s.cause.contains("initiation") || s.cause.contains("tracking"),
                            "{s:?}"
                        );
                    }
                }
                continue;
            }
            let answers = cases.map(|e| {
                let b = e.bgp_routing.as_ref().unwrap();
                assert_eq!(b.input.sessions.len(), 1, "{ipv6} {named} {:?}", b.gaps);
                let (src, dst, wanted) = if ipv6 {
                    ("2001:db8:10::11", "2001:db8:20::11", "2001:db8:20::/64")
                } else {
                    ("198.51.100.11", "203.0.113.11", "203.0.113.0/24")
                };
                let t = e.builder.build().unwrap();
                let h = Header::request(src.parse().unwrap(), dst.parse().unwrap(), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443);
                let a = Executor::new(&t)
                    .run(&Query::path(&t, &h).with_ingress("r1", "eth1"))
                    .unwrap();
                assert!(a.branch_count() > 0);
                for (i, branch) in a.branches().enumerate() {
                    let step = branch
                        .steps
                        .iter()
                        .find(|s| s.function.as_str() == "r1/route")
                        .unwrap_or_else(|| panic!("{ipv6} {named} {branch:?}"));
                    assert!(step.reason.detail.contains(wanted), "{step:?}");
                    let gateway=if ipv6 {"2001:db8:1::2"}else{"192.0.2.2"};
                    assert!(step.reason.detail.contains(&format!("via {gateway} on eth0")));
                    assert!(matches!(branch.verdict,rsim_core::Verdict::Unknown(r) if r.code==rsim_core::ReasonCode::IncompleteTable && r.detail.contains(gateway)));
                    assert!(a.reply_of(i).is_none());
                }
                a
            });
            rsim_test_support::delta::same_path(&answers[0], &answers[1]);
        }
    }
}

fn named_source(ipv6: bool, shut: bool, reverse: bool, case: &str) -> Vec<Input> {
    let mut inputs = pair("traditional", ipv6, None, true, shut);
    let Input::Vyos { config, .. } = &mut inputs[0] else {
        unreachable!()
    };
    let mut cfg: serde_json::Value = serde_json::from_slice(config).unwrap();
    let (peer, local, other, tied, dynamic) = if ipv6 {
        (
            "2001:db8:2::2",
            "2001:db8:2::1/128",
            "2001:db8:99::1/128",
            "2001:db8:2::/128",
            "dhcpv6",
        )
    } else {
        (
            "192.0.2.12",
            "192.0.2.11/32",
            "198.18.0.1/32",
            "192.0.2.10/32",
            "dhcp",
        )
    };
    cfg["protocols"]["bgp"]["neighbor"][peer]["update-source"] = json!("lo");
    let mut addresses = vec![
        json!(local),
        json!(if case == "tie" { tied } else { other }),
    ];
    match case {
        "dynamic" => addresses.push(json!(dynamic)),
        "missing" => addresses.push(json!({"unread":{}})),
        "partial" => addresses[1] = json!({"unread":{}}),
        "bad" => addresses.push(json!("192.0.2.5/500")),
        "unknown" => cfg["interfaces"]["loopback"]["lo"]["unknown-setting"] = json!({}),
        "disabled" => cfg["interfaces"]["loopback"]["lo"]["disable"] = json!({}),
        "vrf" => {
            cfg["vrf"]["name"]["RED"] = json!({"table":"100"});
            cfg["interfaces"]["loopback"]["lo"]["vrf"] = json!("RED");
        }
        "unique" | "tie" => {}
        _ => unreachable!(),
    }
    if reverse {
        addresses.reverse();
    }
    cfg["interfaces"]["loopback"]["lo"]["address"] = json!(addresses);
    *config = cfg.to_string().into_bytes();
    inputs
}

#[test]
fn vyos_named_update_source_needs_a_unique_common_bit_match() {
    use rsim_core::{Header, PROTO_TCP, Verdict};
    use rsim_engine::{Executor, Query};
    use rsim_ingest::links::AddressValue;
    for ipv6 in [false, true] {
        let (local, src, dst, wanted, gateway) = if ipv6 {
            (
                "2001:db8:2::1",
                "2001:db8:10::11",
                "2001:db8:20::11",
                "2001:db8:20::/64",
                "2001:db8:1::2",
            )
        } else {
            (
                "192.0.2.11",
                "198.51.100.11",
                "203.0.113.11",
                "203.0.113.0/24",
                "192.0.2.2",
            )
        };
        let local = local.parse::<std::net::IpAddr>().unwrap();
        for reverse in [false, true] {
            let make = |shut| named_source(ipv6, shut, reverse, "unique");
            let initial = make(true);
            let Input::Vyos { config, .. } = &initial[0] else {
                unreachable!()
            };
            let doc = read_json(config).unwrap();
            let lo = doc.root.at(&["interfaces", "loopback", "lo"]).unwrap();
            let expected =
                rsim_ingest::bgp_config::span("r1/config".into(), (lo.first_line, lo.last_line));
            let answers = activate(initial, make(false), &BTreeMap::new()).map(|e| {
                let fact = &e.bgp["r1"][0];
                assert_eq!(fact.local_address, Some(local), "{fact:?}");
                assert_eq!(fact.source_address, AddressValue::Known(local));
                assert!(fact.spans.contains(&expected), "{:?}", fact.spans);
                let b = e.bgp_routing.as_ref().unwrap();
                assert_eq!(b.input.sessions.len(), 1, "{:?}", b.gaps);
                let p = b.input.processes.iter().find(|p| p.device == "r1").unwrap();
                assert_eq!(
                    p.neighbors.values().next().unwrap().local_address,
                    Some(local)
                );
                let t = e.builder.build().unwrap();
                let h = Header::request(src.parse().unwrap(), dst.parse().unwrap(), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443);
                let a = Executor::new(&t)
                    .run(&Query::path(&t, &h).with_ingress("r1", "eth1"))
                    .unwrap();
                assert!(a.branch_count() > 0);
                for (i, b) in a.branches().enumerate() {
                    let route = b
                        .steps
                        .iter()
                        .find(|s| s.function.as_str() == "r1/route")
                        .unwrap();
                    assert!(route.reason.detail.contains(wanted), "{route:?}");
                    assert!(
                        route
                            .reason
                            .detail
                            .contains(&format!("via {gateway} on eth0")),
                        "{route:?}"
                    );
                    assert!(matches!(b.verdict, Verdict::Unknown(r) if r.code==rsim_core::ReasonCode::IncompleteTable && r.detail.contains(gateway)));
                    assert!(a.reply_of(i).is_none());
                }
                a
            });
            rsim_test_support::delta::same_path(&answers[0], &answers[1]);
        }
    }
}

#[test]
fn vyos_named_update_source_rejects_ties_and_incomplete_inventories() {
    use rsim_ingest::links::AddressValue;
    for ipv6 in [false, true] {
        for reverse in [false, true] {
            for case in [
                "tie", "dynamic", "unknown", "missing", "partial", "bad", "disabled", "vrf",
            ] {
                let e = estate::assemble(named_source(ipv6, false, reverse, case));
                let fact = &e.bgp["r1"][0];
                assert_eq!(fact.local_address, None, "{case} {fact:?}");
                assert!(
                    matches!(fact.source_address, AddressValue::Unknown(_)),
                    "{case} {fact:?}"
                );
                assert!(
                    e.bgp_routing.as_ref().unwrap().input.sessions.is_empty(),
                    "{case} {fact:?}"
                );
            }
        }
    }
}
