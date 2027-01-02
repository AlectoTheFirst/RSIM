//! Administrative edits should not overwrite separate family evidence.
use super::*;
use rsim_ingest::bgp::{SESSIONS, SESSIONS_IPV6};
use rsim_routing::bgp::Family;

mod policy_transport;

fn query(e: Estate) -> Answer {
    let twin = e.builder.build().unwrap();
    let packet = Header::request(ip("198.51.100.200"), ip("192.0.2.70"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(22);
    Executor::new(&twin)
        .run(&Query::path(&twin, &packet).with_ingress("x3", "TenGigE0/0/0/0"))
        .unwrap()
}

#[test]
fn a_static_transport_route_cannot_keep_a_lost_paired_source_alive() {
    let config=fixture("x1-config.txt").replace("router bgp 64502", "router static\n address-family ipv4 unicast\n  192.0.2.2/32 198.51.100.6\n !\n!\nrouter bgp 64502");
    let mut devices = inputs_with(&fixture("n1-config.txt"), &config);
    let Input::Iosxr { sections, .. } = &mut devices[1] else {
        unreachable!()
    };
    sections.get_mut("rib").unwrap().0 = fixture("x1-rib.txt")
        .replace("O    192.0.2.2/32 [110/11]", "S    192.0.2.2/32 [1/0]")
        .into_bytes();
    let tables = x1_tables();
    let twin = assemble_with(devices.clone(), &tables)
        .builder
        .build()
        .unwrap();
    let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
    for lost in [false, true, false] {
        let layers = if lost {
            vec![Layer::parse("link-down x2:Loopback0").unwrap()]
        } else {
            vec![]
        };
        let full =
            estate::assemble_scenario(devices.clone(), &tables, &BTreeMap::new(), &layers).unwrap();
        let held = estate::assemble_scenario_on(
            &base,
            &twin,
            devices.clone(),
            &tables,
            &BTreeMap::new(),
            &layers,
        )
        .unwrap();
        delta::same(&full, &held, &twin);
        for e in [&full, &held] {
            let b = e.bgp_routing.as_ref().unwrap();
            let x1 = &b.igp[&pair("x1", "default")];
            let (prefix, route) = x1.lookup(ip("192.0.2.2")).unwrap();
            assert_eq!(prefix.to_string(), "192.0.2.2/32");
            assert!(matches!(route.kind, RouteKind::Static), "{route:?}");
            assert_eq!(
                sessions(e).contains(&pair("x1", "x2")),
                !lost,
                "{:?}",
                b.notes
            );
            assert!(sessions(e).contains(&pair("x1", "x3")));
            for device in ["x1", "x3", "n1"] {
                assert_eq!(
                    installed(e, device).iter().any(|p| p == "192.0.2.64/27"),
                    !lost,
                    "{device} {:?}",
                    b.notes
                );
            }
            assert!(installed(e, "x3").iter().any(|p| p == "203.0.113.64/26"));
        }
        let packet = query(full);
        delta::same_path(&packet, &query(held));
        let detail = packet
            .branches()
            .flat_map(|b| b.steps)
            .find(|s| s.function.as_str() == "x3/route")
            .unwrap()
            .reason
            .detail
            .clone();
        assert_eq!(detail.contains("no route"), lost, "{detail}");
        if lost {
            assert!(packet.reply_of(0).is_none());
        }
    }
}

#[test]
fn restarting_a_session_does_not_assert_an_inactive_family_was_negotiated() {
    let down = Layer::parse("session-down bgp x1 default 192.0.2.2").unwrap();
    let up = Layer::parse("session-up bgp x2 default 192.0.2.1").unwrap();
    for v4 in [true, false] {
        let mut sections = x2_idle();
        let table = sections.get_mut("x2").unwrap();
        let Section::Fresh(bytes, _) = &table[SESSIONS] else {
            unreachable!()
        };
        let idle = String::from_utf8(bytes.clone()).unwrap();
        let established = idle.replace("never    Idle", "00:12:34    1");
        for (section, active) in [(SESSIONS, v4), (SESSIONS_IPV6, !v4)] {
            let text = if active { &established } else { &idle };
            table.insert(
                section.into(),
                Section::Fresh(text.as_bytes().to_vec(), format!("x2/{section}")),
            );
        }
        let snapshot = assemble_with(inputs(), &sections);
        let twin = snapshot.builder.build().unwrap();
        let base = estate::assemble_base(inputs(), &sections, &twin).unwrap();
        for restart in [false, true] {
            let mut layers = vec![down.clone()];
            if restart {
                layers.push(up.clone());
            }
            let full =
                estate::assemble_scenario(inputs(), &sections, &BTreeMap::new(), &layers).unwrap();
            let held = estate::assemble_scenario_on(
                &base,
                &twin,
                inputs(),
                &sections,
                &BTreeMap::new(),
                &layers,
            )
            .unwrap();
            delta::same(&full, &held, &twin);
            for e in [&full, &held] {
                let b = e.bgp_routing.as_ref().unwrap();
                for (d, a) in [("x1", "192.0.2.2"), ("x2", "192.0.2.1")] {
                    let p = b.input.processes.iter().find(|p| p.device == d).unwrap();
                    let n = &p.neighbors[&ip(a)];
                    assert_eq!(n.shutdown, !restart);
                    assert!(n.activated.contains(&Family::Ipv4Unicast));
                    for (family, active) in [(Family::Ipv4Unicast, v4), (Family::Ipv6Unicast, !v4)]
                    {
                        assert_eq!(
                            n.inactive_families.contains_key(&family),
                            !active,
                            "{d} {family:?} v4={v4} restart={restart} {n:?}"
                        );
                    }
                }
                for device in ["x1", "x3", "n1"] {
                    assert_eq!(
                        installed(e, device)
                            .iter()
                            .any(|prefix| prefix == "192.0.2.64/27"),
                        v4 && restart,
                        "{device} v4={v4} restart={restart}"
                    );
                }
            }
            let packet = query(full);
            delta::same_path(&packet, &query(held));
            if v4 && !restart {
                assert!(
                    packet
                        .branches()
                        .flat_map(|b| b.steps)
                        .any(|s| s.function.as_str() == "x3/route"
                            && s.reason.detail.contains("no route"))
                );
                assert!(packet.reply_of(0).is_none());
            }
        }
    }
}

#[test]
fn a_new_source_address_cannot_inherit_an_outside_peers_acceptance() {
    let n1 = fixture("n1-config.txt")
        .replace(
            "router bgp 64501",
            "interface loopback50\n  ip address 192.0.2.50/32\n  no shutdown\nrouter bgp 64501",
        )
        .replace(
            "    description isp",
            "    description isp\n    update-source loopback50",
        );
    let devices = || inputs_with(&n1, &fixture("x1-config.txt"));
    let tables = x1_tables();
    let twin = assemble_with(devices(), &tables).builder.build().unwrap();
    let base = estate::assemble_base(devices(), &tables, &twin).unwrap();
    let hashes = BTreeMap::from([(("n1".into(), "config".into()), "base".into())]);
    for addr in ["192.0.2.50", "192.0.2.51", "192.0.2.50"] {
        let changed = addr != "192.0.2.50";
        let layers = [Layer::Source(SourcePatch::ReplaceSection {
            device: "n1".into(),
            section: "config".into(),
            base_blob_hash: "base".into(),
            text: n1.replace("192.0.2.50", addr),
        })];
        let full = estate::assemble_scenario(devices(), &tables, &hashes, &layers).unwrap();
        let held = estate::assemble_scenario_on(&base, &twin, devices(), &tables, &hashes, &layers)
            .unwrap();
        delta::same(&full, &held, &twin);
        for e in [&full, &held] {
            let b = e.bgp_routing.as_ref().unwrap();
            let process = b
                .input
                .processes
                .iter()
                .find(|p| p.device == "n1" && p.vrf == "default")
                .unwrap();
            assert_eq!(
                process.neighbors[&ip("203.0.113.2")].local_address,
                Some(ip(addr))
            );
            assert_eq!(
                gaps(e)
                    .iter()
                    .any(|g| g.contains("203.0.113.2") && g.contains("source")),
                changed,
                "{addr} {:?}",
                gaps(e)
            );
        }
        let answer = |e: Estate| {
            let twin = e.builder.build().unwrap();
            let packet = Header::request(ip("198.51.100.200"), ip("198.51.100.130"), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(22);
            Executor::new(&twin)
                .run(&Query::path(&twin, &packet).with_ingress("x3", "TenGigE0/0/0/0"))
                .unwrap()
        };
        let packet = answer(full);
        delta::same_path(&packet, &answer(held));
        if changed {
            assert!(packet.branches().any(|b| matches!(b.verdict, rsim_core::Verdict::Unknown(r) if r.detail.contains("203.0.113.2") && r.detail.contains("source"))));
            assert!(packet.reply_of(0).is_none());
        } else {
            assert!(
                packet
                    .branches()
                    .flat_map(|b| b.steps)
                    .any(|s| s.function.as_str() == "x3/route"
                        && s.reason.detail.contains("198.51.100.128/25"))
            );
        }
    }
}

#[test]
fn a_base_session_with_a_remote_as_that_the_far_end_does_not_present_carries_no_route() {
    for expected in [64501, 64999] {
        let config = fixture("x1-config.txt")
            .replace("  remote-as 64501\n", &format!("  remote-as {expected}\n"));
        let e = assemble(inputs_with(&fixture("n1-config.txt"), &config));
        let valid = expected == 64501;
        assert_eq!(sessions(&e).contains(&pair("n1", "x1")), valid);
        assert!(sessions(&e).contains(&pair("x1", "x2")));
        for device in ["x1", "x3"] {
            assert_eq!(
                installed(&e, device).contains(&"203.0.113.64/26".to_string()),
                valid,
                "{device}"
            );
        }
        assert!(installed(&e, "x3").contains(&"192.0.2.64/27".to_string()));
    }
}

#[test]
fn a_closed_unpaired_peer_keeps_the_other_sessions_computed() {
    let xr = fixture("x1-config.txt");
    let start = xr.find(" neighbor 198.51.100.1\n").unwrap();
    let end = xr.find(" neighbor 192.0.2.2\n").unwrap();
    let config = format!("{}{}", &xr[..start], &xr[end..]);
    for shutdown in ["    shutdown\n", ""] {
        let n1 = fixture("n1-config.txt").replace(
            "  neighbor 198.51.100.2\n",
            &format!("  neighbor 198.51.100.2\n{shutdown}"),
        );
        let e = assemble(inputs_with(&n1, &config));
        assert!(sessions(&e).contains(&pair("x1", "x2")));
        assert!(!sessions(&e).contains(&pair("n1", "x1")));
        assert!(gaps(&e).is_empty(), "{:?}", gaps(&e));
        assert!(installed(&e, "x3").contains(&"192.0.2.64/27".to_string()));
    }
}

#[test]
fn a_filter_change_on_an_unrelated_device_leaves_a_multihop_session_decided() {
    use rsim_ingest::session_check::{Changed, Check};
    let e = assemble(with_x3_static("192.0.2.2/32 Te0/0/0/0"));
    let bgp = e.bgp_routing.as_ref().unwrap();
    let twin = e.builder.build().unwrap();
    let changed = BTreeMap::from([(
        "n9".into(),
        Changed {
            spans: vec![row_span("n9", "config", "b1", 0)],
            own: false,
        },
    )]);
    let checks = Check {
        base: &twin,
        now: &twin,
        changed: &changed,
        igp: &bgp.igp,
        now_igp: &bgp.igp,
        rules: &|_| None,
        word: &|_, _| false,
        bfd: &|_, _| false,
    }
    .sessions(&bgp.input.sessions);
    assert!(bgp.input.sessions.iter().any(|s| s.b.device == "x3"));
    assert!(checks.is_empty());
}

#[test]
fn a_bfd_filter_applies_to_the_xr_neighbour_inheriting_fast_detect() {
    let x1 = fixture("x1-config.txt")
        .replace(
            "router bgp 64502\n",
            "router bgp 64502\n neighbor-group FAST\n  bfd fast-detect\n !\n",
        )
        .replace(
            " neighbor 198.51.100.1\n",
            " neighbor 198.51.100.1\n  use neighbor-group FAST\n",
        );
    let disabled = x1.replace(
        "  use neighbor-group FAST\n",
        "  use neighbor-group FAST\n  bfd fast-detect disable\n",
    );
    settled_bfd(&fixture("n1-config.txt"), &x1, false);
    settled_bfd(&nx_with_bfd(), &x1, true);
    settled_bfd(&nx_with_bfd(), &disabled, false);
}

fn nxos_ebgp_loopbacks(transport: &str) -> Vec<Input> {
    nxos_ebgp_path([transport; 2], false)
}

fn nxos_ebgp_path(transports: [&str; 2], transit: bool) -> Vec<Input> {
    let node = |i: usize| {
        let other = 3 - i;
        let transport = transports[i - 1];
        let (network, local, gateway) = if transit && i == 2 {
            (4, 6, 5)
        } else {
            (0, i, other)
        };
        let config = format!(
            "hostname n{i}
feature bgp
interface Ethernet1/1
  no switchport
  ip address 198.51.100.{local}/30
  no shutdown
interface loopback0
  ip address 192.0.2.{i}/32
ip route 192.0.2.{other}/32 198.51.100.{gateway}
ip route 203.0.113.{i}/32 Null0
router bgp 6450{i}
  router-id 192.0.2.{i}
  address-family ipv4 unicast
    network 203.0.113.{i}/32
  neighbor 192.0.2.{other}
    remote-as 6450{other}
    update-source loopback0
{transport}    address-family ipv4 unicast
"
        );
        let routes = [
            (
                format!("198.51.100.{network}/30"),
                "direct",
                None,
                "Ethernet1/1",
            ),
            (
                format!("198.51.100.{local}/32"),
                "local",
                None,
                "Ethernet1/1",
            ),
            (format!("192.0.2.{i}/32"), "local", None, "loopback0"),
            (
                format!("192.0.2.{other}/32"),
                "static",
                Some(format!("198.51.100.{gateway}")),
                "Ethernet1/1",
            ),
            (format!("203.0.113.{i}/32"), "static", None, "Null0"),
        ]
        .into_iter()
        .enumerate()
        .map(|(row, (prefix, protocol, gateway, interface))| RouteRow {
            vrf: "default".into(),
            prefix: prefix.as_str().into(),
            protocol: protocol.into(),
            selected: true,
            next_hop: gateway.as_deref().map(Into::into),
            interface: Some(interface.into()),
            kind: None,
            active: None,
            span: row_span(&format!("n{i}"), "routes", "b1", row as u64),
            distance: None,
            metric: None,
        })
        .collect();
        Input::Nxos {
            name: format!("n{i}"),
            file: format!("n{i}/config"),
            config: config.into_bytes(),
            sections: BTreeMap::new(),
            collected: Collected {
                routes,
                ..Collected::default()
            },
        }
    };
    let mut inputs = vec![node(1), node(2)];
    if transit {
        let routes = [
            ("198.51.100.0/30", "direct", None, "Ethernet1/1"),
            ("198.51.100.2/32", "local", None, "Ethernet1/1"),
            ("198.51.100.4/30", "direct", None, "Ethernet1/2"),
            ("198.51.100.5/32", "local", None, "Ethernet1/2"),
            (
                "192.0.2.1/32",
                "static",
                Some("198.51.100.1"),
                "Ethernet1/1",
            ),
            (
                "192.0.2.2/32",
                "static",
                Some("198.51.100.6"),
                "Ethernet1/2",
            ),
        ]
        .into_iter()
        .enumerate()
        .map(|(i, (prefix, protocol, gateway, port))| RouteRow {
            vrf: "default".into(),
            prefix: prefix.into(),
            protocol: protocol.into(),
            selected: true,
            next_hop: gateway.map(Into::into),
            interface: Some(port.into()),
            kind: None,
            active: None,
            span: row_span("transit", "routes", "b1", i as u64),
            distance: None,
            metric: None,
        })
        .collect();
        inputs.push(Input::Nxos {
            name: "transit".into(),
            file: "transit/config".into(),
            sections: BTreeMap::new(),
            config: b"hostname transit
interface Ethernet1/1
  no switchport
  ip address 198.51.100.2/30
  no shutdown
interface Ethernet1/2
  no switchport
  ip address 198.51.100.5/30
  no shutdown
ip route 192.0.2.1/32 198.51.100.1
ip route 192.0.2.2/32 198.51.100.6
"
            .to_vec(),
            collected: Collected {
                routes,
                ..Default::default()
            },
        });
    }
    inputs
}

#[test]
fn an_explicit_nxos_override_allows_single_link_ebgp_loopbacks() {
    crate::cases::check!(
        an_explicit_nxos_override_allows_single_link_ebgp_loopbacks_case,
        a_new_single_hop_ebgp_session_of_nxos_between_loopbacks_is_not_up,
    );
}

fn an_explicit_nxos_override_allows_single_link_ebgp_loopbacks_case() {
    for command in ["disable-connected-check", "ebgp-multihop 2"] {
        let inputs = nxos_ebgp_loopbacks(&format!("    {command}\n"));
        let e = assemble(inputs);
        assert!(
            sessions(&e).contains(&pair("n1", "n2")),
            "{command}: {:?}",
            e.notes
        );
        assert!(
            !gaps(&e).iter().any(|g| g.contains(command)),
            "{command}: {:?}",
            gaps(&e)
        );
        for (device, remote) in [("n2", "203.0.113.1/32"), ("n1", "203.0.113.2/32")] {
            assert!(
                installed(&e, device).contains(&remote.to_string()),
                "{command}: {device} {:?}",
                gaps(&e)
            );
        }
    }
}

fn a_new_single_hop_ebgp_session_of_nxos_between_loopbacks_is_not_up() {
    let e = assemble(nxos_ebgp_loopbacks(""));
    let b = e.bgp_routing.as_ref().unwrap();
    assert!(
        b.igp[&pair("n1", "default")]
            .lookup(ip("192.0.2.2"))
            .is_some()
    );
    assert!(sessions(&e).is_empty());
    assert!(
        b.changed
            .iter()
            .any(|x| x.cause.contains("connected reachability"))
    );
    assert!(installed(&e, "n2").is_empty());
}

#[test]
fn an_intermediate_router_requires_ttl_two_in_both_bgp_directions() {
    crate::cases::check!(
        an_intermediate_router_requires_ttl_two_in_both_bgp_directions_case,
        an_inherited_nxos_hop_limit_establishes_a_loopback_peer_across_a_router,
    );
}

fn an_intermediate_router_requires_ttl_two_in_both_bgp_directions_case() {
    // n1 and n2 peer on their loopbacks via a non-BGP transit router.
    // The connected check override leaves the default eBGP TTL of one.
    let one = "    disable-connected-check\n";
    let two = "    ebgp-multihop 2\n";
    for (limits, up) in [
        (["", two], false),
        ([two, ""], false),
        ([one, one], false),
        ([one, two], false),
        ([two, one], false),
        ([two, two], true),
    ] {
        let inputs = nxos_ebgp_path(limits, true);
        let verify = |e: &Estate| {
            let b = e.bgp_routing.as_ref().unwrap();
            assert!(b.igp.contains_key(&pair("transit", "default")));
            assert_eq!(
                sessions(e).contains(&pair("n1", "n2")),
                up,
                "{limits:?} {:?} {:?}",
                b.changed,
                gaps(e)
            );
            for (device, remote) in [("n2", "203.0.113.1/32"), ("n1", "203.0.113.2/32")] {
                assert_eq!(
                    installed(e, device).contains(&remote.to_string()),
                    up,
                    "{limits:?} {device} {:?}",
                    gaps(e)
                );
                if !up {
                    assert!(
                        b.changed
                            .iter()
                            .any(|c| c.end.device == device && c.state.name() == "down"),
                        "{:?}",
                        b.changed
                    );
                }
            }
            assert!(
                !gaps(e)
                    .iter()
                    .any(|g| g.contains("transport hop count not known")),
                "{limits:?} {:?}",
                gaps(e)
            );
        };
        verify(&assemble(inputs.clone()));
        verify(&scenario_of(inputs, &BTreeMap::new(), &[]).unwrap());
    }
}

fn an_inherited_nxos_hop_limit_establishes_a_loopback_peer_across_a_router() {
    let mut inputs = nxos_ebgp_path(["    inherit peer-session UNDERLAY\n"; 2], true);
    for input in &mut inputs[..2] {
        let Input::Nxos { config, .. } = input else {
            unreachable!()
        };
        *config=std::str::from_utf8(config).unwrap().replace(
            "  address-family ipv4 unicast\n    network",
            "  template peer-session UNDERLAY\n    ebgp-multihop 2\n  address-family ipv4 unicast\n    network"
        ).into_bytes();
    }
    for reverse in [false, true] {
        if reverse {
            inputs.reverse();
        }
        let e = assemble(inputs.clone());
        assert!(sessions(&e).contains(&pair("n1", "n2")), "{:?}", gaps(&e));
        for (device, remote) in [("n2", "203.0.113.1/32"), ("n1", "203.0.113.2/32")] {
            assert!(
                installed(&e, device).contains(&remote.to_string()),
                "{device} {:?}",
                gaps(&e)
            );
        }
        assert!(
            !gaps(&e).iter().any(|g| g.contains("ebgp-multihop")),
            "{:?}",
            gaps(&e)
        );
    }
}

#[test]
fn changing_an_inherited_nxos_ttl_needs_both_senders_to_reach_the_other_loopback() {
    // An override disables the direct check, but TTL 1 expires at transit.
    // Replace each sender's effective setting with a multihop template.
    let devices = nxos_ebgp_path(["    disable-connected-check\n"; 2], true);
    let tables = BTreeMap::new();
    let twin = assemble(devices.clone()).builder.build().unwrap();
    let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
    let mut hashes = BTreeMap::new();
    let mut edits = Vec::new();
    for input in &devices[..2] {
        let Input::Nxos { name, config, .. } = input else {
            unreachable!()
        };
        hashes.insert((name.clone(), "config".into()), "base".into());
        let text = std::str::from_utf8(config)
            .unwrap()
            .replace(
                "  address-family ipv4 unicast\n    network",
                "  template peer-session UNDERLAY\n    ebgp-multihop 2\n  address-family ipv4 unicast\n    network",
            )
            .replace("    disable-connected-check", "    inherit peer-session UNDERLAY");
        edits.push(Layer::Source(SourcePatch::ReplaceSection {
            device: name.clone(),
            section: "config".into(),
            base_blob_hash: "base".into(),
            text,
        }));
    }
    for count in [0, 1, 2, 1, 0, 2] {
        if count == 2 {
            edits.reverse();
        }
        let layers = &edits[..count];
        let full = estate::assemble_scenario(devices.clone(), &tables, &hashes, layers).unwrap();
        let held =
            estate::assemble_scenario_on(&base, &twin, devices.clone(), &tables, &hashes, layers)
                .unwrap();
        delta::same(&full, &held, &twin);
        for e in [&full, &held] {
            let up = count == 2;
            assert_eq!(sessions(e).contains(&pair("n1", "n2")), up, "{:?}", gaps(e));
            for (device, remote) in [("n2", "203.0.113.1/32"), ("n1", "203.0.113.2/32")] {
                assert_eq!(
                    installed(e, device).contains(&remote.to_string()),
                    up,
                    "{device} {:?}",
                    gaps(e)
                );
            }
        }
    }
}

#[test]
fn an_undefined_nxos_policy_denies_redistribution_network_and_peer_updates_by_default() {
    // NX-OS 10.6(3) documents the override as "action" in the CLI
    // reference, and as "default-action" in the BGP guide.
    for (command, policy, permit) in [
        ("", "", false),
        ("  no undefined-policy any action permit\n", "", false),
        ("  undefined-policy any action permit\n", "", true),
        ("  undefined-policy any default-action permit\n", "", true),
        ("", "route-map FUTURE permit 10\n", true),
        (
            "  undefined-policy any action permit\n",
            "route-map FUTURE deny 10\n",
            false,
        ),
    ] {
        for attachment in ["redistribute", "network", "out", "in"] {
            let mut devices = nxos_ebgp_loopbacks("    disable-connected-check\n");
            let Input::Nxos { config, .. } = &mut devices[0] else {
                unreachable!()
            };
            let mut text = std::str::from_utf8(config).unwrap().replace(
                "router bgp 64501\n",
                &format!("{policy}router bgp 64501\n{command}"),
            );
            let network = "network 203.0.113.1/32";
            text = match attachment {
                "redistribute" => text.replace(network, "redistribute static route-map FUTURE"),
                "network" => text.replace(network, &format!("{network} route-map FUTURE")),
                direction => format!("{text}      route-map FUTURE {direction}\n"),
            };
            *config = text.into_bytes();
            let e = assemble(devices);
            assert!(sessions(&e).contains(&pair("n1", "n2")), "{:?}", gaps(&e));
            for (device, remote) in [("n2", "203.0.113.1/32"), ("n1", "203.0.113.2/32")] {
                let filtered = (device == "n1") == (attachment == "in");
                assert_eq!(
                    installed(&e, device).contains(&remote.to_string()),
                    !filtered || permit,
                    "{command:?} {policy:?} {attachment} {device} {:?}",
                    gaps(&e),
                );
            }
        }
    }
}

/// Complete the physical paths of the four-router policy fixture. Each
/// Ethernet address and ARP row belongs to just one end of one /30.
fn wired_anycast() -> Vec<Input> {
    use rsim_ingest::collected::{LinkRow, NeighbourRow};
    let mut devices = inputs();
    let Input::Nxos {
        collected,
        sections,
        ..
    } = &mut devices[0]
    else {
        unreachable!()
    };
    collected.links.push(LinkRow {
        interface: "Ethernet1/1".into(),
        mac: Some("00:00:5e:00:53:01".into()),
        admin_up: Some(true),
        oper_state: None,
        parent: None,
        vlan: None,
        span: row_span("n1", "links", "b2", 0),
    });
    collected.neighbours.push(NeighbourRow {
        interface: "Ethernet1/1".into(),
        ip: "198.51.100.2".into(),
        mac: Some("00:00:5e:00:53:02".into()),
        state: Some("REACHABLE".into()),
        span: row_span("n1", "neighbours", "b3", 0),
    });
    let lldp = serde_json::json!({"TABLE_nbor_detail":{"ROW_nbor_detail":[{
        "l_port_id":"Eth1/1", "sys_name":"x1", "chassis_id":"0000.5e00.5302", "port_id":"TenGigE0/0/0/0"
    }]}});
    sections.insert(
        "lldp".into(),
        (lldp.to_string().into_bytes(), "n1/lldp".into()),
    );
    for (index, cables) in [
        (
            1,
            &[
                (0, 2, 1, "n1", "Ethernet1/1"),
                (1, 5, 6, "x2", "TenGigE0/0/0/0"),
                (2, 9, 10, "x3", "TenGigE0/0/0/0"),
            ][..],
        ),
        (2, &[(0, 6, 5, "x1", "TenGigE0/0/0/1")][..]),
        (3, &[(0, 10, 9, "x1", "TenGigE0/0/0/2")][..]),
    ] {
        let Input::Iosxr { name, sections, .. } = &mut devices[index] else {
            unreachable!()
        };
        let mut interfaces = String::new();
        let mut arp = String::new();
        let mut lldp = String::new();
        for &(port, local, far, peer, end) in cables {
            let nic = format!("TenGigE0/0/0/{port}");
            interfaces.push_str(&format!(
                "{nic} is up, line protocol is up
  Hardware is TenGigE, address is 0000.5e00.53{local:02}
  Internet address is 198.51.100.{local}/30
  MTU 1514 bytes, BW 10000000 Kbit (Max: 10000000 Kbit)
  Encapsulation ARPA,
"
            ));
            arp.push_str(&format!(
                "198.51.100.{far} 00:01:00 0000.5e00.53{far:02} Dynamic ARPA {nic}\n"
            ));
            let chassis = if peer == "x1" { 2 } else { far };
            lldp.push_str(&format!(
                "--------------------------------------------
Local Interface: {nic}
Chassis id: 0000.5e00.53{chassis:02}
Port id: {end}
System Name: {peer}
"
            ));
        }
        for (command, data) in [("interfaces", interfaces), ("arp", arp), ("lldp", lldp)] {
            sections.insert(
                command.into(),
                (data.into_bytes(), format!("{name}/{command}")),
            );
        }
    }
    devices
}

#[test]
fn an_import_edit_can_remove_the_only_backup_when_the_preferred_transport_fails() {
    use rsim_core::VerdictKind::{Deliver, Drop};
    use rsim_routing::bgp::{RouteKey, RouteState};
    let config = fixture("x1-config.txt")
        .replace("route-policy FROM-N1\n", "route-policy BACKUP\n  if destination in ANYCAST then\n    drop\n  endif\n  pass\nend-policy\n!\nroute-policy FROM-N1\n")
        .replace("  description x2\n  update-source Loopback0\n  address-family ipv4 unicast\n",
                 "  description x2\n  update-source Loopback0\n  address-family ipv4 unicast\n   route-policy BACKUP in\n");
    assert!(config.contains("route-policy BACKUP in"));
    let policy = Layer::Source(SourcePatch::ReplaceSection {
        device: "x1".into(),
        section: "config".into(),
        text: config,
        base_blob_hash: "original".into(),
    });
    let fault = Layer::parse("link-down n1:Ethernet1/1").unwrap();
    let hashes = BTreeMap::from([(("x1".into(), "config".into()), "original".into())]);
    let devices = wired_anycast();
    let tables = BTreeMap::new();
    let twin = assemble(devices.clone()).builder.build().unwrap();
    let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
    // n1's preference 200 wins over x2's 100. Its local discard ends
    // the request. With the n1 cable cut, only x2 can accept .129, and
    // denying x2's anycast import removes the prefix on x1 entirely.
    for (cut, deny) in [
        (false, false),
        (true, false),
        (true, true),
        (false, true),
        (true, true),
        (true, false),
        (false, false),
    ] {
        let mut layers = Vec::new();
        if deny {
            layers.push(policy.clone());
        }
        if cut {
            layers.push(fault.clone());
        }
        let full = estate::assemble_scenario(devices.clone(), &tables, &hashes, &layers).unwrap();
        let held =
            estate::assemble_scenario_on(&base, &twin, devices.clone(), &tables, &hashes, &layers)
                .unwrap();
        assert!(delta::same(&full, &held, &twin).is_some());
        let check = |e: Estate| {
            assert_eq!(sessions(&e).contains(&pair("n1", "x1")), !cut);
            assert!(sessions(&e).contains(&pair("x1", "x2")));
            let result = e
                .bgp_routing
                .as_ref()
                .unwrap()
                .result
                .as_deref()
                .unwrap()
                .as_ref()
                .unwrap();
            let key = RouteKey::unicast("203.0.113.128/26".parse().unwrap());
            let route = result.routes.route("x1", "default", &key);
            assert_eq!(
                installed(&e, "x1").iter().any(|p| p == "203.0.113.128/26"),
                !(cut && deny)
            );
            if cut && deny {
                assert!(route.is_none(), "{route:?}");
            } else {
                let Some(RouteState::Selected(s)) = route.as_deref() else {
                    panic!("{route:?}")
                };
                assert_eq!(
                    s.best.peer.address,
                    Some(ip(if cut { "192.0.2.2" } else { "198.51.100.1" }))
                );
            }
            // x1 sets itself as next hop when exporting the external
            // path. For a reflected iBGP path x2 remains the next hop.
            let reflected = result.routes.route("x3", "default", &key);
            assert_eq!(
                installed(&e, "x3").iter().any(|p| p == "203.0.113.128/26"),
                !(cut && deny)
            );
            if cut && deny {
                assert!(reflected.is_none(), "{reflected:?}");
            } else {
                let Some(RouteState::Selected(s)) = reflected.as_deref() else {
                    panic!("{reflected:?}")
                };
                assert_eq!(s.best.peer.address, Some(ip("192.0.2.1")));
                assert_eq!(
                    s.best.next_hop,
                    Some(ip(if cut { "192.0.2.2" } else { "192.0.2.1" }))
                );
                assert_eq!(s.best.local_pref, Some(if cut { 100 } else { 200 }));
                let path: Vec<_> = s.best.as_path.flat().iter().map(|asn| asn.0).collect();
                assert_eq!(path, if cut { vec![] } else { vec![64501] });
            }
            let t = e.builder.build().unwrap();
            // The source is x3. x2 owns the separate .65 control in
            // 192.0.2.64/27, which is outside the ANYCAST prefix-set.
            ["203.0.113.129", "192.0.2.65"].map(|dst| {
                let control = dst == "192.0.2.65";
                let h = Header::request(ip("198.51.100.10"), ip(dst), PROTO_TCP)
                    .with_src_port(40000)
                    .with_dst_port(443)
                    .with_tcp_flags(2);
                let a = Executor::new(&t)
                    .run(&Query::path(&t, &h).with_ingress("x1", "TenGigE0/0/0/2"))
                    .unwrap();
                assert_eq!(a.branch_count(), 1);
                let b = a.branches().next().unwrap();
                let step = b
                    .steps
                    .iter()
                    .find(|s| s.function.as_str() == "x1/route")
                    .unwrap();
                if control || (cut && !deny) {
                    assert!(step.reason.detail.contains("198.51.100.6"), "{b:?}");
                    assert_eq!(b.verdict.kind(), Deliver, "{b:?}");
                    assert!(b.steps.iter().any(|s| s.function.as_str() == "x2/route"));
                    let reply = a.reply_of(0).expect("return from x2 to x3");
                    assert_eq!(reply.branch_count(), 1);
                    let back = reply.branches().next().unwrap();
                    assert_eq!(back.verdict.kind(), Deliver, "{back:?}");
                    assert!(back.steps.iter().any(|s| s.function.as_str() == "x3/route"));
                } else {
                    assert_eq!(b.verdict.kind(), Drop, "{b:?}");
                    assert!(a.reply_of(0).is_none());
                    if cut {
                        assert!(step.reason.detail.contains("no route"), "{b:?}");
                    } else {
                        assert!(step.reason.detail.contains("198.51.100.1"), "{b:?}");
                        assert!(b.steps.iter().any(|s| s.function.as_str() == "n1/route"));
                    }
                }
                a
            })
        };
        let [packet, control] = check(full);
        let [incremental, kept] = check(held);
        delta::same_path(&packet, &incremental);
        delta::same_path(&control, &kept);
    }
}

/// A positive negotiated hold time changes the detection delay. Once the
/// timers have expired, loss of BGP transport withdraws the same routes.
/// With BFD enabled, losing BFD control packets also removes this peer.
#[test]
fn settled_bgp_withdrawal_and_recovery_with_two_hold_times_and_bfd() {
    for (keepalive, hold) in [(3, 9), (30, 90)] {
        for bfd in [false, true] {
            let nx = fixture("n1-config.txt").replace(
                "    description x1\n",
                &format!(
                    "    description x1\n    timers {keepalive} {hold}\n{}",
                    if bfd { "    bfd\n" } else { "" }
                ),
            );
            let xr = fixture("x1-config.txt").replace(
                "  description n1\n",
                &format!(
                    "  description n1\n  timers {keepalive} {hold}\n{}",
                    if bfd { "  bfd fast-detect\n" } else { "" }
                ),
            );
            assert!(
                [&nx, &xr]
                    .iter()
                    .all(|c| c.contains(&format!("timers {keepalive} {hold}")))
            );
            let devices = inputs_with(&nx, &xr);
            let snapshot = assemble(devices.clone());
            assert!(sessions(&snapshot).contains(&pair("n1", "x1")));
            let twin = snapshot.builder.build().unwrap();
            let retained = estate::assemble_base(devices.clone(), &BTreeMap::new(), &twin).unwrap();
            for (filter, live) in [
                ("", true),
                ("10 deny udp any any eq 3784", !bfd),
                (
                    "10 deny tcp any eq 179 any\n 15 deny tcp any any eq 179",
                    false,
                ),
                ("10 deny udp any any eq 3783", true),
                ("", true),
            ] {
                let layers:Vec<_> = (!filter.is_empty()).then(|| snippet("x1", &format!(
                    "ipv4 access-list CONTROL\n {filter}\n 20 permit ipv4 any any\ninterface TenGigE0/0/0/0\n ipv4 access-group CONTROL ingress\n"
                ))).into_iter().collect();
                let full = estate::assemble_scenario(
                    devices.clone(),
                    &BTreeMap::new(),
                    &BTreeMap::new(),
                    &layers,
                )
                .unwrap();
                let s = estate::assemble_scenario_on(
                    &retained,
                    &twin,
                    devices.clone(),
                    &BTreeMap::new(),
                    &BTreeMap::new(),
                    &layers,
                )
                .unwrap();
                delta::same(&full, &s, &twin);
                if bfd && filter.contains("3784") {
                    let clean = estate::assemble_scenario_on(
                        &retained,
                        &twin,
                        devices.clone(),
                        &BTreeMap::new(),
                        &BTreeMap::new(),
                        &[],
                    )
                    .unwrap();
                    assert!(sessions(&clean).contains(&pair("n1", "x1")));
                    assert!(
                        installed(&clean, "x1")
                            .iter()
                            .any(|p| p == "203.0.113.64/26")
                    );
                }
                let links = sessions(&s);
                assert_eq!(
                    links.contains(&pair("n1", "x1")),
                    live,
                    "{hold} {bfd} {filter} {:?}",
                    s.notes
                );
                for other in ["x2", "x3"] {
                    assert!(links.contains(&pair("x1", other)));
                }
                // n1 is the only origin for this /26. No default covers it
                // on x1. The iBGP client x2 supplies the control /27.
                for device in ["x1", "x2", "x3"] {
                    let installed = installed(&s, device);
                    assert_eq!(
                        installed.iter().any(|r| r == "203.0.113.64/26"),
                        live,
                        "{device} {installed:?}"
                    );
                }
                assert!(installed(&s, "x1").iter().any(|r| r == "192.0.2.64/27"));
                let (route, _) = lookup(s, "x1", "TenGigE0/0/0/1", "203.0.113.70");
                assert!(
                    route.contains(if live { "via 198.51.100.1" } else { "no route" }),
                    "{route}"
                );
            }
        }
    }
}
