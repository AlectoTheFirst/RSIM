use super::*;
use rsim_core::{SourceSpan, VerdictKind};
use rsim_ingest::bgp::SessionSections;
use rsim_routing::bgp::{RouteKey, RouteState};

const P: &str = "198.51.100.128/25";
const ISP: &str = "203.0.113.2";

fn edge_config() -> String {
    let config = fixture("n1-config.txt");
    let start = config.find("    network").unwrap();
    let end = config.find("  neighbor 203").unwrap();
    format!("{}{}", &config[..start], &config[end..])
}

fn edge(config: &str, bgp: Option<&str>) -> Vec<Input> {
    let mut devices = inputs_with(config, "");
    devices.truncate(1);
    let Input::Nxos { collected, .. } = &mut devices[0] else {
        unreachable!()
    };
    collected.routes.retain(|r| {
        (r.prefix != "192.0.2.64/27" && r.prefix != P) || (r.prefix == P && bgp.is_some())
    });
    if let Some(prefix) = bgp {
        collected.routes.last_mut().unwrap().prefix = prefix.into();
    }
    devices
}

fn replace(device: &str, text: String) -> Layer {
    Layer::Source(SourcePatch::ReplaceSection {
        device: device.into(),
        section: "config".into(),
        base_blob_hash: "original".into(),
        text,
    })
}

fn builds(
    devices: Vec<Input>,
    tables: BTreeMap<String, SessionSections>,
    layers: &[Layer],
) -> [Estate; 2] {
    let hashes =
        BTreeMap::from(["n1", "x1"].map(|d| ((d.into(), "config".into()), "original".into())));
    let twin = assemble_with(devices.clone(), &tables)
        .builder
        .build()
        .unwrap();
    let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
    let fresh = estate::assemble_scenario(devices.clone(), &tables, &hashes, layers).unwrap();
    let held =
        estate::assemble_scenario_on(&base, &twin, devices, &tables, &hashes, layers).unwrap();
    delta::same(&fresh, &held, &twin);
    [fresh, held]
}

fn packet(t: &rsim_engine::Twin, dst: &str) -> Answer {
    let h = Header::request(ip("203.0.113.70"), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    Executor::new(t)
        .run(&Query::path(t, &h).with_ingress("n1", "Ethernet1/3"))
        .unwrap()
}

fn xr_packet(t: &rsim_engine::Twin) -> Answer {
    let h = Header::request(ip("198.51.100.6"), ip("198.51.100.130"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443);
    Executor::new(t)
        .run(&Query::path(t, &h).with_ingress("x1", "TenGigE0/0/0/1"))
        .unwrap()
}

fn edge_twin(e: Estate) -> rsim_engine::Twin {
    let t = e.builder.build().unwrap();
    let other = packet(&t, "203.0.113.129");
    assert_eq!(other.verdict().unwrap().kind(), VerdictKind::Drop);
    assert!(other.reply_of(0).is_none());
    t
}

fn check(t: &rsim_engine::Twin, expected: &str, kind: Option<VerdictKind>) {
    let a = packet(t, "198.51.100.130");
    assert_eq!(a.branch_count(), 1);
    let route = a
        .branches()
        .flat_map(|b| b.steps)
        .find(|s| s.function.as_str() == "n1/route")
        .unwrap();
    assert!(route.reason.detail.contains(expected), "{route:?}");
    if expected.contains("session differs") || expected.contains("future advertisements") {
        assert!(route.reason.detail.contains(ISP));
        assert!(
            route
                .provenance
                .iter()
                .any(|span| span.file.starts_with("layer ")),
            "{:?}",
            route.provenance
        );
    }
    if expected == "alternatives not collected" {
        assert!(route.reason.detail.contains("203.0.113.3"), "{route:?}");
    }
    if expected == "no route" {
        assert_eq!(route.reason.code, rsim_core::ReasonCode::NoRoute);
        assert_eq!(
            a.branches()
                .next()
                .unwrap()
                .steps
                .last()
                .unwrap()
                .function
                .as_str(),
            "n1/route"
        );
    }
    if let Some(hop) = expected.strip_prefix("via ") {
        assert!(
            route
                .reason
                .detail
                .contains(&format!("via {hop} on Ethernet1/2")),
            "{route:?}"
        );
        assert!(
            matches!(a.verdict(),Some(rsim_core::Verdict::Unknown(r)) if r.code==rsim_core::ReasonCode::IncompleteTable&&r.detail.contains(hop)),
            "{:?}",
            a.verdict()
        );
        assert!(a.reply_of(0).is_none());
    }
    if let Some(k) = kind {
        assert_eq!(a.verdict().unwrap().kind(), k);
        assert!(a.reply_of(0).is_none());
    }
}

#[test]
fn enabled_peer_covers_unseen_permitted_hosts() {
    let config = edge_config().replace("remote-as 64499", "remote-as 64499\n    shutdown");
    let up = Layer::parse("session-up bgp n1 default 203.0.113.2").unwrap();
    let down = replace("n1", config.replace("  ip address 203.0.113.1/30\n", ""));
    for e in builds(edge(&config, None), BTreeMap::new(), &[down, up.clone()]) {
        assert!(
            layer_sessions(&e)
                .iter()
                .any(|(_, peer, state, _)| peer == ISP && *state == "down")
        );
        check(&edge_twin(e), "no route", Some(VerdictKind::Drop));
    }
    for default in [false, true] {
        let mut devices = edge(&config, None);
        if default {
            let Input::Nxos {
                config, collected, ..
            } = &mut devices[0]
            else {
                unreachable!()
            };
            *config = String::from_utf8(config.clone())
                .unwrap()
                .replace("feature bgp", "feature bgp\nip route 0.0.0.0/0 Null0")
                .into_bytes();
            let mut discard = collected.routes.last().unwrap().clone();
            discard.prefix = "0.0.0.0/0".into();
            discard.span = row_span("n1", "routes", "b1", 9);
            collected.routes.push(discard);
        }
        for e in builds(devices, BTreeMap::new(), std::slice::from_ref(&up)) {
            check(
                &edge_twin(e),
                "the peer was inactive, future advertisements are unknown",
                Some(VerdictKind::Unknown),
            );
        }
    }
}

#[test]
fn outside_peer_requires_the_same_presented_as() {
    let config = edge_config();
    let devices = edge(&config, Some(P));
    let tables = n1_tables(&[]);
    assert_eq!(
        row(&assemble_with(devices.clone(), &tables), "n1", P).0,
        Category::Seeded
    );
    for changed in [false, true] {
        let new = if changed {
            config.replace("64501", "64503")
        } else {
            config.replace("description isp", "description upstream")
        };
        for e in builds(devices.clone(), tables.clone(), &[replace("n1", new)]) {
            let b = e.bgp_routing.as_ref().unwrap();
            let process = b.input.processes.iter().find(|p| p.device == "n1").unwrap();
            assert_eq!(process.asn.0, if changed { 64503 } else { 64501 });
            if changed {
                let why = "the AS of the session differs from the base";
                assert!(
                    e.bgp_routing.as_ref().unwrap().gaps["n1"]
                        .iter()
                        .any(|g| g.contains(why))
                );
                assert!(
                    layer_sessions(&e)
                        .iter()
                        .any(|(d, peer, state, cause)| d == "n1"
                            && peer == ISP
                            && *state == "unknown"
                            && cause.contains(why))
                );
                check(&edge_twin(e), why, Some(VerdictKind::Unknown));
            } else {
                check(&edge_twin(e), "via 203.0.113.2", None);
            }
        }
    }
}

#[test]
fn recursive_gateway_requires_proven_med() {
    let config = edge_config().replace("      route-map FROM-ISP in\n", "");
    let q = "192.0.2.0/24";
    for metric in [Some(""), Some("0"), Some("9"), None] {
        let tables = n1_section(|v| {
            let rows = received_rows(v);
            rows.truncate(1);
            rows[0]["ipprefix"] = q.into();
            let path = rows[0]["TABLE_path"]["ROW_path"][0]
                .as_object_mut()
                .unwrap();
            path.remove("metric");
            if let Some(m) = metric {
                path.insert("metric".into(), m.into());
            }
            let peer = &mut v["default"][ISP];
            peer["routes"] = peer["received-routes"].take();
        });
        let layer = Layer::parse(&format!(
            "external-route inject n1 default {ISP} {P} next-hop 192.0.2.9 as-path 64499"
        ))
        .unwrap();
        for e in builds(edge(&config, Some(q)), tables, &[layer]) {
            let b = e.bgp_routing.as_ref().unwrap();
            let installed = &b.installed[&("n1".into(), "default".into())];
            let prefix = q.parse().unwrap();
            assert!(installed.routes.contains_key(&prefix));
            assert_eq!(
                installed.next_hops[&prefix],
                BTreeSet::from([ip("203.0.113.2")])
            );
            let retry = rsim_ingest::bgp_build::resolving(&b.installed);
            assert_eq!(
                retry
                    .get(&("n1".into(), "default".into()))
                    .is_some_and(|i| i.next_hops.contains_key(&prefix)),
                metric.is_some()
            );
            assert_eq!(
                installed.metrics.get(&prefix).copied(),
                metric.map(|m| if m == "9" { 9 } else { 0 })
            );
            let t = edge_twin(e);
            let direct = packet(&t, "192.0.2.9");
            assert_eq!(direct.branch_count(), 1);
            assert!(direct.reply_of(0).is_none());
            assert!(
                direct
                    .branches()
                    .flat_map(|b| b.steps)
                    .any(|s| s.function.as_str() == "n1/route"
                        && s.reason.detail.contains("via 203.0.113.2"))
            );
            if matches!(metric, Some("" | "0")) {
                check(&t, "via 203.0.113.2", None);
            } else {
                check(&t, "next hop not resolved", Some(VerdictKind::Unknown));
            }
        }
    }
}

#[test]
fn matched_permit_keeps_the_input_and_clause() {
    let config = edge_config()
        + "route-map FROM-ISP permit 5\n  match ip address prefix-list SKIP\nip prefix-list SKIP seq 5 permit 192.0.2.0/24\n";
    let allowed = "198.51.100.192/26";
    let denied = "203.0.113.192/26";
    let clause = SourceSpan::new("n1/config", 20, 22);
    let verify = |e: &Estate, source: &str| {
        let b = e.bgp_routing.as_ref().unwrap();
        let r = b.result.as_deref().unwrap().as_ref().unwrap();
        let key = RouteKey::unicast(allowed.parse().unwrap());
        let state = r.routes.route("n1", "default", &key).unwrap();
        let RouteState::Selected(sel) = &*state else {
            panic!("{state:?}")
        };
        assert_eq!(sel.best.local_pref, Some(150));
        let spans = &sel.best.spans;
        if source == "n1/bgp_routes" {
            assert!(spans.contains(&SourceSpan::row(source, 2)));
        }
        let candidates = rsim_routing::bgp::install_candidates(r, &b.input.processes);
        let installed_route = candidates[&("n1".into(), "default".into())]
            .iter()
            .find(|c| c.prefix == key.prefix)
            .unwrap();
        assert_eq!(&installed_route.route.spans, spans);
        assert_eq!(installed_route.gateways, [ip(ISP)]);
        assert!(
            spans.iter().any(|s| s.file.starts_with(source)),
            "{spans:?}"
        );
        assert_eq!(
            spans
                .iter()
                .filter(|s| s.file.as_ref() == "n1/config")
                .collect::<Vec<_>>(),
            [&clause],
            "{spans:?}"
        );
        assert!(!installed(e, "n1").contains(&denied.to_string()));
    };
    let tables = n1_section(|v| {
        let rows = received_rows(v);
        rows[0]["ipprefix"] = denied.into();
        rows[1]["ipprefix"] = allowed.into();
        v["default"][ISP]["routes"]["answer"] = serde_json::json!({});
    });
    verify(
        &assemble_with(edge(&config, Some(allowed)), &tables),
        "n1/bgp_routes",
    );
    let layers = [allowed, denied].map(|p| {
        Layer::parse(&format!(
            "external-route inject n1 default {ISP} {p} as-path 64499"
        ))
        .unwrap()
    });
    for e in builds(
        edge(&config, None),
        n1_tables(&["routes", "received-routes"]),
        &layers,
    ) {
        verify(&e, "layer 1");
        let a = packet(&edge_twin(e), "198.51.100.200");
        let route = a
            .branches()
            .flat_map(|b| b.steps)
            .find(|s| s.function.as_str() == "n1/route")
            .unwrap();
        assert!(route.reason.detail.contains("via 203.0.113.2"));
        assert!(route.provenance.contains(&clause));
        assert!(
            route
                .provenance
                .iter()
                .any(|s| s.file.starts_with("layer 1"))
        );
    }
}

#[test]
fn xr_guard_compares_the_import_metric() {
    let config = fixture("x1-config.txt").replace(
        "route-policy FROM-N1\n",
        "route-policy FROM-N1\n  set med 40\n",
    );
    let n1 = fixture("n1-config.txt")
        .split("  neighbor 203")
        .next()
        .unwrap()
        .replace(
            "ip route 203",
            "ip route 198.51.100.128/25 Null0\nip route 203",
        )
        .replace(
            "    network 203.0.113.64",
            "    network 198.51.100.128/25\n    network 203.0.113.64",
        );
    for metric in [40, 90] {
        let mut devices = inputs_with(&n1, &config);
        let Input::Iosxr { sections, .. } = &mut devices[1] else {
            unreachable!()
        };
        sections.get_mut("rib").unwrap().0 = fixture("x1-rib.txt")
            .replace(&format!("{P} [20/0]"), &format!("{P} [20/{metric}]"))
            .into_bytes();
        let snapshot = assemble(devices.clone());
        let guard = snapshot.guard["x1"]
            .iter()
            .find(|r| r.prefix.to_string() == P)
            .unwrap();
        if metric == 40 {
            assert_eq!(guard.category, Category::Match);
        } else {
            assert_eq!(guard.category, Category::Differ);
            assert_eq!(guard.fields, ["metric"]);
        }
        for e in builds(
            devices,
            BTreeMap::new(),
            &[Layer::parse("session-down bgp x1 default 198.51.100.1").unwrap()],
        ) {
            let t = e.builder.build().unwrap();
            let answer = xr_packet(&t);
            assert!(answer.reply_of(0).is_none());
            assert_eq!(
                answer.verdict().unwrap().kind(),
                if metric == 40 {
                    VerdictKind::Drop
                } else {
                    VerdictKind::Unknown
                }
            );
            let detail = &answer
                .branches()
                .flat_map(|b| b.steps)
                .find(|s| s.function.as_str() == "x1/route")
                .unwrap()
                .reason
                .detail;
            assert!(
                detail.contains(if metric == 40 {
                    "no route"
                } else {
                    GUARD_MISMATCH
                }),
                "{detail}"
            );
        }
    }
}

#[test]
fn removing_redistribution_checks_the_other_border() {
    let config = fixture("x1-config.txt")
        .replace("router bgp 64502","router static\n address-family ipv4 unicast\n  198.51.100.128/25 Null0\n !\n!\nrouter bgp 64502")
        .replace(" address-family ipv4 unicast\n !\n neighbor 198"," address-family ipv4 unicast\n  redistribute static\n !\n neighbor 198");
    let n1 = fixture("n1-config.txt")
        .replace("203.0.113.1/30", "203.0.113.1/29")
        .replace("set local-preference 150", "set local-preference 100")
        .replace(ISP, "203.0.113.3");
    let mut devices = inputs_with(&n1, &config);
    n1_route_via(&mut devices, P, "198.51.100.2", "Ethernet1/1");
    let Input::Nxos { collected, .. } = &mut devices[0] else {
        unreachable!()
    };
    collected.routes[2].prefix = "203.0.113.0/29".into();
    let Input::Iosxr { sections, .. } = &mut devices[1] else {
        unreachable!()
    };
    sections.get_mut("rib").unwrap().0 = fixture("x1-rib.txt")
        .replace(
            "B    198.51.100.128/25 [20/0] via 198.51.100.1, 1d00h",
            "S    198.51.100.128/25 is directly connected, 1d00h, Null0",
        )
        .into_bytes();
    let layer = replace("x1", config.replace("  redistribute static\n", ""));
    for (backup, expected, kind) in [
        (
            None,
            "alternatives not collected",
            Some(VerdictKind::Unknown),
        ),
        (Some(false), "no route", Some(VerdictKind::Drop)),
        (Some(true), "via 203.0.113.3", None),
    ] {
        let tables = backup
            .map(|known| {
                n1_section(|v| {
                    let rows = received_rows(v);
                    rows.retain(|r| r["ipprefix"] == P);
                    let path = &mut rows[0]["TABLE_path"]["ROW_path"][0];
                    path["ipnexthop"] = "203.0.113.3".into();
                    path["aspath"] = "64499 64498".into();
                    let answer = if known {
                        v["default"][ISP]["received-routes"].take()
                    } else {
                        serde_json::json!({"answer":{}})
                    };
                    v["default"] = serde_json::json!({"203.0.113.3":{"received-routes":answer}});
                })
            })
            .unwrap_or_default();
        let snapshot = assemble_with(devices.clone(), &tables);
        assert_eq!(row(&snapshot, "n1", P).0, Category::Match);
        let local = snapshot.guard["x1"]
            .iter()
            .find(|r| r.prefix.to_string() == P)
            .unwrap();
        assert_eq!(local.category, Category::Match, "{local:?}");
        for e in builds(devices.clone(), tables, std::slice::from_ref(&layer)) {
            let t = edge_twin(e);
            let local = xr_packet(&t);
            assert_eq!(local.branch_count(), 1);
            let branch = local.branches().next().unwrap();
            let end = branch.steps.last().unwrap();
            assert_eq!(end.function.as_str(), "x1/route");
            assert!(
                matches!(branch.verdict, rsim_core::Verdict::Drop(r) if r.code == rsim_core::ReasonCode::NullRoute && r.detail.contains(P)),
                "{branch:?}"
            );
            assert!(local.reply_of(0).is_none());
            check(&t, expected, kind);
        }
    }
}

#[test]
fn an_omitted_next_hop_column_of_a_received_row_is_not_the_peer_address() {
    let n1 = fixture("n1-config.txt")
        .replace("    remote-as 64499\n", "    remote-as 64501\n")
        .replace("      route-map FROM-ISP in\n", "");
    let tables = n1_section(|v| {
        for row in received_rows(v) {
            if row["ipprefix"] == "198.51.100.128/25" {
                for path in row["TABLE_path"]["ROW_path"].as_array_mut().unwrap() {
                    path.as_object_mut().unwrap().remove("ipnexthop");
                }
            }
        }
    });
    let estate = assemble_with(inputs_with(&n1, &fixture("x1-config.txt")), &tables);
    let b = estate.bgp_routing.as_ref().unwrap();
    let seeds = &b.input.seeds;
    assert!(
        seeds
            .iter()
            .any(|s| s.key.prefix.to_string() == "192.0.2.128/25")
    );
    assert!(
        !seeds
            .iter()
            .any(|s| s.key.prefix.to_string() == "198.51.100.128/25"
                && s.path.next_hop == Some(ip("203.0.113.2")))
    );
    let g = estate.guard["n1"]
        .iter()
        .find(|g| g.prefix.to_string() == "198.51.100.128/25")
        .unwrap();
    assert_ne!(g.category, Category::Match);
    let affected = seeds.iter().find(|s| s.key.prefix.to_string() == P);
    assert!(affected.is_none());
    assert_eq!(g.category, Category::NotComputed, "{g:?} {:?}", b.gaps);
    assert!(
        g.reason.contains("next hop not collected")
            || g.computed
                .as_ref()
                .and_then(|c| c.unknown.as_ref())
                .is_some_and(|s| s.contains("next hop not collected")),
        "{g:?} {:?}",
        b.gaps
    );
}

#[test]
fn withdrawing_a_static_default_does_not_establish_an_idle_connected_peer() {
    let config = edge_config();
    let with_default = config.replace("feature bgp", "feature bgp\nip route 0.0.0.0/0 Null0");
    let mut devices = edge(&with_default, None);
    let Input::Nxos { collected, .. } = &mut devices[0] else {
        unreachable!()
    };
    let mut discard = collected.routes.last().unwrap().clone();
    discard.prefix = "0.0.0.0/0".into();
    discard.span = row_span("n1", "routes", "b1", 9);
    collected.routes.push(discard);
    let summary = serde_json::json!({"TABLE_vrf":{"ROW_vrf":[{"vrf-name-out":"default","TABLE_neighbor":{"ROW_neighbor":[
        {"neighbor-id":ISP,"remoteas":"64499","state":"Idle"}
    ]}}]}});
    let idle = Section::Fresh(summary.to_string().into_bytes(), "n1/bgp_sessions".into());
    for tables in [false, true] {
        let mut sections = if tables {
            n1_tables(&["received-routes", "routes"])
        } else {
            BTreeMap::new()
        };
        sections
            .entry("n1".into())
            .or_default()
            .insert(rsim_ingest::bgp::SESSIONS.into(), idle.clone());
        let independently_observed = assemble_with(edge(&config, None), &sections);
        check(
            &edge_twin(independently_observed),
            "no route",
            Some(VerdictKind::Drop),
        );
        for candidate in [
            config.clone(),
            config.replace("set local-preference 150", "set local-preference 160"),
        ] {
            for e in builds(
                devices.clone(),
                sections.clone(),
                &[replace("n1", candidate)],
            ) {
                let b = e.bgp_routing.as_ref().unwrap();
                assert!(b.input.processes[0].neighbors[&ip(ISP)].shutdown);
                assert!(b.input.seeds.is_empty());
                assert!(e.control.sessions.iter().any(|s| s.peer == ip(ISP)
                    && s.state.name() == "down"
                    && s.cause.contains("Idle")));
                check(&edge_twin(e), "no route", Some(VerdictKind::Drop));
            }
        }
        let changed = config.replace("remote-as 64499", "remote-as 64498");
        for e in builds(devices.clone(), sections, &[replace("n1", changed)]) {
            assert!(
                e.control
                    .sessions
                    .iter()
                    .any(|s| s.peer == ip(ISP) && s.state.name() == "unknown")
            );
            check(
                &edge_twin(e),
                "future advertisements",
                Some(VerdictKind::Unknown),
            );
        }
    }
}
