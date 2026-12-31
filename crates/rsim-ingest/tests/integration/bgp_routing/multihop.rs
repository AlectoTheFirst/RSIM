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
