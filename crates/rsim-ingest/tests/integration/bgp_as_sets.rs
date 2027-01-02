//! A historical accepted table says what the snapshot saw. It cannot
//! establish the wire disposition of a set after an unmodelled policy edit.
use rsim_core::{Header, PROTO_TCP, ReasonCode, Verdict, VerdictKind};
use rsim_engine::{Executor, Query};
use rsim_guard::Category;
use rsim_ingest::bgp::{Collected as Section, Outcome};
use rsim_ingest::bgp_routes::ROUTES;
use rsim_ingest::collected::{Collected, RouteRow, row_span};
use rsim_ingest::estate::{self, Estate, Input};
use rsim_ingest::scenario::{Layer, SourcePatch};
use rsim_routing::bgp::{RouteKey, SegmentKind};
use rsim_test_support::delta;
use serde_json::json;
use std::collections::BTreeMap;
use std::net::IpAddr;

fn ip(value: &str) -> IpAddr {
    value.parse().unwrap()
}

#[test]
fn vyos_historical_sets_do_not_authorise_a_wire_result_after_a_rejection_edit() {
    let prefix = "198.51.100.128/25";
    let peer = "203.0.113.2";
    let config = json!({
        "interfaces":{"ethernet":{"eth0":{"address":["203.0.113.1/30"]},"eth1":{"address":["192.0.2.1/24"]}}},
        "protocols":{
            "static":{"route":{"198.51.100.0/25":{"blackhole":{}}}},
            "bgp":{"system-as":"64501","parameters":{"router-id":"192.0.2.1"},
                "neighbor":{(peer):{"remote-as":"64501","address-family":{"ipv4-unicast":{}}}}
            }
        }
    });
    let rows = [
        ("203.0.113.0/30", "connected", None, Some("eth0"), None),
        ("192.0.2.0/24", "connected", None, Some("eth1"), None),
        ("198.51.100.0/25", "static", None, None, Some("blackhole")),
        (prefix, "bgp", Some(peer), Some("eth0"), None),
    ];
    let devices = vec![Input::Vyos {
        name: "v".into(),
        file: "v/config".into(),
        config: config.to_string().into_bytes(),
        collected: Collected {
            routes: rows
                .into_iter()
                .enumerate()
                .map(|(i, (prefix, protocol, hop, interface, kind))| RouteRow {
                    vrf: "default".into(),
                    prefix: prefix.into(),
                    protocol: protocol.into(),
                    selected: true,
                    next_hop: hop.map(Into::into),
                    interface: interface.map(Into::into),
                    kind: kind.map(Into::into),
                    active: None,
                    span: row_span("v", "routes", "b1", i as u64),
                    distance: None,
                    metric: None,
                })
                .collect(),
            ..Collected::default()
        },
    }];
    let mut reject = config.clone();
    reject["protocols"]["bgp"]["parameters"]["reject-as-sets"] = json!({});
    let layer = Layer::Source(SourcePatch::ReplaceSection {
        device: "v".into(),
        section: "config".into(),
        base_blob_hash: "original".into(),
        text: reject.to_string(),
    });
    let hashes = BTreeMap::from([(("v".into(), "config".into()), "original".into())]);
    for (path, kind) in [
        ("64499 {64497,64498}", SegmentKind::Set),
        ("64499 [64497,64498]", SegmentKind::ConfedSet),
    ] {
        let data = json!({"default":{(peer):{"routes":{"answer":{"numRoutes":1,"routes":{(prefix):[{
            "valid":true,"bestpath":true,"path":path,"origin":"IGP","nexthops":[{"ip":peer}],
            "metric":0,"weight":0,"locPrf":100,"community":{"string":"64496:1"}
        }]}}}}}});
        let tables = BTreeMap::from([(
            "v".into(),
            BTreeMap::from([(
                ROUTES.into(),
                Section::Fresh(data.to_string().into_bytes(), "v/bgp_routes".into()),
            )]),
        )]);
        let snapshot = estate::assemble_with(devices.clone(), &tables);
        let row = snapshot.guard["v"]
            .iter()
            .find(|r| r.vrf == "default" && r.prefix.to_string() == prefix)
            .unwrap();
        assert_eq!(row.category, Category::Seeded, "{path} {row:?}");
        let twin = snapshot.builder.build().unwrap();
        let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
        for layers in [std::slice::from_ref(&layer), &[]] {
            let full =
                estate::assemble_scenario(devices.clone(), &tables, &hashes, layers).unwrap();
            let held = estate::assemble_scenario_on(
                &base,
                &twin,
                devices.clone(),
                &tables,
                &hashes,
                layers,
            )
            .unwrap();
            assert!(delta::same(&full, &held, &twin).is_some());
            let check = |e: Estate| {
                let coverage = &e.bgp_coverage["v"];
                assert_eq!(coverage.commands.len(), 1);
                assert_eq!(coverage.commands[0].outcome, Outcome::Complete);
                let b = e.bgp_routing.as_ref().unwrap();
                let key = RouteKey::unicast(prefix.parse().unwrap());
                let seed = b
                    .input
                    .seeds
                    .iter()
                    .find(|s| s.key == key && s.neighbor == ip(peer))
                    .unwrap();
                assert!(!seed.received);
                assert_eq!(
                    coverage.commands[0].direction,
                    rsim_ingest::bgp_routes::Direction::Accepted
                );
                assert_eq!(coverage.commands[0].peer, ip(peer));
                assert_eq!(coverage.commands[0].paths, 1);
                assert!(!b.input.seeds.iter().any(|s| s.received && s.key == key));
                assert_eq!(seed.path.as_path.segments[1].kind, kind);
                assert!(
                    seed.path
                        .spans
                        .contains(&rsim_core::SourceSpan::row("v/bgp_routes", 1))
                );
                let rejected = !layers.is_empty();
                let gap = "parameters reject-as-sets";
                assert_eq!(
                    b.gaps.values().flatten().any(|g| g.contains(gap)),
                    rejected,
                    "{:?}",
                    b.gaps
                );
                let t = e.builder.build().unwrap();
                let packet = |dst: &str| {
                    let h = Header::request(ip("192.0.2.7"), ip(dst), PROTO_TCP)
                        .with_src_port(40000)
                        .with_dst_port(443)
                        .with_tcp_flags(0x02);
                    let q = Query::path(&t, &h).with_ingress("v", "eth1");
                    Executor::new(&t).run(&q).unwrap()
                };
                let answer = packet("198.51.100.130");
                assert!(answer.branch_count() > 0);
                for (i, branch) in answer.branches().enumerate() {
                    let route = branch
                        .steps
                        .iter()
                        .find(|s| s.function.as_str() == "v/route")
                        .unwrap();
                    if rejected {
                        assert!(
                            matches!(branch.verdict,Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable&&r.detail.contains(gap)),
                            "{path} {branch:?}"
                        );
                        assert!(!route.reason.detail.contains("via "));
                    } else {
                        assert!(
                            route.reason.detail.contains("via 203.0.113.2 on eth0"),
                            "{route:?}"
                        );
                        assert!(
                            matches!(branch.verdict,Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable&&r.detail.contains(peer)),
                            "{path} {branch:?}"
                        );
                    }
                    assert!(answer.reply_of(i).is_none());
                }
                let control = packet("198.51.100.7");
                assert_eq!(
                    control.verdict().unwrap().kind(),
                    VerdictKind::Drop,
                    "{control:?}"
                );
                (answer, control)
            };
            let (a, c) = check(full);
            let (b, d) = check(held);
            delta::same_path(&a, &b);
            delta::same_path(&c, &d);
        }
        let mut raw_config = config.clone();
        raw_config["protocols"]["bgp"]["neighbor"][peer]["remote-as"] = json!("64499");
        let mut raw_devices = devices.clone();
        let Input::Vyos { config: before, .. } = &mut raw_devices[0] else {
            unreachable!()
        };
        *before = raw_config.to_string().into_bytes();
        let mut denied = raw_config;
        denied["policy"]["route-map"]["DENY"]["rule"]["10"] = json!({"action":"deny"});
        denied["protocols"]["bgp"]["neighbor"][peer]["address-family"]["ipv4-unicast"]["route-map"]
            ["import"] = json!("DENY");
        let raw = json!({"default":{(peer):{"received-routes":{"answer":{"totalPrefixCounter":1,"receivedRoutes":{(prefix):{
            "network":prefix,"nextHop":peer,"path":path,"origin":"IGP","metric":0,"weight":0,"locPrf":100,"community":{"string":"64496:1"}
        }}}}}}});
        let raw_tables = BTreeMap::from([(
            "v".into(),
            BTreeMap::from([(
                ROUTES.into(),
                Section::Fresh(raw.to_string().into_bytes(), "v/bgp_routes".into()),
            )]),
        )]);
        let reject = Layer::Source(SourcePatch::ReplaceSection {
            device: "v".into(),
            section: "config".into(),
            base_blob_hash: "original".into(),
            text: denied.to_string(),
        });
        let e = estate::assemble_scenario(raw_devices, &raw_tables, &hashes, &[reject]).unwrap();
        let coverage = &e.bgp_coverage["v"];
        assert_eq!(coverage.commands.len(), 1);
        assert_eq!(coverage.commands[0].outcome, Outcome::Complete);
        assert_eq!(
            coverage.commands[0].direction,
            rsim_ingest::bgp_routes::Direction::Received
        );
        let b = e.bgp_routing.as_ref().unwrap();
        assert!(
            b.input.seeds.iter().any(|s| s.received
                && s.neighbor == ip(peer)
                && s.key.prefix.to_string() == prefix)
        );
        assert!(
            b.installed
                .get(&("v".into(), "default".into()))
                .is_none_or(|r| !r.routes.contains_key(&prefix.parse().unwrap()))
        );
        let twin = e.builder.build().unwrap();
        let h = Header::request(ip("192.0.2.7"), ip("198.51.100.130"), PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443)
            .with_tcp_flags(2);
        let a = Executor::new(&twin)
            .run(&Query::path(&twin, &h).with_ingress("v", "eth1"))
            .unwrap();
        assert!(
            matches!(a.verdict(),Some(Verdict::Drop(r)) if r.code==ReasonCode::NoRoute),
            "{:?}",
            a.verdict()
        );
        assert!(a.reply_of(0).is_none());
    }
}
