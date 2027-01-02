//! The collected best peer cannot supply missing router IDs at an ECMP cut.
use rsim_core::{Header, PROTO_TCP, ReasonCode, Verdict};
use rsim_engine::{Answer, Executor, Query};
use rsim_guard::Category;
use rsim_ingest::bgp::Collected as Section;
use rsim_ingest::collected::{Collected, RouteRow, row_span};
use rsim_ingest::estate::{self, Estate, Input};
use rsim_ingest::scenario::{Layer, SourcePatch};
use rsim_routing::bgp::{Convergence, Decision, Reason, RouteKey, RouteState, decide};
use rsim_test_support::delta;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

const PREFIX: &str = "198.51.100.128/25";
const PEERS: [&str; 3] = ["203.0.113.2", "203.0.113.3", "203.0.113.4"];

fn ip(value: &str) -> IpAddr {
    value.parse().unwrap()
}

fn edge(limit: u32) -> String {
    let mut config = json!({
        "interfaces":{"ethernet":{"eth0":{"address":["203.0.113.1/29"]},"eth1":{"address":["192.0.2.1/24"]}}},
        "protocols":{"bgp":{
            "system-as":"64501","parameters":{"router-id":"192.0.2.1"},
            "address-family":{"ipv4-unicast":{"maximum-paths":{"ebgp":limit.to_string()}}},
            "neighbor":{}
        }}
    });
    for peer in PEERS {
        config["protocols"]["bgp"]["neighbor"][peer] =
            json!({"remote-as":"64499","address-family":{"ipv4-unicast":{}}});
    }
    config.to_string()
}

fn input(
    reverse: bool,
) -> (
    Vec<Input>,
    BTreeMap<String, rsim_ingest::bgp::SessionSections>,
) {
    let mut order = PEERS;
    if reverse {
        order.reverse();
    }
    let mut data = json!({"default":{}});
    let mut rows = vec![
        ("203.0.113.0/29", "connected", None, "eth0"),
        ("192.0.2.0/24", "connected", None, "eth1"),
    ];
    for peer in order {
        rows.push((PREFIX, "bgp", Some(peer), "eth0"));
        data["default"][peer] = json!({"received-routes":{"answer":{"receivedRoutes":{(PREFIX):{
            "network":PREFIX,"nextHop":peer,"metric":0,"weight":0,
            "path":"64499","origin":"IGP","community":{"string":"64496:1"}
        }},"totalPrefixCounter":1}},
        "routes":{"answer":{"routes":{(PREFIX):[{
            "valid":true,"bestpath":peer==PEERS[0],"path":"64499","origin":"IGP",
            "nexthops":[{"ip":peer}],"metric":0,"weight":0,"locPrf":100,
            "community":{"string":"64496:1"}
        }]},"numRoutes":1}}});
    }
    let devices = vec![Input::Vyos {
        name: "v".into(),
        file: "v/config".into(),
        config: edge(3).into_bytes(),
        collected: Collected {
            routes: rows
                .into_iter()
                .enumerate()
                .map(|(i, (prefix, protocol, hop, interface))| RouteRow {
                    vrf: "default".into(),
                    prefix: prefix.into(),
                    protocol: protocol.into(),
                    selected: true,
                    next_hop: hop.map(Into::into),
                    interface: Some(interface.into()),
                    kind: None,
                    active: None,
                    span: row_span("v", "routes", "b1", i as u64),
                    distance: None,
                    metric: None,
                })
                .collect(),
            ..Collected::default()
        },
    }];
    let tables = BTreeMap::from([(
        "v".into(),
        BTreeMap::from([(
            rsim_ingest::bgp_routes::ROUTES.into(),
            Section::Fresh(data.to_string().into_bytes(), "v/bgp_routes".into()),
        )]),
    )]);
    (devices, tables)
}

fn check(e: Estate, expected: &[&str], paths: &[rsim_routing::bgp::BgpPath]) -> Answer {
    let key = RouteKey::unicast(PREFIX.parse().unwrap());
    let b = e.bgp_routing.as_ref().unwrap();
    let result = b.result.as_deref().unwrap().as_ref().unwrap();
    let group = result
        .groups
        .iter()
        .find(|g| g.keys.contains(&key))
        .unwrap();
    let state = result.routes.route("v", "default", &key).unwrap();
    let unchanged = expected.len() == 3;
    assert_eq!(group.used_observed, unchanged, "{group:?}");
    assert_eq!(
        b.input
            .observed
            .iter()
            .any(|o| o.device == "v" && o.key == key),
        unchanged
    );
    let peers = expected.iter().map(|h| ip(h)).collect::<BTreeSet<_>>();
    if expected.is_empty() {
        let process = b.input.processes.iter().find(|p| p.device == "v").unwrap();
        let options = process.options.of_family(key.family);
        assert_eq!(options.maximum_paths_ebgp, Some(2));
        let decision = decide(paths, &options, process.profile().as_ref());
        let Decision::Unknown(u) = decision else {
            panic!("{decision:?}")
        };
        assert_eq!(u.reason, Reason::RouterIdNotKnown, "{u}");
        assert_eq!(
            u.details,
            PEERS
                .iter()
                .map(|peer| format!("path from {peer}"))
                .collect()
        );
        // The group and the published route carry the convergence cause
        // with the complete direct decision in its details.
        let Convergence::Unknown { reason } = &group.convergence else {
            panic!("{group:?}")
        };
        assert_eq!(reason.reason, Reason::ConvergenceNotDetermined);
        assert_eq!(reason.details, BTreeSet::from([u.to_string()]));
        let RouteState::Unknown(route) = &*state else {
            panic!("{state:?}")
        };
        assert_eq!(route, reason);
    } else {
        let RouteState::Selected(s) = &*state else {
            panic!("{state:?} {group:?}")
        };
        assert_eq!(s.best.peer.address, Some(ip(expected[0])));
        assert_eq!(s.multipath().count(), expected.len());
        assert_eq!(
            s.multipath()
                .map(|p| p.next_hop.unwrap())
                .collect::<BTreeSet<_>>(),
            peers
        );
    }
    let t = e.builder.build().unwrap();
    let h = Header::request(ip("192.0.2.7"), ip("198.51.100.130"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(0x02);
    let q = Query::path(&t, &h).with_ingress("v", "eth1");
    let answer = Executor::new(&t).run(&q).unwrap();
    let mut gateways = BTreeSet::new();
    assert_eq!(answer.branch_count(), expected.len().max(1));
    for (index, branch) in answer.branches().enumerate() {
        let route = branch
            .steps
            .iter()
            .find(|s| s.function.as_str() == "v/route")
            .unwrap();
        if expected.is_empty() {
            assert!(
                matches!(branch.verdict,Verdict::Unknown(r) if r.detail.contains("router id not known")),
                "{branch:?}"
            );
            assert!(!route.reason.detail.contains("via "));
        } else {
            let hop = expected
                .iter()
                .copied()
                .find(|hop| route.reason.detail.contains(&format!("via {hop} on eth0")))
                .unwrap_or_else(|| panic!("{route:?}"));
            assert!(
                matches!(branch.verdict,Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable && r.detail.contains(hop)),
                "{:?}",
                branch.verdict
            );
            assert!(gateways.insert(ip(hop)));
        }
        assert!(answer.reply_of(index).is_none());
    }
    assert_eq!(gateways, peers);
    answer
}

#[test]
fn vyos_ecmp_truncation_requires_ids_even_with_a_collected_best_peer() {
    let hashes = BTreeMap::from([(("v".into(), "config".into()), "original".into())]);
    for reverse in [false, true] {
        let (devices, tables) = input(reverse);
        let snapshot = estate::assemble_with(devices.clone(), &tables);
        let row = snapshot.guard["v"]
            .iter()
            .find(|r| r.vrf == "default" && r.prefix.to_string() == PREFIX)
            .unwrap();
        assert_eq!(
            row.category,
            Category::Seeded,
            "{row:?} {:?}",
            snapshot.bgp_routing.as_ref().unwrap().gaps
        );
        assert_eq!(row.computed.as_ref().unwrap().next_hops.len(), 3);
        let key = RouteKey::unicast(PREFIX.parse().unwrap());
        let result = snapshot
            .bgp_routing
            .as_ref()
            .unwrap()
            .result
            .as_deref()
            .unwrap()
            .as_ref()
            .unwrap();
        let state = result.routes.route("v", "default", &key).unwrap();
        let RouteState::Selected(s) = &*state else {
            panic!("{state:?}")
        };
        let mut paths = s.multipath().cloned().collect::<Vec<_>>();
        assert_eq!(paths.len(), 3);
        assert!(paths.iter().all(|p| p.peer.router_id.is_none()));
        if reverse {
            paths.reverse();
        }
        let mut with_ids = paths.clone();
        let process = snapshot
            .bgp_routing
            .as_ref()
            .unwrap()
            .input
            .processes
            .iter()
            .find(|p| p.device == "v")
            .unwrap();
        let mut options = process.options.of_family(key.family).into_owned();
        options.maximum_paths_ebgp = Some(2);
        for order in [[1, 2, 3], [3, 2, 1]] {
            for (p, id) in with_ids.iter_mut().zip(order) {
                p.peer.router_id = Some(std::net::Ipv4Addr::new(192, 0, 2, id));
            }
            let decision = decide(&with_ids, &options, process.profile().as_ref());
            assert!(
                matches!(decision,Decision::Unknown(ref u) if u.reason==Reason::VendorRuleNotKnown && u.details.iter().any(|d|d.contains("path order"))),
                "{decision:?}"
            );
            let mut specified = options.clone();
            specified.compare_routerid = true;
            specified.frr_release = Some((9, 1));
            let decision = decide(&with_ids, &specified, process.profile().as_ref());
            let Decision::Best {
                best, multipath, ..
            } = decision
            else {
                panic!("{decision:?}")
            };
            assert_eq!(
                with_ids[best].peer.router_id,
                Some(std::net::Ipv4Addr::new(192, 0, 2, 1))
            );
            let winner = with_ids[best].next_hop.unwrap();
            let second = PEERS.into_iter().map(ip).find(|h| *h != winner).unwrap();
            assert_eq!(
                multipath
                    .iter()
                    .map(|&i| with_ids[i].next_hop.unwrap())
                    .collect::<Vec<_>>(),
                [winner, second]
            );
        }
        let twin = snapshot.builder.build().unwrap();
        let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
        let cut = Layer::Source(SourcePatch::ReplaceSection {
            device: "v".into(),
            section: "config".into(),
            base_blob_hash: "original".into(),
            text: edge(2),
        });
        let down =
            |peer: &str| Layer::parse(&format!("session-down bgp v default {peer}")).unwrap();
        for (layers, expected) in [
            (vec![cut.clone()], vec![]),
            (vec![cut, down(PEERS[0]), down(PEERS[1])], vec![PEERS[2]]),
            (vec![], PEERS.to_vec()),
        ] {
            let full =
                estate::assemble_scenario(devices.clone(), &tables, &hashes, &layers).unwrap();
            let held = estate::assemble_scenario_on(
                &base,
                &twin,
                devices.clone(),
                &tables,
                &hashes,
                &layers,
            )
            .unwrap();
            assert!(delta::same(&full, &held, &twin).is_some());
            delta::same_path(
                &check(full, &expected, &paths),
                &check(held, &expected, &paths),
            );
        }
    }
}
