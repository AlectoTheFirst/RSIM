//! Two independent origins behind one VyOS edge, with the same AS path.
use rsim_core::{Header, PROTO_TCP, ReasonCode, Verdict};
use rsim_engine::{Answer, Executor, Query};
use rsim_guard::Category;
use rsim_ingest::collected::{Collected, RouteRow, row_span};
use rsim_ingest::estate::{self, Estate, Input};
use rsim_ingest::scenario::{Layer, SourcePatch};
use rsim_routing::bgp::{RouteKey, RouteState};
use rsim_test_support::delta;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

const PREFIX: &str = "198.51.100.128/25";
const A: &str = "203.0.113.2";
const B: &str = "203.0.113.6";
const C: &str = "203.0.113.10";

fn ip(value: &str) -> IpAddr {
    value.parse().unwrap()
}

fn edge(limit: Option<u32>) -> String {
    let mut config = json!({
        "interfaces":{"ethernet":{
            "eth0":{"address":["203.0.113.1/30"]},
            "eth1":{"address":["203.0.113.5/30"]},
            "eth2":{"address":["192.0.2.1/24"]},
            "eth3":{"address":["203.0.113.9/30"]}
        }},
        "protocols":{"bgp":{
            "system-as":"64501","parameters":{"router-id":"192.0.2.10","bestpath":{"compare-routerid":{}}},
            "neighbor":{
                (A):{"remote-as":"64499","address-family":{"ipv4-unicast":{}}},
                (B):{"remote-as":"64499","address-family":{"ipv4-unicast":{}}}
            }
        }}
    });
    if let Some(paths) = limit {
        config["protocols"]["bgp"]["address-family"] =
            json!({"ipv4-unicast":{"maximum-paths":{"ebgp":paths.to_string()}}});
    }
    config.to_string()
}

fn routes(name: &str, entries: &[(&str, &str, Option<&str>, &str)]) -> Collected {
    Collected {
        routes: entries
            .iter()
            .enumerate()
            .map(|(index, &(prefix, protocol, hop, interface))| RouteRow {
                vrf: "default".into(),
                prefix: prefix.into(),
                protocol: protocol.into(),
                selected: true,
                next_hop: hop.map(Into::into),
                interface: Some(interface.into()),
                kind: None,
                active: None,
                span: row_span(name, "routes", "b1", index as u64),
                distance: None,
                metric: None,
            })
            .collect(),
        ..Collected::default()
    }
}

fn devices(swap_ids: bool, reverse: bool, differ: bool) -> Vec<Input> {
    let mut out = vec![Input::Vyos {
        name: "edge".into(),
        file: "edge/config".into(),
        config: edge(Some(2)).into_bytes(),
        collected: routes(
            "edge",
            &[
                ("203.0.113.0/30", "connected", None, "eth0"),
                ("203.0.113.4/30", "connected", None, "eth1"),
                ("192.0.2.0/24", "connected", None, "eth2"),
                ("203.0.113.8/30", "connected", None, "eth3"),
                (PREFIX, "bgp", Some(A), "eth0"),
                if differ {
                    (PREFIX, "bgp", Some(C), "eth3")
                } else {
                    (PREFIX, "bgp", Some(B), "eth1")
                },
            ],
        ),
    }];
    for (name, hop, local, prefix) in [
        ("a", A, "203.0.113.1", "203.0.113.0/30"),
        ("b", B, "203.0.113.5", "203.0.113.4/30"),
    ] {
        let id = if (hop == A) ^ swap_ids { 2 } else { 3 };
        let config = format!(
            "hostname {name}
feature bgp
interface Ethernet1/1
  no switchport
  ip address {hop}/30
  no shutdown
ip route {PREFIX} Null0
router bgp 64499
  router-id 192.0.2.{id}
  address-family ipv4 unicast
    network {PREFIX}
  neighbor {local}
    remote-as 64501
    address-family ipv4 unicast
"
        );
        out.push(Input::Nxos {
            name: name.into(),
            file: format!("{name}/config"),
            config: config.into_bytes(),
            sections: BTreeMap::new(),
            collected: routes(
                name,
                &[
                    (prefix, "direct", None, "Ethernet1/1"),
                    (PREFIX, "static", None, "Null0"),
                ],
            ),
        });
    }
    if reverse {
        out.reverse();
    }
    out
}

fn guard(e: &Estate, differ: bool) {
    let row = e.guard["edge"]
        .iter()
        .find(|r| r.vrf == "default" && r.prefix.to_string() == PREFIX)
        .unwrap();
    assert_eq!(
        row.category,
        if differ {
            Category::Differ
        } else {
            Category::Match
        },
        "{row:?}"
    );
    assert_eq!(
        row.computed.as_ref().unwrap().next_hops,
        ["203.0.113.2@eth0", "203.0.113.6@eth1"]
    );
    assert_eq!(
        row.collected.as_ref().unwrap().next_hops,
        [
            "203.0.113.2@eth0",
            if differ {
                "203.0.113.10@eth3"
            } else {
                "203.0.113.6@eth1"
            }
        ]
    );
    assert_eq!(row.fields.contains(&"next_hops"), differ);
}

// Check the solver separately from the guard and actual packet alternatives.
// No ARP entries are supplied, so each known gateway ends at its own lookup.
fn packet(e: Estate, best: &str, eligible: &[&str], unknown_limit: bool) -> Answer {
    let b = e.bgp_routing.as_ref().unwrap();
    let result = b.result.as_deref().unwrap().as_ref().unwrap();
    let key = RouteKey::unicast(PREFIX.parse().unwrap());
    let state = result.routes.route("edge", "default", &key).unwrap();
    let RouteState::Selected(s) = &*state else {
        panic!("{state:?}")
    };
    assert_eq!(s.best.next_hop, Some(ip(best)));
    assert_eq!(s.capacity_unknown, unknown_limit);
    assert_eq!(s.multipath().count(), eligible.len());
    assert_eq!(
        s.multipath()
            .map(|p| p.next_hop.unwrap())
            .collect::<BTreeSet<_>>(),
        eligible.iter().map(|h| ip(h)).collect()
    );
    let t = e.builder.build().unwrap();
    gateway_packets(&t, eligible, unknown_limit)
}

fn gateway_packets(t: &rsim_engine::Twin, eligible: &[&str], unknown_limit: bool) -> Answer {
    let h = Header::request(ip("192.0.2.7"), ip("198.51.100.130"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(0x02);
    let q = Query::path(t, &h).with_ingress("edge", "eth2");
    let answer = Executor::new(t).run(&q).unwrap();
    let mut gateways = BTreeSet::new();
    assert_eq!(
        answer.branch_count(),
        if unknown_limit { 1 } else { eligible.len() }
    );
    for (index, branch) in answer.branches().enumerate() {
        let route = branch
            .steps
            .iter()
            .find(|s| s.function.as_str() == "edge/route")
            .unwrap();
        if unknown_limit {
            assert!(
                matches!(branch.verdict,Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable && r.detail.contains("BGP multipath installation limit unknown")),
                "{branch:?}"
            );
            assert!(!route.reason.detail.contains("via "));
        } else {
            let hop = eligible
                .iter()
                .copied()
                .find(|hop| route.reason.detail.contains(&format!("via {hop}")))
                .unwrap_or_else(|| panic!("{route:?}"));
            let iface = if hop == A { "eth0" } else { "eth1" };
            assert!(
                route
                    .reason
                    .detail
                    .contains(&format!("via {hop} on {iface}"))
            );
            assert!(
                matches!(branch.verdict,Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable && r.detail.contains(hop)),
                "{:?}",
                branch.verdict
            );
            assert!(gateways.insert(hop));
        }
        assert!(answer.reply_of(index).is_none());
    }
    if !unknown_limit {
        assert_eq!(gateways, eligible.iter().copied().collect());
    }
    answer
}

#[test]
fn vyos_ecmp_capacity_and_gateway_membership_are_independent_of_the_best_peer() {
    let tables = BTreeMap::new();
    let hashes = BTreeMap::from([(("edge".into(), "config".into()), "original".into())]);
    for reverse in [false, true] {
        // The accepted path marker agrees with the best peer, but cannot
        // certify a second gateway.
        let accepted = json!({"default":{(A):{"routes":{"answer":{"numRoutes":1,"routes":{(PREFIX):[{
            "valid":true,"bestpath":true,"path":"64499","origin":"IGP","nexthops":[{"ip":A}],"metric":0,"weight":0
        }]}}}}}});
        let marked = BTreeMap::from([(
            "edge".into(),
            BTreeMap::from([(
                rsim_ingest::bgp_routes::ROUTES.into(),
                rsim_ingest::bgp::Collected::Fresh(
                    accepted.to_string().into_bytes(),
                    "edge/bgp_routes".into(),
                ),
            )]),
        )]);
        let mismatch = estate::assemble_with(devices(false, reverse, true), &marked);
        let b = mismatch.bgp_routing.as_ref().unwrap();
        let key = RouteKey::unicast(PREFIX.parse().unwrap());
        let observed = b
            .input
            .observed
            .iter()
            .find(|o| o.device == "edge" && o.key == key)
            .unwrap();
        assert_eq!(observed.peers, BTreeSet::from([ip(A)]));
        assert_eq!(observed.next_hops, BTreeSet::from([ip(A), ip(C)]));
        let result = b.result.as_deref().unwrap().as_ref().unwrap();
        let state = result.routes.route("edge", "default", &key).unwrap();
        let RouteState::Selected(s) = &*state else {
            panic!("{state:?}")
        };
        assert_eq!(s.best.peer.address, Some(ip(A)));
        assert!(!s.matches_next_hops(&observed.next_hops));
        guard(&mismatch, true);
        for swap in [false, true] {
            let inputs = devices(swap, reverse, false);
            let snapshot = estate::assemble_with(inputs.clone(), &tables);
            guard(&snapshot, false);
            let twin = snapshot.builder.build().unwrap();
            let base = estate::assemble_base(inputs.clone(), &tables, &twin).unwrap();
            let best = if swap { B } else { A };
            let other = if swap { A } else { B };
            let replace = |limit| {
                Layer::Source(SourcePatch::ReplaceSection {
                    device: "edge".into(),
                    section: "config".into(),
                    base_blob_hash: "original".into(),
                    text: edge(limit),
                })
            };
            let down = Layer::parse(&format!("session-down bgp edge default {best}")).unwrap();
            for (layers, winner, eligible, unknown) in [
                (vec![replace(None)], best, vec![A, B], true),
                (vec![replace(None), down.clone()], other, vec![other], false),
                (vec![replace(Some(1))], best, vec![best], false),
                (vec![down], other, vec![other], false),
                (vec![], best, vec![A, B], false),
            ] {
                let full =
                    estate::assemble_scenario(inputs.clone(), &tables, &hashes, &layers).unwrap();
                let held = estate::assemble_scenario_on(
                    &base,
                    &twin,
                    inputs.clone(),
                    &tables,
                    &hashes,
                    &layers,
                )
                .unwrap();
                delta::same(&full, &held, &twin);
                delta::same_path(
                    &packet(full, winner, &eligible, unknown),
                    &packet(held, winner, &eligible, unknown),
                );
            }
        }
    }
}

#[test]
fn vyos_maximum_paths_outside_cli_range_cannot_select_a_gateway() {
    let inputs = devices(false, false, false);
    let tables = BTreeMap::new();
    let hashes = BTreeMap::from([(("edge".into(), "config".into()), "original".into())]);
    let snapshot = estate::assemble_with(inputs.clone(), &tables);
    guard(&snapshot, false);
    let twin = snapshot.builder.build().unwrap();
    let base = estate::assemble_base(inputs.clone(), &tables, &twin).unwrap();
    for limit in [1, 256, 257, 0, 2] {
        let layers = [Layer::Source(SourcePatch::ReplaceSection {
            device: "edge".into(),
            section: "config".into(),
            base_blob_hash: "original".into(),
            text: edge(Some(limit)),
        })];
        let full = estate::assemble_scenario(inputs.clone(), &tables, &hashes, &layers).unwrap();
        let held =
            estate::assemble_scenario_on(&base, &twin, inputs.clone(), &tables, &hashes, &layers)
                .unwrap();
        assert!(delta::same(&full, &held, &twin).is_some());
        let cases = [full, held].map(|e| {
            if limit == 1 {
                return packet(e, A, &[A], false);
            }
            if limit == 2 || limit == 256 {
                return packet(e, A, &[A, B], false);
            }
            let b = e.bgp_routing.as_ref().unwrap();
            let gap = format!("address-family ipv4-unicast maximum-paths ebgp {limit}");
            assert!(
                b.gaps["edge"].iter().any(|g| g.contains(&gap)),
                "{:?}",
                b.gaps
            );
            assert!(
                b.installed
                    .get(&("edge".into(), "default".into()))
                    .is_none_or(|r| !r.next_hops.contains_key(&PREFIX.parse().unwrap())),
                "{:?}",
                b.installed
            );
            let t = e.builder.build().unwrap();
            let h = Header::request(ip("192.0.2.7"), ip("198.51.100.130"), PROTO_TCP)
                .with_src_port(40000)
                .with_dst_port(443)
                .with_tcp_flags(0x02);
            let q = Query::path(&t, &h).with_ingress("edge", "eth2");
            let answer = Executor::new(&t).run(&q).unwrap();
            assert_eq!(answer.branch_count(), 1, "{limit} {answer:?}");
            let branch = answer.branches().next().unwrap();
            let reason = format!("maximum-paths ebgp {limit}");
            assert!(
                matches!(branch.verdict,Verdict::Unknown(r) if r.detail.contains(&reason)),
                "{limit} {branch:?}"
            );
            let route = branch
                .steps
                .iter()
                .find(|s| s.function.as_str() == "edge/route")
                .unwrap();
            assert!(!route.reason.detail.contains("via "), "{route:?}");
            assert!(answer.reply_of(0).is_none());
            answer
        });
        delta::same_path(&cases[0], &cases[1]);
    }
}

#[test]
fn cisco_zero_maximum_paths_never_clamps_to_a_single_path() {
    use rsim_ingest::{
        bgp_config::{UNICAST, span},
        iosxe, iosxr, nxos, stanza,
    };
    use rsim_routing::bgp::Family;
    for vendor in ["iosxe", "iosxr", "nxos"] {
        for (af, family) in [
            ("ipv4 unicast", Family::Ipv4Unicast),
            ("ipv6 unicast", Family::Ipv6Unicast),
            ("l2vpn evpn", Family::EvpnIpPrefix),
        ] {
            if vendor == "iosxe" && family.is_evpn() {
                continue;
            }
            for internal in [false, true] {
                let kind = if internal {
                    " ibgp"
                } else if vendor == "iosxr" {
                    " ebgp"
                } else {
                    ""
                };
                for count in [2, 0] {
                    let command = format!("maximum-paths{kind} {count}");
                    let text = format!("router bgp 64500\n address-family {af}\n  {command}\n");
                    let doc = if vendor == "iosxe" {
                        iosxe::read_text(text.as_bytes())
                    } else {
                        stanza::read_indented(&text)
                    };
                    let router = &doc.root.children()[0];
                    let id = |s: &str| s.to_string();
                    let mut read = BTreeSet::new();
                    let file = "edge/config".into();
                    let bgp = match vendor {
                        "iosxe" => iosxe::bgp::read(router, &mut read, &id),
                        "iosxr" => iosxr::bgp::read(router, &mut read, &id),
                        _ => nxos::bgp::read(router, &mut read, &id),
                    };
                    let d = match vendor {
                        "iosxe" => iosxe::bgp_config::read(&doc, &bgp, file, &id, &mut read),
                        "iosxr" => iosxr::bgp_config::read(&doc, &bgp, file, &id, &mut read),
                        _ => nxos::bgp_config::read(&doc, &bgp, file, &id, &mut read),
                    };
                    let options = &d.processes[0].options;
                    let actual = options
                        .family_paths
                        .get(&family)
                        .and_then(|m| if internal { m.ibgp } else { m.ebgp });
                    assert_eq!(
                        actual,
                        (count > 0).then_some(count),
                        "{vendor} {text} {:?}",
                        d.gaps
                    );
                    assert_eq!(
                        d.gaps.len(),
                        usize::from(count == 0),
                        "{vendor} {text} {:?}",
                        d.gaps
                    );
                    if count == 0 {
                        let gap = &d.gaps[0];
                        let scope = if family.is_evpn() {
                            BTreeSet::from(UNICAST)
                        } else {
                            BTreeSet::from([family])
                        };
                        assert_eq!(gap.families, scope, "{vendor} {text}");
                        assert_eq!(gap.vrf, "default");
                        assert!(gap.text.contains(&command), "{vendor} {gap:?}");
                        assert_eq!(gap.spans, [span(file, (3, 3))]);
                    }
                }
            }
        }
    }
}

mod dynamic;
