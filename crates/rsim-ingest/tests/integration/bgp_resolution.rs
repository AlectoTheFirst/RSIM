//! Distinct BGP next hops can resolve to one forwarding adjacency.
use rsim_core::{Header, PROTO_TCP, ReasonCode, Verdict};
use rsim_engine::{Answer, Executor, Query};
use rsim_guard::Category;
use rsim_ingest::collected::{Collected, RouteRow, row_span};
use rsim_ingest::estate::{self, Estate, Input};
use rsim_ingest::scenario::{Layer, SourcePatch};
use rsim_routing::bgp::{RouteKey, RouteState};
use rsim_test_support::delta;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

const PREFIX: &str = "198.51.100.128/25";
const A: &str = "203.0.113.2";
const B: &str = "203.0.113.6";
const GATEWAY: &str = "203.0.113.10";
fn ip(value: &str) -> IpAddr {
    value.parse().unwrap()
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

fn edge(relax: bool) -> String {
    let line = if relax {
        "  bestpath as-path multipath-relax\n"
    } else {
        ""
    };
    format!(
        "hostname edge
feature bgp
interface Ethernet1/1
  no switchport
  ip address 203.0.113.1/30
  no shutdown
interface Ethernet1/2
  no switchport
  ip address 203.0.113.5/30
  no shutdown
interface Ethernet1/3
  no switchport
  ip address 203.0.113.9/30
  no shutdown
interface Ethernet1/4
  no switchport
  ip address 192.0.2.1/24
  no shutdown
ip route 198.51.100.1/32 {GATEWAY}
ip route 198.51.100.2/32 {GATEWAY}
route-map A permit 10
  set ip next-hop 198.51.100.1
route-map B permit 10
  set ip next-hop 198.51.100.2
router bgp 64501
  router-id 192.0.2.10
  bestpath compare-routerid
{line}  address-family ipv4 unicast
    maximum-paths 2
  neighbor {A}
    remote-as 64499
    address-family ipv4 unicast
      route-map A in
  neighbor {B}
    remote-as 64498
    address-family ipv4 unicast
      route-map B in
"
    )
}

fn nodes(swap: bool) -> Vec<Input> {
    let mut out = vec![Input::Nxos {
        name: "edge".into(),
        file: "edge/config".into(),
        config: edge(true).into_bytes(),
        sections: BTreeMap::new(),
        collected: routes(
            "edge",
            &[
                ("203.0.113.0/30", "direct", None, "Ethernet1/1"),
                ("203.0.113.4/30", "direct", None, "Ethernet1/2"),
                ("203.0.113.8/30", "direct", None, "Ethernet1/3"),
                ("192.0.2.0/24", "direct", None, "Ethernet1/4"),
                ("198.51.100.1/32", "static", Some(GATEWAY), "Ethernet1/3"),
                ("198.51.100.2/32", "static", Some(GATEWAY), "Ethernet1/3"),
                (PREFIX, "bgp", Some(GATEWAY), "Ethernet1/3"),
            ],
        ),
    }];
    for (name, hop, local, prefix, asn) in [
        ("a", A, "203.0.113.1", "203.0.113.0/30", 64499),
        ("b", B, "203.0.113.5", "203.0.113.4/30", 64498),
    ] {
        let id = if (hop == A) ^ swap { 2 } else { 3 };
        let config = format!(
            "hostname {name}
feature bgp
interface Ethernet1/1
  no switchport
  ip address {hop}/30
  no shutdown
ip route {PREFIX} Null0
router bgp {asn}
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
    out
}

fn check(e: Estate, peers: &[&str], changed: bool, mismatch: bool) -> Answer {
    let b = e.bgp_routing.as_ref().unwrap();
    let result = b.result.as_deref().unwrap().as_ref().unwrap();
    let key = RouteKey::unicast(PREFIX.parse().unwrap());
    let state = result.routes.route("edge", "default", &key).unwrap();
    let RouteState::Selected(s) = &*state else {
        panic!("{state:?} {:?}", b.gaps)
    };
    assert_eq!(s.best.peer.address, Some(ip(peers[0])));
    assert!(!s.capacity_unknown);
    let paths = s.multipath().collect::<Vec<_>>();
    assert_eq!(paths.len(), peers.len());
    for (path, &peer) in paths.iter().zip(peers) {
        let (hop, source) = if peer == A {
            ("198.51.100.1", "a/config")
        } else {
            ("198.51.100.2", "b/config")
        };
        assert_eq!(path.peer.address, Some(ip(peer)));
        assert_eq!(path.next_hop, Some(ip(hop)));
        assert!(
            path.spans.iter().any(|span| &*span.file == source),
            "{:?}",
            path.spans
        );
    }
    let obs = b
        .input
        .observed
        .iter()
        .find(|o| o.device == "edge" && o.key == key);
    if changed {
        assert!(obs.is_none(), "{obs:?}");
    } else {
        let observed = obs.unwrap();
        assert_eq!(observed.next_hops, BTreeSet::from([ip(GATEWAY)]));
        // A FIB gateway cannot identify either peer's recursive BGP next hop.
        assert!(!s.matches_next_hops(&observed.next_hops));
        assert!(!result.groups.iter().any(|g| g.used_observed));
    }
    let t = e.builder.build().unwrap();
    let h = Header::request(ip("192.0.2.7"), ip("198.51.100.130"), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(0x02);
    let q = Query::path(&t, &h).with_ingress("edge", "Ethernet1/4");
    let answer = Executor::new(&t).run(&q).unwrap();
    assert_eq!(answer.branch_count(), 1, "{answer:?}");
    let branch = answer.branches().next().unwrap();
    let route = branch
        .steps
        .iter()
        .find(|s| s.function.as_str() == "edge/route")
        .unwrap();
    if mismatch {
        assert!(
            matches!(branch.verdict,Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable && r.detail.contains(rsim_ingest::scenario::GUARD_MISMATCH)),
            "{branch:?}"
        );
        assert!(!route.reason.detail.contains("via "));
    } else {
        assert!(
            route
                .reason
                .detail
                .contains("via 203.0.113.10 on Ethernet1/3"),
            "{route:?}"
        );
        assert!(
            matches!(branch.verdict,Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable && r.detail.contains(GATEWAY)),
            "{:?}",
            branch.verdict
        );
    }
    assert!(answer.reply_of(0).is_none());
    answer
}

#[test]
fn nxos_recursive_peers_share_one_gateway_across_relaxation_and_loss() {
    let tables = BTreeMap::new();
    let hashes = BTreeMap::from([(("edge".into(), "config".into()), "original".into())]);
    for swap in [false, true] {
        let best = if swap { B } else { A };
        let other = if swap { A } else { B };
        for reverse in [false, true] {
            let mut devices = nodes(swap);
            if reverse {
                devices.reverse();
            }
            let snapshot = estate::assemble_with(devices.clone(), &tables);
            let row = snapshot.guard["edge"]
                .iter()
                .find(|r| r.vrf == "default" && r.prefix.to_string() == PREFIX)
                .unwrap();
            assert_eq!(
                row.category,
                Category::Match,
                "{row:?} {:?}",
                snapshot.bgp_routing.as_ref().unwrap().gaps
            );
            assert_eq!(
                row.computed.as_ref().unwrap().next_hops,
                ["203.0.113.10@Ethernet1/3"]
            );
            let twin = snapshot.builder.build().unwrap();
            let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
            let strict = Layer::Source(SourcePatch::ReplaceSection {
                device: "edge".into(),
                section: "config".into(),
                base_blob_hash: "original".into(),
                text: edge(false),
            });
            let down = Layer::parse(&format!("session-down bgp edge default {best}")).unwrap();
            for (layers, peers) in [
                (vec![strict], vec![best]),
                (vec![down], vec![other]),
                (vec![], vec![best, other]),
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
                let changed = !layers.is_empty();
                delta::same_path(
                    &check(full, &peers, changed, false),
                    &check(held, &peers, changed, false),
                );
            }
        }
    }
}

#[test]
fn nxos_recursive_guard_compares_distance_only_when_both_sides_know_it() {
    // Both paths originate from static routes with metric zero.
    for (distance, distance_differs) in [(None, false), (Some(20), false), (Some(21), true)] {
        for metric in [None, Some(0), Some(7)] {
            let mut fields = Vec::new();
            if distance_differs {
                fields.push("distance");
            }
            if metric == Some(7) {
                fields.push("metric");
            }
            let mismatch = !fields.is_empty();
            let mut devices = nodes(false);
            let Input::Nxos { collected, .. } = &mut devices[0] else {
                unreachable!()
            };
            let r = collected
                .routes
                .iter_mut()
                .find(|r| r.prefix == PREFIX)
                .unwrap();
            r.distance = distance;
            r.metric = metric;
            let tables = BTreeMap::new();
            let snapshot = estate::assemble_with(devices.clone(), &tables);
            let row = snapshot.guard["edge"]
                .iter()
                .find(|r| r.vrf == "default" && r.prefix.to_string() == PREFIX)
                .unwrap();
            assert_eq!(
                row.category,
                if mismatch {
                    Category::Differ
                } else {
                    Category::Match
                },
                "{distance:?} {metric:?} {row:?}"
            );
            assert_eq!(row.fields, fields, "{distance:?} {metric:?}");
            assert_eq!(
                row.computed.as_ref().unwrap().next_hops,
                row.collected.as_ref().unwrap().next_hops
            );
            let twin = snapshot.builder.build().unwrap();
            let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
            let layers = [Layer::parse("session-down bgp edge default 203.0.113.2").unwrap()];
            let full =
                estate::assemble_scenario(devices.clone(), &tables, &BTreeMap::new(), &layers)
                    .unwrap();
            let held = estate::assemble_scenario_on(
                &base,
                &twin,
                devices,
                &tables,
                &BTreeMap::new(),
                &layers,
            )
            .unwrap();
            assert!(delta::same(&full, &held, &twin).is_some());
            delta::same_path(
                &check(full, &[B], true, mismatch),
                &check(held, &[B], true, mismatch),
            );
        }
    }
}
