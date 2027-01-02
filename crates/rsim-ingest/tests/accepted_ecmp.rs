//! Accepted FRR paths without inbound soft reconfiguration.
use rsim_core::{Header, PROTO_TCP, ReasonCode, Verdict};
use rsim_engine::{Executor, Query};
use rsim_guard::Category;
use rsim_ingest::bgp::{Collected as Section, SESSIONS, SessionSections};
use rsim_ingest::collected::{Collected, RouteRow, row_span};
use rsim_ingest::estate::{self, Input};
use rsim_ingest::scenario::Layer;
use rsim_test_support::delta;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

const A: &str = "203.0.113.2";
const B: &str = "203.0.113.3";
const PREFIX: &str = "198.51.100.130/32";

fn fixture(case: &str) -> (Vec<Input>, BTreeMap<String, SessionSections>) {
    let v = json!({
        "interfaces":{"ethernet":{
            "eth0":{"address":["203.0.113.1/28"]},
            "eth1":{"vif":{"7":{"address":["192.0.2.1/30"]}}},
            "eth2":{"address":["192.0.2.129/25"]}
        }},
        "protocols":{"bgp":{
            "system-as":"64501","parameters":{"router-id":"192.0.2.10"},
            "peer-group":{"LAN":{"remote-as":"64499","address-family":{"ipv4-unicast":{}}}},
            "listen":{"range":{"203.0.113.0/28":{"peer-group":"LAN"}}},
            "address-family":{"ipv4-unicast":{"maximum-paths":{"ebgp":"4"}}}
        }}
    });
    let rows = [
        ("203.0.113.0/28", None, "eth0"),
        ("192.0.2.0/30", None, "eth1.7"),
        ("192.0.2.128/25", None, "eth2"),
        (PREFIX, Some(A), "eth0"),
        (
            PREFIX,
            Some(if case == "different gateway" {
                "203.0.113.4"
            } else {
                B
            }),
            "eth0",
        ),
    ];
    let collected = Collected {
        routes: rows
            .into_iter()
            .enumerate()
            .map(|(i, (prefix, hop, interface))| RouteRow {
                vrf: "default".into(),
                prefix: prefix.into(),
                protocol: if hop.is_some() { "bgp" } else { "connected" }.into(),
                selected: true,
                next_hop: hop.map(Into::into),
                interface: Some(interface.into()),
                kind: None,
                active: None,
                span: row_span("edge", "routes", "b1", i as u64),
                distance: None,
                metric: None,
            })
            .collect(),
        ..Collected::default()
    };
    let peer = json!({"remoteAs":64499,"state":"Established","pfxRcd":1});
    let sessions = json!({"default":{"ipv4Unicast":{"peers":{
        (A):peer,(B):peer,"203.0.113.5":{"remoteAs":64499,"state":"Established","pfxRcd":0}
    }}}});
    let accepted = |hop| {
        let mut path = json!({
                "valid":true,"peerId":hop,"pathFrom":"external",
                "multipath":hop==A || case!="missing member",
                "path":"64499","origin":"IGP","nexthops":[{"ip":hop,"used":true}],
                "metric":0,"weight":u32::from(hop==B && case=="different weight")
        });
        if hop == A || case == "two best" {
            path["bestpath"] = json!(true);
        }
        if case == "wrong peer" {
            path["peerId"] = json!(A);
        }
        if case == "invalid preference" {
            path["locPrf"] = json!("bad");
        }
        json!({
            "received-routes":{"answer":{"warning":"Inbound soft reconfiguration not enabled"}},
            "routes":{"answer":{"numRoutes":1,"routes":{(PREFIX):[path]}}}
        })
    };
    let paths = json!({"default":{(A):accepted(A),(B):accepted(B),
        "203.0.113.5":{"routes":{"answer":{"numRoutes":0,"routes":{}}}}
    }});
    let sections = [
        (SESSIONS, sessions),
        (rsim_ingest::bgp_routes::ROUTES, paths),
    ]
    .into_iter()
    .map(|(name, data)| {
        (
            name.into(),
            Section::Fresh(data.to_string().into_bytes(), format!("edge/{name}")),
        )
    })
    .collect();
    (
        vec![Input::Vyos {
            name: "edge".into(),
            file: "edge/config".into(),
            config: v.to_string().into_bytes(),
            collected,
        }],
        BTreeMap::from([("edge".into(), sections)]),
    )
}

#[test]
fn incomplete_or_conflicting_observations_cannot_certify_ecmp() {
    for case in [
        "two best",
        "wrong peer",
        "invalid preference",
        "missing member",
        "different gateway",
        "different weight",
    ] {
        let (inputs, tables) = fixture(case);
        let snapshot = estate::assemble_with(inputs, &tables);
        let row = snapshot.guard["edge"]
            .iter()
            .find(|r| r.prefix.to_string() == PREFIX)
            .unwrap();
        assert_eq!(row.category, Category::NotComputed, "{case}: {row:?}");
    }
}

fn check(down: &[&str], expected: &[&str]) {
    let (inputs, tables) = fixture("");
    let snapshot = estate::assemble_with(inputs.clone(), &tables);
    let row = snapshot.guard["edge"]
        .iter()
        .find(|r| r.prefix.to_string() == PREFIX)
        .unwrap();
    let twin = snapshot.builder.build().unwrap();
    let base = estate::assemble_base(inputs.clone(), &tables, &twin).unwrap();
    let layers: Vec<_> = down
        .iter()
        .map(|change| Layer::parse(change).unwrap())
        .collect();
    let full =
        estate::assemble_scenario(inputs.clone(), &tables, &BTreeMap::new(), &layers).unwrap();
    let held =
        estate::assemble_scenario_on(&base, &twin, inputs, &tables, &BTreeMap::new(), &layers)
            .unwrap();
    delta::same(&full, &held, &twin);
    let packet = |e: estate::Estate| {
        let t = e.builder.build().unwrap();
        let h = Header::request(
            "192.0.2.140".parse().unwrap(),
            "198.51.100.130".parse().unwrap(),
            PROTO_TCP,
        )
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(2);
        Executor::new(&t)
            .run(&Query::path(&t, &h).with_ingress("edge", "eth2"))
            .unwrap()
    };
    let answer = packet(full);
    delta::same_path(&answer, &packet(held));
    let mut gateways = BTreeSet::new();
    assert_eq!(answer.branch_count(), expected.len().max(1), "{down:?}");
    assert!(answer.replies.is_empty());
    for branch in answer.branches() {
        let step = branch
            .steps
            .iter()
            .find(|s| s.function.as_str() == "edge/route")
            .unwrap();
        if expected.is_empty() {
            assert!(
                matches!(branch.verdict, Verdict::Drop(r) if r.code == ReasonCode::NoRoute),
                "{branch:?}"
            );
            assert_eq!(branch.steps.last().unwrap().function.as_str(), "edge/route");
            assert_eq!(step.reason.code, ReasonCode::NoRoute);
            assert!(!step.reason.detail.contains("via "), "{step:?}");
        } else {
            let hop = expected
                .iter()
                .find(|hop| step.reason.detail.contains(&format!("via {hop} on eth0")))
                .unwrap_or_else(|| panic!("{step:?}"));
            assert!(gateways.insert(*hop), "duplicate gateway {hop}");
            assert_eq!(step.reason.code, ReasonCode::Routed);
            assert!(
                matches!(branch.verdict, Verdict::Unknown(r) if r.code == ReasonCode::IncompleteTable && r.detail.contains(*hop)),
                "{branch:?}"
            );
        }
    }
    assert_eq!(gateways, expected.iter().copied().collect());
    assert_eq!(row.category, Category::Seeded, "{row:?}");
}

#[test]
fn wan_loss_keeps_both_paths() {
    check(&["link-down edge:eth1.7"], &[A, B]);
}
#[test]
fn best_peer_down_keeps_second() {
    for (down, remaining) in [
        ("session-down bgp edge default 203.0.113.2", B),
        ("session-down bgp edge default 203.0.113.3", A),
    ] {
        check(&[down], &[remaining]);
    }
}
#[test]
fn both_down_withdraws_prefix() {
    check(
        &[
            "session-down bgp edge default 203.0.113.2",
            "session-down bgp edge default 203.0.113.3",
        ],
        &[],
    );
}

fn ipv6_scenario(changes: &[&str], gateway: &str) -> rsim_functions::Fib {
    ipv6_with_gateway_evidence(changes, gateway, false)
}

fn ipv6_with_gateway_evidence(
    changes: &[&str],
    gateway: &str,
    connected: bool,
) -> rsim_functions::Fib {
    let (mut inputs, tables) = fixture("");
    let Input::Vyos {
        config, collected, ..
    } = &mut inputs[0]
    else {
        unreachable!()
    };
    let mut device: serde_json::Value = serde_json::from_slice(config).unwrap();
    device["interfaces"]["loopback"] = json!({"lo":{}});
    device["interfaces"]["pppoe"] = json!({"pppoe0":{"source-interface":"eth1.7"}});
    device["interfaces"]["ethernet"]["eth0"]["address"] = json!(["203.0.113.1/28", "fe80::1/64"]);
    *config = device.to_string().into_bytes();
    let mut rows = vec![
        ("fe80::/64", "connected", "lo", None),
        ("::/0", "kernel", "pppoe0", Some(gateway)),
    ];
    if connected {
        collected
            .addresses
            .push(rsim_ingest::collected::AddressRow {
                interface: "pppoe0".into(),
                prefix: "2001:db8::1/64".into(),
                span: row_span("edge", "addresses", "b2", 0),
            });
        rows.push(("2001:db8::/64", "connected", "pppoe0", None));
    }
    for (prefix, protocol, interface, hop) in rows {
        let mut row = collected.routes[0].clone();
        row.prefix = prefix.into();
        row.protocol = protocol.into();
        row.interface = Some(interface.into());
        row.next_hop = hop.map(Into::into);
        row.span = row_span("edge", "routes", "b1", collected.routes.len() as u64);
        collected.routes.push(row);
    }
    let snapshot = estate::assemble_with(inputs.clone(), &tables);
    let twin = snapshot.builder.build().unwrap();
    let base = estate::assemble_base(inputs.clone(), &tables, &twin).unwrap();
    let layers: Vec<_> = changes.iter().map(|s| Layer::parse(s).unwrap()).collect();
    let full =
        estate::assemble_scenario(inputs.clone(), &tables, &BTreeMap::new(), &layers).unwrap();
    let held =
        estate::assemble_scenario_on(&base, &twin, inputs, &tables, &BTreeMap::new(), &layers)
            .unwrap();
    delta::same(&full, &held, &twin);
    let after = full.builder.build().unwrap();
    let lookup = after
        .function(&rsim_core::FunctionId::new("edge/route"))
        .unwrap();
    let any: &dyn std::any::Any = lookup.as_ref();
    any.downcast_ref::<rsim_functions::RouteLookup>()
        .unwrap()
        .tables[&rsim_core::VrfId::new("default")]
        .clone()
}

fn known_ipv6_hop(fib: &rsim_functions::Fib, prefix: &str, iface: &str, gateway: Option<&str>) {
    let route = fib.get(&prefix.parse().unwrap()).unwrap();
    assert_eq!(route.unknown_reason(), None);
    assert_eq!(route.next_hops().len(), 1);
    assert_eq!(route.next_hops()[0].interface.as_str(), iface);
    assert_eq!(
        route.next_hops()[0].gateway,
        gateway.map(|g| g.parse().unwrap())
    );
}

#[test]
fn losing_bgp_sessions_keeps_unrelated_ipv6_routes() {
    let changes = [
        "session-down bgp edge default 203.0.113.2",
        "session-down bgp edge default 203.0.113.3",
    ];
    for n in 1..=2 {
        let fib = ipv6_scenario(&changes[..n], "fe80::2");
        known_ipv6_hop(&fib, "fe80::/64", "lo", None);
        known_ipv6_hop(&fib, "::/0", "pppoe0", Some("fe80::2"));
    }
}

#[test]
fn losing_the_underlay_does_not_keep_the_pppoe_default() {
    for cut in [
        "link-down edge:eth1.7",
        "link-down edge:eth1",
        "link-down edge:pppoe0",
    ] {
        let fib = ipv6_scenario(&[cut], "fe80::2");
        let default = fib.get(&"::/0".parse().unwrap());
        assert!(default.is_none(), "{cut}: {default:?}");
        assert!(
            fib.lookup("2001:db8:ffff::1".parse().unwrap()).is_none(),
            "{cut}"
        );
        known_ipv6_hop(&fib, "fe80::/64", "lo", None);
    }
    let restored = ipv6_scenario(&[], "fe80::2");
    known_ipv6_hop(&restored, "::/0", "pppoe0", Some("fe80::2"));
}

#[test]
fn a_kernel_default_without_a_link_local_gateway_stays_uncertain() {
    let change = ["session-down bgp edge default 203.0.113.2"];
    for connected in [false, true] {
        let fib = ipv6_with_gateway_evidence(&change, "2001:db8::2", connected);
        let default = fib.get(&"::/0".parse().unwrap()).unwrap();
        assert_eq!(
            default.unknown_reason(),
            Some(rsim_ingest::scenario::NOT_RECOMPUTED)
        );
        assert!(default.next_hops().is_empty());
        known_ipv6_hop(&fib, "fe80::/64", "lo", None);
        if connected {
            // A reachable global gateway alone does not establish that the
            // kernel default was negotiated on this PPPoE link.
            known_ipv6_hop(&fib, "2001:db8::/64", "pppoe0", None);
        }
    }
    let scoped = ipv6_with_gateway_evidence(&change, "fe80::2", true);
    known_ipv6_hop(&scoped, "::/0", "pppoe0", Some("fe80::2"));
    let restored = ipv6_with_gateway_evidence(&[], "2001:db8::2", true);
    known_ipv6_hop(&restored, "::/0", "pppoe0", Some("2001:db8::2"));
}
