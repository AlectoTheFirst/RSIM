//! Exercise the claim reducers on the actual answers of both scenario builders.
use super::*;
use rsim_core::{Header, PROTO_TCP};
use rsim_engine::{Executor, Query};
use rsim_ingest::bgp::Collected as Section;
use rsim_ingest::bgp_routes::ROUTES;
use rsim_ingest::collected::{Collected, RouteRow, row_span};
use rsim_ingest::estate::{self, Input};
use rsim_ingest::scenario::Layer;
use rsim_test_support::delta;

const PREFIX: &str = "198.51.100.128/25";
const PRIMARY: &str = "203.0.113.2";
const BACKUP: &str = "203.0.113.3";

fn edge() -> Input {
    let peer = |asn: &str| json!({"remote-as":asn,"address-family":{"ipv4-unicast":{}}});
    let config = json!({
        "interfaces":{"ethernet":{"eth0":{"address":["203.0.113.1/29"]},"eth1":{"address":["192.0.2.1/25"]}}},
        "protocols":{"bgp":{"system-as":"64501","parameters":{"router-id":"192.0.2.1"},
        "neighbor":{(PRIMARY):peer("64499"),(BACKUP):peer("64498")}}}
    });
    let routes = [
        ("203.0.113.0/29", "eth0", None),
        ("192.0.2.0/25", "eth1", None),
        (PREFIX, "eth0", Some(PRIMARY)),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (prefix, interface, peer))| RouteRow {
        vrf: "default".into(),
        prefix: prefix.into(),
        protocol: if peer.is_some() { "bgp" } else { "connected" }.into(),
        selected: true,
        next_hop: peer.map(Into::into),
        interface: Some(interface.into()),
        kind: None,
        active: None,
        span: row_span("edge", "routes", "b1", i as u64),
        distance: None,
        metric: None,
    })
    .collect();
    Input::Vyos {
        name: "edge".into(),
        file: "edge/config".into(),
        config: config.to_string().into_bytes(),
        collected: Collected {
            routes,
            ..Default::default()
        },
    }
}

fn claims(a: &Answer) -> Value {
    let mut rows = Vec::new();
    for reachable in [true, false] {
        verdicts(a, reachable, &mut rows);
    }
    no_unknown(a, "", &mut rows);
    rows.extend(symmetry(a));
    json!(rows)
}

#[test]
fn withdrawal_and_restoration_preserve_claims_and_delete_old_gateways() {
    let accepted = |peer: &str, path: &str, pref: u32| {
        json!({"routes":{"answer":{"numRoutes":1,"routes":{(PREFIX):[{
            "valid":true,"bestpath":peer==PRIMARY,"path":path,"origin":"IGP","nexthops":[{"ip":peer}],
            "metric":0,"weight":0,"locPrf":pref,"community":{"string":"64496:1"}
        }]}}}})
    };
    let data = json!({"default":{(PRIMARY):accepted(PRIMARY,"64499",200),(BACKUP):accepted(BACKUP,"64498",100)}});
    let sections = BTreeMap::from([(
        "edge".into(),
        BTreeMap::from([(
            ROUTES.into(),
            Section::Fresh(data.to_string().into_bytes(), "edge/bgp_routes".into()),
        )]),
    )]);
    let initial = estate::assemble_with(vec![edge()], &sections)
        .builder
        .build()
        .unwrap();
    let base = estate::assemble_base(vec![edge()], &sections, &initial).unwrap();
    let hashes = BTreeMap::new();
    for (down, expected) in [
        (0, Some(PRIMARY)),
        (1, Some(BACKUP)),
        (2, None),
        (0, Some(PRIMARY)),
    ] {
        let layers: Vec<_> = [PRIMARY, BACKUP]
            .into_iter()
            .take(down)
            .map(|p| Layer::parse(&format!("session-down bgp edge default {p}")).unwrap())
            .collect();
        let full = estate::assemble_scenario(vec![edge()], &sections, &hashes, &layers).unwrap();
        let held = estate::assemble_scenario_on(
            &base,
            &initial,
            vec![edge()],
            &sections,
            &hashes,
            &layers,
        )
        .unwrap();
        let on = delta::same(&full, &held, &initial).unwrap();
        let fresh = full.builder.build().unwrap();
        let h = Header::request(
            "192.0.2.7".parse().unwrap(),
            "198.51.100.130".parse().unwrap(),
            PROTO_TCP,
        )
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(2);
        let run = |t: &rsim_engine::Twin, set: bool| {
            let path = Query::path(t, &h);
            let q = if set { Query::set(path.packets) } else { path }.with_ingress("edge", "eth1");
            Executor::new(t).run(&q).unwrap()
        };
        let answer = run(&fresh, false);
        delta::same_path(&answer, &run(&on, false));
        let evidence = claims(&answer);
        for twin in [&fresh, &on] {
            for set in [false, true] {
                let a = run(twin, set);
                assert_eq!(claims(&a), evidence);
                let mut reach = vec![];
                verdicts(&a, true, &mut reach);
                let mut isolation = vec![];
                verdicts(&a, false, &mut isolation);
                let route = a
                    .branches()
                    .next()
                    .unwrap()
                    .steps
                    .iter()
                    .find(|s| s.function.as_str() == "edge/route")
                    .unwrap()
                    .reason
                    .detail
                    .clone();
                if let Some(peer) = expected {
                    assert!(route.contains(&format!("via {peer} on eth0")), "{route}");
                    // No ARP record for this external gateway.
                    assert_eq!(claim::combine(&reach).0, ClaimResult::Unknown);
                    assert_eq!(claim::combine(&isolation).0, ClaimResult::Unknown);
                } else {
                    assert!(route.contains("no route"), "{route}");
                    assert_eq!(claim::combine(&reach).0, ClaimResult::Refuted);
                    assert_eq!(claim::combine(&isolation).0, ClaimResult::Confirmed);
                }
                assert!(a.reply_of(0).is_none());
            }
        }
    }
}
