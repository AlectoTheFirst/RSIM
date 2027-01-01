//! The same NLRI, peer, recursive network and gateway addresses occur in
//! both VRFs. Only the outgoing port and source of the resolution differ.

use std::{collections::BTreeMap, net::IpAddr};

use rsim_cli::{args, model, service, tables};
use rsim_contract::table::Selection;
use rsim_core::{
    Destination, FunctionId, InterfaceId, Prefix, ReasonCode, SourceSpan, Verdict, VrfId,
};
use rsim_engine::{ReturnTarget, TwinBuilder};
use rsim_functions::{EgressMode, Fib, Route, RouteKind, RouteNextHop};
use rsim_routing::bgp::{
    Asn, BgpInput, BgpProcess, IgpView, NetworkRoute, Resolution, Seed, compute, install_candidates,
};
use rsim_routing::{Candidate, Platform, install};
use rsim_topologies::{Dev, Target, add_host, endpoint, nxos};
use serde_json::json;

use super::bgp_common::{ibgp, ip, key, neighbor, pfx, v4};

const DEST: &str = "203.0.113.8";
const PREFIX: &str = "203.0.113.0/25";
const PEER: &str = "192.0.2.2";
const VRFS: [&str; 2] = ["RED", "BLUE"];

struct Underlay(BTreeMap<&'static str, Fib>);

impl IgpView for Underlay {
    fn resolve(&self, device: &str, vrf: &str, hop: IpAddr) -> Resolution {
        assert_eq!(device, "edge");
        if self.0[vrf].lookup(hop).is_some() {
            Resolution::Resolved { cost: 1 }
        } else {
            Resolution::Unresolved
        }
    }

    fn network_route(&self, _: &str, _: &str, _: Prefix) -> NetworkRoute {
        NetworkRoute::Absent
    }
}

fn base(vrf: &str, up: bool) -> Vec<Candidate> {
    let connected = |network, port| {
        Candidate::new(
            pfx(network),
            0,
            Route::new(
                RouteKind::Connected,
                vec![RouteNextHop {
                    interface: InterfaceId::new(format!("{vrf}-{port}")),
                    gateway: None,
                    next: FunctionId::new("edge/nexthop"),
                }],
                vec![],
            ),
        )
    };
    let via = |network, address, line| {
        Candidate::via(
            pfx(network),
            1,
            RouteKind::Static,
            vec![ip(address)],
            vec![SourceSpan::line(format!("edge/{vrf}/config"), line)],
        )
    };
    let mut rows = vec![
        connected("192.0.2.0/30", "peer"),
        connected("198.18.0.0/24", "lan"),
        via("198.51.100.9/32", "10.0.0.2", 8),
        via("198.51.100.10/32", "10.0.0.1", 9),
    ];
    if up {
        rows.push(connected("10.0.0.0/29", "up"));
    }
    rows
}

fn client(down: Option<&str>, changed: bool) -> model::Loaded {
    let mut input = BgpInput::default();
    let mut underlay = Underlay(BTreeMap::new());
    for vrf in VRFS {
        let mut p = BgpProcess::new(
            "edge",
            vrf,
            Some(Platform::Iosxe),
            Asn(65000),
            v4("192.0.2.1"),
        );
        p.neighbors
            .insert(ip(PEER), neighbor(PEER, 65000, "192.0.2.1"));
        input.processes.push(p);
        let mut path = ibgp(PEER, &[]);
        path.next_hop = Some(ip(if vrf == "RED" && changed {
            "198.51.100.10"
        } else {
            "198.51.100.9"
        }));
        path.spans
            .push(SourceSpan::line(format!("edge/{vrf}/accepted"), 15));
        input.seeds.push(Seed {
            device: "edge".into(),
            vrf: vrf.into(),
            neighbor: ip(PEER),
            key: key(PREFIX),
            path,
            received: false,
        });
        underlay
            .0
            .insert(vrf, install(base(vrf, down != Some(vrf)), false));
    }
    let bgp = compute(&input, &underlay).unwrap();
    let mut learned = install_candidates(&bgp, &input.processes);
    let mut b = TwinBuilder::new();
    let edge = Dev::new("edge", nxos());
    let mut lookup = edge.routes("RED", &[], 10);
    for vrf in VRFS {
        let mut rows = base(vrf, down != Some(vrf));
        rows.extend(
            learned
                .remove(&("edge".into(), vrf.into()))
                .unwrap_or_default(),
        );
        lookup.tables.insert(VrfId::new(vrf), install(rows, false));
        for port in ["lan", "up"] {
            b.add(edge.ingress(&format!("{vrf}-{port}"), "vrf", 1));
        }
    }
    b.add(edge.vrf(
        &[
            ("RED-lan", "RED"),
            ("RED-up", "RED"),
            ("BLUE-lan", "BLUE"),
            ("BLUE-up", "BLUE"),
        ],
        "route",
        2,
    ));
    b.add(lookup);
    b.add(edge.nexthop(
        &[
            ("10.0.0.1", "RED-up", Target::Link("red")),
            ("10.0.0.2", "RED-up", Target::Link("red")),
            ("10.0.0.1", "BLUE-up", Target::Link("blue")),
            ("10.0.0.2", "BLUE-up", Target::Link("blue")),
            ("198.18.0.10", "RED-lan", Target::Endpoint("red-client")),
            ("198.18.0.11", "BLUE-lan", Target::Endpoint("blue-client")),
        ],
        &["RED-up", "RED-lan", "BLUE-up", "BLUE-lan"],
        20,
    ));
    for (vrf, router, address) in [
        ("RED", "red", "198.18.0.10"),
        ("BLUE", "blue", "198.18.0.11"),
    ] {
        b.add(edge.egress(
            &format!("{vrf}-up"),
            EgressMode::Routed,
            Some((&format!("{router}/in/link"), None)),
            30,
        ));
        b.add(edge.egress(&format!("{vrf}-lan"), EgressMode::Routed, None, 31));
        add_host(
            &mut b,
            endpoint(
                &format!("{router}-client"),
                address,
                edge.id(&format!("in/{vrf}-lan")),
            ),
        );
        let peer = Dev::new(router, nxos());
        b.add(peer.ingress("link", "vrf", 1));
        b.add(peer.vrf(&[], "route", 2));
        b.add(peer.routes(
            "default",
            &[
                ("203.0.113.8/32", RouteKind::Local, &[]),
                (
                    "198.18.0.0/24",
                    RouteKind::Static,
                    &[("link", Some("10.0.0.3"), "nexthop")],
                ),
            ],
            3,
        ));
        b.add(peer.nexthop(&[("10.0.0.3", "link", Target::Link("edge"))], &["link"], 5));
        b.add(peer.egress(
            "link",
            EgressMode::Routed,
            Some((&format!("edge/in/{vrf}-up"), None)),
            6,
        ));
    }
    let mut t = model::load("ecmp").unwrap();
    t.twin = b.build().unwrap();
    t
}

#[test]
fn the_recursive_gateway_and_reply_follow_the_selected_vrf_after_a_simultaneous_edit_and_cut() {
    for (down, changed) in [
        (None, false),
        (Some("RED"), true),
        (None, true),
        (None, false),
        (Some("RED"), true),
        (Some("RED"), false),
        (Some("BLUE"), false),
        (None, false),
    ] {
        let t = client(down, changed);
        let fib = tables::show("lab", &t, "fib", &Selection::default()).unwrap();
        let col = |key: &str| fib.columns.iter().position(|v| v == key).unwrap();
        for (vrf, sender, router) in [
            ("RED", "198.18.0.10", "red"),
            ("BLUE", "198.18.0.11", "blue"),
        ] {
            let up = down != Some(vrf);
            let gateway = if changed && vrf == "RED" {
                "10.0.0.1"
            } else {
                "10.0.0.2"
            };
            let rows: Vec<_> = fib
                .rows
                .iter()
                .filter(|r| {
                    r[col("device")] == "edge" && r[col("vrf")] == vrf && r[col("prefix")] == PREFIX
                })
                .collect();
            assert_eq!(rows.len(), usize::from(up));
            let args = json!({"topology":"lab","ingress":format!("edge/{vrf}-lan"),
                "source.ip":sender, "destination.ip":DEST, "source.port":40000,
                "destination.port":443,"network.transport":"tcp","reply":true});
            let input = args::query(args.as_object().unwrap(), &[]).unwrap();
            let a = service::run(&input, &t).unwrap();
            assert_eq!(a.branch_count(), 1);
            let br = a.branches().next().unwrap();
            if !up {
                let Verdict::Drop(why) = br.verdict else {
                    panic!("{:?}", br.verdict)
                };
                assert_eq!(why.code, ReasonCode::NoRoute);
                assert_eq!(why.detail, format!("no route in VRF {vrf}"));
                assert!(a.replies.is_empty());
                continue;
            }
            assert_eq!(rows[0][col("kind")], "bgp");
            assert_eq!(
                rows[0][col("next_hops")],
                json!([format!("{gateway}@{vrf}-up")])
            );
            let route = br
                .steps
                .iter()
                .find(|step| step.function.as_str() == "edge/route")
                .unwrap();
            assert_eq!(
                route.reason.detail,
                format!("{PREFIX} (bgp) in VRF {vrf} via {gateway} on {vrf}-up")
            );
            assert!(
                route
                    .provenance
                    .contains(&SourceSpan::line(format!("edge/{vrf}/accepted"), 15))
            );
            assert_eq!(
                br.verdict,
                &Verdict::Deliver(Destination::Device(router.into()))
            );
            assert_eq!(a.replies.len(), 1);
            let reply = a.reply_of(0).unwrap();
            assert_eq!(reply.branch_count(), 1);
            let back = reply.branches().next().unwrap();
            assert_eq!(
                back.verdict,
                &Verdict::Deliver(Destination::Endpoint(format!("{router}-client").into()))
            );
            assert_eq!(
                reply.runs[back.run].return_target(back.end),
                ReturnTarget::Sender
            );
            assert!(back.steps.iter().any(|s| {
                s.reason
                    .detail
                    .contains(&format!("in VRF {vrf} connected on {vrf}-lan"))
            }));
        }
    }
}
