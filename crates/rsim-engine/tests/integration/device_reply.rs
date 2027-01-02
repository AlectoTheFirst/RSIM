//! The reply of the packets that a device receives for itself starts at the
//! route lookup of the device in the VRF of the receiving interface, in
//! concrete mode and in set mode.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use rsim_core::{
    Destination, DeviceId, EndpointId, FieldValue, Header, InterfaceId, Match, MatchFields,
    PROTO_ICMP, PacketSet, Reason, ReasonCode, SetSpec, ValueCond, Verdict, VerdictKind, VrfId,
};
use rsim_engine::{Answer, Executor, Ingress, IngressBasis, Query, ReplyResult, Twin, TwinBuilder};
use rsim_functions::{
    AclMatch, DeviceDelivery, EgressMode, Fib, Route, RouteKind, RouteLookup, RouteNextHop,
    RuleAction,
};
use rsim_topologies::*;

/// h1 10.1.0.10 at r1 eth0, and r1 eth1 10.12.0.1 on a link to r2 eth1
/// 10.12.0.2. r2 eth1 is in the VRF `vrf`, and the ingress ACL of r2
/// permits only ICMP to 10.12.0.2. With `route_back`, the table of `vrf` on
/// r2 has a static route to 10.1.0.0/24 through r1. With a VRF other than
/// `default`, r2 also has the table `default` with no route to
/// 10.1.0.0/24. With `deny_echo_reply`, the egress ACL of r2 denies the
/// ICMP echo replies. With `skips_local`, only the unhandled rules of the
/// egress ACL of r2 apply to the reply of r2.
fn two_routers(vrf: &str, route_back: bool, deny_echo_reply: bool, skips_local: bool) -> Twin {
    let mut b = TwinBuilder::new();

    let r1 = Dev::new("r1", nxos());
    b.add(r1.ingress("eth0", "vrf", 1));
    b.add(r1.ingress("eth1", "vrf", 2));
    b.add(r1.vrf(&[], "route", 3));
    b.add(r1.routes(
        "default",
        &[
            (
                "10.1.0.0/24",
                RouteKind::Connected,
                &[("eth0", None, "nexthop")],
            ),
            (
                "10.12.0.0/24",
                RouteKind::Connected,
                &[("eth1", None, "nexthop")],
            ),
            ("10.1.0.1/32", RouteKind::Local, &[]),
            ("10.12.0.1/32", RouteKind::Local, &[]),
        ],
        10,
    ));
    b.add(r1.nexthop(
        &[
            ("10.1.0.10", "eth0", Target::Endpoint("h1")),
            ("10.12.0.2", "eth1", Target::Link("r2 eth1")),
        ],
        &["eth0", "eth1"],
        20,
    ));
    b.add(r1.egress("eth0", EgressMode::Routed, None, 30));
    b.add(r1.egress("eth1", EgressMode::Routed, Some(("r2/in/eth1", None)), 31));

    let r2 = Dev::new("r2", nxos());
    b.add(r2.ingress("eth1", "vrf", 1));
    b.add(r2.vrf(&[("eth1", vrf)], "acl-in", 2));
    b.add(r2.acl(
        "acl-in",
        "in",
        vec![rule(
            "icmp-to-r2",
            MatchFields {
                protocol: ValueCond::one(PROTO_ICMP),
                ..m_src_dst(&[], &["10.12.0.2/32"])
            },
            RuleAction::Permit,
            r2.span(3, 3),
        )],
        "route",
        3,
    ));
    let table = |routes: &[(&str, RouteKind, Option<&str>)]| {
        let mut t = Fib::new();
        for (i, (p, kind, gw)) in routes.iter().enumerate() {
            let next_hops = match kind {
                RouteKind::Local => Vec::new(),
                _ => vec![RouteNextHop {
                    interface: InterfaceId::new("eth1"),
                    gateway: gw.map(ip),
                    next: r2.id("acl-out"),
                }],
            };
            let line = 10 + i as u32;
            t.insert(
                pfx(p),
                Route::new(*kind, next_hops, vec![r2.span(line, line)]),
            );
        }
        t
    };
    let mut routes = vec![
        ("10.12.0.0/24", RouteKind::Connected, None),
        ("10.12.0.2/32", RouteKind::Local, None),
    ];
    if route_back {
        routes.push(("10.1.0.0/24", RouteKind::Static, Some("10.12.0.1")));
    }
    let mut tables = BTreeMap::from([(VrfId::new(vrf), table(&routes))]);
    if vrf != "default" {
        tables.insert(
            VrfId::new("default"),
            table(&[("10.12.0.0/24", RouteKind::Connected, None)]),
        );
    }
    b.add(RouteLookup {
        meta: r2.meta("route", 10, 20),
        tables,
        fallback: None,
        local: None,
    });
    let mut out_rules = Vec::new();
    if deny_echo_reply {
        out_rules.push(rule(
            "deny-echo-reply",
            MatchFields {
                protocol: ValueCond::one(PROTO_ICMP),
                icmp_type: ValueCond::one(0),
                ..MatchFields::any()
            },
            RuleAction::Deny,
            r2.span(30, 30),
        ));
    }
    out_rules.push(rule(
        "permit-any",
        Match::any(),
        RuleAction::Permit,
        r2.span(31, 31),
    ));
    b.add(AclMatch {
        skips_local,
        ..r2.acl("acl-out", "out", out_rules, "nexthop", 30)
    });
    b.add(r2.nexthop(
        &[("10.12.0.1", "eth1", Target::Link("r1 eth1"))],
        &["eth1"],
        40,
    ));
    b.add(r2.egress("eth1", EgressMode::Routed, Some(("r1/in/eth1", None)), 50));

    add_host(&mut b, endpoint("h1", "10.1.0.10", fid("r1/in/eth0")));
    b.build().unwrap()
}

fn plain() -> &'static Twin {
    static TWIN: OnceLock<Twin> = OnceLock::new();
    TWIN.get_or_init(|| two_routers("default", true, false, true))
}

fn echo_reply_denied() -> &'static Twin {
    static TWIN: OnceLock<Twin> = OnceLock::new();
    TWIN.get_or_init(|| two_routers("default", true, true, true))
}

fn echo_reply_denied_with_an_acl_of_each_packet() -> &'static Twin {
    static TWIN: OnceLock<Twin> = OnceLock::new();
    TWIN.get_or_init(|| two_routers("default", true, true, false))
}

fn in_vrf_blue() -> &'static Twin {
    static TWIN: OnceLock<Twin> = OnceLock::new();
    TWIN.get_or_init(|| two_routers("blue", true, false, true))
}

fn no_route_back() -> &'static Twin {
    static TWIN: OnceLock<Twin> = OnceLock::new();
    TWIN.get_or_init(|| two_routers("default", false, false, true))
}

/// An ICMP echo request from h1 to `dst`.
fn ping(dst: &str) -> Header {
    let mut h = Header::request(ip("10.1.0.10"), ip(dst), PROTO_ICMP);
    h.icmp_type = FieldValue::Known(8);
    h.icmp_code = FieldValue::Known(0);
    h
}

/// The answer of the path query and of the set query of `h`.
fn answers(twin: &Twin, h: &Header) -> [Answer; 2] {
    let ex = Executor::new(twin);
    let path = ex.run(&Query::path(twin, h)).unwrap();
    let set = ex.run(&Query::set(Query::path(twin, h).packets)).unwrap();
    [path, set]
}

/// The answer of the reply of the first forward branch.
fn reply(a: &Answer) -> &Answer {
    match a.forward_replies().next() {
        Some((_, ReplyResult::Ran(x))) => x.as_ref(),
        other => panic!("{other:?}"),
    }
}

fn functions(a: &Answer) -> Vec<Vec<String>> {
    a.branches()
        .map(|b| b.steps.iter().map(|s| s.function.to_string()).collect())
        .collect()
}

fn to_r2() -> Verdict {
    Verdict::Deliver(Destination::Device(DeviceId::new("r2")))
}

fn to_h1() -> Verdict {
    Verdict::Deliver(Destination::Endpoint(EndpointId::new("h1")))
}

#[test]
fn a_ping_to_a_router_interface_address_across_1_link_gets_a_reply_that_crosses_the_link_back_to_the_endpoint()
 {
    for a in answers(plain(), &ping("10.12.0.2")) {
        let forward: Vec<&Verdict> = a.branches().map(|b| b.verdict).collect();
        assert_eq!(forward, [&to_r2()]);
        assert!(functions(&a)[0].contains(&"r2/acl-in".to_string()));

        let x = reply(&a);
        let Ingress::Found {
            device,
            interface,
            function,
            basis,
        } = &x.runs[0].ingress
        else {
            panic!("{:?}", x.runs[0].ingress)
        };
        assert_eq!(
            (device.as_str(), interface.as_str(), function.as_str()),
            ("r2", "eth1", "r2/route")
        );
        assert_eq!(basis, &IngressBasis::Reply);

        let verdicts: Vec<&Verdict> = x.branches().map(|b| b.verdict).collect();
        assert_eq!(verdicts, [&to_h1()]);
        // The reply starts at the route lookup and skips the ingress ACL
        // of r2, which denies it.
        assert_eq!(
            functions(x)[0],
            [
                "r2/route",
                "r2/acl-out",
                "r2/nexthop",
                "r2/out/eth1",
                "r1/in/eth1",
                "r1/vrf",
                "r1/route",
                "r1/nexthop",
                "r1/out/eth0",
            ]
        );
        let b = x.branches().next().unwrap();
        assert_eq!(b.steps[0].device, Some(DeviceId::new("r2")));
        assert_eq!(b.steps[0].assumption, None);
        let w = b.packets.witness().unwrap();
        assert_eq!(w.current.src_ip, FieldValue::Known(ip("10.12.0.2")));
        assert_eq!(w.current.dst_ip, FieldValue::Known(ip("10.1.0.10")));
        assert_eq!(w.current.icmp_type, FieldValue::Known(0));
    }
}

#[test]
fn the_reply_of_a_device_whose_egress_acl_filters_its_packets_and_denies_it_is_a_drop_at_that_acl()
{
    crate::cases::check!(
    the_reply_of_a_device_whose_egress_acl_filters_its_packets_and_denies_it_is_a_drop_at_that_acl_case,
    an_egress_acl_that_skips_the_packets_of_its_device_passes_the_reply_that_it_denies_in_transit,
    );
}

fn the_reply_of_a_device_whose_egress_acl_filters_its_packets_and_denies_it_is_a_drop_at_that_acl_case()
 {
    for a in answers(
        echo_reply_denied_with_an_acl_of_each_packet(),
        &ping("10.12.0.2"),
    ) {
        let x = reply(&a);
        let b = x.branches().next().unwrap();
        assert_eq!(x.branches().count(), 1);
        assert!(
            matches!(b.verdict, Verdict::Drop(r) if r.code == ReasonCode::Denied),
            "{:?}",
            b.verdict
        );
        assert_eq!(functions(x)[0], ["r2/route", "r2/acl-out"]);
    }
}

fn an_egress_acl_that_skips_the_packets_of_its_device_passes_the_reply_that_it_denies_in_transit() {
    for a in answers(echo_reply_denied(), &ping("10.12.0.2")) {
        let x = reply(&a);
        let verdicts: Vec<&Verdict> = x.branches().map(|b| b.verdict).collect();
        assert_eq!(verdicts, [&to_h1()]);
        let b = x.branches().next().unwrap();
        let acl = &b.steps[1];
        assert_eq!(acl.function.as_str(), "r2/acl-out");
        assert_eq!(acl.reason.code, ReasonCode::Passed);
        assert_eq!(
            acl.reason.detail,
            "reply of the device, ACL out not applied"
        );
    }
}

#[test]
fn the_reply_of_a_device_in_a_vrf_uses_the_route_table_of_that_vrf() {
    for a in answers(in_vrf_blue(), &ping("10.12.0.2")) {
        let forward: Vec<&Verdict> = a.branches().map(|b| b.verdict).collect();
        assert_eq!(forward, [&to_r2()]);
        let x = reply(&a);
        let verdicts: Vec<&Verdict> = x.branches().map(|b| b.verdict).collect();
        assert_eq!(verdicts, [&to_h1()]);
        let b = x.branches().next().unwrap();
        assert!(
            b.steps[0].reason.detail.contains("VRF blue"),
            "{:?}",
            b.steps[0].reason
        );
    }
}

#[test]
fn a_device_with_no_route_back_drops_its_reply_at_its_route_lookup_with_the_reason_no_route() {
    for a in answers(no_route_back(), &ping("10.12.0.2")) {
        let x = reply(&a);
        let verdicts: Vec<&Verdict> = x.branches().map(|b| b.verdict).collect();
        let no_route = Verdict::Drop(Reason::new(ReasonCode::NoRoute, "no route in VRF default"));
        assert_eq!(verdicts, [&no_route]);
        assert_eq!(functions(x)[0], ["r2/route"]);
    }
}

#[test]
fn the_reply_branches_of_a_device_partition_the_reply_set_in_set_mode() {
    let twin = echo_reply_denied_with_an_acl_of_each_packet();
    let spec = SetSpec {
        src_ip: Some(vec![pfx("10.1.0.10/32")]),
        dst_ip: Some(vec![pfx("10.12.0.2/32")]),
        protocol: Some(vec![(PROTO_ICMP, PROTO_ICMP)]),
        icmp_type: Some(vec![(8, 8), (13, 13)]),
        ..SetSpec::default()
    };
    let q = Query::set(PacketSet::from_spec(&twin.arena(None), &spec));
    let a = Executor::new(twin).run(&q).unwrap();
    let forward: Vec<&Verdict> = a.branches().map(|b| b.verdict).collect();
    assert_eq!(forward, [&to_r2()]);

    let x = reply(&a);
    let kinds: BTreeSet<VerdictKind> = x.branches().map(|b| b.verdict.kind()).collect();
    assert_eq!(
        kinds,
        BTreeSet::from([VerdictKind::Deliver, VerdictKind::Drop])
    );
    let arena = twin.arena(None);
    let input = x.runs[0].input.copy_to(&arena);
    let parts: Vec<PacketSet> = x.branches().map(|b| b.packets.copy_to(&arena)).collect();
    let mut all = input.empty();
    for (i, p) in parts.iter().enumerate() {
        assert!(!p.is_empty());
        for q in &parts[i + 1..] {
            assert!(p.intersect(q).is_empty());
        }
        all = all.union(p);
    }
    assert!(all.difference(&input).is_empty());
    assert!(input.difference(&all).is_empty());
    let reverse = |lo, hi| {
        PacketSet::from_spec(
            &arena,
            &SetSpec {
                src_ip: Some(vec![pfx("10.12.0.2/32")]),
                dst_ip: Some(vec![pfx("10.1.0.10/32")]),
                protocol: Some(vec![(PROTO_ICMP, PROTO_ICMP)]),
                icmp_type: Some(vec![(lo, hi)]),
                ..Default::default()
            },
        )
        .forget_original()
    };
    // Only echo has an automatic ICMP response. A timestamp request
    // permits type 14 but leaves the response type and code unspecified.
    for request in [8, 13] {
        let q = Query::set(PacketSet::from_spec(
            &arena,
            &SetSpec {
                icmp_type: Some(vec![(request, request)]),
                ..spec.clone()
            },
        ));
        let answer = Executor::new(twin).run(&q).unwrap();
        let r = reply(&answer);
        let mut denied = input.empty();
        let mut delivered = input.empty();
        for b in r.branches() {
            let set = b.packets.copy_to(&arena).forget_original();
            match b.verdict {
                Verdict::Drop(reason) => {
                    assert_eq!(reason.code, ReasonCode::Denied);
                    assert_eq!(b.steps.last().unwrap().function.as_str(), "r2/acl-out");
                    denied = denied.union(&set);
                }
                v => {
                    assert_eq!(v, &to_h1());
                    delivered = delivered.union(&set);
                }
            }
        }
        assert!(!denied.is_empty());
        assert!(denied.is_subset(&reverse(0, 0)));
        if request == 8 {
            assert!(delivered.is_empty());
        } else {
            assert!(delivered.is_subset(&reverse(1, 255)));
            for kind in 1..=255 {
                assert!(
                    !delivered.intersect(&reverse(kind, kind)).is_empty(),
                    "{kind}"
                );
            }
        }
    }
}

#[test]
fn a_device_delivery_with_no_vrf_or_no_route_lookup_of_the_vrf_gives_a_reply_that_did_not_run_with_the_cause()
 {
    static TWIN: OnceLock<Twin> = OnceLock::new();
    let twin = TWIN.get_or_init(|| {
        let r = Dev::new("r9", nxos());
        let mut b = TwinBuilder::new();
        b.add(r.ingress("eth0", "deliver", 1));
        b.add(r.ingress("eth1", "vrf", 2));
        b.add(r.vrf(&[], "deliver", 3));
        b.add(DeviceDelivery {
            meta: r.meta("deliver", 4, 4),
        });
        b.build().unwrap()
    });
    for (iface, why) in [
        ("eth0", "VRF of r9/eth0 not known"),
        ("eth1", "no route lookup of VRF default at r9"),
    ] {
        let q = Query::path(twin, &ping("10.9.0.1")).with_ingress("r9", iface);
        let a = Executor::new(twin).run(&q).unwrap();
        let r = a.forward_replies().next().map(|(_, r)| r);
        assert_eq!(r, Some(&ReplyResult::NotRun(why.to_string())));
    }
}

#[test]
fn a_second_lookup_for_a_forwarded_prefix_does_not_replace_the_device_reply_table() {
    // A redirect on a different network shares the VRF with the main table.
    // The device itself replies over the connected LAN in the main table.
    let mut b = TwinBuilder::new();
    let r = Dev::new("r2", nxos());
    b.add(r.ingress("eth0", "vrf", 1));
    b.add(r.vrf(&[], "route", 2));
    b.add(r.routes(
        "default",
        &[
            ("10.1.0.1/32", RouteKind::Local, &[]),
            (
                "10.1.0.0/24",
                RouteKind::Connected,
                &[("eth0", None, "nexthop")],
            ),
            (
                "192.0.2.0/24",
                RouteKind::Static,
                &[("eth1", None, "redirect")],
            ),
        ],
        3,
    ));
    b.add(RouteLookup {
        meta: r.meta("redirect", 6, 6),
        ..r.routes("default", &[], 6)
    });
    b.add(r.nexthop(
        &[("10.1.0.10", "eth0", Target::Endpoint("h1"))],
        &["eth0"],
        7,
    ));
    b.add(r.egress("eth0", EgressMode::Routed, None, 8));
    add_host(&mut b, endpoint("h1", "10.1.0.10", fid("r2/in/eth0")));
    let t = b.build().unwrap();
    for a in answers(&t, &ping("10.1.0.1")) {
        assert_eq!(
            a.branches().map(|b| b.verdict).collect::<Vec<_>>(),
            [&to_r2()]
        );
        let answer = reply(&a);
        assert_eq!(
            answer.branches().map(|b| b.verdict).collect::<Vec<_>>(),
            [&to_h1()]
        );
        assert_eq!(functions(answer)[0][0], "r2/route");
    }
    for a in answers(&t, &ping("192.0.2.5")) {
        assert_eq!(
            a.branches().next().unwrap().verdict.kind(),
            VerdictKind::Drop
        );
        assert_eq!(functions(&a)[0].last().unwrap(), "r2/redirect");
    }
}
