//! Set mode: a reply through a source NAT that selects a port, the node
//! budget, the flood rule with a flood function that exists only in the
//! tests, and the 2 rules that join concrete mode and set mode.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, OnceLock};

use proptest::prelude::*;
use rsim_core::{
    Branch, Context, ContextAttr, Dependency, Destination, DeviceId, EndpointId, FieldValue,
    FloodCopy, FlowState, FunctionId, FunctionKind, Header, HeaderField, InterfaceId, MatchFields,
    NetFunction, Outcome, PROTO_TCP, PROTO_UDP, PacketPair, PacketSet, PortCond, PortId, Prefix,
    Reason, ReasonCode, RulePredicate, SetArena, SourceSpan, Verdict, VrfId,
};
use rsim_engine::{
    Answer, ExecOptions, Executor, Mode, PATH_RUN_ROOM, Query, ReplyResult, RunBody, SET_RUN_ROOM,
    Summary, Sweep, Twin, TwinBuilder,
};
use rsim_functions::{
    EgressMode, Ingress, McastRoute, Meta, MulticastLookup, NextHopResolution, Route, RouteKind,
    RouteLookup, RouteNextHop,
};
use rsim_topologies::*;

mod wireguard;

fn deliver(e: &str) -> Verdict {
    Verdict::Deliver(Destination::Endpoint(EndpointId::new(e)))
}

fn check_udp_tuple(set: &PacketSet, expected: &[(&str, u16, &str, u16)]) {
    use HeaderField::{DstIp, DstPort, Protocol, SrcIp, SrcPort};
    let fields = [SrcIp, DstIp, SrcPort, DstPort, Protocol];
    let mut wanted = set.empty();
    for &(src, sp, dst, dp) in expected {
        let h = udp(src, sp, dst, dp);
        wanted = wanted.union(&PacketSet::single(set.arena(), &h));
    }
    assert_eq!(set.project(&fields), wanted.project(&fields));
}

fn pool_ingress(b: &mut TwinBuilder, source: bool, start: &str, end: &str, next: &str) -> Dev {
    use rsim_core::ObjectId;
    use rsim_functions::{DestinationNat, NatAction, PortTranslation, Rule, SourceNat};

    let r = Dev::new("r", generic_router());
    b.add(r.ingress("in", "vrf", 1));
    b.add(r.vrf(&[], "session-lookup", 2));
    b.add(r.session_lookup(if source { "route" } else { "dnat" }));
    let rule = Rule::new(
        "dns",
        RulePredicate::exact(m_src_dst(&[], &["203.0.113.1/32"])),
        NatAction::TranslatePool {
            start: ip(start),
            end: ip(end),
            port: PortTranslation::Preserve,
        },
    )
    .with_span(r.span(3, 3));
    if source {
        b.add(r.routes(
            "default",
            &[(
                "203.0.113.1/32",
                RouteKind::Static,
                &[("wg0", None, "snat")],
            )],
            4,
        ));
        b.add(SourceNat::new(
            r.meta("snat", 5, 5),
            ObjectId::new("clients"),
            vec![(None, rule)],
            r.id("session-commit"),
        ));
    } else {
        b.add(DestinationNat {
            meta: r.meta("dnat", 3, 3),
            table: ObjectId::new("public"),
            ingress: vec![None],
            rules: vec![rule],
            next: r.id("session-commit"),
        });
    }
    b.add(r.session_commit(next));
    r
}

fn pool_tunnel(receive: bool, start: &str, end: &str, allowed: &str, outer_pool: bool) -> Twin {
    use rsim_functions::{
        ExitMark, WireguardAdmission, WireguardDecap, WireguardDecapInterface, WireguardEncap,
        WireguardPeer, WireguardSettings,
    };

    let mut b = TwinBuilder::new();
    let r = pool_ingress(
        &mut b,
        receive,
        start,
        end,
        if receive { "wg" } else { "route" },
    );
    if !receive {
        b.add(r.routes(
            "default",
            &[(
                "198.51.100.10/31",
                RouteKind::Static,
                &[("wg0", None, "wg")],
            )],
            6,
        ));
    }
    let peer = |src: &str, dst: &str, prefix: &str| WireguardPeer {
        name: "peer".into(),
        allowed: vec![pfx(prefix)],
        endpoint: Some((ip(dst), 51820)),
        source: Ok(ip(src)),
        source_interface: None,
        spans: vec![r.span(7, 7)],
    };
    let local = "192.0.2.8";
    let remote = "192.0.2.9";
    let destination = if receive { "203.0.113.1/32" } else { allowed };
    b.add(WireguardEncap::new(
        r.meta("wg", 7, 7),
        InterfaceId::new("wg0"),
        vec![peer(local, remote, destination)],
        WireguardSettings {
            dscp: FieldValue::Known(0),
            overhead: Default::default(),
            listen_port: Some(51820),
            unknown: None,
            src_zone: rsim_core::Attr::Unset,
            underlay: VrfId::new("default"),
            next: r.id(if outer_pool {
                "underlay"
            } else if receive {
                "admit"
            } else {
                "out/wan"
            }),
        },
    ));
    if outer_pool {
        use rsim_core::ObjectId;
        use rsim_functions::{NatAction, PortTranslation, Rule, SourceNat};

        let mut route = r.routes(
            "default",
            &[(
                "192.0.2.9/32",
                RouteKind::Static,
                &[("wan", None, "outer-lookup")],
            )],
            10,
        );
        route.meta = r.meta("underlay", 10, 10);
        b.add(route);
        let mut lookup = r.session_lookup("outer-snat");
        lookup.meta = r.meta("outer-lookup", 10, 10);
        b.add(lookup);
        b.add(SourceNat::new(
            r.meta("outer-snat", 11, 11),
            ObjectId::new("transport"),
            vec![(
                None,
                Rule::new(
                    "transport",
                    RulePredicate::exact(MatchFields::any()),
                    NatAction::TranslatePool {
                        start: ip("192.0.2.7"),
                        end: ip(local),
                        port: PortTranslation::Preserve,
                    },
                )
                .with_span(r.span(11, 11)),
            )],
            r.id("admit"),
        ));
    }
    if receive {
        b.add(WireguardDecap {
            meta: r.meta("admit", 8, 8),
            plain: None,
            interfaces: vec![WireguardDecapInterface {
                interface: InterfaceId::new("wg1"),
                listen_port: 51820,
                allowed: WireguardAdmission::new(
                    VrfId::new("default"),
                    vec![peer(remote, local, allowed)],
                ),
                next: r.id("out/wan"),
                spans: vec![r.span(8, 8)],
            }],
        });
    }
    let mut out = r.egress("wan", EgressMode::Transparent, None, 9);
    out.exit = Some(ExitMark::Owner);
    b.add(out);
    b.build().unwrap()
}

#[test]
fn pool_through_wireguard() {
    use rsim_core::{AddrField, AlternativeKind};

    let packet = udp("192.0.2.1", 40000, "203.0.113.1", 53);
    let control = udp("192.0.2.1", 40000, "203.0.113.2", 53);
    let first = "198.51.100.10";
    let second = "198.51.100.11";
    for receive in [false, true] {
        let field = if receive {
            AddrField::Src
        } else {
            AddrField::Dst
        };
        for (start, end, allowed) in [
            (first, second, "198.51.100.10/32"),
            (first, first, "198.51.100.10/32"),
            (second, second, "198.51.100.10/32"),
            (first, second, "198.51.100.10/31"),
        ] {
            let t = pool_tunnel(receive, start, end, allowed, false);
            let arena = t.arena(None);
            let dns = PacketSet::single(&arena, &packet);
            let other = PacketSet::single(&arena, &control);
            let both = allowed.ends_with("/31");
            let mixed = start != end && !both;
            for check_contract in [true, false] {
                let exec = Executor::with_options(
                    &t,
                    ExecOptions {
                        check_contract,
                        ..Default::default()
                    },
                );
                let set = exec
                    .run(&Query::set(dns.union(&other)).with_ingress("r", "in"))
                    .unwrap();
                check_regions(&set, false);
                assert_eq!(set.summary.len(), 2);
                for (header, expected) in [(&packet, &dns), (&control, &other)] {
                    let exact = exec
                        .run(&Query::path(&t, header).with_ingress("r", "in"))
                        .unwrap();
                    let part = set
                        .summary
                        .iter()
                        .find(|p| p.packets.copy_to(&arena) == *expected)
                        .unwrap();
                    assert_eq!(Some(&part.summary), exact.single_summary());
                    assert!(exact.replies.is_empty() && set.replies.is_empty());
                    let actual: Vec<_> = set
                        .branches()
                        .filter(|b| b.packets.copy_to(&arena).project_original() == *expected)
                        .map(|b| (b.verdict, b.packets.copy_to(&arena)))
                        .collect();
                    let wanted: Vec<_> = exact
                        .branches()
                        .map(|b| (b.verdict, b.packets.copy_to(&arena)))
                        .collect();
                    assert_eq!(actual, wanted);
                    if header == &control {
                        assert!(
                            matches!(exact.verdict(), Some(Verdict::Drop(r)) if r.code == ReasonCode::NoRoute)
                        );
                        continue;
                    }
                    assert_eq!(exact.branch_count(), if mixed { 2 } else { 1 });
                    if mixed {
                        assert!(
                            matches!(exact.verdict(), Some(Verdict::Unknown(r)) if r.code == ReasonCode::SelectionNotCollected)
                        );
                    }
                    let mut exits = 0;
                    for branch in exact.branches() {
                        if mixed {
                            assert!(branch.steps.iter().any(|s| {
                                s.alternative
                                    .as_ref()
                                    .is_some_and(|a| a.kind == AlternativeKind::Candidate)
                            }));
                        }
                        let exit = matches!(branch.verdict, Verdict::Exit(_));
                        let packets = if exit && !receive {
                            branch.packets.decapsulate().done
                        } else {
                            branch.packets.clone()
                        };
                        assert_eq!(
                            packets.intersects_prefix(field, &pfx("198.51.100.10/32")),
                            exit
                        );
                        assert_eq!(
                            packets.intersects_prefix(field, &pfx("198.51.100.11/32")),
                            !exit || both
                        );
                        if exit {
                            exits += 1;
                        } else {
                            let code = if receive {
                                ReasonCode::Denied
                            } else {
                                ReasonCode::NoRoute
                            };
                            assert!(matches!(branch.verdict, Verdict::Drop(r) if r.code == code));
                        }
                    }
                    assert_eq!(exits, usize::from(start == first));
                }
            }
        }
    }
}

#[test]
fn pool_on_both_wireguard_headers() {
    let twin = pool_tunnel(
        true,
        "198.51.100.10",
        "198.51.100.11",
        "198.51.100.10/32",
        true,
    );
    let packet = udp("192.0.2.1", 40000, "203.0.113.1", 53);
    for check_contract in [true, false] {
        let exec = Executor::with_options(
            &twin,
            ExecOptions {
                check_contract,
                ..Default::default()
            },
        );
        let answer = exec
            .run(&Query::path(&twin, &packet).with_ingress("r", "in"))
            .unwrap();
        assert!(
            matches!(answer.verdict(), Some(Verdict::Unknown(r)) if r.code == ReasonCode::SelectionNotCollected)
        );
        assert_eq!(answer.branch_count(), 4);
        let mut pairs = BTreeSet::new();
        let mut exits = 0;
        for branch in answer.branches() {
            let admit = branch
                .steps
                .iter()
                .find(|s| s.function == fid("r/admit"))
                .unwrap();
            let sender = admit.input.witness().unwrap().current.src_ip;
            let source = admit.output.witness().unwrap().current.src_ip;
            assert_eq!(
                admit.input.single_address(rsim_core::AddrField::Src),
                sender.known()
            );
            assert_eq!(
                admit.output.single_address(rsim_core::AddrField::Src),
                source.known()
            );
            assert!(pairs.insert((sender.known().unwrap(), source.known().unwrap())));
            assert!(admit.provenance.contains(&SourceSpan::line("r.conf", 8)));
            if source == FieldValue::Known(ip("198.51.100.11")) {
                assert!(matches!(branch.verdict, Verdict::Drop(r) if r.code == ReasonCode::Denied));
            } else if sender == FieldValue::Known(ip("192.0.2.7")) {
                assert!(
                    matches!(branch.verdict, Verdict::Unknown(r) if r.code == ReasonCode::IncompleteTable)
                );
            } else {
                assert!(matches!(branch.verdict, Verdict::Exit(_)));
                exits += 1;
            }
        }
        assert_eq!(exits, 1);
        for outer in ["192.0.2.7", "192.0.2.8"] {
            for inner in ["198.51.100.10", "198.51.100.11"] {
                assert!(pairs.contains(&(ip(outer), ip(inner))));
            }
        }
    }
}

#[test]
fn pool_through_identity_session() {
    use rsim_core::AddrField;
    use rsim_functions::DeviceDelivery;

    for (retain, end) in [
        (true, "198.51.100.11"),
        (false, "198.51.100.11"),
        (true, "198.51.100.10"),
    ] {
        let mut b = TwinBuilder::new();
        let a = pool_ingress(&mut b, false, "198.51.100.10", end, "out/lan");
        b.add(a.egress("lan", EgressMode::Transparent, Some(("b/in/lan", None)), 6));
        let backend = Dev::new("b", generic_router());
        b.add(backend.ingress("lan", "vrf", 1));
        b.add(backend.vrf(&[], "session-lookup", 2));
        b.add(backend.session_lookup("route"));
        let mut route = backend.routes(
            "default",
            &[
                ("198.51.100.10/31", RouteKind::Local, &[]),
                (
                    "192.0.2.1/32",
                    RouteKind::Static,
                    &[("lan", None, "return")],
                ),
            ],
            3,
        );
        route.local = Some(backend.id("session-commit"));
        b.add(route);
        let mut commit = backend.session_commit("deliver");
        commit.keep_untranslated = retain;
        b.add(commit);
        b.add(DeviceDelivery {
            meta: backend.meta("deliver", 5, 5),
        });
        let mut lookup = backend.session_lookup("out/lan");
        lookup.meta = backend.meta("return", 6, 6);
        b.add(lookup);
        b.add(backend.egress("lan", EgressMode::Transparent, Some(("r/in/back", None)), 7));
        b.add(a.ingress("back", "vrf-back", 7));
        let mut vrf = a.vrf(&[], "return", 8);
        vrf.meta = a.meta("vrf-back", 8, 8);
        b.add(vrf);
        let mut lookup = a.session_lookup("deliver");
        lookup.meta = a.meta("return", 9, 9);
        b.add(lookup);
        b.add(DeviceDelivery {
            meta: a.meta("deliver", 10, 10),
        });
        let t = b.build().unwrap();
        let packet = udp("192.0.2.1", 40000, "203.0.113.1", 53);
        for query in [
            Query::path(&t, &packet),
            Query::set(PacketSet::single(&t.arena(None), &packet)),
        ] {
            let answer = Executor::new(&t)
                .run(&query.with_ingress("r", "in"))
                .unwrap();
            assert_eq!(answer.branch_count(), 1);
            let branch = answer.branches().next().unwrap();
            let Some(ReplyResult::Ran(reply)) = answer.reply_for(&branch) else {
                panic!("missing reply")
            };
            let back = reply.branches().next().unwrap();
            assert_eq!(
                back.verdict,
                &Verdict::Deliver(Destination::Device("r".into()))
            );
            assert_eq!(reply.branch_count(), 1);
            assert_eq!(
                branch.state.sessions(&"b".into()).len(),
                usize::from(retain)
            );
            let mut backend_flows = vec![("198.51.100.10", 53, "192.0.2.1", 40000)];
            if end.ends_with(".11") {
                backend_flows.push(("198.51.100.11", 53, "192.0.2.1", 40000));
            }
            check_udp_tuple(back.packets, &[("203.0.113.1", 53, "192.0.2.1", 40000)]);
            let local = back
                .steps
                .iter()
                .find(|s| s.function == backend.id("return"))
                .unwrap();
            assert_eq!(local.reason.code == ReasonCode::SessionMatched, retain);
            check_udp_tuple(&local.output, &backend_flows);
            assert!(
                local
                    .output
                    .intersects_prefix(AddrField::Src, &pfx("198.51.100.10/32"))
            );
            assert_eq!(
                local
                    .output
                    .intersects_prefix(AddrField::Src, &pfx("198.51.100.11/32")),
                end == "198.51.100.11"
            );
            let pair = back.packets.witness().unwrap();
            assert_eq!(pair.current.src_ip, FieldValue::Known(ip("203.0.113.1")));
            assert_eq!(pair.current.src_port, FieldValue::Known(53));
            assert_eq!(pair.current.dst_port, FieldValue::Known(40000));
        }
    }
}

fn pooled_prefix_twin(on_reply: bool, both: bool) -> Twin {
    pooled_translation(on_reply, both, "198.51.100.10", "192.0.2.0/24")
}

fn pooled_translation(on_reply: bool, both: bool, start: &str, target: &str) -> Twin {
    use rsim_core::ObjectId;
    use rsim_functions::{
        DestinationNat, DeviceDelivery, NatAction, PortTranslation, Rule, SourceNat,
    };

    let mut b = TwinBuilder::new();
    let r = pool_ingress(&mut b, false, start, "198.51.100.11", "out/lan");
    b.add(r.egress("lan", EgressMode::Transparent, Some(("b/in/lan", None)), 6));
    let server = Dev::new("b", generic_router());
    b.add(server.ingress("lan", "vrf", 1));
    b.add(server.vrf(&[], "session-lookup", 2));
    b.add(server.session_lookup(if on_reply { "route" } else { "dnat" }));
    let prefix = NatAction::TranslatePrefix {
        prefix: pfx(target),
        port: PortTranslation::Preserve,
    };
    if !on_reply {
        b.add(DestinationNat {
            meta: server.meta("dnat", 3, 3),
            table: ObjectId::new("backend"),
            ingress: vec![None],
            rules: vec![
                Rule::new(
                    "backend",
                    RulePredicate::exact(m_src_dst(&[], &["198.51.100.0/24"])),
                    prefix,
                )
                .with_span(server.span(3, 3)),
            ],
            next: server.id("route"),
        });
    }
    let local = if on_reply {
        "198.51.100.10/31"
    } else if both {
        "192.0.2.10/31"
    } else {
        "192.0.2.10/32"
    };
    let mut route = server.routes(
        "default",
        &[
            (local, RouteKind::Local, &[]),
            (
                "203.0.113.99/32",
                RouteKind::Static,
                &[("lan", None, "return")],
            ),
        ],
        4,
    );
    route.local = Some(server.id("session-commit"));
    b.add(route);
    b.add(server.session_commit("deliver"));
    b.add(DeviceDelivery {
        meta: server.meta("deliver", 5, 5),
    });
    let mut lookup = server.session_lookup("out/lan");
    lookup.meta = server.meta("return", 6, 6);
    b.add(lookup);
    let next = if on_reply { "c/in/lan" } else { "r/in/back" };
    b.add(server.egress("lan", EgressMode::Transparent, Some((next, None)), 7));
    if on_reply {
        let c = Dev::new("c", generic_router());
        b.add(c.ingress("lan", "vrf", 1));
        b.add(c.vrf(&[], "session-lookup", 2));
        b.add(c.session_lookup("route"));
        b.add(c.routes(
            "default",
            &[(
                "203.0.113.99/32",
                RouteKind::Static,
                &[("out", None, "snat")],
            )],
            3,
        ));
        b.add(SourceNat::new(
            c.meta("snat", 4, 4),
            ObjectId::new("reply"),
            vec![(
                None,
                Rule::new(
                    "reply",
                    RulePredicate::exact(m_src_dst(&["198.51.100.0/24"], &[])),
                    prefix,
                ),
            )],
            c.id("session-commit"),
        ));
        b.add(c.session_commit("deliver"));
        b.add(DeviceDelivery {
            meta: c.meta("deliver", 5, 5),
        });
    } else {
        b.add(r.ingress("back", "vrf-back", 7));
        let mut vrf = r.vrf(&[], "return", 8);
        vrf.meta = r.meta("vrf-back", 8, 8);
        b.add(vrf);
        let mut lookup = r.session_lookup("deliver");
        lookup.meta = r.meta("return", 9, 9);
        b.add(lookup);
        b.add(DeviceDelivery {
            meta: r.meta("deliver", 10, 10),
        });
    }
    b.build().unwrap()
}

#[test]
fn a_prefix_translation_after_a_pool_keeps_each_allocation() {
    use rsim_core::AddrField;
    let packet = udp("203.0.113.99", 40000, "203.0.113.1", 53);
    let control = udp("203.0.113.99", 40000, "203.0.113.2", 53);
    for both in [true, false] {
        let t = pooled_prefix_twin(false, both);
        let arena = t.arena(None);
        let dns = PacketSet::single(&arena, &packet);
        let other = PacketSet::single(&arena, &control);
        for check_contract in [true, false] {
            let exec = Executor::with_options(
                &t,
                ExecOptions {
                    check_contract,
                    ..Default::default()
                },
            );
            let path = exec
                .run(&Query::path(&t, &packet).with_ingress("r", "in"))
                .unwrap();
            if both {
                assert_eq!(
                    path.verdict(),
                    Some(&Verdict::Deliver(Destination::Device("b".into())))
                );
            } else {
                assert!(
                    matches!(path.verdict(), Some(Verdict::Unknown(r)) if r.code == ReasonCode::SelectionNotCollected)
                );
            }
            let mixed = exec
                .run(&Query::set(dns.union(&other)).with_ingress("r", "in"))
                .unwrap();
            let part = mixed
                .summary
                .iter()
                .find(|p| p.packets.copy_to(&arena) == dns)
                .unwrap();
            assert_eq!(Some(&part.summary), path.single_summary());
            let inverse = exec
                .run(&Query::path(&t, &control).with_ingress("r", "in"))
                .unwrap();
            assert!(
                matches!(inverse.verdict(), Some(Verdict::Drop(r)) if r.code == ReasonCode::NoRoute)
            );
            let unaffected = mixed
                .summary
                .iter()
                .find(|p| p.packets.copy_to(&arena) == other)
                .unwrap();
            assert_eq!(Some(&unaffected.summary), inverse.single_summary());
            for answer in [&path, &mixed] {
                let mut hosts = BTreeSet::new();
                for branch in answer
                    .branches()
                    .filter(|b| b.packets.project_original().copy_to(&arena) == dns)
                {
                    if matches!(branch.verdict, Verdict::Drop(_)) {
                        assert!(!both);
                        assert_eq!(
                            branch.packets.single_address(AddrField::Dst),
                            Some(ip("192.0.2.11"))
                        );
                        continue;
                    }
                    let Some(ReplyResult::Ran(reply)) = answer.reply_for(&branch) else {
                        panic!("missing reply");
                    };
                    let back = reply.branches().next().unwrap();
                    assert_eq!(
                        back.verdict,
                        &Verdict::Deliver(Destination::Device("r".into()))
                    );
                    let restored = back
                        .steps
                        .iter()
                        .find(|s| s.function == FunctionId::new("b/return"))
                        .unwrap();
                    for host in [10, 11] {
                        let forward = branch
                            .packets
                            .intersects_prefix(AddrField::Dst, &pfx(&format!("192.0.2.{host}/32")));
                        assert_eq!(
                            restored.output.intersects_prefix(
                                AddrField::Src,
                                &pfx(&format!("198.51.100.{host}/32"))
                            ),
                            forward
                        );
                        if forward {
                            hosts.insert(host);
                        }
                    }
                    assert_eq!(
                        back.packets.single_address(AddrField::Src),
                        Some(ip("203.0.113.1"))
                    );
                    assert_eq!(
                        back.packets.single_address(AddrField::Dst),
                        Some(ip("203.0.113.99"))
                    );
                }
                assert_eq!(
                    hosts,
                    if both {
                        BTreeSet::from([10, 11])
                    } else {
                        BTreeSet::from([10])
                    }
                );
            }
        }
    }
}

#[test]
fn a_prefix_that_overwrites_an_allocation_bit_keeps_both_reply_networks() {
    use rsim_core::AddrField;
    let t = pooled_translation(false, true, "198.51.100.8", "192.0.2.10/31");
    let h = udp("203.0.113.99", 40000, "203.0.113.1", 53);
    for q in [
        Query::path(&t, &h),
        Query::set(PacketSet::single(&t.arena(None), &h)),
    ] {
        let a = Executor::new(&t).run(&q.with_ingress("r", "in")).unwrap();
        assert_eq!(
            a.verdict(),
            Some(&Verdict::Deliver(Destination::Device("b".into())))
        );
        let mut sources = BTreeSet::new();
        for branch in a.branches() {
            for dst in ["192.0.2.10/32", "192.0.2.11/32"] {
                assert!(branch.packets.intersects_prefix(AddrField::Dst, &pfx(dst)));
            }
            let Some(ReplyResult::Ran(reply)) = a.reply_for(&branch) else {
                panic!("missing reply");
            };
            let back = reply.branches().next().unwrap();
            assert_eq!(
                back.verdict,
                &Verdict::Deliver(Destination::Device("r".into()))
            );
            let restored = back
                .steps
                .iter()
                .find(|s| s.function == FunctionId::new("b/return"))
                .unwrap();
            assert_eq!(reply.branch_count(), 1);
            check_udp_tuple(back.packets, &[("203.0.113.1", 53, "203.0.113.99", 40000)]);
            // Probe each inverse tuple separately. The overwritten bit
            // separates two allocations that share a backend address.
            let mut state = branch.state.copy_to(restored.input.arena());
            state.start_reply();
            let lookup = t.function(&fid("b/return")).unwrap();
            let ctx = Context {
                device: rsim_core::Attr::Known("b".into()),
                vrf: rsim_core::Attr::Known("default".into()),
                ..Default::default()
            };
            let mut all = restored.output.empty();
            for (backend, even) in [("192.0.2.10/32", true), ("192.0.2.11/32", false)] {
                let part = restored
                    .input
                    .split_prefix(AddrField::Src, pfx(backend))
                    .matched;
                assert!(!part.is_empty());
                let out = lookup.apply(&part, &ctx, &state);
                assert_eq!(out.len(), 1);
                assert_eq!(out[0].reason.code, ReasonCode::SessionMatched);
                let hosts = if even { [8, 10] } else { [9, 11] };
                let expected = hosts
                    .into_iter()
                    .map(|host| format!("198.51.100.{host}"))
                    .filter(|host| {
                        restored
                            .output
                            .intersects_prefix(AddrField::Src, &Prefix::host(ip(host)))
                    })
                    .collect::<Vec<_>>();
                assert!(!expected.is_empty());
                let tuples: Vec<_> = expected
                    .iter()
                    .map(|host| (host.as_str(), 53, "203.0.113.99", 40000))
                    .collect();
                check_udp_tuple(&out[0].packets, &tuples);
                all = all.union(&out[0].packets);
            }
            assert_eq!(all, restored.output);
            for host in 8..=11 {
                if restored
                    .output
                    .intersects_prefix(AddrField::Src, &pfx(&format!("198.51.100.{host}/32")))
                {
                    assert!(sources.insert(host));
                }
            }
        }
        assert_eq!(sources, BTreeSet::from([8, 9, 10, 11]));
    }
}

#[test]
fn a_source_nat_on_the_reply_of_a_pooled_flow_gives_an_answer() {
    use rsim_core::AddrField;
    let t = pooled_prefix_twin(true, true);
    let packet = udp("203.0.113.99", 40000, "203.0.113.1", 53);
    let answer = Executor::new(&t)
        .run(&Query::path(&t, &packet).with_ingress("r", "in"))
        .unwrap();
    let branch = answer.branches().next().unwrap();
    let Some(ReplyResult::Ran(reply)) = answer.reply_for(&branch) else {
        panic!("missing reply");
    };
    let back = reply.branches().next().unwrap();
    assert_eq!(
        back.verdict,
        &Verdict::Deliver(Destination::Device("c".into()))
    );
    assert_eq!(answer.branch_count(), 1);
    assert_eq!(reply.branch_count(), 1);
    check_udp_tuple(
        back.packets,
        &[
            ("192.0.2.10", 53, "203.0.113.99", 40000),
            ("192.0.2.11", 53, "203.0.113.99", 40000),
        ],
    );
    let snat = back
        .steps
        .iter()
        .find(|s| s.function == fid("c/snat"))
        .unwrap();
    check_udp_tuple(
        &snat.input,
        &[
            ("198.51.100.10", 53, "203.0.113.99", 40000),
            ("198.51.100.11", 53, "203.0.113.99", 40000),
        ],
    );
    assert_eq!(back.packets, &snat.output);
    for host in ["192.0.2.10/32", "192.0.2.11/32"] {
        assert!(back.packets.intersects_prefix(AddrField::Src, &pfx(host)));
    }
}

fn pool_multicast(start: &str, end: &str, complementary: bool, independent: bool) -> Twin {
    use rsim_core::ObjectId;
    use rsim_functions::{ExitMark, NatAction, PortTranslation, Rule, RuleAction, SourceNat};

    let mut b = TwinBuilder::new();
    let r = if independent {
        let r = Dev::new("r", generic_router());
        b.add(r.ingress("in", "vrf", 1));
        b.add(r.vrf(&[], "session-lookup", 2));
        b.add(r.session_lookup("mroute"));
        r
    } else {
        pool_ingress(&mut b, false, start, end, "mroute")
    };
    let mut oifs = Vec::new();
    for port in ["e1", "e2"] {
        let acl = format!("acl/{port}");
        let next = if independent {
            let nat = format!("snat/{port}");
            b.add(SourceNat::new(
                r.meta(&nat, 6, 6),
                ObjectId::new(port),
                vec![(
                    None,
                    Rule::new(
                        "source",
                        RulePredicate::exact(MatchFields::any()),
                        NatAction::TranslatePool {
                            start: ip(start),
                            end: ip(end),
                            port: PortTranslation::Preserve,
                        },
                    )
                    .with_span(r.span(6, 6)),
                )],
                r.id(&acl),
            ));
            r.id(&nat)
        } else {
            r.id(&acl)
        };
        oifs.push(Some((InterfaceId::new(port), next)));
        let allowed = match (independent, complementary && port == "e2") {
            (true, true) => "198.51.100.3/32",
            (true, false) => "198.51.100.2/32",
            (false, true) => "233.252.0.3/32",
            (false, false) => "233.252.0.2/32",
        };
        let fields = if independent {
            m_src_dst(&[allowed], &[])
        } else {
            m_src_dst(&[], &[allowed])
        };
        b.add(r.acl(
            &acl,
            port,
            vec![rule("allow", fields, RuleAction::Permit, r.span(7, 7))],
            &format!("out/{port}"),
            7,
        ));
        let mut out = r.egress(port, EgressMode::Transparent, None, 9);
        out.exit = Some(ExitMark::Owner);
        b.add(out);
    }
    b.add(MulticastLookup {
        compiled: Default::default(),
        meta: r.meta("mroute", 5, 5),
        routes: [(
            VrfId::new("default"),
            vec![McastRoute {
                source: None,
                group: pfx("233.252.0.2/31"),
                iif: Some(InterfaceId::new("in")),
                oifs,
                spans: vec![r.span(5, 5)],
            }],
        )]
        .into(),
        unicast: None,
        rpf_interface: None,
        unknown: None,
    });
    b.build().unwrap()
}

#[test]
fn pool_before_complementary_multicast_copies() {
    use rsim_core::{AlternativeKind, VerdictKind};

    let first = "233.252.0.2";
    let second = "233.252.0.3";
    for (start, end, complementary, independent) in [
        (first, second, true, false),
        (first, second, false, false),
        (first, first, true, false),
        (second, second, true, false),
        ("198.51.100.2", "198.51.100.3", true, true),
    ] {
        let twin = pool_multicast(start, end, complementary, independent);
        let target = if independent { first } else { "203.0.113.1" };
        let packet = udp("192.0.2.1", 40000, target, 53);
        let control = udp("192.0.2.1", 40000, "203.0.113.2", 53);
        let arena = twin.arena(None);
        let dns = PacketSet::single(&arena, &packet);
        let other = PacketSet::single(&arena, &control);
        for check_contract in [true, false] {
            let exec = Executor::with_options(
                &twin,
                ExecOptions {
                    check_contract,
                    sweep: Sweep::EachStep {
                        reuse: check_contract,
                    },
                    ..Default::default()
                },
            );
            let set = exec
                .run(&Query::set(dns.union(&other)).with_ingress("r", "in"))
                .unwrap();
            let exact = exec
                .run(&Query::path(&twin, &packet).with_ingress("r", "in"))
                .unwrap();
            let part = set
                .summary
                .iter()
                .find(|p| p.packets.copy_to(&arena) == dns)
                .unwrap();
            assert_eq!(Some(&part.summary), exact.single_summary());
            assert!(set.summary.iter().any(|p| {
                p.packets.copy_to(&arena) == other
                    && matches!(p.summary.verdict(), Some(Verdict::Unknown(r)) if r.code == ReasonCode::IncompleteTable)
            }));
            if independent {
                // Both copies are uncertain, each for its own allocation.
                assert_eq!(part.summary, Summary::SameKind(VerdictKind::Unknown));
            } else if !complementary {
                assert!(
                    matches!(exact.verdict(), Some(Verdict::Unknown(r)) if r.code == ReasonCode::SelectionNotCollected)
                );
            } else if start == end {
                assert!(matches!(exact.verdict(), Some(Verdict::Exit(_))));
            } else {
                assert_eq!(part.summary, Summary::SameKind(VerdictKind::Exit));
            }
            assert_eq!(exact.branch_count(), if start == end { 2 } else { 4 });
            assert!(set.replies.is_empty());
            let mut ports = BTreeSet::new();
            for (index, branch) in exact.branches().enumerate() {
                let indexed = exact.branch_at(index).unwrap();
                assert_eq!(branch.steps, indexed.steps);
                let copy = branch
                    .steps
                    .iter()
                    .position(|s| s.flood_copy.is_some())
                    .unwrap();
                if start != end {
                    let selection = branch
                        .steps
                        .iter()
                        .position(|s| {
                            s.alternative
                                .as_ref()
                                .is_some_and(|a| a.kind == AlternativeKind::Candidate)
                        })
                        .unwrap();
                    assert_eq!(selection > copy, independent);
                }
                if let Verdict::Exit(point) = branch.verdict {
                    ports.insert(point.interface.to_string());
                } else {
                    assert!(matches!(branch.verdict, Verdict::Drop(_)));
                }
            }
            if complementary && start != end {
                assert_eq!(ports, BTreeSet::from(["e1".to_string(), "e2".to_string()]));
            }
            let RunBody::Walked(nodes) = &exact.runs[0].body else {
                panic!("expected a multicast walk")
            };
            let scratch = twin.arena(None);
            let parts = rsim_engine::answer::aggregate_nodes(nodes, Some(&scratch)).unwrap();
            assert!(parts.iter().all(Option::is_some));
            assert_eq!(parts[0].as_ref().unwrap()[0].summary, part.summary);
        }
    }
}

#[test]
fn pool_flood_replay_obeys_the_branch_limit() {
    let twin = pool_multicast("233.252.0.2", "233.252.0.3", true, false);
    let packet = udp("192.0.2.1", 40000, "203.0.113.1", 53);
    for limit in 1..=5 {
        let exec = Executor::with_options(
            &twin,
            ExecOptions {
                max_branches: limit,
                check_contract: true,
                sweep: Sweep::EachStep { reuse: true },
                ..Default::default()
            },
        );
        let answer = exec
            .run(&Query::path(&twin, &packet).with_ingress("r", "in"))
            .unwrap();
        let summary = answer.single_summary().unwrap();
        match limit {
            1 => assert!(
                matches!(summary.verdict(),Some(Verdict::Unknown(r)) if r.code==ReasonCode::StepBudget)
            ),
            2 | 3 => assert!(
                matches!(summary.verdict(),Some(Verdict::Unknown(r)) if r.code==ReasonCode::SelectionNotCollected && r.detail.contains("r/dnat"))
            ),
            _ => assert_eq!(summary, &Summary::SameKind(rsim_core::VerdictKind::Exit)),
        }
        assert_eq!(answer.branch_count(), (limit + 1).min(4));
        for (i, b) in answer.branches().enumerate() {
            let copy = b.steps.iter().find_map(|s| s.flood_copy.as_ref());
            if limit == 2 && i == 2 {
                assert!(copy.is_none());
            } else {
                assert_eq!(copy.unwrap().port.as_str(), ["e1", "e2"][i % 2]);
            }
            let first = ("192.0.2.1", 40000, "233.252.0.2", 53);
            let second = ("192.0.2.1", 40000, "233.252.0.3", 53);
            if limit == 1 {
                check_udp_tuple(b.packets, &[first, second]);
            } else {
                check_udp_tuple(b.packets, &[if i < 2 { first } else { second }]);
            }
            if limit == 1 || i >= limit {
                assert!(
                    matches!(b.verdict,Verdict::Unknown(r) if r.code==ReasonCode::StepBudget && r.detail==format!("branch limit {limit} reached"))
                );
            } else if i == 0 || i == 3 {
                assert!(
                    matches!(b.verdict,Verdict::Exit(e) if e.interface.as_str()==["e1","e2"][i%2])
                );
            } else {
                assert!(matches!(b.verdict,Verdict::Drop(r) if r.code==ReasonCode::Denied));
            }
        }
        assert_eq!(answer.summary.len(), 1);
        assert!(answer.replies.is_empty());
    }
}

#[test]
fn ecmp_alternatives_with_different_source_nat_share_one_summary_part() {
    use rsim_core::{AddrField, AlternativeKind, ObjectId};
    use rsim_functions::{DeviceDelivery, NatAction, PortTranslation, Rule, SourceNat};

    // Two links to one server loopback. Each link has its own fixed
    // source translation and the server replies on that connected subnet.
    let mut b = TwinBuilder::new();
    let r = Dev::new("r", generic_router());
    let s = Dev::new("s", generic_router());
    b.add(r.ingress("lan", "vrf", 1));
    add_host(&mut b, endpoint("client", "192.0.2.1", r.id("in/lan")));
    let mut rules = Vec::new();
    for (port, addr) in [("a", "198.51.100.1"), ("b", "198.51.100.5")] {
        b.add(r.ingress(port, "vrf", 2));
        b.add(s.ingress(port, "vrf", 2));
        b.add(r.egress(
            port,
            EgressMode::Routed,
            Some((&format!("s/in/{port}"), None)),
            10,
        ));
        b.add(s.egress(
            port,
            EgressMode::Routed,
            Some((&format!("r/in/{port}"), None)),
            10,
        ));
        rules.push((
            Some(BTreeSet::from([InterfaceId::new(port)])),
            Rule::new(
                port,
                RulePredicate::exact(m_src_dst(&["192.0.2.0/24"], &[])),
                NatAction::Translate {
                    addr: ip(addr),
                    port: PortTranslation::Preserve,
                },
            ),
        ));
    }
    b.add(r.vrf(&[], "session-lookup", 3));
    b.add(r.session_lookup("route"));
    b.add(r.routes(
        "default",
        &[
            (
                "203.0.113.1/32",
                RouteKind::Static,
                &[
                    ("a", Some("198.51.100.2"), "snat"),
                    ("b", Some("198.51.100.6"), "snat"),
                ],
            ),
            (
                "192.0.2.0/24",
                RouteKind::Connected,
                &[("lan", None, "nexthop")],
            ),
        ],
        4,
    ));
    b.add(SourceNat::new(
        r.meta("snat", 6, 7),
        ObjectId::new("uplinks"),
        rules,
        r.id("session-commit"),
    ));
    b.add(r.session_commit("nexthop"));
    b.add(r.nexthop(
        &[
            ("198.51.100.2", "a", Target::Link("s")),
            ("198.51.100.6", "b", Target::Link("s")),
            ("192.0.2.1", "lan", Target::Endpoint("client")),
        ],
        &["a", "b", "lan"],
        9,
    ));
    b.add(r.egress("lan", EgressMode::Routed, None, 11));
    b.add(s.vrf(&[], "route", 3));
    let mut route = s.routes(
        "default",
        &[
            ("203.0.113.1/32", RouteKind::Local, &[]),
            (
                "198.51.100.0/30",
                RouteKind::Connected,
                &[("a", None, "nexthop")],
            ),
            (
                "198.51.100.4/30",
                RouteKind::Connected,
                &[("b", None, "nexthop")],
            ),
        ],
        4,
    );
    route.local = Some(s.id("deliver"));
    b.add(route);
    b.add(DeviceDelivery {
        meta: s.meta("deliver", 7, 7),
    });
    b.add(s.nexthop(
        &[
            ("198.51.100.1", "a", Target::Link("r")),
            ("198.51.100.5", "b", Target::Link("r")),
        ],
        &["a", "b"],
        9,
    ));
    let t = b.build().unwrap();
    let arena = t.arena(None);
    let request = udp("192.0.2.1", 40000, "203.0.113.1", 53);
    let dns = PacketSet::single(&arena, &request);
    let other = PacketSet::single(&arena, &udp("192.0.2.1", 40000, "203.0.113.2", 53));
    for check_contract in [true, false] {
        let exec = Executor::with_options(
            &t,
            ExecOptions {
                check_contract,
                ..ExecOptions::default()
            },
        );
        let mixed = exec
            .run(&Query::set(dns.union(&other)).with_ingress("r", "lan"))
            .unwrap();
        let single = exec
            .run(&Query::path(&t, &request).with_ingress("r", "lan"))
            .unwrap();
        assert_eq!(
            single.verdict(),
            Some(&Verdict::Deliver(Destination::Device("s".into())))
        );
        assert_eq!(mixed.summary.len(), 2);
        assert!(mixed.summary.iter().any(
            |p| p.packets.copy_to(&arena) == dns && Some(&p.summary) == single.single_summary()
        ));
        assert!(mixed.summary.iter().any(|p| p.packets.copy_to(&arena) == other && matches!(&p.summary, Summary::Same(Verdict::Drop(reason)) if reason.code == ReasonCode::NoRoute)));
        let mut swapped = mixed.clone();
        let (a, b) = swapped.replies.split_at_mut(1);
        std::mem::swap(&mut a[0].end, &mut b[0].end);
        let normalize = |a| super::determinism::normalized(a, &arena);
        assert_ne!(normalize(&mixed), normalize(&swapped));
        let input = dns.clone();
        let mut missing = normalize(&mixed);
        missing.replies.pop();
        assert_ne!(
            project(&missing, &input, &input),
            project(&normalize(&mixed), &input, &input)
        );
        for answer in [&mixed, &single] {
            let mut seen = BTreeSet::new();
            for branch in answer
                .branches()
                .filter(|b| b.packets.project_original().copy_to(&arena) == dns)
            {
                assert!(branch.steps.iter().any(|step| {
                    step.alternative
                        .as_ref()
                        .is_some_and(|a| a.kind == AlternativeKind::Choice && a.count == 2)
                }));
                let src = branch.packets.single_address(AddrField::Src).unwrap();
                assert!(seen.insert(src));
                let port = if src == ip("198.51.100.1") { "a" } else { "b" };
                assert!(
                    branch
                        .steps
                        .iter()
                        .any(|step| step.function == r.id(&format!("out/{port}")))
                );
                let Some(ReplyResult::Ran(reply)) = answer.reply_for(&branch) else {
                    panic!("no reply via {port}");
                };
                assert_eq!(reply.verdict(), Some(&deliver("client")));
                let back = reply.branches().next().unwrap();
                assert!(
                    back.steps
                        .iter()
                        .any(|step| step.function == r.id(&format!("in/{port}")))
                );
                assert!(
                    back.steps
                        .iter()
                        .any(|step| step.reason.code == ReasonCode::SessionMatched)
                );
                let pair = back.packets.witness().unwrap();
                assert_eq!(pair.current.src_ip, FieldValue::Known(ip("203.0.113.1")));
                assert_eq!(pair.current.dst_ip, FieldValue::Known(ip("192.0.2.1")));
                assert_eq!(pair.current.src_port, FieldValue::Known(53));
                assert_eq!(pair.current.dst_port, FieldValue::Known(40000));
            }
            assert_eq!(
                seen,
                BTreeSet::from([ip("198.51.100.1"), ip("198.51.100.5")])
            );
        }
    }
}

fn pool_router(end: &str, both: bool, rewrite: bool, ecmp: bool) -> Twin {
    use rsim_core::ObjectId;
    use rsim_functions::{
        DestinationNat, DeviceDelivery, NatAction, PortTranslation, Rule, SourceNat,
    };

    let mut b = TwinBuilder::new();
    let r = Dev::new("r", generic_router());
    b.add(r.ingress("in", "vrf", 1));
    b.add(r.vrf(&[], "session-lookup", 2));
    b.add(r.session_lookup("dnat"));
    b.add(DestinationNat {
        meta: r.meta("dnat", 3, 3),
        table: ObjectId::new("public"),
        ingress: vec![None],
        rules: vec![
            Rule::new(
                "dns",
                RulePredicate::exact(m_src_dst(&[], &["203.0.113.1/32"])),
                NatAction::TranslatePool {
                    start: ip("198.51.100.10"),
                    end: ip(end),
                    port: PortTranslation::Preserve,
                },
            )
            .with_span(r.span(3, 3)),
        ],
        next: r.id("route"),
    });
    let target = if both {
        "198.51.100.10/31"
    } else {
        "198.51.100.10/32"
    };
    let mut hops = Vec::new();
    if rewrite {
        hops.push(("a", None, "snat"));
        if ecmp {
            hops.push(("b", None, "snat"));
        }
        b.add(SourceNat::new(
            r.meta("snat", 7, 7),
            ObjectId::new("clients"),
            vec![(
                None,
                Rule::new(
                    "port",
                    RulePredicate::exact(m_src_dst(&[], &["198.51.100.10/32"])),
                    NatAction::Translate {
                        addr: ip("192.0.2.1"),
                        port: PortTranslation::To(50000),
                    },
                ),
            )],
            r.id("session-commit"),
        ));
    }
    let kind = if rewrite {
        RouteKind::Static
    } else {
        RouteKind::Local
    };
    let mut route = r.routes(
        "default",
        &[
            (target, kind, &hops),
            ("192.0.2.1/32", RouteKind::Static, &[("in", None, "return")]),
        ],
        4,
    );
    if !rewrite {
        route.local = Some(r.id("session-commit"));
    }
    b.add(route);
    b.add(r.session_commit("deliver"));
    let mut lookup = r.session_lookup("deliver");
    lookup.meta = r.meta("return", 8, 8);
    b.add(lookup);
    b.add(DeviceDelivery {
        meta: r.meta("deliver", 9, 9),
    });
    b.build().unwrap()
}

#[test]
fn pool_allocations_keep_their_routes_and_replies() {
    use rsim_core::{AddrField, AlternativeKind};
    let packet = udp("192.0.2.1", 40000, "203.0.113.1", 53);
    let control = udp("192.0.2.1", 40000, "203.0.113.2", 53);
    for (single, both, rewrite, ecmp) in [
        (false, false, false, false),
        (true, false, false, false),
        (false, true, false, false),
        (false, false, true, false),
        (false, false, true, true),
        (false, true, true, false),
    ] {
        let t = pool_router(
            if single {
                "198.51.100.10"
            } else {
                "198.51.100.11"
            },
            both,
            rewrite,
            ecmp,
        );
        let arena = t.arena(None);
        let dns = PacketSet::single(&arena, &packet);
        let other = PacketSet::single(&arena, &control);
        let deliver = Verdict::Deliver(Destination::Device("r".into()));
        for check_contract in [true, false] {
            let exec = Executor::with_options(
                &t,
                ExecOptions {
                    check_contract,
                    ..ExecOptions::default()
                },
            );
            let set = exec
                .run(&Query::set(dns.union(&other)).with_ingress("r", "in"))
                .unwrap();
            assert_eq!(set.summary.len(), 2);
            for (header, expected) in [(&packet, &dns), (&control, &other)] {
                let exact = exec
                    .run(&Query::path(&t, header).with_ingress("r", "in"))
                    .unwrap();
                let part = set
                    .summary
                    .iter()
                    .find(|p| p.packets.copy_to(&arena) == *expected)
                    .unwrap();
                assert_eq!(Some(&part.summary), exact.single_summary());
                if header == &control {
                    assert!(
                        matches!(exact.verdict(), Some(Verdict::Drop(r)) if r.code == ReasonCode::NoRoute)
                    );
                    assert!(exact.replies.is_empty());
                    continue;
                }
                if single || both {
                    assert_eq!(exact.verdict(), Some(&deliver));
                } else {
                    assert!(
                        matches!(exact.verdict(), Some(Verdict::Unknown(r)) if r.code == ReasonCode::SelectionNotCollected)
                    );
                }
                for answer in [&set, &exact] {
                    let mut delivered = 0;
                    let mut dropped = 0;
                    let mut addresses = BTreeSet::new();
                    let mut owners = BTreeSet::new();
                    for branch in answer
                        .branches()
                        .filter(|b| b.packets.project_original().copy_to(&arena) == dns)
                    {
                        let current = branch.packets.witness().unwrap().current;
                        if !single && (!both || rewrite) {
                            assert!(branch.steps.iter().any(|s| {
                                s.alternative
                                    .as_ref()
                                    .is_some_and(|a| a.kind == AlternativeKind::Candidate)
                            }));
                        }
                        if branch.verdict == &deliver {
                            delivered += 1;
                            let first = branch
                                .packets
                                .intersects_prefix(AddrField::Dst, &pfx("198.51.100.10/32"));
                            let second = branch
                                .packets
                                .intersects_prefix(AddrField::Dst, &pfx("198.51.100.11/32"));
                            if both && rewrite {
                                assert_ne!(first, second);
                            } else {
                                assert!(first);
                                assert_eq!(second, both);
                            }
                            assert_eq!(
                                current.src_port,
                                FieldValue::Known(if first && rewrite { 50000 } else { 40000 })
                            );
                            let Some(ReplyResult::Ran(reply)) = answer.reply_for(&branch) else {
                                panic!("missing reply")
                            };
                            use super::benchmarks::sessions::assert_flows;
                            let owner = (branch.run, branch.end.unwrap());
                            owners.insert(owner);
                            assert_eq!(
                                answer
                                    .replies
                                    .iter()
                                    .filter(|r| (r.run, r.end) == owner)
                                    .count(),
                                1
                            );
                            let mut sent = Vec::new();
                            let mut returned = Vec::new();
                            for (address, present, port) in [
                                ("198.51.100.10", first, if rewrite { 50000 } else { 40000 }),
                                ("198.51.100.11", second, 40000),
                            ] {
                                if present {
                                    addresses.insert(address);
                                    sent.push(udp("192.0.2.1", port, address, 53));
                                    returned.push(udp(address, 53, "192.0.2.1", port));
                                }
                            }
                            let restored = udp("203.0.113.1", 53, "192.0.2.1", 40000);
                            assert_flows(branch.packets, &packet, &sent);
                            assert_flows(&reply.input, &restored, &returned);
                            assert_eq!(reply.branch_count(), 1);
                            let back = reply.branches().next().unwrap();
                            assert_eq!(back.verdict, &deliver);
                            assert_eq!(
                                reply.runs[back.run].return_target(back.end),
                                rsim_engine::ReturnTarget::Unverified
                            );
                            assert_flows(back.packets, &restored, std::slice::from_ref(&restored));
                            let matches: Vec<_> = back
                                .steps
                                .iter()
                                .filter(|s| s.reason.code == ReasonCode::SessionMatched)
                                .map(|s| (s.function.as_str(), s.reply_session))
                                .collect();
                            assert_eq!(matches, [("r/return", Some(0))]);
                            let pair = back.packets.witness().unwrap();
                            assert_eq!(pair.current.src_ip, FieldValue::Known(ip("203.0.113.1")));
                            assert_eq!(pair.current.dst_ip, FieldValue::Known(ip("192.0.2.1")));
                            assert_eq!(pair.current.src_port, FieldValue::Known(53));
                            assert_eq!(pair.current.dst_port, FieldValue::Known(40000));
                        } else {
                            dropped += 1;
                            assert_eq!(current.dst_ip, FieldValue::Known(ip("198.51.100.11")));
                            assert!(
                                matches!(branch.verdict, Verdict::Drop(r) if r.code == ReasonCode::NoRoute)
                            );
                            assert!(answer.reply_for(&branch).is_none());
                        }
                    }
                    assert_eq!(owners.len(), answer.replies.len());
                    let mut expected = BTreeSet::from(["198.51.100.10"]);
                    if both {
                        expected.insert("198.51.100.11");
                    }
                    assert_eq!(addresses, expected);
                    assert_eq!(delivered, if ecmp || both && rewrite { 2 } else { 1 });
                    assert_eq!(dropped, usize::from(!(single || both)));
                }
            }
        }
    }
}

#[test]
fn a_reply_through_a_source_nat_that_selects_a_port_matches_its_session() {
    let twin = mini_enterprise(MiniOpts {
        snat_selects_port: true,
        ..MiniOpts::default()
    })
    .build()
    .unwrap();
    let a = Executor::new(&twin)
        .run(&Query::path(
            &twin,
            &udp("172.31.10.20", 40000, "10.20.0.53", 53),
        ))
        .unwrap();
    // The inline IPS after the firewall reads the source port, which the
    // source NAT made unknown, so its result is not known.
    let Some(Verdict::Unknown(r)) = a.verdict() else {
        panic!("{:?}", a.summary)
    };
    assert!(r.detail.contains("source port unknown"), "{r:?}");
    let b = &a.branches().next().unwrap();
    let snat = b
        .steps
        .iter()
        .find(|s| s.function.as_str() == "fra01-fgt-01/snat")
        .unwrap();
    assert_eq!(
        snat.output.witness().unwrap().current.src_port,
        FieldValue::Unknown
    );
    // The reply of the translated packets at the session lookup of the
    // firewall, with the flow state of the branch, matches the session.
    let reply = b.packets.reply();
    let lookup = twin.function(&fid("fra01-fgt-01/session-lookup")).unwrap();
    let ctx = Context {
        device: rsim_core::Attr::Known("fra01-fgt-01".into()),
        vrf: rsim_core::Attr::Known(VrfId::new("root")),
        ..Context::default()
    };
    let out = lookup.apply(&reply, &ctx, b.state);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0].reason.code, ReasonCode::SessionMatched);
    assert_eq!(r.code, ReasonCode::MatchUnknown);
    assert!(a.replies.is_empty());
    assert_eq!(
        b.steps.last().unwrap().function.as_str(),
        "fra01-ips-01/filter-1b-1a"
    );
    check_udp_tuple(
        &out[0].packets,
        &[("10.20.0.53", 53, "172.31.10.20", 40000)],
    );
    let ips = twin.function(&fid("fra01-ips-01/filter-1b-1a")).unwrap();
    for p in [0, 1023, 1024, 65535] {
        let selected = b.packets.rewrite(&rsim_core::Rewrite {
            src_port: Some(FieldValue::Known(p)),
            ..Default::default()
        });
        let result = ips.apply(&selected, &Context::default(), b.state);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].packets, selected);
        if p < 1024 {
            assert_eq!(result[0].outcome, Outcome::Drop);
        } else {
            assert_eq!(
                result[0].outcome,
                Outcome::Forward(fid("fra01-ips-01/out/1a"))
            );
        }
    }
    let back = out[0].packets.witness().unwrap().current;
    assert_eq!(back.dst_port, FieldValue::Known(40000));
    assert_eq!(back.dst_ip, FieldValue::Known(ip("172.31.10.20")));
}

#[test]
fn a_set_query_with_many_sources_through_snat_delivers_replies() {
    let twin = mini_enterprise(MiniOpts::default()).build().unwrap();
    let arena = twin.arena(None);
    let spec = rsim_core::SetSpec {
        src_ip: Some(vec!["172.31.10.0/24".parse().unwrap()]),
        dst_ip: Some(vec!["10.20.0.53/32".parse().unwrap()]),
        protocol: Some(vec![(PROTO_UDP, PROTO_UDP)]),
        src_port: Some(vec![(40000, 40001)]),
        dst_port: Some(vec![(53, 53)]),
        ..rsim_core::SetSpec::default()
    };
    let a = Executor::new(&twin)
        .run(&Query::set(PacketSet::from_spec(&arena, &spec)))
        .unwrap();
    assert!(!a.replies.is_empty());
    use rsim_core::AddrField;
    let fields = [
        HeaderField::SrcIp,
        HeaderField::DstIp,
        HeaderField::Protocol,
        HeaderField::SrcPort,
        HeaderField::DstPort,
    ];
    let guest =
        PacketSet::from_spec(&arena, &spec).in_prefix(AddrField::Src, &pfx("172.31.10.20/32"));
    let entire = PacketSet::from_spec(&arena, &spec);
    let mut requests = entire.empty();
    let mut delivered_guest = false;
    let mut non_guest = entire.empty();
    for branch in a.branches() {
        let original = branch.packets.copy_to(&arena).project_original();
        assert!(requests.intersect(&original).is_empty());
        requests = requests.union(&original);
        assert_eq!(branch.verdict, &deliver("fra01-dns"));
        let Some(ReplyResult::Ran(ans)) = a.reply_for(&branch) else {
            panic!("missing reply for {:?}", branch.end);
        };
        let translated = original.rewrite(&rsim_core::Rewrite {
            src_ip: Some(FieldValue::Known(ip("10.20.0.254"))),
            ..Default::default()
        });
        assert_eq!(
            branch
                .packets
                .copy_to(&arena)
                .project_with_original(&fields),
            translated.project_with_original(&fields)
        );
        let input = ans.input.copy_to(&arena);
        let reverse = |port| PacketSet::single(&arena, &udp("10.20.0.53", 53, "10.20.0.254", port));
        assert_eq!(
            input.project(&fields),
            reverse(40000).union(&reverse(40001)).project(&fields)
        );
        let mut replied = input.empty();
        for path in ans.branches() {
            let packets = path.packets.copy_to(&arena);
            let key = packets.project_original();
            assert!(replied.intersect(&key).is_empty());
            replied = replied.union(&key);
            assert_eq!(
                packets.project_with_original(&fields),
                key.project_with_original(&fields)
            );
            let targets = packets.project(&[HeaderField::DstIp]);
            let expected = original.project(&[HeaderField::SrcIp]);
            if path.verdict == &deliver("guest-client") {
                assert_eq!(original, guest);
                for port in [40000, 40001] {
                    let expected =
                        PacketSet::single(&arena, &udp("10.20.0.53", 53, "172.31.10.20", port));
                    assert!(
                        expected
                            .project(&fields)
                            .is_subset(&packets.project(&fields))
                    );
                }
                assert_eq!(
                    ans.runs[path.run].return_target(path.end),
                    rsim_engine::ReturnTarget::Sender
                );
                delivered_guest = true;
            } else {
                assert!(original.intersect(&guest).is_empty());
                non_guest = non_guest.union(&original);
                match path.verdict {
                    Verdict::Drop(reason) => assert_eq!(reason.code, ReasonCode::NoNeighbour),
                    Verdict::Deliver(Destination::Device(id)) => {
                        assert_eq!(id.as_str(), "fra01-fgt-01");
                        assert_eq!(
                            targets,
                            PacketSet::single(&arena, &udp("10.20.0.53", 53, "172.31.10.1", 40000))
                                .project(&[HeaderField::DstIp])
                        );
                    }
                    unexpected => panic!("unexpected response {unexpected:?} for {expected:?}"),
                }
            }
        }
        assert_eq!(replied, input.project_original());
        for p in &ans.summary {
            assert_ne!(p.summary.kind(), Some(rsim_core::VerdictKind::Unknown));
        }
    }
    assert_eq!(requests, entire);
    assert_eq!(non_guest, entire.difference(&guest));
    assert!(arena.fault().is_none());
    assert!(
        delivered_guest,
        "172.31.10.20 did not deliver reply to guest-client"
    );
}

/// The summary parts with a witness of each part.
fn view(a: &Answer) -> Vec<String> {
    let mut v: Vec<String> = a
        .summary
        .iter()
        .map(|p| {
            format!(
                "{:?} {:?}",
                p.summary,
                p.packets.witness().map(|w| w.original)
            )
        })
        .collect();
    v.sort();
    v
}

#[test]
fn a_run_over_the_node_budget_splits_its_input() {
    let twin = ecmp().build().unwrap();
    let untagged = |mut h: Header| {
        h = h.untagged();
        h
    };
    let run_with = |budget, hs: &[Header], sweep| {
        let arena = twin.arena(None);
        let mut s = PacketSet::single(&arena, &hs[0]);
        for h in &hs[1..] {
            s = s.union(&PacketSet::single(&arena, h));
        }
        let opts = ExecOptions {
            node_budget: budget,
            max_runs: 8,
            sweep,
            ..ExecOptions::default()
        };
        Executor::with_options(&twin, opts)
            .run(&Query::set(s).without_reply())
            .unwrap()
    };
    let run = |budget, hs: &[Header]| run_with(budget, hs, Sweep::default());
    let one = [untagged(tcp("10.1.0.10", 40000, "10.4.0.10", 80))];
    let two = [
        untagged(tcp("10.1.0.10", 40000, "10.4.0.10", 80)),
        untagged(tcp("10.1.0.10", 40001, "10.4.0.10", 22)),
    ];
    // A budget that the input arena does not have gives each run its own
    // arena, so the node counts are those of the runs. With no sweep, no
    // node is made twice.
    let n1 = run_with(Some(usize::MAX), &one, Sweep::Off).runs[0]
        .input
        .arena()
        .local_nodes();
    let full = run_with(Some(usize::MAX), &two, Sweep::Off);
    let n2 = full.runs[0].input.arena().local_nodes();
    assert!(n1 < n2, "{n1} {n2}");
    // A budget below the need of the 2 packets and above the need of one.
    let split = run(Some(n2 - 1), &two);
    assert!(split.runs.len() >= 2, "{}", split.runs.len());
    assert_eq!(view(&split), view(&full));
    assert_eq!(split.summary.len(), full.summary.len());
    for a in [
        &full,
        &split,
        &run(Some(n2), &two),
        &run(Some(n2 + 1), &two),
    ] {
        check_regions(a, false);
        let mut seen = a.input.empty();
        for r in &a.runs {
            let input = r.input.copy_to(a.input.arena());
            assert!(seen.intersect(&input).is_empty());
            seen = seen.union(&input);
        }
        assert_eq!(seen, a.input);
        assert_eq!(a.summary.len(), 2);
        for (i, h) in two.iter().enumerate() {
            let input = PacketSet::single(a.input.arena(), h);
            let p = a.summary.iter().find(|p| p.packets == input).unwrap();
            assert_eq!(
                p.summary,
                if i == 0 {
                    Summary::Same(deliver("server"))
                } else {
                    Summary::DependsOnPath(
                        [
                            rsim_core::VerdictKind::Drop,
                            rsim_core::VerdictKind::Deliver,
                        ]
                        .into(),
                    )
                }
            );
        }
    }
    // A part over the budget at the run limit does not split again. The
    // request has unstated fields, so it has many original requests.
    let tiny = run(Some(50), &one);
    assert!(tiny.runs.len() <= 8);
    check_regions(&tiny, false);
    for p in &tiny.summary {
        let Summary::Same(Verdict::Unknown(r)) = &p.summary else {
            panic!("{:?}", p.summary)
        };
        assert_eq!(r.code, ReasonCode::SetBudget);
    }
    // One original request that is over the budget cannot split.
    let mut h = one[0].clone();
    h.src_mac = FieldValue::Known(rsim_core::Mac([0; 6]));
    h.dst_mac = FieldValue::Known(rsim_core::Mac([0; 6]));
    h = h.with_dscp(0).with_ecn(0).with_tcp_flags(0x02);
    let single = run(Some(50), &[h]);
    assert_eq!(single.runs.len(), 1);
    check_regions(&single, false);
    let Some(Verdict::Unknown(r)) = single.verdict() else {
        panic!("{:?}", single.summary)
    };
    assert_eq!(r.code, ReasonCode::SetBudget);
    assert!(r.detail.contains("one original request"), "{r:?}");
}

/// A flood to 2 ports. Copy 0 delivers the DNS packets and drops the
/// others. Copy 1 drops all packets.
#[derive(Debug, PartialEq)]
struct TestFlood {
    meta: Meta,
}

impl NetFunction for TestFlood {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        &self.meta.id
    }
    fn kind(&self) -> FunctionKind {
        FunctionKind::Flood
    }
    fn device(&self) -> Option<&rsim_core::DeviceId> {
        Some(&self.meta.device)
    }
    fn requires(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn reads(&self) -> Vec<Dependency> {
        Vec::new()
    }
    fn qos_reads(&self) -> Vec<HeaderField> {
        Vec::new()
    }
    fn qos_writes(&self) -> Vec<HeaderField> {
        Vec::new()
    }
    fn provenance(&self) -> &[SourceSpan] {
        &self.meta.provenance
    }
    fn successors(&self) -> Vec<FunctionId> {
        Vec::new()
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let dns = RulePredicate::exact(MatchFields {
            dst_port: PortCond::one(53),
            ..MatchFields::any()
        });
        let split = input.split(&dns);
        let copy = |index: u32| FloodCopy {
            flood: self.meta.id.clone(),
            key: "".into(),
            port: PortId::new(format!("p{index}")),
            index,
            count: 2,
        };
        let mut out = Vec::new();
        let mut push = |set: PacketSet, outcome: Outcome, index: u32| {
            if set.is_empty() {
                return;
            }
            let mut b = self.meta.branch(
                set,
                outcome,
                Reason::new(ReasonCode::Passed, "flood copy"),
                ctx.clone(),
                state,
            );
            b.flood_copy = Some(copy(index));
            out.push(b);
        };
        let other = split.unmatched.union(&split.uncertain);
        push(
            split.matched.clone(),
            Outcome::Deliver(Destination::Endpoint(EndpointId::new("server"))),
            0,
        );
        push(other, Outcome::Drop, 0);
        push(input.clone(), Outcome::Drop, 1);
        out
    }
}

fn flood_twin() -> Twin {
    let p = nxos();
    let mut b = TwinBuilder::new();
    b.add(Ingress {
        meta: Meta::new("sw/in/p9", "sw", &p),
        interface: "p9".into(),
        next: fid("sw/flood"),
    });
    b.add(TestFlood {
        meta: Meta::new("sw/flood", "sw", &p),
    });
    b.build().unwrap()
}

#[test]
fn a_flood_keeps_the_partition_in_each_copy_and_delivers_if_a_copy_delivers() {
    let twin = flood_twin();
    let arena = twin.arena(None);
    let dns = udp("10.0.0.1", 40000, "10.0.0.2", 53);
    let web = udp("10.0.0.1", 40000, "10.0.0.2", 80);
    let s = PacketSet::single(&arena, &dns).union(&PacketSet::single(&arena, &web));
    // The executor checks the partition rule in each copy.
    let a = Executor::new(&twin)
        .run(&Query::set(s).with_ingress("sw", "p9").without_reply())
        .unwrap();
    assert_eq!(a.summary.len(), 2, "{:?}", a.summary);
    for p in &a.summary {
        let dns = PacketSet::single(&arena, &dns);
        let web = PacketSet::single(&arena, &web);
        let set = p.packets.copy_to(&arena);
        if set == dns {
            assert_eq!(p.summary, Summary::Same(deliver("server")));
        } else {
            assert_eq!(set, web);
            assert_eq!(
                p.summary,
                Summary::Same(Verdict::Drop(Reason::new(ReasonCode::Passed, "flood copy")))
            );
        }
    }
    check_regions(&a, false);
    let mut seen = [a.input.empty(), a.input.empty()];
    for b in a.branches() {
        let c = b.steps.iter().find_map(|s| s.flood_copy.as_ref()).unwrap();
        let i = c.index as usize;
        assert_eq!(c.port.as_str(), ["p0", "p1"][i]);
        assert_eq!(c.count, 2);
        let cell = b.packets.copy_to(a.input.arena());
        assert!(seen[i].intersect(&cell).is_empty());
        seen[i] = seen[i].union(&cell);
        if i == 0 && cell == PacketSet::single(a.input.arena(), &dns) {
            assert_eq!(b.verdict, &deliver("server"));
        } else {
            assert!(matches!(b.verdict,Verdict::Drop(r) if r.code==ReasonCode::Passed));
        }
    }
    assert_eq!(seen, [a.input.clone(), a.input.clone()]);
}

/// A switch with 2 multicast routes from `e4`: one to `e1` and `e2`, and
/// one to `e1`, `e2` and `e3`.
fn mcast_twin() -> Twin {
    let dev = Dev::new("sw", nxos());
    let mut b = TwinBuilder::new();
    b.add(dev.ingress("e4", "vrf", 1));
    b.add(dev.vrf(&[("e4", "default")], "mroute", 2));
    let oif = |i: &str| (InterfaceId::new(i), fid(&format!("sw/out/{i}")));
    let route = |group: &str, oifs: &[&str]| McastRoute {
        source: None,
        group: Prefix::host(ip(group)),
        iif: Some(InterfaceId::new("e4")),
        oifs: oifs.iter().map(|i| Some(oif(i))).collect(),
        spans: Vec::new(),
    };
    b.add(MulticastLookup {
        compiled: Default::default(),
        meta: Meta::new("sw/mroute", "sw", &nxos()),
        routes: [(
            VrfId::new("default"),
            vec![
                route("233.252.0.1", &["e1", "e2"]),
                route("233.252.0.2", &["e1", "e2", "e3"]),
            ],
        )]
        .into(),
        unicast: None,
        rpf_interface: None,
        unknown: None,
    });
    for i in ["e1", "e2", "e3"] {
        b.add(dev.egress(i, EgressMode::Transparent, None, 3));
    }
    b.build().unwrap()
}

#[test]
fn the_copies_of_2_multicast_routes_keep_the_partition_of_each_route() {
    let twin = mcast_twin();
    let arena = twin.arena(None);
    let one = udp("192.0.2.1", 40000, "233.252.0.1", 5000);
    let two = udp("192.0.2.1", 40000, "233.252.0.2", 5000);
    let s = PacketSet::single(&arena, &one).union(&PacketSet::single(&arena, &two));
    let a = Executor::new(&twin)
        .run(
            &Query::set(s.clone())
                .with_ingress("sw", "e4")
                .without_reply(),
        )
        .unwrap();
    let mut covered = s.empty();
    for p in &a.summary {
        covered = covered.union(&p.packets);
    }
    assert_eq!(covered.project_original(), s.project_original());
    check_regions(&a, false);
    let check = |answer: &Answer, groups: &[(&Header, usize)]| {
        let mut seen = BTreeSet::new();
        for b in answer.branches() {
            let c = b.steps.iter().find_map(|s| s.flood_copy.as_ref()).unwrap();
            let cell = b.packets.copy_to(&arena).project_original();
            let (j, (_, n)) = groups
                .iter()
                .enumerate()
                .find(|(_, (h, _))| cell == PacketSet::single(&arena, h))
                .unwrap();
            assert_eq!(c.count, *n as u32);
            assert!(c.index < c.count);
            assert_eq!(c.port.as_str(), format!("e{}", c.index + 1));
            assert_eq!(
                b.steps.last().unwrap().function.as_str(),
                format!("sw/out/{}", c.port)
            );
            assert!(matches!(b.verdict,Verdict::Unknown(r) if r.code==ReasonCode::NoLink));
            assert!(seen.insert((j, c.index)));
        }
        assert_eq!(seen.len(), groups.iter().map(|(_, n)| n).sum::<usize>());
    };
    check(&a, &[(&one, 2), (&two, 3)]);
    let copies = |h: &Header| {
        let a = Executor::new(&twin)
            .run(
                &Query::path(&twin, h)
                    .with_ingress("sw", "e4")
                    .without_reply(),
            )
            .unwrap();
        check(&a, &[(h, if h == &one { 2 } else { 3 })]);
        a.branches().count()
    };
    assert_eq!(copies(&one), 2);
    assert_eq!(copies(&two), 3);
}

// ------------------------------------------------------------ the 2 rules

const ADDRS: [&str; 6] = [
    "172.31.10.20",
    "10.20.0.53",
    "198.51.100.7",
    "203.0.113.10",
    "10.1.0.10",
    "10.4.0.10",
];

prop_compose! {
    fn header()(
        src in 0..ADDRS.len(),
        dst in 0..ADDRS.len(),
        proto in prop_oneof![Just(PROTO_TCP), Just(PROTO_UDP)],
        sport in prop::option::of(prop_oneof![Just(53u16), Just(123), Just(40000)]),
        dport in prop::option::of(prop_oneof![Just(22u16), Just(53), Just(80), Just(443)]),
        dscp in prop::option::of(prop_oneof![Just(0u8), Just(46)]),
    ) -> Header {
        let mut h = Header::request(ip(ADDRS[src]), ip(ADDRS[dst]), proto);
        if let Some(p) = sport {
            h = h.with_src_port(p);
        }
        if let Some(p) = dport {
            h = h.with_dst_port(p);
        }
        if let Some(d) = dscp {
            h = h.with_dscp(d);
        }
        h
    }
}

fn twins() -> Vec<Twin> {
    vec![
        mini_enterprise(MiniOpts::default()).build().unwrap(),
        edge_dnat(EdgeOpts::default()).build().unwrap(),
        ecmp().build().unwrap(),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Rule 1: for a packet with all fields stated, the path query and the
    /// set query give the same result. Rule 2: a path query with unstated
    /// fields that gives `Deliver`, `Exit` or `Drop` gives it for each member.
    #[test]
    fn concrete_mode_and_set_mode_agree(t in 0..3usize, h in header()) {
        let twins = twins();
        let twin = &twins[t];
        let ex = Executor::new(twin);
        let path = ex.run(&Query::path(twin, &h).without_reply()).unwrap();
        let set = ex.run(&Query::set(Query::path(twin, &h).packets).without_reply()).unwrap();
        prop_assert!(path.replies.is_empty() && set.replies.is_empty());
        prop_assert!(!set.summary.is_empty());
        let scratch = set.input.arena().scratch(None);
        let mut covered = set.input.copy_to(&scratch).empty();
        for part in &set.summary {
            let packets = part.packets.copy_to(&scratch);
            prop_assert!(!packets.is_empty());
            prop_assert!(packets.intersect(&covered).is_empty());
            covered = covered.union(&packets);
        }
        prop_assert_eq!(covered, set.input.copy_to(&scratch).project_original());
        prop_assert!(scratch.fault().is_none());
        let path_summary = path.single_summary().unwrap().clone();
        if let Summary::Same(v @ (Verdict::Deliver(_) | Verdict::Exit(_) | Verdict::Drop(_))) =
            &path_summary
        {
            for p in &set.summary {
                prop_assert_eq!(&p.summary, &Summary::Same(v.clone()));
            }
        }
        for p in &set.summary {
            let w = p.packets.witness().unwrap();
            let one = ex.run(&Query::path(twin, &w.original).without_reply()).unwrap();
            prop_assert_eq!(one.single_summary(), Some(&p.summary), "{:?}", w.original);
        }
    }
}

/// Validate the full relations before rendering or projecting individual
/// members. Shared terminal edges have one reply even on multiple walks.
fn check_regions(a: &Answer, replies: bool) {
    let arena = SetArena::standalone();
    let input = a.input.copy_to(&arena).project_original();
    assert!(!input.is_empty());
    let mut parts = input.empty();
    for p in &a.summary {
        let set = p.packets.copy_to(&arena);
        assert!(!set.is_empty());
        assert!(parts.intersect(&set).is_empty());
        parts = parts.union(&set);
    }
    assert_eq!(parts, input);
    let mut owners = BTreeSet::new();
    let mut covered = input.empty();
    for b in a.branches() {
        let packets = b.packets.copy_to(&arena);
        assert!(!packets.is_empty());
        covered = covered.union(&packets.project_original());
        let state = b.state.copy_to(&arena);
        assert_eq!(
            state,
            state.for_branch(&packets),
            "out-of-scope session at {:?}",
            b.end
        );
        if replies && matches!(b.verdict, Verdict::Deliver(_)) {
            owners.insert((b.run, b.end.unwrap()));
            assert!(a.reply_for(&b).is_some());
        } else {
            assert!(a.reply_for(&b).is_none());
        }
    }
    assert_eq!(covered, input);
    assert_eq!(owners.len(), a.replies.len());
    for r in &a.replies {
        assert!(owners.remove(&(r.run, r.end)));
        match &r.result {
            ReplyResult::Ran(x) => check_regions(x, false),
            ReplyResult::NotRun(why) => assert!(!why.is_empty()),
        }
    }
    assert_eq!(arena.fault(), None);
}

fn same_sweep(a: &Answer, b: &Answer, replies: bool) {
    use super::determinism::normalized;
    check_regions(a, replies);
    check_regions(b, replies);
    let arena = SetArena::standalone();
    assert_eq!(normalized(a, &arena), normalized(b, &arena));
}

/// The verdicts, the steps and the members of each set of an answer and of
/// its replies. Each reply is rendered once, and each delivered branch
/// holds the index of its reply. The text of a step and of the packets of a
/// branch is made once for each address in the answer.
fn render(a: &Answer) -> String {
    let mut out = String::new();
    for p in &a.summary {
        out += &format!("part {:?} {:?}\n", p.summary, p.packets.describe());
    }
    let mut steps: HashMap<usize, String> = HashMap::new();
    let mut packets: HashMap<usize, String> = HashMap::new();
    for b in a.branches() {
        let set = packets
            .entry(std::ptr::from_ref(b.packets) as usize)
            .or_insert_with(|| format!("{:?}", b.packets.describe()));
        out += &format!("branch {} {:?} {set}\n", b.index, b.verdict);
        for s in &b.steps {
            out += steps
                .entry(std::ptr::from_ref(*s) as usize)
                .or_insert_with(|| {
                    format!(
                        "  {} {:?} {:?} {:?} {:?}\n",
                        s.function,
                        s.outcome,
                        s.reason,
                        s.input.describe(),
                        s.output.describe()
                    )
                });
        }
    }
    for b in a.branches() {
        let end = b.end;
        if let Some(i) = a
            .replies
            .iter()
            .position(|r| r.run == b.run && Some(r.end) == end)
        {
            out += &format!("branch {} reply {i}\n", b.index);
        }
    }
    for (i, r) in a.replies.iter().enumerate() {
        match &r.result {
            ReplyResult::Ran(x) => {
                out += &format!("reply {i} {} {:?}\n{}", r.run, r.end, render(x));
            }
            ReplyResult::NotRun(d) => {
                out += &format!("reply {i} {} {:?} not run {d}\n", r.run, r.end);
            }
        }
    }
    out
}

fn mini_twin() -> &'static Twin {
    static TWIN: OnceLock<Twin> = OnceLock::new();
    TWIN.get_or_init(|| mini_enterprise(MiniOpts::default()).build().unwrap())
}

fn ecmp_twin() -> &'static Twin {
    static TWIN: OnceLock<Twin> = OnceLock::new();
    TWIN.get_or_init(|| ecmp().build().unwrap())
}

/// Runs the union of `hs` as a set query with its replies.
fn run_set(twin: &Twin, hs: &[Header], opts: ExecOptions) -> Answer {
    let arena = twin.arena(None);
    let mut s = PacketSet::single(&arena, &hs[0]);
    for h in &hs[1..] {
        s = s.union(&PacketSet::single(&arena, h));
    }
    Executor::with_options(twin, opts)
        .run(&Query::set(s))
        .unwrap()
}

const SWEEPS: [Sweep; 3] = [
    Sweep::EachStep { reuse: false },
    Sweep::EachStep { reuse: true },
    Sweep::Grown(1),
];

#[test]
fn a_sweep_of_the_arena_of_a_walk_changes_no_answer() {
    let queries: Vec<(&Twin, Vec<Header>)> = vec![
        (
            mini_twin(),
            vec![udp("172.31.10.20", 40000, "10.20.0.53", 53)],
        ),
        (
            mini_twin(),
            vec![
                tcp("172.31.10.20", 40000, "10.20.0.53", 53),
                udp("172.31.10.21", 40001, "10.20.0.53", 53),
                tcp("172.31.10.22", 40002, "10.20.0.80", 80),
            ],
        ),
        (
            ecmp_twin(),
            vec![
                tcp("10.1.0.10", 40000, "10.4.0.10", 80).untagged(),
                tcp("10.1.0.10", 40001, "10.4.0.10", 22).untagged(),
            ],
        ),
    ];
    for (twin, hs) in queries {
        let opts = |sweep| ExecOptions {
            sweep,
            ..ExecOptions::default()
        };
        let reference = run_set(twin, &hs, opts(Sweep::Off));
        let want = render(&reference);
        for sweep in SWEEPS {
            let a = run_set(twin, &hs, opts(sweep));
            same_sweep(&a, &reference, true);
            assert_eq!(render(&a), want, "{sweep:?}");
            let freed = a.runs.iter().any(|r| r.input.arena().freed_nodes() > 0);
            assert!(freed, "{sweep:?}");
        }
    }
}

#[test]
fn a_query_near_the_node_budget_gives_the_same_answer_with_each_sweep() {
    let twin = ecmp_twin();
    let hs = [
        tcp("10.1.0.10", 40000, "10.4.0.10", 80).untagged(),
        tcp("10.1.0.10", 40001, "10.4.0.10", 22).untagged(),
    ];
    let opts = |node_budget, sweep| ExecOptions {
        node_budget,
        max_runs: 8,
        sweep,
        ..ExecOptions::default()
    };
    let full = run_set(twin, &hs, opts(Some(usize::MAX), Sweep::Off));
    let n = full.runs[0].input.arena().local_nodes();
    let mut budgets: Vec<usize> = (1..=24).map(|i| n * i / 20).collect();
    budgets.extend([50, n - 1, n, n + 1]);
    let mut split = false;
    for budget in budgets {
        let want = run_set(twin, &hs, opts(Some(budget), Sweep::Off));
        split |= want.runs.len() > full.runs.len();
        for sweep in SWEEPS.into_iter().chain([Sweep::default()]) {
            let a = run_set(twin, &hs, opts(Some(budget), sweep));
            assert_eq!(a.runs.len(), want.runs.len(), "{budget} {sweep:?}");
            same_sweep(&a, &want, true);
            assert_eq!(render(&a), render(&want), "{budget} {sweep:?}");
        }
    }
    assert!(split);
}

#[test]
fn the_run_arena_of_a_path_query_through_3_devices_holds_its_nodes_from_the_start() {
    let twin = mini_twin();
    let q = Query::path(twin, &udp("172.31.10.20", 40000, "10.20.0.53", 53));
    let opts = ExecOptions {
        sweep: Sweep::Off,
        ..ExecOptions::default()
    };
    let a = Executor::with_options(twin, opts).run(&q).unwrap();
    let start = twin.run_arena(None, Mode::Path).node_capacity();
    let [r] = a.runs.as_slice() else {
        panic!("{} runs", a.runs.len())
    };
    assert!(r.input.arena().local_nodes() > 4096);
    assert_eq!(r.input.arena().node_capacity(), start);
}

#[test]
fn a_large_query_does_not_change_the_start_capacity_of_a_later_arena() {
    let twin = mini_enterprise(MiniOpts::default()).build().unwrap();
    let small = Query::path(&twin, &udp("172.31.10.20", 40000, "10.20.0.53", 53));
    Executor::new(&twin).run(&small).unwrap();
    let capacity = || [Mode::Path, Mode::Set].map(|m| twin.run_arena(None, m).node_capacity());
    let before = capacity();
    assert!(before[0] >= PATH_RUN_ROOM && before[0] < 2 * PATH_RUN_ROOM);
    assert!(before[1] >= SET_RUN_ROOM && before[1] < 2 * SET_RUN_ROOM);
    let spec = rsim_core::SetSpec {
        src_ip: Some(vec!["172.31.10.0/24".parse().unwrap()]),
        dst_ip: Some(vec!["10.0.0.0/8".parse().unwrap()]),
        protocol: Some(vec![(PROTO_TCP, PROTO_TCP), (PROTO_UDP, PROTO_UDP)]),
        ..rsim_core::SetSpec::default()
    };
    let large = Query::set(PacketSet::from_spec(&twin.arena(None), &spec));
    let a = Executor::new(&twin).run(&large).unwrap();
    let most = a.runs.iter().map(|r| r.input.arena().local_nodes()).max();
    assert!(most > Some(4096), "{most:?}");
    assert_eq!(capacity(), before);
}

#[test]
fn a_run_past_the_sweep_threshold_frees_nodes_and_gives_the_answer_with_no_sweep() {
    let twin = wide_flood(16).build().unwrap();
    let spec = rsim_core::SetSpec {
        src_ip: Some(vec!["192.0.2.1/32".parse().unwrap()]),
        dst_ip: Some(vec!["192.0.2.0/27".parse().unwrap()]),
        protocol: Some(vec![(PROTO_TCP, PROTO_TCP)]),
        ..rsim_core::SetSpec::default()
    };
    let run = |opts: ExecOptions| {
        let q = Query::set(PacketSet::from_spec(&twin.arena(None), &spec)).without_reply();
        Executor::with_options(&twin, opts).run(&q).unwrap()
    };
    // The features `sweep-check` and `sweep-each-step` set another default.
    let sweep = if cfg!(any(feature = "sweep-check", feature = "sweep-each-step")) {
        Sweep::Grown(Sweep::THRESHOLD)
    } else {
        ExecOptions::default().sweep
    };
    // The 2 runs and their texts are made in 2 threads.
    let ((swept, swept_text), (off, off_text)) = std::thread::scope(|s| {
        let both = |sweep: Sweep| {
            s.spawn(move || {
                let a = run(ExecOptions {
                    sweep,
                    ..ExecOptions::default()
                });
                let text = render(&a);
                (a, text)
            })
        };
        let (swept, off) = (both(sweep), both(Sweep::Off));
        (swept.join().unwrap(), off.join().unwrap())
    });
    let [r] = swept.runs.as_slice() else {
        panic!("{} runs", swept.runs.len())
    };
    let arena = r.input.arena();
    assert!(
        arena.local_nodes() > Sweep::THRESHOLD,
        "{}",
        arena.local_nodes()
    );
    assert!(arena.freed_nodes() > 0);
    assert_eq!(off.runs[0].input.arena().freed_nodes(), 0);
    same_sweep(&swept, &off, false);
    assert_eq!(swept_text, off_text);
}

// ------------------------------------------------------- the walks of each kind

fn fan_twin() -> &'static Twin {
    static TWIN: OnceLock<Twin> = OnceLock::new();
    TWIN.get_or_init(|| fan_stages(3, 3).build().unwrap())
}

fn small_fan_twin() -> &'static Twin {
    static TWIN: OnceLock<Twin> = OnceLock::new();
    TWIN.get_or_init(|| fan_stages(2, 2).build().unwrap())
}

/// Adds the route 2001:db8:1::/48 on eth1 through the IPv6 address of the
/// peer to the route lookup of r1 and r2. The next-hop resolution of each
/// router gets the neighbour of that address with the entry of the IPv4
/// address of the peer in `peers`. The IPv6 address of r1 is
/// 2001:db8:12::1, and the IPv6 address of r2 is 2001:db8:12::2.
fn with_ipv6_route(mut b: TwinBuilder, peers: [&str; 2]) -> TwinBuilder {
    b.replace(|f| {
        let any: &dyn std::any::Any = f;
        let device = f.device()?.as_str();
        let i = ["r1", "r2"].iter().position(|d| *d == device)?;
        let gw4 = ip(peers[i]);
        let gw6 = ip(["2001:db8:12::2", "2001:db8:12::1"][i]);
        if let Some(r) = any.downcast_ref::<RouteLookup>() {
            let mut r = r.clone();
            let hop = RouteNextHop {
                interface: InterfaceId::new("eth1"),
                gateway: Some(gw6),
                next: fid(&format!("{device}/nexthop")),
            };
            let span = SourceSpan::line(format!("{device}.routes6"), 1);
            for t in r.tables.values_mut() {
                t.insert(
                    pfx("2001:db8:1::/48"),
                    Route::new(RouteKind::Static, vec![hop.clone()], vec![span.clone()]),
                );
            }
            return Some(Arc::new(r) as Arc<dyn NetFunction>);
        }
        let mut nh = any.downcast_ref::<NextHopResolution>()?.clone();
        let n = nh.neighbours.get(gw4).next()?.clone();
        nh.neighbours.push(gw6, n);
        Some(Arc::new(nh) as Arc<dyn NetFunction>)
    });
    b
}

fn loop_twin() -> &'static Twin {
    static TWIN: OnceLock<Twin> = OnceLock::new();
    TWIN.get_or_init(|| {
        with_ipv6_route(routing_loop(), ["10.0.12.2", "10.0.12.1"])
            .build()
            .unwrap()
    })
}

fn mac_loop_twin() -> &'static Twin {
    static TWIN: OnceLock<Twin> = OnceLock::new();
    TWIN.get_or_init(|| {
        with_ipv6_route(
            crate::contract::mac_loop(),
            ["198.51.100.2", "198.51.100.1"],
        )
        .build()
        .unwrap()
    })
}

fn session_loop_twin() -> &'static Twin {
    static TWIN: OnceLock<Twin> = OnceLock::new();
    TWIN.get_or_init(crate::contract::session_snat_loop)
}

fn equinix_twin() -> &'static Twin {
    static TWIN: OnceLock<Twin> = OnceLock::new();
    TWIN.get_or_init(|| equinix_fabric().build().unwrap())
}

fn layer2_twin() -> &'static Twin {
    static TWIN: OnceLock<Twin> = OnceLock::new();
    TWIN.get_or_init(|| layer2_site().build().unwrap())
}

fn snat_port_twin() -> &'static Twin {
    static TWIN: OnceLock<Twin> = OnceLock::new();
    TWIN.get_or_init(|| {
        mini_enterprise(MiniOpts {
            snat_selects_port: true,
            ..MiniOpts::default()
        })
        .build()
        .unwrap()
    })
}

/// A set query of the sweep test: the twin, the ingress, the requests and a
/// check of the answer.
struct WalkCase {
    name: &'static str,
    twin: &'static Twin,
    ingress: Option<(&'static str, &'static str)>,
    headers: Vec<Header>,
    check: fn(&Answer) -> bool,
}

fn run_case(c: &WalkCase, sweep: Sweep) -> Answer {
    let arena = c.twin.arena(None);
    let s = c
        .headers
        .iter()
        .map(|h| PacketSet::single(&arena, h))
        .reduce(|a, b| a.union(&b))
        .unwrap();
    let mut q = Query::set(s);
    if let Some((device, interface)) = c.ingress {
        q = q.with_ingress(device, interface);
    }
    let opts = ExecOptions {
        sweep,
        ..ExecOptions::default()
    };
    Executor::with_options(c.twin, opts).run(&q).unwrap()
}

fn is_loop(v: &Verdict) -> bool {
    matches!(v, Verdict::Drop(r) if r.code == ReasonCode::Loop)
}

fn has_loop(a: &Answer) -> bool {
    a.branches().any(|b| is_loop(b.verdict))
}

/// True if a node of a run has 2 or more incoming edges, so the walk
/// reaches a shared subtree again.
fn has_memo_hit(a: &Answer) -> bool {
    a.runs.iter().any(|r| match &r.body {
        RunBody::Walked(nodes) => {
            let mut seen = BTreeSet::new();
            nodes
                .iter()
                .flat_map(|n| &n.edges)
                .filter_map(|e| e.next)
                .any(|i| !seen.insert(i))
        }
        RunBody::Ended(_) => false,
    })
}

/// True if each forward branch delivers and each reply ran and delivers.
fn delivers_with_replies(a: &Answer) -> bool {
    matches!(a.verdict(), Some(Verdict::Deliver(_)))
        && !a.replies.is_empty()
        && a.forward_replies().all(|(_, r)| {
            matches!(r, ReplyResult::Ran(x) if matches!(x.verdict(), Some(Verdict::Deliver(_))))
        })
}

fn has_tagged_step(a: &Answer) -> bool {
    a.branches().any(|b| {
        b.steps.iter().any(|s| {
            s.output
                .witness()
                .is_some_and(|w| matches!(w.current.vlan, FieldValue::Known(_)))
        })
    })
}

/// True if each run walks fewer functions than it has paths, so the walk
/// reaches a shared subtree again, and the answer has replies.
fn shares_subtrees(a: &Answer) -> bool {
    !a.replies.is_empty()
        && a.runs
            .iter()
            .all(|r| matches!(&r.body, RunBody::Walked(n) if n.len() < r.branch_count()))
}

fn fan_histories(a: &Answer, stages: usize, width: usize) {
    let mut paths = BTreeSet::new();
    for b in a.branches() {
        assert_eq!(b.verdict, &deliver("host"));
        assert_eq!(b.steps.len(), 2 * stages + 1);
        let mut path = Vec::new();
        for i in 0..stages {
            let at = b.steps[2 * i];
            assert_eq!(at.function, fid(&format!("s{i}")));
            let alt = at.alternative.as_ref().unwrap();
            assert_eq!(alt.count as usize, width);
            assert!(alt.index < alt.count);
            assert_eq!(
                b.steps[2 * i + 1].function,
                fid(&format!("p{i}-{}", alt.index))
            );
            path.push(alt.index);
        }
        assert_eq!(b.steps[2 * stages].function, fid(&format!("s{stages}")));
        assert!(paths.insert(path));
        assert_eq!(b.packets.copy_to(a.input.arena()), a.input);
    }
    assert_eq!(paths.len(), width.pow(stages as u32));
}

fn check_walk(c: &WalkCase, a: &Answer) {
    let arena = SetArena::standalone();
    let mut expected = a.input.copy_to(&arena).empty();
    for h in &c.headers {
        let member = PacketSet::single(&arena, h);
        let paths = a
            .branches()
            .filter(|b| {
                !b.packets
                    .copy_to(&arena)
                    .filter_original(&member)
                    .is_empty()
            })
            .collect::<Vec<_>>();
        assert!(!paths.is_empty());
        expected = expected.union(&member);
        for b in paths {
            let tag = |name: &str| {
                let s = b
                    .steps
                    .iter()
                    .find(|s| s.function.as_str() == name)
                    .unwrap();
                let h = s.output.witness().unwrap().current;
                (h.vlan, h.vlan_tpid)
            };
            match c.name {
                "routing loop" | "routing loop IPv6" | "MAC loop" | "MAC loop IPv6" => {
                    assert!(is_loop(b.verdict), "{:?} {h:?}", b.verdict);
                    assert!(a.reply_for(&b).is_none());
                    for router in ["r1", "r2"] {
                        let step = b
                            .steps
                            .iter()
                            .find(|s| s.function.as_str() == format!("{router}/nexthop"))
                            .unwrap();
                        if c.name.starts_with("MAC") {
                            let frame = step.output.witness().unwrap().current;
                            assert!(matches!(frame.dst_mac, FieldValue::Known(_)));
                        }
                    }
                    let Outcome::Forward(next) = &b.steps.last().unwrap().outcome else {
                        panic!("expected a loop")
                    };
                    assert!(b.steps.iter().any(|s| &s.function == next));
                }
                "session loop" => {
                    if h.src_ip == FieldValue::Known(ip("192.0.2.1")) {
                        assert!(is_loop(b.verdict));
                        assert!(a.reply_for(&b).is_none());
                    } else {
                        assert_eq!(
                            b.verdict,
                            &Verdict::Deliver(Destination::Device("r1".into()))
                        );
                        assert_eq!(
                            b.steps
                                .iter()
                                .filter(|s| s.function == fid("r1/lookup1"))
                                .count(),
                            2
                        );
                    }
                }
                "circuit" => {
                    assert_eq!(b.verdict, &deliver("hb"));
                    for name in ["sw-a/port/1/out", "equinix-acct/port/fp-a/circuit"] {
                        assert_eq!(
                            tag(name),
                            (FieldValue::Known(100), FieldValue::Known(0x8100))
                        );
                    }
                    assert_eq!(a.reply_of(b.index).unwrap().verdict(), Some(&deliver("ha")));
                }
                "switched site" => {
                    assert_eq!(b.verdict, &deliver("h2"));
                    assert_eq!(tag("sw1/port/1/out").0, FieldValue::Absent);
                    assert_eq!(
                        tag("r1/out/eth0.20"),
                        (FieldValue::Known(20), FieldValue::Known(0x8100))
                    );
                    assert_eq!(tag("sw1/port/4/out").0, FieldValue::Absent);
                    assert_eq!(
                        b.packets.witness().unwrap().current.dst_mac,
                        FieldValue::Known(H2_MAC)
                    );
                    assert_eq!(a.reply_of(b.index).unwrap().verdict(), Some(&deliver("h1")));
                }
                "source NAT with an unknown port" => {
                    let Verdict::Unknown(r) = b.verdict else {
                        panic!("expected an unknown source port")
                    };
                    assert!(r.detail.contains("source port unknown"));
                    assert_eq!(
                        b.packets.witness().unwrap().current.src_port,
                        FieldValue::Unknown
                    );
                    assert!(b.state.session(&"fra01-fgt-01".into(), 0).is_some());
                }
                "unknown fields" => {
                    let orig = b
                        .packets
                        .copy_to(&arena)
                        .filter_original(&member)
                        .project_original();
                    assert_eq!(orig, member);
                    if h.src_port == FieldValue::Unknown {
                        assert_eq!(orig.witness().unwrap().original.dscp, FieldValue::Unknown);
                    } else {
                        assert_eq!(b.verdict, &deliver("fra01-dns"));
                    }
                }
                "fan" | "fan IPv6" => (),
                _ => unreachable!(),
            }
        }
    }
    assert_eq!(expected, a.input.copy_to(&arena));
    if c.name.starts_with("fan") {
        let n = if c.name == "fan" { 3 } else { 2 };
        fan_histories(a, n, n);
        assert_eq!(a.replies.len(), 1);
        fan_histories(a.reply_of(0).unwrap(), n, n);
    }
    assert_eq!(arena.fault(), None);
}

/// Runs `c` with no sweep and with each sweep of `SWEEPS`, checks the answer
/// with no sweep, and asserts that each sweep gives the same answer. Returns
/// the number of freed nodes of each sweep.
fn sweep_case(c: &WalkCase) -> [usize; SWEEPS.len()] {
    let mut freed = [0usize; SWEEPS.len()];
    let off = run_case(c, Sweep::Off);
    check_walk(c, &off);
    assert!((c.check)(&off), "{}: {:?}", c.name, off.summary);
    let want = render(&off);
    for (i, sweep) in SWEEPS.into_iter().enumerate() {
        let a = run_case(c, sweep);
        same_sweep(&a, &off, true);
        assert_eq!(render(&a), want, "{} {sweep:?}", c.name);
        freed[i] = a
            .runs
            .iter()
            .map(|r| r.input.arena().freed_nodes())
            .sum::<usize>();
    }
    freed
}

#[test]
fn a_sweep_changes_no_answer_of_a_shared_subtree() {
    sweep_case(&WalkCase {
        name: "fan",
        twin: fan_twin(),
        ingress: Some(("r1", "eth0")),
        headers: vec![
            tcp("192.0.2.1", 40000, "198.51.100.1", 80),
            tcp("2001:db8::1", 40000, "2001:db8:1::1", 443),
        ],
        check: shares_subtrees,
    });
}

#[test]
fn a_sweep_changes_no_answer_of_an_ipv6_shared_subtree_with_replies() {
    sweep_case(&WalkCase {
        name: "fan IPv6",
        twin: small_fan_twin(),
        ingress: Some(("r1", "eth0")),
        headers: vec![
            tcp("2001:db8::1", 40000, "2001:db8:1::1", 443),
            udp("2001:db8::1", 40001, "2001:db8:1::1", 53),
        ],
        check: |a| has_memo_hit(a) && delivers_with_replies(a),
    });
}

#[test]
fn a_sweep_changes_no_answer_of_a_routing_loop() {
    sweep_case(&WalkCase {
        name: "routing loop",
        twin: loop_twin(),
        ingress: Some(("r1", "eth0")),
        headers: vec![
            tcp("10.1.0.10", 40000, "10.9.0.1", 80),
            tcp("10.1.0.10", 40001, "10.9.0.2", 22),
            tcp("2001:db8::1", 40000, "2001:db8:1::1", 443),
        ],
        check: has_loop,
    });
}

#[test]
fn a_sweep_changes_no_answer_of_an_ipv6_routing_loop() {
    sweep_case(&WalkCase {
        name: "routing loop IPv6",
        twin: loop_twin(),
        ingress: Some(("r1", "eth0")),
        headers: vec![
            tcp("2001:db8::1", 40000, "2001:db8:1::1", 443),
            udp("2001:db8::1", 40001, "2001:db8:1::2", 53),
        ],
        check: has_loop,
    });
}

#[test]
fn a_sweep_changes_no_answer_of_a_mac_loop() {
    sweep_case(&WalkCase {
        name: "MAC loop",
        twin: mac_loop_twin(),
        ingress: Some(("r1", "eth1")),
        headers: vec![
            tcp("192.0.2.10", 40000, "203.0.113.1", 80),
            tcp("192.0.2.11", 40001, "203.0.113.2", 443),
            tcp("2001:db8::1", 40000, "2001:db8:1::1", 443),
        ],
        check: has_loop,
    });
}

#[test]
fn a_sweep_changes_no_answer_of_an_ipv6_mac_loop() {
    sweep_case(&WalkCase {
        name: "MAC loop IPv6",
        twin: mac_loop_twin(),
        ingress: Some(("r1", "eth1")),
        headers: vec![
            tcp("2001:db8::1", 40000, "2001:db8:1::1", 443),
            udp("2001:db8::1", 40001, "2001:db8:1::2", 53),
        ],
        check: has_loop,
    });
}

#[test]
fn a_sweep_changes_no_answer_of_a_session_loop() {
    sweep_case(&WalkCase {
        name: "session loop",
        twin: session_loop_twin(),
        ingress: Some(("r1", "eth0")),
        headers: vec![
            tcp("192.0.2.1", 40000, "198.51.100.1", 80),
            tcp("192.0.2.2", 40000, "198.51.100.1", 80),
        ],
        check: has_loop,
    });
}

#[test]
fn a_sweep_changes_no_answer_of_a_tag_of_a_circuit() {
    sweep_case(&WalkCase {
        name: "circuit",
        twin: equinix_twin(),
        ingress: None,
        headers: vec![tcp("192.0.2.10", 40000, "192.0.2.20", 443)],
        check: |a| has_tagged_step(a) && !a.replies.is_empty(),
    });
}

#[test]
fn a_sweep_changes_no_answer_of_a_tag_of_a_switched_site() {
    sweep_case(&WalkCase {
        name: "switched site",
        twin: layer2_twin(),
        ingress: None,
        headers: vec![
            tcp("192.0.2.10", 40000, "198.51.100.20", 443),
            udp("192.0.2.10", 40001, "198.51.100.20", 53),
        ],
        check: has_tagged_step,
    });
}

#[test]
fn a_sweep_changes_no_answer_of_an_unknown_field_and_frees_nodes_with_each_sweep() {
    let mut unknown = udp("172.31.10.20", 40000, "10.20.0.53", 53);
    unknown.src_port = FieldValue::Unknown;
    unknown.dscp = FieldValue::Unknown;
    let freed = sweep_case(&WalkCase {
        name: "unknown fields",
        twin: mini_twin(),
        ingress: None,
        headers: vec![unknown, udp("172.31.10.21", 40001, "10.20.0.53", 53)],
        check: |a| {
            a.summary.iter().any(|p| {
                p.packets
                    .witness()
                    .is_some_and(|w| w.original.src_port == FieldValue::Unknown)
            })
        },
    });
    assert!(freed.iter().all(|n| *n > 0), "{freed:?}");
}

#[test]
fn a_sweep_changes_no_answer_of_a_source_nat_with_an_unknown_port() {
    sweep_case(&WalkCase {
        name: "source NAT with an unknown port",
        twin: snat_port_twin(),
        ingress: None,
        headers: vec![udp("172.31.10.20", 40000, "10.20.0.53", 53)],
        check: |a| matches!(a.verdict(), Some(Verdict::Unknown(_))),
    });
}

const WALK_ADDRS: [&str; 9] = [
    "10.1.0.10",
    "10.9.0.1",
    "192.0.2.1",
    "192.0.2.2",
    "192.0.2.10",
    "192.0.2.20",
    "198.51.100.1",
    "198.51.100.20",
    "203.0.113.1",
];

const WALK_ADDRS6: [&str; 2] = ["2001:db8::1", "2001:db8:1::1"];

fn walk_field<T: Copy + std::fmt::Debug>(
    v: impl Strategy<Value = T>,
) -> impl Strategy<Value = FieldValue<T>> {
    prop_oneof![
        4 => v.prop_map(FieldValue::Known),
        1 => Just(FieldValue::Unstated),
        1 => Just(FieldValue::Unknown),
    ]
}

prop_compose! {
    /// An IPv4 or IPv6 request with each port and the DSCP known, unknown
    /// or unstated. The tags are unstated, or the request has 0, 1 or 2
    /// tags.
    fn walk_header()(
        v6 in prop::bool::weighted(0.25),
        src in 0..WALK_ADDRS.len(),
        dst in 0..WALK_ADDRS.len(),
        proto in prop_oneof![Just(PROTO_TCP), Just(PROTO_UDP)],
        sport in walk_field(prop_oneof![Just(53u16), Just(40000)]),
        dport in walk_field(prop_oneof![Just(22u16), Just(80), Just(443)]),
        dscp in walk_field(prop_oneof![Just(0u8), Just(46)]),
        tags in prop_oneof![2 => Just(None), 1 => Just(Some(0usize)), 1 => Just(Some(1)), 1 => Just(Some(2))],
    ) -> Header {
        let (s, d) = if v6 {
            (WALK_ADDRS6[src % WALK_ADDRS6.len()], WALK_ADDRS6[dst % WALK_ADDRS6.len()])
        } else {
            (WALK_ADDRS[src], WALK_ADDRS[dst])
        };
        let mut h = Header::request(ip(s), ip(d), proto);
        h.src_port = sport;
        h.dst_port = dport;
        h.dscp = dscp;
        if let Some(n) = tags {
            h = h.untagged();
            if n > 0 {
                h.vlan = FieldValue::Known(20);
                h.l2_priority = FieldValue::Known(0);
                h.vlan_tpid = FieldValue::Known(0x8100);
            }
            if n > 1 {
                h.inner_vlan = FieldValue::Known(10);
                h.inner_l2_priority = FieldValue::Known(0);
                h.inner_vlan_tpid = FieldValue::Known(0x8100);
            }
        }
        h
    }
}

fn attached(twin: &'static Twin, addr: &str) -> (&'static Twin, DeviceId, InterfaceId) {
    let r = twin
        .attachments()
        .iter()
        .find(|r| r.address == ip(addr))
        .unwrap_or_else(|| panic!("{addr} has no attachment"));
    (twin, r.device.clone(), r.interface.clone())
}

/// The twins of the walks of each kind, with the ingress of their queries.
fn walk_twins() -> Vec<(&'static Twin, DeviceId, InterfaceId)> {
    let at = |twin: &'static Twin, device: &str, interface: &str| {
        (twin, DeviceId::new(device), InterfaceId::new(interface))
    };
    vec![
        at(loop_twin(), "r1", "eth0"),
        at(mac_loop_twin(), "r1", "eth1"),
        at(session_loop_twin(), "r1", "eth0"),
        at(small_fan_twin(), "r1", "eth0"),
        attached(equinix_twin(), "192.0.2.10"),
        attached(layer2_twin(), "192.0.2.10"),
    ]
}

/// The verdict of each delivered branch of `a` that holds the original
/// request `orig`, with the summaries and the verdicts of the reply of
/// `orig` on that branch, in traversal order. The sets are copied to `arena`.
fn replies_of(a: &Answer, orig: &Header, arena: &Arc<SetArena>) -> Vec<String> {
    let one = PacketSet::single(arena, orig);
    let mut out = Vec::new();
    for b in a.branches() {
        let mine = b.packets.copy_to(arena).filter_original(&one);
        if mine.is_empty() {
            continue;
        }
        if !matches!(b.verdict, Verdict::Deliver(_)) {
            assert!(a.reply_for(&b).is_none());
            continue;
        }
        let r = a.reply_for(&b).expect("reply for delivered packet");
        let reply = match r {
            ReplyResult::NotRun(d) => format!("not run {d}"),
            ReplyResult::Ran(x) => {
                let rs = mine.reply();
                let of = |s: &PacketSet| !s.copy_to(arena).filter_original(&rs).is_empty();
                let parts: Vec<String> = x
                    .summary
                    .iter()
                    .filter(|p| of(&p.packets))
                    .map(|p| format!("{:?}", p.summary))
                    .collect();
                let verdicts: Vec<_> = x
                    .branches()
                    .filter(|rb| of(rb.packets))
                    .map(|rb| (rb.verdict, x.runs[rb.run].return_target(rb.end)))
                    .collect();
                assert!(!parts.is_empty() && !verdicts.is_empty());
                format!("{parts:?} {verdicts:?}")
            }
        };
        out.push(format!("{:?} reply {reply}", b.verdict));
    }
    assert_eq!(arena.fault(), None);
    out
}

/// The 2 rules on loops, shared subtrees, tags, IPv6 and unknown fields,
/// the replies of concrete mode and set mode for each witness, and the set
/// query with a sweep gives the answer with no sweep, with its replies, on
/// the twin `t` of [`walk_twins`]. An IPv6 request reaches a loop on the
/// loop twins and a shared subtree with replies on the fan twin.
fn modes_agree(t: usize, h: &Header, sweep: usize) -> Result<(), TestCaseError> {
    let (twin, device, interface) = walk_twins().swap_remove(t);
    let ex = Executor::new(twin);
    let path_q = Query::path(twin, h).with_ingress(device.clone(), interface.clone());
    let path = ex.run(&path_q).unwrap();
    let set_q = Query::set(path_q.packets.clone()).with_ingress(device.clone(), interface.clone());
    let set = ex.run(&set_q).unwrap();
    check_regions(&path, true);
    check_regions(&set, true);
    let v6 = matches!(h.dst_ip, FieldValue::Known(a) if a.is_ipv6());
    let routed6 = h.dst_ip == FieldValue::Known(ip("2001:db8:1::1"))
        && !matches!(h.vlan, FieldValue::Known(_));
    if t < 2 && routed6 {
        prop_assert!(has_loop(&path) && has_loop(&set), "{:?}", h);
    }
    if t == 3 && v6 {
        prop_assert!(has_memo_hit(&set) && !set.replies.is_empty(), "{:?}", h);
    }
    // The identical symbolic request must have the same complete raw
    // walks in both modes. A path summary may collapse disagreement.
    let arena = twin.arena(None);
    let p = super::determinism::normalized(&path, &arena);
    let s = super::determinism::normalized(&set, &arena);
    prop_assert_eq!(&p.runs, &s.runs);
    prop_assert_eq!(p.replies.len(), s.replies.len());
    for (pr, sr) in p.replies.iter().zip(&s.replies) {
        prop_assert_eq!((pr.run, pr.end), (sr.run, sr.end));
        match (&pr.result, &sr.result) {
            (ReplyResult::Ran(a), ReplyResult::Ran(b)) => {
                prop_assert_eq!(&a.input, &b.input);
                prop_assert_eq!(&a.runs, &b.runs);
            }
            _ => prop_assert_eq!(&pr.result, &sr.result),
        }
    }
    let path_summary = path.single_summary().unwrap().clone();
    if let Summary::Same(v @ (Verdict::Deliver(_) | Verdict::Exit(_) | Verdict::Drop(_))) =
        &path_summary
    {
        for p in &set.summary {
            prop_assert_eq!(&p.summary, &Summary::Same(v.clone()), "{:?}", h);
        }
    }
    for p in &set.summary {
        let w = p.packets.witness().unwrap();
        let q = Query::path(twin, &w.original).with_ingress(device.clone(), interface.clone());
        let one = ex.run(&q).unwrap();
        prop_assert_eq!(one.single_summary(), Some(&p.summary), "{:?}", w.original);
        let arena = twin.arena(None);
        let wanted = replies_of(&one, &w.original, &arena);
        prop_assert!(
            set.branches().any(|b| !b
                .packets
                .copy_to(&arena)
                .filter_original(&PacketSet::single(&arena, &w.original))
                .is_empty()),
            "{:?}",
            w.original
        );
        prop_assert_eq!(
            replies_of(&set, &w.original, &arena),
            wanted,
            "{:?}",
            w.original
        );
    }
    let with = |mode: Sweep| {
        let opts = ExecOptions {
            sweep: mode,
            ..ExecOptions::default()
        };
        Executor::with_options(twin, opts).run(&set_q).unwrap()
    };
    // The 2 sweeps and their texts are made in 2 threads.
    let (swept, off) = std::thread::scope(|s| {
        let (swept, off) = (
            s.spawn(|| with(SWEEPS[sweep])),
            s.spawn(|| with(Sweep::Off)),
        );
        (swept.join().unwrap(), off.join().unwrap())
    });
    same_sweep(&swept, &off, true);
    prop_assert_eq!(render(&swept), render(&off), "{:?}", h);
    Ok(())
}

// 11 cases for each of the 6 twins of `walk_twins`.
proptest! {
    #![proptest_config(ProptestConfig::with_cases(11))]

    #[test]
    fn concrete_mode_and_set_mode_agree_on_the_routing_loop(
        h in walk_header(),
        sweep in 0..SWEEPS.len(),
    ) {
        modes_agree(0, &h, sweep)?;
    }

    #[test]
    fn concrete_mode_and_set_mode_agree_on_the_mac_loop(
        h in walk_header(),
        sweep in 0..SWEEPS.len(),
    ) {
        modes_agree(1, &h, sweep)?;
    }

    #[test]
    fn concrete_mode_and_set_mode_agree_on_the_session_loop(
        h in walk_header(),
        sweep in 0..SWEEPS.len(),
    ) {
        modes_agree(2, &h, sweep)?;
    }

    #[test]
    fn concrete_mode_and_set_mode_agree_on_the_shared_subtrees_of_the_fan(
        h in walk_header(),
        sweep in 0..SWEEPS.len(),
    ) {
        modes_agree(3, &h, sweep)?;
    }

    #[test]
    fn concrete_mode_and_set_mode_agree_on_the_tags_of_a_circuit(
        h in walk_header(),
        sweep in 0..SWEEPS.len(),
    ) {
        modes_agree(4, &h, sweep)?;
    }

    #[test]
    fn concrete_mode_and_set_mode_agree_on_a_layer_2_twin(
        h in walk_header(),
        sweep in 0..SWEEPS.len(),
    ) {
        modes_agree(5, &h, sweep)?;
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ProjectedAnswer {
    input: PacketSet,
    parts: Vec<rsim_engine::Part>,
    paths: Vec<ProjectedPath>,
}

#[derive(Debug, PartialEq, Eq)]
struct ProjectedPath {
    ingress: rsim_engine::Ingress,
    assumption: Option<String>,
    steps: Vec<rsim_core::TraceStep>,
    verdict: Verdict,
    packets: PacketSet,
    ctx: Context,
    state: FlowState,
    delay: rsim_core::Delay,
    mtu: Option<rsim_core::PathMtu>,
    target: rsim_engine::ReturnTarget,
    reply: Option<Result<ProjectedAnswer, String>>,
}

/// Match paths by the ordered decisions that created them. DAG node
/// indices can change when a disjoint packet takes an earlier exit.
fn project(a: &Answer, input: &PacketSet, forward: &PacketSet) -> ProjectedAnswer {
    use rsim_core::{Attr, SessionMatch};
    let select = |set: &PacketSet| set.filter_original(input);
    let mut parts = Vec::new();
    let mut covered = input.empty();
    for p in &a.summary {
        let packets = select(&p.packets);
        if packets.is_empty() {
            continue;
        }
        assert!(covered.intersect(&packets).is_empty());
        covered = covered.union(&packets);
        parts.push(rsim_engine::Part {
            packets,
            summary: p.summary.clone(),
        });
    }
    assert_eq!(covered, input.project_original());
    let mut paths = Vec::new();
    for branch in a.branches() {
        let packets = select(branch.packets);
        if packets.is_empty() {
            continue;
        }
        let run = &a.runs[branch.run];
        let mut ctx = branch.ctx.clone();
        if let Attr::Known(SessionMatch::New { entry } | SessionMatch::Untracked { entry }) =
            &mut ctx.session
        {
            *entry = select(entry);
        }
        let steps = branch
            .steps
            .iter()
            .map(|step| {
                let mut s = (**step).clone();
                s.input = select(&s.input);
                s.output = select(&s.output);
                // Two local /32s in one forwarding group cite both routes.
                // Verify the group before projecting its evidence.
                if s.function == fid("r/route")
                    && s.provenance.first() == Some(&SourceSpan::new("r.conf", 3, 6))
                    && s.provenance.len() == 3
                {
                    assert_eq!(
                        s.provenance,
                        [
                            SourceSpan::new("r.conf", 3, 6),
                            SourceSpan::line("r.conf", 3),
                            SourceSpan::line("r.conf", 5)
                        ]
                    );
                    let dst = rsim_core::AddrField::Dst;
                    let ten = step.output.in_prefix(dst, &pfx("192.0.2.10/32"));
                    let eleven = step.output.in_prefix(dst, &pfx("192.0.2.11/32"));
                    assert!(!ten.is_empty() && !eleven.is_empty());
                    assert_eq!(step.output, ten.union(&eleven));
                    let destination = s.output.single_address(dst).unwrap();
                    let line = if destination == ip("192.0.2.10") {
                        3
                    } else {
                        5
                    };
                    s.provenance.retain(|span| {
                        span.first_line != span.last_line || span.first_line == line
                    });
                    s.reason.detail = format!("{destination}/32, address of r");
                }
                s
            })
            .collect();
        let reply = a.reply_for(&branch).map(|result| match result {
            ReplyResult::Ran(r) => Ok(project(r, &packets.trace_reply(None), forward)),
            ReplyResult::NotRun(why) => Err(why.clone()),
        });
        paths.push(ProjectedPath {
            ingress: run.ingress.clone(),
            assumption: run.assumption.clone(),
            steps,
            verdict: branch.verdict.clone(),
            packets,
            ctx,
            state: branch.state.for_requests(forward),
            delay: branch.delay,
            mtu: branch.mtu,
            target: run.return_target(branch.end),
            reply,
        });
    }
    let identity = |path: &ProjectedPath| {
        path.steps
            .iter()
            .filter(|s| s.alternative.is_some() || s.flood_copy.is_some())
            .map(|s| (s.alternative.clone(), s.flood_copy.clone()))
            .collect::<Vec<_>>()
    };
    assert!(!paths.is_empty());
    let mut copies = BTreeSet::new();
    for path in &paths {
        assert!(copies.insert(identity(path)), "duplicate packet in a copy");
    }
    assert_eq!(input.arena().fault(), None);
    ProjectedAnswer {
        input: select(&a.input),
        parts,
        paths,
    }
}

fn concrete_packet(mut h: Header) -> Header {
    h.src_mac = FieldValue::Known(rsim_core::Mac([0, 0, 0x5e, 0, 0x53, 1]));
    h.dst_mac = FieldValue::Known(rsim_core::Mac([0, 0, 0x5e, 0, 0x53, 2]));
    h.apply_defaults();
    h
}

fn finite_paths(case: usize, first_port: u16, service: bool) {
    use super::determinism::normalized;
    static EDGE: OnceLock<Twin> = OnceLock::new();
    static FLOOD: OnceLock<Twin> = OnceLock::new();
    let (twin, ingress, request): (&Twin, _, fn(u16, bool) -> Header) = match case {
        0 => (mini_twin(), None, |port, allowed| {
            udp(
                "172.31.10.20",
                port,
                "10.20.0.53",
                if allowed { 53 } else { 54 },
            )
        }),
        1 => (ecmp_twin(), None, |port, allowed| {
            tcp(
                "10.1.0.10",
                port,
                "10.4.0.10",
                if allowed { 80 } else { 22 },
            )
        }),
        2 => (
            EDGE.get_or_init(|| edge_dnat(EdgeOpts::default()).build().unwrap()),
            None,
            |port, allowed| {
                tcp(
                    "198.51.100.7",
                    port,
                    "203.0.113.10",
                    if allowed { 443 } else { 80 },
                )
            },
        ),
        3 => (
            FLOOD.get_or_init(flood_twin),
            Some(("sw", "p9")),
            |port, allowed| udp("10.0.0.1", port, "10.0.0.2", if allowed { 53 } else { 80 }),
        ),
        _ => unreachable!(),
    };
    let ingress = |q: Query| match ingress {
        Some((d, i)) => q.with_ingress(d, i),
        None => q,
    };
    let arena = SetArena::standalone();
    let reference = Executor::with_options(
        twin,
        ExecOptions {
            check_contract: true,
            sweep: Sweep::Off,
            ..Default::default()
        },
    );
    let members = [true, service]
        .into_iter()
        .enumerate()
        .map(|(i, allowed)| {
            let h = concrete_packet(request(first_port + i as u16, allowed));
            let q = ingress(Query::path(twin, &h));
            let one = q.packets.copy_to(&arena);
            let path = normalized(&reference.run(&q).unwrap(), &arena);
            let expected = project(&path, &one, &one);
            (h, one, expected)
        })
        .collect::<Vec<_>>();
    for reuse in [false, true] {
        let ex = Executor::with_options(
            twin,
            ExecOptions {
                check_contract: true,
                sweep: Sweep::EachStep { reuse },
                ..Default::default()
            },
        );
        let query_arena = twin.arena(None);
        let all = members
            .iter()
            .map(|(h, _, _)| PacketSet::single(&query_arena, h))
            .reduce(|a, b| a.union(&b))
            .unwrap();
        let set = normalized(&ex.run(&ingress(Query::set(all))).unwrap(), &arena);
        check_regions(&set, true);
        assert_eq!(set.input, members[0].1.union(&members[1].1));
        for (h, one, expected) in &members {
            assert_eq!(
                &project(&set, one, one),
                expected,
                "reuse {reuse}, input {h:?}"
            );
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(12))]

    #[test]
    fn every_generated_packet_keeps_its_ordered_paths_and_replies(
        case in 0..4usize,
        first_port in 1023..u16::MAX,
        service in any::<bool>(),
    ) {
        finite_paths(case, first_port, service);
    }
}

#[test]
fn the_two_sides_of_the_privileged_port_boundary_keep_their_own_paths() {
    for case in 0..4 {
        finite_paths(case, 1023, true);
        finite_paths(case, 1023, false);
    }
}

#[test]
fn projection_detects_a_missing_nonwitness_or_equivalent_flood_copy() {
    use super::determinism::normalized;
    let twin = flood_twin();
    let arena = twin.arena(None);
    let packet = |port| {
        PacketSet::single(
            &arena,
            &concrete_packet(udp("10.0.0.1", port, "10.0.0.2", 80)),
        )
    };
    let both = packet(40000).union(&packet(40001));
    let q = Query::set(both.clone()).with_ingress("sw", "p9");
    let answer = normalized(&Executor::new(&twin).run(&q).unwrap(), &arena);
    let witness = both.witness().unwrap();
    let keep = PacketSet::single(&arena, &witness.original);
    let other = both.difference(&keep);
    let expected = project(&answer, &other, &other);
    assert_eq!(expected.paths.len(), 2);
    assert_eq!(expected.paths[0].verdict, expected.paths[1].verdict);
    for remove_copy in [false, true] {
        let mut changed = answer.clone();
        let RunBody::Walked(nodes) = &mut changed.runs[0].body else {
            panic!()
        };
        let copies = &mut nodes.last_mut().unwrap().edges;
        if remove_copy {
            copies.pop().unwrap();
        } else {
            copies[1].step.output = keep.clone();
            assert_eq!(copies[1].step.output.witness(), Some(witness.clone()));
            assert_eq!(
                project(&changed, &keep, &keep),
                project(&answer, &keep, &keep)
            );
        }
        assert_eq!(answer.summary, changed.summary);
        assert_ne!(project(&changed, &other, &other), expected);
    }
}

fn exhaustive(twin: &Twin, ingress: Option<(&str, &str)>, headers: &[Header]) -> Answer {
    use super::determinism::normalized;
    assert!((2..=64).contains(&headers.len()));
    let ex = Executor::with_options(
        twin,
        ExecOptions {
            check_contract: true,
            ..Default::default()
        },
    );
    let arena = twin.arena(None);
    let packets: Vec<_> = headers
        .iter()
        .map(|h| {
            let mut h = h.clone();
            h.apply_defaults();
            PacketSet::single(&arena, &h)
        })
        .collect();
    let run = |p: PacketSet| {
        let mut q = Query::set(p);
        if let Some((d, i)) = ingress {
            q = q.with_ingress(d, i);
        }
        ex.run(&q).unwrap()
    };
    let answer = run(packets.iter().cloned().reduce(|a, b| a.union(&b)).unwrap());
    check_regions(&answer, true);
    let set = normalized(&answer, &arena);
    for one in packets {
        let singleton = normalized(&run(one.clone()), &arena);
        let expected = project(&singleton, &one, &one);
        let actual = project(&set, &one, &one);
        assert_eq!(actual, expected, "input {:?}", one.witness());
    }
    answer
}

#[test]
fn every_request_keeps_its_copies_tunnels_sessions_and_replies() {
    let requests = |src, dst, ports: &[u16]| {
        [40000, 40001, 40123]
            .into_iter()
            .flat_map(|sport| ports.iter().map(move |dport| udp(src, sport, dst, *dport)))
            .collect::<Vec<_>>()
    };
    exhaustive(
        mini_twin(),
        None,
        &requests("172.31.10.20", "10.20.0.53", &[53, 54, 123]),
    );
    exhaustive(
        ecmp_twin(),
        None,
        &requests("10.1.0.10", "10.4.0.10", &[22, 80]),
    );
    exhaustive(
        &flood_twin(),
        Some(("sw", "p9")),
        &requests("10.0.0.1", "10.0.0.2", &[53, 80]),
    );
    for (i, (t, dev, iface)) in walk_twins().into_iter().enumerate() {
        let (src, dst) = [
            ("10.1.0.10", "10.9.0.1"),
            ("10.1.0.10", "10.9.0.1"),
            ("192.0.2.1", "198.51.100.1"),
            ("10.1.0.10", "10.4.0.10"),
            ("192.0.2.10", "192.0.2.20"),
            ("192.0.2.10", "198.51.100.20"),
        ][i];
        let members = [1023, 1024, 65432].map(|p| concrete_packet(udp(src, p, dst, 53)));
        exhaustive(t, Some((dev.as_str(), iface.as_str())), &members);
    }
    let dns = requests("192.0.2.1", "203.0.113.1", &[53]);
    let tunnel = pool_tunnel(
        false,
        "198.51.100.10",
        "198.51.100.11",
        "198.51.100.10/32",
        false,
    );
    exhaustive(&tunnel, Some(("r", "in")), &dns);
    let pooled = pool_router("198.51.100.11", true, true, true);
    exhaustive(&pooled, Some(("r", "in")), &dns);
}

fn local_nat(action: rsim_functions::NatAction, separate: bool, first_only: bool) -> Twin {
    use rsim_functions::{Rule, SourceNat};
    let mut b = TwinBuilder::new();
    let r = Dev::new("r", generic_router());
    b.add(r.ingress("in", "vrf", 1));
    b.add(r.vrf(&[], "session-lookup", 2));
    b.add(r.session_lookup("route"));
    let local = if separate {
        "192.0.2.10/32"
    } else {
        "192.0.2.10/31"
    };
    let mut routes = vec![
        (local, RouteKind::Local, &[][..]),
        (
            "203.0.113.99/32",
            RouteKind::Connected,
            &[("in", None, "snat")][..],
        ),
    ];
    if separate {
        routes.push(("192.0.2.11/32", RouteKind::Local, &[]));
    }
    b.add(r.routes("default", &routes, 3));
    let mut nat = SourceNat::new(
        r.meta("snat", 7, 8),
        "source".into(),
        vec![(
            None,
            Rule::new("local", RulePredicate::exact(MatchFields::any()), action)
                .with_span(r.span(8, 8)),
        )],
        r.id("nexthop"),
    );
    nat.first_packet_only = first_only;
    b.add(nat);
    b.add(r.nexthop(
        &[("203.0.113.99", "in", Target::Endpoint("client"))],
        &["in"],
        10,
    ));
    b.add(r.egress("in", EgressMode::Routed, None, 11));
    add_host(&mut b, endpoint("client", "203.0.113.99", fid("r/in/in")));
    b.build().unwrap()
}

#[test]
fn local_nat_preserves_identity_replies_within_a_mixed_set() {
    use rsim_functions::{NatAction::*, PortTranslation::*};
    let addr = ip("192.0.2.10");
    let headers: Vec<_> = ["192.0.2.10", "192.0.2.11"]
        .into_iter()
        .flat_map(|dst| [53, 54, 123].map(|port| udp("203.0.113.99", 40000, dst, port)))
        .collect();
    let port = Preserve;
    for (action, first_only) in [
        (Translate { addr, port }, false),
        (
            TranslatePrefix {
                prefix: Prefix::host(addr),
                port,
            },
            false,
        ),
        (
            TranslatePool {
                start: addr,
                end: addr,
                port,
            },
            false,
        ),
        (
            TranslatePrefix {
                prefix: pfx("192.0.2.10/31"),
                port,
            },
            false,
        ),
        (
            TranslatePool {
                start: addr,
                end: ip("192.0.2.11"),
                port,
            },
            false,
        ),
        (Translate { addr, port: To(53) }, false),
        (
            Translate {
                addr,
                port: Allocate,
            },
            false,
        ),
        (Translate { addr, port }, true),
        (NoTranslate, false),
    ] {
        for separate in [false, true] {
            let twin = local_nat(action, separate, first_only);
            let answer = exhaustive(&twin, None, &headers);
            let arena = twin.arena(None);
            let normalized = super::determinism::normalized(&answer, &arena);
            if !first_only
                && action
                    == (Translate {
                        addr,
                        port: Preserve,
                    })
            {
                let mut merged = normalized.clone();
                let ReplyResult::Ran(reply) = &mut merged.replies[0].result else {
                    panic!()
                };
                let reply = Arc::make_mut(reply);
                let unknown = reply
                    .summary
                    .iter()
                    .find(|p| matches!(&p.summary, Summary::Same(Verdict::Unknown(_))))
                    .unwrap();
                reply.summary = vec![rsim_engine::Part {
                    packets: reply.input.project_original(),
                    summary: unknown.summary.clone(),
                }];
                let mut h = headers[0].clone();
                h.apply_defaults();
                let one = PacketSet::single(&arena, &h);
                assert_ne!(
                    project(&merged, &one, &one),
                    project(&normalized, &one, &one)
                );
            }
            for h in &headers {
                let mut h = h.clone();
                h.apply_defaults();
                let one = PacketSet::single(&arena, &h);
                let paths = project(&normalized, &one, &one).paths;
                assert_eq!(paths.len(), 1);
                assert_eq!(
                    paths[0].verdict,
                    Verdict::Deliver(Destination::Device("r".into()))
                );
                let reply = paths[0].reply.as_ref().unwrap().as_ref().unwrap();
                assert_eq!(reply.paths.len(), 1);
                let path = &reply.paths[0];
                let identity = first_only
                    || match action {
                        NoTranslate => true,
                        Translate { port, .. } => {
                            h.dst_ip == FieldValue::Known(addr)
                                && (port == Preserve
                                    || (port == To(53) && h.dst_port == FieldValue::Known(53)))
                        }
                        TranslatePrefix { prefix, .. } => {
                            prefix.len() == 31 || h.dst_ip == FieldValue::Known(addr)
                        }
                        TranslatePool { start, end, .. } => {
                            start == end && h.dst_ip == FieldValue::Known(addr)
                        }
                        Deny => false,
                    };
                if identity {
                    assert_eq!(path.verdict, deliver("client"));
                    assert_eq!(path.target, rsim_engine::ReturnTarget::Sender);
                } else {
                    assert!(
                        matches!(&path.verdict,Verdict::Unknown(r) if r.code==ReasonCode::UnknownAttribute)
                    );
                }
            }
        }
    }
}

#[test]
fn dns_terminal_sessions_own_only_their_original_source_ports() {
    let requests =
        [1023, 1024, 65432].map(|p| concrete_packet(udp("172.31.10.20", p, "10.20.0.53", 53)));
    for sweep in SWEEPS {
        let a = run_set(
            mini_twin(),
            &requests,
            ExecOptions {
                sweep,
                ..Default::default()
            },
        );
        check_regions(&a, true);
        assert_eq!(a.branches().count(), 2);
        assert_eq!(
            a.branches()
                .filter(|b| b.verdict == &deliver("fra01-dns"))
                .count(),
            1
        );
        assert_eq!(
            a.branches()
                .filter(|b| matches!(b.verdict,Verdict::Drop(r) if r.code==ReasonCode::Denied))
                .count(),
            1
        );
        for b in a.branches() {
            let session = b.state.session(&"fra01-fgt-01".into(), 0).unwrap();
            let delivered = matches!(b.verdict, Verdict::Deliver(_));
            if delivered {
                let r = a.reply_of(b.index).unwrap();
                assert_eq!(r.reply_session(), Some(0));
                let reverse = r.branches().next().unwrap();
                assert_eq!(r.branches().count(), 1);
                assert_eq!(reverse.verdict, &deliver("guest-client"));
                for request in &requests[1..] {
                    let one = PacketSet::single(reverse.packets.arena(), request);
                    let want = one.trace_reply(None);
                    let got = reverse.packets.filter_original(&want);
                    assert!(!got.is_empty());
                    assert_eq!(
                        got.single_address(rsim_core::AddrField::Dst),
                        Some(ip("172.31.10.20"))
                    );
                    assert_eq!(got.witness().unwrap().current.dst_port, request.src_port);
                }
            } else {
                assert!(matches!(b.verdict, Verdict::Drop(_)));
                assert!(a.reply_for(&b).is_none());
            }
            for (i, h) in requests.iter().enumerate() {
                let pair = PacketPair {
                    original: h.clone(),
                    current: h.clone(),
                };
                for set in [b.packets, &session.entry_flow, &session.commit_flow] {
                    assert_eq!(
                        set.project_original().contains(&pair),
                        delivered == (i != 0),
                        "{:?} {:?}",
                        b.verdict,
                        h.src_port
                    );
                }
            }
        }
    }
}

#[test]
fn a_split_session_loop_detects_the_same_loop_point_as_concrete_mode() {
    let mut h = Header::request(ip("192.0.2.1"), ip("192.0.2.1"), PROTO_TCP);
    h.src_port = FieldValue::Known(53);
    h.dst_port = FieldValue::Unstated;
    h.dscp = FieldValue::Known(0);
    modes_agree(2, &h, 0).unwrap();
    let t = session_loop_twin();
    let q = Query::path(t, &h);
    for query in [q.clone(), Query::set(q.packets.clone())] {
        let a = Executor::new(t)
            .run(&query.with_ingress("r1", "eth0"))
            .unwrap();
        check_regions(&a, true);
        assert!(a.replies.is_empty());
        for b in a.branches() {
            assert!(is_loop(b.verdict));
            let last = b.steps.last().unwrap();
            assert_eq!(
                last.outcome,
                Outcome::Forward(fid("r1/vrf1")),
                "{:?}",
                b.verdict
            );
            assert_eq!(last.function, fid("r1/in/eth1"));
        }
    }
}
