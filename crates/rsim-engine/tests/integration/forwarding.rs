//! Hand-built multi-device topologies with ACL, NAT and firewall session
//! give correct verdicts and traces in the two directions.

use rsim_core::{
    Destination, EndpointId, FieldValue, Header, PROTO_TCP, PROTO_UDP, ReasonCode, SourceSpan,
    TraceStep, Verdict,
};
use rsim_engine::{Answer, BuildError, ExecOptions, Executor, Query, Summary, Twin};
use rsim_topologies::*;

/// A path query. The ingress comes from the attachment record of the
/// source address of `from`.
fn run(twin: &Twin, from: &str, h: Header) -> Answer {
    let a = Executor::new(twin)
        .run(&Query::path(twin, &h))
        .expect("query runs");
    let b = &a.branches().next().unwrap();
    if let Some(first) = b.steps.first() {
        assert_eq!(
            first.device.as_ref().map(|d| d.to_string()),
            twin.attachments()
                .iter()
                .find(|r| r.host == from)
                .map(|r| r.device.to_string()),
            "the ingress of {from}"
        );
    }
    a
}

fn run_set(twin: &Twin, h: Header) -> Answer {
    Executor::new(twin)
        .run(&Query::set(Query::path(twin, &h).packets))
        .expect("query runs")
}

fn path(steps: &[&TraceStep]) -> Vec<String> {
    steps.iter().map(|s| s.function.to_string()).collect()
}

fn step<'a>(steps: &[&'a TraceStep], f: &str) -> &'a TraceStep {
    steps
        .iter()
        .find(|s| s.function.as_str() == f)
        .unwrap_or_else(|| panic!("no step {f}"))
}

fn deliver(e: &str) -> Verdict {
    Verdict::Deliver(Destination::Endpoint(EndpointId::new(e)))
}

fn reason_code(v: &Verdict) -> Option<ReasonCode> {
    match v {
        Verdict::Drop(r) | Verdict::Unknown(r) => Some(r.code),
        Verdict::Deliver(_) | Verdict::Exit(_) => None,
    }
}

const FGT: &str = "fra01-fgt-01";

fn f(dev: &str, name: &str) -> String {
    format!("{dev}/{name}")
}

#[test]
fn guest_to_dns_through_firewall_snat_ips_and_acl_and_back() {
    let twin = mini_enterprise(MiniOpts::default())
        .build()
        .expect("twin builds");
    let a = run(
        &twin,
        "guest-client",
        udp("172.31.10.20", 40000, "10.20.0.53", 53),
    );

    assert_eq!(*a.verdict().unwrap(), deliver("fra01-dns"));
    let branches: Vec<_> = a.branches().collect();
    assert_eq!(branches.len(), 1);
    let b = &branches[0];
    assert_eq!(
        path(&b.steps),
        [
            "fra01-fgt-01/in/port2",
            "fra01-fgt-01/vrf",
            "fra01-fgt-01/zone-src",
            "fra01-fgt-01/session-lookup",
            "fra01-fgt-01/dnat",
            "fra01-fgt-01/route",
            "fra01-fgt-01/zone-dst",
            "fra01-fgt-01/policy",
            "fra01-fgt-01/snat",
            "fra01-fgt-01/session-commit",
            "fra01-fgt-01/nexthop",
            "fra01-fgt-01/out/port1",
            "fra01-ips-01/in/1b",
            "fra01-ips-01/filter-1b-1a",
            "fra01-ips-01/out/1a",
            "fra01-core-01/in/eth1-1",
            "fra01-core-01/vrf",
            "fra01-core-01/acl",
            "fra01-core-01/route",
            "fra01-core-01/nexthop",
            "fra01-core-01/out/vlan100",
        ]
    );

    // The firewall policy permits by rule guest-to-dns, with its provenance.
    let pol = step(&b.steps, &f(FGT, "policy"));
    assert_eq!(pol.reason.code, ReasonCode::Permitted);
    assert!(
        pol.reason.detail.contains("guest-to-dns"),
        "{:?}",
        pol.reason
    );
    assert!(
        pol.provenance
            .contains(&SourceSpan::new("fra01-fgt-01.conf", 100, 108))
    );

    // Source NAT changes the current header and keeps the original request.
    let snat = step(&b.steps, &f(FGT, "snat"));
    assert_eq!(snat.reason.code, ReasonCode::Translated);
    let w = snat.output.witness().unwrap();
    assert_eq!(w.current.src_ip, FieldValue::Known(ip("10.20.0.254")));
    assert_eq!(w.current.src_port, FieldValue::Known(40000));
    assert_eq!(w.original.src_ip, FieldValue::Known(ip("172.31.10.20")));

    // The session holds the binding.
    assert_eq!(b.state.session_count(), 1);
    let s = &b.state.sessions(&FGT.into())[0];
    assert!(s.translated);

    // The core ACL permits by rule dns-from-fgt.
    let acl = step(&b.steps, "fra01-core-01/acl");
    assert!(
        acl.reason.detail.contains("dns-from-fgt"),
        "{:?}",
        acl.reason
    );
    assert!(
        acl.provenance
            .contains(&SourceSpan::line("fra01-core-01.conf", 41))
    );

    // A route lookup step carries the RIB guard flag `NotChecked`.
    assert_eq!(
        step(&b.steps, "fra01-core-01/route").rib_guard,
        rsim_core::RibGuardFlag::NotChecked
    );

    // The reply runs from the DNS server with the flow state of the forward
    // branch, matches the session and undoes the translation.
    let r = a.reply_of(0).expect("reply ran");
    assert_eq!(*r.verdict().unwrap(), deliver("guest-client"));
    let rb: Vec<_> = r.branches().collect();
    assert_eq!(rb.len(), 1);
    assert_eq!(
        path(&rb[0].steps),
        [
            "fra01-core-01/in/vlan100",
            "fra01-core-01/vrf",
            "fra01-core-01/acl",
            "fra01-core-01/route",
            "fra01-core-01/nexthop",
            "fra01-core-01/out/eth1-1",
            "fra01-ips-01/in/1a",
            "fra01-ips-01/filter-1a-1b",
            "fra01-ips-01/out/1b",
            "fra01-fgt-01/in/port1",
            "fra01-fgt-01/vrf",
            "fra01-fgt-01/zone-src",
            "fra01-fgt-01/session-lookup",
            "fra01-fgt-01/dnat",
            "fra01-fgt-01/route",
            "fra01-fgt-01/zone-dst",
            "fra01-fgt-01/policy",
            "fra01-fgt-01/snat",
            "fra01-fgt-01/session-commit",
            "fra01-fgt-01/nexthop",
            "fra01-fgt-01/out/port2",
        ]
    );
    let lookup = step(&rb[0].steps, &f(FGT, "session-lookup"));
    assert_eq!(lookup.reason.code, ReasonCode::SessionMatched);
    assert!(lookup.reason.detail.starts_with("session 0, reply"));
    let pol = step(&rb[0].steps, &f(FGT, "policy"));
    assert_eq!(pol.reason.code, ReasonCode::SessionMatched);
    let end = rb[0].packets.witness().unwrap();
    assert_eq!(end.current.src_ip, FieldValue::Known(ip("10.20.0.53")));
    assert_eq!(end.current.src_port, FieldValue::Known(53));
    assert_eq!(end.current.dst_ip, FieldValue::Known(ip("172.31.10.20")));
    assert_eq!(end.current.dst_port, FieldValue::Known(40000));
    // The original request of the reply is the un-NATed reply correlated to the forward request.
    assert_eq!(end.original.src_ip, FieldValue::Known(ip("10.20.0.53")));
    assert_eq!(end.original.dst_ip, FieldValue::Known(ip("172.31.10.20")));
}

#[test]
fn guest_to_dns_on_tcp_80_is_denied_by_the_default_action() {
    let twin = mini_enterprise(MiniOpts::default()).build().unwrap();
    let a = run(
        &twin,
        "guest-client",
        tcp("172.31.10.20", 40000, "10.20.0.53", 80),
    );
    let Some(Verdict::Drop(r)) = a.verdict() else {
        panic!("{:?}", a.summary)
    };
    assert_eq!(r.code, ReasonCode::Denied);
    assert!(r.detail.contains("default action"), "{r:?}");
    let b = &a.branches().next().unwrap();
    assert_eq!(
        b.steps.last().unwrap().function.as_str(),
        "fra01-fgt-01/policy"
    );
    assert!(a.replies.is_empty());
}

#[test]
fn corp_to_guest_on_telnet_is_blocked_by_the_inline_ips() {
    let twin = mini_enterprise(MiniOpts::default()).build().unwrap();
    let a = run(
        &twin,
        "fra01-dns",
        tcp("10.20.0.53", 50000, "172.31.10.20", 23),
    );
    let Some(Verdict::Drop(r)) = a.verdict() else {
        panic!("{:?}", a.summary)
    };
    assert_eq!(r.code, ReasonCode::Denied);
    assert!(r.detail.contains("1a-block-telnet"), "{r:?}");
    let last = a
        .branches()
        .next()
        .unwrap()
        .steps
        .last()
        .unwrap()
        .function
        .to_string();
    assert_eq!(last, "fra01-ips-01/filter-1a-1b");
}

#[test]
fn corp_to_guest_on_ssh_passes_and_the_reply_uses_the_session() {
    let twin = mini_enterprise(MiniOpts::default()).build().unwrap();
    let a = run(
        &twin,
        "fra01-dns",
        tcp("10.20.0.53", 50000, "172.31.10.20", 22),
    );
    assert_eq!(*a.verdict().unwrap(), deliver("guest-client"));
    let b = &a.branches().next().unwrap();
    let pol = step(&b.steps, &f(FGT, "policy"));
    assert!(pol.reason.detail.contains("corp-to-guest-mgmt"));
    assert_eq!(
        step(&b.steps, &f(FGT, "snat")).reason.code,
        ReasonCode::NotTranslated
    );

    let r = a.reply_of(0).expect("reply ran");
    assert_eq!(*r.verdict().unwrap(), deliver("fra01-dns"));
    let rb = &r.branches().next().unwrap();
    assert_eq!(
        step(&rb.steps, &f(FGT, "session-lookup")).reason.code,
        ReasonCode::SessionMatched
    );
    // The reply passes the policy by the session; no policy rule permits
    // guest to corp on these ports.
    assert_eq!(
        step(&rb.steps, &f(FGT, "policy")).reason.code,
        ReasonCode::SessionMatched
    );
}

#[test]
fn an_unstated_source_port_against_a_rule_that_reads_it_is_unknown() {
    let twin = mini_enterprise(MiniOpts::default()).build().unwrap();
    // The request states no source port.
    let h = Header::request(ip("172.31.10.20"), ip("10.20.0.53"), PROTO_UDP).with_dst_port(53);
    let a = run(&twin, "guest-client", h.clone());
    let Some(Verdict::Unknown(r)) = a.verdict() else {
        panic!("{:?}", a.summary)
    };
    assert_eq!(r.code, ReasonCode::MatchUnknown);
    assert!(r.detail.contains("unstated fields"), "{r:?}");
    // The branches are exact: the low source ports are denied by the rule
    // that reads the port, and the other ports are delivered.
    let denied = a
        .branches()
        .find(|b| reason_code(b.verdict) == Some(ReasonCode::Denied))
        .expect("a denied branch");
    let Verdict::Drop(d) = denied.verdict else {
        unreachable!()
    };
    assert!(d.detail.contains("1b-block-low-source-port"), "{d:?}");
    // The set query gives the 2 parts.
    let set = run_set(&twin, h);
    assert_eq!(set.summary.len(), 2, "{:?}", set.summary);
    assert!(
        set.summary
            .iter()
            .any(|p| p.summary.verdict() == Some(&deliver("fra01-dns")))
    );
    for (lo, hi) in [(0, 1023), (1024, 65535)] {
        let cell = rsim_core::PacketSet::from_spec(
            set.input.arena(),
            &rsim_core::SetSpec {
                src_port: Some(vec![(lo, hi)]),
                ..Default::default()
            },
        )
        .intersect(&set.input);
        assert!(!cell.is_empty());
        let p = set
            .summary
            .iter()
            .find(|p| p.packets == cell)
            .expect("exact source port partition");
        if lo == 0 {
            assert!(
                matches!(p.summary.verdict(),Some(Verdict::Drop(r)) if r.code==ReasonCode::Denied)
            );
        } else {
            assert_eq!(p.summary.verdict(), Some(&deliver("fra01-dns")));
        }
        let b = a
            .branches()
            .find(|b| b.packets.project_original().copy_to(set.input.arena()) == cell)
            .unwrap();
        assert_eq!(Some(b.verdict), p.summary.verdict());
    }
    // A stated high port does not match the rule, and a stated low port does.
    let high = run(
        &twin,
        "guest-client",
        udp("172.31.10.20", 40000, "10.20.0.53", 53),
    );
    assert_eq!(*high.verdict().unwrap(), deliver("fra01-dns"));
    let low = run(
        &twin,
        "guest-client",
        udp("172.31.10.20", 123, "10.20.0.53", 53),
    );
    assert_eq!(
        reason_code(low.verdict().unwrap()),
        Some(ReasonCode::Denied)
    );
}

#[test]
fn an_unhandled_policy_rule_makes_only_the_affected_packets_unknown() {
    let twin = mini_enterprise(MiniOpts {
        unhandled_policy_rule: true,
        ..MiniOpts::default()
    })
    .build()
    .unwrap();
    // Rule 1 matches before the unhandled rule, so the answer stays.
    let dns = run(
        &twin,
        "guest-client",
        udp("172.31.10.20", 40000, "10.20.0.53", 53),
    );
    assert_eq!(*dns.verdict().unwrap(), deliver("fra01-dns"));
    // Packets that reach the unhandled rule are unknown, with its span.
    let web = run(
        &twin,
        "guest-client",
        tcp("172.31.10.20", 40000, "10.20.0.53", 80),
    );
    let Some(Verdict::Unknown(r)) = web.verdict() else {
        panic!("{:?}", web.summary)
    };
    assert_eq!(r.code, ReasonCode::UnhandledStanza);
    let last = *web.branches().next().unwrap().steps.last().unwrap();
    assert!(
        last.provenance
            .contains(&SourceSpan::new("fra01-fgt-01.conf", 110, 118))
    );
}

#[test]
fn a_missing_context_provider_is_a_build_error() {
    let errors = mini_enterprise(MiniOpts {
        skip_dst_zone: true,
        ..MiniOpts::default()
    })
    .build()
    .expect_err("the policy needs the destination zone");
    assert_eq!(
        errors,
        vec![BuildError::MissingContext {
            function: fid("fra01-fgt-01/policy"),
            attribute: rsim_core::ContextAttr::DstZone,
            via: Some(fid("fra01-fgt-01/route")),
        }]
    );
}

#[test]
fn destination_nat_at_the_edge_and_the_reply_restores_the_public_address() {
    let twin = edge_dnat(EdgeOpts::default()).build().unwrap();
    let a = run(
        &twin,
        "client",
        tcp("198.51.100.7", 51000, "203.0.113.10", 443),
    );
    assert_eq!(*a.verdict().unwrap(), deliver("server"));
    let b = &a.branches().next().unwrap();
    let dnat = step(&b.steps, "edge-01/dnat");
    assert_eq!(dnat.reason.code, ReasonCode::Translated);
    let w = dnat.output.witness().unwrap();
    assert_eq!(w.current.dst_ip, FieldValue::Known(ip("10.20.0.11")));
    assert_eq!(w.current.dst_port, FieldValue::Known(8443));
    assert_eq!(w.original.dst_ip, FieldValue::Known(ip("203.0.113.10")));
    assert_eq!(w.original.dst_port, FieldValue::Known(443));
    // The ACL reads the translated header.
    assert!(
        step(&b.steps, "edge-01/acl")
            .reason
            .detail
            .contains("allow-web")
    );

    // Delay: the link to the server is known, the functions are not, so the
    // total is a lower bound with the missing components listed.
    assert_eq!(b.delay.known_ns(), 50_000);
    assert!(b.delay.is_lower_bound());
    assert_eq!(b.delay.missing().len(), b.steps.len() + 1);
    let last = b.steps.last().unwrap();
    assert!(
        b.delay
            .missing()
            .contains(&rsim_core::DelayGap::Queueing(last.function.clone()))
    );

    let r = a.reply_of(0).expect("reply ran");
    assert_eq!(*r.verdict().unwrap(), deliver("client"));
    let rb = &r.branches().next().unwrap();
    let end = rb.packets.witness().unwrap();
    assert_eq!(end.current.src_ip, FieldValue::Known(ip("203.0.113.10")));
    assert_eq!(end.current.src_port, FieldValue::Known(443));
    assert_eq!(end.current.dst_ip, FieldValue::Known(ip("198.51.100.7")));
    assert_eq!(rb.delay.known_ns(), 2_000_000);
}

#[test]
fn no_route_and_null_route_are_drops() {
    let twin = edge_dnat(EdgeOpts::default()).build().unwrap();
    for (dst, code) in [
        ("8.8.8.8", ReasonCode::NoRoute),
        ("192.0.2.5", ReasonCode::NullRoute),
    ] {
        let a = run(&twin, "server", tcp("10.20.0.11", 8443, dst, 443));
        assert!(matches!(a.verdict(),Some(Verdict::Drop(r)) if r.code==code));
        assert_eq!(a.branch_count(), 1);
        assert_eq!(
            a.branches()
                .next()
                .unwrap()
                .steps
                .last()
                .unwrap()
                .function
                .as_str(),
            "edge-01/route"
        );
        assert!(a.replies.is_empty());
    }
    let routed = run(
        &twin,
        "server",
        tcp("10.20.0.11", 8443, "198.51.100.7", 443),
    );
    assert_eq!(routed.verdict(), Some(&deliver("client")));
}

#[test]
fn two_owners_of_one_address_are_unknown_and_named() {
    let twin = edge_dnat(EdgeOpts {
        duplicate_owner: true,
    })
    .build()
    .unwrap();
    let a = run(
        &twin,
        "client",
        tcp("198.51.100.7", 51000, "203.0.113.10", 443),
    );
    let Some(Verdict::Unknown(r)) = a.verdict() else {
        panic!("{:?}", a.summary)
    };
    assert_eq!(r.code, ReasonCode::AmbiguousOwner);
    assert!(r.detail.contains("server, server-clone"), "{r:?}");
}

#[test]
fn equal_cost_paths_are_shown_one_by_one() {
    crate::cases::check!(
        equal_cost_paths_are_shown_one_by_one_case,
        the_ecmp_paths_with_the_same_delivered_packets_share_1_reply,
    );
}

fn equal_cost_paths_are_shown_one_by_one_case() {
    let twin = ecmp().build().unwrap();
    let ssh = tcp("10.1.0.10", 40000, "10.4.0.10", 22);
    let a = run(&twin, "client", ssh);
    assert_eq!(
        a.single_summary(),
        Some(&Summary::DependsOnPath(
            [
                rsim_core::VerdictKind::Drop,
                rsim_core::VerdictKind::Deliver
            ]
            .into()
        ))
    );

    // The trace names each path with its result, in the fixed order.
    let br: Vec<_> = a.branches().collect();
    assert_eq!(br.len(), 2);
    let alt = |i: usize| {
        br[i]
            .steps
            .iter()
            .find_map(|s| s.alternative.clone())
            .unwrap()
    };
    assert_eq!((alt(0).index, alt(0).count), (0, 2));
    assert_eq!(alt(0).label, "via 10.12.0.2 on eth1");
    assert_eq!(alt(1).label, "via 10.13.0.3 on eth2");
    assert_eq!((alt(1).index, alt(1).count), (1, 2));
    assert!(matches!(br[1].verdict, Verdict::Drop(_)));
    assert_eq!(br[1].steps.last().unwrap().function.as_str(), "r3/acl");
    assert_eq!(br[0].verdict, &deliver("server"));
    assert_eq!(reason_code(br[1].verdict), Some(ReasonCode::Denied));

    // Web traffic is delivered on both paths.
    let web = tcp("10.1.0.10", 40000, "10.4.0.10", 80);
    assert_eq!(
        run(&twin, "client", web).single_summary(),
        Some(&Summary::Same(deliver("server")))
    );
}

fn the_ecmp_paths_with_the_same_delivered_packets_share_1_reply() {
    let twin = ecmp().build().unwrap();
    let a = run(&twin, "client", tcp("10.1.0.10", 40000, "10.4.0.10", 80));
    let replies: Vec<_> = a.forward_replies().collect();
    let ran: Vec<&std::sync::Arc<Answer>> = replies
        .iter()
        .map(|(_, r)| match r {
            rsim_engine::ReplyResult::Ran(x) => x,
            rsim_engine::ReplyResult::NotRun(why) => panic!("{why}"),
        })
        .collect();
    assert_eq!(replies.iter().map(|(i, _)| *i).collect::<Vec<_>>(), [0, 1]);
    assert!(std::sync::Arc::ptr_eq(ran[0], ran[1]));
}

#[test]
fn a_query_past_the_branch_limit_ends_as_unknown_with_the_reason_step_budget() {
    let twin = ecmp().build().unwrap();
    let q = Query::path(&twin, &tcp("10.1.0.10", 40000, "10.4.0.10", 80));
    let with_limit = |max_branches| {
        let opts = ExecOptions {
            max_branches,
            ..ExecOptions::default()
        };
        Executor::with_options(&twin, opts).run(&q).unwrap()
    };
    let a = with_limit(0);
    let Some(Verdict::Unknown(r)) = a.verdict() else {
        panic!("{:?}", a.summary)
    };
    assert_eq!(r.code, ReasonCode::StepBudget);
    assert!(r.detail.contains("branch limit 0"), "{r:?}");

    // One initial walk plus the second ECMP member cost two branches.
    // The shared return walk starts at three, and r4 lacks a route back.
    let low = with_limit(1);
    assert!(
        low.branches()
            .any(|b| matches!(b.verdict,Verdict::Unknown(r) if r.code==ReasonCode::StepBudget))
    );
    for limit in [2, 3, 4, 100] {
        let a = with_limit(limit);
        assert_eq!(a.branch_count(), 2);
        assert_eq!(a.verdict(), Some(&deliver("server")));
        assert_eq!(a.replies.len(), 1);
        for i in [0, 1] {
            let reply = a.reply_of(i).unwrap();
            if limit == 2 {
                assert!(
                    matches!(reply.verdict(),Some(Verdict::Unknown(r)) if r.code==ReasonCode::StepBudget && r.detail=="branch limit 2 reached")
                );
            } else {
                assert!(
                    matches!(reply.verdict(),Some(Verdict::Drop(r)) if r.code==ReasonCode::NoRoute)
                );
                assert_eq!(
                    reply
                        .branches()
                        .next()
                        .unwrap()
                        .steps
                        .last()
                        .unwrap()
                        .function
                        .as_str(),
                    "r4/route"
                );
            }
        }
    }
}

#[test]
fn a_routing_loop_is_a_drop_with_reason_loop() {
    let twin = routing_loop().build().unwrap();
    let a = run(&twin, "client", tcp("10.1.0.10", 40000, "10.9.0.1", 80));
    assert!(
        matches!(a.verdict(),Some(Verdict::Drop(r)) if r.code==ReasonCode::Loop && r.detail.contains("r2/vrf"))
    );
    let b = &a.branches().next().unwrap();
    let ingresses: Vec<String> = b
        .steps
        .iter()
        .filter(|s| s.kind == rsim_core::FunctionKind::Ingress)
        .map(|s| s.function.to_string())
        .collect();
    // The second arrival at r2 eth1 has a different context at its input
    // (r1 had received the packets on eth1, not on eth0), so it is not a
    // loop. After the ingress of r2, the context is the same as on the first
    // visit, so the full state at r2/vrf repeats: that is the loop.
    assert_eq!(
        ingresses,
        ["r1/in/eth0", "r2/in/eth1", "r1/in/eth1", "r2/in/eth1"]
    );
    let last = *b.steps.last().unwrap();
    assert_eq!(last.outcome, rsim_core::Outcome::Forward(fid("r2/vrf")));
}

#[test]
fn a_second_visit_with_a_different_header_is_not_a_loop() {
    let twin = hairpin().build().unwrap();
    let a = run(&twin, "client", tcp("10.1.0.10", 40000, "10.9.0.10", 80));
    assert_eq!(*a.verdict().unwrap(), deliver("server"));
    let b = &a.branches().next().unwrap();
    let r1_routes = b
        .steps
        .iter()
        .filter(|s| s.function.as_str() == "r1/route")
        .count();
    assert_eq!(r1_routes, 2);
}

#[test]
fn a_later_fragment_has_no_ports_and_does_not_match_a_port_rule() {
    let twin = edge_dnat(EdgeOpts::default()).build().unwrap();
    let h = Header::request(ip("198.51.100.7"), ip("203.0.113.10"), PROTO_TCP).as_later_fragment();
    let a = run(&twin, "client", h);
    // The DNAT rule reads the destination port, which is absent, so the rule
    // does not match. The packet goes to the edge itself and the ACL denies it.
    let b = &a.branches().next().unwrap();
    assert_eq!(
        step(&b.steps, "edge-01/dnat").reason.code,
        ReasonCode::NotTranslated
    );
    assert!(matches!(a.verdict(),Some(Verdict::Drop(r)) if r.code==ReasonCode::Denied));
    assert_eq!(b.steps.last().unwrap().function.as_str(), "edge-01/acl");
    let nat = step(&b.steps, "edge-01/dnat");
    assert_eq!(nat.input, nat.output);
    assert!(a.replies.is_empty());
}

#[test]
fn twin_lists_devices_and_endpoints_in_identifier_order() {
    let twin = mini_enterprise(MiniOpts {
        reverse_insertion: true,
        ..MiniOpts::default()
    })
    .build()
    .unwrap();
    let devices: Vec<String> = twin.devices().iter().map(|d| d.to_string()).collect();
    assert_eq!(devices, ["fra01-core-01", "fra01-fgt-01", "fra01-ips-01"]);
    let endpoints: Vec<String> = twin.endpoints().map(|e| e.id.to_string()).collect();
    assert_eq!(endpoints, ["fra01-dns", "guest-client"]);
}

/// The walk of a query as a DAG: shared subtrees, the branch limit and the
/// branch count.
mod dag {
    use rsim_core::{
        Alternative, AlternativeKind, Branch, Context, ContextAttr, Dependency, Destination,
        DeviceId, EndpointId, FlowState, FunctionId, FunctionKind, HeaderField, InterfaceId,
        NetFunction, Outcome, PacketSet, Reason, ReasonCode, SourceSpan, Verdict, VerdictKind,
    };
    use rsim_engine::{
        Answer, AttachmentKind, AttachmentRecord, ExecOptions, Executor, Query, ReplyResult,
        RunBody, Summary, Sweep, Twin, TwinBuilder,
    };
    use rsim_functions::Meta;
    use rsim_topologies::*;

    /// Sends its input with no change of the context to each successor as the
    /// alternatives of 1 choice, to its 1 successor, or, with no successor, to
    /// its device.
    #[derive(Debug, PartialEq)]
    struct Fan {
        meta: Meta,
        next: Vec<FunctionId>,
        ingress: Option<InterfaceId>,
    }

    impl NetFunction for Fan {
        fn same(&self, other: &dyn NetFunction) -> bool {
            rsim_core::same(self, other)
        }
        fn id(&self) -> &FunctionId {
            &self.meta.id
        }
        fn kind(&self) -> FunctionKind {
            FunctionKind::VrfSelection
        }
        fn device(&self) -> Option<&DeviceId> {
            Some(&self.meta.device)
        }
        fn ingress_interface(&self) -> Option<&InterfaceId> {
            self.ingress.as_ref()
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
            self.next.clone()
        }
        fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
            let forward = |next: &FunctionId| {
                self.meta.forward(
                    input.clone(),
                    next,
                    ReasonCode::Passed,
                    "",
                    ctx.clone(),
                    state,
                )
            };
            match self.next.as_slice() {
                [] => vec![self.meta.branch(
                    input.clone(),
                    Outcome::Deliver(Destination::Device(self.meta.device.clone())),
                    Reason::new(ReasonCode::Passed, "delivered"),
                    ctx.clone(),
                    state,
                )],
                [one] => vec![forward(one)],
                many => many
                    .iter()
                    .enumerate()
                    .map(|(i, next)| {
                        forward(next).with_alternative(Alternative {
                            kind: AlternativeKind::Choice,
                            choice: self.meta.id.clone(),
                            key: "".into(),
                            index: u32::try_from(i).unwrap(),
                            count: u32::try_from(many.len()).unwrap(),
                            label: format!("via {next}"),
                        })
                    })
                    .collect(),
            }
        }
    }

    /// A chain of `n` diamonds on the device r1: `s{i}` sends its input to
    /// `a{i}` and `b{i}`, both send it to `s{i+1}`, and `s{n}` delivers it. The
    /// walk has `2^n` paths.
    fn diamonds(n: usize) -> Twin {
        diamonds_builder(n).build().unwrap()
    }

    fn diamonds_builder(n: usize) -> TwinBuilder {
        let profile = generic_router();
        let f = |id: String, next: Vec<String>| Fan {
            meta: Meta::new(id.as_str(), "r1", &profile),
            next: next
                .into_iter()
                .map(|s| FunctionId::new(s.as_str()))
                .collect(),
            ingress: None,
        };
        let mut b = TwinBuilder::new();
        for i in 0..n {
            let mut s = f(format!("s{i}"), vec![format!("a{i}"), format!("b{i}")]);
            if i == 0 {
                s.ingress = Some(InterfaceId::new("eth0"));
            }
            b.add(s);
            b.add(f(format!("a{i}"), vec![format!("s{}", i + 1)]));
            b.add(f(format!("b{i}"), vec![format!("s{}", i + 1)]));
        }
        b.add(f(format!("s{n}"), Vec::new()));
        b
    }

    /// The chain of 10 diamonds, built once for the tests.
    fn diamonds_10() -> &'static Twin {
        static TWIN: std::sync::OnceLock<Twin> = std::sync::OnceLock::new();
        TWIN.get_or_init(|| diamonds(10))
    }

    fn run(twin: &Twin, opts: ExecOptions) -> Answer {
        let q = Query::path(twin, &tcp("192.0.2.1", 40000, "198.51.100.1", 80))
            .with_ingress("r1", "eth0")
            .without_reply();
        Executor::with_options(twin, opts).run(&q).unwrap()
    }

    /// The number of function applications of the walk with the id `f`.
    fn applications(a: &Answer, f: &str) -> usize {
        let RunBody::Walked(nodes) = &a.runs[0].body else {
            panic!("the run has no walk")
        };
        nodes.iter().filter(|n| n.function.as_str() == f).count()
    }

    fn delivered() -> Summary {
        Summary::Same(Verdict::Deliver(Destination::Device(DeviceId::new("r1"))))
    }

    #[test]
    fn evidence_walk_visits_each_diamond_edge_once() {
        for n in [1, 5, 25] {
            let a = run(&diamonds(n), ExecOptions::default());
            assert_eq!(a.branch_count(), 1 << n);
            if n == 1 {
                assert_eq!(a.single_summary(), Some(&delivered()));
                assert_eq!(applications(&a, "s1"), 1);
                let RunBody::Walked(nodes) = &a.runs[0].body else {
                    panic!("the run has no walk")
                };
                assert_eq!(nodes.len(), 4);
                assert_eq!(a.runs[0].branch_count(), 2);
                assert_eq!(a.branches().count(), 2);
            }
            let mut visits = 0;
            let mut functions = std::collections::BTreeSet::new();
            a.visit_steps(|s| {
                visits += 1;
                functions.insert(s.function.clone());
            });
            assert_eq!(visits, 4 * n + 1);
            assert_eq!(functions.len(), 3 * n + 1);
            if n < 10 {
                let expanded = a
                    .branches()
                    .flat_map(|b| b.steps)
                    .map(|s| s.function.clone())
                    .collect::<std::collections::BTreeSet<_>>();
                assert_eq!(functions, expanded);
            }
            assert!(a.first_end(VerdictKind::Deliver).is_some());
            assert!(a.first_end(VerdictKind::Drop).is_none());
        }
    }

    #[test]
    fn a_chain_of_diamonds_follows_a_number_of_branches_linear_in_its_length() {
        let n = 30;
        let twin = diamonds(n);
        // The walk follows 1 branch from the start and 1 more at each diamond.
        let limit = |max_branches| ExecOptions {
            max_branches,
            ..ExecOptions::default()
        };
        let a = run(&twin, limit(n + 1));
        assert_eq!(a.single_summary(), Some(&delivered()));
        let RunBody::Walked(nodes) = &a.runs[0].body else {
            panic!("the run has no walk")
        };
        assert_eq!(nodes.len(), 3 * n + 1);
        assert_eq!(a.runs[0].branch_count(), 1 << n);

        let a = run(&twin, limit(n));
        let kinds = [VerdictKind::Deliver, VerdictKind::Unknown];
        assert_eq!(
            a.single_summary(),
            Some(&Summary::DependsOnPath(kinds.into_iter().collect()))
        );
    }

    #[test]
    fn shared_reply_evidence_stays_linear_through_25_diamonds() {
        for stages in [1, 5, 10, 20, 25] {
            let twin = fan_stages(stages, 2).build().unwrap();
            let q = Query::path(&twin, &tcp("192.0.2.1", 40000, "198.51.100.1", 80))
                .with_ingress("r1", "eth0");
            let answer = Executor::new(&twin).run(&q).unwrap();
            let [reply] = answer.replies.as_slice() else {
                panic!("expected one shared reply")
            };
            let ReplyResult::Ran(reverse) = &reply.result else {
                panic!("missing reply")
            };
            for a in [&answer, reverse.as_ref()] {
                assert_eq!(a.branch_count(), 1 << stages);
                let mut visits = 0;
                let mut functions = std::collections::BTreeSet::new();
                a.visit_steps(|s| {
                    visits += 1;
                    functions.insert(s.function.clone());
                });
                assert_eq!(visits, 4 * stages + 1);
                assert_eq!(functions.len(), 3 * stages + 1);
                assert!(matches!(a.verdict(), Some(Verdict::Deliver(_))));
                if stages <= 5 {
                    let exhaustive = a
                        .branches()
                        .flat_map(|b| b.steps)
                        .map(|s| s.function.clone())
                        .collect::<std::collections::BTreeSet<_>>();
                    assert_eq!(functions, exhaustive);
                    assert!(a.branches().all(|b| Some(b.verdict) == a.verdict()));
                }
            }
        }
    }

    #[test]
    fn a_chain_of_20_diamonds_seeks_each_path_by_depth() {
        let twin = fan_stages(20, 2).build().unwrap();
        let q = Query::path(&twin, &tcp("192.0.2.1", 40000, "198.51.100.1", 80))
            .with_ingress("r1", "eth0");
        // The features `sweep-check` and `sweep-each-step` set another
        // default sweep. Exercise the product setting explicitly.
        let opts = ExecOptions {
            sweep: Sweep::Grown(Sweep::THRESHOLD),
            ..ExecOptions::default()
        };
        let a = Executor::with_options(&twin, opts).run(&q).unwrap();
        let host = Verdict::Deliver(Destination::Endpoint(EndpointId::new("host")));
        assert_eq!(a.verdict(), Some(&host));
        let by_default = Executor::new(&twin).run(&q).unwrap();
        assert_eq!(by_default.verdict(), Some(&host));
        assert_eq!(by_default.branch_count(), 1 << 20);
        let RunBody::Walked(nodes) = &a.runs[0].body else {
            panic!("the run has no walk")
        };
        assert_eq!(nodes.len(), 3 * 20 + 1);
        assert_eq!(a.branch_count(), 1 << 20);
        let [reply] = a.replies.as_slice() else {
            panic!("{} replies", a.replies.len())
        };
        let ReplyResult::Ran(r) = &reply.result else {
            panic!("{:?}", reply.result)
        };
        assert_eq!(r.verdict(), Some(&host));
        assert_eq!(r.branch_count(), 1 << 20);
        for result in [&a, r.as_ref(), &by_default] {
            let mut visits = 0;
            result.visit_steps(|_| visits += 1);
            assert_eq!(visits, 4 * 20 + 1);
            let index = result.branch_index();
            assert_eq!(index.checked_branch_count(), Some(1 << 20));
            for rank in [0, 1, 2, 1023, 1 << 19, (1 << 20) - 1] {
                let (selected, examined) = index.get_with_work(rank).unwrap();
                assert_eq!(selected.steps.len(), 2 * 20 + 1);
                assert!(
                    examined <= 2 * selected.steps.len(),
                    "rank {rank} examined {examined} edges"
                );
                assert_eq!(selected, result.branch_at(rank).unwrap());
            }
            assert!(index.get(1 << 20).is_none());
        }
        let last = a.branches().nth(1023).unwrap();
        assert_eq!(last.index, 1023);
        assert_eq!(a.reply_for(&last), Some(&reply.result));
        assert_eq!(
            a.forward_replies()
                .take(3)
                .map(|(i, _)| i)
                .collect::<Vec<_>>(),
            [0, 1, 2]
        );
    }

    #[test]
    fn three_stages_of_8_way_ecmp_with_replies_deliver_on_each_of_their_512_paths() {
        let twin = fan_stages(3, 8).build().unwrap();
        let q = Query::path(&twin, &tcp("192.0.2.1", 40000, "198.51.100.1", 80))
            .with_ingress("r1", "eth0");
        let a = Executor::new(&twin).run(&q).unwrap();
        let host = Verdict::Deliver(Destination::Endpoint(EndpointId::new("host")));
        assert_eq!(a.verdict(), Some(&host));
        assert_eq!(a.branch_count(), 512);
        assert!(a.branches().all(|b| b.verdict == &host));
        assert_eq!(a.forward_replies().count(), 512);
        let [reply] = a.replies.as_slice() else {
            panic!("{} replies", a.replies.len())
        };
        let ReplyResult::Ran(r) = &reply.result else {
            panic!("{:?}", reply.result)
        };
        assert_eq!(r.verdict(), Some(&host));
        assert_eq!(r.branch_count(), 512);
        assert!(r.branches().all(|b| b.verdict == &host));
    }

    #[derive(Debug, PartialEq)]
    struct Fork {
        meta: Meta,
        ingress: Option<InterfaceId>,
        bind: bool,
    }

    impl NetFunction for Fork {
        fn id(&self) -> &FunctionId {
            &self.meta.id
        }
        fn kind(&self) -> FunctionKind {
            match self.id().as_str() {
                "copies" => FunctionKind::Flood,
                "deliver" => FunctionKind::Egress,
                _ => FunctionKind::VrfSelection,
            }
        }
        fn device(&self) -> Option<&DeviceId> {
            Some(&self.meta.device)
        }
        fn ingress_interface(&self) -> Option<&InterfaceId> {
            self.ingress.as_ref()
        }
        fn same(&self, other: &dyn NetFunction) -> bool {
            rsim_core::same(self, other)
        }
        fn requires(&self) -> Vec<ContextAttr> {
            vec![]
        }
        fn provides(&self) -> Vec<ContextAttr> {
            if self.id().as_str() == "deliver" {
                vec![ContextAttr::Device, ContextAttr::EgressInterface]
            } else {
                vec![]
            }
        }
        fn reads(&self) -> Vec<Dependency> {
            vec![]
        }
        fn qos_reads(&self) -> Vec<HeaderField> {
            vec![]
        }
        fn qos_writes(&self) -> Vec<HeaderField> {
            vec![]
        }
        fn provenance(&self) -> &[SourceSpan] {
            &[]
        }
        fn successors(&self) -> Vec<FunctionId> {
            match self.id().as_str() {
                "choose" => vec![fid("left"), fid("right")],
                "left" | "right" => vec![fid("copies")],
                "copies" => vec![fid("deliver"), fid("unknown")],
                _ => vec![],
            }
        }
        fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
            let id = self.id().as_str();
            if id == "deliver" {
                let mut out = ctx.clone();
                out.device = rsim_core::Attr::Known(self.meta.device.clone());
                out.egress_interface = rsim_core::Attr::Known(InterfaceId::new("out"));
                return vec![self.meta.branch(
                    input.clone(),
                    Outcome::Deliver(Destination::Endpoint(EndpointId::new("server"))),
                    Reason::new(ReasonCode::Passed, "delivered"),
                    out,
                    state,
                )];
            }
            if id == "return" {
                return vec![
                    self.meta
                        .branch(
                            input.clone(),
                            Outcome::Deliver(Destination::Device(self.meta.device.clone())),
                            Reason::new(ReasonCode::Passed, "received"),
                            ctx.clone(),
                            state,
                        )
                        .with_assumption("the return link is up"),
                ];
            }
            if id == "unknown" {
                return vec![self.meta.unknown(
                    input.clone(),
                    ReasonCode::IncompleteTable,
                    "missing",
                    ctx,
                    state,
                )];
            }
            self.successors()
                .into_iter()
                .zip(0_u32..)
                .map(|(next, index)| {
                    let mut b = self.meta.forward(
                        input.clone(),
                        &next,
                        ReasonCode::Passed,
                        "",
                        ctx.clone(),
                        state,
                    );
                    match id {
                        "choose" => {
                            b.alternative = Some(Alternative {
                                kind: AlternativeKind::Choice,
                                choice: self.id().clone(),
                                key: "".into(),
                                index,
                                count: 2,
                                label: next.to_string(),
                            });
                        }
                        "copies" => {
                            b.flood_copy = Some(rsim_core::FloodCopy {
                                flood: self.id().clone(),
                                key: "".into(),
                                index,
                                count: 2,
                                port: rsim_core::PortId::new(next.as_str()),
                            });
                        }
                        "right" if self.bind => {
                            let (entry_flow, commit_flow) = input.session_binding(input);
                            b.state = state
                                .with_session(
                                    &self.meta.device,
                                    rsim_core::Session {
                                        entry_flow,
                                        commit_flow,
                                        translated: false,
                                        vrf: None,
                                        ingress_interface: None,
                                        created_by: self.id().clone(),
                                    },
                                )
                                .0;
                        }
                        _ => {}
                    }
                    b
                })
                .collect()
        }
    }

    // Expand the small fixture literally, without a memo table or summary
    // reduction. Each child owns its own history, headers, context and state.
    fn expand_fork(
        twin: &Twin,
        at: &FunctionId,
        history: &[FunctionId],
        input: &PacketSet,
        ctx: &Context,
        state: &FlowState,
        leaves: &mut Vec<(Vec<FunctionId>, Branch)>,
    ) {
        assert!(!history.contains(at));
        for child in twin.function(at).unwrap().apply(input, ctx, state) {
            let mut path = history.to_vec();
            path.push(at.clone());
            if let Outcome::Forward(next) = &child.outcome {
                expand_fork(
                    twin,
                    next,
                    &path,
                    &child.packets,
                    &child.ctx,
                    &child.state,
                    leaves,
                );
            } else {
                leaves.push((path, child));
            }
        }
    }

    #[test]
    fn shared_flood_and_return_keep_branch_state_and_both_originals() {
        for bind in [false, true] {
            let mut builder = TwinBuilder::new();
            for id in ["choose", "left", "right", "copies", "deliver", "unknown"] {
                builder.add(Fork {
                    meta: Meta::new(id, "r1", &generic_router()),
                    ingress: (id == "choose").then(|| InterfaceId::new("in")),
                    bind,
                });
            }
            builder.add(Fork {
                meta: Meta::new("return", "r1", &generic_router()),
                ingress: Some(InterfaceId::new("out")),
                bind,
            });
            let twin = builder.build().unwrap();
            let arena = twin.arena(None);
            let one =
                |port| PacketSet::single(&arena, &tcp("192.0.2.1", port, "198.51.100.1", 443));
            let input = one(40000).union(&one(40001));
            let q = Query::set(input.clone()).with_ingress("r1", "in");
            let run = |opts| Executor::with_options(&twin, opts).run(&q).unwrap();
            let a = run(ExecOptions::default());
            let RunBody::Walked(nodes) = &a.runs[0].body else {
                panic!()
            };
            assert_eq!(nodes.len(), if bind { 9 } else { 6 });
            assert_eq!(
                nodes.iter().map(|n| n.edges.len()).sum::<usize>(),
                if bind { 12 } else { 8 }
            );
            assert_eq!(a.replies.len(), if bind { 2 } else { 1 });
            assert_eq!(
                a.single_summary(),
                Some(&Summary::SameKind(VerdictKind::Deliver))
            );
            let mut leaves = Vec::new();
            expand_fork(
                &twin,
                &fid("choose"),
                &[],
                &input,
                &Context::default(),
                &FlowState::new(),
                &mut leaves,
            );
            assert_eq!(leaves.len(), 4);
            for (i, b) in a.branches().enumerate() {
                let (history, leaf) = &leaves[i];
                assert!(b.steps.iter().map(|s| &s.function).eq(history));
                assert_eq!(b.ctx, &leaf.ctx);
                assert_eq!(b.state.copy_to(&arena), leaf.state);
                assert_eq!(b.packets.copy_to(&arena), leaf.packets);
                if let Outcome::Deliver(destination) = &leaf.outcome {
                    assert_eq!(b.verdict, &Verdict::Deliver(destination.clone()));
                    let reply = a.reply_of(i).unwrap();
                    let back = reply.branches().next().unwrap();
                    assert_eq!(back.packets.copy_to(&arena), leaf.packets.reply());
                    // The return inherits all request slots with their original
                    // keys. A later split on a reply must select the matching
                    // request port, even when both came through the same edge.
                    let saved = back.state.copy_to(&arena);
                    let mut expected = leaf.state.clone();
                    expected.start_reply();
                    assert_eq!(saved, expected);
                    let device = DeviceId::new("r1");
                    assert_eq!(saved.sessions(&device), leaf.state.sessions(&device));
                    if bind && i == 2 {
                        assert_eq!(saved.session_count(), 1);
                        for port in [40000, 40001] {
                            let request = one(port);
                            let subset = saved.for_branch(&request.reply());
                            let session = subset.session(&device, 0).unwrap();
                            let (entry, commit) = request.session_binding(&request);
                            assert_eq!(session.entry_flow, entry);
                            assert_eq!(session.commit_flow, commit);
                        }
                    } else {
                        assert_eq!(saved.session_count(), 0);
                    }
                    let assumption = back.steps[0].assumption.as_ref().unwrap();
                    assert!(assumption.contains("server sends the reply to r1 on out"));
                    assert!(assumption.contains("the return link is up"));
                } else {
                    assert_eq!(leaf.outcome, Outcome::Unknown);
                    assert_eq!(b.verdict.kind(), VerdictKind::Unknown);
                    assert!(
                        matches!(b.verdict,Verdict::Unknown(r) if r.code==ReasonCode::IncompleteTable)
                    );
                }
                let arm = if i < 2 { "left" } else { "right" };
                let end = if i % 2 == 0 { "deliver" } else { "unknown" };
                assert_eq!(
                    b.steps
                        .iter()
                        .map(|s| s.function.as_str())
                        .collect::<Vec<_>>(),
                    ["choose", arm, "copies", end]
                );
                assert_eq!(b.packets.copy_to(&arena), input);
                assert_eq!(a.reply_of(i).is_some(), i % 2 == 0);
            }
            assert_eq!(a.branch_count(), 4);
            let opts = ExecOptions {
                sweep: Sweep::Off,
                max_runs: 1,
                node_budget: None,
                ..Default::default()
            };
            let limit = run(opts).runs[0].input.arena().local_nodes();
            for n in [0, limit - 1, limit, limit + 1] {
                let result = run(ExecOptions {
                    node_budget: Some(n),
                    ..opts
                });
                assert_eq!(
                    result.single_summary().and_then(Summary::kind),
                    Some(if n < limit {
                        VerdictKind::Unknown
                    } else {
                        VerdictKind::Deliver
                    })
                );
                if n < limit {
                    assert!(result.branches().all(
                        |b| matches!(b.verdict,Verdict::Unknown(r) if r.code==ReasonCode::SetBudget)
                    ));
                }
            }
            for max_steps in [0, 3, 4, 5] {
                let result = run(ExecOptions {
                    max_steps,
                    ..Default::default()
                });
                assert_eq!(
                    result.single_summary().and_then(Summary::kind) == Some(VerdictKind::Deliver),
                    max_steps >= 4
                );
                if max_steps < 4 {
                    assert!(result.branches().all(|b|matches!(b.verdict,Verdict::Unknown(r) if r.code==ReasonCode::StepBudget)));
                    assert!(result.replies.is_empty());
                }
            }
            for max_runs in 0..=3 {
                let result = run(ExecOptions {
                    max_runs,
                    ..Default::default()
                });
                assert_eq!(
                    result
                        .replies
                        .iter()
                        .filter(|r| matches!(r.result, ReplyResult::Ran(_)))
                        .count(),
                    max_runs.min(a.replies.len())
                );
                for r in &result.replies {
                    if let ReplyResult::NotRun(why) = &r.result {
                        assert_eq!(why, &format!("reply run limit {max_runs} reached"));
                    }
                }
            }
            let needed = if bind { 6 } else { 4 };
            for max_branches in [0, needed - 1, needed, needed + 1] {
                let result = run(ExecOptions {
                    max_branches,
                    ..Default::default()
                });
                let returned = result
                    .replies
                    .iter()
                    .filter(|r| match &r.result {
                        ReplyResult::Ran(answer) => {
                            matches!(answer.verdict(), Some(Verdict::Deliver(_)))
                        }
                        ReplyResult::NotRun(_) => false,
                    })
                    .count();
                assert_eq!(returned == a.replies.len(), max_branches >= needed);
                if max_branches == needed - 1 {
                    let ReplyResult::Ran(last) = &result.replies.last().unwrap().result else {
                        panic!()
                    };
                    assert!(matches!(last.runs[0].body, RunBody::Ended(_)));
                    assert!(
                        matches!(last.verdict(),Some(Verdict::Unknown(r)) if r.code==ReasonCode::StepBudget)
                    );
                    assert_eq!(
                        last.runs[0].assumption.as_deref(),
                        Some("server sends the reply to r1 on out")
                    );
                }
            }
        }
    }

    #[test]
    fn a_session_number_is_local_to_a_device_and_must_cover_all_paths() {
        let mut answer = run(&diamonds(1), ExecOptions::default());
        let mark = |a: &mut Answer, index: usize, device: &str| {
            let RunBody::Walked(nodes) = &mut a.runs[0].body else {
                panic!()
            };
            let step = &mut nodes[0].edges[index].step;
            step.device = Some(DeviceId::new(device));
            step.reply_session = Some(0);
        };
        mark(&mut answer, 0, "r1");
        assert_eq!(answer.reply_session(), None);
        mark(&mut answer, 1, "r2");
        assert_eq!(answer.reply_session(), None);
        mark(&mut answer, 1, "r1");
        assert_eq!(answer.reply_session(), Some(0));
    }

    #[test]
    fn seeking_a_walk_skips_whole_subtrees_and_distinguishes_overflow() {
        let small = run(diamonds_10(), ExecOptions::default());
        let index = small.branch_index();
        assert_eq!(index.checked_branch_count(), Some(1024));
        assert_eq!(small.single_summary(), Some(&delivered()));
        let RunBody::Walked(nodes) = &small.runs[0].body else {
            panic!("the run has no walk")
        };
        assert_eq!(nodes.len(), 31);
        assert_eq!(small.runs[0].branch_count(), 1024);
        let delivered_verdict = Verdict::Deliver(Destination::Device(DeviceId::new("r1")));
        let mut n = 0;
        for b in small.branches() {
            assert_eq!(b.index, n);
            assert_eq!(b.verdict, &delivered_verdict);
            n += 1;

            let got = small.branch_at(b.index).unwrap();
            let selected = index.get(b.index).unwrap();
            assert_eq!(selected.steps, b.steps);
            assert_eq!(selected.end, b.end);
            assert_eq!(selected.index, b.index);
            assert_eq!(selected.delay, b.delay);
            assert_eq!(selected.mtu, b.mtu);
            assert_eq!(got.steps, b.steps);
            assert_eq!(got.end, b.end);
            assert_eq!(got.index, b.index);
        }
        assert_eq!(n, 1024);
        assert!(small.branch_at(1024).is_none());
        assert!(index.get(1024).is_none());
        let mut a = run(&diamonds(usize::BITS as usize), ExecOptions::default());
        assert_eq!(a.checked_branch_count(), None);
        assert_eq!(a.branch_at(usize::MAX).unwrap().index, usize::MAX);
        let index = a.branch_index();
        assert_eq!(index.checked_branch_count(), None);
        assert_eq!(
            index.get(usize::MAX).unwrap().steps,
            a.branch_at(usize::MAX).unwrap().steps
        );

        // A chain with two successors per node and a single end has 2^n walks.
        // Replacing one subtree at each fork with one end gives 1 + 2 + ... + 2^(n-1).
        let RunBody::Walked(nodes) = &mut a.runs[0].body else {
            panic!()
        };
        let term = nodes
            .iter()
            .flat_map(|n| &n.edges)
            .find(|e| e.end.is_some())
            .unwrap()
            .clone();
        let mut child = vec![term.clone()];
        let mut chain = Vec::new();
        for _ in 0..usize::BITS {
            let mut edge = term.clone();
            edge.next = Some(chain.len() + 1);
            edge.end = None;
            chain.push(rsim_engine::ExecNode {
                function: term.step.function.clone(),
                edges: vec![edge.clone(), edge, term.clone()],
            });
        }
        chain.last_mut().unwrap().edges = std::mem::take(&mut child);
        *nodes = chain;
        assert_eq!(a.checked_branch_count(), Some(usize::MAX));
        assert!(a.branch_at(usize::MAX).is_none());
        assert_eq!(a.branch_at(usize::MAX - 1).unwrap().steps.len(), 1);
        let index = a.branch_index();
        assert_eq!(index.checked_branch_count(), Some(usize::MAX));
        assert!(index.get(usize::MAX).is_none());
        assert_eq!(index.get(usize::MAX - 1).unwrap().steps.len(), 1);
    }

    #[test]
    fn the_branch_count_of_a_run_saturates() {
        let twin = diamonds(70);
        let a = run(&twin, ExecOptions::default());
        assert_eq!(a.single_summary(), Some(&delivered()));
        assert_eq!(a.runs[0].branch_count(), usize::MAX);
    }

    #[test]
    fn the_ends_of_steps_that_keep_the_context_share_its_arc() {
        let profile = generic_router();
        let mut b = TwinBuilder::new();
        b.add(Fan {
            meta: Meta::new("s0", "r1", &profile),
            next: vec![FunctionId::new("a0"), FunctionId::new("b0")],
            ingress: Some(InterfaceId::new("eth0")),
        });
        for id in ["a0", "b0"] {
            b.add(Fan {
                meta: Meta::new(id, "r1", &profile),
                next: Vec::new(),
                ingress: None,
            });
        }
        let twin = b.build().unwrap();
        let a = run(&twin, ExecOptions::default());
        let RunBody::Walked(nodes) = &a.runs[0].body else {
            panic!("the run has no walk")
        };
        let ends: Vec<&rsim_engine::End> = nodes
            .iter()
            .flat_map(|n| &n.edges)
            .filter_map(|e| e.end.as_ref())
            .collect();
        assert_eq!(ends.len(), 2);
        assert!(std::sync::Arc::ptr_eq(&ends[0].ctx, &ends[1].ctx));
        assert!(std::sync::Arc::ptr_eq(&ends[0].state, &ends[1].state));
    }

    #[test]
    fn the_branch_index_of_a_run_after_a_saturated_run_saturates() {
        let mut b = diamonds_builder(70);
        b.attachment(AttachmentRecord {
            address: ip("192.0.2.1"),
            device: DeviceId::new("r1"),
            interface: InterfaceId::new("eth0"),
            kind: AttachmentKind::Client,
            host: "client".into(),
            provenance: Vec::new(),
        });
        let twin = b.build().unwrap();
        let spec = rsim_core::SetSpec {
            src_ip: Some(vec!["192.0.2.0/31".parse().unwrap()]),
            ..rsim_core::SetSpec::default()
        };
        let q = Query::set(PacketSet::from_spec(&twin.arena(None), &spec)).without_reply();
        let a = Executor::new(&twin).run(&q).unwrap();
        let counts: Vec<usize> = a.runs.iter().map(rsim_engine::Run::branch_count).collect();
        assert_eq!(counts, [usize::MAX, 1]);
    }
}
