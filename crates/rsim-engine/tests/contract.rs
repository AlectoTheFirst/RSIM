//! Checks of the function contract and of edge cases of the functions.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rsim_core::{
    Alternative, AlternativeKind, Attr, Branch, BridgeDomainId, Context, ContextAttr, Delay,
    DeviceId, Encap, EndpointId, FieldValue, FlagsCond, FlowState, FunctionId, Header, InterfaceId,
    Match, NetFunction, NextHop, Outcome, PROTO_ICMP, PROTO_UDP, PacketSet, PortId, Prefix,
    PrefixTable, Reason, ReasonCode, Rewrite, RulePredicate, SessionMatch, SetArena, SourceSpan,
    TriePrefixTable, ValueCond, Verdict, ZoneId,
};
use rsim_engine::{
    BuildError, EdgeInterface, ExecOptions, Executor, Ingress, Query, Summary, TwinBuilder,
    check_contract, check_partition,
};
use rsim_functions::{
    AclMatch, Egress, EgressMode, ExitMark, FirewallPolicy, Meta, Neighbour, NextHopResolution,
    OverlaySelect, OverlayTunnel, PortIngress, Rule, RuleAction, StateAction, Tag, TunnelState,
    Unmatched, UnzonedInterface, VxlanDecap, ZoneLookup, ZoneRole,
};
use rsim_topologies::*;

fn single(arena: &Arc<SetArena>, h: Header) -> PacketSet {
    PacketSet::single(arena, &h)
}

fn branch(p: PacketSet) -> Branch {
    Branch::new(
        p,
        Outcome::Drop,
        Reason::new(ReasonCode::Denied, "test"),
        Context::default(),
        FlowState::new(),
        Delay::zero(),
    )
}

fn alt(b: Branch, i: u32) -> Branch {
    b.with_alternative(Alternative {
        kind: AlternativeKind::Choice,
        choice: fid("f"),
        key: "k".into(),
        index: i,
        count: 2,
        label: format!("alt {i}"),
    })
}

#[test]
fn the_partition_check_finds_lost_duplicated_and_unequal_packets() {
    let arena = SetArena::standalone();
    let a = single(&arena, udp("10.0.0.1", 1, "10.0.0.2", 53));
    let b = single(&arena, udp("10.0.0.1", 2, "10.0.0.2", 53));
    let input = a.union(&b);
    assert!(check_partition(&input, &[branch(a.clone()), branch(b.clone())]).is_ok());
    // A lost packet.
    assert!(check_partition(&input, &[branch(a.clone())]).is_err());
    // A duplicated packet.
    assert!(check_partition(&input, &[branch(input.clone()), branch(a.clone())]).is_err());
    // Alternatives of one choice with different packets.
    assert!(
        check_partition(
            &input,
            &[alt(branch(input.clone()), 0), alt(branch(a.clone()), 1)]
        )
        .is_err()
    );
    // Alternatives of one choice with the same packets.
    assert!(
        check_partition(
            &input,
            &[alt(branch(input.clone()), 0), alt(branch(input.clone()), 1)]
        )
        .is_ok()
    );
}

#[test]
fn two_owners_behind_one_link_are_two_owners() {
    let dev = Dev::new("r1", nxos());
    let mut table: TriePrefixTable<Vec<Neighbour>> = TriePrefixTable::new();
    let n = |owner: &str| Neighbour {
        interface: InterfaceId::new("eth1"),
        target: rsim_core::NeighbourTarget::Link,
        owner: owner.into(),
        mac: None,
        spans: Vec::new(),
        assumption: None,
    };
    table.insert(
        Prefix::host(ip("10.0.0.9")),
        vec![n("router-a"), n("router-b")],
    );
    let f = NextHopResolution {
        meta: dev.meta("nexthop", 1, 1),
        neighbours: table,
        complete: true,
        egress: BTreeMap::from([(InterfaceId::new("eth1"), fid("r1/out/eth1"))]),
        point_to_point: BTreeMap::new(),
    };
    let ctx = Context {
        egress_interface: Attr::Known(InterfaceId::new("eth1")),
        next_hop: Attr::Known(NextHop::Gateway(ip("10.0.0.9"))),
        ..Context::default()
    };
    let out = f.apply(
        &single(&SetArena::standalone(), udp("10.0.0.1", 1, "10.5.0.1", 53)),
        &ctx,
        &FlowState::new(),
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].outcome, Outcome::Unknown);
    assert_eq!(out[0].reason.code, ReasonCode::AmbiguousOwner);
    assert!(out[0].reason.detail.contains("router-a, router-b"));
}

#[test]
fn a_missing_neighbour_of_an_incomplete_table_names_the_address_the_device_and_the_table() {
    let dev = Dev::new("r1", nxos());
    let f = NextHopResolution {
        meta: dev.meta("nexthop", 1, 1),
        neighbours: TriePrefixTable::new(),
        complete: false,
        egress: BTreeMap::from([(InterfaceId::new("eth1"), fid("r1/out/eth1"))]),
        point_to_point: BTreeMap::new(),
    };
    let ctx = |nh| Context {
        egress_interface: Attr::Known(InterfaceId::new("eth1")),
        next_hop: Attr::Known(nh),
        ..Context::default()
    };
    let arena = SetArena::standalone();
    let one = single(&arena, udp("192.0.2.1", 1, "198.51.100.7", 53));
    let reason = |p: &PacketSet, nh| {
        let out = f.apply(p, &ctx(nh), &FlowState::new());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].outcome, Outcome::Unknown);
        assert_eq!(out[0].reason.code, ReasonCode::IncompleteTable);
        out[0].reason.detail.clone()
    };
    assert_eq!(
        reason(&one, NextHop::Connected),
        "198.51.100.7 not in the ARP table of r1 on eth1, table incomplete"
    );
    assert_eq!(
        reason(&one, NextHop::Gateway(ip("192.0.2.254"))),
        "192.0.2.254 not in the ARP table of r1 on eth1, table incomplete"
    );
    let v6 = single(&arena, udp("2001:db8::1", 1, "2001:db8::7", 53));
    assert_eq!(
        reason(&v6, NextHop::Connected),
        "2001:db8::7 not in the neighbour table of r1 on eth1, table incomplete"
    );
    let two = one.union(&single(&arena, udp("192.0.2.1", 1, "198.51.100.8", 53)));
    assert_eq!(
        reason(&two, NextHop::Connected),
        "destination not in the ARP or neighbour table of r1 on eth1, table incomplete"
    );
}

#[test]
fn an_interface_in_no_zone_follows_the_profile() {
    let dev = Dev::new("fw", fortios());
    let mk = |unzoned| ZoneLookup {
        meta: dev.meta("zone", 1, 1),
        role: ZoneRole::Source,
        by_interface: BTreeMap::from([(InterfaceId::new("port1"), ZoneId::new("corp"))]),
        unzoned,
        next: fid("fw/next"),
    };
    let ctx = Context {
        ingress_interface: Attr::Known(InterfaceId::new("port9")),
        ..Context::default()
    };
    let p = single(&SetArena::standalone(), udp("10.0.0.1", 1, "10.0.0.2", 53));
    let drop = mk(UnzonedInterface::Drop).apply(&p, &ctx, &FlowState::new());
    assert_eq!(drop[0].outcome, Outcome::Drop);
    let ind = mk(UnzonedInterface::Unknown).apply(&p, &ctx, &FlowState::new());
    assert_eq!(ind[0].outcome, Outcome::Unknown);
}

#[test]
fn a_long_path_does_not_exhaust_the_stack() {
    // 200 routers, 6 steps each: 1,200 nested function applications, run in
    // a thread with the default test stack of 2 MiB.
    let twin = chain(200, 2, 2).build().unwrap();
    let q = Query::path(&twin, &tcp("10.254.0.10", 40000, "10.255.0.10", 443));
    let a = std::thread::spawn(move || {
        Executor::new(&twin)
            .run(&q)
            .map(|a| a.single_summary().cloned())
    })
    .join()
    .expect("no stack overflow")
    .unwrap();
    assert_eq!(
        a,
        Some(Summary::Same(Verdict::Deliver(
            rsim_core::Destination::Endpoint(EndpointId::new("server"))
        )))
    );
}

/// An ACL that permits the packets that `m` matches and denies all others.
fn permit_only(m: Match) -> AclMatch {
    AclMatch {
        meta: Meta::new("dev/acl", "dev", &nxos()),
        acl: "return-in".into(),
        rules: vec![rule(
            "permit",
            m,
            RuleAction::Permit,
            SourceSpan::line("dev.conf", 1),
        )],
        default: RuleAction::Deny,
        next: fid("dev/next"),
    }
}

#[test]
fn the_reply_to_a_syn_passes_a_rule_for_packets_with_ack() {
    let acl = permit_only(Match {
        tcp_flags: FlagsCond::Bits {
            mask: 0x10,
            value: 0x10,
        },
        ..Match::any()
    });
    let request = tcp("10.0.0.1", 40000, "10.0.0.2", 22);
    let arena = SetArena::standalone();
    let apply = |h: Header| {
        acl.apply(
            &single(&arena, h).reply(),
            &Context::default(),
            &FlowState::new(),
        )
    };
    let syn = apply(request.clone().with_tcp_flags(0x02));
    assert_eq!(syn.len(), 1);
    assert_eq!(syn[0].outcome, Outcome::Forward(fid("dev/next")));
    // The reply to a packet with ACK has all TCP flags: the flags with ACK
    // are permitted, and the others are denied.
    let ack = apply(request.with_tcp_flags(0x10));
    assert_eq!(ack.len(), 2);
    assert_eq!(ack[0].outcome, Outcome::Forward(fid("dev/next")));
    assert_eq!(ack[1].outcome, Outcome::Drop);
    for b in &ack {
        let w = b.packets.witness().unwrap();
        let flags = w.current.tcp_flags.known().unwrap();
        assert_eq!(flags & 0x10 != 0, b.outcome != Outcome::Drop);
    }
}

#[test]
fn the_reply_to_an_echo_request_passes_a_rule_for_echo_replies() {
    let acl = permit_only(Match {
        icmp_type: ValueCond::one(0),
        ..Match::any()
    });
    let mut echo = Header::request(ip("10.0.0.1"), ip("10.0.0.2"), PROTO_ICMP);
    echo.icmp_type = FieldValue::Known(8);
    echo.icmp_code = FieldValue::Known(0);
    let out = acl.apply(
        &single(&SetArena::standalone(), echo).reply(),
        &Context::default(),
        &FlowState::new(),
    );
    assert_eq!(out[0].outcome, Outcome::Forward(fid("dev/next")));
}

#[test]
fn a_marking_rewrite_with_no_declared_qos_write_breaks_the_contract() {
    let arena = SetArena::standalone();
    let dev = Dev::new("r1", nxos());
    let mut out = dev.egress(
        "eth1",
        EgressMode::Transparent,
        Some(("r2/in/eth1", None)),
        1,
    );
    let ctx = Context::default();
    let state = FlowState::new();
    let unstated = single(&arena, udp("192.0.2.1", 1, "198.51.100.2", 53));
    let mut h = udp("192.0.2.1", 1, "198.51.100.2", 53);
    h.dscp = FieldValue::Known(46);
    let marked = single(&arena, h.clone());
    h.dscp = FieldValue::Known(0);
    let inputs = [unstated, marked.union(&single(&arena, h))];

    out.rewrite = Rewrite {
        dst_mac: Some(FieldValue::Known(rsim_core::Mac([
            0x00, 0x00, 0x5e, 0x00, 0x53, 0x01,
        ]))),
        ..Rewrite::default()
    };
    for input in &inputs {
        let branches = out.apply(input, &ctx, &state);
        assert!(check_contract(&out, input, &ctx, &branches).is_ok());
    }

    out.rewrite = Rewrite {
        dscp: Some(FieldValue::Known(0)),
        ..Rewrite::default()
    };
    for input in &inputs {
        let branches = out.apply(input, &ctx, &state);
        assert!(check_contract(&out, input, &ctx, &branches).is_err());
    }
}

#[test]
fn port_ingress_unknown_vlan_is_unknown() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let port_in = PortIngress {
        meta: Meta::new("sw1/p1/in", "sw1", &profile),
        port: PortId::new("eth0"),
        native: None,
        tagged: BTreeMap::from([(10, BridgeDomainId::new("bd10"))]),
        next: fid("sw1/mac"),
    };
    let mut h = udp("10.0.0.1", 40000, "10.0.0.2", 53);
    h.vlan = FieldValue::Unknown;
    h.l2_priority = FieldValue::Known(0);
    h.vlan_tpid = FieldValue::Known(0x8100);
    let input = single(&arena, h);
    let branches = port_in.apply(&input, &Context::default(), &FlowState::new());
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0].outcome, Outcome::Unknown);
    assert!(check_contract(&port_in, &input, &Context::default(), &branches).is_ok());
}

#[test]
fn overlay_select_separates_mandatory_and_non_mandatory_rules() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let wan1 = BTreeSet::from(["WAN1".to_string()]);
    let sel = OverlaySelect {
        meta: Meta::new("edge1/sdwan/select", "edge1", &profile),
        far: "hub1".to_string(),
        segment: 0,
        tunnels: vec![
            OverlayTunnel {
                link: "WAN1".into(),
                far_link: "WAN1".into(),
                transport: "public".into(),
                state: TunnelState::Down,
                state_reason: None,
                far_paths: None,
                next: fid("edge1/t1"),
                spans: Vec::new(),
            },
            OverlayTunnel {
                link: "WAN2".into(),
                far_link: "WAN2".into(),
                transport: "public".into(),
                state: TunnelState::Up,
                state_reason: None,
                far_paths: None,
                next: fid("edge1/t2"),
                spans: Vec::new(),
            },
        ],
        steering: vec![
            Rule::new(
                "r_mand",
                RulePredicate::exact(Match {
                    dscp: ValueCond::one(46),
                    ..Match::any()
                }),
                wan1.clone(),
            )
            .with_span(SourceSpan::line("edge1.cfg", 10)),
            Rule::new("r_pref", RulePredicate::exact(Match::any()), wan1)
                .with_span(SourceSpan::line("edge1.cfg", 20)),
        ],
        mandatory: BTreeSet::from(["r_mand".to_string()]),
    };
    let mut h = udp("10.0.0.1", 40000, "10.0.0.2", 53).untagged();
    h.dscp = FieldValue::Unknown;
    let input = single(&arena, h);
    let branches = sel.apply(&input, &Context::default(), &FlowState::new());
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0].outcome, Outcome::Unknown);
}

#[test]
fn vxlan_decap_passes_wireguard_packets_to_plain() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let decap = VxlanDecap {
        meta: Meta::new("r1/vxlan-decap", "r1", &profile),
        vnis: BTreeMap::new(),
        plain: Some(fid("r1/wg-or-local")),
        port: None,
        unmatched: Unmatched::Drop,
    };
    let inner = udp("10.0.0.1", 40000, "10.0.0.2", 53).untagged();
    let mut outer = Header::request(ip("198.51.100.1"), ip("198.51.100.2"), PROTO_UDP)
        .with_src_port(51820)
        .with_dst_port(51820)
        .untagged();
    outer.dscp = FieldValue::Known(0);
    outer.ecn = FieldValue::Known(0);
    outer.fragment = FieldValue::Known(rsim_core::Fragment::Unfragmented);
    outer.src_mac = FieldValue::Unknown;
    outer.dst_mac = FieldValue::Unknown;
    outer.encap = vec![Encap::Wireguard {
        src: ip("198.51.100.1"),
        dst: ip("198.51.100.2"),
    }];
    let input = single(&arena, inner).encapsulate(&outer).done;
    let branches = decap.apply(&input, &Context::default(), &FlowState::new());
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0].outcome, Outcome::Forward(fid("r1/wg-or-local")));
}

#[test]
fn exit_mark_default_route_ipv6_gateway_does_not_exit_ipv4_packets() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let egress = Egress {
        meta: Meta::new("r1/out/eth0", "r1", &profile),
        interface: InterfaceId::new("eth0"),
        mode: EgressMode::Transparent,
        link: None,
        exit: Some(ExitMark::DefaultRoute {
            gateways: BTreeSet::from([ip("2001:db8::1")]),
        }),
        rewrite: Rewrite::default(),
        tag: Tag::Keep,
    };
    let ctx = Context {
        next_hop: Attr::Known(NextHop::Gateway(ip("2001:db8::1"))),
        ..Context::default()
    };
    let v4 = single(
        &arena,
        udp("192.0.2.1", 40000, "198.51.100.2", 53).untagged(),
    );
    let branches = egress.apply(&v4, &ctx, &FlowState::new());
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0].outcome, Outcome::Unknown);
}

#[test]
fn firewall_policy_honors_drop_and_unknown_established_actions() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let policy = FirewallPolicy::new(
        Meta::new("fw1/policy", "fw1", &profile),
        rsim_core::ObjectId::new("p1"),
        Vec::new(),
        RuleAction::Permit,
        fid("fw1/next"),
    )
    .with_established(StateAction::Drop);
    let ctx = Context {
        session: Attr::Known(SessionMatch::Reply {
            device: DeviceId::new("fw1"),
            index: 0,
        }),
        ..Context::default()
    };
    let input = single(&arena, udp("10.0.0.1", 40000, "10.0.0.2", 53).untagged());
    let branches = policy.apply(&input, &ctx, &FlowState::new());
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0].outcome, Outcome::Drop);
}

#[test]
fn validate_composition_rejects_unprovided_attribute_on_bidirectional_cycle() {
    let profile = generic_router();
    let mut b = TwinBuilder::new();
    let r1 = Dev::new("r1", profile.clone());
    let r2 = Dev::new("r2", profile);
    b.add(r1.ingress("eth0", "need-nh", 1));
    b.add(Egress {
        meta: Meta::new("r1/need-nh", "r1", &generic_router()),
        interface: InterfaceId::new("eth0"),
        mode: EgressMode::Routed,
        link: Some(rsim_functions::Link {
            peer: Some(fid("r2/in/eth0")),
            delay_ns: None,
            provenance: Vec::new(),
            facts: None,
        }),
        exit: None,
        rewrite: Rewrite::default(),
        tag: Tag::Keep,
    });
    b.add(r2.ingress("eth0", "out/eth0", 1));
    b.add(r2.egress(
        "eth0",
        EgressMode::Transparent,
        Some(("r1/in/eth0", None)),
        2,
    ));
    let errors = b.build().expect_err("missing NeighbourTarget must fail");
    assert!(errors.iter().any(|e| matches!(
        e,
        BuildError::MissingContext {
            function,
            attribute: ContextAttr::NeighbourTarget,
            ..
        } if *function == FunctionId::new("r1/need-nh")
    )));
}

#[test]
fn overlapping_connected_networks_return_ambiguous_owner_and_not_confirmed() {
    let profile = generic_router();
    let mut b = TwinBuilder::new();
    let r1 = Dev::new("r1", profile.clone());
    let r2 = Dev::new("r2", profile);
    b.add(r1.ingress("eth0", "deliver", 1));
    b.add(rsim_functions::DeviceDelivery {
        meta: Meta::new("r1/deliver", "r1", &generic_router()),
    });
    b.add(r2.ingress("eth0", "deliver", 1));
    b.add(rsim_functions::DeviceDelivery {
        meta: Meta::new("r2/deliver", "r2", &generic_router()),
    });
    b.edge_interface(EdgeInterface {
        device: "r1".into(),
        interface: "eth0".into(),
        networks: vec!["10.0.0.0/16".parse().unwrap()],
        provenance: vec![SourceSpan::line("r1.cfg", 1)],
    });
    b.edge_interface(EdgeInterface {
        device: "r2".into(),
        interface: "eth0".into(),
        networks: vec!["10.0.1.0/24".parse().unwrap()],
        provenance: vec![SourceSpan::line("r2.cfg", 1)],
    });
    let twin = b.build().unwrap();
    let q = Query::path(&twin, &udp("10.0.1.5", 40000, "10.0.2.5", 53).untagged());
    let ans = Executor::new(&twin).run(&q).unwrap();
    assert_eq!(ans.runs.len(), 1);
    assert!(matches!(ans.runs[0].ingress, Ingress::NotFound(_)));
    assert!(!ans.runs[0].ingress.host_confirmed());
    assert!(matches!(
        ans.verdict(),
        Some(Verdict::Unknown(r)) if r.code == ReasonCode::AmbiguousOwner
    ));
}

#[test]
fn executor_max_steps_zero_returns_step_budget() {
    let twin = ecmp().build().unwrap();
    let q = Query::path(&twin, &tcp("10.1.0.10", 40000, "10.4.0.10", 80));
    let opts = ExecOptions {
        max_steps: 0,
        ..ExecOptions::default()
    };
    let ans = Executor::with_options(&twin, opts).run(&q).unwrap();
    assert!(matches!(
        ans.verdict(),
        Some(Verdict::Unknown(r)) if r.code == ReasonCode::StepBudget
    ));
    assert!(ans.branches()[0].steps.is_empty());
}
