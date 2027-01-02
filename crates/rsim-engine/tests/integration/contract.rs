//! Checks of the function contract and of edge cases of the functions.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rsim_core::{
    Alternative, AlternativeKind, Attr, Branch, BridgeDomainId, Context, ContextAttr, Delay,
    DeviceId, Encap, EndpointId, FieldValue, FlagsCond, FlowState, FunctionId, Header, InterfaceId,
    Match, MatchFields, NetFunction, NextHop, Outcome, PROTO_ICMP, PROTO_UDP, PacketSet, PortId,
    Prefix, PrefixTable, Reason, ReasonCode, Rewrite, RulePredicate, SessionMatch, SetArena,
    SourceSpan, TriePrefixTable, ValueCond, Verdict, ZoneId,
};
use rsim_engine::{
    BuildError, EdgeInterface, ExecOptions, Executor, Ingress, Query, Summary, TwinBuilder,
    check_contract, check_partition, check_structure,
};
use rsim_functions::{
    AclMatch, Egress, EgressMode, ExitMark, FirewallPolicy, Meta, Neighbour, NeighbourTable,
    NextHopResolution, OverlaySelect, OverlayTunnel, PortIngress, Rule, RuleAction, StateAction,
    Tag, TunnelState, Unmatched, UnzonedInterface, VxlanDecap, ZoneLookup, ZoneRole,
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
    let mut table = NeighbourTable::new();
    let n = |owner: &str| Neighbour {
        interface: InterfaceId::new("eth1"),
        target: rsim_core::NeighbourTarget::Link,
        owner: owner.into(),
        mac: None,
        spans: Vec::new(),
        assumption: None,
    };
    table.insert(ip("10.0.0.9"), vec![n("router-a"), n("router-b")]);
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
    let input = single(&SetArena::standalone(), udp("10.0.0.1", 1, "10.5.0.1", 53));
    let endpoint = |owner: &str| Neighbour {
        target: rsim_core::NeighbourTarget::Endpoint(EndpointId::new(owner)),
        ..n(owner)
    };
    let mut f = f;
    let egress = dev.egress("eth1", EgressMode::Routed, None, 2);
    for owners in [vec!["host-a", "host-b"], vec!["host-a"], vec!["host-b"]] {
        f.neighbours.insert(
            ip("10.0.0.9"),
            owners.iter().map(|name| endpoint(name)).collect(),
        );
        let results = f.apply(&input, &ctx, &FlowState::new());
        assert_eq!(results.len(), 1);
        let b = &results[0];
        if owners.len() == 2 {
            assert_eq!(b.outcome, Outcome::Unknown);
            assert_eq!(b.reason.code, ReasonCode::AmbiguousOwner);
            assert!(b.reason.detail.contains("host-a, host-b"));
        } else {
            assert_eq!(b.outcome, Outcome::Forward(fid("r1/out/eth1")));
            let end = egress.apply(&b.packets, &b.ctx, &b.state);
            assert_eq!(end.len(), 1);
            assert_eq!(
                end[0].outcome,
                Outcome::Deliver(rsim_core::Destination::Endpoint(EndpointId::new(owners[0])))
            );
        }
    }
}

#[test]
fn a_missing_neighbour_of_an_incomplete_table_names_the_address_the_device_and_the_table() {
    let dev = Dev::new("r1", nxos());
    let f = NextHopResolution {
        meta: dev.meta("nexthop", 1, 1),
        neighbours: NeighbourTable::new(),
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
fn permit_only(m: impl Into<Match>) -> AclMatch {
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
        skips_local: false,
    }
}

#[test]
fn the_reply_to_a_syn_passes_a_rule_for_packets_with_ack() {
    let acl = permit_only(MatchFields {
        tcp_flags: FlagsCond::Bits {
            mask: 0x10,
            value: 0x10,
        },
        ..MatchFields::any()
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
    let ack = apply(request.clone().with_tcp_flags(0x10));
    let reply = single(&arena, request.with_tcp_flags(0x10)).reply();
    check_partition(&reply, &ack).unwrap();
    let mut admitted = reply.empty();
    let mut denied = reply.empty();
    for flags in 0..=u8::MAX {
        let mask = PacketSet::from_spec(
            &arena,
            &rsim_core::SetSpec {
                tcp_flags: Some(vec![(flags, flags)]),
                ..Default::default()
            },
        )
        .project(&[rsim_core::HeaderField::TcpFlags]);
        let cell = reply.intersect(&mask);
        assert!(!cell.is_empty());
        if flags & 0x10 == 0 {
            denied = denied.union(&cell);
        } else {
            admitted = admitted.union(&cell);
        }
    }
    assert_eq!(ack[0].packets, admitted);
    assert_eq!(ack[1].packets, denied);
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
    let acl = permit_only(MatchFields {
        icmp_type: ValueCond::one(0),
        ..MatchFields::any()
    });
    let mut echo = Header::request(ip("10.0.0.1"), ip("10.0.0.2"), PROTO_ICMP);
    echo.icmp_type = FieldValue::Known(8);
    echo.icmp_code = FieldValue::Known(0);
    let arena = SetArena::standalone();
    let reply = single(&arena, echo.clone()).reply();
    let out = acl.apply(&reply, &Context::default(), &FlowState::new());
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].packets, reply);
    use rsim_core::HeaderField::{DstIp, IcmpCode, IcmpType, Protocol, SrcIp};
    let fields = [SrcIp, DstIp, Protocol, IcmpType, IcmpCode];
    let mut expected = Header::request(ip("10.0.0.2"), ip("10.0.0.1"), PROTO_ICMP);
    expected.icmp_type = FieldValue::Known(0);
    expected.icmp_code = FieldValue::Known(0);
    assert_eq!(
        reply.project(&fields),
        single(&arena, expected.clone()).project(&fields)
    );
    expected.icmp_type = FieldValue::Known(14);
    let no = acl.apply(
        &single(&arena, expected),
        &Context::default(),
        &FlowState::new(),
    );
    assert_eq!(no.len(), 1);
    assert_eq!(no[0].outcome, Outcome::Drop);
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

    let pass = Pass {
        rewrite: Rewrite {
            dscp: Some(FieldValue::Known(0)),
            ..Rewrite::default()
        },
        ..Pass::new("r1/pass", "r1/next")
    };
    for input in &inputs {
        let branches = pass.apply(input, &ctx, &state);
        assert!(check_contract(&pass, input, &ctx, &branches).is_err());
    }
}

#[test]
fn port_ingress_unknown_vlan_is_unknown() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let port_in = PortIngress {
        tags: rsim_functions::TagRules::not_known(&[rsim_core::bits::TPID_8021Q], None),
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
    assert_eq!(branches[0].reason.code, ReasonCode::UnknownAttribute);
    assert_eq!(branches[0].reason.detail, "frame tag not known");
    assert_eq!(branches[0].packets, input);
    for v in [10, 11] {
        let frame = input.set_vlan(Some(rsim_core::VlanTag::dot1q(v)));
        let b = port_in.apply(&frame, &Context::default(), &FlowState::new());
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].packets, frame);
        assert_eq!(
            b[0].outcome,
            if v == 10 {
                Outcome::Forward(fid("sw1/mac"))
            } else {
                Outcome::Drop
            }
        );
    }
}

#[test]
fn overlay_select_separates_mandatory_and_non_mandatory_rules() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let wan1 = BTreeSet::from(["WAN1".to_string()]);
    let sel = OverlaySelect {
        inventory_complete: true,
        stale_modules: Default::default(),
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
                RulePredicate::exact(MatchFields {
                    dscp: ValueCond::one(46),
                    ..MatchFields::any()
                }),
                wan1.clone(),
            )
            .with_span(SourceSpan::line("edge1.cfg", 10)),
            Rule::new("r_pref", RulePredicate::exact(Match::any()), wan1)
                .with_span(SourceSpan::line("edge1.cfg", 20)),
        ],
        mandatory: BTreeSet::from([0]),
    };
    let mut h = udp("10.0.0.1", 40000, "10.0.0.2", 53).untagged();
    h.dscp = FieldValue::Unknown;
    let input = single(&arena, h);
    let branches = sel.apply(&input, &Context::default(), &FlowState::new());
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0].outcome, Outcome::Unknown);
    assert_eq!(branches[0].reason.code, ReasonCode::MatchUnknown);
    assert_eq!(
        branches[0].reason.detail,
        "steering rule r_mand, match not known"
    );
    assert_eq!(branches[0].spans, [SourceSpan::line("edge1.cfg", 10)]);
    let mut sel = sel;
    for live in [false, true] {
        if live {
            sel.steering[1] = Rule::new(
                "r_pref",
                RulePredicate::exact(Match::any()),
                BTreeSet::from(["WAN2".to_string()]),
            )
            .with_span(SourceSpan::line("edge1.cfg", 20));
        }
        for dscp in [46, 0] {
            let marked = input.rewrite(&Rewrite {
                dscp: Some(FieldValue::Known(dscp)),
                ..Default::default()
            });
            let b = sel.apply(&marked, &Context::default(), &FlowState::new());
            assert_eq!(b.len(), 1);
            assert_eq!(b[0].packets, marked);
            assert_eq!(
                b[0].spans,
                [SourceSpan::line(
                    "edge1.cfg",
                    if dscp == 46 { 10 } else { 20 }
                )]
            );
            if dscp == 46 {
                assert_eq!(b[0].outcome, Outcome::Drop);
                assert_eq!(b[0].reason.code, ReasonCode::NoNeighbour);
                assert!(b[0].reason.detail.contains("steering rule r_mand"));
            } else if live {
                assert_eq!(b[0].outcome, Outcome::Forward(fid("edge1/t2")));
            } else {
                assert_eq!(b[0].outcome, Outcome::Unknown);
                assert_eq!(b[0].reason.code, ReasonCode::NotCollected);
                assert!(b[0].reason.detail.contains("steering mode not collected"));
            }
        }
    }
}

fn vxlan_packet(arena: &Arc<SetArena>, dst: &str) -> PacketSet {
    let outer = rsim_functions::OuterFields {
        udp_port: 4789,
        src_port: FieldValue::Known(49152),
        dscp: FieldValue::Known(0),
        ecn: FieldValue::Known(0),
    }
    .header(ip("198.51.100.1"), ip(dst), 10010);
    let inner = udp("10.0.0.1", 40000, "10.0.0.2", 53).untagged();
    single(arena, inner).encapsulate(&outer).done
}

fn tenant_decap(profile: &rsim_functions::VendorProfile) -> VxlanDecap {
    VxlanDecap {
        observations: Default::default(),
        meta: Meta::new("r1/vxlan-decap", "r1", profile),
        underlay: rsim_core::VrfId::new("default"),
        local_ends: Some(vec![ip("198.51.100.2")]),
        vnis: BTreeMap::from([(
            10010,
            (
                rsim_functions::Segment::Vrf(rsim_core::VrfId::new("tenant")),
                fid("r1/in/vlan10"),
            ),
        )]),
        plain: Some(fid("r1/local")),
        port: None,
        unmatched: Unmatched::Drop,
        router_macs: None,
    }
}

#[test]
fn a_vxlan_packet_in_a_tenant_vrf_goes_to_the_local_delivery() {
    crate::cases::check!(
        a_vxlan_packet_in_a_tenant_vrf_goes_to_the_local_delivery_case,
        a_vxlan_packet_to_another_address_of_the_device_is_not_decapsulated,
        a_vxlan_packet_with_an_unknown_outer_destination_is_unknown_at_the_decapsulation,
    );
}

fn a_vxlan_packet_in_a_tenant_vrf_goes_to_the_local_delivery_case() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let decap = tenant_decap(&profile);
    let input = vxlan_packet(&arena, "198.51.100.2");
    let ctx = Context {
        vrf: Attr::Known(rsim_core::VrfId::new("tenant")),
        ..Context::default()
    };
    let branches = decap.apply(&input, &ctx, &FlowState::new());
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0].outcome, Outcome::Forward(fid("r1/local")));
    assert_eq!(
        branches[0].reason.detail,
        "VXLAN packets outside the VRF default or to no tunnel end of r1"
    );
    let ctx = Context {
        vrf: Attr::Known(rsim_core::VrfId::new("default")),
        ..Context::default()
    };
    let branches = decap.apply(&input, &ctx, &FlowState::new());
    assert_eq!(branches[0].outcome, Outcome::Forward(fid("r1/in/vlan10")));
}

/// A VXLAN packet to the tunnel end 198.51.100.2 whose inner destination MAC
/// is `dst_mac`.
fn vxlan_packet_to_mac(arena: &Arc<SetArena>, dst_mac: FieldValue<rsim_core::Mac>) -> PacketSet {
    let outer = rsim_functions::OuterFields {
        udp_port: 4789,
        src_port: FieldValue::Known(49152),
        dscp: FieldValue::Known(0),
        ecn: FieldValue::Known(0),
    }
    .header(ip("198.51.100.1"), ip("198.51.100.2"), 10010);
    let mut inner = udp("10.0.0.1", 40000, "10.0.0.2", 53).untagged();
    inner.dst_mac = dst_mac;
    single(arena, inner).encapsulate(&outer).done
}

fn check_router_macs(
    branches: &[Branch],
    arena: &Arc<SetArena>,
    admitted: &[rsim_core::Mac],
    other: rsim_core::Mac,
) {
    let packets = |mac| vxlan_packet_to_mac(arena, mac).project_original();
    let yes = admitted
        .iter()
        .map(|m| packets(FieldValue::Known(*m)))
        .reduce(|a, b| a.union(&b))
        .unwrap();
    let expected = [
        (Outcome::Forward(fid("r1/in/vlan10")), yes),
        (Outcome::Drop, packets(FieldValue::Known(other))),
        (Outcome::Unknown, packets(FieldValue::Unknown)),
    ];
    for (outcome, set) in expected {
        let b = branches.iter().find(|b| b.outcome == outcome).unwrap();
        assert_eq!(b.packets.project_original(), set);
    }
}

fn the_router_mac_check_of_the_decapsulation_partitions_its_input() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let local: rsim_core::Mac = "00:00:5e:00:53:72".parse().unwrap();
    let other: rsim_core::Mac = "00:00:5e:00:53:99".parse().unwrap();
    let decap = VxlanDecap {
        router_macs: Some(BTreeMap::from([(
            rsim_core::VrfId::new("tenant"),
            Ok(vec![local]),
        )])),
        ..tenant_decap(&profile)
    };
    let input = vxlan_packet_to_mac(&arena, FieldValue::Known(local))
        .union(&vxlan_packet_to_mac(&arena, FieldValue::Known(other)))
        .union(&vxlan_packet_to_mac(&arena, FieldValue::Unknown));
    let ctx = Context {
        vrf: Attr::Known(rsim_core::VrfId::new("default")),
        ..Context::default()
    };
    let branches = decap.apply(&input, &ctx, &FlowState::new());
    rsim_engine::check_partition(&input, &branches).unwrap();
    assert_eq!(branches.len(), 3);
    check_router_macs(&branches, &arena, &[local], other);
}

#[test]
fn the_decapsulation_with_2_router_macs_takes_both_and_partitions_its_input() {
    crate::cases::check!(
        the_decapsulation_with_2_router_macs_takes_both_and_partitions_its_input_case,
        the_router_mac_check_of_the_decapsulation_partitions_its_input,
    );
}

fn the_decapsulation_with_2_router_macs_takes_both_and_partitions_its_input_case() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let local: rsim_core::Mac = "00:00:5e:00:53:72".parse().unwrap();
    let peer: rsim_core::Mac = "00:00:5e:00:53:73".parse().unwrap();
    let other: rsim_core::Mac = "00:00:5e:00:53:99".parse().unwrap();
    let decap = VxlanDecap {
        router_macs: Some(BTreeMap::from([(
            rsim_core::VrfId::new("tenant"),
            Ok(vec![local, peer]),
        )])),
        ..tenant_decap(&profile)
    };
    let ctx = Context {
        vrf: Attr::Known(rsim_core::VrfId::new("default")),
        ..Context::default()
    };
    for mac in [local, peer] {
        let one = vxlan_packet_to_mac(&arena, FieldValue::Known(mac));
        let branches = decap.apply(&one, &ctx, &FlowState::new());
        assert_eq!(branches.len(), 1, "{mac:?}");
        assert_eq!(branches[0].outcome, Outcome::Forward(fid("r1/in/vlan10")));
    }
    let input = vxlan_packet_to_mac(&arena, FieldValue::Known(local))
        .union(&vxlan_packet_to_mac(&arena, FieldValue::Known(peer)))
        .union(&vxlan_packet_to_mac(&arena, FieldValue::Known(other)))
        .union(&vxlan_packet_to_mac(&arena, FieldValue::Unknown));
    let branches = decap.apply(&input, &ctx, &FlowState::new());
    rsim_engine::check_partition(&input, &branches).unwrap();
    assert_eq!(branches.len(), 3);
    check_router_macs(&branches, &arena, &[local, peer], other);
}

#[test]
fn the_router_macs_of_the_encapsulation_partition_its_input() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let tenant = rsim_core::VrfId::new("tenant");
    let encap = |peer: &str| rsim_functions::VxlanEncap {
        observations: Default::default(),
        meta: Meta::new("r1/vxlan-encap", "r1", &profile),
        source: ip("198.51.100.2"),
        peer: rsim_functions::TunnelPeer::Fixed(ip(peer)),
        vnis: BTreeMap::from([(rsim_functions::Segment::Vrf(tenant.clone()), 50001)]),
        outer: rsim_functions::OuterFields {
            udp_port: 4789,
            src_port: FieldValue::Unknown,
            dscp: FieldValue::Known(0),
            ecn: FieldValue::Known(0),
        },
        underlay: rsim_core::VrfId::new("default"),
        next: fid("r1/vxlan/route"),
        overhead: rsim_functions::Overhead::default(),
        router_macs: Some(rsim_functions::RouterMacs {
            local: BTreeMap::from([(tenant.clone(), Ok("00:00:5e:00:53:71".parse().unwrap()))]),
            peers: BTreeMap::from([(ip("198.51.100.1"), Ok("00:00:5e:00:53:72".parse().unwrap()))]),
            twin: BTreeMap::from([
                (
                    ip("198.51.100.4"),
                    BTreeMap::from([(tenant.clone(), Ok("00:00:5e:00:53:74".parse().unwrap()))]),
                ),
                (
                    ip("198.51.100.5"),
                    BTreeMap::from([(tenant.clone(), Err("not known".to_string()))]),
                ),
            ]),
        }),
    };
    let ctx = Context {
        vrf: Attr::Known(tenant.clone()),
        ..Context::default()
    };
    let input = single(&arena, udp("10.0.0.2", 53, "10.0.0.1", 40000).untagged());
    for (peer, unknown) in [
        ("198.51.100.1", false),
        ("198.51.100.3", true),
        ("198.51.100.4", false),
        ("198.51.100.5", true),
    ] {
        let branches = encap(peer).apply(&input, &ctx, &FlowState::new());
        rsim_engine::check_partition(&input, &branches).unwrap();
        assert_eq!(branches.len(), 1, "{peer}");
        let b = &branches[0];
        if unknown {
            assert_eq!(b.reason.code, ReasonCode::NotCollected);
            assert_eq!(b.packets, input);
            assert_eq!(
                b.reason.detail,
                if peer.ends_with(".3") {
                    "router MAC of peer 198.51.100.3 not collected"
                } else {
                    "peer 198.51.100.5: not known"
                }
            );
        } else {
            assert_eq!(b.outcome, Outcome::Forward(fid("r1/vxlan/route")));
            let inner = b.packets.witness().unwrap().current.inner.unwrap();
            assert_eq!(
                inner.src_mac,
                FieldValue::Known("00:00:5e:00:53:71".parse().unwrap())
            );
            let mac = if peer.ends_with(".1") {
                "00:00:5e:00:53:72"
            } else {
                "00:00:5e:00:53:74"
            };
            assert_eq!(inner.dst_mac, FieldValue::Known(mac.parse().unwrap()));
        }
        assert_eq!(
            matches!(branches[0].outcome, Outcome::Unknown),
            unknown,
            "{peer}: {:?}",
            branches[0].outcome
        );
    }
}

fn a_vxlan_packet_to_another_address_of_the_device_is_not_decapsulated() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let decap = tenant_decap(&profile);
    let input = vxlan_packet(&arena, "198.51.100.3");
    let ctx = Context {
        vrf: Attr::Known(rsim_core::VrfId::new("default")),
        ..Context::default()
    };
    let branches = decap.apply(&input, &ctx, &FlowState::new());
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0].outcome, Outcome::Forward(fid("r1/local")));
}

#[test]
fn the_encapsulation_clears_the_ingress_of_the_tenant() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let encap = rsim_functions::VxlanEncap {
        observations: Default::default(),
        meta: Meta::new("r1/vxlan-encap", "r1", &profile),
        source: ip("198.51.100.2"),
        peer: rsim_functions::TunnelPeer::Fixed(ip("198.51.100.1")),
        vnis: BTreeMap::from([(
            rsim_functions::Segment::Vrf(rsim_core::VrfId::new("tenant")),
            10010,
        )]),
        outer: rsim_functions::OuterFields {
            udp_port: 4789,
            src_port: FieldValue::Unknown,
            dscp: FieldValue::Known(0),
            ecn: FieldValue::Known(0),
        },
        underlay: rsim_core::VrfId::new("default"),
        next: fid("r1/vxlan/route"),
        router_macs: None,
        overhead: rsim_functions::Overhead::default(),
    };
    assert!(encap.clears().contains(&ContextAttr::IngressInterface));
    let ctx = Context {
        vrf: Attr::Known(rsim_core::VrfId::new("tenant")),
        ingress_interface: Attr::Known(InterfaceId::new("Vlan10")),
        bridge_domain: Attr::Known(BridgeDomainId::new("r1/vlan10")),
        ingress_port: Attr::Known(PortId::new("Ethernet1/5")),
        ..Context::default()
    };
    let input = single(&arena, udp("10.0.0.2", 53, "10.0.0.1", 40000).untagged());
    let branches = encap.apply(&input, &ctx, &FlowState::new());
    assert_eq!(branches.len(), 1);
    let c = &branches[0].ctx;
    assert_eq!(branches[0].outcome, Outcome::Forward(fid("r1/vxlan/route")));
    assert_eq!(c.vrf, Attr::Known("default".into()));
    assert_eq!(
        branches[0].packets.witness().unwrap().current.encap,
        [Encap::Vxlan {
            src: ip("198.51.100.2"),
            dst: ip("198.51.100.1"),
            vni: 10010
        }]
    );
    assert_eq!(c.ingress_interface, Attr::Unset);
    assert_eq!(c.bridge_domain, Attr::Unset);
    assert_eq!(c.ingress_port, Attr::Unset);
}

#[test]
fn vxlan_decap_passes_wireguard_packets_to_plain() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let decap = VxlanDecap {
        observations: Default::default(),
        meta: Meta::new("r1/vxlan-decap", "r1", &profile),
        underlay: rsim_core::VrfId::new("default"),
        local_ends: Some(vec![ip("198.51.100.2")]),
        vnis: BTreeMap::new(),
        plain: Some(fid("r1/wg-or-local")),
        port: None,
        unmatched: Unmatched::Drop,
        router_macs: None,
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
    assert_eq!(branches[0].packets, input);
    let decap = VxlanDecap {
        plain: Some(fid("r1/wg-or-local")),
        ..tenant_decap(&profile)
    };
    let ctx = Context {
        vrf: Attr::Known("default".into()),
        ..Default::default()
    };
    let passthrough = decap.apply(&input, &ctx, &FlowState::new());
    assert_eq!(passthrough.len(), 1);
    assert_eq!(
        passthrough[0].outcome,
        Outcome::Forward(fid("r1/wg-or-local"))
    );
    assert_eq!(passthrough[0].packets, input);
    let vxlan = vxlan_packet(&arena, "198.51.100.2");
    let accepted = decap.apply(&vxlan, &ctx, &FlowState::new());
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].outcome, Outcome::Forward(fid("r1/in/vlan10")));
    assert_eq!(accepted[0].packets, vxlan.decapsulate().done);
}

#[test]
fn exit_mark_default_route_ipv6_gateway_does_not_exit_ipv4_packets() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let egress = Egress {
        mtu: None,
        meta: Meta::new("r1/out/eth0", "r1", &profile),
        interface: InterfaceId::new("eth0"),
        mode: EgressMode::Transparent,
        links: Vec::new(),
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
    assert_eq!(branches[0].reason.code, ReasonCode::NoLink);
    assert_eq!(branches[0].packets, v4);
    let v6 = single(
        &arena,
        udp("2001:db8:1::1", 40000, "2001:db8:2::1", 53).untagged(),
    );
    let accepted = egress.apply(&v6, &ctx, &FlowState::new());
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].packets, v6);
    assert!(matches!(&accepted[0].outcome,Outcome::Exit(e) if e.interface.as_str()=="eth0"));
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
fn firewall_policy_gives_the_reply_of_the_device_the_state_established() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let established = rsim_functions::ZoneScope {
        states: Some(BTreeSet::from([rsim_functions::ConnState::Established])),
        ..rsim_functions::ZoneScope::default()
    };
    let rules = vec![(
        established,
        Rule::new(
            "deny established",
            RulePredicate::exact(Match::any()),
            RuleAction::Deny,
        ),
    )];
    let policy = |a: StateAction| {
        FirewallPolicy::new(
            Meta::new("fw1/policy-out", "fw1", &profile),
            rsim_core::ObjectId::new("p1"),
            rules.clone(),
            RuleAction::Permit,
            fid("fw1/next"),
        )
        .with_established(a)
    };
    let ctx = Context {
        session: Attr::Known(SessionMatch::Local),
        ..Context::default()
    };
    let input = single(
        &arena,
        udp("192.0.2.1", 53, "198.51.100.2", 40000).untagged(),
    );
    let accept = policy(StateAction::Accept).apply(&input, &ctx, &FlowState::new());
    assert_eq!(accept.len(), 1);
    assert_eq!(accept[0].outcome, Outcome::Forward(fid("fw1/next")));
    assert_eq!(accept[0].reason.code, ReasonCode::SessionMatched);
    assert_eq!(
        accept[0].reason.detail,
        "policy p1, reply of the device passes"
    );
    let rules_decide = policy(StateAction::Continue).apply(&input, &ctx, &FlowState::new());
    assert_eq!(rules_decide.len(), 1);
    assert_eq!(rules_decide[0].outcome, Outcome::Drop);
}

#[test]
fn validate_composition_rejects_unprovided_attribute_on_bidirectional_cycle() {
    let profile = generic_router();
    let mut b = TwinBuilder::new();
    let r1 = Dev::new("r1", profile.clone());
    let r2 = Dev::new("r2", profile);
    b.add(r1.ingress("eth0", "need-nh", 1));
    b.add(Egress {
        mtu: None,
        meta: Meta::new("r1/need-nh", "r1", &generic_router()),
        interface: InterfaceId::new("eth0"),
        mode: EgressMode::Routed,
        links: vec![rsim_functions::Link {
            peer: Some(fid("r2/in/eth0")),
            delay_ns: None,
            provenance: Vec::new(),
            facts: None,
        }],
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
    assert!(ans.branches().next().unwrap().steps.is_empty());
}

#[test]
fn zone_lookup_unknown_interface_with_unzoned_unknown_returns_unknown() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let zl = ZoneLookup {
        meta: Meta::new("r1/zone", "r1", &profile),
        role: ZoneRole::Source,
        by_interface: [(InterfaceId::new("eth0"), rsim_core::ZoneId::new("trust"))]
            .into_iter()
            .collect(),
        unzoned: UnzonedInterface::Unknown,
        next: fid("r1/fw"),
    };
    let p = single(&arena, udp("10.0.0.1", 40000, "10.0.0.2", 53).untagged());
    let ctx = Context {
        ingress_interface: Attr::Unknown,
        ..Context::default()
    };
    let out = zl.apply(&p, &ctx, &FlowState::new());
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].outcome, Outcome::Unknown);
    assert_eq!(out[0].reason.code, ReasonCode::UnknownAttribute);
    let strict = ZoneLookup {
        unzoned: UnzonedInterface::Drop,
        ..zl
    };
    for ingress in [
        Attr::Unknown,
        Attr::Known("eth0".into()),
        Attr::Known("eth1".into()),
    ] {
        let c = Context {
            ingress_interface: ingress.clone(),
            ..Default::default()
        };
        let out = strict.apply(&p, &c, &FlowState::new());
        assert_eq!(out.len(), 1);
        let b = &out[0];
        assert_eq!(b.packets, p);
        match ingress {
            Attr::Known(i) if i.as_str() == "eth0" => {
                assert_eq!(b.outcome, Outcome::Forward(fid("r1/fw")));
                assert_eq!(b.ctx.src_zone, Attr::Known("trust".into()));
            }
            Attr::Known(_) => {
                assert_eq!(b.outcome, Outcome::Drop);
                assert_eq!(b.reason.code, ReasonCode::NotInZone);
            }
            _ => {
                assert_eq!(b.outcome, Outcome::Unknown);
                assert_eq!(b.reason.code, ReasonCode::UnknownAttribute);
                assert_eq!(
                    b.reason.detail,
                    "interface not known, unzoned interfaces drop"
                );
            }
        }
    }
}

#[test]
fn session_lookup_and_commit_isolate_vrfs() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let p = single(&arena, udp("10.0.0.1", 40000, "10.0.0.2", 53).untagged());
    let commit = rsim_functions::SessionCommit {
        meta: Meta::new("r1/commit", "r1", &profile),
        next: fid("r1/next"),
        keep_untranslated: true,
    };
    let lookup = rsim_functions::SessionLookup {
        meta: Meta::new("r1/lookup", "r1", &profile),
        next: fid("r1/next"),
        states: rsim_functions::StateActions::default(),
    };
    let ctx_a = Context {
        device: Attr::Known(rsim_core::DeviceId::new("r1")),
        vrf: Attr::Known(rsim_core::VrfId::new("vrfA")),
        session: Attr::Known(rsim_core::SessionMatch::New { entry: p.clone() }),
        ..Context::default()
    };
    let committed = commit.apply(&p, &ctx_a, &FlowState::new());
    let state = &committed[0].state;
    assert_eq!(committed.len(), 1);
    assert_eq!(committed[0].reason.code, ReasonCode::SessionCreated);
    assert_eq!(state.session_count(), 1);
    assert_eq!(
        state.session(&"r1".into(), 0).unwrap().vrf,
        Some("vrfA".into())
    );
    let same = lookup.apply(
        &p,
        &Context {
            session: Attr::Unset,
            ..ctx_a.clone()
        },
        state,
    );
    assert_eq!(same.len(), 1);
    assert_eq!(same[0].reason.code, ReasonCode::SessionMatched);
    let ctx_unset = Context {
        device: Attr::Known(rsim_core::DeviceId::new("r1")),
        ..Context::default()
    };
    let hit = lookup.apply(&p, &ctx_unset, state);
    assert!(matches!(
        hit[0].ctx.session,
        Attr::Known(rsim_core::SessionMatch::New { .. })
    ));

    let mut ctx_unk = ctx_a.clone();
    ctx_unk.vrf = Attr::Unknown;
    let unk = commit.apply(&p, &ctx_unk, &FlowState::new());
    assert_eq!(unk.len(), 1);
    assert_eq!(unk[0].outcome, Outcome::Unknown);
    assert_eq!(unk[0].reason.code, ReasonCode::UnknownAttribute);
    assert_eq!(unk[0].reason.detail, "VRF not known for session commit");
    assert_eq!(unk[0].state.session_count(), 0);
}

#[test]
fn the_reply_of_the_device_to_a_destination_nat_to_its_own_address_gets_the_address_before_the_nat()
{
    let arena = SetArena::standalone();
    let profile = generic_router();
    let ctx = |session: SessionMatch| Context {
        device: Attr::Known(DeviceId::new("r1")),
        vrf: Attr::Known(rsim_core::VrfId::new("default")),
        session: Attr::Known(session),
        ..Context::default()
    };
    let entry = single(
        &arena,
        udp("198.51.100.9", 40000, "203.0.113.10", 2222).untagged(),
    );
    let dnat = rsim_functions::DestinationNat {
        meta: Meta::new("r1/dnat", "r1", &profile),
        table: rsim_core::ObjectId::new("r1:nat:destination"),
        rules: vec![Rule::new(
            "dnat/10",
            RulePredicate::exact(MatchFields {
                dst_ip: rsim_core::AddrCond::prefixes(&["203.0.113.10/32"]),
                ..MatchFields::any()
            }),
            rsim_functions::NatAction::Translate {
                addr: ip("192.0.2.1"),
                port: rsim_functions::PortTranslation::To(22),
            },
        )],
        ingress: Vec::new(),
        next: fid("r1/route"),
    };
    let new = ctx(SessionMatch::New {
        entry: entry.clone(),
    });
    let translated = dnat.apply(&entry, &new, &FlowState::new());
    assert_eq!(translated.len(), 1);
    let delivered = translated[0].packets.clone();
    let commit = rsim_functions::SessionCommit {
        meta: Meta::new("r1/session-commit-local", "r1", &profile),
        next: fid("r1/deliver"),
        keep_untranslated: false,
    };
    let committed = commit.apply(&delivered, &new, &FlowState::new());
    assert_eq!(committed[0].reason.code, ReasonCode::SessionCreated);
    let state = &committed[0].state;
    let lookup = rsim_functions::SessionLookup {
        meta: Meta::new("r1/session-out", "r1", &profile),
        next: fid("r1/snat"),
        states: rsim_functions::StateActions::default(),
    };
    let other = single(
        &arena,
        udp("192.0.2.1", 22, "198.51.100.77", 40000).untagged(),
    );
    let reply = delivered.reply().union(&other);
    let out = lookup.apply(&reply, &ctx(SessionMatch::Local), state);
    assert_eq!(out.len(), 2, "{out:?}");
    let w = out[0].packets.witness().unwrap().current;
    assert_eq!(w.src_ip, FieldValue::Known(ip("203.0.113.10")));
    assert_eq!(w.src_port, FieldValue::Known(2222));
    assert!(matches!(
        out[0].ctx.session,
        Attr::Known(SessionMatch::Reply { .. })
    ));
    assert_eq!(out[1].packets, other);
    assert_eq!(out[1].ctx.session, Attr::Known(SessionMatch::Local));
    assert_eq!(out[1].reason.detail, "reply of the device, no session");
}

#[test]
fn overlay_select_disambiguates_same_named_steering_rules() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let mk_tunnel = |name: &str| OverlayTunnel {
        link: name.into(),
        far_link: name.into(),
        transport: "public".into(),
        state: TunnelState::Up,
        state_reason: None,
        far_paths: None,
        next: fid(&format!("edge1/{name}")),
        spans: Vec::new(),
    };
    let sel = OverlaySelect {
        inventory_complete: true,
        stale_modules: Default::default(),
        meta: Meta::new("edge1/sdwan/select", "edge1", &profile),
        far: "hub1".to_string(),
        segment: 0,
        tunnels: vec![mk_tunnel("WAN1"), mk_tunnel("WAN2"), mk_tunnel("WAN3")],
        steering: vec![
            Rule::new(
                "web",
                RulePredicate::exact(MatchFields {
                    dst_port: rsim_core::PortCond::one(80),
                    ..MatchFields::any()
                }),
                BTreeSet::from(["WAN1".to_string(), "WAN2".to_string()]),
            ),
            Rule::new(
                "web",
                RulePredicate::exact(MatchFields {
                    dst_port: rsim_core::PortCond::one(443),
                    ..MatchFields::any()
                }),
                BTreeSet::from(["WAN1".to_string(), "WAN2".to_string(), "WAN3".to_string()]),
            ),
        ],
        mandatory: BTreeSet::new(),
    };
    let spec = rsim_core::SetSpec {
        src_ip: Some(vec!["10.0.0.1/32".parse().unwrap()]),
        dst_ip: Some(vec!["10.0.0.2/32".parse().unwrap()]),
        protocol: Some(vec![(rsim_core::PROTO_TCP, rsim_core::PROTO_TCP)]),
        dst_port: Some(vec![(80, 80), (443, 443)]),
        ..rsim_core::SetSpec::default()
    };
    let input = PacketSet::from_spec(&arena, &spec);
    let branches = sel.apply(&input, &Context::default(), &FlowState::new());
    rsim_engine::check_partition(&input, &branches).unwrap();
    assert_eq!(branches.len(), 5);
    let mut keys = BTreeSet::new();
    for (port, n) in [(80, 2), (443, 3)] {
        let cell = PacketSet::from_spec(
            &arena,
            &rsim_core::SetSpec {
                dst_port: Some(vec![(port, port)]),
                ..spec.clone()
            },
        );
        let group: Vec<_> = branches.iter().filter(|b| b.packets == cell).collect();
        assert_eq!(group.len(), n);
        let key = &group[0].alternative.as_ref().unwrap().key;
        assert!(keys.insert(key.clone()));
        for (i, b) in group.iter().enumerate() {
            let a = b.alternative.as_ref().unwrap();
            assert_eq!(&a.key, key);
            assert_eq!((a.index, a.count), (i as u32, n as u32));
            assert_eq!(
                b.outcome,
                Outcome::Forward(fid(&format!("edge1/WAN{}", i + 1)))
            );
        }
    }
}

#[test]
fn vxlan_encap_falls_back_to_vrf_when_bridge_domain_has_no_vni() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let encap = rsim_functions::VxlanEncap {
        observations: Default::default(),
        meta: Meta::new("leaf1/vxlan", "leaf1", &profile),
        source: "198.51.100.1".parse().unwrap(),
        peer: rsim_functions::TunnelPeer::Fixed("198.51.100.2".parse().unwrap()),
        underlay: rsim_core::VrfId::new("default"),
        vnis: [
            (
                rsim_functions::Segment::BridgeDomain(rsim_core::BridgeDomainId::new("bd10")),
                10010,
            ),
            (
                rsim_functions::Segment::Vrf(rsim_core::VrfId::new("tenant")),
                50001,
            ),
        ]
        .into_iter()
        .collect(),
        outer: rsim_functions::OuterFields {
            udp_port: 4789,
            src_port: FieldValue::Unknown,
            dscp: FieldValue::Known(0),
            ecn: FieldValue::Known(0),
        },
        next: fid("leaf1/underlay"),
        router_macs: None,
        overhead: rsim_functions::Overhead::default(),
    };
    let ctx = Context {
        bridge_domain: Attr::Known(rsim_core::BridgeDomainId::new("bd99")),
        vrf: Attr::Known(rsim_core::VrfId::new("tenant")),
        ..Context::default()
    };
    let p = single(&arena, udp("10.0.0.1", 40000, "10.0.0.2", 53).untagged());
    for (bd, vni) in [("bd99", 50001), ("bd10", 10010)] {
        let c = Context {
            bridge_domain: Attr::Known(bd.into()),
            ..ctx.clone()
        };
        let branches = encap.apply(&p, &c, &FlowState::new());
        assert_eq!(branches.len(), 1);
        assert_eq!(branches[0].outcome, Outcome::Forward(fid("leaf1/underlay")));
        assert_eq!(
            branches[0].packets.witness().unwrap().current.encap,
            [Encap::Vxlan {
                src: ip("198.51.100.1"),
                dst: ip("198.51.100.2"),
                vni
            }]
        );
    }
}

#[test]
fn qos_not_evaluated_clears_all_qos_fields() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let f = rsim_functions::QosNotEvaluated {
        meta: Meta::new("r1/qos", "r1", &profile),
        stanza: rsim_core::ObjectId::new("r1:qos:p1"),
        next: fid("r1/next"),
    };
    assert_eq!(f.qos_writes(), rsim_core::HeaderField::QOS.to_vec());
    let mut h = udp("10.0.0.1", 40000, "10.0.0.2", 53);
    h.vlan = FieldValue::Known(10);
    h.l2_priority = FieldValue::Known(5);
    h.vlan_tpid = FieldValue::Known(0x88a8);
    h.inner_vlan = FieldValue::Known(20);
    h.inner_vlan_tpid = FieldValue::Known(0x8100);
    h.inner_l2_priority = FieldValue::Known(6);
    h.dscp = FieldValue::Known(46);
    h.ecn = FieldValue::Known(3);
    let p = single(&arena, h);
    let ctx = Context {
        traffic_class: Attr::Known(3),
        queue: Attr::Known(2),
        drop_precedence: Attr::Known(1),
        ..Context::default()
    };
    let branches = f.apply(&p, &ctx, &FlowState::new());
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0].ctx.drop_precedence, Attr::Unknown);
    assert_eq!(branches[0].ctx.traffic_class, Attr::Unknown);
    assert_eq!(branches[0].ctx.queue, Attr::Unknown);
    let marked = branches[0].packets.witness().unwrap().current;
    assert_eq!(
        (
            marked.vlan,
            marked.vlan_tpid,
            marked.inner_vlan,
            marked.inner_vlan_tpid
        ),
        (
            FieldValue::Known(10),
            FieldValue::Known(0x88a8),
            FieldValue::Known(20),
            FieldValue::Known(0x8100)
        )
    );
    for field in [
        marked.dscp,
        marked.ecn,
        marked.l2_priority,
        marked.inner_l2_priority,
    ] {
        assert_eq!(field, FieldValue::Unknown);
    }
    let mut outer = udp("192.0.2.1", 40000, "192.0.2.2", 53).untagged();
    outer.apply_defaults();
    outer.src_mac = FieldValue::Unknown;
    outer.dst_mac = FieldValue::Unknown;
    outer.mpls_tc = FieldValue::Known(5);
    outer.encap = vec![Encap::Mpls {
        label: 300,
        traffic_class: FieldValue::Known(5),
    }];
    let mpls = p.encapsulate(&outer).done;
    let out = f.apply(&mpls, &ctx, &FlowState::new());
    assert_eq!(out.len(), 1);
    assert_eq!(
        out[0].packets.witness().unwrap().current.encap,
        [Encap::Mpls {
            label: 300,
            traffic_class: FieldValue::Unknown
        }]
    );
    assert_eq!(
        branches[0].packets.witness().unwrap().current.l2_priority,
        FieldValue::Unknown
    );
}

#[test]
fn one_unresolved_marking_survives_every_acl_miss() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let ctx = Context::default();
    let state = FlowState::new();
    let original = single(
        &arena,
        udp("192.0.2.1", 40000, "198.51.100.1", 53)
            .with_dscp(14)
            .with_ecn(3)
            .untagged(),
    );
    let function = rsim_functions::QosNotEvaluated {
        meta: Meta::new("r/qos", "r", &profile),
        stanza: "policy".into(),
        next: "r/acl".into(),
    };
    let marked = function
        .apply(&original, &ctx, &state)
        .pop()
        .unwrap()
        .packets;
    let pair = marked.witness().unwrap();
    assert_eq!(pair.original.dscp, FieldValue::Known(14));
    assert_eq!(pair.current.dscp, FieldValue::Unknown);
    assert_eq!(pair.current.l2_priority, FieldValue::Absent);
    for (upper, singletons, reverse) in [
        (63, false, false),
        (63, false, true),
        (63, true, false),
        (62, true, true),
    ] {
        let mut groups: Vec<_> = if singletons {
            (0..=upper).map(|n| (n, n)).collect()
        } else {
            vec![(0, 31), (32, upper)]
        };
        if reverse {
            groups.reverse();
        }
        let rules: Vec<_> = groups
            .iter()
            .enumerate()
            .map(|(i, &(lo, hi))| {
                Rule::new(
                    format!("allow-{lo}"),
                    RulePredicate::exact(MatchFields {
                        dscp: ValueCond::In((lo..=hi).collect()),
                        ..MatchFields::any()
                    }),
                    RuleAction::Permit,
                )
                .with_span(SourceSpan::line("policy", u32::try_from(i + 1).unwrap()))
            })
            .collect();
        let mut acl = AclMatch {
            meta: Meta::new("r/acl", "r", &profile),
            acl: "CODES".into(),
            rules,
            default: RuleAction::Deny,
            next: fid("r/next"),
            skips_local: false,
        };
        let apply = |acl: &AclMatch, set: &PacketSet| {
            let out = acl.apply(set, &ctx, &state);
            check_partition(set, &out).unwrap();
            assert_eq!(out.len(), 1);
            out.into_iter().next().unwrap()
        };
        for code in 0..64 {
            let assignment = marked.rewrite(&Rewrite {
                dscp: Some(FieldValue::Known(code)),
                ..Rewrite::default()
            });
            assert_eq!(
                apply(&acl, &assignment).outcome,
                if code <= upper {
                    Outcome::Forward(fid("r/next"))
                } else {
                    Outcome::Drop
                }
            );
        }
        let branch = apply(&acl, &marked);
        assert_eq!(branch.packets, marked);
        if upper == 63 {
            assert_eq!(branch.outcome, Outcome::Forward(fid("r/next")));
            assert_eq!(branch.spans.len(), groups.len());
        } else {
            assert_eq!(branch.outcome, Outcome::Unknown);
            assert!(branch.reason.detail.contains("DSCP 63 gives Deny"));
            assert!(branch.reason.detail.contains("gives Permit"));
        }
        acl.rules.insert(
            0,
            Rule::new(
                "earlier deny",
                RulePredicate::exact(Match::any().with_dscp(ValueCond::one(46))),
                RuleAction::Deny,
            ),
        );
        assert_eq!(apply(&acl, &marked).outcome, Outcome::Unknown);
        acl.rules.clear();
        assert_eq!(apply(&acl, &marked).outcome, Outcome::Drop);
    }
}

#[test]
fn a_second_marking_dimension_and_an_absent_tag_keep_their_own_domains() {
    let arena = SetArena::standalone();
    let mut packet = udp("192.0.2.1", 40000, "198.51.100.1", 53).untagged();
    packet.dscp = FieldValue::Unknown;
    packet.ecn = FieldValue::Unknown;
    let input = single(&arena, packet);
    let mut rules = vec![Rule::new(
        "tagged",
        RulePredicate::exact(MatchFields {
            l2_priority: ValueCond::one(3),
            ..MatchFields::any()
        }),
        RuleAction::Deny,
    )];
    for ecn in 0..4 {
        for lo in [0, 32] {
            rules.push(Rule::new(
                format!("{lo}-{ecn}"),
                RulePredicate::exact(MatchFields {
                    dscp: ValueCond::In((lo..=lo + 31).collect()),
                    ecn: ValueCond::one(ecn),
                    ..MatchFields::any()
                }),
                RuleAction::Permit,
            ));
        }
    }
    let evaluate = |rules: &[Rule<RuleAction>]| {
        let result = rsim_functions::rules::evaluate(rules, &RuleAction::Deny, &input, &|_| {
            rsim_core::Tri::True
        });
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].0, input);
        result[0].1.clone()
    };
    use rsim_functions::rules::Decision;
    assert!(matches!(
        evaluate(&rules),
        Decision::Action {
            action: RuleAction::Permit,
            ..
        }
    ));
    rules.pop();
    assert!(matches!(evaluate(&rules), Decision::Unknown { .. }));
}

#[test]
fn route_lookup_local_none_marks_encapsulated_packets_unknown() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let mut fib = rsim_functions::Fib::new();
    fib.insert(
        "198.51.100.2/32".parse().unwrap(),
        rsim_functions::Route::new(rsim_functions::RouteKind::Local, Vec::new(), Vec::new()),
    );
    let lookup = rsim_functions::RouteLookup {
        meta: Meta::new("r1/route", "r1", &profile),
        tables: [(rsim_core::VrfId::new("default"), fib)]
            .into_iter()
            .collect(),
        fallback: None,
        local: None,
    };
    let mut outer = udp("198.51.100.1", 49152, "198.51.100.2", 4789).untagged();
    outer.dscp = FieldValue::Known(0);
    outer.ecn = FieldValue::Known(0);
    outer.src_mac = FieldValue::Unknown;
    outer.dst_mac = FieldValue::Unknown;
    outer.encap = vec![rsim_core::Encap::Vxlan {
        src: "198.51.100.1".parse().unwrap(),
        dst: "198.51.100.2".parse().unwrap(),
        vni: 100,
    }];
    let inner = udp("10.0.0.1", 40000, "10.0.0.2", 53).untagged();
    let p = single(&arena, inner).encapsulate(&outer).done;
    let ctx = Context {
        vrf: Attr::Known(rsim_core::VrfId::new("default")),
        ..Context::default()
    };
    let branches = lookup.apply(&p, &ctx, &FlowState::new());
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0].outcome, Outcome::Unknown);
    assert_eq!(branches[0].reason.code, ReasonCode::UnhandledStanza);
    assert_eq!(
        branches[0].reason.detail,
        "encapsulated packet at r1, decapsulation not modelled"
    );
    assert_eq!(branches[0].packets, p);
    outer.encap.clear();
    let plain = single(&arena, outer);
    let b = lookup.apply(&plain, &ctx, &FlowState::new());
    assert_eq!(b.len(), 1);
    assert_eq!(
        b[0].outcome,
        Outcome::Deliver(rsim_core::Destination::Device("r1".into()))
    );
    let route = rsim_functions::RouteLookup {
        local: Some(fid("r1/vxlan-decap")),
        ..lookup
    };
    let b = route.apply(&p, &ctx, &FlowState::new());
    assert_eq!(b.len(), 1);
    assert_eq!(b[0].outcome, Outcome::Forward(fid("r1/vxlan-decap")));
    assert_eq!(b[0].packets, p);
    let mut decap = tenant_decap(&profile);
    let target = decap.vnis.remove(&10010).unwrap();
    decap.vnis.insert(100, target);
    let admitted = decap.apply(&b[0].packets, &b[0].ctx, &b[0].state);
    assert_eq!(admitted.len(), 1);
    assert_eq!(admitted[0].outcome, Outcome::Forward(fid("r1/in/vlan10")));
    assert_eq!(admitted[0].packets, p.decapsulate().done);
}

#[test]
fn route_lookup_gives_candidates_for_a_route_with_a_selection_of_its_next_hops() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let hop = |iface: &str| rsim_functions::RouteNextHop {
        interface: rsim_core::InterfaceId::new(iface),
        gateway: None,
        next: fid(&format!("r1/out/{iface}")),
    };
    let route = |selection: Option<&str>| {
        let r = rsim_functions::Route::new(
            rsim_functions::RouteKind::Static,
            vec![hop("eth1"), hop("eth2")],
            Vec::new(),
        );
        match selection {
            Some(why) => r.with_selection(why),
            None => r,
        }
    };
    let kinds = |selection: Option<&str>| {
        let mut fib = rsim_functions::Fib::new();
        fib.insert("198.51.100.0/24".parse().unwrap(), route(selection));
        let lookup = rsim_functions::RouteLookup {
            meta: Meta::new("r1/route", "r1", &profile),
            tables: [(rsim_core::VrfId::new("default"), fib)]
                .into_iter()
                .collect(),
            fallback: None,
            local: None,
        };
        let p = single(&arena, udp("10.0.0.1", 40000, "198.51.100.2", 53));
        let ctx = Context {
            vrf: Attr::Known(rsim_core::VrfId::new("default")),
            ..Context::default()
        };
        lookup
            .apply(&p, &ctx, &FlowState::new())
            .into_iter()
            .map(|b| (b.alternative.map(|a| a.kind), b.assumption))
            .collect::<Vec<_>>()
    };
    let choice = (Some(AlternativeKind::Choice), None);
    assert_eq!(kinds(None), [choice.clone(), choice]);
    let why = "the router installs 1 of the 2 equal-cost paths";
    let candidate = (Some(AlternativeKind::Candidate), Some(why.to_string()));
    assert_eq!(kinds(Some(why)), [candidate.clone(), candidate]);
}

#[test]
fn validate_composition_ignores_unreachable_cycles() {
    let profile = generic_router();
    let mut b = TwinBuilder::new();
    let r1 = Dev::new("r1", profile);
    b.add(r1.ingress("eth0", "deliver", 1));
    b.add(rsim_functions::DeviceDelivery {
        meta: Meta::new("r1/deliver", "r1", &generic_router()),
    });
    // The cycle needs Vrf and Device and has no ingress entry.
    b.add(rsim_functions::VrfSelection {
        meta: Meta::new("dead/vrf", "dead", &generic_router()),
        by_interface: BTreeMap::new(),
        default_vrf: Some(rsim_core::VrfId::new("default")),
        next: fid("dead/zone"),
    });
    b.add(ZoneLookup {
        meta: Meta::new("dead/zone", "dead", &generic_router()),
        role: ZoneRole::Source,
        by_interface: BTreeMap::new(),
        unzoned: UnzonedInterface::Drop,
        next: fid("dead/vrf"),
    });
    assert!(b.build().is_ok());
}

#[test]
fn reply_answer_input_and_summary_share_one_arena() {
    let twin = ecmp().build().unwrap();
    let mut q = Query::path(&twin, &tcp("10.1.0.10", 40000, "10.4.0.10", 80));
    q.reply = true;
    let ans = Executor::new(&twin).run(&q).unwrap();
    let reply = ans.reply_of(0).expect("reply ran");
    assert_eq!(reply.summary.len(), 1);
    assert_eq!(reply.branch_count(), 1);
    assert!(matches!(reply.verdict(),Some(Verdict::Drop(r)) if r.code==ReasonCode::NoRoute));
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
    use rsim_core::HeaderField::{DstIp, DstPort, Protocol, SrcIp, SrcPort};
    let fields = [SrcIp, DstIp, Protocol, SrcPort, DstPort];
    let expected = single(
        reply.input.arena(),
        tcp("10.4.0.10", 80, "10.1.0.10", 40000),
    );
    assert_eq!(reply.input.project(&fields), expected.project(&fields));
    assert_eq!(reply.summary[0].packets, reply.input.project_original());
    assert!(
        reply.summary[0]
            .packets
            .is_subset(&reply.input.project_original())
    );
    assert!(reply.summary[0].packets.arena().fault().is_none());
}

#[test]
fn subset_loop_with_unstated_rewrite_returns_partial_loop_unknown() {
    #[derive(Clone, Debug, PartialEq)]
    struct RewriteUnstatedPort {
        meta: Meta,
        next: FunctionId,
    }
    impl rsim_core::NetFunction for RewriteUnstatedPort {
        fn same(&self, other: &dyn rsim_core::NetFunction) -> bool {
            rsim_core::same(self, other)
        }
        fn id(&self) -> &FunctionId {
            &self.meta.id
        }
        fn kind(&self) -> rsim_core::FunctionKind {
            rsim_core::FunctionKind::SourceNat
        }
        fn device(&self) -> Option<&rsim_core::DeviceId> {
            Some(&self.meta.device)
        }
        fn provenance(&self) -> &[SourceSpan] {
            &self.meta.provenance
        }
        fn qos_reads(&self) -> Vec<rsim_core::HeaderField> {
            Vec::new()
        }
        fn qos_writes(&self) -> Vec<rsim_core::HeaderField> {
            Vec::new()
        }
        fn requires(&self) -> Vec<ContextAttr> {
            Vec::new()
        }
        fn provides(&self) -> Vec<ContextAttr> {
            Vec::new()
        }
        fn reads(&self) -> Vec<rsim_core::Dependency> {
            Vec::new()
        }
        fn successors(&self) -> Vec<FunctionId> {
            vec![self.next.clone()]
        }
        fn apply(
            &self,
            input: &PacketSet,
            ctx: &Context,
            state: &FlowState,
        ) -> Vec<rsim_core::Branch> {
            if input.is_empty() {
                return Vec::new();
            }
            let rw = Rewrite {
                src_port: Some(FieldValue::Unstated),
                ..Rewrite::default()
            };
            vec![self.meta.forward(
                input.rewrite(&rw),
                &self.next,
                ReasonCode::Translated,
                "rewrite port to unstated",
                ctx.clone(),
                state,
            )]
        }
    }

    #[derive(Clone, Debug, PartialEq)]
    struct SplitPort1000 {
        meta: Meta,
        matched_next: FunctionId,
        other_next: FunctionId,
    }
    impl rsim_core::NetFunction for SplitPort1000 {
        fn same(&self, other: &dyn rsim_core::NetFunction) -> bool {
            rsim_core::same(self, other)
        }
        fn id(&self) -> &FunctionId {
            &self.meta.id
        }
        fn kind(&self) -> rsim_core::FunctionKind {
            rsim_core::FunctionKind::AclMatch
        }
        fn device(&self) -> Option<&rsim_core::DeviceId> {
            Some(&self.meta.device)
        }
        fn provenance(&self) -> &[SourceSpan] {
            &self.meta.provenance
        }
        fn qos_reads(&self) -> Vec<rsim_core::HeaderField> {
            Vec::new()
        }
        fn qos_writes(&self) -> Vec<rsim_core::HeaderField> {
            Vec::new()
        }
        fn requires(&self) -> Vec<ContextAttr> {
            Vec::new()
        }
        fn provides(&self) -> Vec<ContextAttr> {
            Vec::new()
        }
        fn reads(&self) -> Vec<rsim_core::Dependency> {
            Vec::new()
        }
        fn successors(&self) -> Vec<FunctionId> {
            vec![self.matched_next.clone(), self.other_next.clone()]
        }
        fn apply(
            &self,
            input: &PacketSet,
            ctx: &Context,
            state: &FlowState,
        ) -> Vec<rsim_core::Branch> {
            let pred = RulePredicate::exact(MatchFields {
                src_port: rsim_core::PortCond::one(1000),
                ..MatchFields::any()
            });
            let s = input.split(&pred);
            let mut out = Vec::new();
            if !s.matched.is_empty() {
                out.push(self.meta.forward(
                    s.matched,
                    &self.matched_next,
                    ReasonCode::Permitted,
                    "port 1000",
                    ctx.clone(),
                    state,
                ));
            }
            let rest = s.unmatched.union(&s.uncertain);
            if !rest.is_empty() {
                out.push(self.meta.forward(
                    rest,
                    &self.other_next,
                    ReasonCode::Passed,
                    "other ports",
                    ctx.clone(),
                    state,
                ));
            }
            out
        }
    }

    let profile = generic_router();
    let mut b = TwinBuilder::new();
    let r1 = Dev::new("r1", profile.clone());
    b.add(r1.ingress("eth0", "gate", 1));
    b.add(SplitPort1000 {
        meta: Meta::new("r1/gate", "r1", &profile),
        matched_next: fid("r1/rw"),
        other_next: fid("r1/deliver"),
    });
    b.add(RewriteUnstatedPort {
        meta: Meta::new("r1/rw", "r1", &profile),
        next: fid("r1/gate"),
    });
    b.add(rsim_functions::DeviceDelivery {
        meta: Meta::new("r1/deliver", "r1", &profile),
    });
    let twin = b.build().unwrap();
    let q = Query {
        ingress: Some((rsim_core::DeviceId::new("r1"), InterfaceId::new("eth0"))),
        packets: PacketSet::single(
            &twin.arena(None),
            &tcp("10.0.0.1", 1000, "10.0.0.2", 80).untagged(),
        ),
        reply: false,
        reply_tcp_flags: None,
        mode: rsim_engine::Mode::Set,
    };
    let ans = Executor::new(&twin).run(&q).unwrap();
    assert!(matches!(
        ans.verdict(),
        Some(Verdict::Unknown(r)) if r.code == ReasonCode::Loop
    ));
}

#[test]
fn a_path_query_whose_parts_drop_with_different_reasons_is_a_drop() {
    let profile = generic_router();
    let mut b = TwinBuilder::new();
    let r1 = Dev::new("r1", profile.clone());
    b.add(r1.ingress("eth0", "acl", 1));
    b.add(AclMatch {
        meta: Meta::new("r1/acl", "r1", &profile),
        acl: "in".into(),
        rules: vec![rule(
            "web",
            MatchFields {
                dst_port: rsim_core::PortCond::one(80),
                ..MatchFields::any()
            },
            RuleAction::Deny,
            SourceSpan::line("r1.conf", 2),
        )],
        default: RuleAction::Deny,
        next: fid("r1/deliver"),
        skips_local: false,
    });
    b.add(rsim_functions::DeviceDelivery {
        meta: Meta::new("r1/deliver", "r1", &profile),
    });
    let twin = b.build().unwrap();
    let mut h = tcp("10.0.0.1", 40000, "10.0.0.2", 80).untagged();
    h.dst_port = FieldValue::Unstated;
    let q = Query::path(&twin, &h)
        .with_ingress("r1", "eth0")
        .without_reply();
    let ans = Executor::new(&twin).run(&q).unwrap();
    assert_eq!(ans.summary.len(), 1);
    assert_eq!(
        ans.summary[0].summary,
        Summary::SameKind(rsim_core::VerdictKind::Drop)
    );
}

#[test]
fn an_untracked_flow_is_unknown_at_a_nat_rule_that_can_match_it() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let snat = rsim_functions::SourceNat::new(
        Meta::new("r1/snat", "r1", &profile),
        rsim_core::ObjectId::new("r1:snat"),
        vec![(
            None,
            Rule::new(
                "lan",
                RulePredicate::exact(m_src_dst(&["10.0.0.0/24"], &[])),
                rsim_functions::NatAction::Translate {
                    addr: ip("198.51.100.1"),
                    port: rsim_functions::PortTranslation::Allocate,
                },
            ),
        )],
        fid("r1/next"),
    );
    let lan = single(
        &arena,
        udp("10.0.0.1", 51820, "203.0.113.9", 51820).untagged(),
    );
    let other = single(
        &arena,
        udp("10.0.1.1", 51820, "203.0.113.9", 51820).untagged(),
    );
    let ctx = |p: &PacketSet| Context {
        egress_interface: Attr::Known(InterfaceId::new("eth0")),
        session: Attr::Known(rsim_core::SessionMatch::Untracked { entry: p.clone() }),
        ..Context::default()
    };
    let out = snat.apply(&lan, &ctx(&lan), &FlowState::new());
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].outcome, Outcome::Unknown);
    assert_eq!(out[0].reason.code, ReasonCode::UnknownAttribute);
    assert_eq!(
        out[0].reason.detail,
        "flow new or established, source NAT r1:snat"
    );
    assert_eq!(out[0].packets, lan);
    assert_eq!(out[0].state, FlowState::new());
    let tracked = Context {
        session: Attr::Known(SessionMatch::New { entry: lan.clone() }),
        ..ctx(&lan)
    };
    let translated = snat.apply(&lan, &tracked, &FlowState::new());
    assert_eq!(translated.len(), 1);
    assert_eq!(translated[0].outcome, Outcome::Forward(fid("r1/next")));
    assert_eq!(
        translated[0].packets,
        lan.rewrite(&Rewrite {
            src_ip: Some(FieldValue::Known(ip("198.51.100.1"))),
            src_port: Some(FieldValue::Unknown),
            ..Default::default()
        })
    );
    let out = snat.apply(&other, &ctx(&other), &FlowState::new());
    assert_eq!(out[0].packets, other);
    assert_eq!(out[0].state, FlowState::new());
    assert_eq!(out[0].reason.code, ReasonCode::NotTranslated);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].outcome, Outcome::Forward(fid("r1/next")));
}

#[test]
fn the_session_commit_keeps_an_untracked_flow() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let p = single(
        &arena,
        udp("198.51.100.1", 51820, "203.0.113.9", 51820).untagged(),
    );
    let commit = rsim_functions::SessionCommit {
        meta: Meta::new("r1/commit", "r1", &profile),
        next: fid("r1/next"),
        keep_untranslated: true,
    };
    let ctx = Context {
        vrf: Attr::Known(rsim_core::VrfId::new("default")),
        session: Attr::Known(rsim_core::SessionMatch::Untracked { entry: p.clone() }),
        ..Context::default()
    };
    let out = commit.apply(&p, &ctx, &FlowState::new());
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].ctx.session, ctx.session);
    assert_eq!(out[0].state.session_count(), 0);
    assert_eq!(out[0].packets, p);
    assert_eq!(out[0].outcome, Outcome::Forward(fid("r1/next")));
}

#[test]
fn a_session_lookup_with_no_vrf_before_it_does_not_build() {
    let profile = generic_router();
    let mut b = TwinBuilder::new();
    let r1 = Dev::new("r1", profile.clone());
    b.add(r1.ingress("eth0", "session-lookup", 1));
    b.add(rsim_functions::SessionLookup {
        meta: Meta::new("r1/session-lookup", "r1", &profile),
        next: fid("r1/deliver"),
        states: rsim_functions::StateActions::default(),
    });
    b.add(rsim_functions::DeviceDelivery {
        meta: Meta::new("r1/deliver", "r1", &profile),
    });
    let errors = b.build().expect_err("missing Vrf must fail");
    assert!(errors.iter().any(|e| matches!(
        e,
        BuildError::MissingContext {
            function,
            attribute: ContextAttr::Vrf,
            ..
        } if *function == FunctionId::new("r1/session-lookup")
    )));
}

#[test]
fn a_firewall_rule_of_an_ingress_interface_requires_the_interface() {
    let profile = generic_router();
    let scope = rsim_functions::ZoneScope {
        ingress: Some(BTreeSet::from([InterfaceId::new("eth0")])),
        ..rsim_functions::ZoneScope::between("lan", "wan")
    };
    let fw = FirewallPolicy::new(
        Meta::new("r1/policy", "r1", &profile),
        rsim_core::ObjectId::new("r1:policy"),
        vec![(
            scope,
            rule(
                "lan-out",
                Match::any(),
                RuleAction::Permit,
                SourceSpan::line("r1.conf", 1),
            ),
        )],
        RuleAction::Deny,
        fid("r1/next"),
    );
    assert!(fw.requires().contains(&ContextAttr::IngressInterface));
    assert!(!fw.requires().contains(&ContextAttr::EgressInterface));
}

/// A test function that sends the packets of the source port of `split` to
/// its function and the other packets to `next` with the rewrite `rewrite`.
/// It sets the VRF to `vrf`.
#[derive(Clone, Debug, PartialEq)]
struct Pass {
    meta: Meta,
    next: FunctionId,
    vrf: Option<rsim_core::VrfId>,
    requires: Vec<ContextAttr>,
    provides: Vec<ContextAttr>,
    split: Option<(u16, FunctionId)>,
    rewrite: Rewrite,
}

impl Pass {
    fn new(id: &str, next: &str) -> Pass {
        let profile = generic_router();
        Pass {
            meta: Meta::new(id, "r1", &profile),
            next: fid(next),
            vrf: None,
            requires: Vec::new(),
            provides: Vec::new(),
            split: None,
            rewrite: Rewrite::default(),
        }
    }
}

impl NetFunction for Pass {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        &self.meta.id
    }
    fn kind(&self) -> rsim_core::FunctionKind {
        rsim_core::FunctionKind::VrfSelection
    }
    fn device(&self) -> Option<&DeviceId> {
        Some(&self.meta.device)
    }
    fn provenance(&self) -> &[SourceSpan] {
        &self.meta.provenance
    }
    fn qos_reads(&self) -> Vec<rsim_core::HeaderField> {
        Vec::new()
    }
    fn qos_writes(&self) -> Vec<rsim_core::HeaderField> {
        Vec::new()
    }
    fn requires(&self) -> Vec<ContextAttr> {
        self.requires.clone()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        self.provides.clone()
    }
    fn reads(&self) -> Vec<rsim_core::Dependency> {
        Vec::new()
    }
    fn successors(&self) -> Vec<FunctionId> {
        let mut v: Vec<FunctionId> = self.split.iter().map(|s| s.1.clone()).collect();
        v.push(self.next.clone());
        v
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let mut c = ctx.clone();
        if let Some(v) = &self.vrf {
            c.vrf = Attr::Known(v.clone());
        }
        let mut rest = input.clone();
        let mut out = Vec::new();
        if let Some((port, to)) = &self.split {
            let s = input.split(&RulePredicate::exact(MatchFields {
                src_port: rsim_core::PortCond::one(*port),
                ..MatchFields::any()
            }));
            if !s.matched.is_empty() {
                out.push(self.meta.forward(
                    s.matched,
                    to,
                    ReasonCode::Permitted,
                    "",
                    c.clone(),
                    state,
                ));
            }
            rest = s.unmatched.union(&s.uncertain);
        }
        if !rest.is_empty() {
            out.push(self.meta.forward(
                rest.rewrite(&self.rewrite),
                &self.next,
                ReasonCode::Passed,
                "",
                c,
                state,
            ));
        }
        out
    }
}

#[test]
fn an_undeclared_attribute_change_is_a_violation_with_no_partition_check() {
    let profile = generic_router();
    let r1 = Dev::new("r1", profile.clone());
    let mut b = TwinBuilder::new();
    b.add(r1.ingress("eth0", "set", 1));
    b.add(Pass {
        vrf: Some(rsim_core::VrfId::new("blue")),
        ..Pass::new("r1/set", "r1/deliver")
    });
    b.add(rsim_functions::DeviceDelivery {
        meta: Meta::new("r1/deliver", "r1", &profile),
    });
    let twin = b.build().unwrap();
    let q = Query::path(
        &twin,
        &tcp("192.0.2.1", 40000, "198.51.100.1", 80).untagged(),
    )
    .with_ingress("r1", "eth0");
    let opts = ExecOptions {
        check_contract: false,
        ..ExecOptions::default()
    };
    let err = Executor::with_options(&twin, opts).run(&q).unwrap_err();
    assert!(
        matches!(&err, rsim_engine::ExecError::ContractViolation { function, .. } if *function == fid("r1/set")),
        "{err:?}"
    );
}

#[test]
fn the_structure_check_finds_an_empty_branch_and_a_branch_of_a_choice_and_a_flood() {
    let f = Pass::new("r1/set", "r1/deliver");
    let twin = TwinBuilder::new().build().unwrap();
    let arena = twin.arena(None);
    let input = single(&arena, tcp("192.0.2.1", 40000, "198.51.100.1", 80));
    let ctx = Context::default();
    assert!(check_structure(&f, &ctx, &[branch(input.clone())]).is_ok());
    assert!(check_structure(&f, &ctx, &[branch(input.empty())]).is_err());
    let mut both = alt(branch(input.clone()), 0);
    both.flood_copy = Some(rsim_core::FloodCopy {
        flood: fid("r1/set"),
        key: "flood".into(),
        port: PortId::new("eth0"),
        index: 0,
        count: 2,
    });
    assert!(check_structure(&f, &ctx, &[both]).is_err());
}

#[test]
fn a_forward_branch_that_does_not_set_a_provided_attribute_is_a_violation() {
    let f = Pass {
        provides: vec![ContextAttr::Vrf],
        ..Pass::new("r1/set", "r1/deliver")
    };
    let twin = TwinBuilder::new().build().unwrap();
    let input = single(
        &twin.arena(None),
        tcp("192.0.2.1", 40000, "198.51.100.1", 80),
    );
    let ctx = Context::default();
    let unset = f.apply(&input, &ctx, &FlowState::new());
    assert!(check_structure(&f, &ctx, &unset).is_err());
    let set = Pass {
        vrf: Some(rsim_core::VrfId::new("blue")),
        ..f.clone()
    }
    .apply(&input, &ctx, &FlowState::new());
    assert!(check_structure(&f, &ctx, &set).is_ok());
}

#[test]
fn a_vrf_consumer_after_the_plain_branch_of_a_vcmp_decap_does_not_build() {
    let profile = generic_router();
    let r1 = Dev::new("r1", profile.clone());
    let mut b = TwinBuilder::new();
    b.add(r1.ingress("eth0", "decap", 1));
    b.add(rsim_functions::VcmpDecap {
        meta: Meta::new("r1/decap", "r1", &profile),
        segments: [(1, (rsim_core::VrfId::new("blue"), fid("r1/segment")))].into(),
        plain: Some(fid("r1/plain")),
    });
    b.add(Pass {
        requires: vec![ContextAttr::Vrf],
        ..Pass::new("r1/segment", "r1/deliver")
    });
    b.add(Pass {
        requires: vec![ContextAttr::Vrf],
        ..Pass::new("r1/plain", "r1/deliver")
    });
    b.add(rsim_functions::DeviceDelivery {
        meta: Meta::new("r1/deliver", "r1", &profile),
    });
    let errors = b.build().expect_err("the plain branch has no VRF");
    let missing: Vec<(&FunctionId, &Option<FunctionId>)> = errors
        .iter()
        .filter_map(|e| match e {
            BuildError::MissingContext {
                function,
                attribute: ContextAttr::Vrf,
                via,
            } => Some((function, via)),
            _ => None,
        })
        .collect();
    assert_eq!(missing, [(&fid("r1/plain"), &Some(fid("r1/decap")))]);
}

#[test]
fn an_egress_consumer_after_the_unicast_branch_of_a_multicast_lookup_does_not_build() {
    let profile = generic_router();
    let r1 = Dev::new("r1", profile.clone());
    let mut b = TwinBuilder::new();
    b.add(r1.ingress("eth0", "vrf", 1));
    b.add(r1.vrf(&[], "mroute", 2));
    b.add(rsim_functions::MulticastLookup {
        compiled: Default::default(),
        meta: Meta::new("r1/mroute", "r1", &profile),
        routes: [(
            rsim_core::VrfId::new("default"),
            vec![rsim_functions::McastRoute {
                source: None,
                group: Prefix::host(ip("233.252.0.1")),
                iif: Some(InterfaceId::new("eth0")),
                oifs: vec![Some((InterfaceId::new("eth1"), fid("r1/multicast")))],
                spans: Vec::new(),
            }],
        )]
        .into(),
        unicast: Some(fid("r1/unicast")),
        rpf_interface: None,
        unknown: None,
    });
    b.add(Pass {
        requires: vec![ContextAttr::EgressInterface],
        ..Pass::new("r1/multicast", "r1/deliver")
    });
    b.add(Pass {
        requires: vec![ContextAttr::EgressInterface],
        ..Pass::new("r1/unicast", "r1/deliver")
    });
    b.add(rsim_functions::DeviceDelivery {
        meta: Meta::new("r1/deliver", "r1", &profile),
    });
    let errors = b
        .build()
        .expect_err("the unicast branch has no egress interface");
    let missing: Vec<(&FunctionId, &Option<FunctionId>)> = errors
        .iter()
        .filter_map(|e| match e {
            BuildError::MissingContext {
                function,
                attribute: ContextAttr::EgressInterface,
                via,
            } => Some((function, via)),
            _ => None,
        })
        .collect();
    assert_eq!(missing, [(&fid("r1/unicast"), &Some(fid("r1/mroute")))]);
}

/// 2 routers that route 203.0.113.0/24 to each other on the link eth1. Each
/// egress sets the source MAC of its interface, and each next-hop
/// resolution sets the MAC of the peer.
pub(crate) fn mac_loop() -> TwinBuilder {
    let mut b = TwinBuilder::new();
    let routers = [
        ("r1", "r2", "198.51.100.2", 0x01u8, 0x02u8),
        ("r2", "r1", "198.51.100.1", 0x02, 0x01),
    ];
    for (me, peer, gw, own, peer_mac) in routers {
        let r = Dev::new(me, generic_router());
        b.add(r.ingress("eth1", "vrf", 1));
        b.add(r.vrf(&[], "route", 2));
        b.add(r.routes(
            "default",
            &[(
                "203.0.113.0/24",
                rsim_functions::RouteKind::Static,
                &[("eth1", Some(gw), "nexthop")],
            )],
            10,
        ));
        let mut nh = r.nexthop(&[(gw, "eth1", Target::Link(peer))], &["eth1"], 20);
        let mut table = NeighbourTable::new();
        let mut n = nh.neighbours.get(ip(gw)).next().unwrap().clone();
        n.mac = Some(rsim_core::Mac([0x00, 0x00, 0x5e, 0x00, 0x53, peer_mac]));
        table.insert(ip(gw), vec![n]);
        nh.neighbours = table;
        b.add(nh);
        let mut out = r.egress(
            "eth1",
            EgressMode::Routed,
            Some((&format!("{peer}/in/eth1"), None)),
            30,
        );
        out.rewrite = Rewrite {
            src_mac: Some(FieldValue::Known(rsim_core::Mac([
                0x00, 0x00, 0x5e, 0x00, 0x53, own,
            ]))),
            ..Rewrite::default()
        };
        b.add(out);
    }
    b
}

#[test]
fn a_routing_loop_that_rewrites_unstated_macs_ends_in_a_loop_on_each_branch() {
    let twin = mac_loop().build().unwrap();
    let q =
        Query::path(&twin, &tcp("192.0.2.10", 40000, "203.0.113.1", 80)).with_ingress("r1", "eth1");
    let a = Executor::new(&twin).run(&q).unwrap();
    // Each request loops at the first function whose earlier visit held the
    // request with the same current header.
    let ends: Vec<String> = a
        .branches()
        .map(|br| match br.verdict {
            Verdict::Drop(r) if r.code == ReasonCode::Loop => r.detail.clone(),
            v => panic!("{v:?}"),
        })
        .collect();
    assert_eq!(
        ends,
        [
            "loop at r1/vrf",
            "loop at r1/out/eth1",
            "loop at r2/in/eth1"
        ]
    );
    assert_eq!(
        a.single_summary(),
        Some(&Summary::SameKind(rsim_core::VerdictKind::Drop))
    );
}

#[test]
fn a_rewrite_to_the_header_of_another_request_of_the_set_is_not_a_loop() {
    let profile = generic_router();
    let r1 = Dev::new("r1", profile.clone());
    let mut b = TwinBuilder::new();
    b.add(r1.ingress("eth0", "gate", 1));
    b.add(Pass {
        split: Some((1000, fid("r1/rw"))),
        ..Pass::new("r1/gate", "r1/deliver")
    });
    b.add(Pass {
        rewrite: Rewrite {
            src_port: Some(FieldValue::Known(2000)),
            ..Rewrite::default()
        },
        ..Pass::new("r1/rw", "r1/gate")
    });
    b.add(rsim_functions::DeviceDelivery {
        meta: Meta::new("r1/deliver", "r1", &profile),
    });
    let twin = b.build().unwrap();
    let arena = twin.arena(None);
    let packets = single(&arena, tcp("192.0.2.10", 1000, "198.51.100.1", 80))
        .union(&single(&arena, tcp("192.0.2.10", 2000, "198.51.100.1", 80)));
    let q = Query::set(packets).with_ingress("r1", "eth0");
    let a = Executor::new(&twin).run(&q).unwrap();
    assert_eq!(a.branch_count(), 2);
    let mut seen = BTreeSet::new();
    for br in a.branches() {
        let n = br
            .steps
            .iter()
            .filter(|s| s.function == fid("r1/rw"))
            .count();
        assert!(seen.insert(n));
        assert!(n <= 1);
        let port = if n == 1 { 1000 } else { 2000 };
        let original = single(&arena, tcp("192.0.2.10", port, "198.51.100.1", 80));
        assert_eq!(
            br.packets.copy_to(&arena),
            original.rewrite(&Rewrite {
                src_port: Some(FieldValue::Known(2000)),
                ..Default::default()
            })
        );
        assert!(
            matches!(br.verdict, Verdict::Deliver(_)),
            "{:?}",
            br.verdict
        );
    }
}

#[test]
fn host_resolution_with_2_gateways_partitions_each_candidate() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let host = |m: u8| rsim_functions::HostMac {
        mac: rsim_core::Mac([0x00, 0x00, 0x5e, 0x00, 0x53, m]),
        spans: Vec::new(),
    };
    let mut hosts = TriePrefixTable::new();
    hosts.insert("192.0.2.10/32".parse().unwrap(), host(0x10));
    hosts.insert("192.0.2.11/32".parse().unwrap(), host(0x11));
    let f = rsim_functions::HostResolution {
        meta: Meta::new("sw1/host/port/1", "sw1", &profile),
        interface: InterfaceId::new("port/1"),
        hosts,
        local: vec!["192.0.2.0/24".parse().unwrap()],
        gateway: vec![host(0xa1), host(0xa2)],
        next: fid("sw1/port/1/in"),
    };
    let input = [
        udp("192.0.2.10", 40000, "192.0.2.11", 53),
        udp("192.0.2.10", 40000, "198.51.100.1", 53),
        udp("192.0.2.10", 40000, "203.0.113.1", 53),
        udp("192.0.2.11", 40000, "198.51.100.1", 53),
    ]
    .into_iter()
    .map(|h| single(&arena, h.untagged()))
    .reduce(|a, b| a.union(&b))
    .unwrap();
    let out = f.apply(&input, &Context::default(), &FlowState::new());
    assert!(
        check_partition(&input, &out).is_ok(),
        "{:?}",
        check_partition(&input, &out)
    );
    let candidates: Vec<(String, u32, Option<String>)> = out
        .iter()
        .filter_map(|b| {
            let a = b.alternative.as_ref()?;
            assert_eq!(a.kind, AlternativeKind::Candidate);
            assert_eq!(a.count, 2);
            Some((a.key.to_string(), a.index, b.assumption.clone()))
        })
        .collect();
    let says = |m: &str| Some(format!("the host sends to the gateway MAC {m}"));
    let from = |m: &str| format!("gateway from {m}");
    assert_eq!(
        candidates,
        [
            (from("00:00:5e:00:53:10"), 0, says("00:00:5e:00:53:a1")),
            (from("00:00:5e:00:53:10"), 1, says("00:00:5e:00:53:a2")),
            (from("00:00:5e:00:53:11"), 0, says("00:00:5e:00:53:a1")),
            (from("00:00:5e:00:53:11"), 1, says("00:00:5e:00:53:a2")),
        ]
    );
    let sent = |src, dst, suffix, peer| {
        let p = single(&arena, udp(src, 40000, dst, 53).untagged());
        p.rewrite(&Rewrite {
            src_mac: Some(FieldValue::Known(host(suffix).mac)),
            dst_mac: Some(FieldValue::Known(host(peer).mac)),
            ..Default::default()
        })
    };
    for b in &out {
        assert_eq!(b.outcome, Outcome::Forward(fid("sw1/port/1/in")));
        let Some(a) = &b.alternative else {
            assert_eq!(b.packets, sent("192.0.2.10", "192.0.2.11", 0x10, 0x11));
            continue;
        };
        let gw = 0xa1 + a.index as u8;
        let expected = if a.key.ends_with(":10") {
            sent("192.0.2.10", "198.51.100.1", 0x10, gw).union(&sent(
                "192.0.2.10",
                "203.0.113.1",
                0x10,
                gw,
            ))
        } else {
            sent("192.0.2.11", "198.51.100.1", 0x11, gw)
        };
        assert_eq!(b.packets, expected);
    }
    // The packet to the local host is one plain branch.
    assert_eq!(out.iter().filter(|b| b.alternative.is_none()).count(), 1);
}

#[test]
fn host_resolution_uses_the_gateway_when_the_destination_family_has_no_local_network() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let host = |m: u8| rsim_functions::HostMac {
        mac: rsim_core::Mac([0x00, 0x00, 0x5e, 0x00, 0x53, m]),
        spans: Vec::new(),
    };
    let input = single(
        &arena,
        udp("2001:db8::10", 40000, "2001:db8::20", 53).untagged(),
    )
    .rewrite(&Rewrite {
        dst_ip: Some(FieldValue::Unknown),
        ..Rewrite::default()
    });
    for local in [
        vec!["192.0.2.0/24"],
        vec!["192.0.2.0/24", "198.51.100.0/24"],
    ] {
        let mut hosts = TriePrefixTable::new();
        hosts.insert("2001:db8::10/128".parse().unwrap(), host(0x10));
        hosts.insert("2001:db8::20/128".parse().unwrap(), host(0x20));
        let mut f = rsim_functions::HostResolution {
            meta: Meta::new("sw1/host/port/1", "sw1", &profile),
            interface: InterfaceId::new("port/1"),
            hosts,
            local: local.iter().map(|p| p.parse().unwrap()).collect(),
            gateway: vec![host(0xa1)],
            next: fid("sw1/port/1/in"),
        };
        let check = |f: &rsim_functions::HostResolution, packets: &PacketSet, dst: Option<u8>| {
            let out = f.apply(packets, &Context::default(), &FlowState::new());
            check_partition(packets, &out).unwrap();
            assert_eq!(out.len(), 1);
            let branch = &out[0];
            if let Some(dst) = dst {
                assert_eq!(branch.outcome, Outcome::Forward(fid("sw1/port/1/in")));
                assert_eq!(
                    branch.packets,
                    packets.rewrite(&Rewrite {
                        src_mac: Some(FieldValue::Known(host(0x10).mac)),
                        dst_mac: Some(FieldValue::Known(host(dst).mac)),
                        ..Rewrite::default()
                    })
                );
            } else {
                assert_eq!(branch.outcome, Outcome::Unknown);
                assert_eq!(branch.reason.code, ReasonCode::UnknownAttribute);
                assert_eq!(branch.reason.detail, "destination address not known");
                assert_eq!(&branch.packets, packets);
            }
        };
        let request = |ip| single(&arena, udp("2001:db8::10", 40000, ip, 53).untagged());
        check(&f, &input, Some(0xa1));
        for ip in ["2001:db8:1::1", "2001:db8:2::1"] {
            check(&f, &request(ip), Some(0xa1));
        }
        f.local.push("2001:db8::/64".parse().unwrap());
        check(&f, &request("2001:db8::20"), Some(0x20));
        check(&f, &request("2001:db8:1::1"), Some(0xa1));
        check(&f, &input, None);
        assert!(arena.fault().is_none());
    }
}

/// The summaries of the parts of `a` that hold an original request of `o`.
fn summaries_of(a: &rsim_engine::Answer, o: &PacketSet) -> Vec<Summary> {
    let o = o.project_original();
    a.summary
        .iter()
        .filter(|p| !p.packets.intersect(&o).is_empty())
        .map(|p| p.summary.clone())
        .collect()
}

fn delivered_to_r1() -> Verdict {
    Verdict::Deliver(rsim_core::Destination::Device(DeviceId::new("r1")))
}

/// A flood with 2 copies. Copy 0 sends all packets to `loop_next`. Copy 1
/// delivers the packets with the source 192.0.2.1 and drops the others.
#[derive(Clone, Debug, PartialEq)]
struct LoopFlood {
    meta: Meta,
    loop_next: FunctionId,
}

impl NetFunction for LoopFlood {
    fn same(&self, other: &dyn NetFunction) -> bool {
        rsim_core::same(self, other)
    }
    fn id(&self) -> &FunctionId {
        &self.meta.id
    }
    fn kind(&self) -> rsim_core::FunctionKind {
        rsim_core::FunctionKind::Flood
    }
    fn device(&self) -> Option<&DeviceId> {
        Some(&self.meta.device)
    }
    fn provenance(&self) -> &[SourceSpan] {
        &self.meta.provenance
    }
    fn qos_reads(&self) -> Vec<rsim_core::HeaderField> {
        Vec::new()
    }
    fn qos_writes(&self) -> Vec<rsim_core::HeaderField> {
        Vec::new()
    }
    fn requires(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn provides(&self) -> Vec<ContextAttr> {
        Vec::new()
    }
    fn reads(&self) -> Vec<rsim_core::Dependency> {
        Vec::new()
    }
    fn successors(&self) -> Vec<FunctionId> {
        vec![self.loop_next.clone()]
    }
    fn apply(&self, input: &PacketSet, ctx: &Context, state: &FlowState) -> Vec<Branch> {
        let copy = |index: u32| rsim_core::FloodCopy {
            flood: self.meta.id.clone(),
            key: "".into(),
            port: PortId::new(format!("p{index}")),
            index,
            count: 2,
        };
        let split = input.split(&RulePredicate::exact(MatchFields {
            src_ip: rsim_core::AddrCond::prefixes(&["192.0.2.1/32"]),
            ..MatchFields::any()
        }));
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
        push(input.clone(), Outcome::Forward(self.loop_next.clone()), 0);
        push(
            split.matched.clone(),
            Outcome::Deliver(rsim_core::Destination::Device(DeviceId::new("r1"))),
            1,
        );
        push(split.unmatched.union(&split.uncertain), Outcome::Drop, 1);
        out
    }
}

/// A source NAT to 192.0.2.1 after copy 0 of a flood, back to the flood.
fn flood_snat_loop() -> rsim_engine::Twin {
    let r1 = Dev::new("r1", generic_router());
    let mut b = TwinBuilder::new();
    b.add(r1.ingress("eth0", "flood", 1));
    b.add(LoopFlood {
        meta: Meta::new("r1/flood", "r1", &generic_router()),
        loop_next: fid("r1/snat"),
    });
    b.add(Pass {
        rewrite: Rewrite {
            src_ip: Some(FieldValue::Known(ip("192.0.2.1"))),
            ..Rewrite::default()
        },
        ..Pass::new("r1/snat", "r1/flood")
    });
    b.build().unwrap()
}

#[test]
fn a_flood_copy_that_rewrites_to_the_header_of_another_request_delivers_as_in_a_path_query() {
    let twin = flood_snat_loop();
    let o1 = tcp("192.0.2.1", 40000, "198.51.100.1", 80);
    let o2 = tcp("192.0.2.2", 40000, "198.51.100.1", 80);
    let path = Executor::new(&twin)
        .run(&Query::path(&twin, &o2).with_ingress("r1", "eth0"))
        .unwrap();
    assert_eq!(
        path.verdict(),
        Some(&delivered_to_r1()),
        "{:?}",
        path.summary
    );
    let arena = twin.arena(None);
    let o2_set = single(&arena, o2);
    let o1_set = single(&arena, o1);
    let set = o1_set.union(&o2_set);
    let a = Executor::new(&twin)
        .run(
            &Query::set(set.clone())
                .with_ingress("r1", "eth0")
                .without_reply(),
        )
        .unwrap();
    assert_eq!(a.summary.len(), 1);
    assert_eq!(a.summary[0].packets.copy_to(&arena), set);
    let mut direct = o1_set.empty();
    let mut dropped = o1_set.empty();
    let mut resumed = o1_set.empty();
    for b in a.branches() {
        let copies: Vec<_> = b
            .steps
            .iter()
            .filter_map(|s| s.flood_copy.as_ref().map(|c| c.index))
            .collect();
        let original = b.packets.copy_to(&arena).project_original();
        match copies.as_slice() {
            [1] if b.verdict == &delivered_to_r1() => direct = direct.union(&original),
            [1] => {
                assert!(matches!(b.verdict, Verdict::Drop(_)));
                dropped = dropped.union(&original);
            }
            [0, 1] => {
                assert_eq!(b.verdict, &delivered_to_r1());
                assert_eq!(
                    b.packets.single_address(rsim_core::AddrField::Src),
                    Some(ip("192.0.2.1"))
                );
                resumed = resumed.union(&original);
            }
            _ => assert!(matches!(b.verdict,Verdict::Drop(r) if r.code==ReasonCode::Loop)),
        }
    }
    assert_eq!(direct, o1_set);
    assert_eq!(dropped, o2_set);
    assert_eq!(resumed, o2_set);
    assert_eq!(
        summaries_of(&a, &o2_set),
        [Summary::Same(delivered_to_r1())],
        "{:?}",
        a.summary
    );
}

/// A firewall that commits the session of the packets from eth0 and sends
/// them to eth1. On eth1, the packets of a session go through a source NAT
/// to 192.0.2.1 and back to eth1, and the other packets are delivered.
pub(crate) fn session_snat_loop() -> rsim_engine::Twin {
    let profile = generic_router();
    let r1 = Dev::new("r1", profile.clone());
    let vrf = |id: &str, next: &str| Pass {
        vrf: Some(rsim_core::VrfId::new("default")),
        provides: vec![ContextAttr::Vrf],
        ..Pass::new(id, next)
    };
    let mut b = TwinBuilder::new();
    b.add(r1.ingress("eth0", "vrf0", 1));
    b.add(vrf("r1/vrf0", "r1/lookup0"));
    b.add(rsim_functions::SessionLookup {
        meta: Meta::new("r1/lookup0", "r1", &profile),
        next: fid("r1/commit"),
        states: rsim_functions::StateActions::default(),
    });
    b.add(rsim_functions::SessionCommit {
        meta: Meta::new("r1/commit", "r1", &profile),
        next: fid("r1/out"),
        keep_untranslated: true,
    });
    b.add(Pass::new("r1/out", "r1/in/eth1"));
    b.add(r1.ingress("eth1", "vrf1", 2));
    b.add(vrf("r1/vrf1", "r1/lookup1"));
    b.add(rsim_functions::SessionLookup {
        meta: Meta::new("r1/lookup1", "r1", &profile),
        next: fid("r1/bypass"),
        states: rsim_functions::StateActions::default(),
    });
    b.add(rsim_functions::SessionBypass {
        meta: Meta::new("r1/bypass", "r1", &profile),
        established: fid("r1/snat"),
        next: fid("r1/deliver"),
    });
    b.add(Pass {
        rewrite: Rewrite {
            src_ip: Some(FieldValue::Known(ip("192.0.2.1"))),
            ..Rewrite::default()
        },
        ..Pass::new("r1/snat", "r1/in/eth1")
    });
    b.add(rsim_functions::DeviceDelivery {
        meta: Meta::new("r1/deliver", "r1", &profile),
    });
    b.build().unwrap()
}

#[test]
fn a_session_of_another_request_with_the_same_current_header_is_not_a_loop() {
    let twin = session_snat_loop();
    let o1 = tcp("192.0.2.1", 40000, "198.51.100.1", 80);
    let o2 = tcp("192.0.2.2", 40000, "198.51.100.1", 80);
    let path = Executor::new(&twin)
        .run(
            &Query::path(&twin, &o2)
                .with_ingress("r1", "eth0")
                .without_reply(),
        )
        .unwrap();
    assert_eq!(
        path.verdict(),
        Some(&delivered_to_r1()),
        "{:?}",
        path.summary
    );
    let arena = twin.arena(None);
    let o2_set = single(&arena, o2);
    let o1_set = single(&arena, o1);
    let set = o1_set.union(&o2_set);
    let a = Executor::new(&twin)
        .run(&Query::set(set).with_ingress("r1", "eth0").without_reply())
        .unwrap();
    assert_eq!(a.summary.len(), 2);
    assert_eq!(a.branch_count(), 2);
    for (original, looped) in [(&o1_set, true), (&o2_set, false)] {
        let b = a
            .branches()
            .find(|b| b.packets.copy_to(&arena).project_original() == *original)
            .unwrap();
        let part = a
            .summary
            .iter()
            .find(|p| p.packets.copy_to(&arena) == *original)
            .unwrap();
        assert_eq!(part.summary.verdict(), Some(b.verdict));
        if looped {
            assert!(matches!(b.verdict,Verdict::Drop(r) if r.code==ReasonCode::Loop));
            assert_eq!(
                b.steps.last().unwrap().outcome,
                Outcome::Forward(fid("r1/vrf1"))
            );
        } else {
            assert_eq!(b.verdict, &delivered_to_r1());
        }
        assert_eq!(b.state.session_count(), 1);
        let session = b.state.session(&"r1".into(), 0).unwrap();
        let (entry, commit) = original.session_binding(original);
        assert_eq!(session.entry_flow.copy_to(&arena), entry);
        assert_eq!(session.commit_flow.copy_to(&arena), commit);
    }
    assert_eq!(
        summaries_of(&a, &o2_set),
        [Summary::Same(delivered_to_r1())],
        "{:?}",
        a.summary
    );
}

#[test]
fn a_branch_that_clears_a_provided_attribute_kept_by_its_edge_is_a_violation() {
    let profile = generic_router();
    let decap = rsim_functions::VcmpDecap {
        meta: Meta::new("r1/decap", "r1", &profile),
        segments: [(1, (rsim_core::VrfId::new("blue"), fid("r1/segment")))].into(),
        plain: Some(fid("r1/plain")),
    };
    assert!(decap.provides().contains(&ContextAttr::Vrf));
    assert!(decap.provides_to(&fid("r1/plain")).is_empty());
    assert!(decap.clears_to(&fid("r1/plain")).is_empty());
    let twin = TwinBuilder::new().build().unwrap();
    let input = single(
        &twin.arena(None),
        tcp("192.0.2.1", 40000, "198.51.100.1", 80),
    );
    let ctx = Context {
        vrf: Attr::Known(rsim_core::VrfId::new("red")),
        ..Context::default()
    };
    let to_plain = |c: Context| {
        Branch::new(
            input.clone(),
            Outcome::Forward(fid("r1/plain")),
            Reason::new(ReasonCode::Passed, "test"),
            c,
            FlowState::new(),
            Delay::zero(),
        )
    };
    assert!(check_structure(&decap, &ctx, &[to_plain(ctx.clone())]).is_ok());
    let err = check_structure(&decap, &ctx, &[to_plain(Context::default())]).unwrap_err();
    assert!(
        matches!(&err, rsim_engine::ExecError::ContractViolation { function, .. } if *function == fid("r1/decap")),
        "{err:?}"
    );
}

#[test]
fn port_ingress_declares_the_priority_that_it_removes_with_the_tag() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let tags = rsim_functions::TagRules {
        native_tagged: rsim_functions::TagAction::Native,
        priority_tagged: rsim_functions::TagAction::Native,
        ..rsim_functions::TagRules::not_known(&[rsim_core::bits::TPID_8021Q], Some(1))
    };
    let port_in = PortIngress {
        tags,
        meta: Meta::new("sw1/p1/in", "sw1", &profile),
        port: PortId::new("eth0"),
        native: Some(BridgeDomainId::new("bd1")),
        tagged: BTreeMap::from([(20, BridgeDomainId::new("bd20"))]),
        next: fid("sw1/mac"),
    };
    let frame = |vlan: u16, priority: u8| {
        let mut h = udp("192.0.2.1", 40000, "198.51.100.2", 53);
        h.vlan = FieldValue::Known(vlan);
        h.l2_priority = FieldValue::Known(priority);
        h.vlan_tpid = FieldValue::Known(0x8100);
        single(&arena, h)
    };
    for (v, input) in [(0, frame(0, 5)), (1, frame(1, 3)), (20, frame(20, 4))] {
        let branches = port_in.apply(&input, &Context::default(), &FlowState::new());
        assert_eq!(branches.len(), 1);
        assert_eq!(branches[0].outcome, Outcome::Forward(fid("sw1/mac")));
        check_contract(&port_in, &input, &Context::default(), &branches).unwrap();
        assert_eq!(
            branches[0].ctx.bridge_domain,
            Attr::Known(if v == 20 { "bd20" } else { "bd1" }.into())
        );
        assert_eq!(
            branches[0].packets,
            if v == 20 { input } else { input.set_vlan(None) }
        );
    }
}

fn a_vxlan_packet_with_an_unknown_outer_destination_is_unknown_at_the_decapsulation() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let decap = tenant_decap(&profile);
    let mut outer = rsim_functions::OuterFields {
        udp_port: 4789,
        src_port: FieldValue::Known(49152),
        dscp: FieldValue::Known(0),
        ecn: FieldValue::Known(0),
    }
    .header(ip("198.51.100.1"), ip("198.51.100.2"), 10010);
    outer.dst_ip = FieldValue::Unknown;
    let inner = udp("192.0.2.1", 40000, "192.0.2.2", 53).untagged();
    let input = single(&arena, inner).encapsulate(&outer).done;
    let ctx = Context {
        vrf: Attr::Known(rsim_core::VrfId::new("default")),
        ..Context::default()
    };
    let branches = decap.apply(&input, &ctx, &FlowState::new());
    check_partition(&input, &branches).unwrap();
    let outcomes: Vec<&Outcome> = branches.iter().map(|b| &b.outcome).collect();
    assert_eq!(outcomes, [&Outcome::Unknown]);
    assert_eq!(
        branches[0].reason.detail,
        "outer destination address not known"
    );
}

#[test]
fn a_vni_with_the_next_function_of_the_plain_packets_is_unknown() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let decap = VxlanDecap {
        vnis: BTreeMap::from([(
            10010,
            (
                rsim_functions::Segment::Vrf(rsim_core::VrfId::new("tenant")),
                fid("r1/local"),
            ),
        )]),
        ..tenant_decap(&profile)
    };
    let input = vxlan_packet(&arena, "198.51.100.2");
    let ctx = Context {
        vrf: Attr::Known(rsim_core::VrfId::new("default")),
        ..Context::default()
    };
    let branches = decap.apply(&input, &ctx, &FlowState::new());
    let outcomes: Vec<&Outcome> = branches.iter().map(|b| &b.outcome).collect();
    assert_eq!(outcomes, [&Outcome::Unknown]);
    check_contract(&decap, &input, &ctx, &branches).unwrap();
    assert_eq!(branches[0].reason.code, ReasonCode::UnhandledStanza);
    assert!(branches[0].reason.detail.contains("next function r1/local"));
    assert_eq!(branches[0].packets, input);
    let good = tenant_decap(&profile).apply(&input, &ctx, &FlowState::new());
    assert_eq!(good.len(), 1);
    assert_eq!(good[0].outcome, Outcome::Forward(fid("r1/in/vlan10")));
    assert_eq!(good[0].ctx.vrf, Attr::Known("tenant".into()));
    assert_eq!(good[0].packets, input.decapsulate().done);
}

#[test]
fn a_vcmp_segment_with_the_next_function_of_the_plain_packets_is_unknown() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let decap = rsim_functions::VcmpDecap {
        meta: Meta::new("r1/decap", "r1", &profile),
        segments: [(1, (rsim_core::VrfId::new("blue"), fid("r1/plain")))].into(),
        plain: Some(fid("r1/plain")),
    };
    let (src, dst) = (ip("198.51.100.1"), ip("203.0.113.1"));
    let mut outer = Header::request(src, dst, PROTO_UDP).with_dst_port(rsim_functions::VCMP_PORT);
    outer.src_port = FieldValue::Known(2426);
    outer.dscp = FieldValue::Known(0);
    outer.ecn = FieldValue::Known(0);
    outer.fragment = FieldValue::Known(rsim_core::Fragment::Unfragmented);
    outer.src_mac = FieldValue::Unknown;
    outer.dst_mac = FieldValue::Unknown;
    outer = outer.untagged();
    outer.encap = vec![Encap::Vcmp {
        src,
        dst,
        segment: 1,
    }];
    let inner = udp("192.0.2.1", 40000, "192.0.2.2", 53).untagged();
    let input = single(&arena, inner).encapsulate(&outer).done;
    let ctx = Context {
        vrf: Attr::Known(rsim_core::VrfId::new("default")),
        ..Context::default()
    };
    let branches = decap.apply(&input, &ctx, &FlowState::new());
    let outcomes: Vec<&Outcome> = branches.iter().map(|b| &b.outcome).collect();
    assert_eq!(outcomes, [&Outcome::Unknown]);
    check_contract(&decap, &input, &ctx, &branches).unwrap();
    assert_eq!(branches[0].reason.code, ReasonCode::UnhandledStanza);
    assert!(
        branches[0]
            .reason
            .detail
            .contains("VCMP segment 1 with the next function r1/plain")
    );
    assert_eq!(branches[0].packets, input);
    let mut decap = decap;
    decap.segments.insert(1, ("blue".into(), fid("r1/blue")));
    let good = decap.apply(&input, &ctx, &FlowState::new());
    assert_eq!(good.len(), 1);
    assert_eq!(good[0].outcome, Outcome::Forward(fid("r1/blue")));
    assert_eq!(good[0].ctx.vrf, Attr::Known("blue".into()));
    assert_eq!(good[0].packets, input.decapsulate().done);
}

#[test]
fn a_circuit_from_an_outer_tag_end_to_a_one_tag_end_does_not_strip_the_inner_tag() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let s_tag = rsim_functions::VlanTag {
        vlan: 100,
        tpid: 0x88a8,
    };
    let circuit = rsim_functions::Circuit {
        meta: Meta::new("acct/port/p1/circuit", "acct", &profile),
        port: PortId::new("port/p1"),
        legs: vec![rsim_functions::CircuitLeg {
            circuit: "c1".into(),
            near: rsim_functions::Tags::outer_only(s_tag),
            far: rsim_functions::FarEnd::Port {
                port: PortId::new("port/p2"),
                tags: rsim_functions::Tags::one(rsim_functions::VlanTag::dot1q(300)),
                peer: fid("sw2/in"),
            },
            spans: Vec::new(),
            port_based: false,
        }],
    };
    let spec = |inner: Option<u16>| rsim_core::SetSpec {
        vlan: Some(vec![(100, 100)]),
        vlan_tpid: Some(vec![(0x88a8, 0x88a8)]),
        inner_vlan: inner.map(|v| vec![(v, v)]),
        ..rsim_core::SetSpec::default()
    };
    let two = PacketSet::from_spec(&arena, &spec(Some(50)));
    let one = PacketSet::from_spec(&arena, &spec(None));
    let branches = circuit.apply(&two, &Context::default(), &FlowState::new());
    let outcomes: Vec<&Outcome> = branches.iter().map(|b| &b.outcome).collect();
    assert_eq!(outcomes, [&Outcome::Unknown]);
    let branches = circuit.apply(&one, &Context::default(), &FlowState::new());
    let outcomes: Vec<&Outcome> = branches.iter().map(|b| &b.outcome).collect();
    assert_eq!(outcomes, [&Outcome::Forward(fid("sw2/in"))]);
    let input = two.union(&one);
    let branches = circuit.apply(&input, &Context::default(), &FlowState::new());
    check_contract(&circuit, &input, &Context::default(), &branches).unwrap();
    assert_eq!(branches.len(), 2);
    let unresolved = branches
        .iter()
        .find(|b| b.outcome == Outcome::Unknown)
        .unwrap();
    assert_eq!(unresolved.reason.code, ReasonCode::UnknownAttribute);
    assert!(
        unresolved
            .reason
            .detail
            .contains("the far end keeps no inner tag")
    );
    assert_eq!(unresolved.packets, two);
    let sent = branches
        .iter()
        .find(|b| b.outcome == Outcome::Forward(fid("sw2/in")))
        .unwrap();
    assert_eq!(
        sent.packets,
        one.set_vlan(Some(rsim_core::VlanTag::dot1q(300)))
            .rewrite(&Rewrite {
                l2_priority: Some(FieldValue::Unknown),
                ..Default::default()
            })
    );
}

#[test]
fn a_session_commit_with_no_session_lookup_before_it_is_unknown() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let p = single(
        &arena,
        udp("192.0.2.1", 40000, "198.51.100.2", 53).untagged(),
    );
    let commit = rsim_functions::SessionCommit {
        meta: Meta::new("r1/commit", "r1", &profile),
        next: fid("r1/next"),
        keep_untranslated: true,
    };
    let ctx = Context {
        vrf: Attr::Known(rsim_core::VrfId::new("default")),
        ..Context::default()
    };
    let out = commit.apply(&p, &ctx, &FlowState::new());
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].outcome, Outcome::Unknown);
    assert_eq!(out[0].reason.code, ReasonCode::UnknownAttribute);
    assert_eq!(out[0].reason.detail, "session state not known");
    assert_eq!(out[0].state.session_count(), 0);
    assert_eq!(out[0].packets, p);
    let fresh = Context {
        session: Attr::Known(SessionMatch::New { entry: p.clone() }),
        ..ctx
    };
    let entered = commit.apply(&p, &fresh, &FlowState::new());
    assert_eq!(entered.len(), 1);
    assert_eq!(entered[0].outcome, Outcome::Forward(fid("r1/next")));
    assert_eq!(entered[0].reason.code, ReasonCode::SessionCreated);
    assert_eq!(entered[0].state.session_count(), 1);
}

#[test]
fn a_firewall_policy_with_no_session_lookup_before_it_reads_the_flow_as_untracked() {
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
    let input = single(
        &arena,
        udp("192.0.2.1", 40000, "198.51.100.2", 53).untagged(),
    );
    let branches = policy.apply(&input, &Context::default(), &FlowState::new());
    let outcomes: Vec<&Outcome> = branches.iter().map(|b| &b.outcome).collect();
    assert_eq!(outcomes, [&Outcome::Unknown]);
    assert_eq!(branches[0].reason.code, ReasonCode::MatchUnknown);
    assert!(
        branches[0]
            .reason
            .detail
            .contains("new and established give different results")
    );
    for (session, want) in [
        (
            SessionMatch::Untracked {
                entry: input.clone(),
            },
            Outcome::Unknown,
        ),
        (
            SessionMatch::New {
                entry: input.clone(),
            },
            Outcome::Forward(fid("fw1/next")),
        ),
        (
            SessionMatch::Reply {
                device: "fw1".into(),
                index: 0,
            },
            Outcome::Drop,
        ),
    ] {
        let c = Context {
            session: Attr::Known(session),
            ..Default::default()
        };
        let out = policy.apply(&input, &c, &FlowState::new());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].outcome, want);
        assert_eq!(out[0].packets, input);
    }
}

#[test]
fn a_wireguard_encapsulation_with_no_source_zone_clears_the_source_zone() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let wg = rsim_functions::WireguardEncap::new(
        Meta::new("r1/wireguard/wg0", "r1", &profile),
        InterfaceId::new("wg0"),
        vec![rsim_functions::WireguardPeer {
            name: "p1".into(),
            allowed: vec!["198.51.100.0/24".parse().unwrap()],
            endpoint: Some((ip("203.0.113.9"), 51820)),
            source: Ok(ip("192.0.2.1")),
            source_interface: Some(InterfaceId::new("eth0")),
            spans: Vec::new(),
        }],
        rsim_functions::WireguardSettings {
            dscp: FieldValue::Known(0),
            overhead: rsim_functions::Overhead::default(),
            listen_port: Some(51820),
            unknown: None,
            src_zone: Attr::Unset,
            underlay: rsim_core::VrfId::new("default"),
            next: fid("r1/route"),
        },
    );
    assert!(!wg.provides().contains(&ContextAttr::SrcZone));
    assert!(wg.clears().contains(&ContextAttr::SrcZone));
    let input = single(
        &arena,
        udp("192.0.2.10", 40000, "198.51.100.5", 53).untagged(),
    );
    let c = Context {
        src_zone: Attr::Known("tenant".into()),
        ..Default::default()
    };
    let branches = wg.apply(&input, &c, &FlowState::new());
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0].outcome, Outcome::Forward(fid("r1/route")));
    assert_eq!(branches[0].ctx.src_zone, Attr::Unset);
    assert_eq!(branches[0].ctx.vrf, Attr::Known("default".into()));
    check_structure(&wg, &c, &branches).unwrap();
}

#[test]
fn a_mac_lookup_with_no_ingress_port_is_unknown() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let bd = BridgeDomainId::new("bd1");
    let mac: rsim_core::Mac = "00:00:5e:00:53:01".parse().unwrap();
    let lookup = rsim_functions::MacLookup {
        meta: Meta::new("sw1/mac", "sw1", &profile),
        tables: BTreeMap::from([(
            bd.clone(),
            BTreeMap::from([(
                mac,
                rsim_functions::MacEntry {
                    port: PortId::new("p1"),
                    spans: Vec::new(),
                },
            )]),
        )])
        .into(),
        egress: BTreeMap::from([(PortId::new("p1"), fid("sw1/p1/out"))]),
        flood: fid("sw1/flood"),
        hairpin: BTreeSet::new(),
        blocked: BTreeMap::new(),
        stacked: BTreeSet::new(),
    };
    assert!(lookup.requires().contains(&ContextAttr::IngressPort));
    let mut h = udp("192.0.2.1", 40000, "192.0.2.2", 53).untagged();
    h.dst_mac = FieldValue::Known(mac);
    let input = single(&arena, h);
    let ctx = Context {
        bridge_domain: Attr::Known(bd),
        ..Context::default()
    };
    let branches = lookup.apply(&input, &ctx, &FlowState::new());
    let outcomes: Vec<&Outcome> = branches.iter().map(|b| &b.outcome).collect();
    assert_eq!(outcomes, [&Outcome::Unknown]);
    assert_eq!(branches[0].reason.code, ReasonCode::UnknownAttribute);
    assert_eq!(branches[0].reason.detail, "ingress port not known");
    for (port, want) in [
        ("p1", Outcome::Drop),
        ("p2", Outcome::Forward(fid("sw1/p1/out"))),
    ] {
        let c = Context {
            ingress_port: Attr::Known(port.into()),
            ..ctx.clone()
        };
        let out = lookup.apply(&input, &c, &FlowState::new());
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].outcome, want);
        assert_eq!(out[0].packets, input);
    }
}

#[test]
fn a_flood_with_no_ingress_port_is_unknown() {
    let arena = SetArena::standalone();
    let profile = generic_router();
    let bd = BridgeDomainId::new("bd1");
    let flood = rsim_functions::Flood {
        meta: Meta::new("sw1/flood", "sw1", &profile),
        ports: BTreeMap::from([(
            bd.clone(),
            vec![
                (PortId::new("p1"), fid("sw1/p1/out")),
                (PortId::new("p2"), fid("sw1/p2/out")),
            ],
        )]),
        stacked: BTreeSet::new(),
    };
    assert!(flood.requires().contains(&ContextAttr::IngressPort));
    let input = single(&arena, udp("192.0.2.1", 40000, "192.0.2.2", 53).untagged());
    let ctx = Context {
        bridge_domain: Attr::Known(bd),
        ..Context::default()
    };
    let branches = flood.apply(&input, &ctx, &FlowState::new());
    let outcomes: Vec<&Outcome> = branches.iter().map(|b| &b.outcome).collect();
    assert_eq!(outcomes, [&Outcome::Unknown]);
    assert_eq!(branches[0].reason.code, ReasonCode::UnknownAttribute);
    assert_eq!(branches[0].reason.detail, "ingress port not known");
    for (port, other) in [("p1", "p2"), ("p2", "p1")] {
        let c = Context {
            ingress_port: Attr::Known(port.into()),
            ..ctx.clone()
        };
        let out = flood.apply(&input, &c, &FlowState::new());
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].outcome,
            Outcome::Forward(fid(&format!("sw1/{other}/out")))
        );
        assert_eq!(out[0].flood_copy.as_ref().unwrap().port.as_str(), other);
        assert_eq!(out[0].packets, input);
    }
}

#[test]
fn an_egress_marking_rewrite_is_a_declared_qos_write() {
    let arena = SetArena::standalone();
    let dev = Dev::new("r1", nxos());
    let mut out = dev.egress(
        "eth1",
        EgressMode::Transparent,
        Some(("r2/in/eth1", None)),
        1,
    );
    out.rewrite = Rewrite {
        dscp: Some(FieldValue::Known(0)),
        ..Rewrite::default()
    };
    assert!(out.qos_writes().contains(&rsim_core::HeaderField::Dscp));
    let mut h = udp("192.0.2.1", 1, "198.51.100.2", 53);
    h.dscp = FieldValue::Known(46);
    let input = single(&arena, h);
    let ctx = Context::default();
    let branches = out.apply(&input, &ctx, &FlowState::new());
    check_contract(&out, &input, &ctx, &branches).unwrap();
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0].outcome, Outcome::Forward(fid("r2/in/eth1")));
    let pair = branches[0].packets.witness().unwrap();
    assert_eq!(pair.original.dscp, FieldValue::Known(46));
    assert_eq!(pair.current.dscp, FieldValue::Known(0));
    assert_eq!(
        branches[0].packets,
        input.rewrite(&Rewrite {
            dscp: Some(FieldValue::Known(0)),
            ..Default::default()
        })
    );
}

#[test]
fn each_decision_has_all_its_indices_and_a_stable_label() {
    let arena = SetArena::standalone();
    let a = single(&arena, udp("192.0.2.1", 1, "198.51.100.1", 53));
    let b = single(&arena, udp("192.0.2.1", 2, "198.51.100.1", 53));
    let all = a.union(&b);
    let mut parts = vec![
        alt(branch(a), 0),
        alt(branch(b), 0),
        alt(branch(all.clone()), 1),
    ];
    assert!(check_partition(&all, &parts).is_ok());
    assert!(rsim_engine::check_shape(&parts[..2]).is_err());
    parts[1].alternative.as_mut().unwrap().label = "other".into();
    assert!(rsim_engine::check_shape(&parts).is_err());
    for (count, index) in [(0, 0), (2, 2), (u32::MAX, 0)] {
        let mut bad = branch(all.clone());
        bad.flood_copy = Some(rsim_core::FloodCopy {
            flood: fid("r1/flood"),
            key: "".into(),
            port: PortId::new("eth0"),
            count,
            index,
        });
        assert!(rsim_engine::check_shape(&[bad]).is_err());
    }
}

#[test]
fn a_preserving_edge_keeps_the_vrf_and_rejects_an_undeclared_target() {
    let f = rsim_functions::VcmpDecap {
        meta: Meta::new("r1/decap", "r1", &generic_router()),
        segments: [(1, ("blue".into(), fid("r1/segment")))].into(),
        plain: Some(fid("r1/plain")),
    };
    let ctx = Context {
        vrf: Attr::Known("blue".into()),
        ..Context::default()
    };
    let mut output = branch(single(
        &SetArena::standalone(),
        udp("192.0.2.1", 1, "198.51.100.1", 53),
    ));
    output.outcome = Outcome::Forward(fid("r1/plain"));
    output.ctx = ctx.clone();
    assert!(check_structure(&f, &ctx, std::slice::from_ref(&output)).is_ok());
    output.ctx.vrf = Attr::Known("red".into());
    assert!(check_structure(&f, &ctx, std::slice::from_ref(&output)).is_err());
    output.ctx = ctx.clone();
    output.outcome = Outcome::Forward(fid("r1/decap"));
    assert!(check_structure(&f, &ctx, &[output]).is_err());
}

#[test]
fn the_route_selection_separates_groups_with_the_same_hops() {
    use rsim_functions::{Fib, Route, RouteKind, RouteLookup, RouteNextHop};
    for order in [[1, 2, 3, 4], [4, 3, 2, 1]] {
        let r = Dev::new("r1", nxos());
        let mut b = TwinBuilder::new();
        b.add(r.ingress("eth0", "vrf", 1));
        b.add(r.vrf(&[("eth0", "blue")], "lookup", 2));
        let mut table = Fib::new();
        for n in order {
            let hops = ["deliver", "deny"]
                .into_iter()
                .map(|target| RouteNextHop {
                    interface: InterfaceId::new(target),
                    gateway: None,
                    next: r.id(target),
                })
                .collect();
            let route = Route::new(RouteKind::Static, hops, Vec::new());
            table.insert(
                pfx(&format!("198.51.100.{n}/32")),
                if n > 2 {
                    route.with_selection("selection not collected")
                } else {
                    route
                },
            );
        }
        b.add(RouteLookup {
            meta: r.meta("lookup", 3, 6),
            tables: [("blue".into(), table)].into(),
            fallback: None,
            local: None,
        });
        let mut deny = r.acl("deny", "deny", Vec::new(), "deliver", 7);
        deny.default = RuleAction::Deny;
        b.add(deny);
        b.add(rsim_functions::DeviceDelivery {
            meta: r.meta("deliver", 8, 8),
        });
        let twin = b.build().unwrap();
        let arena = twin.arena(None);
        let sets: Vec<_> = (1..=4)
            .map(|n| single(&arena, udp("192.0.2.1", 1, &format!("198.51.100.{n}"), 53)))
            .collect();
        let run = |s| {
            Executor::new(&twin)
                .run(&Query::set(s).with_ingress("r1", "eth0").without_reply())
                .unwrap()
        };
        let mixed = run(sets.iter().cloned().reduce(|a, b| a.union(&b)).unwrap());
        for (i, s) in sets.iter().enumerate() {
            let got = summaries_of(&mixed, s);
            let one = run(s.clone());
            assert_eq!(
                got.as_slice(),
                std::slice::from_ref(one.single_summary().unwrap())
            );
            if i < 2 {
                assert_eq!(
                    got,
                    [Summary::DependsOnPath(
                        [
                            rsim_core::VerdictKind::Deliver,
                            rsim_core::VerdictKind::Drop
                        ]
                        .into()
                    )]
                );
            } else {
                assert!(
                    matches!(got.as_slice(), [Summary::Same(Verdict::Unknown(r))] if r.code == ReasonCode::SelectionNotCollected && r.detail.contains("r1/lookup"))
                );
            }
            for answer in [&mixed, &one] {
                let mut decisions = BTreeSet::new();
                for b in answer.branches() {
                    let part = b.packets.copy_to(&arena).filter_original(s);
                    if part.is_empty() {
                        continue;
                    }
                    assert_eq!(part, *s);
                    let alt = b.steps.iter().find_map(|s| s.alternative.as_ref()).unwrap();
                    assert_eq!(
                        alt.kind,
                        if i < 2 {
                            AlternativeKind::Choice
                        } else {
                            AlternativeKind::Candidate
                        }
                    );
                    assert_eq!(alt.count, 2);
                    assert!(decisions.insert(alt.index));
                    if alt.index == 0 {
                        assert_eq!(b.verdict, &delivered_to_r1());
                    } else {
                        assert!(matches!(b.verdict,Verdict::Drop(r) if r.code==ReasonCode::Denied));
                    }
                }
                assert_eq!(decisions, BTreeSet::from([0, 1]));
            }
        }
    }
}

#[test]
fn the_device_reply_needs_a_unique_lookup_for_the_receiving_vrf() {
    use rsim_functions::{Fib, Route, RouteKind, RouteLookup};
    for (local, other) in [("first", "second"), ("second", "first")] {
        let r = Dev::new("r1", nxos());
        let mut b = TwinBuilder::new();
        b.add(r.ingress("eth0", "vrf", 1));
        b.add(r.vrf(&[("eth0", "blue")], "split", 2));
        b.add(Pass {
            split: Some((40000, r.id(local))),
            ..Pass::new("r1/split", &format!("r1/{other}"))
        });
        for name in [local, other] {
            let mut fib = Fib::new();
            if name == local {
                fib.insert(
                    pfx("198.51.100.1/32"),
                    Route::new(RouteKind::Local, Vec::new(), Vec::new()),
                );
                fib.insert(
                    pfx("192.0.2.1/32"),
                    Route::new(RouteKind::Null, Vec::new(), Vec::new()),
                );
            }
            b.add(RouteLookup {
                meta: r.meta(name, 3, 4),
                tables: [("blue".into(), fib)].into(),
                fallback: None,
                local: None,
            });
        }
        let twin = b.build().unwrap();
        let q = Query::path(&twin, &udp("192.0.2.1", 40000, "198.51.100.1", 53))
            .with_ingress("r1", "eth0");
        let answer = Executor::new(&twin).run(&q).unwrap();
        assert_eq!(answer.verdict(), Some(&delivered_to_r1()));
        assert!(
            matches!(&answer.replies[0].result,rsim_engine::ReplyResult::NotRun(why) if why.contains("ambiguous") && why.contains("blue"))
        );
    }
}

#[test]
fn moving_a_warm_hand_off_into_a_shared_build_recompiles_the_tagged_target() {
    use rsim_core::{Mac, SetSpec, VlanTag};
    use rsim_functions::{DeviceDelivery, Layer3HandOff, TagRules};
    let mac = Mac([0, 0, 0x5e, 0, 0x53, 1]);
    let tag = VlanTag::dot1q(20);
    let r = Dev::new("r1", nxos());
    let make = |name| Layer3HandOff {
        compiled: Default::default(),
        meta: r.meta("handoff", 1, 1),
        tags: TagRules::not_known(&[0x8100], None),
        macs: [mac].into(),
        untagged: None,
        unknown_mac_reason: None,
        tagged: [(tag, r.id(name))].into(),
        stacked: BTreeMap::new(),
    };
    let build = |f: Layer3HandOff, base: Option<&rsim_engine::Twin>| {
        let mut b = TwinBuilder::new();
        if let Some(t) = base {
            b.share(t.shared_functions());
        }
        b.add(f);
        for name in ["old", "new"] {
            b.add(DeviceDelivery {
                meta: r.meta(name, 2, 2),
            });
        }
        b.build().unwrap()
    };
    let target = |t: &rsim_engine::Twin| {
        let p = PacketSet::from_spec(
            &t.arena(None),
            &SetSpec {
                dst_mac: Some(vec![mac]),
                vlan: Some(vec![(20, 20)]),
                ..Default::default()
            },
        );
        let f = t.function(&r.id("handoff")).unwrap();
        let branches = f.apply(&p, &Context::default(), &FlowState::new());
        check_structure(f.as_ref(), &Context::default(), &branches).unwrap();
        branches[0].outcome.clone()
    };
    let old = build(make("old"), None);
    let mut warm = make("old");
    assert!(!warm.predicates().is_empty());
    warm.tagged.insert(tag, r.id("new"));
    let held = build(warm, Some(&old));
    assert_eq!(target(&held), target(&build(make("new"), None)));
    assert_eq!(target(&held), Outcome::Forward(r.id("new")));
    assert_eq!(target(&old), Outcome::Forward(r.id("old")));
}

#[test]
fn a_wide_flood_checks_room_before_cloning_each_copy() {
    let bd = BridgeDomainId::new("bd");
    let flood = rsim_functions::Flood {
        meta: Meta::new("sw/flood", "sw", &generic_router()),
        ports: [(
            bd.clone(),
            (0..4096)
                .map(|i| (PortId::new(format!("p{i}")), fid("sw/out")))
                .collect(),
        )]
        .into(),
        stacked: BTreeSet::new(),
    };
    let p = single(
        &SetArena::standalone(),
        udp("192.0.2.1", 53, "198.51.100.1", 40000).untagged(),
    );
    let ctx = Context {
        bridge_domain: Attr::Known(bd),
        ingress_port: Attr::Known("p0".into()),
        ..Context::default()
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    let polls = Arc::new(AtomicUsize::new(0));
    let stop = rsim_core::work::Stop::when({
        let polls = polls.clone();
        move || {
            polls.fetch_add(1, Ordering::Relaxed);
            false
        }
    });
    let measured = |room| {
        polls.store(0, Ordering::Relaxed);
        let result = stop.scope(|| flood.apply_bounded(&p, &ctx, &FlowState::new(), room));
        (result, polls.load(Ordering::Relaxed))
    };
    for room in [1, 4094] {
        let (none, checks) = measured(room);
        assert!(none.is_none());
        assert_eq!(checks, 2, "entry and exit only");
    }
    let (copies, checks) = measured(4095);
    assert!(checks >= 2 + 4095 / 128);
    let copies = copies.unwrap();
    assert_eq!(copies.len(), 4095);
    for (i, b) in copies.iter().enumerate() {
        let c = b.flood_copy.as_ref().unwrap();
        assert_eq!(c.port.as_str(), format!("p{}", i + 1));
        assert_eq!(c.index, i as u32);
        assert_eq!(b.packets, p);
        assert_eq!(b.outcome, Outcome::Forward(fid("sw/out")));
    }
    rsim_engine::check_shape(&copies).unwrap();
}

#[test]
fn a_broadcast_always_floods_even_with_a_learned_entry() {
    use rsim_core::Mac;
    use rsim_functions::{Flood, MacEntry, MacLookup, PortEgress, TagRules};
    let broadcast = Mac([255; 6]);
    let unicast = Mac([0, 0, 94, 0, 83, 1]);
    for (dst, learned) in [
        (unicast, true),
        (unicast, false),
        (broadcast, false),
        (broadcast, true),
    ] {
        let sw = Dev::new("sw1", generic_router());
        let bd = BridgeDomainId::new("bd1");
        let mut b = TwinBuilder::new();
        b.add(sw.ingress("p1", "port", 1));
        b.add(PortIngress {
            meta: sw.meta("port", 2, 2),
            port: PortId::new("p1"),
            native: Some(bd.clone()),
            tagged: BTreeMap::new(),
            tags: TagRules::not_known(&[0x8100], None),
            next: sw.id("mac"),
        });
        let mut ports = Vec::new();
        for name in ["p1", "p2", "p3"] {
            let port = PortId::new(name);
            b.add(PortEgress {
                transparent: false,
                meta: sw.meta(name, 3, 3),
                port: port.clone(),
                native: Some(bd.clone()),
                tagged: BTreeMap::new(),
                hosts: BTreeMap::new(),
                peers: Vec::new(),
                stacked: Default::default(),
                mtu: None,
            });
            ports.push((port, sw.id(name)));
        }
        let mut table = BTreeMap::new();
        if learned {
            table.insert(
                dst,
                MacEntry {
                    port: PortId::new("p1"),
                    spans: vec![sw.span(4, 4)],
                },
            );
        }
        b.add(MacLookup {
            meta: sw.meta("mac", 4, 4),
            tables: BTreeMap::from([(bd.clone(), table)]).into(),
            egress: ports.iter().cloned().collect(),
            flood: sw.id("flood"),
            hairpin: BTreeSet::new(),
            blocked: BTreeMap::new(),
            stacked: Default::default(),
        });
        b.add(Flood {
            meta: sw.meta("flood", 5, 5),
            ports: BTreeMap::from([(bd, ports)]),
            stacked: Default::default(),
        });
        let t = b.build().unwrap();
        let mut h = Header::request(ip("192.0.2.1"), ip("192.0.2.255"), PROTO_UDP)
            .with_src_port(40000)
            .with_dst_port(53)
            .untagged();
        h.dst_mac = FieldValue::Known(dst);
        let a = Executor::new(&t)
            .run(
                &Query::path(&t, &h)
                    .with_ingress("sw1", "p1")
                    .without_reply(),
            )
            .unwrap();
        if learned && dst == unicast {
            assert!(matches!(a.verdict(), Some(Verdict::Drop(_))));
        } else {
            let mut ports = Vec::new();
            for branch in a.branches() {
                assert!(
                    matches!(branch.verdict,Verdict::Unknown(r) if r.code==ReasonCode::NoLink),
                    "{:?}",
                    branch.verdict
                );
                ports.push(
                    branch
                        .steps
                        .iter()
                        .find_map(|s| s.flood_copy.as_ref())
                        .unwrap()
                        .port
                        .clone(),
                );
            }
            ports.sort();
            assert_eq!(ports, [PortId::new("p2"), PortId::new("p3")]);
        }
    }
}

#[test]
fn multicast_mac_admission_is_per_group_in_a_set() {
    use rsim_core::Mac;
    use rsim_functions::{DeviceDelivery, Layer3HandOff, TagRules};
    let p = Dev::new("p", generic_router());
    let r = Dev::new("r1", nxos());
    let mut b = TwinBuilder::new();
    b.add(p.ingress("x", "out/x", 1));
    b.add(p.egress("x", EgressMode::Transparent, Some(("r1/handoff", None)), 2));
    b.add(
        Layer3HandOff {
            compiled: Default::default(),
            meta: r.meta("handoff", 1, 1),
            tags: TagRules::not_known(&[0x8100], None),
            macs: [Mac([0, 0, 94, 0, 83, 1])].into(),
            untagged: Some(r.id("deliver")),
            unknown_mac_reason: None,
            tagged: BTreeMap::new(),
            stacked: BTreeMap::new(),
        }
        .with_multicast(true),
    );
    b.add(DeviceDelivery {
        meta: r.meta("deliver", 2, 2),
    });
    let t = b.build().unwrap();
    let arena = t.arena(None);
    for (src, destinations, group_mac) in [
        (
            "192.0.2.1",
            ["233.252.0.20", "233.252.0.21", "198.51.100.1"],
            Mac([1, 0, 94, 124, 0, 20]),
        ),
        (
            "2001:db8::1",
            ["ff0e::14", "ff0e::15", "2001:db8::2"],
            Mac([0x33, 0x33, 0, 0, 0, 20]),
        ),
    ] {
        for mac in [Mac([0, 0, 94, 0, 83, 2]), group_mac] {
            let packets = destinations.map(|dst| {
                let mut h = Header::request(ip(src), ip(dst), PROTO_UDP)
                    .with_src_port(40000)
                    .with_dst_port(5000)
                    .untagged();
                h.dst_mac = FieldValue::Known(mac);
                single(&arena, h)
            });
            for input in [
                packets[0].clone(),
                packets[1].clone(),
                packets[2].clone(),
                packets[0].union(&packets[1]),
            ] {
                let a = Executor::new(&t)
                    .run(
                        &Query::set(input.clone())
                            .with_ingress("p", "x")
                            .without_reply(),
                    )
                    .unwrap();
                let mut covered = input.empty();
                let mut delivered = input.empty();
                for branch in a.branches() {
                    let hits = branch.packets.copy_to(&arena).project_original();
                    assert_eq!(hits.difference(&covered), hits);
                    covered = covered.union(&hits);
                    if mac == group_mac && hits.difference(&packets[0]).is_empty() {
                        delivered = delivered.union(&hits);
                        assert!(matches!(branch.verdict, Verdict::Deliver(_)));
                    } else {
                        assert!(
                            matches!(branch.verdict,Verdict::Drop(r) if r.code==ReasonCode::Denied),
                            "{:?}",
                            branch.verdict
                        );
                    }
                }
                assert_eq!(covered, input);
                assert_eq!(
                    delivered,
                    if mac == group_mac {
                        input.intersect(&packets[0])
                    } else {
                        input.empty()
                    }
                );
            }
        }
    }
}

#[test]
fn a_reply_with_an_unknown_source_port_has_no_proven_mismatch() {
    use rsim_engine::{ReplyResult, ReturnTarget};
    for (wrong_ip, port, target) in [
        (false, None, ReturnTarget::Sender),
        (false, Some(FieldValue::Known(444)), ReturnTarget::Other),
        (false, Some(FieldValue::Unknown), ReturnTarget::Unverified),
        (true, Some(FieldValue::Unknown), ReturnTarget::Other),
        (true, Some(FieldValue::Known(444)), ReturnTarget::Other),
        (true, None, ReturnTarget::Other),
    ] {
        let mut b = chain(2, 0, 0);
        b.replace(|f| {
            if f.id().as_str() != "r1/out/west" {
                return None;
            }
            let mut out = (f as &dyn std::any::Any)
                .downcast_ref::<Egress>()
                .unwrap()
                .clone();
            out.rewrite.src_port = port;
            if wrong_ip {
                out.rewrite.src_ip = Some(FieldValue::Known(ip("10.255.0.11")));
            }
            Some(Arc::new(out))
        });
        let t = b.build().unwrap();
        let h = Header::request(ip("10.254.0.10"), ip("10.255.0.10"), rsim_core::PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(443);
        let a = Executor::new(&t)
            .run(&Query::path(&t, &h).with_ingress("r0", "west"))
            .unwrap();
        let ReplyResult::Ran(reply) = &a.replies[0].result else {
            panic!()
        };
        let rb = reply.branches().next().unwrap();
        assert!(matches!(rb.verdict, Verdict::Deliver(_)));
        assert_eq!(reply.runs[rb.run].return_target(rb.end), target);
    }
}

#[test]
fn a_loop_partition_reports_the_qos_of_its_own_output() {
    use rsim_core::Mac;
    let t = mac_loop().build().unwrap();
    let arena = t.arena(None);
    let [a, b] = [(2, 0, 0), (3, 46, 2)].map(|(suffix, dscp, ecn)| {
        let mut h = Header::request(ip("192.0.2.10"), ip("203.0.113.1"), rsim_core::PROTO_TCP)
            .with_src_port(40000)
            .with_dst_port(80)
            .with_tcp_flags(2)
            .with_dscp(dscp)
            .with_ecn(ecn)
            .untagged();
        h.src_mac = FieldValue::Known(Mac([0, 0, 94, 0, 83, suffix]));
        h.dst_mac = FieldValue::Known(Mac([0, 0, 94, 0, 83, 1]));
        single(&arena, h)
    });
    for input in [a.clone(), b.clone(), a.union(&b), b.union(&a)] {
        let answer = Executor::new(&t)
            .run(
                &Query::set(input.clone())
                    .with_ingress("r1", "eth1")
                    .without_reply(),
            )
            .unwrap();
        let mut covered = input.empty();
        for branch in answer.branches() {
            let packets = branch.packets.copy_to(&arena);
            let original = packets.project_original();
            assert!(covered.intersect(&original).is_empty());
            covered = covered.union(&original);
            for (p, dscp, ecn) in [(&a, 0, 0), (&b, 46, 2)] {
                let cell = packets.filter_original(p);
                if cell.is_empty() {
                    continue;
                }
                assert_eq!(cell.project_original(), *p);
                assert_eq!(
                    cell.dscp(),
                    rsim_core::Uniform::Value(FieldValue::Known(dscp))
                );
                assert_eq!(
                    cell.ecn(),
                    rsim_core::Uniform::Value(FieldValue::Known(ecn))
                );
            }
            assert!(matches!(branch.verdict,Verdict::Drop(r) if r.code==ReasonCode::Loop));
            for step in branch.steps {
                assert_eq!(step.qos.dscp, step.output.dscp(), "{}", step.function);
                assert_eq!(step.qos.ecn, step.output.ecn(), "{}", step.function);
            }
        }
        assert_eq!(covered, input);
    }
}

#[test]
fn an_exhaustive_acl_permits_an_allocated_port() {
    use PortTranslation::{Allocate, To};
    use rsim_core::{ObjectId, PortCond};
    use rsim_functions::{NatAction, PortTranslation, SourceNat};
    for (port, ranges, uncertain) in [
        (To(32767), vec![(0, 32767), (32768, 65535)], false),
        (To(32768), vec![(0, 32767), (32768, 65535)], false),
        (To(32768), vec![(0, 32767), (32769, 65535)], false),
        (Allocate, vec![(0, 65535)], false),
        (Allocate, vec![(0, 32767), (32769, 65535)], true),
        (Allocate, vec![(0, 32767), (32768, 65535)], false),
        (Allocate, vec![(32768, 65535), (0, 32767)], false),
    ] {
        let r = Dev::new("r", generic_router());
        let mut b = TwinBuilder::new();
        b.add(r.ingress("in", "vrf", 1));
        b.add(r.vrf(&[], "session-lookup", 2));
        b.add(r.session_lookup("route"));
        b.add(r.routes(
            "default",
            &[(
                "203.0.113.1/32",
                rsim_functions::RouteKind::Static,
                &[("wg0", None, "snat")],
            )],
            4,
        ));
        let rule = Rule::new(
            "dns",
            RulePredicate::exact(m_src_dst(&[], &["203.0.113.1/32"])),
            NatAction::Translate {
                addr: ip("198.51.100.2"),
                port,
            },
        )
        .with_span(r.span(3, 3));
        b.add(SourceNat::new(
            r.meta("snat", 5, 5),
            ObjectId::new("clients"),
            vec![(None, rule)],
            r.id("session-commit"),
        ));
        b.add(r.session_commit("acl"));
        let rules = ranges
            .iter()
            .map(|&range| {
                Rule::new(
                    format!("{}", range.0),
                    RulePredicate::exact(MatchFields {
                        src_port: PortCond::In(vec![range]),
                        ..MatchFields::any()
                    }),
                    RuleAction::Permit,
                )
                .with_span(r.span(7, 7))
            })
            .collect();
        let mut acl = r.acl("acl", "ports", rules, "out/wg0", 7);
        acl.default = RuleAction::Deny;
        b.add(acl);
        let mut out = r.egress("wg0", EgressMode::Transparent, None, 9);
        out.exit = Some(ExitMark::Owner);
        b.add(out);
        let t = b.build().unwrap();
        let h = Header::request(ip("192.0.2.1"), ip("203.0.113.1"), PROTO_UDP)
            .with_src_port(40000)
            .with_dst_port(53);
        let a = Executor::new(&t)
            .run(&Query::set(single(&t.arena(None), h)).with_ingress("r", "in"))
            .unwrap();
        assert!(a.replies.is_empty());
        assert_eq!(a.branch_count(), 1);
        for b in a.branches() {
            let pair = b.packets.witness().unwrap();
            assert_eq!(pair.original.src_port, FieldValue::Known(40000));
            assert_eq!(pair.current.src_ip, FieldValue::Known(ip("198.51.100.2")));
            if let To(fixed) = port {
                assert_eq!(pair.current.src_port, FieldValue::Known(fixed));
            } else {
                assert_eq!(pair.current.src_port, FieldValue::Unknown);
            }
            if uncertain {
                assert!(
                    matches!(b.verdict,Verdict::Unknown(r) if r.code==ReasonCode::MatchUnknown && r.detail.contains("source port unknown"))
                );
            } else if port == To(32768) && ranges[1].0 == 32769 {
                assert!(matches!(b.verdict,Verdict::Drop(r) if r.code==ReasonCode::Denied));
            } else {
                assert!(
                    matches!(b.verdict,Verdict::Exit(e) if e.interface.as_str()=="wg0"),
                    "{port:?} {ranges:?} {:?}",
                    b.verdict
                );
            }
        }
    }
}

#[test]
fn an_unknown_input_port_has_no_allocation_writer() {
    use rsim_core::{HeaderField, PortCond};
    let d = Dev::new("dev", generic_router());
    let dns = Match::any()
        .with_protocol(ValueCond::one(PROTO_UDP))
        .with_dst_port(PortCond::one(53));
    let mut acl = d.acl(
        "acl",
        "dns",
        vec![
            Rule::new(
                "bounded",
                RulePredicate::bounded(dns.clone().with_ecn(ValueCond::one(1)), dns.clone()),
                RuleAction::Permit,
            ),
            Rule::new("deny", RulePredicate::exact(dns), RuleAction::Deny),
        ],
        "next",
        1,
    );
    acl.default = RuleAction::Permit;
    let mut h = udp("192.0.2.1", 22, "198.51.100.1", 53).with_ecn(1);
    h.dst_port = FieldValue::Unknown;
    let input = single(&SetArena::standalone(), h);
    let decide = |acl: &AclMatch, packets: &PacketSet, state: &FlowState| {
        let out = acl.apply(packets, &Context::default(), state);
        check_partition(packets, &out).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(&out[0].packets, packets);
        out.into_iter().next().unwrap()
    };
    let raw = FlowState::new();
    let src = raw.with_unknown_rebound(&input, HeaderField::SrcPort);
    let dst = raw.with_unknown_rebound(&input, HeaderField::DstPort);
    let session = rsim_core::Session {
        entry_flow: input.clone(),
        commit_flow: input.clone(),
        translated: true,
        vrf: None,
        ingress_interface: None,
        created_by: d.id("nat"),
    };
    let (mut committed, _) = dst.with_session(&DeviceId::new("dev"), session);
    let mut deny = acl.clone();
    deny.default = RuleAction::Deny;
    for (state, source, destination) in [
        (&raw, false, false),
        (&src, true, false),
        (&dst, false, true),
        (&committed, false, true),
    ] {
        assert_eq!(state.has_port_writer(true), source);
        assert_eq!(state.has_port_writer(false), destination);
        let allowed = decide(&acl, &input, state);
        assert_eq!(allowed.outcome, Outcome::Forward(d.id("next")));
        assert!(allowed.reason.detail.contains("bounded"));
        assert!(allowed.reason.detail.contains("default action"));
        assert!(!allowed.reason.detail.contains("rule deny"));
        let unknown = decide(&deny, &input, state);
        assert_eq!(unknown.outcome, Outcome::Unknown);
        assert_eq!(unknown.reason.code, ReasonCode::MatchUnknown);
        for (port, expected) in [(53, Outcome::Forward(d.id("next"))), (54, Outcome::Drop)] {
            let known = input.rewrite(&Rewrite {
                dst_port: Some(FieldValue::Known(port)),
                ..Default::default()
            });
            assert_eq!(decide(&deny, &known, state).outcome, expected);
        }
    }
    assert!(input.arena().fault().is_none());
    committed.start_reply();
    assert!(committed.has_port_writer(true));
    assert!(!committed.has_port_writer(false));
}

#[test]
fn an_unpinned_overlay_needs_evidence_for_every_tunnel_before_dropping() {
    let arena = SetArena::standalone();
    let input = single(&arena, udp("192.0.2.1", 40000, "198.51.100.1", 53));
    let mut sel = OverlaySelect {
        inventory_complete: true,
        stale_modules: Default::default(),
        meta: Meta::new("edge1/sdwan/select", "edge1", &generic_router()),
        far: "hub1".into(),
        segment: 0,
        tunnels: Vec::new(),
        steering: vec![],
        mandatory: BTreeSet::new(),
    };
    let decide = |select: &OverlaySelect| {
        let out = select.apply(&input, &Context::default(), &FlowState::new());
        rsim_engine::check_partition(&input, &out).unwrap();
        assert_eq!(out.len(), 1);
        out.into_iter().next().unwrap()
    };
    let empty = decide(&sel);
    assert_eq!(empty.outcome, Outcome::Drop);
    assert_eq!(empty.reason.code, ReasonCode::NoNeighbour);
    // Missing inventories from the edge and gateway collectors are
    // incomplete even when they return no link pairs.
    sel.inventory_complete = false;
    let missing = decide(&sel);
    assert_eq!(missing.outcome, Outcome::Unknown);
    assert_eq!(missing.reason.code, ReasonCode::IncompleteTable);
    sel.inventory_complete = true;
    for i in 1..=2 {
        sel.tunnels.push(OverlayTunnel {
            link: format!("WAN{i}"),
            far_link: format!("WAN{i}"),
            transport: "public".into(),
            state: TunnelState::Down,
            state_reason: None,
            far_paths: None,
            next: fid(&format!("edge1/t{i}")),
            spans: vec![SourceSpan::line("links", i)],
        });
    }
    sel.tunnels[1].state = TunnelState::Up;
    assert_eq!(decide(&sel).outcome, Outcome::Forward(fid("edge1/t2")));
    sel.tunnels[1].state = TunnelState::NotCollected;
    let gap = decide(&sel);
    assert_eq!(gap.outcome, Outcome::Unknown);
    assert_eq!(gap.reason.code, ReasonCode::NotCollected);
    assert_eq!(gap.spans, [SourceSpan::line("links", 2)]);
    assert_eq!(gap.reason.detail, "tunnel state to hub1 not collected");
    sel.tunnels[1].state = TunnelState::Down;
    let dropped = decide(&sel);
    assert_eq!(dropped.outcome, Outcome::Drop);
    assert_eq!(dropped.reason.code, rsim_core::ReasonCode::NoNeighbour);
    for i in 1..=2 {
        assert!(dropped.spans.contains(&SourceSpan::line("links", i)));
    }
}

#[test]
fn route_choices_and_multicast_copies_are_admitted_as_complete_groups() {
    use rsim_functions::{McastRoute, MulticastLookup, RouteKind};
    let d = Dev::new("edge", generic_router());
    let arena = SetArena::standalone();
    let packets = |dst| single(&arena, udp("192.0.2.1", 40000, dst, 53));
    let ctx = Context {
        vrf: Attr::Known("default".into()),
        ingress_interface: Attr::Known("in".into()),
        ..Context::default()
    };
    let state = FlowState::new();
    let outputs = [
        ("a", None, "out/a"),
        ("b", None, "out/b"),
        ("c", None, "out/c"),
    ];
    let route = d.routes(
        "default",
        &[
            ("198.51.100.0/25", RouteKind::Static, &outputs),
            ("198.51.100.128/25", RouteKind::Static, &outputs),
            ("203.0.113.1/32", RouteKind::Null, &[]),
        ],
        5,
    );
    let multicast = MulticastLookup {
        meta: d.meta("multicast", 10, 10),
        routes: BTreeMap::from([(
            "default".into(),
            vec![McastRoute {
                source: None,
                group: "233.252.0.0/24".parse().unwrap(),
                iif: Some("in".into()),
                oifs: vec![
                    Some(("in".into(), d.id("out/in"))),
                    Some(("a".into(), d.id("out/a"))),
                    Some(("a".into(), d.id("out/a"))),
                    None,
                    Some(("b".into(), d.id("out/b"))),
                ],
                spans: vec![d.span(11, 11)],
            }],
        )]),
        unicast: None,
        rpf_interface: None,
        unknown: None,
        compiled: Default::default(),
    };
    for (f, group) in [
        (
            &route as &dyn NetFunction,
            packets("198.51.100.1").union(&packets("198.51.100.129")),
        ),
        (&multicast as &dyn NetFunction, packets("233.252.0.1")),
    ] {
        let expected = f.apply(&group, &ctx, &state);
        assert_eq!(expected.len(), 3);
        check_contract(f, &group, &ctx, &expected).unwrap();
        let routing = f.id() == route.id();
        let mut targets = BTreeSet::new();
        for b in &expected {
            assert_eq!(b.packets.project_original(), group.project_original());
            if let Outcome::Forward(next) = &b.outcome {
                assert!(targets.insert(next.clone()));
                let port = b.ctx.egress_interface.known().unwrap();
                assert_eq!(*next, d.id(&format!("out/{port}")));
                if !routing {
                    assert_eq!(b.flood_copy.as_ref().unwrap().port.as_str(), port.as_str());
                }
            } else {
                assert!(!routing);
                assert_eq!(b.outcome, Outcome::Unknown);
                assert_eq!(b.reason.code, ReasonCode::IncompleteTable);
                assert!(b.reason.detail.contains("outgoing interface not known"));
            }
        }
        assert_eq!(
            targets,
            if routing {
                [d.id("out/a"), d.id("out/b"), d.id("out/c")].into()
            } else {
                [d.id("out/a"), d.id("out/b")].into()
            }
        );
        let key = |b: &Branch| match (&b.alternative, &b.flood_copy) {
            (Some(a), None) => (a.index, a.count, a.key.clone()),
            (None, Some(c)) => (c.index, c.count, c.key.clone()),
            _ => panic!("missing group"),
        };
        let shared = key(&expected[0]).2;
        for (i, b) in expected.iter().enumerate() {
            let (index, count, id) = key(b);
            assert_eq!((index, count), (i as u32, 3));
            assert!(Arc::ptr_eq(&id, &shared));
        }
        assert!(f.apply_bounded(&group, &ctx, &state, 2).is_none());
        for room in [3, 4] {
            let admitted = f.apply_bounded(&group, &ctx, &state, room).unwrap();
            assert_eq!(admitted, expected);
        }
        let other = packets("203.0.113.1");
        let control = f.apply(&other, &ctx, &state);
        assert_eq!(control.len(), 1);
        assert_eq!(control[0].packets, other);
        if routing {
            assert_eq!(control[0].outcome, Outcome::Drop);
            assert_eq!(control[0].reason.code, ReasonCode::NullRoute);
        } else {
            assert_eq!(control[0].outcome, Outcome::Unknown);
            assert_eq!(control[0].reason.code, ReasonCode::IncompleteTable);
        }
        let all = group.union(&other);
        let parts = f.apply_bounded(&all, &ctx, &state, 2).unwrap();
        check_contract(f, &all, &ctx, &parts).unwrap();
        assert_eq!(parts.len(), 2);
        assert!(parts.contains(&control[0]));
        let refused = parts
            .iter()
            .find(|b| b.reason.code == ReasonCode::StepBudget)
            .unwrap();
        assert_eq!(refused.packets, group);
        assert_eq!(refused.outcome, Outcome::Unknown);
        assert!(refused.alternative.is_none() && refused.flood_copy.is_none());
        assert_eq!(refused.state, state);
    }
    assert_eq!(arena.fault(), None);
}

#[test]
fn ip_ingress_splits_families_and_keeps_conflicting_reports_as_candidates() {
    use rsim_core::PROTO_TCP;
    use rsim_functions::forwarding::{Ingress as RoutedIngress, IpIngress, IpProcessing};

    let arena = SetArena::standalone();
    let profile = generic_router();
    let span = SourceSpan::line("edge1/acl_bindings", 2);
    let v4 = PacketSet::single(
        &arena,
        &Header::request(ip("192.0.2.20"), ip("192.0.2.1"), PROTO_TCP),
    );
    let v6 = PacketSet::single(
        &arena,
        &Header::request(ip("2001:db8::1"), ip("2001:db8::2"), PROTO_TCP),
    );
    let both = v4.union(&v6);
    let ctx = Context::default();
    let state = FlowState::new();
    for (ipv4, ipv6, expected) in [
        (
            IpProcessing::Disabled(vec![span.clone()]),
            IpProcessing::Enabled,
            2,
        ),
        (
            IpProcessing::Conflict(vec![span.clone()]),
            IpProcessing::Observed(vec![span.clone()]),
            3,
        ),
        (
            IpProcessing::Unsupported(vec![span.clone()]),
            IpProcessing::Disabled(vec![span]),
            2,
        ),
    ] {
        let f = IpIngress {
            entry: RoutedIngress {
                meta: Meta::new("edge1/in/Gi0/0/1", "edge1", &profile),
                interface: InterfaceId::new("GigabitEthernet0/0/1"),
                next: fid("edge1/vrf"),
            },
            ipv4,
            ipv6,
        };
        let branches = f.apply(&both, &ctx, &state);
        assert_eq!(branches.len(), expected);
        check_contract(&f, &both, &ctx, &branches).unwrap();
        for (family, set, status) in [("IPv4", &v4, &f.ipv4), ("IPv6", &v6, &f.ipv6)] {
            let items: Vec<_> = branches.iter().filter(|b| &b.packets == set).collect();
            let conflict = matches!(status, IpProcessing::Conflict(_));
            assert_eq!(items.len(), if conflict { 2 } else { 1 });
            for (index, b) in items.iter().enumerate() {
                let spans = match status {
                    IpProcessing::Enabled => vec![],
                    IpProcessing::Disabled(s)
                    | IpProcessing::Observed(s)
                    | IpProcessing::Conflict(s)
                    | IpProcessing::Unsupported(s) => s.clone(),
                };
                assert_eq!(b.spans, spans);
                if conflict {
                    let alt = b.alternative.as_ref().unwrap();
                    assert_eq!(alt.kind, AlternativeKind::Candidate);
                    assert_eq!(
                        (alt.index, alt.count, alt.key.as_ref()),
                        (index as u32, 2, family)
                    );
                    assert_eq!(b.assumption.as_ref(), Some(&alt.label));
                } else {
                    assert!(b.alternative.is_none());
                }
                if matches!(status, IpProcessing::Disabled(_)) || (conflict && index == 0) {
                    assert_eq!(b.outcome, Outcome::Drop);
                    assert_eq!(b.reason.code, ReasonCode::Denied);
                } else if matches!(status, IpProcessing::Unsupported(_)) {
                    assert_eq!(b.outcome, Outcome::Unknown);
                    assert_eq!(b.reason.code, ReasonCode::UnhandledStanza);
                } else {
                    assert_eq!(b.outcome, Outcome::Forward(fid("edge1/vrf")));
                }
            }
        }
    }
}

#[test]
fn conditional_ecmp_keeps_each_live_hop_and_tests_the_backup_on_its_own_link() {
    use rsim_core::{PROTO_TCP, VrfId};
    use rsim_functions::{Fib, Route, RouteKind, RouteLookup, RouteNextHop};
    let target: Prefix = "10.9.9.0/24".parse().unwrap();
    let span = |port: &str| SourceSpan::line(port, 7);
    let hop = |port: &str| RouteNextHop {
        interface: port.into(),
        next: fid(port),
        gateway: None,
    };
    let default = Route::new(
        RouteKind::Static,
        vec![hop("Ethernet1")],
        vec![span("Ethernet1")],
    );
    let floating = Route::new(RouteKind::Static, vec![hop("Po3")], vec![span("Po3")])
        .with_link_choice(
            "Po3".into(),
            "Po3 status missing",
            Some(("0.0.0.0/0".parse().unwrap(), default)),
        );
    let primary = Route::new(
        RouteKind::Static,
        vec![hop("Po1.5"), hop("Po2.9")],
        vec![span("Po1"), span("Po2")],
    )
    .with_link_choices(
        "Po1".into(),
        vec!["Po2".into()],
        "missing survivor rows",
        Some((target, floating)),
    );
    let mut fib = Fib::new();
    fib.insert(target, primary);
    let lookup = RouteLookup {
        meta: Meta::new("acc1/route", "acc1", &generic_router()).with_span(span("config")),
        tables: BTreeMap::from([(VrfId::new("default"), fib)]),
        fallback: None,
        local: None,
    };
    assert!(lookup.successors().contains(&fid("Ethernet1")));
    let arena = SetArena::standalone();
    let packets = PacketSet::single(
        &arena,
        &Header::request(ip("198.51.100.2"), ip("10.9.9.9"), PROTO_TCP),
    );
    let ctx = Context {
        device: Attr::Known("acc1".into()),
        vrf: Attr::Known(VrfId::new("default")),
        ..Context::default()
    };
    let apply = |state: &FlowState| {
        let out = lookup.apply(&packets, &ctx, state);
        check_contract(&lookup, &packets, &ctx, &out).unwrap();
        assert!(
            lookup
                .apply_bounded(&packets, &ctx, state, out.len())
                .is_some()
        );
        if out.len() > 1 {
            assert!(
                lookup
                    .apply_bounded(&packets, &ctx, state, out.len() - 1)
                    .is_none()
            );
        }
        out
    };
    let mut work = vec![FlowState::new()];
    let mut outcomes = BTreeSet::new();
    while let Some(state) = work.pop() {
        let out = apply(&state);
        for b in &out {
            let Outcome::Forward(next) = &b.outcome else {
                panic!("{b:#?}")
            };
            if next == &lookup.meta.id {
                assert_eq!(
                    b.alternative.as_ref().unwrap().kind,
                    AlternativeKind::Candidate
                );
                assert_ne!(b.state, state);
                work.push(b.state.clone());
                continue;
            }
            assert_eq!(
                b.alternative.as_ref().map(|a| a.kind),
                (out.len() > 1).then_some(AlternativeKind::Choice)
            );
            let status = |port: &str| b.state.link_state(&"acc1".into(), &port.into());
            assert!(outcomes.insert((
                status("Po1").unwrap(),
                status("Po2").unwrap(),
                status("Po3"),
                next.to_string()
            )));
            let mut reply = b.state.for_branch(&packets);
            reply.start_reply();
            let rerun = apply(&reply);
            assert_eq!(rerun.len(), out.len());
            assert!(rerun.iter().any(|r| r.outcome == b.outcome));
            if next.as_str() == "Ethernet1" {
                assert!(b.spans.contains(&span("Po3")) && b.spans.contains(&span("Ethernet1")));
            }
        }
    }
    assert_eq!(
        outcomes,
        BTreeSet::from([
            (true, true, None, "Po1.5".to_string()),
            (true, true, None, "Po2.9".to_string()),
            (true, false, None, "Po1.5".to_string()),
            (false, true, None, "Po2.9".to_string()),
            (false, false, Some(true), "Po3".to_string()),
            (false, false, Some(false), "Ethernet1".to_string()),
        ])
    );
}

#[test]
fn two_svis_on_the_same_trunk_use_one_physical_choice_in_both_directions() {
    use rsim_core::{PROTO_TCP, VrfId};
    use rsim_functions::routing::SviCarriers;
    use rsim_functions::{Fib, Route, RouteKind, RouteLookup, RouteNextHop};
    let arena = SetArena::standalone();
    let packets = PacketSet::single(
        &arena,
        &Header::request(ip("198.51.100.2"), ip("10.9.9.9"), PROTO_TCP),
    );
    let ctx = Context {
        device: Attr::Known("acc1".into()),
        vrf: Attr::Known(VrfId::new("default")),
        ..Context::default()
    };
    let lookup = |svi: &str, second: bool, missing: bool| {
        let span = SourceSpan::line("acc1/bundle_members", 7);
        let mut carriers = SviCarriers {
            interface: svi.into(),
            forwarding: vec!["Po30".into()],
            possible: Vec::new(),
            independent: false,
        };
        if second {
            carriers.forwarding.push("Po40".into());
        }
        if missing {
            carriers.possible.push("Po50".into());
        }
        let route = Route::new(
            RouteKind::Connected,
            vec![RouteNextHop {
                interface: svi.into(),
                gateway: None,
                next: fid(svi),
            }],
            vec![span.clone()],
        )
        .with_link_choice(svi.into(), "unread survivor", None)
        .with_svi_carriers(vec![carriers]);
        let mut table = Fib::new();
        table.insert("10.9.9.0/24".parse().unwrap(), route);
        RouteLookup {
            meta: Meta::new("acc1/route", "acc1", &generic_router()).with_span(span),
            tables: BTreeMap::from([(VrfId::new("default"), table)]),
            fallback: Some(fid("miss")),
            local: None,
        }
    };
    let apply = |route: &RouteLookup, state: &FlowState| {
        let out = route.apply(&packets, &ctx, state);
        check_contract(route, &packets, &ctx, &out).unwrap();
        assert_eq!(
            route
                .apply_bounded(&packets, &ctx, state, out.len())
                .unwrap()
                .len(),
            out.len()
        );
        out
    };
    for (first, second) in [("Vlan10", "Vlan20"), ("Vlan20", "Vlan10")] {
        let initial = apply(&lookup(first, false, false), &FlowState::new());
        assert_eq!(initial.len(), 2);
        for branch in initial {
            let up = branch
                .state
                .link_state(&"acc1".into(), &"Po30".into())
                .unwrap();
            let reached = apply(&lookup(first, false, false), &branch.state);
            assert_eq!(reached.len(), 1);
            let back = apply(&lookup(second, false, false), &reached[0].state);
            assert_eq!(back.len(), 1);
            for (svi, b) in [(first, &reached[0]), (second, &back[0])] {
                assert_eq!(
                    b.outcome,
                    Outcome::Forward(fid(if up { svi } else { "miss" }))
                );
                assert_eq!(b.state.link_state(&"acc1".into(), &svi.into()), Some(up));
                assert_eq!(b.state.link_state(&"other".into(), &"Po30".into()), None);
            }
        }
    }
    // A confirmed forwarding carrier suffices. A pending role can
    // matter only when its physical group remains active.
    let route = lookup("Vlan30", true, true);
    for a in [true, false] {
        for b in [true, false] {
            for c in [true, false] {
                let mut state = FlowState::new();
                for (port, up) in [("Po30", a), ("Po40", b), ("Po50", c)] {
                    state.choose_link(&"acc1".into(), &port.into(), up);
                }
                let out = apply(&route, &state);
                if a || b || !c {
                    assert_eq!(out.len(), 1);
                    assert_eq!(
                        out[0].outcome,
                        Outcome::Forward(fid(if a || b { "Vlan30" } else { "miss" }))
                    );
                } else {
                    assert_eq!(out.len(), 2);
                    let targets: BTreeSet<_> = out
                        .iter()
                        .map(|selected| {
                            let one = apply(&route, &selected.state);
                            assert_eq!(one.len(), 1);
                            let Outcome::Forward(next) = &one[0].outcome else {
                                unreachable!()
                            };
                            next.clone()
                        })
                        .collect();
                    assert_eq!(targets, BTreeSet::from([fid("Vlan30"), fid("miss")]));
                }
            }
        }
    }
}

#[test]
fn conditional_route_withdrawal_and_pending_link_satisfy_the_contract() {
    use rsim_core::{ObjectId, PROTO_TCP, VrfId};
    use rsim_functions::policy::PendingLink;
    use rsim_functions::{Fib, Route, RouteKind, RouteLookup, RouteNextHop};

    let arena = SetArena::standalone();
    let profile = generic_router();
    let span = SourceSpan::line("acc1/interfaces", 2);
    let mut fib = Fib::new();
    fib.insert(
        "0.0.0.0/0".parse().unwrap(),
        Route::new(
            RouteKind::Static,
            vec![RouteNextHop {
                interface: InterfaceId::new("port-channel30"),
                gateway: Some(ip("192.0.2.1")),
                next: fid("acc1/nexthop"),
            }],
            vec![span.clone()],
        )
        .with_withdrawal("no member state of Ethernet1/2"),
    );
    let lookup = RouteLookup {
        meta: Meta::new("acc1/route", "acc1", &profile).with_span(span.clone()),
        tables: BTreeMap::from([(VrfId::new("default"), fib)]),
        fallback: None,
        local: None,
    };
    let packets = PacketSet::single(
        &arena,
        &Header::request(ip("198.51.100.2"), ip("10.9.9.9"), PROTO_TCP),
    );
    let ctx = Context {
        device: Attr::Known("acc1".into()),
        vrf: Attr::Known(VrfId::new("default")),
        ..Context::default()
    };
    let state = FlowState::new();
    let branches = lookup.apply(&packets, &ctx, &state);
    assert_eq!(branches.len(), 2);
    check_contract(&lookup, &packets, &ctx, &branches).unwrap();
    let active = branches
        .iter()
        .find(|b| matches!(b.outcome, Outcome::Forward(_)))
        .unwrap();
    assert!(
        active
            .state
            .selected_link(&"acc1".into(), &InterfaceId::new("port-channel30"))
    );

    let acl = rsim_functions::InterfaceAcl {
        pending_link: Some(Box::new(PendingLink {
            interface: InterfaceId::new("port-channel30"),
            reason: "no member state of Ethernet1/2".into(),
            spans: vec![span.clone()],
        })),
        observed: None,
        dependencies: Vec::new(),
        filter_local: None,
        filter: AclMatch {
            meta: Meta::new("acc1/acl-out/port-channel30", "acc1", &profile).with_span(span),
            acl: ObjectId::new("acc1:acl-out/port-channel30"),
            rules: Vec::new(),
            default: RuleAction::Permit,
            next: fid("acc1/out/port-channel30"),
            skips_local: false,
        },
    };
    let unselected = acl.apply(&packets, &ctx, &state);
    check_contract(&acl, &packets, &ctx, &unselected).unwrap();
    assert_eq!(unselected[0].outcome, Outcome::Unknown);
    let selected = acl.apply(&packets, &ctx, &active.state);
    check_contract(&acl, &packets, &ctx, &selected).unwrap();
    assert_eq!(
        selected[0].outcome,
        Outcome::Forward(fid("acc1/out/port-channel30"))
    );
    let port = InterfaceId::new("port-channel30");
    let mut return_fib = Fib::new();
    let next = |name: &str| RouteNextHop {
        interface: InterfaceId::new(name),
        gateway: None,
        next: fid("acc1/nexthop"),
    };
    let fallback = Route::new(
        RouteKind::Static,
        vec![next("Ethernet1/9")],
        vec![SourceSpan::line("backup", 1)],
    );
    return_fib.insert(
        "10.9.9.0/24".parse().unwrap(),
        Route::new(
            RouteKind::Connected,
            vec![next("port-channel30.20")],
            Vec::new(),
        )
        .with_link_choice(
            port.clone(),
            "unread membership",
            Some(("0.0.0.0/0".parse().unwrap(), fallback)),
        ),
    );
    let reentry = RouteLookup {
        meta: Meta::new("acc1/second", "acc1", &profile),
        tables: BTreeMap::from([(VrfId::new("default"), return_fib)]),
        fallback: None,
        local: None,
    };
    for selected in &branches {
        let active = selected.state.link_state(&"acc1".into(), &port).unwrap();
        assert_eq!(selected.state.link_state(&"acc2".into(), &port), None);
        assert_eq!(selected.delay, Delay::zero());
        let again = lookup.apply(&packets, &ctx, &selected.state);
        assert_eq!(again.len(), 1);
        assert_eq!(
            again[0].outcome,
            if active {
                Outcome::Forward(fid("acc1/nexthop"))
            } else {
                Outcome::Drop
            }
        );
        let projected = selected.state.for_branch(&packets);
        let mut from_peer = selected.state.clone();
        from_peer.enter_peer_link(&"acc1".into());
        let mut from_peer = from_peer.for_branch(&packets);
        assert!(!from_peer.same_shape(&projected));
        assert!(from_peer.same_for_branch(&projected, &packets).is_empty());
        assert_eq!(from_peer.peer_ingress(), Some(&"acc1".into()));
        let mut crossed = from_peer.clone();
        crossed.clear_peer_ingress();
        assert_eq!(crossed, projected);
        from_peer.start_reply();
        assert_eq!(from_peer.peer_ingress(), None);
        assert_eq!(from_peer.link_state(&"acc1".into(), &port), Some(active));
        let next = reentry.apply(&packets, &ctx, &projected);
        check_contract(&reentry, &packets, &ctx, &next).unwrap();
        assert_eq!(next.len(), 1);
        assert!(next[0].alternative.is_none());
        assert_eq!(
            next[0].ctx.egress_interface,
            Attr::Known(InterfaceId::new(if active {
                "port-channel30.20"
            } else {
                "Ethernet1/9"
            }))
        );
        assert_eq!(
            next[0].spans.contains(&SourceSpan::line("backup", 1)),
            !active
        );
        if !active {
            let blocked = acl.apply(&packets, &ctx, &projected);
            assert_eq!(blocked[0].outcome, Outcome::Drop);
        }
    }
}

#[test]
fn converged_adjacency_preserves_longest_matches_and_an_inactive_only_route() {
    use rsim_core::{PROTO_TCP, RibGuardFlag, VerdictKind, VrfId};
    use rsim_engine::LinkAssignment;
    use rsim_functions::{Fib, Route, RouteKind, RouteLookup};
    let assignment = |active| LinkAssignment {
        links: vec![
            ("a".into(), "Po1".into(), active),
            ("b".into(), "Po7".into(), active),
        ],
        reason: "one unclassified survivor".into(),
        spans: vec![
            SourceSpan::line("a/ports", 5),
            SourceSpan::line("b/ports", 8),
        ],
    };
    let graph = |rows: &[(&str, &str)], guard| {
        let mut b = TwinBuilder::new();
        let d = Dev::new("third", generic_router());
        b.add(d.ingress("eth0", "vrf", 1));
        b.add(rsim_functions::VrfSelection {
            meta: Meta::new("third/vrf", "third", &generic_router()),
            by_interface: BTreeMap::new(),
            default_vrf: Some(VrfId::new("default")),
            next: fid("third/route"),
        });
        let mut table = Fib::new();
        for &(prefix, out) in rows {
            let p = prefix.parse().unwrap();
            let hop = rsim_functions::RouteNextHop {
                interface: out.into(),
                gateway: None,
                next: fid(out),
            };
            table.insert(
                p,
                Route::new(RouteKind::Static, vec![hop], vec![SourceSpan::line(out, 1)]),
            );
            table.set_guard(&p, guard);
        }
        for out in rows.iter().map(|(_, out)| *out).chain(["miss"]) {
            b.add(rsim_functions::DeviceDelivery {
                meta: Meta::new(out, "third", &generic_router()),
            });
        }
        b.add(RouteLookup {
            meta: Meta::new("third/route", "third", &generic_router())
                .with_span(SourceSpan::line("third/config", 1)),
            tables: BTreeMap::from([(VrfId::new("default"), table)]),
            fallback: Some(fid("miss")),
            local: None,
        });
        b
    };
    let mut primary = graph(
        &[("10.0.0.0/8", "coarse"), ("10.0.0.0/24", "child")],
        RibGuardFlag::MatchesCollected,
    );
    let backup = graph(
        &[("10.0.0.0/16", "middle"), ("192.0.2.0/24", "backup")],
        RibGuardFlag::DiffersFromCollected,
    );
    primary.select_links(assignment(true), vec![(assignment(false), backup)]);
    let t = primary.build().unwrap();
    let mut all = PacketSet::single(
        &t.arena(None),
        &Header::request(ip("198.51.100.2"), ip("10.0.0.7"), PROTO_TCP),
    )
    .empty();
    for (dst, yes, no) in [
        ("10.0.0.7", "child", "middle"),
        ("10.0.1.7", "coarse", "middle"),
        ("10.1.1.7", "coarse", "miss"),
        ("192.0.2.7", "miss", "backup"),
    ] {
        let header = Header::request(ip("198.51.100.2"), ip(dst), PROTO_TCP);
        all = all.union(&PacketSet::single(all.arena(), &header));
        let query = Query::path(&t, &header)
            .with_ingress("third", "eth0")
            .without_reply();
        let a = Executor::new(&t).run(&query).unwrap();
        assert_eq!(
            a.single_summary().unwrap().kind(),
            Some(VerdictKind::Deliver)
        );
        assert_eq!(a.branches().count(), 2);
        let mut states = BTreeSet::new();
        for b in a.branches() {
            let up = b.state.link_state(&"a".into(), &"Po1".into()).unwrap();
            assert!(states.insert(up));
            assert_eq!(b.state.link_state(&"b".into(), &"Po7".into()), Some(up));
            assert_eq!(b.state.link_state(&"third".into(), &"Po1".into()), None);
            let out = if up { yes } else { no };
            assert_eq!(b.steps.last().unwrap().function, fid(out));
            let hit = b
                .steps
                .iter()
                .find(|s| s.function.as_str() == "third/route")
                .unwrap();
            let expected = if out == "miss" {
                RibGuardFlag::NotChecked
            } else if up {
                RibGuardFlag::MatchesCollected
            } else {
                RibGuardFlag::DiffersFromCollected
            };
            assert_eq!(hit.rib_guard, expected);
            if out == "coarse" {
                assert!(hit.reason.detail.contains("10.0.0.0/8"));
            }
        }
        let limited = Executor::with_options(
            &t,
            ExecOptions {
                max_runs: 1,
                ..Default::default()
            },
        )
        .run(&query)
        .unwrap();
        assert!(
            matches!(limited.verdict(),Some(Verdict::Unknown(r)) if r.code==ReasonCode::SetBudget)
        );
        assert!(
            limited
                .branches()
                .any(|b| matches!(b.verdict,Verdict::Unknown(r) if r.code==ReasonCode::SetBudget))
        );
    }
    let set = Query::set(all)
        .with_ingress("third", "eth0")
        .without_reply();
    let answer = Executor::new(&t).run(&set).unwrap();
    assert_eq!(
        answer.single_summary().unwrap().kind(),
        Some(VerdictKind::Deliver)
    );
    assert_eq!(answer.runs.len(), 2);
    let arena = set.packets.arena();
    for (dst, up_target, down_target) in [
        ("10.0.0.7", "child", "middle"),
        ("10.0.1.7", "coarse", "middle"),
        ("10.1.1.7", "coarse", "miss"),
        ("192.0.2.7", "miss", "backup"),
    ] {
        let cell = single(
            arena,
            Header::request(ip("198.51.100.2"), ip(dst), PROTO_TCP),
        );
        let mut seen = BTreeSet::new();
        for b in answer.branches() {
            let matched = b.packets.copy_to(arena).filter_original(&cell);
            if matched.is_empty() {
                continue;
            }
            assert_eq!(matched, cell);
            let up = b.state.link_state(&"a".into(), &"Po1".into()).unwrap();
            assert_eq!(b.state.link_state(&"b".into(), &"Po7".into()), Some(up));
            assert!(seen.insert(up));
            for span in assignment(up).spans {
                assert!(b.steps[0].provenance.contains(&span));
            }
            assert!(
                answer.runs[b.run]
                    .assumption
                    .as_ref()
                    .unwrap()
                    .contains("one unclassified survivor")
            );
            let out = if up { up_target } else { down_target };
            assert_eq!(b.steps.last().unwrap().function, fid(out));
            let hit = b
                .steps
                .iter()
                .find(|s| s.function == fid("third/route"))
                .unwrap();
            assert_eq!(
                hit.rib_guard,
                if out == "miss" {
                    RibGuardFlag::NotChecked
                } else if up {
                    RibGuardFlag::MatchesCollected
                } else {
                    RibGuardFlag::DiffersFromCollected
                }
            );
            if out != "miss" {
                assert!(hit.provenance.contains(&SourceSpan::line(out, 1)));
            }
        }
        assert_eq!(seen, BTreeSet::from([true, false]));
    }
}
