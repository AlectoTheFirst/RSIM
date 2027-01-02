//! A firewall translates one service and forwards a copy of the session
//! to each alternative. Only that alternative may commit its own session.

use rsim_core::{
    Destination, FieldValue, Header, HeaderField, ObjectId, PacketSet, ReasonCode, RulePredicate,
    Verdict,
};
use rsim_engine::{Answer, Query, ReplyResult, Twin, TwinBuilder};
use rsim_functions::{
    DestinationNat, DeviceDelivery, EgressMode, NatAction, PortTranslation, RouteKind, Rule,
};
use rsim_topologies::{Dev, generic_router, ip, m_src_dst, udp};
use std::collections::BTreeSet;

pub fn model(width: usize) -> Twin {
    model_for_clients(width, "192.0.2.1/32", None)
}

pub fn model_for_clients(width: usize, clients: &str, deny: Option<usize>) -> Twin {
    let mut b = TwinBuilder::new();
    let f = Dev::new("front", generic_router());
    b.add(f.ingress("in", "vrf", 1));
    b.add(f.vrf(&[], "session-lookup", 2));
    b.add(f.session_lookup("dnat"));
    let rule = Rule::new(
        "dns",
        RulePredicate::exact(m_src_dst(&[], &["203.0.113.1/32"])),
        NatAction::TranslatePool {
            start: ip("198.51.100.10"),
            end: ip("198.51.100.11"),
            port: PortTranslation::Preserve,
        },
    )
    .with_span(f.span(3, 3));
    b.add(DestinationNat {
        meta: f.meta("dnat", 3, 3),
        table: ObjectId::new("public"),
        ingress: vec![None],
        rules: vec![rule],
        next: f.id("session-commit"),
    });
    b.add(f.session_commit("out/lan"));
    let mut fork = f.egress("lan", EgressMode::Transparent, None, 6);
    for i in 0..width {
        let name = format!("backend-{i:02}");
        let backend = Dev::new(&name, generic_router());
        fork.links.extend(
            f.egress(
                "lan",
                EgressMode::Transparent,
                Some((&format!("{name}/in/lan"), None)),
                6,
            )
            .links,
        );
        b.add(backend.ingress("lan", "vrf", 1));
        b.add(backend.vrf(&[], "session-lookup", 2));
        b.add(backend.session_lookup("route"));
        let mut route = backend.routes(
            "default",
            &[
                ("198.51.100.10/31", RouteKind::Local, &[]),
                (clients, RouteKind::Static, &[("lan", None, "return")]),
            ],
            3,
        );
        route.local = Some(backend.id("session-commit"));
        b.add(route);
        b.add(backend.session_commit("deliver"));
        b.add(DeviceDelivery {
            meta: backend.meta("deliver", 5, 5),
        });
        let next = if deny == Some(i) {
            let mut acl = backend.acl("return-filter", "return-filter", vec![], "out/lan", 8);
            acl.default = rsim_functions::RuleAction::Deny;
            b.add(acl);
            "return-filter"
        } else {
            "out/lan"
        };
        let mut lookup = backend.session_lookup(next);
        lookup.meta = backend.meta("return", 6, 6);
        b.add(lookup);
        b.add(backend.egress(
            "lan",
            EgressMode::Transparent,
            Some(("front/in/back", None)),
            7,
        ));
    }
    b.add(fork);
    b.add(f.ingress("back", "vrf-back", 7));
    let mut vrf = f.vrf(&[], "return", 8);
    vrf.meta = f.meta("vrf-back", 8, 8);
    b.add(vrf);
    let mut lookup = f.session_lookup("deliver");
    lookup.meta = f.meta("return", 9, 9);
    b.add(lookup);
    b.add(DeviceDelivery {
        meta: f.meta("deliver", 10, 10),
    });
    b.build().unwrap()
}

pub fn query(twin: &Twin) -> Query {
    Query::path(twin, &udp("192.0.2.1", 40000, "203.0.113.1", 53)).with_ingress("front", "in")
}

pub fn assert_flows(packets: &PacketSet, original: &Header, current: &[Header]) {
    use HeaderField::{DstIp, DstPort, Protocol, SrcIp, SrcPort};
    let fields = [SrcIp, DstIp, Protocol, SrcPort, DstPort];
    let arena = packets.arena().scratch(None);
    let observed = packets.copy_to(&arena);
    let expected = |header| PacketSet::single(&arena, header).project(&fields);
    assert!(!observed.is_empty());
    assert_eq!(
        observed.project_original().project(&fields),
        expected(original)
    );
    assert_eq!(
        observed.project(&fields),
        current
            .iter()
            .map(expected)
            .reduce(|a, b| a.union(&b))
            .unwrap()
    );
    assert!(arena.fault().is_none());
}

pub fn check(answer: &Answer, width: usize) {
    check_client(answer, width, "192.0.2.1", 40000, None);
}

pub fn check_client(answer: &Answer, width: usize, client: &str, port: u16, deny: Option<usize>) {
    assert_eq!(answer.branch_count(), width);
    assert_eq!(answer.replies.len(), width);
    let mut owners = BTreeSet::new();
    let mut devices = BTreeSet::new();
    let denied = deny.map(|index| format!("backend-{index:02}"));
    let forward = udp(client, port, "203.0.113.1", 53);
    let reverse = udp("203.0.113.1", 53, client, port);
    let pool = ["198.51.100.10", "198.51.100.11"];
    for branch in answer.branches() {
        let Verdict::Deliver(Destination::Device(id)) = branch.verdict else {
            panic!("expected backend delivery")
        };
        let device = id.as_str();
        assert!(owners.insert((branch.run, branch.end.unwrap())));
        assert!(devices.insert(device.to_owned()));
        assert_flows(
            branch.packets,
            &forward,
            &pool.map(|dst| udp(client, port, dst, 53)),
        );
        assert_eq!(branch.state.session_count(), 2);
        assert!(branch.state.session(&"front".into(), 0).unwrap().translated);
        assert!(!branch.state.session(id, 0).unwrap().translated);
        let Some(ReplyResult::Ran(reply)) = answer.reply_for(&branch) else {
            panic!("missing reply");
        };
        assert_eq!(reply.branch_count(), 1);
        let back = reply.branches().next().unwrap();
        assert_eq!(
            back.steps[0].function.as_str(),
            format!("{device}/route"),
            "reply backend"
        );
        assert_flows(
            &reply.input,
            &reverse,
            &pool.map(|src| udp(src, 53, client, port)),
        );
        let matched: Vec<_> = back
            .steps
            .iter()
            .filter(|s| s.reason.code == ReasonCode::SessionMatched)
            .map(|s| s.function.to_string())
            .collect();
        if denied.as_deref() == Some(device) {
            assert_eq!(matched, [format!("{device}/return")]);
            assert!(
                matches!(back.verdict, Verdict::Drop(reason) if reason.code == ReasonCode::Denied)
            );
            assert_eq!(
                back.steps.last().unwrap().function.as_str(),
                format!("{device}/return-filter")
            );
            continue;
        }
        assert_eq!(
            back.verdict,
            &Verdict::Deliver(Destination::Device("front".into()))
        );
        assert_eq!(
            matched,
            [format!("{device}/return"), "front/return".to_string()]
        );
        assert_flows(back.packets, &reverse, std::slice::from_ref(&reverse));
        let packet = back.packets.witness().unwrap();
        assert_eq!(packet.current.src_ip, FieldValue::Known(ip("203.0.113.1")));
        assert_eq!(packet.current.dst_ip, FieldValue::Known(ip(client)));
        assert_eq!(packet.current.src_port, FieldValue::Known(53));
        assert_eq!(packet.current.dst_port, FieldValue::Known(port));
    }
    assert_eq!(
        devices,
        (0..width).map(|i| format!("backend-{i:02}")).collect()
    );
}
