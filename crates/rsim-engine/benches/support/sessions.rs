//! A firewall translates one service and forwards a copy of the session
//! to each alternative. Only that alternative may commit its own session.

use rsim_core::{Destination, FieldValue, ObjectId, ReasonCode, RulePredicate, Verdict};
use rsim_engine::{Answer, Query, ReplyResult, Twin, TwinBuilder};
use rsim_functions::{
    DestinationNat, DeviceDelivery, EgressMode, NatAction, PortTranslation, RouteKind, Rule,
};
use rsim_topologies::{Dev, generic_router, ip, m_src_dst, udp};

pub fn model(width: usize) -> Twin {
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
        b.add(backend.session_commit("deliver"));
        b.add(DeviceDelivery {
            meta: backend.meta("deliver", 5, 5),
        });
        let mut lookup = backend.session_lookup("out/lan");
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

pub fn check(answer: &Answer, width: usize) {
    assert_eq!(answer.branch_count(), width);
    for (i, branch) in answer.branches().enumerate() {
        let device = format!("backend-{i:02}");
        assert_eq!(
            branch.verdict,
            &Verdict::Deliver(Destination::Device(device.clone().into()))
        );
        assert_eq!(branch.state.session_count(), 2);
        assert!(branch.state.session(&"front".into(), 0).unwrap().translated);
        assert!(!branch.state.session(&device.into(), 0).unwrap().translated);
        let Some(ReplyResult::Ran(reply)) = answer.reply_for(&branch) else {
            panic!("missing reply");
        };
        assert_eq!(reply.branch_count(), 1);
        let back = reply.branches().next().unwrap();
        assert_eq!(
            back.verdict,
            &Verdict::Deliver(Destination::Device("front".into()))
        );
        assert_eq!(
            back.steps
                .iter()
                .filter(|s| s.reason.code == ReasonCode::SessionMatched)
                .count(),
            2
        );
        let packet = back.packets.witness().unwrap();
        assert_eq!(packet.current.src_ip, FieldValue::Known(ip("203.0.113.1")));
        assert_eq!(packet.current.dst_ip, FieldValue::Known(ip("192.0.2.1")));
        assert_eq!(packet.current.src_port, FieldValue::Known(53));
        assert_eq!(packet.current.dst_port, FieldValue::Known(40000));
    }
}
