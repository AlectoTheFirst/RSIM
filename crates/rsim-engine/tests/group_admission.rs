//! Public group fields and all-or-nothing admission at the width boundary.
use rsim_core::{
    Attr, BridgeDomainId, Context, FlowState, NetFunction, Outcome, PacketSet, PortId, ReasonCode,
    SetArena,
};
use rsim_functions::{Flood, Meta, RouteKind};
use rsim_topologies::{Dev, generic_router, udp};
use std::sync::Arc;

#[test]
fn shared_group_keys_preserve_whole_choices_and_independent_decisions() {
    let arena = SetArena::standalone();
    let state = FlowState::new();
    let dev = Dev::new("edge", generic_router());
    let bd = BridgeDomainId::new("bd");
    let ctx = Context {
        vrf: Attr::Known("default".into()),
        bridge_domain: Attr::Known(bd.clone()),
        ingress_port: Attr::Known("input".into()),
        ..Default::default()
    };
    let packet = |dst| PacketSet::single(&arena, &udp("192.0.2.1", 40000, dst, 53).untagged());
    let input = packet("198.51.100.1");
    let unrelated = packet("203.0.113.1");
    for width in [16, 128, 1024] {
        let ports: Vec<_> = (0..width).map(|i| format!("port-{i}")).collect();
        let targets: Vec<_> = (0..width).map(|i| format!("next-{i}")).collect();
        let hops: Vec<_> = ports
            .iter()
            .zip(&targets)
            .map(|(p, next)| (p.as_str(), None, next.as_str()))
            .collect();
        let mut sorted: Vec<_> = ports.iter().zip(&targets).collect();
        sorted.sort();
        let route = dev.routes(
            "default",
            &[("198.51.100.0/24", RouteKind::Static, &hops)],
            1,
        );
        let flood = Flood {
            meta: Meta::new("edge/flood", "edge", &generic_router()),
            ports: [(
                bd.clone(),
                ports
                    .iter()
                    .zip(&targets)
                    .map(|(p, next)| (PortId::new(p.clone()), dev.id(next)))
                    .collect(),
            )]
            .into(),
            stacked: Default::default(),
        };
        for f in [&route as &dyn NetFunction, &flood] {
            let run = |room| f.apply_bounded(&input, &ctx, &state, room);
            assert!(run(width - 1).is_none());
            let exact = run(width).unwrap();
            assert_eq!(exact.len(), width);
            assert_eq!(run(width + 1).unwrap(), exact);
            let mut first: Option<&Arc<str>> = None;
            for (i, b) in exact.iter().enumerate() {
                let (index, count, key) = match (&b.alternative, &b.flood_copy) {
                    (Some(a), None) => {
                        assert_eq!(
                            b.ctx.egress_interface,
                            Attr::Known(rsim_core::InterfaceId::new(sorted[i].0.as_str()))
                        );
                        assert_eq!(b.outcome, Outcome::Forward(dev.id(sorted[i].1)));
                        (a.index, a.count, &a.key)
                    }
                    (None, Some(c)) => {
                        assert_eq!(c.port, PortId::new(ports[i].as_str()));
                        assert_eq!(b.outcome, Outcome::Forward(dev.id(&targets[i])));
                        (c.index, c.count, &c.key)
                    }
                    _ => panic!("expected a grouped decision"),
                };
                assert_eq!((index, count), (i as u32, width as u32));
                assert!(Arc::ptr_eq(first.get_or_insert(key), key));
                assert_eq!(b.packets, input);
            }
        }
        let complete = route.apply(&unrelated, &ctx, &state);
        assert_eq!(complete.len(), 1);
        let mixed = input.union(&unrelated);
        let split = route
            .apply_bounded(&mixed, &ctx, &state, width - 1)
            .unwrap();
        rsim_engine::check_partition(&mixed, &split).unwrap();
        assert!(split.contains(&complete[0]));
        let refused = split
            .iter()
            .find(|b| b.reason.code == ReasonCode::StepBudget)
            .unwrap();
        assert_eq!(refused.packets, input);
        assert_eq!(refused.outcome, Outcome::Unknown);
    }
    assert_eq!(arena.fault(), None);
}
