use super::*;
use rsim_core::{FunctionId, InterfaceId};
use rsim_functions::RouteNextHop;
use rsim_routing::bgp::{Neighbor, compute};

#[test]
fn recursive_next_hop_cost_uses_the_installed_med_independently_of_ranking() {
    let node: Node = ("r1".into(), ROUTING_DEFAULT.into());
    let prefix: Prefix = "198.51.100.0/24".parse().unwrap();
    let destination: IpAddr = "198.51.100.1".parse().unwrap();
    let key = RouteKey::unicast(prefix);
    let next_hop: IpAddr = "192.0.2.1".parse().unwrap();
    let access = Prefix::host(next_hop);
    let link = RouteNextHop {
        interface: InterfaceId::new("eth1"),
        gateway: Some("203.0.113.1".parse().unwrap()),
        next: FunctionId::new("r1/next"),
    };
    let route = Route::new(RouteKind::Learned(RouteProtocol::Ospf), vec![link], vec![]);
    let mut table = IgpTable::new(
        vec![Candidate::new(access, 110, route)],
        false,
        bgp_distance(Platform::Iosxe),
    );
    let prefixes = [prefix].into();
    let mut speaker = BgpProcess::new(
        "r1",
        ROUTING_DEFAULT,
        Some(Platform::Iosxe),
        Asn(65001),
        Ipv4Addr::new(192, 0, 2, 2),
    );
    speaker
        .neighbors
        .insert(next_hop, Neighbor::new(next_hop, Asn(65002)));
    let peer = Peer {
        address: Some(next_hop),
        asn: Asn(65002),
        router_id: Some(Ipv4Addr::new(192, 0, 2, 1)),
        kind: SessionKind::Ebgp,
    };
    let path = BgpPath::new(peer, Some(next_hop), AsPath::sequence(&[65002]));
    let seed = Seed {
        device: node.0.clone(),
        vrf: node.1.clone(),
        key,
        neighbor: next_hop,
        path,
        received: false,
    };
    let mut input = BgpInput {
        processes: vec![speaker],
        seeds: vec![seed],
        ..Default::default()
    };
    for cost in [0, 7, u32::MAX] {
        table.ospf.insert(access, Ok(cost));
        table.install(&prefixes, None);
        assert!(matches!(table.resolve(destination), Resolution::Unknown(_)));
        let tables = [(node.clone(), table.clone())].into();
        for worst in [false, true] {
            input.processes[0].options.missing_as_worst = Some(worst);
            for (raw, metric) in [
                (None, 0),
                (Some(0), 0),
                (Some(7), 7),
                (Some(u32::MAX), u32::MAX),
            ] {
                input.seeds[0].path.med = raw;
                let result = compute(&input, &Igp { tables: &tables }).unwrap();
                let state = result.routes.route("r1", ROUTING_DEFAULT, &key);
                let Some(RouteState::Selected(s)) = state.as_deref() else {
                    panic!("{state:?}")
                };
                assert_eq!((s.best.med, s.best.igp_cost), (raw, cost));
                let held = installed(
                    &result,
                    &input.processes,
                    &tables,
                    &BTreeMap::new(),
                    &|_, _, _| None,
                );
                assert_eq!(held[&node].metrics[&prefix], metric);
                table.install(&prefixes, Some(&held[&node]));
                let recursive = table.resolve(destination);
                if metric == cost {
                    assert_eq!(recursive, Resolution::Resolved { cost });
                } else {
                    assert!(
                        matches!(recursive, Resolution::Unknown(_)),
                        "{raw:?} cost {cost} worst {worst}: {recursive:?}"
                    );
                }
                table.install(&prefixes, None);
                assert!(matches!(table.resolve(destination), Resolution::Unknown(_)));
            }
        }
    }
}
