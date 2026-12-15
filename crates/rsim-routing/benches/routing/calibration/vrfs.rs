//! Every device reuses the same prefixes and route targets. VRF i
//! originates prefix i and imports its preceding neighbours' targets.
//! Each imported path must keep the next hop of its own device.

use std::net::Ipv4Addr;

use rsim_core::{Prefix, SourceSpan};
use rsim_routing::Platform;
use rsim_routing::bgp::{
    AdminValue, Asn, BgpInput, BgpProcess, ConvergenceKind, Family, RouteKey, RouteState, compute,
};

use super::{Connected, measure, neighbor, seed, setting, v4};

fn key(tenant: u32) -> RouteKey {
    RouteKey::unicast(Prefix::host(v4(203, 0, 113, tenant as u8 + 1).into()))
}

fn target(tenant: u32) -> AdminValue {
    format!("65001:{}", tenant + 1).parse().unwrap()
}

fn vrf(tenant: u32) -> String {
    format!("tenant-{tenant}")
}

fn peer(i: u32) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(v4(198, 18, 0, 0)) + 2 * i)
}

pub(super) fn run() {
    let devices = setting("RSIM_ROUTING_SPEAKERS", 20, 1, 1000);
    let vrfs = setting("RSIM_ROUTING_VRFS", 10, 1, 32);
    let imports = setting("RSIM_ROUTING_IMPORTS", 1.min(vrfs - 1), 0, vrfs - 1);
    let mut input = BgpInput::default();
    for i in 0..devices {
        let local = Ipv4Addr::from(u32::from(peer(i)) + 1);
        for from in 0..vrfs {
            let mut p = BgpProcess::new(
                format!("edge-{i}"),
                vrf(from),
                Some(Platform::Iosxe),
                Asn(65001),
                local,
            );
            p.targets.export.insert(target(from));
            for offset in 1..=imports {
                p.targets
                    .import
                    .insert(target((from + vrfs - offset) % vrfs));
            }
            p.neighbors.insert(
                peer(i).into(),
                neighbor(peer(i), 64500, local, Family::Ipv4Unicast),
            );
            let mut s = seed(&p.device, key(from), 1);
            s.neighbor = peer(i).into();
            s.vrf = p.vrf.clone();
            s.path.peer.address = Some(s.neighbor);
            s.path.peer.router_id = Some(peer(i));
            s.path.next_hop = Some(s.neighbor);
            s.path
                .spans
                .push(SourceSpan::new(&p.device, from + 1, from + 1));
            input.processes.push(p);
            input.seeds.push(s);
        }
    }
    let label = format!(
        "case=vrfs devices={devices} vrfs={vrfs} imports={imports} processes={} seeds={}",
        input.processes.len(),
        input.seeds.len()
    );
    let result = measure(&label, || compute(&input, &Connected).unwrap());
    assert_eq!(result.worst, ConvergenceKind::Converged);
    assert_eq!(
        result.routes.len(),
        (devices * vrfs * (1 + imports)) as usize
    );
    for i in 0..devices {
        let device = format!("edge-{i}");
        for to in 0..vrfs {
            let name = vrf(to);
            for from in 0..vrfs {
                let state = result.routes.route(&device, &name, &key(from));
                if (to + vrfs - from) % vrfs > imports {
                    assert!(state.is_none(), "{device} {from} -> {to}");
                    continue;
                }
                let Some(RouteState::Selected(s)) = state.as_deref() else {
                    panic!("{device} {from} -> {to}: {state:?}")
                };
                assert_eq!(s.best.next_hop, Some(peer(i).into()));
                assert!(
                    s.best
                        .spans
                        .contains(&SourceSpan::new(&device, from + 1, from + 1))
                );
                if from == to {
                    assert!(s.best.leaked.is_none());
                } else {
                    assert_eq!(s.best.leaked.as_ref().unwrap().vrf, vrf(from));
                    assert!(s.best.route_targets().any(|rt| rt == target(from)));
                }
            }
        }
    }
}

/// Only tenant 0 has a route to the prefix. All the other tenants import
/// it on the same device. Keep a separate speaker on the very same prefix
/// to check the scope of any exhausted component.
pub(super) fn pressure() {
    use rsim_routing::bgp::{AsPath, Method, Reason};
    use std::collections::BTreeMap;

    let devices = setting("RSIM_ROUTING_SPEAKERS", 100, 1, 1000);
    let vrfs = setting("RSIM_ROUTING_VRFS", 10, 2, 32);
    let length = setting("RSIM_ROUTING_PATH_LENGTH", 1, 1, 128);
    let mut input = BgpInput::default();
    let mut control = super::edge(1, 1);
    control.device = "control".into();
    input.seeds.push(seed(&control.device, key(0), 1));
    input.processes.push(control);
    let mut path = vec![64501; length as usize];
    path[0] = 64500;
    let path = AsPath::sequence(&path);
    for i in 0..devices {
        let local = Ipv4Addr::from(u32::from(peer(i)) + 1);
        for from in 0..vrfs {
            let mut p = BgpProcess::new(
                format!("edge-{i}"),
                vrf(from),
                Some(Platform::Iosxe),
                Asn(65001),
                local,
            );
            p.targets.export.insert(target(from));
            for to in 0..vrfs {
                if to != from {
                    p.targets.import.insert(target(to));
                }
            }
            if from == 0 {
                p.neighbors.insert(
                    peer(i).into(),
                    neighbor(peer(i), 64500, local, Family::Ipv4Unicast),
                );
                let mut s = seed(&p.device, key(0), 1);
                s.neighbor = peer(i).into();
                s.vrf = p.vrf.clone();
                s.path.peer.address = Some(s.neighbor);
                s.path.peer.router_id = Some(peer(i));
                s.path.next_hop = Some(s.neighbor);
                s.path.as_path = path.clone();
                s.path.spans.push(SourceSpan::new(&p.device, 1, 1));
                input.seeds.push(s);
            }
            input.processes.push(p);
        }
    }
    let label = format!(
        "case=pressure devices={devices} vrfs={vrfs} path_length={length} processes={} seeds={}",
        input.processes.len(),
        input.seeds.len()
    );
    let result = measure(&label, || compute(&input, &Connected).unwrap());
    assert_eq!(result.groups.len(), 1);
    assert_eq!(result.routes.len(), input.processes.len());
    let route = result.routes.route("control", "default", &key(0)).unwrap();
    let RouteState::Selected(s) = &*route else {
        panic!("independent route lost: {route:?}")
    };
    assert_eq!(s.best.next_hop, Some(v4(192, 0, 2, 1).into()));
    let mut causes = BTreeMap::new();
    let mut unknown = 0usize;
    for i in 0..devices {
        let device = format!("edge-{i}");
        for to in 0..vrfs {
            let state = result.routes.route(&device, &vrf(to), &key(0)).unwrap();
            match &*state {
                RouteState::Selected(s) => {
                    assert_eq!(s.best.next_hop, Some(peer(i).into()));
                    assert_eq!(s.best.as_path, path);
                    assert!(s.best.spans.contains(&SourceSpan::new(&device, 1, 1)));
                    if to != 0 {
                        assert_eq!(s.best.leaked.as_ref().unwrap().vrf, vrf(0));
                        assert!(s.best.route_targets().any(|rt| rt == target(0)));
                    } else {
                        assert!(s.best.leaked.is_none());
                    }
                }
                RouteState::Unknown(u) => {
                    assert_eq!(u.reason, Reason::ResourceLimit, "{u:?}");
                    unknown += 1;
                    *causes.entry(u.to_string()).or_insert(0usize) += 1;
                }
            }
        }
    }
    let stopped: usize = result.groups[0]
        .parts
        .iter()
        .filter(|part| part.method == Method::ResourceLimit)
        .map(|p| p.variables)
        .sum();
    assert_eq!(unknown, stopped);
    if unknown == 0 {
        assert_eq!(result.worst, ConvergenceKind::Converged);
        assert!(result.affected.is_empty());
    } else {
        assert_eq!(result.worst, ConvergenceKind::Unknown);
        assert_eq!(result.affected, [key(0)].into());
    }
    super::out(format!(
        "{label} selected={} unknown={unknown} control=selected causes={causes:?}",
        result.routes.len() - unknown
    ));
}
