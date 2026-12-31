//! The control report must keep independent qualifications on a shared prefix.

use super::{IpAddr, ip};
use rsim_core::Prefix;
use rsim_ingest::{bgp_build::BgpBuild, control};
use rsim_routing::Platform;
use rsim_routing::bgp::{
    AsPath, Asn, BgpInput, BgpPath, BgpProcess, Family, IgpView, Method, Neighbor, NetworkRoute,
    Observed, Peer, PeerSubnet, Resolution, RouteKey, Seed, SessionKind, compute,
    converge::{NOT_CHECKED, OTHER_STATE},
};

struct Costs;

impl IgpView for Costs {
    fn resolve(&self, device: &str, _: &str, next: IpAddr) -> Resolution {
        let IpAddr::V4(addr) = next else {
            unreachable!()
        };
        Resolution::Resolved {
            cost: if device == "med" {
                u32::from(addr.octets()[3]) * 10
            } else {
                0
            },
        }
    }

    fn network_route(&self, _: &str, _: &str, _: Prefix) -> NetworkRoute {
        NetworkRoute::Absent
    }
}

#[test]
fn convergence_report_keeps_observation_and_search_qualifications() {
    let key = RouteKey::unicast("203.0.113.0/24".parse().unwrap());
    let mut input = BgpInput::default();
    // One component needs search for deterministic MED. The other uses a
    // collected selection to confirm a state.
    for (device, router) in [("med", "198.51.100.99"), ("edge", "192.0.2.99")] {
        let mut process = BgpProcess::new(
            device,
            "default",
            Some(Platform::Iosxe),
            Asn(64502),
            router.parse::<std::net::Ipv4Addr>().unwrap(),
        );
        process.options.deterministic_med = (device == "med").then_some(true);
        let offers = if device == "med" {
            [
                ("198.51.100.1", 64502, &[64500][..], Some(10)),
                ("198.51.100.2", 64502, &[64501][..], None),
                ("198.51.100.3", 64502, &[64500][..], Some(5)),
            ]
        } else {
            [
                ("192.0.2.1", 64500, &[64500, 64510][..], None),
                ("192.0.2.5", 64500, &[64500, 64511][..], None),
                ("192.0.2.9", 64501, &[64501][..], None),
            ]
        };
        for (addr, remote, ases, med) in offers {
            let neighbor = ip(addr);
            let mut n = Neighbor::new(neighbor, Asn(remote));
            n.local_address = Some(ip(router));
            n.activated = [Family::Ipv4Unicast].into();
            n.subnet = PeerSubnet::Connected(Prefix::new(neighbor, 24));
            process.neighbors.insert(neighbor, n);
            let peer = Peer {
                address: Some(neighbor),
                router_id: Some(addr.parse().unwrap()),
                asn: Asn(ases[0]),
                kind: SessionKind::Ebgp,
            };
            let mut path = BgpPath::new(peer, Some(neighbor), AsPath::sequence(ases));
            path.med = med;
            input.seeds.push(Seed {
                device: device.into(),
                vrf: "default".into(),
                key,
                neighbor,
                path,
                received: true,
            });
        }
        input.processes.push(process);
    }
    input.observed.push(Observed {
        device: "edge".into(),
        vrf: "default".into(),
        key,
        peers: [ip("192.0.2.9")].into(),
        next_hops: Default::default(),
    });
    let result = compute(&input, &Costs).unwrap();
    assert_eq!(result.groups.len(), 1);
    let group = &result.groups[0];
    for method in [Method::CompleteSearch, Method::CollectedState] {
        assert!(group.parts.iter().any(|p| p.method == method), "{group:?}");
    }
    assert_eq!(group.forward_cycles().count(), 0);
    let build = BgpBuild {
        inactive_inputs: Default::default(),
        as_path_sources: Default::default(),
        input,
        result: Some(Ok(result).into()),
        igp: Default::default(),
        vrfs: Default::default(),
        gaps: Default::default(),
        notes: Default::default(),
        installed: Default::default(),
        refused: Vec::new(),
        changed: Vec::new(),
        reads: Vec::new(),
    };
    let report = control::convergence(&build);
    assert_eq!(report.len(), 2, "{report:?}");
    assert_eq!(report[0].scope, "bgp");
    let row = &report[1];
    assert_eq!(row.scope, "bgp group of 203.0.113.0/24");
    assert_eq!(row.state, "converged");
    assert!(row.detail.contains(NOT_CHECKED), "{row:?}");
    assert!(row.detail.contains(OTHER_STATE), "{row:?}");
    assert!(!row.detail.contains("synchronous cycle"), "{row:?}");
}
