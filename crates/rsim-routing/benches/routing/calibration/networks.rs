//! Each network statement has a distinct installed IGP metric. Compare an
//! unchanged copy and single provenance edits at the two ends of the same
//! vector, keeping every routing decision and dependency shape constant.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use rsim_core::{Prefix, SourceSpan};
use rsim_routing::bgp::{
    BaseBgp, BgpInput, BgpResult, ConvergenceKind, IgpView, Network, NetworkRoute, Resolution,
    RouteKey, RouteState, compute, compute_on,
};

use super::{edge, measure, setting};

const FIRST: u32 = 0xc612_0000;

struct Installed;

impl IgpView for Installed {
    fn resolve(&self, _: &str, _: &str, _: IpAddr) -> Resolution {
        Resolution::Resolved { cost: 0 }
    }

    fn network_route(&self, _: &str, _: &str, prefix: Prefix) -> NetworkRoute {
        let IpAddr::V4(addr) = prefix.addr() else {
            unreachable!()
        };
        NetworkRoute::Present {
            metric: Some(u32::from(addr) - FIRST),
        }
    }
}

fn verify(input: &BgpInput, result: &BgpResult) {
    let process = &input.processes[0];
    assert_eq!(result.worst, ConvergenceKind::Converged);
    assert_eq!(result.groups.len(), process.networks.len());
    assert_eq!(result.routes.len(), process.networks.len());
    for (i, n) in process.networks.iter().enumerate() {
        let route = result
            .routes
            .route(&process.device, &process.vrf, &n.key)
            .unwrap();
        let RouteState::Selected(s) = &*route else {
            panic!("network {i} is unresolved")
        };
        assert_eq!(s.best.med, Some(u32::try_from(i).unwrap()));
        assert_eq!(s.best.spans, n.spans);
    }
}

pub(super) fn run() {
    let rows = setting("RSIM_ROUTING_ROWS", 1000, 2, 100_000);
    let mut process = edge(1, 0);
    let file: Arc<str> = "edge/config".into();
    for row in 0..rows {
        process.networks.push(Network {
            key: RouteKey::unicast(Prefix::host(Ipv4Addr::from(FIRST + row).into())),
            policy: None,
            spans: vec![SourceSpan::with_file(file.clone(), row + 1, row + 1)],
        });
    }
    let input = BgpInput {
        processes: vec![process],
        ..BgpInput::default()
    };
    let label = format!("case=networks statements={rows}");
    let result = measure(&format!("{label} phase=base"), || {
        compute(&input, &Installed).unwrap()
    });
    verify(&input, &result);
    let base = BaseBgp {
        input: &input,
        result: &result,
        igp: &Installed,
    };
    for (edit, index) in [("none", None), ("first", Some(0)), ("last", Some(rows - 1))] {
        let mut current = input.clone();
        if let Some(i) = index {
            current.processes[0].networks[i as usize].spans[0] =
                SourceSpan::new("edited", i + 1, i + 1);
        }
        let held = measure(&format!("{label} edit={edit} phase=held"), || {
            compute_on(&current, &Installed, &base).unwrap()
        });
        verify(&current, &held);
        let full = measure(&format!("{label} edit={edit} phase=full"), || {
            compute(&current, &Installed).unwrap()
        });
        assert_eq!(held, full);
    }
}
