//! Isolated measurements of one routing calculation at a time.

use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::time::Instant;

use rsim_core::Prefix;
use rsim_routing::Platform;
use rsim_routing::bgp::converge::{domain_metrics, search_metrics};
use rsim_routing::bgp::{
    Aggregate, AsPath, Asn, BgpInput, BgpPath, BgpProcess, BgpResult, ComputeOptions, Convergence,
    Family, IgpView, Method, NetworkRoute, Peer, Resolution, RouteKey, RouteState, Seed,
    SessionKind, compute_with,
};

use super::{COUNT, LIVE, PEAK, neighbor, out, reset_peak, v4};

#[path = "calibration/closure.rs"]
mod closure;
#[path = "calibration/evpn.rs"]
mod evpn;
#[path = "calibration/fabric.rs"]
mod fabric;
#[path = "calibration/guard.rs"]
mod guard;
#[path = "calibration/limits.rs"]
mod limits;
#[path = "calibration/med.rs"]
mod med;
#[path = "calibration/memory.rs"]
mod memory;
#[path = "calibration/networks.rs"]
mod networks;
#[path = "calibration/policy.rs"]
mod policy;
#[path = "calibration/ring.rs"]
mod ring;
#[path = "calibration/vrfs.rs"]
mod vrfs;
#[path = "calibration/witness.rs"]
mod witness;

fn setting(name: &str, default: u32, min: u32, max: u32) -> u32 {
    let value = match std::env::var(name) {
        Err(std::env::VarError::NotPresent) => default,
        Ok(s) => s.parse().unwrap_or_else(|_| panic!("invalid {name}")),
        Err(e) => panic!("{name}: {e}"),
    };
    assert!((min..=max).contains(&value), "{name} must be {min}..={max}");
    value
}

struct Connected;

impl IgpView for Connected {
    fn resolve(&self, _: &str, _: &str, _: IpAddr) -> Resolution {
        Resolution::Resolved { cost: 0 }
    }

    fn network_route(&self, _: &str, _: &str, _: Prefix) -> NetworkRoute {
        NetworkRoute::Absent
    }
}

fn edge(index: u8, peers: u8) -> BgpProcess {
    let local = v4(192, 0, 2, 254);
    let mut p = BgpProcess::new(
        format!("edge-{index}"),
        "default",
        Some(Platform::Iosxe),
        Asn(65001),
        v4(10, 0, 0, index),
    );
    p.options.maximum_paths_ebgp = Some(1);
    for i in 1..=peers {
        let addr = v4(192, 0, 2, i);
        p.neighbors.insert(
            addr.into(),
            neighbor(addr, 64500, local, Family::Ipv4Unicast),
        );
    }
    p
}

fn seed(device: &str, key: RouteKey, i: u8) -> Seed {
    let addr = v4(192, 0, 2, i);
    let peer = Peer {
        address: Some(addr.into()),
        router_id: Some(addr),
        asn: Asn(64500),
        kind: SessionKind::Ebgp,
    };
    Seed {
        device: device.into(),
        vrf: "default".into(),
        neighbor: addr.into(),
        key,
        path: BgpPath::new(peer, Some(addr.into()), AsPath::sequence(&[64500])),
        received: true,
    }
}

// Call after all group workers have joined. Drop the reports before
// sampling retained bytes, including any capacity in the report vector.
pub(super) fn drain() -> (usize, (usize, usize, usize, usize)) {
    (search_metrics::take().len(), domain_metrics::take())
}

#[path = "../../../rsim-test-support/benches/support/routing_phases.rs"]
mod phases;

fn measure(label: &str, f: impl FnOnce() -> BgpResult) -> BgpResult {
    drain();
    phases::begin(COUNT.load(Ordering::Relaxed));
    let start = reset_peak();
    let t = Instant::now();
    let (r, workers) = search_metrics::with_workers(
        usize::try_from(super::env_num("RSIM_ROUTING_WORKERS", 8)).expect("worker count"),
        f,
    );
    let us = t.elapsed().as_micros();
    let peak = PEAK.load(Ordering::Relaxed) - start;
    phases::finish(label);
    let (reports, (budgets, visits, bytes, rejected)) = drain();
    let held = LIVE.load(Ordering::Relaxed) - start;
    let parts = || r.groups.iter().flat_map(|g| &g.parts);
    let steps: usize = parts().map(|p| p.steps).sum();
    let largest = parts().map(|p| p.variables).max().unwrap_or_default();
    let capped = parts()
        .filter(|p| matches!(p.method, Method::ResourceLimit | Method::StepLimit))
        .count();
    let rounds: usize = r.groups.iter().map(|g| g.rounds).sum();
    let cycles = r.groups.iter().flat_map(|g| g.forward_cycles()).count();
    let measurement = if COUNT.load(Ordering::Relaxed) {
        format!("heap_start={start} peak_delta={peak} held_delta={held}")
    } else {
        format!("us={us}")
    };
    out(format!(
        "{label} {measurement} workers={workers} search_reports={reports} budgets={budgets} max_visits={visits} max_bytes={bytes} rejected={rejected} groups={} rows={} rounds={rounds} cycles={cycles} largest_part={largest} steps={steps} capped={capped} affected={} worst={:?}",
        r.groups.len(),
        r.routes.len(),
        r.affected.len(),
        r.worst
    ));
    r
}

// Each equally ranked eBGP alternative has a distinct installed next hop.
// In one case these choices sit at separate devices. In the other a
// summary reads all the contributors at one device. The installed effect
// count is the same even though the search components are different.
fn ambiguity(width: u8, fanout: u8, coupled: bool, limit: usize) {
    let mut input = BgpInput::default();
    let specific = |i| RouteKey::unicast(Prefix::host(v4(203, 0, 113, i).into()));
    let key = specific(1);
    let mut control = edge(0, 1);
    control.device = "control".into();
    input.seeds.push(seed(&control.device, key, 1));
    input.processes.push(control);
    for i in 1..=width {
        let mut p = edge(i, fanout);
        if coupled {
            p.aggregates.push(Aggregate {
                key: RouteKey::unicast("203.0.113.0/24".parse().unwrap()),
                summary_only: true,
                as_set: true,
                spans: vec![],
            });
        }
        for j in 1..=if coupled { width } else { 1 } {
            for k in 1..=fanout {
                input.seeds.push(seed(&p.device, specific(j), k));
            }
        }
        input.processes.push(p);
        if coupled {
            break;
        }
    }
    let options = ComputeOptions {
        limit,
        round_events: false,
    };
    let label =
        format!("case=ambiguity width={width} fanout={fanout} coupled={coupled} limit={limit}");
    let r = measure(&label, || {
        compute_with(&input, &Connected, &options, None).unwrap()
    });
    assert!(matches!(
        r.routes.route("control", "default", &key).as_deref(),
        Some(RouteState::Selected(s)) if s.best.next_hop == Some(v4(192,0,2,1).into())
    ));
    assert_eq!(r.groups.len(), 1);
    let g = &r.groups[0];
    assert!(g.parts.iter().all(|p| p.steps <= limit));
    let expected = usize::from(fanout).pow(u32::from(width));
    match &g.convergence {
        Convergence::MultipleStableOutcomes { outcomes } => {
            assert_eq!(g.outcome_count(), Some(expected));
            assert!((2..=64).contains(&outcomes.len()));
            out(format!(
                "{label} effects={expected} witnesses={}",
                outcomes.len()
            ));
        }
        Convergence::Unknown { reason } => {
            assert_eq!(g.outcome_count(), None);
            assert!(
                g.parts
                    .iter()
                    .any(|p| matches!(p.method, Method::ResourceLimit | Method::StepLimit))
            );
            out(format!("{label} expected={expected} cause={reason}"));
        }
        other => panic!("{label} unexpected result {other:?}"),
    }
}

pub(super) fn run(case: &str) {
    out(format!(
        "available_parallelism={}",
        std::thread::available_parallelism().unwrap()
    ));
    match case {
        "repeat" => {
            for _ in 0..4 {
                ambiguity(2, 2, false, 2048);
                assert_eq!(drain(), (0, (0, 0, 0, 0)));
            }
        }
        "fabric" | "withdrawal" => fabric::run(case),
        "closure" => closure::run(),
        "guard" => guard::run(),
        "limits" => limits::run(),
        "med" => med::run(),
        "memory" => memory::run(),
        "evpn" => evpn::run(),
        "networks" => networks::run(),
        "policy" => policy::run(),
        "pressure" => vrfs::pressure(),
        "ring" => ring::run(),
        "vrfs" => vrfs::run(),
        "witness" => witness::run(),
        "ambiguity" => {
            for (width, fanout) in [(2, 2), (3, 4), (6, 2), (7, 2), (20, 2)] {
                for limit in [1, 2048] {
                    ambiguity(width, fanout, false, limit);
                    if width <= 7 {
                        ambiguity(width, fanout, true, limit);
                    }
                }
            }
        }
        _ => panic!("unknown RSIM_ROUTING_CASE={case}"),
    }
}
