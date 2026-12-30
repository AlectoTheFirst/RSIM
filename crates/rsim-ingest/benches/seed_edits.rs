//! Ordered external route edits with fixed edit counts and independent seed sizes.
#![allow(unsafe_code)]
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::time::Instant;

use rsim_routing::bgp::{AsPath, Asn, BgpPath, Peer, RouteKey, Seed, SessionKind};

#[path = "../../rsim-test-support/benches/support/capped.rs"]
mod capped;
#[path = "../src/bgp_build/edit_index.rs"]
mod edit_index;
#[path = "../../rsim-test-support/benches/support/run.rs"]
mod run;

fn seed(i: usize) -> Seed {
    let neighbor: IpAddr = "192.0.2.1".parse().unwrap();
    let peer = Peer {
        address: Some(neighbor),
        router_id: None,
        kind: SessionKind::Ebgp,
        asn: Asn(64500),
    };
    Seed {
        device: "edge".into(),
        vrf: "outside".into(),
        neighbor,
        key: RouteKey::unicast(format!("2001:db8:{i:x}::/48").parse().unwrap()),
        path: BgpPath::new(peer, Some(neighbor), AsPath::sequence(&[64500])),
        received: true,
    }
}

fn main() {
    let counted = std::env::var("RSIM_EDIT_COUNT").as_deref() == Ok("1");
    capped::COUNT.store(counted, Ordering::Relaxed);
    run::report("seed_edits", counted, false);
    for n in [256, 4096, 32768] {
        let input: Vec<_> = (0..n).map(seed).collect();
        for count in [1, 8, 32, 256] {
            let targets: Vec<_> = input
                .iter()
                .rev()
                .take(count)
                .map(|s| (s.key, s.neighbor, s.device.as_str(), s.vrf.as_str()))
                .collect();
            for sample in 0..if counted { 1 } else { 4 } {
                for indexed in [sample % 2 == 0, sample % 2 != 0] {
                    let mut seeds = input.clone();
                    let before = capped::reset_peak();
                    let start = Instant::now();
                    let mut index = edit_index::Positions::new(
                        &seeds,
                        targets
                            .iter()
                            .copied()
                            .take(if indexed { count } else { 0 }),
                    );
                    let mut removed = Vec::new();
                    for &target in &targets {
                        assert_eq!(index.paths(&seeds, target).len(), 1);
                        index.withdraw(&mut seeds, target, &mut removed);
                    }
                    edit_index::compact(&mut seeds, removed);
                    let us = start.elapsed().as_micros();
                    let peak = capped::PEAK.load(Ordering::Relaxed) - before;
                    assert_eq!(seeds, input[..n - count]);
                    let metric = if counted {
                        format!("peak_bytes={peak}")
                    } else {
                        format!("us={us}")
                    };
                    println!("seeds={n} edits={count} indexed={indexed} sample={sample} {metric}");
                }
            }
        }
    }
}
