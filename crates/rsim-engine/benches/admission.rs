//! Admission and shared key storage for a many-hop forwarding choice.
//! Use RSIM_ADMISSION_COUNT=1 for the allocation run.

#![allow(unsafe_code)]
use std::{hint::black_box, sync::atomic::Ordering, time::Instant};

use rsim_core::{Attr, Context, FlowState, NetFunction, PacketSet, SetArena};
use rsim_functions::RouteKind;
use rsim_topologies::{Dev, generic_router, udp};

#[path = "../../rsim-test-support/benches/support/capped.rs"]
mod capped;
#[path = "../../rsim-test-support/benches/support/run.rs"]
mod run;

fn main() {
    let count = std::env::var("RSIM_ADMISSION_COUNT").as_deref() == Ok("1");
    capped::COUNT.store(count, Ordering::Relaxed);
    run::report("admission", count, false);
    let dev = Dev::new("edge", generic_router());
    let arena = SetArena::standalone();
    let request = |dst| PacketSet::single(&arena, &udp("192.0.2.1", 40000, dst, 53));
    let input = request("198.51.100.1").union(&request("198.51.100.129"));
    let ctx = Context {
        vrf: Attr::Known("default".into()),
        ..Default::default()
    };
    let state = FlowState::new();
    for width in [16, 128, 1024] {
        let ports: Vec<_> = (0..width).map(|i| format!("port-{i}")).collect();
        let hops: Vec<_> = ports.iter().map(|p| (p.as_str(), None, "next")).collect();
        let route = dev.routes(
            "default",
            &[
                ("198.51.100.0/25", RouteKind::Static, &hops),
                ("198.51.100.128/25", RouteKind::Static, &hops),
            ],
            1,
        );
        let run = |room| route.apply_bounded(&input, &ctx, &state, room);
        let reference = run(width).unwrap();
        assert_eq!(reference.len(), width);
        let mut expected = ports.clone();
        expected.sort();
        for (i, branch) in reference.iter().enumerate() {
            assert_eq!(branch.packets, input);
            assert_eq!(branch.outcome, rsim_core::Outcome::Forward(dev.id("next")));
            assert_eq!(
                branch.ctx.egress_interface,
                Attr::Known(expected[i].as_str().into())
            );
            let alt = branch.alternative.as_ref().unwrap();
            assert_eq!((alt.index, alt.count), (i as u32, width as u32));
        }
        let key = &reference[0].alternative.as_ref().unwrap().key;
        let length = key.len();
        assert!(
            reference
                .iter()
                .all(|b| std::sync::Arc::ptr_eq(key, &b.alternative.as_ref().unwrap().key))
        );
        assert!(run(width - 1).is_none());
        assert_eq!(run(width + 1).unwrap(), reference);
        for sample in 0..if count { 1 } else { 6 } {
            let mut cases = [width - 1, width, width + 1];
            if sample % 2 == 1 {
                cases.reverse()
            }
            for room in cases {
                let base = capped::reset_peak();
                let start = Instant::now();
                let out = black_box(run(room));
                let ns = start.elapsed().as_nanos();
                let peak = capped::PEAK.load(Ordering::Relaxed) - base;
                assert_eq!(out.as_ref(), (room >= width).then_some(&reference));
                assert_eq!(arena.fault(), None);
                if count {
                    println!(
                        "width={width} room={room} peak={peak} key_bytes={length} hypothetical_copied_key_bytes={}",
                        length * width
                    );
                } else {
                    println!("width={width} room={room} sample={sample} ns={ns}");
                }
            }
        }
    }
}
