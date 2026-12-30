//! Propagate a limit through a chain whose keys sort in either direction.
use super::{COUNT, LIVE, PEAK, out, reset_peak, setting};
use rsim_core::{FunctionId, InterfaceId, Prefix, ReasonCode, SourceSpan};
use rsim_functions::{Route, RouteKind, RouteNextHop};
use rsim_routing::{Candidate, install, install::measure_closure};
use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;
use std::time::Instant;

pub(super) fn run() {
    let n = setting("RSIM_ROUTING_ROWS", 256, 96, 4096);
    for reverse in [false, true] {
        let ip = |i: u32| Ipv4Addr::from(0x0a00_0000 + if reverse { n - i } else { i });
        let origin = Route::new(
            RouteKind::Connected,
            vec![RouteNextHop {
                interface: InterfaceId::new("eth0"),
                gateway: None,
                next: FunctionId::new("r/next"),
            }],
            vec![SourceSpan::line("edge", 1)],
        );
        let mut input = vec![Candidate::new(Prefix::host(ip(0).into()), 0, origin)];
        for i in 1..n {
            input.push(Candidate::via(
                Prefix::host(ip(i).into()),
                1,
                RouteKind::Static,
                vec![ip(i - 1).into()],
                vec![SourceSpan::line("edge", i + 1)],
            ));
        }
        let count = COUNT.load(Ordering::Relaxed);
        for sample in 0..if count { 1 } else { 4 } {
            let mut first = None;
            for scan in [sample % 2 == 0, sample % 2 != 0] {
                let before = reset_peak();
                let rows = input.clone();
                let start = Instant::now();
                let (fib, visits) = measure_closure(scan, || install(rows, false));
                let elapsed = start.elapsed();
                let peak = PEAK.load(Ordering::Relaxed) - before;
                let held = LIVE.load(Ordering::Relaxed) - before;
                let measurement = if count {
                    format!("peak_bytes={peak} held_bytes={held}")
                } else {
                    format!("ns={}", elapsed.as_nanos())
                };
                out(format!(
                    "case=closure rows={n} reverse={reverse} sample={sample} scan={scan} candidates={visits} {measurement}"
                ));
                let last = fib.get(&Prefix::host(ip(n - 1).into())).unwrap();
                assert_eq!(last.unknown_code().unwrap().0, ReasonCode::RoutingBudget);
                assert_eq!(last.spans, [SourceSpan::line("edge", n)]);
                if let Some((entries, previous)) = &first {
                    assert_eq!(entries, &fib.entries());
                    assert_eq!(visits > *previous, scan);
                } else {
                    first = Some((fib.entries(), visits));
                }
            }
        }
    }
}
