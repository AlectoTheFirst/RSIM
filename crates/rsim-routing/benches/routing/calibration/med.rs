//! Measure the MED subset limit separately from propagation and search.
//! RSIM_ROUTING_CASE=med includes strict and dominated controls at each size.

use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;
use std::time::Instant;

use rsim_routing::Platform;
use rsim_routing::bgp::{
    AsPath, Asn, BgpOptions, BgpPath, BgpProfile, ORDER_WINNERS_LIMIT, Peer, Reason, SessionKind,
    order_winners,
};

use super::{LIVE, PEAK, out, reset_peak, v4};

#[derive(Clone, Copy, Debug)]
enum Shape {
    Strict,
    Tied,
    Dominated,
}

fn candidate(i: u32, count: u32, shape: Shape) -> BgpPath {
    let addr = Ipv4Addr::from(u32::from(v4(198, 18, 0, 1)) + i);
    let asn = if i < 2 { 64500 } else { 64501 };
    let peer = Peer {
        address: Some(addr.into()),
        router_id: Some(addr),
        asn: Asn(asn),
        kind: SessionKind::Ebgp,
    };
    let mut path = BgpPath::new(peer, Some(addr.into()), AsPath::sequence(&[asn]));
    path.med = Some(if i == 1 { 20 } else { 10 });
    path.igp_cost = match (i, shape) {
        (0, _) => count + 2,
        (1, _) => 1,
        (2, _) | (_, Shape::Tied) => 3,
        (_, Shape::Strict) => i + 1,
        (_, Shape::Dominated) => count + i,
    };
    path
}

pub(super) fn run() {
    let options = BgpOptions {
        deterministic_med: Some(false),
        always_compare_med: false,
        compare_routerid: false,
        ..BgpOptions::default()
    };
    let profile = BgpProfile::of(Platform::Iosxe);
    for count in [4, 8, 12, 15, 16, 17, 32, 128, 512, 1000] {
        for shape in [Shape::Strict, Shape::Tied, Shape::Dominated] {
            let mut paths: Vec<_> = (0..count).map(|i| candidate(i, count, shape)).collect();
            for reverse in [false, true] {
                if reverse {
                    paths.reverse();
                }
                let start = reset_peak();
                let t = Instant::now();
                let winners = order_winners(&paths, &options, Some(&profile));
                let us = t.elapsed().as_micros();
                let peak = PEAK.load(Ordering::Relaxed) - start;
                let held = LIVE.load(Ordering::Relaxed) - start;
                // Path 0 beats 1 by MED. Path 1 beats the middle-cost paths,
                // which beat 0. Put any middle-cost target last after 1, 0.
                // Put 1 last after 0 and the middle paths, or 0 last after
                // the middle paths and 1. Paths costlier than all three lose.
                let n = paths.len();
                let width = if matches!(shape, Shape::Dominated) {
                    3
                } else {
                    n
                };
                let limited = matches!(shape, Shape::Tied) && width > ORDER_WINNERS_LIMIT;
                if limited {
                    let cause = winners.unwrap_err();
                    assert_eq!(cause.reason, Reason::SelectionNotKnown);
                    assert!(cause.details.iter().any(|d| d.contains("limit")));
                } else {
                    let first = if reverse { n - width } else { 0 };
                    let expected: Vec<_> = (first..first + width).collect();
                    assert_eq!(winners, Ok(Some(expected)));
                }
                out(format!(
                    "case=med candidates={count} shape={shape:?} reverse={reverse} width={width} limited={limited} us={us} peak_delta={peak} held_delta={held}"
                ));
            }
        }
    }
}
