//! Two usable static paths and one less preferred alternative per prefix.
use super::{LIVE, Ordering, Platform, Prefix, out, reset_peak, setting};
use rsim_core::{FunctionId, InterfaceId, SourceSpan};
use rsim_functions::{Fib, Route, RouteKind, RouteNextHop};
use rsim_routing::{Candidate, install_with_profile, installed_attributes};
use std::collections::BTreeMap;

fn prefix(i: u32) -> Prefix {
    format!("2001:db8:{:x}:{:x}::/64", i >> 16, i & 0xffff)
        .parse()
        .unwrap()
}

fn candidates(n: u32) -> Vec<Candidate> {
    let ports = ["first", "second", "backup"].map(|port| RouteNextHop {
        interface: InterfaceId::new(port),
        gateway: None,
        next: FunctionId::new(format!("edge/out/{port}")),
    });
    let mut list = Vec::with_capacity(n as usize * 3);
    for i in 0..n {
        let p = prefix(i);
        for (j, port) in ports.iter().enumerate() {
            let route = Route::new(
                RouteKind::Static,
                vec![port.clone()],
                vec![SourceSpan::line("edge/config", 3 * i + j as u32 + 1)],
            );
            list.push(Candidate::new(p, if j == 2 { 200 } else { 1 }, route).with_metric(i));
        }
    }
    list
}

type Rank = BTreeMap<Prefix, (u8, Option<u32>)>;

fn measure(n: u32, project: bool) -> (Fib, Rank) {
    let start = reset_peak();
    let list = candidates(n);
    let platform = Platform::FrrTraditional;
    let (fib, rank): (Fib, Rank) = if project {
        let (fib, attrs) =
            rsim_routing::install::install_with_profile_attributes(list, false.into(), platform);
        (
            fib,
            attrs
                .map(|(p, w)| {
                    assert!(w.mixed.is_none());
                    (p, (w.distance, w.metric))
                })
                .collect(),
        )
    } else {
        let fib = install_with_profile(list.clone(), false, platform);
        let attrs = installed_attributes(&list, &fib);
        drop(list);
        (
            fib,
            attrs
                .into_iter()
                .map(|(p, (d, m))| {
                    assert_eq!((d.len(), m.len()), (1, 1));
                    (p, (*d.first().unwrap(), *m.first().unwrap()))
                })
                .collect(),
        )
    };
    let peak = super::PEAK.load(Ordering::Relaxed) - start;
    let held = LIVE.load(Ordering::Relaxed) - start;
    assert_eq!(fib.len(), n as usize);
    assert_eq!(rank.len(), n as usize);
    for i in 0..n {
        let p = prefix(i);
        assert_eq!(rank[&p], (1, Some(i)));
        let expanded = fib.get(&p).unwrap();
        assert_eq!(expanded.next_hops().len(), 2);
        let (found, compact) = fib.lookup(p.addr()).unwrap();
        assert_eq!(found, p);
        assert_eq!(compact.next_hops, expanded.next_hops());
        assert_eq!(
            expanded.spans,
            [
                SourceSpan::line("edge/config", 3 * i + 1),
                SourceSpan::line("edge/config", 3 * i + 2)
            ]
        );
    }
    out(format!(
        "guard projected={project} prefixes={n} peak={peak} B held={held} B"
    ));
    (fib, rank)
}

pub(super) fn run() {
    let n = setting("RSIM_ROUTING_ROWS", 50000, 1, 1_000_000);
    let (legacy, old) = measure(n, false);
    let (projected, new) = measure(n, true);
    assert_eq!(old, new);
    assert!(legacy.same_routes(&projected));
}
