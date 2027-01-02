//! Check each table independently, outside the measured region.
use rsim_core::{Prefix, SourceSpan};
use rsim_functions::RouteKind;
use rsim_ingest::bgp_build::{BGP, IgpTable};

pub(super) fn check(table: &IgpTable, width: usize, owner: usize) {
    let local: Prefix = format!("2001:db8:{owner:x}::/48").parse().unwrap();
    let evidence = [SourceSpan::line("edge", owner as u32 + 1)];
    assert_eq!(table.plain.len(), 1);
    assert_eq!(table.plain[&local].kind, RouteKind::Null);
    assert_eq!(table.plain[&local].spans, evidence);
    assert_eq!(table.routes.len(), width + 3);
    let masked = |prefix: Prefix| {
        let route = &table.routes[&prefix];
        assert_eq!(route.kind, BGP);
        assert!(route.spans.is_empty());
        assert_eq!(
            route.unknown_reason(),
            Some(format!("bgp route {prefix}").as_str())
        );
    };
    masked("0.0.0.0/0".parse().unwrap());
    masked("::/0".parse().unwrap());
    masked(format!("192.0.2.{owner}/32").parse().unwrap());
    for n in 0..width {
        let prefix: Prefix = format!("2001:db8:{n:x}::/48").parse().unwrap();
        // Static discard wins the administrative-distance tie at 20.
        if n == owner && owner % 3 != 2 {
            assert_eq!(table.routes[&prefix].kind, RouteKind::Null);
            assert_eq!(table.routes[&prefix].spans, evidence);
            assert!(table.routes[&prefix].unknown_reason().is_none());
        } else {
            masked(prefix);
        }
    }
}
