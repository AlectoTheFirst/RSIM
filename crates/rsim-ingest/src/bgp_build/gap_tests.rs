use super::*;
use rsim_core::{FunctionId, InterfaceId};
use rsim_functions::RouteNextHop;

fn route(kind: RouteKind) -> Route {
    Route::new(
        kind,
        vec![RouteNextHop {
            interface: InterfaceId::new("eth1"),
            gateway: None,
            next: FunctionId::new("resolve"),
        }],
        Vec::new(),
    )
}

#[test]
fn gap_lookup_matches_an_ordered_scan_for_each_family_and_route_kind() {
    let ospf = RouteKind::Learned(RouteProtocol::Ospf);
    for (address, len) in [("203.0.113.67", 24), ("2001:db8:ffff::67", 64)] {
        let addr: IpAddr = address.parse().unwrap();
        let host = Prefix::host(addr);
        let mut table = IgpTable::default();
        for padding in [0u32, 512, 4096] {
            for i in 0..padding {
                let unrelated = if i % 2 == 0 {
                    IpAddr::V4(Ipv4Addr::from(0xc612_0000 + i))
                } else {
                    IpAddr::V6(std::net::Ipv6Addr::from(
                        0x2001_0db8_u128 << 96 | u128::from(i),
                    ))
                };
                table
                    .gap_prefixes
                    .insert(Prefix::host(unrelated), "other".into());
            }
            // Exercise every subset of an ancestor chain. In particular,
            // overlapping entries can have the same network address.
            let lengths = [0, len - 1, len, len + 1, host.len()];
            for mask in 0..32 {
                for (i, &length) in lengths.iter().enumerate() {
                    let p = Prefix::new(addr, length);
                    if mask & (1 << i) == 0 {
                        table.gap_prefixes.remove(&p);
                    } else {
                        table.gap_prefixes.insert(p, format!("gap-{length}"));
                    }
                }
                for kind in [
                    None,
                    Some(RouteKind::Static),
                    Some(ospf),
                    Some(RouteKind::Connected),
                ] {
                    for installed in [Prefix::new(addr, len), host] {
                        table.routes.clear();
                        table.ospf.clear();
                        if let Some(k) = kind {
                            table.routes.insert(installed, route(k));
                            if k == ospf {
                                table.ospf.insert(installed, Ok(42));
                            }
                        }
                        let first = table.gap_prefixes.iter().find(|(gap, _)| {
                            gap.contains(addr)
                                && (kind.is_none()
                                    || gap.len() > installed.len()
                                    || (gap.len() == installed.len() && kind != Some(ospf)))
                        });
                        let expected = match (kind, first) {
                            (Some(RouteKind::Connected), _) => Resolution::Resolved { cost: 0 },
                            (_, Some((gap, reason))) => {
                                Resolution::Unknown(format!("route {gap} unknown: {reason}"))
                            }
                            (None, None) => Resolution::Unknown("no computed route".into()),
                            (Some(k), None) => Resolution::Resolved {
                                cost: if k == ospf { 42 } else { 0 },
                            },
                        };
                        assert_eq!(
                            table.resolve(addr),
                            expected,
                            "{addr} {installed} {kind:?} {mask}"
                        );
                        assert_eq!(table.no_route(addr), kind.is_none() && mask == 0);
                    }
                }
            }
        }
    }
}
