//! Repeat misses and overlapping hits at the end of each address family.
//! Nothing in this control supplies a forwarding route. An unrelated gap
//! leaves absence provable. A relevant gap preserves the first cause in
//! prefix order, even when a more specific gap covers the same address.

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use rsim_core::Prefix;
use rsim_ingest::bgp_build::IgpTable;
use rsim_routing::bgp::Resolution;

use super::measurement;

pub(super) fn run(rows: u32) {
    assert!(rows <= 100_000);
    let mut view = IgpTable::default();
    let v4 = u32::from(Ipv4Addr::new(198, 18, 0, 0));
    let v6 = u128::from("2001:db8::".parse::<Ipv6Addr>().unwrap());
    for i in 0..rows {
        let addr = if i.is_multiple_of(2) {
            IpAddr::from(Ipv4Addr::from(v4 + i))
        } else {
            IpAddr::from(Ipv6Addr::from(v6 + u128::from(i)))
        };
        view.gap_prefixes.insert(Prefix::host(addr), "other".into());
    }
    for (network, host) in [
        ("203.0.113.0/24", "203.0.113.67"),
        ("2001:db8:ffff::/64", "2001:db8:ffff::67"),
    ] {
        view.gap_prefixes
            .insert(network.parse().unwrap(), "subnet".into());
        view.gap_prefixes
            .insert(Prefix::host(host.parse().unwrap()), "host".into());
    }
    assert_eq!(view.gap_prefixes.len(), rows as usize + 4);
    for (ip, cause) in [
        ("203.0.113.67", Some("route 203.0.113.0/24 unknown: subnet")),
        ("192.0.2.1", None),
        (
            "2001:db8:ffff::67",
            Some("route 2001:db8:ffff::/64 unknown: subnet"),
        ),
        ("2001:db8:fffe::1", None),
    ] {
        let address: IpAddr = ip.parse().unwrap();
        let expected = Resolution::Unknown(cause.unwrap_or("no computed route").into());
        for operation in ["no_route", "resolve"] {
            let heap = measurement::begin();
            let start = Instant::now();
            for _ in 0..1024 {
                if operation == "no_route" {
                    assert_eq!(view.no_route(black_box(address)), cause.is_none());
                } else {
                    assert_eq!(view.resolve(black_box(address)), expected);
                }
            }
            let us = start.elapsed().as_micros();
            heap.finish(operation);
            println!(
                "case=gaps unrelated={rows} operation={operation} ip={ip} overlap={} queries=1024 us={us}",
                cause.is_some()
            );
        }
    }
}
