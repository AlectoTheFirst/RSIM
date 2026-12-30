//! A source subnet of synthetic clients. Whichever interface receives the
//! packet, its destination is local and the reply has no route.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rsim_core::{PROTO_UDP, PacketSet, Prefix, SetSpec, SourceSpan, Unstated};
use rsim_engine::{AttachmentKind, AttachmentRecord, Query, Twin, TwinBuilder};
use rsim_functions::RouteKind;
use rsim_topologies::{Dev, generic_router};

pub fn address(i: u32, v6: bool) -> IpAddr {
    if v6 {
        let start = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0);
        IpAddr::V6(Ipv6Addr::from(u128::from(start) + u128::from(i)))
    } else {
        let start = Ipv4Addr::new(198, 18, 0, 0);
        IpAddr::V4(Ipv4Addr::from(u32::from(start) + i))
    }
}

pub fn builder(n: u32, width: u32, v6: bool) -> TwinBuilder {
    let mut builder = TwinBuilder::new();
    let router = Dev::new("edge", generic_router());
    for i in 0..width {
        builder.add(router.ingress(&format!("port-{i}"), "vrf", 1));
    }
    builder.add(router.vrf(&[], "route", 2));
    builder.add(router.routes(
        "default",
        &[
            ("192.0.2.1/32", RouteKind::Local, &[]),
            ("2001:db8:1::1/128", RouteKind::Local, &[]),
        ],
        3,
    ));
    for i in (0..n).rev() {
        builder.attachment(AttachmentRecord {
            address: address(i, v6),
            device: "edge".into(),
            interface: format!("port-{}", i % width).into(),
            kind: AttachmentKind::Client,
            host: format!("client-{i}"),
            provenance: vec![
                SourceSpan::line("clients", i + 1),
                SourceSpan::line("switch", 1),
            ],
        });
    }
    builder
}

pub fn query(twin: &Twin, n: u32, v6: bool) -> Query {
    assert!(n.is_power_of_two());
    let prefix = Prefix::new(
        address(0, v6),
        (if v6 { 128 } else { 32 }) - n.ilog2() as u8,
    );
    let dst = if v6 {
        "2001:db8:1::1/128"
    } else {
        "192.0.2.1/32"
    };
    let spec = SetSpec {
        src_ip: Some(vec![prefix]),
        dst_ip: Some(vec![dst.parse().unwrap()]),
        protocol: Some(vec![(PROTO_UDP, PROTO_UDP)]),
        src_port: Some(vec![(40000, 40000)]),
        dst_port: Some(vec![(53, 53)]),
        ..Default::default()
    };
    Query::set(PacketSet::from_query_spec(
        &twin.arena(None),
        &spec,
        Unstated::Defaults,
    ))
}
