//! Exercise the first two pairs of hosts across sites in each region.
//! Install the projected tenant routes directly in a FIB. The transport
//! between tunnel ends is lossless and has no competing underlay route.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::Ordering;
use std::time::Instant;

use rsim_core::{
    Attr, Branch, Context, DeviceId, Encap, FieldValue, FlowState, FunctionId, Header, InterfaceId,
    Mac, NetFunction, Outcome, PROTO_UDP, PacketSet, Prefix, ReasonCode, SetArena, VrfId,
};
use rsim_functions::{
    Fib, Meta, OuterFields, Overhead, Route, RouteKind, RouteLookup, RouteNextHop, RouteProtocol,
    RouterMacs, Segment, TunnelPeer, Unmatched, VxlanDecap, VxlanEncap,
};
use rsim_routing::bgp::{BgpResult, OverlayCandidate, RouteKey, RouteState};

use super::{Fabric, PEAK, leaf, mac, out, rd, reset_peak, tunnel};

type Routes = BTreeMap<(String, String), Vec<OverlayCandidate>>;
const TENANT: &str = "tenant-0";
const VNI: u32 = 50001;

fn host(i: u32) -> IpAddr {
    Ipv4Addr::from(0xc612_0000 + i).into()
}

fn meta(i: u32, name: &str) -> Meta {
    Meta {
        id: FunctionId::new(format!("{}/{name}", leaf(i))),
        device: DeviceId::new(leaf(i)),
        provenance: Vec::new(),
        processing_delay_ns: None,
        profile: "synthetic".into(),
    }
}

fn lookup(routes: &Routes, i: u32) -> RouteLookup {
    let mut fib = Fib::new();
    for c in routes.get(&(leaf(i), TENANT.into())).into_iter().flatten() {
        let next = RouteNextHop {
            interface: InterfaceId::new("nve1"),
            gateway: Some(c.tunnel_ends[0]),
            next: meta(i, "encap").id,
        };
        fib.insert(
            c.prefix,
            Route::new(
                RouteKind::Learned(RouteProtocol::Overlay),
                vec![next],
                c.spans.clone(),
            ),
        );
    }
    RouteLookup {
        meta: meta(i, "lookup"),
        tables: BTreeMap::from([(VrfId::new(TENANT), fib)]),
        fallback: None,
        local: None,
    }
}

fn selected_mac(result: &BgpResult, src: u32, dst: u32) -> Mac {
    let mut key = RouteKey::evpn_mac_ip(rd(dst, 32777), Prefix::host(host(dst)));
    key.binding = Some((0, mac(dst)));
    let route = result.routes.route(&leaf(src), "default", &key).unwrap();
    let RouteState::Selected(s) = &*route else {
        panic!("no selected route to {dst} on {src}")
    };
    Mac(s.best.router_mac().unwrap())
}

fn send(result: &BgpResult, src: u32, dst: u32, via: &Branch) -> Branch {
    let vrf = VrfId::new(TENANT);
    let underlay = VrfId::new("default");
    let local = Mac(mac(100_000 + src));
    let remote = Mac(mac(100_000 + dst));
    let peer = IpAddr::V4(tunnel(dst));
    let encap = VxlanEncap {
        observations: Default::default(),
        meta: meta(src, "encap"),
        source: tunnel(src).into(),
        peer: TunnelPeer::NextHop,
        vnis: BTreeMap::from([(Segment::Vrf(vrf.clone()), VNI)]),
        outer: OuterFields {
            udp_port: 4789,
            src_port: FieldValue::Unknown,
            dscp: FieldValue::Unknown,
            ecn: FieldValue::Unknown,
        },
        underlay: underlay.clone(),
        next: meta(src, "transport").id,
        overhead: Overhead::default(),
        router_macs: Some(RouterMacs {
            local: BTreeMap::from([(vrf.clone(), Ok(local))]),
            peers: BTreeMap::from([(peer, Ok(selected_mac(result, src, dst)))]),
            twin: BTreeMap::new(),
        }),
    };
    let next = meta(dst, "tenant").id;
    let decap = VxlanDecap {
        observations: Default::default(),
        meta: meta(dst, "decap"),
        underlay,
        local_ends: Some(vec![peer]),
        vnis: BTreeMap::from([(VNI, (Segment::Vrf(vrf.clone()), next.clone()))]),
        plain: None,
        port: None,
        unmatched: Unmatched::Drop,
        router_macs: Some(BTreeMap::from([(vrf.clone(), Ok(vec![remote]))])),
    };
    assert_eq!(via.outcome, Outcome::Forward(encap.meta.id.clone()));
    let [mut frame]: [Branch; 1] = encap
        .apply(&via.packets, &via.ctx, &via.state)
        .try_into()
        .unwrap();
    assert_eq!(frame.outcome, Outcome::Forward(encap.next));
    assert_eq!(
        frame.packets.witness().unwrap().current.encap,
        [Encap::Vxlan {
            src: tunnel(src).into(),
            dst: peer,
            vni: VNI
        }]
    );
    frame.ctx.device = Attr::Known(decap.meta.device.clone());
    let [received]: [Branch; 1] = decap
        .apply(&frame.packets, &frame.ctx, &frame.state)
        .try_into()
        .unwrap();
    assert_eq!(received.outcome, Outcome::Forward(next));
    assert_eq!(received.ctx.vrf, Attr::Known(vrf));
    let w = received.packets.witness().unwrap();
    assert!(w.current.encap.is_empty());
    assert_eq!(w.current.src_mac, FieldValue::Known(local));
    assert_eq!(w.current.dst_mac, FieldValue::Known(remote));
    for header in [&w.original, &w.current] {
        assert_eq!(header.src_ip, FieldValue::Known(host(src)));
        assert_eq!(header.dst_ip, FieldValue::Known(host(dst)));
    }
    received
}

pub(super) fn samples(
    fabric: &Fabric,
    label: &str,
    result: &BgpResult,
    routes: &Routes,
    withdrawn: bool,
) {
    assert!(
        fabric.hosts >= fabric.leaves,
        "sample one host on every leaf"
    );
    let peak = reset_peak();
    let mut fib_us = 0;
    let mut query_us = 0;
    let mut pairs = 0;
    let mut drops = 0;
    for start in (0..fabric.leaves).step_by(8) {
        for dst in [start, start + 1] {
            let src = dst + 4;
            let now = Instant::now();
            let forward = lookup(routes, src);
            let reverse = lookup(routes, dst);
            fib_us += now.elapsed().as_micros();
            let h = Header::request(host(src), host(dst), PROTO_UDP)
                .with_src_port(50500)
                .with_dst_port(53);
            let packets = PacketSet::single(&SetArena::standalone(), &h);
            let ctx = Context {
                device: Attr::Known(forward.meta.device.clone()),
                vrf: Attr::Known(VrfId::new(TENANT)),
                ..Context::default()
            };
            let now = Instant::now();
            let [via]: [Branch; 1] = forward
                .apply(&packets, &ctx, &FlowState::default())
                .try_into()
                .unwrap();
            if fabric.imports == 0 || (withdrawn && dst == 0) {
                assert_eq!(via.outcome, Outcome::Drop);
                assert_eq!(via.reason.code, ReasonCode::NoRoute);
                drops += 1;
            } else {
                let received = send(result, src, dst, &via);
                let [back]: [Branch; 1] = reverse
                    .apply(&received.packets.reply(), &received.ctx, &received.state)
                    .try_into()
                    .unwrap();
                let reply = send(result, dst, src, &back);
                let witness = reply.packets.witness().unwrap();
                assert_eq!(witness.current.dst_port, FieldValue::Known(50500));
                assert_eq!(witness.current.src_port, FieldValue::Known(53));
                pairs += 1;
            }
            query_us += now.elapsed().as_micros();
        }
    }
    let peak_delta = PEAK.load(Ordering::Relaxed) - peak;
    out(format!(
        "{label} phase=tunnel pairs={pairs} drops={drops} fib_us={fib_us} query_us={query_us} peak_delta={peak_delta}"
    ));
}
