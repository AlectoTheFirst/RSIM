//! The VXLAN fabric: encapsulation at the ingress leaf, the underlay with
//! equal-cost paths over 2 spines, a spine ACL on the outer header, a spine
//! with no route, decapsulation at the egress leaf, and the reply.

use rsim_core::{
    Destination, DeviceId, EndpointId, FieldValue, FunctionId, Header, InterfaceId, PROTO_TCP,
    PROTO_UDP, PacketSet, ReasonCode, SetSpec, Verdict,
};
use rsim_engine::{Answer, Executor, Query, Twin};
use rsim_topologies::*;

fn twin() -> Twin {
    leaf_spine().build().expect("twin builds")
}

fn run(twin: &Twin, h: &Header) -> Answer {
    Executor::new(twin)
        .run(&Query::path(twin, h))
        .expect("query runs")
}

fn deliver(e: &str) -> Verdict {
    Verdict::Deliver(Destination::Endpoint(EndpointId::new(e)))
}

fn vxlan(src: u8, dst: u8) -> Header {
    let src = ip(&format!("192.0.2.{src}"));
    let dst = ip(&format!("192.0.2.{dst}"));
    let mut outer = Header::request(src, dst, PROTO_UDP)
        .with_dst_port(4789)
        .untagged();
    outer.src_mac = FieldValue::Unknown;
    outer.dst_mac = FieldValue::Unknown;
    outer.src_port = FieldValue::Unknown;
    outer.ecn = FieldValue::Unknown;
    outer.dscp = FieldValue::Unknown;
    outer.encap = vec![rsim_core::Encap::Vxlan {
        src,
        dst,
        vni: 50001,
    }];
    outer
}

fn assert_returns(reply: &Answer, from: u8, cut: bool) {
    let paths = reply.branches().collect::<Vec<_>>();
    assert_eq!(paths.len(), 2);
    assert!(reply.replies.is_empty());
    for (spine, b) in [1, 2].into_iter().zip(paths) {
        let at = |name: String| {
            b.steps
                .iter()
                .position(|s| s.function.as_str() == name)
                .unwrap()
        };
        let encap = at(format!("leaf{from}/vxlan-encap"));
        let route = at(format!("spine{spine}/route"));
        assert!(encap < route);
        let requests = b.packets.project_original();
        assert_eq!(
            b.steps[route].output,
            requests.encapsulate(&vxlan(from, 1)).done
        );
        if cut && spine == 1 {
            assert_eq!(route + 1, b.steps.len());
            assert!(matches!(b.verdict,Verdict::Drop(r) if r.code==ReasonCode::NoRoute));
        } else {
            let ingress = at(format!("leaf1/in/eth{spine}"));
            let decap = at("leaf1/vxlan-decap".into());
            assert!(route < ingress && ingress < decap);
            assert_eq!(b.steps[decap].output, requests);
            assert_eq!(b.verdict, &deliver("host1"));
        }
    }
}

fn functions(a: &Answer, branch: usize) -> Vec<String> {
    a.branches()
        .nth(branch)
        .unwrap()
        .steps
        .iter()
        .map(|s| s.function.to_string())
        .collect()
}

#[test]
fn the_arenas_of_a_final_answer_hold_no_operation_table_and_the_replies_share_one() {
    let twin = twin();
    let a = run(&twin, &tcp("10.1.0.10", 40000, "10.2.0.10", 22));
    assert_eq!(a.replies.len(), 2);
    let input = &a.runs[0].input;
    assert!(input.arena().local_nodes() > 0);
    assert_eq!(input.arena().table_entries(), 0);
    assert_eq!(a.input.arena().table_entries(), 0);
    assert_eq!(a.summary[0].packets.arena().table_entries(), 0);
    let summaries: Vec<&std::sync::Arc<rsim_core::SetArena>> = a
        .replies
        .iter()
        .map(|r| match &r.result {
            rsim_engine::ReplyResult::Ran(ans) => ans.summary[0].packets.arena(),
            rsim_engine::ReplyResult::NotRun(why) => panic!("{why}"),
        })
        .collect();
    assert!(std::sync::Arc::ptr_eq(summaries[0], summaries[1]));
    assert_eq!(summaries[0].table_entries(), 0);
    for r in &a.replies {
        let rsim_engine::ReplyResult::Ran(ans) = &r.result else {
            unreachable!()
        };
        assert_eq!(ans.runs[0].input.arena().table_entries(), 0);
    }
    let s = a.branches().next().unwrap().packets.clone();
    assert_eq!(s.arena().table_entries(), 0);
    let part = s.rewrite(&rsim_core::Rewrite {
        dst_port: Some(FieldValue::Known(23)),
        ..rsim_core::Rewrite::default()
    });
    assert_ne!(s, part);
    assert_eq!(part.project_original(), s.project_original());
    let changed = part.witness().unwrap();
    assert_eq!(changed.current.dst_port, FieldValue::Known(23));
    assert_eq!(changed.original.dst_port, FieldValue::Known(22));
    let back = part.rewrite(&rsim_core::Rewrite {
        dst_port: Some(FieldValue::Known(22)),
        ..rsim_core::Rewrite::default()
    });
    assert_eq!(back, s);
    let nodes = s.arena().local_nodes();
    let again = s
        .rewrite(&rsim_core::Rewrite {
            dst_port: Some(FieldValue::Known(23)),
            ..rsim_core::Rewrite::default()
        })
        .rewrite(&rsim_core::Rewrite {
            dst_port: Some(FieldValue::Known(22)),
            ..rsim_core::Rewrite::default()
        });
    assert_eq!(again, s);
    assert_eq!(s.arena().local_nodes(), nodes);
}

#[test]
fn the_tunnel_crosses_each_spine_and_the_reply_comes_back() {
    let twin = twin();
    let a = run(&twin, &tcp("10.1.0.10", 40000, "10.2.0.10", 22));
    let b: Vec<_> = a.branches().collect();
    assert_eq!(b.len(), 2);
    for (i, spine) in ["spine1", "spine2"].iter().enumerate() {
        assert_eq!(b[i].verdict, &deliver("host2"));
        let f = functions(&a, i);
        assert!(f.contains(&format!("{spine}/route")), "{f:?}");
        let at = |name: &str| f.iter().position(|x| x == name).unwrap();
        assert!(at("leaf1/vxlan-encap") < at(&format!("{spine}/route")));
        assert!(at(&format!("{spine}/route")) < at("leaf2/vxlan-decap"));
        let alt = b[i].steps[4]
            .alternative
            .as_ref()
            .expect("a forwarding choice");
        assert_eq!((alt.index, alt.count), (i as u32, 2));
        let reply = a.reply_of(i).expect("the reply ran");
        assert_eq!(reply.verdict(), Some(&deliver("host1")));
        assert_returns(reply, 2, false);
        let b = &b[i];
        let spine = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == format!("{spine}/route"))
            .unwrap();
        let w = spine.input.witness().unwrap().current;
        assert_eq!(w.dst_ip, FieldValue::Known(ip("192.0.2.2")));
        assert_eq!(w.protocol, FieldValue::Known(PROTO_UDP));
        assert_eq!(w.dst_port, FieldValue::Known(4789));
        assert_eq!(w.src_port, FieldValue::Unknown);
        let inner = w.inner.expect("the inner header");
        assert_eq!(inner.dst_ip, FieldValue::Known(ip("10.2.0.10")));
        assert_eq!(inner.dst_port, FieldValue::Known(22));
        let end = b.packets.witness().unwrap().current;
        assert!(end.encap.is_empty() && end.inner.is_none());
        use rsim_core::{MtuCondition, MtuGap};
        let mtu = |f: &str| {
            b.steps
                .iter()
                .find(|s| s.function.as_str() == f)
                .and_then(|s| s.mtu)
        };
        assert_eq!(
            mtu("leaf1/vxlan-encap"),
            Some(MtuCondition::Encapsulation(Some(50)))
        );
        assert_eq!(mtu("leaf2/vxlan-decap"), Some(MtuCondition::Decapsulation));
        let m = b.mtu.as_ref().expect("the path has links");
        assert!(
            m.inside_tunnel.is_some() && m.outside_tunnel.is_some(),
            "{m:?}"
        );
        let all = m.all();
        assert_eq!((all.bytes, all.upper_bound), (None, true));
        assert!(m.missing.iter().all(|g| matches!(g, MtuGap::Link(_))));
        assert!(!m.missing.is_empty());
    }
}

#[test]
fn the_return_route_and_mtu_are_checked_on_each_spine() {
    let mut builder = leaf_spine();
    builder.replace(|f| {
        if f.id().as_str() == "spine1/route" {
            let dev = Dev::new("spine1", nxos());
            let route = dev.routes(
                "default",
                &[
                    (
                        "192.0.2.2/32",
                        rsim_functions::RouteKind::Static,
                        &[("eth2", Some("172.16.1.5"), "nexthop")],
                    ),
                    (
                        "192.0.2.3/32",
                        rsim_functions::RouteKind::Static,
                        &[("eth3", Some("172.16.1.7"), "nexthop")],
                    ),
                ],
                11,
            );
            return Some(std::sync::Arc::new(route));
        }
        let mut egress = (f as &dyn std::any::Any)
            .downcast_ref::<rsim_functions::Egress>()?
            .clone();
        egress.mtu = Some(1500);
        Some(std::sync::Arc::new(egress))
    });
    let a = run(
        &builder.build().unwrap(),
        &tcp("10.1.0.10", 40000, "10.2.0.10", 22),
    );
    assert_eq!(a.branches().count(), 2);
    for b in a.branches() {
        assert_eq!(b.verdict, &deliver("host2"));
        let m = b.mtu.as_ref().unwrap();
        assert_eq!(m.inside_tunnel.as_ref().unwrap().bytes, Some(1450));
        assert_eq!(m.outside_tunnel.as_ref().unwrap().bytes, Some(1500));
        assert!(!m.all().upper_bound && m.missing.is_empty());
        assert_returns(a.reply_of(b.index).unwrap(), 2, true);
    }
}

#[test]
fn the_spine_acl_on_the_outer_header_drops_one_path() {
    let twin = twin();
    let a = run(&twin, &udp("10.1.0.10", 40000, "10.3.0.10", 53));
    let b: Vec<_> = a.branches().collect();
    assert_eq!(b[0].verdict, &deliver("host3"));
    assert_eq!(b.len(), 2);
    assert!(matches!(b[1].verdict, Verdict::Drop(r) if r.code==ReasonCode::Denied));
    assert_eq!(
        b[1].packets,
        &b[1]
            .packets
            .project_original()
            .encapsulate(&vxlan(1, 3))
            .done
    );
    assert!(a.reply_for(&b[1]).is_none());
    assert_eq!(a.replies.len(), 1);
    assert_returns(a.reply_of(0).unwrap(), 3, false);
    assert_eq!(b[1].steps.last().unwrap().function.as_str(), "spine2/acl");
    assert_eq!(a.verdict(), None);
}

#[test]
fn a_spine_with_no_route_to_the_tunnel_end_drops_its_path() {
    let twin = twin();
    let a = run(&twin, &udp("10.1.0.10", 40000, "10.4.0.10", 53));
    let b: Vec<_> = a.branches().collect();
    assert_eq!(b.len(), 2);
    assert!(matches!(b[0].verdict, Verdict::Drop(r) if r.code==ReasonCode::NoRoute));
    assert_eq!(
        b[0].packets,
        &b[0]
            .packets
            .project_original()
            .encapsulate(&vxlan(1, 4))
            .done
    );
    assert!(a.reply_for(&b[0]).is_none());
    assert_eq!(a.replies.len(), 1);
    assert!(functions(&a, 1).contains(&"spine2/route".into()));
    assert_returns(a.reply_of(1).unwrap(), 4, false);
    assert_eq!(b[0].steps.last().unwrap().function.as_str(), "spine1/route");
    assert_eq!(b[1].verdict, &deliver("host4"));
}

#[test]
fn a_set_query_to_two_hosts_drops_only_the_tunnel_to_leaf3_on_spine2() {
    let twin = twin();
    let arena = twin.arena(None);
    let spec = SetSpec {
        src_ip: Some(vec![pfx("10.1.0.10/32")]),
        dst_ip: Some(vec![pfx("10.2.0.10/32"), pfx("10.3.0.10/32")]),
        protocol: Some(vec![(PROTO_TCP, PROTO_TCP), (PROTO_UDP, PROTO_UDP)]),
        ..SetSpec::default()
    };
    let set = PacketSet::from_spec(&arena, &spec);
    let q = Query::set(set).with_ingress(DeviceId::new("leaf1"), InterfaceId::new("eth9"));
    let a = Executor::new(&twin).run(&q).expect("query runs");
    let mut owners = std::collections::BTreeSet::new();
    let mut observed = std::collections::BTreeMap::new();
    for b in a.branches() {
        let original = b.packets.project_original().copy_to(&arena);
        let host = match original.witness().unwrap().original.dst_ip {
            FieldValue::Known(x) if x == ip("10.2.0.10") => 2,
            FieldValue::Known(x) if x == ip("10.3.0.10") => 3,
            _ => panic!("unexpected destination"),
        };
        let spine = if b
            .steps
            .iter()
            .any(|s| s.function.as_str() == "spine1/route")
        {
            1
        } else {
            2
        };
        let decision = if (host, spine) == (3, 2) {
            "spine2/acl"
        } else if spine == 1 {
            "spine1/route"
        } else {
            "spine2/route"
        };
        let step = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == decision)
            .unwrap();
        let outer = original.encapsulate(&vxlan(1, host)).done;
        assert_eq!(
            step.output.copy_to(&arena).filter_original(&original),
            outer
        );
        let seen = observed
            .entry((host, spine))
            .or_insert_with(|| original.empty());
        assert!(seen.intersect(&original).is_empty());
        *seen = seen.union(&original);
        if (host, spine) == (3, 2) {
            assert!(matches!(b.verdict,Verdict::Drop(r) if r.code==ReasonCode::Denied));
            assert_eq!(
                step.provenance.last(),
                Some(&Dev::new("spine2", nxos()).span(7, 7))
            );
            assert_eq!(b.steps.last().unwrap().function.as_str(), decision);
            assert_eq!(b.packets.copy_to(&arena), outer);
            assert!(a.reply_for(&b).is_none());
        } else {
            assert_eq!(b.verdict, &deliver(&format!("host{host}")));
            assert!(
                b.steps
                    .iter()
                    .any(|s| s.function.as_str() == format!("leaf{host}/vxlan-decap"))
            );
            assert_eq!(b.packets.copy_to(&arena), original);
            owners.insert((b.run, b.end.unwrap()));
            assert_returns(a.reply_of(b.index).unwrap(), host, false);
        }
    }
    assert_eq!(owners.len(), a.replies.len());
    assert_eq!(observed.len(), 4);
    for host in [2, 3] {
        let mut both = a.input.copy_to(&arena).empty();
        for proto in [PROTO_TCP, PROTO_UDP] {
            let slice = PacketSet::from_spec(
                &arena,
                &SetSpec {
                    dst_ip: Some(vec![pfx(&format!("10.{host}.0.10/32"))]),
                    protocol: Some(vec![(proto, proto)]),
                    ..spec.clone()
                },
            );
            assert!(!slice.is_empty());
            both = both.union(&slice);
        }
        for spine in [1, 2] {
            assert_eq!(observed[&(host, spine)], both);
        }
    }
    assert_eq!(arena.fault(), None);
}

#[test]
fn a_packet_that_is_encapsulated_already_is_unknown_at_the_tunnel_end() {
    let twin = twin();
    let arena = twin.arena(None);
    let inner = tcp("10.1.0.10", 40000, "10.2.0.10", 22);
    let gre = {
        let mut o = Header::request(ip("198.51.100.1"), ip("10.2.0.10"), 47);
        for f in [&mut o.dscp, &mut o.ecn] {
            *f = FieldValue::Known(0);
        }
        o.src_mac = FieldValue::Unknown;
        o.dst_mac = FieldValue::Unknown;
        o = o.untagged();
        o.encap = vec![rsim_core::Encap::Gre {
            src: ip("198.51.100.1"),
            dst: ip("10.2.0.10"),
        }];
        o
    };
    let set = PacketSet::single(&arena, &inner).encapsulate(&gre).done;
    let q = Query::set(set)
        .with_ingress(DeviceId::new("leaf1"), InterfaceId::new("eth9"))
        .without_reply();
    let a = Executor::new(&twin).run(&q).expect("query runs");
    let b: Vec<_> = a.branches().collect();
    assert_eq!(b.len(), 1);
    assert!(matches!(b[0].verdict, Verdict::Unknown(r) if r.code==ReasonCode::Nested));
    assert_eq!(
        b[0].steps.last().unwrap().function,
        FunctionId::new("leaf1/vxlan-encap")
    );
}
