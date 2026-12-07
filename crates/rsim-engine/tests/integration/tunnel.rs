//! The VXLAN fabric: encapsulation at the ingress leaf, the underlay with
//! equal-cost paths over 2 spines, a spine ACL on the outer header, a spine
//! with no route, decapsulation at the egress leaf, and the reply.

use rsim_core::{
    Destination, DeviceId, EndpointId, FieldValue, FunctionId, Header, InterfaceId, PROTO_TCP,
    PROTO_UDP, PacketSet, ReasonCode, SetSpec, Verdict, VerdictKind,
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

fn code(v: &Verdict) -> Option<ReasonCode> {
    match v {
        Verdict::Drop(r) | Verdict::Unknown(r) => Some(r.code),
        Verdict::Deliver(_) | Verdict::Exit(_) => None,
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
}

#[test]
fn a_set_of_a_final_answer_keeps_its_canonical_edge_in_a_later_operation() {
    let twin = twin();
    let h = tcp("10.1.0.10", 40000, "10.2.0.10", 22);
    let a = run(&twin, &h);
    let s = a.branches().next().unwrap().packets.clone();
    assert_eq!(s.arena().table_entries(), 0);
    let part = s.rewrite(&rsim_core::Rewrite {
        dst_port: Some(FieldValue::Known(23)),
        ..rsim_core::Rewrite::default()
    });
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
    }
}

#[test]
fn the_packets_on_the_spine_have_the_outer_header_and_the_inner_header() {
    let twin = twin();
    let a = run(&twin, &tcp("10.1.0.10", 40000, "10.2.0.10", 22));
    let b = &a.branches().next().unwrap();
    let spine = b
        .steps
        .iter()
        .find(|s| s.function.as_str() == "spine1/route")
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
}

#[test]
fn the_spine_acl_on_the_outer_header_drops_one_path() {
    let twin = twin();
    let a = run(&twin, &udp("10.1.0.10", 40000, "10.3.0.10", 53));
    let b: Vec<_> = a.branches().collect();
    assert_eq!(b[0].verdict, &deliver("host3"));
    assert_eq!(code(b[1].verdict), Some(ReasonCode::Denied));
    assert_eq!(b[1].steps.last().unwrap().function.as_str(), "spine2/acl");
    assert_eq!(a.verdict(), None);
}

#[test]
fn a_spine_with_no_route_to_the_tunnel_end_drops_its_path() {
    let twin = twin();
    let a = run(&twin, &udp("10.1.0.10", 40000, "10.4.0.10", 53));
    let b: Vec<_> = a.branches().collect();
    assert_eq!(code(b[0].verdict), Some(ReasonCode::NoRoute));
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
    let kinds: Vec<VerdictKind> = a.branches().map(|b| b.verdict.kind()).collect();
    assert!(kinds.contains(&VerdictKind::Deliver));
    assert!(kinds.contains(&VerdictKind::Drop));
    for b in a.branches() {
        if b.verdict.kind() == VerdictKind::Drop {
            assert_eq!(code(b.verdict), Some(ReasonCode::Denied));
            let w = b.packets.witness().unwrap().current;
            assert_eq!(w.dst_ip, FieldValue::Known(ip("192.0.2.3")));
        }
    }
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
    assert_eq!(code(b[0].verdict), Some(ReasonCode::Nested));
    assert_eq!(
        b[0].steps.last().unwrap().function,
        FunctionId::new("leaf1/vxlan-encap")
    );
}

#[test]
fn the_trace_holds_the_vxlan_overhead_and_the_path_mtu_is_an_upper_bound_with_no_collected_mtu() {
    use rsim_core::{MtuCondition, MtuGap};
    let twin = twin();
    let a = run(&twin, &tcp("10.1.0.10", 40000, "10.2.0.10", 22));
    let b = &a.branches().next().unwrap();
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
