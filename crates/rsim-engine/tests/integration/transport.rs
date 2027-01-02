use std::{any::Any, sync::Arc};

use rsim_core::{Destination, EndpointId, FieldValue, Header, PROTO_UDP, ReasonCode, Verdict};
use rsim_engine::{Answer, Executor, Query, ReplyResult, Twin, TwinBuilder};
use rsim_functions::{Egress, TunnelState};
use rsim_topologies::{SdwanOpts, leaf_spine, sdwan_site, tcp};

use FieldValue::{Known, Unknown};

fn rewrite(
    mut builder: TwinBuilder,
    link: &str,
    dst: Option<FieldValue<u16>>,
    source: bool,
) -> Twin {
    let mut changed = false;
    builder.replace(|f| {
        if f.id().as_str() != link {
            return None;
        }
        let mut egress = (f as &dyn Any).downcast_ref::<Egress>().unwrap().clone();
        egress.rewrite.dst_port = dst;
        if source {
            egress.rewrite.src_port = Some(Known(9999));
        }
        changed = true;
        Some(Arc::new(egress))
    });
    assert!(changed);
    builder.build().unwrap()
}

fn run(twin: &Twin, h: Header) -> Answer {
    Executor::new(twin).run(&Query::path(twin, &h)).unwrap()
}

fn check_leg(
    a: &Answer,
    link: &str,
    receiver: &str,
    port: FieldValue<u16>,
    source: bool,
    host: Option<&str>,
) {
    let b = a
        .branches()
        .find(|b| b.steps.iter().any(|s| s.function.as_str() == link))
        .unwrap();
    let step = b
        .steps
        .iter()
        .find(|s| s.function.as_str() == receiver)
        .unwrap();
    let outer = step.input.witness().unwrap().current;
    assert_eq!(outer.protocol, Known(PROTO_UDP));
    assert_eq!(outer.dst_port, port);
    assert!(outer.inner.is_some());
    if source {
        let sent = b
            .steps
            .iter()
            .find(|s| s.function.as_str() == link)
            .unwrap();
        assert_eq!(sent.output.witness().unwrap().current.src_port, Known(9999));
        assert_eq!(outer.src_port, Known(9999));
    }
    let deliver = |id: &str| Verdict::Deliver(Destination::Endpoint(EndpointId::new(id)));
    if let Some(host) = host {
        assert_eq!(step.reason.code, ReasonCode::Decapsulated);
        assert_eq!(b.verdict, &deliver(host));
        let Some(ReplyResult::Ran(reply)) = a.reply_for(&b) else {
            panic!("no reply on {link}")
        };
        assert_eq!(reply.verdict(), Some(&deliver("host1")));
    } else {
        assert_ne!(
            step.reason.code,
            ReasonCode::Decapsulated,
            "{link} {port:?} led to {:?}, reply {}",
            b.verdict,
            a.reply_for(&b).is_some()
        );
        assert_eq!(step.function, b.steps.last().unwrap().function);
        let code = if port == Unknown {
            ReasonCode::MatchUnknown
        } else {
            ReasonCode::UnhandledStanza
        };
        assert!(matches!(b.verdict, Verdict::Unknown(r) if r.code == code));
        assert!(b.packets.witness().unwrap().current.inner.is_some());
        assert!(a.reply_for(&b).is_none());
    }
}

#[test]
fn vxlan_checks_the_current_destination_on_each_spine() {
    for (dst, source) in [
        (None, false),
        (None, true),
        (Some(Known(4789)), false),
        (Some(Known(9999)), false),
        (Some(Unknown), false),
    ] {
        let twin = rewrite(leaf_spine(), "spine1/out/eth2", dst, source);
        let a = run(&twin, tcp("10.1.0.10", 40000, "10.2.0.10", 22));
        assert_eq!(a.branch_count(), 2);
        let port = dst.unwrap_or(Known(4789));
        check_leg(
            &a,
            "spine2/out/eth2",
            "leaf2/vxlan-decap",
            Known(4789),
            false,
            Some("host2"),
        );
        let other = run(&twin, tcp("10.1.0.10", 40000, "10.3.0.10", 22));
        check_leg(
            &other,
            "spine1/out/eth3",
            "leaf3/vxlan-decap",
            Known(4789),
            false,
            Some("host3"),
        );
        check_leg(
            &a,
            "spine1/out/eth2",
            "leaf2/vxlan-decap",
            port,
            source,
            (port == Known(4789)).then_some("host2"),
        );
    }
}

fn vcmp(private_tunnel: TunnelState) {
    for (dst, source) in [
        (None, false),
        (None, true),
        (Some(Known(2426)), false),
        (Some(Known(9999)), false),
        (Some(Unknown), false),
    ] {
        let builder = sdwan_site(SdwanOpts {
            private_tunnel,
            ..SdwanOpts::default()
        });
        let twin = rewrite(builder, "internet/out/eth2", dst, source);
        let a = run(&twin, tcp("10.1.0.10", 40000, "10.9.0.10", 443));
        let port = dst.unwrap_or(Known(2426));
        let private = private_tunnel == TunnelState::Up;
        assert_eq!(a.branch_count(), if private { 2 } else { 1 });
        if private {
            check_leg(
                &a,
                "mpls/out/eth2",
                "hub1/vcmp/decap",
                Known(2426),
                false,
                Some("host9"),
            );
        }
        check_leg(
            &a,
            "internet/out/eth2",
            "hub1/vcmp/decap",
            port,
            source,
            (port == Known(2426)).then_some("host9"),
        );
        if !private {
            assert_eq!(a.verdict(), Some(a.branches().next().unwrap().verdict));
        }
        if private && port != Known(2426) {
            assert!(
                matches!(a.verdict(), Some(Verdict::Unknown(r)) if r.code == ReasonCode::SelectionNotCollected)
            );
        }
    }
}

#[test]
fn vcmp_preserves_the_private_candidate() {
    crate::cases::check!(
        vcmp_preserves_the_private_candidate_case,
        vcmp_rejects_another_service_with_the_private_tunnel_down,
    );
}

fn vcmp_preserves_the_private_candidate_case() {
    vcmp(TunnelState::Up);
}

fn vcmp_rejects_another_service_with_the_private_tunnel_down() {
    vcmp(TunnelState::Down);
}
