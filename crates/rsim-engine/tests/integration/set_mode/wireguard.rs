//! A source pool behind r and a DNS server behind s. WireGuard
//! authenticates the sending peer before checking the inner source.

use super::*;
use rsim_core::{AddrCond, AddrField, Attr, TraceStep};
use rsim_engine::ReturnTarget;
use rsim_functions::{
    WireguardDecap, WireguardDecapInterface, WireguardEncap, WireguardPeer, WireguardSettings,
};

const CLIENT: &str = "192.0.2.1";
const DNS: &str = "203.0.113.1";
const FIRST: &str = "198.51.100.10";
const LAST: &str = "198.51.100.11";
const LEFT: &str = "192.0.2.8";
const RIGHT: &str = "192.0.2.9";
const PORT: u16 = 51820;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Binding {
    Known,
    Missing,
    Other,
    Conflict,
}

fn pair(start: &str, end: &str, binding: Binding, reverse: bool) -> Twin {
    let mut b = TwinBuilder::new();
    let r = pool_ingress(&mut b, true, start, end, "wg");
    let s = Dev::new("s", generic_router());
    let peer = |name: &str, src: &str, dst: Option<&str>, prefix: &str, span| WireguardPeer {
        name: name.into(),
        allowed: vec![pfx(prefix)],
        endpoint: dst.map(|addr| (ip(addr), PORT)),
        source: Ok(ip(src)),
        source_interface: None,
        spans: vec![span],
    };
    let mut sender = peer(
        "r",
        RIGHT,
        (binding != Binding::Missing).then_some(LEFT),
        "198.51.100.10/31",
        s.span(20, 20),
    );
    if binding == Binding::Conflict {
        sender.allowed.push(pfx("198.51.100.11/32"));
    }
    let mut owners = vec![sender];
    if matches!(binding, Binding::Other | Binding::Conflict) {
        owners.push(peer(
            "other",
            RIGHT,
            Some("192.0.2.7"),
            "198.51.100.11/32",
            s.span(21, 21),
        ));
    }
    if reverse {
        owners.reverse();
    }
    // Both directions use the same local peers at each end. The
    // underlay is a direct UDP handoff with no transport translation.
    let server = peer("s", LEFT, Some(RIGHT), "203.0.113.1/32", r.span(20, 20));
    for (dev, remote, peers) in [(&r, &s, vec![server]), (&s, &r, owners)] {
        let spans = peers.iter().flat_map(|p| p.spans.iter().cloned()).collect();
        let encap = WireguardEncap::new(
            dev.meta("wg", 18, 18),
            "wg0".into(),
            peers,
            WireguardSettings {
                listen_port: Some(PORT),
                dscp: FieldValue::Known(0),
                overhead: Default::default(),
                unknown: None,
                src_zone: Attr::Unset,
                underlay: "default".into(),
                next: remote.id("admit"),
            },
        );
        let mut admission = encap.admission("default".into());
        if binding != Binding::Missing {
            let (sender, receiver) = if dev.id("wg") == r.id("wg") {
                ("s", "r")
            } else {
                ("r", "s")
            };
            admission.authenticate(
                rsim_core::TransportId {
                    device: sender.into(),
                    vrf: "default".into(),
                    interface: "wg0".into(),
                    peer: receiver.into(),
                },
                sender,
            );
        }
        b.add(WireguardDecap {
            meta: dev.meta("admit", 19, 19),
            plain: None,
            interfaces: vec![WireguardDecapInterface {
                interface: "wg0".into(),
                listen_port: PORT,
                allowed: admission,
                next: dev.id("in/wg0"),
                spans,
            }],
        });
        b.add(encap);
    }

    b.add(s.ingress("wg0", "vrf", 1));
    b.add(s.ingress("lan", "vrf", 2));
    b.add(s.vrf(&[], "route", 3));
    b.add(s.routes(
        "default",
        &[
            (
                "203.0.113.1/32",
                RouteKind::Connected,
                &[("lan", None, "nexthop")],
            ),
            (
                "198.51.100.10/31",
                RouteKind::Static,
                &[("wg0", None, "wg")],
            ),
        ],
        4,
    ));
    b.add(s.nexthop(&[(DNS, "lan", Target::Endpoint("server"))], &["lan"], 6));
    b.add(s.egress("lan", EgressMode::Routed, None, 7));
    add_host(&mut b, endpoint("server", DNS, s.id("in/lan")));

    b.add(r.ingress("wg0", "return-vrf", 10));
    let mut vrf = r.vrf(&[], "inverse", 11);
    vrf.meta = r.meta("return-vrf", 11, 11);
    b.add(vrf);
    let mut lookup = r.session_lookup("return-route");
    lookup.meta = r.meta("inverse", 12, 12);
    b.add(lookup);
    let mut route = r.routes(
        "default",
        &[(
            "192.0.2.1/32",
            RouteKind::Connected,
            &[("in", None, "nexthop")],
        )],
        13,
    );
    route.meta = r.meta("return-route", 13, 13);
    b.add(route);
    b.add(r.nexthop(&[(CLIENT, "in", Target::Endpoint("client"))], &["in"], 14));
    b.add(r.egress("in", EgressMode::Routed, None, 15));
    add_host(&mut b, endpoint("client", CLIENT, r.id("in/in")));
    b.build().unwrap()
}

fn step<'a>(steps: &[&'a TraceStep], name: &str) -> &'a TraceStep {
    steps
        .iter()
        .copied()
        .find(|s| s.function.as_str() == name)
        .unwrap_or_else(|| panic!("missing {name}: {steps:#?}"))
}

fn tuple(packets: &PacketSet, src: &[&str], sport: u16, dst: &[&str], dport: u16) {
    // Check that the entire set stays in the listed domain and that
    // every specified address occurs.
    let hosts =
        |addresses: &[&str]| AddrCond::In(addresses.iter().map(|a| Prefix::host(ip(a))).collect());
    let split = packets.split(&RulePredicate::exact(MatchFields {
        src_ip: hosts(src),
        dst_ip: hosts(dst),
        src_port: PortCond::one(sport),
        ..with_proto_dport(MatchFields::any(), PROTO_UDP, dport)
    }));
    assert!(split.unmatched.is_empty() && split.uncertain.is_empty());
    for (field, addresses) in [(AddrField::Src, src), (AddrField::Dst, dst)] {
        for a in addresses {
            assert!(
                packets.intersects_prefix(field, &Prefix::host(ip(a))),
                "{field:?} {a}"
            );
        }
    }
}

fn handoff<'a>(steps: &[&'a TraceStep], reverse: bool) -> &'a PacketSet {
    let (a, b, from, to) = if reverse {
        ("s/wg", "r/admit", RIGHT, LEFT)
    } else {
        ("r/wg", "s/admit", LEFT, RIGHT)
    };
    let encap = step(steps, a);
    let admit = step(steps, b);
    for outer in [&encap.output, &admit.input] {
        tuple(outer, &[from], PORT, &[to], PORT);
        assert!(outer.decapsulate().plain.is_empty());
    }
    // The pool may have split between these two steps.
    assert_eq!(encap.output.decapsulate().done, encap.input);
    assert_eq!(admit.input.decapsulate().done, admit.output);
    assert!(admit.input.difference(&encap.output).is_empty());
    &admit.output
}

fn check(a: &Answer, pool: &[&str], binding: Binding, control: bool) {
    let mut unmatched: BTreeSet<_> = pool.iter().copied().collect();
    let mut controls = 0;
    for branch in a.branches() {
        if branch.packets.single_original_address(AddrField::Dst) == Some(ip("203.0.113.2")) {
            controls += 1;
            assert!(matches!(branch.verdict, Verdict::Drop(r) if r.code == ReasonCode::NoRoute));
            assert!(a.reply_for(&branch).is_none());
            assert!(!branch.steps.iter().any(|s| s.function == fid("r/wg")));
            continue;
        }
        let inner = handoff(&branch.steps, false);
        let selected = pool
            .iter()
            .copied()
            .filter(|addr| inner.intersects_prefix(AddrField::Src, &Prefix::host(ip(addr))))
            .collect::<Vec<_>>();
        assert!(!selected.is_empty());
        for address in &selected {
            assert!(unmatched.remove(address), "repeated assignment {address}");
        }
        tuple(inner, &selected, 40000, &[DNS], 53);
        tuple(&inner.project_original(), &[CLIENT], 40000, &[DNS], 53);
        let lookup = step(&branch.steps, "s/admit");
        let s = Dev::new("s", generic_router());
        assert!(lookup.provenance.contains(&s.span(20, 20)));

        // On refusal the UDP sender was checked but the receiver never
        // installed an association. The saved inner session still belongs
        // to precisely these allocations.
        let state = branch.state.inner_state().unwrap();
        let session = state.session(&"r".into(), 0).unwrap();
        assert_eq!(session.created_by, fid("r/session-commit"));
        tuple(&session.entry_flow, &[CLIENT], 40000, &[DNS], 53);
        tuple(&session.commit_flow, &selected, 40000, &[DNS], 53);
        if binding == Binding::Missing {
            assert!(
                matches!(branch.verdict, Verdict::Unknown(r) if r.code == ReasonCode::IncompleteTable)
            );
            assert!(a.reply_for(&branch).is_none());
            continue;
        }
        if matches!(binding, Binding::Other | Binding::Conflict) && selected.contains(&LAST) {
            assert_eq!(selected, [LAST]);
            assert!(lookup.provenance.contains(&s.span(21, 21)));
            if binding == Binding::Other {
                assert!(matches!(branch.verdict, Verdict::Drop(r) if r.code == ReasonCode::Denied));
            } else {
                assert!(
                    matches!(branch.verdict, Verdict::Unknown(r) if r.code == ReasonCode::AmbiguousOwner)
                );
            }
            assert!(a.reply_for(&branch).is_none());
            continue;
        }
        assert_eq!(branch.verdict, &deliver("server"));
        assert!(!branch.state.is_transport());
        assert_eq!(lookup.reason.code, ReasonCode::Decapsulated);
        let Some(ReplyResult::Ran(reply)) = a.reply_for(&branch) else {
            panic!("missing reply for {selected:?}")
        };
        assert_eq!(reply.branch_count(), 1);
        assert_eq!(reply.reply_session(), Some(0));
        let back = reply.branches().next().unwrap();
        assert_eq!(back.verdict, &deliver("client"));
        assert_eq!(
            reply.runs[back.run].return_target(back.end),
            ReturnTarget::Sender
        );
        let reversed = handoff(&back.steps, true);
        tuple(reversed, &[DNS], 53, &selected, 40000);
        tuple(&reversed.project_original(), &[DNS], 53, &[CLIENT], 40000);
        let inverse = step(&back.steps, "r/inverse");
        assert_eq!(inverse.reason.code, ReasonCode::SessionMatched);
        assert_eq!(&inverse.input, reversed);
        tuple(&inverse.output, &[DNS], 53, &[CLIENT], 40000);
        tuple(back.packets, &[DNS], 53, &[CLIENT], 40000);
    }
    assert!(unmatched.is_empty(), "{binding:?} lost {unmatched:?}");
    assert_eq!(controls, usize::from(control));
}

#[test]
fn sender_ownership_follows_the_pool_across_both_wireguard_handoffs() {
    // At s the /31 belongs to r. With a /32 on another peer, .11
    // fails, while .10 retains the /31 owner. An unresolved tie for .11
    // has both outcomes. Peer order must not settle that tie.
    let packet = udp(CLIENT, 40000, DNS, 53);
    let control = udp(CLIENT, 40000, "203.0.113.2", 53);
    for (binding, reverse) in [
        (Binding::Known, false),
        (Binding::Missing, false),
        (Binding::Other, false),
        (Binding::Other, true),
        (Binding::Conflict, false),
        (Binding::Conflict, true),
        (Binding::Known, true),
    ] {
        for pool in [&[FIRST, LAST][..], &[FIRST], &[LAST]] {
            let t = pair(pool[0], pool.last().unwrap(), binding, reverse);
            let exec = Executor::with_options(
                &t,
                ExecOptions {
                    check_contract: true,
                    ..Default::default()
                },
            );
            let one = exec
                .run(&Query::path(&t, &packet).with_ingress("r", "in"))
                .unwrap();
            check(&one, pool, binding, false);
            if pool.len() == 2 {
                let arena = t.arena(None);
                let packets =
                    PacketSet::single(&arena, &packet).union(&PacketSet::single(&arena, &control));
                let set = exec
                    .run(&Query::set(packets).with_ingress("r", "in"))
                    .unwrap();
                check(&set, pool, binding, true);
            }
        }
    }
}
