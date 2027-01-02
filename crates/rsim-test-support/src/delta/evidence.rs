use std::panic::{AssertUnwindSafe, catch_unwind};

use rsim_core::{
    AddrField, Destination, FieldValue::Known, Header, Mac, PacketPair, PacketSet, SourceSpan,
    Verdict,
};
use rsim_engine::{ExecOptions, Executor, Query, RunBody};
use rsim_functions::{Route, RouteKind, RouteNextHop};
use rsim_routing::{Candidate, install_with_sources};
use rsim_topologies::{fan_stages, ip, pfx, tcp, udp, wide_flood};

use super::*;
use crate::fixture_store;

pub(super) fn rejected(field: &str, check: impl FnOnce()) {
    let payload =
        catch_unwind(AssertUnwindSafe(check)).expect_err("comparison accepted changed evidence");
    let message = payload
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| payload.downcast_ref::<&str>().copied())
        .expect("assertion message");
    assert!(
        message.lines().next().unwrap().contains(field),
        "expected {field}, got {message}"
    );
}

fn requests() -> [Header; 2] {
    ["192.0.2.3", "192.0.2.4"].map(|dst| {
        let mut h = udp("192.0.2.1", 40000, dst, 53);
        h.apply_defaults();
        h.src_mac = Known(Mac([0, 0, 94, 0, 83, 1]));
        h.dst_mac = Known(Mac([0, 0, 94, 0, 83, 2]));
        h
    })
}

fn flood(max_runs: usize) -> Answer {
    let twin = wide_flood(4).build().unwrap();
    let arena = twin.arena(None);
    let [a, b] = requests().map(|h| PacketSet::single(&arena, &h));
    let query = Query::set(a.union(&b));
    assert_eq!(arena.fault(), None);
    let opts = ExecOptions {
        max_runs,
        ..Default::default()
    };
    Executor::with_options(&twin, opts).run(&query).unwrap()
}

fn check_copies(answer: &Answer) {
    assert_reply_coverage(answer);
    assert_eq!(answer.replies.len(), 2);
    for (h, target) in requests().into_iter().zip(["h3", "h4"]) {
        let pair = PacketPair {
            original: h.clone(),
            current: h.clone(),
        };
        let mut ports = BTreeSet::new();
        let mut deliveries = 0;
        for branch in answer.branches() {
            if !branch.packets.project_original().contains(&pair) {
                continue;
            }
            let copy = branch
                .steps
                .iter()
                .find_map(|s| s.flood_copy.as_ref())
                .unwrap();
            assert_eq!(copy.count, 3);
            assert!(ports.insert(copy.port.to_string()));
            if let Verdict::Deliver(destination) = branch.verdict {
                assert_eq!(*destination, Destination::Endpoint(target.into()));
                deliveries += 1;
                let reply = answer.reply_of(branch.index).unwrap();
                assert_eq!(reply.input.single_address(AddrField::Src), h.dst_ip.known());
                assert_eq!(reply.input.single_address(AddrField::Dst), h.src_ip.known());
                assert_eq!(
                    reply.verdict(),
                    Some(&Verdict::Deliver(Destination::Endpoint("h1".into())))
                );
                use rsim_core::HeaderField::{DstIp, DstPort, Protocol, SrcIp, SrcPort};
                let fields = [SrcIp, DstIp, Protocol, SrcPort, DstPort];
                let reverse = udp(
                    if target == "h3" {
                        "192.0.2.3"
                    } else {
                        "192.0.2.4"
                    },
                    53,
                    "192.0.2.1",
                    40000,
                );
                let check = |packets: &PacketSet| {
                    let expected = PacketSet::single(packets.arena(), &reverse);
                    assert_eq!(
                        packets.project(&fields),
                        expected.project(&fields),
                        "{target}"
                    );
                    assert_eq!(packets.arena().fault(), None);
                };
                check(&reply.input);
                for returned in reply.branches() {
                    check(returned.packets);
                    let current = returned.packets.witness().unwrap().current;
                    assert_eq!((current.src_ip, current.dst_ip), (h.dst_ip, h.src_ip));
                    assert_eq!(
                        (current.src_port, current.dst_port),
                        (Known(53), Known(40000))
                    );
                }
            } else {
                assert!(answer.reply_for(&branch).is_none());
            }
        }
        assert_eq!(deliveries, 1);
        assert_eq!(
            ports,
            BTreeSet::from(["port/2", "port/3", "port/4"].map(String::from))
        );
    }
}

#[test]
fn the_summary_cannot_replace_flood_copies_reply_owners_or_spans() {
    let expected = flood(2);
    check_copies(&expected);
    same_answer(&expected, &flood(2));

    let mut missing = expected.clone();
    let RunBody::Walked(nodes) = &mut missing.runs[0].body else {
        panic!()
    };
    let flood = nodes
        .iter_mut()
        .find(|node| node.edges.iter().any(|e| e.step.flood_copy.is_some()))
        .unwrap();
    flood.edges.pop().unwrap();
    rejected("run branch count", || same_answer(&expected, &missing));

    let mut swapped = expected.clone();
    let [a, b] = swapped.replies.as_mut_slice() else {
        panic!()
    };
    std::mem::swap(&mut a.result, &mut b.result);
    rejected("answer input", || same_answer(&expected, &swapped));

    let mut lost = expected.clone();
    let RunBody::Walked(nodes) = &mut lost.runs[0].body else {
        panic!()
    };
    nodes
        .iter_mut()
        .flat_map(|node| &mut node.edges)
        .find_map(|edge| edge.step.provenance.pop())
        .unwrap();
    rejected("step provenance", || same_answer(&expected, &lost));
}

#[test]
fn every_refused_reply_still_has_one_owner() {
    let expected = flood(1);
    assert_reply_coverage(&expected);
    same_answer(&expected, &flood(1));
    let [ran, refused] = expected.replies.as_slice() else {
        panic!()
    };
    assert!(matches!(ran.result, ReplyResult::Ran(_)));
    assert_eq!(
        refused.result,
        ReplyResult::NotRun("reply run limit 1 reached".into())
    );

    let mut lost = expected.clone();
    lost.replies.pop();
    rejected("reply count", || same_answer(&expected, &lost));
    rejected("reply for branch", || assert_reply_coverage(&lost));

    let mut empty = expected.clone();
    empty.replies.clear();
    rejected("reply for branch", || same_answer(&empty, &empty));
    same_answer_without_replies(&empty, &empty);
    rejected("disabled reply", || {
        same_answer_without_replies(&expected, &expected)
    });
    let mut nested = expected.clone();
    let ReplyResult::Ran(back) = &mut nested.replies[0].result else {
        unreachable!()
    };
    std::sync::Arc::make_mut(back).replies.push(refused.clone());
    rejected("nested or disabled reply", || same_answer(&nested, &nested));

    let mut duplicate = expected.clone();
    duplicate.replies[1] = ran.clone();
    rejected("duplicate reply for a terminal", || {
        assert_reply_coverage(&duplicate)
    });
}

#[test]
fn four_walks_to_one_terminal_share_one_reply() {
    let run = || {
        let twin = fan_stages(2, 2).build().unwrap();
        let query = Query::path(&twin, &tcp("192.0.2.1", 40000, "198.51.100.1", 80))
            .with_ingress("r1", "eth0");
        Executor::new(&twin).run(&query).unwrap()
    };
    let answer = run();
    assert_eq!(reply_owners(&answer), [vec![0, 1, 2, 3]]);
    assert_eq!(answer.reply_of(0).unwrap().branch_count(), 4);
    same_path(&answer, &run());
}

#[test]
fn the_same_selected_cost_can_install_different_next_hops() {
    let prefix = pfx("203.0.113.0/24");
    let install = |second: &str| {
        let hops = ["192.0.2.1", second].map(|gateway| RouteNextHop {
            interface: "eth0".into(),
            gateway: Some(ip(gateway)),
            next: "r1/resolve".into(),
        });
        let route = Route::new(
            RouteKind::Static,
            hops.to_vec(),
            vec![SourceSpan::line("r1/config", 7)],
        );
        install_with_sources(
            vec![Candidate::new(prefix, 1, route).with_metric(10)],
            false,
        )
    };
    let expected = install("192.0.2.2");
    let actual = expected.0.get_ref(&prefix).unwrap();
    assert_eq!(actual.group.next_hops.len(), 2);
    assert_eq!(expected.1[&prefix].metric, Some(10));
    assert_eq!(
        actual.spans().collect::<Vec<_>>(),
        [SourceSpan::line("r1/config", 7)]
    );
    same_routes(&expected, &install("192.0.2.2"));
    for gateway in ["192.0.2.3", "192.0.2.1"] {
        let changed = install(gateway);
        assert_eq!(expected.1, changed.1);
        rejected("forwarding group for 203.0.113.0/24", || {
            same_routes(&expected, &changed)
        });
    }
}

#[test]
fn identical_configuration_bytes_have_store_specific_sources() {
    let config = fixture_store::triangle_config("r1");
    let load = || {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("data");
        fixture_store::write_triangle(&dir);
        let store = Store::open_read(dir.join("store"), fixture_store::keys(&dir)).unwrap();
        let (reader, snapshot) = store.pinned_snapshot(None).unwrap().unwrap();
        let expected = stored_source(&reader, &snapshot, "r1", "config", config.as_bytes());
        let (inputs, _) = estate::inputs(&reader, &snapshot).unwrap();
        let file = inputs.iter().find_map(|input| match input {
            Input::Nxos { name, file, .. } if name == "r1" => Some(file),
            _ => None,
        });
        assert_eq!(file, Some(&expected));
        let twin = estate::assemble(inputs).builder.build().unwrap();
        let query = Query::path(&twin, &tcp("203.0.113.10", 40000, "203.0.113.74", 22))
            .with_ingress("r1", "Ethernet1/3");
        let answer = Executor::new(&twin).run(&query).unwrap();
        let branch = answer.branches().next().unwrap();
        let ingress = branch
            .steps
            .iter()
            .find(|step| step.function.as_str() == "r1/in/Ethernet1/3")
            .unwrap();
        assert_eq!(ingress.device.as_ref().unwrap().as_str(), "r1");
        assert_eq!(branch.ctx.vrf, rsim_core::Attr::Known("default".into()));
        let span = SourceSpan::new(&expected, 17, 22);
        assert_eq!(
            config.lines().skip(16).take(6).collect::<Vec<_>>(),
            [
                "interface Ethernet1/3",
                "  no switchport",
                "  ip address 203.0.113.1/26",
                "  ip ospf cost 10",
                "  ip router ospf 1 area 0.0.0.0",
                "  no shutdown"
            ]
        );
        let require_source = |spans: &[SourceSpan]| {
            assert_eq!(
                spans
                    .iter()
                    .filter(|s| s.file.as_ref() == expected)
                    .collect::<Vec<_>>(),
                [&span],
                "r1 ingress source interval"
            );
        };
        require_source(&ingress.provenance);
        let mut shifted = ingress.provenance.clone();
        let other = shifted.iter_mut().find(|s| **s == span).unwrap();
        other.first_line += 1;
        rejected("r1 ingress source interval", || require_source(&shifted));
        rejected("r2/config", || {
            stored_source(&reader, &snapshot, "r2", "config", config.as_bytes());
        });
        expected
    };
    assert_ne!(load(), load());
}
