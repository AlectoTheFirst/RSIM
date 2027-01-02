//! The ingress of a query: an explicit ingress, attachment records, a
//! connected network of an edge interface, no candidate or 2 candidates,
//! and the start of the reply.

use rsim_core::{Header, PacketSet, PrefixTable, ReasonCode, SourceSpan, Verdict};
use rsim_engine::{
    Answer, AttachmentKind, AttachmentRecord, Executor, Ingress, IngressBasis, Query, Twin,
};
use rsim_topologies::*;

fn twin() -> Twin {
    let mut b = ecmp();
    let rec = |addr: &str, dev: &str, iface: &str, kind| AttachmentRecord {
        address: ip(addr),
        device: dev.into(),
        interface: iface.into(),
        kind,
        host: format!("host-{addr}"),
        provenance: vec![SourceSpan::line(format!("{dev}.arp"), 1)],
    };
    // A neighbour entry that names a host.
    b.attachment(rec("10.1.0.77", "r1", "eth0", AttachmentKind::Neighbour));
    // One address with 2 records on 2 interfaces.
    b.attachment(rec("10.1.0.55", "r1", "eth0", AttachmentKind::Client));
    b.attachment(rec("10.1.0.55", "r4", "eth0", AttachmentKind::Neighbour));
    b.build().unwrap()
}

fn rsim_server() -> Verdict {
    Verdict::Deliver(rsim_core::Destination::Endpoint("server".into()))
}

fn web(src: &str) -> Header {
    tcp(src, 40000, "10.4.0.10", 80)
}

fn run(twin: &Twin, q: &Query) -> Answer {
    Executor::new(twin).run(q).unwrap()
}

fn only_ingress(a: &Answer) -> &Ingress {
    assert_eq!(a.runs.len(), 1, "{:?}", a.runs);
    &a.runs[0].ingress
}

fn interface(i: &Ingress) -> String {
    match i {
        Ingress::Found {
            device, interface, ..
        } => format!("{device}/{interface}"),
        Ingress::NotFound(r) => panic!("no ingress: {r:?}"),
    }
}

#[test]
fn an_explicit_ingress_is_always_accepted() {
    let t = twin();
    // A source with no record and no edge network, as from the internet.
    let q = Query::path(&t, &web("8.8.8.8")).with_ingress("r1", "eth0");
    let a = run(&t, &q);
    let i = only_ingress(&a);
    assert_eq!(interface(i), "r1/eth0");
    assert!(matches!(
        i,
        Ingress::Found {
            basis: IngressBasis::Explicit,
            ..
        }
    ));
    assert!(!a.branches().next().unwrap().steps.is_empty());
}

#[test]
fn an_attachment_record_gives_the_ingress() {
    let t = twin();
    for (src, kind) in [("10.1.0.10", "client"), ("10.1.0.77", "neighbour")] {
        let a = run(&t, &Query::path(&t, &web(src)));
        let i = only_ingress(&a);
        assert_eq!(interface(i), "r1/eth0", "{kind}");
        assert!(
            matches!(
                i,
                Ingress::Found {
                    basis: IngressBasis::Attachment(_),
                    ..
                }
            ),
            "{kind}"
        );
        assert!(i.host_confirmed());
        let Ingress::Found {
            basis: IngressBasis::Attachment(spans),
            ..
        } = i
        else {
            unreachable!()
        };
        let expected = if kind == "client" {
            "r1.clients"
        } else {
            "r1.arp"
        };
        assert_eq!(spans, &[SourceSpan::line(expected, 1)]);
    }
}

#[test]
fn a_connected_network_alone_is_an_ingress_only_on_an_edge_interface() {
    let t = twin();
    let a = run(&t, &Query::path(&t, &web("10.1.0.99")));
    let i = only_ingress(&a);
    assert_eq!(interface(i), "r1/eth0");
    assert!(matches!(
        i,
        Ingress::Found {
            basis: IngressBasis::ConnectedNetwork { .. },
            ..
        }
    ));
    assert!(!i.host_confirmed());
    // The link network between r1 and r2 is not on an edge interface.
    let a = run(&t, &Query::path(&t, &web("10.12.0.1")));
    assert!(matches!(only_ingress(&a), Ingress::NotFound(_)));
}

#[test]
fn no_candidate_or_two_candidates_give_unknown_with_the_candidates() {
    let t = twin();
    let a = run(&t, &Query::path(&t, &web("8.8.8.8")));
    let Some(Verdict::Unknown(r)) = a.verdict() else {
        panic!("{:?}", a.summary)
    };
    assert_eq!(r.code, ReasonCode::UnknownAttribute);
    assert!(r.detail.contains("no ingress"), "{r:?}");

    let a = run(&t, &Query::path(&t, &web("10.1.0.55")));
    let Some(Verdict::Unknown(r)) = a.verdict() else {
        panic!("{:?}", a.summary)
    };
    assert_eq!(r.code, ReasonCode::AmbiguousOwner);
    assert!(r.detail.contains("r1/eth0, r4/eth0"), "{r:?}");
    let one_or_both = |both: bool| {
        let mut b = ecmp();
        let r1 = Dev::new("r1", nxos());
        b.replace(|f| {
            (f.id() == &fid("r1/in/eth0")).then(|| {
                std::sync::Arc::new(r1.ingress("eth0", "source", 1))
                    as std::sync::Arc<dyn rsim_core::NetFunction>
            })
        });
        let mut filter = r1.acl(
            "source",
            "source",
            vec![rule(
                "deny-.55",
                m_src_dst(&["10.1.0.55/32"], &[]),
                rsim_functions::RuleAction::Deny,
                r1.span(8, 8),
            )],
            "vrf",
            7,
        );
        filter.default = rsim_functions::RuleAction::Permit;
        b.add(filter);
        for dev in ["r1", "r4"] {
            if dev == "r4" && !both {
                continue;
            }
            b.attachment(AttachmentRecord {
                address: ip("10.1.0.55"),
                device: dev.into(),
                interface: "eth0".into(),
                kind: AttachmentKind::Client,
                host: "client-55".into(),
                provenance: vec![SourceSpan::line(format!("{dev}.arp"), 1)],
            });
        }
        b.build().unwrap()
    };
    let t = one_or_both(true);
    let request = Query::path(&t, &web("10.1.0.55"));
    assert!(
        matches!(run(&t,&request).verdict(),Some(Verdict::Unknown(r)) if r.code==ReasonCode::AmbiguousOwner)
    );
    let on_r1 = run(&t, &request.clone().with_ingress("r1", "eth0"));
    assert!(matches!(on_r1.verdict(),Some(Verdict::Drop(r)) if r.code==ReasonCode::Denied));
    assert_eq!(
        on_r1
            .branches()
            .next()
            .unwrap()
            .steps
            .last()
            .unwrap()
            .function,
        fid("r1/source")
    );
    let on_r4 = run(&t, &request.with_ingress("r4", "eth0"));
    assert_eq!(on_r4.verdict(), Some(&rsim_server()));
    let unique = one_or_both(false);
    let a = run(&unique, &Query::path(&unique, &web("10.1.0.55")));
    assert_eq!(interface(only_ingress(&a)), "r1/eth0");
    assert_eq!(a.verdict(), on_r1.verdict());
    assert_eq!(
        run(&unique, &Query::path(&unique, &web("10.1.0.10"))).verdict(),
        Some(&rsim_server())
    );
}

#[test]
fn in_set_mode_each_part_has_its_own_ingress() {
    let t = twin();
    let arena = t.arena(None);
    let s = PacketSet::single(&arena, &web("10.1.0.10"))
        .union(&PacketSet::single(&arena, &web("8.8.8.8")));
    let a = run(&t, &Query::set(s));
    let found = a
        .runs
        .iter()
        .filter(|r| matches!(r.ingress, Ingress::Found { .. }))
        .count();
    assert_eq!((a.runs.len(), found), (2, 1));
    assert_eq!(a.summary.len(), 2, "{:?}", a.summary);
    for (i, r) in a.runs.iter().enumerate() {
        let found = matches!(&r.ingress, Ingress::Found { .. });
        let member = PacketSet::single(&arena, &web(if found { "10.1.0.10" } else { "8.8.8.8" }));
        assert_eq!(r.input.copy_to(&arena), member);
        let part = a
            .summary
            .iter()
            .find(|p| p.packets.copy_to(&arena) == member)
            .unwrap();
        let paths = a.branches().filter(|b| b.run == i).collect::<Vec<_>>();
        assert_eq!(paths.len(), if found { 2 } else { 1 });
        if found {
            assert_eq!(interface(&r.ingress), "r1/eth0");
            assert!(r.ingress.host_confirmed());
            assert_eq!(part.summary, rsim_engine::Summary::Same(rsim_server()));
            assert!(paths.iter().all(|b| b.verdict == &rsim_server()));
        } else {
            assert!(
                matches!(&part.summary,rsim_engine::Summary::Same(Verdict::Unknown(r)) if r.code==ReasonCode::UnknownAttribute)
            );
            assert!(paths[0].steps.is_empty());
            assert!(a.reply_for(&paths[0]).is_none());
        }
    }
}

#[test]
fn the_attachment_parts_of_one_interface_share_one_run_with_the_spans_of_all_records() {
    let span = |line| SourceSpan::line("r1.arp", line);
    let mut b = ecmp();
    for (addr, line) in [("10.1.0.77", 1), ("10.1.0.78", 2)] {
        b.attachment(AttachmentRecord {
            address: ip(addr),
            device: "r1".into(),
            interface: "eth0".into(),
            kind: AttachmentKind::Neighbour,
            host: format!("host-{addr}"),
            provenance: vec![span(line)],
        });
    }
    let t = b.build().unwrap();
    let arena = t.arena(None);
    let s = PacketSet::single(&arena, &web("10.1.0.77"))
        .union(&PacketSet::single(&arena, &web("10.1.0.78")));
    let a = run(&t, &Query::set(s));
    let Ingress::Found {
        basis: IngressBasis::Attachment(spans),
        ..
    } = only_ingress(&a)
    else {
        panic!("{:?}", a.runs)
    };
    assert_eq!(*spans, [span(1), span(2)]);
}

#[test]
fn the_reply_starts_at_the_interface_that_delivered_the_packets() {
    let t = twin();
    let a = run(&t, &Query::path(&t, &web("10.1.0.10")));
    let r = a.reply_of(0).expect("a reply ran");
    let i = only_ingress(r);
    assert_eq!(interface(i), "r4/eth9");
    assert!(matches!(
        i,
        Ingress::Found {
            basis: IngressBasis::Reply,
            ..
        }
    ));
}

#[test]
fn the_ingress_table_retains_only_live_candidates_and_evidence() {
    fn check_storage<T: Clone>(values: &Vec<T>) {
        let bytes = |v: &Vec<T>| v.capacity() * std::mem::size_of::<T>();
        let mut compact = Vec::with_capacity(values.len() + 256);
        compact.extend_from_slice(values);
        let staging = bytes(&compact);
        compact.shrink_to_fit();
        assert_eq!(compact.len(), values.len());
        let used = std::mem::size_of_val(values.as_slice());
        assert!(
            used <= bytes(values) && bytes(values) <= bytes(&compact),
            "used {used}, retained {}, compact {}, staging {staging}",
            bytes(values),
            bytes(&compact)
        );
    }

    let t = twin();
    let table = t.ingress_table();
    for (addr, devices) in [("10.1.0.77", &["r1"][..]), ("10.1.0.55", &["r1", "r4"][..])] {
        let rows = table.get(&rsim_core::Prefix::host(ip(addr))).unwrap();
        assert_eq!(rows.len(), devices.len());
        for (candidate, device) in rows.iter().zip(devices) {
            assert!(candidate.record);
            assert_eq!(candidate.device.as_str(), *device);
            assert_eq!(candidate.interface.as_str(), "eth0");
            assert_eq!(candidate.function.as_str(), format!("{device}/in/eth0"));
            assert_eq!(
                candidate.spans,
                [SourceSpan::line(format!("{device}.arp"), 1)]
            );
        }
    }
    let mut compact = table.clone();
    compact.shrink_to_fit();
    assert!(table.heap_bytes() <= compact.heap_bytes());
    for (_, cs) in table.entries() {
        check_storage(cs);
        for c in cs {
            check_storage(&c.spans);
        }
    }
}

#[path = "../../benches/support/attachments.rs"]
mod attachments;

#[test]
fn groups_keep_prefix_order_and_every_attachment_past_the_run_limit() {
    use rsim_core::{AddrField, Prefix};
    use rsim_engine::{ExecOptions, RunBody};

    assert_eq!(ExecOptions::default().max_runs, 256);
    for (width, v6) in (255..=258).flat_map(|w| [(w, false), (w, true)]) {
        let t = attachments::builder(512, width, v6).build().unwrap();
        let q = attachments::query(&t, 512, v6).without_reply();
        let a = run(&t, &q);
        assert_eq!(a.runs.len(), width as usize);
        let mut covered = q.packets.empty();
        let outcomes: Vec<_> = a.branches().map(|branch| branch.verdict).collect();
        assert_eq!(outcomes.len(), width as usize);
        for (i, run) in a.runs.iter().enumerate() {
            let packets = run.input.copy_to(q.packets.arena());
            assert!(covered.intersect(&packets).is_empty());
            covered = covered.union(&packets);
            let Ingress::Found {
                interface,
                basis: IngressBasis::Attachment(spans),
                ..
            } = &run.ingress
            else {
                panic!("missing attachment")
            };
            assert_eq!(interface.to_string(), format!("port-{i}"));
            let mut expected = Vec::new();
            let mut members = q.packets.empty();
            for index in (i as u32..512).step_by(width as usize) {
                let p = Prefix::host(attachments::address(index, v6));
                assert!(packets.intersects_prefix(AddrField::Src, &p));
                members = members.union(&q.packets.in_prefix(AddrField::Src, &p));
                expected.push(SourceSpan::line("clients", index + 1));
                if expected.len() == 1 {
                    expected.push(SourceSpan::line("switch", 1));
                }
            }
            assert_eq!(spans, &expected);
            assert_eq!(members, packets);
            if i < 256 {
                assert!(matches!(run.body, RunBody::Walked(_)));
                assert!(matches!(outcomes[i], Verdict::Deliver(_)));
            } else {
                let RunBody::Ended(end) = &run.body else {
                    panic!("walked over limit")
                };
                assert!(
                    matches!(&end.verdict, Verdict::Unknown(r) if r.code == ReasonCode::SetBudget)
                );
            }
        }
        assert_eq!(covered, q.packets);
        assert_eq!(q.packets.arena().fault(), None);
    }
}

#[test]
fn grouped_ingress_matches_the_exact_prefix_walk_for_overlaps_and_unknown_addresses() {
    use rsim_core::{AddrField, FieldValue, Prefix};
    use rsim_engine::{EdgeInterface, ingress_of};

    for v6 in [false, true] {
        let origin = attachments::address(0, v6);
        let host_len = Prefix::host(origin).len();
        let mut builder = attachments::builder(4, 2, v6);
        for (i, bits) in [(0, 4), (1, 3)] {
            builder.edge_interface(EdgeInterface {
                device: "edge".into(),
                interface: format!("port-{i}").into(),
                networks: vec![Prefix::new(origin, host_len - bits)],
                provenance: vec![SourceSpan::line("network", bits.into())],
            });
        }
        builder.attachment(AttachmentRecord {
            address: origin,
            device: "edge".into(),
            interface: "port-1".into(),
            kind: AttachmentKind::Neighbour,
            host: "other".into(),
            provenance: vec![SourceSpan::line("conflict", 1)],
        });
        let t = builder.build().unwrap();
        let mut q = attachments::query(&t, 32, v6).without_reply();
        let mut unknown = q.packets.witness().unwrap().original;
        unknown.src_ip = FieldValue::Unknown;
        let unknown = PacketSet::single(q.packets.arena(), &unknown);
        q.packets = q.packets.union(&unknown);
        let old = q
            .packets
            .partition_by_prefix(AddrField::Src, t.ingress_table());
        let a = run(&t, &q);
        assert_eq!(a.runs.len(), 7);
        let member = |i| {
            q.packets
                .in_prefix(AddrField::Src, &Prefix::host(attachments::address(i, v6)))
        };
        let group = |from, to| (from..=to).map(member).reduce(|a, b| a.union(&b)).unwrap();
        let find = |set: PacketSet| {
            &a.runs
                .iter()
                .find(|r| r.input.copy_to(q.packets.arena()) == set)
                .unwrap()
                .ingress
        };
        assert!(
            matches!(find(member(0)),Ingress::NotFound(r) if r.code==ReasonCode::AmbiguousOwner)
        );
        for (set, port, lines) in [
            (member(1).union(&member(3)), 1, vec![2, 4]),
            (member(2), 0, vec![3]),
        ] {
            let got = find(set);
            assert_eq!(interface(got), format!("edge/port-{port}"));
            let mut spans = vec![
                SourceSpan::line("clients", lines[0]),
                SourceSpan::line("switch", 1),
            ];
            spans.extend(lines[1..].iter().map(|n| SourceSpan::line("clients", *n)));
            assert!(
                matches!(got,Ingress::Found{basis:IngressBasis::Attachment(s),..} if s==&spans)
            );
        }
        let Ingress::NotFound(conflict) = find(group(4, 7)) else {
            panic!("both networks cover 4..7")
        };
        assert_eq!(conflict.code, ReasonCode::AmbiguousOwner);
        assert!(conflict.detail.contains("(edge/port-0 network:4)"));
        assert!(conflict.detail.contains("(edge/port-1 network:3)"));
        let got = find(group(8, 15));
        assert_eq!(interface(got), "edge/port-0");
        let Ingress::Found {
            basis: IngressBasis::ConnectedNetwork { network, spans },
            ..
        } = got
        else {
            panic!()
        };
        assert_eq!(*network, Prefix::new(origin, host_len - 4));
        assert_eq!(spans, &[SourceSpan::line("network", 4)]);
        for set in [group(16, 31), unknown.clone()] {
            assert!(
                matches!(find(set),Ingress::NotFound(r) if r.code==ReasonCode::UnknownAttribute)
            );
        }
        let mut seen = Vec::new();
        for (p, candidates, packets) in old.matched {
            let i = ingress_of(&p, candidates);
            let (index, selected) = a
                .runs
                .iter()
                .enumerate()
                .find(|(_, r)| packets.is_subset(&r.input.copy_to(q.packets.arena())))
                .unwrap();
            if !seen.contains(&index) {
                seen.push(index);
            }
            if let Ingress::Found {
                basis: IngressBasis::Attachment(spans),
                ..
            } = &i
            {
                assert_eq!(interface(&selected.ingress), interface(&i));
                let Ingress::Found {
                    basis: IngressBasis::Attachment(all),
                    ..
                } = &selected.ingress
                else {
                    panic!()
                };
                assert!(spans.iter().all(|span| all.contains(span)));
            } else {
                assert_eq!(selected.ingress, i);
                assert_eq!(selected.input.copy_to(q.packets.arena()), packets);
            }
        }
        assert_eq!(seen, [0, 1, 2, 3, 4]);
        assert_eq!(a.runs[5].input, old.unmatched);
        assert_eq!(a.runs[6].input, old.uncertain);
        assert_eq!(old.uncertain, unknown);
        assert_eq!(q.packets.arena().fault(), None);
    }
}
