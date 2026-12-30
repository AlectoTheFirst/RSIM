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
fn the_ingress_table_has_no_spare_capacity() {
    let t = twin();
    let table = t.ingress_table();
    assert!(!table.is_empty());
    assert_eq!(table.spare_capacity(), 0);
    for (p, cs) in table.entries() {
        assert_eq!(cs.capacity(), cs.len(), "{p}");
        for c in cs {
            assert_eq!(c.spans.capacity(), c.spans.len(), "{p}");
        }
    }
}

#[path = "../../benches/support/attachments.rs"]
mod attachments;

#[test]
fn groups_keep_prefix_order_and_every_attachment_past_the_run_limit() {
    use rsim_core::{AddrField, Prefix};
    use rsim_engine::{ExecOptions, RunBody};

    for (width, v6) in [(255, false), (256, true), (257, false), (258, true)] {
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
            for index in (i as u32..512).step_by(width as usize) {
                let p = Prefix::host(attachments::address(index, v6));
                assert!(packets.intersects_prefix(AddrField::Src, &p));
                expected.push(SourceSpan::line("clients", index + 1));
                if expected.len() == 1 {
                    expected.push(SourceSpan::line("switch", 1));
                }
            }
            assert_eq!(spans, &expected);
            if i < ExecOptions::default().max_runs {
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
