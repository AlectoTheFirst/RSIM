use super::*;
use rsim_core::{ReasonCode, Verdict};
use serde_json::json;

const KNOB: [&str; 4] = ["system", "ip", "nht", "no-resolve-via-default"];

fn config(malformed: bool) -> Vec<u8> {
    let rule = if malformed { json!([]) } else { json!({}) };
    serde_json::to_vec_pretty(&json!({
        "interfaces":{"ethernet":{"eth0":{"address":["192.0.2.1/24","2001:db8::1/64"]}}},
        "system":{"ip":{"nht":{"no-resolve-via-default":rule}}},
        "protocols":{"static":{"route":{
            "0.0.0.0/0":{"blackhole":{"distance":"1"}},
            "198.51.100.0/24":{"next-hop":{"203.0.113.5":{"distance":"1"}}}
        }}}
    }))
    .unwrap()
}

fn inputs() -> Vec<Input> {
    vec![Input::Vyos {
        name: "r1".into(),
        file: "r1/config".into(),
        config: config(false),
        collected: Collected {
            neighbours: vec![NeighbourRow {
                interface: "eth0".into(),
                ip: "2001:db8::2".into(),
                mac: Some("00:00:5e:00:53:02".into()),
                state: Some("REACHABLE".into()),
                span: row_span("r1", "neighbours", "b3", 0),
            }],
            ..Default::default()
        },
    }]
}

fn set(value: &str) -> Layer {
    Layer::Source(SourcePatch::PatchStanza {
        device: "r1".into(),
        section: "config".into(),
        path: KNOB.map(Step::new).into(),
        op: StanzaOp::Set(value.into()),
    })
}

fn query(t: &Twin, ipv6: bool) -> Answer {
    let (src, dst) = if ipv6 {
        ("2001:db8::2", "2001:db8::1")
    } else {
        ("192.0.2.2", "198.51.100.9")
    };
    let header = Header::request(ip(src), ip(dst), PROTO_TCP)
        .with_src_port(40000)
        .with_dst_port(443)
        .with_tcp_flags(2);
    Executor::new(t)
        .run(&Query::path(t, &header).with_ingress("r1", "eth0"))
        .unwrap()
}

// The replacement changes exactly one line and shifts no other lines.
// The fresh snapshot names the file. The scenario must name the layer.
fn attribute_edit(answer: &mut Answer, layer: &Layer) {
    let bytes = config(true);
    let line = std::str::from_utf8(&bytes)
        .unwrap()
        .lines()
        .position(|line| line.contains(KNOB[3]))
        .unwrap() as u32
        + 1;
    let before = SourceSpan::line("r1/config", line);
    let after = SourceSpan::line(layer.file(1), line);
    let mut found = false;
    for run in &mut answer.runs {
        let rsim_engine::RunBody::Walked(nodes) = &mut run.body else {
            unreachable!()
        };
        for node in nodes {
            for edge in &mut node.edges {
                for span in &mut edge.step.provenance {
                    if *span == before {
                        span.clone_from(&after);
                        found = true;
                    }
                }
            }
        }
    }
    assert!(found, "the fresh trace must include the next-hop rule");
}

#[test]
#[should_panic(expected = "full source edits")]
fn an_omitted_edit_disagrees_with_the_independent_source() {
    delta::source_scenario(
        inputs(),
        &BTreeMap::new(),
        &BTreeMap::new(),
        &[],
        BTreeMap::from([("r1".into(), config(true))]),
    );
}

#[test]
fn path_comparison_rejects_lost_evidence_and_failed_packet_imports() {
    use rsim_engine::{Ingress, IngressBasis, RunBody};
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let t = twin(assemble(inputs()));
    let original = query(&t, false);
    delta::same_path(&original, &query(&t, false));
    for (change, field) in [
        "run ingress",
        "run assumption",
        "step provenance",
        "path comparison fault",
    ]
    .into_iter()
    .enumerate()
    {
        let mut edited = original.clone();
        let run = &mut edited.runs[0];
        match change {
            0 => {
                let Ingress::Found { basis, .. } = &mut run.ingress else {
                    unreachable!()
                };
                *basis = IngressBasis::Attachment(vec![SourceSpan::line("client", 1)]);
            }
            1 => run.assumption = Some("unconfirmed ingress".into()),
            2 => {
                let RunBody::Walked(nodes) = &mut run.body else {
                    unreachable!()
                };
                let step = &mut nodes[0].edges[0].step;
                assert!(!step.provenance.is_empty());
                step.provenance[0] = SourceSpan::line("wrong source", 1);
            }
            _ => {
                let arena = t.arena(Some(0));
                edited.input = edited.input.copy_to(&arena);
                assert!(arena.fault().is_some());
            }
        }
        let left = if change == 3 { &edited } else { &original };
        let payload = catch_unwind(AssertUnwindSafe(|| delta::same_path(left, &edited)))
            .expect_err("lost evidence accepted");
        let reason = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| payload.downcast_ref::<&str>().copied())
            .expect("assertion message");
        assert!(
            reason.lines().next().unwrap().contains(field),
            "expected {field}, got {reason}"
        );
        delta::same_path(&original, &query(&t, false));
    }
}

#[test]
fn an_empty_array_invalidates_only_ipv4_tracking_and_its_inverse_restores_the_source() {
    let original = twin(assemble(inputs()));
    let base4 = query(&original, false);
    let base6 = query(&original, true);
    assert!(matches!(base4.verdict(), Some(Verdict::Drop(r)) if r.code == ReasonCode::NullRoute));
    assert!(matches!(base6.verdict(), Some(Verdict::Deliver(_))));
    assert!(base6.reply_of(0).is_some());

    let edits = [set("[]"), set("{}")];
    for n in [1, 2] {
        let changed = if n == 1 {
            BTreeMap::from([("r1".into(), config(true))])
        } else {
            BTreeMap::new()
        };
        let [reference, full, held] = delta::source_scenario(
            inputs(),
            &BTreeMap::new(),
            &BTreeMap::new(),
            &edits[..n],
            changed,
        );
        let fresh = twin(reference);
        let mut expected4 = query(&fresh, false);
        let mut expected6 = query(&fresh, true);
        if n == 1 {
            assert!(matches!(expected4.verdict(), Some(Verdict::Unknown(r))
                if r.code == ReasonCode::UnhandledStanza && r.detail.contains(KNOB[3])));
            attribute_edit(&mut expected4, &edits[0]);
            attribute_edit(&mut expected6, &edits[0]);
        } else {
            delta::same_path(&base4, &expected4);
            delta::same_path(&base6, &expected6);
        }
        assert_eq!(base6.verdict(), expected6.verdict());
        delta::same_path_without_replies(
            base6.reply_of(0).unwrap(),
            expected6.reply_of(0).unwrap(),
        );
        for build in [full, held] {
            assert_eq!(build.previews.len(), n);
            for preview in &build.previews {
                assert_eq!(preview.stanzas_modified, [KNOB]);
            }
            let t = twin(build);
            let route = rsim_core::FunctionId::new("r1/route");
            let expected = fresh.function(&route).unwrap();
            let actual = t.function(&route).unwrap();
            assert!(expected.same(actual.as_ref()), "{expected:?} {actual:?}");
            delta::same_path(&expected4, &query(&t, false));
            delta::same_path(&expected6, &query(&t, true));
        }
    }
}
