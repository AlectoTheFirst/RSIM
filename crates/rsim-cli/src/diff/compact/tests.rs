use super::compact_query;
use crate::{args, json, model, service::Request};
use rsim_contract::json::{FullResult, SpanJson};
use serde_json::json;

#[test]
fn compact_diff_resolves_independent_dictionaries_and_preserves_returned_evidence() {
    let model = model::load("mini-enterprise").unwrap();
    let fields = json!({
        "topology":"mini-enterprise","network.transport":"udp","reply":true,
        "source.ip":"172.31.10.20","source.port":"40000-40001",
        "destination.ip":"10.20.0.53","destination.port":"53,54"});
    let q = args::set_query(fields.as_object().unwrap(), &[]).unwrap();
    let exec = Request::Set(&q).execute(&model).unwrap();
    let full = exec.full().unwrap();
    let source = exec.compact().unwrap();
    let id = &model.identity;
    for change in 0..7 {
        let mut next = full.clone();
        let FullResult::Set(s) = &mut next else {
            unreachable!()
        };
        let a = &mut s.answer;
        let span = SpanJson {
            file: "return this span".into(),
            first_line: 7,
            last_line: 7,
        };
        match change {
            0 => {}
            1 => a.branches[0].steps[0].provenance.push(span),
            2 => {
                a.branches[0].steps[0].provenance.push(span);
                a.branches[0].steps[0].delay.known_ns += 1;
            }
            3 => a.replies[0].forward_branch = usize::MAX,
            4 => a.ingress.clear(),
            5 => {
                a.replies
                    .iter_mut()
                    .filter_map(|r| r.answer.as_mut())
                    .find_map(|r| r.branches.first_mut())
                    .unwrap()
                    .steps[0]
                    .delay
                    .known_ns += 1
            }
            _ => {
                a.branches.pop();
            }
        }
        let expected = crate::diff::query("test", "q", id, id, full.answer(), next.answer());
        let mut other = json::compact(next).unwrap();
        let t = &mut other.trace;
        t.steps.reverse();
        t.packets.reverse();
        t.sources.reverse();
        for row in &mut t.branches {
            for i in row {
                *i = t.steps.len() - 1 - *i
            }
        }
        for step in &mut t.steps {
            step.input = t.packets.len() - 1 - step.input;
            step.output = t.packets.len() - 1 - step.output;
            for id in &mut step.provenance {
                *id = t.sources.len() - 1 - *id;
            }
        }
        let actual = compact_query("test", "q", id, id, &source, &other).unwrap();
        assert_eq!(json!(actual), json!(expected), "change {change}");
        match change {
            0 | 1 => assert!(actual.diff.branches.is_empty(), "change {change}"),
            2 | 5 => {
                let [forward] = actual.diff.branches.as_slice() else {
                    panic!("change {change}: {:?}", actual.diff)
                };
                assert_eq!(forward.branch.index, 0);
                assert_eq!(forward.before.as_ref().unwrap().index, 0);
                assert_eq!(
                    json!(forward.branch.verdict)["destination"]["endpoint"],
                    "fra01-dns"
                );
                let (leg, device, function) = if change == 2 {
                    assert!(forward.reply.is_none());
                    (forward, "fra01-fgt-01.conf", "fra01-fgt-01/in/port2")
                } else {
                    let reply = forward.reply.as_ref().unwrap();
                    assert!(reply.ran && reply.before_ran);
                    let [reverse] = reply.diff.as_ref().unwrap().branches.as_slice() else {
                        panic!("one return branch")
                    };
                    assert_eq!(
                        json!(reverse.branch.verdict)["destination"]["endpoint"],
                        "guest-client"
                    );
                    (reverse, "fra01-core-01.conf", "fra01-core-01/in/vlan100")
                };
                assert_eq!(leg.first_step, Some(0));
                for (side, added) in [
                    (&leg.branch, change == 2),
                    (leg.before.as_ref().unwrap(), false),
                ] {
                    assert_eq!(side.index, 0);
                    let step = side.step.as_ref().unwrap();
                    assert_eq!(step.function, function);
                    let spans: Vec<_> = step
                        .provenance
                        .iter()
                        .map(|p| (p.file.as_str(), p.first_line, p.last_line))
                        .collect();
                    let mut literal = vec![(device, 20, 20)];
                    if added {
                        literal.push(("return this span", 7, 7));
                    }
                    assert_eq!(spans, literal, "change {change} {function}");
                }
            }
            _ => {}
        }
    }
    let mut invalid = source.clone();
    invalid.trace.branches[0].push(usize::MAX);
    let invalid_step = invalid;
    let mut invalid_source = source.clone();
    invalid_source.trace.steps[0].provenance.push(usize::MAX);
    for invalid in [invalid_step, invalid_source] {
        let error = compact_query("test", "q", id, id, &source, &invalid).unwrap_err();
        assert_eq!(error.code.as_str(), "internal");
        assert_eq!(error.detail, "inconsistent compact trace dictionary");
    }
}
