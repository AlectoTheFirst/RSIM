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
        for row in &mut t.branches {
            for i in row {
                *i = t.steps.len() - 1 - *i
            }
        }
        for step in &mut t.steps {
            step.input = t.packets.len() - 1 - step.input;
            step.output = t.packets.len() - 1 - step.output;
        }
        let actual = compact_query("test", "q", id, id, &source, &other).unwrap();
        assert_eq!(json!(actual), json!(expected), "change {change}");
    }
    let mut invalid = source.clone();
    invalid.trace.branches[0].push(usize::MAX);
    assert!(compact_query("test", "q", id, id, &source, &invalid).is_err());
}
