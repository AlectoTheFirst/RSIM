//! Compare compact paths by content. Each answer has its own numbering.
//! Packet and step numbers below are local to the comparison. The input
//! dictionaries stay available for the few steps returned as evidence.
use super::{
    AnswerDiff, AnswerJson, BranchChange, BranchJson, BranchSide, QueryDiffOut, ReplyChange,
    ReplyJson, RowChange, TwinJson, VERSION, Value, plain,
};
use crate::{ErrorCode, QueryError};
use rsim_contract::json::{CompactTraceOut, TraceDictionary, TraceStepJson};
use std::collections::{BTreeMap, HashMap, VecDeque};

fn invalid() -> QueryError {
    QueryError::new(
        ErrorCode::Internal,
        "inconsistent compact trace dictionary".to_owned(),
    )
}

#[derive(Default)]
struct Values(HashMap<Value, usize>);

impl Values {
    fn id(&mut self, v: Value) -> usize {
        let n = self.0.len();
        *self.0.entry(v).or_insert(n)
    }

    fn rows(&mut self, t: &TraceDictionary) -> Result<Vec<Vec<usize>>, QueryError> {
        let packets: Vec<_> = t.packets.iter().map(|p| self.id(plain(p))).collect();
        let mut steps = Vec::with_capacity(t.steps.len());
        for step in &t.steps {
            if step.provenance.iter().any(|&i| i >= t.sources.len()) {
                return Err(invalid());
            }
            let mut value = plain(step);
            value["input"] = (*packets.get(step.input).ok_or_else(invalid)?).into();
            value["output"] = (*packets.get(step.output).ok_or_else(invalid)?).into();
            steps.push(self.id(value));
        }
        t.branches
            .iter()
            .map(|path| {
                path.iter()
                    .map(|&i| steps.get(i).copied().ok_or_else(invalid))
                    .collect()
            })
            .collect()
    }
}

struct Paths<'a> {
    answer: &'a AnswerJson,
    trace: &'a TraceDictionary,
    start: usize,
    // Forward paths followed by all nested replies in wire order.
    rows: &'a [Vec<usize>],
    replies: Vec<Option<Self>>,
}

impl<'a> Paths<'a> {
    fn new(result: &'a CompactTraceOut, rows: &'a [Vec<usize>]) -> Result<Self, QueryError> {
        let mut next = 0;
        let view = Self::read(result.result.answer(), &result.trace, rows, &mut next)?;
        if next != rows.len() {
            return Err(invalid());
        }
        Ok(view)
    }
    fn read(
        answer: &'a AnswerJson,
        trace: &'a TraceDictionary,
        rows: &'a [Vec<usize>],
        next: &mut usize,
    ) -> Result<Self, QueryError> {
        let start = *next;
        *next += answer.branches.len();
        if *next > rows.len() || answer.branches.iter().any(|b| !b.steps.is_empty()) {
            return Err(invalid());
        }
        let mut replies = Vec::with_capacity(answer.replies.len());
        for r in &answer.replies {
            replies.push(
                r.answer
                    .as_ref()
                    .map(|a| Self::read(a, trace, rows, next))
                    .transpose()?,
            );
        }
        Ok(Self {
            answer,
            trace,
            start,
            rows: &rows[start..*next],
            replies,
        })
    }

    fn legs(&'a self) -> impl Iterator<Item = Path<'a>> {
        let mut replies = BTreeMap::new();
        for (r, paths) in self.answer.replies.iter().zip(&self.replies) {
            replies
                .entry(r.forward_branch)
                .or_insert((r, paths.as_ref()));
        }
        self.answer.branches.iter().enumerate().map(move |(i, b)| {
            let response = replies.get(&b.index);
            Path {
                b,
                t: self.trace,
                steps: &self.trace.branches[self.start + i],
                ids: &self.rows[i],
                reply: response.map(|x| x.0),
                nested: response.and_then(|x| x.1),
            }
        })
    }
}

#[derive(Clone, Copy)]
struct Path<'a> {
    b: &'a BranchJson,
    t: &'a TraceDictionary,
    steps: &'a [usize],
    ids: &'a [usize],
    reply: Option<&'a ReplyJson>,
    nested: Option<&'a Paths<'a>>,
}

type Signature<'a> = Vec<(&'a str, &'a str, Option<&'a str>)>;
type ReplyValue<'a> = (Value, &'a [Vec<usize>]);

impl<'a> Path<'a> {
    fn signature(self) -> Signature<'a> {
        self.steps
            .iter()
            .filter_map(|&id| {
                let s = &self.t.steps[id];
                match (&s.alternative, &s.flood_copy) {
                    (Some(a), _) => {
                        Some((a.choice.as_str(), a.key.as_str(), Some(a.label.as_str())))
                    }
                    (None, Some(f)) => Some((f.flood.as_str(), f.port.as_str(), None)),
                    _ => None,
                }
            })
            .collect()
    }

    fn reply_key(self) -> ReplyValue<'a> {
        (
            super::reply_value(self.reply),
            self.nested.map_or(&[], |r| r.rows),
        )
    }

    fn key(self) -> (Value, &'a [usize], ReplyValue<'a>) {
        let mut b = plain(self.b);
        if let Value::Object(m) = &mut b {
            m.remove("index");
        }
        (b, self.ids, self.reply_key())
    }

    fn side(self, first: Option<usize>) -> BranchSide {
        let mut side = super::side(self.b, None);
        if let Some(&id) = first.and_then(|i| self.steps.get(i)) {
            let s = &self.t.steps[id];
            side.step = Some(TraceStepJson {
                index: s.index,
                function: s.function.clone(),
                kind: s.kind.clone(),
                device: s.device.clone(),
                input: self.t.packets[s.input].clone(),
                output: self.t.packets[s.output].clone(),
                outcome: s.outcome.clone(),
                reason: s.reason.clone(),
                provenance: s
                    .provenance
                    .iter()
                    .map(|&i| self.t.sources[i].clone())
                    .collect(),
                delay: s.delay.clone(),
                alternative: s.alternative.clone(),
                flood_copy: s.flood_copy.clone(),
                qos: s.qos.clone(),
                rate_condition: s.rate_condition.clone(),
                mtu: s.mtu.clone(),
                rib_guard: s.rib_guard.clone(),
                assumption: s.assumption.clone(),
            });
        }
        side
    }

    fn change(self, new: Self) -> BranchChange {
        let first =
            (0..self.ids.len().max(new.ids.len())).find(|&i| self.ids.get(i) != new.ids.get(i));
        let reply = (self.reply_key() != new.reply_key()).then(|| ReplyChange {
            ran: new.reply.is_some_and(|r| r.ran),
            before_ran: self.reply.is_some_and(|r| r.ran),
            before_not_run_reason: self.reply.and_then(|r| r.not_run_reason.clone()),
            not_run_reason: new.reply.and_then(|r| r.not_run_reason.clone()),
            diff: self
                .nested
                .zip(new.nested)
                .map(|(x, y)| Box::new(compare(x, y))),
        });
        BranchChange {
            change: RowChange::Changed,
            branch: new.side(first),
            before: Some(self.side(first)),
            first_step: first,
            reply,
        }
    }
}

fn compare<'a>(before: &'a Paths<'a>, after: &'a Paths<'a>) -> AnswerDiff {
    type Sides<'a> = (Vec<Path<'a>>, Vec<Path<'a>>);
    let mut groups = BTreeMap::<Signature, Sides>::new();
    for p in before.legs() {
        groups.entry(p.signature()).or_default().0.push(p)
    }
    for p in after.legs() {
        groups.entry(p.signature()).or_default().1.push(p)
    }
    let mut changes = vec![];
    let mut removed = vec![];
    for (mut left, mut right) in groups.into_values() {
        let mut available = HashMap::<_, VecDeque<usize>>::new();
        for (i, p) in right.iter().enumerate() {
            available.entry(p.key()).or_default().push_back(i)
        }
        let mut keep = vec![true; right.len()];
        left.retain(
            |p| match available.get_mut(&p.key()).and_then(VecDeque::pop_front) {
                Some(i) => {
                    keep[i] = false;
                    false
                }
                None => true,
            },
        );
        let mut keep = keep.into_iter();
        right.retain(|_| keep.next().expect("one marker per path"));
        let n = left.len().min(right.len());
        changes.extend(left.iter().zip(&right).map(|(x, y)| x.change(*y)));
        changes.extend(
            right[n..]
                .iter()
                .map(|p| super::one_side(RowChange::Added, p.b)),
        );
        removed.extend(
            left[n..]
                .iter()
                .map(|p| super::one_side(RowChange::Removed, p.b)),
        );
    }
    super::finish(before.answer, after.answer, changes, removed)
}

/// Compare the two compact wire results without expanding either trace.
pub fn compact_query(
    topology: &str,
    qid: &str,
    twin: &TwinJson,
    against: &TwinJson,
    before: &CompactTraceOut,
    after: &CompactTraceOut,
) -> Result<QueryDiffOut, QueryError> {
    let mut values = Values::default();
    let left = values.rows(&before.trace)?;
    let left = Paths::new(before, &left)?;
    let diff = if std::ptr::eq(before, after) {
        super::finish(left.answer, left.answer, vec![], vec![])
    } else {
        let right = values.rows(&after.trace)?;
        drop(values);
        let right = Paths::new(after, &right)?;
        compare(&left, &right)
    };
    Ok(QueryDiffOut {
        rsim_json: VERSION,
        kind: "query_diff".into(),
        topology: topology.into(),
        qid: qid.into(),
        twin: twin.clone(),
        against: against.clone(),
        diff,
    })
}

#[cfg(test)]
mod tests;
