//! Original requests and the failed returns they own. Record path and
//! packet identity before assigning evidence subjects or listing limits.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use rsim_contract::claim::{ClaimResult, Evidence};
use rsim_core::{
    AddrField, AlternativeKind, FunctionId, PacketSet, PortId, SetArena, TraceStep, Verdict,
};
use rsim_engine::{Answer, BranchView, ReplyResult, ReturnTarget};
use serde_json::json;

use super::{evidence_limit, spans, stateful_devices};

/// Branch positions, path counts, labels and source locations can change
/// without changing where the packet went.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Hop {
    function: FunctionId,
    choice: Option<(AlternativeKind, FunctionId, Arc<str>)>,
    copy: Option<(FunctionId, Arc<str>, PortId)>,
}

impl Hop {
    fn of(step: &TraceStep) -> Self {
        Self {
            function: step.function.clone(),
            choice: step
                .alternative
                .as_ref()
                .map(|a| (a.kind, a.choice.clone(), a.key.clone())),
            copy: step
                .flood_copy
                .as_ref()
                .map(|c| (c.flood.clone(), c.key.clone(), c.port.clone())),
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Path {
    hops: Vec<Hop>,
    terminal: Verdict,
    stateful: BTreeSet<String>,
}

impl Path {
    fn of(b: &BranchView<'_>) -> Self {
        let mut terminal = b.verdict.clone();
        if let Verdict::Drop(reason) = &mut terminal
            && reason.denied_by.is_some()
        {
            // The description includes the current line of the ACL rule.
            // Retain it on the evidence row only.
            reason.detail.clear();
        }
        Self {
            hops: b.steps.iter().map(|step| Hop::of(step)).collect(),
            terminal,
            stateful: stateful_devices(&b.steps),
        }
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Failure {
    reason: &'static str,
    forward: Path,
    reply: Option<Path>,
    denied: Option<(FunctionId, rsim_core::AclDecision)>,
}

struct Occurrence {
    pairs: PacketSet,
    // Keep the witness of each disjoint piece until old failures have
    // been subtracted. Only the remaining pieces can justify a new row.
    pieces: Vec<(PacketSet, Evidence)>,
}

impl Occurrence {
    fn witness(self, remaining: &PacketSet) -> Option<Evidence> {
        let mut relevant = self.pieces.into_iter().filter_map(|(region, evidence)| {
            (!remaining.intersect(&region).is_empty()).then_some(evidence)
        });
        let mut row = relevant.next()?;
        for other in relevant {
            if other.subject != row.subject {
                row.subject = "multiple branches".to_owned();
            }
            for span in other.provenance {
                if !row.provenance.contains(&span) {
                    row.provenance.push(span);
                }
            }
        }
        Some(row)
    }
}

/// Multiplicity is local to a packet region. Each level holds the packets
/// affected at least that many times by the same failure.
#[derive(Default)]
pub(crate) struct Failures {
    by_path: BTreeMap<Failure, Vec<Occurrence>>,
    missing: Option<PacketSet>,
}

impl Failures {
    fn add(&mut self, key: Failure, mut pairs: PacketSet, evidence: Evidence) {
        if pairs.is_empty() {
            return;
        }
        let levels = self.by_path.entry(key).or_default();
        for level in levels.iter_mut() {
            let repeated = level.pairs.intersect(&pairs);
            if repeated.is_empty() {
                level.pairs = level.pairs.union(&pairs);
                level.pieces.push((pairs, evidence));
                return;
            }
            let extra = pairs.difference(&repeated);
            if !extra.is_empty() {
                level.pairs = level.pairs.union(&extra);
                level.pieces.push((extra, evidence.clone()));
            }
            pairs = repeated;
        }
        levels.push(Occurrence {
            pairs: pairs.clone(),
            pieces: vec![(pairs, evidence)],
        });
    }

    fn missing(&mut self, packets: PacketSet) {
        self.missing = Some(match self.missing.take() {
            None => packets,
            Some(previous) => previous.union(&packets),
        });
    }

    fn policy(
        &mut self,
        b: &BranchView<'_>,
        request: Option<(&Path, &PacketSet)>,
        flags: Option<u8>,
        arena: &Arc<SetArena>,
    ) {
        for step in &b.steps {
            let Some(check) = step
                .reason
                .acl
                .as_deref()
                .filter(|check| check.observed == "deny")
            else {
                continue;
            };
            let packets = step.output.copy_to(arena);
            let (forward, reply, pairs) = match request {
                Some((path, original)) => (
                    path.clone(),
                    Some(Path::of(b)),
                    original.reply_pairs(flags, &packets),
                ),
                None => (Path::of(b), None, packets.project_original()),
            };
            let key = Failure {
                reason: "acl_conflict",
                forward,
                reply,
                denied: Some((step.function.clone(), check.clone())),
            };
            self.add(key, pairs, Evidence {
                subject: format!("{} IPv4 ACL {}",step.function,check.list),
                result: ClaimResult::Refuted,
                reason: "acl_conflict".into(),
                expected: Some(json!({"configured":check.configured})),
                observed: Some(json!({"interface":check.interface,"direction":check.direction,"rule":check.rule,"observed":check.observed})),
                detail: format!("Configured {}. Observed {}. Check {}.",check.configured,check.observed,check.fields.join(", ")),
                provenance: spans(&step.provenance),
            });
        }
    }

    pub(crate) fn read(a: &Answer, flags: Option<u8>, arena: &Arc<SetArena>) -> Self {
        let mut out = Self::default();
        if evidence_limit(a).is_some() {
            out.missing(a.input.copy_to(arena));
            return out;
        }
        let replies = a.reply_index();
        for b in a.branches() {
            out.policy(&b, None, flags, arena);
            if interrupted(b.verdict) {
                out.missing(b.packets.copy_to(arena));
                continue;
            }
            if !matches!(b.verdict, Verdict::Deliver(_)) {
                continue;
            }
            let response = match replies.get(&b) {
                Some(ReplyResult::Ran(x)) => x,
                Some(ReplyResult::NotRun(why)) if why == ReplyResult::TCP_RESET => continue,
                _ => {
                    out.missing(b.packets.copy_to(arena));
                    continue;
                }
            };
            let forward = Path::of(&b);
            let packets = b.packets.copy_to(arena);
            for rb in response.branches() {
                out.policy(&rb, Some((&forward, &packets)), flags, arena);
                let target = response.runs[rb.run].return_target(rb.end);
                if interrupted(rb.verdict) || matches!(target, ReturnTarget::Budget { .. }) {
                    out.missing(packets.clone());
                    continue;
                }
                let parts = response.runs[rb.run].return_regions(rb.end);
                let uniform = parts.is_empty().then_some((target, rb.packets));
                for (target, support) in uniform
                    .into_iter()
                    .chain(parts.iter().map(|(target, packets)| (*target, packets)))
                {
                    let (reason, detail, observed) = match (rb.verdict, target) {
                        (Verdict::Drop(why), _) => ("reply_fails", why.detail.clone(), None),
                        (Verdict::Deliver(_), ReturnTarget::Other) => (
                            "reply_fails",
                            "The reply did not return to the sender on the original connection."
                                .into(),
                            None,
                        ),
                        (Verdict::Deliver(_), ReturnTarget::Sender) => {
                            let reverse = stateful_devices(&rb.steps);
                            if reverse == forward.stateful {
                                continue;
                            }
                            ("asymmetric", String::new(), Some(json!(reverse)))
                        }
                        _ => continue,
                    };
                    let pairs = packets.reply_pairs(flags, &support.copy_to(arena));
                    if pairs.is_empty() {
                        out.missing(packets.clone());
                        continue;
                    }
                    out.add(
                        Failure {
                            reason,
                            forward: forward.clone(),
                            reply: Some(Path::of(&rb)),
                            denied: None,
                        },
                        pairs,
                        Evidence {
                            subject: format!("branch {}", b.index),
                            result: ClaimResult::Refuted,
                            expected: Some(json!(forward.stateful)),
                            observed,
                            reason: reason.into(),
                            detail,
                            provenance: rb
                                .steps
                                .last()
                                .map(|s| spans(&s.provenance))
                                .unwrap_or_default(),
                        },
                    );
                }
            }
        }
        out
    }

    pub(crate) fn incomplete(&self) -> bool {
        self.missing.is_some()
    }

    pub(crate) fn added(
        self,
        before: &Self,
        limit: usize,
        incomplete: &mut Vec<String>,
    ) -> (usize, Vec<Evidence>) {
        let mut total = 0;
        let mut rows = Vec::new();
        for (key, levels) in self.by_path {
            let old = before.by_path.get(&key);
            for (i, occurrence) in levels.into_iter().enumerate() {
                let mut pairs = occurrence.pairs.clone();
                if let Some(previous) = old.and_then(|v| v.get(i)) {
                    pairs = pairs.difference(&previous.pairs);
                }
                if let Some(missing) = &before.missing {
                    pairs = pairs.difference(&pairs.filter_original(missing));
                }
                if pairs.is_empty() {
                    continue;
                }
                total += 1;
                if rows.len() == limit {
                    continue;
                }
                let Some(mut evidence) = occurrence.witness(&pairs) else {
                    incomplete.push("reply evidence could not be matched to the original".into());
                    continue;
                };
                let requests = pairs.project_original();
                if let Some(dst) = requests.single_original_address(AddrField::Dst) {
                    evidence.subject.push_str(&format!(" to {dst}"));
                }
                let originals = match crate::json::packet_json(&requests) {
                    Ok(originals) => originals,
                    Err(error) => {
                        let reason = format!("reply origins could not be listed ({error})");
                        if !incomplete.contains(&reason) {
                            incomplete.push(reason);
                        }
                        continue;
                    }
                };
                evidence.observed =
                    Some(json!({"originals": originals, "return": evidence.observed}));
                rows.push(evidence);
            }
        }
        (total, rows)
    }
}

fn interrupted(verdict: &Verdict) -> bool {
    use rsim_core::ReasonCode::{RoutingBudget, RoutingInternal, SetBudget, StepBudget};
    matches!(verdict, Verdict::Unknown(why) if matches!(why.code,RoutingBudget|RoutingInternal|SetBudget|StepBudget))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_core::{Destination, Header, PROTO_TCP, PacketPair};

    #[test]
    fn equal_regions_pair_across_splits_but_extra_copies_remain() {
        let twin = rsim_engine::TwinBuilder::new().build().unwrap();
        let arena = twin.arena(None);
        let pair = |dst: &str| {
            let original = Header::request(
                "192.0.2.1".parse().unwrap(),
                dst.parse().unwrap(),
                PROTO_TCP,
            )
            .with_src_port(40000)
            .with_dst_port(443)
            .with_tcp_flags(2);
            let current = Header::request(
                dst.parse().unwrap(),
                "192.0.2.1".parse().unwrap(),
                PROTO_TCP,
            )
            .with_src_port(443)
            .with_dst_port(40000)
            .with_tcp_flags(18);
            PacketSet::pair(&arena, &PacketPair { original, current })
        };
        let a = pair("198.51.100.10");
        let b = pair("198.51.100.11");
        let both = a.union(&b);
        let failures = |parts: &[&PacketSet]| {
            let mut out = Failures::default();
            for (index, &part) in parts.iter().enumerate() {
                let path = Path {
                    hops: vec![],
                    terminal: Verdict::Deliver(Destination::Endpoint("service".into())),
                    stateful: BTreeSet::new(),
                };
                out.add(
                    Failure {
                        reason: "reply_fails",
                        forward: path,
                        reply: None,
                        denied: None,
                    },
                    part.clone(),
                    Evidence {
                        subject: format!("branch {index}"),
                        result: ClaimResult::Refuted,
                        expected: None,
                        observed: None,
                        reason: "reply_fails".to_owned(),
                        detail: String::new(),
                        provenance: vec![format!("policy line {index}")],
                    },
                );
            }
            out
        };
        let mut gaps = vec![];
        let split = failures(&[&b, &a]);
        let joined = failures(&[&both]);
        let (total, rows) = failures(&[&a, &b]).added(&failures(&[&a]), 1, &mut gaps);
        assert_eq!(total, 1);
        assert_eq!(rows[0].provenance, ["policy line 1"]);
        assert_eq!(rows[0].subject, "branch 1 to 198.51.100.11");
        assert_eq!(failures(&[&both]).added(&split, 2, &mut gaps).0, 0);
        assert_eq!(split.added(&joined, 2, &mut gaps).0, 0);
        let (total, rows) = failures(&[&b, &both]).added(&joined, 2, &mut gaps);
        assert_eq!(total, 1);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].subject.ends_with(" to 198.51.100.11"));
        assert_eq!(
            failures(&[&both, &both]).added(&joined, 0, &mut gaps),
            (1, vec![])
        );
        let mut partial = Failures::default();
        partial.missing(b);
        let (total, rows) = joined.added(&partial, 2, &mut gaps);
        assert_eq!(total, 1);
        assert!(rows[0].subject.ends_with(" to 198.51.100.10"));
        assert!(partial.incomplete());
        assert!(gaps.is_empty());
        assert!(arena.fault().is_none());
    }
}
