//! Ordered rules with match bounds.
//!
//! The evaluation follows the two continuations of an uncertain predicate:
//! match and no match. Packets with the same action in all continuations get
//! that action. All other packets get `Unknown`. This gives the
//! first-match regions `F_i^-` and `F_i^+`:
//!
//! ```text
//! F_i^- = M_i^- minus the union of M_k^+ for all k < i
//! F_i^+ = M_i^+ minus the union of M_k^- for all k < i
//! ```
//!
//! A rule from an unhandled stanza can change the action or the rule order,
//! so every packet that can reach it gets `Unknown`.

use std::collections::BTreeSet;

use rsim_core::{PacketSet, RulePredicate, SourceSpan, Tri};

#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "almost all rules are handled; a box would add one allocation per rule"
)]
pub enum RuleBody<A> {
    Handled {
        predicate: RulePredicate,
        action: A,
    },
    /// The stanza of the rule was not handled by the parser.
    Unhandled,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule<A> {
    pub name: String,
    pub body: RuleBody<A>,
    pub spans: Vec<SourceSpan>,
}

impl<A> Rule<A> {
    pub fn new(name: impl Into<String>, predicate: RulePredicate, action: A) -> Self {
        Rule {
            name: name.into(),
            body: RuleBody::Handled { predicate, action },
            spans: Vec::new(),
        }
    }

    pub fn unhandled(name: impl Into<String>, span: SourceSpan) -> Self {
        Rule {
            name: name.into(),
            body: RuleBody::Unhandled,
            spans: vec![span],
        }
    }

    pub fn with_span(mut self, s: SourceSpan) -> Self {
        self.spans.push(s);
        self
    }
}

/// The rule that gave an action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RuleRef {
    Rule(usize),
    Default,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision<A> {
    /// All continuations give this action. `decided_by` lists the rules that
    /// can give it, in rule order. It has more than one entry if an uncertain
    /// rule and a later rule agree.
    Action {
        action: A,
        decided_by: Vec<RuleRef>,
    },
    Unknown {
        cause: UnknownCause,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UnknownCause {
    /// Rule `rule` came from an unhandled stanza.
    Unhandled { rule: usize },
    /// Rule `rule` may match, and the continuations give different actions.
    Uncertain { rule: usize },
}

/// Evaluates ordered rules on a packet set. `scope` gives the result of the
/// context condition of a rule, for example its zones: `False` means the rule
/// does not apply, and `Unknown` makes every match of the rule uncertain.
///
/// The result partitions `input`.
pub fn evaluate<A: Clone + Eq>(
    rules: &[Rule<A>],
    default: &A,
    input: &PacketSet,
    scope: &dyn Fn(usize) -> Tri,
) -> Vec<(PacketSet, Decision<A>)> {
    enum Step<'a, A> {
        Handled {
            rule: usize,
            def_uncertain: PacketSet,
            u_matched: PacketSet,
            u_uncertain: PacketSet,
            u_unmatched: PacketSet,
            action: &'a A,
        },
        Unhandled {
            rule: usize,
            u_packets: PacketSet,
        },
    }

    let mut out = Vec::new();
    let mut reach = input.clone();
    let mut definite = input.clone();
    let mut steps: Vec<Step<'_, A>> = Vec::new();
    let mut any_uncertain = false;

    for (i, rule) in rules.iter().enumerate() {
        if reach.is_empty() {
            break;
        }
        let applies = scope(i);
        if applies == Tri::False {
            continue;
        }
        let (predicate, action) = match &rule.body {
            RuleBody::Unhandled => {
                if !definite.is_empty() {
                    out.push((
                        definite.clone(),
                        Decision::Unknown {
                            cause: UnknownCause::Unhandled { rule: i },
                        },
                    ));
                }
                if any_uncertain {
                    let u_packets = reach.difference(&definite);
                    if !u_packets.is_empty() {
                        steps.push(Step::Unhandled { rule: i, u_packets });
                    }
                }
                definite = input.empty();
                reach = input.empty();
                break;
            }
            RuleBody::Handled { predicate, action } => (predicate, action),
        };
        let split = reach.split(predicate);
        let (matched, uncertain) = if applies == Tri::Unknown {
            (split.matched.empty(), split.matched.union(&split.uncertain))
        } else {
            (split.matched, split.uncertain)
        };
        let unmatched = split.unmatched;
        let def_matched = definite.intersect(&matched);
        if !def_matched.is_empty() {
            out.push((
                def_matched,
                Decision::Action {
                    action: action.clone(),
                    decided_by: vec![RuleRef::Rule(i)],
                },
            ));
        }
        let def_uncertain = definite.intersect(&uncertain);
        if !def_uncertain.is_empty() {
            any_uncertain = true;
        }
        if any_uncertain {
            let u_here = reach.difference(&definite);
            steps.push(Step::Handled {
                rule: i,
                def_uncertain,
                u_matched: u_here.intersect(&matched),
                u_uncertain: u_here.intersect(&uncertain),
                u_unmatched: u_here.intersect(&unmatched),
                action,
            });
        }
        definite = definite.intersect(&unmatched);
        reach = uncertain.union(&unmatched);
    }

    if !definite.is_empty() {
        out.push((
            definite.clone(),
            Decision::Action {
                action: default.clone(),
                decided_by: vec![RuleRef::Default],
            },
        ));
    }
    if !any_uncertain {
        return out;
    }

    fn merge_action<A: Clone + Eq>(
        list: &mut Vec<(A, PacketSet, BTreeSet<RuleRef>)>,
        action: &A,
        set: PacketSet,
        by: &BTreeSet<RuleRef>,
    ) {
        if set.is_empty() {
            return;
        }
        if let Some((_, existing, rules)) = list.iter_mut().find(|(a, _, _)| a == action) {
            *existing = existing.union(&set);
            rules.extend(by.iter().copied());
        } else {
            list.push((action.clone(), set, by.clone()));
        }
    }

    fn merge_unknown(
        list: &mut Vec<(UnknownCause, PacketSet)>,
        cause: UnknownCause,
        set: PacketSet,
    ) {
        if set.is_empty() {
            return;
        }
        if let Some((_, existing)) = list.iter_mut().find(|(c, _)| *c == cause) {
            *existing = existing.union(&set);
        } else {
            list.push((cause, set));
        }
    }

    let mut by_action: Vec<(A, PacketSet, BTreeSet<RuleRef>)> = Vec::new();
    let mut unknown: Vec<(UnknownCause, PacketSet)> = Vec::new();
    let u_tail = reach.difference(&definite);
    if !u_tail.is_empty() {
        by_action.push((default.clone(), u_tail, BTreeSet::from([RuleRef::Default])));
    }

    let mut emitted_uncertain: Vec<(PacketSet, Decision<A>)> = Vec::new();
    for step in steps.into_iter().rev() {
        match step {
            Step::Unhandled { rule, u_packets } => {
                by_action.clear();
                unknown.clear();
                merge_unknown(&mut unknown, UnknownCause::Unhandled { rule }, u_packets);
            }
            Step::Handled {
                rule,
                def_uncertain,
                u_matched,
                u_uncertain,
                u_unmatched,
                action,
            } => {
                let same_suffix = by_action.iter().find(|(a, _, _)| a == action);
                if !def_uncertain.is_empty() {
                    if let Some((_, suffix_set, suffix_by)) = same_suffix {
                        let agree = def_uncertain.intersect(suffix_set);
                        let disagree = def_uncertain.difference(&agree);
                        if !disagree.is_empty() {
                            emitted_uncertain.push((
                                disagree,
                                Decision::Unknown {
                                    cause: UnknownCause::Uncertain { rule },
                                },
                            ));
                        }
                        if !agree.is_empty() {
                            let mut by = BTreeSet::from([RuleRef::Rule(rule)]);
                            by.extend(suffix_by.iter().copied());
                            emitted_uncertain.push((
                                agree,
                                Decision::Action {
                                    action: action.clone(),
                                    decided_by: by.into_iter().collect(),
                                },
                            ));
                        }
                    } else {
                        emitted_uncertain.push((
                            def_uncertain,
                            Decision::Unknown {
                                cause: UnknownCause::Uncertain { rule },
                            },
                        ));
                    }
                }
                let mut next_actions: Vec<(A, PacketSet, BTreeSet<RuleRef>)> = Vec::new();
                let mut next_unknown: Vec<(UnknownCause, PacketSet)> = Vec::new();
                if !u_unmatched.is_empty() {
                    for (a, s, by) in &by_action {
                        let part = s.intersect(&u_unmatched);
                        merge_action(&mut next_actions, a, part, by);
                    }
                    for (cause, s) in &unknown {
                        let part = s.intersect(&u_unmatched);
                        merge_unknown(&mut next_unknown, cause.clone(), part);
                    }
                }
                if !u_uncertain.is_empty() {
                    if let Some((_, suffix_set, suffix_by)) = same_suffix {
                        let agree = u_uncertain.intersect(suffix_set);
                        let disagree = u_uncertain.difference(&agree);
                        let mut by = BTreeSet::from([RuleRef::Rule(rule)]);
                        by.extend(suffix_by.iter().copied());
                        merge_action(&mut next_actions, action, agree, &by);
                        merge_unknown(
                            &mut next_unknown,
                            UnknownCause::Uncertain { rule },
                            disagree,
                        );
                    } else {
                        merge_unknown(
                            &mut next_unknown,
                            UnknownCause::Uncertain { rule },
                            u_uncertain,
                        );
                    }
                }
                if !u_matched.is_empty() {
                    let by = BTreeSet::from([RuleRef::Rule(rule)]);
                    merge_action(&mut next_actions, action, u_matched, &by);
                }
                by_action = next_actions;
                unknown = next_unknown;
            }
        }
    }

    emitted_uncertain.reverse();
    out.extend(emitted_uncertain);
    out
}

/// The predicates of the handled rules, in rule order.
pub fn predicates_of<A>(rules: &[Rule<A>]) -> Vec<&RulePredicate> {
    rules
        .iter()
        .filter_map(|r| match &r.body {
            RuleBody::Handled { predicate, .. } => Some(predicate),
            RuleBody::Unhandled => None,
        })
        .collect()
}

/// The location of a rule for a reason text: `<what> rule <name>, line <n>`.
pub fn describe<A>(rules: &[Rule<A>], what: &str, r: RuleRef) -> String {
    match r {
        RuleRef::Rule(i) => match rules[i].spans.first() {
            Some(span) => format!("{what} rule {}, line {}", rules[i].name, span.first_line),
            None => format!("{what} rule {}", rules[i].name),
        },
        RuleRef::Default => format!("{what} default action"),
    }
}

/// The locations of the rules that decided, joined with " or ".
pub fn describe_all<A>(rules: &[Rule<A>], what: &str, by: &[RuleRef]) -> String {
    by.iter()
        .map(|r| describe(rules, what, *r))
        .collect::<Vec<_>>()
        .join(" or ")
}

/// Calls `f` with the provenance and with each span of the rules.
pub fn each_rule_span<A>(
    provenance: &[SourceSpan],
    rules: &[Rule<A>],
    f: &mut dyn FnMut(&SourceSpan),
) {
    for s in provenance.iter().chain(rules.iter().flat_map(|r| &r.spans)) {
        f(s);
    }
}

/// The spans of the rules that decided.
pub fn spans_of<A>(rules: &[Rule<A>], by: &[RuleRef]) -> Vec<SourceSpan> {
    let mut v = Vec::new();
    for r in by {
        if let RuleRef::Rule(i) = r {
            v.extend(rules[*i].spans.iter().cloned());
        }
    }
    v
}

/// The text and spans of an unknown cause: `<fact>, <location>`.
pub fn explain<A>(
    rules: &[Rule<A>],
    what: &str,
    cause: &UnknownCause,
    input: &PacketSet,
) -> (String, Vec<SourceSpan>) {
    let (rule, fact) = match cause {
        UnknownCause::Unhandled { rule } => (*rule, "config not supported".to_string()),
        UnknownCause::Uncertain { rule } => {
            let mut fields = Vec::new();
            if let RuleBody::Handled { predicate, .. } = &rules[*rule].body {
                for f in input.open_fields(predicate) {
                    fields.push(format!("{} unknown", f.name()));
                }
            }
            let fact = if fields.is_empty() {
                "rule members not known".to_string()
            } else {
                fields.join(", ")
            };
            (*rule, fact)
        }
    };
    (
        format!("{fact}, {}", describe(rules, what, RuleRef::Rule(rule))),
        rules[rule].spans.clone(),
    )
}
