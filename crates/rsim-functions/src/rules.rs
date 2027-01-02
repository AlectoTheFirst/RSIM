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

use std::collections::{BTreeMap, BTreeSet};

use rsim_core::{
    FieldValue, HeaderField, PacketSet, ReasonCode, Rewrite, RulePredicate, SourceSpan, Tri,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleBody<A> {
    Handled {
        predicate: RulePredicate,
        action: A,
    },
    /// The stanza of the rule was not handled by the parser.
    Unhandled,
    /// The stanza of the rule was not handled by the parser, and the rule
    /// can apply only to the packets of `within`: those in its upper bound.
    UnhandledWithin {
        within: RulePredicate,
    },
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

    /// An unhandled rule that can apply only to the packets in the upper
    /// bound of `within`. The other packets pass it with no match.
    pub fn unhandled_within(
        name: impl Into<String>,
        within: RulePredicate,
        span: SourceSpan,
    ) -> Self {
        Rule {
            name: name.into(),
            body: RuleBody::UnhandledWithin { within },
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
    /// The references include rules for other packets in the group.
    Aggregate,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision<A> {
    /// All continuations give this action. `decided_by` lists the rules that
    /// can give it, in rule order. It has more than one entry if an uncertain
    /// rule and a later rule agree. When the rules after an uncertain rule
    /// give more than [`MAX_SUFFIX_GROUPS`] groups, the groups of one action
    /// merge, and `decided_by` lists the rules of the merged group.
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

/// The most groups of packets with one action and one list of deciding
/// rules that the evaluation keeps for the rules after an uncertain rule.
/// Above it, the groups of one action merge into 1 group with the union of
/// their packets and of their rules, so the number of groups stays at most
/// this bound or the number of actions.
pub const MAX_SUFFIX_GROUPS: usize = 64;

/// Merges the groups of each action into 1 group, in the order of the first
/// group of each action, when there are more than [`MAX_SUFFIX_GROUPS`].
fn bound_groups(list: &mut Vec<(usize, PacketSet, BTreeSet<RuleRef>)>) {
    if list.len() <= MAX_SUFFIX_GROUPS {
        return;
    }
    let mut merged: Vec<(usize, PacketSet, BTreeSet<RuleRef>)> = Vec::new();
    let mut index = BTreeMap::<usize, usize>::new();
    for (a, set, by) in list.drain(..) {
        if let Some(&i) = index.get(&a) {
            let (_, s, rules) = &mut merged[i];
            *s = s.union(&set);
            rules.extend(by);
            rules.insert(RuleRef::Aggregate);
        } else {
            index.insert(a, merged.len());
            merged.push((a, set, by));
        }
    }
    *list = merged;
}

/// A miss constrains the same field on each subsequent rule. Partition
/// only on the unknown bits, then let the decision diagram range over all
/// legal assignments of those fields. This does not enumerate the values
/// or lose correlations with either header bank.
fn assignments(input: &PacketSet, fields: &[HeaderField]) -> Vec<(PacketSet, Rewrite, Rewrite)> {
    let mut parts = vec![(input.clone(), Rewrite::default(), Rewrite::default())];
    for &field in fields {
        let mut next = Vec::new();
        for (set, mut expand, mut restore) in parts {
            let (unknown, rest) = set.by_unknown_field(field);
            if !rest.is_empty() {
                next.push((rest, expand.clone(), restore.clone()));
            }
            if unknown.is_empty() {
                continue;
            }
            macro_rules! assign {
                ($name:ident) => {{
                    expand.$name = Some(FieldValue::Unstated);
                    restore.$name = Some(FieldValue::Unknown);
                }};
            }
            match field {
                HeaderField::SrcPort => assign!(src_port),
                HeaderField::DstPort => assign!(dst_port),
                HeaderField::Dscp => assign!(dscp),
                HeaderField::Ecn => assign!(ecn),
                HeaderField::L2Priority => assign!(l2_priority),
                HeaderField::InnerL2Priority => assign!(inner_l2_priority),
                HeaderField::MplsTrafficClass => assign!(mpls_tc),
                _ => unreachable!("only ports and markings are refined"),
            }
            next.push((unknown, expand, restore));
        }
        parts = next;
    }
    parts
}

fn refine<A: Clone + Eq>(
    rules: &[Rule<A>],
    input: &PacketSet,
    decide: impl Fn(&PacketSet) -> Vec<(PacketSet, Decision<A>)>,
) -> Vec<(PacketSet, Decision<A>)> {
    let parts = decide(input);
    let uncertain = |decision: &Decision<A>| {
        matches!(
            decision,
            Decision::Unknown {
                cause: UnknownCause::Uncertain { .. }
            }
        )
    };
    if !parts.iter().any(|(_, d)| uncertain(d)) {
        return parts;
    }
    let mut fields: Vec<_> = predicates_of(rules)
        .into_iter()
        .flat_map(RulePredicate::reads)
        .filter(|f| {
            HeaderField::QOS.contains(f) || matches!(f, HeaderField::SrcPort | HeaderField::DstPort)
        })
        .collect();
    fields.sort_unstable();
    fields.dedup();
    if fields.is_empty() {
        return parts;
    }
    let mut result = Vec::new();
    for (set, decision) in parts {
        if !uncertain(&decision) {
            result.push((set, decision));
            continue;
        }
        let mut pending = set.clone();
        for (part, expand, restore) in assignments(&set, &fields) {
            if expand.is_identity() {
                continue;
            }
            let expanded = part.rewrite(&expand);
            let decisions = decide(&expanded);
            let mut actions: Vec<(&A, PacketSet)> = Vec::new();
            for (members, d) in &decisions {
                if let Decision::Action { action, .. } = d {
                    if let Some((_, covered)) = actions.iter_mut().find(|(a, _)| *a == action) {
                        *covered = covered.union(members);
                    } else {
                        actions.push((action, members.clone()));
                    }
                }
            }
            for (action, covered) in actions {
                // One different first match or unresolved continuation is
                // enough to disqualify an original packet for this action.
                let other = expanded.difference(&covered).rewrite(&restore);
                let agreed = part.difference(&other);
                if agreed.is_empty() {
                    continue;
                }
                let mut by = BTreeSet::new();
                for (members, d) in &decisions {
                    if let Decision::Action {
                        action: a,
                        decided_by,
                    } = d
                        && a == action
                        && !members.rewrite(&restore).intersect(&agreed).is_empty()
                    {
                        by.extend(decided_by.iter().copied());
                    }
                }
                pending = pending.difference(&agreed);
                result.push((
                    agreed,
                    Decision::Action {
                        action: action.clone(),
                        decided_by: by.into_iter().collect(),
                    },
                ));
            }
        }
        if !pending.is_empty() {
            result.push((pending, decision));
        }
    }
    result
}

pub(crate) fn evaluate_flow<A: Clone + Ord>(
    _state: &rsim_core::FlowState,
    rules: &[Rule<A>],
    default: &A,
    input: &PacketSet,
    scope: &dyn Fn(usize) -> Tri,
) -> Vec<(PacketSet, Decision<A>)> {
    refine(rules, input, |set| ordered(rules, default, set, scope))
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
    // External rule types need only equality. Intern each action once per
    // rule, independently of how many packet groups reach the suffix.
    refine(rules, input, |set| {
        let mut actions = Vec::new();
        evaluate_by(rules, default, set, scope, |action| {
            if let Some(i) = actions.iter().position(|a| *a == action) {
                i
            } else {
                actions.push(action);
                actions.len() - 1
            }
        })
    })
}

fn ordered<A: Clone + Ord>(
    rules: &[Rule<A>],
    default: &A,
    input: &PacketSet,
    scope: &dyn Fn(usize) -> Tri,
) -> Vec<(PacketSet, Decision<A>)> {
    let mut actions = BTreeMap::new();
    evaluate_by(rules, default, input, scope, |action| {
        let next = actions.len();
        *actions.entry(action).or_insert(next)
    })
}

fn evaluate_by<'a, A: Clone + Eq>(
    rules: &'a [Rule<A>],
    default: &'a A,
    input: &PacketSet,
    scope: &dyn Fn(usize) -> Tri,
    mut key: impl FnMut(&'a A) -> usize,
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
        Unhandled,
        UnhandledWithin {
            outside: PacketSet,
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
                if any_uncertain && !reach.difference(&definite).is_empty() {
                    steps.push(Step::Unhandled);
                }
                definite = input.empty();
                reach = input.empty();
                break;
            }
            RuleBody::UnhandledWithin { within } => {
                let split = reach.split(within);
                let inside = split.matched.union(&split.uncertain);
                let def_inside = definite.intersect(&inside);
                if !def_inside.is_empty() {
                    out.push((
                        def_inside,
                        Decision::Unknown {
                            cause: UnknownCause::Unhandled { rule: i },
                        },
                    ));
                }
                if any_uncertain {
                    steps.push(Step::UnhandledWithin {
                        outside: split.unmatched.clone(),
                    });
                }
                definite = definite.intersect(&split.unmatched);
                reach = split.unmatched;
                continue;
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

    // The groups have distinct evidence sets. An unmatched continuation
    // keeps its references. A matched continuation adds this rule, which
    // no later suffix contains. The first match alone has no later rules.
    fn keep(
        list: &mut Vec<(usize, PacketSet, BTreeSet<RuleRef>)>,
        action: usize,
        set: PacketSet,
        by: BTreeSet<RuleRef>,
    ) {
        if !set.is_empty() {
            list.push((action, set, by));
        }
    }

    let mut by_action = Vec::new();
    let u_tail = reach.difference(&definite);
    if !u_tail.is_empty() {
        by_action.push((key(default), u_tail, BTreeSet::from([RuleRef::Default])));
    }

    let mut emitted_uncertain: Vec<(PacketSet, Decision<A>)> = Vec::new();
    for step in steps.into_iter().rev() {
        match step {
            Step::Unhandled => {
                by_action.clear();
            }
            Step::UnhandledWithin { outside } => {
                let mut next_actions = Vec::new();
                for (a, s, by) in by_action {
                    keep(&mut next_actions, a, s.intersect(&outside), by);
                }
                by_action = next_actions;
                bound_groups(&mut by_action);
            }
            Step::Handled {
                rule,
                def_uncertain,
                u_matched,
                u_uncertain,
                u_unmatched,
                action,
            } => {
                let id = key(action);
                if !def_uncertain.is_empty() {
                    let mut agreed = def_uncertain.empty();
                    for (a, suffix_set, suffix_by) in &by_action {
                        if *a != id {
                            continue;
                        }
                        let part = def_uncertain.intersect(suffix_set);
                        if !part.is_empty() {
                            agreed = agreed.union(&part);
                            let mut by = BTreeSet::from([RuleRef::Rule(rule)]);
                            by.extend(suffix_by.iter().copied());
                            emitted_uncertain.push((
                                part,
                                Decision::Action {
                                    action: action.clone(),
                                    decided_by: by.into_iter().collect(),
                                },
                            ));
                        }
                    }
                    let disagree = def_uncertain.difference(&agreed);
                    if !disagree.is_empty() {
                        emitted_uncertain.push((
                            disagree,
                            Decision::Unknown {
                                cause: UnknownCause::Uncertain { rule },
                            },
                        ));
                    }
                }
                let mut next_actions = Vec::new();
                // Preserve evaluation order. Only an action that can also
                // agree on the uncertain branch needs two copies of its evidence.
                let mut candidates = Vec::new();
                let uncertain = !u_uncertain.is_empty();
                let unmatched = !u_unmatched.is_empty();
                for (a, s, by) in by_action {
                    let part = unmatched
                        .then(|| s.intersect(&u_unmatched))
                        .filter(|p| !p.is_empty());
                    if uncertain && a == id {
                        if let Some(p) = part {
                            next_actions.push((a, p, by.clone()))
                        }
                        candidates.push((s, by));
                    } else if let Some(p) = part {
                        next_actions.push((a, p, by))
                    }
                }
                for (s, mut by) in candidates {
                    let part = u_uncertain.intersect(&s);
                    if !part.is_empty() {
                        by.insert(RuleRef::Rule(rule));
                        next_actions.push((id, part, by));
                    }
                }
                if !u_matched.is_empty() {
                    let by = BTreeSet::from([RuleRef::Rule(rule)]);
                    keep(&mut next_actions, id, u_matched, by);
                }
                by_action = next_actions;
                bound_groups(&mut by_action);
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
            RuleBody::UnhandledWithin { within } => Some(within),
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
        RuleRef::Aggregate => "rules for the packet group".to_string(),
    }
}

/// The locations of the rules that decided, joined with " or ".
pub fn describe_all<A>(rules: &[Rule<A>], what: &str, by: &[RuleRef]) -> String {
    let names = by
        .iter()
        .filter(|r| **r != RuleRef::Aggregate)
        .map(|r| describe(rules, what, *r))
        .collect::<Vec<_>>()
        .join(" or ");
    if by.contains(&RuleRef::Aggregate) {
        format!("rules for the packet group ({names})")
    } else {
        names
    }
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

/// The code, text and spans of an unknown cause: `<fact>, <location>`.
pub fn explain<A>(
    rules: &[Rule<A>],
    what: &str,
    cause: &UnknownCause,
    input: &PacketSet,
) -> (ReasonCode, String, Vec<SourceSpan>) {
    let (code, rule, fact) = match cause {
        UnknownCause::Unhandled { rule } => (
            ReasonCode::UnhandledStanza,
            *rule,
            "config not supported".to_string(),
        ),
        UnknownCause::Uncertain { rule } => {
            let mut fields = Vec::new();
            let mut code = ReasonCode::MatchUnknown;
            if let RuleBody::Handled { predicate, .. } = &rules[*rule].body {
                if let Some(option) = predicate.unsupported_option() {
                    fields.push(format!("match option not supported: {option}"));
                    code = ReasonCode::UnhandledStanza;
                }
                if let Some(members) = predicate.unknown_members() {
                    fields.push(format!("rule members not known: {members}"));
                }
                for f in input.open_fields(predicate) {
                    fields.push(format!("{} unknown", f.name()));
                }
            }
            if fields.is_empty() {
                fields.push("rule members not known".to_string());
            }
            (code, *rule, fields.join(", "))
        }
    };
    (
        code,
        format!("{fact}, {}", describe(rules, what, RuleRef::Rule(rule))),
        rules[rule].spans.clone(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_core::{
        AddrCond, FieldValue, Header, Match, MatchFields, PROTO_TCP, PROTO_UDP, PortCond,
        RulePredicate, SetArena, SetSpec, ValueCond,
    };

    #[test]
    fn unsupported_options_and_unknown_members_have_different_reasons() {
        let arena = SetArena::standalone();
        let h = Header::request(
            "192.0.2.1".parse().unwrap(),
            "192.0.2.2".parse().unwrap(),
            PROTO_TCP,
        );
        let input = PacketSet::single(&arena, &h);
        let predicate = RulePredicate::bounded(
            MatchFields {
                src_ip: AddrCond::In(Vec::new()),
                ..MatchFields::any()
            },
            MatchFields::any(),
        );
        for (p, code, detail) in [
            (
                predicate.clone(),
                ReasonCode::MatchUnknown,
                "rule members not known",
            ),
            (
                predicate.with_unsupported_option("time-range".into()),
                ReasonCode::UnhandledStanza,
                "match option not supported: time-range",
            ),
        ] {
            let rules = [Rule::new("10", p, true)];
            let (actual, text, _) =
                explain(&rules, "ACL", &UnknownCause::Uncertain { rule: 0 }, &input);
            assert_eq!(actual, code);
            assert!(text.starts_with(detail), "{text}");
        }
    }

    fn partition<A>(input: &PacketSet, parts: &[(PacketSet, Decision<A>)]) {
        let mut seen = input.empty();
        for (packets, _) in parts {
            assert!(!packets.is_empty() && seen.intersect(packets).is_empty());
            seen = seen.union(packets);
        }
        assert_eq!(&seen, input);
        assert_eq!(input.arena().fault(), None);
    }

    #[test]
    fn backward_pass_keeps_exact_decided_by_for_disjoint_suffix_rules() {
        let arena = SetArena::standalone();
        let mut h1 = Header::request(
            "10.0.0.1".parse().unwrap(),
            "10.0.0.10".parse().unwrap(),
            PROTO_TCP,
        )
        .untagged();
        h1.dscp = FieldValue::Unknown;
        let mut h2 = Header::request(
            "10.0.0.2".parse().unwrap(),
            "10.0.0.10".parse().unwrap(),
            PROTO_UDP,
        )
        .untagged();
        h2.dscp = FieldValue::Known(5);
        h2.ecn = FieldValue::Unknown;
        let p1 = PacketSet::single(&arena, &h1);
        let p2 = PacketSet::single(&arena, &h2);
        let input = p1.union(&p2);
        let rules = vec![
            Rule::new(
                "r0",
                RulePredicate::exact(MatchFields {
                    protocol: ValueCond::one(PROTO_UDP),
                    ecn: ValueCond::one(2),
                    ..MatchFields::any()
                }),
                true,
            ),
            Rule::new(
                "r1",
                RulePredicate::exact(MatchFields {
                    protocol: ValueCond::one(PROTO_TCP),
                    dscp: ValueCond::one(10),
                    ..MatchFields::any()
                }),
                true,
            ),
            Rule::new(
                "r2",
                RulePredicate::exact(MatchFields {
                    src_ip: AddrCond::prefixes(&["10.0.0.2/32"]),
                    ..MatchFields::any()
                }),
                true,
            ),
            Rule::new(
                "r3",
                RulePredicate::exact(MatchFields {
                    src_ip: AddrCond::prefixes(&["10.0.0.1/32"]),
                    ..MatchFields::any()
                }),
                true,
            ),
        ];
        let parts = evaluate(&rules, &false, &input, &|_| Tri::True);
        partition(&input, &parts);
        assert_eq!(parts.len(), 2);
        for (set, decision) in parts {
            assert!(set == p1 || set == p2);
            if !set.intersect(&p1).is_empty() {
                assert_eq!(
                    decision,
                    Decision::Action {
                        action: true,
                        decided_by: vec![RuleRef::Rule(1), RuleRef::Rule(3)],
                    }
                );
            }
            if !set.intersect(&p2).is_empty() {
                assert_eq!(
                    decision,
                    Decision::Action {
                        action: true,
                        decided_by: vec![RuleRef::Rule(0), RuleRef::Rule(2)],
                    }
                );
            }
        }
    }

    #[test]
    fn ordered_suffixes_index_every_action_once_per_rule_and_keep_deciding_spans() {
        let n = 96u16;
        let arena = SetArena::standalone();
        let input = PacketSet::from_spec(
            &arena,
            &SetSpec {
                src_ip: Some(vec!["192.0.2.1/32".parse().unwrap()]),
                dst_ip: Some(vec!["198.51.100.1/32".parse().unwrap()]),
                protocol: Some(vec![(PROTO_UDP, PROTO_UDP)]),
                dst_port: Some(vec![(1, n)]),
                fragment: Some(vec![rsim_core::Fragment::Unfragmented]),
                ..Default::default()
            },
        );
        let mut rules = Vec::new();
        let predicate = |port| {
            RulePredicate::exact(MatchFields {
                dst_port: PortCond::one(port),
                ..MatchFields::any()
            })
        };
        for pass in 0..2 {
            for port in 1..=n {
                let line = u32::from(pass * n + port);
                rules.push(
                    Rule::new(line.to_string(), predicate(port), (true, port))
                        .with_span(SourceSpan::line("policy", line)),
                );
            }
        }
        let scope = |i| {
            if i < usize::from(n) {
                Tri::Unknown
            } else {
                Tri::True
            }
        };
        let default = (false, 0);
        let mut calls = 0usize;
        let measured = evaluate_by(&rules, &default, &input, &scope, |action| {
            calls += 1;
            usize::from(action.1)
        });
        assert_eq!(calls, rules.len());
        let parts = ordered(&rules, &default, &input, &scope);
        assert_eq!(parts, measured);
        partition(&input, &parts);
        assert_eq!(parts.len(), usize::from(n));
        for port in 1..=n {
            let member = input.split(&predicate(port)).matched;
            let (_, decision) = parts.iter().find(|(set, _)| member.is_subset(set)).unwrap();
            let Decision::Action { action, decided_by } = decision else {
                panic!()
            };
            assert_eq!(*action, (true, port));
            assert_eq!(
                decided_by,
                &[
                    RuleRef::Rule(usize::from(port - 1)),
                    RuleRef::Rule(usize::from(n + port - 1))
                ]
            );
            assert_eq!(
                spans_of(&rules, decided_by),
                [
                    SourceSpan::line("policy", port.into()),
                    SourceSpan::line("policy", (n + port).into())
                ]
            );
        }
    }

    #[test]
    fn merged_suffixes_identify_group_evidence_and_preserve_distinct_actions() {
        for n in [63u16, 64, 65] {
            let arena = SetArena::standalone();
            let input = PacketSet::from_spec(
                &arena,
                &SetSpec {
                    src_ip: Some(vec!["192.0.2.1/32".parse().unwrap()]),
                    dst_ip: Some(vec!["198.51.100.1/32".parse().unwrap()]),
                    protocol: Some(vec![(PROTO_TCP, PROTO_TCP)]),
                    dst_port: Some(vec![(1, n)]),
                    fragment: Some(vec![rsim_core::Fragment::Unfragmented]),
                    ..SetSpec::default()
                },
            );
            let one = |port| {
                RulePredicate::exact(MatchFields {
                    dst_port: PortCond::one(port),
                    ..MatchFields::any()
                })
            };
            let mut rules = vec![Rule::new("maybe", RulePredicate::exact(Match::any()), true)];
            rules.extend((1..=n).map(|p| Rule::new(p.to_string(), one(p), true)));
            let scope = |i| if i == 0 { Tri::Unknown } else { Tri::True };
            let parts = evaluate(&rules, &false, &input, &scope);
            partition(&input, &parts);
            for port in 1..=n {
                let member = input.split(&one(port)).matched;
                let (_, d) = parts.iter().find(|(s, _)| member.is_subset(s)).unwrap();
                let Decision::Action {
                    action: true,
                    decided_by,
                } = d
                else {
                    panic!("{d:?}")
                };
                assert!(decided_by.contains(&RuleRef::Rule(usize::from(port))));
                assert_eq!(decided_by.contains(&RuleRef::Aggregate), n == 65);
                assert_eq!(
                    describe_all(&rules, "ACL", decided_by).contains("packet group"),
                    n == 65
                );
                if n <= 64 {
                    assert_eq!(decided_by.len(), 2);
                }
            }
            rules[1] = Rule::new("deny", one(1), false);
            let changed = evaluate(&rules, &false, &input, &scope);
            partition(&input, &changed);
            for port in 1..=n {
                let one = input.split(&one(port)).matched;
                let (_, decision) = changed.iter().find(|(s, _)| one.is_subset(s)).unwrap();
                if port == 1 {
                    assert_eq!(
                        *decision,
                        Decision::Unknown {
                            cause: UnknownCause::Uncertain { rule: 0 }
                        }
                    );
                } else {
                    assert!(
                        matches!(decision,Decision::Action{action:true,decided_by} if decided_by.contains(&RuleRef::Rule(0)) && decided_by.contains(&RuleRef::Rule(usize::from(port))))
                    );
                }
            }
            let unknown = changed
                .iter()
                .filter(|(_, d)| matches!(d, Decision::Unknown { .. }))
                .fold(input.empty(), |a, (s, _)| a.union(s));
            assert_eq!(unknown, input.split(&one(1)).matched);
        }
    }

    /// The ranges of the 16-bit values with the bit `d` from the top set.
    fn port_bit(d: u32) -> Vec<(u16, u16)> {
        let shift = 15 - d;
        (0u32..1 << (d + 1))
            .filter(|j| j % 2 == 1)
            .map(|j| ((j << shift) as u16, (((j + 1) << shift) - 1) as u16))
            .collect()
    }

    /// The IPv4 prefixes of the addresses with the bit `d` from the top set.
    fn addr_bit(d: u32) -> Vec<rsim_core::Prefix> {
        (0u32..1 << (d + 1))
            .filter(|j| j % 2 == 1)
            .map(|j| {
                let a = std::net::Ipv4Addr::from(j << (31 - d));
                format!("{a}/{}", d + 1).parse().unwrap()
            })
            .collect()
    }

    #[test]
    fn twenty_uncertain_rules_of_one_action_give_the_outcome_of_each_packet() {
        let arena = SetArena::standalone();
        let input = PacketSet::from_spec(
            &arena,
            &SetSpec {
                src_ip: Some(vec!["0.0.0.0/0".parse().unwrap()]),
                dst_ip: Some(vec!["0.0.0.0/0".parse().unwrap()]),
                protocol: Some(vec![(PROTO_TCP, PROTO_TCP)]),
                fragment: Some(vec![rsim_core::Fragment::Unfragmented]),
                ..SetSpec::default()
            },
        );
        let nothing = MatchFields {
            protocol: ValueCond::In(std::collections::BTreeSet::new()),
            ..MatchFields::any()
        };
        let mut rules = Vec::new();
        for d in 0..5 {
            for upper in [
                MatchFields {
                    dst_port: PortCond::In(port_bit(d)),
                    ..MatchFields::any()
                },
                MatchFields {
                    src_port: PortCond::In(port_bit(d)),
                    ..MatchFields::any()
                },
                MatchFields {
                    src_ip: AddrCond::In(addr_bit(d)),
                    ..MatchFields::any()
                },
                MatchFields {
                    dst_ip: AddrCond::In(addr_bit(d)),
                    ..MatchFields::any()
                },
            ] {
                let name = format!("r{}", rules.len());
                rules.push(Rule::new(
                    name,
                    RulePredicate::bounded(nothing.clone(), upper),
                    true,
                ));
            }
        }
        assert_eq!(rules.len(), 20);
        rules.push(Rule::new(
            "low ports",
            RulePredicate::exact(MatchFields {
                dst_port: PortCond::In(vec![(0, 0x7fff)]),
                ..MatchFields::any()
            }),
            true,
        ));
        let parts = evaluate(&rules, &false, &input, &|_| Tri::True);
        let low = input.split(&RulePredicate::exact(MatchFields {
            dst_port: PortCond::In(vec![(0, 0x7fff)]),
            ..MatchFields::any()
        }));
        let mut all = input.empty();
        for (set, decision) in &parts {
            assert!(all.intersect(set).is_empty());
            all = all.union(set);
            match decision {
                Decision::Action { action, .. } => {
                    assert!(*action);
                    assert!(set.is_subset(&low.matched));
                }
                Decision::Unknown { .. } => {
                    assert!(set.is_subset(&low.unmatched));
                }
            }
            let w = PacketSet::pair(&arena, &set.witness().unwrap());
            let one = evaluate(&rules, &false, &w, &|_| Tri::True);
            assert_eq!(one.len(), 1);
            assert_eq!(
                matches!(one[0].1, Decision::Action { .. }),
                matches!(decision, Decision::Action { .. })
            );
        }
        assert_eq!(all, input);
        assert!(parts.len() <= 20 * (MAX_SUFFIX_GROUPS + 1) + 2);
    }

    #[test]
    fn an_unhandled_rule_within_a_match_makes_only_its_packets_unknown() {
        let arena = SetArena::standalone();
        let udp = PacketSet::single(
            &arena,
            &Header::request(
                "192.0.2.1".parse().unwrap(),
                "198.51.100.1".parse().unwrap(),
                PROTO_UDP,
            )
            .untagged(),
        );
        let tcp = PacketSet::single(
            &arena,
            &Header::request(
                "192.0.2.1".parse().unwrap(),
                "198.51.100.1".parse().unwrap(),
                PROTO_TCP,
            )
            .untagged(),
        );
        let rules = vec![
            Rule::unhandled_within(
                "r0",
                RulePredicate::exact(MatchFields {
                    protocol: ValueCond::one(PROTO_UDP),
                    ..MatchFields::any()
                }),
                SourceSpan::line("acl", 1),
            ),
            Rule::new("r1", RulePredicate::exact(Match::any()), true)
                .with_span(SourceSpan::line("acl", 2)),
        ];
        let parts = evaluate(&rules, &false, &udp.union(&tcp), &|_| Tri::True);
        partition(&udp.union(&tcp), &parts);
        assert_eq!(rules[0].spans, [SourceSpan::line("acl", 1)]);
        assert_eq!(
            spans_of(&rules, &[RuleRef::Rule(1)]),
            [SourceSpan::line("acl", 2)]
        );
        assert_eq!(parts.len(), 2);
        for (set, decision) in parts {
            if set == udp {
                assert_eq!(
                    decision,
                    Decision::Unknown {
                        cause: UnknownCause::Unhandled { rule: 0 }
                    }
                );
            } else {
                assert_eq!(set, tcp);
                assert_eq!(
                    decision,
                    Decision::Action {
                        action: true,
                        decided_by: vec![RuleRef::Rule(1)],
                    }
                );
            }
        }
    }

    #[test]
    fn an_uncertain_allocation_does_not_contribute_evidence_to_a_permit() {
        let arena = SetArena::standalone();
        let udp = |port| {
            PacketSet::single(
                &arena,
                &Header::request(
                    "192.0.2.1".parse().unwrap(),
                    "203.0.113.1".parse().unwrap(),
                    PROTO_UDP,
                )
                .with_src_port(40000)
                .with_dst_port(port),
            )
        };
        let original = udp(53).union(&udp(54));
        let state = rsim_core::FlowState::new()
            .with_unknown_rebound(&original, rsim_core::HeaderField::SrcPort);
        let rewrite = rsim_core::Rewrite {
            src_port: Some(FieldValue::Unknown),
            ..Default::default()
        };
        let rule = |name: &str, src_port, dst_port| {
            Rule::new(
                name,
                RulePredicate::exact(MatchFields {
                    src_port,
                    dst_port,
                    ..MatchFields::any()
                }),
                true,
            )
        };
        let rules = [
            rule("A", PortCond::In(vec![(0, 32767)]), PortCond::Any),
            rule("B", PortCond::In(vec![(32768, 65535)]), PortCond::one(53)),
            rule("C", PortCond::one(32768), PortCond::one(54)),
        ];
        let parts = evaluate_flow(&state, &rules, &false, &original.rewrite(&rewrite), &|_| {
            Tri::True
        });
        partition(&original.rewrite(&rewrite), &parts);
        assert_eq!(parts.len(), 2);
        for (port, action, rule) in [
            (32768, true, RuleRef::Rule(2)),
            (32769, false, RuleRef::Default),
        ] {
            let probe = udp(54).rewrite(&rsim_core::Rewrite {
                src_port: Some(FieldValue::Known(port)),
                ..Default::default()
            });
            let actual = evaluate_flow(&state, &rules, &false, &probe, &|_| Tri::True);
            assert_eq!(
                actual,
                [(
                    probe,
                    Decision::Action {
                        action,
                        decided_by: vec![rule]
                    }
                )]
            );
        }
        assert!(parts.iter().any(|(s,d)| *s==udp(53).rewrite(&rewrite) && matches!(d, Decision::Action{action:true,decided_by} if decided_by.as_slice()==[RuleRef::Rule(0),RuleRef::Rule(1)])));
        assert!(parts.iter().any(|(s, d)| *s == udp(54).rewrite(&rewrite)
            && matches!(
                d,
                Decision::Unknown {
                    cause: UnknownCause::Uncertain { rule: 0 }
                }
            )));
    }
}
