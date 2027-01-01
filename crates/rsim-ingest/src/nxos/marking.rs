//! Cisco class maps and the DSCP effect of a bound service policy.

use std::collections::{BTreeMap, BTreeSet};

use rsim_core::{MatchFields, ObjectId, RulePredicate, ValueCond};
use rsim_functions::Rule;
use rsim_functions::qos::{Mark, MarkingPolicy, QosNotEvaluated};

use super::config::{Lines, dscp_value};
use super::lower::L;
use crate::stanza::{Document, Stanza};

#[derive(Clone, Debug)]
struct Class {
    name: String,
    matches: RulePredicate,
    action: Mark,
    lines: Vec<Lines>,
}

/// Present definitions only. A missing or malformed policy cannot be
/// treated as an identity rewrite.
#[derive(Clone, Debug, Default)]
pub struct Policies(BTreeMap<String, Option<Vec<Class>>>);

fn line(stanza: &Stanza) -> Lines {
    Lines {
        first: stanza.first_line,
        last: stanza.first_line,
    }
}

fn match_codes(words: &[&str]) -> Option<BTreeSet<u8>> {
    match words {
        ["match", "any"] => Some((0..64).collect()),
        ["match", "dscp", values @ ..] | ["match", "ip", "dscp", values @ ..]
            if !values.is_empty() =>
        {
            values.iter().map(|s| dscp_value(s)).collect()
        }
        ["match", "precedence", values @ ..] | ["match", "ip", "precedence", values @ ..]
            if !values.is_empty() =>
        {
            let mut out = BTreeSet::new();
            for word in values {
                let precedence = word.parse::<u8>().ok().filter(|n| *n < 8)?;
                out.extend((0..64).filter(|n| *n >> 3 == precedence));
            }
            Some(out)
        }
        _ => None,
    }
}

fn selector(map: Option<(&Stanza, bool)>, lines: &mut Vec<Lines>) -> RulePredicate {
    let empty = || MatchFields {
        dscp: ValueCond::In(BTreeSet::new()),
        ..MatchFields::any()
    };
    let Some((stanza, any)) = map else {
        return RulePredicate::bounded(empty(), MatchFields::any());
    };
    lines.push(line(stanza));
    let mut codes: BTreeSet<u8> = if any {
        BTreeSet::new()
    } else {
        (0..64).collect()
    };
    let mut unresolved = false;
    let mut seen = false;
    for child in stanza.children() {
        let words: Vec<_> = child.key.split_whitespace().collect();
        if words.first() != Some(&"match") {
            continue;
        }
        seen = true;
        lines.push(line(child));
        match match_codes(&words) {
            Some(m) if any => codes.extend(m),
            Some(m) => codes.retain(|n| m.contains(n)),
            None => unresolved = true,
        }
    }
    let predicate = MatchFields {
        dscp: ValueCond::In(codes),
        ..MatchFields::any()
    };
    if !seen {
        RulePredicate::bounded(empty(), MatchFields::any())
    } else if !unresolved {
        RulePredicate::exact(predicate)
    } else if any {
        RulePredicate::bounded(predicate, MatchFields::any())
    } else {
        RulePredicate::bounded(empty(), predicate)
    }
}

fn policy(stanza: &Stanza, maps: &BTreeMap<&str, Option<(&Stanza, bool)>>) -> Option<Vec<Class>> {
    let mut classes = Vec::new();
    let mut default = None;
    for entry in stanza.children() {
        let words: Vec<_> = entry.key.split_whitespace().collect();
        let name = match words.as_slice() {
            ["class", name] | ["class", "type", "qos", name] => *name,
            ["description", ..] => continue,
            _ => return None,
        };
        let mut lines = vec![line(stanza), line(entry)];
        let matches = if name == "class-default" {
            RulePredicate::exact(MatchFields::any())
        } else {
            selector(maps.get(name).copied().flatten(), &mut lines)
        };
        let mut action = Mark::Keep;
        for command in entry.children() {
            let words: Vec<_> = command.key.split_whitespace().collect();
            match words.as_slice() {
                ["set", "dscp", value] | ["set", "ip", "dscp", value] => {
                    lines.push(line(command));
                    if action != Mark::Police {
                        action = dscp_value(value).map_or(Mark::UnknownDscp, Mark::Dscp);
                    }
                }
                ["police", ..] => {
                    lines.push(line(command));
                    action = Mark::Police;
                }
                [
                    "priority" | "bandwidth" | "queue-limit" | "fair-queue" | "description"
                    | "shape",
                    ..,
                ] if command.children().is_empty() => {}
                _ => return None,
            }
        }
        let class = Class {
            name: name.into(),
            matches,
            action,
            lines,
        };
        if name == "class-default" {
            if default.replace(class).is_some() {
                return None;
            }
        } else {
            classes.push(class);
        }
    }
    classes.extend(default);
    (!classes.is_empty()).then_some(classes)
}

impl Policies {
    pub(crate) fn read(doc: &Document) -> Self {
        let mut maps = BTreeMap::new();
        let mut policies = Vec::new();
        for row in doc.root.children() {
            let words: Vec<_> = row.key.split_whitespace().collect();
            let definition = match words.as_slice() {
                ["class-map", name] | ["class-map", "type", "qos", name] => Some((*name, false)),
                ["class-map", kind @ ("match-any" | "match-all"), name]
                | [
                    "class-map",
                    "type",
                    "qos",
                    kind @ ("match-any" | "match-all"),
                    name,
                ] => Some((*name, *kind == "match-any")),
                ["policy-map", name]
                | ["policy-map", "match-first", name]
                | ["policy-map", "type", "qos", name]
                | ["policy-map", "type", "qos", "match-first", name] => {
                    policies.push((*name, row));
                    None
                }
                _ => None,
            };
            if let Some((name, any)) = definition {
                maps.entry(name)
                    .and_modify(|previous| *previous = None)
                    .or_insert(Some((row, any)));
            }
        }
        let mut result = Self::default();
        for (name, row) in policies {
            result
                .0
                .entry(name.into())
                .and_modify(|previous| *previous = None)
                .or_insert_with(|| policy(row, &maps));
        }
        result
    }

    pub(super) fn lower(&self, l: &L, name: &str, attachment: QosNotEvaluated) -> MarkingPolicy {
        let mut class_maps = Vec::new();
        let classes = self.0.get(name).and_then(Option::as_ref).map(|classes| {
            classes
                .iter()
                .map(|class| {
                    if class.name != "class-default" {
                        class_maps
                            .push(ObjectId::new(format!("{}:class-map:{}", l.dev, class.name)));
                    }
                    let mut rule = Rule::new(&class.name, class.matches.clone(), class.action);
                    rule.spans
                        .extend(class.lines.iter().map(|line| l.span(*line)));
                    rule
                })
                .collect()
        });
        MarkingPolicy {
            attachment,
            classes,
            class_maps,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_core::{Header, MatchClass, PROTO_UDP};

    #[test]
    fn typed_qos_and_ordinary_class_maps_use_the_same_six_bit_domain() {
        for suffix in ["", " type qos"] {
            let text = format!(
                "class-map{suffix} match-all critical
  match dscp 46 7 11 63
  match precedence 5 7
policy-map{suffix} in
  class{suffix} critical
    set dscp af31
  class{suffix} class-default
    set dscp 8
"
            );
            let policies = Policies::read(&crate::read_indented(&text));
            let classes = policies.0["in"].as_ref().unwrap();
            assert_eq!(classes.len(), 2);
            for code in 0..64 {
                let packet = Header::request(
                    "192.0.2.1".parse().unwrap(),
                    "192.0.2.2".parse().unwrap(),
                    PROTO_UDP,
                )
                .with_dscp(code);
                let found = classes
                    .iter()
                    .find(|class| class.matches.classify(&packet) == MatchClass::Match)
                    .expect("one active class");
                let expected = if matches!(code, 46 | 63) { 26 } else { 8 };
                assert_eq!(found.action, Mark::Dscp(expected), "{code}");
            }
        }
    }

    #[test]
    fn a_duplicate_policy_definition_does_not_replace_the_earlier_mark() {
        for (first, last) in [("ef", "0"), ("0", "ef")] {
            let text = format!(
                "policy-map RX\n class class-default\n  set dscp {first}\npolicy-map RX\n class class-default\n  set dscp {last}\n"
            );
            let policies = Policies::read(&crate::read_indented(&text));
            assert!(policies.0["RX"].is_none());
        }
    }
}
