//! IPv4 interface policy observations. Keep the two sources separate. The
//! config determines the simulated forwarding path. An interface with a
//! different operational filter also checks the packets against that filter.
use std::collections::{BTreeMap, BTreeSet};

use rsim_core::{RulePredicate, SourceSpan};
use rsim_functions::{Rule, RuleAction, VendorProfile, policy::ObservedAcl};

use super::config::{Config, Lines, add_entry};
use super::state::{AclBindings, AclList, Binding, ObservedEntry, State};
use crate::estate::{EvidenceProblem, Validation};
use crate::nxos::{
    self,
    config::{Ace, Acl},
    lower::{L, icmp_type, ipv4, protocol_number, tcp_flag_alternatives},
    names::Names,
};
use crate::source::SourceFile;

fn number(index: usize) -> u32 {
    u32::try_from(index + 1).unwrap_or(u32::MAX)
}

fn list(name: &str, line: u32) -> Acl {
    Acl {
        name: name.into(),
        entries: Vec::new(),
        fragment_default: None,
        unreadable: Vec::new(),
        lines: Lines {
            first: line,
            last: line,
        },
    }
}

/// Preserve entry order and row errors. A template error on one line must
/// not discard the other lists. Route both grammars through add_entry.
pub(super) fn lists(
    bytes: &[u8],
    file: &str,
    no_filters: bool,
) -> Result<BTreeMap<String, AclList>, String> {
    #[cfg(test)]
    crate::iosxr::state::decode_counts::record(super::profile::PLATFORM, file);
    let mut out = BTreeMap::<String, AclList>::new();
    let mut current = None;
    for (i, line) in rsim_textfsm::split_lines(&String::from_utf8_lossy(bytes)).enumerate() {
        let span = SourceSpan::line(file, number(i));
        let words: Vec<_> = line.split_whitespace().collect();
        match words.as_slice() {
            [] | ["Load", "for", ..] | ["Time", "source", "is", ..] => continue,
            [
                kind @ ("Standard" | "Extended"),
                "IP",
                "access",
                "list",
                name,
            ] => {
                let l = out.entry((*name).into()).or_default();
                l.duplicate |= l.span.is_some();
                l.standard = *kind == "Standard";
                l.span = Some(span);
                current = Some(*name);
                continue;
            }
            _ => {}
        }
        let Some(name) = current else {
            return Err("unread IPv4 access list header".into());
        };
        let observed = out.get_mut(name).expect("current access list");
        let sequence = words.first().and_then(|n| n.parse::<u64>().ok());
        let mut row = ObservedEntry {
            sequence,
            ace: None,
            active: None,
            span,
        };
        if let [seq, action @ ("deny" | "permit"), rest @ ..] = words.as_slice()
            && let Some(n) = sequence
        {
            observed.entries.insert((n, (*action).into()));
            let mut acl = list(name, number(i));
            let mut body = Vec::new();
            let mut pos = 0;
            while pos < rest.len() {
                let word = rest[pos];
                match word {
                    "wildcard" if rest.get(pos + 1) == Some(&"bits") && observed.standard => {
                        pos += 1
                    }
                    "(active)" | "(inactive)" => row.active = Some(word == "(active)"),
                    "(tag"
                        if rest.get(pos + 1) == Some(&"=")
                            && rest.get(pos + 2).is_some_and(|s| s.ends_with(')')) =>
                    {
                        pos += 2
                    }
                    _ if word
                        .strip_prefix('(')
                        .is_some_and(|n| n.parse::<u64>().is_ok())
                        && matches!(rest.get(pos + 1), Some(&"matches)" | &"match)")) =>
                    {
                        pos += 1
                    }
                    _ => body.push(word.trim_end_matches(',')),
                }
                pos += 1;
            }
            let lines = acl.lines;
            if add_entry(&mut acl, Some(seq), action, &body, observed.standard, lines) {
                row.ace = acl.entries.pop();
            }
        }
        observed.ordered.push(row);
    }
    // An empty command reply alone does not establish that no interface
    // uses a list. A damaged header or a clock line alone is not empty.
    if out.is_empty() && !(bytes.is_empty() && no_filters) {
        return Err("no IPv4 access list header".into());
    }
    Ok(out)
}

/// A line of show ip interface describes one binding. An omitted line does
/// not remove a binding established by the running configuration.
pub(super) fn bindings(
    bytes: &[u8],
    file: &str,
    names: &Names,
    interfaces: Option<&BTreeMap<String, crate::iosxr::state::IfState>>,
    processing: &mut BTreeMap<String, super::state::Processing>,
) -> Result<(AclBindings, bool), String> {
    let mut out = AclBindings::new();
    let mut headers = BTreeSet::new();
    let mut disabled = BTreeSet::new();
    let mut clean = true;
    let mut current = None;
    for (index, line) in rsim_textfsm::split_lines(&String::from_utf8_lossy(bytes)).enumerate() {
        if line.trim_start().starts_with('%') || line.contains("--More--") {
            clean = false;
        }
        if !line.starts_with(char::is_whitespace) && !line.trim().is_empty() {
            current = line
                .split_once(" is ")
                .filter(|(_, body)| body.contains("line protocol is "))
                .map(|(i, _)| names.resolve(i));
            if let Some(interface) = &current {
                clean &= headers.insert(interface.clone());
            }
            continue;
        }
        let Some(interface) = current.as_ref() else {
            continue;
        };
        let words: Vec<_> = line.split_whitespace().collect();
        if words == ["Internet", "protocol", "processing", "disabled"] {
            processing
                .entry(interface.clone())
                .or_default()
                .disabled
                .get_or_insert_with(|| SourceSpan::line(file, number(index)));
            disabled.insert(interface.clone());
            continue;
        }
        if let ["Internet", "address", "is", address] = words.as_slice()
            && let Some((ip, len)) = address.split_once('/')
        {
            processing.entry(interface.clone()).or_default().address(
                ip,
                len,
                SourceSpan::line(file, number(index)),
            );
            continue;
        }
        let [
            dir @ ("Inbound" | "Outgoing"),
            "access",
            "list",
            "is",
            tail @ ..,
        ] = words.as_slice()
        else {
            continue;
        };
        let direction = if *dir == "Inbound" { "in" } else { "out" };
        let (name, conflict) = match tail {
            ["not", "set"] => (None, false),
            [name] => (Some((*name).to_string()), false),
            _ => (None, true),
        };
        let entry = Binding {
            name,
            span: SourceSpan::line(file, number(index)),
            conflict,
        };
        out.entry((interface.clone(), direction))
            .and_modify(|old| {
                old.conflict |= old.name != entry.name || conflict;
                old.span.last_line = number(index);
            })
            .or_insert(entry);
    }
    // Reconcile the complete inventory from show interfaces. Every
    // interface must explicitly disable IPv4 or report both directions.
    // Unused configured lists are still compared by name during lowering.
    let no_filters = clean
        && interfaces.is_some_and(|inventory| {
            !inventory.is_empty()
                && names.configured().all(|i| inventory.contains_key(i))
                && inventory.keys().eq(headers.iter())
                && inventory.keys().all(|name| {
                    ["in", "out"].into_iter().all(|dir| {
                        let row = out.get(&(name.clone(), dir));
                        if disabled.contains(name) {
                            row.is_none()
                        } else {
                            row.is_some_and(|b| b.name.is_none() && !b.conflict)
                        }
                    })
                })
        });
    if out.is_empty() && !no_filters {
        return Err("no IPv4 ACL binding rows".into());
    }
    Ok((out, no_filters))
}

fn icmp(value: &(String, Option<String>)) -> Option<(u8, Option<u8>)> {
    let (kind, code) = icmp_type(&value.0)?;
    Some((
        kind,
        match &value.1 {
            Some(text) => Some(text.parse().ok()?),
            None => code,
        },
    ))
}

fn same_flags(a: &Ace, b: &Ace) -> bool {
    if a.established == b.established && a.tcp_flags == b.tcp_flags {
        return true;
    }
    // A mix of established and explicit flags has no supported equivalence.
    if [a, b]
        .iter()
        .any(|e| e.established && !e.tcp_flags.is_empty())
    {
        return false;
    }
    let alternatives = |e| {
        let mut v = tcp_flag_alternatives(e);
        v.sort_unstable();
        v.dedup();
        v
    };
    alternatives(a) == alternatives(b)
}

fn differences(l: &L, cfg: &Ace, obs: &Ace) -> Vec<&'static str> {
    let mut fields = Vec::new();
    let mut compare = |different, field| {
        if different {
            fields.push(field)
        }
    };
    compare(cfg.seq != obs.seq, "sequence");
    compare(cfg.action != obs.action, "action");
    compare(
        protocol_number(&cfg.protocol) != protocol_number(&obs.protocol),
        "protocol",
    );
    for (a, b, field) in [
        (&cfg.source, &obs.source, "source address"),
        (&cfg.destination, &obs.destination, "destination address"),
    ] {
        compare(a != b && l.addr(a, 0) != l.addr(b, 0), field);
    }
    for (a, b, field) in [
        (&cfg.source_port, &obs.source_port, "source port"),
        (
            &cfg.destination_port,
            &obs.destination_port,
            "destination port",
        ),
    ] {
        let ranges = |p| {
            l.ports(p, 0).map(|opt| {
                opt.map(|mut ranges| {
                    ranges.sort_unstable();
                    ranges.dedup();
                    ranges
                })
            })
        };
        compare(a != b && ranges(a) != ranges(b), field);
    }
    compare(!same_flags(cfg, obs), "TCP flags");
    compare(cfg.fragments != obs.fragments, "fragments");
    compare(cfg.dscp != obs.dscp, "DSCP");
    compare(
        cfg.icmp != obs.icmp && cfg.icmp.as_ref().map(icmp) != obs.icmp.as_ref().map(icmp),
        "ICMP",
    );
    compare(cfg.unhandled != obs.unhandled, "match options");
    compare(cfg.other != obs.other, "unread options");
    fields
}

#[derive(Clone)]
struct Issue {
    rule: Option<u64>,
    fields: Vec<&'static str>,
    spans: Vec<SourceSpan>,
    unread: bool,
}

fn entries(l: &L, config: &Acl, standard: bool, observed: &AclList) -> Vec<Issue> {
    let mut issues = Vec::new();
    let span = observed.span.as_ref().expect("list header");
    if observed.ordered.is_empty() {
        issues.push(Issue {
            rule: None,
            fields: vec!["empty list header"],
            spans: vec![l.span(config.lines), span.clone()],
            unread: true,
        });
    }
    if observed.standard != standard || observed.duplicate {
        issues.push(Issue {
            rule: None,
            fields: vec![if observed.duplicate {
                "duplicate list"
            } else {
                "list type"
            }],
            spans: vec![l.span(config.lines), span.clone()],
            unread: observed.duplicate,
        });
    }
    let mut order: Vec<_> = observed.ordered.iter().collect();
    // Standard lists may print exact hosts before the wildcard groups.
    if standard {
        order.sort_by_key(|row| row.sequence);
    }
    let mut seen = BTreeSet::new();
    for index in 0..order.len().max(config.entries.len()) {
        let row = order.get(index).copied();
        let ace = config.entries.get(index);
        let mut unread = false;
        let mut fields = match (ace, row) {
            (Some(c), Some(r)) => match &r.ace {
                Some(observed) => {
                    let mut fields = differences(l, c, observed);
                    if !observed.other.is_empty() {
                        fields.push("unread predicate");
                        unread = true;
                    }
                    if r.active.is_some() {
                        fields.push("time range state");
                    }
                    fields
                }
                None => {
                    unread = true;
                    vec!["unread entry"]
                }
            },
            (None, Some(r)) if r.ace.is_none() => {
                unread = true;
                vec!["unread entry"]
            }
            _ => vec!["entry"],
        };
        if let Some(seq) = row.and_then(|r| r.sequence)
            && !seen.insert(seq)
        {
            fields.push("duplicate sequence");
            unread = true;
        }
        if fields.is_empty() {
            continue;
        }
        issues.push(Issue {
            rule: ace
                .and_then(|c| c.seq.parse().ok())
                .or_else(|| row.and_then(|r| r.sequence)),
            spans: vec![
                l.span(ace.map_or(config.lines, |c| c.lines)),
                row.map_or_else(|| span.clone(), |r| r.span.clone()),
            ],
            fields,
            unread,
        });
    }
    issues
}

fn observed_rules(
    device: &str,
    profile: &VendorProfile,
    shared: &nxos::Config,
    name: &str,
    observed: &AclList,
) -> Vec<Rule<RuleAction>> {
    let span = observed.span.as_ref().expect("observed header");
    let mut acl = list(name, span.first_line);
    let mut seen = BTreeSet::new();
    if observed.ordered.is_empty() {
        return vec![Rule::unhandled("empty list header", span.clone())];
    }
    if observed.duplicate {
        return vec![Rule::unhandled("duplicate observed list", span.clone())];
    }
    let mut entries: Vec<_> = observed.ordered.iter().collect();
    if observed.standard {
        entries.sort_by_key(|row| row.sequence);
    }
    for row in entries {
        if row.active == Some(false) {
            continue;
        }
        let Some(mut ace) = row.ace.clone() else {
            // Unknown entry order or match prevents evaluating the tail.
            // Retain every preceding decision.
            break;
        };
        if !seen.insert(ace.seq.clone()) {
            return vec![Rule::unhandled(
                "duplicate observed sequence",
                row.span.clone(),
            )];
        }
        if row.active == Some(true)
            && ace.unhandled.first().is_some_and(|s| s == "time-range")
            && ace.unhandled.len() >= 2
        {
            ace.unhandled.drain(..2);
        }
        acl.entries.push(ace);
    }
    let mut rules = Vec::new();
    if !acl.entries.is_empty() {
        let lines = acl.lines;
        let mut observed_config = nxos::Config {
            address_groups: shared.address_groups.clone(),
            ..Default::default()
        };
        observed_config.acls.insert(name.into(), acl);
        let mut reader = L::new(
            device,
            SourceFile::new(&span.file),
            profile,
            &observed_config,
        );
        rules = reader.observed_rules(name, lines);
    }
    if let Some(row) = observed.ordered.iter().find(|r| r.ace.is_none()) {
        rules.push(Rule::unhandled("unread observed entry", row.span.clone()));
    }
    rules
}

fn record(l: &mut L, name: &str, issue: &Issue, owner: Option<(&str, &'static str)>) {
    l.out.validation.push(Validation {
        device: l.dev.into(),
        section: if issue.fields.contains(&"binding") {
            "acl_bindings"
        } else {
            "acls"
        },
        object: name.into(),
        problem: EvidenceProblem::Acl {
            rule: issue.rule,
            interface: owner.map(|(i, _)| i.into()),
            direction: owner.map(|(_, d)| d),
            fields: issue.fields.clone(),
            unread: issue.unread,
        },
        spans: issue.spans.clone(),
    });
}

pub(super) fn check(
    l: &mut L,
    cfg: &Config,
    shared: &nxos::Config,
    st: &State,
    profile: &VendorProfile,
    file: SourceFile<'_>,
) {
    let lists = st.acls.as_ref().and_then(|s| s.as_ref().ok());
    let bindings = st.acl_bindings.as_ref().and_then(|s| s.as_ref().ok());
    if st.acls.is_none() && bindings.is_none() {
        return;
    }
    let base = file.first_line().file;
    let edited = |lines: Lines| file.span(lines.first, lines.last).file != base;
    let mut issues = BTreeMap::<&str, Vec<Issue>>::new();
    for (name, acl) in &shared.acls {
        if edited(acl.lines) {
            continue;
        }
        let rows = match lists.and_then(|m| m.get(name)) {
            Some(observed) => entries(l, acl, cfg.standard_acls.contains(name), observed),
            None if st.acls.is_some() => vec![Issue {
                rule: None,
                fields: vec!["list unavailable"],
                spans: vec![l.span(acl.lines)],
                unread: true,
            }],
            None => continue,
        };
        if !rows.is_empty() {
            let fields = rows
                .iter()
                .flat_map(|i| i.fields.iter().copied())
                .collect::<BTreeSet<_>>();
            l.note(format!(
                "ACL {name} differs in {}. The simulation uses the configuration.",
                fields.into_iter().collect::<Vec<_>>().join(", ")
            ));
            issues.insert(name, rows);
        }
    }
    if let Some(lists) = lists {
        for (name, obs) in lists {
            if !shared.acls.contains_key(name) && file.file() == base.as_ref() {
                issues.insert(
                    name,
                    vec![Issue {
                        rule: None,
                        fields: vec!["observed only"],
                        spans: obs.span.iter().cloned().collect(),
                        unread: false,
                    }],
                );
            }
        }
    }
    let mut bound = BTreeSet::new();
    for iface in &cfg.interfaces {
        for (dir, configured) in [("in", &iface.acl_in), ("out", &iface.acl_out)] {
            if configured.as_ref().is_some_and(|(name, lines)| {
                edited(*lines) || shared.acls.get(name).is_some_and(|acl| edited(acl.lines))
            }) {
                continue;
            }
            let key = (iface.name.clone(), dir);
            let binding = bindings.and_then(|rows| rows.get(&key));
            let configured_name = configured.as_ref().map(|(s, _)| s.as_str());
            let actual = binding.map_or(configured_name, |b| b.name.as_deref());
            let Some(name) = actual.or(configured_name) else {
                continue;
            };
            let mut rows = issues.get(name).cloned().unwrap_or_default();
            if let Some(b) = binding
                && (b.conflict || actual != configured_name)
            {
                let lines = configured.as_ref().map_or(iface.lines, |(_, lines)| *lines);
                rows.push(Issue {
                    rule: None,
                    fields: vec!["binding"],
                    spans: vec![l.span(lines), b.span.clone()],
                    unread: b.conflict,
                });
            }
            if rows.is_empty() {
                continue;
            }
            bound.insert(name);
            for row in &rows {
                record(l, name, row, Some((&iface.name, dir)));
            }
            let mut spans: Vec<_> = rows.iter().flat_map(|r| r.spans.iter().cloned()).collect();
            if let Some(b) = binding {
                spans.push(b.span.clone());
            }
            spans.sort();
            spans.dedup();
            let fields = rows
                .iter()
                .flat_map(|i| i.fields.iter().copied())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let rules = match actual.and_then(|n| lists?.get(n)) {
                Some(obs) if !binding.is_some_and(|b| b.conflict) => {
                    observed_rules(l.dev, profile, shared, name, obs)
                }
                _ if actual.is_none() && !binding.is_some_and(|b| b.conflict) => Vec::new(),
                _ => vec![Rule::unhandled(
                    "unavailable observed list",
                    spans[0].clone(),
                )],
            };
            l.observed_acls.insert(
                (iface.name.clone(), dir.into()),
                std::sync::Arc::new(ObservedAcl {
                    rule: if let [row] = rows.as_slice() {
                        row.rule
                    } else {
                        None
                    },
                    name: name.into(),
                    interface: iface.name.clone(),
                    direction: dir.into(),
                    rules,
                    default: if actual.is_some() {
                        profile.acl_default
                    } else {
                        RuleAction::Permit
                    },
                    family: RulePredicate::exact(ipv4()),
                    fields,
                    spans,
                }),
            );
        }
    }
    for (name, rows) in issues {
        if !bound.contains(name) {
            for row in &rows {
                record(l, name, row, None);
            }
        }
    }
}
