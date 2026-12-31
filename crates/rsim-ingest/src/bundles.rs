//! The member state of the port channels of `show port-channel summary`
//! (NX-OS) and `show etherchannel summary` (IOS-XE), and of the bundles of
//! `show bundle` (IOS-XR), in the section `bundle_members`, after HST
//! `cisco_common.parse_mtu`.

use std::collections::{BTreeMap, BTreeSet};

use rsim_core::SourceSpan;

use crate::names::Names;

/// The form of the answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// `show port-channel summary` and `show etherchannel summary`: a line
    /// `<group> Po<n>(<flags>) ...` with the members as `<port>(<flag>)`.
    Summary,
    /// `show bundle`: a line `Bundle-Ether<n>`, a line `Status: <state>`
    /// and a line `<port> Local <state> ...` for each member.
    Bundle,
}

/// The answer form and the member states of a vendor.
#[derive(Clone, Copy, Debug)]
pub struct Rules {
    pub form: Form,
    /// The flag or the state of a member that forwards.
    pub bundled: &'static str,
    /// The flags or the states that the reader knows.
    pub known: &'static [&'static str],
}

/// A member port in the answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    /// The config name of the port channel or the bundle.
    pub aggregate: String,
    /// The flag or the state word of the member.
    pub status: String,
    /// True for a member that forwards in an aggregate that is up, false for
    /// a known state of a member that does not, and `None` for a state word
    /// that the reader does not know or a member of an aggregate whose state
    /// the answer does not give.
    pub bundled: Option<bool>,
}

/// Evidence for the whole section and each aggregate. An incomplete list can
/// still establish that a particular member was active.
#[derive(Clone, Debug, Default)]
pub struct Coverage {
    pub incomplete: bool,
    pub groups: BTreeMap<String, Group>,
    pub counts: Vec<SourceSpan>,
}

#[derive(Clone, Debug, Default)]
pub struct Group {
    pub up: Option<bool>,
    pub active: Option<usize>,
    pub spans: Vec<SourceSpan>,
    pub conflict: bool,
}

pub(crate) type Members = Result<BTreeMap<String, Member>, String>;

/// A reader that needs a complete list must not consume a partial table.
pub fn read(text: &str, rules: &Rules, names: &Names) -> Result<BTreeMap<String, Member>, String> {
    let (members, coverage) = observe(text, "bundle_members", rules, names);
    if coverage.incomplete {
        return Err("incomplete bundle member list".into());
    }
    members
}

fn summary_up(flags: &str) -> Option<bool> {
    if !flags.chars().all(|c| "SRUDM".contains(c)) || (flags.contains('S') && flags.contains('R')) {
        return None;
    }
    match (flags.contains('U'), flags.contains(['D', 'M'])) {
        (true, false) => Some(true),
        (false, true) => Some(false),
        _ => None,
    }
}

/// Keep the original line of each state, including malformed entries. Use
/// distinct group names for coverage and distinct member names for counts.
pub(crate) fn observe(text: &str, file: &str, rules: &Rules, names: &Names) -> (Members, Coverage) {
    let mut coverage = Coverage::default();
    let mut out = BTreeMap::new();
    let mut aggregate: Option<String> = None;
    let mut heading = false;
    let mut counts = [None; 2];
    let mut statuses = BTreeSet::new();
    for (index, line) in text.lines().enumerate() {
        let span = SourceSpan::line(file, u32::try_from(index + 1).unwrap_or(u32::MAX));
        let t = line.trim();
        if t.starts_with('%') {
            coverage.counts.push(span);
            return (Err("the answer is an error".into()), coverage);
        }
        let mut start = None;
        let found = match rules.form {
            Form::Bundle => {
                if let Some(n) = t
                    .strip_prefix("Bundle-Ether")
                    .map(str::trim_start)
                    .filter(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
                {
                    start = Some((format!("Bundle-Ether{n}"), None));
                } else if t.starts_with("Bundle-") {
                    aggregate = None;
                }
                let words: Vec<_> = t.split_whitespace().collect();
                match words.as_slice() {
                    [port, "Local", state, ..] if xr_member_name(port) => {
                        let status = state
                            .chars()
                            .take_while(|c| c.is_alphanumeric() || *c == '_')
                            .collect();
                        vec![((*port).to_string(), status)]
                    }
                    _ => Vec::new(),
                }
            }
            Form::Summary => {
                if let Some((kind, value)) = t.split_once(':')
                    && let Some(n) = ["Number of channel-groups in use", "Number of aggregators"]
                        .iter()
                        .position(|k| kind.trim() == *k)
                {
                    let count = value.trim().parse::<usize>().ok();
                    coverage.incomplete |=
                        count.is_none() || counts[n].is_some_and(|c| Some(c) != count);
                    counts[n] = count;
                    coverage.counts.push(span);
                    continue;
                }
                if t.starts_with("Group") && t.contains("Port-") && t.contains("Ports") {
                    heading = true;
                }
                let mut rest = line;
                if let Some((agg, flags, after)) = summary_head(line) {
                    start = Some((names.resolve(agg), summary_up(flags)));
                    rest = after;
                } else if t.starts_with(|c: char| c.is_ascii_digit()) {
                    coverage.incomplete = true;
                    aggregate = None;
                } else if !t.is_empty() && !line.starts_with(char::is_whitespace) {
                    aggregate = None;
                }
                summary_members(rest)
            }
        };
        if let Some((name, up)) = start {
            let group = coverage.groups.entry(name.clone()).or_default();
            if !group.spans.is_empty() && group.up != up {
                group.conflict = true;
            }
            group.up = up;
            aggregate = Some(name);
        }
        let Some(agg) = &aggregate else { continue };
        let group = coverage.groups.get_mut(agg).expect("current group");
        if rules.form == Form::Bundle {
            if let Some(value) = t.strip_prefix("Status:") {
                let up = match value.trim() {
                    "Up" => Some(true),
                    "Down" => Some(false),
                    _ => None,
                };
                if !statuses.insert(agg.clone()) && up != group.up {
                    group.conflict = true;
                }
                group.up = up;
            } else if t.starts_with("Local links")
                && let Some((_, totals)) = t.split_once(':')
            {
                let counts = totals
                    .split('/')
                    .map(|s| s.trim().parse::<usize>())
                    .collect::<Result<Vec<_>, _>>();
                match counts.as_deref() {
                    Ok(&[active, standby, configured])
                        if active.saturating_add(standby) <= configured =>
                    {
                        if group.active.is_some_and(|n| n != active) {
                            group.conflict = true;
                        }
                        group.active = Some(active);
                    }
                    _ => coverage.incomplete = true,
                }
            } else if !t.starts_with("Bundle-")
                && !t.starts_with("Minimum active links")
                && found.is_empty()
            {
                continue;
            }
        }
        if !t.is_empty() {
            group.spans.push(span);
        }
        for (port, status) in found {
            coverage.incomplete |= status == "incomplete";
            let eligible = status == rules.bundled;
            let known = rules.known.contains(&status.as_str());
            let bundled = if known {
                group.up.map(|up| eligible && up)
            } else {
                None
            };
            out.entry(names.resolve(&port))
                .and_modify(|previous: &mut Member| {
                    if previous.aggregate != *agg
                        || previous.status != status
                        || previous.bundled != bundled
                    {
                        previous.bundled = None;
                        previous.status = "conflicting".into();
                        if previous.aggregate != *agg {
                            previous.aggregate.clear();
                        }
                    }
                })
                .or_insert(Member {
                    aggregate: agg.clone(),
                    bundled,
                    status,
                });
        }
    }
    let heads = coverage.groups.len();
    coverage.incomplete |= counts.into_iter().flatten().any(|n| n != heads);
    if heads == 0 && !(heading && counts == [Some(0), Some(0)]) {
        if coverage.counts.is_empty() && !text.is_empty() {
            coverage.counts.push(SourceSpan::line(file, 1));
        }
        return (Err("the answer has no port channel".into()), coverage);
    }
    for member in out.values_mut() {
        if coverage
            .groups
            .get(&member.aggregate)
            .is_some_and(|g| g.conflict)
        {
            member.bundled = None;
        }
    }
    (Ok(out), coverage)
}

/// A member-specific operational row can fill a missing negotiation
/// result. It cannot settle an explicit contradiction or count the same
/// cable twice. Each row is scoped to the current device and section set.
fn corroborate(
    members: &mut BTreeMap<String, Member>,
    coverage: &mut Coverage,
    aggregate: String,
    port: String,
    active: bool,
    span: SourceSpan,
) {
    let group = coverage.groups.entry(aggregate.clone()).or_default();
    group.spans.push(span);
    let status = if active { "P" } else { "D" };
    let evidence = Member {
        aggregate,
        status: status.into(),
        bundled: Some(active),
    };
    members
        .entry(port)
        .and_modify(|previous| {
            if previous.aggregate != evidence.aggregate
                || previous.bundled.is_some_and(|up| up != active)
                || previous.status == "conflicting"
                || group.up == Some(false) && active
            {
                previous.bundled = None;
                previous.status = "conflicting".into();
                if previous.aggregate != evidence.aggregate {
                    previous.aggregate.clear();
                }
            } else if previous.bundled.is_none() {
                previous.clone_from(&evidence);
            }
        })
        .or_insert(evidence);
}

/// Cisco IOS XE 17.14 show etherchannel detail gives the port state and
/// group on separate lines. NX-OS show port-channel database has a list
/// of bracketed states under each successful membership update.
pub(crate) fn detail(
    text: &str,
    file: &str,
    names: &Names,
    members: &mut BTreeMap<String, Member>,
    coverage: &mut Coverage,
) {
    if text.lines().any(|line| line.trim_start().starts_with('%')) {
        return;
    }
    let mut xe_port = None;
    let mut xe_state = None;
    let mut nx_group = None;
    let mut current = false;
    let mut listing = false;
    for (index, line) in text.lines().enumerate() {
        let n = u32::try_from(index + 1).unwrap_or(u32::MAX);
        let t = line.trim();
        if let Some(port) = t.strip_prefix("Port:") {
            xe_port = Some((names.resolve(port), n));
            xe_state = None;
        } else if let Some((key, value)) = t.split_once('=')
            && xe_port.is_some()
        {
            let words: Vec<_> = value.split_whitespace().collect();
            match key.trim() {
                "Port state" => {
                    xe_state = match words.first() {
                        Some(&"Up") if words.contains(&"In-Bndl") => Some(true),
                        Some(&"Down" | &"Suspended") => Some(false),
                        _ => None,
                    };
                }
                "Channel group" => {
                    if let Some((port, first)) = xe_port.take()
                        && let Some(up) = xe_state.take()
                        && let Some(id) = words.first().and_then(|id| id.parse::<u32>().ok())
                    {
                        let group = names.resolve(&format!("Po{id}"));
                        corroborate(
                            members,
                            coverage,
                            group,
                            port,
                            up,
                            SourceSpan::new(file, first, n),
                        );
                    }
                }
                _ => {}
            }
        } else if let Some(id) = t.strip_prefix("port-channel") {
            nx_group = id
                .trim()
                .parse::<u32>()
                .ok()
                .map(|id| (names.resolve(&format!("Po{id}")), n));
            current = false;
            listing = false;
        } else if t.starts_with("Last membership update") {
            current = t == "Last membership update is successful";
        } else if let Some((group, first)) = &nx_group
            && current
        {
            let row = if let Some(rest) = t.strip_prefix("Ports:") {
                listing = true;
                rest.trim()
            } else {
                t
            };
            if listing && let Some((port, fields)) = row.split_once('[') {
                let active = if fields.contains("[up]") {
                    true
                } else if fields.contains("[down]") || fields.contains("[suspended]") {
                    false
                } else {
                    continue;
                };
                corroborate(
                    members,
                    coverage,
                    group.clone(),
                    names.resolve(port),
                    active,
                    SourceSpan::new(file, *first, n),
                );
            }
        }
    }
}

/// The port channel, its flags and the rest of a line
/// `<group> Po<n>(<flags>) ...` of a port channel summary.
fn summary_head(line: &str) -> Option<(&str, &str, &str)> {
    let t = line.trim_start();
    let group_end = t.find(|c: char| !c.is_ascii_digit())?;
    if group_end == 0 {
        return None;
    }
    let after_group = &t[group_end..];
    let p = after_group.trim_start();
    if p.len() == after_group.len() || !p.starts_with("Po") {
        return None;
    }
    let open = p.find('(')?;
    let name = &p[..open];
    if name.len() == 2 || !name[2..].chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let close = open + p[open..].find(')')?;
    let flags = &p[open + 1..close];
    if flags.is_empty() || !flags.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return None;
    }
    Some((name, flags, &p[close + 1..]))
}

/// The `(port, flag)` pairs of a line of a port channel summary: a word of
/// word characters, `/`, `.` and `-`, followed by `(<flag>)`, where the
/// flag holds visible ASCII characters other than `(`. The port starts at
/// the first ASCII letter of the word and holds a digit after that letter.
fn summary_members(line: &str) -> Vec<(String, String)> {
    let word_char = |c: char| c.is_alphanumeric() || "_/.-".contains(c);
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(open) = rest.find('(') {
        let before = rest[..open].trim_end();
        let start = before
            .char_indices()
            .rev()
            .take_while(|(_, c)| word_char(*c))
            .last()
            .map_or(before.len(), |(i, _)| i);
        let word = &before[start..];
        let after = &rest[open + 1..];
        if let Some(first) = word.find(|c: char| c.is_ascii_alphabetic())
            && word[first + 1..].chars().any(|c| c.is_ascii_digit())
        {
            let status = after
                .split_once(')')
                .map(|(flag, _)| flag)
                .filter(|flag| {
                    !flag.is_empty() && flag.chars().all(|c| c.is_ascii_graphic() && c != '(')
                })
                .unwrap_or("incomplete");
            out.push((word[first..].to_string(), status.to_string()));
        }
        rest = &rest[open + 1..];
    }
    out
}

/// True when `token` has a digit after its first character, with only word
/// characters, `.` and `/` after that digit.
fn xr_member_name(token: &str) -> bool {
    for c in token.chars().skip(1).collect::<Vec<_>>().into_iter().rev() {
        if c.is_ascii_digit() {
            return true;
        }
        if !(c.is_alphanumeric() || "_./".contains(c)) {
            return false;
        }
    }
    false
}

/// Configuration and physical state after applying the named cable losses.
/// A live carrier alone cannot establish successful negotiation.
#[derive(Default)]
pub(crate) struct Port {
    pub shut: bool,
    pub oper: Option<bool>,
    pub span: Option<SourceSpan>,
    pub minimum: Option<u32>,
}

#[derive(Default)]
pub(crate) struct Selection {
    pub uncertain: BTreeMap<String, String>,
    /// Survivor bounds admit both an operational group and a withdrawal.
    /// Conflicts and unsupported administrative states are separate.
    conditional: BTreeSet<String>,
    pub down: BTreeSet<String>,
    spans: BTreeMap<String, Vec<SourceSpan>>,
}

#[derive(Default)]
struct Count {
    definite: usize,
    possible: usize,
}

/// Apply a total reported for the original group to the survivors. The
/// members lost can have accounted for any part of their own interval.
fn constrain(remaining: &mut Count, lost: &Count, active: usize) -> bool {
    if active < remaining.definite + lost.definite || active > remaining.possible + lost.possible {
        return false;
    }
    remaining.definite = remaining.definite.max(active.saturating_sub(lost.possible));
    remaining.possible = remaining.possible.min(active - lost.definite);
    true
}

pub(crate) fn select(
    channel: &BTreeMap<String, String>,
    members: Option<&Members>,
    coverage: &Coverage,
    port: impl Fn(&str) -> Port,
) -> Selection {
    let mut result = Selection::default();
    let mut groups = BTreeMap::<&str, Vec<&str>>::new();
    for (name, aggregate) in channel {
        groups.entry(aggregate).or_default().push(name);
    }
    for (name, ports) in groups {
        let interface = port(name);
        if interface.shut {
            result.down.insert(name.into());
            continue;
        }
        let required = interface.minimum.unwrap_or(1) as usize;
        let group = coverage.groups.get(name);
        let mut spans = group.map(|g| g.spans.clone()).unwrap_or_default();
        spans.extend_from_slice(&coverage.counts);
        spans.extend(interface.span);
        let mut lost = Count::default();
        let mut remaining = Count::default();
        let mut why = None;
        let mut changed = false;
        let configured = ports.len();
        let mut disabled = 0;
        for member in ports {
            let state = port(member);
            spans.extend(state.span);
            let row = members.and_then(|m| m.as_ref().ok()?.get(member));
            let eligible = match row {
                Some(r) if !r.aggregate.is_empty() && !r.aggregate.eq_ignore_ascii_case(name) => {
                    Some(false)
                }
                Some(r) => r.bundled,
                None => None,
            };
            disabled += usize::from(state.shut);
            let count = if state.shut || state.oper == Some(false) {
                changed |= state.shut && state.oper != Some(false);
                &mut lost
            } else {
                if eligible.is_none() {
                    why.get_or_insert_with(|| match (members, row) {
                        (Some(Err(e)), _) => format!("section bundle_members not read: {e}"),
                        (_, Some(r)) => format!("member state {} of {member} not known", r.status),
                        _ => format!("no member state of {member} in section bundle_members"),
                    });
                }
                &mut remaining
            };
            count.definite += usize::from(eligible == Some(true));
            count.possible += usize::from(eligible != Some(false));
        }
        let up = group.and_then(|g| g.up);
        // An observed up aggregate with too few eligible members is a
        // contradiction in the base. A subsequent administrative cut can
        // still prove withdrawal independently of every conflicting flag.
        if configured - disabled < required {
            result.down.insert(name.to_string());
            result.spans.insert(name.to_string(), spans);
            continue;
        }
        let conflict = (!changed && up == Some(true) && remaining.possible < required)
            || group.is_some_and(|g| g.conflict)
            || up.zip(interface.oper).is_some_and(|(a, b)| a != b)
            || group
                .and_then(|g| g.active)
                .is_some_and(|n| !constrain(&mut remaining, &lost, n));
        let reason = if conflict {
            Some(format!("{name}: conflicting bundle and interface states"))
        } else if remaining.possible < required {
            result.down.insert(name.to_string());
            None
        } else if remaining.definite >= required
            || (!changed && up == Some(true) && interface.oper == Some(true))
            || (!changed && members.is_none())
        {
            None
        } else {
            let cause = why.unwrap_or_else(|| format!("{name}: bundle state not known"));
            Some(format!(
                "{cause}, {} to {} active members of {name}, {required} required",
                remaining.definite, remaining.possible
            ))
        };
        if let Some(why) = reason {
            if changed
                && !conflict
                && remaining.definite < required
                && remaining.possible >= required
            {
                result.conditional.insert(name.to_string());
            }
            result.uncertain.insert(name.to_string(), why);
        }
        result.spans.insert(name.to_string(), spans);
    }
    result
}

impl Selection {
    /// Recompute recursive resolution without the uncertain interface.
    /// An inactive candidate may miss only when every covering route
    /// disappears, including less specific routes and backup candidates.
    /// Keep a dynamic routing change separate from this local proof.
    pub fn withdrawals(
        &self,
        pass: &crate::scenario::Pass,
        vrf: &str,
        candidates: &[rsim_routing::Candidate],
        rules: rsim_routing::DefaultRules,
        platform: rsim_routing::Platform,
    ) -> Withdrawals {
        use rsim_functions::RouteKind;
        let mut out = Withdrawals::default();
        let crate::scenario::Pass::Scenario(edit) = pass else {
            return out;
        };
        let Some(base) = edit.base.get(vrf) else {
            return out;
        };
        if self.conditional.is_empty() {
            return out;
        }
        let complex: BTreeSet<rsim_core::Prefix> = candidates
            .iter()
            .filter(|c| {
                matches!(c.route.kind, RouteKind::Learned(_))
                    || c.route.unknown_reason().is_some()
                    || c.route.next_hops().len() > 1
            })
            .map(|c| c.prefix)
            .collect();
        let has_covering = |p: rsim_core::Prefix, check: &dyn Fn(rsim_core::Prefix) -> bool| {
            let addr = p.addr();
            (0..=p.len())
                .rev()
                .any(|len| check(rsim_core::Prefix::new(addr, len)))
        };
        for port in &self.conditional {
            let on_link = |iface: &str| {
                iface == port || iface.strip_prefix(port).is_some_and(|s| s.starts_with('.'))
            };
            if !candidates.iter().any(|c| {
                c.route
                    .next_hops()
                    .iter()
                    .any(|h| on_link(h.interface.as_str()))
            }) {
                continue;
            }
            let surviving = candidates
                .iter()
                .filter(|c| {
                    !c.route
                        .next_hops()
                        .iter()
                        .any(|h| on_link(h.interface.as_str()))
                })
                .cloned()
                .collect();
            let other = rsim_routing::install::install_with_profile(surviving, rules, platform);
            for entry in base.collected.ordered() {
                let p = entry.prefix;
                let [hop] = entry.group.next_hops.as_slice() else {
                    continue;
                };
                if !on_link(hop.interface.as_str())
                    || !matches!(entry.kind, RouteKind::Connected | RouteKind::Static)
                    || has_covering(p, &|q| complex.contains(&q))
                    || has_covering(p, &|q| base.backups.contains_key(&q))
                    || has_covering(p, &|q| other.get_ref(&q).is_some())
                {
                    continue;
                }
                out.0.insert(p, hop.interface.clone());
            }
        }
        out
    }

    /// Each VRF can request this projection. An SVI has one carrier
    /// decision across address families, including all its evidence.
    pub(crate) fn attach_svis(&mut self, pass: &crate::scenario::Pass) {
        let crate::scenario::Pass::Scenario(change) = pass else {
            return;
        };
        for (name, carrier) in change.stp.carriers() {
            if !self.uncertain.contains_key(name) {
                self.uncertain.insert(
                    name.clone(),
                    format!("{name} autostate depends on {}", carrier.reasons.join(", ")),
                );
                self.spans.insert(name.clone(), carrier.spans.clone());
            }
        }
    }

    pub fn spans(&self, name: &str) -> &[SourceSpan] {
        let base = name.split_once('.').map_or(name, |p| p.0);
        self.spans.get(base).map_or(&[], Vec::as_slice)
    }

    /// The local /32 or /128 has no next hop. Reapply the same eligibility
    /// constraint to that prefix after the scenario guard selects its FIB.
    pub fn apply(
        &self,
        table: &mut rsim_functions::Fib,
        pass: &crate::scenario::Pass,
        locals: &[(rsim_core::Prefix, &str, SourceSpan)],
        withdrawals: &Withdrawals,
    ) {
        use rsim_functions::{Route, RouteKind};
        let sc = match pass {
            crate::scenario::Pass::Scenario(s) => Some(s),
            _ => None,
        };
        if self.uncertain.is_empty() && sc.is_none_or(|s| s.uncertain.is_empty()) {
            return;
        }
        let doubt = |name: &str| {
            if let Some(reason) = reason(&self.uncertain, name) {
                Some(reason.as_str())
            } else if sc.is_some_and(|s| crate::scenario::is_down(&s.uncertain, name)) {
                Some(crate::scenario::CHANNEL_NOT_KNOWN)
            } else {
                None
            }
        };
        let unknown = |name: &str, why: &str, kind, mut spans: Vec<SourceSpan>| {
            spans.extend_from_slice(self.spans(name));
            if let Some(s) = sc {
                spans.extend_from_slice(&s.spans);
            }
            Route::unknown_with(kind, rsim_core::ReasonCode::NotCollected, why, spans)
        };
        for (prefix, name, span) in locals {
            if let Some(why) = doubt(name) {
                table.insert(
                    *prefix,
                    unknown(name, why, RouteKind::Local, vec![span.clone()]),
                );
            }
        }
        // Retain distinct forwarding alternatives. A route with multiple
        // hops meets the same gate on the affected interface only.
        for (prefix, route) in table.entries() {
            if let [hop] = route.next_hops()
                && let Some(why) = doubt(hop.interface.as_str())
            {
                if withdrawals.0.get(&prefix) == Some(&hop.interface)
                    && !route.has_discard()
                    && route.selection().is_none()
                    && matches!(route.kind, RouteKind::Connected | RouteKind::Static)
                {
                    let mut conditional = route.clone().with_withdrawal(why);
                    conditional
                        .spans
                        .extend_from_slice(self.spans(hop.interface.as_str()));
                    if let Some(s) = sc {
                        conditional.spans.extend_from_slice(&s.spans);
                    }
                    let flag = table.guard(&prefix);
                    table.insert(prefix, conditional);
                    if let Some(flag) = flag {
                        table.set_guard(&prefix, flag);
                    }
                    continue;
                }
                table.insert(
                    prefix,
                    unknown(hop.interface.as_str(), why, route.kind, route.spans.clone()),
                );
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct Withdrawals(BTreeMap<rsim_core::Prefix, rsim_core::InterfaceId>);

/// The reason of each port channel or bundle of `channel`, the port channel
/// of each member port of the config, whose state `members` does not give:
/// each port channel of `channel` when the answer is not read, and the port
/// channel of each member whose state the reader does not know. The keys
/// are the names of the port channels in `channel`. The first member in the
/// order of the ports gives the reason.
pub fn unknown(
    channel: &BTreeMap<String, String>,
    members: &Result<BTreeMap<String, Member>, String>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (port, ch) in channel {
        let why = match members {
            Err(e) => format!("section bundle_members not read: {e}"),
            Ok(m) => match m.get(port) {
                Some(Member {
                    aggregate,
                    status,
                    bundled: None,
                }) if aggregate.is_empty() || aggregate.eq_ignore_ascii_case(ch) => {
                    format!("member state {status} of {port} not known")
                }
                Some(_) => continue,
                None => format!("no member state of {port} in section bundle_members"),
            },
        };
        out.entry(ch.clone()).or_insert(why);
    }
    out
}

/// The reason of [`unknown`] in `unknown` for the interface `name`, or for
/// the parent port of the sub-interface `name`, with case ignored.
pub fn reason<'a>(unknown: &'a BTreeMap<String, String>, name: &str) -> Option<&'a String> {
    let port = name.split_once('.').map_or(name, |x| x.0);
    unknown
        .iter()
        .find(|(ch, _)| ch.eq_ignore_ascii_case(port))
        .map(|(_, why)| why)
}

/// Only a definitely inactive member leaves the possible member map.
/// A missing or unreadable token cannot sever the physical connection.
/// Gives a note for each removed member and for each member
/// whose state the reader does not know. An answer that is not read keeps
/// `channel` and gives 1 note when `channel` is not empty.
pub fn keep_bundled(
    channel: &mut BTreeMap<String, String>,
    members: &Result<BTreeMap<String, Member>, String>,
) -> Vec<String> {
    let members = match members {
        Ok(m) => m,
        Err(_) if channel.is_empty() => return Vec::new(),
        Err(e) => {
            return vec![format!(
                "section bundle_members not read: {e}, the members of the config stay in their port channels"
            )];
        }
    };
    let mut notes = Vec::new();
    channel.retain(|port, ch| match members.get(port) {
        Some(m) if !m.aggregate.is_empty() && !m.aggregate.eq_ignore_ascii_case(ch) => {
            notes.push(format!(
                "{port}: a member of {} in the section bundle_members, a member of {ch} in the config, not in the port channel",
                m.aggregate
            ));
            false
        }
        Some(Member {
            bundled: Some(true),
            ..
        }) => true,
        Some(Member {
            bundled: None,
            status,
            ..
        }) => {
            notes.push(format!(
                "{port}: member state {status} of {ch} not known, in the port channel"
            ));
            true
        }
        Some(Member { status, .. }) => {
            notes.push(format!(
                "{port}: member state {status} of {ch}, not in the port channel"
            ));
            false
        }
        None => {
            notes.push(format!(
                "{port}: no member state of {ch} in section bundle_members"
            ));
            true
        }
    });
    notes
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUMMARY: Rules = crate::nxos::profile::BUNDLE;
    const BUNDLE: Rules = crate::iosxr::profile::BUNDLE;

    #[test]
    fn a_member_of_a_port_channel_summary_is_bundled_with_the_flag_p_in_a_channel_that_is_up() {
        let text = "\
Group Port-       Type     Protocol  Member Ports
      Channel
--------------------------------------------------------------------------------
10    Po10(SU)    Eth      LACP      Eth1/1(P)    Eth1/2(s)
                                     Eth1/3(P)
20    Po20(SD)    Eth      LACP      Eth1/4(D)
";
        let m = read(text, &SUMMARY, &Names::default()).unwrap();
        let bundled: Vec<(&str, Option<bool>)> =
            m.iter().map(|(p, m)| (p.as_str(), m.bundled)).collect();
        assert_eq!(
            bundled,
            [
                ("Eth1/1", Some(true)),
                ("Eth1/2", Some(false)),
                ("Eth1/3", Some(true)),
                ("Eth1/4", Some(false)),
            ]
        );
        assert_eq!(m["Eth1/3"].aggregate, "Po10");
    }

    #[test]
    fn a_member_of_show_bundle_is_bundled_when_active_in_a_bundle_that_is_up() {
        let text = "\
Bundle-Ether1
  Status:                                    Up
  Port                  Device           State        Port ID         B/W, kbps
  --------------------  ---------------  -----------  --------------  ----------
  Gi0/0/0/0             Local            Active       0x8000, 0x0001     1000000
  Gi0/0/0/1             Local            Standby      0x8000, 0x0002     1000000
  Gi0/0/0/2             Local            Waiting      0x8000, 0x0003     1000000
Bundle-Ether2
  Status:                                    Down
  Gi0/0/0/3             Local            Active       0x8000, 0x0004     1000000
";
        let m = read(text, &BUNDLE, &Names::default()).unwrap();
        assert_eq!(m["Gi0/0/0/0"].bundled, Some(true));
        assert_eq!(m["Gi0/0/0/1"].bundled, Some(false));
        assert_eq!(m["Gi0/0/0/2"].bundled, None);
        assert_eq!(m["Gi0/0/0/3"].bundled, Some(false));
        assert_eq!(m["Gi0/0/0/3"].aggregate, "Bundle-Ether2");
    }

    #[test]
    fn a_member_of_show_bundle_with_no_status_line_has_a_state_that_is_not_known() {
        let text = "\
Bundle-Ether1
  Port                  Device           State        Port ID         B/W, kbps
  Gi0/0/0/0             Local            Active       0x8000, 0x0001     1000000
  Gi0/0/0/1             Local            Standby      0x8000, 0x0002     1000000
";
        let m = read(text, &BUNDLE, &Names::default()).unwrap();
        assert_eq!(m["Gi0/0/0/0"].bundled, None);
        assert_eq!(m["Gi0/0/0/1"].bundled, None);
    }

    #[test]
    fn a_member_flag_with_a_sign_or_the_standalone_flag_has_a_state_that_is_not_known() {
        let text = "\
10    Po10(SU)    Eth      LACP      Eth1/1(P*)   Eth1/2(I-)   Eth1/3(I)
                                     Eth1/4(P)
";
        let m = read(text, &SUMMARY, &Names::default()).unwrap();
        let state = |p: &str| m.get(p).map(|x| (x.status.as_str(), x.bundled));
        assert_eq!(state("Eth1/1"), Some(("P*", None)));
        assert_eq!(state("Eth1/2"), Some(("I-", None)));
        assert_eq!(state("Eth1/3"), Some(("I", None)));
        assert_eq!(state("Eth1/4"), Some(("P", Some(true))));
    }

    #[test]
    fn the_channel_retains_possible_members_and_excludes_inactive_ones() {
        let mut channel = BTreeMap::from([
            ("a".to_string(), "Po1".to_string()),
            ("b".to_string(), "Po1".to_string()),
            ("c".to_string(), "Po1".to_string()),
            ("d".to_string(), "Po1".to_string()),
        ]);
        let member = |bundled| Member {
            aggregate: "Po1".into(),
            status: "x".into(),
            bundled,
        };
        let members = BTreeMap::from([
            ("a".to_string(), member(Some(true))),
            ("b".to_string(), member(Some(false))),
            ("c".to_string(), member(None)),
        ]);
        let notes = keep_bundled(&mut channel, &Ok(members));
        assert_eq!(channel.keys().collect::<Vec<_>>(), ["a", "c", "d"]);
        assert_eq!(notes.len(), 3);
    }

    #[test]
    fn a_port_channel_with_a_member_state_that_is_not_known_or_no_answer_is_unknown() {
        let channel = BTreeMap::from([
            ("a".to_string(), "Po1".to_string()),
            ("b".to_string(), "Po1".to_string()),
            ("c".to_string(), "Po2".to_string()),
        ]);
        let member = |status: &str, bundled| Member {
            aggregate: "Po1".into(),
            status: status.into(),
            bundled,
        };
        let members = BTreeMap::from([
            ("a".to_string(), member("P", Some(true))),
            ("b".to_string(), member("I", None)),
        ]);
        assert_eq!(
            unknown(&channel, &Ok(members)),
            BTreeMap::from([
                (
                    "Po1".to_string(),
                    "member state I of b not known".to_string()
                ),
                (
                    "Po2".to_string(),
                    "no member state of c in section bundle_members".to_string()
                ),
            ])
        );
        let all = unknown(&channel, &Err("the answer is an error".into()));
        assert_eq!(all.keys().collect::<Vec<_>>(), ["Po1", "Po2"]);
        assert_eq!(
            reason(&all, "po2.10").map(String::as_str),
            Some("section bundle_members not read: the answer is an error")
        );
    }

    #[test]
    fn only_a_proved_empty_channel_table_has_no_rows() {
        let header = "Group  Port-channel  Protocol    Ports";
        let names = Names::default();
        for (count, rows, valid) in [
            ("0", "", true),
            ("1", "", false),
            ("x", "", false),
            ("0", "1 Po1(SU) LACP Gi1(P)", false),
            ("1", "1 Po1(SU) LACP Gi1(P)", true),
            ("2", "1 Po1(SU) LACP Gi1(P)", false),
            ("2", "1 Po1(SU) LACP Gi1(P)\n1 Po1(SU) LACP Gi1(P)", false),
        ] {
            let text = format!(
                "Number of channel-groups in use: {count}\nNumber of aggregators: {count}\n{header}\n{rows}"
            );
            assert_eq!(read(&text, &SUMMARY, &names).is_ok(), valid, "{text}");
            let (members, coverage) = observe(&text, "switch/bundle_members", &SUMMARY, &names);
            if !rows.is_empty() {
                assert_eq!(members.unwrap()["Gi1"].bundled, Some(true));
                assert_eq!(coverage.incomplete, !valid);
                assert_eq!(coverage.groups["Po1"].spans[0].first_line, 4);
            }
        }
        for text in [
            header,
            "Tue Nov 17 10:00:00.000 UTC",
            "Number of channel-groups in use: 0",
        ] {
            assert!(read(text, &SUMMARY, &names).is_err());
        }
    }

    #[test]
    fn a_missing_flag_or_repeated_row_is_not_a_second_active_member() {
        let channel = BTreeMap::from([("Gi1".into(), "Po1".into()), ("Gi2".into(), "Po1".into())]);
        for token in ["Gi2(x)", "Gi2(", "Gi2(P) Gi2(D)", "Gi2(D) Gi2(P)", ""] {
            let text = format!("1 Po1(SU) LACP Gi1 (P) {token}");
            let (members, coverage) =
                observe(&text, "switch/bundle_members", &SUMMARY, &Names::default());
            for (loss, minimum, down, unknown) in [
                (false, 1, false, false),
                (true, 1, false, true),
                (true, 2, true, false),
            ] {
                let selection = select(&channel, Some(&members), &coverage, |name| Port {
                    shut: loss && name == "Gi1",
                    minimum: Some(minimum),
                    ..Port::default()
                });
                assert_eq!(selection.down.contains("Po1"), down, "{text}");
                assert_eq!(selection.uncertain.contains_key("Po1"), unknown, "{text}");
                assert_eq!(
                    selection.spans("Po1.5"),
                    [SourceSpan::line("switch/bundle_members", 1)]
                );
            }
        }
    }

    #[test]
    fn a_reported_active_total_limits_the_surviving_count() {
        let channel = BTreeMap::from([
            ("Gi1".into(), "Bundle-Ether1".into()),
            ("Gi2".into(), "Bundle-Ether1".into()),
        ]);
        for (active, down, unknown) in [(1, true, false), (2, false, false), (0, false, true)] {
            let text = format!(
                "Bundle-Ether1\n  Status: Up\n  Local links <active/standby/configured>: {active} / 0 / 2\n  Gi1 Local Active\n  Gi2 Local Missing"
            );
            let (members, coverage) =
                observe(&text, "r/bundle_members", &BUNDLE, &Names::default());
            let selection = select(&channel, Some(&members), &coverage, |name| Port {
                shut: name == "Gi1",
                ..Port::default()
            });
            assert_eq!(selection.down.contains("Bundle-Ether1"), down);
            assert_eq!(selection.uncertain.contains_key("Bundle-Ether1"), unknown);
        }
    }

    #[test]
    fn an_error_or_an_answer_with_no_port_channel_keeps_the_config_members() {
        let names = Names::default();
        for (text, form) in [
            ("% Invalid input detected at '^' marker.\n", BUNDLE),
            ("", BUNDLE),
            (
                "Flags:  D - Down        P - Up in port-channel (members)\n",
                SUMMARY,
            ),
        ] {
            let mut channel = BTreeMap::from([("a".to_string(), "Po1".to_string())]);
            let notes = keep_bundled(&mut channel, &read(text, &form, &names));
            assert_eq!(channel.len(), 1, "{text}");
            assert_eq!(notes.len(), 1, "{text}");
        }
        let mut empty = BTreeMap::new();
        assert!(keep_bundled(&mut empty, &read("", &SUMMARY, &names)).is_empty());
    }
}
