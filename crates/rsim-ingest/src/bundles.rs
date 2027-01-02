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
    /// The member's negotiated assignment, before checking the carrier
    /// and whether the aggregate can forward. A damaged aggregate flag
    /// cannot change an explicit inactive member into a possible one.
    pub bundled: Option<bool>,
}

impl Member {
    /// A negotiated spare is a real cable, but does not carry traffic
    /// until a selected member fails. Each profile must know the flag.
    pub(crate) fn standby(&self) -> bool {
        self.bundled == Some(false) && matches!(self.status.as_str(), "H" | "hot-sby" | "Standby")
    }
}

/// Evidence for the whole section and each aggregate. An incomplete list can
/// still establish that a particular member was active.
#[derive(Clone, Debug, Default)]
pub struct Coverage {
    pub incomplete: bool,
    pub groups: BTreeMap<String, Group>,
    pub counts: Vec<SourceSpan>,
    /// Original limits for a proposed change, separate from the report.
    pub(crate) prior: BTreeMap<String, Limits>,
    /// Evidence of a working aggregate at capture. This can establish
    /// the original floor, never the identity of a particular member.
    working: BTreeMap<String, SourceSpan>,
}

impl Coverage {
    pub(crate) fn working(&mut self, port: &str, span: &SourceSpan) {
        if port
            .get(.."port-channel".len())
            .is_some_and(|s| s.eq_ignore_ascii_case("port-channel"))
            || port.starts_with("Bundle-Ether")
        {
            self.working
                .entry(port.to_owned())
                .or_insert_with(|| span.clone());
        }
    }

    pub(crate) fn connected(
        &mut self,
        rib: &crate::iosxr::state::Section<crate::iosxr::state::Rib>,
    ) {
        if let Some(Ok(rib)) = rib {
            for path in &rib.paths {
                if !path.backup
                    && path.gateway.is_none()
                    && path.other_vrf.is_none()
                    && matches!(path.protocol.split_whitespace().next(), Some("C" | "L"))
                    && let Some(port) = &path.interface
                {
                    self.working(port, &path.span);
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Limits {
    minimum: Option<usize>,
    maximum: Option<usize>,
}

impl Limits {
    /// Compare the effective lines, including a deletion or a later undo.
    /// Vendor readers still decide whether the commands apply to this port.
    pub(crate) fn of(port: &crate::Stanza) -> Self {
        let mut limits = Self::default();
        for line in port.children() {
            let mut words = line.key.split_whitespace();
            let slot = match (words.next(), words.next()) {
                (Some("lacp"), Some("min-links" | "min-bundle"))
                | (Some("port-channel"), Some("min-links")) => &mut limits.minimum,
                (Some("lacp"), Some("max-bundle")) => &mut limits.maximum,
                (Some("bundle"), Some("minimum-active")) if words.next() == Some("links") => {
                    &mut limits.minimum
                }
                (Some("bundle"), Some("maximum-active")) if words.next() == Some("links") => {
                    &mut limits.maximum
                }
                _ => continue,
            };
            if let Some(n) = words
                .next()
                .and_then(|n| n.parse::<u32>().ok())
                .filter(|n| *n != 0)
            {
                *slot = Some(n as usize);
            }
        }
        limits
    }
}

#[derive(Clone, Debug, Default)]
pub struct Group {
    pub up: Option<bool>,
    pub active: Option<usize>,
    pub standby: Option<usize>,
    pub configured: Option<usize>,
    pub minimum: Option<usize>,
    pub maximum: Option<usize>,
    /// IOS XR operational port priority and measured kbps by local member.
    pub rates: BTreeMap<String, (Option<u16>, Option<u64>)>,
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
    let mut statuses = BTreeMap::<String, rsim_store::transport::Observation<bool>>::new();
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
            let status = statuses.entry(name.clone()).or_default();
            status.record_if_present(up);
            group.up = status.value();
            group.conflict |= *status == rsim_store::transport::Observation::Conflict;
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
                let status = statuses.entry(agg.clone()).or_default();
                status.record_if_present(up);
                group.up = status.value();
                group.conflict |= *status == rsim_store::transport::Observation::Conflict;
            } else if t.starts_with("Local links")
                && let Some((_, totals)) = t.split_once(':')
            {
                let counts = totals
                    .split('/')
                    .map(|s| s.trim().parse::<usize>())
                    .collect::<Result<Vec<_>, _>>();
                match counts.as_deref() {
                    Ok(&[active, standby, configured])
                        if active.checked_add(standby).is_some_and(|n| n <= configured) =>
                    {
                        group.conflict |= group.active.is_some_and(|n| n != active)
                            || group.standby.is_some_and(|n| n != standby)
                            || group.configured.is_some_and(|n| n != configured);
                        group.active = Some(active);
                        group.standby = Some(standby);
                        group.configured = Some(configured);
                    }
                    _ => coverage.incomplete = true,
                }
            } else if t.starts_with("Minimum active links") || t.starts_with("Maximum active links")
            {
                let field = if t.starts_with("Minimum") {
                    &mut group.minimum
                } else {
                    &mut group.maximum
                };
                if let Some(n) = t
                    .split_once(':')
                    .and_then(|(_, data)| data.split_whitespace().next()?.parse().ok())
                    .filter(|&n| n > 0)
                {
                    group.conflict |= field.replace(n).is_some_and(|old| old != n);
                }
            } else if !found.is_empty() {
                let words: Vec<_> = t.split_whitespace().collect();
                if let [port, "Local", "Active" | "Standby", priority, _, kbps] = words.as_slice() {
                    let rate = kbps.parse::<u64>().ok().filter(|x| *x > 0);
                    let priority = priority
                        .trim_end_matches(',')
                        .strip_prefix("0x")
                        .and_then(|hex| u16::from_str_radix(hex, 16).ok());
                    group
                        .rates
                        .entry(names.resolve(port))
                        .and_modify(|prior| {
                            if prior.0 != priority {
                                prior.0 = None;
                            }
                            if prior.1 != rate {
                                prior.1 = None;
                            }
                        })
                        .or_insert((priority, rate));
                }
            } else if !t.starts_with("Bundle-") {
                continue;
            }
        }
        if !t.is_empty() {
            group.spans.push(span);
        }
        for (port, status) in found {
            coverage.incomplete |= status == "incomplete";
            let bundled = rules
                .known
                .contains(&status.as_str())
                .then_some(status == rules.bundled || status == "bndl");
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
    if rules.form == Form::Bundle {
        let mut rows = BTreeMap::<&str, usize>::new();
        for m in out.values() {
            *rows.entry(&m.aggregate).or_default() += 1;
        }
        coverage.incomplete |= coverage.groups.iter().any(|(name, group)| {
            group
                .configured
                .is_some_and(|n| n != rows.get(name.as_str()).copied().unwrap_or_default())
        });
    }
    let heads = coverage.groups.len();
    coverage.incomplete |= counts.into_iter().flatten().any(|n| n != heads);
    if heads == 0 && !(heading && counts == [Some(0), Some(0)]) {
        if coverage.counts.is_empty() && !text.is_empty() {
            coverage.counts.push(SourceSpan::line(file, 1));
        }
        return (Err("the answer has no port channel".into()), coverage);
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
                || previous.standby()
                || previous.status == "conflicting"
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
    pub evidence: crate::interface::Evidence,
    pub shut: bool,
    pub oper: Option<bool>,
    pub span: Option<SourceSpan>,
    pub minimum: Option<u32>,
    pub maximum: Option<u32>,
    /// Only LACP provides hot standby on IOS-XE and NX-OS.
    /// IOS-XR can protect bundles with or without LACP.
    pub lacp: Option<bool>,
}

impl Port {
    pub(crate) fn switch(row: Option<&crate::nxos::state::IfState>) -> Self {
        let Some(row) = row else {
            return Self::default();
        };
        Self {
            evidence: row.evidence.clone(),
            shut: row.admin_up == Some(false),
            oper: row.oper_up,
            span: row.span.clone(),
            ..Self::default()
        }
    }

    pub(crate) fn router(row: Option<&crate::iosxr::state::IfState>) -> Self {
        let Some(row) = row else {
            return Self::default();
        };
        Self {
            evidence: row.evidence.clone(),
            shut: row.admin_down,
            oper: row.oper_up,
            span: Some(row.span.clone()),
            ..Self::default()
        }
    }
}

#[derive(Default)]
pub(crate) struct Selection {
    pub uncertain: BTreeMap<String, String>,
    /// Survivor bounds admit both an operational group and a withdrawal.
    /// Conflicts and unsupported administrative states are separate.
    conditional: BTreeSet<String>,
    /// Bounds on occupied slots, only for aggregates proved to be up.
    pub live: BTreeMap<String, (usize, usize)>,
    unread_roles: BTreeMap<String, Vec<(String, Option<bool>)>>,
    pub down: BTreeSet<String>,
    spans: BTreeMap<String, Vec<SourceSpan>>,
}

#[derive(Default)]
struct Count {
    active: usize,
    standby: usize,
    unread: usize,
}

#[derive(Debug, PartialEq, Eq)]
struct Bounds {
    definite: usize,
    possible: usize,
}

/// In the converged group, every surviving active port keeps its slot.
/// One eligible spare can replace one lost active port. Equivalently,
/// the new count is min(original active, surviving active plus standby).
/// Both totals constrain the same unread members, even when the only
/// missing row belongs to a failed cable.
fn survivors(
    remaining: &Count,
    lost: &Count,
    group: Option<&Group>,
    maximum: usize,
    active_floor: usize,
    new_cap: Option<usize>,
) -> Option<Bounds> {
    let active = remaining.active + lost.active;
    let standby = remaining.standby + lost.standby;
    let unread = remaining.unread + lost.unread;
    let reported_active = group.and_then(|g| g.active);
    let reported_standby = group.and_then(|g| g.standby);
    let required_active = reported_active.unwrap_or(active.max(active_floor));
    let required_standby = reported_standby.unwrap_or(standby);
    let extra_active = required_active.checked_sub(active)?;
    let extra_standby = required_standby.checked_sub(standby)?;
    let extra = extra_active.checked_add(extra_standby)?;
    if !(active_floor..=maximum).contains(&required_active) || extra > unread {
        return None;
    }
    let ready = remaining.active + remaining.standby;
    // To minimize surviving capacity, assign missing active or standby
    // roles to the failed ports first. To maximize it, fill live ports
    // first while retaining room for every reported standby.
    let at_least = ready + extra.saturating_sub(lost.unread);
    let most_active = reported_active
        .unwrap_or(active + unread - extra_standby)
        .min(maximum);
    let extra_ready = if reported_standby.is_some() {
        most_active - active + extra_standby
    } else {
        unread
    };
    let at_most = ready + remaining.unread.min(extra_ready);
    // A changed cap reselects from the surviving negotiated pool.
    // The historical cap and totals constrain the original assignments.
    // Otherwise an idle spare only fills a vacated slot.
    Some(Bounds {
        definite: new_cap.unwrap_or(required_active).min(at_least),
        possible: new_cap.unwrap_or(most_active).min(at_most),
    })
}

/// The bandwidth available to automatic routing metrics and the evidence
/// for bridge costs can differ. An unpaired cut can leave the exact
/// bandwidth unknown even when every surviving count has the same cost.
pub(crate) struct ChannelChange {
    pub bandwidth: Option<u64>,
    pub cost: ChannelCost,
    pub spans: Vec<SourceSpan>,
}

pub(crate) enum ChannelCost {
    Preserved,
    Recomputed {
        short: Option<u32>,
        long: Option<u32>,
        /// Both methods at the measured rate and active count before loss.
        original: Option<(u32, u32)>,
        may_be_unchanged: bool,
    },
}

impl ChannelCost {
    pub fn resolve(&self, long_method: impl Into<Option<bool>>, observed: u32) -> Option<u32> {
        match *self {
            Self::Preserved => Some(observed),
            Self::Recomputed {
                short,
                long,
                original,
                may_be_unchanged,
            } => {
                let method = long_method.into().or_else(|| {
                    let (s, l) = original?;
                    (s != l && (observed == s || observed == l)).then_some(observed == l)
                });
                let cost = match method {
                    Some(true) => long?,
                    Some(false) => short?,
                    None if short == long => short?,
                    None => return None,
                };
                (!may_be_unchanged || cost == observed).then_some(cost)
            }
        }
    }
}

/// Measured rates use the same replacement rule as the link count.
/// An unread speed still leaves a known contribution from other links.
#[derive(Clone, Default)]
pub(crate) struct Rates {
    pub active: BTreeMap<String, Option<u64>>,
    pub standby: BTreeMap<String, (Option<u16>, Option<u64>)>,
}

impl Rates {
    /// Lower and upper bounds in kbps. A cut at the other end without
    /// a known local member gives no local sum. In a tied priority
    /// class consider both orders, independent of how the rows arrived.
    pub fn remaining(&self, down: &BTreeSet<String>) -> Option<(u64, Option<u64>)> {
        let lost = self.active.keys().filter(|p| down.contains(*p)).count();
        if lost == 0 && !self.standby.keys().any(|p| down.contains(p)) {
            return None;
        }
        let mut ranked = Vec::new();
        let mut unrated = Vec::new();
        for (port, &(priority, speed)) in &self.standby {
            if down.contains(port) {
                continue;
            }
            if let Some(priority) = priority {
                ranked.push((priority, speed));
            } else {
                unrated.push(speed);
            }
        }
        let slots = lost.min(ranked.len() + unrated.len());
        let mut bound = |upper: bool| {
            let key = |rate: Option<u64>| {
                if upper {
                    !rate.unwrap_or(u64::MAX)
                } else {
                    rate.unwrap_or_default()
                }
            };
            let add = |sum: u64, rate: Option<u64>| {
                sum.checked_add(if upper {
                    rate?
                } else {
                    rate.unwrap_or_default()
                })
            };
            let kept = self
                .active
                .iter()
                .filter(|(p, _)| !down.contains(*p))
                .map(|(_, rate)| *rate)
                .try_fold(0, add)?;
            ranked.sort_unstable_by_key(|&(priority, speed)| (priority, key(speed)));
            unrated.sort_unstable_by_key(|&speed| key(speed));
            // An unread priority can fall before or after a ranked
            // port. It cannot reverse two known, unequal priorities.
            let prefix = |speeds: &[Option<u64>]| {
                let mut sums = vec![0_u64];
                for &speed in speeds.iter().take(slots) {
                    sums.push(add(*sums.last()?, speed)?);
                }
                Some(sums)
            };
            let known = prefix(&ranked.iter().map(|&(_, speed)| speed).collect::<Vec<_>>())?;
            let free = prefix(&unrated)?;
            let mut possible = (slots.saturating_sub(unrated.len())..=slots.min(ranked.len()))
                .map(|n| known[n].checked_add(free[slots - n]));
            let replacement = if upper {
                possible.try_fold(0, |best, n| Some(best.max(n?)))?
            } else {
                possible.flatten().min()?
            };
            kept.checked_add(replacement)
        };
        Some((bound(false)?, bound(true)))
    }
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
        let report = coverage.groups.get(name);
        let group = report.filter(|g| !g.conflict);
        let proposed = Limits {
            minimum: interface.minimum.map(|n| n as usize),
            maximum: interface.maximum.map(|n| n as usize),
        };
        let original = coverage.prior.get(name).copied().unwrap_or(proposed);
        let observed_min = original
            .minimum
            .or_else(|| group.and_then(|g| g.minimum))
            .unwrap_or(1);
        let observed_max = original
            .maximum
            .or_else(|| group.and_then(|g| g.maximum))
            .unwrap_or(ports.len());
        let required = if proposed.minimum != original.minimum {
            proposed.minimum.unwrap_or(1)
        } else {
            observed_min
        };
        let new_cap = (proposed.maximum != original.maximum)
            .then_some(proposed.maximum.unwrap_or(ports.len()));
        let mut spans = report.map(|g| g.spans.clone()).unwrap_or_default();
        spans.extend_from_slice(&coverage.counts);
        spans.extend(interface.span);
        spans.extend(interface.evidence.other_rows.iter().cloned());
        let mut lost = Count::default();
        let mut remaining = Count::default();
        let mut why = None;
        let mut changed = proposed != original;
        let mut standalone = false;
        let mut incompatible = interface.evidence.disputed();
        let configured = ports.len();
        let mut disabled = 0;
        let mut unread_roles = Vec::new();
        for member in ports {
            let state = port(member);
            spans.extend(state.span);
            spans.extend(state.evidence.other_rows.iter().cloned());
            let row = members.and_then(|m| m.as_ref().ok()?.get(member));
            let eligible = match row {
                Some(r) if !r.aggregate.is_empty() && !r.aggregate.eq_ignore_ascii_case(name) => {
                    Some(false)
                }
                Some(r) => r.bundled,
                None => None,
            };
            if eligible.is_none() {
                unread_roles.push((member.to_owned(), state.lacp));
            }
            disabled += usize::from(state.shut);
            let disputed = state.evidence.disputed() && !state.shut && state.oper != Some(false);
            let count = if state.shut || state.oper == Some(false) {
                changed |= state.shut && state.oper != Some(false);
                &mut lost
            } else {
                standalone |= row.is_some_and(|m| m.status == "I");
                if eligible.is_none() {
                    why.get_or_insert_with(|| match (members, row) {
                        (Some(Err(e)), _) => format!("section bundle_members not read: {e}"),
                        (_, Some(r)) => format!("member state {} of {member} not known", r.status),
                        _ => format!("no member state of {member} in section bundle_members"),
                    });
                }
                &mut remaining
            };
            if disputed && (eligible != Some(false) || row.is_some_and(Member::standby)) {
                why.get_or_insert_with(|| {
                    format!("conflicting interface observations of {member}")
                });
                count.unread += 1;
            } else if row.is_some_and(|r| r.standby() && r.aggregate.eq_ignore_ascii_case(name)) {
                incompatible |= state.lacp == Some(false);
                count.standby += 1;
            } else {
                count.active += usize::from(eligible == Some(true));
                count.unread += usize::from(eligible.is_none());
            }
        }
        let reported = group.and_then(|g| g.up);
        // The channel's own line protocol can recover an unread status.
        // A live member's carrier alone says nothing about negotiation.
        let up = reported.or(interface.oper).or_else(|| {
            let span = coverage.working.get(name)?;
            spans.push(span.clone());
            Some(true)
        });
        // An observed up aggregate with too few eligible members is a
        // contradiction in the base. A subsequent administrative cut can
        // still prove withdrawal independently of every conflicting flag.
        if (configured - disabled).min(new_cap.unwrap_or(observed_max)) < required {
            result.down.insert(name.to_string());
            result.spans.insert(name.to_string(), spans);
            continue;
        }
        // An up channel had the required number of occupied slots
        // before the failure. A known hot spare can therefore take
        // over even if the failed member's row was lost in collection.
        let floor = if changed && up == Some(true) {
            observed_min
        } else {
            0
        };
        let bounds = survivors(&remaining, &lost, group, observed_max, floor, new_cap);
        let conflict = incompatible
            || bounds.is_none()
            || report.is_some_and(|g| {
                g.conflict
                    || g.configured.is_some_and(|n| n != configured)
                    || g.maximum.is_some_and(|n| n != observed_max)
                    || g.minimum.is_some_and(|n| n != observed_min)
            })
            || reported.zip(interface.oper).is_some_and(|(a, b)| a != b);
        let remaining = bounds.unwrap_or(Bounds {
            definite: 0,
            possible: 0,
        });
        let conflict = conflict || (!changed && up == Some(true) && remaining.possible < required);
        let reason = if conflict {
            Some(format!("{name}: conflicting bundle and interface states"))
        } else if remaining.possible < required || (up == Some(false) && !standalone) {
            result.down.insert(name.to_string());
            None
        } else if (up == Some(true) && remaining.definite >= required)
            || (!changed && up == Some(true))
        {
            result.live.insert(
                name.into(),
                (remaining.definite.max(required), remaining.possible),
            );
            None
        } else {
            let cause = why.unwrap_or_else(|| format!("{name}: aggregate status not known"));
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
                if !unread_roles.is_empty() {
                    result.unread_roles.insert(name.to_string(), unread_roles);
                }
            }
            result.uncertain.insert(name.to_string(), why);
        }
        result.spans.insert(name.to_string(), spans);
    }
    result
}

impl Selection {
    pub(crate) fn unresolved_members(&self, port: &str) -> Option<&[(String, Option<bool>)]> {
        self.unread_roles.get(port).map(Vec::as_slice)
    }

    /// Keep a carrier disagreement on the affected interface, including
    /// both sources. A known shutdown or a failed member cannot forward
    /// regardless of competing line-protocol reports.
    pub(crate) fn observe_port(
        &mut self,
        port: &str,
        evidence: &crate::interface::Evidence,
        first: &SourceSpan,
    ) {
        if !evidence.disputed() || self.down.contains(port) || self.uncertain.contains_key(port) {
            return;
        }
        self.uncertain.insert(
            port.into(),
            format!("{port}: conflicting interface observations"),
        );
        self.conditional.insert(port.into());
        self.spans.insert(
            port.into(),
            std::iter::once(first.clone())
                .chain(evidence.other_rows.iter().cloned())
                .collect(),
        );
    }

    /// Reinstall the candidates without the interface, its addresses
    /// and its subinterfaces. Reuse the scenario guard for recursive
    /// resolution, floating routes and non-selected observations.
    pub fn withdrawals(
        &self,
        pass: &crate::scenario::Pass,
        vrf: &str,
        candidates: &[rsim_routing::Candidate],
        rules: rsim_routing::DefaultRules,
        platform: rsim_routing::Platform,
        locals: &[(rsim_core::Prefix, &str, SourceSpan)],
    ) -> Withdrawals {
        let crate::scenario::Pass::Scenario(edit) = pass else {
            return Withdrawals::default();
        };
        let depends = |name: &str| crate::scenario::is_down(&self.conditional, name);
        if self.conditional.is_empty()
            || !edit.base.contains_key(vrf)
            || !(locals.iter().any(|(_, name, _)| depends(name))
                || candidates.iter().any(|c| {
                    c.route
                        .next_hops()
                        .iter()
                        .any(|h| depends(h.interface.as_str()))
                }))
        {
            return Withdrawals::default();
        }
        Withdrawals(Some(Installation {
            vrf: vrf.to_owned(),
            candidates: candidates.to_vec(),
            rules,
            platform,
        }))
    }

    /// Each VRF can request this projection. An SVI has one carrier
    /// decision across address families, including all its evidence.
    pub(crate) fn attach_svis(&mut self, pass: &crate::scenario::Pass) {
        let crate::scenario::Pass::Scenario(change) = pass else {
            return;
        };
        for (name, carrier) in change.stp.carriers() {
            if !self.uncertain.contains_key(name) {
                self.conditional.insert(name.clone());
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
        let sc = match pass {
            crate::scenario::Pass::Scenario(s) => Some(s),
            _ => None,
        };
        if self.uncertain.is_empty() && sc.is_none_or(|s| s.uncertain.is_empty()) {
            return;
        }
        let mut projection = Projection {
            selection: self,
            scenario: sc,
            install: withdrawals.0.as_ref(),
            owners: BTreeMap::new(),
            tables: BTreeMap::new(),
        };
        for &(prefix, name, _) in locals {
            projection.owners.entry(prefix).or_default().insert(name);
        }
        let initial = BTreeSet::new();
        for (prefix, route) in table.entries() {
            if let Some(selected) = projection.decide(prefix, &route, &initial) {
                let flag = table.guard(&prefix);
                table.insert(prefix, selected);
                if let Some(flag) = flag {
                    table.set_guard(&prefix, flag);
                }
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct Withdrawals(Option<Installation>);

struct Installation {
    vrf: String,
    candidates: Vec<rsim_routing::Candidate>,
    rules: rsim_routing::DefaultRules,
    platform: rsim_routing::Platform,
}

type Owners<'a> = BTreeMap<rsim_core::Prefix, BTreeSet<&'a str>>;

impl Installation {
    fn without(
        &self,
        edit: &crate::scenario::DeviceScenario,
        down: &BTreeSet<String>,
        owners: &Owners<'_>,
    ) -> rsim_functions::Fib {
        use rsim_functions::{Route, RouteKind};
        let lost = |name: &str| crate::scenario::is_down(down, name);
        let surviving = self
            .candidates
            .iter()
            .filter_map(|c| {
                if c.route.kind == RouteKind::Local
                    && owners
                        .get(&c.prefix)
                        .is_some_and(|names| names.iter().all(|n| lost(n)))
                {
                    return None;
                }
                let mut candidate = c.clone();
                if c.route
                    .next_hops()
                    .iter()
                    .any(|h| lost(h.interface.as_str()))
                {
                    let hops: Vec<_> = c
                        .route
                        .next_hops()
                        .iter()
                        .filter(|h| !lost(h.interface.as_str()))
                        .cloned()
                        .collect();
                    if hops.is_empty() && c.gateways.is_empty() && !c.route.has_discard() {
                        return None;
                    }
                    let kind = if hops.is_empty() && c.gateways.is_empty() {
                        RouteKind::Null
                    } else {
                        c.route.kind
                    };
                    candidate.route = Route::new(kind, hops, c.route.spans.clone())
                        .with_discard(c.route.has_discard());
                    if let Some(why) = c.route.selection() {
                        candidate.route = candidate.route.with_selection(why);
                    }
                }
                Some(candidate)
            })
            .collect();
        let (computed, sides) = crate::guard::install_for_guard(
            surviving,
            self.rules,
            self.platform,
            std::iter::empty(),
        );
        crate::scenario::without_links(
            edit,
            &edit.base[&self.vrf],
            &self.vrf,
            down,
            &computed,
            &sides,
        )
    }
}

/// One VRF and one observation. Only follow losses that can change an
/// installed group. Independent ECMP members are filtered at lookup time,
/// so no power set of candidate tables is needed for a wide group.
struct Projection<'a> {
    selection: &'a Selection,
    scenario: Option<&'a crate::scenario::DeviceScenario>,
    install: Option<&'a Installation>,
    owners: Owners<'a>,
    tables: BTreeMap<BTreeSet<String>, rsim_functions::Fib>,
}

impl Projection<'_> {
    fn decide(
        &mut self,
        prefix: rsim_core::Prefix,
        route: &rsim_functions::Route,
        down: &BTreeSet<String>,
    ) -> Option<rsim_functions::Route> {
        use rsim_functions::{Route, RouteKind};
        let why = |name: &str| {
            reason(&self.selection.uncertain, name)
                .map(String::as_str)
                .or_else(|| {
                    self.scenario
                        .filter(|sc| crate::scenario::is_down(&sc.uncertain, name))
                        .map(|_| crate::scenario::CHANNEL_NOT_KNOWN)
                })
        };
        let local = self.owners.get(&prefix);
        if route.kind == RouteKind::Local
            && local.is_some_and(|names| {
                names
                    .iter()
                    .any(|n| !crate::scenario::is_down(down, n) && why(n).is_none())
            })
        {
            // Any independent owner on this device proves local delivery.
            return None;
        }
        let names = route
            .next_hops()
            .iter()
            .map(|hop| hop.interface.as_str())
            .chain(
                local
                    .into_iter()
                    .flatten()
                    .copied()
                    .filter(|_| route.kind == RouteKind::Local),
            );
        let links: BTreeMap<_, _> = names
            .filter(|name| !crate::scenario::is_down(down, name))
            .filter_map(|name| {
                let parent = name.split_once('.').map_or(name, |(p, _)| p);
                Some((parent.to_owned(), why(name)?))
            })
            .collect();
        if links.is_empty() || route.unknown_reason().is_some() {
            return None;
        }
        let mut route = route.clone();
        let cause = links.values().copied().collect::<Vec<_>>().join(", ");
        for span in links
            .keys()
            .flat_map(|name| self.selection.spans(name))
            .chain(self.scenario.into_iter().flat_map(|sc| &sc.spans))
        {
            if !route.spans.contains(span) {
                route.spans.push(span.clone());
            }
        }
        if let (Some(install), Some(sc)) = (self.install, self.scenario)
            && route.selection().is_none()
            && matches!(
                route.kind,
                RouteKind::Connected | RouteKind::Static | RouteKind::Local
            )
            && links
                .keys()
                .all(|link| self.selection.conditional.contains(link))
        {
            let mut lost = down.clone();
            lost.extend(links.keys().cloned());
            let mut interfaces = links.keys().map(rsim_core::InterfaceId::new);
            let first = interfaces.next().expect("a conditional interface");
            let additional = interfaces.collect();
            let owners = &self.owners;
            let other = self
                .tables
                .entry(lost.clone())
                .or_insert_with(|| install.without(sc, &lost, owners));
            let mut replacement = (0..=prefix.len()).rev().find_map(|len| {
                let p = rsim_core::Prefix::new(prefix.addr(), len);
                other.get(&p).map(|r| (p, r))
            });
            if let Some((p, r)) = &mut replacement
                && let Some(nested) = self.decide(*p, r, &lost)
            {
                *r = nested;
            }
            let mut autostate = Vec::new();
            for (svi, carrier) in sc
                .stp
                .carriers()
                .filter(|(svi, _)| links.contains_key(*svi))
            {
                let mut ports = rsim_functions::routing::SviCarriers {
                    interface: rsim_core::InterfaceId::new(svi),
                    forwarding: Vec::new(),
                    possible: Vec::new(),
                    independent: false,
                };
                for alt in &carrier.alternates {
                    if !self.selection.conditional.contains(&alt.port) {
                        ports.independent = true;
                    } else if alt.eligible_if_active && alt.observed == Some(true) {
                        ports
                            .forwarding
                            .push(rsim_core::InterfaceId::new(&alt.port));
                    } else {
                        ports.possible.push(rsim_core::InterfaceId::new(&alt.port));
                    }
                }
                if !ports.forwarding.is_empty() || !ports.possible.is_empty() {
                    autostate.push(ports);
                }
            }
            return Some(
                route
                    .with_link_choices(first, additional, cause, replacement)
                    .with_svi_carriers(autostate),
            );
        }
        Some(Route::unknown_with(
            route.kind,
            rsim_core::ReasonCode::NotCollected,
            cause,
            route.spans,
        ))
    }
}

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

/// Retain active, standby and unresolved members in the physical map.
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
        // Preserve the physical pairing for a later member failure.
        // Selection and cost use only the occupied active slots.
        Some(m) if m.bundled == Some(true) || m.standby() => true,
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
    fn conditional_floating_routes_remove_every_prior_loser_and_keep_duplicate_owners() {
        use crate::scenario::{BaseVrf, DeviceScenario, Pass};
        use rsim_core::Prefix;
        use rsim_functions::{Route, RouteKind, RouteNextHop};
        use rsim_routing::{Candidate, Platform};
        let target: Prefix = "10.9.9.0/24".parse().unwrap();
        let host: Prefix = "192.0.2.1/32".parse().unwrap();
        let platform = Platform::Nxos;
        let span = |name| SourceSpan::line(name, 1);
        let candidates: Vec<_> = [(1, "Po1.5"), (10, "Po2.9"), (200, "Eth1")]
            .into_iter()
            .map(|(distance, name)| {
                Candidate::new(
                    target,
                    distance,
                    Route::new(
                        RouteKind::Static,
                        vec![RouteNextHop {
                            interface: name.into(),
                            gateway: None,
                            next: name.into(),
                        }],
                        vec![span(name)],
                    ),
                )
            })
            .collect();
        let (installed, _) = crate::guard::install_for_guard(
            candidates.clone(),
            Default::default(),
            platform,
            std::iter::empty(),
        );
        let base = BaseVrf {
            computed: installed.clone(),
            collected: installed.clone(),
            rows: Vec::new(),
            routes: BTreeMap::new(),
            ospf: crate::ospf::routes::OspfRoutes::of(None, "default", platform),
            recursive_seeded: BTreeSet::new(),
            observed_rules: Default::default(),
            backups: BTreeMap::new(),
        };
        let pass = Pass::Scenario(DeviceScenario {
            base: std::sync::Arc::new(BTreeMap::from([("default".into(), base)])),
            ..Default::default()
        });
        let mut selection = Selection::default();
        for port in ["Po1", "Po2"] {
            selection.conditional.insert(port.into());
            selection
                .uncertain
                .insert(port.into(), format!("{port} survivor unread"));
        }
        let mut owners = [(host, "Po1.5", span("Po1")), (host, "Eth2", span("Eth2"))];
        for _ in 0..2 {
            let mut table = installed.clone();
            table.insert(
                host,
                Route::new(RouteKind::Local, Vec::new(), vec![span("local")]),
            );
            let loss = selection.withdrawals(
                &pass,
                "default",
                &candidates,
                Default::default(),
                platform,
                &owners,
            );
            selection.apply(&mut table, &pass, &owners, &loss);
            let active = table.get(&target).unwrap();
            let w = active.withdrawal().unwrap();
            assert_eq!(w.interface.as_str(), "Po1");
            let choices: Vec<_> = w
                .replacements()
                .map(|(p, r)| (*p, r.next_hops()[0].interface.as_str()))
                .collect();
            assert_eq!(choices, [(target, "Po2.9"), (target, "Eth1")]);
            assert!(table.has_source_prefix("Eth1"));
            let owner = table.get(&host).unwrap();
            assert_eq!(owner.kind, RouteKind::Local);
            assert!(owner.unknown_reason().is_none() && !owner.may_withdraw());
            owners.reverse();
        }
    }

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
    fn the_router_reports_member_assignment_separately_from_aggregate_status() {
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
        assert_eq!(m["Gi0/0/0/3"].bundled, Some(true));
        let (_, coverage) = observe(text, "r/bundle_members", &BUNDLE, &Names::default());
        let channel = BTreeMap::from([("Gi0/0/0/3".into(), "Bundle-Ether2".into())]);
        let selection = select(&channel, Some(&Ok(m.clone())), &coverage, |_| {
            Port::default()
        });
        assert!(selection.down.contains("Bundle-Ether2"));
        assert_eq!(m["Gi0/0/0/3"].aggregate, "Bundle-Ether2");
    }

    #[test]
    fn absent_aggregate_status_preserves_the_active_and_standby_assignments() {
        let text = "\
Bundle-Ether1
  Port                  Device           State        Port ID         B/W, kbps
  Gi0/0/0/0             Local            Active       0x8000, 0x0001     1000000
  Gi0/0/0/1             Local            Standby      0x8000, 0x0002     1000000
";
        let m = read(text, &BUNDLE, &Names::default()).unwrap();
        assert_eq!(m["Gi0/0/0/0"].bundled, Some(true));
        assert_eq!(m["Gi0/0/0/1"].bundled, Some(false));
        let (_, coverage) = observe(text, "r/bundle_members", &BUNDLE, &Names::default());
        let channel = m
            .iter()
            .map(|(p, member)| (p.clone(), member.aggregate.clone()))
            .collect();
        let members = Ok(m);
        for oper in [None, Some(true), Some(false), None] {
            let selection = select(&channel, Some(&members), &coverage, |name| Port {
                oper: if name == "Bundle-Ether1" {
                    oper
                } else {
                    Some(true)
                },
                ..Port::default()
            });
            assert_eq!(
                selection.uncertain.contains_key("Bundle-Ether1"),
                oper.is_none()
            );
            assert_eq!(
                selection.down.contains("Bundle-Ether1"),
                oper == Some(false)
            );
        }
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
        assert_eq!(
            notes,
            [
                "b: member state x of Po1, not in the port channel",
                "c: member state x of Po1 not known, in the port channel",
                "d: no member state of Po1 in section bundle_members",
            ]
        );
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
    fn a_damaged_group_flag_cannot_erase_the_survivors_negotiated_state() {
        let channel = BTreeMap::from([("Gi1".into(), "Po1".into()), ("Gi2".into(), "Po1".into())]);
        for flags in ["RU", "RX", "RUD", "RU"] {
            for (status, assignment) in [
                ("P", Some(true)),
                ("D", Some(false)),
                ("x", None),
                ("P", Some(true)),
            ] {
                for (survivor, cut) in [("Gi1", "Gi2"), ("Gi2", "Gi1")] {
                    let text = format!("1 Po1({flags}) LACP {cut}(P) {survivor}({status})");
                    let (members, coverage) =
                        observe(&text, "switch/bundle_members", &SUMMARY, &Names::default());
                    assert_eq!(members.as_ref().unwrap()[survivor].bundled, assignment);
                    for loss in [false, true, false] {
                        let selection = select(&channel, Some(&members), &coverage, |name| Port {
                            shut: loss && name == cut,
                            oper: Some(true),
                            ..Port::default()
                        });
                        assert_eq!(
                            selection.down.contains("Po1"),
                            loss && assignment == Some(false),
                            "{text}"
                        );
                        assert_eq!(
                            selection.uncertain.contains_key("Po1"),
                            loss && assignment.is_none(),
                            "{text}"
                        );
                    }
                }
            }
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
    fn surviving_slots_match_every_completion_of_three_cables() {
        // Each cable can be inactive, active or hot standby. The fourth
        // symbol denotes a row whose role could not be recovered.
        let roles = |mut code: usize, radix: usize| {
            [(); 3].map(|_| {
                let role = code % radix;
                code /= radix;
                role
            })
        };
        for observation in 0..4_usize.pow(3) {
            let seen = roles(observation, 4);
            for cuts in 0..8_usize {
                let failed = |i: usize| cuts & (1usize << i) != 0;
                let (mut live, mut lost) = (Count::default(), Count::default());
                for (i, role) in seen.into_iter().enumerate() {
                    let part = if failed(i) { &mut lost } else { &mut live };
                    match role {
                        1 => part.active += 1,
                        2 => part.standby += 1,
                        3 => part.unread += 1,
                        _ => {}
                    }
                }
                let legal: Vec<_> = (0..3_usize.pow(3))
                    .filter_map(|combination| {
                        let state = roles(combination, 3);
                        if (0..3).any(|i| seen[i] != 3 && seen[i] != state[i]) {
                            return None;
                        }
                        let n = |role: usize, cut: bool| {
                            (0..3)
                                .filter(|&i| state[i] == role && failed(i) == cut)
                                .count()
                        };
                        let (active, vacancies) = (n(1, false), n(1, true));
                        let spares = n(2, false);
                        Some((
                            active + vacancies,
                            spares + n(2, true),
                            active + vacancies.min(spares),
                        ))
                    })
                    .collect();
                for (active, standby) in [
                    (None, None),
                    (Some(1), None),
                    (Some(1), Some(1)),
                    (Some(2), Some(0)),
                    (Some(0), Some(2)),
                ] {
                    let group = Group {
                        active,
                        standby,
                        ..Group::default()
                    };
                    for (floor, maximum) in [(0, 3), (0, 1), (1, 2), (2, 3)] {
                        let mut values: Vec<_> = legal
                            .iter()
                            .filter_map(|&(a, s, count)| {
                                ((floor..=maximum).contains(&a)
                                    && active.is_none_or(|n| n == a)
                                    && standby.is_none_or(|n| n == s))
                                .then_some(count)
                            })
                            .collect();
                        values.sort_unstable();
                        let expected = values.first().map(|&definite| Bounds {
                            definite,
                            possible: *values.last().unwrap(),
                        });
                        assert_eq!(
                            survivors(&live, &lost, Some(&group), maximum, floor, None),
                            expected,
                            "{seen:?} cuts {cuts} {group:?} slots {floor}..={maximum}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn only_a_negotiated_spare_can_fill_a_lost_active_slot() {
        let map = BTreeMap::from([("Gi1".into(), "Po1".into()), ("Gi2".into(), "Po1".into())]);
        for (row, lacp, conflict, down) in [
            ("Gi1(P) Gi2(H)", true, false, false),
            ("Gi1(x) Gi2(H)", true, false, false),
            ("Gi1(P) Gi2(H)", false, true, false),
            ("Gi1(P) Gi2(P)", true, true, false),
            ("Gi1(P) Gi2(s)", true, false, true),
            ("Gi1(H) Gi2(P)", true, false, false),
        ] {
            let text = format!("1 Po1(RU) LACP {row}");
            let (members, coverage) = observe(&text, "members", &SUMMARY, &Names::default());
            let result = select(&map, Some(&members), &coverage, |name| Port {
                shut: name == "Gi1",
                oper: Some(true),
                lacp: Some(lacp),
                maximum: Some(1),
                ..Port::default()
            });
            assert_eq!(result.uncertain.contains_key("Po1"), conflict, "{row}");
            assert_eq!(result.down.contains("Po1"), down, "{row}");
            let live = !conflict && !down;
            assert_eq!(
                result.live.get("Po1").copied(),
                live.then_some((1, 1)),
                "{row}"
            );
            if live {
                let members = members.unwrap();
                let mut rates = Rates::default();
                for (port, member) in &members {
                    let rate = Some(if port == "Gi1" { 100 } else { 200 });
                    if member.standby() {
                        rates.standby.insert(port.clone(), (None, rate));
                    } else if member.bundled != Some(false) {
                        rates.active.insert(port.clone(), rate);
                    }
                }
                let mut survivors = map.clone();
                survivors.remove("Gi1");
                assert!(keep_bundled(&mut survivors, &Ok(members)).is_empty());
                assert_eq!(survivors, BTreeMap::from([("Gi2".into(), "Po1".into())]));
                assert_eq!(
                    rates.remaining(&BTreeSet::from(["Gi1".into()])),
                    Some((200, Some(200))),
                    "{row}"
                );
            }
        }
    }

    #[test]
    fn spare_selection_respects_priority_and_bounds_tied_or_unread_speeds() {
        let mut rates = Rates::default();
        rates.active.insert("a".into(), Some(100));
        rates.active.insert("b".into(), Some(100));
        rates.standby.insert("slow".into(), (Some(3), Some(10)));
        rates.standby.insert("fast".into(), (Some(2), Some(100)));
        let cut = |names: &[&str]| names.iter().map(|&p| p.to_string()).collect();
        assert_eq!(rates.remaining(&cut(&["other"])), None);
        assert_eq!(rates.remaining(&cut(&["fast"])), Some((200, Some(200))));
        assert_eq!(rates.remaining(&cut(&["a"])), Some((200, Some(200))));
        assert_eq!(
            rates.remaining(&cut(&["a", "fast"])),
            Some((110, Some(110)))
        );
        assert_eq!(rates.remaining(&cut(&["a", "b"])), Some((110, Some(110))));
        rates.standby.insert("fast".into(), (Some(3), Some(100)));
        assert_eq!(rates.remaining(&cut(&["a"])), Some((110, Some(200))));
        rates.standby.insert("fast".into(), (Some(2), Some(100)));
        rates.standby.insert("other".into(), (None, Some(50)));
        assert_eq!(rates.remaining(&cut(&["a"])), Some((150, Some(200))));
        rates.standby.remove("other");
        rates.standby.insert("slow".into(), (None, None));
        assert_eq!(rates.remaining(&cut(&["a"])), Some((100, None)));
        assert_eq!(
            rates.remaining(&cut(&["a", "slow"])),
            Some((200, Some(200)))
        );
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
            assert_eq!(
                channel,
                BTreeMap::from([("a".into(), "Po1".into())]),
                "{text}"
            );
            let cause = if text.starts_with('%') {
                "the answer is an error"
            } else {
                "the answer has no port channel"
            };
            assert_eq!(
                notes,
                [format!(
                    "section bundle_members not read: {cause}, the members of the config stay in their port channels"
                )]
            );
        }
        let mut empty = BTreeMap::new();
        assert!(keep_bundled(&mut empty, &read("", &SUMMARY, &names)).is_empty());
    }
}
