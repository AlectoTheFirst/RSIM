//! Prefix lists, prefix sets, community lists and AS-path lists.
//!
//! Each list is walked in ascending sequence number, the action of the
//! first line that matches is the result, and a route that no line matches
//! is denied. A line with an unhandled construct has an unknown match. A
//! list result is `None` when it depends on an unknown match: the result
//! with the line matching differs from the result with the line not
//! matching. Standalone list queries also return `None` on exhaustion.
//! Policy evaluation retains the resource cause separately.

use std::collections::BTreeSet;
use std::fmt::{self, Write};

use rsim_core::Prefix;

use super::pattern::Pattern;
use super::{AsPath, Asn, Community, SegmentKind};

// A policy shares one allowance across all list reads and uncertain
// branches. Each pattern charges the compiled width and source bytes
// (including character ranges) for each input position, including EOF.
const SUBJECT_BYTES: usize = 65_536;
const LIST_WORK: usize = 16 * 1024 * 1024;

#[derive(Debug)]
pub(super) struct ListLimit;

pub(super) struct ListWork {
    remaining: usize,
}

impl Default for ListWork {
    fn default() -> Self {
        Self {
            remaining: LIST_WORK,
        }
    }
}

struct Subject {
    text: String,
    limit: usize,
}

impl fmt::Write for Subject {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if s.len() > self.limit - self.text.len() {
            return Err(fmt::Error);
        }
        self.text.try_reserve(s.len()).map_err(|_| fmt::Error)?;
        self.text.push_str(s);
        Ok(())
    }
}

impl ListWork {
    pub(super) fn charge(&mut self, units: usize) -> Result<(), ListLimit> {
        self.remaining = self.remaining.checked_sub(units).ok_or(ListLimit)?;
        Ok(())
    }

    fn pattern(
        &mut self,
        pattern: &Pattern,
        write: impl FnOnce(&mut Subject) -> fmt::Result,
    ) -> Result<bool, ListLimit> {
        let width = pattern.work_per_position();
        self.charge(width)?;
        let mut subject = Subject {
            text: String::new(),
            limit: SUBJECT_BYTES.min(self.remaining / width),
        };
        write(&mut subject).map_err(|_| ListLimit)?;
        self.charge(width * subject.text.len())?;
        Ok(pattern.is_match(&subject.text))
    }
}

/// A numeric comparison of a match term or a list line.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Cmp {
    Eq,
    Ge,
    Le,
}

impl Cmp {
    /// True if `actual` compares to `value` by the operator.
    pub fn holds(self, actual: u32, value: u32) -> bool {
        match self {
            Cmp::Eq => actual == value,
            Cmp::Ge => actual >= value,
            Cmp::Le => actual <= value,
        }
    }
}

/// The result of the first matching line of `lines`, each line as its
/// action and its match. `None` if an unknown match decides the result.
#[cfg(test)]
fn first_match(lines: impl Iterator<Item = (bool, Option<bool>)>) -> Option<bool> {
    try_first_match(lines.map(Ok)).unwrap()
}

fn try_first_match(
    lines: impl Iterator<Item = Result<(bool, Option<bool>), ListLimit>>,
) -> Result<Option<bool>, ListLimit> {
    // All earlier uncertain matches must agree with the first definite
    // action, including the implicit deny at the end of the list.
    let mut possible = None;
    for line in lines {
        let (permit, matched) = line?;
        if matched == Some(false) {
            continue;
        }
        if possible.is_some_and(|earlier| earlier != permit) {
            return Ok(None);
        }
        if matched == Some(true) {
            return Ok(Some(permit));
        }
        possible = Some(permit);
    }
    Ok((possible != Some(true)).then_some(false))
}

/// One line of a prefix list with its resolved length range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrefixListEntry {
    pub seq: u32,
    pub permit: bool,
    pub prefix: Prefix,
    pub min_len: u8,
    pub max_len: u8,
}

impl PrefixListEntry {
    /// A line from its vendor qualifiers. With no qualifier the range is
    /// the length of the prefix. `ge` alone runs to 32 for IPv4 and 128 for
    /// IPv6. `le` alone starts at the length of the prefix. `eq` overrides
    /// `ge` and `le`.
    pub fn new(
        seq: u32,
        permit: bool,
        prefix: Prefix,
        ge: Option<u8>,
        le: Option<u8>,
        eq: Option<u8>,
    ) -> PrefixListEntry {
        let max = if prefix.is_ipv4() { 32 } else { 128 };
        let base = prefix.len();
        let (mut lo, mut hi) = (base, base);
        if let Some(ge) = ge {
            (lo, hi) = (ge, max);
        }
        if let Some(le) = le {
            hi = le;
        }
        if let Some(eq) = eq {
            (lo, hi) = (eq, eq);
        }
        PrefixListEntry {
            seq,
            permit,
            prefix,
            min_len: lo,
            max_len: hi,
        }
    }

    /// True if the first bits of `candidate` are the prefix of the line and
    /// its length is in the range. A line of the other address family
    /// matches nothing.
    pub fn matches(&self, candidate: Prefix) -> bool {
        candidate.is_ipv4() == self.prefix.is_ipv4()
            && candidate.len() >= self.prefix.len()
            && self.prefix.contains(candidate.addr())
            && (self.min_len..=self.max_len).contains(&candidate.len())
    }
}

/// A prefix list, or an IOS-XR prefix set as a list of permit lines.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrefixList {
    /// The lines in ascending sequence number.
    pub entries: Vec<PrefixListEntry>,
}

impl PrefixList {
    pub fn new(mut entries: Vec<PrefixListEntry>) -> PrefixList {
        entries.sort_by_key(|e| e.seq);
        PrefixList { entries }
    }

    /// A prefix set: each element is a prefix with its length range.
    pub fn set(elements: &[(Prefix, u8, u8)]) -> PrefixList {
        PrefixList {
            entries: elements
                .iter()
                .enumerate()
                .map(|(i, &(prefix, min_len, max_len))| PrefixListEntry {
                    seq: i as u32,
                    permit: true,
                    prefix,
                    min_len,
                    max_len,
                })
                .collect(),
        }
    }

    /// True if the first matching row permits `candidate`. Use the source
    /// order for ties when the caller knows that order is significant.
    pub fn permits(&self, candidate: Prefix) -> bool {
        self.entries
            .iter()
            .find(|e| e.matches(candidate))
            .is_some_and(|e| e.permit)
    }

    /// A snapshot can give conflicting definitions for one sequence.
    /// Consider each definition a possible value of that slot. A miss
    /// leaves the next sequence reachable. If all definitions match, no
    /// later row can affect the decision.
    pub(super) fn decision(&self, candidate: Prefix) -> Option<bool> {
        let mut possible = None;
        for rows in self.entries.chunk_by(|a, b| a.seq == b.seq) {
            let mut required = true;
            for entry in rows {
                if !entry.matches(candidate) {
                    required = false;
                } else if possible.is_some_and(|action| action != entry.permit) {
                    return None;
                } else {
                    possible = Some(entry.permit);
                }
            }
            if required {
                return possible;
            }
        }
        // A path reaching the end encounters the implicit deny.
        (possible != Some(true)).then_some(false)
    }
}

/// One half of an IOS-XR community wildcard.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Half {
    Any,
    Value(u16),
    Range(u16, u16),
}

impl Half {
    fn matches(self, v: u16) -> bool {
        match self {
            Half::Any => true,
            Half::Value(x) => x == v,
            Half::Range(lo, hi) => lo <= v && v <= hi,
        }
    }
}

/// The match of one community list line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommunityTerm {
    /// A standard line: the route holds each of the communities.
    All(Vec<Community>),
    /// `internet`: each route.
    Internet,
    /// An expanded line: the pattern matches the communities of the route
    /// in ascending order, joined by a space, in `high:low` new-format.
    Expanded(Pattern),
    /// FRR uses names for well-known communities in the expanded subject.
    FrrExpanded(Pattern),
    /// An expanded line evaluated in legacy 32-bit decimal community format
    /// (IOS-XE without `ip bgp-community new-format`).
    ExpandedDecimal(Pattern),
    /// IOS-XR `ios-regex` matches one community at a time in high:low form.
    Individual(Pattern),
    /// An IOS-XR wildcard: one community of the route matches both halves.
    Wildcard(Half, Half),
    /// A line with an unhandled construct, with its text.
    Unhandled(String),
}

/// One line of a community list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommunityLine {
    pub seq: u32,
    pub permit: bool,
    pub term: CommunityTerm,
}

impl CommunityLine {
    /// An expanded line. A pattern outside the subset of
    /// [`Pattern`] gives an unhandled line.
    pub fn expanded(seq: u32, permit: bool, text: &str) -> CommunityLine {
        let term = match Pattern::parse(text) {
            Ok(p) => CommunityTerm::Expanded(p),
            Err(_) => CommunityTerm::Unhandled(text.to_string()),
        };
        CommunityLine { seq, permit, term }
    }

    /// A named expanded community list on FRR.
    pub fn frr_expanded(seq: u32, permit: bool, text: &str) -> CommunityLine {
        let term = match Pattern::parse_frr_community(text) {
            Ok(p) => CommunityTerm::FrrExpanded(p),
            Err(_) => CommunityTerm::Unhandled(text.to_string()),
        };
        CommunityLine { seq, permit, term }
    }

    /// An expanded line evaluated against 32-bit decimal community numbers
    /// (IOS-XE when `ip bgp-community new-format` is not configured).
    pub fn expanded_decimal(seq: u32, permit: bool, text: &str) -> CommunityLine {
        let term = match Pattern::parse(text) {
            Ok(p) => CommunityTerm::ExpandedDecimal(p),
            Err(_) => CommunityTerm::Unhandled(text.to_string()),
        };
        CommunityLine { seq, permit, term }
    }

    /// The match of the line on a set of communities, `None` if unknown.
    pub fn matches(&self, held: &BTreeSet<Community>) -> Option<bool> {
        self.matches_with(held, &mut ListWork::default())
            .ok()
            .flatten()
    }

    pub(super) fn matches_with(
        &self,
        held: &BTreeSet<Community>,
        work: &mut ListWork,
    ) -> Result<Option<bool>, ListLimit> {
        work.charge(1)?;
        Ok(match &self.term {
            CommunityTerm::All(wanted) => {
                work.charge(wanted.len())?;
                Some(!wanted.is_empty() && wanted.iter().all(|c| held.contains(c)))
            }
            CommunityTerm::Internet => Some(true),
            CommunityTerm::Individual(p) => {
                for c in held {
                    if work.pattern(p, |text| write!(text, "{c}"))? {
                        return Ok(Some(true));
                    }
                }
                Some(false)
            }
            CommunityTerm::Expanded(p) | CommunityTerm::FrrExpanded(p) => {
                Some(work.pattern(p, |text| {
                    for (i, c) in held.iter().enumerate() {
                        if i != 0 {
                            text.write_char(' ')?;
                        }
                        if matches!(self.term, CommunityTerm::FrrExpanded(_))
                            && let Some(name) = super::profile::frr_community_name(*c)
                        {
                            text.write_str(name)?;
                        } else {
                            write!(text, "{c}")?;
                        }
                    }
                    Ok(())
                })?)
            }
            CommunityTerm::ExpandedDecimal(p) => Some(work.pattern(p, |text| {
                for (i, c) in held.iter().enumerate() {
                    if i != 0 {
                        text.write_char(' ')?;
                    }
                    write!(text, "{}", c.0)?;
                }
                Ok(())
            })?),
            CommunityTerm::Wildcard(high, low) => {
                work.charge(held.len())?;
                Some(
                    held.iter()
                        .any(|c| high.matches((c.0 >> 16) as u16) && low.matches(c.0 as u16)),
                )
            }
            CommunityTerm::Unhandled(_) => None,
        })
    }

    // A standard, wildcard or individual match survives adding missing members.
    // An expanded pattern reads the whole ordered string, so even a
    // positive match on a subset is inconclusive.
    fn on_members(
        &self,
        held: &BTreeSet<Community>,
        complete: bool,
        work: &mut ListWork,
    ) -> Result<Option<bool>, ListLimit> {
        if complete {
            return self.matches_with(held, work);
        }
        match &self.term {
            CommunityTerm::Expanded(_)
            | CommunityTerm::ExpandedDecimal(_)
            | CommunityTerm::FrrExpanded(_) => {
                work.charge(1)?;
                Ok(None)
            }
            CommunityTerm::All(wanted) if wanted.is_empty() => self.matches_with(held, work),
            _ => Ok(self.matches_with(held, work)?.filter(|m| *m)),
        }
    }

    /// The match of the line on one community during a delete, `None` if
    /// unknown. A standard list line matches any community listed in it.
    pub fn matches_delete(&self, c: Community) -> Option<bool> {
        self.matches_delete_with(c, &mut ListWork::default())
            .ok()
            .flatten()
    }

    pub(super) fn matches_delete_with(
        &self,
        c: Community,
        work: &mut ListWork,
    ) -> Result<Option<bool>, ListLimit> {
        match &self.term {
            CommunityTerm::All(wanted) => {
                work.charge(1)?;
                work.charge(wanted.len())?;
                Ok(Some(wanted.contains(&c)))
            }
            _ => self.matches_with(&BTreeSet::from([c]), work),
        }
    }
}

/// A community list, or an IOS-XR community set as a list of permit lines.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommunityList {
    /// The lines in ascending sequence number.
    pub lines: Vec<CommunityLine>,
}

impl CommunityList {
    pub fn new(mut lines: Vec<CommunityLine>) -> CommunityList {
        lines.sort_by_key(|l| l.seq);
        CommunityList { lines }
    }

    /// The result of the first matching line on the communities of a
    /// route.
    pub fn permits(&self, held: &BTreeSet<Community>) -> Option<bool> {
        self.permits_with(held, &mut ListWork::default())
            .ok()
            .flatten()
    }

    pub(super) fn permits_with(
        &self,
        held: &BTreeSet<Community>,
        work: &mut ListWork,
    ) -> Result<Option<bool>, ListLimit> {
        self.evaluate_members(held, true, false, work, &mut false)
    }

    /// The IOS-XR test `matches-every`: each line matches. A list with no
    /// line matches nothing.
    pub fn matches_every(&self, held: &BTreeSet<Community>) -> Option<bool> {
        self.evaluate_members(held, true, true, &mut ListWork::default(), &mut false)
            .ok()
            .flatten()
    }

    pub(super) fn evaluate_members(
        &self,
        held: &BTreeSet<Community>,
        complete: bool,
        every: bool,
        work: &mut ListWork,
        unread: &mut bool,
    ) -> Result<Option<bool>, ListLimit> {
        let mut evaluate = |l: &CommunityLine| {
            let result = l.on_members(held, complete, work)?;
            *unread |=
                !complete && result.is_none() && !matches!(l.term, CommunityTerm::Unhandled(_));
            Ok::<_, ListLimit>(result)
        };
        if !every {
            return try_first_match(self.lines.iter().map(|l| Ok((l.permit, evaluate(l)?))));
        }
        if self.lines.is_empty() {
            return Ok(Some(false));
        }
        let mut unknown = false;
        for l in &self.lines {
            match evaluate(l)? {
                Some(false) => return Ok(Some(false)),
                None => unknown = true,
                Some(true) => {}
            }
        }
        Ok((!unknown).then_some(true))
    }

    /// True if a delete by this list removes `c`: the first line that
    /// matches `c` is a permit line.
    pub fn deletes(&self, c: Community) -> Option<bool> {
        self.deletes_with(c, &mut ListWork::default())
            .ok()
            .flatten()
    }

    pub(super) fn deletes_with(
        &self,
        c: Community,
        work: &mut ListWork,
    ) -> Result<Option<bool>, ListLimit> {
        try_first_match(
            self.lines
                .iter()
                .map(|l| Ok((l.permit, l.matches_delete_with(c, work)?))),
        )
    }

    /// The text of each unhandled line.
    pub fn unhandled(&self) -> impl Iterator<Item = &str> {
        self.lines.iter().filter_map(|l| match &l.term {
            CommunityTerm::Unhandled(t) => Some(t.as_str()),
            _ => None,
        })
    }
}

/// The match of one AS-path list line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AsPathTerm {
    /// The pattern matches the text form of the path (`AsPath` `Display`).
    Pattern(Pattern),
    /// The path starts with the ASNs.
    NeighborIs(Vec<Asn>),
    /// The path ends with the ASNs.
    OriginatesFrom(Vec<Asn>),
    /// The path holds the ASNs in a row.
    PassesThrough(Vec<Asn>),
    /// The decision length of the path compares to the number.
    Length(Cmp, u32),
    /// A line with an unhandled construct, with its text.
    Unhandled(String),
}

/// One line of an AS-path list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsPathLine {
    pub seq: u32,
    pub permit: bool,
    pub term: AsPathTerm,
}

impl AsPathLine {
    /// A pattern line. A pattern outside the subset of [`Pattern`] gives an
    /// unhandled line.
    pub fn regex(seq: u32, permit: bool, text: &str) -> AsPathLine {
        let term = match Pattern::parse(text) {
            Ok(p) => AsPathTerm::Pattern(p),
            Err(_) => AsPathTerm::Unhandled(text.to_string()),
        };
        AsPathLine { seq, permit, term }
    }

    /// The match of the line on a path, `None` if unknown.
    pub fn matches(&self, path: &AsPath) -> Option<bool> {
        self.matches_with(path, &mut ListWork::default())
            .ok()
            .flatten()
    }

    pub(super) fn matches_with(
        &self,
        path: &AsPath,
        work: &mut ListWork,
    ) -> Result<Option<bool>, ListLimit> {
        work.charge(1)?;
        if !matches!(self.term, AsPathTerm::Pattern(_) | AsPathTerm::Unhandled(_)) {
            work.charge(path.segments.len())?;
            let multiplier = match &self.term {
                AsPathTerm::PassesThrough(asns) => asns.len().max(1),
                _ => 1,
            };
            for segment in &path.segments {
                work.charge(
                    segment
                        .asns
                        .len()
                        .checked_mul(multiplier)
                        .ok_or(ListLimit)?,
                )?;
            }
        }
        // IOS XR 6.7.x RPL ignores adjacent repeats in the non-exact
        // position operators. An ASN appearing again later starts a new run.
        let runs = || {
            let mut last = None;
            move |asn: &&Asn| last.replace(**asn) != Some(**asn)
        };
        let flat = || path.segments.iter().flat_map(|s| &s.asns);
        Ok(match &self.term {
            AsPathTerm::Pattern(p) => Some(work.pattern(p, |text| write!(text, "{path}"))?),
            AsPathTerm::NeighborIs(asns) => {
                let external = path
                    .segments
                    .iter()
                    .filter(|s| matches!(s.kind, SegmentKind::Sequence | SegmentKind::Set))
                    .flat_map(|s| &s.asns);
                Some(!asns.is_empty() && external.filter(runs()).take(asns.len()).eq(asns))
            }
            AsPathTerm::OriginatesFrom(asns) => Some(
                !asns.is_empty()
                    && flat()
                        .rev()
                        .filter(runs())
                        .take(asns.len())
                        .eq(asns.iter().rev()),
            ),
            AsPathTerm::PassesThrough(asns) => {
                // The work charge above bounds both the sum and the window comparisons.
                let count = path.segments.iter().map(|s| s.asns.len()).sum::<usize>();
                if asns.is_empty() || count < asns.len() {
                    return Ok(Some(false));
                }
                let mut sequence = Vec::new();
                sequence.try_reserve_exact(count).map_err(|_| ListLimit)?;
                sequence.extend(flat().filter(runs()).copied());
                Some(sequence.windows(asns.len()).any(|window| window == asns))
            }
            AsPathTerm::Length(cmp, n) => Some(cmp.holds(path.len(), *n)),
            AsPathTerm::Unhandled(_) => None,
        })
    }
}

/// An AS-path list, or an IOS-XR AS-path set as a list of permit lines.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AsPathList {
    /// The lines in ascending sequence number.
    pub lines: Vec<AsPathLine>,
}

impl AsPathList {
    pub fn new(mut lines: Vec<AsPathLine>) -> AsPathList {
        lines.sort_by_key(|l| l.seq);
        AsPathList { lines }
    }

    /// Unknown segments can change order, length and absence. A single
    /// ASN in a proven subset remains a member in every completion.
    pub(super) fn permits_partial(
        &self,
        path: &super::BgpPath,
        work: &mut ListWork,
        unread: &mut bool,
    ) -> Result<Option<bool>, ListLimit> {
        try_first_match(self.lines.iter().map(|line| {
            let matched = match &line.term {
                AsPathTerm::PassesThrough(asns)
                    if asns.len() == 1 && path.has_as_membership_evidence() =>
                {
                    line.matches_with(&path.as_path, work)?.filter(|m| *m)
                }
                _ => {
                    work.charge(1)?;
                    None
                }
            };
            *unread |= matched.is_none() && !matches!(line.term, AsPathTerm::Unhandled(_));
            Ok((line.permit, matched))
        }))
    }

    /// The result of the first matching line on a path.
    pub fn permits(&self, path: &AsPath) -> Option<bool> {
        self.permits_with(path, &mut ListWork::default())
            .ok()
            .flatten()
    }

    pub(super) fn permits_with(
        &self,
        path: &AsPath,
        work: &mut ListWork,
    ) -> Result<Option<bool>, ListLimit> {
        try_first_match(
            self.lines
                .iter()
                .map(|l| Ok((l.permit, l.matches_with(path, work)?))),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_uncertain_lists_use_constant_stack_space() {
        let deny = std::iter::repeat_n((false, None), 100_000);
        assert_eq!(first_match(deny), Some(false));
        let permit = std::iter::repeat_n((true, None), 100_000);
        assert_eq!(first_match(permit.chain([(true, Some(true))])), Some(true));
    }

    #[test]
    fn unresolved_actions_stop_before_an_irrelevant_suffix() {
        let reads = std::cell::Cell::new(0);
        let lines = [(true, None), (false, None), (true, Some(true))];
        let result = first_match(lines.into_iter().inspect(|_| reads.set(reads.get() + 1)));
        assert_eq!(result, None);
        assert_eq!(reads.get(), 2);
    }

    #[test]
    fn uncertain_list_decisions_match_every_boolean_completion() {
        for mut code in 0..6usize.pow(4) {
            let lines: [(bool, Option<bool>); 4] = std::array::from_fn(|_| {
                let item = code % 6;
                code /= 6;
                (item % 2 == 1, [None, Some(false), Some(true)][item / 2])
            });
            let completions: BTreeSet<bool> = (0..16)
                .map(|bits| {
                    lines
                        .iter()
                        .enumerate()
                        .find_map(|(i, &(action, matched))| {
                            matched.unwrap_or(bits & (1 << i) != 0).then_some(action)
                        })
                        .unwrap_or(false)
                })
                .collect();
            let expected = (completions.len() == 1).then(|| *completions.first().unwrap());
            assert_eq!(first_match(lines.into_iter()), expected, "{lines:?}");
        }
    }

    #[test]
    fn pattern_work_includes_the_last_input_position_and_is_shared() {
        let pattern = Pattern::parse("^[0-9]+$").unwrap();
        assert_eq!(SUBJECT_BYTES, 65536);
        assert_eq!(ListWork::default().remaining, 16 * 1024 * 1024);
        // Start, class, repetition split, end, accept and eight source bytes.
        let width = 5 + 8;
        assert_eq!(pattern.work_per_position(), width);
        for bytes in [SUBJECT_BYTES - 1, SUBJECT_BYTES, SUBJECT_BYTES + 1] {
            let mut work = ListWork::default();
            let subject = "1".repeat(bytes);
            let result = work.pattern(&pattern, |out| out.write_str(&subject));
            assert_eq!(result.ok(), (bytes <= SUBJECT_BYTES).then_some(true));
        }
        let cost = width * 4;
        for remaining in [cost - 1, cost, cost + 1] {
            let mut work = ListWork { remaining };
            let result = work.pattern(&pattern, |out| out.write_str("123"));
            assert_eq!(result.ok(), (remaining >= cost).then_some(true));
            if remaining >= cost {
                assert!(work.pattern(&pattern, |_| Ok(())).is_err());
            }
        }
    }

    #[test]
    fn deletes_and_matches_share_a_limit_but_skip_unreachable_lines() {
        let list = CommunityList::new(vec![
            CommunityLine {
                seq: 1,
                permit: true,
                term: CommunityTerm::Internet,
            },
            CommunityLine::expanded(2, false, ".*"),
        ]);
        let mut work = ListWork { remaining: 2 };
        let c = Community(42);
        assert_eq!(list.deletes_with(c, &mut work).unwrap(), Some(true));
        assert_eq!(
            list.permits_with(&BTreeSet::from([c]), &mut work).unwrap(),
            Some(true)
        );
        assert!(list.deletes_with(c, &mut work).is_err());
    }
}
