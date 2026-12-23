//! The classification of stanzas and the coverage report.

use std::collections::{BTreeMap, BTreeSet};

use crate::stanza::{Document, Stanza};

/// The state of a stanza.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum State {
    /// A handler reads the stanza.
    Handled,
    /// The stanza has no effect on the twin.
    Irrelevant,
    /// No handler reads the stanza. The functions that it can change give
    /// `Unknown`.
    Unhandled,
}

/// How far an entry of a classification table reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// The stanza and all stanzas below it.
    Subtree,
    /// The stanza only. Each child needs its own entry.
    Node,
}

/// An entry of a classification table. The path is a list of segments,
/// separated by `/`, one for each level. A segment matches a key:
///
/// - `*` matches each key, for example the name of an interface or the
///   number of a rule.
/// - A segment with a space, or that ends with `..`, is a word pattern for
///   the line of an indented config. Its words match the words of the key in
///   order: `*` matches 1 word, a literal matches the same word, and a final
///   `..` matches the rest of the words, also none. Example:
///   `interface */ip address ..`.
/// - Each other segment matches the same key.
///
/// A segment cannot hold `/`. [`Table::push_levels`] takes the segments as
/// a list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub path: &'static str,
    pub state: State,
    pub reach: Reach,
}

/// A check of the key of a stanza.
pub type Check = fn(&str) -> bool;

/// A classification table. For each stanza, the entry with the longest path
/// that matches the stanza decides. A stanza with no entry is unhandled. An
/// entry with a check matches only a stanza whose key passes the check.
///
/// The mask of a table changes each key that a report prints in full, for
/// example to hide a secret.
#[derive(Clone, Debug)]
pub struct Table {
    entries: Vec<TableEntry>,
    /// The indices of the entries whose first segment has a literal first
    /// word, by that word, in ascending order.
    by_word: BTreeMap<String, Vec<usize>>,
    /// The indices of the entries whose first segment starts with `*` or
    /// `..`, or has no word, in ascending order.
    any_word: Vec<usize>,
    mask: Option<fn(&str) -> String>,
}

type TableEntry = (Vec<String>, State, Reach, Option<Check>);

/// The first word of a key, or of a segment of an entry.
fn first_word(s: &str) -> Option<&str> {
    s.split_whitespace().next()
}

/// The entries of a table that can match a path, in the order of the table.
struct Candidates<'t> {
    entries: &'t [TableEntry],
    a: &'t [usize],
    b: &'t [usize],
}

impl<'t> Iterator for Candidates<'t> {
    type Item = &'t TableEntry;

    fn next(&mut self) -> Option<Self::Item> {
        let i = match (self.a.first(), self.b.first()) {
            (Some(&x), Some(&y)) if x < y => {
                self.a = &self.a[1..];
                x
            }
            (_, Some(&y)) => {
                self.b = &self.b[1..];
                y
            }
            (Some(&x), None) => {
                self.a = &self.a[1..];
                x
            }
            (None, None) => return None,
        };
        Some(&self.entries[i])
    }
}

impl Table {
    pub fn new(entries: &[Entry]) -> Table {
        let mut t = Table {
            entries: Vec::with_capacity(entries.len()),
            by_word: BTreeMap::new(),
            any_word: Vec::new(),
            mask: None,
        };
        for e in entries {
            t.push(e.path, e.state, e.reach);
        }
        t
    }

    /// Sets the mask of the keys that a report prints in full.
    pub fn with_mask(mut self, mask: fn(&str) -> String) -> Table {
        self.mask = Some(mask);
        self
    }

    /// The report form of a key: the key through the mask of the table.
    pub fn report_key(&self, key: &str) -> String {
        match self.mask {
            Some(m) => m(key),
            None => key.to_string(),
        }
    }

    fn add(&mut self, levels: Vec<String>, state: State, reach: Reach, check: Option<Check>) {
        let i = self.entries.len();
        match levels.first().and_then(|s| first_word(s)) {
            Some(w) if w != "*" && w != ".." => {
                self.by_word.entry(w.to_string()).or_default().push(i);
            }
            _ => self.any_word.push(i),
        }
        self.entries.push((levels, state, reach, check));
    }

    /// Adds an entry.
    pub fn push(&mut self, path: &str, state: State, reach: Reach) {
        self.add(
            path.split('/').map(str::to_string).collect(),
            state,
            reach,
            None,
        );
    }

    /// Adds an entry with its segments as a list.
    pub fn push_levels(&mut self, levels: &[&str], state: State, reach: Reach) {
        self.add(
            levels.iter().map(|l| (*l).to_string()).collect(),
            state,
            reach,
            None,
        );
    }

    /// Adds an entry with its segments as a list. The entry matches only a
    /// stanza whose key at the last segment gives true from `check`.
    pub fn push_checked(&mut self, levels: &[&str], state: State, reach: Reach, check: Check) {
        self.add(
            levels.iter().map(|l| (*l).to_string()).collect(),
            state,
            reach,
            Some(check),
        );
    }

    /// The entries that can match a path whose first key is `first`: the
    /// entries of the first word of the key, and the entries that match
    /// each first word.
    fn candidates(&self, first: Option<&str>) -> Candidates<'_> {
        let a = first
            .and_then(first_word)
            .and_then(|w| self.by_word.get(w))
            .map_or(&[][..], Vec::as_slice);
        Candidates {
            entries: &self.entries,
            a,
            b: &self.any_word,
        }
    }

    /// The state of the stanza at `path`.
    pub fn state(&self, path: &[&str]) -> State {
        best_state(self.candidates(path.first().copied()), path)
    }

    /// The state of the stanza at `path` from a scan of each entry.
    #[cfg(test)]
    fn state_by_scan(&self, path: &[&str]) -> State {
        best_state(self.entries.iter(), path)
    }
}

/// The state that the entry with the longest path of `entries` that
/// matches `path` gives. Of 2 entries with the same rank, the first decides.
fn best_state<'t>(entries: impl Iterator<Item = &'t TableEntry>, path: &[&str]) -> State {
    let mut best: Option<(usize, usize, State)> = None;
    for (pattern, state, reach, check) in entries {
        let fits = match reach {
            Reach::Node => pattern.len() == path.len(),
            Reach::Subtree => pattern.len() <= path.len(),
        };
        // Entries often share every level above the command. Test that
        // command first, at the entry's own depth even for a subtree.
        if !fits || !pattern.iter().zip(path).rev().all(|(p, k)| matches(p, k)) {
            continue;
        }
        if check.is_some_and(|c| !c(path[pattern.len() - 1])) {
            continue;
        }
        let exact = pattern.iter().map(|p| literal_words(p)).sum();
        let rank = (pattern.len(), exact);
        if best.is_none_or(|(l, e, _)| rank > (l, e)) {
            best = Some((rank.0, rank.1, *state));
        }
    }
    best.map_or(State::Unhandled, |b| b.2)
}

/// True if the segment of an entry matches a key.
pub(crate) fn matches(segment: &str, key: &str) -> bool {
    if segment == "*" || segment == key {
        return true;
    }
    // Two different visible ASCII initials rule out a literal first
    // word. Leave wildcards, whitespace and Unicode to the word parser.
    if let ([a, ..], [b, ..]) = (segment.as_bytes(), key.as_bytes())
        && a != b
        && a.is_ascii_graphic()
        && b.is_ascii_graphic()
        && !matches!(*a, b'*' | b'.')
    {
        return false;
    }
    if !is_words(segment) {
        return false;
    }
    let mut keys = key.split_whitespace();
    let mut words = segment.split_whitespace().peekable();
    while let Some(w) = words.next() {
        if w == ".." && words.peek().is_none() {
            return true;
        }
        match keys.next() {
            Some(k) if w == "*" || w == k => {}
            _ => return false,
        }
    }
    keys.next().is_none()
}

/// True if a segment is a word pattern.
fn is_words(segment: &str) -> bool {
    segment.contains(' ') || segment.ends_with("..")
}

/// The number of literal words of a segment. A more literal entry wins over
/// a less literal entry of the same length.
fn literal_words(segment: &str) -> usize {
    if is_words(segment) {
        segment
            .split_whitespace()
            .filter(|w| *w != "*" && *w != "..")
            .count()
    } else {
        usize::from(segment != "*")
    }
}

/// The coverage of one section.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Coverage {
    /// The lines of each state. The first and the last line of the root are
    /// not counted.
    pub lines: BTreeMap<State, u32>,
    /// The paths of the unhandled stanzas with the number of stanzas and
    /// lines of each. A path has `*` in place of each key that a `*` of the
    /// table matches.
    pub unhandled: BTreeMap<String, (u32, u32)>,
    /// The first line, the last line and the path of each unhandled stanza,
    /// in the order of the document.
    pub at: Vec<(u32, u32, String)>,
}

impl Coverage {
    /// The share of the lines in a state, from 0 to 1.
    pub fn share(&self, state: State) -> f64 {
        let total: u32 = self.lines.values().sum();
        if total == 0 {
            return 1.0;
        }
        f64::from(self.lines.get(&state).copied().unwrap_or(0)) / f64::from(total)
    }

    /// The unhandled paths, the most frequent first, then by path.
    pub fn ranked(&self) -> Vec<(&str, u32, u32)> {
        let mut v: Vec<(&str, u32, u32)> = self
            .unhandled
            .iter()
            .map(|(p, (n, l))| (p.as_str(), *n, *l))
            .collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(b.2.cmp(&a.2)).then(a.0.cmp(b.0)));
        v
    }
}

/// Classifies each stanza of a document.
///
/// Each line belongs to the deepest stanza that contains it. An unhandled
/// stanza is reported once, at the top of its unhandled part.
pub fn classify(doc: &Document, table: &Table) -> Coverage {
    let mut cov = Coverage::default();
    let mut path = Vec::new();
    for child in doc.root.children() {
        walk(child, table, &mut path, &mut cov, false);
    }
    cov
}

fn walk<'a>(
    s: &'a Stanza,
    table: &Table,
    path: &mut Vec<&'a str>,
    cov: &mut Coverage,
    inside_unhandled: bool,
) {
    path.push(&s.key);
    let state = table.state(path);
    if state == State::Unhandled && !inside_unhandled {
        let pattern = generalize(path, table);
        cov.at.push((s.first_line, s.last_line, pattern.clone()));
        let e = cov.unhandled.entry(pattern).or_default();
        e.0 += 1;
        e.1 += s.last_line - s.first_line + 1;
    }
    let child_lines: u32 = s
        .children()
        .iter()
        .map(|c| c.last_line - c.first_line + 1)
        .sum();
    let own = s.last_line - s.first_line + 1 - child_lines;
    *cov.lines.entry(state).or_default() += own;
    for c in s.children() {
        walk(c, table, path, cov, state == State::Unhandled);
    }
    path.pop();
}

/// Escape separators inside one key only after matching and masking.
fn report_segment(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

/// The path of an unhandled stanza for the report. At each level, the
/// most literal segment of the table that matches the key with the same
/// levels before it takes the place of the key, so that `*` stands for each
/// name and number. The last segment of an entry with a check matches only
/// a key that passes the check. A level that no segment matches keeps its
/// key.
fn generalize(path: &[&str], table: &Table) -> String {
    let mut out: Vec<String> = Vec::with_capacity(path.len());
    for (i, key) in path.iter().enumerate() {
        let best = table
            .candidates(path.first().copied())
            .filter(|(p, _, _, check)| {
                p.len() > i
                    && matches(&p[i], key)
                    && p[..i].iter().zip(path).all(|(a, b)| matches(a, b))
                    && (p.len() > i + 1 || check.is_none_or(|c| c(key)))
            })
            .map(|(p, _, _, _)| &p[i])
            .max_by_key(|seg| (literal_words(seg), std::cmp::Reverse(seg.as_str())));
        out.push(match best {
            Some(seg) if seg == "*" || is_words(seg) => seg.clone(),
            _ => report_segment(&table.report_key(key)),
        });
    }
    out.join("/")
}

/// The paths of the handled stanzas that no handler read, each key through
/// the mask of the table. `read` holds the first line of each stanza that a
/// handler read. A correct handler set gives an empty list.
pub fn unread(doc: &Document, table: &Table, read: &BTreeSet<u32>) -> Vec<String> {
    let mut out = Vec::new();
    let mut path = Vec::new();
    for c in doc.root.children() {
        unread_walk(c, table, read, &mut path, &mut out);
    }
    out
}

fn unread_walk<'a>(
    s: &'a Stanza,
    table: &Table,
    read: &BTreeSet<u32>,
    path: &mut Vec<&'a str>,
    out: &mut Vec<String>,
) {
    path.push(&s.key);
    let state = table.state(path);
    if state == State::Handled && !read.contains(&s.first_line) {
        let keys: Vec<String> = path
            .iter()
            .map(|k| report_segment(&table.report_key(k)))
            .collect();
        out.push(keys.join("/"));
    }
    if state != State::Unhandled {
        for c in s.children() {
            unread_walk(c, table, read, path, out);
        }
    }
    path.pop();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stanza::read_json;
    use Reach::{Node, Subtree};
    use State::{Handled, Irrelevant, Unhandled};

    const fn e(path: &'static str, state: State, reach: Reach) -> Entry {
        Entry { path, state, reach }
    }

    fn table() -> Table {
        Table::new(&[
            e("firewall/ipv4/name/*", Handled, Node),
            e("firewall/ipv4/name/*/default-action", Handled, Subtree),
            e("firewall/ipv4/name/*/rule", Handled, Node),
            e("firewall/ipv4/name/*/rule/*", Handled, Node),
            e("firewall/ipv4/name/*/rule/*/action", Handled, Subtree),
            e("firewall/ipv4/name/*/rule/*/source", Handled, Subtree),
            e("service", Irrelevant, Subtree),
            e("firewall", Handled, Node),
            e("firewall/ipv4", Handled, Node),
            e("firewall/ipv4/name", Handled, Node),
        ])
    }

    #[test]
    fn the_longest_entry_decides_and_a_node_entry_does_not_reach_children() {
        let t = table();
        assert_eq!(t.state(&["firewall", "ipv4", "name", "IN"]), Handled);
        let rule = ["firewall", "ipv4", "name", "IN", "rule", "10"];
        assert_eq!(t.state(&rule), Handled);
        let mut opt = rule.to_vec();
        opt.push("log");
        assert_eq!(t.state(&opt), Unhandled);
        opt[6] = "source";
        opt.push("address");
        assert_eq!(t.state(&opt), Handled);
        assert_eq!(t.state(&["service", "ssh", "port"]), Irrelevant);
        assert_eq!(t.state(&["system"]), Unhandled);
    }

    #[test]
    fn word_patterns_match_the_lines_of_an_indented_config() {
        assert!(matches("interface *", "interface Ethernet1/1"));
        assert!(!matches("interface *", "interface Ethernet1/1 extra"));
        assert!(matches(
            "ip address ..",
            "ip address 192.0.2.1/24 secondary"
        ));
        assert!(matches("shutdown ..", "shutdown"));
        assert!(!matches("ip address ..", "ip route 0.0.0.0/0 192.0.2.9"));
        assert!(matches("feature", "feature"));
        let mut t = Table::new(&[
            e("feature *", Handled, Node),
            e("interface *", Handled, Node),
            e("interface */description ..", Irrelevant, Node),
            e("interface */ip ..", Unhandled, Subtree),
            e("interface */ip address ..", Handled, Node),
            e("line ..", Irrelevant, Subtree),
        ]);
        t.push_levels(
            &["interface mgmt0", "vrf member management"],
            Irrelevant,
            Node,
        );
        let doc = crate::stanza::read_indented(
            "feature ospf\nfeature bfd\ninterface Ethernet1/1\n  description up\n  ip address 192.0.2.1/24\n  ip ospf cost 10\n  service-policy input Q1\ninterface Ethernet1/2\n  service-policy input Q2\ninterface mgmt0\n  vrf member management\nline vty\n  exec-timeout 5\nhostname n1\n",
        );
        assert_eq!(
            t.state(&["interface Ethernet1/1", "ip address 192.0.2.1/24"]),
            Handled
        );
        assert_eq!(
            t.state(&["interface Ethernet1/1", "ip ospf cost 10"]),
            Unhandled
        );
        assert_eq!(
            t.state(&["interface mgmt0", "vrf member management"]),
            Irrelevant
        );
        let cov = classify(&doc, &t);
        assert_eq!(
            cov.ranked(),
            [
                ("hostname n1", 1, 1),
                ("interface */ip ..", 1, 1),
                ("interface */service-policy input Q1", 1, 1),
                ("interface */service-policy input Q2", 1, 1),
            ]
        );
        assert_eq!(cov.lines[&Irrelevant], 4);
        assert_eq!(cov.lines.values().sum::<u32>(), doc.lines);
    }

    #[test]
    fn an_entry_with_a_check_matches_only_a_key_that_passes_the_check() {
        let mut t = Table::new(&[e("router ..", Irrelevant, Subtree)]);
        t.push_checked(&["router ..", "cost *"], Handled, Subtree, |k| {
            k != "cost 0"
        });
        assert_eq!(t.state(&["router 1", "cost 5"]), Handled);
        assert_eq!(t.state(&["router 1", "cost 0"]), Irrelevant);
        assert_eq!(generalize(&["router 1", "cost 0"], &t), "router ../cost 0");
        assert_eq!(generalize(&["router 1", "cost 5"], &t), "router ../cost *");
    }

    #[test]
    fn the_coverage_counts_each_line_once() {
        let doc = read_json(
            br#"{"firewall": {"ipv4": {"name": {"IN": {"default-action": "drop",
                "rule": {"10": {"action": "accept", "log": {}, "state": ["established"]},
                         "20": {"action": "drop", "log": {}}}}}}},
                "service": {"ssh": {"port": "22"}}}"#,
        )
        .unwrap();
        let cov = classify(&doc, &table());
        let total: u32 = cov.lines.values().sum();
        assert_eq!(total + 2, doc.lines);
        assert_eq!(cov.lines[&Irrelevant], 5);
        let ranked = cov.ranked();
        assert_eq!(ranked[0], ("firewall/ipv4/name/*/rule/*/log", 2, 2));
        assert_eq!(ranked[1], ("firewall/ipv4/name/*/rule/*/state", 1, 3));
        assert_eq!(cov.lines[&Unhandled], 5);
        assert!(cov.share(Handled) > 0.5);
    }

    /// Each path of the stanzas below `s`, with the key of each level.
    fn paths<'a>(s: &'a Stanza, path: &mut Vec<&'a str>, out: &mut Vec<Vec<&'a str>>) {
        path.push(&s.key);
        out.push(path.clone());
        for c in s.children() {
            paths(c, path, out);
        }
        path.pop();
    }

    fn same_as_scan(doc: &Document, table: &Table) -> usize {
        let mut all = Vec::new();
        for c in doc.root.children() {
            paths(c, &mut Vec::new(), &mut all);
        }
        for p in &all {
            assert_eq!(table.state(p), table.state_by_scan(p), "{p:?}");
        }
        all.len()
    }

    // Enumerate words and entries directly, independently of the lookup
    // index, the segment matcher and the order in which it checks levels.
    fn reference_state(table: &Table, path: &[&str]) -> State {
        fn score(segment: &str, key: &str) -> Option<usize> {
            if segment == "*" {
                return Some(0);
            }
            if !segment.contains(' ') && !segment.ends_with("..") {
                return (segment == key).then_some(1);
            }
            let mut pattern: Vec<_> = segment.split_whitespace().collect();
            let words: Vec<_> = key.split_whitespace().collect();
            let tail = pattern.last() == Some(&"..");
            if tail {
                pattern.pop();
            }
            if pattern.len() > words.len() || (!tail && pattern.len() != words.len()) {
                return None;
            }
            let mut literals = 0;
            for (p, k) in pattern.into_iter().zip(words) {
                if p != "*" {
                    if p != k {
                        return None;
                    }
                    literals += usize::from(p != "..");
                }
            }
            Some(literals)
        }

        let mut matches = Vec::new();
        for (levels, state, reach, check) in &table.entries {
            if levels.len() > path.len() || (*reach == Node && levels.len() < path.len()) {
                continue;
            }
            let Some(literals) = levels
                .iter()
                .zip(path)
                .map(|(p, k)| score(p, k))
                .sum::<Option<usize>>()
            else {
                continue;
            };
            if check.is_none_or(|f| f(path[levels.len() - 1])) {
                matches.push((levels.len(), literals, *state));
            }
        }
        matches
            .into_iter()
            .rev()
            .max_by_key(|&(depth, literals, _)| (depth, literals))
            .map_or(Unhandled, |(_, _, state)| state)
    }

    #[test]
    fn classification_preserves_shared_prefixes_checks_and_tie_order() {
        let mut t = Table::new(&[
            e("router ..", Irrelevant, Subtree),
            e("router bgp */vrf *", Handled, Node),
            e("router bgp */vrf blue", Unhandled, Subtree),
            e("*/vrf */neighbor ..", Irrelevant, Subtree),
            e("router bgp */vrf */neighbor *", Handled, Node),
            e("router bgp */vrf */neighbor *", Unhandled, Node),
            e("router bgp */vrf */* shutdown", Handled, Subtree),
        ]);
        t.push_checked(
            &["router bgp *", "vrf *", "neighbor .."],
            Unhandled,
            Subtree,
            |key| key.ends_with("remote-as 0"),
        );
        for root in ["router bgp 64512", "router ospf 1", "other"] {
            for vrf in ["vrf blue", "vrf red", "  vrf red", "\u{2003}vrf red", "vrf"] {
                for command in [
                    "neighbor",
                    "neighbor p",
                    "neighbor p remote-as 0",
                    "neighbor p remote-as 1",
                    "no shutdown",
                    "ip route",
                    "",
                ] {
                    let path = [root, vrf, command, "description link"];
                    for depth in 1..=path.len() {
                        let prefix = &path[..depth];
                        assert_eq!(t.state(prefix), reference_state(&t, prefix), "{prefix:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_lookup_by_the_first_word_gives_the_state_of_a_scan_for_each_fixture_stanza() {
        use crate::route_tables::RouteTables;
        let fixture = |f: &str| {
            std::fs::read(format!("{}/tests/fixtures/{f}", env!("CARGO_MANIFEST_DIR"))).unwrap()
        };
        let mut checked = 0;
        for collected in [false, true] {
            let tables = RouteTables::uniform(collected, BTreeMap::new());
            let doc = read_json(&fixture("vyos/r1-config.json")).unwrap();
            checked += same_as_scan(&doc, &crate::vyos::table(&tables));
            let doc = crate::nxos::read_text(&fixture("nxos/leaf1-running-config.txt"));
            checked += same_as_scan(&doc, &crate::nxos::table(&tables));
            let doc = crate::iosxr::read_text(&fixture("iosxr/running-config.txt"));
            checked += same_as_scan(&doc, &crate::iosxr::table(&tables));
            for f in ["iosxe/running-config.txt", "iosxe/switch-config.txt"] {
                let doc = crate::iosxe::read_text(&fixture(f));
                checked += same_as_scan(&doc, &crate::iosxe::table(&tables));
            }
        }
        assert!(checked > 1000, "{checked}");
    }

    #[test]
    fn an_entry_that_starts_with_a_wildcard_matches_each_first_word() {
        let mut t = Table::new(&[e("interface *", Handled, Node)]);
        t.push("* ..", Irrelevant, Node);
        t.push_levels(&["..", "shutdown"], Handled, Node);
        t.push("*/description ..", Irrelevant, Node);
        for p in [
            &["interface eth0"][..],
            &["router bgp 65000"],
            &["interface eth0", "shutdown"],
            &["vlan 10", "shutdown"],
            &["interface eth0", "description uplink"],
            &["vlan 10", "name users"],
        ] {
            assert_eq!(t.state(p), t.state_by_scan(p), "{p:?}");
        }
        assert_eq!(t.state(&["interface eth0"]), Handled);
        assert_eq!(t.state(&["router bgp 65000"]), Irrelevant);
        assert_eq!(t.state(&["vlan 10", "shutdown"]), Handled);
        assert_eq!(t.state(&["vlan 10", "name users"]), Unhandled);
    }
}
