//! The preview of a layer: the stanzas that it adds, changes and removes,
//! the unhandled lines that it adds, and its impact domains.

use std::collections::{BTreeMap, BTreeSet};

use crate::coverage::matches;
use crate::source::{Hashed, hashed};
use crate::stanza::{Body, Stanza};

/// A part of the twin that a layer can change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ImpactDomain {
    /// The forwarding functions of the device: NAT, policy routing and the
    /// routes of its own config.
    ForwardingOnly,
    /// The packet filters and their attachment.
    Filter,
    /// The VLANs, the switch ports, the port channels and the segments.
    L2Topology,
    /// The inputs of OSPF.
    Igp,
    /// The inputs of BGP.
    Bgp,
    /// The MTU, the speed and the bandwidth of a link.
    LinkAttributes,
}

impl ImpactDomain {
    pub const ALL: [ImpactDomain; 6] = [
        ImpactDomain::ForwardingOnly,
        ImpactDomain::Filter,
        ImpactDomain::L2Topology,
        ImpactDomain::Igp,
        ImpactDomain::Bgp,
        ImpactDomain::LinkAttributes,
    ];

    /// The name of the domain in a preview.
    pub fn name(self) -> &'static str {
        match self {
            ImpactDomain::ForwardingOnly => "forwarding_only",
            ImpactDomain::Filter => "filter",
            ImpactDomain::L2Topology => "l2_topology",
            ImpactDomain::Igp => "igp",
            ImpactDomain::Bgp => "bgp",
            ImpactDomain::LinkAttributes => "link_attributes",
        }
    }
}

/// The impact domains of the stanzas of a vendor, by a path of
/// [`crate::coverage::Entry`]. A path covers its stanza and each stanza
/// below it. The path with the most segments that matches a stanza decides,
/// and a stanza with no path has each domain.
pub type ImpactTable = [(&'static str, &'static [ImpactDomain])];

/// The impact domains of the stanza at `path`.
pub fn domains(table: &ImpactTable, path: &[String]) -> BTreeSet<ImpactDomain> {
    table
        .iter()
        .filter_map(|(p, d)| {
            let segments: Vec<&str> = p.split('/').collect();
            (segments.len() <= path.len() && segments.iter().zip(path).all(|(s, k)| matches(s, k)))
                .then_some((segments.len(), *d))
        })
        .max_by_key(|(n, _)| *n)
        .map_or_else(
            || ImpactDomain::ALL.into_iter().collect(),
            |(_, d)| d.iter().copied().collect(),
        )
}

/// True if the path of [`crate::coverage::Entry`] `pattern` matches the
/// first keys of `path`.
pub fn under(pattern: &str, path: &[String]) -> bool {
    let segments: Vec<&str> = pattern.split('/').collect();
    segments.len() <= path.len() && segments.iter().zip(path).all(|(s, k)| matches(s, k))
}

/// True if the config with the root `root` has a stanza at the path
/// `pattern` of [`crate::coverage::Entry`].
pub fn has(root: &Stanza, pattern: &str) -> bool {
    fn walk(s: &Stanza, segments: &[&str]) -> bool {
        let Some((first, rest)) = segments.split_first() else {
            return true;
        };
        s.children()
            .iter()
            .any(|c| matches(first, &c.key) && walk(c, rest))
    }
    walk(root, &pattern.split('/').collect::<Vec<_>>())
}

/// True if a key of the config with the root `root` has the word `word`.
pub fn has_word(root: &Stanza, word: &str) -> bool {
    root.children()
        .iter()
        .any(|c| c.key.split_whitespace().any(|w| w == word) || has_word(c, word))
}

/// ACL declarations can also be routing policy inputs. Disregard that
/// dependency only when each reference is a port filter (checked against
/// sessions separately) or the list is unused in both configurations.
pub(crate) fn independent_acl(before: &Stanza, after: &Stanza, path: &[String]) -> bool {
    let Some(key) = path.first() else {
        return false;
    };
    let words: Vec<_> = key.split_whitespace().collect();
    let name = match words.as_slice() {
        ["ip" | "ipv4" | "ipv6", "access-list", name]
        | ["ip", "access-list", "extended" | "standard", name]
        | ["access-list", name, ..] => *name,
        _ => return false,
    };
    fn consumed(stanza: &Stanza, name: &str) -> bool {
        let words: Vec<_> = stanza.key.split_whitespace().collect();
        if words.contains(&name)
            && !matches!(
                words.as_slice(),
                [
                    "ip" | "ipv4" | "ipv6",
                    "access-list" | "access-group" | "traffic-filter",
                    ..
                ] | ["access-list", ..]
            )
        {
            return true;
        }
        stanza.children().iter().any(|s| consumed(s, name))
    }
    !consumed(before, name) && !consumed(after, name)
}

/// An unhandled line of the config of a device after a layer.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnhandledLine {
    /// The first line of the stanza in the config of the scenario.
    pub line: u32,
    /// The path of the stanza in the coverage report.
    pub path: String,
}

/// The preview of one layer of a scenario.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Preview {
    /// The position of the layer in the scenario, from 1.
    pub layer: usize,
    pub device: String,
    /// The paths of the stanzas that the config before the layer does not
    /// have. A path holds the key of each level, through the mask of the
    /// vendor.
    pub stanzas_added: Vec<Vec<String>>,
    /// The paths of the stanzas with an added, a removed or a changed
    /// stanza directly below them, and of the changed values of a JSON
    /// config.
    pub stanzas_modified: Vec<Vec<String>>,
    /// The paths of the stanzas that the config after the layer does not
    /// have.
    pub stanzas_removed: Vec<Vec<String>>,
    /// The unhandled stanzas of the config of the scenario with a line that
    /// the layer changed last.
    pub unhandled_lines: Vec<UnhandledLine>,
    pub impact_domains: BTreeSet<ImpactDomain>,
}

/// The difference of 2 configs of a device.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Diff {
    pub added: Vec<Vec<String>>,
    pub modified: Vec<Vec<String>>,
    pub removed: Vec<Vec<String>>,
    /// The paths of the added and the removed stanzas with no stanza below
    /// them, and of the changed values.
    pub leaves: Vec<Vec<String>>,
}

fn leaves(s: &Stanza, path: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    path.push(s.key.clone());
    if s.children().is_empty() {
        out.push(path.clone());
    }
    for c in s.children() {
        leaves(c, path, out);
    }
    path.pop();
}

/// Adds the difference of the stanza `a` after the layer and its stanza
/// `b` before the layer, which have other hashes. The child `n` with a key
/// of `a` goes with the child `n` with that key of `b`.
fn walk(a: &Hashed<'_>, b: &Hashed<'_>, path: &mut Vec<String>, out: &mut Diff) {
    let scalar =
        matches!(a.stanza.body, Body::Scalar(_)) || matches!(b.stanza.body, Body::Scalar(_));
    if scalar || std::mem::discriminant(&a.stanza.body) != std::mem::discriminant(&b.stanza.body) {
        out.modified.push(path.clone());
        out.leaves.push(path.clone());
        if scalar {
            return;
        }
    }
    let mut of_key: BTreeMap<&str, Vec<&Hashed<'_>>> = BTreeMap::new();
    for k in &b.children {
        of_key.entry(k.stanza.key.as_str()).or_default().push(k);
    }
    // Compare the order of common siblings. An insertion or deletion on
    // its own changes offsets, but does not reverse a pair of existing keys.
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    let matched: Vec<_> = a
        .children
        .iter()
        .map(|k| {
            let n = seen.entry(k.stanza.key.as_str()).or_default();
            let other = of_key
                .get(k.stanza.key.as_str())
                .and_then(|v| v.get(*n))
                .copied();
            *n += 1;
            other
        })
        .collect();
    let mut later = vec![u32::MAX; matched.len()];
    let mut first = u32::MAX;
    for (i, other) in matched.iter().enumerate().rev() {
        later[i] = first;
        if let Some(other) = other {
            first = first.min(other.stanza.first_line);
        }
    }
    let mut previous = 0;
    let mut direct = false;
    for (i, (k, far)) in a.children.iter().zip(matched).enumerate() {
        if let Some(old) = far {
            let line = old.stanza.first_line;
            if line < previous || line > later[i] {
                direct = true;
                path.push(k.stanza.key.clone());
                out.modified.push(path.clone());
                path.pop();
                leaves(k.stanza, path, &mut out.leaves);
            }
            previous = previous.max(line);
        }
        match far {
            Some(far) if far.hash == k.hash => {}
            Some(far) => {
                path.push(k.stanza.key.clone());
                walk(k, far, path, out);
                path.pop();
            }
            None => {
                direct = true;
                path.push(k.stanza.key.clone());
                out.added.push(path.clone());
                path.pop();
                leaves(k.stanza, path, &mut out.leaves);
            }
        }
    }
    for (key, list) in &of_key {
        for k in list.iter().skip(seen.get(key).copied().unwrap_or(0)) {
            direct = true;
            path.push(k.stanza.key.clone());
            out.removed.push(path.clone());
            path.pop();
            leaves(k.stanza, path, &mut out.leaves);
        }
    }
    if direct && !path.is_empty() {
        out.modified.push(path.clone());
    }
}

/// Ignore line offsets, but preserve sibling order, keys and value kinds.
fn same_structure(a: &Stanza, b: &Stanza) -> bool {
    a.key == b.key
        && match (&a.body, &b.body) {
            (Body::Scalar(a), Body::Scalar(b)) => a == b,
            (Body::Object(a), Body::Object(b)) | (Body::Array(a), Body::Array(b)) => {
                a.len() == b.len() && a.iter().zip(b).all(|(x, y)| same_structure(x, y))
            }
            _ => false,
        }
}

/// The difference of the config with the root `after` to the config with
/// the root `before`.
pub fn diff(before: &Stanza, after: &Stanza) -> Diff {
    let mut out = Diff::default();
    let (a, b) = (hashed(after), hashed(before));
    if a.hash != b.hash {
        walk(&a, &b, &mut Vec::new(), &mut out);
    }
    // An empty preview restores the snapshot. If the trees still differ,
    // treat the whole configuration as changed.
    if out.leaves.is_empty() && !same_structure(before, after) {
        out.modified.push(Vec::new());
        out.leaves.push(Vec::new());
    }
    out.added.sort();
    out.modified.sort();
    out.modified.dedup();
    out.removed.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stanza::{read_indented, read_json};

    fn paths(v: &[Vec<String>]) -> Vec<String> {
        v.iter().map(|p| p.join("/")).collect()
    }

    #[test]
    fn the_difference_of_2_text_configs_has_the_lines_and_the_stanza_above_them() {
        let before = "interface eth1\n mtu 1500\n no shutdown\ninterface eth2\n mtu 1500\n";
        let after = "interface eth1\n mtu 9000\n no shutdown\ninterface eth3\n mtu 1500\n";
        let d = diff(&read_indented(before).root, &read_indented(after).root);
        assert_eq!(
            paths(&d.added),
            ["interface eth1/mtu 9000", "interface eth3"]
        );
        assert_eq!(
            paths(&d.removed),
            ["interface eth1/mtu 1500", "interface eth2"]
        );
        assert_eq!(paths(&d.modified), ["interface eth1"]);
        assert_eq!(
            paths(&d.leaves),
            [
                "interface eth1/mtu 9000",
                "interface eth1/mtu 1500",
                "interface eth3/mtu 1500",
                "interface eth2/mtu 1500"
            ]
        );
        let same = diff(&read_indented(before).root, &read_indented(before).root);
        assert_eq!(same, Diff::default());
    }

    #[test]
    fn the_difference_of_2_json_configs_has_the_changed_value() {
        let before = br#"{"a":{"x":"1","y":"2"},"b":"3"}"#;
        let after = br#"{"a":{"x":"1","y":"9","z":{"q":"1"}}}"#;
        let d = diff(
            &read_json(before).unwrap().root,
            &read_json(after).unwrap().root,
        );
        assert_eq!(paths(&d.added), ["a/z"]);
        assert_eq!(paths(&d.modified), ["a", "a/y"]);
        assert_eq!(paths(&d.removed), ["b"]);
        assert_eq!(paths(&d.leaves), ["a/y", "a/z/q", "b"]);
    }

    #[test]
    fn changing_the_container_preserves_the_path_even_when_the_children_match() {
        let read = |s: &str| read_json(s.as_bytes()).unwrap().root;
        for (object, array) in [
            (r#"{"a":{}}"#, r#"{"a":[]}"#),
            (r#"{"a":{"0":"x"}}"#, r#"{"a":["x"]}"#),
        ] {
            let (o, a) = (read(object), read(array));
            for change in [diff(&o, &a), diff(&a, &o)] {
                assert_eq!(paths(&change.modified), ["a"]);
                assert_eq!(paths(&change.leaves), ["a"]);
            }
        }
        assert_eq!(paths(&diff(&read("{}"), &read("[]")).leaves), [""]);
        let changed = diff(&read(r#"{"a":{"x":1}}"#), &read(r#"{"a":[2]}"#));
        assert_eq!(paths(&changed.added), ["a/0"]);
        assert_eq!(paths(&changed.removed), ["a/x"]);
        assert_eq!(paths(&changed.modified), ["a"]);
    }

    #[test]
    fn structural_equality_ignores_offsets_and_preserves_policy_order() {
        let rules = |lines: &str| read_indented(lines).root;
        let first = rules("permit tcp\ndeny ip");
        let shifted = rules("! comment\npermit tcp\n\ndeny ip");
        let reversed = rules("deny ip\npermit tcp");
        assert!(same_structure(&first, &shifted));
        assert_eq!(diff(&first, &shifted), Diff::default());
        assert!(!same_structure(&first, &reversed));
        assert!(!same_structure(
            &read_json(br#"{"a":{}}"#).unwrap().root,
            &read_json(br#"{"a":[]}"#).unwrap().root,
        ));
    }

    #[test]
    fn the_path_with_the_most_segments_gives_the_domains_and_no_path_gives_each_domain() {
        use ImpactDomain::*;
        let table: &ImpactTable = &[
            ("interface */description ..", &[]),
            ("interface */ip access-group ..", &[Filter]),
            ("router bgp ..", &[Bgp]),
            ("router bgp ../neighbor */description ..", &[]),
        ];
        let of = |path: &[&str]| {
            let path: Vec<String> = path.iter().map(|s| s.to_string()).collect();
            domains(table, &path).into_iter().collect::<Vec<_>>()
        };
        assert_eq!(of(&["interface eth1", "ip access-group A in"]), [Filter]);
        assert_eq!(of(&["interface eth1", "description x"]), []);
        assert_eq!(
            of(&["router bgp 64500", "neighbor 192.0.2.1", "remote-as 1"]),
            [Bgp]
        );
        assert_eq!(
            of(&["router bgp 64500", "neighbor 192.0.2.1", "description x"]),
            []
        );
        assert_eq!(
            of(&["interface eth1", "service-policy input X"]),
            ImpactDomain::ALL
        );
        assert_eq!(of(&["interface eth1"]), ImpactDomain::ALL);
    }
}
