//! The file of a config for the spans of its lines, and the line map of a
//! candidate config that replaces a section.

use std::collections::BTreeMap;

use rsim_core::SourceSpan;

use crate::stanza::{Body, Stanza};

/// The lines of a candidate config that the base config has too, each with
/// its line in the base config.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LineMap {
    /// The file of the base config.
    pub file: String,
    /// The lines of the stanzas with the same key and the same body.
    pub lines: BTreeMap<u32, u32>,
    /// The line of the key, and the last line with no child on it, of each
    /// stanza with the same key and another body.
    pub keys: BTreeMap<u32, u32>,
    /// The files of the source layers of the device, in the order of the
    /// layers.
    pub layers: Vec<String>,
    /// The position in `layers` of the last layer that changed a line. A
    /// line of `lines` has no entry.
    pub owner: BTreeMap<u32, usize>,
    /// Interface headers whose address or attachment commands changed,
    /// including deletions. The two flags cover IPv4 and IPv6 respectively.
    pub addressing: BTreeMap<u32, [bool; 2]>,
    /// Thresholds at capture, only for aggregates whose limits changed.
    pub(crate) bundle_limits: BTreeMap<String, crate::bundles::Limits>,
}

/// The file of a config. With a line map, the file is a candidate config.
#[derive(Clone, Copy, Debug)]
pub struct SourceFile<'a> {
    file: &'a str,
    base: Option<&'a LineMap>,
}

impl<'a> SourceFile<'a> {
    pub fn new(file: &'a str) -> Self {
        Self { file, base: None }
    }

    /// The candidate config `file` with the line map to its base config.
    pub fn patched(file: &'a str, base: Option<&'a LineMap>) -> Self {
        Self { file, base }
    }

    pub fn file(&self) -> &'a str {
        self.file
    }

    /// A surviving line can have the same span even after its interface
    /// leaves a VRF. Use the complete command group for observation reuse.
    pub(crate) fn addressing_changed(&self, header: u32, ipv4: bool) -> bool {
        self.base.is_some_and(|m| {
            (!m.lines.contains_key(&header) && !m.keys.contains_key(&header))
                || m.addressing
                    .get(&header)
                    .is_some_and(|changed| changed[usize::from(!ipv4)])
        })
    }

    /// The span of line 1 of the config, in the base config for a candidate
    /// config.
    pub fn first_line(&self) -> SourceSpan {
        match self.base {
            Some(m) => SourceSpan::line(&m.file, 1),
            None => SourceSpan::line(self.file, 1),
        }
    }

    /// The span of the lines `first` to `last`. In a candidate config, a
    /// range gives lines of the base config in 2 cases:
    ///
    /// - Each line is a line of [`LineMap::lines`], and their lines of the
    ///   base config are consecutive.
    /// - The range is one line of [`LineMap::keys`].
    ///
    /// Each other range has the file of the last layer of
    /// [`LineMap::owner`] of its lines, else the file of the config.
    pub fn span(&self, first: u32, last: u32) -> SourceSpan {
        let Some(m) = self.base else {
            return SourceSpan::new(self.file, first, last);
        };
        if let Some(&start) = m.lines.get(&first)
            && (first..=last).all(|n| m.lines.get(&n) == Some(&(start + (n - first))))
        {
            return SourceSpan::new(&m.file, start, start + (last - first));
        }
        if let Some(&line) = m.keys.get(&first).filter(|_| first == last) {
            return SourceSpan::line(&m.file, line);
        }
        // The file of the last layer that changed a line of the range.
        let file = (first..=last)
            .filter_map(|n| m.owner.get(&n))
            .max()
            .and_then(|i| m.layers.get(*i))
            .map_or(self.file, String::as_str);
        SourceSpan::new(file, first, last)
    }
}

/// The spans of the rules `rules`, sorted, with no repeat.
pub(crate) fn rule_spans<'r, A: 'r>(
    rules: impl IntoIterator<Item = &'r rsim_functions::Rule<A>>,
) -> Vec<SourceSpan> {
    let mut out: Vec<SourceSpan> = rules
        .into_iter()
        .flat_map(|r| r.spans.iter().cloned())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// `spans`, else `fallback` when `spans` is empty.
pub(crate) fn or_span(
    spans: Vec<SourceSpan>,
    fallback: impl FnOnce() -> SourceSpan,
) -> Vec<SourceSpan> {
    if spans.is_empty() {
        vec![fallback()]
    } else {
        spans
    }
}

impl<'a> From<&'a str> for SourceFile<'a> {
    fn from(file: &'a str) -> Self {
        Self::new(file)
    }
}

impl<'a> From<&'a String> for SourceFile<'a> {
    fn from(file: &'a String) -> Self {
        Self::new(file)
    }
}

/// Compare Cisco attachment and address commands in an interface of a
/// source layer. A configuration can remove a VRF or change the VLAN
/// without changing the address line. Retain the observation across
/// unrelated edits such as a description or an ACL change.
fn addressing_changes(base: &Stanza, candidate: &Stanza) -> [bool; 2] {
    fn commands(stanza: &Stanza, ipv4: bool) -> impl Iterator<Item = &str> {
        stanza
            .children()
            .iter()
            .map(|line| line.key.as_str())
            .filter(move |key| {
                let mut words = key.split_whitespace();
                match (words.next(), words.next(), words.next()) {
                    (Some("vrf" | "encapsulation" | "shutdown" | "channel-group"), _, _)
                    | (Some("ip"), Some("vrf"), Some("forwarding"))
                    | (Some("switchport"), None, _)
                    | (Some("bundle"), Some("id"), _) => true,
                    (Some("ip" | "ipv4"), Some("address" | "unnumbered" | "forward"), _)
                    | (Some("no"), Some("ip"), Some("address")) => ipv4,
                    (
                        Some("ipv6"),
                        Some("address" | "enable" | "unnumbered" | "forward" | "link-local"),
                        _,
                    ) => !ipv4,
                    _ => false,
                }
            })
    }
    [true, false].map(|ipv4| commands(base, ipv4).ne(commands(candidate, ipv4)))
}

/// A stanza with the hash of its key and its body.
pub(crate) struct Hashed<'a> {
    pub(crate) stanza: &'a Stanza,
    pub(crate) hash: blake3::Hash,
    pub(crate) children: Vec<Hashed<'a>>,
}

pub(crate) fn hashed(s: &Stanza) -> Hashed<'_> {
    let children: Vec<Hashed<'_>> = s.children().iter().map(hashed).collect();
    let mut h = blake3::Hasher::new();
    h.update(&(s.key.len() as u64).to_le_bytes());
    h.update(s.key.as_bytes());
    match &s.body {
        Body::Object(_) => h.update(b"o"),
        Body::Array(_) => h.update(b"a"),
        Body::Scalar(text) => h.update(b"s").update(text.as_bytes()),
    };
    for c in &children {
        h.update(c.hash.as_bytes());
    }
    Hashed {
        stanza: s,
        hash: h.finalize(),
        children,
    }
}

/// True if each stanza below `c` has the same offset from the first line of
/// `c` as its stanza below `b`. The 2 stanzas have the same hash.
fn aligned(c: &Hashed<'_>, b: &Hashed<'_>) -> bool {
    let offset = |x: &Hashed<'_>, root: &Hashed<'_>| {
        (
            x.stanza.first_line - root.stanza.first_line,
            x.stanza.last_line - root.stanza.first_line,
        )
    };
    fn walk<'x>(x: &'x Hashed<'x>, out: &mut Vec<&'x Hashed<'x>>) {
        out.push(x);
        for c in &x.children {
            walk(c, out);
        }
    }
    let (mut cs, mut bs) = (Vec::new(), Vec::new());
    walk(c, &mut cs);
    walk(b, &mut bs);
    cs.len() == bs.len()
        && cs
            .iter()
            .zip(&bs)
            .all(|(x, y)| offset(x, c) == offset(y, b))
}

/// Adds the lines of the stanza `c` of the candidate config and of its
/// stanza `b` of the base config to `out`.
///
/// - 2 stanzas with the same hash give each line of the stanza as a line
///   of [`LineMap::lines`].
/// - 2 stanzas with the same kind of body and other hashes give the line of
///   the key and the last line, when no child is on that line, as lines of
///   [`LineMap::keys`], and the lines of their children.
///
/// The child `n` with a key of `c` goes with the child `n` with that key of
/// `b`.
fn pair(c: &Hashed<'_>, b: &Hashed<'_>, out: &mut LineMap) {
    let (cs, bs) = (c.stanza, b.stanza);
    if c.hash == b.hash && aligned(c, b) {
        for n in cs.first_line..=cs.last_line {
            out.lines.insert(n, bs.first_line + (n - cs.first_line));
        }
        return;
    }
    if std::mem::discriminant(&cs.body) != std::mem::discriminant(&bs.body)
        || matches!(cs.body, Body::Scalar(_))
    {
        return;
    }
    if cs.key.starts_with("interface ") {
        let before = crate::bundles::Limits::of(bs);
        if before != crate::bundles::Limits::of(cs) {
            out.bundle_limits
                .insert(cs.key["interface ".len()..].trim().to_owned(), before);
        }
        let changed = addressing_changes(bs, cs);
        if changed != [false, false] {
            out.addressing.insert(cs.first_line, changed);
        }
    }
    let head = |x: &Hashed<'_>| {
        x.children
            .first()
            .is_none_or(|k| k.stanza.first_line > x.stanza.first_line)
    };
    let tail = |x: &Hashed<'_>| {
        x.children
            .last()
            .is_none_or(|k| k.stanza.last_line < x.stanza.last_line)
    };
    if head(c) && head(b) {
        out.keys.insert(cs.first_line, bs.first_line);
    }
    if tail(c) && tail(b) && cs.last_line > cs.first_line && bs.last_line > bs.first_line {
        out.keys.insert(cs.last_line, bs.last_line);
    }
    let mut of_key: BTreeMap<&str, Vec<&Hashed<'_>>> = BTreeMap::new();
    for k in &b.children {
        of_key.entry(k.stanza.key.as_str()).or_default().push(k);
    }
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    for k in &c.children {
        let n = seen.entry(k.stanza.key.as_str()).or_default();
        if let Some(far) = of_key.get(k.stanza.key.as_str()).and_then(|v| v.get(*n)) {
            pair(k, far, out);
        }
        *n += 1;
    }
}

/// The line map of the candidate config with the root `candidate` to the
/// base config `file` with the root `base`.
pub fn line_map(file: &str, base: &Stanza, candidate: &Stanza) -> LineMap {
    let mut out = LineMap {
        file: file.to_string(),
        ..LineMap::default()
    };
    pair(&hashed(candidate), &hashed(base), &mut out);
    out
}

/// The line map of a candidate config that the source layers of a device
/// make, to the base config `file`. `roots` holds the root of the base
/// config and then the root of the config after each layer, and `layers`
/// holds the file of each layer.
///
/// The owner of a line that the base config does not have is the last layer
/// whose config before it does not have the line in a stanza with the same
/// key and the same body.
pub fn stacked_map(file: &str, layers: Vec<String>, roots: &[&Stanza]) -> LineMap {
    let (Some(base), Some(last)) = (roots.first(), roots.last()) else {
        return LineMap::default();
    };
    let mut out = line_map(file, base, last);
    let steps: Vec<LineMap> = roots.windows(2).map(|w| line_map("", w[0], w[1])).collect();
    for line in 1..=last.last_line {
        if out.lines.contains_key(&line) {
            continue;
        }
        let mut at = line;
        for (n, step) in steps.iter().enumerate().rev() {
            match step.lines.get(&at) {
                Some(before) => at = *before,
                None => {
                    out.owner.insert(line, n);
                    break;
                }
            }
        }
    }
    out.layers = layers;
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stanza::{read_indented, read_json};

    fn text_map(base: &str, candidate: &str) -> LineMap {
        line_map(
            "r1/config",
            &read_indented(base).root,
            &read_indented(candidate).root,
        )
    }

    fn map(pairs: &[(u32, u32)]) -> BTreeMap<u32, u32> {
        pairs.iter().copied().collect()
    }

    const LAYER: &str = "layer 1: replace-section r1/config";

    #[test]
    fn address_observations_follow_the_attachment_and_the_edited_family() {
        let config = |lines: &str| {
            format!("interface Ethernet1/2\n description edge\n{lines} ip address dhcp\n")
        };
        let base = config(" vrf member RED\n ipv6 forward\n");
        for (next, expected) in [
            (base.replace("edge", "other"), [false, false]),
            (base.replace(" ipv6 forward\n", ""), [false, true]),
            (
                base.replace(" ip address dhcp\n", " ip forward\n"),
                [true, false],
            ),
            (base.replace(" vrf member RED\n", ""), [true, true]),
            (base.clone(), [false, false]),
        ] {
            let map = text_map(&base, &next);
            let source = SourceFile::patched(LAYER, Some(&map));
            assert_eq!(
                [true, false].map(|v4| source.addressing_changed(1, v4)),
                expected,
                "{next}"
            );
        }
    }

    #[test]
    fn a_line_at_the_top_moves_each_stanza_and_a_changed_child_keeps_its_siblings() {
        let base = "hostname r1\n!\ninterface eth1\n description a\n mtu 1500\n!\ninterface eth2\n description b\n";
        let candidate = "banner x\nhostname r1\n!\ninterface eth1\n description a\n mtu 9000\n!\ninterface eth2\n description b\n";
        let m = text_map(base, candidate);
        assert_eq!(m.lines, map(&[(2, 1), (5, 4), (8, 7), (9, 8)]));
        assert_eq!(m.keys, map(&[(4, 3)]));
        let s = SourceFile::patched(LAYER, Some(&m));
        // An unchanged stanza has the lines of the base config.
        assert_eq!(s.span(8, 9), SourceSpan::new("r1/config", 7, 8));
        assert_eq!(s.span(5, 5), SourceSpan::new("r1/config", 4, 4));
        // The key line of a stanza with a changed child has its line of the
        // base config.
        assert_eq!(s.span(4, 4), SourceSpan::new("r1/config", 3, 3));
        // A new line, a changed line and a stanza with a changed child have
        // the lines of the candidate config.
        assert_eq!(s.span(1, 1), SourceSpan::new(LAYER, 1, 1));
        assert_eq!(s.span(6, 6), SourceSpan::new(LAYER, 6, 6));
        assert_eq!(s.span(4, 6), SourceSpan::new(LAYER, 4, 6));
        assert_eq!(s.span(4, 5), SourceSpan::new(LAYER, 4, 5));
    }

    #[test]
    fn a_stanza_with_no_last_line_of_the_base_has_the_lines_of_the_candidate() {
        let base = "interface eth1\n description a\n mtu 1500\ninterface eth2\n";
        let candidate = "interface eth1\n description a\ninterface eth2\n";
        let m = text_map(base, candidate);
        assert_eq!(m.lines, map(&[(2, 2), (3, 4)]));
        assert_eq!(m.keys, map(&[(1, 1)]));
        let s = SourceFile::patched(LAYER, Some(&m));
        assert_eq!(s.span(1, 2), SourceSpan::new(LAYER, 1, 2));
        assert_eq!(s.span(2, 2), SourceSpan::new("r1/config", 2, 2));
        assert_eq!(s.span(3, 3), SourceSpan::new("r1/config", 4, 4));
        // 2 stanzas that are not consecutive in the base config.
        assert_eq!(s.span(2, 3), SourceSpan::new(LAYER, 2, 3));
    }

    #[test]
    fn the_second_stanza_with_a_key_goes_with_the_second_stanza_of_the_base() {
        crate::cases::check!(
            the_second_stanza_with_a_key_goes_with_the_second_stanza_of_the_base_case,
            a_comment_that_moves_inside_a_stanza_gives_the_lines_of_its_stanzas_only,
        );
    }

    fn the_second_stanza_with_a_key_goes_with_the_second_stanza_of_the_base_case() {
        let base = "route-map A permit 10\n match x\nroute-map A permit 10\n match y\n";
        let candidate = "route-map A permit 10\n match x\nroute-map A permit 10\n match z\n";
        let m = text_map(base, candidate);
        assert_eq!(m.lines, map(&[(1, 1), (2, 2)]));
        assert_eq!(m.keys, map(&[(3, 3)]));
    }

    fn a_comment_that_moves_inside_a_stanza_gives_the_lines_of_its_stanzas_only() {
        let base = "interface eth1\n description a\n !\n mtu 1500\n";
        let candidate = "interface eth1\n !\n description a\n mtu 1500\n";
        let m = text_map(base, candidate);
        assert_eq!(m.lines, map(&[(3, 2), (4, 4)]));
        assert_eq!(m.keys, map(&[(1, 1)]));
    }

    #[test]
    fn a_json_member_that_changes_keeps_the_other_members_and_the_braces() {
        let base = br#"{"a":{"x":"1","y":"2"},"b":"3"}"#;
        let candidate = br#"{"a":{"x":"1","y":"9"},"b":"3","c":"4"}"#;
        let m = line_map(
            "r1/config",
            &read_json(base).unwrap().root,
            &read_json(candidate).unwrap().root,
        );
        // Lines of the candidate: 1 `{`, 2 `"a": {`, 3 x, 4 y, 5 `}`, 6 b,
        // 7 c, 8 `}`. The base has no line 7.
        assert_eq!(m.lines, map(&[(3, 3), (6, 6)]));
        assert_eq!(m.keys, map(&[(1, 1), (2, 2), (5, 5), (8, 7)]));
        let s = SourceFile::patched(LAYER, Some(&m));
        assert_eq!(s.span(2, 5), SourceSpan::new(LAYER, 2, 5));
    }

    #[test]
    fn a_line_has_the_file_of_the_last_layer_that_changed_it() {
        let base = "interface eth1\n mtu 1500\ninterface eth2\n mtu 1500\nhostname r1\n";
        let one = "interface eth1\n mtu 9000\ninterface eth2\n mtu 1500\nhostname r1\n";
        let two =
            "interface eth1\n mtu 9000\ninterface eth2\n mtu 1400\n description b\nhostname r1\n";
        let roots = [base, one, two].map(|t| read_indented(t).root);
        let m = stacked_map(
            "r1/config",
            vec!["layer 1".into(), "layer 3".into()],
            &roots.iter().collect::<Vec<_>>(),
        );
        assert_eq!(
            m.owner,
            map(&[(1, 0), (2, 0), (3, 1), (4, 1), (5, 1)])
                .into_iter()
                .map(|(a, b)| (a, b as usize))
                .collect()
        );
        let s = SourceFile::patched("layer 3", Some(&m));
        assert_eq!(s.span(1, 2), SourceSpan::new("layer 1", 1, 2));
        assert_eq!(s.span(2, 2), SourceSpan::new("layer 1", 2, 2));
        assert_eq!(s.span(3, 5), SourceSpan::new("layer 3", 3, 5));
        assert_eq!(s.span(6, 6), SourceSpan::new("r1/config", 5, 5));
        // The key line of a stanza with a changed child is a line of the
        // base config.
        assert_eq!(s.span(1, 1), SourceSpan::new("r1/config", 1, 1));
    }

    #[test]
    fn a_source_with_no_line_map_gives_its_own_lines() {
        let s = SourceFile::new("r1/config");
        assert_eq!(s.span(3, 4), SourceSpan::new("r1/config", 3, 4));
        assert_eq!(SourceFile::from("r1/config").file(), "r1/config");
    }
}
