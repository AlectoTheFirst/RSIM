//! The edits of a config that the layers `merge-snippet` and `patch-stanza`
//! make: on the lines of an indented config and on the value of a JSON
//! config. Each edit gives the text of the candidate config.

use serde_json::Value;

use crate::coverage::matches as words_match;
use crate::stanza::{Body, Document, Stanza};

/// The reader of an indented config of a vendor.
pub type Reader = fn(&[u8]) -> Document;

/// The rule of a line of a snippet that is not in the config.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineRule {
    /// The line takes the place of the sibling with the same rule and the
    /// same first `n` words. With no such sibling, it is the last child.
    Replace(usize),
    /// The line takes the place of the sibling with the same rule. With no
    /// such sibling, it is the last child.
    Same,
    /// The line takes the place of each sibling with the same first `n`
    /// words. With no such sibling, it is the last child.
    Group(usize),
    /// The line is the last child.
    Add,
    /// Append the entry with an implicit sequence number. The first
    /// number and the step are both the value of the rule.
    Implicit(u64),
    /// The first word is a sequence number. The line takes the place of the
    /// sibling with the same number, else it goes before the first sibling
    /// with a larger number.
    Ordered,
    /// The config holds one line with the same first `n` words. The merge
    /// refuses a second one.
    Single(usize),
}

/// The merge rules of the indented config of a vendor.
#[derive(Clone, Copy, Debug)]
pub struct MergeRules {
    /// The word that negates a line.
    pub negation: &'static str,
    /// The spaces of a child line of a stanza with no child.
    pub indent: usize,
    /// The last line of the config, which stays the last line.
    pub last_line: Option<&'static str>,
    /// The rule of each line, by a path of [`crate::coverage::Entry`]. The
    /// last segment matches the line, and the segments before it match the
    /// last stanzas above the line. The first path that matches decides.
    pub lines: &'static [(&'static str, LineRule)],
    /// The word patterns of the negated lines that the config holds as
    /// lines, for example `no shutdown`.
    pub kept_negations: &'static [&'static str],
}

fn sequence(key: &str) -> Option<u64> {
    let mut words = key.split_whitespace();
    let first = words.next()?;
    if first == "sequence" {
        words.next()?.parse().ok()
    } else {
        first.parse().ok()
    }
}

impl MergeRules {
    /// The position and the rule of the first entry that matches the line
    /// below the stanzas of `above`.
    fn rule(&self, above: &[Step], line: &str) -> Option<(usize, LineRule)> {
        self.lines.iter().enumerate().find_map(|(i, (p, r))| {
            let mut segments = p.rsplit('/');
            let fits = segments.next().is_some_and(|s| words_match(s, line))
                && segments
                    .zip(above.iter().rev().map(Some).chain(std::iter::repeat(None)))
                    .all(|(s, k)| k.is_some_and(|k| words_match(s, &k.key)));
            fits.then_some((i, *r))
        })
    }

    fn keeps(&self, line: &str) -> bool {
        self.kept_negations.iter().any(|p| words_match(p, line))
    }

    /// Refuse a positional edit that describes an ACL a device could
    /// never store in this order. A merge places entries by number.
    pub(crate) fn check_order(&self, before: &Document, after: &Document) -> Result<(), String> {
        for parent in after.root.children() {
            if !matches!(
                parent.key.split_whitespace().collect::<Vec<_>>().as_slice(),
                ["ip" | "ipv4" | "ipv6", "access-list", ..]
            ) {
                continue;
            }
            let path = [Step::new(parent.key.clone())];
            let mut last = None;
            let mut numbered = false;
            let mut implicit = false;
            for child in parent.children() {
                let seq = match self.rule(&path, &child.key).map(|(_, r)| r) {
                    Some(LineRule::Ordered) => {
                        numbered = true;
                        sequence(&child.key).ok_or("the ACL entry has no sequence number")?
                    }
                    Some(LineRule::Implicit(step)) => {
                        implicit = true;
                        last.unwrap_or(0u64)
                            .checked_add(step)
                            .ok_or("ACL sequence overflow")?
                    }
                    _ => continue,
                };
                if last.is_some_and(|n| n >= seq) {
                    let unchanged = before.root.children().iter().any(|old| {
                        old.key == parent.key
                            && old
                                .children()
                                .iter()
                                .map(|c| &c.key)
                                .eq(parent.children().iter().map(|c| &c.key))
                    });
                    if unchanged {
                        break;
                    }
                    return Err(format!(
                        "line {}: ACL sequence numbers must be unique and increasing",
                        child.first_line
                    ));
                }
                last = Some(seq);
            }
            if numbered && implicit {
                self.implicit_numbers(parent)?;
            }
        }
        Ok(())
    }

    /// The implicit numbers of entries under a top-level ordered list,
    /// indexed by child position. Refuse an ambiguous list on an ordered edit.
    fn implicit_numbers(&self, parent: &Stanza) -> Result<Vec<(usize, u64)>, &'static str> {
        let mut implicit = Vec::new();
        if !self.lines.iter().any(|(path, rule)| {
            matches!(rule, LineRule::Implicit(_))
                && path
                    .rsplit_once('/')
                    .is_some_and(|(p, _)| words_match(p, &parent.key))
        }) {
            return Ok(implicit);
        }
        let path = [Step::new(parent.key.clone())];
        let mut last = 0u64;
        let mut unnumbered_note = false;
        for (i, entry) in parent.children().iter().enumerate() {
            let next = match self.rule(&path, &entry.key).map(|(_, r)| r) {
                Some(LineRule::Implicit(step)) => {
                    let n = last.checked_add(step).ok_or("sequence number overflow")?;
                    implicit.push((i, n));
                    n
                }
                Some(LineRule::Ordered) => entry
                    .key
                    .split_whitespace()
                    .next()
                    .and_then(|n| n.parse().ok())
                    .ok_or("the entry has no sequence number")?,
                Some(LineRule::Add) => {
                    unnumbered_note = true;
                    continue;
                }
                _ => return Err("the sequence of an entry is not known"),
            };
            if next <= last || !entry.children().is_empty() {
                return Err("the entries have no unique increasing sequence");
            }
            last = next;
        }
        if unnumbered_note && !implicit.is_empty() {
            return Err("the sequence of an entry is not known");
        }
        Ok(implicit)
    }

    /// The same entry has the same comparison key before and after a merge
    /// spells out its number. The original source lines stay unchanged.
    pub(crate) fn comparison_keys(&self, doc: &mut Document) {
        if let Body::Object(stanzas) = &mut doc.root.body {
            for parent in stanzas {
                if let Ok(numbers) = self.implicit_numbers(parent)
                    && let Body::Object(entries) = &mut parent.body
                {
                    for (i, number) in numbers {
                        entries[i].key = format!("{number} {}", entries[i].key);
                    }
                }
            }
        }
    }
}

/// One level of the path of a stanza: the key, and the position of the
/// stanza among the siblings with that key, from 0.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Step {
    pub key: String,
    pub index: usize,
}

impl Step {
    pub fn new(key: impl Into<String>) -> Step {
        Step {
            key: key.into(),
            index: 0,
        }
    }
}

/// The edit of a `patch-stanza` layer on the stanza of its path.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StanzaOp {
    /// The text takes the place of the stanza. On a JSON config, a path
    /// whose last key is not in its parent adds the member.
    Set(String),
    /// The stanza is removed.
    Delete,
    /// The text goes before the stanza, as a sibling.
    InsertBefore(String),
    /// The text goes after the stanza, as a sibling.
    InsertAfter(String),
}

impl StanzaOp {
    /// The word of the edit.
    pub fn word(&self) -> &'static str {
        match self {
            StanzaOp::Set(_) => "set",
            StanzaOp::Delete => "delete",
            StanzaOp::InsertBefore(_) => "insert-before",
            StanzaOp::InsertAfter(_) => "insert-after",
        }
    }

    /// The text of the edit.
    pub fn text(&self) -> &str {
        match self {
            StanzaOp::Set(t) | StanzaOp::InsertBefore(t) | StanzaOp::InsertAfter(t) => t,
            StanzaOp::Delete => "",
        }
    }
}

fn indent_of(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

/// The lines of an indented config with the stanzas of its reader.
struct Text {
    lines: Vec<String>,
    doc: Document,
}

impl Text {
    fn read(text: &str, read: Reader) -> Text {
        Text {
            lines: text.lines().map(str::to_string).collect(),
            doc: read(text.as_bytes()),
        }
    }

    fn write(&self) -> String {
        let mut out = self.lines.join("\n");
        out.push('\n');
        out
    }

    fn again(&mut self, read: Reader) {
        self.doc = read(self.write().as_bytes());
    }

    fn line(&self, n: u32) -> &str {
        &self.lines[n as usize - 1]
    }

    /// The stanza at the path below the root. An error states the first
    /// level with no stanza, by its position from 1.
    fn at(&self, path: &[Step]) -> Result<&Stanza, String> {
        let mut s = &self.doc.root;
        for (i, step) in path.iter().enumerate() {
            s = s
                .children()
                .iter()
                .filter(|c| c.key == step.key)
                .nth(step.index)
                .ok_or_else(|| format!("no stanza at level {} of the path", i + 1))?;
        }
        Ok(s)
    }

    /// The indentation of the children of the stanza at the path.
    fn child_indent(&self, path: &[Step], rules: &MergeRules) -> Result<usize, String> {
        let s = self.at(path)?;
        if path.is_empty() {
            return Ok(0);
        }
        Ok(match s.children().first() {
            Some(c) => indent_of(self.line(c.first_line)),
            None => indent_of(self.line(s.first_line)) + rules.indent,
        })
    }

    /// The line after which a new last child of the stanza at the path
    /// goes. 0 is the top of the text.
    fn end_of(&self, path: &[Step], rules: &MergeRules) -> Result<u32, String> {
        let s = self.at(path)?;
        if !path.is_empty() {
            return Ok(s.last_line);
        }
        let last = s.children().last();
        Ok(match (last, rules.last_line) {
            (Some(c), Some(l)) if c.key == l => c.first_line - 1,
            (Some(c), _) => c.last_line,
            (None, _) => 0,
        })
    }

    fn remove(&mut self, first: u32, last: u32) {
        self.lines.drain(first as usize - 1..last as usize);
    }

    /// Puts the lines after the line `after`. 0 is the top of the text.
    fn insert(&mut self, after: u32, new: Vec<String>) {
        let at = after as usize;
        self.lines.splice(at..at, new);
    }
}

/// The lines of the stanza and of the stanzas below it, with the stanza at
/// `indent` spaces and each level `step` spaces deeper.
fn block(s: &Stanza, indent: usize, step: usize, out: &mut Vec<String>) {
    out.push(format!("{}{}", " ".repeat(indent), s.key));
    for c in s.children() {
        block(c, indent + step, step, out);
    }
}

/// The lines of the top stanzas of `text`, at `indent` spaces.
fn blocks(text: &str, read: Reader, indent: usize, step: usize) -> Vec<String> {
    let mut out = Vec::new();
    for s in read(text.as_bytes()).root.children() {
        block(s, indent, step, &mut out);
    }
    out
}

fn first_words(line: &str, n: usize) -> Vec<&str> {
    line.split_whitespace().take(n).collect()
}

/// Merges the stanza `s` of the snippet into the stanza at `path` of the
/// config. `at` is the line of `s` in the snippet, for the error text.
fn merge_stanza(
    text: &mut Text,
    path: &mut Vec<Step>,
    s: &Stanza,
    read: Reader,
    rules: &MergeRules,
) -> Result<(), String> {
    let at = s.first_line;
    let err = |what: &str| format!("line {at} of the snippet: {what}");
    if matches!(rules.rule(path, &s.key), Some((_, LineRule::Ordered))) {
        let parent = text.at(path).map_err(|e| err(&e))?;
        let numbers = rules.implicit_numbers(parent).map_err(err)?;
        if !numbers.is_empty() {
            let lines: Vec<_> = numbers
                .into_iter()
                .map(|(i, n)| (parent.children()[i].first_line, n))
                .collect();
            for (line, number) in lines {
                let entry = &mut text.lines[line as usize - 1];
                entry.insert_str(indent_of(entry), &format!("{number} "));
            }
            text.again(read);
        }
    }
    let parent = text.at(path).map_err(|e| err(&e))?;
    let same: Vec<&Stanza> = parent
        .children()
        .iter()
        .filter(|c| c.key == s.key)
        .collect();
    if !s.children().is_empty() {
        match same.len() {
            0 => {}
            1 => {
                path.push(Step::new(s.key.clone()));
                for c in s.children() {
                    merge_stanza(text, path, c, read, rules)?;
                }
                path.pop();
                return Ok(());
            }
            n => return Err(err(&format!("the config has {n} stanzas with this line"))),
        }
    } else if !same.is_empty() {
        if let Some((_, LineRule::Group(n))) = rules.rule(path, &s.key) {
            let id = first_words(&s.key, n);
            let others: Vec<(u32, u32)> = parent
                .children()
                .iter()
                .filter(|c| c.key != s.key && first_words(&c.key, n) == id)
                .map(|c| (c.first_line, c.last_line))
                .collect();
            for (first, last) in others.iter().rev() {
                text.remove(*first, *last);
            }
            if !others.is_empty() {
                text.again(read);
            }
        }
        return Ok(());
    }
    let negated = s
        .key
        .strip_prefix(rules.negation)
        .and_then(|r| r.strip_prefix(' '))
        .map(str::trim);
    if let Some(x) = negated.filter(|_| s.children().is_empty()) {
        let exact: Vec<(u32, u32)> = parent
            .children()
            .iter()
            .filter(|c| c.key == x)
            .map(|c| (c.first_line, c.last_line))
            .collect();
        let prefix: Vec<(u32, u32)> = parent
            .children()
            .iter()
            .filter(|c| c.key.strip_prefix(x).is_some_and(|r| r.starts_with(' ')))
            .map(|c| (c.first_line, c.last_line))
            .collect();
        let keeps = rules.keeps(&s.key);
        let hit = match (exact.as_slice(), prefix.as_slice()) {
            ([one], _) => Some(*one),
            ([], [one]) => Some(*one),
            ([], []) if keeps => None,
            ([], []) => return Err(err("the config has no line that this line negates")),
            (e, p) => {
                return Err(err(&format!(
                    "this line negates {} lines of the config",
                    e.len().max(p.len())
                )));
            }
        };
        if let Some((first, last)) = hit {
            text.remove(first, last);
            text.again(read);
        }
        if !keeps {
            return Ok(());
        }
    } else {
        // A line takes out each negated line of its first words.
        let negated_start = |c: &Stanza| {
            c.key
                .strip_prefix(rules.negation)
                .and_then(|r| r.strip_prefix(' '))
                .is_some_and(|x| {
                    s.key == x || s.key.strip_prefix(x).is_some_and(|r| r.starts_with(' '))
                })
        };
        while let Some((first, last)) = text
            .at(path)
            .map_err(|e| err(&e))?
            .children()
            .iter()
            .find(|c| negated_start(c))
            .map(|c| (c.first_line, c.last_line))
        {
            text.remove(first, last);
            text.again(read);
        }
    }
    let indent = text.child_indent(path, rules).map_err(|e| err(&e))?;
    let mut new = Vec::new();
    block(s, indent, rules.indent, &mut new);
    let parent = text.at(path).map_err(|e| err(&e))?;
    let siblings = || parent.children().iter().filter(|c| c.key != s.key);
    let end = text.end_of(path, rules).map_err(|e| err(&e))?;
    let leaf = |c: &Stanza| -> Result<(u32, u32), String> {
        if c.children().is_empty() && s.children().is_empty() {
            Ok((c.first_line, c.last_line))
        } else {
            Err(err(
                "the line that it replaces is a stanza with lines below it",
            ))
        }
    };
    // The line range that the new lines replace, and the line after which
    // they go.
    let found = rules.rule(path, &s.key);
    let one = |hits: Vec<&Stanza>| -> Result<(Option<(u32, u32)>, u32), String> {
        match hits.as_slice() {
            [] => Ok((None, end)),
            [one] => {
                let r = leaf(one)?;
                Ok((Some(r), r.0 - 1))
            }
            more => Err(err(&format!(
                "the config has {} lines that this line can replace",
                more.len()
            ))),
        }
    };
    // The other lines that the new lines replace, in the order of the config.
    let mut more: Vec<(u32, u32)> = Vec::new();
    let (replace, after): (Option<(u32, u32)>, u32) = match found.map(|f| f.1) {
        Some(LineRule::Group(n)) => {
            let id = first_words(&s.key, n);
            let hits = siblings()
                .filter(|c| first_words(&c.key, n) == id)
                .map(leaf)
                .collect::<Result<Vec<_>, _>>()?;
            match hits.split_first() {
                Some((first, rest)) => {
                    more = rest.to_vec();
                    (Some(*first), first.0 - 1)
                }
                None => (None, end),
            }
        }
        Some(LineRule::Same) => one(siblings()
            .filter(|c| rules.rule(path, &c.key).map(|f| f.0) == found.map(|f| f.0))
            .collect())?,
        Some(LineRule::Replace(n)) => {
            let id = first_words(&s.key, n);
            one(siblings()
                .filter(|c| {
                    first_words(&c.key, n) == id
                        && rules.rule(path, &c.key).map(|f| f.0) == found.map(|f| f.0)
                })
                .collect())?
        }
        Some(LineRule::Ordered) => {
            let number = sequence;
            let n = number(&s.key).ok_or_else(|| err("the line has no sequence number"))?;
            match siblings().find(|c| number(&c.key) == Some(n)) {
                Some(c) => {
                    let r = leaf(c)?;
                    (Some(r), r.0 - 1)
                }
                None => match siblings().find(|c| number(&c.key).is_some_and(|m| m > n)) {
                    Some(c) => (None, c.first_line - 1),
                    None => (None, end),
                },
            }
        }
        Some(LineRule::Add | LineRule::Implicit(_)) => (None, end),
        Some(LineRule::Single(n)) => {
            let id = first_words(&s.key, n);
            if siblings().any(|c| first_words(&c.key, n) == id) {
                return Err(err("the config holds one such line, and it has one"));
            }
            (None, end)
        }
        None => {
            // The first word of a line after the negation word.
            let head = |k: &str| {
                k.strip_prefix(rules.negation)
                    .and_then(|r| r.strip_prefix(' '))
                    .unwrap_or(k)
                    .split_whitespace()
                    .next()
                    .map(str::to_string)
            };
            let word = head(&s.key);
            let hits = siblings().filter(|c| head(&c.key) == word).count();
            if hits > 0 && s.children().is_empty() {
                return Err(err(&format!(
                    "{hits} lines of the config start with the same word, and the vendor has no merge rule for the line"
                )));
            }
            (None, end)
        }
    };
    for (first, last) in more.iter().rev() {
        text.remove(*first, *last);
    }
    if let Some((first, last)) = replace {
        text.remove(first, last);
    }
    text.insert(after, new);
    text.again(read);
    Ok(())
}

/// The indented config `base` with the snippet merged into it.
///
/// - A stanza of the snippet with lines below it merges into the stanza
///   with the same line of the config, level by level. With no such
///   stanza, it is a new last stanza of its parent.
/// - A line that the config has stays one line.
/// - A line that starts with the negation word removes the line that it
///   negates: the sibling with the rest of the line as its text, else the
///   one sibling that starts with it. A negated line of
///   [`MergeRules::kept_negations`] is then a line of the config.
/// - Each other line follows its [`LineRule`]. A line with no rule is a
///   new last child when no sibling starts with the same word.
///
/// An error states the line of the snippet and holds no text of the config
/// or of the snippet.
pub fn merge_text(
    base: &str,
    snippet: &str,
    read: Reader,
    rules: &MergeRules,
) -> Result<String, String> {
    let mut text = Text::read(base, read);
    let snippet = read(snippet.as_bytes());
    if snippet.root.children().is_empty() {
        return Err("the snippet has no line".to_string());
    }
    let mut path = Vec::new();
    for s in snippet.root.children() {
        merge_stanza(&mut text, &mut path, s, read, rules)?;
    }
    let candidate = text.write();
    rules.check_order(&read(base.as_bytes()), &read(candidate.as_bytes()))?;
    Ok(candidate)
}

/// The indented config `base` with the edit `op` on the stanza at `path`.
/// The lines of the text of the edit take the indentation of the stanza.
pub fn patch_text(
    base: &str,
    path: &[Step],
    op: &StanzaOp,
    read: Reader,
    rules: &MergeRules,
) -> Result<String, String> {
    if path.is_empty() {
        return Err("the path is empty".to_string());
    }
    let mut text = Text::read(base, read);
    let s = text.at(path)?;
    let (first, last) = (s.first_line, s.last_line);
    let new = blocks(op.text(), read, indent_of(text.line(first)), rules.indent);
    if new.is_empty() && !matches!(op, StanzaOp::Delete) {
        return Err("the text of the edit has no line".to_string());
    }
    match op {
        StanzaOp::Set(_) => {
            text.remove(first, last);
            text.insert(first - 1, new);
        }
        StanzaOp::Delete => text.remove(first, last),
        StanzaOp::InsertBefore(_) => text.insert(first - 1, new),
        StanzaOp::InsertAfter(_) => text.insert(last, new),
    }
    let candidate = text.write();
    rules.check_order(&read(base.as_bytes()), &read(candidate.as_bytes()))?;
    Ok(candidate)
}

fn json(bytes: &[u8], what: &str) -> Result<Value, String> {
    serde_json::from_slice(bytes).map_err(|e| format!("{what} is not JSON: {e}"))
}

fn write_json(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).expect("a JSON value has a text")
}

/// Puts each member of the object `new` into `base`. 2 objects merge member
/// by member, and each other value takes the place of the value of `base`.
fn merge_value(base: &mut Value, new: Value) {
    match (base, new) {
        (Value::Object(b), Value::Object(n)) => {
            for (k, v) in n {
                match b.get_mut(&k) {
                    Some(old) => merge_value(old, v),
                    None => {
                        b.insert(k, v);
                    }
                }
            }
        }
        (b, n) => *b = n,
    }
}

/// The JSON config `base` with the JSON object `snippet` merged into it.
/// 2 objects merge member by member. Each other value of the snippet takes
/// the place of the value of the config.
pub fn merge_json(base: &[u8], snippet: &str) -> Result<Vec<u8>, String> {
    let mut v = json(base, "the config")?;
    let s = json(snippet.as_bytes(), "the snippet")?;
    if !s.is_object() {
        return Err("the snippet is not a JSON object".to_string());
    }
    merge_value(&mut v, s);
    Ok(write_json(&v))
}

/// The JSON config `base` with the edit `op` on the value at `path`. A
/// level of the path is a key of an object or an index of an array. An
/// insert goes before or after an element of an array.
pub fn patch_json(base: &[u8], path: &[Step], op: &StanzaOp) -> Result<Vec<u8>, String> {
    let Some((last, parents)) = path.split_last() else {
        return Err("the path is empty".to_string());
    };
    if path.iter().any(|s| s.index != 0) {
        return Err("a level of a path in a JSON config has no position".to_string());
    }
    let mut v = json(base, "the config")?;
    let mut at = &mut v;
    for (i, step) in parents.iter().enumerate() {
        let none = || format!("no stanza at level {} of the path", i + 1);
        at = match at {
            Value::Object(m) => m.get_mut(&step.key).ok_or_else(none)?,
            Value::Array(a) => step
                .key
                .parse::<usize>()
                .ok()
                .and_then(|n| a.get_mut(n))
                .ok_or_else(none)?,
            _ => return Err(none()),
        };
    }
    let none = || format!("no stanza at level {} of the path", path.len());
    let new = || -> Result<Value, String> { json(op.text().as_bytes(), "the text of the edit") };
    match (at, op) {
        (Value::Object(m), StanzaOp::Set(_)) => {
            m.insert(last.key.clone(), new()?);
        }
        (Value::Object(m), StanzaOp::Delete) => {
            m.remove(&last.key).ok_or_else(none)?;
        }
        (Value::Object(_), _) => {
            return Err("the members of a JSON object have no order".to_string());
        }
        (Value::Array(a), op) => {
            let n = last
                .key
                .parse::<usize>()
                .ok()
                .filter(|n| *n < a.len())
                .ok_or_else(none)?;
            match op {
                StanzaOp::Set(_) => a[n] = new()?,
                StanzaOp::Delete => {
                    a.remove(n);
                }
                StanzaOp::InsertBefore(_) => a.insert(n, new()?),
                StanzaOp::InsertAfter(_) => a.insert(n + 1, new()?),
            }
        }
        _ => return Err(none()),
    }
    Ok(write_json(&v))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stanza::read_indented;

    fn read(bytes: &[u8]) -> Document {
        read_indented(&String::from_utf8_lossy(bytes))
    }

    const RULES: MergeRules = MergeRules {
        negation: "no",
        indent: 2,
        last_line: Some("end"),
        lines: &[
            ("ip address * secondary", LineRule::Add),
            ("ip address ..", LineRule::Replace(2)),
            ("description ..", LineRule::Replace(1)),
            ("neighbor * remote-as ..", LineRule::Replace(3)),
            ("* permit ..", LineRule::Ordered),
            ("* deny ..", LineRule::Ordered),
            ("ip route ..", LineRule::Add),
            ("router bgp ..", LineRule::Single(2)),
            ("ip access-group * in", LineRule::Same),
            ("ip access-group * out", LineRule::Same),
            ("router ospf */network ..", LineRule::Add),
            ("interface */network ..", LineRule::Replace(1)),
            ("interface */allowed vlan add ..", LineRule::Add),
            ("interface */allowed vlan ..", LineRule::Group(2)),
        ],
        kept_negations: &["no shutdown", "no switchport"],
    };

    const BASE: &str = "hostname r1
interface Ethernet1/1
  description a
  ip address 192.0.2.1/30
  no shutdown
interface Ethernet1/2
  shutdown
ip access-list EDGE
  10 permit tcp any any eq 179
  30 deny ip any any
ip route 198.51.100.0/24 192.0.2.2
router bgp 64500
  neighbor 192.0.2.2 remote-as 64501
end
";

    fn merge(snippet: &str) -> Result<String, String> {
        merge_text(BASE, snippet, read, &RULES)
    }

    #[test]
    fn a_line_of_a_group_takes_the_place_of_each_line_of_its_group() {
        let base = "interface Ethernet1/3\n  allowed vlan 10,20\n  description a\n  allowed vlan add 21\n  allowed vlan add 22\nend\n";
        let merge = |snippet: &str| merge_text(base, snippet, read, &RULES).unwrap();
        assert_eq!(
            merge("interface Ethernet1/3\n  allowed vlan 30\n"),
            "interface Ethernet1/3\n  allowed vlan 30\n  description a\nend\n"
        );
        // The line of the config takes out the other lines of its group too.
        assert_eq!(
            merge("interface Ethernet1/3\n  allowed vlan 10,20\n"),
            "interface Ethernet1/3\n  allowed vlan 10,20\n  description a\nend\n"
        );
        assert_eq!(
            merge("interface Ethernet1/3\n  allowed vlan add 23\n"),
            base.replace("add 22\n", "add 22\n  allowed vlan add 23\n")
        );
    }

    #[test]
    fn a_line_and_its_kept_negation_take_the_place_of_each_other() {
        crate::cases::check!(
            a_line_and_its_kept_negation_take_the_place_of_each_other_case,
            a_line_and_its_negated_line_take_the_place_of_each_other,
        );
    }

    fn a_line_and_its_kept_negation_take_the_place_of_each_other_case() {
        let up = merge("interface Ethernet1/2\n  no shutdown\n").unwrap();
        assert_eq!(
            up,
            BASE.replace(
                "interface Ethernet1/2\n  shutdown\n",
                "interface Ethernet1/2\n  no shutdown\n"
            )
        );
        let down = merge_text(&up, "interface Ethernet1/2\n  shutdown\n", read, &RULES).unwrap();
        assert_eq!(down, BASE);
        // A negation that is not kept leaves no line.
        let rules = MergeRules {
            kept_negations: &[],
            ..RULES
        };
        let out = merge_text(BASE, "interface Ethernet1/2\n  no shutdown\n", read, &rules).unwrap();
        assert_eq!(
            out,
            BASE.replace(
                "interface Ethernet1/2\n  shutdown\n",
                "interface Ethernet1/2\n"
            )
        );
        assert_eq!(
            merge_text(&out, "interface Ethernet1/2\n  shutdown\n", read, &rules).unwrap(),
            BASE
        );
    }

    #[test]
    fn a_snippet_replaces_a_line_adds_a_line_and_keeps_the_other_lines() {
        // The snippet has 4 spaces for each level.
        let out = merge(
            "interface Ethernet1/1\n    ip address 192.0.2.5/30\n    ip address 192.0.2.9/30 secondary\n    description a\n",
        )
        .unwrap();
        assert_eq!(
            out,
            BASE.replace(
                "  ip address 192.0.2.1/30\n  no shutdown\n",
                "  ip address 192.0.2.5/30\n  no shutdown\n  ip address 192.0.2.9/30 secondary\n"
            )
        );
        // The same snippet on its result changes nothing.
        let snippet = "interface Ethernet1/1\n  ip address 192.0.2.5/30\n";
        let once = merge(snippet).unwrap();
        assert_eq!(merge_text(&once, snippet, read, &RULES).unwrap(), once);
    }

    #[test]
    fn a_new_stanza_goes_before_the_last_line_of_the_config() {
        let out = merge("interface Ethernet1/3\n description c\n no shutdown\n").unwrap();
        assert_eq!(
            out,
            BASE.replace(
                "end\n",
                "interface Ethernet1/3\n  description c\n  no shutdown\nend\n"
            )
        );
        let out = merge("ip route 203.0.113.0/24 192.0.2.2\n").unwrap();
        assert!(out.ends_with("ip route 203.0.113.0/24 192.0.2.2\nend\n"));
    }

    fn a_line_and_its_negated_line_take_the_place_of_each_other() {
        let out = merge("interface Ethernet1/1\n  shutdown\n").unwrap();
        assert_eq!(out, BASE.replace("  no shutdown\n", "  shutdown\n"));
        let out = merge("interface Ethernet1/2\n  no shutdown\n").unwrap();
        assert_eq!(
            out,
            BASE.replace("Ethernet1/2\n  shutdown\n", "Ethernet1/2\n  no shutdown\n")
        );
        // A negated line that the config keeps is a line with no line to
        // negate.
        let out = merge("interface Ethernet1/2\n  no switchport\n").unwrap();
        assert!(out.contains("Ethernet1/2\n  shutdown\n  no switchport\n"));
    }

    #[test]
    fn a_negated_line_removes_one_line_or_one_stanza() {
        let out = merge("interface Ethernet1/1\n  no ip address\n").unwrap();
        assert_eq!(out, BASE.replace("  ip address 192.0.2.1/30\n", ""));
        let out = merge("no interface Ethernet1/2\n").unwrap();
        assert_eq!(out, BASE.replace("interface Ethernet1/2\n  shutdown\n", ""));
        let out = merge("ip access-list EDGE\n  no 30 deny ip any any\n").unwrap();
        assert_eq!(out, BASE.replace("  30 deny ip any any\n", ""));
    }

    #[test]
    fn a_negated_line_with_no_line_or_with_2_lines_is_refused() {
        assert_eq!(
            merge("interface Ethernet1/1\n  no ip ospf cost\n").err(),
            Some("line 2 of the snippet: the config has no line that this line negates".into())
        );
        assert_eq!(
            merge("no interface\n").err(),
            Some("line 1 of the snippet: this line negates 2 lines of the config".into())
        );
    }

    #[test]
    fn a_numbered_line_goes_at_the_place_of_its_number() {
        let acl = "ip access-list EDGE\n  10 permit tcp any any eq 179\n  30 deny ip any any\n";
        for (command, rules) in [
            (
                "20 permit ospf any any",
                "  10 permit tcp any any eq 179\n  20 permit ospf any any\n  30 deny ip any any\n",
            ),
            (
                "10 deny tcp any any eq 179",
                "  10 deny tcp any any eq 179\n  30 deny ip any any\n",
            ),
            (
                "40 permit ip any any",
                "  10 permit tcp any any eq 179\n  30 deny ip any any\n  40 permit ip any any\n",
            ),
        ] {
            let out = merge(&format!("ip access-list EDGE\n  {command}\n")).unwrap();
            assert_eq!(
                out,
                BASE.replace(acl, &format!("ip access-list EDGE\n{rules}")),
                "{command}"
            );
        }
    }

    #[test]
    fn a_line_with_no_rule_that_collides_and_a_second_single_line_are_refused() {
        assert_eq!(
            merge("interface Ethernet1/1\n  ip ospf cost 5\n").err(),
            Some(
                "line 2 of the snippet: 1 lines of the config start with the same word, and the vendor has no merge rule for the line"
                    .into()
            )
        );
        assert_eq!(
            merge("router bgp 64999\n  neighbor 192.0.2.2 remote-as 1\n").err(),
            Some("line 1 of the snippet: the config holds one such line, and it has one".into())
        );
        let out = merge("router bgp 64500\n  neighbor 192.0.2.2 remote-as 64999\n").unwrap();
        assert_eq!(out, BASE.replace("remote-as 64501", "remote-as 64999"));
    }

    #[test]
    fn a_rule_reads_the_stanzas_above_the_line_and_the_pattern_of_the_line() {
        let base = "interface Ethernet1/1\n  ip access-group A in\n  ip access-group B out\n  network broadcast\n  no ip address\nrouter ospf 1\n  network 192.0.2.0/24 area 0\n";
        let merge = |snippet: &str| merge_text(base, snippet, read, &RULES);
        let out = merge("interface Ethernet1/1\n  ip access-group C in\n").unwrap();
        assert_eq!(out, base.replace("group A in", "group C in"));
        let out = merge("interface Ethernet1/1\n  network point-to-point\n").unwrap();
        assert_eq!(
            out,
            base.replace("network broadcast", "network point-to-point")
        );
        let out = merge("router ospf 1\n  network 198.51.100.0/24 area 0\n").unwrap();
        assert!(out.ends_with("area 0\n  network 198.51.100.0/24 area 0\n"));
        // An address takes out the negated line of its first words.
        let out = merge("interface Ethernet1/1\n  ip address 192.0.2.1/30\n").unwrap();
        assert_eq!(
            out,
            base.replace("no ip address", "ip address 192.0.2.1/30")
        );
    }

    #[test]
    fn a_patch_sets_deletes_and_inserts_at_a_path() {
        let rule = [
            Step::new("ip access-list EDGE"),
            Step::new("30 deny ip any any"),
        ];
        let patch = |path: &[Step], op: StanzaOp| patch_text(BASE, path, &op, read, &RULES);
        assert_eq!(
            patch(&rule, StanzaOp::Set("30 permit ip any any".into())).unwrap(),
            BASE.replace("30 deny ip any any", "30 permit ip any any")
        );
        assert_eq!(
            patch(&rule, StanzaOp::Delete).unwrap(),
            BASE.replace("  30 deny ip any any\n", "")
        );
        assert_eq!(
            patch(
                &rule,
                StanzaOp::InsertBefore("20 permit ospf any any".into())
            )
            .unwrap(),
            BASE.replace("  30 deny", "  20 permit ospf any any\n  30 deny")
        );
        let after = patch(
            &[Step::new("interface Ethernet1/1")],
            StanzaOp::InsertAfter("interface Ethernet1/9\n    description z".into()),
        )
        .unwrap();
        assert!(after.contains(
            "  no shutdown\ninterface Ethernet1/9\n  description z\ninterface Ethernet1/2\n"
        ));
        assert_eq!(
            patch(
                &[Step::new("ip access-list EDGE"), Step::new("99 x")],
                StanzaOp::Delete
            )
            .err(),
            Some("no stanza at level 2 of the path".into())
        );
        assert_eq!(
            patch(&[], StanzaOp::Delete).err(),
            Some("the path is empty".into())
        );
    }

    #[test]
    fn a_path_names_the_second_stanza_with_a_key_by_its_position() {
        let base = "route-map A permit 10\n match x\nroute-map A permit 10\n match y\n";
        let path = [
            Step {
                key: "route-map A permit 10".into(),
                index: 1,
            },
            Step::new("match y"),
        ];
        assert_eq!(
            patch_text(base, &path, &StanzaOp::Set("match z".into()), read, &RULES).unwrap(),
            "route-map A permit 10\n match x\nroute-map A permit 10\n match z\n"
        );
    }

    #[test]
    fn a_json_snippet_merges_member_by_member_and_a_json_patch_edits_one_value() {
        let base =
            br#"{"firewall":{"name":{"A":{"rule":{"10":{"action":"drop"}}}}},"vals":["a","c"]}"#;
        let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
        assert_eq!(
            text(
                merge_json(
                    base,
                    r#"{"firewall":{"name":{"A":{"rule":{"20":{"action":"accept"}}}}}}"#
                )
                .unwrap()
            ),
            r#"{"firewall":{"name":{"A":{"rule":{"10":{"action":"drop"},"20":{"action":"accept"}}}}},"vals":["a","c"]}"#
        );
        let path = |keys: &[&str]| keys.iter().map(|k| Step::new(*k)).collect::<Vec<_>>();
        let rule = path(&["firewall", "name", "A", "rule", "10", "action"]);
        assert_eq!(
            text(patch_json(base, &rule, &StanzaOp::Set(r#""accept""#.into())).unwrap()),
            r#"{"firewall":{"name":{"A":{"rule":{"10":{"action":"accept"}}}}},"vals":["a","c"]}"#
        );
        assert_eq!(
            text(patch_json(base, &path(&["firewall", "name"]), &StanzaOp::Delete).unwrap()),
            r#"{"firewall":{},"vals":["a","c"]}"#
        );
        assert_eq!(
            text(
                patch_json(
                    base,
                    &path(&["vals", "1"]),
                    &StanzaOp::InsertBefore(r#""b""#.into())
                )
                .unwrap()
            ),
            r#"{"firewall":{"name":{"A":{"rule":{"10":{"action":"drop"}}}}},"vals":["a","b","c"]}"#
        );
        assert_eq!(
            patch_json(base, &path(&["firewall", "zone", "x"]), &StanzaOp::Delete).err(),
            Some("no stanza at level 2 of the path".into())
        );
        assert_eq!(
            patch_json(
                base,
                &path(&["firewall"]),
                &StanzaOp::InsertAfter("1".into())
            )
            .err(),
            Some("the members of a JSON object have no order".into())
        );
        assert_eq!(
            merge_json(base, "[1]").err(),
            Some("the snippet is not a JSON object".into())
        );
    }
}
