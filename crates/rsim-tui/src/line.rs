//! The history and the completion of the command line.

use crate::catalog::Catalog;
use crate::command::{PATH_FIELDS, SET_FIELDS};

/// The largest number of commands in the history.
pub const HISTORY: usize = 200;

/// The commands of the command line that are not a table name.
pub const COMMANDS: [&str; 12] = [
    "claim", "diff", "down", "path", "quit", "search", "set", "tables", "topology", "twin",
    "twins", "up",
];

/// The verbs of a table.
pub const VERBS: [&str; 8] = [
    "describe",
    "diff",
    "export",
    "lpm",
    "show",
    "summarize",
    "top",
    "unique",
];

/// The flags of the selection of a table.
const TABLE_FLAGS: [&str; 8] = [
    "as",
    "ascending",
    "column",
    "columns",
    "count",
    "limit",
    "sort",
    "to",
];

/// The flags whose value is a list of column names.
const COLUMN_VALUES: [&str; 3] = ["columns", "sort", "column"];

/// The commands that ran, the oldest first, and the place of the walk
/// through them.
#[derive(Clone, Debug, Default)]
pub struct History {
    pub items: Vec<String>,
    /// The index of the shown command, or `None` for the text of the edit.
    at: Option<usize>,
    /// The text of the edit before the walk.
    draft: String,
}

impl History {
    /// Adds a command. An empty text and a repeat of the last command are
    /// not added.
    pub fn push(&mut self, text: &str) {
        self.at = None;
        let text = text.trim();
        if text.is_empty() || self.items.last().map(String::as_str) == Some(text) {
            return;
        }
        self.items.push(text.to_string());
        if self.items.len() > HISTORY {
            self.items.remove(0);
        }
    }

    /// The command before the shown one. `current` is the text of the
    /// edit.
    pub fn up(&mut self, current: &str) -> Option<String> {
        let at = match self.at {
            None if self.items.is_empty() => return None,
            None => {
                self.draft = current.to_string();
                self.items.len() - 1
            }
            Some(0) => 0,
            Some(i) => i - 1,
        };
        self.at = Some(at);
        self.items.get(at).cloned()
    }

    /// The command after the shown one, and the text of the edit after the
    /// last command.
    pub fn down(&mut self) -> Option<String> {
        let i = self.at?;
        if i + 1 < self.items.len() {
            self.at = Some(i + 1);
            self.items.get(i + 1).cloned()
        } else {
            self.at = None;
            Some(std::mem::take(&mut self.draft))
        }
    }

    /// Ends the walk.
    pub fn reset(&mut self) {
        self.at = None;
        self.draft.clear();
    }
}

/// The result of a completion: the text, the cursor as a char index and
/// the candidates when more than one name fits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Completion {
    pub text: String,
    pub cursor: usize,
    pub candidates: Vec<String>,
}

/// The names of the completion.
pub struct Names<'a> {
    pub catalog: Option<&'a Catalog>,
    pub claims: &'a [String],
    /// The table of the open table view.
    pub current: Option<&'a str>,
    /// The link-down layers `<device>:<interface>`.
    pub layers: &'a [String],
}

fn owned(l: &[&str]) -> Vec<String> {
    l.iter().map(|s| s.to_string()).collect()
}

fn longest_prefix(list: &[String]) -> String {
    let Some(first) = list.first() else {
        return String::new();
    };
    let mut n = first.chars().count();
    for s in &list[1..] {
        n = n.min(
            first
                .chars()
                .zip(s.chars())
                .take_while(|(a, b)| a == b)
                .count(),
        );
    }
    first.chars().take(n).collect()
}

/// The names that can stand at the word before the cursor.
fn candidates(before: &[&str], word: &str, names: &Names) -> Vec<String> {
    let tables: Vec<&str> = names
        .catalog
        .map(|c| c.tables.iter().map(|t| t.name.as_str()).collect())
        .unwrap_or_default();
    let first = before.first().copied();
    let table = first
        .filter(|f| tables.contains(f))
        .or(names.current)
        .and_then(|t| names.catalog?.table(t));
    let columns: Vec<String> = table
        .map(|t| t.columns.iter().map(|c| c.name.clone()).collect())
        .unwrap_or_default();
    if before.is_empty() {
        let mut out = owned(&COMMANDS);
        out.extend(owned(&tables));
        if names.current.is_some() {
            out.extend(owned(&VERBS));
        }
        return out;
    }
    if first == Some("claim") {
        return match before.len() {
            1 => owned(&["diff", "list", "run"]),
            2 if before[1] == "run" || before[1] == "diff" => names.claims.to_vec(),
            _ if word.starts_with("--") && before[1] == "run" => PATH_FIELDS
                .iter()
                .chain(&["device", "min", "no-reply"])
                .map(|f| format!("--{f}"))
                .collect(),
            _ if word.starts_with("--") && before[1] == "diff" => owned(&["--device", "--min"]),
            _ => Vec::new(),
        };
    }
    if first == Some("topology") {
        return if word.starts_with("--") {
            owned(&["--around", "--device", "--hops"])
        } else {
            Vec::new()
        };
    }
    if first == Some("search") {
        return Vec::new();
    }
    if first == Some("up") {
        return match before.len() {
            1 => names.layers.to_vec(),
            _ => Vec::new(),
        };
    }
    if before.len() == 1 && first.is_some_and(|f| tables.contains(&f)) && !word.starts_with("--") {
        return owned(&VERBS);
    }
    if word.starts_with("--") {
        let flags: Vec<String> = match first {
            Some("path") => PATH_FIELDS
                .iter()
                .chain(&["no-reply"])
                .map(|s| s.to_string())
                .collect(),
            Some("set") => SET_FIELDS
                .iter()
                .chain(&["no-reply"])
                .map(|s| s.to_string())
                .collect(),
            _ => columns.into_iter().chain(owned(&TABLE_FLAGS)).collect(),
        };
        return flags.into_iter().map(|f| format!("--{f}")).collect();
    }
    let flag = before.last().and_then(|w| w.strip_prefix("--"));
    if first != Some("path")
        && first != Some("set")
        && flag.is_some_and(|f| COLUMN_VALUES.contains(&f))
    {
        return columns;
    }
    Vec::new()
}

/// Completes the word before the cursor of a text with the table names,
/// the column names, the claim names, the link-down layers after `up`, the
/// commands, the verbs and the flags. One name replaces the word and adds a
/// space. More names replace the word with their longest common start.
pub fn complete(text: &str, cursor: usize, names: &Names) -> Completion {
    let chars: Vec<char> = text.chars().collect();
    let cursor = cursor.min(chars.len());
    let start = chars[..cursor]
        .iter()
        .rposition(|c| c.is_whitespace())
        .map_or(0, |i| i + 1);
    let word: String = chars[start..cursor].iter().collect();
    let head: String = chars[..start].iter().collect();
    let before: Vec<&str> = head.split_whitespace().collect();
    // In a list value, the part after the last comma and after a `-` of a
    // sort order is completed.
    let cut = word.rfind(',').map_or(0, |i| i + 1);
    let cut = if word[cut..].starts_with('-') && !word.starts_with("--") {
        cut + 1
    } else {
        cut
    };
    let (keep, part) = word.split_at(cut);
    let mut fits: Vec<String> = candidates(&before, &word, names)
        .into_iter()
        .filter(|c| c.starts_with(part))
        .collect();
    fits.sort();
    fits.dedup();
    let unchanged = Completion {
        text: text.to_string(),
        cursor,
        candidates: Vec::new(),
    };
    let (put, candidates) = match fits.len() {
        0 => return unchanged,
        1 => (format!("{} ", fits[0]), Vec::new()),
        _ => (longest_prefix(&fits), fits),
    };
    let rest: String = chars[cursor..].iter().collect();
    let new_word = format!("{keep}{put}");
    Completion {
        cursor: start + new_word.chars().count(),
        text: format!("{head}{new_word}{rest}"),
        candidates,
    }
}
