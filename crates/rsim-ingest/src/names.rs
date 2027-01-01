//! The interface names of a device. The config prints each name in full,
//! for example `Ethernet1/1`, and the collected sections can print it short,
//! for example `Eth1/1` or `Po10`. The interface types are a table of each
//! vendor.

use std::collections::{BTreeMap, BTreeSet};

/// The interface types of a vendor: each full type word with its short
/// forms, in lower case.
pub type Types = &'static [(&'static str, &'static [&'static str])];

/// Splits a name into its type word and its number, for example
/// `Eth1/1.10` into `Eth` and `1/1.10`.
fn split(name: &str) -> Option<(&str, &str)> {
    let name = name.trim();
    let i = name.find(|c: char| c.is_ascii_digit())?;
    let (word, number) = name.split_at(i);
    let word = word.trim();
    (!word.is_empty() && word.chars().all(|c| c.is_ascii_alphabetic() || c == '-'))
        .then_some((word, number))
}

/// The canonical type of a type word, in lower case, if the vendor has it.
fn canonical_type(types: Types, word: &str) -> Option<&'static str> {
    let w = word.to_ascii_lowercase();
    types
        .iter()
        .find(|(full, short)| *full == w || short.contains(&w.as_str()))
        .map(|(full, _)| *full)
}

/// Resolves the names of a section against the interface names of the
/// config.
///
/// A name resolves, in order, to itself if the config has it, or to the one
/// config name with the same canonical type and the same number. The number
/// must be the same text, so `Eth1/1.10` does not resolve to `Ethernet1/1`.
/// A name with no unique answer stays as it is, because a wrong answer puts
/// a row on another interface.
#[derive(Clone, Debug, PartialEq)]
pub struct Names {
    types: Types,
    exact: BTreeSet<String>,
    by_key: BTreeMap<(String, String), Vec<String>>,
}

/// A device with no names and no types: each name resolves to itself.
impl Default for Names {
    fn default() -> Names {
        Names::with_types(&[], [])
    }
}

impl Names {
    /// Full names from the configuration, independent of the command output.
    pub(crate) fn configured(&self) -> impl Iterator<Item = &str> {
        self.exact.iter().map(String::as_str)
    }

    /// The names of a device whose vendor has the interface types `types`.
    pub fn with_types<'a>(types: Types, names: impl IntoIterator<Item = &'a str>) -> Names {
        let mut n = Names {
            types,
            exact: BTreeSet::new(),
            by_key: BTreeMap::new(),
        };
        for name in names {
            n.exact.insert(name.to_string());
            if let Some((word, number)) = split(name)
                && let Some(t) = canonical_type(types, word)
            {
                n.by_key
                    .entry((t.to_string(), number.to_ascii_lowercase()))
                    .or_default()
                    .push(name.to_string());
            }
        }
        n
    }

    /// The config name of a name that a section prints.
    pub fn resolve(&self, name: &str) -> String {
        let name = name.trim();
        if self.exact.contains(name) {
            return name.to_string();
        }
        let found = split(name).and_then(|(word, number)| {
            let t = canonical_type(self.types, word)?;
            match self
                .by_key
                .get(&(t.to_string(), number.to_ascii_lowercase()))?
                .as_slice()
            {
                [one] => Some(one.clone()),
                _ => None,
            }
        });
        found.unwrap_or_else(|| name.to_string())
    }
}
