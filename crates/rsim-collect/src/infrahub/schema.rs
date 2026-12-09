//! The schema of one branch of an Infrahub instance: the answer of
//! `GET /api/schema?branch=<branch>`, with the keys `main`, `generics` and
//! `nodes` of `SchemaRootAPI` of the Infrahub SDK.
//!
//! A node lists the attributes and the relationships that it inherits. A
//! generic lists its own attributes and relationships and the nodes that
//! use it (`used_by`).

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

/// A relationship of a kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relationship {
    /// The kind of the peer.
    pub peer: String,
    /// True for the cardinality `many`.
    pub many: bool,
}

/// A generic or a node of the schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kind {
    pub kind: String,
    pub generic: bool,
    /// The generics of a node.
    pub inherit_from: BTreeSet<String>,
    /// The nodes of a generic.
    pub used_by: BTreeSet<String>,
    pub attributes: BTreeSet<String>,
    pub relationships: BTreeMap<String, Relationship>,
}

/// The kinds of the schema of one branch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Index {
    /// The hash `main` of the schema, empty if the answer has none.
    pub hash: String,
    kinds: BTreeMap<String, Kind>,
}

fn names(v: Option<&Value>) -> BTreeSet<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// The kind of a schema object: `kind`, else `namespace` and `name`.
fn kind_name(o: &Value) -> Option<String> {
    if let Some(k) = o.get("kind").and_then(Value::as_str) {
        return Some(k.to_string());
    }
    let namespace = o.get("namespace").and_then(Value::as_str)?;
    let name = o.get("name").and_then(Value::as_str)?;
    Some(format!("{namespace}{name}"))
}

fn kind(o: &Value, generic: bool) -> Result<Kind, String> {
    let kind = kind_name(o).ok_or("a schema object has no kind")?;
    let attributes = o
        .get("attributes")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.get("name").and_then(Value::as_str))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let mut relationships = BTreeMap::new();
    for r in o
        .get("relationships")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let (Some(name), Some(peer)) = (
            r.get("name").and_then(Value::as_str),
            r.get("peer").and_then(Value::as_str),
        ) else {
            return Err(format!("a relationship of {kind} has no name or no peer"));
        };
        let many = r.get("cardinality").and_then(Value::as_str) != Some("one");
        relationships.insert(
            name.to_string(),
            Relationship {
                peer: peer.to_string(),
                many,
            },
        );
    }
    Ok(Kind {
        inherit_from: names(o.get("inherit_from")),
        used_by: names(o.get("used_by")),
        kind,
        generic,
        attributes,
        relationships,
    })
}

impl Index {
    /// The index of a schema answer. An answer with no list `nodes` or
    /// `generics`, or with a kind twice, is an error.
    pub fn parse(v: &Value) -> Result<Index, String> {
        let mut kinds = BTreeMap::new();
        for (key, generic) in [("generics", true), ("nodes", false)] {
            let list = v
                .get(key)
                .and_then(Value::as_array)
                .ok_or_else(|| format!("the schema answer has no list {key}"))?;
            for o in list {
                let k = kind(o, generic)?;
                if kinds.contains_key(&k.kind) {
                    return Err(format!("the schema answer has the kind {} twice", k.kind));
                }
                kinds.insert(k.kind.clone(), k);
            }
        }
        Ok(Index {
            hash: v
                .get("main")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            kinds,
        })
    }

    pub fn get(&self, kind: &str) -> Option<&Kind> {
        self.kinds.get(kind)
    }

    pub fn has(&self, kind: &str) -> bool {
        self.kinds.contains_key(kind)
    }

    /// True if the node `node` is `kind` or inherits from it.
    pub fn is_a(&self, node: &str, kind: &str) -> bool {
        node == kind
            || self
                .kinds
                .get(node)
                .is_some_and(|n| n.inherit_from.contains(kind))
            || self
                .kinds
                .get(kind)
                .is_some_and(|g| g.used_by.contains(node))
    }

    /// The nodes of a kind, in name order: the kind itself if it is a node,
    /// and each node that inherits from it.
    pub fn concrete(&self, kind: &str) -> Vec<&Kind> {
        self.kinds
            .values()
            .filter(|k| !k.generic && self.is_a(&k.kind, kind))
            .collect()
    }
}
