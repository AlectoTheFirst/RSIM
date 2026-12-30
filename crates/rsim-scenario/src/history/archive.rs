//! Expand a compact export after the storage connection is released.
use super::*;
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Deserialize)]
struct Archive {
    manifest: Manifest,
    entries: BTreeMap<String, Entry>,
    keys: BTreeMap<String, Replay>,
    revisions: Vec<Record>,
    nodes: HashMap<String, Address>,
}

#[derive(Deserialize)]
struct Manifest {
    rsim_scenario: u32,
    name: String,
    description: Option<String>,
    #[serde(default)]
    suites: Vec<String>,
    head: usize,
}

#[derive(Deserialize)]
struct Record {
    number: usize,
    root: Option<String>,
    header: Revision,
    slots: usize,
    hash: String,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Address {
    Branch {
        l: String,
        r: String,
    },
    Leaf {
        position: u64,
        entry: String,
        enabled: bool,
    },
}

fn restore_node<'a>(
    id: &'a str,
    nodes: &'a HashMap<String, Address>,
    ready: &mut HashMap<&'a str, Arc<Node>>,
    depth: usize,
) -> Result<Arc<Node>, QueryError> {
    if depth > 63 {
        return Err(corrupt("scenario tree too deep"));
    }
    if let Some(node) = ready.get(id) {
        return Ok(node.clone());
    }
    let node = match nodes
        .get(id)
        .ok_or_else(|| corrupt("missing scenario node"))?
    {
        Address::Leaf {
            position,
            entry,
            enabled,
        } => Node::leaf(
            *position,
            &Slot {
                key: entry.clone(),
                enabled: *enabled,
            },
        ),
        Address::Branch { l, r } => {
            let left = restore_node(l, nodes, ready, depth + 1)?;
            let right = restore_node(r, nodes, ready, depth + 1)?;
            if left.last >= right.first {
                return Err(corrupt("unordered scenario tree"));
            }
            Node::branch(left, right)
        }
    };
    if node.id != id {
        return Err(corrupt("incorrect scenario node identifier"));
    }
    ready.insert(id, node.clone());
    Ok(node)
}

/// Validate each unique node once, then walk each root in positional order.
/// The full slot arrays are allocated only for callers requesting a file.
pub fn restore_file(value: serde_json::Value) -> Result<File, QueryError> {
    let archive: Archive = serde_json::from_value(value).map_err(|e| corrupt(e.to_string()))?;
    if archive.revisions.len() != archive.manifest.head {
        return Err(corrupt("incorrect scenario revision count"));
    }
    let mut file = File {
        rsim_scenario: archive.manifest.rsim_scenario,
        name: archive.manifest.name,
        description: archive.manifest.description,
        suites: archive.manifest.suites,
        pool: archive.entries,
        keys: archive.keys,
        revisions: Vec::with_capacity(archive.revisions.len()),
    };
    let mut ready = HashMap::with_capacity(archive.nodes.len());
    for r in &archive.revisions {
        let root = Root(
            r.root
                .as_deref()
                .map(|id| restore_node(id, &archive.nodes, &mut ready, 0))
                .transpose()?,
        );
        if r.number != file.revisions.len() + 1
            || r.slots != root.len()
            || !r.header.layers.is_empty()
        {
            return Err(corrupt("invalid scenario revision header"));
        }
        file.revisions.push(Revision {
            layers: root.slots(),
            ..r.header.clone()
        });
    }
    file.check().map_err(corrupt)?;
    // The enabled-slot hashes alone cannot validate a disabled edit.
    check_entries(&file)?;
    for (r, summary) in archive
        .revisions
        .iter()
        .zip(layers::summaries(&file, file.head())?)
    {
        if summary.twin.rsplit_once('~').map(|(_, hash)| hash) != Some(r.hash.as_str()) {
            return Err(corrupt("scenario revision hash does not match the slots"));
        }
    }
    Ok(file)
}
