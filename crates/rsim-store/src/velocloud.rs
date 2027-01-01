//! Match a stored VeloCloud module to the edge listing in the same snapshot.
//! Collection and replay must agree on every dependency of the module.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

/// A positive numeric id: a positive integer or a whole float. A boolean,
/// 0, a negative number and a string are not ids.
pub fn numeric_id(v: &Value) -> Option<u64> {
    let Value::Number(n) = v else {
        return None;
    };
    if let Some(i) = n.as_u64() {
        return (i > 0).then_some(i);
    }
    let f = n.as_f64()?;
    // The cast is exact for a whole float below 2^64.
    (f > 0.0 && f.fract() == 0.0 && f < 18_446_744_073_709_551_616.0).then_some(f as u64)
}

/// The rows of an answer: a bare array, or the `data` array of an object.
pub fn items(v: &Value) -> &[Value] {
    match v {
        Value::Array(a) => a.as_slice(),
        Value::Object(m) => match m.get("data") {
            Some(Value::Array(a)) => a.as_slice(),
            _ => &[],
        },
        _ => &[],
    }
}

/// A string or a number as text.
pub fn text_of(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// The signature of an edge row: the BLAKE3 hash in hex of the compact
/// JSON with sorted keys for the edge and cluster identities, link
/// identities in sorted order and the configuration block.
pub fn signature(edge: &Value) -> String {
    const LINK_IDENTITY: [&str; 6] = [
        "logicalId",
        "internalId",
        "interface",
        "ipAddress",
        "ipV6Address",
        "netmask",
    ];
    let mut links: Vec<String> = items(edge.get("links").unwrap_or(&Value::Null))
        .iter()
        .map(|l| {
            let m: Map<String, Value> = LINK_IDENTITY
                .iter()
                .map(|k| (k.to_string(), l.get(*k).cloned().unwrap_or(Value::Null)))
                .collect();
            Value::Object(m).to_string()
        })
        .collect();
    links.sort();
    let links: Vec<Value> = links
        .iter()
        .map(|l| serde_json::from_str(l).expect("the text is JSON"))
        .collect();
    let v = json!({
        "id": numeric_id(&edge["id"]),
        "hub": edge.get("isHub"),
        "ha": edge["ha"].get("type"),
        "cluster": edge["ha"]["data"].get("clusterId"),
        "cluster_name": edge["ha"]["data"].get("clusterName"),
        "cluster_logical": edge["ha"]["data"].get("clusterLogicalId"),
        "serial": edge.get("serialNumber").cloned().unwrap_or(Value::Null),
        "links": links,
        "configuration": edge.get("configuration").cloned().unwrap_or(Value::Null),
    });
    blake3::hash(v.to_string().as_bytes()).to_hex().to_string()
}

/// A held control plane may name another edge as a member of its
/// cluster or as a data centre hub. A change to that membership needs
/// a fresh read of those references as well as of the changed edge.
#[derive(Default)]
pub struct Membership {
    signatures: BTreeMap<String, Option<String>>,
    edges: BTreeMap<String, Value>,
    clusters: BTreeMap<String, BTreeSet<String>>,
}

impl Membership {
    /// An ambiguous logical ID cannot establish association with a module.
    pub fn new<'a>(rows: impl IntoIterator<Item = &'a Value>) -> Self {
        let mut current = Self::default();
        for row in rows {
            let Some(id) = text_of(row.get("logicalId")) else {
                continue;
            };
            current
                .signatures
                .entry(id.clone())
                .and_modify(|existing| *existing = None)
                .or_insert_with(|| Some(signature(row)));
            let ha = &row["ha"];
            let data = &ha["data"];
            current.edges.insert(
                id.clone(),
                json!([
                    numeric_id(&row["id"]),
                    row.get("isHub"),
                    ha.get("type"),
                    data.get("clusterId"),
                    data.get("clusterName"),
                    data.get("clusterLogicalId"),
                ]),
            );
            for name in ["clusterName", "clusterLogicalId"]
                .into_iter()
                .filter_map(|k| data[k].as_str())
            {
                current
                    .clusters
                    .entry(name.trim().into())
                    .or_default()
                    .insert(id.clone());
            }
        }
        current
    }

    /// Return the identity of a unique edge.
    pub fn edge_signature(&self, logical: &str) -> Option<&str> {
        self.signatures.get(logical)?.as_deref()
    }

    /// Check the full reference set against the listing saved with the module.
    pub fn matches(&self, logical: &str, row: &Value) -> bool {
        let Some(edge) = self.edge_signature(logical) else {
            return false;
        };
        let Some(module) = row.as_object() else {
            return false;
        };
        let fresh = &row["_freshness"];
        fresh["observed_at_ms"].is_u64()
            && fresh["key"].as_str().is_some_and(|key| !key.is_empty())
            && fresh["signature"] == self.signature(logical, edge, module)
    }

    /// Include the identities of every referenced hub and cluster member.
    pub fn signature(&self, logical: &str, edge: &str, module: &Map<String, Value>) -> String {
        let Some(control) = module.get("controlPlane") else {
            return edge.to_owned();
        };
        let data = control.get("data").unwrap_or(control);
        let mut ids = BTreeSet::new();
        for group in std::iter::once(&data["memberCluster"]).chain(
            items(&data["segments"]).iter().flat_map(|s| {
                items(&s["vpn"]["dataCenterEdges"])
                    .iter()
                    .chain(items(&s["dataCenterEdgeList"]))
            }),
        ) {
            for id in items(&group["members"])
                .iter()
                .filter_map(|m| text_of(m.get("edgeLogicalId")))
            {
                ids.insert(id);
            }
            if let Some(id) = text_of(group.get("logicalId")) {
                ids.insert(id);
            }
            for name in ["clusterName", "clusterLogicalId"]
                .into_iter()
                .filter_map(|k| group[k].as_str())
            {
                if let Some(members) = self.clusters.get(name.trim()) {
                    ids.extend(members.iter().cloned());
                }
            }
        }
        ids.remove(logical);
        if ids.is_empty() {
            return edge.to_owned();
        }
        let dependencies: Vec<_> = ids.iter().map(|id| (id, self.edges.get(id))).collect();
        let data = json!([edge, dependencies]);
        blake3::hash(data.to_string().as_bytes())
            .to_hex()
            .to_string()
    }
}
