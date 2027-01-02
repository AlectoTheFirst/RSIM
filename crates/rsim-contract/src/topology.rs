//! The topology of a twin for a drawing: nodes and edges at one level,
//! with the layers of the edges, and the paths of a query answer drawn on
//! it. The exports to Mermaid, D2 and GraphML are for small views.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::claim::ClaimResult;
use crate::twin::TwinJson;

/// Node
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TopoNode {
    pub id: String,
    /// Level
    pub kind: String,
    pub label: String,
    pub device: Option<String>,
    /// Functions
    pub functions: Option<usize>,
    /// Edge exit
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge: Option<bool>,
    /// Layer 3 routing
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router: Option<bool>,
}

/// Edge
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct TopoEdge {
    pub id: String,
    /// Layer
    pub layer: String,
    pub from: String,
    pub to: String,
    /// Edge facts
    pub facts: Value,
    /// Source spans
    pub provenance: Vec<String>,
    /// Claim results
    pub claims: BTreeMap<String, ClaimResult>,
    /// Branches
    pub branches: Vec<usize>,
    /// Overlay edge
    pub overlay: Option<String>,
}

/// Topology
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct TopologyOut {
    pub rsim_json: u32,
    pub kind: String,
    pub topology: String,
    pub twin: TwinJson,
    /// Level
    pub level: String,
    pub layers: Vec<String>,
    pub nodes: Vec<TopoNode>,
    pub edges: Vec<TopoEdge>,
    /// Underlay filter values
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub underlay: Option<UnderlayChoices>,
}

/// The protocols and the BGP address families of the underlay edges of the
/// view, before the filter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UnderlayChoices {
    /// Protocols
    pub protocols: Vec<String>,
    /// Address families
    pub families: Vec<String>,
}

fn safe(id: &str) -> String {
    id.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

impl TopologyOut {
    /// Allocate once per drawing, including endpoints of edges that cross
    /// the view boundary. Reserve existing spellings before adding suffixes.
    fn diagram_keys(&self) -> BTreeMap<&str, String> {
        let mut keys: BTreeMap<_, _> = self
            .nodes
            .iter()
            .map(|n| n.id.as_str())
            .chain(
                self.edges
                    .iter()
                    .flat_map(|e| [e.from.as_str(), e.to.as_str()]),
            )
            .map(|id| (id, safe(id)))
            .collect();
        let mut reserved: BTreeSet<_> = keys.values().cloned().collect();
        let mut next = BTreeMap::<String, usize>::new();
        for key in keys.values_mut() {
            let n = next.entry(key.clone()).or_default();
            if *n > 0 {
                loop {
                    let distinct = format!("{key}_{n}");
                    if reserved.insert(distinct.clone()) {
                        *key = distinct;
                        break;
                    }
                    *n += 1;
                }
            }
            *n += 1;
        }
        keys
    }

    /// A Mermaid flowchart.
    pub fn mermaid(&self) -> String {
        let keys = self.diagram_keys();
        let mut t = String::from("graph LR\n");
        for n in &self.nodes {
            t.push_str(&format!(
                "  {}[\"{}\"]\n",
                keys[n.id.as_str()],
                n.label.replace('"', "'")
            ));
        }
        for e in &self.edges {
            let arrow = match e.layer.as_str() {
                "overlay" => "-.->",
                "function" => "-->",
                _ => "---",
            };
            t.push_str(&format!(
                "  {} {arrow} {}\n",
                keys[e.from.as_str()],
                keys[e.to.as_str()]
            ));
        }
        t
    }

    /// A D2 diagram.
    pub fn d2(&self) -> String {
        let keys = self.diagram_keys();
        let mut t = String::new();
        for n in &self.nodes {
            t.push_str(&format!(
                "{}: \"{}\"\n",
                keys[n.id.as_str()],
                n.label.replace('"', "'")
            ));
        }
        for e in &self.edges {
            let arrow = if e.layer == "function" { "->" } else { "--" };
            t.push_str(&format!(
                "{} {arrow} {}: {}\n",
                keys[e.from.as_str()],
                keys[e.to.as_str()],
                e.layer
            ));
        }
        t
    }

    /// A GraphML document.
    pub fn graphml(&self) -> String {
        let mut t = String::from(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<graphml xmlns=\"http://graphml.graphdrawing.org/xmlns\">\n  <key id=\"label\" for=\"node\" attr.name=\"label\" attr.type=\"string\"/>\n  <key id=\"layer\" for=\"edge\" attr.name=\"layer\" attr.type=\"string\"/>\n  <graph id=\"rsim\" edgedefault=\"undirected\">\n",
        );
        for n in &self.nodes {
            t.push_str(&format!(
                "    <node id=\"{}\"><data key=\"label\">{}</data></node>\n",
                escape_xml(&n.id),
                escape_xml(&n.label)
            ));
        }
        for e in &self.edges {
            t.push_str(&format!(
                "    <edge id=\"{}\" source=\"{}\" target=\"{}\"><data key=\"layer\">{}</data></edge>\n",
                escape_xml(&e.id),
                escape_xml(&e.from),
                escape_xml(&e.to),
                escape_xml(&e.layer)
            ));
        }
        t.push_str("  </graph>\n</graphml>\n");
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn small() -> TopologyOut {
        let node = |id: &str| TopoNode {
            id: id.into(),
            kind: "device".into(),
            label: id.into(),
            device: Some(id.into()),
            functions: Some(1),
            edge: None,
            router: None,
        };
        TopologyOut {
            rsim_json: 2,
            kind: "topology".into(),
            topology: "t".into(),
            twin: TwinJson::builtin("t").unwrap(),
            level: "device".into(),
            layers: vec!["physical".into()],
            nodes: vec![node("r1"), node("r-2")],
            edges: vec![TopoEdge {
                id: "e0".into(),
                layer: "physical".into(),
                from: "r1".into(),
                to: "r-2".into(),
                facts: Value::Null,
                provenance: Vec::new(),
                claims: BTreeMap::new(),
                branches: Vec::new(),
                overlay: None,
            }],
            underlay: None,
        }
    }

    #[test]
    fn the_exports_name_each_node_and_edge() {
        let t = small();
        assert!(t.mermaid().contains("r1 --- r_2"));
        assert!(t.d2().contains("r1 -- r_2: physical"));
        let g = t.graphml();
        assert!(g.contains("<edge id=\"e0\" source=\"r1\" target=\"r-2\">"));
        assert_eq!(g.matches("<node ").count(), 2);

        let mut collision = t.clone();
        let mut node = t.nodes[1].clone();
        node.id = "r_2".into();
        node.label = node.id.clone();
        node.device = Some(node.id.clone());
        collision.nodes.push(node);
        collision.edges.push(TopoEdge {
            id: "e1".into(),
            from: "r-2".into(),
            to: "r_2".into(),
            ..t.edges[0].clone()
        });
        let mermaid = collision.mermaid();
        let d2 = collision.d2();
        let graphml = collision.graphml();
        assert_eq!(mermaid, collision.mermaid());
        assert_eq!(d2, collision.d2());
        for (format, text) in [("Mermaid", &mermaid), ("D2", &d2), ("GraphML", &graphml)] {
            let mut labels = BTreeMap::new();
            let mut edges = Vec::new();
            for line in text.lines().map(str::trim) {
                let node = match format {
                    "Mermaid" => line.strip_suffix("\"]").and_then(|l| l.split_once("[\"")),
                    "D2" => line.strip_suffix('"').and_then(|l| l.split_once(": \"")),
                    _ => line
                        .strip_prefix("<node id=\"")
                        .and_then(|l| l.strip_suffix("</data></node>"))
                        .and_then(|l| l.split_once("\"><data key=\"label\">")),
                };
                if let Some((key, label)) = node {
                    assert!(
                        labels.insert(key, label).is_none(),
                        "{format} repeated key {key}"
                    );
                    continue;
                }
                let edge = match format {
                    "Mermaid" => line.split_once(" --- "),
                    "D2" => line
                        .strip_suffix(": physical")
                        .and_then(|l| l.split_once(" -- ")),
                    _ => line
                        .split_once(" source=\"")
                        .and_then(|(_, l)| {
                            l.strip_suffix("\"><data key=\"layer\">physical</data></edge>")
                        })
                        .and_then(|l| l.split_once("\" target=\"")),
                };
                if let Some(pair) = edge {
                    edges.push(pair);
                }
            }
            assert_eq!(labels.len(), 3, "{format}");
            assert_eq!(
                labels.values().copied().collect::<BTreeSet<_>>(),
                BTreeSet::from(["r1", "r-2", "r_2"]),
                "{format}"
            );
            let relations = edges
                .into_iter()
                .map(|(a, b)| (labels[a], labels[b]))
                .collect::<Vec<_>>();
            assert_eq!(relations, [("r1", "r-2"), ("r-2", "r_2")], "{format}");
        }
    }
}
