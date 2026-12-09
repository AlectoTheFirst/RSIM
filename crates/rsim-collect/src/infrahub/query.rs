//! The GraphQL queries of a profile on the schema of a branch.
//!
//! Each target is one paged query of a generic or a node with an inline
//! fragment for each node that has a field of the target. A field in a
//! fragment has the alias `<field>__<node>`, so 2 nodes never give one
//! alias 2 types. A query asks only for the attributes and the
//! relationships that the schema of the branch has.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::profile::{Cabling, Profile};
use super::schema::Index;

/// The version of the query shape, which the section `meta` records.
pub const QUERY_VERSION: u32 = 1;

/// What the last part of the path of a field gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leaf {
    /// The `value` of an attribute.
    Value,
    /// The `id` and the `__typename` of the peer of a relationship of
    /// cardinality one.
    Peer,
    /// The `id` and the `__typename` of each peer of a relationship of
    /// cardinality many.
    Peers,
}

/// A field of a node: the relationships of cardinality one and the last
/// attribute or relationship.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub name: String,
    pub path: Vec<String>,
    pub leaf: Leaf,
}

impl Field {
    /// The alias of the field in the fragment of a node.
    pub fn alias(&self, node: &str) -> String {
        alias(&self.name, node)
    }
}

/// The alias of a field in the fragment of a node.
pub fn alias(field: &str, node: &str) -> String {
    format!("{field}__{node}")
}

/// The targets, in the order of the reads.
pub const TARGETS: [&str; 7] = [
    "locations",
    "devices",
    "interfaces",
    "patch_panels",
    "front_ports",
    "rear_ports",
    "cables",
];

const LOCATION_FIELDS: &[&str] = &[
    "name",
    "shortname",
    "parent",
    "timezone",
    "index",
    "row_index",
    "rows",
    "racks_per_row",
    "rack_pitch_cm",
    "row_pitch_cm",
    "rack_type",
    "rack_height_u",
];
const DEVICE_FIELDS: &[&str] = &[
    "name",
    "serial",
    "status",
    "role",
    "rack_unit",
    "u_height",
    "rack_face",
    "rack_ref",
    "hosting_device_ref",
    "deployment_name",
    "deployment_location_ref",
    "management_ip",
    "provider_external_id",
    "device_type",
    "full_depth",
    "platform",
];
const INTERFACE_FIELDS: &[&str] = &[
    "name",
    "status",
    "role",
    "mac_address",
    "interface_type",
    "device_ref",
    "lag_ref",
    "lag_id",
    "lacp_mode",
];
const PANEL_FIELDS: &[&str] = &[
    "name",
    "panel_id",
    "panel_type",
    "rack_unit",
    "panel_height_u",
    "rack_face",
    "rack_ref",
];
const PORT_FIELDS: &[&str] = &["name", "port_id", "connector", "panel_ref", "rear_port_ref"];
const CABLE_FIELDS: &[&str] = &[
    "name",
    "cable_id",
    "cable_type",
    "color",
    "length_cm",
    "cable_endpoints",
];

/// The field of the peer endpoint of a profile with direct cabling.
pub const PEER_FIELD: &str = "peer_endpoint";

/// One paged query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// A word of [`TARGETS`].
    pub name: &'static str,
    /// The generic or the node of the query.
    pub root: String,
    /// The nodes of the root, in name order.
    pub nodes: Vec<String>,
    /// The fields of each node that has one.
    pub fields: BTreeMap<String, Vec<Field>>,
    /// The query text.
    pub query: String,
}

impl Target {
    /// The field of a node.
    pub fn field(&self, node: &str, name: &str) -> Option<&Field> {
        self.fields.get(node)?.iter().find(|f| f.name == name)
    }

    /// True if a node of the target has the field.
    pub fn has(&self, name: &str) -> bool {
        self.fields.values().flatten().any(|f| f.name == name)
    }
}

/// The queries of a profile on the schema of a branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub profile: Profile,
    pub schema_hash: String,
    pub targets: Vec<Target>,
    /// The role of each endpoint node: `interface`, `panel_front`,
    /// `panel_rear`, `console` or `unknown`.
    pub endpoint_roles: BTreeMap<String, String>,
    /// The role of each location node, `other` for a node with no role.
    pub location_roles: BTreeMap<String, String>,
    /// The nodes that the profile has no role for, in name order.
    pub warnings: Vec<String>,
}

impl Plan {
    pub fn target(&self, name: &str) -> Option<&Target> {
        self.targets.iter().find(|t| t.name == name)
    }
}

/// The first candidate of a field that the node has.
fn resolve(index: &Index, node: &str, name: &str, candidates: &[String]) -> Option<Field> {
    'candidate: for c in candidates {
        let path: Vec<String> = c.split('.').map(str::to_string).collect();
        let mut kind = index.get(node)?;
        for (i, part) in path.iter().enumerate() {
            let last = i + 1 == path.len();
            if last && kind.attributes.contains(part) {
                return Some(Field {
                    name: name.to_string(),
                    path,
                    leaf: Leaf::Value,
                });
            }
            let Some(rel) = kind.relationships.get(part) else {
                continue 'candidate;
            };
            if last {
                let leaf = if rel.many { Leaf::Peers } else { Leaf::Peer };
                return Some(Field {
                    name: name.to_string(),
                    path,
                    leaf,
                });
            }
            if rel.many {
                continue 'candidate;
            }
            match index.get(&rel.peer) {
                Some(k) => kind = k,
                None => continue 'candidate,
            }
        }
    }
    None
}

/// The selection of a field below its first part.
fn selection(path: &[String], leaf: Leaf) -> String {
    match path {
        [_] => match leaf {
            Leaf::Value => "{ value }".to_string(),
            Leaf::Peer => "{ node { id __typename } }".to_string(),
            Leaf::Peers => "{ edges { node { id __typename } } }".to_string(),
        },
        [_, rest @ ..] => format!("{{ node {{ {} {} }} }}", rest[0], selection(rest, leaf)),
        [] => String::new(),
    }
}

/// The text of one field in the fragment of a node.
fn field_text(f: &Field, node: &str) -> String {
    format!(
        "{}: {} {}",
        f.alias(node),
        f.path[0],
        selection(&f.path, f.leaf)
    )
}

/// The paged query of a root with the fields of its nodes.
fn query_text(root: &str, fields: &BTreeMap<String, Vec<Field>>) -> String {
    let mut q = format!(
        "query Page($offset: Int, $limit: Int) {{ {root}(offset: $offset, limit: $limit) \
         {{ count edges {{ node {{ id __typename"
    );
    for (node, fs) in fields {
        q.push_str(&format!(" ... on {node} {{"));
        for f in fs {
            q.push(' ');
            q.push_str(&field_text(f, node));
        }
        q.push_str(" }");
    }
    q.push_str(" } } } }");
    q
}

/// True if a query text is one read: it starts with `query` and has no
/// word `mutation` or `subscription`.
pub fn read_only(query: &str) -> bool {
    let mut words = query.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
    words.find(|w| !w.is_empty()) == Some("query")
        && !query
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|w| w == "mutation" || w == "subscription")
}

/// The body of the request of one page.
pub fn page_body(query: &str, offset: u64, limit: u32) -> Value {
    json!({
        "query": query,
        "variables": {"offset": offset, "limit": limit},
    })
}

fn target(
    index: &Index,
    profile: &Profile,
    name: &'static str,
    root: &str,
    names: &[&str],
) -> Target {
    let nodes: Vec<String> = index
        .concrete(root)
        .into_iter()
        .map(|k| k.kind.clone())
        .collect();
    let mut fields = BTreeMap::new();
    for node in &nodes {
        let mut fs: Vec<Field> = names
            .iter()
            .filter_map(|n| resolve(index, node, n, profile.candidates(n)))
            .collect();
        if let (Cabling::Direct { relationship }, "interfaces") = (&profile.cabling, name)
            && let Some(f) = resolve(index, node, PEER_FIELD, std::slice::from_ref(relationship))
        {
            fs.push(f);
        }
        if !fs.is_empty() {
            fields.insert(node.clone(), fs);
        }
    }
    let query = query_text(root, &fields);
    Target {
        name,
        root: root.to_string(),
        nodes,
        fields,
        query,
    }
}

/// The queries of a profile that matches the schema.
pub fn plan(index: &Index, profile: &Profile) -> Plan {
    let mut targets = vec![
        target(
            index,
            profile,
            "locations",
            &profile.location_generic,
            LOCATION_FIELDS,
        ),
        target(
            index,
            profile,
            "devices",
            &profile.device_generic,
            DEVICE_FIELDS,
        ),
        target(
            index,
            profile,
            "interfaces",
            &profile.interface_generic,
            INTERFACE_FIELDS,
        ),
    ];
    let present = |k: &Option<String>| k.clone().filter(|k| index.has(k));
    let panel = present(&profile.patch_panel_kind);
    if let Some(k) = &panel {
        targets.push(target(index, profile, "patch_panels", k, PANEL_FIELDS));
        for (name, kind) in [
            ("front_ports", &profile.front_panel_port_kind),
            ("rear_ports", &profile.rear_panel_port_kind),
        ] {
            if let Some(k) = present(kind) {
                targets.push(target(index, profile, name, &k, PORT_FIELDS));
            }
        }
    }
    if let Cabling::Cable { kind } = &profile.cabling {
        targets.push(target(index, profile, "cables", kind, CABLE_FIELDS));
    }
    let mut warnings = Vec::new();
    let mut location_roles = BTreeMap::new();
    for k in index.concrete(&profile.location_generic) {
        let role = profile
            .location_roles
            .get(&k.kind)
            .cloned()
            .unwrap_or_else(|| {
                warnings.push(format!(
                    "the location kind {} has no role in the profile {}",
                    k.kind, profile.name
                ));
                "other".to_string()
            });
        location_roles.insert(k.kind.clone(), role);
    }
    let is = |node: &str, kind: &Option<String>| kind.as_deref() == Some(node);
    let mut endpoint_roles = BTreeMap::new();
    for k in index.concrete(&profile.endpoint_generic) {
        let node = k.kind.as_str();
        let role = if is(node, &profile.console_kind) {
            "console"
        } else if is(node, &profile.front_panel_port_kind) && panel.is_some() {
            "panel_front"
        } else if is(node, &profile.rear_panel_port_kind) && panel.is_some() {
            "panel_rear"
        } else if index.is_a(node, &profile.interface_generic) {
            "interface"
        } else {
            warnings.push(format!(
                "the endpoint kind {node} has no role in the profile {}",
                profile.name
            ));
            "unknown"
        };
        endpoint_roles.insert(node.to_string(), role.to_string());
    }
    warnings.sort();
    Plan {
        profile: profile.clone(),
        schema_hash: index.hash.clone(),
        targets,
        endpoint_roles,
        location_roles,
        warnings,
    }
}
