//! The 5 sections of an Infrahub branch from the nodes of the queries:
//! `meta`, `locations`, `devices`, `patch_panels` and `cables`, each item
//! with the fields of rsim, its Infrahub `id` and its `source_kind`, and
//! each list sorted by `id`.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

use super::query::{Field, Leaf, PEER_FIELD, Plan, QUERY_VERSION, Target};

/// The nodes of each target, by the name of the target.
pub type Nodes = BTreeMap<&'static str, Vec<Value>>;

fn text(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

/// The value of a field below its first part.
fn leaf(v: &Value, f: &Field) -> Value {
    let mut cur = v;
    for part in &f.path[1..] {
        match cur.get("node").and_then(|n| n.get(part)) {
            Some(next) => cur = next,
            None => return Value::Null,
        }
    }
    let peer = |n: &Value| {
        n.get("id")
            .and_then(Value::as_str)
            .map(|id| json!({"id": id, "source_kind": text(n, "__typename")}))
    };
    match f.leaf {
        Leaf::Value => cur.get("value").cloned().unwrap_or(Value::Null),
        Leaf::Peer => cur.get("node").and_then(peer).unwrap_or(Value::Null),
        Leaf::Peers => {
            let mut all: Vec<Value> = cur
                .get("edges")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|e| e.get("node").and_then(peer).unwrap_or(Value::Null))
                .collect();
            all.sort_by_key(|a| text(a, "id"));
            Value::Array(all)
        }
    }
}

/// A node of a target with the reader of its fields.
struct Node<'a> {
    v: &'a Value,
    target: &'a Target,
    id: String,
    kind: String,
}

impl<'a> Node<'a> {
    fn new(v: &'a Value, target: &'a Target) -> Node<'a> {
        Node {
            v,
            target,
            id: text(v, "id"),
            kind: text(v, "__typename"),
        }
    }

    /// The value of a field, `null` if the node has no such field.
    fn get(&self, name: &str) -> Value {
        match self.target.field(&self.kind, name) {
            Some(f) => self
                .v
                .get(f.alias(&self.kind))
                .map_or(Value::Null, |x| leaf(x, f)),
            None => Value::Null,
        }
    }

    /// The `id` of the peer of a relationship field.
    fn peer(&self, name: &str) -> Option<String> {
        self.get(name)
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_string)
    }

    fn peer_value(&self, name: &str) -> Value {
        self.peer(name).map_or(Value::Null, Value::String)
    }
}

fn nodes<'a>(plan: &'a Plan, all: &'a Nodes, name: &str) -> Vec<Node<'a>> {
    match (plan.target(name), all.get(name)) {
        (Some(t), Some(list)) => list.iter().map(|v| Node::new(v, t)).collect(),
        _ => Vec::new(),
    }
}

fn sorted(mut items: Vec<Value>) -> Value {
    items.sort_by_key(|a| text(a, "id"));
    Value::Array(items)
}

/// The sections of one read. A facility filter that names no site of the
/// branch is an error.
pub fn normalize(
    plan: &Plan,
    branch: &str,
    all: &Nodes,
    facility_filter: Option<&str>,
) -> Result<BTreeMap<&'static str, Value>, String> {
    let profile = &plan.profile;

    let locations: Vec<Value> = nodes(plan, all, "locations")
        .iter()
        .map(|n| {
            json!({
                "id": n.id,
                "source_kind": n.kind,
                "role": plan.location_roles.get(&n.kind).map_or("other", String::as_str),
                "name": n.get("name"),
                "shortname": n.get("shortname"),
                "parent_id": n.peer_value("parent"),
                "timezone": n.get("timezone"),
                "index": n.get("index"),
                "row_index": n.get("row_index"),
                "rows": n.get("rows"),
                "racks_per_row": n.get("racks_per_row"),
                "rack_pitch_cm": n.get("rack_pitch_cm"),
                "row_pitch_cm": n.get("row_pitch_cm"),
                "rack_type": n.get("rack_type"),
                "height_u": n.get("rack_height_u"),
            })
        })
        .collect();

    let interfaces = nodes(plan, all, "interfaces");
    let names: BTreeMap<&str, Value> = interfaces
        .iter()
        .map(|n| (n.id.as_str(), n.get("name")))
        .collect();
    let mut by_device: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut lags: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut members: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for n in &interfaces {
        let Some(device) = n.peer("device_ref") else {
            continue;
        };
        let lag = n.peer("lag_ref");
        if let Some(l) = &lag
            && let Some(name) = n.get("name").as_str()
        {
            members.entry(l.clone()).or_default().push(name.to_string());
        }
        by_device.entry(device.clone()).or_default().push(json!({
            "id": n.id,
            "source_kind": n.kind,
            "name": n.get("name"),
            "status": n.get("status"),
            "role": n.get("role"),
            "mac_address": n.get("mac_address"),
            "interface_type": n.get("interface_type"),
            "lag_name": lag.as_deref().and_then(|l| names.get(l)).cloned().unwrap_or(Value::Null),
        }));
        if profile.lag_kind.as_deref() == Some(n.kind.as_str()) {
            lags.entry(device).or_default().push(json!({
                "id": n.id,
                "name": n.get("name"),
                "lag_id": n.get("lag_id"),
                "lacp_mode": n.get("lacp_mode"),
            }));
        }
    }
    for list in lags.values_mut() {
        for l in list.iter_mut() {
            let mut m = members.remove(&text(l, "id")).unwrap_or_default();
            m.sort();
            l["member_names"] = json!(m);
        }
    }

    let devices: Vec<Value> = nodes(plan, all, "devices")
        .iter()
        .map(|n| {
            json!({
                "id": n.id,
                "source_kind": n.kind,
                "is_provider_port": profile.provider_connect_kind.as_deref() == Some(n.kind.as_str()),
                "name": n.get("name"),
                "serial": n.get("serial"),
                "status": n.get("status"),
                "role": n.get("role"),
                "position_u": n.get("rack_unit"),
                "rack_face": n.get("rack_face"),
                "rack_id": n.peer_value("rack_ref"),
                "hosting_device_id": n.peer_value("hosting_device_ref"),
                "deployment_name": n.get("deployment_name"),
                "deployment_location_id": n.peer_value("deployment_location_ref"),
                "external_id": n.get("provider_external_id"),
                "device_type": {
                    "name": n.get("device_type"),
                    "height_u": n.get("u_height"),
                    "full_depth": n.get("full_depth"),
                },
                "platform": n.get("platform"),
                "primary_address": n.get("management_ip"),
                "interfaces": sorted(by_device.remove(&n.id).unwrap_or_default()),
                "lags": sorted(lags.remove(&n.id).unwrap_or_default()),
            })
        })
        .collect();

    let port = |n: &Node, front: bool| {
        let mut v = json!({
            "id": n.id,
            "name": n.get("name"),
            "port_id": n.get("port_id"),
            "connector": n.get("connector"),
        });
        if front {
            v["rear_port_id"] = n.peer_value("rear_port_ref");
        }
        v
    };
    let mut ports: BTreeMap<String, (Vec<Value>, Vec<Value>)> = BTreeMap::new();
    let mut port_ends: BTreeMap<String, (String, Value)> = BTreeMap::new();
    for (name, front) in [("front_ports", true), ("rear_ports", false)] {
        for n in nodes(plan, all, name) {
            let Some(panel) = n.peer("panel_ref") else {
                continue;
            };
            port_ends.insert(n.id.clone(), (panel.clone(), n.get("port_id")));
            let e = ports.entry(panel).or_default();
            let list = if front { &mut e.0 } else { &mut e.1 };
            list.push(port(&n, front));
        }
    }
    let patch_panels: Vec<Value> = nodes(plan, all, "patch_panels")
        .iter()
        .map(|n| {
            let (front, rear) = ports.remove(&n.id).unwrap_or_default();
            json!({
                "id": n.id,
                "source_kind": n.kind,
                "panel_id": n.get("panel_id"),
                "name": n.get("name"),
                "panel_type": n.get("panel_type"),
                "position_u": n.get("rack_unit"),
                "height_u": n.get("panel_height_u"),
                "rack_face": n.get("rack_face"),
                "rack_id": n.peer_value("rack_ref"),
                "rear_ports": sorted(rear),
                "front_ports": sorted(front),
            })
        })
        .collect();

    let mut iface_ends = BTreeMap::new();
    for n in &interfaces {
        let end = (n.peer("device_ref"), n.get("name"));
        if iface_ends.get(n.id.as_str()).is_some_and(|old| old != &end) {
            return Err(format!("conflicting interface ID {}", n.id));
        }
        iface_ends.insert(n.id.as_str(), end);
    }
    let endpoint = |id: &str, kind: &str| {
        let role = plan
            .endpoint_roles
            .get(kind)
            .map_or("unknown", String::as_str);
        let mut e = Map::new();
        e.insert("role".into(), json!(role));
        e.insert("source_kind".into(), json!(kind));
        e.insert("id".into(), json!(id));
        match role {
            "interface" | "console" => {
                if let Some((Some(d), name)) = iface_ends.get(id) {
                    e.insert("device_id".into(), json!(d));
                    e.insert("interface_name".into(), name.clone());
                }
            }
            "panel_front" | "panel_rear" => {
                if let Some((p, port)) = port_ends.get(id) {
                    e.insert("panel_id".into(), json!(p));
                    e.insert("port_id".into(), port.clone());
                }
            }
            _ => {}
        }
        Value::Object(e)
    };
    let mut cables: Vec<Value> = nodes(plan, all, "cables")
        .iter()
        .map(|n| {
            let ends: Vec<Value> = n
                .get("cable_endpoints")
                .as_array()
                .into_iter()
                .flatten()
                .map(|p| match p.get("id").and_then(Value::as_str) {
                    Some(id) => endpoint(id, &text(p, "source_kind")),
                    None => Value::Null,
                })
                .collect();
            json!({
                "id": n.id,
                "source_kind": n.kind,
                "name": n.get("name"),
                "cable_id": n.get("cable_id"),
                "cable_type": n.get("cable_type"),
                "color": n.get("color"),
                "length_cm": n.get("length_cm"),
                "endpoints": ends,
            })
        })
        .collect();
    let mut pairs = BTreeSet::new();
    for n in &interfaces {
        let peer = n.get(PEER_FIELD);
        let Some(far) = peer.get("id").and_then(Value::as_str) else {
            continue;
        };
        let near = (n.id.clone(), n.kind.clone());
        let far = (far.to_string(), text(&peer, "source_kind"));
        let pair = if near <= far {
            (near, far)
        } else {
            (far, near)
        };
        pairs.insert(pair);
    }
    for ((a, ak), (b, bk)) in pairs {
        cables.push(json!({
            "id": format!("{PEER_FIELD}:{a}:{b}"),
            "source_kind": PEER_FIELD,
            "name": null,
            "cable_id": null,
            "cable_type": null,
            "color": null,
            "length_cm": null,
            "endpoints": [endpoint(&a, &ak), endpoint(&b, &bk)],
        }));
    }

    let (locations, devices, patch_panels, cables) = match facility_filter {
        None => (locations, devices, patch_panels, cables),
        Some(f) => filter(f, branch, locations, devices, patch_panels, cables)?,
    };

    let devices_t = plan.target("devices");
    let has = |t: Option<&Target>, f: &str| t.is_some_and(|t| t.has(f));
    let cabling = plan.target("cables").is_some()
        || plan.target("interfaces").is_some_and(|t| t.has(PEER_FIELD));
    let meta = json!({
        "branch": branch,
        "schema_hash": plan.schema_hash,
        "profile": profile.name,
        "capabilities": {
            "locations": plan.target("locations").is_some_and(|t| !t.nodes.is_empty()),
            "patch_panels": plan.target("patch_panels").is_some(),
            "cables": cabling,
            "rack_geometry": has(devices_t, "rack_unit") && has(devices_t, "u_height"),
            "provider_handoffs": profile
                .provider_connect_kind
                .as_deref()
                .is_some_and(|k| devices_t.is_some_and(|t| t.nodes.iter().any(|n| n == k))),
        },
        "schema_warnings": plan.warnings,
        "query_version": QUERY_VERSION,
        "facility_filter": facility_filter,
    });
    Ok(BTreeMap::from([
        ("meta", meta),
        ("locations", sorted(locations)),
        ("devices", sorted(devices)),
        ("patch_panels", sorted(patch_panels)),
        ("cables", sorted(cables)),
    ]))
}

type Sections = (Vec<Value>, Vec<Value>, Vec<Value>, Vec<Value>);

/// The items of one site: the site with its ancestors and descendants, the
/// devices in its locations and the devices that they host, the patch
/// panels in its racks, and the cables with an endpoint on a kept device or
/// patch panel. The site is the location of the role `site` whose
/// `shortname` or `name` is `facility`.
fn filter(
    facility: &str,
    branch: &str,
    locations: Vec<Value>,
    devices: Vec<Value>,
    patch_panels: Vec<Value>,
    cables: Vec<Value>,
) -> Result<Sections, String> {
    let site = locations
        .iter()
        .find(|l| {
            text(l, "role") == "site"
                && (text(l, "shortname") == facility || text(l, "name") == facility)
        })
        .map(|l| text(l, "id"))
        .ok_or_else(|| {
            format!("facility_filter {facility} names no site of the branch {branch}")
        })?;
    let parent: BTreeMap<String, String> = locations
        .iter()
        .filter_map(|l| Some((text(l, "id"), l.get("parent_id")?.as_str()?.to_string())))
        .collect();
    let mut inside: BTreeSet<String> = BTreeSet::from([site.clone()]);
    loop {
        let more: Vec<String> = parent
            .iter()
            .filter(|(c, p)| inside.contains(*p) && !inside.contains(*c))
            .map(|(c, _)| c.clone())
            .collect();
        if more.is_empty() {
            break;
        }
        inside.extend(more);
    }
    let mut kept_locations = inside.clone();
    let mut up = parent.get(&site);
    while let Some(p) = up {
        if !kept_locations.insert(p.clone()) {
            break;
        }
        up = parent.get(p);
    }
    let in_site = |v: &Value, key: &str| {
        v.get(key)
            .and_then(Value::as_str)
            .is_some_and(|l| inside.contains(l))
    };
    let mut kept: BTreeSet<String> = devices
        .iter()
        .filter(|d| in_site(d, "rack_id") || in_site(d, "deployment_location_id"))
        .map(|d| text(d, "id"))
        .collect();
    loop {
        let more: Vec<String> = devices
            .iter()
            .filter(|d| {
                !kept.contains(&text(d, "id"))
                    && d.get("hosting_device_id")
                        .and_then(Value::as_str)
                        .is_some_and(|h| kept.contains(h))
            })
            .map(|d| text(d, "id"))
            .collect();
        if more.is_empty() {
            break;
        }
        kept.extend(more);
    }
    let panels: Vec<Value> = patch_panels
        .into_iter()
        .filter(|p| in_site(p, "rack_id"))
        .collect();
    let panel_ids: BTreeSet<String> = panels.iter().map(|p| text(p, "id")).collect();
    let cables = cables
        .into_iter()
        .filter(|c| {
            c.get("endpoints")
                .and_then(Value::as_array)
                .is_some_and(|ends| {
                    ends.iter().any(|e| {
                        e.get("device_id")
                            .and_then(Value::as_str)
                            .is_some_and(|d| kept.contains(d))
                            || e.get("panel_id")
                                .and_then(Value::as_str)
                                .is_some_and(|p| panel_ids.contains(p))
                    })
                })
        })
        .collect();
    Ok((
        locations
            .into_iter()
            .filter(|l| kept_locations.contains(&text(l, "id")))
            .collect(),
        devices
            .into_iter()
            .filter(|d| kept.contains(&text(d, "id")))
            .collect(),
        panels,
        cables,
    ))
}
