//! Arista VeloCloud SD-WAN: one store device for each enterprise of an
//! orchestrator, and one twin device for each edge of the enterprise.

pub mod coverage;
pub mod effective;
pub mod join;
pub mod json;
pub mod lower;
pub mod mask;
pub mod profile;
pub mod reader;
pub mod routes;
pub mod rules;

pub use join::summaries;
pub use json::Parsed;
pub use lower::{HubChoice, Lowered, lower};
pub use profile::profile;
pub use reader::{Edge, Enterprise, read};

/// The sections of an enterprise device.
pub const SECTIONS: &[&str] = &[
    "aggregates",
    "edges",
    "edge_state",
    "profiles",
    "route_table",
    "edges_v2",
    "edge_modules",
    "edge_arp",
    "sdwan_peers",
    "object_groups",
    "bgp_sessions",
];

/// The port names of an edge: its interfaces and its WAN link interfaces.
pub fn port_names(edge: &Edge) -> Vec<String> {
    let mut names: std::collections::BTreeSet<String> =
        edge.interfaces.iter().map(|i| i.name.clone()).collect();
    for l in &edge.links {
        names.insert(lower::wan_iface(l));
    }
    names.into_iter().collect()
}

/// Applies scenario down ports and offline devices to an enterprise before
/// lowering. Keep the collected WAN states and peer counts so the
/// lowering can check which tunnels the observations establish.
pub fn apply_down(
    ent: &mut Enterprise,
    down: &std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    off: &std::collections::BTreeSet<String>,
    spans: &[rsim_core::SourceSpan],
) {
    let ent_off = off.contains(&ent.store_device);
    for e in &mut ent.edges {
        let edge_off = ent_off || off.contains(&e.device);
        let edown = down.get(&e.device);
        for l in &mut e.links {
            let iface = lower::wan_iface(l);
            if edge_off || edown.is_some_and(|s| crate::scenario::is_down(s, &iface)) {
                l.scenario_down = true;
                l.spans.extend(spans.iter().cloned());
            }
        }
        e.interfaces.retain(|i| {
            i.wan || (!edge_off && !edown.is_some_and(|s| crate::scenario::is_down(s, &i.name)))
        });
    }
}

/// The MTU of the WAN interface of each WAN link of each edge, from the
/// `MTU` of its WAN module row. A link that is not known gives none, and an
/// interface whose links give different MTUs has none.
pub fn mtus(ent: &Enterprise) -> crate::mtu::Mtus {
    let mut out = crate::mtu::Mtus::new();
    let mut differ = std::collections::BTreeSet::new();
    for e in &ent.edges {
        for l in e.links.iter().filter(|l| l.ambiguous.is_none()) {
            let (Some(interface), Some((bytes, span))) = (&l.interface, &l.mtu) else {
                continue;
            };
            let key = (e.device.clone(), interface.clone());
            match out.get(&key) {
                Some(m) if m.bytes != *bytes => {
                    differ.insert(key);
                }
                Some(_) => {}
                None => {
                    out.insert(
                        key,
                        crate::mtu::InterfaceMtu {
                            bytes: *bytes,
                            span: span.clone(),
                            layer: false,
                        },
                    );
                }
            }
        }
    }
    for k in &differ {
        out.remove(k);
    }
    out
}

/// The twin device of an edge of the store device of an enterprise.
pub fn device_name(store_device: &str, edge: &str) -> String {
    format!("{store_device}/edge/{edge}")
}

/// The enterprise logicalId of a store device: the longest logicalId of
/// `aggregates` that ends the device name after a dash, else the enterprise
/// of the `_href` of the first edge row, else an empty text.
pub fn enterprise_of(store_device: &str, p: &Parsed) -> String {
    let ids: Vec<String> = p
        .root("aggregates")
        .map(|r| {
            let rows = match r.get("enterprises") {
                Some(e) => e.rows(),
                None => r.rows(),
            };
            rows.into_iter()
                .filter_map(|x| x.text("logicalId"))
                .collect()
        })
        .unwrap_or_default();
    let found = ids
        .into_iter()
        .filter(|id| store_device.ends_with(&format!("-{id}")))
        .max_by_key(String::len);
    if let Some(id) = found {
        return id;
    }
    ["edges", "edges_v2"]
        .iter()
        .filter_map(|s| p.root(s))
        .flat_map(json::J::rows)
        .find_map(|r| {
            let href = r.str("_href")?;
            let (_, rest) = href.split_once("/enterprises/")?;
            rest.split('/').next().map(str::to_string)
        })
        .unwrap_or_default()
}
