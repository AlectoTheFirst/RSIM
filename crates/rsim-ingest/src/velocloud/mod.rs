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
/// lowering. Down WAN links become `DISCONNECTED` with the scenario spans,
/// and down LAN interfaces are removed.
pub fn apply_down(
    ent: &mut Enterprise,
    down: &std::collections::BTreeMap<String, std::collections::BTreeSet<String>>,
    off: &std::collections::BTreeSet<String>,
    spans: &[rsim_core::SourceSpan],
) {
    let ent_off = off.contains(&ent.store_device);
    let is_link_down = |device: &str, iface: &str| {
        ent_off
            || off.contains(device)
            || down
                .get(device)
                .is_some_and(|s| crate::scenario::is_down(s, iface))
    };
    let link_is_up =
        |l: &reader::WanLink| matches!(l.state.as_deref(), Some("STABLE" | "UNSTABLE"));
    let same_transport = |a: &reader::WanLink, b: &reader::WanLink| match (&a.kind, &b.kind) {
        (reader::LinkKind::Public { .. }, reader::LinkKind::Public { .. }) => true,
        (
            reader::LinkKind::Private { network: Some(x) },
            reader::LinkKind::Private { network: Some(y) },
        ) => x == y,
        _ => false,
    };

    let mut adjustments: Vec<(usize, usize, i64)> = Vec::new();
    for (ei, e) in ent.edges.iter().enumerate() {
        let reader::Peers::Read(rows) = &e.peers else {
            continue;
        };
        let (wan, _) = lower::usable_links(e);
        for (ri, row) in rows.iter().enumerate() {
            let Some(far) = row.logical_id.as_deref() else {
                continue;
            };
            let live = match (row.paths.stable, row.paths.unstable) {
                (None, None) => None,
                (a, b) => Some(a.unwrap_or(0) + b.unwrap_or(0)),
            };
            let Some(live) = live else {
                continue;
            };
            let mut base_up = 0usize;
            let mut now_up = 0usize;
            if e.gateways.iter().any(|g| g.id == far) {
                for l in wan.iter().copied().filter(|l| {
                    matches!(l.kind, reader::LinkKind::Public { .. })
                        && l.address.or(l.local).is_some()
                }) {
                    if link_is_up(l) {
                        base_up += 1;
                        if !is_link_down(&e.device, &lower::wan_iface(l)) {
                            now_up += 1;
                        }
                    }
                }
            } else if let Some(fe) = ent.edge(far) {
                for l in wan.iter().copied() {
                    for fl in fe.links.iter().filter(|f| f.ambiguous.is_none()) {
                        if same_transport(l, fl)
                            && l.address.or(l.local).is_some()
                            && fl.address.or(fl.local).is_some()
                            && link_is_up(l)
                            && link_is_up(fl)
                        {
                            base_up += 1;
                            if !is_link_down(&e.device, &lower::wan_iface(l))
                                && !is_link_down(&fe.device, &lower::wan_iface(fl))
                            {
                                now_up += 1;
                            }
                        }
                    }
                }
            } else {
                continue;
            }
            if base_up > now_up && usize::try_from(live).ok() == Some(base_up) {
                adjustments.push((ei, ri, i64::try_from(now_up).unwrap_or(0)));
            }
        }
    }
    for (ei, ri, now_up) in adjustments {
        if let reader::Peers::Read(rows) = &mut ent.edges[ei].peers {
            rows[ri].paths.stable = Some(now_up);
            rows[ri].paths.unstable = Some(0);
        }
    }
    for e in &mut ent.edges {
        let edge_off = ent_off || off.contains(&e.device);
        let edown = down.get(&e.device);
        for l in &mut e.links {
            let iface = lower::wan_iface(l);
            if edge_off || edown.is_some_and(|s| crate::scenario::is_down(s, &iface)) {
                l.state = Some("DISCONNECTED".to_string());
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
