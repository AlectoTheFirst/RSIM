//! An incomplete external can have a complete copy on a neighbour. Use
//! only observations of this snapshot. No peer can introduce a prefix,
//! resurrect an expired LSA or replace a local observation of another
//! instance.

use std::{collections::BTreeMap, net::IpAddr};

use rsim_routing::ospf::{AreaId, AreaType, Body, Database, Lsa, LsaType, RouterId, Version};

use super::DeviceOspf;

/// FULL adjacency in both directions is evidence of a shared flooding
/// domain. Process names are local. Reused router IDs in two sites cannot
/// identify a peer without the reciprocal interface addresses.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Adjacency<'a> {
    version: Version,
    vrf: &'a str,
    area: AreaId,
    local: (RouterId, IpAddr),
    peer: (RouterId, IpAddr),
}

fn adjacencies(db: &Database) -> impl Iterator<Item = Adjacency<'_>> {
    db.neighbors.iter().filter_map(move |n| {
        if !n
            .state
            .as_deref()?
            .split('/')
            .next()?
            .eq_ignore_ascii_case("full")
        {
            return None;
        }
        let name = n.interface.as_ref()?;
        let mut matches = db.interfaces.iter().filter(|i| i.name == *name);
        let port = matches.next()?;
        if matches.next().is_some() {
            return None;
        }
        let local = port.address?.0;
        let peer = n.address?;
        let v4 = db.version == Version::V2;
        if local.is_unspecified()
            || peer.is_unspecified()
            || local == peer
            || local.is_ipv4() != v4
            || peer.is_ipv4() != v4
        {
            return None;
        }
        Some(Adjacency {
            version: db.version,
            vrf: &db.vrf,
            area: port.area?,
            local: (db.router_id?, local),
            peer: (n.router_id, peer),
        })
    })
}

fn needs_copy(lsa: &Lsa) -> bool {
    !lsa.expired()
        && !lsa.generated
        && matches!(lsa.body,
        Body::External {metric_type,..} if !matches!(metric_type,Some(1 | 2)))
}

fn in_scope(db: &Database, area: AreaId, lsa: &Lsa) -> bool {
    match lsa.lsa_type {
        LsaType::External => db.area_type(area) == AreaType::Normal,
        LsaType::NssaExternal => lsa.area == Some(area) && db.area_type(area) == AreaType::Nssa,
        _ => false,
    }
}

pub(super) fn corroborate(devices: &mut BTreeMap<String, DeviceOspf>) {
    let mut incomplete = BTreeMap::new();
    for (device, d) in devices.iter() {
        for (index, db) in d.databases.iter().enumerate() {
            for lsa in db.iter_lsas().filter(|l| needs_copy(l)) {
                incomplete
                    .entry((device, index))
                    .or_insert_with(Vec::new)
                    .push(lsa);
            }
        }
    }
    if incomplete.is_empty() {
        return;
    }
    let mut ends = BTreeMap::new();
    for (device, d) in devices.iter() {
        for (index, db) in d.databases.iter().enumerate() {
            for edge in adjacencies(db) {
                ends.entry(edge)
                    .and_modify(|held| *held = None)
                    .or_insert(Some((device, index)));
            }
        }
    }

    // Decide from the unmodified observations. Never propagate evidence
    // supplied by this pass through another device.
    let mut updates = Vec::new();
    for (edge, owner) in &ends {
        let Some((device, index)) = *owner else {
            continue;
        };
        let Some(missing) = incomplete.get(&(device, index)) else {
            continue;
        };
        let reverse = Adjacency {
            local: edge.peer,
            peer: edge.local,
            ..*edge
        };
        let Some((other, ix)) = ends.get(&reverse).copied().flatten() else {
            continue;
        };
        if device == other {
            continue;
        }
        let here = &devices[device].databases[index];
        let peer = &devices[other].databases[ix];
        for &incomplete in missing {
            let key = incomplete.key();
            let Some(copy) = peer.lsas.get(&key) else {
                continue;
            };
            if copy.supplies_metric_type(incomplete)
                && in_scope(here, edge.area, incomplete)
                && in_scope(peer, edge.area, copy)
                && !here.conflicts().any(|(k, _)| k == key)
                && !peer.conflicts().any(|(k, _)| k == key)
            {
                updates.push((device.clone(), index, copy.clone()));
            }
        }
    }
    for (device, index, copy) in updates {
        devices.get_mut(&device).unwrap().databases[index].insert(copy);
    }
}
