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
        && matches!(
            lsa.body,
            Body::External {
                metric_type,
                tag,
                ..
            } if !matches!(metric_type, Some(1 | 2)) || tag.is_none()
        )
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
            if let Some(completed) = copy.complete_external(incomplete)
                && in_scope(here, edge.area, incomplete)
                && in_scope(peer, edge.area, copy)
                && !here.conflicts().any(|(k, _)| k == key)
                && !peer.conflicts().any(|(k, _)| k == key)
            {
                updates.push((device.clone(), index, completed));
            }
        }
    }
    for (device, index, copy) in updates {
        devices.get_mut(&device).unwrap().databases[index].insert(copy);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_core::{Prefix, SourceSpan};
    use rsim_routing::ospf::{Interface, Neighbor};
    use std::net::Ipv4Addr;

    fn rid(s: &str) -> RouterId {
        s.parse::<Ipv4Addr>().unwrap()
    }

    const BACKBONE: AreaId = Ipv4Addr::UNSPECIFIED;

    fn ext(
        lsa_type: LsaType,
        area: Option<AreaId>,
        age: u32,
        metric_type: Option<u8>,
        tag: Option<u32>,
        file: &str,
    ) -> Lsa {
        Lsa {
            lsa_type,
            lsid: "203.0.113.64".parse().unwrap(),
            adv_router: rid("198.51.100.9"),
            area,
            age: Some(age),
            seq: Some(0x8000_0001),
            checksum: Some(0x1a2b),
            body: Body::External {
                prefix: "203.0.113.64/26".parse::<Prefix>().unwrap(),
                metric: 20,
                metric_type,
                forwarding: None,
                tag,
                p_bit: lsa_type == LsaType::NssaExternal,
            },
            virtual_link_endpoint: false,
            generated: false,
            span: SourceSpan::line(file, 1),
        }
    }

    fn db_with(
        router: &str,
        area: AreaId,
        area_type: AreaType,
        links: &[(&str, &str, &str, &str)],
        lsa: Lsa,
    ) -> Database {
        let mut db = Database::new(Version::V2, "default", "1");
        db.router_id = Some(rid(router));
        db.area_types.insert(area, area_type);
        for (iface, local_ip, peer_rid, peer_ip) in links {
            db.interfaces.push(Interface {
                name: (*iface).into(),
                area: Some(area),
                address: Some((local_ip.parse().unwrap(), Some(30))),
                prefixes: Vec::new(),
                extra_addresses: Vec::new(),
                interface_id: None,
                cost: Some(10),
                span: SourceSpan::line("if", 1),
            });
            db.neighbors.push(Neighbor {
                router_id: rid(peer_rid),
                interface: Some((*iface).into()),
                address: Some(peer_ip.parse().unwrap()),
                state: Some("FULL/DR".into()),
                span: SourceSpan::line("nbr", 1),
            });
        }
        db.insert(lsa);
        db
    }

    fn device(db: Database) -> DeviceOspf {
        DeviceOspf::built(vec![db])
    }

    #[test]
    fn companion_recovers_missing_tag_and_both_fields_within_max_age_diff() {
        for (local_mt, local_tag, peer_mt, peer_tag, peer_age, expected_mt, expected_tag) in [
            // Known E2 + missing tag recovers tag 42 at age diff 899 and 900.
            (Some(2), None, Some(2), Some(42), 999, Some(2), Some(42)),
            (Some(2), None, Some(2), Some(42), 1000, Some(2), Some(42)),
            // Age diff 901 exceeds MaxAgeDiff: does not borrow.
            (Some(2), None, Some(2), Some(42), 1001, Some(2), None),
            // Expired peer (MaxAge 3600) never supplies fields.
            (Some(2), None, Some(2), Some(42), 3600, Some(2), None),
            // Missing both E-bit and tag recovers both from complete peer.
            (None, None, Some(1), Some(42), 100, Some(1), Some(42)),
            // Partial complementary peer supplies tag while preserving local E2.
            (Some(2), None, None, Some(42), 100, Some(2), Some(42)),
            // Conflicting metric type blocks tag recovery.
            (Some(1), None, Some(2), Some(42), 100, Some(1), None),
        ] {
            let mut map = BTreeMap::from([
                (
                    "r1".into(),
                    device(db_with(
                        "198.51.100.1",
                        BACKBONE,
                        AreaType::Normal,
                        &[("Eth1/1", "192.0.2.1", "198.51.100.2", "192.0.2.2")],
                        ext(LsaType::External, None, 100, local_mt, local_tag, "r1/ext"),
                    )),
                ),
                (
                    "r2".into(),
                    device(db_with(
                        "198.51.100.2",
                        BACKBONE,
                        AreaType::Normal,
                        &[("Eth1/1", "192.0.2.2", "198.51.100.1", "192.0.2.1")],
                        ext(
                            LsaType::External,
                            None,
                            peer_age,
                            peer_mt,
                            peer_tag,
                            "r2/ext",
                        ),
                    )),
                ),
            ]);
            corroborate(&mut map);
            let db = &map["r1"].databases[0];
            let lsa = db.lsas.values().next().unwrap();
            let Body::External {
                metric_type, tag, ..
            } = lsa.body
            else {
                unreachable!()
            };
            assert_eq!(
                (metric_type, tag),
                (expected_mt, expected_tag),
                "{local_mt:?}/{local_tag:?} + {peer_mt:?}/{peer_tag:?}@{peer_age}"
            );
            if (expected_mt, expected_tag) != (local_mt, local_tag) {
                let spans: Vec<_> = db.companion_spans(lsa).collect();
                assert!(spans.contains(&SourceSpan::line("r1/ext", 1)), "{spans:?}");
                assert!(db.conflicts().next().is_none());
            }
        }
    }

    #[test]
    fn conflicting_peer_tags_stay_conflicted_and_inferred_tags_never_chain() {
        // Two FULL peers supplying different tags (42 vs 7) produce a real conflict.
        let mut map = BTreeMap::from([
            (
                "r1".into(),
                device(db_with(
                    "198.51.100.1",
                    BACKBONE,
                    AreaType::Normal,
                    &[
                        ("Eth1/1", "192.0.2.1", "198.51.100.2", "192.0.2.2"),
                        ("Eth1/2", "192.0.2.5", "198.51.100.3", "192.0.2.6"),
                    ],
                    ext(LsaType::External, None, 100, Some(2), None, "r1/ext"),
                )),
            ),
            (
                "r2".into(),
                device(db_with(
                    "198.51.100.2",
                    BACKBONE,
                    AreaType::Normal,
                    &[("Eth1/1", "192.0.2.2", "198.51.100.1", "192.0.2.1")],
                    ext(LsaType::External, None, 100, Some(2), Some(42), "r2/ext"),
                )),
            ),
            (
                "r3".into(),
                device(db_with(
                    "198.51.100.3",
                    BACKBONE,
                    AreaType::Normal,
                    &[("Eth1/1", "192.0.2.6", "198.51.100.1", "192.0.2.5")],
                    ext(LsaType::External, None, 100, Some(2), Some(7), "r3/ext"),
                )),
            ),
        ]);
        corroborate(&mut map);
        let conflicts: Vec<_> = map["r1"].databases[0].conflicts().collect();
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].1.len(), 2);

        // Chaining check: r1 (no tag) <-> r2 (no tag) <-> r3 (tag 42).
        // Only r2 gets tag 42; r1 must not chain through r2.
        let mut chain = BTreeMap::from([
            (
                "r1".into(),
                device(db_with(
                    "198.51.100.1",
                    BACKBONE,
                    AreaType::Normal,
                    &[("Eth1/1", "192.0.2.1", "198.51.100.2", "192.0.2.2")],
                    ext(LsaType::External, None, 100, Some(2), None, "r1/ext"),
                )),
            ),
            (
                "r2".into(),
                device(db_with(
                    "198.51.100.2",
                    BACKBONE,
                    AreaType::Normal,
                    &[
                        ("Eth1/1", "192.0.2.2", "198.51.100.1", "192.0.2.1"),
                        ("Eth1/2", "192.0.2.5", "198.51.100.3", "192.0.2.6"),
                    ],
                    ext(LsaType::External, None, 100, Some(2), None, "r2/ext"),
                )),
            ),
            (
                "r3".into(),
                device(db_with(
                    "198.51.100.3",
                    BACKBONE,
                    AreaType::Normal,
                    &[("Eth1/1", "192.0.2.6", "198.51.100.2", "192.0.2.5")],
                    ext(LsaType::External, None, 100, Some(2), Some(42), "r3/ext"),
                )),
            ),
        ]);
        corroborate(&mut chain);
        let tag_of = |d: &str| match chain[d].databases[0].lsas.values().next().unwrap().body {
            Body::External { tag, .. } => tag,
            _ => unreachable!(),
        };
        assert_eq!(tag_of("r2"), Some(42));
        assert_eq!(tag_of("r1"), None);
    }

    #[test]
    fn nssa_type_7_recovers_only_within_its_matching_nssa_area() {
        let a1 = AreaId::from(1);
        let a2 = AreaId::from(2);
        for (peer_area, expected) in [(a1, Some(42)), (a2, None)] {
            let mut map = BTreeMap::from([
                (
                    "r1".into(),
                    device(db_with(
                        "198.51.100.1",
                        a1,
                        AreaType::Nssa,
                        &[("Eth1/1", "192.0.2.1", "198.51.100.2", "192.0.2.2")],
                        ext(
                            LsaType::NssaExternal,
                            Some(a1),
                            100,
                            Some(2),
                            None,
                            "r1/nssa",
                        ),
                    )),
                ),
                (
                    "r2".into(),
                    device(db_with(
                        "198.51.100.2",
                        a1,
                        AreaType::Nssa,
                        &[("Eth1/1", "192.0.2.2", "198.51.100.1", "192.0.2.1")],
                        ext(
                            LsaType::NssaExternal,
                            Some(peer_area),
                            100,
                            Some(2),
                            Some(42),
                            "r2/nssa",
                        ),
                    )),
                ),
            ]);
            corroborate(&mut map);
            let Body::External { tag, .. } =
                map["r1"].databases[0].lsas.values().next().unwrap().body
            else {
                unreachable!()
            };
            assert_eq!(tag, expected);
        }
    }
}
