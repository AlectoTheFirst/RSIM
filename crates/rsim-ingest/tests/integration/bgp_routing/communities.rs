//! An XR received table omits communities. A scenario can supply the
//! standard list without supplying either of the other community families.

use super::*;
use rsim_routing::bgp::{Community, RouteKey, RouteState};

const PREFIX: &str = "198.51.100.128/25";

fn received() -> BTreeMap<String, BTreeMap<String, Section>> {
    let mut tables = x1_tables();
    let Section::Fresh(bytes, _) = tables
        .get_mut("x1")
        .unwrap()
        .get_mut(rsim_ingest::bgp_routes::ROUTES)
        .unwrap()
    else {
        unreachable!()
    };
    let text = std::str::from_utf8(bytes).unwrap();
    *bytes = text
        .replacen("198.51.100.1 routes", "198.51.100.1 received-routes", 1)
        .into_bytes();
    tables
}

#[test]
fn xr_text_community_evidence_controls_import_and_onward_advertisement() {
    let x1 = fixture("x1-config.txt")
        .replace("route-policy FROM-N1\n", "community-set BLOCK\n  65535:65281\nend-set\n!\nroute-policy FROM-N1\n")
        .replace("if destination in ANYCAST then\n    set local-preference 200",
                 "if community matches-any BLOCK then\n    set local-preference 200\n  else\n    set local-preference 50");
    let mut devices = inputs_with(&fixture("n1-config.txt"), &x1);
    devices.remove(0);
    let tables = received();
    let key = RouteKey::unicast(PREFIX.parse().unwrap());
    let snapshot = assemble_with(devices.clone(), &tables);
    let twin = snapshot.builder.build().unwrap();
    let base = estate::assemble_base(devices.clone(), &tables, &twin).unwrap();
    for (field, expected, pref, forwards) in [
        ("", None, None, false),
        ("communities -", Some(None), Some(50), true),
        (
            "communities no-export",
            Some(Some(Community::NO_EXPORT)),
            Some(200),
            true,
        ),
        (
            "communities no-advertise",
            Some(Some(Community::NO_ADVERTISE)),
            Some(50),
            false,
        ),
        (
            "communities no-export-subconfed",
            Some(Some(Community::NO_EXPORT_SUBCONFED)),
            Some(50),
            true,
        ),
        (
            "as-path 64501,64499 origin igp communities -",
            Some(None),
            Some(50),
            true,
        ),
    ] {
        let layers = if field.is_empty() {
            vec![]
        } else {
            vec![
                Layer::parse(&format!(
                    "external-route modify x1 default 198.51.100.1 {PREFIX} {field}"
                ))
                .unwrap(),
            ]
        };
        let full =
            estate::assemble_scenario(devices.clone(), &tables, &BTreeMap::new(), &layers).unwrap();
        let held = estate::assemble_scenario_on(
            &base,
            &twin,
            devices.clone(),
            &tables,
            &BTreeMap::new(),
            &layers,
        )
        .unwrap();
        delta::same(&full, &held, &twin);
        for estate in [&full, &held] {
            let b = estate.bgp_routing.as_ref().unwrap();
            let seed = b
                .input
                .seeds
                .iter()
                .find(|s| s.device == "x1" && s.key == key)
                .unwrap();
            assert!(seed.received);
            assert_eq!(seed.path.communities_known, expected.is_some(), "{field}");
            assert_eq!(
                seed.path.communities,
                expected.flatten().into_iter().collect(),
                "{field}"
            );
            let result = b.result.as_deref().unwrap().as_ref().unwrap();
            let local = result.routes.route("x1", "default", &key);
            let remote = result.routes.route("x3", "default", &key);
            if let Some(value) = pref {
                let Some(RouteState::Selected(s)) = local.as_deref() else {
                    panic!("{field}: {local:?}")
                };
                assert_eq!(s.best.local_pref, Some(value), "{field}");
                if forwards {
                    let Some(RouteState::Selected(r)) = remote.as_deref() else {
                        panic!("{field}: {remote:?}")
                    };
                    assert_eq!(r.best.local_pref, Some(value));
                    assert_eq!(r.best.next_hop, Some(ip("192.0.2.1")));
                } else {
                    assert!(remote.is_none(), "{field} {remote:?}");
                }
            } else {
                for route in [local, remote] {
                    assert!(
                        matches!(route.as_deref(), Some(RouteState::Unknown(_))),
                        "{field} {route:?}"
                    );
                }
            }
            let evidence = seed.path.community_evidence();
            assert!(
                !evidence.extended.resolved() && !evidence.large.resolved(),
                "{field} {evidence:?}"
            );
        }
    }
}
