//! The inputs of the computed route table of the RIB guard that come from
//! the collected route table.

use std::collections::{BTreeMap, BTreeSet};

use rsim_core::Prefix;
use rsim_functions::{Fib, Route, RouteKind, RouteProtocol};
use rsim_guard::{Class, CollectedRoute};
use rsim_routing::{Candidate, Origin, Platform, UNKNOWN_DISTANCE};

/// The reason of the candidate of a seeded route with no collected distance
/// whose prefix has a candidate of another kind.
pub const SEED_DISTANCE_NOT_KNOWN: &str = "distance of the seeded route not known";

/// The candidates of the collected routes that the calculation does not
/// compare, next to the other candidates `cands` of the VRF. A seeded route
/// is an input of the calculation by `seeded`. A route that
/// is not computed is an unknown candidate with [`not_computed_distance`],
/// so a computed next hop that resolves through it is unknown and no
/// computed route other than a connected or a local route takes its prefix.
pub fn outside(
    routes: &BTreeMap<Prefix, CollectedRoute>,
    collected: &Fib,
    platform: Platform,
    cands: &[Candidate],
) -> Vec<Candidate> {
    // A guard candidate takes precedence over the BGP candidate. Carry the
    // cause of the same decision across that change in distance.
    let bgp = RouteKind::Learned(RouteProtocol::Bgp);
    let causes: BTreeMap<_, _> = cands
        .iter()
        .filter(|c| c.route.kind == bgp)
        .filter_map(|c| {
            let (code, detail) = c.route.unknown_code()?;
            (code != rsim_core::ReasonCode::IncompleteTable || !c.route.spans.is_empty())
                .then_some(((c.prefix, detail), (code, &c.route.spans)))
        })
        .collect();
    let mut out = Vec::new();
    for (p, c) in routes {
        let Some(r) = collected.get(p) else {
            continue;
        };
        match &c.class {
            Class::Compared => {}
            Class::Seeded => out.push(seeded(*p, c, r, platform, cands)),
            Class::NotComputed(why) => {
                let mut code = rsim_core::ReasonCode::IncompleteTable;
                let mut spans = r.spans.clone();
                if r.kind == bgp
                    && let Some(&(cause, evidence)) = causes.get(&(*p, why.as_str()))
                {
                    code = cause;
                    spans.extend(evidence.iter().cloned());
                }
                out.push(Candidate::new(
                    *p,
                    not_computed_distance(platform),
                    Route::unknown_with(r.kind, code, why.clone(), spans),
                ));
            }
        }
    }
    out
}

/// Sets the distance of each route of `routes` from the selected rows
/// `rows` of its prefix, each a prefix and a distance. The distance is set
/// when each row of the prefix has the same distance, else it is `None`.
pub fn set_distances(
    routes: &mut BTreeMap<Prefix, CollectedRoute>,
    rows: impl IntoIterator<Item = (Prefix, Option<u8>)>,
) {
    let mut seen: BTreeMap<Prefix, BTreeSet<Option<u8>>> = BTreeMap::new();
    for (p, d) in rows {
        seen.entry(p).or_default().insert(d);
    }
    for (p, c) in routes.iter_mut() {
        c.distance = seen
            .get(p)
            .filter(|s| s.len() == 1)
            .and_then(|s| s.first().copied().flatten());
    }
}

/// The prefixes of the seeded routes of `routes` with a path of `paths`
/// that has a gateway and no interface. Each item of `paths` is a prefix,
/// true if the path has an interface, and true if it has a gateway.
pub fn recursive_seeded(
    routes: &BTreeMap<Prefix, CollectedRoute>,
    paths: impl IntoIterator<Item = (Prefix, bool, bool)>,
) -> BTreeSet<Prefix> {
    paths
        .into_iter()
        .filter(|(p, interface, gateway)| {
            *gateway && !*interface && routes.get(p).is_some_and(|c| c.class == Class::Seeded)
        })
        .map(|(p, ..)| p)
        .collect()
}

/// The distance and the metric of the computed routes of the install of
/// `candidates` into `computed`, and of the collected routes from the
/// selected rows `rows` of a prefix, its distance and its metric, by
/// [`rsim_guard::Value::of`]. The computed values come from the installed
/// candidates of `rsim_routing::installed_attributes`.
pub fn sides(
    candidates: &[Candidate],
    computed: &Fib,
    rows: impl IntoIterator<Item = (Prefix, Option<u64>, Option<u64>)>,
) -> rsim_guard::Sides {
    use rsim_guard::{Attrs, Value};
    let computed = rsim_routing::installed_attributes(candidates, computed)
        .into_iter()
        .map(|(p, (distances, metrics))| {
            let attrs = Attrs {
                distance: Value::of(distances.into_iter().map(|d| Some(u64::from(d)))),
                metric: Value::of(metrics.into_iter().map(|m| m.map(u64::from))),
            };
            (p, attrs)
        })
        .collect();
    type Values = Vec<(Option<u64>, Option<u64>)>;
    let mut seen: BTreeMap<Prefix, Values> = BTreeMap::new();
    for (p, d, m) in rows {
        seen.entry(p).or_default().push((d, m));
    }
    let collected = seen
        .into_iter()
        .map(|(p, list)| {
            let attrs = Attrs {
                distance: Value::of(list.iter().map(|x| x.0)),
                metric: Value::of(list.iter().map(|x| x.1)),
            };
            (p, attrs)
        })
        .collect();
    rsim_guard::Sides {
        computed,
        collected,
    }
}

/// The candidates of the computed route table of a VRF for the IGP view of
/// the BGP calculation, and the rules of the vendor profile for a next hop
/// whose longest match is a default route.
#[derive(Clone, Debug, Default)]
pub struct IgpRoutes {
    /// An absent sibling table, true for IPv4. Absence is not a collected empty table.
    pub missing_ipv4: Option<bool>,
    pub cands: Vec<Candidate>,
    pub through_default: rsim_routing::DefaultRules,
}

/// The distance of the unknown candidate of a collected route that is not
/// computed: the distance of a connected route of `platform`. The install
/// stage selects a connected or a local route of the prefix over a
/// candidate of another kind, and the candidate over each other route.
pub fn not_computed_distance(platform: Platform) -> u8 {
    platform.distance(Origin::Connected)
}

/// The candidates of the computed route table of a VRF for the IGP view of
/// the BGP calculation: `cands`, the candidates other than BGP, with the
/// collected routes of `routes` that are not BGP routes. A seeded route is
/// a candidate by `seeded`. A route that is not computed is an unknown
/// candidate with [`not_computed_distance`].
pub fn igp(
    mut cands: Vec<Candidate>,
    routes: &BTreeMap<Prefix, CollectedRoute>,
    collected: &Fib,
    platform: Platform,
    through_default: impl Into<rsim_routing::DefaultRules>,
) -> IgpRoutes {
    let bgp = RouteKind::Learned(RouteProtocol::Bgp);
    let mut more = Vec::new();
    for (p, c) in routes {
        let Some(r) = collected.get(p).filter(|r| r.kind != bgp) else {
            continue;
        };
        match &c.class {
            Class::Compared => {}
            Class::Seeded => more.push(seeded(*p, c, r, platform, &cands)),
            Class::NotComputed(why) => more.push(Candidate::new(
                *p,
                not_computed_distance(platform),
                Route::unknown(r.kind, why.clone(), r.spans.clone()),
            )),
        }
    }
    cands.extend(more);
    IgpRoutes {
        missing_ipv4: None,
        cands,
        through_default: through_default.into(),
    }
}

/// The candidate of the seeded route `r` of the prefix `p`, with the
/// collected distance of `c`, or else the default distance of the platform
/// for its kind. With no collected distance, the candidate is unknown with
/// the reason [`SEED_DISTANCE_NOT_KNOWN`] if `cands` has a candidate of `p`
/// of another kind.
fn seeded(
    p: Prefix,
    c: &CollectedRoute,
    r: Route,
    platform: Platform,
    cands: &[Candidate],
) -> Candidate {
    let d = c.distance.unwrap_or_else(|| distance(platform, r.kind));
    if c.distance.is_none()
        && cands
            .iter()
            .any(|x| x.prefix == p && x.route.kind != r.kind)
    {
        let spans = r.spans.clone();
        return Candidate::new(p, d, Route::unknown(r.kind, SEED_DISTANCE_NOT_KNOWN, spans));
    }
    Candidate::new(p, d, r)
}

/// The default administrative distance of a kind of route.
fn distance(platform: Platform, kind: RouteKind) -> u8 {
    match kind {
        RouteKind::Connected | RouteKind::Local => platform.distance(Origin::Connected),
        RouteKind::Static | RouteKind::Null => platform.distance(Origin::Static),
        RouteKind::Learned(RouteProtocol::Bgp) => platform.distance(Origin::Ebgp),
        RouteKind::Learned(RouteProtocol::Ospf) => platform.distance(Origin::Ospf),
        RouteKind::Learned(_) => UNKNOWN_DISTANCE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsim_core::{FunctionId, InterfaceId, SourceSpan};
    use rsim_functions::RouteNextHop;
    use rsim_routing::install;

    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    #[test]
    fn a_static_route_through_a_route_that_is_not_computed_is_unknown_and_a_seed_resolves_one() {
        let hop = RouteNextHop {
            interface: InterfaceId::new("eth0"),
            gateway: Some("192.0.2.1".parse().unwrap()),
            next: FunctionId::new("r1/next"),
        };
        let span = vec![SourceSpan::new("r1/routes", 1, 1)];
        let collected: Fib = [
            (
                p("198.51.100.0/24"),
                Route::new(
                    RouteKind::Learned(RouteProtocol::Bgp),
                    vec![hop.clone()],
                    span.clone(),
                ),
            ),
            (
                p("203.0.113.0/24"),
                Route::new(RouteKind::Static, vec![hop.clone()], span.clone()),
            ),
        ]
        .into_iter()
        .collect();
        let routes = BTreeMap::from([
            (
                p("198.51.100.0/24"),
                CollectedRoute {
                    protocol: "bgp".into(),
                    class: Class::NotComputed("bgp not computed".into()),
                    distance: None,
                },
            ),
            (
                p("203.0.113.0/24"),
                CollectedRoute {
                    protocol: "static".into(),
                    class: Class::Seeded,
                    distance: None,
                },
            ),
        ]);
        let mut cands = outside(&routes, &collected, Platform::Nxos, &[]);
        assert_eq!(cands.len(), 2);
        cands.push(Candidate::via(
            p("192.0.2.128/25"),
            1,
            RouteKind::Static,
            vec!["198.51.100.7".parse().unwrap()],
            span.clone(),
        ));
        cands.push(Candidate::via(
            p("192.0.2.64/26"),
            1,
            RouteKind::Static,
            vec!["203.0.113.7".parse().unwrap()],
            span,
        ));
        let fib = install(cands, false);
        let through_bgp = fib.get(&p("192.0.2.128/25")).unwrap();
        assert!(through_bgp.next_hops().is_empty());
        assert!(
            through_bgp
                .unknown_reason()
                .unwrap()
                .contains("bgp not computed")
        );
        let through_seed = fib.get(&p("192.0.2.64/26")).unwrap();
        assert_eq!(through_seed.next_hops().len(), 1);
    }

    #[test]
    fn a_route_of_a_protocol_that_is_not_computed_is_not_replaced_by_a_floating_static_route() {
        let hop = RouteNextHop {
            interface: InterfaceId::new("eth0"),
            gateway: Some("198.51.100.1".parse().unwrap()),
            next: FunctionId::new("r1/next"),
        };
        let span = vec![SourceSpan::new("r1/routes", 1, 1)];
        let collected: Fib = [(
            p("192.0.2.0/24"),
            Route::new(
                RouteKind::Learned(RouteProtocol::Isis),
                vec![hop.clone()],
                span.clone(),
            ),
        )]
        .into_iter()
        .collect();
        let routes = BTreeMap::from([(
            p("192.0.2.0/24"),
            CollectedRoute {
                protocol: "isis".into(),
                class: Class::NotComputed("isis not computed".into()),
                distance: None,
            },
        )]);
        let mut cands = outside(&routes, &collected, Platform::Nxos, &[]);
        cands.push(Candidate::new(
            p("198.51.100.0/24"),
            0,
            Route::new(RouteKind::Connected, vec![hop], span.clone()),
        ));
        cands.push(Candidate::via(
            p("192.0.2.0/24"),
            250,
            RouteKind::Static,
            vec!["198.51.100.7".parse().unwrap()],
            span,
        ));
        let fib = install(cands, false);
        let r = fib.get(&p("192.0.2.0/24")).unwrap();
        assert!(r.next_hops().is_empty(), "{r:?}");
        assert!(r.unknown_reason().unwrap().contains("isis not computed"));
    }

    #[test]
    fn a_route_of_a_protocol_that_is_not_computed_is_not_replaced_by_an_ibgp_route() {
        let hop = RouteNextHop {
            interface: InterfaceId::new("eth0"),
            gateway: Some("198.51.100.1".parse().unwrap()),
            next: FunctionId::new("r1/next"),
        };
        let span = vec![SourceSpan::new("r1/routes", 1, 1)];
        let collected: Fib = [(
            p("192.0.2.0/24"),
            Route::new(
                RouteKind::Learned(RouteProtocol::Isis),
                vec![hop.clone()],
                span.clone(),
            ),
        )]
        .into_iter()
        .collect();
        let routes = BTreeMap::from([(
            p("192.0.2.0/24"),
            CollectedRoute {
                protocol: "isis".into(),
                class: Class::NotComputed("isis not computed".into()),
                distance: None,
            },
        )]);
        for platform in [
            Platform::Iosxe,
            Platform::Iosxr,
            Platform::Nxos,
            Platform::FrrTraditional,
            Platform::FrrDatacenter,
        ] {
            let mut cands = outside(&routes, &collected, platform, &[]);
            cands.push(Candidate::new(
                p("198.51.100.0/24"),
                0,
                Route::new(RouteKind::Connected, vec![hop.clone()], span.clone()),
            ));
            cands.push(Candidate::via(
                p("192.0.2.0/24"),
                platform.distance(Origin::Ibgp),
                RouteKind::Learned(RouteProtocol::Bgp),
                vec!["198.51.100.7".parse().unwrap()],
                span.clone(),
            ));
            let fib = install(cands, false);
            let r = fib.get(&p("192.0.2.0/24")).unwrap();
            assert!(r.next_hops().is_empty(), "{platform:?}: {r:?}");
            assert!(
                r.unknown_reason().unwrap().contains("isis not computed"),
                "{platform:?}: {r:?}"
            );
        }
    }

    #[test]
    fn a_route_that_is_not_computed_hides_a_computed_static_route_of_distance_1() {
        let hop = RouteNextHop {
            interface: InterfaceId::new("eth0"),
            gateway: Some("198.51.100.1".parse().unwrap()),
            next: FunctionId::new("r1/next"),
        };
        let span = vec![SourceSpan::new("r1/routes", 1, 1)];
        let collected: Fib = [
            (
                p("192.0.2.0/24"),
                Route::new(
                    RouteKind::Learned(RouteProtocol::Bgp),
                    vec![hop.clone()],
                    span.clone(),
                ),
            ),
            (
                p("198.51.100.0/24"),
                Route::new(
                    RouteKind::Learned(RouteProtocol::Bgp),
                    vec![hop.clone()],
                    span.clone(),
                ),
            ),
        ]
        .into_iter()
        .collect();
        let routes = BTreeMap::from([
            (
                p("192.0.2.0/24"),
                CollectedRoute {
                    protocol: "bgp".into(),
                    class: Class::NotComputed("bgp not computed".into()),
                    distance: None,
                },
            ),
            (
                p("198.51.100.0/24"),
                CollectedRoute {
                    protocol: "bgp".into(),
                    class: Class::NotComputed("bgp not computed".into()),
                    distance: None,
                },
            ),
        ]);
        for platform in [
            Platform::Iosxe,
            Platform::Iosxr,
            Platform::Nxos,
            Platform::FrrTraditional,
            Platform::FrrDatacenter,
        ] {
            let base = || {
                vec![
                    Candidate::new(
                        p("198.51.100.0/24"),
                        platform.distance(Origin::Connected),
                        Route::new(RouteKind::Connected, vec![hop.clone()], span.clone()),
                    ),
                    Candidate::via(
                        p("192.0.2.0/24"),
                        platform.distance(Origin::Static),
                        RouteKind::Static,
                        vec!["198.51.100.7".parse().unwrap()],
                        span.clone(),
                    ),
                ]
            };
            let mut cands = base();
            cands.extend(outside(&routes, &collected, platform, &[]));
            let fib = install(cands, false);
            let r = fib.get(&p("192.0.2.0/24")).unwrap();
            assert!(r.next_hops().is_empty(), "{platform:?}: {r:?}");
            assert!(
                r.unknown_reason().unwrap().contains("bgp not computed"),
                "{platform:?}: {r:?}"
            );
            let connected = fib.get(&p("198.51.100.0/24")).unwrap();
            assert_eq!(connected.kind, RouteKind::Connected, "{platform:?}");
            assert_eq!(connected.next_hops().len(), 1, "{platform:?}");

            let ospf = RouteKind::Learned(RouteProtocol::Ospf);
            let collected_ospf: Fib = collected
                .entries()
                .into_iter()
                .map(|(q, r)| (q, Route::new(ospf, r.next_hops().to_vec(), r.spans.clone())))
                .collect();
            let igp_routes = igp(base(), &routes, &collected_ospf, platform, false);
            let fib = install(igp_routes.cands, false);
            let r = fib.get(&p("192.0.2.0/24")).unwrap();
            assert!(r.next_hops().is_empty(), "{platform:?}: {r:?}");
            assert!(
                r.unknown_reason().unwrap().contains("bgp not computed"),
                "{platform:?}: {r:?}"
            );
        }
    }

    #[test]
    fn a_collected_prefix_with_mixed_metrics_or_distances_differs_from_one_computed_value() {
        let hop = RouteNextHop {
            interface: InterfaceId::new("eth0"),
            gateway: Some("198.51.100.1".parse().unwrap()),
            next: FunctionId::new("r1/next"),
        };
        let span = vec![SourceSpan::new("r1/routes", 1, 1)];
        let ospf = RouteKind::Learned(RouteProtocol::Ospf);
        let route = Route::new(ospf, vec![hop], span);
        let cands = vec![
            Candidate::new(p("192.0.2.0/24"), 110, route.clone()).with_metric(20),
            Candidate::new(p("203.0.113.0/24"), 110, route.clone()).with_metric(20),
        ];
        let computed = install(cands.clone(), false);
        let rows = [
            (p("192.0.2.0/24"), Some(110), Some(20)),
            (p("192.0.2.0/24"), Some(110), Some(30)),
            (p("203.0.113.0/24"), Some(110), Some(20)),
            (p("203.0.113.0/24"), Some(120), Some(20)),
        ];
        let sides = sides(&cands, &computed, rows);
        let routes = BTreeMap::from([
            (
                p("192.0.2.0/24"),
                CollectedRoute {
                    protocol: "ospf".into(),
                    class: Class::Compared,
                    distance: None,
                },
            ),
            (
                p("203.0.113.0/24"),
                CollectedRoute {
                    protocol: "ospf".into(),
                    class: Class::Compared,
                    distance: None,
                },
            ),
        ]);
        let got = rsim_guard::compare_with("default", &computed, &computed, &routes, &sides);
        let got: Vec<(String, rsim_guard::Category, Vec<&str>)> = got
            .iter()
            .map(|r| (r.prefix.to_string(), r.category, r.fields.clone()))
            .collect();
        assert_eq!(
            got,
            [
                (
                    "192.0.2.0/24".to_string(),
                    rsim_guard::Category::Differ,
                    vec!["metric"]
                ),
                (
                    "203.0.113.0/24".to_string(),
                    rsim_guard::Category::Differ,
                    vec!["distance"]
                ),
            ]
        );
    }

    #[test]
    fn an_installed_static_route_next_to_a_floating_static_route_compares_its_distance() {
        let hop = |gw: &str| RouteNextHop {
            interface: InterfaceId::new("eth0"),
            gateway: Some(gw.parse().unwrap()),
            next: FunctionId::new("r1/next"),
        };
        let span = vec![SourceSpan::new("r1/routes", 1, 1)];
        let cands = vec![
            Candidate::new(
                p("192.0.2.0/24"),
                1,
                Route::new(RouteKind::Static, vec![hop("198.51.100.1")], span.clone()),
            ),
            Candidate::new(
                p("192.0.2.0/24"),
                200,
                Route::new(RouteKind::Static, vec![hop("198.51.100.9")], span),
            ),
        ];
        let computed = install(cands.clone(), false);
        let sides = sides(&cands, &computed, [(p("192.0.2.0/24"), Some(5), None)]);
        let routes = BTreeMap::from([(
            p("192.0.2.0/24"),
            CollectedRoute {
                protocol: "static".into(),
                class: Class::Compared,
                distance: None,
            },
        )]);
        let rows = rsim_guard::compare_with("default", &computed, &computed, &routes, &sides);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].category, rsim_guard::Category::Differ);
        assert_eq!(rows[0].fields, ["distance"]);
    }

    #[test]
    fn an_unresolved_static_candidate_of_the_installed_distance_does_not_change_the_metric() {
        let hop = RouteNextHop {
            interface: InterfaceId::new("eth0"),
            gateway: Some("198.51.100.1".parse().unwrap()),
            next: FunctionId::new("r1/next"),
        };
        let span = vec![SourceSpan::new("r1/routes", 1, 1)];
        let cands = vec![
            Candidate::new(
                p("192.0.2.0/24"),
                1,
                Route::new(RouteKind::Static, vec![hop], span.clone()),
            )
            .with_metric(0),
            Candidate::via(
                p("192.0.2.0/24"),
                1,
                RouteKind::Static,
                vec!["203.0.113.1".parse().unwrap()],
                span,
            )
            .with_metric(5),
        ];
        let computed = install(cands.clone(), false);
        let sides = sides(&cands, &computed, [(p("192.0.2.0/24"), Some(1), Some(0))]);
        let routes = BTreeMap::from([(
            p("192.0.2.0/24"),
            CollectedRoute {
                protocol: "static".into(),
                class: Class::Compared,
                distance: None,
            },
        )]);
        let rows = rsim_guard::compare_with("default", &computed, &computed, &routes, &sides);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].category,
            rsim_guard::Category::Match,
            "{:?}",
            rows[0]
        );
    }
}
