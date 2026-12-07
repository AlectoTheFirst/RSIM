//! The inputs of the computed route table of the RIB guard that come from
//! the collected route table.

use std::collections::BTreeMap;

use rsim_core::Prefix;
use rsim_functions::{Fib, Route, RouteKind, RouteProtocol};
use rsim_guard::{Class, CollectedRoute};
use rsim_routing::{Candidate, Origin, Platform, UNKNOWN_DISTANCE};

/// The candidates of the collected routes that the calculation does not
/// compare. A seeded route is an input of the calculation with its next
/// hops and the default distance of the platform for its kind. A route that
/// is not computed is an unknown candidate with [`not_computed_distance`],
/// so a computed next hop that resolves through it is unknown and no
/// computed route other than a connected or a local route takes its prefix.
pub fn outside(
    routes: &BTreeMap<Prefix, CollectedRoute>,
    collected: &Fib,
    platform: Platform,
) -> Vec<Candidate> {
    let mut out = Vec::new();
    for (p, c) in routes {
        let Some(r) = collected.get(p) else {
            continue;
        };
        match &c.class {
            Class::Compared => {}
            Class::Seeded => out.push(Candidate::new(*p, distance(platform, r.kind), r)),
            Class::NotComputed(why) => out.push(Candidate::new(
                *p,
                not_computed_distance(platform),
                Route::unknown(r.kind, why.clone(), r.spans.clone()),
            )),
        }
    }
    out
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
/// the BGP calculation, and the flag `COMPUTED_THROUGH_DEFAULT` of the
/// vendor profile for their install.
#[derive(Clone, Debug, Default)]
pub struct IgpRoutes {
    pub cands: Vec<Candidate>,
    pub through_default: bool,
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
/// a candidate with the default distance of its kind. A route that is not
/// computed is an unknown candidate with [`not_computed_distance`].
pub fn igp(
    mut cands: Vec<Candidate>,
    routes: &BTreeMap<Prefix, CollectedRoute>,
    collected: &Fib,
    platform: Platform,
    through_default: bool,
) -> IgpRoutes {
    let bgp = RouteKind::Learned(RouteProtocol::Bgp);
    for (p, c) in routes {
        let Some(r) = collected.get(p).filter(|r| r.kind != bgp) else {
            continue;
        };
        match &c.class {
            Class::Compared => {}
            Class::Seeded => cands.push(Candidate::new(*p, distance(platform, r.kind), r)),
            Class::NotComputed(why) => cands.push(Candidate::new(
                *p,
                not_computed_distance(platform),
                Route::unknown(r.kind, why.clone(), r.spans.clone()),
            )),
        }
    }
    IgpRoutes {
        cands,
        through_default,
    }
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
                },
            ),
            (
                p("203.0.113.0/24"),
                CollectedRoute {
                    protocol: "static".into(),
                    class: Class::Seeded,
                },
            ),
        ]);
        let mut cands = outside(&routes, &collected, Platform::Nxos);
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
            },
        )]);
        let mut cands = outside(&routes, &collected, Platform::Nxos);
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
            },
        )]);
        for platform in [
            Platform::Iosxe,
            Platform::Iosxr,
            Platform::Nxos,
            Platform::FrrTraditional,
            Platform::FrrDatacenter,
        ] {
            let mut cands = outside(&routes, &collected, platform);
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
                },
            ),
            (
                p("198.51.100.0/24"),
                CollectedRoute {
                    protocol: "bgp".into(),
                    class: Class::NotComputed("bgp not computed".into()),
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
            cands.extend(outside(&routes, &collected, platform));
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
                },
            ),
            (
                p("203.0.113.0/24"),
                CollectedRoute {
                    protocol: "ospf".into(),
                    class: Class::Compared,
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
