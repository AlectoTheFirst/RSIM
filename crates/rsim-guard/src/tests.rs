use super::*;
use rsim_core::{FunctionId, InterfaceId};
use rsim_functions::RouteNextHop;

fn hop(i: &str, gw: Option<&str>) -> RouteNextHop {
    RouteNextHop {
        interface: InterfaceId::new(i),
        gateway: gw.map(|g| g.parse().unwrap()),
        next: FunctionId::new("r/next"),
    }
}

fn p(s: &str) -> Prefix {
    s.parse().unwrap()
}

fn route(kind: RouteKind, hops: Vec<RouteNextHop>, line: u32) -> Route {
    Route::new(kind, hops, vec![SourceSpan::new("r/config", line, line)])
}

fn compared(word: &str) -> CollectedRoute {
    CollectedRoute {
        protocol: word.into(),
        class: Class::Compared,
        distance: None,
    }
}

#[test]
fn each_route_gets_one_category_and_the_rate_leaves_out_the_routes_that_are_not_computed() {
    let computed: Fib = [
        (
            p("192.0.2.0/24"),
            route(RouteKind::Connected, vec![hop("eth0", None)], 1),
        ),
        (
            p("198.51.100.0/24"),
            route(RouteKind::Static, vec![hop("eth0", Some("192.0.2.9"))], 2),
        ),
        (
            p("203.0.113.0/24"),
            route(RouteKind::Static, vec![hop("eth1", None)], 3),
        ),
    ]
    .into_iter()
    .collect();
    let collected: Fib = [
        (
            p("192.0.2.0/24"),
            route(RouteKind::Connected, vec![hop("eth0", None)], 10),
        ),
        (
            p("198.51.100.0/24"),
            route(RouteKind::Static, vec![hop("eth0", Some("192.0.2.8"))], 11),
        ),
        (
            p("0.0.0.0/0"),
            route(RouteKind::Static, vec![hop("eth0", Some("192.0.2.1"))], 12),
        ),
        (
            p("10.0.0.0/8"),
            route(
                RouteKind::Learned(rsim_functions::RouteProtocol::Bgp),
                vec![hop("eth0", Some("192.0.2.1"))],
                13,
            ),
        ),
    ]
    .into_iter()
    .collect();
    let routes = BTreeMap::from([
        (p("192.0.2.0/24"), compared("connected")),
        (p("198.51.100.0/24"), compared("static")),
        (p("0.0.0.0/0"), compared("static")),
        (
            p("10.0.0.0/8"),
            CollectedRoute {
                protocol: "bgp".into(),
                class: Class::NotComputed("bgp not computed".into()),
                distance: None,
            },
        ),
    ]);
    let rows = compare("default", &computed, &collected, &routes);
    let got: Vec<(String, Category, Vec<&str>)> = rows
        .iter()
        .map(|r| (r.prefix.to_string(), r.category, r.fields.clone()))
        .collect();
    assert_eq!(
        got,
        [
            ("0.0.0.0/0".to_string(), Category::OnlyCollected, vec![]),
            ("10.0.0.0/8".to_string(), Category::NotComputed, vec![]),
            ("192.0.2.0/24".to_string(), Category::Match, vec![]),
            (
                "198.51.100.0/24".to_string(),
                Category::Differ,
                vec!["next_hops"]
            ),
            ("203.0.113.0/24".to_string(), Category::OnlyComputed, vec![]),
        ]
    );
    let c = Counts::of(&rows);
    assert_eq!(c.compared(), 4);
    assert_eq!(c.not_computed, 1);
    assert_eq!(c.rate(), Some(25.0));
    assert_eq!(
        rows[3].collected.as_ref().unwrap().next_hops,
        ["192.0.2.8@eth0"]
    );
}

#[test]
fn the_mark_flags_the_matching_and_the_differing_collected_routes() {
    let mut fib: Fib = [
        (
            p("192.0.2.0/24"),
            route(RouteKind::Connected, vec![hop("eth0", None)], 1),
        ),
        (
            p("0.0.0.0/0"),
            route(RouteKind::Static, vec![hop("eth0", Some("192.0.2.1"))], 2),
        ),
        (
            p("10.0.0.0/8"),
            route(RouteKind::Static, vec![hop("eth0", Some("192.0.2.1"))], 3),
        ),
    ]
    .into_iter()
    .collect();
    let computed: Fib = [(
        p("192.0.2.0/24"),
        route(RouteKind::Connected, vec![hop("eth0", None)], 1),
    )]
    .into_iter()
    .collect();
    let routes = BTreeMap::from([
        (p("192.0.2.0/24"), compared("connected")),
        (p("0.0.0.0/0"), compared("static")),
        (
            p("10.0.0.0/8"),
            CollectedRoute {
                protocol: "kernel".into(),
                class: Class::NotComputed("kernel route".into()),
                distance: None,
            },
        ),
    ]);
    let rows = compare("default", &computed, &fib, &routes);
    mark(&mut fib, &rows);
    assert_eq!(
        fib.guard(&p("192.0.2.0/24")),
        Some(RibGuardFlag::MatchesCollected)
    );
    assert_eq!(
        fib.guard(&p("0.0.0.0/0")),
        Some(RibGuardFlag::DiffersFromCollected)
    );
    assert_eq!(fib.guard(&p("10.0.0.0/8")), Some(RibGuardFlag::NotChecked));
}

#[test]
fn a_computed_only_route_does_not_change_the_comparison_of_the_default() {
    let default = route(RouteKind::Static, vec![hop("eth0", Some("192.0.2.1"))], 2);
    let connected = route(RouteKind::Connected, vec![hop("eth0", None)], 1);
    let mut fib: Fib = [
        (p("192.0.2.0/24"), connected.clone()),
        (p("0.0.0.0/0"), default.clone()),
    ]
    .into_iter()
    .collect();
    let computed: Fib = [
        (p("192.0.2.0/24"), connected),
        (p("0.0.0.0/0"), default),
        (
            p("198.51.100.0/24"),
            route(
                RouteKind::Learned(rsim_functions::RouteProtocol::Ospf),
                vec![hop("eth0", Some("192.0.2.2"))],
                3,
            ),
        ),
    ]
    .into_iter()
    .collect();
    let routes = BTreeMap::from([
        (p("192.0.2.0/24"), compared("connected")),
        (p("0.0.0.0/0"), compared("static")),
    ]);
    let rows = compare("default", &computed, &fib, &routes);
    assert_eq!(
        rows.iter()
            .map(|r| (r.prefix, r.category))
            .collect::<Vec<_>>(),
        vec![
            (p("0.0.0.0/0"), Category::Match),
            (p("192.0.2.0/24"), Category::Match),
            (p("198.51.100.0/24"), Category::OnlyComputed),
        ]
    );
    mark(&mut fib, &rows);
    assert_eq!(
        fib.guard(&p("0.0.0.0/0")),
        Some(RibGuardFlag::MatchesCollected)
    );
    assert_eq!(
        fib.guard(&p("192.0.2.0/24")),
        Some(RibGuardFlag::MatchesCollected)
    );
}

#[test]
fn an_unknown_collected_route_is_not_computed_and_no_compared_row_gives_no_rate() {
    let computed = Fib::new();
    let collected: Fib = [(
        p("0.0.0.0/0"),
        Route::unknown(
            RouteKind::Static,
            "next hop not resolved: 192.0.2.1",
            Vec::new(),
        ),
    )]
    .into_iter()
    .collect();
    let routes = BTreeMap::from([(p("0.0.0.0/0"), compared("static"))]);
    let rows = compare("default", &computed, &collected, &routes);
    assert_eq!(rows[0].category, Category::NotComputed);
    assert_eq!(
        rows[0].reason,
        "collected route unknown: next hop not resolved: 192.0.2.1"
    );
    assert_eq!(Counts::of(&rows).rate(), None);
}

#[test]
fn the_loopback_and_link_local_prefixes_are_left_out() {
    let computed: Fib = [
        (
            p("127.0.0.0/8"),
            route(RouteKind::Connected, vec![hop("lo", None)], 1),
        ),
        (
            p("fe80::/64"),
            route(RouteKind::Connected, vec![hop("eth0", None)], 2),
        ),
        (
            p("2001:db8::/64"),
            route(RouteKind::Connected, vec![hop("eth0", None)], 3),
        ),
    ]
    .into_iter()
    .collect();
    let rows = compare("default", &computed, &Fib::new(), &BTreeMap::new());
    let got: Vec<String> = rows.iter().map(|r| r.prefix.to_string()).collect();
    assert_eq!(got, ["2001:db8::/64"]);
}

#[test]
fn an_unknown_computed_route_is_not_computed_and_the_mark_sets_no_flag() {
    let mut fib: Fib = [
        (
            p("198.51.100.0/24"),
            route(RouteKind::Static, vec![hop("eth0", Some("192.0.2.1"))], 1),
        ),
        (
            p("203.0.113.0/24"),
            route(RouteKind::Static, vec![hop("eth0", Some("192.0.2.1"))], 2),
        ),
    ]
    .into_iter()
    .collect();
    let ospf = RouteKind::Learned(rsim_functions::RouteProtocol::Ospf);
    let computed: Fib = [
        (
            p("198.51.100.0/24"),
            Route::unknown(ospf, "database gap: router LSA 192.0.2.9", Vec::new()),
        ),
        (
            p("10.0.0.0/8"),
            Route::unknown(RouteKind::Static, "options not lowered", Vec::new()),
        ),
        (
            p("203.0.113.0/24"),
            route(RouteKind::Static, vec![hop("eth0", Some("192.0.2.1"))], 3),
        ),
    ]
    .into_iter()
    .collect();
    let routes = BTreeMap::from([
        (p("198.51.100.0/24"), compared("ospf")),
        (p("203.0.113.0/24"), compared("static")),
    ]);
    let rows = compare("default", &computed, &fib, &routes);
    let got: Vec<(String, Category, String)> = rows
        .iter()
        .map(|r| (r.prefix.to_string(), r.category, r.reason.clone()))
        .collect();
    assert_eq!(
        got,
        [
            (
                "10.0.0.0/8".to_string(),
                Category::NotComputed,
                "computed route unknown: options not lowered".to_string()
            ),
            (
                "198.51.100.0/24".to_string(),
                Category::NotComputed,
                "computed route unknown: database gap: router LSA 192.0.2.9".to_string()
            ),
            ("203.0.113.0/24".to_string(), Category::Match, String::new()),
        ]
    );
    mark(&mut fib, &rows);
    assert_eq!(
        fib.guard(&p("198.51.100.0/24")),
        Some(RibGuardFlag::NotChecked)
    );
}

#[test]
fn the_computed_local_routes_are_left_out_when_the_collected_table_lists_no_local_route() {
    let table = || -> Fib {
        [
            (
                p("192.0.2.0/24"),
                route(RouteKind::Connected, vec![hop("eth0", None)], 1),
            ),
            (p("192.0.2.1/32"), route(RouteKind::Local, Vec::new(), 1)),
        ]
        .into_iter()
        .collect()
    };
    let computed = table();
    let collected = table();
    let mut routes = BTreeMap::from([(p("192.0.2.0/24"), compared("connected"))]);
    let rows = compare("default", &computed, &collected, &routes);
    let got: Vec<String> = rows.iter().map(|r| r.prefix.to_string()).collect();
    assert_eq!(got, ["192.0.2.0/24"]);
    routes.insert(p("192.0.2.1/32"), compared("local"));
    let rows = compare("default", &computed, &collected, &routes);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].category, Category::Match);
}

#[test]
fn a_route_with_the_same_next_hops_differs_in_the_metric_and_the_distance_that_both_sides_know() {
    crate::cases::check!(
    a_route_with_the_same_next_hops_differs_in_the_metric_and_the_distance_that_both_sides_know_case,
    a_computed_static_route_differs_in_the_kind_from_a_collected_ospf_route_with_the_same_next_hop,
    );
}

fn a_route_with_the_same_next_hops_differs_in_the_metric_and_the_distance_that_both_sides_know_case()
 {
    let r = route(
        RouteKind::Learned(rsim_functions::RouteProtocol::Ospf),
        vec![hop("eth0", Some("192.0.2.9"))],
        1,
    );
    let fib: Fib = [(p("198.51.100.0/24"), r.clone()), (p("203.0.113.0/24"), r)]
        .into_iter()
        .collect();
    let routes = BTreeMap::from([
        (p("198.51.100.0/24"), compared("O")),
        (p("203.0.113.0/24"), compared("O")),
    ]);
    let attrs = |d: u64, m: Option<u64>| Attrs {
        distance: Value::One(d),
        metric: Value::of([m]),
    };
    let sides = Sides {
        computed: BTreeMap::from([
            (p("198.51.100.0/24"), attrs(110, Some(20))),
            (p("203.0.113.0/24"), attrs(110, Some(20))),
        ]),
        collected: BTreeMap::from([
            (p("198.51.100.0/24"), attrs(120, Some(30))),
            (p("203.0.113.0/24"), attrs(110, None)),
        ]),
    };
    let rows = compare_with("default", &fib, &fib, &routes, &sides);
    assert_eq!(rows[0].category, Category::Differ);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].fields, ["distance", "metric"]);
    assert_eq!(rows[1].category, Category::Match);
    let mut sides = sides;
    for (distance, metric, expected) in [(120, 20, "distance"), (110, 30, "metric")] {
        sides
            .collected
            .insert(p("198.51.100.0/24"), attrs(distance, Some(metric)));
        let rows = compare_with("default", &fib, &fib, &routes, &sides);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].prefix, p("198.51.100.0/24"));
        assert_eq!(rows[0].category, Category::Differ, "{expected}");
        assert_eq!(rows[0].fields, [expected]);
        assert_eq!(rows[1].category, Category::Match);
        assert!(rows[1].fields.is_empty());
    }
}

fn a_computed_static_route_differs_in_the_kind_from_a_collected_ospf_route_with_the_same_next_hop()
{
    let hops = vec![hop("eth0", Some("192.0.2.9"))];
    let computed: Fib = [(
        p("198.51.100.0/24"),
        route(RouteKind::Static, hops.clone(), 1),
    )]
    .into_iter()
    .collect();
    let collected: Fib = [(
        p("198.51.100.0/24"),
        route(
            RouteKind::Learned(rsim_functions::RouteProtocol::Ospf),
            hops,
            2,
        ),
    )]
    .into_iter()
    .collect();
    let routes = BTreeMap::from([(p("198.51.100.0/24"), compared("O"))]);
    let rows = compare("default", &computed, &collected, &routes);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].category, Category::Differ);
    assert_eq!(rows[0].fields, ["kind"]);
}

#[test]
fn a_transit_subnet_in_the_link_local_range_is_compared() {
    let computed: Fib = [
        (
            p("169.254.10.0/30"),
            route(RouteKind::Connected, vec![hop("eth0", None)], 1),
        ),
        (
            p("169.254.0.0/16"),
            route(RouteKind::Connected, vec![hop("eth2", None)], 2),
        ),
    ]
    .into_iter()
    .collect();
    let collected: Fib = [
        (
            p("169.254.10.0/30"),
            route(RouteKind::Connected, vec![hop("eth1", None)], 10),
        ),
        (
            p("169.254.0.0/16"),
            route(RouteKind::Connected, vec![hop("eth3", None)], 11),
        ),
    ]
    .into_iter()
    .collect();
    let routes = BTreeMap::from([
        (p("169.254.10.0/30"), compared("direct")),
        (p("169.254.0.0/16"), compared("direct")),
    ]);
    let rows = compare("default", &computed, &collected, &routes);
    let got: Vec<(String, Category)> = rows
        .iter()
        .map(|r| (r.prefix.to_string(), r.category))
        .collect();
    assert_eq!(got, [("169.254.10.0/30".to_string(), Category::Differ)]);
}

#[test]
fn bgp_compares_the_entire_resolved_gateway_and_interface_set() {
    let dst = p("198.51.100.0/24");
    let fib = |hops| -> Fib {
        [(
            dst,
            route(
                RouteKind::Learned(rsim_functions::RouteProtocol::Bgp),
                hops,
                1,
            ),
        )]
        .into_iter()
        .collect()
    };
    let a = hop("eth0", Some("192.0.2.1"));
    let b = hop("eth1", Some("192.0.2.2"));
    let computed = fib(vec![a.clone(), b.clone()]);
    let rows = BTreeMap::from([(dst, compared("B"))]);
    for (second, expected) in [
        (b, Category::Match),
        (hop("eth1", Some("192.0.2.3")), Category::Differ),
        (hop("eth2", Some("192.0.2.2")), Category::Differ),
    ] {
        let observed = fib(vec![second, a.clone()]);
        let result = compare("blue", &computed, &observed, &rows);
        assert_eq!(result[0].category, expected);
        if expected == Category::Differ {
            assert_eq!(result[0].fields, ["next_hops"]);
        }
    }
}

#[test]
fn explicit_unknowns_take_precedence_over_terminal_route_kinds() {
    for kind in [RouteKind::Local, RouteKind::Null] {
        let r = Route::unknown(kind, "distance missing", Vec::new());
        assert_eq!(View::of(&r).unknown.as_deref(), Some("distance missing"));
        assert!(View::of(&route(kind, Vec::new(), 1)).unknown.is_none());
    }
}

#[test]
fn a_computed_only_prefix_flags_its_destinations_even_without_a_default() {
    use rsim_core::{
        Attr, Context, DeviceId, FlowState, NetFunction, PacketSet, SetArena, SetSpec, VrfId,
    };
    use rsim_functions::{Meta, RouteLookup};
    for default in [true, false] {
        let mut fib = Fib::new();
        let mut routes = BTreeMap::new();
        for prefix in ["0.0.0.0/0", "198.51.100.128/25"] {
            if !default && prefix == "0.0.0.0/0" {
                continue;
            }
            fib.insert(
                p(prefix),
                route(RouteKind::Static, vec![hop("eth0", Some("192.0.2.1"))], 1),
            );
            routes.insert(p(prefix), compared("static"));
        }
        let mut computed = fib.clone();
        computed.insert(
            p("198.51.100.0/24"),
            route(RouteKind::Static, vec![hop("eth1", Some("192.0.2.2"))], 2),
        );
        let rows = compare("default", &computed, &fib, &routes);
        mark(&mut fib, &rows);
        let vrf = VrfId::new("default");
        let ctx = Context {
            vrf: Attr::Known(vrf.clone()),
            ..Context::default()
        };
        let lookup = RouteLookup {
            meta: Meta {
                id: FunctionId::new("r/route"),
                device: DeviceId::new("r"),
                profile: "router".into(),
                processing_delay_ns: None,
                provenance: vec![],
            },
            tables: BTreeMap::from([(vrf, fib)]),
            fallback: None,
            local: None,
        };
        let apply = |prefix| {
            let input = PacketSet::from_spec(
                &SetArena::standalone(),
                &SetSpec {
                    dst_ip: Some(vec![p(prefix)]),
                    ..SetSpec::default()
                },
            );
            lookup.apply(&input, &ctx, &FlowState::default())
        };
        for (prefix, expected) in [
            ("198.51.100.1/32", Some(RibGuardFlag::DiffersFromCollected)),
            ("198.51.100.200/32", Some(RibGuardFlag::MatchesCollected)),
            (
                "198.51.101.1/32",
                default.then_some(RibGuardFlag::MatchesCollected),
            ),
        ] {
            let result = apply(prefix);
            assert_eq!(result.len(), 1);
            assert_eq!(result[0].rib_guard, expected, "{prefix}, default {default}");
        }
        let input = PacketSet::from_spec(
            &SetArena::standalone(),
            &SetSpec {
                dst_ip: Some(vec![p("198.51.100.0/24")]),
                ..SetSpec::default()
            },
        );
        let result = lookup.apply(&input, &ctx, &FlowState::default());
        assert_eq!(result.len(), 2);
        for (prefix, flag, forwards) in [
            (
                "198.51.100.0/25",
                RibGuardFlag::DiffersFromCollected,
                default,
            ),
            ("198.51.100.128/25", RibGuardFlag::MatchesCollected, true),
        ] {
            let packets = input.in_prefix(rsim_core::AddrField::Dst, &p(prefix));
            let branch = result
                .iter()
                .find(|b| b.packets == packets)
                .unwrap_or_else(|| panic!("{prefix} default {default}"));
            assert_eq!(branch.rib_guard, Some(flag), "{prefix} default {default}");
            if forwards {
                assert_eq!(
                    branch.outcome,
                    rsim_core::Outcome::Forward(FunctionId::new("r/next"))
                );
                assert_eq!(branch.spans, [SourceSpan::line("r/config", 1)]);
            } else {
                assert_eq!(branch.outcome, rsim_core::Outcome::Drop);
                assert_eq!(branch.reason.code, rsim_core::ReasonCode::NoRoute);
                assert!(branch.spans.is_empty());
            }
        }
    }
}

#[test]
fn the_guard_compares_selected_discard_alongside_forwarding() {
    let dst = p("198.51.100.0/24");
    let other = p("203.0.113.0/24");
    let fib = |discard| -> Fib {
        [
            (
                dst,
                route(RouteKind::Static, vec![hop("eth0", Some("192.0.2.1"))], 1)
                    .with_discard(discard),
            ),
            (
                other,
                route(RouteKind::Connected, vec![hop("eth1", None)], 2),
            ),
        ]
        .into_iter()
        .collect()
    };
    let routes = BTreeMap::from([(dst, compared("static")), (other, compared("connected"))]);
    for (model, observed) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut collected = fib(observed);
        let rows = compare("blue", &fib(model), &collected, &routes);
        assert_eq!(rows.len(), 2);
        let row = &rows[0];
        assert_eq!(row.prefix, dst);
        for (view, mixed) in [(&row.computed, model), (&row.collected, observed)] {
            let hops = &view.as_ref().unwrap().next_hops;
            assert_eq!(hops[0], "192.0.2.1@eth0");
            assert_eq!(hops.get(1).map(String::as_str), mixed.then_some("discard"));
        }
        let expected = if model == observed {
            assert_eq!(row.category, Category::Match);
            assert!(row.fields.is_empty());
            RibGuardFlag::MatchesCollected
        } else {
            assert_eq!(row.category, Category::Differ);
            assert_eq!(row.fields, ["next_hops"]);
            RibGuardFlag::DiffersFromCollected
        };
        mark(&mut collected, &rows);
        assert_eq!(collected.guard(&dst), Some(expected));
        assert_eq!(
            collected.guard(&other),
            Some(RibGuardFlag::MatchesCollected)
        );
    }
}

#[test]
fn the_ordered_merge_keeps_observation_boundaries_protocols_and_evidence() {
    // A configured-only local route does not establish local coverage.
    let mut built = Fib::new();
    let mut observed = Fib::new();
    let mut routes = BTreeMap::new();
    for (prefix, line) in [("192.0.2.1/32", 1), ("2001:db8::1/128", 2)] {
        built.insert(p(prefix), route(RouteKind::Local, vec![], line));
        observed.insert(p(prefix), route(RouteKind::Local, vec![], line + 100));
    }
    let local = p("192.0.2.2/32");
    observed.insert(local, route(RouteKind::Local, vec![], 3));
    routes.insert(local, compared("local"));
    // A listing without a forwarding entry cannot supply a collected view.
    routes.insert(p("2001:db8::2/128"), compared("local"));
    let stale = p("198.51.100.0/24");
    routes.insert(stale, compared("static"));
    built.insert(stale, route(RouteKind::Null, vec![], 4));
    let mixed = p("203.0.113.0/24");
    let protocol = RouteKind::Learned(rsim_functions::RouteProtocol::Bgp);
    for (fib, line) in [(&mut built, 11), (&mut observed, 22)] {
        fib.insert(
            mixed,
            Route::new(
                protocol,
                vec![hop("e1", None), hop("e2", Some("192.0.2.55"))],
                vec![
                    SourceSpan::line("routes", line),
                    SourceSpan::new("source", line, line + 1),
                ],
            )
            .with_discard(true),
        );
    }
    routes.insert(mixed, compared("bgp"));
    let unknown = p("2001:db8::/32");
    built.insert(
        unknown,
        Route::unknown(RouteKind::Connected, "partial input", vec![]),
    );
    observed.insert(
        unknown,
        Route::unknown(RouteKind::Static, "missing route", vec![]),
    );
    routes.insert(unknown, compared("static"));
    let rows = compare("blue", &built, &observed, &routes);
    assert_eq!(
        rows.iter()
            .map(|r| (r.prefix, r.category))
            .collect::<Vec<_>>(),
        [
            (p("192.0.2.1/32"), Category::OnlyComputed),
            (local, Category::OnlyCollected),
            (stale, Category::OnlyComputed),
            (mixed, Category::Match),
            (unknown, Category::NotComputed)
        ]
    );
    assert_eq!(rows[0].spans, [SourceSpan::line("r/config", 1)]);
    assert_eq!(rows[2].protocol, "null");
    assert_eq!(
        rows[3].spans,
        [
            SourceSpan::line("routes", 22),
            SourceSpan::new("source", 22, 23),
            SourceSpan::line("routes", 11),
            SourceSpan::new("source", 11, 12)
        ]
    );
    let owned = View::of(&built.get(&mixed).unwrap());
    assert_eq!(owned.kind, "bgp");
    assert_eq!(owned.next_hops, ["e1", "192.0.2.55@e2", "discard"]);
    let counts = Counts {
        matched: 1,
        differ: 0,
        only_computed: 2,
        only_collected: 1,
        not_computed: 1,
        seeded: 0,
    };
    assert_eq!(Counts::of(&rows), counts);
    assert_eq!(counts.compared(), 4);
    assert_eq!(counts.rate(), Some(25.0));
    assert_eq!(rows[3].computed.as_ref(), Some(&owned));
    assert_eq!(rows[3].collected.as_ref(), Some(&owned));
    assert_eq!(rows[4].reason, "collected route unknown: missing route");
    assert_eq!(
        rows[4].computed.as_ref().unwrap().unknown.as_deref(),
        Some("partial input")
    );

    for (class, category, reason) in [
        (Class::Seeded, Category::Seeded, ""),
        (
            Class::NotComputed("outside scope".into()),
            Category::NotComputed,
            "outside scope",
        ),
    ] {
        routes.get_mut(&unknown).unwrap().class = class;
        let after = compare("blue", &built, &observed, &routes);
        assert_eq!(after[..4], rows[..4]);
        let actual = Counts::of(&after);
        let expected = if category == Category::Seeded {
            Counts {
                seeded: 1,
                not_computed: 0,
                ..counts
            }
        } else {
            counts
        };
        assert_eq!(actual, expected);
        assert_eq!(actual.compared(), 4);
        assert_eq!(actual.rate(), Some(25.0));
        assert_eq!(
            (after[4].category, after[4].reason.as_str()),
            (category, reason)
        );
    }
}

#[test]
fn one_forwarding_action_keeps_the_decision_and_source_of_each_half() {
    use rsim_core::{
        AddrField, Attr, Context, DeviceId, FlowState, NetFunction, PacketSet, SetArena, SetSpec,
        VrfId,
    };
    use rsim_functions::{Meta, RouteLookup};
    let mut fib = Fib::new();
    let mut routes = BTreeMap::new();
    let halves = [
        (p("198.51.100.0/25"), 7, RibGuardFlag::MatchesCollected),
        (
            p("198.51.100.128/25"),
            9,
            RibGuardFlag::DiffersFromCollected,
        ),
    ];
    for (prefix, line, _) in halves {
        fib.insert(
            prefix,
            route(
                RouteKind::Static,
                vec![hop("eth0", Some("192.0.2.1"))],
                line,
            ),
        );
        routes.insert(prefix, compared("static"));
    }
    let mut computed = fib.clone();
    computed.insert(
        halves[1].0,
        route(RouteKind::Static, vec![hop("eth1", Some("192.0.2.2"))], 11),
    );
    let rows = compare("default", &computed, &fib, &routes);
    mark(&mut fib, &rows);
    let vrf = VrfId::new("default");
    let ctx = Context {
        vrf: Attr::Known(vrf.clone()),
        ..Context::default()
    };
    let lookup = RouteLookup {
        meta: Meta {
            id: FunctionId::new("r/route"),
            device: DeviceId::new("r"),
            profile: "router".into(),
            processing_delay_ns: None,
            provenance: vec![],
        },
        tables: BTreeMap::from([(vrf, fib)]),
        fallback: None,
        local: None,
    };
    let input = PacketSet::from_spec(
        &SetArena::standalone(),
        &SetSpec {
            dst_ip: Some(vec![p("198.51.100.0/24")]),
            ..SetSpec::default()
        },
    );
    let apply = |packets: &PacketSet| lookup.apply(packets, &ctx, &FlowState::default());
    let together = apply(&input);
    assert_eq!(together.len(), 2);
    for (prefix, line, guard) in halves {
        let packets = input.in_prefix(AddrField::Dst, &prefix);
        let single = apply(&packets);
        assert_eq!(single.len(), 1);
        let both = together.iter().find(|b| b.packets == packets).unwrap();
        assert_eq!(both.rib_guard, Some(guard));
        assert_eq!(both.rib_guard, single[0].rib_guard);
        assert_eq!(both.spans, [SourceSpan::line("r/config", line)]);
        assert_eq!(both.spans, single[0].spans);
    }
}
