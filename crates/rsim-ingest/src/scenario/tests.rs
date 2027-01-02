use super::*;
use rsim_core::{FunctionId, InterfaceId};
use rsim_functions::{RouteNextHop, RouteProtocol};

fn p(s: &str) -> Prefix {
    s.parse().unwrap()
}

fn hop(iface: &str, gw: &str) -> RouteNextHop {
    RouteNextHop {
        interface: InterfaceId::new(iface),
        gateway: Some(gw.parse().unwrap()),
        next: FunctionId::new("r1/nexthop"),
    }
}

fn span(file: &str) -> Vec<SourceSpan> {
    vec![SourceSpan::line(file, 1)]
}

const OSPF: RouteKind = RouteKind::Learned(RouteProtocol::Ospf);
const BGP: RouteKind = RouteKind::Learned(RouteProtocol::Bgp);

fn via(kind: RouteKind, iface: &str, gw: &str, file: &str) -> Route {
    Route::new(kind, vec![hop(iface, gw)], span(file))
}

fn connected(iface: &str, file: &str) -> Route {
    Route::new(
        RouteKind::Connected,
        vec![RouteNextHop {
            gateway: None,
            ..hop(iface, "198.51.100.1")
        }],
        span(file),
    )
}

fn fib(routes: &[(&str, Route)]) -> Fib {
    let mut t = Fib::new();
    for (prefix, r) in routes {
        t.insert(p(prefix), r.clone());
    }
    t
}

fn class(protocol: &str, class: Class) -> CollectedRoute {
    CollectedRoute {
        protocol: protocol.into(),
        class,
        distance: None,
    }
}

fn layers() -> Vec<SourceSpan> {
    vec![Layer::link_down("r1:eth1").unwrap().span(1)]
}

/// The scenario table of the collected table `col`, the computed table of
/// the base `was` and the computed table of the scenario `now`, with the
/// interface `eth1` down.
fn run(
    col: &[(&str, Route)],
    routes: &[(&str, CollectedRoute)],
    was: &[(&str, Route)],
    now: &[(&str, Route)],
) -> Fib {
    run_with(col, routes, was, now, true)
}

/// [`run`] with the flag `routing` of the scenario.
fn run_with(
    col: &[(&str, Route)],
    routes: &[(&str, CollectedRoute)],
    was: &[(&str, Route)],
    now: &[(&str, Route)],
    routing: bool,
) -> Fib {
    run_doubt(col, routes, was, now, routing, &BTreeSet::new())
}

/// [`run_with`] with the OSPF prefixes `doubt`.
fn run_doubt(
    col: &[(&str, Route)],
    routes: &[(&str, CollectedRoute)],
    was: &[(&str, Route)],
    now: &[(&str, Route)],
    routing: bool,
    doubt: &BTreeSet<Prefix>,
) -> Fib {
    let routes: BTreeMap<Prefix, CollectedRoute> =
        routes.iter().map(|(x, c)| (p(x), c.clone())).collect();
    let mut collected = fib(col);
    let computed = fib(was);
    let rows = rsim_guard::compare("default", &computed, &collected, &routes);
    rsim_guard::mark(&mut collected, &rows);
    let base = BaseVrf {
        computed,
        collected: collected.clone(),
        rows,
        routes,
        ospf: crate::ospf::routes::OspfRoutes::of(None, "default", rsim_routing::Platform::Nxos),
        recursive_seeded: BTreeSet::new(),
        observed_rules: rsim_routing::ThroughDefault::NotKnown.into(),
        backups: BTreeMap::new(),
    };
    let down = BTreeSet::from(["eth1".to_string()]);
    forward(
        &collected,
        &base,
        &fib(now),
        &down,
        &layers(),
        routing,
        doubt,
    )
}

fn files(r: &Route) -> Vec<String> {
    r.spans.iter().map(|s| s.file.to_string()).collect()
}

#[test]
fn a_routing_failure_keeps_its_code_and_sources_across_the_guard() {
    use rsim_core::ReasonCode;
    let prefix = "192.0.2.0/24";
    let other = "203.0.113.0/24";
    for code in [
        ReasonCode::RoutingBudget,
        ReasonCode::RoutingCycle,
        ReasonCode::RoutingInternal,
    ] {
        for (kind, info) in [
            (
                BGP,
                class("bgp", Class::NotComputed("missing attributes".into())),
            ),
            (RouteKind::Static, class("static", Class::Compared)),
            (OSPF, class("ospf", Class::Seeded)),
        ] {
            let collected = via(kind, "eth2", "198.51.100.2", "collected");
            let before = via(kind, "eth3", "198.51.100.3", "before");
            let after = Route::unknown_with(kind, code, "routing calculation", span("scenario"));
            let stable = (other, connected("eth2", "link"));
            let result = run(
                &[(prefix, collected), stable.clone()],
                &[(prefix, info), (other, class("connected", Class::Compared))],
                &[(prefix, before), stable.clone()],
                &[(prefix, after), stable.clone()],
            );
            let route = result.get(&p(prefix)).unwrap();
            assert_eq!(route.unknown_code(), Some((code, "routing calculation")));
            assert_eq!(route.spans, [span("scenario"), layers()].concat());
            assert_eq!(result.get(&p(other)), Some(stable.1));
        }
    }
}

#[test]
fn a_prefix_whose_computed_route_does_not_change_keeps_its_collected_route() {
    crate::cases::check!(
        a_prefix_whose_computed_route_does_not_change_keeps_its_collected_route_case,
        a_bgp_route_that_is_the_same_in_the_base_and_the_scenario_keeps_its_collected_route,
    );
}

fn a_prefix_whose_computed_route_does_not_change_keeps_its_collected_route_case() {
    let t = run(
        &[(
            "192.0.2.0/24",
            via(OSPF, "eth2", "198.51.100.2", "collected"),
        )],
        &[("192.0.2.0/24", class("ospf", Class::Compared))],
        &[("192.0.2.0/24", via(OSPF, "eth2", "198.51.100.2", "base"))],
        &[(
            "192.0.2.0/24",
            via(OSPF, "eth2", "198.51.100.2", "scenario"),
        )],
    );
    let r = t.get(&p("192.0.2.0/24")).unwrap();
    assert_eq!(files(&r), ["collected"]);
    assert_eq!(
        t.guard(&p("192.0.2.0/24")),
        Some(RibGuardFlag::MatchesCollected)
    );
}

#[test]
fn a_changed_prefix_with_a_matching_base_takes_the_route_of_the_scenario_with_the_layer() {
    crate::cases::check!(
        a_changed_prefix_with_a_matching_base_takes_the_route_of_the_scenario_with_the_layer_case,
        a_bgp_route_that_changes_takes_the_computed_route_of_the_scenario,
    );
}

fn a_changed_prefix_with_a_matching_base_takes_the_route_of_the_scenario_with_the_layer_case() {
    let t = run(
        &[(
            "192.0.2.0/24",
            via(OSPF, "eth1", "198.51.100.1", "collected"),
        )],
        &[("192.0.2.0/24", class("ospf", Class::Compared))],
        &[("192.0.2.0/24", via(OSPF, "eth1", "198.51.100.1", "base"))],
        &[(
            "192.0.2.0/24",
            via(OSPF, "eth2", "198.51.100.2", "scenario"),
        )],
    );
    let r = t.get(&p("192.0.2.0/24")).unwrap();
    assert_eq!(r.next_hops(), [hop("eth2", "198.51.100.2")]);
    assert_eq!(files(&r), ["scenario", "layer 1: link-down r1:eth1"]);
}

#[test]
fn a_changed_prefix_whose_base_differs_from_the_collected_route_is_unknown() {
    let t = run(
        &[(
            "192.0.2.0/24",
            via(OSPF, "eth3", "198.51.100.3", "collected"),
        )],
        &[("192.0.2.0/24", class("ospf", Class::Compared))],
        &[("192.0.2.0/24", via(OSPF, "eth1", "198.51.100.1", "base"))],
        &[(
            "192.0.2.0/24",
            via(OSPF, "eth2", "198.51.100.2", "scenario"),
        )],
    );
    let r = t.get(&p("192.0.2.0/24")).unwrap();
    assert!(r.next_hops().is_empty());
    assert_eq!(r.unknown_reason(), Some(GUARD_MISMATCH));
    assert_eq!(files(&r), ["collected", "layer 1: link-down r1:eth1"]);
    assert_eq!(
        t.guard(&p("192.0.2.0/24")),
        Some(RibGuardFlag::DiffersFromCollected)
    );
}

#[test]
fn an_unchanged_prefix_whose_base_differs_from_the_collected_route_is_unknown() {
    let args = (
        [(
            "192.0.2.0/24",
            via(OSPF, "eth3", "198.51.100.3", "collected"),
        )],
        [("192.0.2.0/24", class("ospf", Class::Compared))],
        [("192.0.2.0/24", via(OSPF, "eth2", "198.51.100.2", "base"))],
        [(
            "192.0.2.0/24",
            via(OSPF, "eth2", "198.51.100.2", "scenario"),
        )],
    );
    let t = run(&args.0, &args.1, &args.2, &args.3);
    let r = t.get(&p("192.0.2.0/24")).unwrap();
    assert!(r.next_hops().is_empty());
    assert_eq!(r.unknown_reason(), Some(GUARD_MISMATCH));
    let t = run_with(&args.0, &args.1, &args.2, &args.3, false);
    let r = t.get(&p("192.0.2.0/24")).unwrap();
    assert_eq!(r.next_hops(), [hop("eth3", "198.51.100.3")]);
}

#[test]
fn an_ospf_route_of_the_scenario_in_an_area_whose_database_differs_is_unknown() {
    crate::cases::check!(
        an_ospf_route_of_the_scenario_in_an_area_whose_database_differs_is_unknown_case,
        an_ospf_prefix_in_doubt_that_the_scenario_withdraws_is_unknown,
        an_ospf_prefix_in_doubt_that_falls_back_to_a_floating_static_route_is_unknown,
    );
}

fn an_ospf_route_of_the_scenario_in_an_area_whose_database_differs_is_unknown_case() {
    let t = run_doubt(
        &[(
            "192.0.2.0/24",
            via(OSPF, "eth1", "198.51.100.1", "collected"),
        )],
        &[("192.0.2.0/24", class("ospf", Class::Compared))],
        &[("192.0.2.0/24", via(OSPF, "eth1", "198.51.100.1", "base"))],
        &[(
            "192.0.2.0/24",
            via(OSPF, "eth2", "198.51.100.2", "scenario"),
        )],
        true,
        &BTreeSet::from([p("192.0.2.0/24")]),
    );
    let r = t.get(&p("192.0.2.0/24")).unwrap();
    assert!(r.next_hops().is_empty());
    assert_eq!(r.unknown_reason(), Some(OSPF_DATABASE_DIFFERS));
}

#[test]
fn an_entry_of_the_lowering_with_no_collected_route_and_no_computed_route_stays() {
    let t = run(
        &[(
            "2001:db8::/32",
            Route::new(RouteKind::Static, Vec::new(), Vec::new()),
        )],
        &[],
        &[],
        &[],
    );
    let r = t.get(&p("2001:db8::/32")).unwrap();
    assert_eq!(r.unknown_reason(), None);
    assert_eq!(r.kind, RouteKind::Static);
    assert!(r.next_hops().is_empty());
    assert!(!r.has_discard());
    assert_eq!(
        t.entries(),
        vec![(
            p("2001:db8::/32"),
            Route::new(RouteKind::Static, vec![], vec![])
        )]
    );
}

#[test]
fn a_collected_route_that_the_base_and_the_scenario_do_not_compute_is_unknown() {
    let t = run(
        &[(
            "192.0.2.0/24",
            via(OSPF, "eth3", "198.51.100.3", "collected"),
        )],
        &[("192.0.2.0/24", class("ospf", Class::Compared))],
        &[],
        &[],
    );
    let r = t.get(&p("192.0.2.0/24")).unwrap();
    assert_eq!(r.unknown_reason(), Some(GUARD_MISMATCH));
}

#[test]
fn a_prefix_that_the_scenario_removes_is_removed_if_the_base_matches() {
    let t = run(
        &[
            (
                "198.51.100.0/30",
                Route::new(
                    RouteKind::Connected,
                    vec![RouteNextHop {
                        gateway: None,
                        ..hop("eth1", "198.51.100.1")
                    }],
                    span("collected"),
                ),
            ),
            (
                "192.0.2.0/24",
                via(OSPF, "eth1", "198.51.100.1", "collected"),
            ),
        ],
        &[
            ("198.51.100.0/30", class("direct", Class::Compared)),
            ("192.0.2.0/24", class("ospf", Class::Compared)),
        ],
        &[
            (
                "198.51.100.0/30",
                Route::new(
                    RouteKind::Connected,
                    vec![RouteNextHop {
                        gateway: None,
                        ..hop("eth1", "198.51.100.1")
                    }],
                    span("base"),
                ),
            ),
            ("192.0.2.0/24", via(OSPF, "eth1", "198.51.100.1", "base")),
        ],
        &[],
    );
    assert!(t.get(&p("198.51.100.0/30")).is_none());
    assert!(t.get(&p("192.0.2.0/24")).is_none());
    assert!(t.is_empty());
}

#[test]
fn a_prefix_that_only_the_scenario_computes_is_added() {
    let t = run(
        &[],
        &[],
        &[],
        &[(
            "203.0.113.0/24",
            via(OSPF, "eth2", "198.51.100.2", "scenario"),
        )],
    );
    let r = t.get(&p("203.0.113.0/24")).unwrap();
    assert_eq!(r.next_hops(), [hop("eth2", "198.51.100.2")]);
}

#[test]
fn a_collected_route_that_is_not_computed_is_unknown_and_a_seeded_route_stays() {
    let t = run(
        &[
            (
                "203.0.113.0/24",
                via(BGP, "eth2", "198.51.100.2", "collected"),
            ),
            (
                "0.0.0.0/0",
                via(RouteKind::Static, "eth2", "198.51.100.9", "collected"),
            ),
            ("198.51.100.8/29", connected("eth2", "collected")),
        ],
        &[
            (
                "203.0.113.0/24",
                class("bgp", Class::NotComputed("bgp not computed".into())),
            ),
            ("0.0.0.0/0", class("static", Class::Seeded)),
            ("198.51.100.8/29", class("direct", Class::Compared)),
        ],
        &[
            (
                "203.0.113.0/24",
                Route::unknown(BGP, "bgp not computed", span("base")),
            ),
            (
                "0.0.0.0/0",
                via(RouteKind::Static, "eth2", "198.51.100.9", "base"),
            ),
            ("198.51.100.8/29", connected("eth2", "base")),
        ],
        &[
            (
                "203.0.113.0/24",
                Route::unknown(BGP, "bgp not computed", span("scenario")),
            ),
            (
                "0.0.0.0/0",
                via(RouteKind::Static, "eth2", "198.51.100.9", "scenario"),
            ),
            ("198.51.100.8/29", connected("eth2", "scenario")),
        ],
    );
    let bgp = t.get(&p("203.0.113.0/24")).unwrap();
    assert_eq!(bgp.kind, BGP);
    assert_eq!(
        bgp.unknown_reason(),
        Some("bgp route not computed: bgp not computed")
    );
    assert_eq!(files(&bgp), ["collected", "layer 1: link-down r1:eth1"]);
    let seeded = t.get(&p("0.0.0.0/0")).unwrap();
    assert_eq!(seeded.next_hops(), [hop("eth2", "198.51.100.9")]);
    assert_eq!(files(&seeded), ["collected"]);
}

#[test]
fn a_seeded_route_through_a_down_interface_is_removed() {
    let t = run(
        &[(
            "192.0.2.0/24",
            via(RouteKind::Static, "eth1.10", "198.51.100.1", "collected"),
        )],
        &[("192.0.2.0/24", class("static", Class::Seeded))],
        &[(
            "192.0.2.0/24",
            via(RouteKind::Static, "eth1.10", "198.51.100.1", "base"),
        )],
        &[],
    );
    assert!(t.get(&p("192.0.2.0/24")).is_none());
}

#[test]
fn a_kept_route_through_a_down_interface_is_unknown() {
    let t = run(
        &[(
            "192.0.2.0/24",
            via(RouteKind::Static, "eth1.10", "198.51.100.1", "collected"),
        )],
        &[("192.0.2.0/24", class("static", Class::Compared))],
        &[(
            "192.0.2.0/24",
            via(RouteKind::Static, "eth1.10", "198.51.100.1", "base"),
        )],
        &[(
            "192.0.2.0/24",
            via(RouteKind::Static, "eth1.10", "198.51.100.1", "scenario"),
        )],
    );
    let r = t.get(&p("192.0.2.0/24")).unwrap();
    assert_eq!(r.unknown_reason(), Some(GUARD_MISMATCH));
}

#[test]
fn an_unknown_computed_route_of_the_base_is_not_a_match() {
    let t = run(
        &[(
            "192.0.2.0/24",
            via(RouteKind::Static, "eth2", "198.51.100.2", "collected"),
        )],
        &[("192.0.2.0/24", class("static", Class::Compared))],
        &[(
            "192.0.2.0/24",
            Route::unknown(RouteKind::Static, "next hop not resolved", span("base")),
        )],
        &[(
            "192.0.2.0/24",
            Route::unknown(RouteKind::Static, "next hop not resolved", span("scenario")),
        )],
    );
    let r = t.get(&p("192.0.2.0/24")).unwrap();
    assert_eq!(r.unknown_reason(), Some(GUARD_MISMATCH));
}

#[test]
fn the_fallback_makes_each_learned_route_unknown_and_keeps_the_others_that_are_up() {
    let t = fib(&[
        (
            "192.0.2.0/24",
            via(OSPF, "eth2", "198.51.100.2", "collected"),
        ),
        (
            "198.51.100.0/24",
            via(RouteKind::Static, "eth1", "198.51.100.1", "collected"),
        ),
        (
            "203.0.113.0/24",
            via(RouteKind::Static, "eth2", "198.51.100.2", "collected"),
        ),
    ]);
    let down = BTreeSet::from(["eth1".to_string()]);
    let out = fallback(&t, &down, &layers());
    let reason = |x: &str| out.get(&p(x)).unwrap().unknown_reason().map(str::to_string);
    assert_eq!(reason("192.0.2.0/24").as_deref(), Some(NOT_RECOMPUTED));
    assert_eq!(reason("198.51.100.0/24").as_deref(), Some(GUARD_MISMATCH));
    assert_eq!(reason("203.0.113.0/24"), None);
}

#[test]
fn a_layer_reads_back_from_its_text() {
    let l = Layer::link_down("core1:Ethernet1/1").unwrap();
    assert_eq!(l.text(), "link-down core1:Ethernet1/1");
    assert_eq!(Layer::parse(&l.text()), Ok(l.clone()));
    assert_eq!(&*l.span(2).file, "layer 2: link-down core1:Ethernet1/1");
    for bad in ["core1", ":eth1", "core1:", "core 1:eth1", ""] {
        assert!(Layer::link_down(bad).is_err(), "{bad:?}");
    }
    for bad in ["link-up r1:eth1", "link-down", "r1:eth1"] {
        assert!(Layer::parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn each_state_layer_reads_back_from_its_text() {
    for text in [
        "device-down core1",
        "session-down bgp core1 default 192.0.2.1",
        "session-up bgp core1 RED 2001:db8::1",
        "session-down ospf core1:Ethernet1/1",
        "session-up ospf core1:Ethernet1/1",
        "external-route withdraw core1 default 192.0.2.1 198.51.100.0/24",
        "external-route inject core1 default 192.0.2.1 198.51.100.0/24",
        "external-route inject core1 default 192.0.2.1 198.51.100.0/24 next-hop 192.0.2.9 as-path 64500,64501 origin incomplete med 5 local-pref 200 communities 64500:1,64500:2",
        "external-route modify core1 default 192.0.2.1 198.51.100.0/24 as-path - communities -",
    ] {
        let l = Layer::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(l.text(), text);
        assert_eq!(l.summary(), text);
        assert_eq!(l.check(), Ok(()));
    }
    for bad in [
        "device-down",
        "device-down a b",
        "session-down bgp core1 192.0.2.1",
        "session-down ospf core1",
        "session-down isis core1:eth1",
        "external-route withdraw core1 default 192.0.2.1 198.51.100.0/24 med 5",
        "external-route inject core1 default 192.0.2.1 198.51.100.0/24 med",
        "external-route inject core1 default 192.0.2.1 198.51.100.0/24 med 5 as-path 1",
        "external-route inject core1 default 192.0.2.1 198.51.100.0/24 med 5 med 6",
        "external-route inject core1 default 192.0.2.1 198.51.100.0/24 origin best",
        "external-route drop core1 default 192.0.2.1 198.51.100.0/24",
        "replace-section core1/config",
    ] {
        assert!(Layer::parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn a_semantic_layer_and_a_macro_read_back_from_their_texts() {
    for (text, plane) in [
        ("ospf-cost core1:Ethernet1/1 65535", "semantic"),
        ("drain-device core1", "macro"),
        ("fail-selector devices core1,core2", "macro"),
        ("fail-selector links core1,core2", "macro"),
    ] {
        let l = Layer::parse(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(l.text(), text);
        assert_eq!(l.plane(), plane);
        assert_eq!(l.check(), Ok(()));
    }
    assert_eq!(Layer::parse("device-down core1").unwrap().plane(), "state");
    // The names of a selector have one order.
    for (text, same) in [
        (
            "fail-selector links core2,core1",
            "fail-selector links core1,core2",
        ),
        ("fail-selector devices b,a,b", "fail-selector devices a,b"),
    ] {
        assert_eq!(Layer::parse(text).unwrap().text(), same);
    }
    for bad in [
        "ospf-cost core1:Ethernet1/1 0",
        "ospf-cost core1:Ethernet1/1 65536",
        "ospf-cost core1 10",
        "drain-device",
        "fail-selector devices",
        "fail-selector devices a,,b",
        "fail-selector links a",
        "fail-selector links a,a",
        "fail-selector links a,b,c",
        "fail-selector sessions a,b",
    ] {
        assert!(Layer::parse(bad).is_err(), "{bad:?}");
    }
    assert_eq!(
        Layer::parse("fail-site fra").unwrap_err(),
        "\"fail-site fra\" is not a layer: the twin has no sites"
    );
}

#[test]
fn the_text_of_a_source_patch_holds_the_hash_of_its_text_and_its_summary_does_not() {
    let patch = |text: &str| {
        Layer::Source(SourcePatch::ReplaceSection {
            device: "core1".into(),
            section: "config".into(),
            base_blob_hash: "ab12".into(),
            text: text.into(),
        })
    };
    let (a, b) = (patch("hostname core1\n"), patch("hostname core2\n"));
    assert_eq!(a.summary(), "replace-section core1/config");
    assert_eq!(a.summary(), b.summary());
    assert_ne!(a.text(), b.text());
    assert!(a.text().starts_with("replace-section core1/config ab12 "));
    assert_eq!(
        a.text().len(),
        "replace-section core1/config ab12 ".len() + 64
    );
    assert!(!a.text().contains("hostname"));
    assert_eq!(&*a.span(1).file, "layer 1: replace-section core1/config");
    let named = |device: &str, section: &str| {
        Layer::Source(SourcePatch::ReplaceSection {
            device: device.into(),
            section: section.into(),
            base_blob_hash: "ab12".into(),
            text: String::new(),
        })
    };
    let spaced = named("core 1", "config");
    assert!(spaced.check().is_ok());
    assert_eq!(spaced.summary(), r#"replace-section "core 1"/config"#);
    assert_ne!(
        named("core/1", "config").text(),
        named("core", "1/config").text()
    );
    for bad in ["", "  ", "core\n1", "core\t1"] {
        assert!(named(bad, "config").check().is_err());
    }
}

#[test]
fn a_sub_interface_of_a_down_interface_is_down() {
    let down = BTreeSet::from(["eth1".to_string()]);
    assert!(is_down(&down, "eth1"));
    assert!(is_down(&down, "eth1.10"));
    assert!(!is_down(&down, "eth10"));
    assert!(!is_down(&down, "eth2.1"));
}

fn a_bgp_route_that_is_the_same_in_the_base_and_the_scenario_keeps_its_collected_route() {
    let route = |file: &str| via(BGP, "eth2", "198.51.100.2", file);
    let t = run(
        &[("203.0.113.0/24", route("collected"))],
        &[("203.0.113.0/24", class("bgp", Class::Compared))],
        &[("203.0.113.0/24", route("base"))],
        &[("203.0.113.0/24", route("scenario"))],
    );
    let r = t.get(&p("203.0.113.0/24")).unwrap();
    assert_eq!(r.kind, BGP);
    assert_eq!(r.unknown_reason(), None);
    assert_eq!(files(&r), ["collected"]);
}

fn a_bgp_route_that_changes_takes_the_computed_route_of_the_scenario() {
    let t = run(
        &[(
            "203.0.113.0/24",
            via(BGP, "eth2", "198.51.100.2", "collected"),
        )],
        &[("203.0.113.0/24", class("bgp", Class::Compared))],
        &[("203.0.113.0/24", via(BGP, "eth2", "198.51.100.2", "base"))],
        &[(
            "203.0.113.0/24",
            via(BGP, "eth3", "198.51.100.6", "scenario"),
        )],
    );
    let r = t.get(&p("203.0.113.0/24")).unwrap();
    assert_eq!(r.next_hops(), [hop("eth3", "198.51.100.6")]);
    assert_eq!(files(&r), ["scenario", "layer 1: link-down r1:eth1"]);
}

#[test]
fn a_seeded_bgp_route_follows_the_computed_routes_and_a_seeded_static_route_stays() {
    let col = [
        (
            "203.0.113.0/24",
            via(BGP, "eth2", "198.51.100.2", "collected"),
        ),
        (
            "192.0.2.0/24",
            via(BGP, "eth2", "198.51.100.2", "collected"),
        ),
        (
            "0.0.0.0/0",
            via(RouteKind::Static, "eth2", "198.51.100.9", "collected"),
        ),
        ("198.51.100.8/29", connected("eth2", "collected")),
    ];
    let routes = [
        ("203.0.113.0/24", class("bgp", Class::Seeded)),
        ("192.0.2.0/24", class("bgp", Class::Seeded)),
        ("0.0.0.0/0", class("static", Class::Seeded)),
        ("198.51.100.8/29", class("direct", Class::Compared)),
    ];
    let was = [
        ("203.0.113.0/24", via(BGP, "eth2", "198.51.100.2", "base")),
        ("192.0.2.0/24", via(BGP, "eth2", "198.51.100.2", "base")),
        ("198.51.100.8/29", connected("eth2", "base")),
    ];
    // The scenario has no route of 203.0.113.0/24 and another next hop of
    // 192.0.2.0/24.
    let now = [
        ("192.0.2.0/24", via(BGP, "eth3", "198.51.100.6", "scenario")),
        ("198.51.100.8/29", connected("eth2", "scenario")),
    ];
    let t = run(&col, &routes, &was, &now);
    assert!(t.get(&p("203.0.113.0/24")).is_none());
    let r = t.get(&p("192.0.2.0/24")).unwrap();
    assert_eq!(r.next_hops(), [hop("eth3", "198.51.100.6")]);
    assert_eq!(files(&r), ["scenario", "layer 1: link-down r1:eth1"]);
    let seeded = t.get(&p("0.0.0.0/0")).unwrap();
    assert_eq!(files(&seeded), ["collected"]);
}

#[test]
fn a_seeded_bgp_route_whose_computed_route_of_the_base_differs_is_unknown() {
    let t = run(
        &[(
            "203.0.113.0/24",
            via(BGP, "eth2", "198.51.100.2", "collected"),
        )],
        &[("203.0.113.0/24", class("bgp", Class::Seeded))],
        &[("203.0.113.0/24", via(BGP, "eth3", "198.51.100.6", "base"))],
        &[],
    );
    let r = t.get(&p("203.0.113.0/24")).unwrap();
    assert_eq!(r.unknown_reason(), Some(GUARD_MISMATCH));
}

#[test]
fn an_unknown_computed_bgp_route_of_the_scenario_keeps_its_reason() {
    let t = run(
        &[(
            "203.0.113.0/24",
            via(BGP, "eth2", "198.51.100.2", "collected"),
        )],
        &[("203.0.113.0/24", class("bgp", Class::Compared))],
        &[("203.0.113.0/24", via(BGP, "eth2", "198.51.100.2", "base"))],
        &[(
            "203.0.113.0/24",
            Route::unknown(BGP, "path attributes not collected", span("scenario")),
        )],
    );
    let r = t.get(&p("203.0.113.0/24")).unwrap();
    assert_eq!(r.unknown_reason(), Some("path attributes not collected"));
    assert_eq!(files(&r), ["scenario", "layer 1: link-down r1:eth1"]);
}

#[test]
fn a_collected_route_of_a_protocol_with_no_calculation_is_not_recomputed() {
    let t = run(
        &[(
            "203.0.113.0/24",
            via(
                RouteKind::Learned(RouteProtocol::Isis),
                "eth2",
                "198.51.100.2",
                "collected",
            ),
        )],
        &[(
            "203.0.113.0/24",
            class("isis", Class::NotComputed("isis not computed".into())),
        )],
        &[],
        &[],
    );
    let r = t.get(&p("203.0.113.0/24")).unwrap();
    assert_eq!(r.unknown_reason(), Some(NOT_RECOMPUTED));
}

#[test]
fn a_seeded_static_route_whose_computed_route_the_scenario_changes_is_unknown() {
    let t = run(
        &[
            (
                "0.0.0.0/0",
                via(RouteKind::Static, "eth2", "198.51.100.9", "collected"),
            ),
            ("198.51.100.8/29", connected("eth2", "collected")),
        ],
        &[
            ("0.0.0.0/0", class("static", Class::Seeded)),
            ("198.51.100.8/29", class("direct", Class::Compared)),
        ],
        &[
            (
                "0.0.0.0/0",
                via(RouteKind::Static, "eth2", "198.51.100.9", "base"),
            ),
            ("198.51.100.8/29", connected("eth2", "base")),
        ],
        &[
            (
                "0.0.0.0/0",
                Route::new(RouteKind::Null, Vec::new(), span("scenario")),
            ),
            ("198.51.100.8/29", connected("eth2", "scenario")),
        ],
    );
    let r = t.get(&p("0.0.0.0/0")).unwrap();
    assert!(r.next_hops().is_empty(), "{r:?}");
    assert_eq!(r.unknown_reason(), Some(GUARD_MISMATCH));
}

#[test]
fn a_seeded_route_through_a_gateway_with_no_connected_route_is_unknown_when_the_layers_change_routes()
 {
    let col = [
        (
            "0.0.0.0/0",
            via(RouteKind::Static, "eth2", "203.0.113.1", "collected"),
        ),
        (
            "192.0.2.0/24",
            via(RouteKind::Static, "eth2", "198.51.100.9", "collected"),
        ),
        ("198.51.100.8/29", connected("eth2", "collected")),
    ];
    let routes = [
        ("0.0.0.0/0", class("static", Class::Seeded)),
        ("192.0.2.0/24", class("static", Class::Seeded)),
        ("198.51.100.8/29", class("direct", Class::Compared)),
    ];
    let computed = |file: &str| {
        [
            (
                "0.0.0.0/0",
                via(RouteKind::Static, "eth2", "203.0.113.1", file),
            ),
            (
                "192.0.2.0/24",
                via(RouteKind::Static, "eth2", "198.51.100.9", file),
            ),
            ("198.51.100.8/29", connected("eth2", file)),
        ]
    };
    let t = run(&col, &routes, &computed("base"), &computed("scenario"));
    let r = t.get(&p("0.0.0.0/0")).unwrap();
    assert!(r.next_hops().is_empty(), "{r:?}");
    assert_eq!(r.unknown_reason(), Some(SEED_GATEWAY_NOT_CONNECTED));
    assert_eq!(files(&r), ["collected", "layer 1: link-down r1:eth1"]);
    let on_link = t.get(&p("192.0.2.0/24")).unwrap();
    assert_eq!(on_link.next_hops(), [hop("eth2", "198.51.100.9")]);
    assert_eq!(files(&on_link), ["collected"]);

    let t = run_with(
        &col,
        &routes,
        &computed("base"),
        &computed("scenario"),
        false,
    );
    let r = t.get(&p("0.0.0.0/0")).unwrap();
    assert_eq!(r.next_hops(), [hop("eth2", "203.0.113.1")]);
}

fn an_ospf_prefix_in_doubt_that_the_scenario_withdraws_is_unknown() {
    let t = run_doubt(
        &[(
            "192.0.2.0/24",
            via(OSPF, "eth1", "198.51.100.1", "collected"),
        )],
        &[("192.0.2.0/24", class("ospf", Class::Compared))],
        &[("192.0.2.0/24", via(OSPF, "eth1", "198.51.100.1", "base"))],
        &[],
        true,
        &BTreeSet::from([p("192.0.2.0/24")]),
    );
    let r = t.get(&p("192.0.2.0/24")).unwrap();
    assert!(r.next_hops().is_empty(), "{r:?}");
    assert_eq!(r.unknown_reason(), Some(OSPF_DATABASE_DIFFERS));
}

fn an_ospf_prefix_in_doubt_that_falls_back_to_a_floating_static_route_is_unknown() {
    let t = run_doubt(
        &[(
            "192.0.2.0/24",
            via(OSPF, "eth1", "198.51.100.1", "collected"),
        )],
        &[("192.0.2.0/24", class("ospf", Class::Compared))],
        &[("192.0.2.0/24", via(OSPF, "eth1", "198.51.100.1", "base"))],
        &[(
            "192.0.2.0/24",
            via(RouteKind::Static, "eth2", "198.51.100.9", "scenario"),
        )],
        true,
        &BTreeSet::from([p("192.0.2.0/24")]),
    );
    let r = t.get(&p("192.0.2.0/24")).unwrap();
    assert!(r.next_hops().is_empty(), "{r:?}");
    assert_eq!(r.unknown_reason(), Some(OSPF_DATABASE_DIFFERS));
}

/// The OSPF calculations of the VRF `default` of router 192.0.2.1 with a
/// point-to-point link to router 192.0.2.2 in the area `area`, where
/// 192.0.2.2 has the stub network 203.0.113.0/24.
fn ospf_in_area(area: &str) -> crate::ospf::routes::OspfRoutes {
    use rsim_routing::ospf::{
        Body, Database, Interface, LinkKind, Lsa, LsaType, RouterLink, Version,
    };
    let ip = |s: &str| -> std::net::Ipv4Addr { s.parse().unwrap() };
    let area = ip(area);
    let link = |kind, id: &str, data: &str| RouterLink {
        kind,
        id: ip(id),
        data: Some(ip(data)),
        metric: 10,
        interface_id: None,
        neighbor_interface_id: None,
    };
    let router = |adv: &str, links: Vec<RouterLink>| Lsa {
        lsa_type: LsaType::Router,
        area: Some(area),
        lsid: ip(adv),
        adv_router: ip(adv),
        seq: Some(0x8000_0001),
        checksum: Some(0x1a2b),
        generated: false,
        virtual_link_endpoint: false,
        age: Some(1),
        body: Body::Router { links },
        span: SourceSpan::line("r1/ospf", 1),
    };
    let mut db = Database::new(Version::V2, "default", "1");
    db.router_id = Some(ip("192.0.2.1"));
    db.interfaces.push(Interface {
        name: "eth2".into(),
        area: Some(area),
        address: Some(("198.51.100.1".parse().unwrap(), Some(30))),
        prefixes: Vec::new(),
        extra_addresses: Vec::new(),
        interface_id: None,
        cost: Some(10),
        span: SourceSpan::line("r1/ospf", 2),
    });
    db.insert(router(
        "192.0.2.1",
        vec![
            link(LinkKind::PointToPoint, "192.0.2.2", "198.51.100.1"),
            link(LinkKind::Stub, "198.51.100.0", "255.255.255.252"),
        ],
    ));
    db.insert(router(
        "192.0.2.2",
        vec![
            link(LinkKind::PointToPoint, "192.0.2.1", "198.51.100.2"),
            link(LinkKind::Stub, "198.51.100.0", "255.255.255.252"),
            link(LinkKind::Stub, "203.0.113.0", "255.255.255.0"),
        ],
    ));
    let device = crate::ospf::DeviceOspf::built(vec![db]);
    crate::ospf::routes::OspfRoutes::of(Some(&device), "default", rsim_routing::Platform::Nxos)
}

#[test]
fn an_ospf_prefix_that_moves_out_of_a_differing_area_of_the_base_is_unknown() {
    let prefix = p("203.0.113.0/24");
    let differs: OspfDiffers =
        BTreeSet::from([("default".to_string(), Some("0.0.0.1".parse().unwrap()))]);
    let base_ospf = ospf_in_area("0.0.0.1");
    let scenario_ospf = ospf_in_area("0.0.0.2");
    assert!(base_ospf.in_areas(&differs, "default").contains(&prefix));
    assert!(
        !scenario_ospf
            .in_areas(&differs, "default")
            .contains(&prefix)
    );

    let routes: BTreeMap<Prefix, CollectedRoute> =
        BTreeMap::from([(prefix, class("ospf", Class::Compared))]);
    let mut collected = fib(&[(
        "203.0.113.0/24",
        via(OSPF, "eth1", "198.51.100.5", "collected"),
    )]);
    let computed = fib(&[("203.0.113.0/24", via(OSPF, "eth1", "198.51.100.5", "base"))]);
    let rows = rsim_guard::compare("default", &computed, &collected, &routes);
    rsim_guard::mark(&mut collected, &rows);
    let base = BaseVrf {
        computed,
        collected: collected.clone(),
        rows,
        routes: routes.clone(),
        ospf: base_ospf,
        recursive_seeded: BTreeSet::new(),
        observed_rules: rsim_routing::ThroughDefault::NotKnown.into(),
        backups: BTreeMap::new(),
    };
    let scenario = DeviceScenario {
        base: Arc::new(BTreeMap::from([("default".to_string(), base)])),
        spans: layers(),
        routing: true,
        ospf_differs: Arc::new(differs),
        ..DeviceScenario::default()
    };
    let mut t = collected;
    finish(
        &Pass::Scenario(scenario),
        "default",
        &mut t,
        &routes,
        fib(&[(
            "203.0.113.0/24",
            via(OSPF, "eth2", "198.51.100.2", "scenario"),
        )]),
        &rsim_guard::Sides::default(),
        &scenario_ospf,
        &BTreeSet::new(),
        rsim_routing::ThroughDefault::NotKnown.into(),
        &mut Vec::new(),
        &mut Vec::new(),
        &mut Steady::default(),
    );
    let r = t.get(&prefix).unwrap();
    assert!(r.next_hops().is_empty(), "{r:?}");
    assert_eq!(r.unknown_reason(), Some(OSPF_DATABASE_DIFFERS));
}

#[test]
fn a_scenario_pass_takes_the_observed_rules_of_the_base() {
    use rsim_routing::{DefaultRules, ThroughDefault};
    let held = DefaultRules {
        static_ipv4: ThroughDefault::Resolves,
        static_ipv6: ThroughDefault::DoesNotResolve,
        other: ThroughDefault::Resolves,
    };
    let base = BaseVrf {
        computed: Fib::new(),
        collected: Fib::new(),
        rows: Vec::new(),
        routes: BTreeMap::new(),
        ospf: crate::ospf::routes::OspfRoutes::of(None, "default", rsim_routing::Platform::Nxos),
        recursive_seeded: BTreeSet::new(),
        observed_rules: held,
        backups: BTreeMap::new(),
    };
    let scenario = Pass::Scenario(DeviceScenario {
        base: Arc::new(BTreeMap::from([("default".to_string(), base)])),
        ..DeviceScenario::default()
    });
    let observed = || DefaultRules::from(ThroughDefault::DoesNotResolve);
    assert_eq!(scenario.observed_rules(observed), held);
    assert_eq!(
        Pass::Scenario(DeviceScenario::default()).observed_rules(observed),
        DefaultRules::from(ThroughDefault::NotKnown)
    );
    assert_eq!(Pass::Base.observed_rules(observed), observed());
    assert_eq!(Pass::Snapshot.observed_rules(observed), observed());
}

#[test]
fn unseen_import_ranges_preserve_longer_winners_and_other_families() {
    let mut routes = fib(&[
        (
            "0.0.0.0/0",
            via(RouteKind::Static, "eth0", "192.0.2.1", "base"),
        ),
        ("10.0.0.0/16", via(BGP, "eth1", "192.0.2.2", "base")),
        ("10.0.1.0/24", connected("eth2", "base")),
        ("10.0.2.0/25", via(OSPF, "eth3", "192.0.2.3", "base")),
        ("::/0", connected("eth4", "base")),
    ]);
    let ranges = BTreeMap::from([(
        p("10.0.0.0/8"),
        crate::bgp_build::ImportGap {
            max_len: 24,
            reason: "missing import".into(),
        },
    )]);
    apply_import_gaps(&mut routes, &ranges, &span("change"));
    for (dst, expected, unknown) in [
        ("10.1.0.1", "10.0.0.0/8", true),
        ("10.0.3.1", "10.0.0.0/16", true),
        ("10.0.1.1", "10.0.1.0/24", false),
        ("10.0.2.1", "10.0.2.0/25", false),
        ("198.51.100.1", "0.0.0.0/0", false),
        ("2001:db8::1", "::/0", false),
    ] {
        let (prefix, group) = routes.lookup(dst.parse().unwrap()).unwrap();
        assert_eq!(prefix, p(expected), "{dst}");
        assert_eq!(group.unknown.is_some(), unknown, "{dst}");
        let winner = routes.get(&prefix).unwrap();
        assert_eq!(winner.unknown_reason(), unknown.then_some("missing import"));
        assert_eq!(
            winner.spans.contains(&SourceSpan::line("change", 1)),
            unknown
        );
        assert_eq!(winner.next_hops().is_empty(), unknown);
    }
}

#[test]
fn an_independent_change_keeps_usable_uncomputed_routes_without_promoting_the_guard() {
    for (name, kind) in [
        ("bgp", BGP),
        ("isis", RouteKind::Learned(RouteProtocol::Isis)),
    ] {
        let prefix = "203.0.113.0/24";
        let collected = [(prefix, via(kind, "eth2", "198.51.100.2", "collected"))];
        let class = [(
            prefix,
            class(name, Class::NotComputed("outside calculation".into())),
        )];
        let table = run_with(&collected, &class, &[], &[], false);
        let route = table.get(&p(prefix)).unwrap();
        assert_eq!(route.unknown_reason(), None);
        assert_eq!(files(&route), ["collected"]);
        assert_eq!(route.next_hops(), &[hop("eth2", "198.51.100.2")]);
        assert_ne!(
            table.guard(&p(prefix)),
            Some(RibGuardFlag::MatchesCollected)
        );
        let changed = run_with(&collected, &class, &[], &[], true);
        let changed = changed.get(&p(prefix)).unwrap();
        assert_eq!(
            changed.unknown_reason(),
            Some(if name == "bgp" {
                "bgp route not computed: outside calculation"
            } else {
                "routing not recomputed"
            })
        );
        assert!(changed.next_hops().is_empty());
        let down = [(prefix, via(kind, "eth1", "198.51.100.2", "collected"))];
        let table = run_with(&down, &class, &[], &[], false);
        let lost = table.get(&p(prefix)).unwrap();
        assert_eq!(lost.unknown_reason(), Some(GUARD_MISMATCH));
        assert!(lost.next_hops().is_empty());
        assert_eq!(
            table.guard(&p(prefix)),
            Some(RibGuardFlag::DiffersFromCollected)
        );
    }
}

#[test]
fn moving_an_acl_entry_changes_the_preview_even_when_no_line_changes() {
    let a = "access-list 101 permit tcp any any eq 179";
    let b = "access-list 101 deny ip any any";
    let read = |x: &str, y: &str| crate::stanza::read_indented(&format!("{x}\n{y}\nhostname r1\n"));
    let first = read(a, b);
    let second = read(b, a);
    let d = preview::diff(&first.root, &second.root);
    assert_eq!(d.modified.len(), 2);
    assert!(d.added.is_empty() && d.removed.is_empty());
    assert_eq!(d.leaves.len(), 2);
    assert!(
        d.leaves
            .iter()
            .all(|p| p[0].starts_with("access-list 101 "))
    );
    assert!(preview::diff(&first.root, &first.root).leaves.is_empty());
}

#[test]
fn an_acl_patch_rejects_an_inverted_or_repeated_sequence_before_lowering() {
    let base = "ip access-list IN\n  10 deny tcp any any eq 22\n  30 permit ip any any\n";
    let path = [
        Step::new("ip access-list IN"),
        Step::new("30 permit ip any any"),
    ];
    let set = |seq| {
        patch::patch_text(
            base,
            &path,
            &StanzaOp::Set(format!("{seq} permit ip any any")),
            crate::nxos::read_text,
            &crate::nxos::profile::MERGE,
        )
    };
    assert!(set(5).is_err());
    assert!(set(10).is_err());
    assert!(set(20).unwrap().contains("20 permit ip any any"));
}

#[test]
fn an_xr_mtu_merge_preserves_both_address_families() {
    let head = "interface GigabitEthernet0/0/0/0";
    let base = format!(
        "{head}\n ipv4 address 192.0.2.1 255.255.255.252\n ipv6 address 2001:db8::1/64\n ipv6 mtu 1440\n"
    );
    let changed = patch::merge_text(
        &base,
        &format!("{head}\n ipv4 mtu 1400\n ipv6 mtu 1420\n"),
        crate::iosxr::read_text,
        &crate::iosxr::profile::MERGE,
    )
    .unwrap();
    for line in [
        "ipv4 address 192.0.2.1 255.255.255.252",
        "ipv6 address 2001:db8::1/64",
        "ipv4 mtu 1400",
        "ipv6 mtu 1420",
    ] {
        assert!(changed.contains(line), "{changed}");
    }
    assert!(!changed.contains("mtu 1440"));
}

#[test]
fn layer_names_with_spaces_and_separators_round_trip() {
    for text in [
        r#"device-down "Office Switch""#,
        r#"link-down "West: Office":"port 1""#,
        r#"session-down bgp "West: Office" default 192.0.2.1"#,
        r#"fail-selector devices "A, West",second"#,
    ] {
        let layer = Layer::parse(text).unwrap();
        layer.check().unwrap();
        assert_eq!(layer.text(), text);
        assert_eq!(Layer::parse(&layer.text()).unwrap(), layer);
    }
    for text in [
        r#"device-down "unclosed"#,
        r#"device-down """#,
        r#"link-down "a:b""#,
        r#"device-down "x"extra"#,
    ] {
        assert!(Layer::parse(text).is_err(), "{text}");
    }
}

#[test]
fn a_bgp_key_with_a_prefix_length_can_hold_a_neighbour() {
    use crate::estate::hides_peers;
    assert!(hides_peers("router bgp 64496/neighbor 192.0.2.0/24"));
    assert!(hides_peers("protocols/bgp/listen/range/2001:db8::/64"));
    assert!(!hides_peers(
        "router bgp 64496/neighbor 192.0.2.0/24/password <secret>"
    ));
    assert!(!hides_peers(
        "protocols/bgp/listen/range/192.0.2.0/24/peer-group-name foo"
    ));
}

#[test]
fn an_unread_row_of_a_service_vlan_gates_its_customer_vlans() {
    use crate::collected::gates_interface;
    assert!(gates_interface("eth0.10", "eth0.10.20"));
    assert!(gates_interface("eth0", "eth0.10.20"));
    assert!(!gates_interface("eth0.10", "eth0.100.20"));
    assert!(!gates_interface("eth0.10.20", "eth0.10"));
}

#[test]
fn an_ospf_database_gap_remains_the_reason_after_a_routing_change() {
    let prefix = "203.0.113.0/24";
    let cause = "OSPF database lacks a router LSA";
    let collected = [(prefix, via(OSPF, "eth2", "198.51.100.2", "collected"))];
    let classes = [(prefix, class("ospf", Class::NotComputed(cause.into())))];
    let table = run_with(&collected, &classes, &[], &[], true);
    let route = table.get(&p(prefix)).unwrap();
    assert_eq!(route.unknown_reason(), Some(cause));
}

#[test]
fn an_unguarded_table_keeps_independent_routes_and_refuses_a_lost_gateway() {
    let dst = "203.0.113.0/24";
    for protocol in [RouteProtocol::Isis, RouteProtocol::Bgp] {
        let route = via(
            RouteKind::Learned(protocol),
            "eth2",
            "198.51.100.2",
            "collected",
        );
        let table = fib(&[(dst, route)]);
        for (egress, routing, reason) in [
            ("eth3", false, None),
            ("eth2", false, Some(GUARD_MISMATCH)),
            ("eth3", true, Some(NOT_RECOMPUTED)),
        ] {
            let down = BTreeSet::from([egress.to_string()]);
            let after = fallback_for(&table, &down, &layers(), routing);
            let result = after.get(&p(dst)).unwrap();
            assert_eq!(result.unknown_reason(), reason);
            if reason.is_none() {
                assert_eq!(result.next_hops(), &[hop("eth2", "198.51.100.2")]);
                assert_eq!(files(&result), ["collected"]);
                assert_ne!(after.guard(&p(dst)), Some(RibGuardFlag::MatchesCollected));
            }
        }
    }
}
