//! Approval follows the completed work in each direction, including when
//! the author of the suite explicitly expects an unknown claim.

#[path = "../../../rsim-routing/tests/integration/bgp_common/mod.rs"]
mod bgp_common;

use bgp_common::{Lab, ip, key, pfx};
use rsim_cli::{impact, model, suites};
use rsim_contract::claim::ClaimResult;
use rsim_contract::suite::{SuiteFile, SuiteResult};
use rsim_core::{ReasonCode, SourceSpan, VrfId};
use rsim_engine::TwinBuilder;
use rsim_functions::{Route, RouteKind};
use rsim_routing::Platform;
use rsim_routing::bgp::{
    ComputeOptions, Convergence, Method, RouteState, compute_with, installation,
};
use rsim_topologies::{Dev, nxos};
use serde_json::json;

const P: &str = "203.0.113.0/24";

/// The two directly learned paths on r2 tie. The path across r1 has
/// one extra AS. With no arrival order observed, either local exit can
/// win. At zero steps the solver has not even established that fact.
fn projected(limited: bool) -> Route {
    let mut lab = Lab::default();
    lab.router("r1", Platform::Iosxe, 65001, "10.255.0.1");
    lab.router("r2", Platform::Iosxe, 65002, "10.255.0.2");
    lab.peer("r1", "10.0.0.1", "r2", "10.0.0.2");
    lab.seed("r1", "192.0.2.1", 64500, P, &[64500], None);
    for (peer, line) in [("192.0.2.5", 7), ("192.0.2.9", 8)] {
        lab.seed("r2", peer, 64501, P, &[64501], None);
        lab.input
            .seeds
            .last_mut()
            .unwrap()
            .path
            .spans
            .push(SourceSpan::line("r2/bgp_routes", line));
    }
    let mut options = ComputeOptions::default();
    if limited {
        options.limit = 0;
    }
    let result = compute_with(&lab.input, &lab.igp, &options, None).unwrap();
    let group = &result.groups[0];
    if limited {
        assert!(group.parts.iter().any(|p| p.method == Method::StepLimit));
    } else {
        let Convergence::MultipleStableOutcomes { outcomes } = &group.convergence else {
            panic!("{:?}", group.convergence)
        };
        let at = result.routes.at("r2", "default", &key(P)).unwrap();
        let mut exits: Vec<_> = outcomes
            .iter()
            .map(|o| match &o.routes[&at] {
                RouteState::Selected(s) => s.best.next_hop.unwrap(),
                RouteState::Unknown(u) => panic!("{u}"),
            })
            .collect();
        exits.sort_unstable();
        assert_eq!(exits, [ip("192.0.2.5"), ip("192.0.2.9")]);
    }
    let projected = installation(&result, &lab.input, false);
    let r = projected.unicast[&("r2".into(), "default".into())]
        .iter()
        .find(|c| c.prefix == pfx(P))
        .unwrap()
        .route
        .clone();
    assert_eq!(
        r.unknown_code().unwrap().0,
        if limited {
            ReasonCode::RoutingBudget
        } else {
            ReasonCode::IncompleteTable
        }
    );
    r
}

fn client(route: Route) -> model::Loaded {
    let mut b = TwinBuilder::new();
    let r = Dev::new("r2", nxos());
    b.add(r.ingress("in", "vrf", 1));
    b.add(r.vrf(&[], "route", 2));
    let mut routes = r.routes("default", &[("198.51.100.10/32", RouteKind::Local, &[])], 5);
    routes
        .tables
        .get_mut(&VrfId::new("default"))
        .unwrap()
        .insert(pfx(P), route);
    b.add(routes);
    let mut loaded = model::load("ecmp").unwrap();
    loaded.twin = b.build().unwrap();
    loaded
}

fn suite() -> SuiteFile {
    let q = |src: &str, dst: &str, reply| {
        json!({
            "ingress":"r2/in", "source.ip":src, "destination.ip":dst,
            "source.port":40000,"destination.port":443,"network.transport":"tcp","reply":reply
        })
    };
    let remote = "203.0.113.8";
    let local = "198.51.100.10";
    serde_json::from_value(json!({
        "rsim_suite":1, "name":"work", "assertions":[
            {"name":"forward", "claim":"reachable", "query":q(local,remote,false), "expect":"unknown"},
            {"name":"reverse", "claim":"reachable", "query":q(remote,local,true)},
            {"name":"local", "claim":"reachable", "query":q(remote,local,false)}
        ]
    })).unwrap()
}

#[test]
fn explicit_unknown_accepts_an_unresolved_exit_but_cannot_approve_an_exhausted_solver() {
    let s = suite();
    for limited in [false, true, false] {
        let t = client(projected(limited));
        let out = suites::run("lab", &t, &s).unwrap();
        let expected = if limited {
            SuiteResult::Unknown
        } else {
            SuiteResult::Pass
        };
        assert_eq!(out.result, expected);
        assert_eq!(out.assertions[0].claim_result, ClaimResult::Unknown);
        assert_eq!(out.assertions[1].claim_result, ClaimResult::Confirmed);
        assert_eq!(out.assertions[2].claim_result, ClaimResult::Confirmed);
        assert_eq!(out.assertions[2].result, SuiteResult::Pass);
        assert!(out.assertions[2].evidence.is_empty());
        for (i, row) in out.assertions[..2].iter().enumerate() {
            assert_eq!(row.result, expected);
            let budget: Vec<_> = row
                .evidence
                .iter()
                .filter(|e| e.reason == "routing_budget")
                .collect();
            assert_eq!(budget.len(), usize::from(limited));
            if let Some(e) = budget.first() {
                let obs = e.observed.as_ref().unwrap();
                assert_eq!(obs["complete"], false);
                assert_eq!(obs["function"], "r2/route");
                assert_eq!(obs["run"], 0);
                assert_eq!(obs["terminal"].as_array().unwrap().len(), 2);
                if i == 0 {
                    assert!(obs["reply"].is_null());
                } else {
                    assert_eq!(obs["reply"], 0);
                    assert_eq!(obs["owners"].as_array().unwrap().len(), 1);
                    assert_eq!(obs["owners"][0][0], 0);
                }
                assert!(e.detail.contains("r2 default 203.0.113.0/24"));
                for source in ["r2/bgp_routes:7-7", "r2/bgp_routes:8-8"] {
                    assert!(e.provenance.iter().any(|p| p == source), "{e:?}");
                }
            }
        }
        // Identical missing work on both sides cannot certify a change.
        let impact = impact::report("lab", &t, &t, std::slice::from_ref(&s), None).unwrap();
        assert_eq!(impact.candidate, Some(expected));
        assert_eq!(impact.regression, Some(expected));
        let skipped = impact
            .uncertain
            .iter()
            .find(|g| g.cause == "routing_budget");
        assert_eq!(skipped.is_some(), limited);
        if let Some(skipped) = skipped {
            let names: Vec<_> = skipped
                .assertions
                .iter()
                .map(|a| {
                    assert_eq!(a.validation[0].reason, "routing_budget");
                    a.assertion.as_str()
                })
                .collect();
            assert_eq!(names, ["forward", "reverse"]);
        }
    }
}

#[test]
fn identical_diagnostic_text_does_not_conflate_internal_failure_with_network_evidence() {
    for (code, expected) in [
        (ReasonCode::IncompleteTable, SuiteResult::Pass),
        (ReasonCode::RoutingInternal, SuiteResult::Unknown),
    ] {
        let t = client(Route::unknown_with(
            RouteKind::Static,
            code,
            "unresolved prefix",
            vec![SourceSpan::line("r2/routes", 9)],
        ));
        let s = suite();
        let out = impact::report("lab", &t, &t, &[s], None).unwrap();
        assert_eq!(out.candidate, Some(expected));
        assert_eq!(out.regression, Some(expected));
        assert_eq!(
            out.uncertain
                .iter()
                .any(|g| g.cause == "routing_internal" && g.assertions.len() == 2),
            code == ReasonCode::RoutingInternal
        );
    }
}

mod vrf;

#[test]
fn no_unknown_can_check_a_shared_terminal_while_unfinished_path_proofs_cannot_pass() {
    let mut t = model::load("ecmp").unwrap();
    t.twin = rsim_topologies::fan_stages(13, 2).build().unwrap();
    let query = json!({"ingress":"r1/eth0","source.ip":"192.0.2.1","destination.ip":"198.51.100.1",
        "source.port":40000,"destination.port":80,"network.transport":"tcp","reply":true});
    let s: SuiteFile = serde_json::from_value(json!({
        "rsim_suite":1, "name":"branching", "assertions":[
            {"name":"terminals", "claim":"no-unknown", "query":query},
            {"name":"paths", "claim":"stateful-symmetry", "query":query, "expect":"unknown"}
        ]
    }))
    .unwrap();
    let out = suites::run("lab", &t, &s).unwrap();
    assert_eq!(out.assertions[0].claim_result, ClaimResult::Confirmed);
    assert_eq!(out.assertions[0].result, SuiteResult::Pass);
    assert_eq!(out.assertions[1].claim_result, ClaimResult::Unknown);
    assert_eq!(out.assertions[1].result, SuiteResult::Unknown);
    let row = out.assertions[1]
        .evidence
        .iter()
        .find(|r| r.reason == "evidence_budget")
        .unwrap();
    assert_eq!(row.observed.as_ref().unwrap()["forward_paths"], 8192);
    assert_eq!(out.result, SuiteResult::Unknown);
}

#[test]
fn a_delivered_reset_needs_no_return_below_at_or_above_the_path_listing_limit() {
    let mut t = model::load("ecmp").unwrap();
    let query = json!({"ingress":"r1/eth0","source.ip":"192.0.2.1","destination.ip":"198.51.100.1",
        "source.port":40000,"destination.port":80,"network.transport":"tcp","tcp_flags":["rst"],"reply":true});
    let suite: SuiteFile = serde_json::from_value(json!({
        "rsim_suite":1, "name":"resets", "assertions":[
            {"name":"terminals", "claim":"no-unknown", "query":query},
            {"name":"return", "claim":"stateful-symmetry", "query":query}
        ]
    }))
    .unwrap();
    for stages in [2, 12, 13] {
        let paths = 1usize << stages;
        t.twin = rsim_topologies::fan_stages(stages, 2).build().unwrap();
        let claims = suites::claims("lab", &t, &suite).unwrap();
        assert_eq!(claims.len(), 2);
        let rows = &claims[1].evidence;
        assert_eq!(rows.len(), if paths > 4096 { 1 } else { paths });
        assert!(rows.iter().all(|r| r.reason == "tcp_reset"));
        assert_eq!(rows[0].detail.contains("abbreviated"), paths > 4096);
        if paths > 4096 {
            assert_eq!(rows[0].observed.as_ref().unwrap()["forward_paths"], paths);
        }
        let out = suites::out("lab", &t, &suite, claims);
        assert_eq!(out.assertions.len(), 2);
        for assertion in &out.assertions {
            assert_eq!(assertion.claim_result, ClaimResult::Confirmed);
            assert_eq!(assertion.result, SuiteResult::Pass);
        }
        assert_eq!(out.result, SuiteResult::Pass);
    }
}

#[test]
fn omitting_replies_does_not_prove_a_symmetry_assertion() {
    let t = client(projected(false));
    let mut s = suite();
    let mut symmetry = s.assertions[2].clone();
    symmetry.name = "needs-return".into();
    symmetry.claim = "stateful-symmetry".into();
    symmetry.expect = Some(ClaimResult::Unknown);
    s.assertions.push(symmetry);
    let out = suites::run("lab", &t, &s).unwrap();
    assert_eq!(out.assertions[2].result, SuiteResult::Pass);
    assert_eq!(out.assertions[3].result, SuiteResult::Unknown);
    assert_eq!(out.assertions[3].evidence[0].reason, "reply_not_run");
    let impact = impact::report("lab", &t, &t, &[s], None).unwrap();
    assert_eq!(impact.candidate, Some(SuiteResult::Unknown));
    assert_eq!(impact.regression, Some(SuiteResult::Unknown));
}
